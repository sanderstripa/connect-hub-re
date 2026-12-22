//! Observe only the configured local HTTPS endpoint. The strict TLS handshake
//! sends no HTTP, credentials or application data. No key files are opened.
use axum::http::Uri;
use connect_hub_domain::{HttpsCertificateStatus,HttpsLeafCertificate};

struct Target { host:String, port:u16, ip:bool }
fn target(origin:&str)->Option<Target>{
    let uri:Uri=origin.parse().ok()?;
    if uri.scheme_str()!=Some("https") || uri.path()!="/" || uri.query().is_some() || uri.authority()?.as_str().contains('@') {return None;}
    let host=uri.host()?.trim_start_matches('[').trim_end_matches(']');
    let ip=host.parse::<std::net::IpAddr>().is_ok();
    if !ip && (host.len()>253 || host.split('.').any(|label|
        label.is_empty() || label.len()>63 ||
        !label.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric) ||
        !label.as_bytes().last().is_some_and(u8::is_ascii_alphanumeric) ||
        !label.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'))) {return None;}
    let port=uri.port_u16().unwrap_or(443);
    if port==0{return None;}
    Some(Target{host:host.into(),port,ip})
}

#[cfg(target_os="linux")]
mod linux {
    use super::*;
    use std::{process::Stdio,time::Duration};
    use tokio::{io::{AsyncReadExt,AsyncWriteExt},process::Command,time::timeout};
    const MAX_OUT:u64=256*1024;
    const MAX_PEM:usize=32*1024;
    async fn openssl(args:&[&str],input:Option<&[u8]>)->Option<(bool,String)>{
        timeout(Duration::from_secs(5),async{
            let mut child=Command::new("/usr/bin/openssl").args(args)
                .env_clear().env("PATH","/usr/bin:/bin").env("LC_ALL","C")
                .stdin(if input.is_some(){Stdio::piped()}else{Stdio::null()})
                .stdout(Stdio::piped()).stderr(Stdio::null()).kill_on_drop(true).spawn().ok()?;
            if let Some(data)=input{
                let mut pipe=child.stdin.take()?;
                pipe.write_all(data).await.ok()?;
                drop(pipe);
            }
            let mut output=Vec::new();
            child.stdout.take()?.take(MAX_OUT+1).read_to_end(&mut output).await.ok()?;
            if output.len() as u64>MAX_OUT{return None;}
            let success=child.wait().await.ok()?.success();
            Some((success,String::from_utf8(output).ok()?))
        }).await.ok().flatten()
    }

    fn leaf(output:&str)->Option<String>{
        const BEGIN:&str="-----BEGIN CERTIFICATE-----";
        const END:&str="-----END CERTIFICATE-----";
        let (_,rest)=output.split_once(BEGIN)?;
        let (body,_)=rest.split_once(END)?;
        if body.len()>MAX_PEM || body.is_empty() ||
            !body.bytes().all(|b| b.is_ascii_alphanumeric()||matches!(b,b'+'|b'/'|b'='|b'\n'|b'\r')){
            return None;
        }
        Some(format!("{BEGIN}{body}{END}\n"))
    }

    fn verify_code(output:&str)->Option<u32>{
        let mut lines=output.lines().filter_map(|line|line.strip_prefix("Verify return code: "));
        let code=lines.next()?.split_ascii_whitespace().next()?.parse().ok()?;
        if lines.next().is_some(){return None;}
        Some(code)
    }
    fn field<'a>(text:&'a str,prefix:&str)->Option<&'a str>{
        let mut lines=text.lines().filter_map(|l|l.strip_prefix(prefix));
        let v=lines.next()?.trim();
        if v.len()>1024||v.is_empty()||v.chars().any(char::is_control)||lines.next().is_some(){return None;}
        Some(v)
    }
    fn date(value:&str)->Option<String>{
        let b=value.as_bytes();
        if b.len()!=20{return None;}
        for (i,c) in b.iter().enumerate(){
            let expected=match i{4|7=>Some(b'-'),10=>Some(b' '),13|16=>Some(b':'),19=>Some(b'Z'),_=>None};
            if expected.map_or(!c.is_ascii_digit(),|v|*c!=v){return None;}
        }
        let month=value[5..7].parse::<u8>().ok()?;
        let day=value[8..10].parse::<u8>().ok()?;
        if !(1..=12).contains(&month)||!(1..=31).contains(&day)||value[11..13].parse::<u8>().ok()?>23||
            value[14..16].parse::<u8>().ok()?>59||value[17..19].parse::<u8>().ok()?>60{return None;}
        Some(value.replace(' ',"T"))
    }
    fn certificate(output:&str)->Option<HttpsLeafCertificate>{
        let fp=field(output,"sha256 Fingerprint=")?;
        if fp.len()!=95||fp.split(':').count()!=32||!fp.split(':').all(|x|x.len()==2&&x.bytes().all(|b|b.is_ascii_hexdigit())){return None;}
        Some(HttpsLeafCertificate{
            subject:field(output,"subject=")?.into(),issuer:field(output,"issuer=")?.into(),
            sha256_fingerprint:fp.to_ascii_uppercase(),not_before:date(field(output,"notBefore=")?)?,
            not_after:date(field(output,"notAfter=")?)?,
        })
    }

    pub(super) async fn observe(target:&Target)->Option<(String,u32,HttpsLeafCertificate)>{
        // Never dial a caller-provided address: configured port, loopback only.
        // Strict chain/name verification; even a handshake rejected by OpenSSL
        // may expose a public leaf. No fallback accepting an invalid certificate.
        let address=format!("127.0.0.1:{}",target.port);
        let mut args=vec!["s_client","-connect",&address,"-showcerts","-no_ticket","-no_ign_eof","-verify_return_error"];
        if target.ip{args.extend(["-noservername","-verify_ip",&target.host]);}
        else{args.extend(["-servername",&target.host,"-verify_hostname",&target.host]);}
        let (success,output)=openssl(&args,None).await?;
        let code=verify_code(&output)?;
        let public_leaf=leaf(&output)?;
        // Never return or log raw s_client output (it may contain session data).
        drop(output);
        let (ok,text)=openssl(&["x509","-noout","-sha256","-fingerprint","-dates","-dateopt","iso_8601",
            "-subject","-issuer","-nameopt","RFC2253"],Some(public_leaf.as_bytes())).await?;
        if !ok{return None;}
        let certificate=certificate(&text)?;
        if success && code==0{return Some(("trusted".into(),code,certificate));}
        if code!=0{return Some(("untrusted".into(),code,certificate));}
        None
    }

    #[cfg(test)]
    mod tests{
        use super::*;
        #[test]
        fn extracts_public_fields_only(){
            let fp=vec!["AB";32].join(":");
            let text=format!("sha256 Fingerprint={fp}\nnotBefore=2026-12-22 13:19:50Z\nnotAfter=2026-12-25 13:19:50Z\nsubject=CN=127.0.0.1\nissuer=CN=127.0.0.1\n");
            let cert=certificate(&text).unwrap();
            assert_eq!(cert.sha256_fingerprint,fp);
            assert_eq!(cert.not_after,"2026-12-25T13:19:50Z");
            assert!(certificate(&text.replace("13:19:50","99:19:50")).is_none());
            assert!(certificate(&text.replace("AB:","XX:")).is_none());
            assert_eq!(verify_code("Verify return code: 18 (self-signed certificate)\n"),Some(18));
            assert!(verify_code("Verify return code: 0 (ok)\nVerify return code: 18 (self-signed certificate)\n").is_none());
        }
    }
}

pub(crate) async fn status(origin:&str)->HttpsCertificateStatus{
    let mut result=HttpsCertificateStatus{checked_at:crate::now(),host:None,port:None,state:"unknown".into(),verify_code:None,certificate:None};
    if origin.starts_with("http://"){result.state="not_configured".into();return result;}
    let Some(t)=target(origin) else{return result;};
    result.host=Some(t.host.clone());result.port=Some(t.port);
    #[cfg(target_os="linux")]
    if let Some((state,code,cert))=linux::observe(&t).await {
        result.state=state;result.verify_code=Some(code);result.certificate=Some(cert);
    }
    result.checked_at=crate::now();
    result
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn only_a_valid_origin_is_used() {
        let t=target("https://panel.fixture.invalid:18443").unwrap();
        assert_eq!((t.host,t.port,t.ip),("panel.fixture.invalid".into(),18443,false));
        assert!(target("https://127.0.0.1:18443").unwrap().ip);
        for bad in ["http://localhost:8080","https://-bad.example","https://a..b","https://a.example/path","https://a.example/?x=1","https://user@a.example"]{
            assert!(target(bad).is_none());
        }
    }
}
