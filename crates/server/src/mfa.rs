//! Authentication factors. All durable changes are made under the administrator
//! row lock in auth.rs. Challenges are random, purpose-bound, expiring and
//! removed before verification. Attestation is not a hardware trust claim:
//! registration requires a second, signed proof using the enrolled key.
use crate::auth::AuthError;
use base64::{Engine as _,engine::general_purpose::URL_SAFE_NO_PAD as B64};
use rand_core::{OsRng,RngCore};
use ring::{hmac,signature};
use serde::{Deserialize,Serialize};
use serde_json::{Value,json};
use sha2::{Digest,Sha256};
use subtle::ConstantTimeEq;
use std::{collections::BTreeMap,time::{Duration,Instant}};

fn invalid<T>()->Result<T,AuthError>{Err(AuthError::Invalid)}
pub fn random<const N:usize>()->[u8;N]{let mut b=[0;N];OsRng.fill_bytes(&mut b);b}
pub fn challenge()->String{B64.encode(random::<32>())}
fn decode(s:&str,max:usize)->Result<Vec<u8>,AuthError>{
    if s.len()>max.saturating_mul(2){return invalid()}
    let b=B64.decode(s).map_err(|_|AuthError::Invalid)?;
    if b.len()>max||B64.encode(&b)!=s{return invalid()}Ok(b)
}
fn digest(s:&str)->String{hex::encode(Sha256::digest(s.as_bytes()))}
pub fn base32(bytes:&[u8])->String{
    const ALPHABET:&[u8]=b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out=String::new();let mut bits=0_u32;let mut len=0u32;
    for &b in bytes{bits=(bits<<8)|u32::from(b);len+=8;while len>=5{len-=5;out.push(ALPHABET[((bits>>len)&31)as usize] as char)}}
    if len>0{out.push(ALPHABET[((bits<<(5-len))&31)as usize]as char)}out
}
pub(crate) fn otp(secret:&[u8],step:u64)->String{
    let key=hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,secret);
    let mac=hmac::sign(&key,&step.to_be_bytes());let m=mac.as_ref();let i=(m[19]&15)as usize;
    let n=u32::from_be_bytes(m[i..i+4].try_into().unwrap())&0x7fff_ffff;
    format!("{:06}",n%1_000_000)
}
fn totp_step(secret:&str,code:&str,now:i64,last:i64)->Result<i64,AuthError>{
    if code.len()!=6||!code.bytes().all(|b|b.is_ascii_digit())||now<30{return invalid()}
    let bytes=hex::decode(secret).map_err(|_|AuthError::Invalid)?;
    if bytes.len()!=20{return invalid()}
    let step=now/30;
    for t in [step,step-1,step+1]{
        if t>last&&bool::from(otp(&bytes,t as u64).as_bytes().ct_eq(code.as_bytes())){return Ok(t)}
    }invalid()
}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Key{pub id:String,pub point:String,pub label:String,pub rp_id:String,pub counter:u32}
#[derive(Clone,Default,Serialize,Deserialize)]
#[serde(default,deny_unknown_fields)]
pub struct Factors{pub totp:Option<String>,pub last_step:i64,pub recovery:Vec<String>,pub keys:Vec<Key>}
impl Factors{
    pub fn parse(raw:&str)->Result<Self,AuthError>{
        if raw.len()>32768{return invalid()}
        let s:Self=serde_json::from_str(raw).map_err(|_|AuthError::Invalid)?;
        if s.keys.len()>10||s.recovery.len()>10||s.totp.as_ref().is_some_and(|t|hex::decode(t).map_or(true,|b|b.len()!=20)){return invalid()}
        Ok(s)
    }
    pub fn enabled(&self)->bool{self.totp.is_some()||!self.keys.is_empty()}
    pub fn status(&self,rp:&str)->Value{json!({"totp":self.totp.is_some(),"enabled":self.enabled(),"recovery_count":self.recovery.len(),"passkeys":self.keys.iter().map(|k|json!({"id":k.id,"label":k.label,"usable":k.rp_id==rp})).collect::<Vec<_>>()})}
    pub fn codes(&mut self)->Vec<String>{
        let codes=(0..10).map(|_|hex::encode(random::<16>())).collect::<Vec<_>>();
        self.recovery=codes.iter().map(|c|digest(c)).collect();codes
    }
    pub fn verify(&mut self,factor:Factor<'_>,now:i64)->Result<(),AuthError>{
        if !self.enabled(){return if matches!(factor,Factor::Code(None)|Factor::Code(Some(""))){Ok(())}else{invalid()}}
        match factor{
            Factor::Code(Some(code))=>{
                let code=code.trim();
                if let Some(secret)=&self.totp{if let Ok(step)=totp_step(secret,code,now,self.last_step){self.last_step=step;return Ok(())}}
                if code.len()==32&&code.bytes().all(|b|b.is_ascii_hexdigit()){
                    let hash=digest(&code.to_ascii_lowercase());
                    if let Some(i)=self.recovery.iter().position(|v|bool::from(v.as_bytes().ct_eq(hash.as_bytes()))){self.recovery.remove(i);return Ok(())}
                }invalid()
            }
            Factor::Assertion{challenge,origin,rp,assertion}=>{
                let k=self.keys.iter_mut().find(|k|k.id==assertion.id&&k.rp_id==rp).ok_or(AuthError::Invalid)?;
                k.counter=verify_assertion(k,challenge,origin,rp,assertion)?;Ok(())
            }
            Factor::Code(None)=>invalid(),
        }
    }
    pub fn change(&mut self,change:Change)->Result<Vec<String>,AuthError>{
        let was=self.enabled();let mut codes=Vec::new();
        match change{
            Change::Totp{secret,code}=>{
                if self.totp.is_some(){return invalid()}
                self.last_step=totp_step(&secret,&code,crate::now(),-1)?;self.totp=Some(secret);
            }
            Change::AddKey(key)=>{
                if self.keys.len()>=10||self.keys.iter().any(|k|k.id==key.id){return invalid()}
                self.keys.push(key);
            }
            Change::RemoveKey(id)=>{let n=self.keys.len();self.keys.retain(|k|k.id!=id);if self.keys.len()==n{return invalid()}}
            Change::RemoveTotp=>{if self.totp.take().is_none(){return invalid()}self.last_step=0;}
            Change::Recovery=>{if !was{return invalid()}codes=self.codes()}
        }
        if !was&&self.enabled(){codes=self.codes()}
        if !self.enabled(){self.recovery.clear()}
        Ok(codes)
    }
}
pub enum Factor<'a>{Code(Option<&'a str>),Assertion{challenge:&'a str,origin:&'a str,rp:&'a str,assertion:&'a Assertion}}
pub enum Change{Totp{secret:String,code:String},AddKey(Key),RemoveKey(String),RemoveTotp,Recovery}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assertion{pub id:String,pub client_data:String,pub authenticator_data:String,pub signature:String}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registration{pub id:String,pub client_data:String,pub authenticator_data:String,pub public_key:String}
#[derive(Deserialize)]
#[serde(rename_all="camelCase")]
struct ClientData{#[serde(rename="type")]kind:String,challenge:String,origin:String,#[serde(default)]cross_origin:bool,top_origin:Option<String>}
fn client_data(encoded:&str,kind:&str,challenge:&str,origin:&str)->Result<Vec<u8>,AuthError>{
    let bytes=decode(encoded,4096)?;
    let c:ClientData=serde_json::from_slice(&bytes).map_err(|_|AuthError::Invalid)?;
    if c.kind!=kind||c.challenge!=challenge||c.origin!=origin||c.cross_origin||c.top_origin.is_some(){return invalid()}
    Ok(bytes)
}
fn auth_data(encoded:&str,rp:&str,registration:bool)->Result<Vec<u8>,AuthError>{
    let b=decode(encoded,8192)?;
    if b.len()<37||!bool::from(b[..32].ct_eq(&Sha256::digest(rp.as_bytes()))){return invalid()}
    let flags=b[32];
    // Require presence and verification. BS requires BE. AT is only a creation flag.
    if flags&5!=5||(flags&16!=0&&flags&8==0)||(flags&64!=0)!=registration{return invalid()}
    if !registration&&flags&128==0&&b.len()!=37{return invalid()}
    Ok(b)
}
pub fn verify_assertion(k:&Key,challenge:&str,origin:&str,rp:&str,a:&Assertion)->Result<u32,AuthError>{
    if a.id!=k.id||k.rp_id!=rp{return invalid()}
    let client=client_data(&a.client_data,"webauthn.get",challenge,origin)?;
    let mut signed=auth_data(&a.authenticator_data,rp,false)?;
    let counter=u32::from_be_bytes(signed[33..37].try_into().unwrap());
    // A synchronized passkey may consistently report zero; nonzero counters must advance.
    if (counter!=0||k.counter!=0)&&counter<=k.counter{return invalid()}
    signed.extend_from_slice(&Sha256::digest(client));
    let point=decode(&k.point,65)?;if point.len()!=65||point[0]!=4{return invalid()}
    let sig=decode(&a.signature,256)?;
    signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1,point).verify(&signed,&sig).map_err(|_|AuthError::Invalid)?;
    Ok(counter)
}
// ES256 credentialPublicKey is a COSE EC2 key (kty 2, alg -7, curve 1).
// Accept only the five mandatory fields, in any map order; no duplicate keys,
// indefinite encodings, or ambiguous types. Browser SPKI must match that key.
fn cose_point(data:&[u8])->Result<(Vec<u8>,usize),AuthError>{
    if data.first()!=Some(&0xa5){return invalid()}
    let mut at=1;let mut seen=0u8;let mut x=None;let mut y=None;
    for _ in 0..5{
        let k=*data.get(at).ok_or(AuthError::Invalid)?;at+=1;
        let (bit,scalar)=match k{1=>(1,Some(2)),3=>(2,Some(0x26)),0x20=>(4,Some(1)),0x21=>(8,None),0x22=>(16,None),_=>return invalid()};
        if seen&bit!=0{return invalid()}seen|=bit;
        if let Some(v)=scalar{if data.get(at)!=Some(&v){return invalid()}at+=1;}
        else{if data.get(at..at+2)!=Some(&[0x58,0x20]){return invalid()}at+=2;let b=data.get(at..at+32).ok_or(AuthError::Invalid)?;at+=32;if k==0x21{x=Some(b)}else{y=Some(b)}}
    }
    let mut point=vec![4];point.extend_from_slice(x.ok_or(AuthError::Invalid)?);point.extend_from_slice(y.ok_or(AuthError::Invalid)?);Ok((point,at))
}
pub fn register(r:&Registration,a:&Assertion,creation:&str,proof:&str,origin:&str,rp:&str,label:String)->Result<Key,AuthError>{
    if label.is_empty()||label.chars().count()>64||label.chars().any(char::is_control){return invalid()}
    client_data(&r.client_data,"webauthn.create",creation,origin)?;
    let data=auth_data(&r.authenticator_data,rp,true)?;
    let id=decode(&r.id,1024)?;
    if data.len()<55||id.is_empty(){return invalid()}
    let n=u16::from_be_bytes(data[53..55].try_into().unwrap())as usize;
    if n!=id.len()||data.get(55..55+n)!=Some(id.as_slice())||data.len()<=55+n{return invalid()}
    // RFC 5480 SPKI DER prefix for id-ecPublicKey / prime256v1, uncompressed point.
    let spki=decode(&r.public_key,91)?;
    let prefix=hex::decode("3059301306072a8648ce3d020106082a8648ce3d030107034200").unwrap();
    if spki.len()!=91||!spki.starts_with(&prefix)||spki[prefix.len()]!=4{return invalid()}
    let (point,used)=cose_point(&data[55+n..])?;
    if point.as_slice()!=&spki[prefix.len()..]||(data[32]&128==0&&55+n+used!=data.len()){return invalid()}
    let mut k=Key{id:r.id.clone(),point:B64.encode(point),label,rp_id:rp.into(),counter:0};
    // Neither browser-supplied SPKI nor client data alone establishes possession.
    k.counter=verify_assertion(&k,proof,origin,rp,a)?;Ok(k)
}
pub fn creation_options(user:&str,id:&str,rp:&str,c:&str,keys:&[Key])->Value{
    json!({"challenge":c,"rp":{"id":rp,"name":"Connect Hub RE"},"user":{"id":B64.encode(id.as_bytes()),"name":user,"displayName":user},
    "pubKeyCredParams":[{"type":"public-key","alg":-7}],"timeout":120000,"attestation":"none",
    "authenticatorSelection":{"residentKey":"preferred","userVerification":"required"},
    "excludeCredentials":keys.iter().filter(|k|k.rp_id==rp).map(|k|json!({"type":"public-key","id":k.id})).collect::<Vec<_>>()})
}
pub fn request_options(c:&str,rp:&str,ids:Vec<String>)->Value{
    json!({"challenge":c,"rpId":rp,"userVerification":"required","timeout":120000,"allowCredentials":ids.into_iter().map(|id|json!({"type":"public-key","id":id})).collect::<Vec<_>>()})
}
pub enum Purpose{Totp{secret:String},Register{creation:String,proof:String,label:String},Login{challenge:String}}
pub struct Pending{pub verified:crate::auth::Verified,pub session:Option<String>,pub purpose:Purpose,expires:Instant}
#[derive(Default)]
pub struct Challenges(BTreeMap<String,Pending>);
impl Challenges{
    pub fn issue(&mut self,verified:crate::auth::Verified,session:Option<String>,purpose:Purpose)->Result<String,AuthError>{
        self.0.retain(|_,p|p.expires>Instant::now());
        if self.0.len()>=128{return invalid()}
        let id=challenge();self.0.insert(id.clone(),Pending{verified,session,purpose,expires:Instant::now()+Duration::from_secs(300)});Ok(id)
    }
    pub fn take(&mut self,id:&str,session:Option<&str>)->Result<Pending,AuthError>{
        let p=self.0.remove(id).ok_or(AuthError::Invalid)?;
        if p.expires<=Instant::now()||p.session.as_deref()!=session{return invalid()}Ok(p)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn rfc_totp_and_one_time_recovery(){
        let s=hex::encode(b"12345678901234567890");
        assert_eq!(otp(b"12345678901234567890",1),"287082");
        assert_eq!(totp_step(&s,"287082",59,-1).unwrap(),1);
        assert!(totp_step(&s,"287082",59,1).is_err());
        assert_eq!(base32(b"foo"),"MZXW6");
        let mut f=Factors{totp:Some(s),..Default::default()};let c=f.codes();
        assert_ne!(f.recovery[0],c[0]);f.verify(Factor::Code(Some(&c[0])),59).unwrap();
        assert!(f.verify(Factor::Code(Some(&c[0])),59).is_err());
    }
    #[tokio::test]
    async fn database_factor_lifecycle(){
        use crate::auth;
        let dir=tempfile::tempdir().unwrap();let db=crate::data::open(&dir.path().join("mfa.sqlite")).await.unwrap();
        let password="fixture-only-password";let dummy=auth::hash("fixture-dummy-password".into()).await.unwrap();
        auth::create_admin(&db,"admin",password.into()).await.unwrap();
        let prior=auth::authenticate(&db,"admin",password.into(),&dummy).await.unwrap();
        let current=auth::authenticate(&db,"admin",password.into(),&dummy).await.unwrap();
        let verified=auth::verify_credentials(&db,"admin",password.into(),&dummy).await.unwrap();
        let secret=b"12345678901234567890";let step=(crate::now()/30)as u64;
        let (f,codes)=auth::change_factors(&db,&verified,&current,Change::Totp{secret:hex::encode(secret),code:otp(secret,step)}).await.unwrap();
        assert!(f.enabled()&&codes.len()==10);assert!(auth::identity(&db,&prior).await.is_err());
        assert!(auth::authenticate(&db,"admin",password.into(),&dummy).await.is_err());
        let code=otp(secret,step+1);
        let (a,b)=tokio::join!(auth::authenticate_factor(&db,"admin",password.into(),&dummy,Some(&code)),auth::authenticate_factor(&db,"admin",password.into(),&dummy,Some(&code)));
        assert_ne!(a.is_ok(),b.is_ok());
        let (a,b)=tokio::join!(auth::authenticate_factor(&db,"admin",password.into(),&dummy,Some(&codes[0])),auth::authenticate_factor(&db,"admin",password.into(),&dummy,Some(&codes[0])));
        assert_ne!(a.is_ok(),b.is_ok());
        auth::change_factors(&db,&verified,&current,Change::RemoveTotp).await.unwrap();
        assert!(auth::authenticate(&db,"admin",password.into(),&dummy).await.is_ok());
        assert!(auth::identity(&db,&a.or(b).unwrap()).await.is_err());
    }
    #[test]fn signature_origin_flags_challenge_counter(){
        use ring::{rand::SystemRandom,signature::{EcdsaKeyPair,KeyPair,ECDSA_P256_SHA256_ASN1_SIGNING}};
        let rng=SystemRandom::new();let pk=EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING,&rng).unwrap();
        let kp=EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING,pk.as_ref(),&rng).unwrap();
        let rp="panel.example";let origin="https://panel.example";let c=challenge();
        let client=serde_json::to_vec(&json!({"type":"webauthn.get","challenge":c,"origin":origin})).unwrap();
        let mut ad=Sha256::digest(rp).to_vec();ad.push(5);ad.extend(1u32.to_be_bytes());let mut msg=ad.clone();msg.extend(Sha256::digest(&client));
        let a=Assertion{id:"YQ".into(),client_data:B64.encode(&client),authenticator_data:B64.encode(&ad),signature:B64.encode(kp.sign(&rng,&msg).unwrap().as_ref())};
        let mut k=Key{id:"YQ".into(),point:B64.encode(kp.public_key().as_ref()),label:"fixture".into(),rp_id:rp.into(),counter:0};
        assert_eq!(verify_assertion(&k,&c,origin,rp,&a).unwrap(),1);
        assert!(verify_assertion(&k,"other",origin,rp,&a).is_err());
        assert!(verify_assertion(&k,&c,"https://other.example",rp,&a).is_err());
        assert!(verify_assertion(&k,&c,origin,"other.example",&a).is_err());
        k.counter=1;assert!(verify_assertion(&k,&c,origin,rp,&a).is_err());
    }
}
