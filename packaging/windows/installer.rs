use std::io::{self, IsTerminal, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::{Command, ExitCode};

const BOOTSTRAP: &str = include_str!("bootstrap.txt");

#[derive(Debug)]
struct Server {
    host: String,
    port: u16,
    user: String,
}

fn server(host: &str, port: &str, user: &str) -> Result<Server, &'static str> {
    let host = host.trim();
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    let valid_dns = !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        });
    if host.parse::<IpAddr>().is_err() && !valid_dns {
        return Err("Введи IP-адрес или имя сервера без протокола и порта.");
    }
    let port = match port.trim() {
        "" => 22,
        port => port
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or("Порт SSH должен быть от 1 до 65535.")?,
    };
    let user = match user.trim() {
        "" => "root",
        user => user,
    };
    if user.len() > 32
        || !user
            .bytes()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == b'_')
        || !user
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
    {
        return Err("Некорректное имя пользователя Debian.");
    }
    Ok(Server {
        host: host.into(),
        port,
        user: user.into(),
    })
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Action { Install, Update, Remove }
#[derive(Clone,Copy)]
enum Lang { Ru, En }
impl Lang {
    fn text(self, ru:&'static str,en:&'static str)->&'static str { match self {Self::Ru=>ru,Self::En=>en} }
    fn code(self)->&'static str { self.text("ru","en") }
}
fn pins(pin:&str)->Result<[&str;5],&'static str>{
    let parts:Vec<_>=pin.split_whitespace().collect();
    let Ok([version,revision,amd,arm,guide])=<[&str;5]>::try_from(parts) else {
        return Err("Invalid embedded release metadata.");
    };
    if version.split('.').count()!=3 || !version.split('.').all(|s|!s.is_empty()&&s.bytes().all(|b|b.is_ascii_digit()))
        || ![revision,amd,arm,guide].iter().zip([40,64,64,64]).all(|(s,len)|s.len()==len&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')))
    { return Err("Invalid embedded release metadata."); }
    Ok([version,revision,amd,arm,guide])
}
fn quote(value:&str)->String{
    format!("'{}'",value.replace('\'',"'\\''"))
}
fn remote_command(pin:&str,action:Action,lang:Lang)->Result<String,&'static str>{
    let [version,revision,amd,arm,guide]=pins(pin)?;
    let template=match action{
        Action::Install=>include_str!("remote-install.sh"),
        Action::Update=>include_str!("remote-update.sh"),
        Action::Remove=>include_str!("remote-remove.sh"),
    };
    let common=include_str!("remote-common.sh")
        .replace("__VERSION__",version).replace("__SOURCE__",revision)
        .replace("__AMD64__",amd).replace("__ARM64__",arm).replace("__GUIDE__",guide)
        .replace("__LANG__",lang.code());
    let script=format!("{common}\n{template}");
    // Git for Windows may check out shell templates with CRLF. Bash requires LF.
    let script=quote(&script.replace("\r\n","\n"));
    Ok(format!("if [ \"$(id -u)\" -eq 0 ]; then bash -c {script}; else sudo -- bash -c {script}; fi"))
}

fn ssh_command(exe: PathBuf, target: &Server, identity:Option<&std::path::Path>, remote: String) -> Command {
    let mut ssh = Command::new(exe);
    ssh.args([
        "-tt",
        "-F",
        "none",
        "-o",
        "StrictHostKeyChecking=ask",
        "-o",
        "UpdateHostKeys=no",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ForwardX11=no",
        "-o",
        "PermitLocalCommand=no",
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPath=none",
        "-o",
        "ProxyCommand=none",
        "-o",
        "ProxyJump=none",
        "-o",
        "ConnectTimeout=15",
        "-l",
        &target.user,
        "-p",
        &target.port.to_string(),

    ]);
    if let Some(path)=identity {ssh.args(["-o","IdentitiesOnly=yes","-i"]).arg(path);}
    ssh.arg("--").arg(&target.host).arg(remote);
    ssh
}

fn read(prompt: &str) -> io::Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut input = String::new();
    if io::stdin().read_line(&mut input)? == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Ввод закрыт."));
    }
    Ok(input)
}

// The inherited native OpenSSH uses the console to display the remote
// UTF-8 session. Restore the user's console settings when the child exits.
#[cfg(windows)]
struct ConsoleCodePages(u32, u32);

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetConsoleCP() -> u32;
    fn GetConsoleOutputCP() -> u32;
    fn SetConsoleCP(code_page: u32) -> i32;
    fn SetConsoleOutputCP(code_page: u32) -> i32;
}

#[cfg(windows)]
impl ConsoleCodePages {
    fn utf8() -> io::Result<Self> {
        // SAFETY: these documented Win32 calls take only scalar code pages
        // and operate on the console attached to this interactive process.
        unsafe {
            let previous = Self(GetConsoleCP(), GetConsoleOutputCP());
            if previous.0 == 0 || previous.1 == 0 {
                return Err(io::Error::last_os_error());
            }
            if SetConsoleCP(65001) == 0 || SetConsoleOutputCP(65001) == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(previous)
        }
    }
}

#[cfg(windows)]
impl Drop for ConsoleCodePages {
    fn drop(&mut self) {
        // SAFETY: both values were returned by the same attached console.
        unsafe {
            SetConsoleCP(self.0);
            SetConsoleOutputCP(self.1);
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let version=pins(BOOTSTRAP)?[0];
    if std::env::args_os().skip(1).eq(["--version"]) {
        println!("Connect Hub RE Installer {version}");
        return Ok(());
    }
    if std::env::args_os().len() != 1 || !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err("Запусти установщик в интерактивном терминале Windows.".into());
    }
    if !cfg!(windows) {
        return Err("Этот установщик предназначен для Windows.".into());
    }
    let root = std::env::var_os("SystemRoot").ok_or("Не найдена папка Windows.")?;
    let root = PathBuf::from(root);
    if !root.is_absolute() {
        return Err("Не найдена папка Windows.".into());
    }
    let ssh = root.join("System32").join("OpenSSH").join("ssh.exe");
    if !ssh.is_file() {
        return Err("В Windows не установлен системный компонент «Клиент OpenSSH».".into());
    }
    #[cfg(windows)]
    let _console_code_pages = ConsoleCodePages::utf8()?;
    let lang=match read("Язык / Language [ru/en, ru]: ")?.trim().to_ascii_lowercase().as_str(){
        ""|"ru"=>Lang::Ru,"en"=>Lang::En,_=>return Err("Use ru or en.".into())
    };
    println!("CONNECT HUB RE {version}");
    println!("{}",lang.text("1. Установить  2. Обновить  3. Удалить (с сохранением данных)","1. Install  2. Update  3. Remove (keep data)"));
    let action=match read(lang.text("Действие [1]: ","Action [1]: "))?.trim(){
        ""|"1"=>Action::Install,"2"=>Action::Update,"3"=>Action::Remove,_=>return Err(lang.text("Неизвестное действие.","Invalid action.").into())
    };
    let host=read(lang.text("IP-адрес или домен сервера: ","Server IP or hostname: "))?;
    let port=read(lang.text("Порт SSH [22]: ","SSH port [22]: "))?;
    let user=read(lang.text("Пользователь SSH [root]: ","SSH user [root]: "))?;
    let target=server(&host,&port,&user).map_err(|e|if matches!(lang,Lang::En){"Invalid SSH destination."}else{e})?;
    let key=read(lang.text("Путь к приватному SSH-ключу [Enter — OpenSSH по умолчанию]: ","Private SSH key path [Enter — OpenSSH default]: "))?;
    let key=key.trim().trim_matches('"');
    let identity=if key.is_empty(){None}else{
        let path=PathBuf::from(key);
        if !path.is_file(){return Err(lang.text("Файл SSH-ключа не найден.","SSH key file not found.").into());}
        Some(path)
    };
    println!("{}: {} (SSH: {}, {}).",lang.text("Сервер","Server"),target.host,target.port,target.user);
    println!("{}",lang.text("Сверь отпечаток ключа сервера у провайдера. Пароль или парольную фразу запрашивает OpenSSH.","Verify the server host key with your provider. OpenSSH prompts for passwords or passphrases."));
    if action==Action::Remove {println!("{}",lang.text("Панель и её службы будут остановлены, пакет удалён. База, конфигурация и резервные копии останутся.","Panel services will stop and the package will be removed. Database, configuration and backups are kept."));}
    let prompt=match action{
        Action::Install=>lang.text("Начать установку? [д/y/Н]: ","Start installation? [y/N]: "),
        Action::Update=>lang.text("Начать обновление? [д/y/Н]: ","Start update? [y/N]: "),
        Action::Remove=>lang.text("Удалить пакет RE? [д/y/Н]: ","Remove RE package? [y/N]: ")
    };
    if !matches!(read(prompt)?.trim().to_lowercase().as_str(),"д"|"y"){return Ok(());}
    let status=ssh_command(ssh,&target,identity.as_deref(),remote_command(BOOTSTRAP,action,lang)?).status()?;
    if !status.success(){return Err(format!("{} ({status}).",lang.text("SSH или мастер завершился с ошибкой","SSH or setup failed")).into());}
    println!("{}",lang.text("Операция завершена.","Operation completed."));
    Ok(())
}

fn main() -> ExitCode {
    let result = run();
    if let Err(error) = &result {
        eprintln!("Connect Hub RE: {error}");
    }
    if std::env::args_os().len() == 1 && io::stdin().is_terminal() && io::stdout().is_terminal() {
        let _ = read("Нажми Enter, чтобы закрыть окно. / Press Enter to close.");
    }
    if result.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interprets_only_an_ssh_destination() {
        let default = server(" ssh.example.test ", "", "").unwrap();
        assert_eq!(
            (default.host.as_str(), default.port, default.user.as_str()),
            ("ssh.example.test", 22, "root")
        );
        assert_eq!(
            server("[2001:db8::1]", "2200", "ops_admin").unwrap().host,
            "2001:db8::1"
        );
        for host in [
            "",
            "-oProxyCommand=bad",
            "someone@other",
            "x;whoami",
            "https://example.test",
            "x x",
            "x..y",
        ] {
            assert!(server(host, "", "").is_err(), "{host}");
        }
        assert!(server("localhost", "0", "root").is_err());
        assert!(server("localhost", "65536", "root").is_err());
        assert!(server("localhost", "22", "-root").is_err());
        assert!(server("localhost", "22", "root;exit").is_err());
    }

    #[test]
    fn ssh_arguments_remain_separate_and_require_host_verification() {
        let dst = server("example.test", "2200", "ops").unwrap();
        let launch = ssh_command("ssh.exe".into(), &dst, None, remote_command(BOOTSTRAP,Action::Install,Lang::Ru).unwrap());
        let args: Vec<_> = launch.get_args().map(|arg| arg.to_str().unwrap()).collect();
        assert!(args.contains(&"-tt"));
        assert!(args.contains(&"StrictHostKeyChecking=ask"));
        assert!(args.contains(&"ForwardAgent=no"));
        let explicit=ssh_command("ssh.exe".into(),&dst,Some(std::path::Path::new("C:/some key")),remote_command(BOOTSTRAP,Action::Update,Lang::En).unwrap());
        assert!(explicit.get_args().any(|a|a=="C:/some key"));
        assert!(remote_command(BOOTSTRAP,Action::Remove,Lang::Ru).unwrap().contains("dpkg --remove"));
        assert!(remote_command(BOOTSTRAP,Action::Update,Lang::En).unwrap().contains("/usr/lib/connect-hub-re/update.sh"));
        assert_eq!(
            &args[args.len() - 3..args.len() - 1],
            &["--", "example.test"]
        );
        assert!(args.last().unwrap().contains("sha256sum --check --status"));
        for action in [Action::Install,Action::Update,Action::Remove] {
            assert!(!remote_command(BOOTSTRAP,action,Lang::En).unwrap().contains('\r'));
        }
        assert!(remote_command("main skipped",Action::Install,Lang::En).is_err());
    }
}
