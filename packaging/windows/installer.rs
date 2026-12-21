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

fn remote_command(pin: &str) -> Result<String, &'static str> {
    let mut fields = pin.split_whitespace();
    let revision = fields.next().unwrap_or_default();
    let sha256 = fields.next().unwrap_or_default();
    if revision.len() != 40
        || sha256.len() != 64
        || !revision
            .bytes()
            .chain(sha256.bytes())
            .all(|c| c.is_ascii_hexdigit())
        || fields.next().is_some()
    {
        return Err("В этой сборке отсутствует проверенный адрес установщика.");
    }
    Ok(format!(
        concat!(
            "umask 077; ",
            "d=$(mktemp -d) || exit 1; ",
            "trap 'rm -rf -- \"$d\"' EXIT; ",
            "curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 ",
            "--max-time 120 --max-filesize 1048576 ",
            "https://raw.githubusercontent.com/sanderstripa/connect-hub-re/{}/install.sh ",
            "-o \"$d/install.sh\" && ",
            "printf '%s  %s\\n' '{}' \"$d/install.sh\" | sha256sum -c --status || ",
            "{{ printf '%s\\n' 'Cannot retrieve or verify the Connect Hub installer.' >&2; exit 1; }}; ",
            "if [ \"$(id -u)\" -eq 0 ]; then bash -- \"$d/install.sh\"; ",
            "else sudo -- bash -- \"$d/install.sh\"; fi"
        ),
        revision, sha256
    ))
}

fn ssh_command(exe: PathBuf, target: &Server, remote: String) -> Command {
    let mut ssh = Command::new(exe);
    ssh.args([
        "-tt",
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
        "--",
        &target.host,
        &remote,
    ]);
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
    if std::env::args_os().skip(1).eq(["--version"]) {
        println!("Connect Hub RE Installer (development build)");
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
    println!("CONNECT HUB RE · Установка на Debian 13");
    let host = read("IP-адрес или домен сервера: ")?;
    let port = read("Порт SSH [22]: ")?;
    let user = read("Пользователь SSH [root]: ")?;
    let target = server(&host, &port, &user)?;
    println!(
        "Установка на {} (SSH: {}, пользователь: {}).",
        target.host, target.port, target.user
    );
    println!("При первом входе сверь отпечаток ключа с отпечатком сервера у провайдера.");
    println!("Пароль запрашивает OpenSSH, приложение его не сохраняет.");
    if !matches!(read("Начать установку? [д/y/Н]: ")?.trim().to_lowercase().as_str(), "д" | "y") {
        return Ok(());
    }
    #[cfg(windows)]
    let _console_code_pages = ConsoleCodePages::utf8()?;
    let status = ssh_command(ssh, &target, remote_command(BOOTSTRAP)?).status()?;
    if !status.success() {
        return Err(format!("SSH или мастер завершился с ошибкой ({status}).").into());
    }
    Ok(())
}

fn main() -> ExitCode {
    let result = run();
    if let Err(error) = &result {
        eprintln!("Connect Hub RE: {error}");
    }
    if std::env::args_os().len() == 1 && io::stdin().is_terminal() && io::stdout().is_terminal() {
        let _ = read("Нажми Enter, чтобы закрыть окно.");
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
        let launch = ssh_command("ssh.exe".into(), &dst, remote_command(BOOTSTRAP).unwrap());
        let args: Vec<_> = launch.get_args().map(|arg| arg.to_str().unwrap()).collect();
        assert!(args.contains(&"-tt"));
        assert!(args.contains(&"StrictHostKeyChecking=ask"));
        assert!(args.contains(&"ForwardAgent=no"));
        assert_eq!(
            &args[args.len() - 3..args.len() - 1],
            &["--", "example.test"]
        );
        assert!(args.last().unwrap().contains("sha256sum -c --status"));
        assert!(remote_command("main skipped").is_err());
    }
}
