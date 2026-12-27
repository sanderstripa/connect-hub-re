use clap::{Parser, Subcommand};
use connect_hub_server::{auth, data, http, inspect, snapshot, xray};
use std::{net::SocketAddr, path::PathBuf};

#[derive(Parser)]
#[command(name = "connect-hub", version, about = "Connect Hub Rust Edition")]
struct Cli {
    #[arg(
        long,
        global = true,
        env = "CONNECT_HUB_DATABASE",
        conflicts_with_all = ["postgres_socket","postgres_host"]
    )]
    database: Option<PathBuf>,
    /// Local PostgreSQL Unix socket directory; defaults to SQLite if omitted.
    #[arg(long,global=true,env="CONNECT_HUB_POSTGRES_SOCKET",requires_all=["postgres_database","postgres_user"],conflicts_with="postgres_host")]
    postgres_socket:Option<PathBuf>,
    /// Remote PostgreSQL DNS name or IP; requires verified TLS.
    #[arg(long,global=true,env="CONNECT_HUB_POSTGRES_HOST",requires_all=["postgres_database","postgres_user","postgres_ca"])]
    postgres_host:Option<String>,
    #[arg(long,global=true,env="CONNECT_HUB_POSTGRES_CA",requires="postgres_host")]
    postgres_ca:Option<PathBuf>,
    #[arg(long,global=true,env="CONNECT_HUB_POSTGRES_DATABASE")]
    postgres_database:Option<String>,
    #[arg(long,global=true,env="CONNECT_HUB_POSTGRES_USER")]
    postgres_user:Option<String>,
    #[arg(long,global=true,env="CONNECT_HUB_POSTGRES_PORT")]
    postgres_port:Option<u16>,
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Initialize private storage and create an administrator interactively.
    CreateAdmin {
        #[arg(long)]
        username: String,
        /// Read one generated password from standard input, not process arguments.
        #[arg(long)]
        password_stdin: bool,
    },
    /// Locally recover an existing SQLite administrator; revokes that account's sessions.
    RecoverAdmin {
        #[arg(long)]
        username: String,
        /// Explicitly clear lost second factors and recovery codes.
        #[arg(long)]
        reset_mfa: bool,
    },
    /// Locally authorize a fixed Debian 13 APT maintenance operation as root.
    #[cfg(target_os = "linux")]
    OsMaintenance {
        #[arg(value_enum)]
        action: connect_hub_server::MaintenanceAction,
    },
    /// Collect a bounded security snapshot into the fixed root-owned runtime directory.
    #[cfg(target_os="linux")]
    SecurityCollect,
    /// Root-opted-in fixed Unix socket for the managed SSH jail only.
    #[cfg(target_os="linux")]
    ServeSshGuard,
    /// Installed, fixed-source, typed local update coordinator.
    #[cfg(target_os="linux")]
    ServeUpdateCenter,
    /// Root-only local managed Xray control, never exposed by the HTTP API.
    #[cfg(target_os="linux")]
    PublishedCoreControl {
        #[arg(value_enum)]
        action:connect_hub_server::published_update::ControlAction,
        #[arg(long)]
        candidate:Option<PathBuf>,
    },
    /// Manage only the local SSH jail from an explicitly confirmed root terminal.
    #[cfg(target_os="linux")]
    SshGuard { #[command(subcommand)] action: connect_hub_server::security::GuardAction },
    /// Read-only managed Hysteria2 deployment preflight (run as the service account).
    #[cfg(target_os = "linux")]
    CheckHy2Deployment,
    /// Read-only managed TUIC deployment preflight (run as the service account).
    #[cfg(target_os = "linux")]
    CheckTuicDeployment,
    /// Dedicated unprivileged Hysteria2 worker, fixed private Unix socket only.
    #[cfg(target_os = "linux")]
    ServeHy2Worker,
    /// Dedicated unprivileged TUIC worker, fixed private Unix socket only.
    #[cfg(target_os="linux")]
    ServeTuicWorker,
    /// Dedicated Sudoku or Telemt worker; binary path comes from root-managed service configuration.
    #[cfg(target_os="linux")]
    ServePrimaryWorker {
        #[arg(value_enum)]
        kind:connect_hub_server::primary_worker::Kind,
        #[arg(long)]
        binary:PathBuf,
        #[arg(long)]
        allow_sudoku_wildcard:bool,
        #[arg(long)]
        origin:Option<String>,
        #[arg(long,requires="origin")]
        trojan:bool,
        #[arg(long,requires="origin")]
        vmess:bool,
        #[arg(long,requires="origin")]
        grpc:bool,
    },
    /// Verify the root-configured primary worker is authenticated and idle (panel account only).
    #[cfg(target_os="linux")]
    CheckPrimaryWorker {
        #[arg(value_enum)]
        kind:connect_hub_server::primary_worker::Kind,
        #[arg(long)]
        binary:PathBuf,
        #[arg(long)]
        allow_sudoku_wildcard:bool,
        #[arg(long)]
        origin:Option<String>,
        #[arg(long,requires="origin")]
        trojan:bool,
        #[arg(long,requires="origin")]
        vmess:bool,
        #[arg(long,requires="origin")]
        grpc:bool,
        #[arg(long)]
        status_json:bool,
        #[arg(long,conflicts_with="status_json")]
        candidate:Option<PathBuf>,
    },
    /// Report this host's health to an explicitly paired HTTPS receiver.
    NodeHeartbeat {
        #[arg(long)]
        endpoint: String,
        /// Read the pairing token from standard input, not arguments.
        #[arg(long, required_unless_present="token_file", conflicts_with="token_file")]
        token_stdin: bool,
        /// Read the token from a locally provisioned systemd credential file.
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// Send every 30 seconds, retry temporary failures, stop on rejection.
        #[arg(long)]
        repeat: bool,
    },
    /// Render deterministic systemd drop-in for staged root-approved private networking.
    #[cfg(target_os="linux")]
    CheckPrivateNetworkDeployment,
    /// Run one locally approved, fixed-service mutual-TLS tunnel until interrupted.
    PrivateTunnel {
        #[arg(long)]
        policy: PathBuf,
    },
    /// Run the local development/control-plane server.
    Serve {
        #[arg(long, env = "CONNECT_HUB_BIND", default_value = "127.0.0.1:8080")]
        bind: SocketAddr,
        #[arg(
            long,
            env = "CONNECT_HUB_ORIGIN",
            default_value = "http://127.0.0.1:8080"
        )]
        origin: String,
        #[arg(long, env = "CONNECT_HUB_UI_DIR", default_value = "crates/web/dist")]
        ui_dir: PathBuf,
        #[arg(long)]
        api_only: bool,
        /// Trusted local Xray executable; omit to disable process control.
        #[arg(long, env = "CONNECT_HUB_XRAY_BINARY")]
        xray_binary: Option<PathBuf>,
        #[arg(long,env="CONNECT_HUB_XRAY_WORKER",requires="xray_binary")]
        xray_worker:bool,
        /// VLESS/WS behind an operator-managed trusted HTTPS edge.
        #[arg(long, env = "CONNECT_HUB_XRAY_PUBLISHED_WS", requires = "xray_binary")]
        xray_published_ws: bool,
        /// Allow the guarded Trojan/WS path in an edge already routing it on loopback.
        #[arg(long, env = "CONNECT_HUB_XRAY_PUBLISHED_TROJAN", requires = "xray_published_ws")]
        xray_published_trojan: bool,
        /// Allow the guarded VMess/WS path in an edge already routing it on loopback.
        #[arg(long, env = "CONNECT_HUB_XRAY_PUBLISHED_VMESS", requires = "xray_published_ws")]
        xray_published_vmess: bool,
        /// Allow the fixed VLESS/gRPC method in a verified trusted HTTPS edge.
        #[arg(long, env="CONNECT_HUB_XRAY_PUBLISHED_GRPC", requires="xray_published_ws")]
        xray_published_grpc: bool,
        /// Allow subscription URL import only behind an audited HTTPS edge with request-log privacy.
        #[arg(long, env="CONNECT_HUB_SUBSCRIPTION_URLS", requires="xray_published_ws")]
        subscription_urls: bool,
        /// Trusted Sudoku core path; no data listener starts automatically.
        #[arg(long, env="CONNECT_HUB_SUDOKU_BINARY")]
        sudoku_binary: Option<PathBuf>,
        /// Acknowledge the upstream wildcard listener; use an isolated network.
        #[arg(long, env="CONNECT_HUB_ALLOW_SUDOKU_WILDCARD", requires="sudoku_binary")]
        allow_sudoku_wildcard: bool,
        /// Trusted local Rust Telemt executable; omitted disables process control.
        #[arg(long,env="CONNECT_HUB_TELEMT_BINARY")]
        telemt_binary: Option<PathBuf>,
        #[arg(long,env="CONNECT_HUB_SUDOKU_WORKER",requires="sudoku_binary")]
        sudoku_worker:bool,
        #[arg(long,env="CONNECT_HUB_MTPROTO_WORKER",requires="telemt_binary")]
        mtproto_worker:bool,
        /// Trusted Rust TUIC server, with operator-supplied certificate and key.
        #[arg(long,env="CONNECT_HUB_TUIC_BINARY",requires_all=["tuic_cert","tuic_key"])]
        tuic_binary: Option<PathBuf>,
        #[arg(long,requires="tuic_binary")]
        tuic_cert: Option<PathBuf>,
        #[arg(long,requires="tuic_binary")]
        tuic_key: Option<PathBuf>,
        /// Local test fixtures only; disables the engine's private-destination protections.
        #[arg(long,requires="tuic_binary")]
        allow_tuic_local_destinations: bool,
        /// Root-owned singleton TUIC policy for the local-only packaged service.
        #[arg(long,env="CONNECT_HUB_TUIC_MANAGED",conflicts_with_all=["tuic_binary","tuic_cert","tuic_key","allow_tuic_local_destinations","xray_binary","sudoku_binary","telemt_binary","awg_binary","hy2_binary","hy2_managed","hy2_worker","wg_binary","forward_local_target"])]
        tuic_managed: bool,
        /// Separate dedicated TUIC worker for a local panel or explicit trusted three-engine topology.
        #[arg(long,env="CONNECT_HUB_TUIC_WORKER",conflicts_with_all=["tuic_binary","tuic_cert","tuic_key","allow_tuic_local_destinations","tuic_managed","sudoku_binary","telemt_binary","awg_binary","hy2_binary","hy2_managed","wg_binary","forward_local_target"])]
        tuic_worker: bool,
        /// Trusted Rust awgtun-cli, only for a dedicated isolated Linux network.
        #[arg(long, requires_all=["awg_ip_binary","allow_awg_isolated_network"])]
        awg_binary: Option<PathBuf>,
        /// Trusted iproute2 executable used only to inspect the namespace and configure the new TUN.
        #[arg(long, requires="awg_binary")]
        awg_ip_binary: Option<PathBuf>,
        /// Acknowledge isolated wildcard UDP/TUN operation; no default route or IP forwarding.
        #[arg(long, requires="awg_binary")]
        allow_awg_isolated_network: bool,
        /// Trusted Rust Shoes 0.3.8 executable for the local Hysteria2 adapter.
        #[arg(long, requires_all=["hy2_cert","hy2_key","hy2_local_target"])]
        hy2_binary: Option<PathBuf>,
        #[arg(long, requires="hy2_binary")]
        hy2_cert: Option<PathBuf>,
        #[arg(long, requires="hy2_binary")]
        hy2_key: Option<PathBuf>,
        /// Explicit local test destination(s), not exposed as panel configuration.
        #[arg(long, requires="hy2_binary")]
        hy2_local_target: Vec<SocketAddr>,
        /// Root-owned explicit Hysteria2 endpoint policy and dedicated trusted TLS files.
        #[arg(long,env="CONNECT_HUB_HY2_MANAGED",conflicts_with_all=["hy2_binary","hy2_cert","hy2_key","hy2_local_target"])]
        hy2_managed: bool,
        /// Use the separate dedicated Hysteria2 worker account and Unix socket.
        #[arg(long,env="CONNECT_HUB_HY2_WORKER",conflicts_with_all=["hy2_binary","hy2_cert","hy2_key","hy2_local_target","hy2_managed"])]
        hy2_worker: bool,

        /// Trusted Rust CLI for standard WireGuard, with isolated-network acknowledgement.
        #[arg(long, requires_all=["wg_ip_binary","allow_wg_isolated_network"])]
        wg_binary: Option<PathBuf>,
        #[arg(long, requires="wg_binary")]
        wg_ip_binary: Option<PathBuf>,
        #[arg(long, requires="wg_binary")]
        allow_wg_isolated_network: bool,
        /// Explicit local test destination(s) for native TCP/UDP forwarding.
        #[arg(long)]
        forward_local_target: Vec<SocketAddr>,
        /// Explicit local operator policy for a fixed private mTLS service tunnel.
        #[arg(long,env="CONNECT_HUB_TUNNEL_POLICY")]
        tunnel_policy: Option<PathBuf>,
        /// Explicit local approval for one scoped remote node control agent.
        #[arg(long,env="CONNECT_HUB_NODE_CONTROL_POLICY")]
        node_control_policy: Option<PathBuf>,
        #[arg(long,env="CONNECT_HUB_MANAGED_NETWORK")]
        managed_network: bool,
    },
    /// Validate enabled loopback SOCKS/VLESS records using an explicitly provided Xray core.
    CheckXray {
        #[arg(long)]
        binary: PathBuf,
    },
    /// Run supported local-only network records until interrupted.
    RunXrayLocal {
        #[arg(long)]
        binary: PathBuf,
    },
    /// Copy an offline Rust Edition SQLite backup into an empty PostgreSQL schema.
    CopyToPostgres {
        #[arg(long)]
        source:PathBuf,
    },
    /// Back up SQLite or PostgreSQL to a new private file. No sessions are copied.
    BackupDb {
        #[arg(long)]
        destination: PathBuf,
    },
    /// Create a private scheduled database snapshot in an existing managed directory.
    #[cfg(target_os = "linux")]
    BackupManaged {
        #[arg(long)]
        directory: PathBuf,
    },
    /// Restore into a new SQLite file or an empty PostgreSQL schema, never in place.
    RestoreDb {
        #[arg(long)]
        source: PathBuf,
    },
    /// Inspect a supplied existing SQLite database without modifying it or exporting credentials.
    InspectData {
        #[arg(long)]
        source: PathBuf,
    },
}
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let cli = Cli::parse();
    let explicit_database = cli.database.is_some();
    let port=cli.postgres_port.unwrap_or(5432);
    let storage=match (cli.postgres_socket,cli.postgres_host,cli.postgres_ca,cli.postgres_database,cli.postgres_user){
        (Some(socket),None,None,Some(database),Some(user))=>Storage::Postgres{socket,database,user,port},
        (None,Some(host),Some(ca),Some(database),Some(user))=>Storage::PostgresTls{host,ca,database,user,port},
        (None,None,None,None,None) if cli.postgres_port.is_none()=>Storage::Sqlite(cli.database.unwrap_or_else(||PathBuf::from("data/connect-hub.sqlite"))),
        _=>anyhow::bail!("PostgreSQL requires socket or TLS host, database and user"),
    };
    match cli.command {
        #[cfg(target_os = "linux")]
        Command::OsMaintenance { action } => connect_hub_server::maintain(action).await?,
        #[cfg(target_os="linux")]
        Command::SecurityCollect => connect_hub_server::security::collect().await?,
        #[cfg(target_os="linux")]
        Command::ServeSshGuard => connect_hub_server::security::serve_guard().await?,
        #[cfg(target_os="linux")]
        Command::ServeUpdateCenter => connect_hub_server::update_center::serve().await?,
        #[cfg(target_os="linux")]
        Command::PublishedCoreControl{action,candidate}=>connect_hub_server::published_update::control(action,candidate).await?,
        #[cfg(target_os="linux")]
        Command::SshGuard { action } => connect_hub_server::security::maintain(action).await?,
        #[cfg(target_os = "linux")]
        Command::CheckTuicDeployment => {
            print!("{}",connect_hub_server::tuic::managed::deployment_dropin().await.map_err(anyhow::Error::msg)?);
        }
        #[cfg(target_os = "linux")]
        Command::CheckHy2Deployment => {
            print!("{}",connect_hub_server::hy2::managed::deployment_dropin().await.map_err(anyhow::Error::msg)?);
        }
        #[cfg(target_os = "linux")]
        Command::ServePrimaryWorker{kind,binary,allow_sudoku_wildcard,origin,trojan,vmess,grpc}=>{
            let publication=origin.map(|origin|connect_hub_server::primary_worker::PublicationSpec{origin,trojan,vmess,grpc});
            connect_hub_server::primary_worker::serve(kind,binary,allow_sudoku_wildcard,publication).await.map_err(anyhow::Error::msg)?;
        },
        #[cfg(target_os="linux")]
        Command::CheckPrimaryWorker{kind,binary,allow_sudoku_wildcard,origin,trojan,vmess,grpc,status_json,candidate}=>{
            let publication=origin.map(|origin|connect_hub_server::primary_worker::PublicationSpec{origin,trojan,vmess,grpc});
            if let Some(candidate)=candidate {connect_hub_server::primary_worker::validate_update(kind,candidate,allow_sudoku_wildcard,publication).await.map_err(anyhow::Error::msg)?;} else if status_json { println!("{}",connect_hub_server::primary_worker::check_status(kind,binary,allow_sudoku_wildcard,publication).await.map_err(anyhow::Error::msg)?); } else { connect_hub_server::primary_worker::check_idle(kind,binary,allow_sudoku_wildcard,publication).await.map_err(anyhow::Error::msg)?; println!("Dedicated worker authenticated and idle."); }
        },
        #[cfg(target_os="linux")]
        Command::ServeTuicWorker => connect_hub_server::tuic::worker::serve().await.map_err(anyhow::Error::msg)?,
        #[cfg(target_os = "linux")]
        Command::ServeHy2Worker => connect_hub_server::hy2::worker::serve().await.map_err(anyhow::Error::msg)?,
        Command::NodeHeartbeat { endpoint, token_stdin:_, token_file, repeat } => {
            use std::io::{BufRead, Read};
            let mut secret=zeroize::Zeroizing::new(String::new());
            if let Some(path)=token_file {
                std::io::BufReader::new(std::fs::File::open(path)?.take(66)).read_line(&mut secret)?;
            } else {
                std::io::BufReader::new(std::io::stdin().take(66)).read_line(&mut secret)?;
            }
            anyhow::ensure!(secret.ends_with('\n'),"pairing token must end with newline");
            secret.pop();
            loop {
                use connect_hub_server::node_heartbeat::SendOutcome;
                match connect_hub_server::node_heartbeat::send(&endpoint,&secret).await? {
                    SendOutcome::Accepted=>{println!("Node heartbeat accepted.");if !repeat {break;}},
                    SendOutcome::Retry if repeat=>{},
                    SendOutcome::Retry|SendOutcome::Rejected=>anyhow::bail!("node heartbeat not accepted"),
                }
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            }
        }
        #[cfg(target_os="linux")]
        Command::CheckPrivateNetworkDeployment => {print!("{}",connect_hub_server::managed_network::deployment()?.dropin);}
        Command::PrivateTunnel { policy } => connect_hub_server::private_tunnel::cli(&policy).await?,
        Command::CreateAdmin { username, password_stdin } => {
            let pw = if password_stdin {
                use std::io::{BufRead, Read};
                let mut pw = String::new();
                std::io::BufReader::new(std::io::stdin().take(1026)).read_line(&mut pw)?;
                anyhow::ensure!(pw.ends_with('\n'), "password must be terminated by a newline and at most 1024 bytes");
                pw.pop();
                if pw.ends_with('\r') { pw.pop(); }
                pw
            } else {
                let pw = rpassword::prompt_password("Choose administrator password (at least 12 bytes): ")?;
                let confirmation = rpassword::prompt_password("Confirm password: ")?;
                anyhow::ensure!(pw == confirmation, "passwords do not match");
                pw
            };
            let db = storage.open(false).await?;
            auth::create_admin(&db, &username, pw).await?;
            println!("Administrator created. Start the server with connect-hub serve.");
        }
        Command::RecoverAdmin { username, reset_mfa } => {
            use std::io::IsTerminal;
            let Storage::Sqlite(path) = storage else {
                anyhow::bail!("recover-admin only supports SQLite");
            };
            anyhow::ensure!(
                explicit_database && path.is_absolute(),
                "select the existing SQLite file with an absolute --database path"
            );
            anyhow::ensure!(
                std::io::stdin().is_terminal() && std::io::stderr().is_terminal(),
                "administrator recovery requires an interactive trusted terminal"
            );
            let pw = rpassword::prompt_password("New administrator password (at least 12 bytes): ")?;
            let confirmation = rpassword::prompt_password("Confirm password: ")?;
            anyhow::ensure!(pw == confirmation, "passwords do not match");
            drop(confirmation);
            auth::recover_sqlite_admin_with_mfa(&path, &username, pw, reset_mfa).await?;
            println!("Administrator password recovered. Existing sessions have been revoked.");
        }
        Command::CopyToPostgres{source}=>{
            anyhow::ensure!(matches!(&storage,Storage::Postgres{..}|Storage::PostgresTls{..}),"select a PostgreSQL destination explicitly");
            let db=storage.open(false).await?;
            let report=data::copy_sqlite_to_postgres(&source,&db).await?;
            println!("{}",serde_json::to_string_pretty(&report)?);
        }
        Command::BackupDb { destination } => {
            match storage {
                Storage::Sqlite(source)=>println!("{}",serde_json::to_string_pretty(&snapshot::copy_private(&source,&destination).await?)?),
                other=>{let db=other.open(true).await?; println!("{}",serde_json::to_string_pretty(&connect_hub_server::pg_snapshot::backup(&db,&destination).await?)?);}
            }
        }
        #[cfg(target_os = "linux")]
        Command::BackupManaged { directory } => {
            match storage {
                Storage::Sqlite(source)=>println!("{}",serde_json::to_string_pretty(&snapshot::managed(&source,&directory).await?)?),
                other=>{let db=other.open(true).await?; println!("{}",serde_json::to_string_pretty(&connect_hub_server::pg_snapshot::managed(&db,&directory).await?)?);}
            }
        }
        Command::RestoreDb { source } => {
            match storage {
                Storage::Sqlite(destination)=>println!("{}",serde_json::to_string_pretty(&snapshot::copy_private(&source,&destination).await?)?),
                other=>{let db=other.open(false).await?; println!("{}",serde_json::to_string_pretty(&connect_hub_server::pg_snapshot::restore(&db,&source).await?)?);}
            }
        }
        Command::InspectData { source } => {
            let inv = inspect::inventory(&source).await?;
            println!("{}", serde_json::to_string_pretty(&inv)?);
        }
        Command::CheckXray { binary } => {
            let db = storage.open(true).await?;
            let config =
                xray::render_local(&xray::stored_records(&db).await?, connect_hub_server::now())?;
            xray::verify(&binary, &config).await?;
            println!("Engine accepted the local candidate configuration.");
        }
        Command::RunXrayLocal { binary } => {
            let db = storage.open(true).await?;
            let config =
                xray::render_local(&xray::stored_records(&db).await?, connect_hub_server::now())?;
            let mut process = xray::RunningEngine::start(&binary, &config).await?;
            tracing::info!(
                "Local Xray child process started; protocol traffic is not implied by process liveness"
            );
            let exit = tokio::select! { result=process.wait()=>Some(result?), _=shutdown()=>None };
            if let Some(status) = exit {
                anyhow::bail!("Xray process exited: {status}");
            }
            process.stop().await?;
        }
        Command::Serve {
            bind,
            origin,
            ui_dir,
            api_only,
            xray_binary,xray_worker,
            xray_published_ws,
            xray_published_trojan,
            xray_published_vmess,
            xray_published_grpc,
            subscription_urls,
            sudoku_binary,
            allow_sudoku_wildcard,
            telemt_binary,sudoku_worker,mtproto_worker,
            tuic_binary,tuic_cert,tuic_key,allow_tuic_local_destinations,tuic_managed,tuic_worker,
            awg_binary,awg_ip_binary,allow_awg_isolated_network,
            hy2_binary,hy2_cert,hy2_key,hy2_local_target,hy2_managed,hy2_worker,
            wg_binary,wg_ip_binary,allow_wg_isolated_network,forward_local_target,tunnel_policy,node_control_policy,managed_network,
        } => {
            anyhow::ensure!(
                bind.ip().is_loopback(),
                "the control plane accepts only loopback bind addresses; use an authenticated TLS reverse proxy for remote access"
            );
            anyhow::ensure!(
                api_only || ui_dir.join("index.html").is_file(),
                "UI is not built: run trunk build in crates/web, or use --api-only"
            );
            let db = storage.open(false).await?;
            let admin_count = data::admin_count(&db).await?;
            anyhow::ensure!(
                admin_count > 0,
                "create an administrator before starting: connect-hub create-admin --username admin"
            );
            let tuic=match (tuic_binary,tuic_cert,tuic_key,tuic_managed){
                (Some(binary),Some(certificate),Some(private_key),false)=>Some(connect_hub_server::tuic::TuicOptions{binary,certificate,private_key,allow_local_destinations:allow_tuic_local_destinations,managed:None}),
                (None,None,None,false)=>None,
                (None,None,None,true)=>{
                    anyhow::ensure!(origin==format!("http://{bind}"),"managed TUIC only supports the local-only packaged panel");
                    let o=connect_hub_server::tuic::managed::load().map_err(anyhow::Error::msg)?;
                    connect_hub_server::tuic::managed::validate_deployment(&o).map_err(anyhow::Error::msg)?;
                    Some(o)
                },
                _=>anyhow::bail!("TUIC requires an executable, certificate and private key"),
            };
            let awg=match (awg_binary,awg_ip_binary,allow_awg_isolated_network){
                (Some(binary),Some(ip_binary),true)=>Some(connect_hub_server::awg::AwgOptions{binary,ip_binary}),
                (None,None,false)=>None,
                _=>anyhow::bail!("AWG requires trusted executable paths and explicit isolated-network permission"),
            };
            let hy2=match (hy2_binary,hy2_cert,hy2_key,hy2_managed){
                (Some(binary),Some(certificate),Some(private_key),false) if !hy2_local_target.is_empty()=>Some(connect_hub_server::hy2::Hy2Options{binary,certificate,private_key,local_targets:hy2_local_target,managed:None}),
                (None,None,None,false) if hy2_local_target.is_empty()=>None,
                (None,None,None,true) if hy2_local_target.is_empty()=>Some(connect_hub_server::hy2::managed::load().map_err(anyhow::Error::msg)?),
                _=>anyhow::bail!("Hysteria2 requires a trusted binary, TLS files and explicit local targets"),
            };
            let wg=match (wg_binary,wg_ip_binary,allow_wg_isolated_network){
                (Some(binary),Some(ip_binary),true)=>Some(connect_hub_server::awg::AwgOptions{binary,ip_binary}),
                (None,None,false)=>None,
                _=>anyhow::bail!("WireGuard requires trusted executable paths and explicit isolated-network permission"),
            };
            let forward=(!forward_local_target.is_empty()).then_some(connect_hub_server::forward::ForwardOptions{local_targets:forward_local_target});
            if tuic_worker {
                let local=origin==format!("http://{bind}")&&!hy2_worker&&xray_binary.is_none();
                let combined=origin.starts_with("https://")&&hy2_worker&&xray_published_ws&&xray_published_trojan
                    &&xray_published_vmess&&xray_published_grpc&&subscription_urls&&xray_binary.is_some();
                anyhow::ensure!(local||combined,"TUIC worker requires local-only panel or explicit trusted three-engine topology");
            }
            let mut state = http::AppState::with_networks(db, origin, xray_binary, sudoku_binary, allow_sudoku_wildcard, telemt_binary,tuic,awg,hy2,wg,forward).await?;
            if sudoku_worker||mtproto_worker{
                #[cfg(target_os="linux")]
                state.configure_primary_workers(sudoku_worker,mtproto_worker).await?;
                #[cfg(not(target_os="linux"))]
                anyhow::bail!("primary workers require Linux");
            }
            if managed_network{
                #[cfg(not(target_os="linux"))]
                anyhow::bail!("managed private networking requires Linux");
                #[cfg(target_os="linux")]{
                    let deployment=connect_hub_server::managed_network::deployment()?;
                    let root=std::path::Path::new(connect_hub_server::managed_network::ROOT);
                    anyhow::ensure!(tunnel_policy.as_deref()==deployment.tunnel.then(||root.join("tunnel.json")).as_deref()&&
                        node_control_policy.as_deref()==deployment.agent.then(||root.join("agent.json")).as_deref(),"managed policy path mismatch");
                }
            }
            if let Some(policy)=tunnel_policy{
                state.configure_private_tunnel(&policy).await?;
                #[cfg(target_os="linux")]
                if managed_network{state.enable_managed_tunnel_marker().await;}
            }
            let node_control_agent=node_control_policy.map(|path|connect_hub_server::node_control::Agent::from_policy(&path)).transpose()?;
            if tuic_worker {
                #[cfg(target_os="linux")]
                state.configure_tuic_worker().await?;
                #[cfg(not(target_os="linux"))]
                anyhow::bail!("managed TUIC worker requires Linux");
            }
            if hy2_worker {
                #[cfg(target_os="linux")]
                state.configure_hy2_worker().await?;
                #[cfg(not(target_os="linux"))]
                anyhow::bail!("managed Hysteria2 worker requires Linux");
            }
            #[cfg(target_os="linux")]
            let worker_publication=if xray_published_ws {Some(connect_hub_server::primary_worker::PublicationSpec{
                origin:state.origin_for_worker(),trojan:xray_published_trojan,vmess:xray_published_vmess,grpc:xray_published_grpc
            })}else{None};
            if xray_published_ws {
                state.configure_xray_transports(xray_published_trojan, xray_published_vmess, xray_published_grpc).await?;
            }
            if xray_worker{
                #[cfg(target_os="linux")]
                state.configure_xray_worker(worker_publication).await?;
                #[cfg(not(target_os="linux"))]
                anyhow::bail!("Xray worker requires Linux");
            }
            if subscription_urls { http::AppState::enable_subscription_urls(&mut state).await?; }
            #[cfg(target_os="linux")]
            http::start_primary_reconciliation(&state,xray_worker,sudoku_worker,mtproto_worker);
            if let Some(agent)=node_control_agent{http::start_node_control_agent(&state,agent,managed_network);}
            #[cfg(target_os="linux")]
            http::start_published_update(&state).await?;
            let app = http::router(state, if api_only { None } else { Some(ui_dir) });
            let listener = tokio::net::TcpListener::bind(bind).await?;
            tracing::info!(address=%listener.local_addr()?,"Connect Hub Rust Edition listening");
            connect_hub_server::security::panel_event(6,"Служба Connect Hub RE запущена");
            axum::serve(listener, app)
                .with_graceful_shutdown(shutdown())
                .await?;
        }
    }
    Ok(())
}
enum Storage {Sqlite(PathBuf),Postgres{socket:PathBuf,database:String,user:String,port:u16},PostgresTls{host:String,ca:PathBuf,database:String,user:String,port:u16}}
impl Storage{
    async fn open(&self,existing:bool)->anyhow::Result<data::Store>{
        match self{
            Self::Sqlite(path)=>{if existing{anyhow::ensure!(path.is_file(),"configuration database does not exist");}data::open(path).await}
            Self::Postgres{socket,database,user,port}=>data::open_postgres(socket,*port,database,user).await,
            Self::PostgresTls{host,ca,database,user,port}=>data::open_postgres_tls(host,*port,database,user,ca).await,
        }
    }
}
async fn shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("register SIGTERM handler");
        tokio::select! { _=tokio::signal::ctrl_c()=>{}, _=term.recv()=>{} }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
