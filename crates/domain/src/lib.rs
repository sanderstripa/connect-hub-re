//! Independent, transport-neutral Connect Hub configuration and API types.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Wireguard,
    Socks,
    Http,
    DokodemoDoor,
    Sudoku,
    Mtproto,
    Tuic,
    Hysteria2,
    Amneziawg,
}

impl Protocol {
    pub const ALL: [Self; 13] = [
        Self::Vless,
        Self::Vmess,
        Self::Trojan,
        Self::Shadowsocks,
        Self::Wireguard,
        Self::Socks,
        Self::Http,
        Self::DokodemoDoor,
        Self::Sudoku,
        Self::Mtproto,
        Self::Tuic,
        Self::Hysteria2,
        Self::Amneziawg,
    ];
    pub const fn name(self) -> &'static str {
        match self {
            Self::Vless => "vless",
            Self::Vmess => "vmess",
            Self::Trojan => "trojan",
            Self::Shadowsocks => "shadowsocks",
            Self::Wireguard => "wireguard",
            Self::Socks => "socks",
            Self::Http => "http",
            Self::DokodemoDoor => "dokodemo-door",
            Self::Sudoku => "sudoku",
            Self::Mtproto => "mtproto",
            Self::Tuic => "tuic",
            Self::Hysteria2 => "hysteria2",
            Self::Amneziawg => "amneziawg",
        }
    }
}
impl std::str::FromStr for Protocol {
    type Err = ValidationError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|p| p.name() == s)
            .ok_or(ValidationError::Protocol)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectionDraft {
    pub name: String,
    pub protocol: Protocol,
    pub listen: IpAddr,
    pub port: u16,
    /// Desired state only; an active engine is a separately observed runtime state.
    pub enabled: bool,
    #[serde(default = "empty_object")]
    pub settings: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Connection {
    pub id: String,
    #[serde(flatten)]
    pub config: ConnectionDraft,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClientDraft {
    pub name: String,
    pub enabled: bool,
    #[serde(default)]
    pub quota_bytes: Option<i64>,
    #[serde(default)]
    pub expires_at: Option<i64>,
    #[serde(default = "empty_object")]
    pub credentials: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Client {
    pub id: String,
    pub connection_id: String,
    #[serde(flatten)]
    pub config: ClientDraft,
    pub created_at: i64,
    pub updated_at: i64,
}

fn empty_object() -> Value {
    serde_json::json!({})
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ValidationError {
    #[error("name must contain 1–100 characters without control characters")]
    Name,
    #[error("port must be between 1 and 65535")]
    Port,
    #[error("node name must contain 1–80 characters without control characters")]
    NodeName,
    #[error("node host must be a DNS name or IP address without a port, path or credentials")]
    NodeHost,
    #[error("unsupported protocol identifier")]
    Protocol,
    #[error("configuration must be a JSON object no larger than 65536 bytes")]
    Configuration,
    #[error("quota must be non-negative")]
    Quota,
    #[error("expiry must be a non-negative Unix timestamp")]
    Expiry,
}
fn validate_name(s: &str) -> Result<(), ValidationError> {
    let n = s.trim().chars().count();
    if n == 0 || n > 100 || s.chars().any(char::is_control) {
        Err(ValidationError::Name)
    } else {
        Ok(())
    }
}
fn validate_object(v: &Value) -> Result<(), ValidationError> {
    if !v.is_object() || v.to_string().len() > 65_536 {
        Err(ValidationError::Configuration)
    } else {
        Ok(())
    }
}
impl ConnectionDraft {
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_name(&self.name)?;
        if self.port == 0 {
            return Err(ValidationError::Port);
        }
        validate_object(&self.settings)
    }
}
impl ClientDraft {
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_name(&self.name)?;
        if self.quota_bytes.is_some_and(|n| n < 0) {
            return Err(ValidationError::Quota);
        }
        if self.expires_at.is_some_and(|n| n < 0) {
            return Err(ValidationError::Expiry);
        }
        validate_object(&self.credentials)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordRotationRequest {
    pub current_password: String,
    pub new_password: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Identity {
    pub username: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Health {
    pub product: String,
    pub version: String,
    pub storage: String,
    pub runtime: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Dashboard {
    pub connections: i64,
    pub clients: i64,
    pub enabled_connections: i64,
    pub runtime: String,
    pub version: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorBody {
    pub error: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn protocol_identifiers_round_trip() {
        for p in Protocol::ALL {
            assert_eq!(p.name().parse::<Protocol>().unwrap(), p);
            assert_eq!(serde_json::to_value(p).unwrap(), p.name());
        }
    }
    #[test]
    fn rejects_invalid_input() {
        let mut d = ConnectionDraft {
            name: "test".into(),
            protocol: Protocol::Vless,
            listen: "127.0.0.1".parse().unwrap(),
            port: 0,
            enabled: false,
            settings: empty_object(),
        };
        assert_eq!(d.validate(), Err(ValidationError::Port));
        d.port = 443;
        d.settings = serde_json::json!([]);
        assert_eq!(d.validate(), Err(ValidationError::Configuration));
        d.settings = empty_object();
        d.name = "\n".into();
        assert_eq!(d.validate(), Err(ValidationError::Name));
    }
    #[test]
    fn client_quota_is_validated() {
        let c = ClientDraft {
            name: "device".into(),
            enabled: true,
            quota_bytes: Some(-1),
            expires_at: None,
            credentials: empty_object(),
        };
        assert_eq!(c.validate(), Err(ValidationError::Quota));
    }
}

/// Process state is an observation, not a claim of end-to-end connectivity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimePhase { NotConfigured, Stopped, Running, Failed }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeStatus {
    pub phase: RuntimePhase,
    pub active_connections: usize,
    pub started_at: Option<i64>,
    pub message: Option<String>,
}
#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeAction { Validate, Start, Stop, Restart }

/// Explicit same-protocol listener replacement; ordinary CRUD remains guarded.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionApplyResult {
    pub connection_id: String,
    pub restart_needed: bool,
    pub runtime: Option<RuntimeStatus>,
}

/// Explicit candidate application; ordinary CRUD retains the stopped-scope guard.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientApplyRequest {
    pub client_id: Option<String>,
    pub draft: ClientDraft,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientApplyResult {
    pub client_id: String,
    pub saved_enabled: bool,
    pub rolled_back: bool,
    pub restart_needed: bool,
    pub runtime: Option<RuntimeStatus>,
}

/// A committed key revocation never rolls back the disabled credential.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientRevocation {
    pub client_id: String,
    pub restarted: bool,
    pub runtime: Option<RuntimeStatus>,
    pub restart_needed: bool,
}

/// Current generation only. Absent counters have not been observed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct XrayClientUsage {
    pub connection_id: String,
    pub client_id: String,
    pub connection_name: String,
    pub client_name: String,
    pub uplink_bytes: Option<u64>,
    pub downlink_bytes: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct XrayUsage {
    pub generation: String,
    pub started_at: i64,
    pub sampled_at: i64,
    pub clients: Vec<XrayClientUsage>,
}

/// Live system counters from the actual configured Xray process. No client addresses.
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct DashboardXrayMetrics {
    pub sampled_at:i64,pub alloc:u64,pub sys:u64,pub live_objects:u64,pub num_gc:u64,pub pause_total_ns:u64,pub goroutines:u64,pub uptime:u64,
}

/// Persisted observed lower bound; unobserved traffic may be missing.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ObservedXrayUsage {
    pub connection_id: String,
    pub client_id: String,
    pub connection_name: String,
    pub client_name: String,
    pub uplink_observed: Option<u64>,
    pub downlink_observed: Option<u64>,
    pub sampled_at: i64,
}

/// Only returned to the authenticated administrator; never logged.
#[derive(Clone, Serialize, Deserialize)]
pub struct SudokuKeys {
    pub master_public_key: String,
    pub master_private_key: String,
    pub client_private_key: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SudokuProfileRequest {
    pub server_address: String,
    pub local_port: u16,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct SudokuProfile {
    pub config: Value,
    pub link: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SudokuStats {
    pub count: u64,
    pub active: u64,
    pub up: u64,
    pub down: u64,
    pub users: Vec<SudokuUserStats>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SudokuUserStats {
    /// Stable Connect Hub client ID, not a private key.
    pub name: String,
    #[serde(default)]
    pub display_name: Option<String>,
    pub blocked: bool,
    pub exceeded: bool,
    pub conns: u64,
    pub up: u64,
    pub down: u64,
    #[serde(rename="upTotal")]
    pub up_total: u64,
    #[serde(rename="downTotal")]
    pub down_total: u64,
    pub used: u64,
    pub limit: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SudokuDeviceKeyRequest {
    pub master_private_key: String,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct SudokuDeviceKey {
    pub client_private_key: String,
}

/// MTProto secret is a random 128-bit value, without the FakeTLS prefix/domain.
#[derive(Clone, Serialize, Deserialize)]
pub struct MtprotoSecret { pub secret: String }
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MtprotoProfileRequest { pub server_host: String }
#[derive(Clone, Serialize, Deserialize)]
pub struct MtprotoProfile { pub link: String }
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MtprotoUserStats {
    pub client_id: String,
    pub display_name: Option<String>,
    pub current_connections: u64,
    pub active_unique_ips: u64,
    pub total_octets: u64,
}

/// TUIC v5 uses an independent UUID and password for each client.
#[derive(Clone, Serialize, Deserialize)]
pub struct TuicCredentials {
    pub uuid: String,
    pub password: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TuicProfileRequest {
    pub server_host: String,
    pub local_port: u16,
    #[serde(default)]
    pub udp_relay_mode: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct TuicProfile {
    pub link: String,
    pub config: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TuicUserStats {
    pub client_id: String,
    pub display_name: String,
    pub active_connections: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AwgCredentials {
    pub private_key: String,
    pub public_key: String,
    pub preshared_key: String,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct AwgProfileRequest {
    pub server_host: String,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct AwgProfile {
    pub config: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AwgPeerStats {
    pub client_id: String,
    pub display_name: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

/// Hysteria2 proof-of-possession token. Generated values use 256 bits of OS randomness.
#[derive(Clone, Serialize, Deserialize)]
pub struct Hy2Credentials { pub auth: String }
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hy2ProfileRequest { pub server_host: String, pub local_port: u16 }
#[derive(Clone, Serialize, Deserialize)]
pub struct Hy2Profile { pub link: String, pub config: Value }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hy2UserStats {
    pub connection_id: String,
    pub client_id: String,
    pub display_name: String,
    pub active_flows: usize,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

/// Process-scoped counters for a fixed-destination forwarder (not per-user).
#[derive(Debug,Clone,Serialize,Deserialize)]
pub struct ForwardStats{
    pub connection_id:String,
    pub display_name:String,
    pub active_tcp:usize,
    pub active_udp:usize,
    pub upload_bytes:u64,
    pub download_bytes:u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkEngine {
    Xray,
    Sudoku,
    Mtproto,
    Tuic,
    AmneziaWg,
    Hysteria2,
    WireGuard,
    Forward,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkEngineState {
    pub engine: NetworkEngine,
    pub phase: RuntimePhase,
    pub active_connections: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkRoute {
    pub interface: String,
    pub gateway: Option<IpAddr>,
    pub metric: u32,
}

/// A locally approved, fixed mTLS service tunnel; no remote destination selection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateTunnelStatus {
    pub name: Option<String>,
    pub role: Option<String>,
    pub listen: Option<std::net::SocketAddr>,
    pub fixed_endpoint: Option<std::net::SocketAddr>,
    pub phase: RuntimePhase,
    pub started_at: Option<i64>,
    pub active_sessions: usize,
    pub accepted_sessions: u64,
    pub denied_sessions: u64,
    pub sent_bytes: u64,
    pub received_bytes: u64,
}

/// Ordered Xray destination rules, not system-wide firewall rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XrayRouteAction {
    Direct,
    Reject,
    Peer,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XrayRouteKind {
    Domain,
    Cidr,
    GeoIp,
    GeoSite,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoDataAsset {
    pub name: String,
    pub size_bytes: Option<u64>,
    pub sha256: Option<String>,
    pub verified: bool,
    pub tags: Vec<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XrayRouteRule {
    pub action: XrayRouteAction,
    pub kind: XrayRouteKind,
    pub value: String,
}
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XrayNetworkPolicy {
    pub rules: Vec<XrayRouteRule>,
    /// Explicit DNS-over-TCP resolvers; empty retains the default system resolver.
    pub resolvers: Vec<std::net::SocketAddr>,
}

/// Read-only state of the panel's own host, not of remote nodes or clients.
/// None means unavailable; an empty list means no records were observed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalNetworkSnapshot {
    pub captured_at: i64,
    pub ipv4_defaults: Option<Vec<NetworkRoute>>,
    pub ipv6_defaults: Option<Vec<NetworkRoute>>,
    pub configured_resolvers: Option<Vec<String>>,
    pub engines: Vec<NetworkEngineState>,
}

/// Transport of a local socket, not of its encapsulated traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PortTransport { Tcp, Udp }

/// Account attribution only, not a PID, executable or proof of service identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortOwnerHint { SharedPanelAccount, XrayAccount, SudokuAccount, MtprotoAccount, Hy2Account, TuicAccount }

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LocalPort {
    pub transport: PortTransport,
    pub address: IpAddr,
    pub port: u16,
    /// Kernel-reported socket owner UID; absent for configured-only or unknown sockets.
    #[serde(default)]
    pub owner_uid: Option<u32>,
    /// A unique non-root local account match, if available.
    #[serde(default)]
    pub owner_hint: Option<PortOwnerHint>,
}

/// A declared listener; this is not proof of effective upstream bind behavior.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfiguredPort {
    pub connection_id: String,
    pub connection_name: String,
    pub protocol: Protocol,
    pub socket: LocalPort,
    /// False for ambiguous or unsupported transport settings.
    pub transport_known: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortConflict {
    pub first_connection: String,
    pub second_connection: String,
    pub transport: PortTransport,
    pub port: u16,
}

/// Bounded account-scoped observations made by an authenticated controller
/// inside its own namespace. A missing table/worker is not an empty table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerPortObservation {
    pub owner: PortOwnerHint,
    pub available: bool,
    pub same_namespace_as_panel: Option<bool>,
    pub captured_at: Option<i64>,
    pub tcp4: Option<Vec<LocalPort>>,
    pub tcp6: Option<Vec<LocalPort>>,
    pub udp4: Option<Vec<LocalPort>>,
    pub udp6: Option<Vec<LocalPort>>,
    pub truncated: bool,
}

/// Main tables observe the panel's Linux network namespace. Dedicated worker
/// observations are separately scoped. An unavailable socket table is None,
/// not an empty list. No process ownership is inferred.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortDiagnostics {
    pub captured_at: i64,
    pub tcp4: Option<Vec<LocalPort>>,
    pub tcp6: Option<Vec<LocalPort>>,
    pub udp4: Option<Vec<LocalPort>>,
    pub udp6: Option<Vec<LocalPort>>,
    pub configured: Vec<ConfiguredPort>,
    pub potential_conflicts: Vec<PortConflict>,
    /// A bounded report can omit additional configured conflicts.
    pub conflicts_truncated: bool,
    #[serde(default)]
    pub dedicated_workers: Vec<WorkerPortObservation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeDraft {
    pub name: String,
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkNode {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
}

/// A paired node reports only its own host metrics, not credentials or traffic destinations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeHeartbeat {
    pub version: String,
    pub cpu_busy_percent: Option<u8>,
    pub memory: Option<MemoryUsage>,
    pub uptime_seconds: Option<u64>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeHealth {
    pub node_id: String,
    pub state: String,
    pub received_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub sample: Option<NodeHeartbeat>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeOverview {
    pub node: NetworkNode,
    pub health: NodeHealth,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodePairRequest {
    pub lifetime_seconds: i64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodePairGrant {
    pub endpoint: String,
    pub token: String,
    pub expires_at: i64,
}

/// Delegated node control is separate from the health-report capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all="kebab-case")]
pub enum NodeControlEngine { Xray, PrivateTunnel, Sudoku, Mtproto }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all="kebab-case")]
pub enum NodeControlAction { Status, Start, Stop, Restart }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all="kebab-case")]
pub enum NodeControlOutcome { Ok, Denied, Failed }
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeControlResult {
    pub outcome: NodeControlOutcome,
    pub phase: Option<RuntimePhase>,
    pub active: Option<usize>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeControlJob {
    pub id: String,
    pub engine: NodeControlEngine,
    pub action: NodeControlAction,
    pub expires_at: i64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeControlRequest {
    pub engine: NodeControlEngine,
    pub allow_changes: bool,
    #[serde(default)]
    pub allow_inventory: bool,
    pub lifetime_seconds: i64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeControlGrant {
    pub endpoint: String,
    pub token: String,
    pub engine: NodeControlEngine,
    pub allow_changes: bool,
    pub allow_inventory: bool,
    pub expires_at: i64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeControlAck {
    pub id: String,
    pub result: NodeControlResult,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeControlPoll {
    pub ack: Option<NodeControlAck>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub inventory: Option<NodeInventoryReport>,
}
/// Only public-to-the-local-administrator connection metadata; no settings,
/// client identities or credentials are read or transferred.
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeInventoryEntry {
    pub id: String,
    pub name: String,
    pub protocol: Protocol,
    pub listen: IpAddr,
    pub port: u16,
    pub enabled: bool,
    pub clients: u32,
}
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="kebab-case")]
pub enum NodeInventoryKind { All,Selected }
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeInventoryReport {
    pub kind: NodeInventoryKind,
    pub entries: Vec<NodeInventoryEntry>,
    pub missing_selected: usize,
    pub truncated: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeControlState {
    pub node_id: String,
    pub engine: Option<NodeControlEngine>,
    pub allow_changes: bool,
    pub allow_inventory: bool,
    pub inventory_received_at: Option<i64>,
    pub inventory: Option<NodeInventoryReport>,
    pub expires_at: Option<i64>,
    pub last_poll: Option<i64>,
    pub job: Option<NodeControlJob>,
    pub job_state: Option<String>,
    pub result: Option<NodeControlResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishedVlessEntry {
    pub connection_id: String,
    pub client_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishedVlessState {
    pub available: bool,
    pub phase: RuntimePhase,
    pub entry: Option<PublishedVlessEntry>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PublishedVlessProfile {
    pub uri: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedSelection {
    pub connection_id: String,
    pub client_id: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedSubscriptionDraft {
    pub name: String,
    pub entries: Vec<PublishedSelection>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedSubscription {
    pub id: String,
    pub name: String,
    pub entries: Vec<PublishedSelection>,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct SubscriptionAccessState {
    pub available: bool,
    #[serde(default)]
    pub url_import_available: bool,
    pub expires_at: Option<i64>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubscriptionAccessRequest {
    pub lifetime_seconds: i64,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct SubscriptionAccessGrant {
    pub endpoint: String,
    #[serde(default)]
    pub import_url: Option<String>,
    pub token: String,
    pub expires_at: i64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishedExportChoice {
    pub selection: PublishedSelection,
    pub protocol: Protocol,
    pub connection_name: String,
    pub client_name: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishedExportState {
    pub available: bool,
    pub clients: Vec<PublishedExportChoice>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PublishedExportFormat { Links, Base64, Qr }
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedExportRequest {
    pub format: PublishedExportFormat,
    pub entries: Vec<PublishedSelection>,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct PublishedExport {
    pub format: PublishedExportFormat,
    pub data: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryUsage {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootFilesystemUsage {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostMetrics {
    pub sampled_at: i64,
    /// CPU utilization over the sample interval, in whole percent.
    pub cpu_busy_percent: Option<u8>,
    #[serde(default)]
    pub cpu_busy_tenths: Option<u16>,
    pub memory: Option<MemoryUsage>,
    #[serde(default)]
    pub swap: Option<MemoryUsage>,
    /// Linux load averages in hundredths, rather than fabricated percentages.
    #[serde(default)]
    pub load_average: Option<[u32; 3]>,
    #[serde(default)]
    pub logical_cpus: Option<u32>,
    #[serde(default)]
    pub physical_cores: Option<u32>,
    #[serde(default)]
    pub cpu_mhz: Option<u32>,
    #[serde(default)]
    pub network_rx_bytes: Option<u64>,
    #[serde(default)]
    pub network_tx_bytes: Option<u64>,
    #[serde(default)]
    pub network_rx_packets: Option<u64>,
    #[serde(default)]
    pub network_tx_packets: Option<u64>,
    #[serde(default)]
    pub tcp_connections: Option<u64>,
    #[serde(default)]
    pub udp_connections: Option<u64>,
    #[serde(default)]
    pub disk_read_bytes: Option<u64>,
    #[serde(default)]
    pub disk_write_bytes: Option<u64>,
    #[serde(default)]
    pub online_keys: Option<u64>,
    #[serde(default)]
    pub host_ipv4: Option<String>,
    #[serde(default)]
    pub host_ipv6: Option<String>,
    pub root_filesystem: Option<RootFilesystemUsage>,
    #[serde(default)]
    pub root_filesystem_used_bytes:Option<u64>,
    pub uptime_seconds: Option<u64>,
    #[serde(default)]
    pub panel_rss_bytes: Option<u64>,
    #[serde(default)]
    pub panel_threads: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentVersion {
    pub id: String,
    pub group: String,
    pub label: String,
    pub installed: Option<String>,
    pub candidate: Option<String>,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentInventory {
    pub checked_at: i64,
    pub panel_version: String,
    pub items: Vec<ComponentVersion>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AptUpgrade {
    pub package: String,
    pub architecture: String,
    pub installed: String,
    pub candidate: String,
    /// Identified by the local APT security pattern, not a vulnerability scan.
    pub security: bool,
    /// "direct", "expanded" (with new packages) or "held".
    pub plan: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AptNewDependency {
    pub package: String,
    pub architecture: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AptUpgradePlan {
    pub checked_at: i64,
    /// "local_cache" is a simulation, never a fresh Internet check.
    pub state: String,
    pub upgrades: Vec<AptUpgrade>,
    pub new_dependencies: Vec<AptNewDependency>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpsLeafCertificate {
    pub subject: String,
    pub issuer: String,
    pub sha256_fingerprint: String,
    pub not_before: String,
    pub not_after: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpsCertificateStatus {
    pub checked_at: i64,
    pub host: Option<String>,
    pub port: Option<u16>,
    /// Local TLS observation only: not_configured, unknown, trusted, untrusted.
    pub state: String,
    pub verify_code: Option<u32>,
    pub certificate: Option<HttpsLeafCertificate>,
}

/// Bounded, read-only log entries from the panel's own service journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DashboardLogLine {pub at:i64,pub priority:u8,pub message:String,#[serde(default)] pub source:String}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardLogs {pub checked_at:i64,pub lines:Vec<DashboardLogLine>}

/// Measured SSH authentication failures in the local journal (not a network scan).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SshFailureWindow {
    pub failures: u64,
    pub unique_addresses: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshFailureSource {
    pub address: String,
    pub failures: u64,
    pub last_seen: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshJournalSummary {
    /// Real observed one-hour buckets over the last 24 hours, oldest first.
    #[serde(default)]
    pub day_chart: Vec<u64>,
    #[serde(default)]
    pub previous_day_failures: Option<u64>,
    #[serde(default)]
    pub last_failure: Option<i64>,
    #[serde(default)]
    pub banned_day: Option<usize>,
    pub day: SshFailureWindow,
    pub week: SshFailureWindow,
    pub month: SshFailureWindow,
    pub sources: Vec<SshFailureSource>,
    /// True if the bounded journal query hit its maximum record count.
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshGuardStatus {
    /// active, inactive, jail_inactive, not_installed, unknown
    pub state: String,
    pub currently_failed: Option<u64>,
    pub total_failed: Option<u64>,
    pub currently_banned: Option<u64>,
    pub total_banned: Option<u64>,
    pub banned_addresses: Vec<String>,
    pub max_retry: Option<u64>,
    pub find_time: Option<u64>,
    pub ban_time: Option<i64>,
    pub incremental: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerSecurityStatus {
    /// measured, unavailable, stale
    pub state: String,
    pub checked_at: Option<i64>,
    pub ssh: Option<SshJournalSummary>,
    pub guard: Option<SshGuardStatus>,
    #[serde(default)]
    pub guard_control_available: bool,
}

/// An explicit, bounded action on the local Connect Hub-managed SSH jail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag="action",rename_all="snake_case",deny_unknown_fields)]
pub enum SshGuardChange {
    Ban { address: std::net::IpAddr },
    Unban { address: std::net::IpAddr },
    Configure { max_retry:u32, find_time:u32, ban_time:u32, incremental:bool },
    Enable,
    Disable,
}

/// Live panel configuration exposed only to the authenticated administrator.
/// No database path, credentials or runtime policy secrets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PanelSettingsStatus {
    pub product: String,
    pub version: String,
    pub origin: String,
    pub storage_backend: String,
    pub secure_session: bool,
    pub subscription_urls: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedBackupEntry {
    pub filename: String,
    pub created_at: i64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedBackupStatus {
    /// available, unavailable, unsupported_backend
    pub state: String,
    pub entries: Vec<ManagedBackupEntry>,
    pub can_create: bool,
    pub capacity: usize,
}

/// Only fixed, operator-visible actions are accepted by the update service.
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(tag="action",rename_all="snake_case",deny_unknown_fields)]
pub enum UpdateRequest {
    Check {},
    Panel { generation:String },
    Core { generation:String, core:UpdateCore, channel:UpdateChannel },
    Security { generation:String },
    All { generation:String },
    GeoIp { generation:String },
    GeoSite { generation:String },
    GeoAll { generation:String },
    Reboot { generation:String },
}
#[derive(Debug,Clone,Copy,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum UpdateCore { Xray, Sudoku, Mtproto }
#[derive(Debug,Clone,Copy,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum UpdateChannel { Stable, Preview }
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
pub struct CoreReleaseStatus {
    pub core:UpdateCore,
    pub channel:UpdateChannel,
    pub installed:Option<String>,
    pub available:Option<String>,
    pub sha256:Option<String>,
    pub state:String,
}
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
pub struct PanelReleaseStatus {
    pub installed: Option<String>,
    pub available: Option<String>,
    /// not_checked, current, installed_newer, available, unknown
    pub state:String,
    pub sha256:Option<String>,
}
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
pub struct UpdateOperation {
    pub action:String,
    /// running, succeeded, partial, failed, requested
    pub state:String,
    pub started_at:i64,
    pub finished_at:Option<i64>,
    pub message:String,
}
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
pub struct GeoFileUpdateStatus {
    pub name:String,
    pub installed_sha256:Option<String>,
    pub supported_sha256:String,
    pub supported_release:String,
    /// verified, missing, unknown, unavailable
    pub state:String,
}
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
pub struct UpdateCenterState {
    pub control_available:bool,
    pub checked_at:Option<i64>,
    pub generation:Option<String>,
    pub release:PanelReleaseStatus,
    pub apt:Option<AptUpgradePlan>,
    pub apt_refreshed:bool,
    #[serde(default)]
    pub geo_files:Vec<GeoFileUpdateStatus>,
    #[serde(default)]
    pub cores:Vec<CoreReleaseStatus>,
    pub os:Option<String>,
    pub kernel:Option<String>,
    pub architecture:Option<String>,
    pub reboot_required:bool,
    pub operation:Option<UpdateOperation>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IntegrationToken { pub id:String, pub name:String, pub enabled:bool }
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntegrationTokenDraft { pub name:String, pub enabled:bool }
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IntegrationTokenGrant { pub record:IntegrationToken, pub token:String }
