//! Pure semantic domain types (`Envelope`, `Usage`, `ClientManifest`,
//! routing strategies, protocols, validation helpers, and portal view models).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize, Serializer};

/// Match a host literal, not an authority, DNS suffix, or normalized user input.
pub fn is_loopback_host(host: &str) -> bool {
    if let Some(ip) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return ip
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|ip| ip.is_loopback());
    }
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Wire protocol version for `Envelope` and `Usage`.
pub const ENVELOPE_VERSION: u32 = 1;
pub const DEFAULT_MINIMUM_SBC_VERSION: &str = "0.7.0";

/// Signed client download manifest schema version.
pub const MANIFEST_VERSION: u32 = 2;

/// Maximum local Hysteria2 Brutal bandwidth override (Mbps).
pub const MAX_BRUTAL_MBPS: u32 = 10_000;

/// Expected ASCII length of a base64url-encoded 16-byte HMAC subscription token.
pub const SUBSCRIPTION_TOKEN_LEN: usize = 22;

/// Canonical proxy protocol ordering used across server configs and client selectors.
pub const SUPPORTED_PROTOCOLS: [Protocol; 4] = [
    Protocol::Trojan,
    Protocol::Hysteria2,
    Protocol::Naive,
    Protocol::Snell,
];

/// Canonical routing strategy ordering.
pub const ROUTE_STRATEGIES: [RouteStrategy; 5] = [
    RouteStrategy::Direct,
    RouteStrategy::AiOnly,
    RouteStrategy::GfwProxy,
    RouteStrategy::ChinaDirect,
    RouteStrategy::Global,
];

/// Wrapper for sensitive credentials that redacts in `Debug`, `Display`, and default `Serialize`.
///
/// Protocol boundaries must explicitly call [`Secret::expose_secret`] or opt into
/// [`serialize_wire_secret`] to transmit the underlying value.
#[derive(Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct Secret<T>(T);

impl<T> Secret<T> {
    /// Wrap a sensitive value.
    pub fn new(value: T) -> Self {
        Self(value)
    }

    /// Explicitly access the underlying secret at a protocol boundary.
    pub fn expose_secret(&self) -> &T {
        &self.0
    }
}

impl From<String> for Secret<String> {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for Secret<String> {
    fn from(value: &str) -> Self {
        Self::new(value.to_string())
    }
}

impl<T> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<T> fmt::Display for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<T> Serialize for Secret<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str("[REDACTED]")
    }
}

/// Explicit wire-protocol serializer for credential fields in authenticated protocol payloads.
pub fn serialize_wire_secret<S: Serializer>(
    secret: &Secret<String>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(secret.expose_secret())
}

/// Supported outbound/inbound proxy protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Trojan,
    Hysteria2,
    Naive,
    Snell,
}

impl Protocol {
    /// Canonical wire/config tag name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trojan => "trojan",
            Self::Hysteria2 => "hysteria2",
            Self::Naive => "naive",
            Self::Snell => "snell",
        }
    }

    /// Human-readable display label.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Trojan => "Trojan",
            Self::Hysteria2 => "Hysteria2",
            Self::Naive => "Naive",
            Self::Snell => "Snell v6",
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Protocol {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "trojan" => Ok(Self::Trojan),
            "hysteria2" => Ok(Self::Hysteria2),
            "naive" => Ok(Self::Naive),
            "snell" => Ok(Self::Snell),
            other => Err(format!("unsupported protocol: {other}")),
        }
    }
}

/// Client routing strategy corresponding to a `sing-box` Clash mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RouteStrategy {
    #[serde(rename = "direct")]
    Direct,
    #[serde(rename = "ai-only")]
    AiOnly,
    #[serde(rename = "gfw-proxy")]
    GfwProxy,
    #[serde(rename = "china-direct")]
    ChinaDirect,
    #[serde(rename = "global")]
    Global,
}

impl RouteStrategy {
    /// Default routing strategy for newly provisioned accounts.
    pub const DEFAULT: Self = Self::ChinaDirect;

    /// Canonical Clash mode name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::AiOnly => "ai-only",
            Self::GfwProxy => "gfw-proxy",
            Self::ChinaDirect => "china-direct",
            Self::Global => "global",
        }
    }

    /// Short CLI/Clash alias for this routing strategy, if any.
    pub const fn alias(self) -> Option<&'static str> {
        match self {
            Self::AiOnly => Some("ai"),
            Self::GfwProxy => Some("gfw"),
            Self::ChinaDirect => Some("china"),
            Self::Direct | Self::Global => None,
        }
    }

    /// Concise English summary for CLI/TUI displays.
    pub const fn summary_en(self) -> &'static str {
        match self {
            Self::Direct => "All allowed traffic direct, including AI services",
            Self::AiOnly => "AI services proxied; everything else direct",
            Self::GfwProxy => "GFW-blocked and AI sites proxied; others direct",
            Self::ChinaDirect => "China sites direct; overseas, GFW, and AI proxied",
            Self::Global => "All non-LAN, non-exception traffic proxied",
        }
    }

    /// Parse canonical name or short alias (`ai`, `gfw`, `china`).
    pub fn parse_with_alias(input: &str) -> Result<Self, String> {
        match input.trim().to_ascii_lowercase().as_str() {
            "direct" => Ok(Self::Direct),
            "ai-only" | "ai" => Ok(Self::AiOnly),
            "gfw-proxy" | "gfw" => Ok(Self::GfwProxy),
            "china-direct" | "china" => Ok(Self::ChinaDirect),
            "global" => Ok(Self::Global),
            other => Err(format!("unsupported route strategy: {other}")),
        }
    }
}

impl fmt::Display for RouteStrategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RouteStrategy {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_with_alias(s)
    }
}

/// Desktop client operating system target for `sing-box` config synthesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientOs {
    Linux,
    Darwin,
    Windows,
}

impl ClientOs {
    pub fn from_platform_tag(platform: &str) -> Option<Self> {
        match platform.split_once('-')?.0 {
            "linux" => Some(Self::Linux),
            "darwin" => Some(Self::Darwin),
            "windows" => Some(Self::Windows),
            _ => None,
        }
    }
    pub const fn host_archive_ext(self) -> &'static str {
        match self {
            Self::Windows => ".zip",
            _ => ".tar.gz",
        }
    }
    pub fn host_archive_portal_path(self, platform: &str) -> String {
        format!("sbc/{platform}/sbc{}", self.host_archive_ext())
    }
    /// Promotion order: service entry first, CLI last (the same file on Unix).
    pub const fn host_members(self) -> &'static [&'static str] {
        match self {
            Self::Windows => &["sbc-host.exe", "sbc.exe"],
            _ => &["sbc"],
        }
    }

    pub const fn host_cli(self) -> &'static str {
        let members = self.host_members();
        members[members.len() - 1]
    }

    pub const fn host_service_entry(self) -> &'static str {
        self.host_members()[0]
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Darwin => "darwin",
            Self::Windows => "windows",
        }
    }
}

// ZipArchive indexes by decoded name and can hide duplicate records. Read
// the physical headers first, without buffering or inflating the payloads.
pub fn check_windows_headers<R: std::io::Read + std::io::Seek>(
    file: &mut R,
) -> std::io::Result<()> {
    use std::io::{ErrorKind::InvalidData, SeekFrom};
    let word = |b: &[u8]| u16::from_le_bytes([b[0], b[1]]) as usize;
    let dword = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64;
    let invalid = || {
        std::io::Error::new(
            InvalidData,
            format!(
                "expected exactly {}",
                ClientOs::Windows.host_members().join(" and ")
            ),
        )
    };
    let read_name = |file: &mut R, lengths: &[u8]| -> std::io::Result<Vec<u8>> {
        let n = word(lengths);
        let mut fields = vec![0; n + word(&lengths[2..])];
        file.read_exact(&mut fields)?;
        let mut extra = &fields[n..];
        while !extra.is_empty() {
            let (header, rest) = extra.split_at_checked(4).ok_or_else(invalid)?;
            if word(header) == 0x0001 {
                return Err(std::io::Error::new(InvalidData, "ZIP64 extra field"));
            }
            if word(header) == 0x7075 {
                return Err(std::io::Error::new(
                    InvalidData,
                    "ZIP Unicode Path override",
                ));
            }
            extra = rest.get(word(&header[2..])..).ok_or_else(invalid)?;
        }
        fields.truncate(n);
        Ok(fields)
    };
    // Our package has a single disk, two entries, and no archive comment.
    let end = file.seek(SeekFrom::End(-22))?;
    let mut eocd = [0; 22];
    file.read_exact(&mut eocd)?;
    let mut pos = dword(&eocd[16..]);
    if &eocd[..12] != b"PK\x05\x06\0\0\0\0\x02\0\x02\0"
        || word(&eocd[20..]) != 0
        || pos == u64::from(u32::MAX)
        || dword(&eocd[12..]) == u64::from(u32::MAX)
        || pos + dword(&eocd[12..]) != end
    {
        return Err(invalid());
    }
    let start = pos;
    let mut ranges = Vec::new();
    let mut names: std::collections::BTreeSet<_> = ClientOs::Windows
        .host_members()
        .iter()
        .map(|s| s.as_bytes())
        .collect();
    for _ in 0..2 {
        file.seek(SeekFrom::Start(pos))?;
        let mut central = [0; 46];
        file.read_exact(&mut central)?;
        // The EOCD fixes both counts to two. Require literal single-disk
        // offsets and sizes too; local headers must match these bytes below.
        if word(&central[34..]) != 0
            || [20, 24, 42]
                .into_iter()
                .any(|i| dword(&central[i..]) == u64::from(u32::MAX))
        {
            return Err(invalid());
        }
        let name = read_name(file, &central[28..])?;
        pos = file.stream_position()? + word(&central[32..]) as u64;
        let mut local = [0; 30];
        file.seek(SeekFrom::Start(dword(&central[42..])))?;
        file.read_exact(&mut local)?;
        if &central[..4] != b"PK\x01\x02" || &local[..4] != b"PK\x03\x04" {
            return Err(invalid());
        }
        let local_name = read_name(file, &local[26..])?;
        let offset = dword(&central[42..]);
        ranges.push((offset, file.stream_position()? + dword(&central[20..])));
        if local[6..10] != central[8..12]
            || local[14..26] != central[16..28]
            || local_name != name
            || !names.remove(name.as_slice())
        {
            return Err(invalid());
        }
    }
    ranges.sort_unstable();
    if ranges[0].0 != 0 || ranges[0].1 != ranges[1].0 || ranges[1].1 != start || pos != end {
        return Err(invalid());
    }
    file.rewind()
}

/// Subscriber portal OS tab selection (detected from HTTP `User-Agent`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PortalOs {
    MacOs,
    Linux,
    Windows,
    Ios,
    Android,
}

impl PortalOs {
    /// Slug used for HTML radio tab IDs and CSS selectors.
    pub const fn id(self) -> &'static str {
        match self {
            Self::MacOs => "macos",
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::Ios => "ios",
            Self::Android => "android",
        }
    }

    /// Detect the most likely OS tab from a browser `User-Agent` header.
    pub fn detect_from_user_agent(user_agent: &str) -> Self {
        let ua = user_agent.to_ascii_lowercase();
        if ua.contains("iphone") || ua.contains("ipad") || ua.contains("ipod") {
            Self::Ios
        } else if ua.contains("android") {
            Self::Android
        } else if ua.contains("windows") {
            Self::Windows
        } else if ua.contains("macintosh") || ua.contains("mac os x") {
            Self::MacOs
        } else if ua.contains("linux") || ua.contains("x11") {
            Self::Linux
        } else {
            Self::MacOs
        }
    }
}

pub use semver::Version;

/// Accept a Git tag or a plain semantic version, retaining prerelease and build.
pub fn parse_version(text: &str) -> Option<Version> {
    let tag = text.trim();
    Version::parse(tag.strip_prefix('v').unwrap_or(tag)).ok()
}

/// Compute minimum compatible `sing-box` version (`major.minor.0`) matching Python `subscription.py`.
pub fn minimum_sing_box_version(pinned: &str) -> Result<String, String> {
    let parsed =
        parse_version(pinned).ok_or_else(|| format!("unsupported sing-box version: {pinned}"))?;
    Ok(Version::new(parsed.major, parsed.minor, 0).to_string())
}

/// Validate an account username (`^[a-zA-Z0-9_-]{3,32}$`).
pub fn validate_username(username: &str) -> Result<(), String> {
    let len = username.len();
    if !(3..=32).contains(&len)
        || !username
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("username must match ^[a-zA-Z0-9_-]{3,32}$".to_string());
    }
    Ok(())
}

/// Validate an immutable node identifier (`^[a-z0-9][a-z0-9_-]{0,31}$`, excluding CLI keywords `all`/`none`).
pub fn validate_node_id(node_id: &str) -> Result<(), String> {
    if matches!(node_id, "all" | "none") {
        return Err(format!("node id '{node_id}' is reserved"));
    }
    let bytes = node_id.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 32
        || !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        || !bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err("node id must match ^[a-z0-9][a-z0-9_-]{0,31}$".to_string());
    }
    Ok(())
}

/// Validate a non-empty credential secret with no outer whitespace or control characters.
pub fn validate_secret_value(secret: &str) -> Result<(), String> {
    if secret.is_empty()
        || secret.trim() != secret
        || secret.chars().any(|c| (c as u32) < 32 || (c as u32) == 127)
    {
        return Err(
            "secret must be non-empty without outer whitespace or control characters".to_string(),
        );
    }
    Ok(())
}

/// Check whether `token` matches the 22-character URL-safe subscription token grammar.
pub fn is_valid_subscription_token(token: &str) -> bool {
    token.len() == SUBSCRIPTION_TOKEN_LEN
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Replace `/sub/<token>` path segments with `/sub/[token]` for log/error redaction.
pub fn redact_subscription_tokens(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(idx) = rest.find("/sub/") {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + 5..];
        let token_len = after
            .bytes()
            .take_while(|&b| !matches!(b, b'/' | b'?' | b'"' | b'\'') && !b.is_ascii_whitespace())
            .count();
        if token_len == 0 {
            out.push_str("/sub/");
            rest = after;
        } else {
            out.push_str("/sub/[token]");
            rest = &after[token_len..];
        }
    }
    out.push_str(rest);
    out
}

/// Mask a subscription URL for safe on-screen display (`https://host/sub/abcd••••••••wxyz`).
pub fn mask_subscription_url(url: &str) -> String {
    let Some(idx) = url.find("/sub/") else {
        return "[REDACTED]".to_string();
    };
    let prefix = &url[..idx + 5];
    let after = &url[idx + 5..];
    let token_end = after.find(['/', '?', '#']).unwrap_or(after.len());
    let token = &after[..token_end];
    let suffix = &after[token_end..];
    let chars: Vec<char> = token.chars().collect();
    if chars.len() <= 8 {
        format!("{prefix}••••••••{suffix}")
    } else {
        let head: String = chars[..4].iter().collect();
        let tail: String = chars[chars.len() - 4..].iter().collect();
        format!("{prefix}{head}••••••••{tail}{suffix}")
    }
}

/// Percent-encode a string matching RFC 3986 unreserved characters (Python `urllib.parse.quote(s, safe="")`).
pub fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{byte:02X}");
        }
    }
    out
}

/// Build the official `sing-box` mobile remote-profile URL and deep-link import URI
/// matching `sing_box_manager/control_plane/mobile.py`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileImportLinks {
    pub remote_url: String,
    pub import_uri: String,
}

pub fn build_mobile_import_links(subscription_url: &str, username: &str) -> MobileImportLinks {
    let remote_url = format!("{subscription_url}?format=mobile");
    let display_name = format!("{username} - sing-box");
    let import_uri = format!(
        "sing-box://import-remote-profile?url={}#{}",
        percent_encode_component(&remote_url),
        percent_encode_component(&display_name),
    );
    MobileImportLinks {
        remote_url,
        import_uri,
    }
}

/// Kind of artifact tracked inside [`ClientManifest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ArtifactKind {
    #[serde(rename = "sbc")]
    Sbc,
    #[serde(rename = "sing-box")]
    SingBox,
    #[serde(rename = "rule-set")]
    RuleSet,
}

/// Single downloadable file verified by [`ClientManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestArtifact {
    pub kind: ArtifactKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

/// Offline Ed25519-signed release manifest (`ClientManifest`) — sole digest authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientManifest {
    pub version: u32,
    pub build_id: String,
    pub sbc_version: String,
    pub sing_box_version: String,
    pub minimum_sing_box_version: String,
    pub artifacts: Vec<ManifestArtifact>,
}

impl ClientManifest {
    /// Locate a platform binary artifact (`sbc` or `sing-box`).
    pub fn find_binary(&self, kind: ArtifactKind, platform: &str) -> Option<&ManifestArtifact> {
        self.artifacts
            .iter()
            .find(|art| art.kind == kind && art.platform.as_deref() == Some(platform))
    }

    /// Locate a rule-set artifact by relative path (e.g. `rules/<hash>.srs`).
    pub fn find_rule_set_by_path(&self, path: &str) -> Option<&ManifestArtifact> {
        self.artifacts
            .iter()
            .find(|art| art.kind == ArtifactKind::RuleSet && art.path == path)
    }
}

/// Account identifier inside [`Envelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSummary {
    pub username: String,
}

/// Release pointer metadata inside [`Envelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleasePointer {
    pub build_id: String,
    pub manifest_sha256: String,
    pub sbc_version: String,
    pub minimum_sbc_version: String,
    pub sing_box_version: String,
    pub minimum_sing_box_version: String,
}

/// Direct-bypass matchers (portal host + configured suffixes + optional IP CIDRs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectExceptions {
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub domain_suffixes: Vec<String>,
    #[serde(default)]
    pub ip_cidrs: Vec<String>,
}

/// Remote rule-set reference inside [`Envelope`] (digests verified exclusively via `ClientManifest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSetRef {
    pub tag: String,
    pub url: String,
    pub path: String,
}

/// Client node-selection permission policy assigned per account.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeSelectionMode {
    #[default]
    Manual,
    Auto,
    Pinned,
}

impl NodeSelectionMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Auto => "auto",
            Self::Pinned => "pinned",
        }
    }
}

/// Routing policy inputs inside [`Envelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingSpec {
    pub default_route: RouteStrategy,
    pub default_protocol: Protocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_node: Option<String>,
    #[serde(default)]
    pub node_selection_mode: NodeSelectionMode,
    #[serde(default)]
    pub direct_exceptions: DirectExceptions,
    pub rule_sets: Vec<RuleSetRef>,
}

/// Client-side TLS metadata for a proxy node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeTlsSpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
}

const fn default_true() -> bool {
    true
}

/// Trojan protocol endpoint credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrojanEndpoint {
    pub port: u16,
    #[serde(serialize_with = "serialize_wire_secret")]
    pub password: Secret<String>,
}

/// Hysteria2 protocol endpoint credentials and transport parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hysteria2Endpoint {
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_range: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hop_interval: Option<String>,
    #[serde(serialize_with = "serialize_wire_secret")]
    pub password: Secret<String>,
    pub obfs_type: String,
    #[serde(serialize_with = "serialize_wire_secret")]
    pub obfs_password: Secret<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_mbps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down_mbps: Option<u32>,
}

/// NaiveProxy protocol endpoint credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NaiveEndpoint {
    pub port: u16,
    pub username: String,
    #[serde(serialize_with = "serialize_wire_secret")]
    pub password: Secret<String>,
}

/// Snell v6 protocol endpoint credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnellEndpoint {
    pub port: u16,
    #[serde(serialize_with = "serialize_wire_secret")]
    pub psk: Secret<String>,
    #[serde(serialize_with = "serialize_wire_secret")]
    pub userkey: Secret<String>,
    pub version: u8,
}

/// All enabled protocol endpoints offered to one account on one node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeProtocols {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trojan: Option<TrojanEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hysteria2: Option<Hysteria2Endpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub naive: Option<NaiveEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snell: Option<SnellEndpoint>,
}

impl NodeProtocols {
    /// Enabled protocols in canonical order (`trojan`, `hysteria2`, `naive`, `snell`).
    pub fn enabled_protocols(&self) -> Vec<Protocol> {
        let mut out = Vec::with_capacity(4);
        if self.trojan.is_some() {
            out.push(Protocol::Trojan);
        }
        if self.hysteria2.is_some() {
            out.push(Protocol::Hysteria2);
        }
        if self.naive.is_some() {
            out.push(Protocol::Naive);
        }
        if self.snell.is_some() {
            out.push(Protocol::Snell);
        }
        out
    }
}

const fn default_billing_multiplier() -> f64 {
    1.0
}

pub const MAX_NODE_NOTE_CHARS: usize = 120;
pub const MAX_NODE_NOTE_BYTES: usize = 360;

pub fn validate_node_note(raw: &str) -> Result<Option<String>, String> {
    validate_presentation_text(raw, "node note")
}

pub fn validate_portal_contact(raw: &str) -> Result<Option<String>, String> {
    validate_presentation_text(raw, "portal contact")
}

fn validate_presentation_text(raw: &str, field_label: &str) -> Result<Option<String>, String> {
    // Check before trimming so a trailing newline or tab cannot disappear.
    if raw.chars().any(|c| {
        c.is_control()
            || matches!(
                c as u32,
                0x061C | 0x200E | 0x200F | 0x2028..=0x202E | 0x2066..=0x2069
            )
    }) {
        return Err(format!(
            "{field_label} contains a control, line separator or bidirectional marker"
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_NODE_NOTE_BYTES || trimmed.chars().count() > MAX_NODE_NOTE_CHARS {
        return Err(format!(
            "{field_label} exceeds {MAX_NODE_NOTE_CHARS} characters or {MAX_NODE_NOTE_BYTES} UTF-8 bytes"
        ));
    }
    if trimmed.to_ascii_lowercase().contains("/sub/")
        || redact_subscription_tokens(trimmed) != trimmed
    {
        return Err(format!("{field_label} must not contain subscription links"));
    }
    Ok(Some(trimmed.to_owned()))
}

fn deserialize_node_note<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<String>, D::Error> {
    let raw = Option::<String>::deserialize(d)
        .map_err(|_| serde::de::Error::custom("invalid node note"))?;
    validate_node_note(raw.as_deref().unwrap_or_default()).map_err(serde::de::Error::custom)
}

impl fmt::Debug for NodeSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeSpec")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("note", &self.note.as_ref().map(|_| "[REDACTED]"))
            .field("host", &self.host)
            .field("ip", &self.ip)
            .field("billing_multiplier", &self.billing_multiplier)
            .field("tls", &self.tls)
            .field("protocols", &self.protocols)
            .finish()
    }
}

/// Single proxy server node entry inside [`Envelope`].
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct NodeSpec {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_node_note"
    )]
    pub note: Option<String>,
    #[serde(default)]
    pub id: String,
    pub name: String,
    pub host: String,
    pub ip: String,
    #[serde(default = "default_billing_multiplier")]
    pub billing_multiplier: f64,
    pub tls: NodeTlsSpec,
    pub protocols: NodeProtocols,
}

/// Pure cacheable semantic subscription envelope (`GET /sub/<token>?format=sbc`).
///
/// Volatile traffic counters live in [`Usage`] (`GET /sub/<token>/usage`) so
/// `Envelope` supports true HTTP `ETag` / `304 Not Modified` caching.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    pub version: u32,
    pub account: AccountSummary,
    pub release: ReleasePointer,
    pub routing: RoutingSpec,
    pub nodes: Vec<NodeSpec>,
}

impl Envelope {
    /// Resolve the active primary node: `routing.default_node` if present in `nodes`, else `nodes.first()`.
    pub fn primary_node(&self) -> Option<&NodeSpec> {
        if let Some(ref default_id) = self.routing.default_node
            && let Some(found) = self.nodes.iter().find(|n| n.id == *default_id)
        {
            return Some(found);
        }
        self.nodes.first()
    }
}

/// Per-node billing breakdown inside [`Usage`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NodeUsageSummary {
    pub node_id: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub total_bytes: u64,
    pub billing_multiplier: f64,
    pub billed_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaDecision {
    Allowed,
    Suspended,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaEnforcement {
    Verified,
    Pending,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaObservation {
    Healthy,
    Degraded,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountQuotaUsage {
    pub node_id: String,
    pub limit_bytes: u64,
    pub billed_bytes: u64,
    pub resume_date: String,
}

impl AccountQuotaUsage {
    pub fn quota_percent(&self) -> Option<f64> {
        if self.limit_bytes == 0 {
            None
        } else {
            Some(self.billed_bytes as f64 * 100.0 / self.limit_bytes as f64)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaProtectedNode {
    pub node_id: String,
    pub decision: QuotaDecision,
    pub enforcement: QuotaEnforcement,
    pub observation: QuotaObservation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_at_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub node_protected: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub node_blocked: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub personal_exceeded: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub privileged_exempt: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub recovering: bool,
}

/// Shared node bandwidth allowance visible to an authorized account.
///
/// For non-privileged accounts on nodes with `privileged_reserve`, `limit_bytes`
/// excludes the reserve and `used_bytes` is clamped to `limit_bytes` so 100%
/// matches the protection trigger without disclosing privileged reserve usage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeSharedUsage {
    pub node_id: String,
    pub used_bytes: u64,
    pub limit_bytes: u64,
    /// Calendar reset date (`YYYY-MM-DD`) in the server billing timezone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_date: Option<String>,
    /// Exact UTC reset timestamp when driven by an authoritative provider clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_at_unix: Option<i64>,
    /// True when the active-cycle measurement is older than the freshness budget.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stale: bool,
}

impl NodeSharedUsage {
    /// Percentage of `limit_bytes` consumed, or `None` when `limit_bytes == 0`.
    pub fn used_percent(&self) -> Option<f64> {
        if self.limit_bytes == 0 {
            None
        } else {
            Some((self.used_bytes as f64) * 100.0 / (self.limit_bytes as f64))
        }
    }

    /// Remaining bytes available before hitting `limit_bytes`.
    pub const fn remaining_bytes(&self) -> u64 {
        self.limit_bytes.saturating_sub(self.used_bytes)
    }

    /// Calendar reset date formatted as `YYYY/MM/DD` for subscriber displays.
    pub fn reset_date_slash(&self) -> Option<String> {
        let raw = self.reset_date.as_deref()?.trim();
        (!raw.is_empty()).then(|| raw.replace('-', "/"))
    }
}

/// Multi-node quota protection status (`GET /sub/<token>/quota`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaStatus {
    pub version: u32,
    pub observed_at: String,
    pub timezone: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<QuotaProtectedNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_usage: Vec<NodeSharedUsage>,
}

/// Structured traffic and billing quota payload (`GET /sub/<token>/usage`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Usage {
    pub version: u32,
    pub cycle_start: String,
    pub cycle_end: String,
    pub timezone: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub total_bytes: u64,
    #[serde(default)]
    pub billed_bytes: u64,
    #[serde(default = "default_billing_multiplier")]
    pub relay_multiplier: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<NodeUsageSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_quota: Option<AccountQuotaUsage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quota_protected_nodes: Vec<QuotaProtectedNode>,
    pub updated_at: String,
}

impl Usage {
    /// Server-authoritative effective billed bytes for the billing cycle.
    pub fn billed_bytes(&self) -> u64 {
        self.billed_bytes
    }

    /// Percentage of `plan_total_bytes` consumed (unclamped `0.0..`), if a plan cap is configured.
    pub fn quota_percent(&self) -> Option<f64> {
        let cap = self.plan_total_bytes?;
        if cap == 0 {
            return None;
        }
        Some((self.billed_bytes() as f64) * 100.0 / (cap as f64))
    }
}

/// One day's traffic counters for the subscriber portal 30-day stacked bar chart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DailyTrafficPoint {
    /// ISO local date (`YYYY-MM-DD`).
    pub date: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

impl DailyTrafficPoint {
    pub const fn total_bytes(&self) -> u64 {
        self.upload_bytes.saturating_add(self.download_bytes)
    }
}

/// One top-domain breakdown entry for the subscriber portal (shown only when enabled).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainTrafficRow {
    pub domain: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub connections: u64,
}

impl DomainTrafficRow {
    pub const fn total_bytes(&self) -> u64 {
        self.upload_bytes.saturating_add(self.download_bytes)
    }
}

/// Portal-only notice, independent of subscription and usage wire formats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalQuotaBanner {
    pub node_name: String,
    pub node: QuotaProtectedNode,
    pub subject_to_auto: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub struct PortalNodeSummary {
    pub name: String,
    pub is_default: bool,
    pub note: Option<String>,
    pub shared_usage: Option<NodeSharedUsage>,
}

impl fmt::Debug for PortalNodeSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortalNodeSummary")
            .field("name", &self.name)
            .field("is_default", &self.is_default)
            .field("note", &self.note.as_ref().map(|_| "[REDACTED]"))
            .field("shared_usage", &self.shared_usage)
            .finish()
    }
}

/// Complete domain view model rendered by `crates/sbm-web` for `GET /sub/<token>/`.
#[derive(Debug, Clone, PartialEq)]
pub struct PortalViewModel {
    pub nodes: Vec<PortalNodeSummary>,
    pub contact: Option<Secret<String>>,
    pub quota_banners: Vec<PortalQuotaBanner>,
    pub username: String,
    pub origin: String,
    pub subscription_url: Secret<String>,
    pub detected_os: PortalOs,
    pub default_route: RouteStrategy,
    pub default_protocol: Protocol,
    pub enabled_protocols: Vec<Protocol>,
    pub traffic_enabled: bool,
    pub usage: Option<Usage>,
    pub daily_series: Vec<DailyTrafficPoint>,
    pub show_user_domains: bool,
    pub top_domains: Vec<DomainTrafficRow>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_wire_is_additive() {
        #[derive(Deserialize, Serialize)]
        struct LegacyNode {
            node_id: String,
            decision: QuotaDecision,
            enforcement: QuotaEnforcement,
            observation: QuotaObservation,
        }
        let mut node: QuotaProtectedNode = serde_json::from_value(serde_json::json!({
            "node_id": "edge", "decision": "suspended", "enforcement": "verified", "observation": "healthy"
        })).unwrap();
        assert_eq!(node.reset_at_unix, None);
        node.reset_at_unix = Some(1800000000);
        let legacy: LegacyNode =
            serde_json::from_value(serde_json::to_value(&node).unwrap()).unwrap();
        assert_eq!(legacy.node_id, "edge");
        let old = serde_json::to_value(legacy).unwrap();
        assert_eq!(
            serde_json::from_value::<QuotaProtectedNode>(old)
                .unwrap()
                .reset_at_unix,
            None
        );
        let mut status = QuotaStatus {
            version: ENVELOPE_VERSION,
            observed_at: "2026-01-01T00:00:00Z".into(),
            timezone: "UTC".into(),
            nodes: vec![node],
            shared_usage: vec![NodeSharedUsage {
                node_id: "edge".into(),
                used_bytes: 420 << 30,
                limit_bytes: 900 << 30,
                reset_date: Some("2027-01-15".into()),
                reset_at_unix: Some(1_800_000_000),
                stale: false,
            }],
        };
        assert_eq!(
            status.shared_usage[0].reset_date_slash().as_deref(),
            Some("2027/01/15")
        );
        assert_eq!(status.shared_usage[0].remaining_bytes(), 480 << 30);
        for _ in 0..2 {
            let json = serde_json::to_string(&status).unwrap();
            assert_eq!(serde_json::from_str::<QuotaStatus>(&json).unwrap(), status);
            status.nodes.clear();
            status.shared_usage.clear();
        }
        // Legacy v0.16 JSON without shared_usage still deserializes cleanly.
        let legacy_status: QuotaStatus = serde_json::from_str(
            r#"{"version":1,"observed_at":"2026-01-01T00:00:00Z","timezone":"UTC"}"#,
        )
        .unwrap();
        assert!(legacy_status.nodes.is_empty() && legacy_status.shared_usage.is_empty());
    }

    #[test]
    fn loopback_requires_a_bare_host_or_bracketed_ipv6() {
        for host in [
            "localhost",
            "LoCaLhOsT",
            "127.0.0.0",
            "127.0.0.1",
            "127.255.255.255",
            "::1",
            "[::1]",
            "[0:0:0:0:0:0:0:1]",
        ] {
            assert!(is_loopback_host(host), "{host:?}");
        }
        for host in [
            "",
            " localhost",
            "localhost\n",
            " 127.0.0.1",
            "::1 ",
            "localhost:8080",
            "127.0.0.1:80",
            "[::1]:8080",
            "localhost.",
            "foo.localhost",
            "::ffff:127.0.0.1",
            "[::ffff:127.0.0.1]",
            "[[::1]]",
            "[::1",
            "::1]",
            "[localhost]",
            "[127.0.0.1]",
            "127.1",
            "126.255.255.255",
            "128.0.0.0",
            "::",
            "[::2]",
        ] {
            assert!(!is_loopback_host(host), "{host:?}");
        }
    }

    #[test]
    fn usage_and_envelope_remain_compatible_with_0_7_0() {
        assert_eq!(DEFAULT_MINIMUM_SBC_VERSION, "0.7.0");
        let fixture = serde_json::json!({
            "version": 1, "cycle_start": "2026-01-01", "cycle_end": "2026-01-31", "timezone": "UTC",
            "upload_bytes": 5, "download_bytes": 10, "total_bytes": 15, "billed_bytes": 30,
            "relay_multiplier": 2.0, "plan_total_bytes": 100, "updated_at": "2026-01-12T00:00:00Z"
        });
        let mut usage: Usage = serde_json::from_value(fixture.clone()).unwrap();
        assert!(usage.account_quota.is_none() && usage.quota_protected_nodes.is_empty());
        assert_eq!(serde_json::to_value(&usage).unwrap(), fixture);
        usage.account_quota = Some(AccountQuotaUsage {
            node_id: "main".into(),
            limit_bytes: 10,
            billed_bytes: 12,
            resume_date: "2026-02-01".into(),
        });
        let node = serde_json::json!({
            "node_id": "main", "decision": "suspended", "enforcement": "verified",
            "observation": "degraded", "personal_exceeded": true
        });
        usage
            .quota_protected_nodes
            .push(serde_json::from_value(node.clone()).unwrap());
        #[derive(Deserialize, Serialize)]
        struct LegacyUsage {
            version: u32,
            cycle_start: String,
            cycle_end: String,
            timezone: String,
            upload_bytes: u64,
            download_bytes: u64,
            total_bytes: u64,
            billed_bytes: u64,
            relay_multiplier: f64,
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            nodes: Vec<NodeUsageSummary>,
            plan_total_bytes: Option<u64>,
            updated_at: String,
        }
        let wire = serde_json::to_value(usage).unwrap();
        assert_eq!(wire["quota_protected_nodes"][0], node);
        assert_eq!(wire["account_quota"]["billed_bytes"], 12);
        let old: LegacyUsage = serde_json::from_value(wire).unwrap();
        assert_eq!(old.version, ENVELOPE_VERSION);
        assert_eq!(serde_json::to_value(old).unwrap(), fixture);
        let envelope = serde_json::json!({
            "version": 1, "account": {"username": "alice"}, "nodes": [],
            "release": {
                "build_id": "test", "manifest_sha256": "fixture",
                "sbc_version": "0.7.0", "minimum_sbc_version": "0.7.0",
                "sing_box_version": "1.14.10", "minimum_sing_box_version": "1.14.10"
            },
            "routing": {
                "default_route": "china-direct", "default_protocol": "trojan", "node_selection_mode": "manual",
                "direct_exceptions": {"domains": [], "domain_suffixes": [], "ip_cidrs": []}, "rule_sets": []
            }
        });
        let decoded: Envelope = serde_json::from_value(envelope.clone()).unwrap();
        assert_eq!(serde_json::to_value(decoded).unwrap(), envelope);
    }

    #[test]
    fn secret_redacts_in_debug_display_and_standalone_serialize() {
        let secret = Secret::new("top-secret-token".to_string());
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert_eq!(
            serde_json::to_string(&secret).expect("serialize secret"),
            "\"[REDACTED]\""
        );
        assert_eq!(secret.expose_secret(), "top-secret-token");
    }

    #[test]
    fn wire_endpoint_exposes_secret_only_in_json_not_debug() {
        let ep = TrojanEndpoint {
            port: 8443,
            password: Secret::from("real-trojan-pass"),
        };
        assert!(!format!("{ep:?}").contains("real-trojan-pass"));
        let json = serde_json::to_string(&ep).expect("wire json");
        assert!(json.contains("real-trojan-pass"));
        let decoded: TrojanEndpoint = serde_json::from_str(&json).expect("decode");
        assert_eq!(decoded.password.expose_secret(), "real-trojan-pass");
    }

    #[test]
    fn route_strategy_aliases_and_versions_match_python_contract() {
        assert_eq!(
            RouteStrategy::parse_with_alias("ai"),
            Ok(RouteStrategy::AiOnly)
        );
        assert_eq!(
            RouteStrategy::parse_with_alias("gfw"),
            Ok(RouteStrategy::GfwProxy)
        );
        assert_eq!(
            RouteStrategy::parse_with_alias("china"),
            Ok(RouteStrategy::ChinaDirect)
        );
        assert_eq!(minimum_sing_box_version("1.14.3").as_deref(), Ok("1.14.0"));
        assert!(minimum_sing_box_version("bad").is_err());
        assert_eq!(
            parse_version("v1.2.3-rc.1+sha").unwrap().to_string(),
            "1.2.3-rc.1+sha"
        );
        assert_eq!(
            minimum_sing_box_version("v1.2.3-rc.1+sha").unwrap(),
            "1.2.0"
        );
        assert!(parse_version("1.2.3junk").is_none());
    }

    #[test]
    fn presentation_text_is_bounded_with_value_free_errors() {
        let node = PortalNodeSummary {
            name: "main".into(),
            is_default: true,
            note: Some("private".into()),
            shared_usage: None,
        };
        let debug = format!("{node:?}");
        assert!(debug.contains("[REDACTED]") && !debug.contains("private"));
        assert_eq!(validate_portal_contact(" 　"), Ok(None));
        assert_eq!(validate_portal_contact(" 香港　"), Ok(Some("香港".into())));
        assert_eq!(validate_node_note(" 　"), Ok(None));
        assert_eq!(validate_node_note(" 香港　"), Ok(Some("香港".into())));
        let limit = "界".repeat(120);
        assert_eq!(validate_node_note(&limit), Ok(Some(limit.clone())));
        let mut invalid = vec![
            "x".repeat(121),
            format!("{}😀", "界".repeat(119)),
            "https://example.invalid/sub/secret".into(),
            "prefix /SuB/".into(),
            "\x1b[31msecret".into(),
            "\x1b]0;secret\x07".into(),
        ];
        for cp in (0..=31)
            .chain(127..=159)
            .chain([0x061c, 0x200e, 0x200f])
            .chain(0x2028..=0x202e)
            .chain(0x2066..=0x2069)
        {
            invalid.push(format!("secret{}", char::from_u32(cp).unwrap()));
        }
        for raw in invalid {
            for validate in [validate_node_note, validate_portal_contact] {
                let err = validate(&raw).unwrap_err();
                assert!(!err.contains(&raw) && !err.contains("secret"));
            }
        }
    }

    #[test]
    fn token_redaction_and_masking_protect_credentials() {
        let log = "GET /sub/Gs7Ne0JyRFlItsrdAAky8w/files/manifest.json 200";
        assert_eq!(
            redact_subscription_tokens(log),
            "GET /sub/[token]/files/manifest.json 200"
        );
        assert_eq!(
            mask_subscription_url("https://vpn.example.com/sub/Gs7Ne0JyRFlItsrdAAky8w"),
            "https://vpn.example.com/sub/Gs7N••••••••ky8w"
        );
        assert!(is_valid_subscription_token("Gs7Ne0JyRFlItsrdAAky8w"));
        assert!(!is_valid_subscription_token("too-short"));
    }

    #[test]
    fn mobile_import_uri_matches_python_baseline() {
        let links = build_mobile_import_links("https://vpn.example.com/sub/abc123", "alice");
        assert_eq!(
            links.remote_url,
            "https://vpn.example.com/sub/abc123?format=mobile"
        );
        assert_eq!(
            links.import_uri,
            "sing-box://import-remote-profile?url=https%3A%2F%2Fvpn.example.com%2Fsub%2Fabc123%3Fformat%3Dmobile#alice%20-%20sing-box"
        );
    }

    #[test]
    fn portal_os_detects_all_five_platforms() {
        assert_eq!(
            PortalOs::detect_from_user_agent(
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)"
            ),
            PortalOs::Ios
        );
        assert_eq!(
            PortalOs::detect_from_user_agent("Mozilla/5.0 (Linux; Android 15; Pixel 9)"),
            PortalOs::Android
        );
        assert_eq!(
            PortalOs::detect_from_user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64)"),
            PortalOs::Windows
        );
        assert_eq!(
            PortalOs::detect_from_user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5)"),
            PortalOs::MacOs
        );
        assert_eq!(
            PortalOs::detect_from_user_agent("Mozilla/5.0 (X11; Linux x86_64)"),
            PortalOs::Linux
        );
    }
}
