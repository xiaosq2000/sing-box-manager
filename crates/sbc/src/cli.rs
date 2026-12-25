//! Hierarchical `clap` CLI definition for `sbc` with universal `--json` support
//! and `sbm-ui` help styling.

use std::path::PathBuf;

use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use sbc_core::storage::{AuthMode, ThemeSetting, UpgradeMode};
use sbm_model::MAX_BRUTAL_MBPS;
use sbm_ui::{ColorPolicy, ThemeChoice};

use crate::build_version;

/// Universal JSON schema version emitted by every `--json` subcommand.
pub const JSON_SCHEMA_VERSION: u32 = 1;

/// Command execution error distinguishing printable messages from already-rendered
/// failure reports (such as a failed diagnostic check/speed JSON payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    Message(String),
    SilentFailure,
}

impl From<String> for CliError {
    fn from(msg: String) -> Self {
        Self::Message(msg)
    }
}

impl From<&str> for CliError {
    fn from(msg: &str) -> Self {
        Self::Message(msg.to_string())
    }
}

/// Convert `sbm_ui::ClapStyles` into `clap::builder::Styles`.
pub fn clap_styles() -> clap::builder::Styles {
    let s = sbm_ui::clap_styles(ColorPolicy::detect());
    clap::builder::Styles::styled()
        .header(s.header)
        .usage(s.usage)
        .literal(s.literal)
        .placeholder(s.placeholder)
        .valid(s.valid)
        .invalid(s.invalid)
        .error(s.error)
}

/// Top-level `sbc` command tree.
#[derive(Debug, Parser)]
#[command(
    name = "sbc",
    version = build_version(),
    about = "sing-box client CLI and interactive line selector",
    long_about = "sing-box client CLI and interactive line selector.\nRunning `sbc` on an interactive terminal launches the TUI.",
    styles = clap_styles(),
    disable_help_subcommand = false,
)]
pub struct Cli {
    /// Emit structured JSON output (`"schema_version": 1`)
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Option<Command>,
}

impl Cli {
    /// Build the raw `clap::Command` (used by shell completion and help output).
    pub fn command_for_meta() -> clap::Command {
        Self::command()
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Launch the interactive line selector and diagnostics
    Tui,

    /// Print sbc version
    Version,

    /// Enable active capture mode (Proxy)
    On,

    /// Disable active capture mode and stop services
    Off,

    /// Show or smoothly switch capture mode (proxy <-> tun)
    Mode {
        /// Target capture mode (`proxy` or `tun`)
        target: Option<ModeArg>,
    },

    /// Show capture mode, service/core health, route, protocol, scopes, traffic quota, and upgrades
    Status,

    /// Print or follow sing-box logs (works even after crash or `sbc off`)
    Logs(LogsArgs),

    /// Show, list, or hot-switch route strategy via Clash API without restart
    Route(RouteArgs),

    /// List selectable nodes or switch to a node (keep the current protocol if offered)
    Node {
        /// Target node ID or display name
        id: Option<String>,
        /// Require a specific protocol on the target node
        #[arg(long, requires = "id")]
        protocol: Option<String>,
    },

    /// Show or hot-switch the protocol on the current node without restart
    Protocol {
        /// Target protocol (`trojan`, `hysteria2`, `naive`, `snell`)
        name: Option<String>,
    },

    /// Observe exit IPv4 (and optional IPv6) through the active route
    Ip(IpArgs),

    /// Measure website reachability and TTFB through the active route
    Check(CheckArgs),

    /// Measure bounded single-stream download throughput (1..99 MB)
    Speed(SpeedArgs),

    /// Refresh subscription envelope, usage, and rule snapshots
    Refresh,

    /// Verify signed manifest and apply binary/rule upgrades
    Upgrade,

    /// Print POSIX or PowerShell proxy environment commands
    Env(EnvArgs),

    /// Show or toggle the desktop system proxy scope
    Scope {
        #[command(subcommand)]
        action: ScopeCommand,
    },

    /// Show or update client configuration
    Config {
        #[command(subcommand)]
        action: ConfigCommand,
    },

    /// Run thin user-space supervisor in the foreground
    Run,

    /// Control the OS user service (start, stop, restart)
    Service {
        /// Service lifecycle action
        action: ServiceAction,
    },

    /// Install sbc from a subscription link on stdin
    Install(InstallArgs),

    /// Stop service/TUN and remove sbc files and shell rc block
    Uninstall(UninstallArgs),

    /// Emit shell prompt hook, PATH, and interactive completion loader
    Init {
        /// Target shell (`bash` or `zsh`)
        shell: InitShellArg,
    },

    /// Print shell completion script with dynamic __complete hooks
    Completion {
        /// Target shell (`bash`, `zsh`, `fish`, `powershell`)
        shell: CompletionShellArg,
    },

    /// Offline read-only verification under the invoking user's identity.
    #[command(name = "_verify-candidate", hide = true)]
    InternalVerifyCandidate(InternalVerifyCandidateArgs),

    /// Hidden root helper applying Linux hardened TUN transactionally
    #[command(name = "_tun-apply", hide = true)]
    InternalTunApply(InternalTunApplyArgs),

    /// Hidden root helper stopping Linux hardened TUN cleanly
    #[command(name = "_tun-off", hide = true)]
    InternalTunOff,

    #[command(name = "_upgrade-hint", hide = true)]
    InternalUpgradeHint,

    /// Hidden dynamic completion helper
    #[command(name = "__complete", hide = true)]
    InternalComplete {
        /// Completion category (`routes`, `nodes`, `protocols`, `themes`, `presets`, `modes`, `auth`, `shells`)
        kind: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ModeArg {
    Proxy,
    Tun,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OnOffArg {
    On,
    Off,
}

impl OnOffArg {
    pub const fn as_bool(self) -> bool {
        matches!(self, Self::On)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AuthArg {
    Auto,
    On,
    Off,
}

impl From<AuthArg> for AuthMode {
    fn from(value: AuthArg) -> Self {
        match value {
            AuthArg::Auto => Self::Auto,
            AuthArg::On => Self::On,
            AuthArg::Off => Self::Off,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ThemeArg {
    Auto,
    #[value(name = "rose-pine-main")]
    RosePineMain,
    #[value(name = "rose-pine-dawn")]
    RosePineDawn,
}

impl From<ThemeArg> for ThemeSetting {
    fn from(value: ThemeArg) -> Self {
        match value {
            ThemeArg::Auto => Self::Auto,
            ThemeArg::RosePineMain => Self::RosePineMain,
            ThemeArg::RosePineDawn => Self::RosePineDawn,
        }
    }
}

/// Convert persisted `ThemeSetting` into `sbm_ui::ThemeChoice`.
pub const fn theme_choice_from_setting(setting: ThemeSetting) -> ThemeChoice {
    match setting {
        ThemeSetting::Auto => ThemeChoice::Auto,
        ThemeSetting::RosePineMain => ThemeChoice::RosePineMain,
        ThemeSetting::RosePineDawn => ThemeChoice::RosePineDawn,
    }
}

/// Canonical string label for persisted `ThemeSetting`.
pub const fn theme_setting_str(setting: ThemeSetting) -> &'static str {
    theme_choice_from_setting(setting).as_str()
}

/// Canonical string label for `AuthMode`.
pub const fn auth_mode_str(mode: AuthMode) -> &'static str {
    match mode {
        AuthMode::Auto => "auto",
        AuthMode::On => "on",
        AuthMode::Off => "off",
    }
}

/// Canonical string label for `UpgradeMode`.
pub const fn upgrade_mode_str(mode: UpgradeMode) -> &'static str {
    match mode {
        UpgradeMode::Off => "off",
        UpgradeMode::Check => "check",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum UpgradeModeArg {
    Off,
    Check,
}

impl From<UpgradeModeArg> for UpgradeMode {
    fn from(value: UpgradeModeArg) -> Self {
        match value {
            UpgradeModeArg::Off => Self::Off,
            UpgradeModeArg::Check => Self::Check,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum InitShellArg {
    Bash,
    Zsh,
}

impl InitShellArg {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bash => "bash",
            Self::Zsh => "zsh",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CompletionShellArg {
    Bash,
    Zsh,
    Fish,
    Powershell,
}

impl CompletionShellArg {
    pub const fn to_clap_shell(self) -> Shell {
        match self {
            Self::Bash => Shell::Bash,
            Self::Zsh => Shell::Zsh,
            Self::Fish => Shell::Fish,
            Self::Powershell => Shell::PowerShell,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum EnvFormatArg {
    Posix,
    Powershell,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
}

#[derive(Debug, Args)]
pub struct LogsArgs {
    /// Follow appended log output until interrupted
    #[arg(short, long)]
    pub follow: bool,

    /// Number of trailing lines to show
    #[arg(short = 'n', long, default_value_t = 50)]
    pub lines: usize,
}

#[derive(Debug, Args)]
pub struct RouteArgs {
    /// Route strategy to activate (`direct`, `ai-only`, `gfw-proxy`, `china-direct`, `global`)
    pub name: Option<String>,

    /// List all available route strategies
    #[arg(short, long)]
    pub list: bool,
}

#[derive(Debug, Args)]
pub struct IpArgs {
    /// Also observe exit IPv6 address
    #[arg(long)]
    pub dual_stack: bool,
}

#[derive(Debug, Args)]
pub struct CheckArgs {
    /// Optional custom HTTPS URLs to probe (up to 24 targets)
    pub urls: Vec<String>,

    /// Built-in target preset (`default`, `china`, `global`, `ai`)
    #[arg(long, default_value = "default")]
    pub preset: String,

    /// Probe all preset categories (`china` + `global` + `ai`)
    #[arg(long)]
    pub all: bool,

    /// Samples per target (`1..=5`)
    #[arg(long, default_value_t = 1)]
    pub samples: usize,
}

#[derive(Debug, Args)]
pub struct SpeedArgs {
    /// Bounded download payload size (`1MB..99MB`, default `20MB`)
    #[arg(long, default_value = "20MB")]
    pub size: String,
}

#[derive(Debug, Args)]
pub struct EnvArgs {
    /// Force `on` or `off` output (defaults to current saved capture/shell state)
    pub state: Option<OnOffArg>,

    /// Shell syntax (`posix` or `powershell`; auto-detected by platform)
    #[arg(long)]
    pub shell: Option<EnvFormatArg>,
}

#[derive(Debug, Subcommand)]
pub enum ScopeCommand {
    /// Show or toggle GNOME / macOS / Windows desktop system proxy scope
    Desktop {
        /// Target state (`on` or `off`)
        state: Option<OnOffArg>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Show or change the local HTTP/SOCKS5 proxy port
    Port {
        /// Set a port (1024..65535) or choose a free one once with `auto`
        #[arg(value_name = "PORT|auto")]
        port: Option<String>,
    },
    /// Show, set (1..10000 Mbps), or clear local Hysteria2 Brutal override
    Brutal(BrutalArgs),
    /// Show or change local proxy password policy
    Auth {
        /// Authentication mode (`auto`, `on`, `off`)
        mode: Option<AuthArg>,
    },
    /// Show or configure built-in supervisor refresh/upgrade schedules
    Schedule {
        #[command(subcommand)]
        target: Option<ScheduleCommand>,
    },
    /// Show or select CLI output theme (`auto`, `rose-pine-main`, `rose-pine-dawn`)
    Theme {
        /// Target theme
        choice: Option<ThemeArg>,
    },
    /// Show masked subscription link or replace from stdin
    Link {
        #[command(subcommand)]
        action: Option<LinkAction>,
    },
}

#[derive(Debug, Args)]
pub struct BrutalArgs {
    /// Positional `off` alias to clear local Brutal override
    pub state: Option<String>,

    /// Upload cap in Mbps (1..10000)
    #[arg(long)]
    pub up: Option<u32>,

    /// Download cap in Mbps (1..10000)
    #[arg(long)]
    pub down: Option<u32>,

    /// Clear local Hysteria2 Brutal override
    #[arg(long)]
    pub off: bool,
}

#[derive(Debug, Subcommand)]
pub enum ScheduleCommand {
    /// Configure subscription refresh schedule
    Refresh {
        /// Enable or disable background subscription refresh
        state: Option<OnOffArg>,
        /// Refresh interval (e.g. `6h`, `30m`, `3600s`)
        #[arg(long)]
        interval: Option<String>,
    },
    /// Configure binary upgrade check schedule
    Upgrade {
        /// Upgrade check mode (`off`, `check`)
        mode: Option<UpgradeModeArg>,
        /// Check interval (e.g. `24h`, `12h`, `3600s`)
        #[arg(long)]
        interval: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum LinkAction {
    /// Replace subscription link from stdin (or hidden terminal prompt)
    Set,
}

#[derive(Debug, Args)]
pub struct InstallArgs {
    #[arg(long, hide = true)]
    pub archive: Option<std::path::PathBuf>,
    /// Shell whose rc file receives `sbc init` (`bash` or `zsh`)
    #[arg(long)]
    pub shell: Option<InitShellArg>,

    /// Do not modify shell rc files
    #[arg(long)]
    pub no_rc: bool,

    /// Initial local proxy authentication policy (`auto`, `on`, `off`)
    #[arg(long)]
    pub auth: Option<AuthArg>,

    /// Initial routing strategy override
    #[arg(long)]
    pub route: Option<String>,

    /// Initial protocol override
    #[arg(short = 'p', long)]
    pub protocol: Option<String>,
}

#[derive(Debug, Args)]
pub struct UninstallArgs {
    /// Skip interactive confirmation prompt
    #[arg(short = 'y', long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct InternalVerifyCandidateArgs {
    #[arg(long)]
    pub config_dir: PathBuf,
    #[arg(long)]
    pub data_dir: PathBuf,
    #[arg(long)]
    pub core: PathBuf,
    #[arg(long)]
    pub candidate_dir: PathBuf,
}

#[derive(Debug, Args)]
pub struct InternalTunApplyArgs {
    #[arg(long)]
    pub config: PathBuf,
    #[arg(long = "bin-dir")]
    pub bin_dir: PathBuf,
    #[arg(long = "rules-dir")]
    pub rules_dir: PathBuf,
}

/// Parse a bounded download size string such as `20MB`, `20M`, or `20` into decimal MB (`1..=99`).
pub fn parse_speed_size_mb(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim().to_ascii_uppercase();
    let digits = trimmed
        .strip_suffix("MB")
        .or_else(|| trimmed.strip_suffix('M'))
        .unwrap_or(&trimmed)
        .trim();
    let mb: u64 = digits
        .parse()
        .map_err(|_| format!("invalid size {raw:?}; use 1MB..99MB (for example `20MB`)"))?;
    if !(sbc_core::diagnostic::MIN_SPEED_MB..=sbc_core::diagnostic::MAX_SPEED_MB).contains(&mb) {
        return Err(format!(
            "download size must be between {}MB and {}MB",
            sbc_core::diagnostic::MIN_SPEED_MB,
            sbc_core::diagnostic::MAX_SPEED_MB
        ));
    }
    Ok(mb)
}

/// Parse a human duration (`30m`, `6h`, `1d`, `3600s`, or plain seconds) into seconds.
pub fn parse_duration_secs(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err("duration cannot be empty".to_string());
    }
    let (num_part, mult) = if let Some(s) = trimmed.strip_suffix('d') {
        (s, 86_400u64)
    } else if let Some(s) = trimmed.strip_suffix('h') {
        (s, 3600u64)
    } else if let Some(s) = trimmed.strip_suffix('m') {
        (s, 60u64)
    } else if let Some(s) = trimmed.strip_suffix('s') {
        (s, 1u64)
    } else {
        (trimmed.as_str(), 1u64)
    };
    let n: u64 = num_part
        .trim()
        .parse()
        .map_err(|_| format!("invalid duration {raw:?}; use e.g. `6h`, `30m`, or `3600s`"))?;
    n.checked_mul(mult)
        .filter(|&v| v > 0)
        .ok_or_else(|| format!("duration {raw:?} is out of range"))
}

/// Format seconds compactly (`24h`, `6h`, `30m`, `90s`).
pub fn format_duration_secs(secs: u64) -> String {
    if secs > 0 && secs.is_multiple_of(86_400) {
        format!("{}d", secs / 86_400)
    } else if secs > 0 && secs.is_multiple_of(3600) {
        format!("{}h", secs / 3600)
    } else if secs > 0 && secs.is_multiple_of(60) {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// Validate a `--up` / `--down` Brutal override pair.
pub fn validate_brutal_pair(up: u32, down: u32) -> Result<(u32, u32), String> {
    if !(1..=MAX_BRUTAL_MBPS).contains(&up) || !(1..=MAX_BRUTAL_MBPS).contains(&down) {
        return Err(format!(
            "Hysteria2 Brutal bandwidth must be between 1 and {MAX_BRUTAL_MBPS} Mbps"
        ));
    }
    Ok((up, down))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sizes_and_durations_cleanly() {
        assert_eq!(parse_speed_size_mb("20MB"), Ok(20));
        assert_eq!(parse_speed_size_mb("5m"), Ok(5));
        assert_eq!(parse_speed_size_mb("99"), Ok(99));
        assert!(parse_speed_size_mb("0MB").is_err());
        assert!(parse_speed_size_mb("100MB").is_err());

        assert_eq!(parse_duration_secs("6h"), Ok(21_600));
        assert_eq!(parse_duration_secs("30m"), Ok(1_800));
        assert_eq!(parse_duration_secs("1d"), Ok(86_400));
        assert_eq!(parse_duration_secs("120"), Ok(120));
        assert!(parse_duration_secs("0s").is_err());

        assert_eq!(format_duration_secs(21_600), "6h");
        assert_eq!(format_duration_secs(86_400), "1d");
        assert_eq!(format_duration_secs(90), "90s");
    }

    #[test]
    fn parses_hierarchical_cli_with_global_json() {
        let cli = Cli::try_parse_from(["sbc", "status", "--json"]).unwrap();
        assert!(cli.json);
        assert!(matches!(cli.command, Some(Command::Status)));

        let cli2 = Cli::try_parse_from(["sbc", "--json", "route", "ai"]).unwrap();
        assert!(cli2.json);
        assert!(matches!(cli2.command, Some(Command::Route(_))));

        let cli3 = Cli::try_parse_from([
            "sbc", "config", "brutal", "--up", "50", "--down", "200", "--json",
        ])
        .unwrap();
        assert!(cli3.json);
        assert!(matches!(
            cli3.command,
            Some(Command::Config {
                action: ConfigCommand::Brutal(_)
            })
        ));
    }
}
