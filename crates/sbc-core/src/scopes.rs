//! Desktop system-proxy adapters (GNOME `gsettings`, macOS `networksetup`, Windows WinInet)
//! and Linux Docker daemon systemd proxy drop-in controller.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use sbm_model::ClientOs;

use crate::shell::NO_PROXY;
use crate::win32::{WinProxyState, WindowsInternetProxy, WindowsRegistry};

const LOCAL_HOST: &str = "127.0.0.1";
const GNOME_SCHEMA: &str = "org.gnome.system.proxy";
const GNOME_SCHEMES: [&str; 4] = ["http", "https", "ftp", "socks"];
const GNOME_CHECK_SCHEMES: [&str; 3] = ["http", "https", "socks"];

/// Default Linux Docker daemon systemd drop-in file path.
pub const DOCKER_DROP_IN_PATH: &str = "/etc/systemd/system/docker.service.d/http-proxy.conf";

/// Detected state of an OS proxy scope (`desktop` or `docker`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeState {
    Off,
    On,
    Stale,
    Other,
}

impl ScopeState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::Stale => "stale",
            Self::Other => "other",
        }
    }
}

/// Subprocess execution abstraction for mockable OS scope and service adapters.
pub trait CommandRunner: Send + Sync {
    fn run(
        &self,
        program: &str,
        args: &[&str],
        stdin_data: Option<&[u8]>,
    ) -> Result<String, String>;
}

/// Real OS process runner.
#[derive(Debug, Clone, Copy, Default)]
pub struct RealCommandRunner;

impl CommandRunner for RealCommandRunner {
    fn run(
        &self,
        program: &str,
        args: &[&str],
        stdin_data: Option<&[u8]>,
    ) -> Result<String, String> {
        let mut cmd = Command::new(program);
        cmd.args(args);
        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|err| format!("{program} {}: {err}", args.join(" ")))?;
        if let Some(input) = stdin_data
            && let Some(mut pipe) = child.stdin.take()
        {
            pipe.write_all(input)
                .map_err(|err| format!("{program} stdin: {err}"))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|err| format!("{program} wait: {err}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
            let detail = if !stderr.is_empty() {
                stderr
            } else if !stdout.is_empty() {
                stdout
            } else {
                format!("exit {}", output.status)
            };
            return Err(format!("{program} {}: {detail}", args.join(" ")));
        }
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }
}

/// Unified desktop proxy controller implemented for GNOME, macOS, and Windows.
pub trait DesktopProxy: Send + Sync {
    fn name(&self) -> &str;
    fn state(&self, port: u16) -> Result<ScopeState, String>;
    fn enable(&self, port: u16) -> Result<(), String>;
    fn disable(&self) -> Result<(), String>;
}

/// Check whether the current Linux desktop session is GNOME.
pub fn is_gnome_session<F>(mut getenv: F) -> bool
where
    F: FnMut(&str) -> Option<String>,
{
    if getenv("GNOME_DESKTOP_SESSION_ID").is_some_and(|v| !v.is_empty()) {
        return true;
    }
    let combined = format!(
        "{}:{}",
        getenv("XDG_CURRENT_DESKTOP").unwrap_or_default(),
        getenv("DESKTOP_SESSION").unwrap_or_default()
    );
    combined.to_ascii_lowercase().contains("gnome")
}

/// GNOME desktop proxy adapter (`org.gnome.system.proxy` via `gsettings`).
pub struct GnomeDesktopProxy<R: CommandRunner> {
    pub runner: R,
}

impl<R: CommandRunner> GnomeDesktopProxy<R> {
    fn get(&self, schema: &str, key: &str) -> Result<String, String> {
        let out = self.runner.run("gsettings", &["get", schema, key], None)?;
        Ok(out.trim().trim_matches('\'').to_string())
    }

    fn set(&self, schema: &str, key: &str, value: &str) -> Result<(), String> {
        self.runner
            .run("gsettings", &["set", schema, key, value], None)?;
        Ok(())
    }
}

impl<R: CommandRunner> DesktopProxy for GnomeDesktopProxy<R> {
    fn name(&self) -> &str {
        "GNOME"
    }

    fn state(&self, port: u16) -> Result<ScopeState, String> {
        let mode = self.get(GNOME_SCHEMA, "mode")?;
        if mode == "auto" {
            return Ok(ScopeState::Other);
        }
        if mode != "manual" {
            return Ok(ScopeState::Off);
        }
        let port_str = port.to_string();
        let mut ours = false;
        for scheme in GNOME_CHECK_SCHEMES {
            let sub = format!("{GNOME_SCHEMA}.{scheme}");
            let host = self.get(&sub, "host")?;
            if host.is_empty() {
                continue;
            }
            let cur_port = self.get(&sub, "port")?;
            if host != LOCAL_HOST || cur_port != port_str {
                return Ok(ScopeState::Other);
            }
            ours = true;
        }
        Ok(if ours {
            ScopeState::On
        } else {
            ScopeState::Off
        })
    }

    fn enable(&self, port: u16) -> Result<(), String> {
        let port_str = port.to_string();
        let host_quoted = format!("'{LOCAL_HOST}'");
        for scheme in GNOME_SCHEMES {
            let sub = format!("{GNOME_SCHEMA}.{scheme}");
            self.set(&sub, "host", &host_quoted)?;
            self.set(&sub, "port", &port_str)?;
        }
        let ignore_list = NO_PROXY
            .split(',')
            .map(|h| format!("'{h}'"))
            .collect::<Vec<_>>()
            .join(", ");
        self.set(GNOME_SCHEMA, "ignore-hosts", &format!("[{ignore_list}]"))?;
        // Switch mode last so desktop apps never observe half-written settings.
        self.set(GNOME_SCHEMA, "mode", "'manual'")
    }

    fn disable(&self) -> Result<(), String> {
        self.set(GNOME_SCHEMA, "mode", "'none'")
    }
}

/// macOS `networksetup` desktop proxy adapter targeting the active default-route service.
pub struct MacOsDesktopProxy<R: CommandRunner> {
    pub service: String,
    pub runner: R,
}

impl<R: CommandRunner> MacOsDesktopProxy<R> {
    /// Discover the macOS network service holding the default route.
    pub fn detect(runner: R) -> Result<Self, String> {
        let route = runner
            .run("route", &["-n", "get", "default"], None)
            .map_err(|_| {
                "this Mac has no default route, so there is no network service to configure"
                    .to_string()
            })?;
        let device = route
            .lines()
            .find_map(|line| {
                line.trim()
                    .strip_prefix("interface:")
                    .map(|v| v.trim().to_string())
            })
            .filter(|d| !d.is_empty())
            .ok_or_else(|| "could not determine default route interface on macOS".to_string())?;

        let order = runner.run("networksetup", &["-listnetworkserviceorder"], None)?;
        let marker = format!("Device: {device})");
        let mut previous = "";
        for line in order.lines() {
            if line.contains(&marker)
                && let Some((_, service_name)) = previous.trim().split_once(") ")
            {
                return Ok(Self {
                    service: service_name.trim().to_string(),
                    runner,
                });
            }
            previous = line;
        }
        Err(format!(
            "no macOS network service uses default-route interface {device:?}"
        ))
    }
}

impl<R: CommandRunner> DesktopProxy for MacOsDesktopProxy<R> {
    fn name(&self) -> &str {
        &self.service
    }

    fn state(&self, port: u16) -> Result<ScopeState, String> {
        let port_str = port.to_string();
        let mut ours = false;
        for getter in [
            "-getwebproxy",
            "-getsecurewebproxy",
            "-getsocksfirewallproxy",
        ] {
            let out = self
                .runner
                .run("networksetup", &[getter, &self.service], None)?;
            let mut enabled = "";
            let mut server = "";
            let mut cur_port = "";
            for line in out.lines() {
                if let Some((k, v)) = line.split_once(": ") {
                    match k.trim() {
                        "Enabled" => enabled = v.trim(),
                        "Server" => server = v.trim(),
                        "Port" => cur_port = v.trim(),
                        _ => {}
                    }
                }
            }
            if enabled != "Yes" || server.is_empty() {
                continue;
            }
            if server != LOCAL_HOST || cur_port != port_str {
                return Ok(ScopeState::Other);
            }
            ours = true;
        }
        Ok(if ours {
            ScopeState::On
        } else {
            ScopeState::Off
        })
    }

    fn enable(&self, port: u16) -> Result<(), String> {
        let port_str = port.to_string();
        for setter in [
            "-setwebproxy",
            "-setsecurewebproxy",
            "-setsocksfirewallproxy",
        ] {
            self.runner.run(
                "sudo",
                &["networksetup", setter, &self.service, LOCAL_HOST, &port_str],
                None,
            )?;
        }
        let mut bypass_args = vec!["networksetup", "-setproxybypassdomains", &self.service];
        bypass_args.extend(NO_PROXY.split(','));
        self.runner.run("sudo", &bypass_args, None)?;
        Ok(())
    }

    fn disable(&self) -> Result<(), String> {
        for setter in [
            "-setwebproxystate",
            "-setsecurewebproxystate",
            "-setsocksfirewallproxystate",
        ] {
            self.runner.run(
                "sudo",
                &["networksetup", setter, &self.service, "off"],
                None,
            )?;
        }
        Ok(())
    }
}

/// DesktopProxy wrapper around native Windows WinInet registry adapter.
pub struct WindowsDesktopProxy<R: WindowsRegistry> {
    inner: WindowsInternetProxy<R>,
}

impl<R: WindowsRegistry> WindowsDesktopProxy<R> {
    pub fn new(registry: R) -> Self {
        Self {
            inner: WindowsInternetProxy::new(registry),
        }
    }
}

impl<R: WindowsRegistry> DesktopProxy for WindowsDesktopProxy<R> {
    fn name(&self) -> &str {
        "Windows"
    }

    fn state(&self, port: u16) -> Result<ScopeState, String> {
        match self.inner.state(port)? {
            WinProxyState::Off => Ok(ScopeState::Off),
            WinProxyState::On => Ok(ScopeState::On),
            WinProxyState::Other => Ok(ScopeState::Other),
        }
    }

    fn enable(&self, port: u16) -> Result<(), String> {
        self.inner.enable(port)
    }

    fn disable(&self) -> Result<(), String> {
        self.inner.disable()
    }
}

/// Linux Docker daemon systemd drop-in controller.
pub struct DockerDaemon<R: CommandRunner> {
    pub drop_in_path: PathBuf,
    pub runner: R,
}

impl<R: CommandRunner> DockerDaemon<R> {
    /// Detect Docker daemon on native Linux.
    pub fn detect(os: ClientOs, runner: R) -> Result<Self, String> {
        if os != ClientOs::Linux {
            return Err("Docker daemon proxy drop-in is supported only on Linux".to_string());
        }
        runner
            .run("systemctl", &["cat", "docker.service"], None)
            .map_err(|_| "Docker is not installed here".to_string())?;
        Ok(Self {
            drop_in_path: PathBuf::from(DOCKER_DROP_IN_PATH),
            runner,
        })
    }

    /// Exact systemd drop-in content matching 1.x byte-for-byte.
    pub fn render_drop_in(port: u16) -> String {
        let proxy = format!("http://{LOCAL_HOST}:{port}");
        format!(
            "[Service]\n\
             Environment=\"http_proxy={proxy}\"\n\
             Environment=\"https_proxy={proxy}\"\n\
             Environment=\"no_proxy={NO_PROXY}\"\n\
             Environment=\"HTTP_PROXY={proxy}\"\n\
             Environment=\"HTTPS_PROXY={proxy}\"\n\
             Environment=\"NO_PROXY={NO_PROXY}\"\n"
        )
    }

    pub fn state(&self, port: u16) -> Result<ScopeState, String> {
        let content = match fs::read_to_string(&self.drop_in_path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(ScopeState::Off),
            Err(err) => return Err(format!("read {}: {err}", self.drop_in_path.display())),
        };
        match parse_docker_drop_in_port(&content) {
            None => Ok(ScopeState::Other),
            Some(written) if written == port => Ok(ScopeState::On),
            Some(_) => Ok(ScopeState::Stale),
        }
    }

    pub fn enable(&self, port: u16) -> Result<(), String> {
        let parent = self
            .drop_in_path
            .parent()
            .unwrap_or_else(|| Path::new("/etc/systemd/system/docker.service.d"));
        let parent_str = parent.to_string_lossy().to_string();
        let path_str = self.drop_in_path.to_string_lossy().to_string();
        self.runner
            .run("sudo", &["mkdir", "-p", &parent_str], None)?;
        let content = Self::render_drop_in(port);
        self.runner
            .run("sudo", &["tee", &path_str], Some(content.as_bytes()))?;
        self.restart()
    }

    pub fn disable(&self) -> Result<(), String> {
        let path_str = self.drop_in_path.to_string_lossy().to_string();
        self.runner.run("sudo", &["rm", "-f", &path_str], None)?;
        self.restart()
    }

    fn restart(&self) -> Result<(), String> {
        self.runner
            .run("sudo", &["systemctl", "daemon-reload"], None)?;
        self.runner
            .run("sudo", &["systemctl", "restart", "docker"], None)?;
        Ok(())
    }
}

fn parse_docker_drop_in_port(content: &str) -> Option<u16> {
    const PREFIX: &str = "Environment=\"http_proxy=http://127.0.0.1:";
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix(PREFIX)
            && let Some(port_text) = rest.strip_suffix('"')
            && let Ok(port) = port_text.parse::<u16>()
            && content.trim_end_matches('\n')
                == DockerDaemon::<RealCommandRunner>::render_drop_in(port).trim_end_matches('\n')
        {
            return Some(port);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone, Default)]
    struct FakeGsettings {
        kv: Arc<Mutex<BTreeMap<(String, String), String>>>,
    }

    impl CommandRunner for FakeGsettings {
        fn run(
            &self,
            program: &str,
            args: &[&str],
            _stdin: Option<&[u8]>,
        ) -> Result<String, String> {
            assert_eq!(program, "gsettings");
            let mut guard = self.kv.lock().unwrap();
            match args[0] {
                "set" => {
                    guard.insert(
                        (args[1].to_string(), args[2].to_string()),
                        args[3].to_string(),
                    );
                    Ok(String::new())
                }
                "get" => Ok(guard
                    .get(&(args[1].to_string(), args[2].to_string()))
                    .cloned()
                    .unwrap_or_else(|| "''".to_string())),
                other => Err(format!("unexpected {other}")),
            }
        }
    }

    #[test]
    fn gnome_desktop_proxy_toggles_and_detects_foreign_ports() {
        let gnome = GnomeDesktopProxy {
            runner: FakeGsettings::default(),
        };
        assert_eq!(gnome.state(1080).unwrap(), ScopeState::Off);
        gnome.enable(1080).unwrap();
        assert_eq!(gnome.state(1080).unwrap(), ScopeState::On);
        assert_eq!(gnome.state(2080).unwrap(), ScopeState::Other);
        gnome.disable().unwrap();
        assert_eq!(gnome.state(1080).unwrap(), ScopeState::Off);
    }

    #[test]
    fn docker_drop_in_parses_on_stale_and_other() {
        let dir = std::env::temp_dir().join(format!("sbc-docker-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("http-proxy.conf");

        let daemon = DockerDaemon {
            drop_in_path: path.clone(),
            runner: FakeGsettings::default(),
        };
        assert_eq!(daemon.state(1080).unwrap(), ScopeState::Off);

        fs::write(&path, DockerDaemon::<FakeGsettings>::render_drop_in(1080)).unwrap();
        assert_eq!(daemon.state(1080).unwrap(), ScopeState::On);
        assert_eq!(daemon.state(2080).unwrap(), ScopeState::Stale);

        fs::write(
            &path,
            "[Service]\nEnvironment=\"HTTP_PROXY=http://corp:8080\"\n",
        )
        .unwrap();
        assert_eq!(daemon.state(1080).unwrap(), ScopeState::Other);

        let _ = fs::remove_dir_all(&dir);
    }
}
