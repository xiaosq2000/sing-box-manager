use crate::command::CommandRunner;
use sbc_core::scopes::{DesktopProxy, ScopeState};
use sbc_core::shell::NO_PROXY;
const LOCAL_HOST: &str = "127.0.0.1";
const GNOME_SCHEMA: &str = "org.gnome.system.proxy";
const GNOME_SCHEMES: [&str; 4] = ["http", "https", "ftp", "socks"];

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
        for scheme in GNOME_SCHEMES {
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
    fn ftp_only_manual_proxy_is_foreign() {
        let gnome = GnomeDesktopProxy {
            runner: FakeGsettings::default(),
        };
        gnome.set(GNOME_SCHEMA, "mode", "'manual'").unwrap();
        gnome
            .set("org.gnome.system.proxy.ftp", "host", "'proxy.example'")
            .unwrap();
        gnome
            .set("org.gnome.system.proxy.ftp", "port", "3128")
            .unwrap();
        assert_eq!(gnome.state(1080).unwrap(), ScopeState::Other);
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
}
