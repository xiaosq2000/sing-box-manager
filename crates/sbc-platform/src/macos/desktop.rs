use crate::command::CommandRunner;
use sbc_core::scopes::{DesktopProxy, ScopeState};
use sbc_core::shell::NO_PROXY;
const LOCAL_HOST: &str = "127.0.0.1";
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

#[cfg(test)]
mod tests {
    use super::*;
    struct Network;
    impl CommandRunner for Network {
        fn run(&self, program: &str, args: &[&str], _: Option<&[u8]>) -> Result<String, String> {
            Ok(match (program, args) {
                ("route", ["-n", "get", "default"]) => "interface: en1",
                ("networksetup", ["-listnetworkserviceorder"]) => {
                    "(1) Ethernet\n(Device: en0)\n(2) Wi-Fi\n(Device: en1)"
                }
                (
                    "networksetup",
                    [
                        "-getwebproxy" | "-getsecurewebproxy" | "-getsocksfirewallproxy",
                        "Wi-Fi",
                    ],
                ) => "Enabled: Yes\nServer: 127.0.0.1\nPort: 1080",
                _ => panic!("unexpected {program} {args:?}"),
            }
            .into())
        }
    }

    #[test]
    fn checks_proxy_on_default_route_service() {
        let proxy = MacOsDesktopProxy::detect(Network).unwrap();
        assert_eq!(proxy.name(), "Wi-Fi");
        assert_eq!(proxy.state(1080).unwrap(), ScopeState::On);
        assert_eq!(proxy.state(2080).unwrap(), ScopeState::Other);
    }
}
