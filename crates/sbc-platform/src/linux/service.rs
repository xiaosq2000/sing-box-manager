use crate::command::CommandRunner;
use sbc_core::paths::{remove_if_present, write_file_atomic};
use sbc_core::service::ServiceManager;
use std::fs;
use std::path::PathBuf;
pub const SYSTEMD_UNIT_NAME: &str = "sbc.service";

/// Linux `systemd --user` service manager for `sbc.service`.
pub struct SystemdUserService<R: CommandRunner> {
    pub unit_dir: PathBuf,
    pub sbc_bin: PathBuf,
    pub runner: R,
}

impl<R: CommandRunner> SystemdUserService<R> {
    pub fn render_unit(&self) -> String {
        let escaped = systemd_quote_arg(&self.sbc_bin.to_string_lossy());
        format!(
            "[Unit]\n\
             Description=sbc user supervisor\n\
             After=network-online.target\n\
             \n\
             [Service]\n\
             ExecStart={escaped} run\n\
             Restart=on-failure\n\
             RestartSec=5s\n\
             \n\
             [Install]\n\
             WantedBy=default.target\n"
        )
    }

    fn systemctl(&self, args: &[&str]) -> Result<String, String> {
        let mut full = Vec::with_capacity(args.len() + 1);
        full.push("--user");
        full.extend_from_slice(args);
        self.runner.run("systemctl", &full, None)
    }
}

impl<R: CommandRunner> ServiceManager for SystemdUserService<R> {
    fn install(&self) -> Result<(), String> {
        fs::create_dir_all(&self.unit_dir)
            .map_err(|err| format!("create {}: {err}", self.unit_dir.display()))?;
        let unit_path = self.unit_dir.join(SYSTEMD_UNIT_NAME);
        write_file_atomic(&unit_path, self.render_unit().as_bytes(), 0o644)?;
        self.systemctl(&["daemon-reload"])?;
        self.systemctl(&["enable", SYSTEMD_UNIT_NAME])?;
        Ok(())
    }

    fn start(&self) -> Result<(), String> {
        self.systemctl(&["start", SYSTEMD_UNIT_NAME])?;
        Ok(())
    }

    fn stop(&self) -> Result<(), String> {
        self.systemctl(&["stop", SYSTEMD_UNIT_NAME])?;
        Ok(())
    }

    fn restart(&self) -> Result<(), String> {
        self.systemctl(&["restart", SYSTEMD_UNIT_NAME])?;
        Ok(())
    }

    fn is_active(&self) -> bool {
        self.systemctl(&["is-active", "--quiet", SYSTEMD_UNIT_NAME])
            .is_ok()
    }

    fn remove(&self) -> Result<(), String> {
        let _ = self.systemctl(&["disable", "--now", SYSTEMD_UNIT_NAME]);
        let _ = remove_if_present(&self.unit_dir.join(SYSTEMD_UNIT_NAME))?;
        let _ = self.systemctl(&["daemon-reload"]);
        Ok(())
    }
}

fn systemd_quote_arg(text: &str) -> String {
    let escaped = text.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::RecordingRunner;
    #[test]
    fn systemd_unit_is_single_sbc_run() {
        let dir = std::env::temp_dir().join(format!("sbc-svc-linux-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let runner = RecordingRunner::default();
        let svc = SystemdUserService {
            unit_dir: dir.clone(),
            sbc_bin: PathBuf::from("/opt/sbc/cli/sbc"),
            runner,
        };
        svc.install().unwrap();
        let text = fs::read_to_string(dir.join(SYSTEMD_UNIT_NAME)).unwrap();
        assert!(text.contains("ExecStart=\"/opt/sbc/cli/sbc\" run"));

        svc.start().unwrap();
        assert!(svc.is_active());
        svc.remove().unwrap();
        assert!(
            svc.runner
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|call| call == &["systemctl", "--user", "enable", SYSTEMD_UNIT_NAME])
        );
        assert!(!dir.join(SYSTEMD_UNIT_NAME).exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
