use crate::command::CommandRunner;
use crate::command::escape_xml;
use sbc_core::paths::{remove_if_present, write_file_atomic};
use sbc_core::service::ServiceManager;
use std::fs;
use std::path::PathBuf;
pub const LAUNCHD_LABEL: &str = "io.sbc.service";

/// macOS `launchd` LaunchAgent manager for `io.sbc.service.plist`.
pub struct LaunchdUserService<R: CommandRunner> {
    pub agents_dir: PathBuf,
    pub sbc_bin: PathBuf,
    pub log_path: PathBuf,
    pub uid: u32,
    pub runner: R,
}

impl<R: CommandRunner> LaunchdUserService<R> {
    pub fn plist_path(&self) -> PathBuf {
        self.agents_dir.join(format!("{LAUNCHD_LABEL}.plist"))
    }

    pub fn render_plist(&self) -> String {
        let bin = escape_xml(&self.sbc_bin.to_string_lossy());
        let log = escape_xml(&self.log_path.to_string_lossy());
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\">\n\
             <dict>\n\
               <key>Label</key>\n\
               <string>{LAUNCHD_LABEL}</string>\n\
               <key>ProgramArguments</key>\n\
               <array>\n\
                 <string>{bin}</string>\n\
                 <string>run</string>\n\
               </array>\n\
               <key>RunAtLoad</key>\n\
               <true/>\n\
               <key>KeepAlive</key>\n\
               <dict>\n\
                 <key>SuccessfulExit</key>\n\
                 <false/>\n\
               </dict>\n\
               <key>StandardOutPath</key>\n\
               <string>{log}</string>\n\
               <key>StandardErrorPath</key>\n\
               <string>{log}</string>\n\
             </dict>\n\
             </plist>\n"
        )
    }

    fn domain(&self) -> String {
        format!("gui/{}", self.uid)
    }
}

impl<R: CommandRunner> ServiceManager for LaunchdUserService<R> {
    fn install(&self) -> Result<(), String> {
        fs::create_dir_all(&self.agents_dir)
            .map_err(|err| format!("create {}: {err}", self.agents_dir.display()))?;
        write_file_atomic(&self.plist_path(), self.render_plist().as_bytes(), 0o644)
    }

    fn start(&self) -> Result<(), String> {
        let dom = self.domain();
        let path_s = self.plist_path().to_string_lossy().to_string();
        let _ = self
            .runner
            .run("launchctl", &["bootout", &dom, &path_s], None);
        self.runner
            .run("launchctl", &["bootstrap", &dom, &path_s], None)?;
        Ok(())
    }

    fn stop(&self) -> Result<(), String> {
        let target = format!("{}/{LAUNCHD_LABEL}", self.domain());
        let _ = self.runner.run("launchctl", &["bootout", &target], None);
        Ok(())
    }

    fn restart(&self) -> Result<(), String> {
        let target = format!("{}/{LAUNCHD_LABEL}", self.domain());
        self.runner
            .run("launchctl", &["kickstart", "-k", &target], None)?;
        Ok(())
    }

    fn is_active(&self) -> bool {
        let target = format!("{}/{LAUNCHD_LABEL}", self.domain());
        self.runner
            .run("launchctl", &["print", &target], None)
            .is_ok()
    }

    fn remove(&self) -> Result<(), String> {
        let dom = self.domain();
        let path = self.plist_path();
        let path_s = path.to_string_lossy().to_string();
        let _ = self
            .runner
            .run("launchctl", &["bootout", &dom, &path_s], None);
        let _ = remove_if_present(&path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::RecordingRunner;
    #[test]
    fn launchd_uses_crash_only_keepalive() {
        let dir = std::env::temp_dir().join(format!("sbc-svc-mac-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let svc = LaunchdUserService {
            agents_dir: dir.clone(),
            sbc_bin: PathBuf::from("/Users/alice/Library/Application Support/sbc/cli/sbc"),
            log_path: PathBuf::from("/Users/alice/Library/Application Support/sbc/sing-box.log"),
            uid: 501,
            runner: RecordingRunner::default(),
        };
        svc.install().unwrap();
        let plist = fs::read_to_string(svc.plist_path()).unwrap();
        assert!(plist.contains("<key>SuccessfulExit</key>"));
        assert!(plist.contains("<false/>"));
        let _ = fs::remove_dir_all(&dir);
    }
}
