use std::io::Write;
use std::process::{Command, Stdio};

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
        sbc_core::paths::hide_background_window(&mut cmd);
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

pub fn escape_xml(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct RecordingRunner {
    pub calls: std::sync::Mutex<Vec<Vec<String>>>,
}

#[cfg(test)]
impl CommandRunner for RecordingRunner {
    fn run(&self, program: &str, args: &[&str], _stdin: Option<&[u8]>) -> Result<String, String> {
        let mut full = vec![program.to_string()];
        full.extend(args.iter().map(|s| (*s).to_string()));
        self.calls.lock().unwrap().push(full);
        Ok(String::new())
    }
}
