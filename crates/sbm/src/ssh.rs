//! Multiplexed SSH & rsync execution layer with narrow pre-shell retry semantics.
//!
//! Retry invariants (matching `sing_box_manager/ssh.py`):
//! - Reuses a single `ControlMaster=auto` socket per session (skipped gracefully if the
//!   control path exceeds 90 bytes or contains whitespace).
//! - Forces `ssh -T -o RequestTTY=no` in rsync transport so user SSH config (`RequestTTY force`)
//!   can never corrupt binary rsync streams.
//! - Retries ONLY pre-shell transport failures matching [`CONNECTION_FAILURE_MARKERS`]
//!   (up to 5 attempts with 1s, 2s, 4s, 8s backoff). Never retries ambiguous mid-session
//!   or remote command errors.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::config::generate_hex_secret;
use crate::operator::validate_remote_host;

pub const MAX_ATTEMPTS: usize = 5;
pub const UNATTENDED_MAX_ATTEMPTS: usize = 2;
pub const DEFAULT_BACKOFF_SECS: [u64; 4] = [1, 2, 4, 8];
pub const UNATTENDED_BACKOFF_SECS: [u64; 1] = [2];
pub const UNATTENDED_CMD_TIMEOUT: Duration = Duration::from_secs(45);
pub const UNATTENDED_CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);

/// Substrings proving SSH failed before the remote shell started (safe to retry).
pub const CONNECTION_FAILURE_MARKERS: &[&str] = &[
    "kex_exchange_identification",
    "ssh_exchange_identification",
    "banner exchange",
    "ssh: connect to host",
    "Could not resolve hostname",
    "mux_client_request_session",
    "mux_client_hello_exchange",
    "Control socket connect",
];

/// Captured process output returned by [`CmdRunner`].
#[derive(Clone, Default)]
pub struct CmdOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl std::fmt::Debug for CmdOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CmdOutput")
            .field("exit_code", &self.exit_code)
            .finish_non_exhaustive()
    }
}
impl CmdOutput {
    pub fn success(&self) -> bool {
        self.exit_code == 0
    }
}

/// Abstraction over local process execution (`ssh`, `rsync`) for deterministic testing.
pub trait CmdRunner: Send + Sync {
    fn run(
        &self,
        program: &str,
        args: &[String],
        stdin_data: Option<&[u8]>,
    ) -> Result<CmdOutput, String>;
}

/// Real OS process runner invoking bare `ssh` / `rsync` on `PATH`.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealCmdRunner;

impl CmdRunner for RealCmdRunner {
    fn run(
        &self,
        program: &str,
        args: &[String],
        stdin_data: Option<&[u8]>,
    ) -> Result<CmdOutput, String> {
        run_process(program, args, stdin_data, &[], None)
    }
}

struct SanitizedCmdRunner {
    env_remove: Vec<String>,
    timeout: Option<Duration>,
}
impl CmdRunner for SanitizedCmdRunner {
    fn run(
        &self,
        program: &str,
        args: &[String],
        stdin_data: Option<&[u8]>,
    ) -> Result<CmdOutput, String> {
        let effective_timeout = if args.windows(2).any(|w| w == ["-O", "exit"]) {
            self.timeout
                .map(|t| t.min(UNATTENDED_CLEANUP_TIMEOUT))
                .or(Some(UNATTENDED_CLEANUP_TIMEOUT))
        } else {
            self.timeout
        };
        run_process(
            program,
            args,
            stdin_data,
            &self.env_remove,
            effective_timeout,
        )
    }
}

fn wait_child_bounded(
    child: &mut std::process::Child,
    deadline: Option<Instant>,
    limit: Option<Duration>,
) -> Result<std::process::ExitStatus, String> {
    let Some(deadline) = deadline else {
        return child.wait().map_err(|_| "SSH wait failed".to_string());
    };
    let timeout_secs = limit.map_or(0, |d| d.as_secs());
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("SSH command timed out after {timeout_secs}s"));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("SSH wait failed".to_string());
            }
        }
    }
}

fn recv_pipe_bounded(
    rx: std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
    deadline: Option<Instant>,
    limit: Option<Duration>,
) -> Result<Vec<u8>, String> {
    let timeout_secs = limit.map_or(0, |d| d.as_secs());
    match deadline {
        None => rx
            .recv()
            .map_err(|_| "SSH stream failed".to_string())?
            .map_err(|_| "SSH read failed".to_string()),
        Some(end) => {
            let remaining = end.saturating_duration_since(Instant::now());
            rx.recv_timeout(remaining)
                .map_err(|err| match err {
                    std::sync::mpsc::RecvTimeoutError::Timeout => {
                        format!("SSH command timed out after {timeout_secs}s")
                    }
                    std::sync::mpsc::RecvTimeoutError::Disconnected => {
                        "SSH stream failed".to_string()
                    }
                })?
                .map_err(|_| "SSH read failed".to_string())
        }
    }
}

fn run_process(
    program: &str,
    args: &[String],
    stdin_data: Option<&[u8]>,
    env_remove: &[String],
    timeout: Option<Duration>,
) -> Result<CmdOutput, String> {
    let mut cmd = Command::new(program);
    for var in env_remove {
        cmd.env_remove(var);
    }
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd
        .spawn()
        .map_err(|err| format!("spawn {program}: {err}"))?;
    let deadline = timeout.map(|d| Instant::now() + d);
    // Drain both pipes concurrently, but never buffer unbounded output from a secret channel.
    if args.iter().any(|s| s == "BatchMode=yes") || timeout.is_some() {
        use std::io::Read;
        let read_bounded = |mut stream: Box<dyn Read + Send>| -> std::io::Result<Vec<u8>> {
            let mut buf = Vec::new();
            (&mut stream)
                .take(crate::edge::MAX_WIRE as u64 + 1)
                .read_to_end(&mut buf)?;
            std::io::copy(&mut stream, &mut std::io::sink())?;
            Ok(buf)
        };
        let stdout = child.stdout.take().ok_or("missing stdout")?;
        let stderr = child.stderr.take().ok_or("missing stderr")?;
        let (out_tx, out_rx) = std::sync::mpsc::channel();
        let (err_tx, err_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = out_tx.send(read_bounded(Box::new(stdout)));
        });
        std::thread::spawn(move || {
            let _ = err_tx.send(read_bounded(Box::new(stderr)));
        });
        let stdin_rx = if let (Some(data), Some(mut input)) = (stdin_data, child.stdin.take()) {
            let owned = data.to_vec();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = input.write_all(&owned);
                drop(input);
                let _ = tx.send(());
            });
            Some(rx)
        } else {
            None
        };
        // Enforce a single shared deadline across child execution AND pipe draining so neither
        // a hung child nor a descendant holding inherited pipe FDs can stall unattended sync.
        let status = wait_child_bounded(&mut child, deadline, timeout)?;
        if let Some(rx) = stdin_rx {
            if let Some(end) = deadline {
                let _ = rx.recv_timeout(end.saturating_duration_since(Instant::now()));
            } else {
                let _ = rx.recv();
            }
        }
        let stdout_bytes = recv_pipe_bounded(out_rx, deadline, timeout)?;
        let stderr_bytes = recv_pipe_bounded(err_rx, deadline, timeout)?;
        let stdout_text = String::from_utf8(stdout_bytes).map_err(|_| "invalid SSH response")?;
        return Ok(CmdOutput {
            exit_code: status.code().unwrap_or(-1),
            stdout: stdout_text,
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        });
    }
    if let Some(data) = stdin_data
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin
            .write_all(data)
            .map_err(|err| format!("write stdin to {program}: {err}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|err| format!("wait for {program}: {err}"))?;
    Ok(CmdOutput {
        exit_code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

/// Return true if `stderr` proves a pre-shell SSH connection failure safe to retry.
pub fn is_retryable_connection_error(stderr: &str) -> bool {
    CONNECTION_FAILURE_MARKERS
        .iter()
        .any(|marker| stderr.contains(marker))
}

/// Safely single-quote a string for POSIX `/bin/sh` or `bash`.
pub fn shell_quote(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', r"'\''"))
}

/// RAII multiplexed SSH session targeting one validated remote host.
pub struct SshSession {
    hostname: String,
    control_dir: Option<PathBuf>,
    control_path: Option<PathBuf>,
    runner: Arc<dyn CmdRunner>,
    backoff: Vec<Duration>,
    max_attempts: usize,
    echo_stderr: bool,
    unattended: bool,
}

impl SshSession {
    /// Start a real multiplexed SSH session to `hostname`.
    pub fn connect(hostname: &str) -> Result<Self, String> {
        let host = validate_remote_host(hostname)?;
        let (control_dir, control_path) = create_control_socket_dir();
        Ok(Self {
            hostname: host,
            control_dir,
            control_path,
            runner: Arc::new(RealCmdRunner),
            backoff: DEFAULT_BACKOFF_SECS
                .iter()
                .map(|&s| Duration::from_secs(s))
                .collect(),
            max_attempts: MAX_ATTEMPTS,
            echo_stderr: true,
            unattended: false,
        })
    }

    /// Construct a session backed by a custom [`CmdRunner`] (for offline unit/integration tests).
    pub fn with_runner(hostname: &str, runner: Arc<dyn CmdRunner>) -> Result<Self, String> {
        let host = validate_remote_host(hostname)?;
        Ok(Self {
            hostname: host,
            control_dir: None,
            control_path: None,
            runner,
            backoff: vec![Duration::ZERO; 4],
            max_attempts: MAX_ATTEMPTS,
            echo_stderr: false,
            unattended: false,
        })
    }

    pub fn connect_unattended(hostname: &str, scrubbed_envs: Vec<String>) -> Result<Self, String> {
        let mut session = Self::connect(hostname)?;
        session.runner = Arc::new(SanitizedCmdRunner {
            env_remove: scrubbed_envs,
            timeout: Some(UNATTENDED_CMD_TIMEOUT),
        });
        session.backoff = UNATTENDED_BACKOFF_SECS
            .iter()
            .map(|&s| Duration::from_secs(s))
            .collect();
        session.max_attempts = UNATTENDED_MAX_ATTEMPTS;
        session.echo_stderr = false;
        session.unattended = true;
        Ok(session)
    }

    pub fn with_unattended_runner(
        hostname: &str,
        runner: Arc<dyn CmdRunner>,
    ) -> Result<Self, String> {
        let mut session = Self::with_runner(hostname, runner)?;
        session.backoff = vec![Duration::ZERO];
        session.max_attempts = UNATTENDED_MAX_ATTEMPTS;
        session.unattended = true;
        Ok(session)
    }

    pub fn hostname(&self) -> &str {
        &self.hostname
    }

    /// Base SSH options shared across `ssh` and `rsync -e`.
    pub fn ssh_options(&self) -> Vec<String> {
        let connect_timeout = if self.unattended {
            "ConnectTimeout=10"
        } else {
            "ConnectTimeout=15"
        };
        let mut opts = vec![
            "-o".into(),
            "ForwardAgent=no".into(),
            "-o".to_string(),
            connect_timeout.to_string(),
            "-o".to_string(),
            "ServerAliveInterval=15".to_string(),
            "-o".to_string(),
            "ServerAliveCountMax=4".to_string(),
        ];
        if self.unattended {
            opts.extend(
                [
                    "-o",
                    "ConnectionAttempts=1",
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "RequestTTY=no",
                ]
                .map(str::to_owned),
            );
        }
        if let Some(ref sock) = self.control_path {
            opts.push("-o".to_string());
            opts.push("ControlMaster=auto".to_string());
            opts.push("-o".to_string());
            opts.push(format!("ControlPath={}", sock.display()));
            opts.push("-o".to_string());
            opts.push("ControlPersist=300".to_string());
        }
        opts
    }

    /// Transport string for `rsync -e` with PTY explicitly disabled.
    pub fn rsync_transport(&self) -> String {
        let mut parts = vec![
            "ssh".to_string(),
            "-T".to_string(),
            "-o".to_string(),
            "RequestTTY=no".to_string(),
        ];
        parts.extend(self.ssh_options());
        parts.join(" ")
    }

    /// Bypass all stderr echoing and generic retries on credential pipes.
    pub fn run_remote_secret(
        &self,
        cmd: &str,
        input: Option<&[u8]>,
    ) -> Result<sbm_model::Secret<String>, String> {
        if input.is_some_and(|v| v.len() > crate::edge::MAX_WIRE) {
            return Err("edge input exceeds 8 MiB".into());
        }
        let mut args = self.ssh_options();
        args.push("-T".into());
        if !self.unattended {
            args.extend(["-o", "BatchMode=yes"].map(str::to_owned));
        }
        args.extend(["--", &self.hostname, cmd].map(str::to_owned));
        let out = self
            .runner
            .run("ssh", &args, input)
            .map_err(|_| "edge SSH transport failure")?;
        if !out.success() {
            return Err(if out.stderr.contains(crate::edge::CONFLICT) {
                crate::edge::CONFLICT.into()
            } else if out.stderr.contains(crate::edge::STALE_GENERATION) {
                crate::edge::STALE_GENERATION.into()
            } else if out.stderr.contains("old access may still be valid") {
                if out.stderr.contains("also failed")
                    || out.stderr.contains("rollback restart failed")
                    || out.stderr.contains("rollback ALSO encountered errors")
                {
                    "edge restart failed; automatic rollback ALSO failed; old access may still be valid".into()
                } else {
                    "edge restart failed; restored previous config; old access may still be valid"
                        .into()
                }
            } else if out.exit_code == 255 {
                "SSH unavailable".into()
            } else {
                "remote edge operation failed (diagnostics withheld)".into()
            });
        }
        if out.stdout.len() > crate::edge::MAX_WIRE {
            return Err("edge output exceeds 8 MiB".into());
        }
        Ok(out.stdout.into())
    }
    /// Execute a remote shell command over SSH with narrow pre-shell retry.
    pub fn run_remote(
        &self,
        remote_cmd: &str,
        stdin_data: Option<&[u8]>,
    ) -> Result<CmdOutput, String> {
        let out = self.run_remote_raw(remote_cmd, stdin_data)?;
        if !out.success() {
            let detail = out.stderr.trim();
            return Err(if detail.is_empty() {
                format!(
                    "remote command on {} failed with exit code {}",
                    self.hostname, out.exit_code
                )
            } else {
                format!(
                    "remote command on {} failed (exit {}): {detail}",
                    self.hostname, out.exit_code
                )
            });
        }
        Ok(out)
    }

    /// Execute a remote shell command over SSH, returning [`CmdOutput`] even on non-zero exit
    /// (still retrying pre-shell connection errors).
    pub fn run_remote_raw(
        &self,
        remote_cmd: &str,
        stdin_data: Option<&[u8]>,
    ) -> Result<CmdOutput, String> {
        let mut args = self.ssh_options();
        args.push("-T".into());
        args.push("--".to_string());
        args.push(self.hostname.clone());
        args.push(remote_cmd.to_string());
        self.run_with_retry("ssh", &args, stdin_data)
    }

    /// Execute an `rsync` invocation with the session's non-PTY SSH transport and narrow retry.
    pub fn run_rsync(
        &self,
        extra_args: &[String],
        dry_run: bool,
        rsync_path: Option<&str>,
    ) -> Result<CmdOutput, String> {
        let mut args = Vec::with_capacity(extra_args.len() + 6);
        args.push("-e".to_string());
        args.push(self.rsync_transport());
        if let Some(rp) = rsync_path {
            args.push(format!("--rsync-path={rp}"));
        }
        if dry_run {
            args.push("--dry-run".to_string());
            args.push("--stats".to_string());
        }
        args.extend(extra_args.iter().cloned());
        let out = self.run_with_retry("rsync", &args, None)?;
        if !out.success() {
            let detail = out.stderr.trim();
            return Err(if detail.is_empty() {
                format!(
                    "rsync to {} failed with exit code {}",
                    self.hostname, out.exit_code
                )
            } else {
                format!(
                    "rsync to {} failed (exit {}): {detail}",
                    self.hostname, out.exit_code
                )
            });
        }
        Ok(out)
    }

    fn run_with_retry(
        &self,
        program: &str,
        args: &[String],
        stdin_data: Option<&[u8]>,
    ) -> Result<CmdOutput, String> {
        let attempts = self.max_attempts.max(1);
        for attempt in 0..attempts {
            let out = self.runner.run(program, args, stdin_data)?;
            let retryable_exit = match program {
                "ssh" => out.exit_code == 255,
                "rsync" => matches!(out.exit_code, 12 | 30 | 35 | 255),
                _ => false,
            };
            if retryable_exit
                && attempt + 1 < attempts
                && is_retryable_connection_error(&out.stderr)
            {
                let delay = self
                    .backoff
                    .get(attempt)
                    .copied()
                    .unwrap_or(Duration::from_secs(8));
                if !delay.is_zero() {
                    std::thread::sleep(delay);
                }
                continue;
            }
            if self.echo_stderr && !out.stderr.is_empty() {
                eprint!("{}", out.stderr);
            }
            return Ok(out);
        }
        unreachable!("loop returns on final attempt")
    }
}

impl Drop for SshSession {
    fn drop(&mut self) {
        if let Some(ref sock) = self.control_path {
            let mut args = Vec::new();
            if self.unattended {
                args.extend(
                    [
                        "-o",
                        "ForwardAgent=no",
                        "-o",
                        "ConnectTimeout=10",
                        "-o",
                        "BatchMode=yes",
                        "-o",
                        "RequestTTY=no",
                    ]
                    .map(str::to_owned),
                );
            }
            args.extend(["-o".into(), format!("ControlPath={}", sock.display())]);
            args.extend([
                "-O".to_string(),
                "exit".to_string(),
                "--".to_string(),
                self.hostname.clone(),
            ]);
            let _ = self.runner.run("ssh", &args, None);
        }
        if let Some(ref dir) = self.control_dir {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

fn create_control_socket_dir() -> (Option<PathBuf>, Option<PathBuf>) {
    let Ok(rand_hex) = generate_hex_secret(12) else {
        return (None, None);
    };
    let dir = std::env::temp_dir().join(format!("sbm-ssh-{rand_hex}"));
    let sock = dir.join("s");
    let sock_str = sock.to_string_lossy();
    // Unix domain socket sun_path limit (104/108B) and rsync `-e` whitespace splitting.
    if sock_str.len() > 90 || sock_str.chars().any(char::is_whitespace) {
        return (None, None);
    }
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    // Exclusive creation: refuses pre-existing directory not created by this session.
    if builder.create(&dir).is_err() {
        return (None, None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).is_err() {
            let _ = fs::remove_dir_all(&dir);
            return (None, None);
        }
    }
    (Some(dir), Some(sock))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    struct ScriptedRunner {
        responses: Mutex<Vec<CmdOutput>>,
        calls: Mutex<Vec<(String, Vec<String>)>>,
    }

    impl CmdRunner for ScriptedRunner {
        fn run(
            &self,
            program: &str,
            args: &[String],
            _stdin_data: Option<&[u8]>,
        ) -> Result<CmdOutput, String> {
            self.calls
                .lock()
                .unwrap()
                .push((program.to_string(), args.to_vec()));
            let mut list = self.responses.lock().unwrap();
            if list.is_empty() {
                Ok(CmdOutput::default())
            } else {
                Ok(list.remove(0))
            }
        }
    }

    #[test]
    fn unattended_channels_and_cleanup_are_noninteractive() {
        let runner = Arc::new(ScriptedRunner {
            responses: Mutex::default(),
            calls: Mutex::default(),
        });
        let mut session = SshSession::with_unattended_runner("fixture", runner.clone()).unwrap();
        session.control_path = Some("fixture.sock".into());
        session.run_remote("test", None).unwrap();
        session.run_remote_raw("test", None).unwrap();
        session.run_remote_secret("test", None).unwrap();
        drop(session);
        let calls = runner.calls.lock().unwrap();
        assert_eq!(calls.len(), 4);
        assert_eq!(
            calls[3].1,
            [
                "-o",
                "ForwardAgent=no",
                "-o",
                "ConnectTimeout=10",
                "-o",
                "BatchMode=yes",
                "-o",
                "RequestTTY=no",
                "-o",
                "ControlPath=fixture.sock",
                "-O",
                "exit",
                "--",
                "fixture",
            ]
        );
        for (_, args) in &calls[..3] {
            for option in [
                "BatchMode=yes",
                "RequestTTY=no",
                "ForwardAgent=no",
                "ControlMaster=auto",
                "ConnectTimeout=10",
                "ServerAliveInterval=15",
                "ServerAliveCountMax=4",
            ] {
                assert_eq!(
                    args.windows(2)
                        .filter(|pair| *pair == ["-o", option])
                        .count(),
                    1
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn sanitized_child_environment() {
        // Populate a separate test process without changing the shared test environment.
        if std::env::var_os("SBM_SCRUB_FIXTURE").is_none() {
            assert!(
                Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "ssh::tests::sanitized_child_environment"])
                    .env("SBM_SCRUB_FIXTURE", "1")
                    .env("FIXTURE_API_KEY", "fixture")
                    .env("SBM_CLIENT_SIGNING_KEY", "fixture")
                    .status()
                    .unwrap()
                    .success()
            );
            return;
        }
        let runner = SanitizedCmdRunner {
            env_remove: vec!["FIXTURE_API_KEY".into(), "SBM_CLIENT_SIGNING_KEY".into()],
            timeout: Some(UNATTENDED_CMD_TIMEOUT),
        };
        let check = r#"test "$SBM_SCRUB_FIXTURE" = 1 && test -z "${FIXTURE_API_KEY+x}${SBM_CLIENT_SIGNING_KEY+x}""#;
        let out = runner
            .run("sh", &["-c".into(), check.into()], None)
            .unwrap();
        assert!(out.success());
    }

    #[test]
    fn retries_only_pre_shell_connection_failures_and_never_mid_session_errors() {
        let runner = Arc::new(ScriptedRunner {
            responses: Mutex::new(vec![
                CmdOutput {
                    exit_code: 255,
                    stdout: String::new(),
                    stderr: "kex_exchange_identification: read: Connection reset by peer\n"
                        .to_string(),
                },
                CmdOutput {
                    exit_code: 0,
                    stdout: "ok\n".to_string(),
                    stderr: String::new(),
                },
            ]),
            calls: Mutex::new(Vec::new()),
        });
        let session = SshSession::with_runner("vps.example.com", runner.clone()).unwrap();
        let out = session.run_remote("echo ok", None).unwrap();
        assert_eq!(out.stdout, "ok\n");
        assert_eq!(runner.calls.lock().unwrap().len(), 2);

        // Non-retryable mid-session error must fail immediately without retry.
        let runner2 = Arc::new(ScriptedRunner {
            responses: Mutex::new(vec![CmdOutput {
                exit_code: 255,
                stdout: String::new(),
                stderr: "Permission denied (publickey).\n".to_string(),
            }]),
            calls: Mutex::new(Vec::new()),
        });
        let session2 = SshSession::with_runner("vps.example.com", runner2.clone()).unwrap();
        assert!(session2.run_remote("echo ok", None).is_err());
        assert_eq!(runner2.calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn secret_ssh_redacts_diagnostics_without_hiding_rollback_failures() {
        let clean = "edge restart failed; restored previous config; old access may still be valid";
        let failed =
            "edge restart failed; automatic rollback ALSO failed; old access may still be valid";
        for (detail, expected) in [
            ("restored previous server config", clean),
            ("rollback of backup also failed: rename error", failed),
            (
                "restored previous server config but rollback restart failed",
                failed,
            ),
            (
                "rollback ALSO encountered errors: install_dataplane",
                failed,
            ),
        ] {
            let runner = Arc::new(ScriptedRunner {
                responses: Mutex::new(vec![CmdOutput {
                    exit_code: 1,
                    stdout: "secret stdout".into(),
                    stderr: format!("secret stderr; old access may still be valid; {detail}"),
                }]),
                calls: Mutex::new(Vec::new()),
            });
            let session = SshSession::with_runner("vps", runner).unwrap();
            let error = session.run_remote_secret("apply", None).unwrap_err();
            assert_eq!(error, expected, "{detail}");
            assert!(error.contains("old access may still be valid"));
            assert!(!error.contains("secret"));
        }
    }

    #[test]
    #[cfg(unix)]
    fn truncated_secret_stderr_preserves_conflict_marker() {
        let output=RealCmdRunner.run("sh",&["-c".into(),r#"printf 'EDGE_REVISION_CONFLICT' >&2; head -c 8388586 /dev/zero >&2; printf '界' >&2; exit 1"#.into(),"BatchMode=yes".into()],None).unwrap();
        assert!(output.stderr.starts_with(crate::edge::CONFLICT));
        assert!(output.stderr.ends_with('\u{fffd}'));
    }

    #[test]
    fn rsync_transport_always_disables_pty() {
        let runner = Arc::new(ScriptedRunner {
            responses: Mutex::new(Vec::new()),
            calls: Mutex::new(Vec::new()),
        });
        let session = SshSession::with_runner("vps", runner).unwrap();
        let transport = session.rsync_transport();
        assert!(transport.starts_with("ssh -T -o RequestTTY=no "));
        assert!(transport.contains("ConnectTimeout=15"));
    }

    #[test]
    fn unattended_session_caps_retries_and_uses_shorter_connect_timeout() {
        let runner = Arc::new(ScriptedRunner {
            responses: Mutex::new(vec![
                CmdOutput {
                    exit_code: 255,
                    stdout: String::new(),
                    stderr: "ssh: connect to host vps port 22: Connection timed out\n".to_string(),
                },
                CmdOutput {
                    exit_code: 255,
                    stdout: String::new(),
                    stderr: "ssh: connect to host vps port 22: Connection timed out\n".to_string(),
                },
                CmdOutput {
                    exit_code: 0,
                    stdout: "should never reach attempt 3\n".to_string(),
                    stderr: String::new(),
                },
            ]),
            calls: Mutex::new(Vec::new()),
        });
        let session =
            SshSession::with_unattended_runner("vps.example.com", runner.clone()).unwrap();
        assert!(session.run_remote("echo ok", None).is_err());
        let calls = runner.calls.lock().unwrap();
        assert_eq!(calls.len(), UNATTENDED_MAX_ATTEMPTS);
        for (_, args) in calls.iter() {
            assert!(
                args.windows(2).any(|p| p == ["-o", "ConnectTimeout=10"]),
                "expected ConnectTimeout=10 in {args:?}"
            );
            assert!(
                args.windows(2).any(|p| p == ["-o", "ConnectionAttempts=1"]),
                "expected ConnectionAttempts=1 in {args:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn unattended_runner_kills_and_reaps_timed_out_subprocess() {
        let runner = SanitizedCmdRunner {
            env_remove: Vec::new(),
            timeout: Some(Duration::from_millis(150)),
        };
        let started = Instant::now();
        let err = runner
            .run("sh", &["-c".into(), "sleep 10".into()], None)
            .unwrap_err();
        assert!(err.contains("timed out"), "unexpected err: {err}");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "bounded timeout took too long: {:?}",
            started.elapsed()
        );

        // Even if the direct child exits immediately while a descendant retains stdout/stderr
        // pipe descriptors, bounded pipe draining must still return within the deadline.
        let started2 = Instant::now();
        let err2 = runner
            .run("sh", &["-c".into(), "sleep 5 & exit 0".into()], None)
            .unwrap_err();
        assert!(err2.contains("timed out"), "unexpected err2: {err2}");
        assert!(
            started2.elapsed() < Duration::from_secs(2),
            "pipe drain exceeded deadline: {:?}",
            started2.elapsed()
        );
    }
}
