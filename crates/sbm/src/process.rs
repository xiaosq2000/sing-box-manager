use std::io::{self, Read, Write};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

pub(crate) struct BoundedOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub(crate) fn run_bounded(
    mut cmd: Command,
    stdin_data: Option<&[u8]>,
    timeout: Option<Duration>,
    max_output_bytes: Option<usize>,
    label: &str,
) -> Result<BoundedOutput, String> {
    let mut child = cmd
        .stdin(if stdin_data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("spawn {}: {err}", cmd.get_program().to_string_lossy()))?;
    let deadline = Deadline {
        start: Instant::now(),
        timeout,
        label,
    };
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let out = pipe_task(move || capture(stdout, max_output_bytes));
    let err = pipe_task(move || capture(stderr, max_output_bytes));
    let input = stdin_data.map(|data| {
        let mut stdin = child.stdin.take().expect("piped stdin");
        let data = data.to_vec();
        pipe_task(move || stdin.write_all(&data))
    });

    let status = deadline.wait(&mut child).inspect_err(|_| {
        let _ = child.kill();
        let _ = child.wait();
    })?;
    // A failed command's diagnostics take precedence over an unfinished write.
    if status.success()
        && let Some(input) = input
        && let Err(e) = deadline.recv(input)?
    {
        return Err(format!("write stdin to {label}: {e}"));
    }
    let read_error = |e| format!("{label} read failed: {e}");
    Ok(BoundedOutput {
        exit_code: status.code().unwrap_or(-1),
        stdout: deadline.recv(out)?.map_err(read_error)?,
        stderr: deadline.recv(err)?.map_err(read_error)?,
    })
}

fn capture(mut pipe: impl Read, cap: Option<usize>) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    if let Some(cap) = cap {
        pipe.by_ref().take(cap as u64).read_to_end(&mut bytes)?;
        io::copy(&mut pipe, &mut io::sink())?;
    } else {
        pipe.read_to_end(&mut bytes)?;
    }
    Ok(bytes)
}

// Joining a worker could block indefinitely if a descendant inherited the pipe.
fn pipe_task<T: Send + 'static>(task: impl FnOnce() -> T + Send + 'static) -> Receiver<T> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(task());
    });
    rx
}

struct Deadline<'a> {
    start: Instant,
    timeout: Option<Duration>,
    label: &'a str,
}

impl Deadline<'_> {
    fn timed_out(&self, limit: Duration) -> String {
        format!("{} timed out after {}s", self.label, limit.as_secs_f64())
    }

    fn wait(&self, child: &mut Child) -> Result<ExitStatus, String> {
        let failed = |e| format!("{} wait failed: {e}", self.label);
        let Some(limit) = self.timeout else {
            return child.wait().map_err(failed);
        };
        loop {
            if let Some(status) = child.try_wait().map_err(failed)? {
                return Ok(status);
            }
            let remaining = limit.saturating_sub(self.start.elapsed());
            if remaining.is_zero() {
                return Err(self.timed_out(limit));
            }
            thread::sleep(remaining.min(Duration::from_millis(20)));
        }
    }

    fn recv<T>(&self, rx: Receiver<T>) -> Result<T, String> {
        let disconnected = || format!("{} stream failed", self.label);
        let Some(limit) = self.timeout else {
            return rx.recv().map_err(|_| disconnected());
        };
        rx.recv_timeout(limit.saturating_sub(self.start.elapsed()))
            .map_err(|err| match err {
                RecvTimeoutError::Timeout => self.timed_out(limit),
                RecvTimeoutError::Disconnected => disconnected(),
            })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn shell(script: &str) -> Command {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", script]);
        cmd
    }

    #[test]
    fn captures_both_streams_and_exit_code() {
        let cmd = shell("printf out; printf err >&2; exit 7");
        let output = run_bounded(cmd, None, None, None, "fixture").unwrap();
        assert_eq!(output.exit_code, 7);
        assert_eq!(output.stdout, b"out");
        assert_eq!(output.stderr, b"err");
    }

    #[test]
    fn caps_each_stream_and_drains_the_remainder() {
        let cmd = shell("printf out; printf err >&2; tee /dev/stderr");
        let data = vec![b'x'; 4 * 1024 * 1024];
        let timeout = Some(Duration::from_secs(5));
        let output = run_bounded(cmd, Some(&data), timeout, Some(5), "fixture").unwrap();
        assert_eq!(output.exit_code, 0);
        assert_eq!(output.stdout, b"outxx");
        assert_eq!(output.stderr, b"errxx");
    }

    #[test]
    fn delivers_stdin_and_closes_it() {
        let data = b"hello\0world\xff";
        let timeout = Some(Duration::from_secs(5));
        let output = run_bounded(shell("cat"), Some(data), timeout, None, "fixture").unwrap();
        assert_eq!(output.stdout, data);
    }

    #[test]
    fn successful_child_closing_stdin_early_reports_write_error() {
        let data = vec![0; 4 * 1024 * 1024];
        let timeout = Some(Duration::from_secs(5));
        let cmd = shell("exec 0<&-; printf done");
        let err = run_bounded(cmd, Some(&data), timeout, None, "fixture")
            .err()
            .expect("truncated stdin must fail on exit-0 child");
        assert!(err.starts_with("write stdin to fixture:"), "got: {err}");
    }

    #[test]
    fn kills_and_reaps_hung_child() {
        let path = std::env::temp_dir().join(format!("sbm-child-{}", std::process::id()));
        let mut cmd = shell(r#"echo $$ > "$1"; exec sleep 5"#);
        cmd.arg("sh").arg(&path);
        let start = Instant::now();
        let timeout = Some(Duration::from_millis(300));
        let result = run_bounded(cmd, None, timeout, None, "fixture");
        assert_eq!(
            result.err().as_deref(),
            Some("fixture timed out after 0.3s")
        );
        assert!(start.elapsed() < Duration::from_secs(2));
        let pid = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        let pid = rustix::process::Pid::from_raw(pid.trim().parse().unwrap()).unwrap();
        assert_eq!(
            rustix::process::test_kill_process(pid),
            Err(rustix::io::Errno::SRCH)
        );
    }

    #[test]
    fn inherited_output_pipe_uses_remaining_child_budget() {
        let cmd = shell("sleep 0.6; sleep 3 & exit 0");
        let start = Instant::now();
        let result = run_bounded(cmd, None, Some(Duration::from_secs(1)), None, "fixture");
        assert_eq!(result.err().as_deref(), Some("fixture timed out after 1s"));
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn blocked_stdin_fails_success_but_preserves_nonzero_diagnostics() {
        let data = vec![0; 4 * 1024 * 1024];
        let timeout = Some(Duration::from_millis(300));
        let run = |code| {
            let cmd = shell(&format!(
                "exec 3<&0; sleep 3 <&3 >/dev/null 2>&1 & printf diagnostic >&2; exit {code}"
            ));
            run_bounded(cmd, Some(&data), timeout, None, "fixture")
        };
        assert_eq!(
            run(0).err().as_deref(),
            Some("fixture timed out after 0.3s")
        );
        let output = run(7).unwrap();
        assert_eq!(output.exit_code, 7);
        assert_eq!(output.stderr, b"diagnostic");
    }
}
