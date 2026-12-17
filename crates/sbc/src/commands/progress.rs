//! Only explicit foreground commands construct an observer. The last owner
//! clears the line synchronously, including on cancellation or an early `?`.
use std::env;
use std::io::{self, IsTerminal, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sbc_core::portal::{ProgressObserver, TransferEvent};
use sbm_ui::{ColorPolicy, Spinner, display_width, locale_utf8, render_progress_bar};

fn enabled(json: bool, hint: Option<&str>, tty: bool) -> bool {
    !json
        && match hint {
            Some("0") => false,
            Some("1") => true,
            _ => tty,
        }
}

pub(crate) fn observer(json: bool) -> Option<ProgressObserver> {
    let hint = env::var("SBC_PROGRESS").ok();
    if !enabled(json, hint.as_deref(), io::stderr().is_terminal()) {
        return None;
    }
    let ascii = !locale_utf8(|k| env::var(k).ok())
        || env::var("TERM").as_deref() == Ok("dumb")
        || (cfg!(windows)
            && (hint.as_deref() == Some("1")
                || ColorPolicy::detect_stderr() == ColorPolicy::Disabled));
    let line = Arc::new(Mutex::new(Line {
        ascii,
        spinner: Spinner::new(ascii),
        label: String::new(),
        started: Instant::now(),
        received: 0,
        total: None,
        previous_width: 0,
    }));
    let ticking = line.clone();
    let task = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(90)).await;
            ticking.lock().unwrap().draw();
        }
    });
    let guard = Guard { line, task };
    Some(Arc::new(move |event| guard.update(event)))
}

struct Guard {
    line: Arc<Mutex<Line>>,
    task: tokio::task::JoinHandle<()>,
}

impl Guard {
    fn update(&self, event: TransferEvent) {
        self.line.lock().unwrap().update(event);
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.task.abort();
        let mut line = self.line.lock().unwrap();
        // A tick already waiting for the lock must not redraw after clearing.
        line.label.clear();
        if line.previous_width > 0 {
            line.write("", columns());
        }
    }
}

struct Line {
    ascii: bool,
    spinner: Spinner,
    label: String,
    started: Instant,
    received: u64,
    total: Option<u64>,
    previous_width: usize,
}

impl Line {
    fn update(&mut self, event: TransferEvent) {
        use TransferEvent::*;
        self.label = match event {
            Bytes { bytes_received, .. } => {
                self.received = bytes_received;
                return; // Coalesce body frames until the next tick.
            }
            Completed => {
                self.draw();
                self.label.clear();
                return;
            }
            Started {
                resource,
                total_bytes,
            } => {
                self.started = Instant::now();
                self.received = 0;
                self.total = total_bytes;
                self.label = format!("Downloading {resource}");
                self.draw();
                return;
            }
            FetchingSubscription => "Fetching subscription".into(),
            FetchingUsage => "Fetching usage".into(),
            FetchingManifest => "Fetching release manifest".into(),
            Verifying => "Verifying sing-box and rules".into(),
            Activating => "Starting service".into(),
            Retry {
                attempt,
                max_attempts,
                reason,
            } => format!("Retry {attempt}/{max_attempts}: {reason}"),
        };
        self.total = None;
        self.draw();
    }

    fn draw(&mut self) {
        if self.label.is_empty() {
            return;
        }
        let width = columns();
        let frame = if let Some(total) = self.total {
            let rate =
                (self.received as f64 / self.started.elapsed().as_secs_f64().max(0.001)) as u64;
            render_progress_bar(&self.label, self.received, total, rate, width, self.ascii)
        } else {
            self.spinner.render(&self.label, width)
        };
        self.write(&frame, width);
    }

    fn write(&mut self, frame: &str, columns: usize) {
        let width = display_width(frame);
        let padding = self.previous_width.min(columns).saturating_sub(width);
        let mut stderr = io::stderr().lock();
        let end = if frame.is_empty() { "\r" } else { "" };
        let _ = write!(stderr, "\r{frame}{:padding$}{end}", "");
        let _ = stderr.flush();
        self.previous_width = width;
    }
}

fn columns() -> usize {
    crossterm::terminal::size()
        .ok()
        .map(|(cols, _)| usize::from(cols))
        .or_else(|| env::var("COLUMNS").ok()?.parse().ok())
        .unwrap_or(80)
        .saturating_sub(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_hint_never_overrides_json() {
        for tty in [false, true] {
            assert_eq!(enabled(false, None, tty), tty);
            assert!(!enabled(false, Some("0"), tty));
            assert!(enabled(false, Some("1"), tty));
            assert!(!enabled(true, Some("1"), tty));
        }
    }
}
