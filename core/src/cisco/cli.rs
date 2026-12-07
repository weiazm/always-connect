//! Process I/O and output parsing for the Cisco CLI.

use super::timeline::Outcome;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub struct RunResult {
    pub status: i32,
    pub output: String,
}

/// Runs the Cisco CLI to completion (stdout and stderr together),
/// streaming lines to `on_line` — prompts, which end without a newline
/// (": " or "] "), too. `on_start` gets the child's pid.
pub fn run(
    cli: &str,
    args: &[&str],
    input: Option<&str>,
    timeout: Duration,
    on_start: &mut dyn FnMut(u32),
    on_line: &mut dyn FnMut(&str),
) -> RunResult {
    run_interruptible(cli, args, input, timeout, on_start, on_line, &|| false)
}

fn run_interruptible(
    cli: &str,
    args: &[&str],
    input: Option<&str>,
    timeout: Duration,
    on_start: &mut dyn FnMut(u32),
    on_line: &mut dyn FnMut(&str),
    cancelled: &dyn Fn() -> bool,
) -> RunResult {
    run_observed(
        cli,
        args,
        input,
        timeout,
        on_start,
        on_line,
        cancelled,
        &mut |_| {},
        &mut |_| {},
    )
}

pub(super) fn run_observed(
    cli: &str,
    args: &[&str],
    input: Option<&str>,
    timeout: Duration,
    on_start: &mut dyn FnMut(u32),
    on_line: &mut dyn FnMut(&str),
    cancelled: &dyn Fn() -> bool,
    signal: &mut dyn FnMut(Outcome),
    on_tail: &mut dyn FnMut(&str),
) -> RunResult {
    let Ok((read_end, write_end)) = crate::child_io::pipe() else {
        return RunResult { status: -1, output: String::new() };
    };
    let Ok(err_end) = write_end.try_clone() else {
        return RunResult {
            status: -1,
            output: String::new(),
        };
    };
    let mut cmd = Command::new(cli);
    crate::reset_child_signals(&mut cmd);
    let child = crate::child_io::spawn(cmd
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::from(write_end))
        .stderr(Stdio::from(err_end)));
    // The command holds our copies of the pipe's write end: gone now, or
    // the CLI's exit would never read as end-of-output.
    drop(cmd);
    let Ok(mut child) = child else {
        return RunResult {
            status: -1,
            output: String::new(),
        };
    };
    on_start(child.id());
    if let Some(mut stdin) = child.stdin.take() {
        if let Some(input) = input {
            let _ = stdin.write_all(input.as_bytes());
        }
        // Dropped: closed, so a second prompt reads EOF.
    }
    let mut file = std::fs::File::from(read_end);
    let deadline = Instant::now() + timeout;
    let mut output: Vec<u8> = Vec::new();
    let mut pending: Vec<u8> = Vec::new();
    let mut buffer = [0u8; 4096];
    let mut killed = false;
    let mut kill_started = None;
    let mut forced = false;
    let mut exited = false;
    let mut output_closed = false;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if (left.is_zero() || cancelled()) && !killed {
            if left.is_zero() {
                signal(Outcome::Timeout);
            }
            let _ = unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
            signal(Outcome::Term);
            killed = true;
            kill_started = Some(Instant::now());
        }
        // A CLI ignoring TERM must not hold up the queued daemon disconnect.
        if !exited
            && !forced
            && kill_started.is_some_and(|at| at.elapsed() >= Duration::from_secs(2))
        {
            unsafe { libc::kill(child.id() as i32, libc::SIGKILL) };
            forced = true;
            signal(Outcome::Kill);
        }
        // The CLI's exit ends the run, as before, even if something it
        // started still holds the pipe: check it at least every 200 ms.
        if !exited && matches!(child.try_wait(), Ok(Some(_))) {
            exited = true;
            unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
        }
        if exited && output_closed {
            break;
        }
        let wait_ms = if exited {
            0
        } else if killed {
            200
        } else {
            left.as_millis().clamp(1, 200) as i32
        };
        let mut p = libc::pollfd {
            fd: if output_closed { -1 } else { file.as_raw_fd() },
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut p, 1, wait_ms) };
        if ready < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            output_closed = true;
            continue;
        }
        if ready == 0 {
            if exited {
                break; // drained
            }
            continue;
        }
        let n = match file.read(&mut buffer) {
            Ok(0) => {
                output_closed = true;
                signal(Outcome::OutputClosed);
                continue;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) if exited => break,
            Err(_) => {
                output_closed = true;
                continue;
            }
            Ok(n) => n,
        };
        output.extend_from_slice(&buffer[..n]);
        pending.extend_from_slice(&buffer[..n]);
        while let Some(i) = pending.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = pending.drain(..=i).collect();
            on_line(&String::from_utf8_lossy(&line[..line.len() - 1]));
        }
        if pending.ends_with(b": ") || pending.ends_with(b"] ") {
            on_line(&String::from_utf8_lossy(&pending));
            pending.clear();
        }
    }
    // Prompts and complete lines were consumed above. Only this undelivered
    // tail may be added to diagnostics; keep the control callback unchanged.
    if !pending.is_empty() {
        on_tail(&String::from_utf8_lossy(&pending));
    }
    let status = child.wait().ok().and_then(|s| s.code()).unwrap_or(-1);
    RunResult {
        status,
        output: String::from_utf8_lossy(&output).into_owned(),
    }
}

/// The last `>> state: X` the CLI printed.
pub fn parse_state(output: &str) -> Option<String> {
    output.lines().filter_map(|l| l.split_once(">> state: ").map(|(_, s)| s.trim().to_string())).last()
}

/// `vpn stats` "Server Address:" value, when it is an IP literal.
pub fn parse_server_address(stats: &str) -> Option<String> {
    stats.lines().filter(|l| l.contains("Server Address:")).find_map(|l| {
        let (_, value) = l.split_once(':')?;
        value.trim().parse::<IpAddr>().ok().map(|ip| ip.to_string())
    })
}

/// The last `>> error:` line, without the prefix.
pub fn last_error(output: &str) -> Option<String> {
    output.lines().filter_map(|l| l.split_once(">> error: ").map(|(_, e)| e.trim().to_string())).last()
}

/// The tunnel interface holding the default route, or None.
pub fn default_route_tunnel() -> Option<String> {
    crate::connections::default_route_interface().filter(|n| n.starts_with("utun"))
}
