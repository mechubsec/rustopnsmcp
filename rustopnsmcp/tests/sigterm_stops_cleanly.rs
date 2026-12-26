//! SIGTERM ends the real binary with exit code 0 on both transports. Unix-only.
#![cfg(unix)]
#![allow(clippy::unwrap_used)]

use std::io::{BufRead as _, BufReader, Write as _};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// Kills the server on drop, so a failed assertion leaks no process.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn command(dir: &Path) -> Command {
    use std::os::unix::fs::PermissionsExt;
    let inventory = dir.join("devices.json");
    std::fs::write(&inventory, r#"{"version":1,"devices":{}}"#).unwrap();
    std::fs::set_permissions(&inventory, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_rustopnsmcp"));
    command
        .arg("--device-mapping")
        .arg(&inventory)
        .arg("--device-lease-dir")
        .arg(dir.join("leases"))
        .current_dir(dir)
        .stderr(Stdio::null());
    command
}

/// Send SIGTERM to this child only and wait a few seconds for it to end.
fn terminate(server: &mut Server) -> ExitStatus {
    let status = Command::new("kill")
        .args(["-TERM", &server.0.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = server.0.try_wait().unwrap() {
            return status;
        }
        assert!(Instant::now() < deadline, "still running after SIGTERM");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn the_http_server_exits_zero_on_sigterm() {
    let dir = tempfile::tempdir().unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut server = Server(
        command(dir.path())
            .args(["--transport", "streamable-http", "--allow-no-auth"])
            .args(["--host", "127.0.0.1", "--port", &port.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "never listened");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(terminate(&mut server).code(), Some(0));
}

#[test]
fn the_stdio_server_exits_zero_on_sigterm_with_stdin_open() {
    let dir = tempfile::tempdir().unwrap();
    let mut server = Server(
        command(dir.path())
            .args(["--transport", "stdio"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    // A reply proves the server is up; `stdin` stays open until the end.
    let mut stdin = server.0.stdin.take().unwrap();
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-06-18","capabilities":{{}},"clientInfo":{{"name":"test","version":"0"}}}}}}"#
    )
    .unwrap();
    let mut reply = String::new();
    BufReader::new(server.0.stdout.take().unwrap())
        .read_line(&mut reply)
        .unwrap();
    assert!(reply.contains("result"), "{reply}");
    assert_eq!(terminate(&mut server).code(), Some(0));
    drop(stdin);
}
