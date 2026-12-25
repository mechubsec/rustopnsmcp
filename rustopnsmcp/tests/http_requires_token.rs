//! `--tokens-file` over streamable-http turns login on in the real binary.
//!
//! The server holds the one token store that login and the creator check both
//! read, so this also shows `main` handed it over.
#![cfg(unix)]
#![allow(clippy::unwrap_used)]

use mecmcp_auth::{KnownNames, ScopeSet, TokenStoreFile};
use rustopnsmcp_core::tools::TOOL_NAMES;
use rustopnsmcp_core::write_limit::WriteLimit;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Kills the server on drop, so a failed assertion leaks no process.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn write_private(path: &Path, contents: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, contents).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// The HTTP status of an MCP `initialize`, or `None` while nothing listens.
fn initialize_status(port: u16, bearer: Option<&str>) -> Option<String> {
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}"#;
    let authorization = bearer.map_or_else(String::new, |secret| {
        format!("Authorization: Bearer {secret}\r\n")
    });
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        stream,
        "POST /mcp HTTP/1.0\r\nHost: localhost\r\n{authorization}\
         Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut head = [0u8; 12];
    stream.read_exact(&mut head).unwrap();
    Some(String::from_utf8_lossy(&head[9..]).into_owned())
}

/// The real binary serving HTTP with one issued token.
struct Running {
    server: Server,
    port: u16,
    tokens: PathBuf,
    secret: String,
    _dir: tempfile::TempDir,
}

/// Start the server and wait until it listens and refuses an anonymous caller.
fn start_with_one_token() -> Running {
    let dir = tempfile::tempdir().unwrap();
    let inventory = dir.path().join("devices.json");
    write_private(&inventory, r#"{"version":1,"devices":{}}"#);
    let tokens = dir.path().join("tokens.json");
    write_private(&tokens, r#"{"version":1,"tokens":[]}"#);
    let secret = TokenStoreFile::<WriteLimit>::add_with_options(
        &tokens,
        "caller",
        ScopeSet::Wildcard,
        ScopeSet::Wildcard,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        &KnownNames {
            devices: None,
            tools: TOOL_NAMES,
        },
    )
    .unwrap();

    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let server = Server(
        Command::new(env!("CARGO_BIN_EXE_rustopnsmcp"))
            .arg("--device-mapping")
            .arg(&inventory)
            .arg("--tokens-file")
            .arg(&tokens)
            .args(["--transport", "streamable-http"])
            .args(["--host", "127.0.0.1", "--port", &port.to_string()])
            .arg("--device-lease-dir")
            .arg(dir.path().join("leases"))
            .current_dir(dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );

    let deadline = Instant::now() + Duration::from_secs(15);
    let anonymous = loop {
        if let Some(status) = initialize_status(port, None) {
            break status;
        }
        assert!(Instant::now() < deadline, "server never listened");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(anonymous, "401");
    Running {
        server,
        port,
        tokens,
        secret: secret.expose_secret().to_owned(),
        _dir: dir,
    }
}

#[test]
fn a_request_needs_a_token_when_a_tokens_file_is_given() {
    let running = start_with_one_token();
    let authenticated = initialize_status(running.port, Some(running.secret.as_str()));
    assert_eq!(authenticated.as_deref(), Some("200"));
}

#[test]
fn a_revoked_token_is_refused_by_the_running_server() {
    let running = start_with_one_token();
    let bearer = running.secret.as_str();
    assert_eq!(
        initialize_status(running.port, Some(bearer)).as_deref(),
        Some("200")
    );

    let revoked = Command::new(env!("CARGO_BIN_EXE_rustopnsmcp"))
        .args(["token", "revoke", "--tokens-file"])
        .arg(&running.tokens)
        .args(["--name", "caller", "--server-pid"])
        .arg(running.server.0.id().to_string())
        .output()
        .unwrap();
    assert!(
        revoked.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&revoked.stderr)
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    while initialize_status(running.port, Some(bearer)).as_deref() != Some("401") {
        assert!(Instant::now() < deadline, "revoked token still accepted");
        std::thread::sleep(Duration::from_millis(100));
    }
}
