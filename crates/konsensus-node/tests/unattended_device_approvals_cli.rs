//! `[pairing] unattended_device_approvals` through the real `konsensus start`.
#![cfg(unix)]

use std::os::unix::fs::{FileExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const PASSWORD: &str = "unattended-test-password";

fn bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_konsensus"));
    // SAFETY: only an async-signal-safe syscall runs between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    cmd
}

struct Node {
    dir: tempfile::TempDir,
    config: std::path::PathBuf,
    password_file: std::path::PathBuf,
}

struct Child(std::process::Child);

impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn initialized_node() -> Node {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let mut init = bin()
        .args(["init", "--non-interactive", "--tier", "light", "--dir"])
        .arg(dir.path())
        .args(["--password-fd", "0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    init.stdin
        .take()
        .unwrap()
        .write_all(PASSWORD.as_bytes())
        .unwrap();
    assert!(init.wait().unwrap().success());
    assert!(dir.path().join("mnemonic.enc").exists());

    let config = dir.path().join("konsensus.toml");
    let mut toml_config: toml::Table = std::fs::read_to_string(&config).unwrap().parse().unwrap();
    toml_config["network"]["listen_addr"] = "127.0.0.1:0".into();
    let api_port = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    toml_config["api"]["listen_addr"] = api_port.local_addr().unwrap().to_string().into();
    std::fs::write(&config, toml::to_string(&toml_config).unwrap()).unwrap();

    let password_file = dir.path().join("pw");
    std::fs::write(&password_file, format!("{PASSWORD}\n")).unwrap();
    std::fs::set_permissions(&password_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    Node {
        dir,
        config,
        password_file,
    }
}

fn set_setting(config: &Path, on: bool) {
    let mut value: toml::Table = std::fs::read_to_string(config).unwrap().parse().unwrap();
    let table = &mut value;
    let pairing = table
        .entry("pairing")
        .or_insert_with(|| toml::Value::Table(Default::default()));
    pairing
        .as_table_mut()
        .unwrap()
        .insert("unattended_device_approvals".into(), on.into());
    std::fs::write(config, toml::to_string(&value).unwrap()).unwrap();
}

/// `start --password-file` until the API listens; see [`start_log_with`].
fn start_log(node: &Node) -> String {
    start_log_with(node, |cmd| {
        cmd.arg("--password-file")
            .arg(&node.password_file)
            .stdin(Stdio::null());
    })
}

/// Start until the API listens, kill the node, and return everything it printed.
fn start_log_with<Input>(
    node: &Node,
    password_input: impl FnOnce(&mut Command) -> Input,
) -> String {
    let output = tempfile::tempfile().unwrap();
    let mut cmd = bin();
    cmd.args(["start", "--config"]).arg(&node.config);
    let input_guard = password_input(&mut cmd);
    let mut child = Child(
        cmd.stdout(output.try_clone().unwrap())
            .stderr(output.try_clone().unwrap())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        let mut bytes = vec![0; output.metadata().unwrap().len() as usize];
        output.read_exact_at(&mut bytes, 0).unwrap();
        let log = String::from_utf8_lossy(&bytes).into_owned();
        assert!(!log.contains(PASSWORD), "password in output");
        if log.contains("API server listening") {
            drop(input_guard);
            return log;
        }
        assert!(child.0.try_wait().unwrap().is_none(), "node exited: {log}");
        assert!(Instant::now() < deadline, "startup timed out: {log}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn the_owner_setting_notice_is_on_stdout_when_logging_is_off_or_error() {
    for filter in ["off", "error"] {
        let node = initialized_node();
        set_setting(&node.config, true);
        let config: toml::Table = std::fs::read_to_string(&node.config)
            .unwrap()
            .parse()
            .unwrap();
        let api_addr = config["api"]["listen_addr"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let stdout = tempfile::tempfile().unwrap();
        let stderr = tempfile::tempfile().unwrap();
        let mut child = Child(
            bin()
                .args(["start", "--config"])
                .arg(&node.config)
                .arg("--password-file")
                .arg(&node.password_file)
                .env("RUST_LOG", filter)
                .stdin(Stdio::null())
                .stdout(stdout.try_clone().unwrap())
                .stderr(stderr.try_clone().unwrap())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(45);
        loop {
            assert!(child.0.try_wait().unwrap().is_none(), "node exited");
            if std::net::TcpStream::connect_timeout(&api_addr, Duration::from_millis(100)).is_ok() {
                break;
            }
            assert!(Instant::now() < deadline, "startup timed out");
            std::thread::sleep(Duration::from_millis(50));
        }
        drop(child);

        let mut bytes = vec![0; stdout.metadata().unwrap().len() as usize];
        stdout.read_exact_at(&mut bytes, 0).unwrap();
        let stdout = String::from_utf8_lossy(&bytes);
        assert!(
            stdout.contains("device approvals (Touch ID) enabled"),
            "RUST_LOG={filter}: {stdout}"
        );
        assert!(
            stdout.contains("owner_setting"),
            "RUST_LOG={filter}: {stdout}"
        );
        assert!(
            stdout.contains("unattended_device_approvals"),
            "RUST_LOG={filter}: {stdout}"
        );
        assert!(
            stdout.contains("the owner devices enrolled on this box are the approval root"),
            "RUST_LOG={filter}: {stdout}"
        );
        assert!(
            stdout.contains("pauses device approvals for 3 days"),
            "RUST_LOG={filter}: {stdout}"
        );
        assert!(
            stdout.contains("any program running as this OS user"),
            "RUST_LOG={filter}: {stdout}"
        );
        assert!(!stdout.contains(PASSWORD), "password in stdout");
        let mut bytes = vec![0; stderr.metadata().unwrap().len() as usize];
        stderr.read_exact_at(&mut bytes, 0).unwrap();
        assert!(
            !String::from_utf8_lossy(&bytes).contains(PASSWORD),
            "password in stderr"
        );
        assert!(!node.dir.path().join("control.sock").exists());
    }
}

#[test]
fn a_password_file_start_follows_the_owner_setting_and_says_which_mode_it_is_in() {
    let node = initialized_node();

    // A fresh init writes the setting on: the owner devices approve.
    let written = std::fs::read_to_string(&node.config).unwrap();
    assert!(written.contains("unattended_device_approvals = true"), "{written}");
    let log = start_log(&node);
    assert!(log.contains("device approvals (Touch ID) enabled"), "{log}");
    assert!(log.contains("owner_setting"), "{log}");

    // Without the line (an existing config): approvals off, the setting named
    // as the way on.
    let mut value: toml::Table = written.parse().unwrap();
    value["pairing"].as_table_mut().unwrap().remove("unattended_device_approvals");
    std::fs::write(&node.config, toml::to_string(&value).unwrap()).unwrap();
    let log = start_log(&node);
    assert!(log.contains("device approvals (Touch ID) are OFF"), "{log}");
    assert!(log.contains("seed_password_not_typed"), "{log}");
    assert!(log.contains("unattended_device_approvals"), "{log}");
    assert!(
        !log.contains("device approvals (Touch ID) enabled"),
        "{log}"
    );

    // Explicitly off is the same.
    set_setting(&node.config, false);
    let log = start_log(&node);
    assert!(log.contains("seed_password_not_typed"), "{log}");

    // On: enabled, the mode and the trade are stated, and no console appears.
    set_setting(&node.config, true);
    let log = start_log(&node);
    assert!(log.contains("device approvals (Touch ID) enabled"), "{log}");
    assert!(log.contains("owner_setting"), "{log}");
    assert!(
        log.contains("the owner devices enrolled on this box are the approval root"),
        "{log}"
    );
    assert!(!log.contains("seed_password_not_typed"), "{log}");
    assert!(!node.dir.path().join("control.sock").exists());
    assert!(!std::fs::read_to_string(node.dir.path().join("node.log"))
        .unwrap()
        .contains(PASSWORD));

    // Removing the setting returns to off on the same data.
    set_setting(&node.config, false);
    let log = start_log(&node);
    assert!(log.contains("seed_password_not_typed"), "{log}");
}

/// Stdin as `--password-fd 0`, over a socket pair holding the password.
fn descriptor_from_a_pipe(cmd: &mut Command) -> std::os::unix::net::UnixStream {
    use std::io::Write;
    let (reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
    writer.write_all(PASSWORD.as_bytes()).unwrap();
    writer.shutdown(std::net::Shutdown::Write).unwrap();
    cmd.args(["--password-fd", "0"])
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(reader)));
    writer
}

#[test]
fn a_descriptor_start_follows_the_setting_and_refuses_a_too_open_redirected_file() {
    let node = initialized_node();
    set_setting(&node.config, false);
    let log = start_log_with(&node, descriptor_from_a_pipe);
    assert!(log.contains("seed_password_not_typed"), "{log}");
    assert!(
        !log.contains("device approvals (Touch ID) enabled"),
        "{log}"
    );

    set_setting(&node.config, true);
    let log = start_log_with(&node, descriptor_from_a_pipe);
    assert!(log.contains("device approvals (Touch ID) enabled"), "{log}");
    assert!(log.contains("owner_setting"), "{log}");

    // The same password, redirected from a file: its mode decides.
    for (mode, enabled) in [(0o640, false), (0o600, true)] {
        std::fs::set_permissions(&node.password_file, std::fs::Permissions::from_mode(mode))
            .unwrap();
        let file = std::fs::File::open(&node.password_file).unwrap();
        let log = start_log_with(&node, |cmd| {
            cmd.args(["--password-fd", "0"]).stdin(file);
        });
        assert_eq!(
            log.contains("device approvals (Touch ID) enabled"),
            enabled,
            "{mode:o}: {log}"
        );
        if !enabled {
            assert!(log.contains("is set but does not apply"), "{log}");
            assert!(log.contains("other OS users can read"), "{log}");
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn a_descriptor_with_a_dropped_peer_keeps_approvals_off_with_the_setting_on() {
    use std::io::Write;

    let node = initialized_node();
    set_setting(&node.config, true);
    let (reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
    writer.write_all(PASSWORD.as_bytes()).unwrap();
    drop(writer);
    // A child another test forks meanwhile holds a copy of the writer until it
    // execs, so dropping ours does not close the peer yet. Start the node only
    // once the peer is gone as the node checks it: no peer address.
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        use std::os::fd::AsRawFd;
        // SAFETY: an all-zero sockaddr_storage is a valid output buffer.
        let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of_val(&addr) as libc::socklen_t;
        // SAFETY: reader owns a valid socket descriptor; addr and len are
        // writable and len holds addr's size.
        let peer = unsafe {
            libc::getpeername(reader.as_raw_fd(), (&mut addr as *mut libc::sockaddr_storage).cast(), &mut len)
        };
        if peer != 0 {
            break;
        }
        assert!(Instant::now() < deadline, "the dropped peer never closed");
        std::thread::sleep(Duration::from_millis(10));
    }
    let log = start_log_with(&node, |cmd| {
        cmd.args(["--password-fd", "0"])
            .stdin(Stdio::from(std::os::fd::OwnedFd::from(reader)));
    });
    assert!(log.contains("seed_password_not_typed"), "{log}");
    assert!(log.contains("is set but does not apply"), "{log}");
    assert!(
        !log.contains("device approvals (Touch ID) enabled"),
        "{log}"
    );
}

#[test]
fn a_password_on_the_command_line_keeps_approvals_off_with_the_setting_on() {
    let node = initialized_node();
    set_setting(&node.config, true);
    let log = start_log_with(&node, |cmd| {
        cmd.args(["--insecure-argv", "--password", PASSWORD])
            .stdin(Stdio::null());
    });
    assert!(log.contains("seed_password_not_typed"), "{log}");
    assert!(log.contains("is set but does not apply"), "{log}");
    assert!(
        log.contains("--password puts the password on the command line"),
        "{log}"
    );
    assert!(
        !log.contains("device approvals (Touch ID) enabled"),
        "{log}"
    );
}

#[test]
fn a_hosted_box_keeps_approvals_off_and_says_why() {
    let node = initialized_node();
    set_setting(&node.config, true);
    let mut value: toml::Table = std::fs::read_to_string(&node.config)
        .unwrap()
        .parse()
        .unwrap();
    value["identity"]
        .as_table_mut()
        .unwrap()
        .insert("hosted".into(), true.into());
    std::fs::write(&node.config, toml::to_string(&value).unwrap()).unwrap();
    let log = start_log(&node);
    assert!(log.contains("seed_password_not_typed"), "{log}");
    assert!(log.contains("is set but does not apply"), "{log}");
    assert!(log.contains("run for someone else"), "{log}");
    assert!(
        !log.contains("device approvals (Touch ID) enabled"),
        "{log}"
    );
}

#[test]
fn a_too_open_password_file_is_refused_with_the_setting_on() {
    let node = initialized_node();
    set_setting(&node.config, true);
    for mode in [0o640, 0o604] {
        std::fs::set_permissions(&node.password_file, std::fs::Permissions::from_mode(mode))
            .unwrap();
        let out = bin()
            .args(["start", "--config"])
            .arg(&node.config)
            .arg("--password-file")
            .arg(&node.password_file)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(!out.status.success(), "{mode:o}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("readable by its owner only"), "{stderr}");
        assert!(!stderr.contains(PASSWORD));
    }
}

#[test]
fn a_wrong_password_in_the_file_starts_nothing() {
    let node = initialized_node();
    set_setting(&node.config, true);
    std::fs::write(&node.password_file, "not-the-password\n").unwrap();
    let out = bin()
        .args(["start", "--config"])
        .arg(&node.config)
        .arg("--password-file")
        .arg(&node.password_file)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!out.status.success());
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !all.contains("device approvals (Touch ID) enabled"),
        "{all}"
    );
    assert!(!all.contains("not-the-password"), "{all}");
}
