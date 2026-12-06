//! Password handoff through stdin and an inherited Unix descriptor.
#![cfg(unix)]

use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::{net::UnixStream, process::CommandExt};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::time::{Duration, Instant};

use ed25519_dalek::Verifier;
use konsensus_core::NodeId;

const PASSWORD: &str = "  Keychain-test-secret-é  ";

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

fn no_secret(bytes: &[u8]) {
    assert!(!String::from_utf8_lossy(bytes).contains(PASSWORD));
}

fn input(mut cmd: Command, password: &[u8], inherited: bool) -> Output {
    let (reader, mut writer) = UnixStream::pair().unwrap();
    writer.write_all(password).unwrap();
    drop(writer); // EOF is part of the handoff protocol.
    let fd = reader.as_raw_fd();
    if inherited {
        cmd.args(["--password-fd", "9"]).stdin(Stdio::null());
        // SAFETY: fd stays open through spawn; dup2 is async-signal-safe.
        unsafe {
            cmd.pre_exec(move || {
                if libc::dup2(fd, 9) == -1 || libc::fcntl(9, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    } else {
        cmd.args(["--password-fd", "0"])
            .stdin(Stdio::from(std::os::fd::OwnedFd::from(
                reader.try_clone().unwrap(),
            )));
    }
    let out = cmd.output().unwrap();
    no_secret(&out.stdout);
    no_secret(&out.stderr);
    if let Ok(secret) = std::str::from_utf8(password) {
        let secret = secret.trim_end_matches(['\r', '\n']);
        if !secret.is_empty() {
            assert!(!String::from_utf8_lossy(&out.stdout).contains(secret));
            assert!(!String::from_utf8_lossy(&out.stderr).contains(secret));
        }
    }
    out
}

fn init(dir: &Path, inherited: bool) -> Output {
    let mut cmd = bin();
    cmd.args(["init", "--non-interactive", "--tier", "light", "--dir"])
        .arg(dir);
    input(cmd, format!("{PASSWORD}\r\n").as_bytes(), inherited)
}

#[test]
fn empty_invalid_and_oversized_input_fail_before_creating_identity() {
    for password in [vec![], b"\r\n".to_vec(), vec![0xff], vec![b'x'; 4097]] {
        let dir = tempfile::tempdir().unwrap();
        let mut cmd = bin();
        cmd.args(["init", "--non-interactive", "--dir"])
            .arg(dir.path());
        let out = input(cmd, &password, false);
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("password"));
        assert!(!dir.path().join("mnemonic.txt").exists());
        assert!(!dir.path().join("mnemonic.enc").exists());
        assert!(!dir.path().join("NODE_INITIALIZED").exists());
    }
}

#[test]
fn closed_descriptor_fails_without_prompting() {
    for command in ["init", "start"] {
        let out = bin()
            .args([command, "--password-fd", "2147483647"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("cannot read password descriptor"));
    }
}

#[test]
fn init_encrypts_and_start_decrypts_from_a_single_handoff_without_logging_it() {
    for inherited in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let out = init(dir.path(), inherited);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(dir.path().join("mnemonic.enc").exists());
        assert!(!dir.path().join("mnemonic.txt").exists());
        let config_path = dir.path().join("konsensus.toml");
        let mut config: toml::Table = std::fs::read_to_string(&config_path)
            .unwrap()
            .parse()
            .unwrap();
        config["network"]["listen_addr"] = "127.0.0.1:0".into();
        let api_port = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        config["api"]["listen_addr"] = api_port.local_addr().unwrap().to_string().into();
        // This test is about the descriptor handoff and the local owner flag:
        // keep the owner's unattended setting (on in a fresh config) out of it.
        // Whether a socket pair qualifies for that setting differs by platform.
        config
            .entry("pairing")
            .or_insert_with(|| toml::Value::Table(Default::default()))
            .as_table_mut()
            .unwrap()
            .insert("unattended_device_approvals".into(), false.into());
        std::fs::write(&config_path, toml::to_string(&config).unwrap()).unwrap();

        let mut wrong = bin();
        wrong.args(["start", "--config"]).arg(&config_path);
        let out = input(wrong, b"wrong-password", inherited);
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("decryption failed"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );

        drop(api_port);
        // Reuse the same initialized data across starts. Removing the local
        // flag after an enabled start must return to descriptor refusal.
        for local_owner in [false, true, false] {
            // Redirect both output streams to a file so a child cannot block on a
            // full output pipe. A guard always kills/reaps it, including on panic.
            let output = tempfile::tempfile().unwrap();
            let (reader, mut writer) = UnixStream::pair().unwrap();
            writer.write_all(PASSWORD.as_bytes()).unwrap();
            drop(writer);
            let fd = reader.as_raw_fd();
            let mut cmd = bin();
            cmd.args(["start", "--config"]).arg(&config_path);
            if local_owner {
                cmd.arg("--local-owner-device");
            }
            if inherited {
                cmd.args(["--password-fd", "9"]).stdin(Stdio::null());
                // SAFETY: same descriptor handoff as in input(), before exec only.
                unsafe {
                    cmd.pre_exec(move || {
                        if libc::dup2(fd, 9) == -1 || libc::fcntl(9, libc::F_SETFD, 0) == -1 {
                            return Err(std::io::Error::last_os_error());
                        }
                        Ok(())
                    });
                }
            } else {
                cmd.args(["--password-fd", "0"])
                    .stdin(Stdio::from(std::os::fd::OwnedFd::from(
                        reader.try_clone().unwrap(),
                    )));
            }
            cmd.stdout(output.try_clone().unwrap())
                .stderr(output.try_clone().unwrap());
            struct Child(std::process::Child);
            impl Drop for Child {
                fn drop(&mut self) {
                    let _ = self.0.kill();
                    let _ = self.0.wait();
                }
            }
            let mut child = Child(cmd.spawn().unwrap());
            let deadline = Instant::now() + Duration::from_secs(45);
            loop {
                use std::os::unix::fs::FileExt;
                let mut bytes = vec![0; output.metadata().unwrap().len() as usize];
                output.read_exact_at(&mut bytes, 0).unwrap();
                no_secret(&bytes);
                let log = String::from_utf8_lossy(&bytes);
                if log.contains("API server listening") {
                    assert!(log.contains("node built"));
                    if local_owner {
                        assert!(log.contains("device approvals (Touch ID) enabled"), "{log}");
                        assert!(!log.contains("seed_password_not_typed"), "{log}");
                    } else {
                        assert!(log.contains("seed_password_not_typed"), "{log}");
                    }
                    assert!(!dir.path().join("control.sock").exists());
                    break;
                }
                assert!(child.0.try_wait().unwrap().is_none(), "node exited: {log}");
                assert!(Instant::now() < deadline, "startup timed out: {log}");
                std::thread::sleep(Duration::from_millis(50));
            }
            drop(child);
            no_secret(&std::fs::read(dir.path().join("node.log")).unwrap());
        }
    }
}

/// A timeout owns cleanup: no long-lived node is left behind after a failure.
fn wait_or_kill(child: &mut Child, timeout: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().expect("poll child exit") {
            return Some(status);
        }
        if Instant::now() >= deadline {
            child.kill().expect("kill timed-out child");
            child.wait().expect("reap killed child");
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn refusal_deadline_kills_and_reaps_a_child_that_keeps_running() {
    let mut child = Command::new("/bin/sleep").arg("120").spawn().unwrap();
    assert!(wait_or_kill(&mut child, Duration::ZERO).is_none());
    assert!(child.try_wait().unwrap().is_some(), "timed-out child was not reaped");
}

fn directory_snapshot(dir: &Path) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    let mut snapshot = std::collections::BTreeMap::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            snapshot.insert(path.clone(), Vec::new());
            snapshot.extend(directory_snapshot(&path));
        } else {
            snapshot.insert(path.clone(), std::fs::read(path).unwrap());
        }
    }
    snapshot
}

#[test]
fn local_owner_unavailable_verifier_refuses_start_without_writing_files() {
    for case in [
        "plaintext",
        "wrong-password",
        "plaintext-sibling",
        "unusable-seed",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let out = init(dir.path(), false);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let config_path = dir.path().join("konsensus.toml");
        let mut config: toml::Table = std::fs::read_to_string(&config_path)
            .unwrap()
            .parse()
            .unwrap();
        config["network"]["listen_addr"] = "127.0.0.1:0".into();
        // Validation requires distinct API/P2P port numbers. Keep this
        // OS-assigned port reserved: refusal must happen before any bind.
        let api_port = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        config["api"]["listen_addr"] = api_port.local_addr().unwrap().to_string().into();
        if matches!(case, "plaintext" | "plaintext-sibling") {
            std::fs::write(dir.path().join("mnemonic.txt"),
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about").unwrap();
        }
        if case == "plaintext" {
            config["identity"]["mnemonic_file"] =
                dir.path().join("mnemonic.txt").to_str().unwrap().into();
            std::fs::remove_file(dir.path().join("mnemonic.enc")).unwrap();
        } else if case == "unusable-seed" {
            std::fs::write(dir.path().join("mnemonic.enc"), b"invalid encrypted seed").unwrap();
        }
        std::fs::write(&config_path, toml::to_string(&config).unwrap()).unwrap();
        let before = directory_snapshot(dir.path());
        let output = tempfile::tempfile().unwrap();
        let mut child = bin()
            .args([
                "start",
                "--local-owner-device",
                "--password-fd",
                "0",
                "--config",
            ])
            .arg(&config_path)
            .stdin(Stdio::piped())
            .stdout(output.try_clone().unwrap())
            .stderr(output.try_clone().unwrap())
            .spawn()
            .unwrap();
        let password = if case == "wrong-password" {
            "wrong-password"
        } else {
            PASSWORD
        };
        child
            .stdin
            .take()
            .unwrap()
            .write_all(password.as_bytes())
            .unwrap();
        // EOF above completes the password handoff. Allow slow debug Argon2
        // under load, but a regression that starts the node must not hang CI.
        let status = wait_or_kill(&mut child, Duration::from_secs(120))
            .unwrap_or_else(|| panic!("{case}: node did not refuse startup within 120s; child killed and reaped"));
        drop(api_port);
        use std::os::unix::fs::FileExt;
        let mut bytes = vec![0; output.metadata().unwrap().len() as usize];
        output.read_exact_at(&mut bytes, 0).unwrap();
        no_secret(&bytes);
        let log = String::from_utf8_lossy(&bytes);
        assert!(!status.success(), "{case}: {log}");
        assert!(
            log.contains("--local-owner-device requires an available owner verifier"),
            "{case}: {log}"
        );
        assert_eq!(
            directory_snapshot(dir.path()),
            before,
            "{case}: refused startup wrote files"
        );
    }
}

const AUTH_CHALLENGE: &str =
    "bitsov-auth-v1:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff:1700000000";

fn node_id_from_init(stdout: &str) -> String {
    stdout
        .lines()
        .find_map(|line| line.trim().strip_prefix("Node ID:"))
        .expect("init prints the node id")
        .trim()
        .to_owned()
}

fn assert_owner_signature(node_id_hex: &str, challenge: &str, signature_hex: &str) {
    let node_id = NodeId::from_hex(node_id_hex).expect("node id hex");
    let key = node_id.to_verifying_key().expect("verifying key");
    let signature = ed25519_dalek::Signature::from_slice(
        &hex::decode(signature_hex.trim()).expect("hex signature"),
    )
    .expect("ed25519 signature");
    key.verify(challenge.as_bytes(), &signature)
        .expect("signature must verify for the initialized node");
}

fn sign_challenge(mnemonic: &Path, password: &[u8]) -> Output {
    let mut cmd = bin();
    cmd.args([
        "sign-challenge",
        "--mnemonic",
        mnemonic.to_str().unwrap(),
        "--challenge",
        AUTH_CHALLENGE,
    ]);
    // `input` supplies `--password-fd 0` and the password bytes.
    input(cmd, password, false)
}

#[test]
fn sign_challenge_encrypted_mnemonic_via_password_fd() {
    let dir = tempfile::tempdir().unwrap();
    let out = init(dir.path(), false);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let node_id = node_id_from_init(&String::from_utf8_lossy(&out.stdout));
    let mnemonic = dir.path().join("mnemonic.enc");
    assert!(mnemonic.is_file());
    assert!(!dir.path().join("mnemonic.txt").exists());

    let out = sign_challenge(&mnemonic, format!("{PASSWORD}\r\n").as_bytes());
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let signature = String::from_utf8(out.stdout).unwrap();
    assert_eq!(signature.trim().len(), 128, "{signature}");
    assert!(
        signature.trim().chars().all(|c| c.is_ascii_hexdigit()),
        "{signature}"
    );
    assert_owner_signature(&node_id, AUTH_CHALLENGE, signature.trim());
    assert!(!signature.to_lowercase().contains("abandon"));
}

#[test]
fn sign_challenge_wrong_password_fd_is_a_clear_error() {
    let dir = tempfile::tempdir().unwrap();
    let out = init(dir.path(), false);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mnemonic = dir.path().join("mnemonic.enc");
    let out = sign_challenge(&mnemonic, b"wrong-password\n");
    assert!(!out.status.success());
    assert_ne!(
        out.status.code(),
        Some(101),
        "wrong password must return an error, not panic"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("decryption failed"),
        "expected a decryption error, got {err}"
    );
    assert!(!err.contains("panicked at"), "{err}");
    assert!(out.stdout.is_empty(), "no signature on failure");
}

#[test]
fn sign_challenge_plaintext_mnemonic_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let out = bin()
        .args(["init", "--non-interactive", "--tier", "light", "--dir"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let node_id = node_id_from_init(&String::from_utf8_lossy(&out.stdout));
    let mnemonic = dir.path().join("mnemonic.txt");
    assert!(mnemonic.is_file());
    assert!(!dir.path().join("mnemonic.enc").exists());

    let out = bin()
        .args([
            "sign-challenge",
            "--mnemonic",
            mnemonic.to_str().unwrap(),
            "--challenge",
            AUTH_CHALLENGE,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let signature = String::from_utf8(out.stdout).unwrap();
    assert_eq!(signature.trim().len(), 128, "{signature}");
    assert_owner_signature(&node_id, AUTH_CHALLENGE, signature.trim());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !err.to_lowercase().contains("password"),
        "plaintext sign-challenge must not ask for a password: {err}"
    );
}

#[test]
fn sign_challenge_password_file_rejects_group_readable_mode() {
    let dir = tempfile::tempdir().unwrap();
    let mnemonic = dir.path().join("mnemonic.enc");
    std::fs::write(&mnemonic, b"unused").unwrap();
    let pw_path = dir.path().join("pw");
    std::fs::write(&pw_path, b"correct horse\n").unwrap();
    std::fs::set_permissions(&pw_path, std::fs::Permissions::from_mode(0o644)).unwrap();

    let out = bin()
        .args([
            "sign-challenge",
            "--mnemonic",
            mnemonic.to_str().unwrap(),
            "--challenge",
            AUTH_CHALLENGE,
            "--password-file",
            pw_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_ne!(out.status.code(), Some(101), "mode refusal must not panic");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("chmod 600"),
        "expected a permission error, got {err}"
    );
    assert!(!err.contains("panicked at"), "{err}");
    assert!(!err.contains("correct horse"), "{err}");
    assert!(out.stdout.is_empty(), "no signature on failure");
}

#[test]
fn sign_challenge_inherited_password_fd_3_decrypts() {
    let dir = tempfile::tempdir().unwrap();
    let out = init(dir.path(), false);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let node_id = node_id_from_init(&String::from_utf8_lossy(&out.stdout));
    let mnemonic = dir.path().join("mnemonic.enc");

    let (reader, mut writer) = UnixStream::pair().unwrap();
    writer
        .write_all(format!("{PASSWORD}\n").as_bytes())
        .unwrap();
    drop(writer);
    let fd = reader.as_raw_fd();
    let mut cmd = bin();
    cmd.args([
        "sign-challenge",
        "--mnemonic",
        mnemonic.to_str().unwrap(),
        "--challenge",
        AUTH_CHALLENGE,
        "--password-fd",
        "3",
    ])
    .stdin(Stdio::null());
    // SAFETY: fd stays open through spawn; dup2 and fcntl are async-signal-safe.
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(fd, 3) == -1 || libc::fcntl(3, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = cmd.output().unwrap();
    no_secret(&out.stdout);
    no_secret(&out.stderr);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let signature = String::from_utf8(out.stdout).unwrap();
    assert_eq!(signature.trim().len(), 128, "{signature}");
    assert_owner_signature(&node_id, AUTH_CHALLENGE, signature.trim());
}

#[test]
fn sign_challenge_password_fd_rejects_over_limit_input() {
    let dir = tempfile::tempdir().unwrap();
    let mnemonic = dir.path().join("mnemonic.enc");
    std::fs::write(&mnemonic, b"unused").unwrap();
    let mut cmd = bin();
    cmd.args([
        "sign-challenge",
        "--mnemonic",
        mnemonic.to_str().unwrap(),
        "--challenge",
        AUTH_CHALLENGE,
    ]);
    let out = input(cmd, &vec![b'x'; 4097], false);
    assert!(!out.status.success());
    assert_ne!(
        out.status.code(),
        Some(101),
        "over-limit input must not panic"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("password exceeds 4096 bytes"),
        "expected the size limit, got {err}"
    );
    assert!(!err.contains("panicked at"), "{err}");
    assert!(out.stdout.is_empty(), "no signature on failure");
}

#[test]
fn node_id_encrypted_password_sources_and_errors() {
    let dir = tempfile::tempdir().unwrap();
    let initialized = init(dir.path(), false);
    assert!(initialized.status.success());
    let expected = node_id_from_init(&String::from_utf8_lossy(&initialized.stdout));
    let mnemonic = dir.path().join("mnemonic.enc");
    let config = dir.path().join("konsensus.toml");
    let password_file = dir.path().join("password");
    std::fs::write(&password_file, format!("{PASSWORD}\n")).unwrap();
    std::fs::set_permissions(&password_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let before = directory_snapshot(dir.path());

    for path_flag in ["--mnemonic", "--config"] {
        let path = if path_flag == "--config" {
            &config
        } else {
            &mnemonic
        };
        for source in ["stdin", "inherited", "file"] {
            let mut cmd = bin();
            cmd.args(["node-id", path_flag]).arg(path);
            let out = match source {
                "stdin" | "inherited" => input(
                    cmd,
                    format!("{PASSWORD}\r\n").as_bytes(),
                    source == "inherited",
                ),
                "file" => cmd
                    .arg("--password-file")
                    .arg(&password_file)
                    .output()
                    .unwrap(),
                _ => unreachable!(),
            };
            assert!(
                out.status.success(),
                "{path_flag} {source}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(
                String::from_utf8_lossy(&out.stdout),
                format!("{expected}\n")
            );
            no_secret(&out.stderr);
        }
    }

    for password in [b"wrong-password\n".to_vec(), Vec::new(), vec![b'x'; 4097]] {
        let mut cmd = bin();
        cmd.args(["node-id", "--mnemonic"]).arg(&mnemonic);
        let out = input(cmd, &password, false);
        assert!(!out.status.success());
        assert_ne!(out.status.code(), Some(101));
        assert!(out.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("password")
                || String::from_utf8_lossy(&out.stderr).contains("decryption failed")
        );
    }
    let out = bin()
        .args(["node-id", "--mnemonic"])
        .arg(&mnemonic)
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "no terminal or password must fail closed"
    );
    assert!(out.stdout.is_empty());
    assert_eq!(directory_snapshot(dir.path()), before);
}

#[test]
fn node_id_plaintext_and_bip39_passphrase() {
    const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let dir = tempfile::tempdir().unwrap();
    let mnemonic = dir.path().join("mnemonic.txt");
    std::fs::write(&mnemonic, MNEMONIC).unwrap();
    for passphrase in ["", "separate BIP39 passphrase"] {
        let out = bin()
            .args(["node-id", "--mnemonic"])
            .arg(&mnemonic)
            .args(["--passphrase", passphrase, "--insecure-argv"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let expected = konsensus_core::NodeIdentity::from_mnemonic(MNEMONIC, passphrase).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!("{}\n", expected.node_id().to_hex())
        );
    }
}

#[test]
fn node_id_rejects_conflicting_password_sources() {
    for flags in [
        vec!["--password", "unused", "--password-file", "unused"],
        vec!["--password", "unused", "--password-fd", "0"],
        vec!["--password-file", "unused", "--password-fd", "0"],
    ] {
        let out = bin()
            .args(["node-id", "--mnemonic", "unused.enc"])
            .args(flags)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("cannot be used with"));
        assert!(out.stdout.is_empty());
    }
}

#[test]
fn whitelist_encrypted_backup_and_restore_accept_fd_and_file_without_opt_in() {
    let dir = tempfile::tempdir().unwrap();
    assert!(init(dir.path(), false).status.success());
    let config = dir.path().join("konsensus.toml");
    let backup = dir.path().join("whitelist.aes");
    let password_file = dir.path().join("password");
    std::fs::write(&password_file, PASSWORD).unwrap();
    std::fs::set_permissions(&password_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    for source in ["stdin", "inherited", "file"] {
        for operation in ["backup", "restore"] {
            let mut cmd = bin();
            cmd.args(["whitelist", operation, "--config"]).arg(&config);
            cmd.arg(if operation == "backup" {
                "--out"
            } else {
                "--from"
            })
            .arg(&backup);
            let out = if source == "file" {
                cmd.arg("--password-file")
                    .arg(&password_file)
                    .output()
                    .unwrap()
            } else {
                input(cmd, PASSWORD.as_bytes(), source == "inherited")
            };
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{operation} via {source}: {err}");
            assert!(
                !err.contains("deprecated") && !err.contains(PASSWORD),
                "{err}"
            );
            assert!(backup.is_file());
        }
    }
}

#[test]
fn bip39_passphrase_fd_preserves_identity_and_signature() {
    const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const PASSPHRASE: &str = "separate BIP39 passphrase";
    let dir = tempfile::tempdir().unwrap();
    let mnemonic = dir.path().join("mnemonic.txt");
    std::fs::write(&mnemonic, MNEMONIC).unwrap();
    let identity = konsensus_core::NodeIdentity::from_mnemonic(MNEMONIC, PASSPHRASE).unwrap();
    for operation in ["node-id", "sign-challenge"] {
        let mut cmd = bin();
        cmd.args([operation, "--mnemonic"])
            .arg(&mnemonic)
            .args(["--passphrase-fd", "0"]);
        if operation == "sign-challenge" {
            cmd.args(["--challenge", AUTH_CHALLENGE]);
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "{PASSPHRASE}").unwrap();
        let out = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{err}");
        assert!(!err.contains("deprecated") && !err.contains(PASSPHRASE));
        let result = String::from_utf8(out.stdout).unwrap();
        if operation == "node-id" {
            assert_eq!(result.trim(), identity.node_id().to_hex());
        } else {
            assert_owner_signature(&identity.node_id().to_hex(), AUTH_CHALLENGE, result.trim());
        }
    }
}
