use std::fs;
use std::process::Command;

use tempfile::TempDir;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_code-companion")
}

fn run_service_print(args: &[&str], fake_home: &TempDir) -> std::process::Output {
    Command::new(bin_path())
        .args(args)
        .env("HOME", fake_home.path())
        .env("XDG_CONFIG_HOME", fake_home.path().join(".config"))
        .env("USERPROFILE", fake_home.path())
        .output()
        .expect("run code-companion service print")
}

fn assert_dir_empty(dir: &std::path::Path) {
    let entries: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert!(
        entries.is_empty(),
        "expected no filesystem side effects in {}, found {:?}",
        dir.display(),
        entries.iter().map(|e| e.path()).collect::<Vec<_>>()
    );
}

#[test]
fn service_print_all_oses_and_tunnels_with_zero_side_effects() {
    let ws = TempDir::new().unwrap();
    let fake_home = TempDir::new().unwrap();
    let root_str = ws.path().to_str().unwrap();

    for os in ["linux", "macos", "windows"] {
        for tunnel in ["none", "cloudflared", "ngrok"] {
            let out = run_service_print(
                &[
                    "service",
                    "print",
                    "--os",
                    os,
                    "--tunnel",
                    tunnel,
                    "--root",
                    root_str,
                    "--port",
                    "9090",
                ],
                &fake_home,
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                out.status.success(),
                "os={os} tunnel={tunnel} failed: {stderr}"
            );
            assert!(stdout.contains("9090"), "os={os} tunnel={tunnel}: {stdout}");

            match os {
                "linux" => {
                    assert!(stdout.contains("[Unit]"), "{stdout}");
                    assert!(stdout.contains("[Service]"), "{stdout}");
                    assert!(stdout.contains("[Install]"), "{stdout}");
                    assert!(stdout.contains("ExecStart="), "{stdout}");
                    assert!(stdout.contains("loginctl enable-linger"), "{stdout}");
                    assert!(stdout.contains("systemctl --user enable --now"), "{stdout}");
                    match tunnel {
                        "none" => assert!(!stdout.contains("code-companion-tunnel.service"), "{stdout}"),
                        "cloudflared" => {
                            assert!(stdout.contains("code-companion-tunnel.service"), "{stdout}");
                            assert!(stdout.contains("cloudflared tunnel"), "{stdout}");
                        }
                        "ngrok" => {
                            assert!(stdout.contains("code-companion-tunnel.service"), "{stdout}");
                            assert!(stdout.contains("--host-header=rewrite"), "{stdout}");
                            assert!(stdout.contains("ERR_NGROK_6024"), "{stdout}");
                            assert!(stdout.contains("cloudflared"), "{stdout}");
                        }
                        _ => unreachable!(),
                    }
                }
                "macos" => {
                    assert!(stdout.contains("<?xml version=\"1.0\""), "{stdout}");
                    assert!(stdout.contains("<plist version=\"1.0\">"), "{stdout}");
                    assert!(stdout.contains("dev.codecompanion.server"), "{stdout}");
                    assert!(stdout.contains("<key>ProgramArguments</key>"), "{stdout}");
                    assert!(stdout.contains("launchctl"), "{stdout}");
                    match tunnel {
                        "none" => assert!(!stdout.contains("dev.codecompanion.tunnel"), "{stdout}"),
                        "cloudflared" => {
                            assert!(stdout.contains("dev.codecompanion.tunnel"), "{stdout}");
                            assert!(stdout.contains("cloudflared"), "{stdout}");
                        }
                        "ngrok" => {
                            assert!(stdout.contains("dev.codecompanion.tunnel"), "{stdout}");
                            assert!(stdout.contains("--host-header=rewrite"), "{stdout}");
                            assert!(stdout.contains("ERR_NGROK_6024"), "{stdout}");
                            assert!(stdout.contains("cloudflared"), "{stdout}");
                        }
                        _ => unreachable!(),
                    }
                }
                "windows" => {
                    assert!(stdout.contains("Register-ScheduledTask"), "{stdout}");
                    assert!(stdout.contains("Unregister-ScheduledTask"), "{stdout}");
                    assert!(stdout.contains("CodeCompanionServer"), "{stdout}");
                    assert!(stdout.contains("Programs\\code-companion\\code-companion.exe"), "{stdout}");
                    match tunnel {
                        "none" => assert!(!stdout.contains("CodeCompanionTunnel"), "{stdout}"),
                        "cloudflared" => {
                            assert!(stdout.contains("CodeCompanionTunnel"), "{stdout}");
                            assert!(stdout.contains("cloudflared.exe"), "{stdout}");
                        }
                        "ngrok" => {
                            assert!(stdout.contains("CodeCompanionTunnel"), "{stdout}");
                            assert!(stdout.contains("--host-header=rewrite"), "{stdout}");
                            assert!(stdout.contains("ERR_NGROK_6024"), "{stdout}");
                            assert!(stdout.contains("cloudflared"), "{stdout}");
                        }
                        _ => unreachable!(),
                    }
                }
                _ => unreachable!(),
            }
        }
    }

    assert_dir_empty(ws.path());
    assert_dir_empty(fake_home.path());
}

#[test]
fn service_print_escapes_public_url_for_each_os_and_rejects_invalid_inputs() {
    let ws = TempDir::new().unwrap();
    let fake_home = TempDir::new().unwrap();
    let root_str = ws.path().to_str().unwrap();
    let special_url = "https://example.trycloudflare.com/a&b'c$d%20e";

    let linux = run_service_print(
        &[
            "service",
            "print",
            "--os",
            "linux",
            "--tunnel",
            "cloudflared",
            "--public-url",
            special_url,
            "--root",
            root_str,
        ],
        &fake_home,
    );
    assert!(linux.status.success(), "{}", String::from_utf8_lossy(&linux.stderr));
    let linux_out = String::from_utf8_lossy(&linux.stdout);
    assert!(
        linux_out.contains(r#"--public-url "https://example.trycloudflare.com/a&b'c$$d%%20e""#),
        "{linux_out}"
    );

    let macos = run_service_print(
        &[
            "service",
            "print",
            "--os",
            "macos",
            "--tunnel",
            "cloudflared",
            "--public-url",
            special_url,
            "--root",
            root_str,
        ],
        &fake_home,
    );
    assert!(macos.status.success(), "{}", String::from_utf8_lossy(&macos.stderr));
    let macos_out = String::from_utf8_lossy(&macos.stdout);
    assert!(
        macos_out.contains("<string>https://example.trycloudflare.com/a&amp;b&apos;c$d%20e</string>"),
        "{macos_out}"
    );
    assert!(!macos_out.contains("a&b'c"), "{macos_out}");

    let windows = run_service_print(
        &[
            "service",
            "print",
            "--os",
            "windows",
            "--tunnel",
            "ngrok",
            "--public-url",
            special_url,
            "--root",
            root_str,
        ],
        &fake_home,
    );
    assert!(
        windows.status.success(),
        "{}",
        String::from_utf8_lossy(&windows.stderr)
    );
    let win_out = String::from_utf8_lossy(&windows.stdout);
    assert!(
        win_out.contains(r#"$PublicUrlArg = '"https://example.trycloudflare.com/a&b''c$d%20e"'"#),
        "{win_out}"
    );

    // Reject invalid public URLs and port 0.
    for bad_args in [
        vec!["service", "print", "--os", "linux", "--public-url", "ftp://bad.example"],
        vec!["service", "print", "--os", "linux", "--public-url", "https://u:p@example.com"],
        vec!["service", "print", "--os", "linux", "--public-url", "https://example.com?x=1"],
        vec!["service", "print", "--os", "linux", "--public-url", "https://example.com\nExecStart=/bin/sh"],
        vec!["service", "print", "--os", "linux", "--port", "0"],
    ] {
        let out = run_service_print(&bad_args, &fake_home);
        assert!(
            !out.status.success(),
            "expected failure for args {bad_args:?}, got stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    assert_dir_empty(ws.path());
    assert_dir_empty(fake_home.path());
}
