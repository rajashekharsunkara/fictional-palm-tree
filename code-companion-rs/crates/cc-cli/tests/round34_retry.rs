//! Exercise the actual stdio wire contract, including a fresh server per call.
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

#[test]
fn guarded_trial_rejects_stale_operation_after_restart_and_undo() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    let config = temp.path().join("config");
    std::fs::create_dir_all(project.join("dist")).unwrap();
    let source = project.join("dist/result.txt");
    std::fs::write(&source, "initial").unwrap();
    let trial = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_code-companion"));
        cmd.current_dir(&project)
            .env("CODE_COMPANION_CONFIG_DIR", &config)
            .arg("trial");
        cmd
    };
    let creation = trial()
        .args([
            "create",
            "--root",
            ".",
            "--output",
            "dist/result.txt",
            "--require-operation-key",
        ])
        .output()
        .unwrap();
    if cfg!(target_os = "linux") {
        assert!(
            creation.status.success(),
            "{}",
            String::from_utf8_lossy(&creation.stderr)
        );
        let info: Value = serde_json::from_slice(&creation.stdout).unwrap();
        let id = info["capture"]["id"].as_str().unwrap();
        let file =
            std::path::Path::new(info["directory"].as_str().unwrap()).join("work/result.txt");
        let invoke = |tool: &str, key: Option<&str>| {
            let mut server = trial()
                .args(["serve", id])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut input = server.stdin.take().unwrap();
            let mut output = BufReader::new(server.stdout.take().unwrap()).lines();
            let init = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
                "protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"retry","version":"1"}}});
            writeln!(input, "{init}").unwrap();
            let ready: Value = serde_json::from_str(&output.next().unwrap().unwrap()).unwrap();
            assert_eq!(ready["id"], 1);
            assert!(ready["result"].is_object());
            writeln!(
                input,
                "{}",
                json!({"jsonrpc":"2.0","method":"notifications/initialized"})
            )
            .unwrap();
            let mut params = json!({"name":tool,"arguments":{"file_path":"result.txt"}});
            if tool == "write_file" {
                params["arguments"]["content"] = "intentional".into();
            }
            if let Some(key) = key {
                params["_meta"] = json!({"code-companion/operation":key});
            }
            // Deliberately reuse the same transport number across unrelated sessions.
            writeln!(
                input,
                "{}",
                json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":params})
            )
            .unwrap();
            let reply: Value = serde_json::from_str(&output.next().unwrap().unwrap()).unwrap();
            drop(input);
            assert!(server.wait().unwrap().success());
            assert_eq!(reply["id"], 2);
            assert!(reply["result"].is_object());
            reply["result"].clone()
        };
        let next = |result: Value| {
            assert_ne!(result["isError"], true, "{result}");
            result["_meta"]["code-companion/operation"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        let first = next(invoke("view_file", None));
        let undo = next(invoke("write_file", Some(&first)));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "intentional");
        let fresh = next(invoke("undo_last_edit", Some(&undo)));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "initial");
        let retry = invoke("write_file", Some(&first));
        assert_eq!(retry["isError"], true, "{retry}");
        assert!(retry["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("already used"));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "initial");
        assert_ne!(fresh, first);
        next(invoke("write_file", Some(&fresh)));
        assert_eq!(std::fs::read_to_string(file).unwrap(), "intentional");
    } else {
        assert!(!creation.status.success());
        assert!(String::from_utf8_lossy(&creation.stderr).contains("Linux with openat2"));
        assert!(!config.exists());
    }
    assert_eq!(std::fs::read_to_string(source).unwrap(), "initial");
}
