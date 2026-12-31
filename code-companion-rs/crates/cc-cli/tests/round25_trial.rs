//! Linux uses kernel-enforced, no-link file capture. Other systems must refuse
//! the experimental command before creating state.
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_code-companion");

#[cfg(not(target_os = "linux"))]
#[test]
fn unsupported_trial_reports_linux_requirement_without_creating_state() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("config");
    for args in [
        vec!["create", "--root", ".", "--output", "dist/test.js"],
        vec!["serve", "missing"],
        vec!["reset", "missing"],
    ] {
        let out = Command::new(BIN)
            .arg("trial")
            .args(args)
            .env(cc_core::CONFIG_DIR_ENV, &state)
            .current_dir(temp.path())
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("Linux with openat2"));
        assert!(!state.exists());
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use serde_json::{json, Value};
    use std::fs;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};
    use std::process::{Child, ChildStdout, Stdio};
    use tempfile::TempDir;

    const BEFORE: &str = "const title = 'local';\n";
    const AFTER: &str = "const title = 'candidate';\n";

    struct Case {
        _temp: TempDir,
        source: PathBuf,
        config: PathBuf,
    }
    impl Case {
        fn new() -> Self {
            let temp = tempfile::tempdir().unwrap();
            let source = temp.path().join("repo");
            let config = temp.path().join("cfg");
            fs::create_dir_all(source.join("dist")).unwrap();
            fs::write(source.join("dist/main.js"), BEFORE).unwrap();
            fs::write(source.join("dist/unselected.js"), "other file").unwrap();
            Self {
                _temp: temp,
                source,
                config,
            }
        }
        fn command(&self) -> Command {
            let mut cmd = Command::new(BIN);
            cmd.env(cc_core::CONFIG_DIR_ENV, &self.config)
                .arg("trial")
                .current_dir(&self.source);
            cmd
        }
        fn capture(&self, file: &str) -> std::process::Output {
            self.command()
                .args(["create", "--root", ".", "--output", file])
                .output()
                .unwrap()
        }
        fn start(&self) -> (String, PathBuf) {
            let r = self.capture("dist/main.js");
            assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
            let info: Value = serde_json::from_slice(&r.stdout).unwrap();
            let dir = PathBuf::from(info["directory"].as_str().unwrap());
            assert_eq!(info["verified_behavior"], false);
            assert_eq!(
                info["capture"]["sha256"],
                cc_storage::sha256_hex(BEFORE.as_bytes())
            );
            assert_eq!(fs::read_dir(dir.join("work")).unwrap().count(), 1);
            assert_eq!(
                fs::read_to_string(dir.join("work/main.js")).unwrap(),
                BEFORE
            );
            (info["capture"]["id"].as_str().unwrap().to_owned(), dir)
        }
        fn serve(&self, id: &str) -> Client {
            let mut child = self
                .command()
                .args(["serve", id])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap();
            let reader = BufReader::new(child.stdout.take().unwrap());
            let mut c = Client {
                child,
                reader,
                next: 0,
            };
            let result=c.ask("initialize",json!({"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"trial-test","version":"1"}}));
            assert!(result["instructions"].as_str().unwrap().contains("main.js"));
            c.send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
            c
        }
        fn unchanged(&self) {
            assert_eq!(
                fs::read_to_string(self.source.join("dist/main.js")).unwrap(),
                BEFORE
            );
            assert_eq!(fs::read_dir(&self.source).unwrap().count(), 1);
            assert_eq!(
                fs::read_to_string(self.source.join("dist/unselected.js")).unwrap(),
                "other file"
            );
        }
    }
    struct Client {
        child: Child,
        reader: BufReader<ChildStdout>,
        next: u64,
    }
    impl Client {
        fn send(&mut self, msg: Value) {
            writeln!(self.child.stdin.as_mut().unwrap(), "{msg}").unwrap();
        }
        fn ask(&mut self, method: &str, params: Value) -> Value {
            self.next += 1;
            self.send(json!({"jsonrpc":"2.0","id":self.next,"method":method,"params":params}));
            let mut line = String::new();
            assert_ne!(
                self.reader.read_line(&mut line).unwrap(),
                0,
                "server exited"
            );
            let r: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(r["id"], self.next);
            assert!(r["result"].is_object(), "{r}");
            r["result"].clone()
        }
        fn call(&mut self, name: &str, args: Value, error: bool) -> String {
            let response = self.ask("tools/call", json!({"name":name,"arguments":args}));
            assert_eq!(
                response["isError"].as_bool().unwrap_or(false),
                error,
                "{response}"
            );
            response["content"][0]["text"].as_str().unwrap().to_owned()
        }
        fn write(&mut self) {
            self.call(
                "write_file",
                json!({"file_path":"main.js","content":AFTER}),
                false,
            );
        }
        fn undo(&mut self, error: bool) -> String {
            self.call("undo_last_edit", json!({"file_path":"main.js"}), error)
        }
    }
    impl Drop for Client {
        fn drop(&mut self) {
            let _ = self.child.kill();
            self.child.wait().unwrap();
        }
    }

    #[test]
    fn restart_undo_and_reset_keep_source_and_old_copy() {
        let c = Case::new();
        let (id, dir) = c.start();
        let file = dir.join("work/main.js");
        c.serve(&id).write();
        assert_eq!(fs::read_to_string(&file).unwrap(), AFTER);
        let reset = c.command().args(["reset", &id]).output().unwrap();
        assert!(reset.status.success());
        let new: Value = serde_json::from_slice(&reset.stdout).unwrap();
        assert_ne!(new["capture"]["id"], id);
        assert_eq!(
            fs::read_to_string(Path::new(new["directory"].as_str().unwrap()).join("work/main.js"))
                .unwrap(),
            BEFORE
        );
        assert_eq!(fs::read_to_string(&file).unwrap(), AFTER);
        c.serve(&id).undo(false);
        assert_eq!(fs::read_to_string(file).unwrap(), BEFORE);
        c.unchanged();
    }

    #[test]
    fn late_writes_to_displaced_files_survive_write_and_both_undo_paths() {
        for route in ["write", "undo", "restart"] {
            let c = Case::new();
            let (id, dir) = c.start();
            let file = dir.join("work/main.js");
            let mut client = c.serve(&id);
            if route != "write" {
                client.write();
                if route == "restart" {
                    drop(client);
                    client = c.serve(&id);
                }
            }
            let mut writer = fs::OpenOptions::new().append(true).open(&file).unwrap();
            let (prior, installed) = if route == "write" {
                client.write();
                (BEFORE, AFTER)
            } else {
                client.undo(false);
                (AFTER, BEFORE)
            };
            writer.write_all(b"// independent edit").unwrap();
            drop(writer);
            drop(client);
            assert_eq!(fs::read_to_string(&file).unwrap(), installed);
            let preserved = format!("{prior}// independent edit");
            assert!(fs::read_dir(dir.join("versions"))
                .unwrap()
                .any(|entry| fs::read_to_string(entry.unwrap().path()).unwrap() == preserved));
            let report = c.command().args(["status", &id]).output().unwrap();
            assert!(report.status.success());
            let value: Value = serde_json::from_slice(&report.stdout).unwrap();
            assert_eq!(value["history"], "incomplete");
            let reopen = c.command().args(["serve", &id]).output().unwrap();
            assert!(!reopen.status.success());
            assert!(String::from_utf8_lossy(&reopen.stderr).contains("versions"));
            c.unchanged();
        }
    }

    #[test]
    fn conflicting_writer_and_duplicate_serve_refused() {
        let c = Case::new();
        let (id, dir) = c.start();
        let mut cli = c.serve(&id);
        let second = c.command().args(["serve", &id]).output().unwrap();
        assert!(
            !second.status.success()
                && String::from_utf8_lossy(&second.stderr).contains("exclusive")
        );
        cli.write();
        drop(cli);
        let file = dir.join("work/main.js");
        fs::write(&file, "later owner bytes").unwrap();
        let mut cli = c.serve(&id);
        assert!(cli.undo(true).contains("modified externally"));
        cli.call(
            "write_file",
            json!({"file_path":"main.js","content":"overwrite"}),
            true,
        );
        assert_eq!(fs::read_to_string(&file).unwrap(), "later owner bytes");
        c.unchanged();
    }

    #[test]
    fn selection_and_command_boundaries_enforced() {
        let c = Case::new();
        let (id, dir) = c.start();
        let mut cli = c.serve(&id);
        let tools = cli.ask("tools/list", json!({}));
        let names: std::collections::BTreeSet<_> = tools["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["view_file", "write_file", "undo_last_edit"].into());
        assert!(cli
            .call("view_file", json!({"file_path":"main.js"}), false)
            .contains("local"));
        for (name, args) in [
            ("write_file", json!({"file_path":"other.js","content":"no"})),
            ("view_file", json!({"file_path":"../original"})),
            ("undo_last_edit", json!({})),
            ("run_command", json!({"command":"echo test"})),
            ("switch_workspace", json!({"folder_path":"."})),
            (
                "write_file",
                json!({"file_path":"main.js","content":format!("sk-proj-{}","a".repeat(32))}),
            ),
        ] {
            assert!(cli.call(name, args, true).contains("Security Block"));
        }
        assert!(!dir.join("work/other.js").exists());
        assert_eq!(
            fs::read_to_string(dir.join("work/main.js")).unwrap(),
            BEFORE
        );
        c.unchanged();
    }

    #[test]
    fn invalid_capture_is_non_destructive() {
        let c = Case::new();
        let output = c.source.join("dist");
        fs::write(output.join("large.js"), vec![b'a'; 1024 * 1024 + 1]).unwrap();
        fs::write(output.join("binary.js"), b"foo\0bar").unwrap();
        fs::write(
            output.join("secret.js"),
            format!("sk-proj-{}", "a".repeat(32)),
        )
        .unwrap();
        fs::write(output.join(".env.js"), "no").unwrap();
        fs::hard_link(output.join("unselected.js"), output.join("hard.js")).unwrap();
        symlink("main.js", output.join("alias.js")).unwrap();
        symlink(".", output.join("link")).unwrap();
        fs::create_dir(output.join("nested")).unwrap();
        fs::write(output.join("nested/.git"), "gitdir: ../elsewhere").unwrap();
        fs::write(output.join("nested/main.js"), BEFORE).unwrap();
        for file in [
            "dist/nested/main.js",
            "dist/large.js",
            "dist/binary.js",
            "dist/secret.js",
            "dist/.env.js",
            "dist/hard.js",
            "dist/alias.js",
            "dist/link/main.js",
            "dist/../dist/main.js",
            "main.js",
        ] {
            let r = c.capture(file);
            assert!(!r.status.success(), "{file}");
            assert!(!c.config.exists());
        }
        let r = c
            .command()
            .env(cc_core::CONFIG_DIR_ENV, c.source.join("bad"))
            .args(["create", "--root", ".", "--output", "dist/main.js"])
            .output()
            .unwrap();
        assert!(!r.status.success() && !c.source.join("bad").exists());
        c.unchanged();
    }

    #[test]
    fn wrong_checkpoint_cannot_replace_work_even_with_valid_journal_hashes() {
        let c = Case::new();
        let (id, dir) = c.start();
        c.serve(&id).write();
        let work = dir.join("work");
        let wrong = cc_storage::CheckpointManager::new(&work)
            .unwrap()
            .create_checkpoint("candidate", None, true)
            .unwrap()
            .unwrap();
        let journal = work.join(".code-companion/undo_journal.json");
        let mut records: Value = serde_json::from_slice(&fs::read(&journal).unwrap()).unwrap();
        records["records"][0]["checkpoint_id"] = json!(wrong.id);
        fs::write(journal, serde_json::to_vec(&records).unwrap()).unwrap();
        assert!(c
            .serve(&id)
            .undo(true)
            .contains("checkpoint does not match"));
        assert_eq!(fs::read_to_string(work.join("main.js")).unwrap(), AFTER);
        c.unchanged();
    }

    #[test]
    fn restrictive_profile_and_repository_storage_are_refused() {
        let c = Case::new();
        let out = Command::new(BIN)
            .env(cc_core::CONFIG_DIR_ENV, &c.config)
            .current_dir(&c.source)
            .args([
                "--profile",
                "read-only",
                "trial",
                "create",
                "--root",
                ".",
                "--output",
                "dist/main.js",
            ])
            .output()
            .unwrap();
        assert!(!out.status.success() && !c.config.exists());
        fs::create_dir_all(c.config.join(".git")).unwrap();
        assert!(!c.capture("dist/main.js").status.success());
        assert!(!c.config.join("trials").exists());
        c.unchanged();
    }

    #[test]
    fn damaged_snapshot_and_replaced_work_file_are_refused() {
        let c = Case::new();
        let (id, dir) = c.start();
        fs::write(dir.join("original"), "corrupted").unwrap();
        for action in ["serve", "reset"] {
            let r = c.command().args([action, &id]).output().unwrap();
            assert!(!r.status.success() && String::from_utf8_lossy(&r.stderr).contains("mismatch"));
        }
        let (id, dir) = c.start();
        let file = dir.join("work/main.js");
        fs::rename(&file, dir.join("previous")).unwrap();
        symlink(c.source.join("dist/main.js"), file).unwrap();
        assert!(!c
            .command()
            .args(["serve", &id])
            .output()
            .unwrap()
            .status
            .success());
        c.unchanged();
    }
}
