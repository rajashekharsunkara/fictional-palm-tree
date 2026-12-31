use super::*;
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::termios::{
    tcgetattr, tcsetattr, LocalModes, OptionalActions, SpecialCodeIndex, Termios,
};
use std::{
    io::{self, IsTerminal},
    time::{Duration, Instant},
};

struct Restore(Termios);
impl Drop for Restore {
    fn drop(&mut self) {
        if tcsetattr(io::stdin(), OptionalActions::Flush, &self.0).is_err() {
            eprintln!("Could not restore terminal settings. Run stty sane.");
        }
    }
}

fn prompt(meta: &Capture, revision: u64, work: &str) -> Result<Option<String>> {
    let input = io::stdin();
    ensure!(
        input.is_terminal() && io::stderr().is_terminal(),
        "Local terminal required"
    );
    let prior = tcgetattr(&input)?;
    let mut quiet = prior.clone();
    // Return Ctrl-C as a line terminator so cancellation restores echo.
    quiet
        .local_modes
        .remove(LocalModes::ECHO | LocalModes::ISIG);
    quiet.local_modes.insert(LocalModes::ICANON);
    quiet.special_codes[SpecialCodeIndex::VEOL] = 3;
    let _restore = Restore(prior);
    tcsetattr(&input, OptionalActions::Flush, &quiet)?;
    eprintln!("Trial {} revision {revision}", meta.id);
    eprintln!("Selected {} only", meta.output);
    eprintln!("Copy SHA256 {work}");
    eprintln!("Provisional note stored locally until replaced or cleared. No permission granted. No secrets.");
    eprintln!("Enter goal (512 bytes, blank cancels)");
    let mut fds = [PollFd::new(&input, PollFlags::IN)];
    let timeout = Timespec {
        tv_sec: 120,
        tv_nsec: 0,
    };
    ensure!(poll(&mut fds, Some(&timeout))? == 1, "Expired trial prompt");
    let mut buf = [0; 514];
    let n = input.lock().read(&mut buf)?;
    let mut bytes = buf[..n].to_vec();
    if bytes.is_empty() || bytes == b"\n" || bytes.last() == Some(&3) {
        return Ok(None);
    }
    ensure!(
        bytes.pop() == Some(b'\n') && bytes.len() <= 512,
        "Invalid or oversized note"
    );
    let note = std::str::from_utf8(&bytes).ok().context("Invalid note")?;
    ensure!(
        !note.trim().is_empty()
            && !note.chars().any(char::is_control)
            && contains_secret(note).is_empty(),
        "Invalid or sensitive note"
    );
    Ok(Some(note.trim().to_owned()))
}

pub(super) fn update(dir: &Path, meta: &Capture, root: Option<PathBuf>, clear: bool) -> Result<()> {
    let lock = File::open(dir)?;
    lock.try_lock()
        .context("Close the trial session before changing its goal")?;
    let history = history(dir, meta).context("Legacy capture has no task history")?;
    let mut task = history.read()?;
    if clear {
        task.local_note = None;
        task.note_state = None;
    } else {
        let root = root.context("Missing original folder")?;
        let check_context = || -> Result<String> {
            let (bytes, source) = inspect(root.clone(), &meta.output)?;
            ensure!(
                source == task.source
                    && source.git != "unavailable"
                    && sha256_hex(&bytes) == task.baseline,
                "Original selection changed or unavailable"
            );
            current_hash(&dir.join("work"), validate_name(&meta.output)?)
        };
        let work = check_context()?;
        let start = Instant::now();
        let Some(answer) = prompt(meta, task.revision, &work)? else {
            eprintln!("Cancelled. No revision recorded.");
            return Ok(());
        };
        ensure!(
            check_context()? == work
                && history.read()?.encode()? == task.encode()?
                && start.elapsed() < Duration::from_secs(120),
            "Expired or changed trial"
        );
        task.local_note = Some(answer);
        task.note_state = Some(work);
    }
    task.revision = task.revision.checked_add(1).context("Revision overflow")?;
    history.save(&task)?;
    println!(
        "{}",
        serde_json::json!({"task":meta.id,"revision":task.revision,"goal":if clear {"unresolved"}else{"provisional"},"authority_granted":false})
    );
    Ok(())
}
