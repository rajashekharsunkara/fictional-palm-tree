//! Standalone HTML report renderer for [`ActivityLedger`].

use std::fmt::Write as _;
use std::path::Path;

use crate::ledger::{ChainVerifyError, EntryStatus, LedgerEntry};

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn short_hash(hash: &str) -> &str {
    if hash.len() > 12 {
        &hash[..12]
    } else {
        hash
    }
}

fn format_line_range(start: Option<usize>, end: Option<usize>) -> String {
    match (start, end) {
        (Some(s), Some(e)) => format!("L{s}-L{e}"),
        (Some(s), None) => format!("L{s}+"),
        (None, Some(e)) => format!("L1-L{e}"),
        (None, None) => "all".to_string(),
    }
}

pub(crate) fn render_html_document(
    workspace_root: &Path,
    entries: &[LedgerEntry],
    chain_status: &Result<usize, ChainVerifyError>,
    generated_at: &str,
) -> String {
    let total_actions = entries.len();
    let total_reads: usize = entries.iter().map(|e| e.files_read.len()).sum();
    let total_writes: usize = entries.iter().map(|e| e.files_written.len()).sum();
    let total_blocked = entries
        .iter()
        .filter(|e| e.status == EntryStatus::Blocked)
        .count();
    let total_errors = entries
        .iter()
        .filter(|e| e.status == EntryStatus::Error)
        .count();
    let total_scrubbed: usize = entries.iter().map(|e| e.secrets_scrubbed).sum();
    let total_tripwire_blocks = entries
        .iter()
        .filter(|e| {
            e.status == EntryStatus::Blocked
                && e.reason
                    .as_deref()
                    .is_some_and(|r| r.contains("secret_exfiltration_tripwire"))
        })
        .count();
    let total_undo_restores = entries
        .iter()
        .filter(|e| {
            e.status == EntryStatus::Allowed
                && (e.tool == "undo_last_edit"
                    || e.files_written.iter().any(|w| {
                        matches!(
                            w.operation.as_str(),
                            "undo"
                                | "undo_screenshot"
                                | "checkpoint_restore"
                                | "checkpoint_remove"
                                | "checkpoint_single_restore"
                                | "checkpoint_single_remove"
                        )
                    }))
        })
        .count();

    let badge_html = match chain_status {
        Ok(count) => format!(
            r#"<span class="badge badge-ok">VERIFIED ({count} entries)</span>"#
        ),
        Err(err) => format!(
            r#"<span class="badge badge-bad">TAMPERED: {}</span>"#,
            escape_html(&err.to_string())
        ),
    };

    let mut reads_rows = String::new();
    for entry in entries {
        for r in &entry.files_read {
            let _ = writeln!(
                reads_rows,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td><td><code>{}</code></td></tr>",
                escape_html(&entry.timestamp),
                escape_html(&entry.tool),
                escape_html(&entry.client_id),
                escape_html(&r.path),
                escape_html(&format_line_range(r.start_line, r.end_line)),
                escape_html(short_hash(&r.content_sha256)),
            );
        }
    }
    if reads_rows.is_empty() {
        reads_rows.push_str(r#"<tr><td colspan="6" class="empty">No files read recorded.</td></tr>"#);
    }

    let mut writes_rows = String::new();
    for entry in entries {
        for w in &entry.files_written {
            let before = w.before_sha256.as_deref().map(short_hash).unwrap_or("-");
            let after = w.after_sha256.as_deref().map(short_hash).unwrap_or("-");
            let _ = writeln!(
                writes_rows,
                "<tr><td>{}</td><td>{}</td><td><span class=\"pill\">{}</span></td><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td></tr>",
                escape_html(&entry.timestamp),
                escape_html(&entry.tool),
                escape_html(&w.operation),
                escape_html(&w.path),
                escape_html(before),
                escape_html(after),
            );
        }
    }
    if writes_rows.is_empty() {
        writes_rows
            .push_str(r#"<tr><td colspan="6" class="empty">No file modifications recorded.</td></tr>"#);
    }

    let mut alerts_rows = String::new();
    for entry in entries {
        if entry.status == EntryStatus::Blocked
            || entry.status == EntryStatus::Error
            || entry.secrets_scrubbed > 0
        {
            let status_class = match entry.status {
                EntryStatus::Allowed => "status-ok",
                EntryStatus::Blocked => "status-blocked",
                EntryStatus::Error => "status-error",
            };
            let target = if let Some(url) = &entry.egress_url {
                url.clone()
            } else if let Some(argv) = &entry.command_argv {
                argv.join(" ")
            } else {
                "-".to_string()
            };
            let _ = writeln!(
                alerts_rows,
                "<tr><td>#{}</td><td>{}</td><td>{}</td><td><span class=\"status {status_class}\">{}</span></td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>",
                entry.seq,
                escape_html(&entry.timestamp),
                escape_html(&entry.tool),
                escape_html(&entry.status.to_string()),
                entry.secrets_scrubbed,
                escape_html(entry.reason.as_deref().unwrap_or("-")),
                escape_html(&target),
            );
        }
    }
    if alerts_rows.is_empty() {
        alerts_rows.push_str(
            r#"<tr><td colspan="7" class="empty">No blocked actions, errors, or secret scrubs recorded.</td></tr>"#,
        );
    }

    let mut timeline_rows = String::new();
    for entry in entries {
        let status_class = match entry.status {
            EntryStatus::Allowed => "status-ok",
            EntryStatus::Blocked => "status-blocked",
            EntryStatus::Error => "status-error",
        };
        let mut details = Vec::new();
        if let Some(reason) = &entry.reason {
            details.push(format!("reason: {reason}"));
        }
        if let Some(argv) = &entry.command_argv {
            details.push(format!("cmd: {}", argv.join(" ")));
        }
        if let Some(url) = &entry.egress_url {
            details.push(format!("url: {url}"));
        }
        if !entry.files_read.is_empty() {
            details.push(format!("read: {}", entry.files_read.len()));
        }
        if !entry.files_written.is_empty() {
            details.push(format!("wrote: {}", entry.files_written.len()));
        }
        if entry.secrets_scrubbed > 0 {
            details.push(format!("scrubbed: {}", entry.secrets_scrubbed));
        }
        let details_str = if details.is_empty() {
            "-".to_string()
        } else {
            details.join(" | ")
        };

        let _ = writeln!(
            timeline_rows,
            "<tr><td>#{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><span class=\"status {status_class}\">{}</span></td><td>{} ms</td><td>{}</td><td><code>{}</code></td></tr>",
            entry.seq,
            escape_html(&entry.timestamp),
            escape_html(&entry.tool),
            escape_html(&entry.category),
            escape_html(&format!("{}/{}", entry.client_id, entry.session_id)),
            escape_html(&entry.status.to_string()),
            entry.duration_ms,
            escape_html(&details_str),
            escape_html(short_hash(&entry.entry_hash)),
        );
    }
    if timeline_rows.is_empty() {
        timeline_rows
            .push_str(r#"<tr><td colspan="9" class="empty">No activity recorded yet.</td></tr>"#);
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Code Companion Activity Report</title>
<style>
  :root {{
    color-scheme: light dark;
    --bg: #f6f8fa;
    --surface: #ffffff;
    --border: #d0d7de;
    --text: #1f2328;
    --muted: #656d76;
    --ok-bg: #dafbe1;
    --ok-fg: #116329;
    --bad-bg: #ffebe9;
    --bad-fg: #cf222e;
    --warn-bg: #fff8c5;
    --warn-fg: #9a6700;
    --code-bg: #f0f2f5;
  }}
  @media (prefers-color-scheme: dark) {{
    :root {{
      --bg: #0d1117;
      --surface: #161b22;
      --border: #30363d;
      --text: #e6edf3;
      --muted: #8b949e;
      --ok-bg: #12261e;
      --ok-fg: #56d364;
      --bad-bg: #2c1416;
      --bad-fg: #ff7b72;
      --warn-bg: #2b2310;
      --warn-fg: #e3b341;
      --code-bg: #21262d;
    }}
  }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
    background: var(--bg);
    color: var(--text);
    margin: 0;
    padding: 24px;
    line-height: 1.45;
  }}
  .container {{ max-width: 1200px; margin: 0 auto; }}
  header {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    margin-bottom: 20px;
  }}
  h1 {{ margin: 0; font-size: 1.6rem; }}
  h2 {{ margin: 28px 0 10px; font-size: 1.15rem; }}
  .meta {{ color: var(--muted); font-size: 0.9rem; margin-top: 4px; }}
  .badge {{
    display: inline-block;
    padding: 6px 12px;
    border-radius: 999px;
    font-weight: 600;
    font-size: 0.85rem;
  }}
  .badge-ok {{ background: var(--ok-bg); color: var(--ok-fg); border: 1px solid var(--ok-fg); }}
  .badge-bad {{ background: var(--bad-bg); color: var(--bad-fg); border: 1px solid var(--bad-fg); }}
  .cards {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 12px;
    margin-bottom: 16px;
  }}
  .card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px 16px;
  }}
  .card .label {{ color: var(--muted); font-size: 0.82rem; }}
  .card .value {{ font-size: 1.5rem; font-weight: 700; margin-top: 4px; }}
  .table-wrap {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow-x: auto;
  }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.88rem; }}
  th, td {{ text-align: left; padding: 9px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 600; font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.03em; }}
  tr:last-child td {{ border-bottom: none; }}
  code {{ background: var(--code-bg); padding: 1px 5px; border-radius: 4px; font-size: 0.84em; }}
  .status, .pill {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 600;
  }}
  .status-ok {{ background: var(--ok-bg); color: var(--ok-fg); }}
  .status-blocked {{ background: var(--warn-bg); color: var(--warn-fg); }}
  .status-error {{ background: var(--bad-bg); color: var(--bad-fg); }}
  .pill {{ background: var(--code-bg); color: var(--text); }}
  .empty {{ color: var(--muted); font-style: italic; text-align: center; padding: 18px; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>Code Companion Activity Report</h1>
      <div class="meta">Workspace: <code>{workspace}</code> &middot; Generated: {generated}</div>
    </div>
    {badge_html}
  </header>

  <section class="cards">
    <div class="card"><div class="label">Total Actions</div><div class="value">{total_actions}</div></div>
    <div class="card"><div class="label">Files Read</div><div class="value">{total_reads}</div></div>
    <div class="card"><div class="label">Files Modified</div><div class="value">{total_writes}</div></div>
    <div class="card"><div class="label">Blocked Actions</div><div class="value">{total_blocked}</div></div>
    <div class="card"><div class="label">Tripwire Blocks</div><div class="value">{total_tripwire_blocks}</div></div>
    <div class="card"><div class="label">Undo / Restores</div><div class="value">{total_undo_restores}</div></div>
    <div class="card"><div class="label">Errors</div><div class="value">{total_errors}</div></div>
    <div class="card"><div class="label">Secrets Scrubbed</div><div class="value">{total_scrubbed}</div></div>
  </section>

  <section>
    <h2>What the AI Saw</h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Timestamp</th><th>Tool</th><th>Client</th><th>Path</th><th>Lines</th><th>Content SHA-256</th></tr></thead>
        <tbody>{reads_rows}</tbody>
      </table>
    </div>
  </section>

  <section>
    <h2>Modified Files</h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Timestamp</th><th>Tool</th><th>Op</th><th>Path</th><th>Before</th><th>After</th></tr></thead>
        <tbody>{writes_rows}</tbody>
      </table>
    </div>
  </section>

  <section>
    <h2>Blocked Actions &amp; Secret Scrubs</h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Seq</th><th>Timestamp</th><th>Tool</th><th>Status</th><th>Scrubbed</th><th>Reason</th><th>Target</th></tr></thead>
        <tbody>{alerts_rows}</tbody>
      </table>
    </div>
  </section>

  <section>
    <h2>Activity Timeline</h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Seq</th><th>Timestamp</th><th>Tool</th><th>Category</th><th>Client/Session</th><th>Status</th><th>Duration</th><th>Details</th><th>Entry Hash</th></tr></thead>
        <tbody>{timeline_rows}</tbody>
      </table>
    </div>
  </section>
</div>
</body>
</html>
"#,
        workspace = escape_html(&workspace_root.display().to_string()),
        generated = escape_html(generated_at),
    )
}
