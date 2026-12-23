//! Secret detection and redaction (`[REDACTED:<kind>]`).

use std::sync::OnceLock;

use regex::Regex;

struct SecretRule {
    kind: &'static str,
    regex: Regex,
    /// When `Some(group_index)`, only that capture group is redacted (preserving surrounding key/delimiter).
    redact_group: Option<usize>,
}

fn secret_rules() -> &'static [SecretRule] {
    static RULES: OnceLock<Vec<SecretRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            // PEM private key blocks (full block first, then truncated header)
            SecretRule {
                kind: "pem_private_key",
                regex: Regex::new(
                    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
                )
                .expect("valid PEM block regex"),
                redact_group: None,
            },
            SecretRule {
                kind: "pem_private_key",
                regex: Regex::new(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")
                    .expect("valid PEM header regex"),
                redact_group: None,
            },
            // Anthropic API keys (must precede generic OpenAI `sk-` rule)
            SecretRule {
                kind: "anthropic_api_key",
                regex: Regex::new(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b")
                    .expect("valid Anthropic key regex"),
                redact_group: None,
            },
            // OpenAI project keys (must precede generic `sk-` rule)
            SecretRule {
                kind: "openai_api_key",
                regex: Regex::new(r"\bsk-proj-[A-Za-z0-9_-]{16,}\b")
                    .expect("valid OpenAI project key regex"),
                redact_group: None,
            },
            // OpenAI legacy / generic `sk-` keys
            SecretRule {
                kind: "openai_api_key",
                regex: Regex::new(r"\bsk-[A-Za-z0-9]{20,}\b").expect("valid OpenAI key regex"),
                redact_group: None,
            },
            // GitHub fine-grained and classic tokens
            SecretRule {
                kind: "github_token",
                regex: Regex::new(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")
                    .expect("valid GitHub PAT regex"),
                redact_group: None,
            },
            SecretRule {
                kind: "github_token",
                regex: Regex::new(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")
                    .expect("valid GitHub token regex"),
                redact_group: None,
            },
            // AWS access key IDs
            SecretRule {
                kind: "aws_access_key",
                regex: Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").expect("valid AWS key regex"),
                redact_group: None,
            },
            // Google API keys
            SecretRule {
                kind: "google_api_key",
                regex: Regex::new(r"\bAIza[0-9A-Za-z_-]{30,}\b").expect("valid Google key regex"),
                redact_group: None,
            },
            // Slack tokens
            SecretRule {
                kind: "slack_token",
                regex: Regex::new(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")
                    .expect("valid Slack token regex"),
                redact_group: None,
            },
            // Stripe live secret / restricted keys
            SecretRule {
                kind: "stripe_live_key",
                regex: Regex::new(r"\b[sr]k_live_[0-9A-Za-z]{16,}\b")
                    .expect("valid Stripe key regex"),
                redact_group: None,
            },
            // JSON Web Tokens (3 base64url segments starting with eyJ)
            SecretRule {
                kind: "jwt",
                regex: Regex::new(
                    r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
                )
                .expect("valid JWT regex"),
                redact_group: None,
            },
            // Generic credential assignments with 12+ character values.
            // Runs LAST so specific vendor tokens keep their more accurate kind label.
            SecretRule {
                kind: "secret_assignment",
                regex: Regex::new(
                    r##"(?i)\b([A-Za-z0-9_]*(?:API_KEY|SECRET|PASSWORD|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY)[A-Za-z0-9_]*)\s*[=:]\s*['"]?([^\s'"#,;}\]]{12,})['"]?"##,
                )
                .expect("valid assignment regex"),
                redact_group: Some(2),
            },
        ]
    })
}

/// Returns `true` if a matched assignment value is already a redaction or decoy-tripwire marker.
fn is_already_redacted(text: &str, val_start: usize, val_end: usize) -> bool {
    let val = &text[val_start..val_end];
    if !val.starts_with("[REDACTED:") && !val.starts_with("[DECOY_TRIPWIRE:") {
        return false;
    }
    if text.as_bytes().get(val_end) != Some(&b']') {
        return false;
    }
    matches!(
        text.as_bytes().get(val_end + 1),
        None | Some(b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b',' | b';' | b'}' | b']' | b')')
    )
}

/// Scans `text` for known secret patterns and returns deduplicated kind names in first-seen order.
pub fn contains_secret(text: &str) -> Vec<String> {
    let mut kinds = Vec::new();
    for rule in secret_rules() {
        let matched = if let Some(group) = rule.redact_group {
            rule.regex.captures_iter(text).any(|caps| {
                caps.get(group)
                    .map(|m| !is_already_redacted(text, m.start(), m.end()))
                    .unwrap_or(false)
            })
        } else {
            rule.regex.is_match(text)
        };
        if matched && !kinds.iter().any(|k| k == rule.kind) {
            kinds.push(rule.kind.to_string());
        }
    }
    kinds
}

/// Redacts all detected secrets in `text` with `[REDACTED:<kind>]` and returns
/// `(scrubbed_text, redaction_count)`.
///
/// The function is idempotent: calling it on already-scrubbed output performs 0 redactions.
pub fn scrub_secrets(text: &str) -> (String, usize) {
    let mut current = text.to_string();
    let mut total_count = 0usize;

    for rule in secret_rules() {
        let placeholder = format!("[REDACTED:{}]", rule.kind);

        if let Some(group) = rule.redact_group {
            let mut out = String::with_capacity(current.len());
            let mut last_end = 0usize;
            let mut rule_hits = 0usize;

            for caps in rule.regex.captures_iter(&current) {
                let Some(val_match) = caps.get(group) else {
                    continue;
                };
                if is_already_redacted(&current, val_match.start(), val_match.end()) {
                    continue;
                }
                out.push_str(&current[last_end..val_match.start()]);
                out.push_str(&placeholder);
                last_end = val_match.end();
                rule_hits += 1;
            }

            if rule_hits > 0 {
                out.push_str(&current[last_end..]);
                current = out;
                total_count += rule_hits;
            }
        } else {
            let mut out = String::with_capacity(current.len());
            let mut last_end = 0usize;
            let mut rule_hits = 0usize;

            for m in rule.regex.find_iter(&current) {
                out.push_str(&current[last_end..m.start()]);
                out.push_str(&placeholder);
                last_end = m.end();
                rule_hits += 1;
            }

            if rule_hits > 0 {
                out.push_str(&current[last_end..]);
                current = out;
                total_count += rule_hits;
            }
        }
    }

    (current, total_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_decoy_tripwire_and_redacted_markers_without_double_brackets() {
        for sample in [
            "FAKE_QA_SECRET=[DECOY_TRIPWIRE:.env]",
            "FAKE_QA_SECRET=[DECOY_TRIPWIRE:.env]\nNEXT=ok",
            "{\"MY_API_KEY\": \"[DECOY_TRIPWIRE:.env]\"}",
            "API_KEY=[REDACTED:secret_assignment]",
        ] {
            assert!(
                contains_secret(sample).is_empty(),
                "marker must not trigger contains_secret: {sample}"
            );
            let (scrubbed, count) = scrub_secrets(sample);
            assert_eq!(count, 0, "marker must not be double-redacted: {sample}");
            assert_eq!(scrubbed, sample);
            assert!(!scrubbed.contains("]]"), "unexpected double bracket: {scrubbed}");
        }

        // Forged marker prefix followed immediately by real secret text MUST NOT be treated as redacted.
        let forged = "API_KEY=[DECOY_TRIPWIRE:.env]REAL_SECRET_VALUE_999";
        assert_eq!(contains_secret(forged), vec!["secret_assignment"]);
        let (scrubbed, count) = scrub_secrets(forged);
        assert_eq!(count, 1);
        assert!(scrubbed.contains("[REDACTED:secret_assignment]"));

        // Unclosed decoy marker MUST still be redacted.
        let unclosed = "API_KEY=[DECOY_TRIPWIRE:.env";
        assert_eq!(contains_secret(unclosed), vec!["secret_assignment"]);
        let (scrubbed_unclosed, count_unclosed) = scrub_secrets(unclosed);
        assert_eq!(count_unclosed, 1);
        assert_eq!(scrubbed_unclosed, "API_KEY=[REDACTED:secret_assignment]");
    }
}
