//! Broker-level DFA `AhoCorasick` honeytoken guard for MCP stdio traffic.
//!
//! Enforces the Gans Shared-Memory Invariant (`arXiv:2608.11436`): token identity stays
//! strictly inside SigNET's private reference monitor and is never exposed to child MCP
//! servers or untrusted agent environments.

use std::fmt;
use std::path::Path;

use aho_corasick::{AhoCorasick, AhoCorasickKind};
use anyhow::{Context, Result, anyhow};
use zeroize::Zeroize;

/// Default deny prefix aligned with Anthropic's `anthropics/honeytokens` framework.
pub const HONEYTOKEN_DENY_PREFIX: &str =
    "This request contains a string your organization has blocked";

/// Match metadata returned when [`HoneytokenGuard::scan`] trips on an MCP JSON-RPC frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoneytokenHit {
    pub index: usize,
    pub reference_id: String,
    pub token_preview: String,
    pub deny_message: String,
}

/// Multi-pattern DFA honeytoken screener for SigNET's MCP stdio proxy.
pub struct HoneytokenGuard {
    matcher: AhoCorasick,
    tokens: Vec<String>,
    echo_token: bool,
}

impl fmt::Debug for HoneytokenGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HoneytokenGuard")
            .field("token_count", &self.tokens.len())
            .field("echo_token", &self.echo_token)
            .finish()
    }
}

impl Drop for HoneytokenGuard {
    fn drop(&mut self) {
        for tok in &mut self.tokens {
            tok.zeroize();
        }
    }
}

/// Validates Anthropic's token format: `8..=256` printable ASCII chars, no whitespace,
/// and none of `" \ / < > &` so JSON encoders preserve exact raw token bytes.
pub fn is_valid_honeytoken(token: &str) -> bool {
    (8..=256).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"\"\\/<>&".contains(&b))
}

fn redact_token_preview(token: &str) -> String {
    if token.len() <= 24 {
        let prefix = &token[..token.len().min(6)];
        let suffix = &token[token.len().saturating_sub(4)..];
        return format!("{prefix}...{suffix}");
    }
    format!("{}...{}", &token[..12], &token[token.len() - 6..])
}

impl HoneytokenGuard {
    /// Parse newline-separated `tokens.txt` lines (blank and `#` lines ignored).
    pub fn from_token_lines(lines: &str, echo_token: bool) -> Result<Self> {
        let mut tokens = Vec::new();
        for (idx, raw) in lines.lines().map(str::trim).enumerate() {
            if raw.is_empty() || raw.starts_with('#') {
                continue;
            }
            if !is_valid_honeytoken(raw) {
                return Err(anyhow!(
                    "honeytokens line {}: token must be 8..=256 printable ASCII chars without whitespace or \" \\ / < > &",
                    idx + 1
                ));
            }
            tokens.push(raw.to_string());
        }
        if tokens.is_empty() {
            return Err(anyhow!(
                "honeytokens list is empty: provide at least one token"
            ));
        }
        let matcher = AhoCorasick::builder()
            .kind(Some(AhoCorasickKind::DFA))
            .prefilter(false)
            .build(&tokens)
            .context("failed to compile SigNET DFA honeytoken matcher")?;
        Ok(Self {
            matcher,
            tokens,
            echo_token,
        })
    }

    /// Load a private `tokens.txt` file from disk.
    pub fn from_file(path: &Path, echo_token: bool) -> Result<Self> {
        let raw = std::fs::read_to_string(path).with_context(|| {
            format!("failed to read SigNET honeytokens file {}", path.display())
        })?;
        Self::from_token_lines(&raw, echo_token)
    }

    pub fn token_count(&self) -> usize {
        self.tokens.len()
    }

    pub fn echo_token(&self) -> bool {
        self.echo_token
    }

    /// Scan raw JSON-RPC frame bytes for any registered honeytoken.
    pub fn scan(&self, bytes: &[u8]) -> Option<HoneytokenHit> {
        let m = self.matcher.find(bytes)?;
        let idx = m.pattern().as_usize();
        let tok = &self.tokens[idx];
        let reference_id = format!("canary-{}", idx + 1);
        let deny_message = if self.echo_token {
            format!("{HONEYTOKEN_DENY_PREFIX}: {tok}")
        } else {
            format!("{HONEYTOKEN_DENY_PREFIX}.")
        };
        Some(HoneytokenHit {
            index: idx,
            reference_id,
            token_preview: redact_token_preview(tok),
            deny_message,
        })
    }
}
