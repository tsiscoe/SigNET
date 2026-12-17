# Operational Runbook — SigNET (`signet`)

**Repository:** `https://github.com/tsiscoe/SigNET.git`  
**Stack:** Pure Rust 2024 (`signet-firewall` v0.4.0, `#![forbid(unsafe_code)]`) + SQLite WAL (`rusqlite` bundled) + Ed25519 / BLAKE3 / XChaCha20-Poly1305 + Ratatui v0.30 + Windows-latest CI  
**Last Verified:** 2026-12-16  
**Owner:** tsiscoe / Security Fleet Operations  
**Estimated Total Time:** 10–15 minutes (build, init, token mint, proxy/verify, audit)

---

## 1. Operational Mental Model

SigNET sits between an AI agent and its MCP servers as a cryptographic capability firewall. Instead of trusting an agent or an upstream tool server by default, it requires an Ed25519-signed capability token for every call, pins every tool schema with a BLAKE3 digest to catch mid-session rug-pulls, and writes every allow or deny decision into an append-only BLAKE3 Merkle ledger.

### Core Technical Components

| Component | Mechanism | Threat Closed |
| :--- | :--- | :--- |
| **Ed25519 Capability Tokens** | Asymmetric `sig1.<payload>.<sig>` tokens minted by the authority keypair carrying `subject`, `allow`/`deny` tool lists, allowed `paths`, `deny_arg_regex`, `max_rpm` (cross-process SQLite sliding window), and `ttl_mins`. `token attenuate` strictly narrows parent scope and clamps TTL; `token revoke` cascades across the full ancestor lineage. | Over-privileged agents, subagent privilege escalation, stale/leaked tokens |
| **BLAKE3 Tool Schema Pinning** | On `tools/list`, computes a domain-separated BLAKE3 digest (`signet-v1-mcp-tool-pin`) over `name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`, and any extra JSON fields, while scanning descriptions for prompt-injection patterns. All pins commit atomically in one `BEGIN IMMEDIATE` transaction; `--strict-pins` rejects unpinned tools. | Mid-session MCP tool rug-pulls, hidden schema metadata injection, tool poisoning |
| **Append-Only BLAKE3 Merkle Ledger** | Serializes every allow/deny receipt and revocation in SQLite WAL mode (`BEGIN IMMEDIATE`), hash-chained from a 64-zero genesis root and row-signed with the Ed25519 authority key. Locks the vault directory, `signet.db`, and `-wal`/`-shm` sidecars to owner-only Windows ACLs (`icacls`). | Audit log tampering, silent policy bypass, cross-process race conditions |

---

## 2. Staleness Tracking

| Watched File | Check Command | Affects |
| :--- | :--- | :--- |
| `Cargo.toml` | `git log -1 --format="%h %ci" -- Cargo.toml` | Binary name, dependencies, Rust edition |
| `Cargo.lock` | `git log -1 --format="%h %ci" -- Cargo.lock` | Locked crate versions, `cargo audit` |
| `src/cli.rs` | `git log -1 --format="%h %ci" -- src/cli.rs` | CLI subcommands, flags, env vars |
| `.github/workflows/ci.yml` | `git log -1 --format="%h %ci" -- .github/workflows/ci.yml` | CI runner, lint, test, RustSec gate |

If any watched file was modified after the **Last Verified** date, re-verify the corresponding steps below.

---

## 3. Pre-Flight Checklist

- [ ] Windows host with Rust toolchain (`rustfmt`, `clippy`, `cargo`) installed
- [ ] Master passphrase decided (prefer `--keyring` with hidden prompt or ephemeral `SIGNET_PASSPHRASE`; avoid `--passphrase` CLI flags in shell history)
- [ ] Target vault path confirmed (defaults to `%APPDATA%\signet\signet.db`, override with `--db` or `SIGNET_DB_PATH`)

### How `SIGNET_PASSPHRASE` Is Secured (Disk, Memory & Telemetry)

| Surface | Protection Mechanism |
| :--- | :--- |
| **On Disk (`signet.db`)** | The plaintext passphrase is never written to `signet.db`. It is stretched via `Argon2id` (64 MiB memory, 3 iterations, 4 lanes, 128-bit salt) into a 32-byte `MasterSeed`, then expanded via `HKDF-SHA256` into an `XChaCha20-Poly1305` AEAD key and verifier tag. The Ed25519 authority secret key is stored encrypted with `XChaCha20-Poly1305` (24-byte extended nonce, AAD `signet-v1|authority-signing-key`). |
| **OS Keyring (`--keyring`)** | When `--keyring` is set, the passphrase is stored in and retrieved from the OS-protected Windows Credential Manager (`windows-native`), keeping it out of `.env` files and plaintext configs. |
| **In Process Memory** | `MasterSeed`, derived encryption keys, and decrypted secrets use `Zeroize` / `ZeroizeOnDrop`, and the resolved passphrase buffer is explicitly zeroized after vault unlock. |
| **Child Env & Telemetry** | `signet proxy` spawns child MCP servers with `env_clear()`, restoring only `SAFE_OS_ENV_ALLOWLIST` plus explicit `--pass-env` keys. `SIGNET_PASSPHRASE`, `SIGNET_TOKEN`, and `SIGNET_DB_PATH` are unconditionally scrubbed (`SCRUBBED_ENV_KEYS`) even if requested in `--pass-env`, and `AuditReceipt` telemetry rows never record passphrases or raw tokens. |

---

## 4. Build, Lint & Test Verification (ETA: 3–5 min)

### Step 1: Run formatting, Clippy, and test suite (ETA: 3–4 min)

```powershell
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

`VERIFY:` All three commands exit `0` with zero Clippy warnings and all unit, integration, and proptest suites passing.

### Step 2: Build the release binary (ETA: 1–2 min)

```powershell
cargo build --locked --release
.\target\release\signet.exe --help
```

`VERIFY:` `signet.exe --help` exits `0` and lists `init`, `token`, `pin`, `proxy`, `verify`, `audit`, `tui`.

---

## 5. Initialization & Capability Operations (ETA: 5–8 min)

### Step 3: Initialize authority keypair and genesis Merkle ledger (ETA: 1 min)

```powershell
$env:SIGNET_PASSPHRASE = "<strong-passphrase>"
.\target\release\signet.exe init --keyring
```

`VERIFY:` Command exits `0` and creates the encrypted SQLite WAL vault (`signet.db`) with the genesis BLAKE3 Merkle root. Remove `$env:SIGNET_PASSPHRASE` from the shell once stored in the Windows Credential Manager if using `--keyring` on subsequent runs.

### Step 4: Mint a root capability token (ETA: 30 sec)

```powershell
$TOKEN = .\target\release\signet.exe token mint `
  --keyring `
  --subject "agent-worker-01" `
  --allow "read_file,list_dir" `
  --deny "run_command,write_file" `
  --paths "C:\GitHome\workspace" `
  --max-rpm 60 `
  --ttl-mins 60
```

`VERIFY:` Output prints a `sig1.<payload>.<sig>` token string. Inspect it without executing anything:

```powershell
.\target\release\signet.exe token inspect --token $TOKEN
```

`VERIFY:` Claims show the expected `subject`, `allow`, `deny`, `paths`, `max_rpm`, and expiration.

### Step 5: Attenuate a token for a subagent (ETA: 30 sec)

```powershell
$SUB_TOKEN = .\target\release\signet.exe token attenuate `
  --keyring `
  --parent $TOKEN `
  --subject "subagent-reader" `
  --allow "read_file" `
  --paths "C:\GitHome\workspace\docs" `
  --max-rpm 30 `
  --ttl-mins 15
```

`VERIFY:` `signet.exe token inspect --token $SUB_TOKEN` confirms the narrowed scope and clamped expiration.

### Step 6: Bootstrap tool pins, then run an MCP server behind the strict stdio firewall proxy (ETA: 1–2 min)

First, run a trusted bootstrap session **without** `--strict-pins` so Trust-On-First-Use (TOFU) records the initial `tools/list` BLAKE3 digests, then inspect and approve the pinned digests before enforcing strict mode:

```powershell
.\target\release\signet.exe proxy `
  --keyring `
  --token $TOKEN `
  --server-name "filesystem-mcp" `
  -- npx -y @modelcontextprotocol/server-filesystem C:\GitHome\workspace
.\target\release\signet.exe pin list --json
```

`VERIFY:` `pin list --json` returns valid JSON listing the expected tool names and BLAKE3 digests. Once reviewed, relaunch with `--strict-pins` so any unpinned or modified tool is rejected:

```powershell
.\target\release\signet.exe proxy `
  --keyring `
  --token $TOKEN `
  --server-name "filesystem-mcp" `
  --strict-pins `
  -- npx -y @modelcontextprotocol/server-filesystem C:\GitHome\workspace
```

`VERIFY:` Proxy starts cleanly on stdio; any unpinned tool in `tools/list` is rejected when `--strict-pins` is active.

### Step 7: Evaluate a single PreToolUse gate call (ETA: 15 sec)

```powershell
.\target\release\signet.exe verify `
  --keyring `
  --token $TOKEN `
  --tool "read_file" `
  --args '{"path":"C:\\GitHome\\workspace\\README.md"}'
```

`VERIFY:` Allowed invocation exits `0` and appends a signed Merkle receipt; denied tool or path exits non-zero.

---

## 6. Audit & Monitoring (ETA: 1–2 min)

### Step 8: Verify the BLAKE3 Merkle chain and Ed25519 signatures (ETA: 30 sec)

```powershell
.\target\release\signet.exe audit --json
```

`VERIFY:` JSON output confirms intact hash-chain linkage and valid Ed25519 row signatures from genesis to head.

### Step 9: Launch the 3-pane TUI inspector (ETA: interactive)

```powershell
.\target\release\signet.exe tui --keyring
```

`VERIFY:` Ratatui cockpit renders live firewall verdicts, pinned schemas, and Merkle chain receipts.

---

## 7. Incident Response & Rollback

### Suspected Token Compromise or Rogue Subagent
1. Immediately revoke the compromised root or child token (cascades to attenuated descendants):
   ```powershell
   .\target\release\signet.exe token revoke --keyring --token $TOKEN --reason "Suspected compromise"
   ```
   `VERIFY:` Subsequent `signet.exe verify --token $TOKEN ...` calls fail-closed and log a revocation entry.
2. Run `.\target\release\signet.exe audit --json` to confirm the Merkle chain was not truncated or tampered with.

### Mid-Session Tool Schema Rug-Pull
1. If `proxy` aborts on a BLAKE3 schema mismatch, do **not** bypass `--strict-pins`.
2. Inspect `.\target\release\signet.exe pin list --json` and compare the upstream MCP server package version before re-pinning.

### Destructive Vault Reset (Last Resort)
1. Stop all active `signet.exe` proxy/CLI processes so SQLite checkpoints `signet.db-wal` into `signet.db` (or use SQLite's online `.backup` command), then copy the vault and any remaining WAL/SHM sidecars:
   ```powershell
   Copy-Item "$env:APPDATA\signet\signet.db*" "$env:APPDATA\signet\backup\"
   ```
   `VERIFY:` The backed-up `signet.db` passes `.\target\release\signet.exe --db "$env:APPDATA\signet\backup\signet.db" --keyring audit --json` before any original vault files are removed.
2. Re-run `signet.exe init --keyring` on a clean path if authority key rotation is required.

---

## 8. Escalation Matrix

| Level | Condition | Action |
| :--- | :--- | :--- |
| L1 | Single tool call denied or rate-limited (`--max-rpm`) | Inspect token claims via `token inspect`; attenuate or re-mint if legitimate |
| L2 | BLAKE3 schema pin mismatch (`tools/list` drift) or token leak | Revoke affected token immediately; quarantine upstream MCP server |
| L3 | `audit --json` reports broken Merkle chain or signature failure | Halt agent execution, preserve `signet.db` forensics, rotate Ed25519 authority key |
