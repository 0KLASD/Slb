# Standalone Go + Rust resolver (experiment)

This branch adds an experimental resolver written in Go with a persistent Rust
JSONL helper core. It does not import or shell out to the Python/Node resolver
files kept alongside it.

## Build

```bash
./build.sh
```

This builds:

- `rust-core/target/release/rust-core` and copies it to `bin/rust-core`
- `bin/vplink-rs` from `cmd/resolver`

`bin/vplink-rs` locates the sibling `bin/rust-core` automatically (or use the
`RUST_CORE` environment variable).

## Usage

```bash
./bin/vplink-rs https://vplink.in/HceiF --json
./bin/vplink-rs https://bypasser.culturedalliance.workers.dev/g/<code> --json
./bin/vplink-rs https://gate-site-xi.vercel.app/access/<token> --json
./bin/vplink-rs https://proliliy123.onrender.com/s/<id> --json
./bin/vplink-rs https://url.shortners.workers.dev/<code> --json
```

Supported flags match the Python/Node resolvers: `--json`, `--verbose` / `-v`,
`--debug`, `--max-hops`, `--timeout`, `--proxy`, `--slow`, `--resolvr-key`,
`--no-resolvr`, `--no-local-solver`, `--no-antiturnstile`, `--version`.
Progress and debug output go to stderr; `--json` writes only the result object
to stdout.

## Architecture

- Go (`cmd/resolver`, `internal/httpx`, `internal/resolver`): CLI, cookie jar,
  proxy/raw pinned HTTP/1.1 client, host flows (VPLINK gate, LinkForge/freeshare
  chain, bypasser math gate/completion, gate-site, onrender), AntiTurnstile and
  AntiCloudflare gateway clients, Resolvr fallback.
- Rust (`rust-core`): persistent JSONL worker for base64 decoding, FNV-1a
  proofs, bypasser gate/completion payload parsing, firstp decoding, Telegram
  normalization and destination validation.

The Go VPLINK gate uses the AntiTurnstile gateway as the primary widget solver.
Before posting `/links/go`, when `LocalSolver` is enabled it invokes a local
`cf-solve` binary from proofofbots/cloudflare-challenge-solver (found via
`CF_SOLVE_BIN`, beside `bin/vplink-rs`, or on PATH) to obtain Cloudflare
clearance, re-pins the raw HTTP client to the solver's exit address and reuses
the matching Chrome UA/cookie header set. Without that helper it falls back to
the AntiCloudflare gateway cookie and retries. Resolvr is limited to two gate
attempts when enabled and is skipped with `--no-resolvr`.

## Limitations

- This experiment does not include the Python local-browser driver or the
  browser-history fallback for LinkForge; it relies on the HTTP/gateway flows.
- The original Python and Node resolver files in this branch are intentionally
  left untouched for comparison with `main`.
