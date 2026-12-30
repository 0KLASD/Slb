#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

cargo build --release --manifest-path rust-core/Cargo.toml
go build -o bin/vplink-rs ./cmd/resolver

mkdir -p bin
cp rust-core/target/release/rust-core bin/rust-core
if [ -n "${CF_SOLVE_BIN:-}" ] && [ -f "$CF_SOLVE_BIN" ]; then
  cp "$CF_SOLVE_BIN" bin/cf-solve
fi
chmod +x bin/vplink-rs bin/rust-core
echo "built bin/vplink-rs and bin/rust-core"
