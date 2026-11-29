# Stellar SCP verification: the core, the evidence fetcher and the cli

lints := "-D warnings -A clippy::manual_is_multiple_of -A clippy::too_many_arguments -A clippy::result_large_err"
core := "stellar-consensus-verifier"
forbidden := "tokio reqwest axum hyper"

default:
    @just --list

# everything CI runs, in CI's order
ci: fmt-check lint test doc-check wasm deps audit

fmt:
    cargo +nightly fmt --all

fmt-check:
    cargo +nightly fmt --all -- --check

lint:
    cargo clippy --locked --workspace --all-targets -- {{lints}}

# every public item must be documented, and every doc link must resolve
doc-check:
    RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps -p {{core}}

test:
    cargo test --locked --workspace

# the core must stay buildable for the contract target
wasm:
    cargo build --locked -p {{core}} --target wasm32-unknown-unknown

# the core must reach none of the tools' runtime or http dependencies
deps:
    #!/usr/bin/env bash
    set -euo pipefail
    tree="$(cargo tree --locked -p {{core}} --edges normal --prefix none --no-dedupe)"
    failed=0
    for crate in {{forbidden}}; do
      if printf '%s\n' "$tree" | awk '{print $1}' | grep -qx "$crate"; then
        echo "::error::$crate reached {{core}}'s normal dependency tree"
        failed=1
      fi
    done
    if [ "$failed" -ne 0 ]; then exit 1; fi
    echo "{{core}} is clean of: {{forbidden}}"

audit:
    cargo audit --file Cargo.lock

# build stellar-core's quorum predicates into core-oracle/oracle, a linux binary
oracle:
    #!/bin/sh
    set -eu
    docker build -t scp-core-oracle core-oracle/
    id=$(docker create scp-core-oracle)
    trap 'docker rm "$id" >/dev/null' EXIT
    docker cp "$id":/usr/local/bin/oracle core-oracle/oracle

# check the quorum predicates against stellar-core; off linux, pass oracle=core-oracle/oracle-docker
differential oracle="core-oracle/oracle" cases="2000":
    CORE_ORACLE={{oracle}} CORE_DIFF_CASES={{cases}} cargo test --locked --release --test quorum_differential -- --include-ignored --nocapture

# the rendered API docs, as docs.rs will build them
doc:
    cargo doc --no-deps --open

# what crates.io would receive, without sending it
package crate=core:
    #!/usr/bin/env bash
    set -euo pipefail
    cargo package --locked -p "{{crate}}"
    if [ "{{crate}}" = "{{core}}" ]; then
      version="$(cargo metadata --no-deps --format-version 1 \
        | jq -r '.packages[] | select(.name == "{{core}}") | .version')"
      if tar -tzf "target/package/{{core}}-${version}.crate" | grep -E '/crates/'; then
        echo "::error::the core's .crate carries member files"
        exit 1
      fi
      echo "the core's .crate carries no member files"
    fi

# a publish that talks to crates.io but changes nothing
publish-dry crate=core:
    cargo publish --locked --dry-run -p "{{crate}}"

clean:
    cargo clean
