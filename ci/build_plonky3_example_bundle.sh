#!/usr/bin/env bash
# Build the Plonky3 example/consumer archive bundle.
#
# Usage: ci/build_plonky3_example_bundle.sh <target-id> [prover|verify-only]
#
# This bundle contains the fixed AIR registry owned by
# examples/plonky3-external-air. It is NOT a normal rustcrypto-ffi library
# distribution and must not be published as a standard release artifact.
#
# The script is a thin wrapper around the existing
# ci/build_plonky3_application_bundle.sh.  Arguments, output paths, manifest
# labels and the symbol audit are deliberately unchanged so existing CI keeps
# working.  New consumers should call this wrapper so the example ownership is
# explicit in build logs and documentation.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
underlying="$script_dir/build_plonky3_application_bundle.sh"

usage() {
  echo "usage: $0 <target-id> [prover|verify-only]" >&2
  echo "  target-id: linux-x86_64 | wasm32-unknown-unknown | wasm32-wasip1" >&2
}

if [[ $# -lt 1 || $# -gt 2 ]]; then
  usage
  exit 2
fi

if [[ ! -f "$underlying" ]]; then
  echo "build_plonky3_example_bundle: missing $underlying" >&2
  exit 2
fi

exec bash "$underlying" "$@"
