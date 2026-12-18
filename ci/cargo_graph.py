#!/usr/bin/env python3
"""Run a Cargo graph command, rejecting failed or empty output."""
import pathlib
import subprocess
import sys


def main():
    if len(sys.argv) < 3:
        raise SystemExit('usage: cargo_graph.py OUTPUT COMMAND [ARG ...]')
    output = pathlib.Path(sys.argv[1])
    output.unlink(missing_ok=True)
    try:
        result = subprocess.run(sys.argv[2:], stdout=subprocess.PIPE, check=False)
    except OSError as error:
        raise SystemExit(f'graph command failed: {error}') from error
    if result.returncode != 0:
        raise SystemExit(f'graph command failed with status {result.returncode}')
    if not result.stdout.strip():
        raise SystemExit('graph command returned empty output')
    output.write_bytes(result.stdout)


if __name__ == '__main__':
    main()
