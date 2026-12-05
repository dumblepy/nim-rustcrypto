#!/usr/bin/env python3
"""Run the shared archive splitter with a narrowed base algorithm config.

The consumer staticlib is built with only the generic ``plonky3`` feature, so
the library's full ``tools/archives.json`` lists many algorithms that are not
compiled into it. ``--allow-missing-roots`` tolerates missing roots, but the
splitter still rejects non-optional algorithms that end up with no reachable
objects. The fix is to keep only the generic ``plonky3`` entry and this
consumer's own entry in the base config.

This wrapper loads ``rustcrypto-ffi/tools/build_archives.py`` unchanged,
replaces only its base config path with a temporary filtered copy, and forwards
every CLI argument (including ``--extra-config`` and ``--allow-missing-roots``).
"""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SPLITTER = REPO_ROOT / "rustcrypto-ffi" / "tools" / "build_archives.py"
BASE_CONFIG = REPO_ROOT / "rustcrypto-ffi" / "tools" / "archives.json"
# sha256/sha3 are always compiled by the facade and are the only other C ABI
# roots present in this narrow build. They also keep the shared `common`
# archive non-empty, which the splitter requires.
KEEP = {"sha256", "sha3", "plonky3", "plonky3_fresh_consumer"}


def filtered_config() -> dict:
    config = json.loads(BASE_CONFIG.read_text(encoding="utf-8"))
    config["algorithms"] = [
        entry for entry in config["algorithms"] if entry["id"] in KEEP
    ]
    return config


def main() -> int:
    with tempfile.NamedTemporaryFile(
        "w", suffix=".json", prefix="fresh-archives-base-", delete=False
    ) as handle:
        json.dump(filtered_config(), handle)
        filtered_path = Path(handle.name)
    try:
        spec = importlib.util.spec_from_file_location(
            "rustcrypto_build_archives", SPLITTER
        )
        if spec is None or spec.loader is None:
            raise SystemExit(f"cannot load archive splitter: {SPLITTER}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.CONFIG_PATH = filtered_path
        return module.main()
    finally:
        filtered_path.unlink(missing_ok=True)


if __name__ == "__main__":
    sys.exit(main())
