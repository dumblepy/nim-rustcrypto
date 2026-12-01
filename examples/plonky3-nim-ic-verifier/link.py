"""Compile the freestanding Nim entry unit and link both canister consumers."""
import json
from pathlib import Path
import shlex
import subprocess
import sys


def main() -> None:
    build_path, linker, rust_object, output_dir = map(Path, sys.argv[1:])
    build = json.loads(build_path.read_text(encoding="utf-8"))
    sources = [
        (source, command)
        for source, command in build["compile"]
        if Path(source).name == "@mcanister.nim.c"
    ]
    if len(sources) != 1:
        raise ValueError("missing or ambiguous Nim canister entry unit")
    _, command = sources[0]
    compile_args = shlex.split(command)
    nim_object = compile_args[compile_args.index("-o") + 1]
    subprocess.run(compile_args, check=True)

    # Nim's import modules already checked the manifest and emitted their
    # archive closures into this link command. Reuse the same closures for
    # Rust and Nim. wasm-ld uses neither ELF groups nor host system libraries.
    archives = list(dict.fromkeys(
        arg for arg in shlex.split(build["linkcmd"]) if arg.endswith(".a")
    ))
    names = {Path(archive).name for archive in archives}
    for algorithm in ("plonky3_app", "sha256", "common"):
        if f"librust_crypto_ffi_{algorithm}.a" not in names:
            raise ValueError(f"manifest link closure is missing {algorithm}")
    if len({Path(archive).resolve().parent for archive in archives}) != 1:
        raise ValueError("the verifier and SHA-256 must use one archive bundle")

    for consumer, obj in (("nim", nim_object), ("rust", str(rust_object))):
        # Clang records Wasm export metadata for the Nim bridge. rustc
        # supplies the external symbol names and wasm-ld selects those roots.
        rust_exports = (
            ["--export=canister_update verify", "--export=canister_update sha256"]
            if consumer == "rust"
            else []
        )
        subprocess.run(
            [
                str(linker), "-flavor", "wasm", "--no-entry", "--gc-sections",
                "--export-memory", "--stack-first", "-z", "stack-size=1048576",
                "--strip-debug", "-O3", *rust_exports,
                "-o", str(output_dir / f"{consumer}.wasm"), obj,
                # Nim already emits the manifest dependency-first order. wasm-ld
                # has no --start-group; repeat the archive list once so a later
                # archive can satisfy an earlier undefined symbol without
                # --whole-archive.
                *archives, *archives,
            ],
            check=True,
        )


if __name__ == "__main__":
    main()
