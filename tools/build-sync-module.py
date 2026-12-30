"""Builds krypton_sync.dll for the browser, and lets a small C++ program use it.

    python tools/build-sync-module.py [--target aarch64-pc-windows-msvc]

The result is in out/sync/<target>/: the module, its symbols, the header and the
module's SHA-256.
"""

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CRATE = ROOT / "crates" / "krypton-sync"
HOST = "x86_64-pc-windows-msvc"
# Windows brings all of these.
SYSTEM = {"advapi32.dll", "bcrypt.dll", "bcryptprimitives.dll", "kernel32.dll",
          "kernelbase.dll", "ntdll.dll", "ws2_32.dll"}
# AWS-LC exports the functions of its jitter entropy source on Windows. Turning
# the source off would hide them, but also take away one source of randomness.
LIBRARY_EXPORT = re.compile(r"aws_lc_\d+_\d+_\d+_jent_\w+")


def output(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def rust_flags():
    """No C runtime to install, and no folder names of the build computer."""
    home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    names = {ROOT: "krypton-services", home: "cargo", Path(output("rustc", "--print", "sysroot").strip()): "rust"}
    flags = ["-Ctarget-feature=+crt-static"]
    flags += [f"--remap-path-prefix={path}={name}" for path, name in names.items()]
    return "\x1f".join(flags)


def build(target):
    environment = dict(os.environ, CARGO_ENCODED_RUSTFLAGS=rust_flags(), CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "build", "--release", "--locked", "-p", "krypton-sync", "--target", target,
                    "--target-dir", ROOT / "target" / "module"], cwd=ROOT, env=environment, check=True)
    built = ROOT / "target" / "module" / target / "release"
    result = ROOT / "out" / "sync" / target
    result.mkdir(parents=True, exist_ok=True)
    for source in (built / "krypton_sync.dll", built / "krypton_sync.pdb", CRATE / "include" / "krypton_sync.h"):
        shutil.copy2(source, result)
    return result


def inspect(module, tools):
    listing = output(tools / "llvm-readobj.exe", "--coff-exports", "--coff-imports", module)
    exports = re.findall(r"Export \{\s+Ordinal: \d+\s+Name: (\S+)", listing)
    imports = {name.lower() for name in re.findall(r"Import \{\s+Name: (\S+)", listing)}
    foreign = {name for name in imports if name not in SYSTEM and not name.startswith("api-ms-win-core-")}
    own = [name for name in exports if not LIBRARY_EXPORT.fullmatch(name)]
    if own != ["krypton_sync_get_api"] or foreign:
        sys.exit(f"unexpected exports {own} or imports {sorted(foreign)}")
    content = module.read_bytes().lower()
    for name in {Path.home().name.lower().encode(), str(ROOT).lower().encode()}:
        if name in content:
            sys.exit(f"the module contains the build computer's {name!r}")


def visual_cpp():
    """The folder with Visual C++'s headers and libraries."""
    programs = Path(os.environ["ProgramFiles(x86)"])
    studio = output(programs / "Microsoft Visual Studio" / "Installer" / "vswhere.exe", "-latest", "-products", "*",
                    "-prerelease", "-property", "installationPath").strip()
    versions = Path(studio, "VC", "Tools", "MSVC").iterdir()
    return max(versions, key=lambda path: [int(part) for part in path.name.split(".")])


def check(result, tools):
    program = result / "two-browsers.exe"
    options = ["-Xmicrosoft-visualc-tools-root", visual_cpp(), "-Wall", "-Wextra", "-Werror", f"-I{CRATE / 'include'}"]
    subprocess.run([tools / "clang.exe", "-std=c11", "-fsyntax-only", *options, CRATE / "check" / "layout.c"], check=True)
    # These may still name a version that an update has removed.
    environment = {name: value for name, value in os.environ.items() if name.upper() not in ("INCLUDE", "LIB")}
    subprocess.run([tools / "clang++.exe", "-std=c++20", "-O1", *options, CRATE / "check" / "two_browsers.cc",
                    "-o", program], check=True, env=environment)
    subprocess.run([program, result / "krypton_sync.dll", result / "check-data"], check=True)
    program.unlink()


def main():
    options = argparse.ArgumentParser()
    options.add_argument("--target", default=HOST)
    options.add_argument("--llvm", type=Path, default=Path("C:/Program Files/LLVM/bin"))
    options = options.parse_args()
    result = build(options.target)
    module = result / "krypton_sync.dll"
    inspect(module, options.llvm)
    if options.target == HOST:
        check(result, options.llvm)
    digest = hashlib.sha256(module.read_bytes()).hexdigest()
    (result / "krypton_sync.dll.sha256").write_text(digest + "\n")
    print(f"{module}\n{module.stat().st_size} bytes, SHA-256 {digest}")


if __name__ == "__main__":
    main()
