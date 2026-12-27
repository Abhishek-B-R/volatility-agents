#!/usr/bin/env python3
"""Build the sample memory images and their symbol table from public packages.

Every download is pinned by SHA-256 in pins.json and comes from
snapshot.debian.org, so the recipe keeps working after Debian moves on. No step
needs root. Finished steps are skipped on the next run.

Needs: Python 3.8+, qemu-system-x86_64, dpkg-deb, xz and Go (to build dwarf2json).
The optional third guest runs published tool servers and also needs npm and pip.
The optional fourth guest runs the released Codex CLI and also needs npm.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List

HERE = Path(__file__).resolve().parent
MEMORY_MIB = {"agent": 256, "clean": 256, "real": 1024, "codex": 2048}
# The Codex guest's files take 700 MB. The default file system for them may
# use only half of the memory, so it gets one without that limit.
BOOT_OPTIONS = {"codex": "rootfstype=ramfs"}
BOOT_TIMEOUT_SECONDS = 180
CLOCK = "2026-12-01T09:00:00"

# Invented values. The two AWS strings are the ones Amazon prints in its own
# documentation. The others are assembled here so that no file in this
# repository contains something that looks like a live token.
FAKE_CREDENTIALS = {
    "@OPENAI@": "sk-" + "FAKE0sample0key0for0memory0forensics0only0000",
    "@GITHUB@": "ghp" + "_" + "FAKE0sample0token0for0forensics00000",
    "@AWS_ID@": "AKIA" + "IOSFODNN7EXAMPLE",
    "@AWS_SECRET@": "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY",
}


def say(message: str) -> None:
    print(time.strftime("[%H:%M:%S] ") + message, flush=True)


def fetch(pins: Dict[str, Any], package: Dict[str, str], cache: Path) -> Path:
    """Download one package unless a verified copy is already in the cache."""
    target = cache / os.path.basename(package["path"])
    if not target.exists():
        url = pins["snapshot"] + "/" + urllib.parse.quote(package["path"])
        partial = target.with_suffix(".partial")
        for attempt in range(4):
            try:
                say("downloading " + target.name)
                with urllib.request.urlopen(url, timeout=120) as reply, open(partial, "wb") as out:
                    shutil.copyfileobj(reply, out)
                break
            except OSError as error:
                if attempt == 3:
                    raise SystemExit(f"cannot download {url}: {error}") from error
                time.sleep(2 ** (attempt + 1))
        partial.replace(target)
    digest = hashlib.sha256()
    with open(target, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    if digest.hexdigest() != package["sha256"]:
        target.unlink()
        raise SystemExit(f"{target.name} has the wrong SHA-256 and was removed; run again")
    return target


def unpack(package: Path, target: Path) -> None:
    """Unpack a package, following directory links such as /bin that already exist."""
    target.mkdir(parents=True, exist_ok=True)
    data = subprocess.run(["dpkg-deb", "--fsys-tarfile", str(package)], stdout=subprocess.PIPE, check=True).stdout
    subprocess.run(["tar", "-x", "--keep-directory-symlink", "--no-same-owner", "-C", str(target)],
                   input=data, check=True)


def cpio_archive(root: Path) -> bytes:
    """Pack a directory as a newc cpio archive with every file owned by root."""
    out = bytearray()

    def add(name: str, mode: int, data: bytes, number: int) -> None:
        encoded = name.encode() + b"\0"
        fields = [number, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(encoded), 0]
        out.extend(b"070701" + b"".join(b"%08X" % field for field in fields) + encoded)
        out.extend(b"\0" * (-len(out) % 4))
        out.extend(data)
        out.extend(b"\0" * (-len(out) % 4))

    for number, path in enumerate(sorted(root.rglob("*")), start=1):
        name = str(path.relative_to(root))
        mode = path.lstat().st_mode
        if path.is_symlink():
            add(name, 0o120777, os.readlink(path).encode(), number)
        elif path.is_dir():
            add(name, 0o040755, b"", number)
        else:
            add(name, 0o100000 | (0o755 if mode & 0o100 else 0o644), path.read_bytes(), number)
    add("TRAILER!!!", 0, b"", 0)
    return bytes(out)


def add_npm_packages(source: Path, build: Path, target: Path) -> None:
    """Install the packages pinned in source/package-lock.json, with Node.js as target/node."""
    build.mkdir(exist_ok=True)
    for name in ("package.json", "package-lock.json"):
        shutil.copy(source / name, build / name)
    subprocess.run(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], cwd=build, check=True)
    shutil.copytree(build / "node_modules", target / "node_modules", symlinks=True)
    (target / "node_modules/node-linux-x64/bin/node").replace(target / "node")


def add_real_tools(work: Path, root: Path) -> None:
    """Install the published packages named in the two lock files."""
    source = HERE / "real_tools"
    target = root / "opt/real"
    add_npm_packages(source, work / "npm", target)
    subprocess.run(
        [
            sys.executable, "-m", "pip", "install", "--quiet", "--require-hashes", "--no-deps",
            "--only-binary=:all:", "--python-version", "3.13", "--platform", "manylinux_2_28_x86_64",
            "--platform", "manylinux2014_x86_64", "--platform", "manylinux_2_17_x86_64",
            "--target", str(target / "python"), "-r", str(source / "requirements.txt"),
        ],
        check=True,
    )
    shutil.copy(source / "client.py", target / "client.py")


def add_codex(work: Path, root: Path) -> None:
    """Install the released Codex CLI and file server, and the scripted model service."""
    source = HERE / "codex_guest"
    target = root / "opt/codex"
    add_npm_packages(source, work / "npm-codex", target)
    for name in ("model_server.py", "script.json"):
        shutil.copy(source / name, target / name)
    settings = root / "home/dev/.codex"
    settings.mkdir(parents=True, exist_ok=True)
    shutil.copy(source / "config.toml", settings / "config.toml")


def build_initramfs(pins: Dict[str, Any], cache: Path, work: Path, extra: str = "") -> Path:
    """Write the guest file system; extra is "", "real" or "codex"."""
    real_tools = extra == "real"
    name = extra or "sample"
    target = work / f"{name}.cpio"
    root = work / f"{name}-root"
    shutil.rmtree(root, ignore_errors=True)
    # Debian merged /bin, /sbin, /lib and /lib64 into /usr.
    for name in ("bin", "sbin", "lib", "lib64"):
        (root / "usr" / name).mkdir(parents=True, exist_ok=True)
        (root / name).symlink_to("usr/" + name)
    packages = [*pins["guest_packages"].values(), *(pins["real_tools_packages"].values() if extra else ())]
    for package in packages:
        unpack(fetch(pins, package, cache), root)
    # A link to a file outside this package set; Python runs without it.
    for link in root.glob("usr/lib/python3*/sitecustomize.py"):
        link.unlink()
    for useless in ("usr/share", "usr/lib/x86_64-linux-gnu/gconv"):
        shutil.rmtree(root / useless, ignore_errors=True)
    for name in ("proc", "sys", "dev", "root", "tmp", "etc", "run"):
        (root / name).mkdir(exist_ok=True)
    python = root / "usr/bin/python3"
    if not python.exists():
        python.symlink_to("python3.13")
    shutil.copytree(HERE / "guest", root, dirs_exist_ok=True, symlinks=True,
                    ignore=shutil.ignore_patterns("__pycache__"))
    if real_tools:
        add_real_tools(work, root)
    if extra == "codex":
        add_codex(work, root)
    init = (HERE / "guest/init").read_text()
    for marker, value in FAKE_CREDENTIALS.items():
        init = init.replace(marker, value)
    (root / "init").write_text(init)
    for script in ("init", "usr/local/bin/llama-server", "usr/local/bin/mcp-server-shell"):
        (root / script).chmod(0o755)
    target.write_bytes(cpio_archive(root))
    return target


def build_symbols(pins: Dict[str, Any], cache: Path, work: Path, out: Path) -> None:
    release = pins["kernel_release"]
    target = out / "symbols/linux" / f"debian-{release}.json.xz"
    if target.exists():
        return
    tool = work / "bin/dwarf2json"
    if not tool.exists():
        say("building dwarf2json")
        environment = {**os.environ, "GOBIN": str(tool.parent)}
        subprocess.run(["go", "install", pins["dwarf2json"]], check=True, env=environment)
    package = fetch(pins, pins["kernel_debug"], cache)
    debug = work / "vmlinux"
    say("unpacking kernel debug symbols")
    with open(debug, "wb") as handle:
        archive = subprocess.Popen(["dpkg-deb", "--fsys-tarfile", str(package)], stdout=subprocess.PIPE)
        subprocess.run(["tar", "-xO", f"./usr/lib/debug/boot/vmlinux-{release}"],
                       stdin=archive.stdout, stdout=handle, check=True)
        if archive.stdout:
            archive.stdout.close()
        archive.wait()
    say("creating the symbol table (needs about 5 GB of memory)")
    target.parent.mkdir(parents=True, exist_ok=True)
    plain = work / "symbols.json"
    with open(plain, "wb") as handle:
        subprocess.run([str(tool), "linux", "--elf", str(debug)], stdout=handle, check=True)
    partial = target.with_suffix(".partial")
    with open(partial, "wb") as handle:
        subprocess.run(["xz", "-T0", "-c", str(plain)], stdout=handle, check=True)
    partial.replace(target)
    plain.unlink()
    debug.unlink()
    say("symbol table ready")


class Monitor:
    """The few QEMU monitor commands needed to take an image."""

    def __init__(self, path: Path) -> None:
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.connect(str(path))
        self.stream = self.socket.makefile("rw")
        self.stream.readline()
        self.command("qmp_capabilities")

    def command(self, name: str, **arguments: Any) -> None:
        self.stream.write(json.dumps({"execute": name, "arguments": arguments}) + "\n")
        self.stream.flush()
        while True:
            line = self.stream.readline()
            if not line:
                raise SystemExit("QEMU closed the monitor connection")
            reply = json.loads(line)
            if "error" in reply:
                raise SystemExit(f"QEMU refused {name}: {reply['error']}")
            if "return" in reply:
                return


def accelerators() -> List[str]:
    """KVM when this user may use it, else emulation, without QEMU's warning about KVM."""
    if os.access("/dev/kvm", os.R_OK | os.W_OK):
        return ["-accel", "kvm", "-accel", "tcg"]
    return ["-accel", "tcg"]


def take_image(
    scenario: str, kernel: Path, initramfs: Path, work: Path, out: Path, name: str = "", options: str = ""
) -> None:
    """Boot a guest, wait until it says it is ready, pause it and copy its memory."""
    name = name or scenario
    target = out / f"{name}.raw"
    if target.exists():
        return
    log = out / f"{name}.console.txt"
    monitor_path = work / f"{name}.sock"
    for stale in (log, monitor_path):
        if stale.exists():
            stale.unlink()
    say(f"booting the {name} guest")
    process = subprocess.Popen(
        [
            "qemu-system-x86_64", "-machine", "pc", *accelerators(),
            "-cpu", "max,la57=off", "-smp", "1", "-m", str(MEMORY_MIB[scenario]), "-nic", "none",
            "-display", "none", "-no-reboot", "-rtc", f"base={CLOCK},clock=vm",
            "-kernel", str(kernel), "-initrd", str(initramfs),
            "-append", f"console=ttyS0 quiet panic=-1 scenario={scenario} {options}".rstrip(),
            "-serial", f"file:{log}", "-qmp", f"unix:{monitor_path},server,nowait",
        ],
        stdin=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + BOOT_TIMEOUT_SECONDS
        while not (log.exists() and "=== SAMPLE READY ===" in log.read_text(errors="replace")):
            if process.poll() is not None:
                raise SystemExit(f"the {name} guest stopped early; see {log}")
            if time.monotonic() > deadline:
                raise SystemExit(f"the {name} guest was not ready in time; see {log}")
            time.sleep(1)
        monitor = Monitor(monitor_path)
        monitor.command("stop")
        partial = work / f"{name}.partial"
        monitor.command("pmemsave", val=0, size=MEMORY_MIB[scenario] << 20, filename=str(partial))
        partial.replace(target)
        say(f"wrote {target}")
    finally:
        process.kill()
        process.wait()


def pack(out: Path) -> None:
    """Write agent-memory-sample.tar.xz with both images and the symbol table."""
    say("compressing (about a minute)")
    names = ["agent.raw", "agent.console.txt", "clean.raw", "clean.console.txt", "symbols"]
    target = out / "agent-memory-sample.tar.xz"
    partial = target.with_suffix(".partial")
    with open(partial, "wb") as handle:
        archive = subprocess.Popen(["tar", "-C", str(out), "-c", *names], stdout=subprocess.PIPE)
        subprocess.run(["xz", "-T0", "-c"], stdin=archive.stdout, stdout=handle, check=True)
        if archive.stdout:
            archive.stdout.close()
        if archive.wait():
            raise SystemExit("tar failed")
    partial.replace(target)
    say(f"wrote {target}: {target.stat().st_size} bytes, SHA-256 {hashlib.sha256(target.read_bytes()).hexdigest()}")


def main(arguments: List[str]) -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--out", type=Path, default=HERE / "out", help="output folder")
    parser.add_argument("--cache", type=Path, help="download folder, default OUT/downloads")
    parser.add_argument("--pins", type=Path, default=HERE / "pins.json", help="package list")
    parser.add_argument("--fresh", action="store_true", help="take new images even if they exist")
    parser.add_argument("--real-tools", action="store_true", help="also image a guest with published tool servers")
    parser.add_argument("--codex", action="store_true", help="also image a guest with the released Codex CLI")
    parser.add_argument("--pack", action="store_true", help="also write one compressed file to publish")
    options = parser.parse_args(arguments)

    needs_npm = options.real_tools or options.codex
    needed = ["qemu-system-x86_64", "dpkg-deb", "xz", "go", "tar", *(["npm"] if needs_npm else [])]
    missing = [tool for tool in needed if not shutil.which(tool)]
    if missing:
        raise SystemExit("missing programs: " + ", ".join(missing) + " (the README lists the packages)")

    out = options.out.resolve()
    cache = (options.cache or out / "downloads").resolve()
    work = out / "work"
    for folder in (out, cache, work):
        folder.mkdir(parents=True, exist_ok=True)
    pins = json.loads(options.pins.read_text())
    scenarios = ["agent", "clean", *(["real"] if options.real_tools else []), *(["codex"] if options.codex else [])]
    if options.fresh:
        for scenario in scenarios:
            (out / f"{scenario}.raw").unlink(missing_ok=True)

    unpack(fetch(pins, pins["kernel"], cache), work / "kernel")
    kernel = work / "kernel/boot" / f"vmlinuz-{pins['kernel_release']}"
    if all((out / f"{name}.raw").exists() for name in scenarios):
        images = {}
    else:
        images = dict.fromkeys(scenarios[:2], build_initramfs(pins, cache, work))
        if options.real_tools:
            images["real"] = build_initramfs(pins, cache, work, "real")
        if options.codex:
            images["codex"] = build_initramfs(pins, cache, work, "codex")
    with ThreadPoolExecutor() as pool:
        jobs = [pool.submit(build_symbols, pins, cache, work, out)]
        jobs += [pool.submit(take_image, name, kernel, initramfs, work, out, options=BOOT_OPTIONS.get(name, ""))
                 for name, initramfs in images.items()]
        for job in jobs:
            job.result()

    lines = []
    for path in [*sorted(out.glob("*.raw")), *sorted(out.glob("symbols/linux/*.xz"))]:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {path.relative_to(out)}")
    (out / "SHA256SUMS").write_text("\n".join(lines) + "\n")
    if options.pack:
        pack(out)
    say("done; checksums are in " + str(out / "SHA256SUMS"))


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except subprocess.CalledProcessError as failure:
        raise SystemExit(f"{failure.cmd[0]} failed with exit code {failure.returncode}, see above") from None
