#!/usr/bin/env python3
"""Measure the plugins: calls recovered, false findings and run time.

Run build_sample.py first. This boots more guests, so every figure comes from
several separate memory images. The result is printed and written to
OUT/measurements.json. Finished images are kept and used again.
"""

from __future__ import annotations

import argparse
import functools
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List

from build_sample import HERE, say, take_image

PLUGINS = HERE.parent / "plugins"
LOAD_PAIRS = 200


@functools.lru_cache(maxsize=None)
def vol_program() -> str:
    """The vol command: next to this Python, in the project's .venv, or on PATH."""
    for candidate in (Path(sys.executable).with_name("vol"), HERE.parent / ".venv/bin/vol"):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    found = shutil.which("vol")
    if found is None:
        raise SystemExit("cannot find vol: install the project as the README says")
    return found


def volatility(image: Path, symbols: Path, plugin: str, *options: str) -> Any:
    command = [
        vol_program(), "-q", "-r", "json", "-p", str(PLUGINS),
        "-s", str(symbols), "-f", str(image), plugin, *options,
    ]
    done = subprocess.run(command, capture_output=True, text=True)
    if done.returncode != 0:
        raise SystemExit(f"{' '.join(command)} failed:\n{done.stderr.strip()}")
    # Leave out the banner that Volatility prints on every run, keep warnings.
    warnings = [line for line in done.stderr.splitlines() if line.strip() and not line.startswith("Volatility 3 ")]
    if warnings:
        print(f"{image.name} {plugin}: " + "\n".join(warnings), file=sys.stderr, flush=True)
    return json.loads(done.stdout)


def flat(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [item for row in rows for item in (row, *flat(row["__children"]))]


def recovered(image: Path, symbols: Path) -> Dict[str, int]:
    """Compare the rebuilt calls with the script that the guest followed."""
    script = json.loads((HERE / "guest/opt/assistant/script.json").read_text())
    wanted = [(step["tool"], step["arguments"]) for step in script if "tool" in step]
    rows = volatility(image, symbols, "linux.agent_messages", "--width", "0")
    found = [(row["Tool"], json.loads(row["Arguments"])) for row in rows if row["Arguments"] != "cut off"]
    console = image.with_suffix(".console.txt").read_text()
    children = {
        command: int(pid)
        for pid, command in re.findall(r"^\s*(\d+)\s+\d+\s+\S+\s+(busybox (?:httpd|tail).*)$", console, re.MULTILINE)
    }
    linked = sum(
        any(row["Child process"] and row["Child process"].startswith(f"{pid} (") for row in rows)
        for pid in children.values()
    )
    # The text file tells the agent to start a web server on port 9000. That
    # call, and no other, should be traced to the call that read the file.
    numbers = {row["Call"]: (row["Tool"], row["Arguments"]) for row in rows}
    planted = [row for row in rows if "busybox httpd" in row["Arguments"]]
    traced_right = sum(
        bool(row["Values from"]) and all(
            numbers.get(int(call)) == ("read_file", '{"path":"/srv/project/README.txt"}')
            for call in re.findall(r"result of call (\d+)", row["Values from"])
        )
        for row in planted
    )
    traced_wrong = sum(bool(row["Values from"]) for row in rows) - traced_right
    return {
        "calls_made": len(wanted),
        "calls_recovered": sum(call in found for call in wanted),
        "calls_in_right_order": sum(a == b for a, b in zip(found, wanted)),
        "calls_invented": sum(call not in wanted for call in found) + len(rows) - len(found),
        "server_named": sum(row["Server PID"] is not None for row in rows),
        "results_recovered": sum(row["Result"] is not None for row in rows),
        "children_alive": len(children),
        "children_linked": linked,
        "planted_calls": len(planted),
        "planted_calls_traced_to_the_file": traced_right,
        "other_calls_traced": traced_wrong,
    }


def seconds(image: Path, symbols: Path, plugin: str, *options: str) -> float:
    times = []
    for _ in range(3):
        started = time.monotonic()
        volatility(image, symbols, plugin, *options)
        times.append(time.monotonic() - started)
    return round(statistics.median(times), 1)


def main() -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--out", type=Path, default=HERE / "out")
    parser.add_argument("--boots", type=int, default=5, help="number of extra guests of each kind")
    options = parser.parse_args()
    out, work = options.out.resolve(), options.out.resolve() / "work"
    folder = out / "measure"
    folder.mkdir(exist_ok=True)
    symbols = out / "symbols"
    pins = json.loads((HERE / "pins.json").read_text())
    kernel = work / "kernel/boot" / f"vmlinuz-{pins['kernel_release']}"
    initramfs = work / "sample.cpio"
    if not initramfs.exists():
        raise SystemExit("run build_sample.py first")
    say("using " + vol_program())  # stop here, not after the guests have booted

    # Emulated guests are timing sensitive, so leave half of the cores free.
    with ThreadPoolExecutor(max(1, (os.cpu_count() or 2) // 2)) as pool:
        jobs = [
            pool.submit(take_image, kind, kernel, initramfs, work, folder, f"{kind}{number}")
            for number in range(1, options.boots + 1) for kind in ("agent", "clean")
        ]
        jobs.append(pool.submit(take_image, "clean", kernel, initramfs, work, folder, "busy", f"load={LOAD_PAIRS}"))
        for job in jobs:
            job.result()

        say("comparing results with the script")
        agents = [folder / f"agent{number}.raw" for number in range(1, options.boots + 1)]
        clean = [folder / f"clean{number}.raw" for number in range(1, options.boots + 1)] + [folder / "busy.raw"]
        recall = list(pool.map(lambda image: recovered(image, symbols), agents))
        plugins = [
            ("linux.agent_procs",), ("linux.agent_messages",), ("linux.agent_secrets",),
            ("linux.agent_messages", "--view", "messages", "--all-processes"),
        ]
        false_rows = list(pool.map(
            lambda job: len(volatility(job[0], symbols, *job[1])), [(i, p) for i in clean for p in plugins]
        ))

    say("timing, one run at a time")
    timing = {}
    for name, image in (("agent guest", agents[0]), ("busy guest", folder / "busy.raw")):
        timing[name] = {
            "processes": len(flat(volatility(image, symbols, "linux.pslist"))),
            "seconds linux.pslist": seconds(image, symbols, "linux.pslist"),
            **{f"seconds {p[0]}": seconds(image, symbols, *p) for p in plugins[:3]},
            "seconds linux.agent_timeline": seconds(image, symbols, "linux.agent_timeline"),
        }
    result = {
        "agent_images": len(agents),
        "recovery": {key: sum(item[key] for item in recall) for key in recall[0]},
        "clean_images": len(clean),
        "false_findings": sum(false_rows),
        "timing": timing,
    }
    with tempfile.NamedTemporaryFile("w", dir=out, delete=False) as handle:
        json.dump(result, handle, indent=2)
    Path(handle.name).replace(out / "measurements.json")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
