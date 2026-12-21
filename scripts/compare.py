#!/usr/bin/env python3
"""Tabulate cross-bench results: criterion's JSON plus `go test -bench` output.

Usage: scripts/compare.py <criterion-dir> [go-bench-output]
Prints a Markdown table of median microseconds per call.
"""
import json
import pathlib
import re
import statistics
import sys

OPS = [
    "keys/public-key",
    "schnorr/sign",
    "schnorr/sign+self-verify",
    "schnorr/verify",
    "schnorr/parse+verify",
    "musig2/two-party-round",
    "ecdh",
]
LIBS = [
    ("satp521d1", "satp521d1 (C)"),
    ("satp521d1-pure", "satp521d1 (pure Rust)"),
    ("libp521-rs", "libp521-rs"),
    ("libp521-rs-prepared", "libp521-rs prepared"),
    ("go", "Roasbeef/libp521 (Go)"),
    ("bip340", "BIP 340 (libsecp256k1)"),
]
GO = {
    "PublicKey": "keys/public-key",
    "SignSelfVerify": "schnorr/sign+self-verify",
    "Verify": "schnorr/verify",
    "ParseVerify": "schnorr/parse+verify",
    "Musig2TwoPartyRound": "musig2/two-party-round",
}


def criterion(root):
    out = {}
    for bench in pathlib.Path(root).glob("**/new/benchmark.json"):
        full_id = json.loads(bench.read_text())["full_id"]
        est = json.loads((bench.parent / "estimates.json").read_text())
        op, _, lib = full_id.rpartition("/")
        out[(op, lib)] = est["median"]["point_estimate"] / 1000
    return out


def go(path):
    runs = {}
    for line in pathlib.Path(path).read_text().splitlines():
        m = re.match(r"Benchmark(\w+?)(?:-\d+)?\s+\d+\s+([\d.]+) ns/op", line)
        if m and m.group(1) in GO:
            runs.setdefault(GO[m.group(1)], []).append(float(m.group(2)) / 1000)
    return {(op, "go"): statistics.median(v) for op, v in runs.items()}


def main():
    results = criterion(sys.argv[1])
    if len(sys.argv) > 2:
        results.update(go(sys.argv[2]))
    libs = [(k, name) for k, name in LIBS if any(lib == k for _, lib in results)]
    print("| Operation | " + " | ".join(name for _, name in libs) + " |")
    print("| --- |" + " ---: |" * len(libs))
    for op in OPS:
        row = []
        best = min((results[(op, k)] for k, _ in libs if (op, k) in results and k != "bip340"), default=None)
        for k, _ in libs:
            v = results.get((op, k))
            if v is None:
                row.append("—")
            else:
                cell = f"{v:.2f}"
                row.append(f"**{cell}**" if v == best and k != "bip340" else cell)
        print(f"| {op} | " + " | ".join(row) + " |")
    base = results.get(("schnorr/parse+verify", "bip340"))
    if base:
        print()
        print("Parse + verify as a multiple of a BIP 340 check:")
        print()
        for k, name in libs:
            v = results.get(("schnorr/parse+verify", k))
            if v is not None and k != "bip340":
                print(f"- {name}: {v / base:.2f}×")


if __name__ == "__main__":
    main()
