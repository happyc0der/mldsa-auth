#!/usr/bin/env python3
"""Assign Linux mutation campaigns deterministically across parallel nightly shards.

Excludes macOS-only campaigns (v35, which runs in the mutations-macos job).
Balances shards by weighted cost (authd_e2e mutations cost 5x unit tests) using
deterministic longest-processing-time (LPT) greedy assignment.

Usage:
  nightly_shard.py --count 16 --shard N
  nightly_shard.py --verify --count 16
  nightly_shard.py --summary --count 16
"""
import argparse
import pathlib
import sys

MACOS_ONLY = {"v35"}
E2E_WEIGHT = 5


def load_campaigns(repo: pathlib.Path):
    spec_dir = repo / "tools" / "mutations"
    campaigns = []
    for p in sorted(spec_dir.glob("spec_*.txt")):
        camp = p.stem[len("spec_"):]
        if camp in MACOS_ONLY:
            continue
        weight = 0
        count = 0
        for line in p.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            count += 1
            parts = s.split("|", 2)
            ctest = parts[1] if len(parts) >= 2 else ""
            weight += E2E_WEIGHT if "authd_e2e" in ctest else 1
        campaigns.append((camp, count, weight))
    return campaigns


def make_shards(campaigns, n_shards: int):
    if n_shards < 1:
        sys.exit("shard count must be >= 1")
    buckets = [[] for _ in range(n_shards)]
    loads = [0] * n_shards
    # Deterministic LPT: heaviest first, then campaign name for tie-breaking.
    for camp, count, weight in sorted(campaigns, key=lambda x: (-x[2], -x[1], x[0])):
        idx = min(range(n_shards), key=lambda i: (loads[i], i))
        buckets[idx].append((camp, count, weight))
        loads[idx] += weight
    # Keep deterministic order inside each shard.
    return [sorted(b, key=lambda x: x[0]) for b in buckets]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=".")
    ap.add_argument("--count", type=int, required=True)
    ap.add_argument("--shard", type=int)
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--summary", action="store_true")
    args = ap.parse_args()

    repo = pathlib.Path(args.repo)
    all_specs = sorted(
        p.stem[len("spec_"):]
        for p in (repo / "tools" / "mutations").glob("spec_*.txt")
    )
    campaigns = load_campaigns(repo)
    shards = make_shards(campaigns, args.count)

    if args.verify:
        seen = []
        for s in shards:
            seen.extend(c for c, _, _ in s)
        dups = sorted({c for c in seen if seen.count(c) > 1})
        expected_linux = sorted(set(all_specs) - MACOS_ONLY)
        missing = sorted(set(expected_linux) - set(seen))
        extra = sorted(set(seen) - set(expected_linux))
        empty = [i for i, s in enumerate(shards) if not s]
        if dups or missing or extra or empty:
            if dups:
                print(f"ERROR: duplicate campaigns: {dups}", file=sys.stderr)
            if missing:
                print(f"ERROR: missing campaigns: {missing}", file=sys.stderr)
            if extra:
                print(f"ERROR: extra campaigns: {extra}", file=sys.stderr)
            if empty:
                print(f"ERROR: empty shards: {empty}", file=sys.stderr)
            sys.exit(1)
        print(
            f"OK: {len(seen)} Linux campaigns across {args.count} shards "
            f"+ {sorted(MACOS_ONLY)} macOS-only = {len(all_specs)} total"
        )
        return

    if args.summary:
        for i, s in enumerate(shards):
            tot_m = sum(c for _, c, _ in s)
            tot_w = sum(w for _, _, w in s)
            print(f"shard {i:2d}: {len(s):2d} campaigns, {tot_m:3d} mutations, weight={tot_w:3d}")
        return

    if args.shard is None or args.shard < 0 or args.shard >= args.count:
        sys.exit(f"--shard must be in 0..{args.count - 1}")
    print(" ".join(c for c, _, _ in shards[args.shard]))


if __name__ == "__main__":
    main()
