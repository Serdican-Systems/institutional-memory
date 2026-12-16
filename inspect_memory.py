"""
Inspect, snapshot and diff the agent's memory store.

Usage:
    python inspect_memory.py                      # list files with previews
    python inspect_memory.py --full               # full content
    python inspect_memory.py --snapshot after-round1
    python inspect_memory.py --diff after-round1 after-round2
    python inspect_memory.py --diff after-round1  # snapshot vs live store
"""

import argparse
import difflib
import json

from common import ROOT, client, read_id

SNAP_DIR = ROOT / "snapshots"  # tracked in git so teammates can seed their own store


def fetch_all(c, store_id: str) -> dict[str, str]:
    """Return {path: content} for every memory in the store."""
    out: dict[str, str] = {}
    for item in c.beta.memory_stores.memories.list(store_id, path_prefix="/", view="full"):
        if item.type != "memory":
            continue
        content = getattr(item, "content", None)
        if content is None:
            content = c.beta.memory_stores.memories.retrieve(item.id, memory_store_id=store_id).content or ""
        out[item.path] = content
    return dict(sorted(out.items()))


def load_snapshot(label: str) -> dict[str, str]:
    path = SNAP_DIR / f"{label}.json"
    if not path.exists():
        raise SystemExit(f"No snapshot {path}")
    return json.loads(path.read_text())


def diff(a: dict[str, str], b: dict[str, str], a_label: str, b_label: str) -> None:
    added = sorted(set(b) - set(a))
    removed = sorted(set(a) - set(b))
    changed = sorted(p for p in set(a) & set(b) if a[p] != b[p])
    print(f"Memory diff  {a_label}  ->  {b_label}")
    print(f"  +{len(added)} new   ~{len(changed)} updated   -{len(removed)} removed\n")
    for p in added:
        print(f"\033[32m+ NEW      {p}\033[0m")
    for p in removed:
        print(f"\033[31m- REMOVED  {p}\033[0m")
    for p in changed:
        print(f"\033[33m~ UPDATED  {p}\033[0m")
        for line in difflib.unified_diff(a[p].splitlines(), b[p].splitlines(), lineterm="", n=0):
            if line.startswith(("---", "+++", "@@")):
                continue
            color = "\033[32m" if line.startswith("+") else "\033[31m"
            print(f"    {color}{line}\033[0m")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--full", action="store_true")
    ap.add_argument("--snapshot", metavar="LABEL")
    ap.add_argument("--diff", nargs="+", metavar="LABEL")
    args = ap.parse_args()

    c = client()
    store_id = read_id("memory_store")

    if args.diff:
        a = load_snapshot(args.diff[0])
        if len(args.diff) > 1:
            b, b_label = load_snapshot(args.diff[1]), args.diff[1]
        else:
            b, b_label = fetch_all(c, store_id), "live"
        diff(a, b, args.diff[0], b_label)
        return

    memories = fetch_all(c, store_id)

    if args.snapshot:
        SNAP_DIR.mkdir(parents=True, exist_ok=True)
        path = SNAP_DIR / f"{args.snapshot}.json"
        path.write_text(json.dumps(memories, indent=2))
        print(f"Saved {len(memories)} memories to {path}")
        return

    print(f"Memory store: {store_id}  ({len(memories)} files)\n" + "=" * 60)
    if not memories:
        print("(empty - run `python run_round.py 1` first)")
    for path, content in memories.items():
        print(f"\n--- {path}  ({len(content)} chars) ---")
        print(content if args.full else content[:400] + ("..." if len(content) > 400 else ""))


if __name__ == "__main__":
    main()
