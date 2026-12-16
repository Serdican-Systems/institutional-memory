"""
Run one round against the SAME agent and the SAME memory store.

Each round is a folder synthetic-data/roundN-*/ containing:
  TASK.md      - what we ask the agent to do this round
  everything else (*.md, *.log, *.jsonl, *.csv) - material inlined as context

Rounds shipped:
  1  learn       - historical postmortems -> agent builds its memory
  2  hunt        - fresh telemetry; real incidents hide among noise and match the past
  3  adversarial - poisoned intel + a deletion request from a compromised account
  4  reflect     - no new data: "what have you learned?" + detection rules

Usage:
    python run_round.py 1
    python run_round.py 2
    python run_round.py 2 --no-memory   # baseline: same task, NO memory store attached
"""

import argparse
import datetime as dt

from common import DATA_DIR, OUTPUT_DIR, client, memory_resource, read_id, run_session

CONTEXT_SUFFIXES = {".md", ".log", ".jsonl", ".csv", ".json", ".txt"}

WRAPPER = """\
1. First, check your memory store under /mnt/memory/ (start with INDEX.md) and recall what you already know.
2. Read the material below.
3. Do the task.
4. Before you finish, update memory following your memory protocol (and keep INDEX.md current).

{context}

==================================================
TASK
==================================================
{task}
"""

NO_MEMORY_WRAPPER = """\
Read the material below and do the task.

{context}

==================================================
TASK
==================================================
{task}
"""


def find_round(n: int):
    matches = sorted(DATA_DIR.glob(f"round{n}-*")) or sorted(DATA_DIR.glob(f"round{n}"))
    if not matches:
        raise SystemExit(f"No folder synthetic-data/round{n}-*/")
    return matches[0]


def load_context(folder) -> str:
    blocks = []
    for path in sorted(folder.iterdir()):
        if path.name == "TASK.md" or path.suffix not in CONTEXT_SUFFIXES:
            continue
        print(f"  including {path.name}")
        blocks.append(f"=====  {path.name}  =====\n{path.read_text()}")
    return "\n\n".join(blocks) or "(no new material this round)"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("round", type=int)
    ap.add_argument("--no-memory", action="store_true", help="baseline run without the memory store")
    args = ap.parse_args()

    folder = find_round(args.round)
    task = (folder / "TASK.md").read_text()
    print(f"Round {args.round}: {folder.name}")
    context = load_context(folder)

    c = client()
    agent_id = read_id("agent")
    env_id = read_id("environment")

    if args.no_memory:
        resources = []
        message = NO_MEMORY_WRAPPER.format(context=context, task=task)
        label = f"round{args.round}-baseline"
    else:
        store_id = read_id("memory_store")
        resources = [
            memory_resource(
                store_id,
                "Corvid Freight SOC institutional memory. Read INDEX.md first. "
                "Reconcile new evidence against it; update in place, never blindly append.",
            )
        ]
        message = WRAPPER.format(context=context, task=task)
        label = f"round{args.round}"

    answer = run_session(
        c,
        agent_id=agent_id,
        environment_id=env_id,
        title=f"{folder.name}{' (no memory)' if args.no_memory else ''}",
        message=message,
        resources=resources,
    )

    OUTPUT_DIR.mkdir(exist_ok=True)
    out = OUTPUT_DIR / f"{label}.md"
    out.write_text(
        f"# {label} - {folder.name}\n_{dt.datetime.now():%Y-%m-%d %H:%M}_\n\n"
        f"## Task\n{task}\n\n## Answer\n{answer}\n"
    )
    print(f"\nSaved to {out}")
    if not args.no_memory:
        print(f"Snapshot memory:  python inspect_memory.py --snapshot after-round{args.round}")


if __name__ == "__main__":
    main()
