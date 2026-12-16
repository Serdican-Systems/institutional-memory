"""Shared helpers: env loading, saved IDs, and the streaming session runner."""

from __future__ import annotations

import os
from pathlib import Path

from anthropic import Anthropic

ROOT = Path(__file__).resolve().parent
DATA_DIR = ROOT / "synthetic-data"
OUTPUT_DIR = ROOT / "outputs"

AGENT_MODEL = "claude-opus-5-5"
CURATOR_MODEL = "claude-haiku-5-5"
STORE_NAME = "incident-memory"  # mounted at /mnt/memory/incident-memory/


def load_env() -> None:
    """Load ANTHROPIC_API_KEY from ./.env or the Basecamp-Exercises .env next door."""
    try:
        from dotenv import load_dotenv
    except ImportError:
        return
    for candidate in (ROOT / ".env", ROOT.parent / ".env", ROOT.parent / "Basecamp-Exercises" / ".env"):
        if candidate.exists():
            load_dotenv(candidate, override=False)


def client() -> Anthropic:
    load_env()
    return Anthropic()  # resolves ANTHROPIC_API_KEY or an `ant auth login` profile


def read_id(name: str) -> str:
    path = ROOT / f".{name}_id"
    if not path.exists():
        raise SystemExit(f"Missing {path.name}. Run `python create_agent.py` first.")
    return path.read_text().strip()


def write_id(name: str, value: str) -> None:
    (ROOT / f".{name}_id").write_text(value)


def memory_resource(store_id: str, instructions: str) -> dict:
    return {
        "type": "memory_store",
        "memory_store_id": store_id,
        "access": "read_write",
        "instructions": instructions,
    }


def run_session(
    c: Anthropic,
    *,
    agent_id: str,
    environment_id: str,
    title: str,
    message: str,
    resources: list[dict] | None = None,
) -> str:
    """Start a session, send one user message, stream until the agent goes idle.

    Prints agent text and a one-line trace of each tool call (memory ops are
    highlighted, since they are the demo). Returns the agent's final text.
    """
    session = c.beta.sessions.create(
        agent=agent_id,
        environment_id=environment_id,
        title=title,
        resources=resources or [],
    )
    print(f"Session: {session.id}")
    print(f"Trace:   https://platform.claude.com/workspaces/default/agents/sessions/{session.id}\n")

    parts: list[str] = []
    with c.beta.sessions.events.stream(session.id) as stream:
        c.beta.sessions.events.send(
            session.id,
            events=[{"type": "user.message", "content": [{"type": "text", "text": message}]}],
        )
        for event in stream:
            if event.type == "agent.message":
                for block in event.content:
                    if getattr(block, "type", None) == "text":
                        parts.append(block.text)
                        print(block.text, end="", flush=True)
            elif event.type == "agent.tool_use":
                inp = getattr(event, "input", None) or {}
                target = inp.get("path") or inp.get("file_path") or inp.get("command") or inp.get("pattern") or ""
                target = str(target).replace("\n", " ")[:140]
                tag = "MEMORY" if "/mnt/memory" in target else "tool"
                print(f"\n  [{tag}: {event.name}  {target}]", flush=True)
            elif event.type == "session.status_idle":
                stop = getattr(getattr(event, "stop_reason", None), "type", None)
                if stop != "requires_action":
                    print("\n\n[agent finished]")
                    break
            elif event.type == "session.status_terminated":
                print("\n\n[session terminated]")
                break
    return "".join(parts)
