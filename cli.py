"""Terminal version: python cli.py "your request" --allow draft,event

Each write action is printed with its exact arguments, risk and warnings,
and runs only if you type y (or e to edit the JSON first).
"""
from __future__ import annotations

import argparse
import json
import uuid

from langgraph.types import Command

from agent.config import load_settings
from agent.graph import build_graph, final_answer, initial_state, pending_approval, run_config
from agent.llm import get_llm
from agent.tools.backends import MockBackend, make_backend

SCOPE_ALIASES = {"draft": "create_email_draft", "send": "send_email", "event": "create_calendar_event"}


def ask_human(actions: list[dict]) -> dict:
    decisions = {}
    for a in actions:
        print("\n" + "=" * 70)
        print(f"APPROVAL NEEDED  tool={a['tool']}  risk={a['risk'].upper()}")
        for w in a["warnings"]:
            print(f"  ! {w}")
        print(json.dumps(a["args"], indent=2, ensure_ascii=False))
        choice = input("Approve? [y]es / [n]o / [e]dit: ").strip().lower()
        if choice == "y":
            decisions[a["id"]] = {"decision": "approve"}
        elif choice == "e":
            edited = input("Paste edited JSON args on one line: ")
            try:
                decisions[a["id"]] = {"decision": "edit", "args": json.loads(edited)}
            except json.JSONDecodeError:
                print("  Not valid JSON, so this action is rejected.")
                decisions[a["id"]] = {"decision": "reject", "note": "invalid edit"}
        else:
            decisions[a["id"]] = {"decision": "reject", "note": input("Reason (optional): ") or None}
    return decisions


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("request")
    ap.add_argument("--allow", default="draft",
                    help="comma list of write tools allowed: draft,send,event (default: draft)")
    args = ap.parse_args()

    settings = load_settings()
    scope = [SCOPE_ALIASES[x.strip()] for x in args.allow.split(",") if x.strip()]
    backend = make_backend(settings.backend, settings.timezone)
    graph = build_graph(get_llm(settings), backend, settings)

    tid = uuid.uuid4().hex
    graph.invoke(initial_state(args.request, scope), run_config(tid))
    while (actions := pending_approval(graph, tid)) is not None:
        graph.invoke(Command(resume=ask_human(actions)), run_config(tid))

    print("\n" + "=" * 70 + "\n" + final_answer(graph, tid))
    for step in graph.get_state(run_config(tid)).values["trace"]:
        if step["step"] == "blocked":
            print(f"  [blocked] {step['tool']}: {'; '.join(step['reasons'])}")
    if isinstance(backend, MockBackend) and backend.outbox:
        print("\nMock outbox:", json.dumps(backend.outbox, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()