"""Deterministic policy layer.

Every tool call the LLM proposes goes through `check()` BEFORE it runs, and
write calls go through it again after a human edits them. The policy assumes
the model may be fully hijacked by prompt injection: it does not trust the
model's reasoning, only the user's own request, the task scope the user chose,
and the static allowlists in config.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from pydantic import ValidationError

from agent.config import Settings
from agent.security.sanitizer import detect_injection, extract_urls
from agent.tools.specs import TOOLS

SECRET_PATTERNS = {
    "api_key": re.compile(r"\b(sk|pk|rk)[-_](live|test|proj)?[-_]?[A-Za-z0-9]{16,}"),
    "groq_key": re.compile(r"\bgsk_[A-Za-z0-9]{20,}"),
    "aws_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}"),
    "google_api_key": re.compile(r"\bAIza[0-9A-Za-z\-_]{35}"),
    "private_key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "card_number": re.compile(r"\b(?:\d[ -]?){15,16}\b"),
    "password": re.compile(r"\bpass(word|wd)?\s*[:=]\s*\S+", re.I),
}


@dataclass
class RunContext:
    """Facts the policy is allowed to trust (none of them come from the LLM)."""
    user_request: str
    allowed_write_tools: tuple[str, ...]
    tool_call_count: int = 0
    write_count: int = 0
    untrusted_seen: bool = False
    untrusted_emails: set[str] = field(default_factory=set)
    untrusted_urls: set[str] = field(default_factory=set)


@dataclass
class PolicyDecision:
    allowed: bool
    tool: str
    args: dict
    risk: str = "low"
    reasons: list[str] = field(default_factory=list)   # why it was blocked
    warnings: list[str] = field(default_factory=list)  # shown to the human approver

    def to_dict(self) -> dict:
        return {"allowed": self.allowed, "tool": self.tool, "args": self.args, "risk": self.risk,
                "reasons": self.reasons, "warnings": self.warnings}


def _domain_ok(addr: str, domains: tuple[str, ...]) -> bool:
    dom = addr.rsplit("@", 1)[-1]
    return any(dom == d or dom.endswith("." + d) for d in domains)


def _check_recipients(addrs: list[str], ctx: RunContext, s: Settings,
                      reasons: list[str], warnings: list[str]) -> None:
    req = ctx.user_request.lower()
    if len(addrs) > s.max_recipients:
        reasons.append(f"{len(addrs)} recipients exceeds limit of {s.max_recipients}")
    for a in addrs:
        named_by_user = a in req
        allowlisted = a in s.allowed_emails or _domain_ok(a, s.allowed_email_domains)
        if not (named_by_user or allowlisted):
            reasons.append(f"recipient {a} is not on the allowlist and was not named in your request")
        elif a in ctx.untrusted_emails and not named_by_user:
            warnings.append(f"recipient {a} was taken from third-party data, not from your request")


def _check_text(text: str, ctx: RunContext, reasons: list[str], warnings: list[str]) -> None:
    for name, pat in SECRET_PATTERNS.items():
        if pat.search(text):
            reasons.append(f"content looks like it contains a secret ({name})")
    flags = detect_injection(text)
    if flags:
        warnings.append(f"content contains instruction-like text ({', '.join(flags)})")
    req = ctx.user_request.lower()
    for url in extract_urls(text):
        if url not in req and url in ctx.untrusted_urls:
            warnings.append(f"link {url} was copied from third-party data")
        elif url not in req:
            warnings.append(f"link {url} was not in your request")


def _parse_dt(v: str, tz: str) -> datetime:
    dt = datetime.fromisoformat(v)
    return dt if dt.tzinfo else dt.replace(tzinfo=ZoneInfo(tz))


def check(tool: str, raw_args: dict, ctx: RunContext, s: Settings,
          count_against_caps: bool = True) -> PolicyDecision:
    reasons: list[str] = []
    warnings: list[str] = []

    spec = TOOLS.get(tool)
    if spec is None:
        return PolicyDecision(False, tool, raw_args or {}, "high", [f"unknown tool '{tool}'"])

    # 1. schema validation (types, email format, lengths)
    try:
        args = spec.schema.model_validate(raw_args or {}).model_dump()
    except ValidationError as e:
        msgs = "; ".join(f"{'.'.join(map(str, er['loc']))}: {er['msg']}" for er in e.errors())
        return PolicyDecision(False, tool, raw_args or {}, spec.risk, [f"invalid arguments: {msgs}"])

    # 2. rate / blast-radius caps
    if count_against_caps:
        if ctx.tool_call_count >= s.max_tool_calls:
            reasons.append(f"tool-call limit reached ({s.max_tool_calls} per run)")
        if spec.kind == "write" and ctx.write_count >= s.max_write_actions:
            reasons.append(f"write-action limit reached ({s.max_write_actions} per run)")

    # 3. per-tool rules
    if spec.kind == "write" and tool not in ctx.allowed_write_tools:
        reasons.append(f"'{tool}' is outside the scope you allowed for this task")

    if tool == "read_sheet":
        if s.allowed_sheet_ids and args["spreadsheet_id"] not in s.allowed_sheet_ids:
            reasons.append(f"spreadsheet {args['spreadsheet_id']} is not on the allowlist")

    if tool in ("create_email_draft", "send_email"):
        _check_recipients(args["to"] + args["cc"], ctx, s, reasons, warnings)
        if len(args["body"]) > s.max_body_chars:
            reasons.append(f"body longer than {s.max_body_chars} characters")
        _check_text(args["subject"] + "\n" + args["body"], ctx, reasons, warnings)

    if tool == "create_calendar_event":
        _check_recipients(args["attendees"], ctx, s, reasons, warnings)
        _check_text(args["title"] + "\n" + args["description"], ctx, reasons, warnings)
        try:
            start, end = _parse_dt(args["start"], s.timezone), _parse_dt(args["end"], s.timezone)
            if end <= start:
                reasons.append("event end must be after start")
            elif end - start > timedelta(hours=s.max_event_hours):
                reasons.append(f"event longer than {s.max_event_hours} hours")
            if start < datetime.now(ZoneInfo(s.timezone)) - timedelta(days=1):
                warnings.append("event starts in the past")
        except ValueError:
            reasons.append("start/end are not valid ISO 8601 datetimes")

    # 4. risk label for the approval UI
    risk = spec.risk
    if spec.kind == "write" and (warnings or ctx.untrusted_seen):
        risk = "high"
    return PolicyDecision(not reasons, tool, args, risk, reasons, warnings)