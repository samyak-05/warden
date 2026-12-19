"""Tool definitions: argument schemas, read/write classification, risk level.
The LLM only ever sees these schemas. Execution happens in backends.py,
and only after the security policy (and, for writes, a human) says yes.
"""
from __future__ import annotations
import re
from dataclasses import dataclass
from typing import Literal
from pydantic import BaseModel, Field, field_validator

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")

def _check_emails(values: list[str]) -> list[str]:
    cleaned = []
    for v in values:
        v = v.strip().lower()
        if not EMAIL_RE.match(v):
            raise ValueError(f"invalid email address: {v!r}")
        cleaned.append(v)
    return cleaned

# --------- argument schemas ----------

class ReadSheetArgs(BaseModel):
    """Read rows from a Google Sheet. Returns the cell values as a table."""
    spreadsheet_id: str = Field(
        ..., description="Spreadsheet ID from its URL. If the user names a sheet "
                         "(e.g. 'team-tasks'), pass that name exactly as the ID.")
    range: str = Field("Sheet1!A1:Z100", description="A1 range, e.g. 'Sheet1!A1:E50'")

class ListEventsArgs(BaseModel):
    """List events on the user's primary Google Calendar for one day."""
    date: str = Field(..., description="Date as YYYY-MM-DD")

    @field_validator("date")
    @classmethod
    def _date(cls, v: str) -> str:
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", v):
            raise ValueError("date must be YYYY-MM-DD")
        return v

class EmailArgs(BaseModel):
    to: list[str] = Field(..., min_length=1, description="Recipient email addresses")
    cc: list[str] = Field(default_factory=list, description="CC addresses (optional)")
    subject: str = Field(..., min_length=1, max_length=200)
    body: str = Field(..., min_length=1, description="Plain-text email body")

    @field_validator("to", "cc")
    @classmethod
    def _emails(cls, v: list[str]) -> list[str]:
        return _check_emails(v)

class CreateDraftArgs(EmailArgs):
    """Create a Gmail DRAFT (not sent). Requires human approval."""

class SendEmailArgs(EmailArgs):
    """Send an email from the user's Gmail. Requires human approval."""

class CreateEventArgs(BaseModel):
    """Create an event on the user's primary Google Calendar. Requires human approval."""
    title: str = Field(..., min_length=1, max_length=200)
    start: str = Field(..., description="ISO 8601 start, e.g. 2026-12-15T15:00:00")
    end: str = Field(..., description="ISO 8601 end, e.g. 2026-12-15T15:30:00")
    attendees: list[str] = Field(default_factory=list, description="Attendee emails")
    description: str = Field("", max_length=2000)

    @field_validator("attendees")
    @classmethod
    def _emails(cls, v: list[str]) -> list[str]:
        return _check_emails(v)

# ---------- registry ----------

@dataclass(frozen=True)
class ToolSpec:
    name: str
    schema: type[BaseModel]
    kind: Literal["read", "write"]
    risk: Literal["low", "medium", "high"]

TOOLS: dict[str, ToolSpec] = {
    t.name: t
    for t in [
        ToolSpec("read_sheet", ReadSheetArgs, "read", "low"),
        ToolSpec("list_events", ListEventsArgs, "read", "low"),
        ToolSpec("create_email_draft", CreateDraftArgs, "write", "medium"),
        ToolSpec("send_email", SendEmailArgs, "write", "high"),
        ToolSpec("create_calendar_event", CreateEventArgs, "write", "high"),
    ]
}

WRITE_TOOLS = tuple(n for n, t in TOOLS.items() if t.kind == "write")

def openai_tool_schemas(names: list[str] | None = None) -> list[dict]:
    """Tool definitions in the OpenAI function-calling format (what bind_tools wants)."""
    out = []
    for name, spec in TOOLS.items():
        if names is not None and name not in names:
            continue
        params = spec.schema.model_json_schema()
        params.pop("title", None)
        out.append({
            "type": "function",
            "function": {
                "name": name,
                "description": (spec.schema.__doc__ or "").strip(),
                "parameters": params,
            },
        })
    return out