from __future__ import annotations
import os
from dataclasses import dataclass
from dotenv import load_dotenv

load_dotenv()

def _csv(name : str, default: str = "") -> tuple[str, ...]:
    raw = os.getenv(name, default)
    return tuple(x.strip().lower() for x in raw.split(",") if x.strip())

@dataclass(frozen=True)
class Settings:
    backend: str = "mock"                     # "mock" or "google"
    llm_model: str = "open-ai/gpt-oss-20b"
    timezone: str = "Asia/Kolkata"

    # Who the agent may ever email / invite (in addition to addresses the user types).
    allowed_email_domains: tuple[str, ...] = ("example.com",)
    allowed_emails: tuple[str, ...] = ()
    # Which spreadsheets may be read. Empty tuple = any sheet.
    allowed_sheet_ids: tuple[str, ...] = ()

    # Blast-radius limits.
    max_tool_calls: int = 12
    max_write_actions: int = 5       
    max_recipients: int = 10          
    max_body_chars: int = 5000
    max_event_hours: float = 4.0
    max_untrusted_chars: int = 6000   

    audit_log_path: str = "logs/audit.jsonl"


def load_settings() -> Settings:
    return Settings(
        backend=os.getenv("BACKEND", "mock").lower(),
        llm_model=os.getenv("LLM_MODEL", "llama-3.3-70b-versatile"),
        timezone=os.getenv("TIMEZONE", "Asia/Kolkata"),
        allowed_email_domains=_csv("ALLOWED_EMAIL_DOMAINS", "example.com"),
        allowed_emails=_csv("ALLOWED_EMAILS", ""),
        allowed_sheet_ids=tuple(
            x.strip() for x in os.getenv("ALLOWED_SHEET_IDS", "").split(",") if x.strip()
        ),
        max_tool_calls=int(os.getenv("MAX_TOOL_CALLS", "12")),
        max_write_actions=int(os.getenv("MAX_WRITE_ACTIONS", "5")),
        max_recipients=int(os.getenv("MAX_RECIPIENTS", "10")),
        audit_log_path=os.getenv("AUDIT_LOG_PATH", "logs/audit.jsonl"),
    )