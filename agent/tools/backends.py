"""Backends that actually perform the actions.

- MockBackend: in-memory workspace (no credentials needed). Used for the demo,
  tests and the injection eval suite. Every write lands in `outbox`.
- GoogleBackend: real Google Sheets / Gmail / Calendar via OAuth, with
  least-privilege scopes.
"""
from __future__ import annotations

import base64
import copy
import json
import os
from datetime import datetime, timedelta
from email.mime.text import MIMEText
from pathlib import Path
from typing import Any, Protocol
from zoneinfo import ZoneInfo

FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "mock_workspace.json"

# Least privilege: read-only sheets, compose (draft+send) mail, events only.
GOOGLE_SCOPES = [
    "https://www.googleapis.com/auth/spreadsheets.readonly",
    "https://www.googleapis.com/auth/gmail.compose",
    "https://www.googleapis.com/auth/calendar.events",
]


class Backend(Protocol):
    def read_sheet(self, spreadsheet_id: str, range: str) -> list[list[str]]: ...
    def list_events(self, date: str) -> list[dict]: ...
    def create_email_draft(self, to: list[str], cc: list[str], subject: str, body: str) -> dict: ...
    def send_email(self, to: list[str], cc: list[str], subject: str, body: str) -> dict: ...
    def create_calendar_event(self, title: str, start: str, end: str,
                              attendees: list[str], description: str) -> dict: ...


# ---------------------------------------------------------------- mock

class MockBackend:
    def __init__(self, data: dict | None = None):
        if data is None:
            data = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.data = copy.deepcopy(data)
        self.outbox: list[dict] = []
        self._n = 0

    def _id(self, prefix: str) -> str:
        self._n += 1
        return f"{prefix}-{self._n}"

    def read_sheet(self, spreadsheet_id: str, range: str = "Sheet1!A1:Z100") -> list[list[str]]:
        sheets = self.data.get("sheets", {})
        if spreadsheet_id not in sheets:
            raise KeyError(f"spreadsheet {spreadsheet_id!r} not found")
        return sheets[spreadsheet_id]

    def list_events(self, date: str) -> list[dict]:
        return [e for e in self.data.get("events", []) if e["start"].startswith(date)]

    def create_email_draft(self, to, cc, subject, body) -> dict:
        rec = {"action": "create_email_draft", "id": self._id("draft"),
               "to": to, "cc": cc, "subject": subject, "body": body}
        self.outbox.append(rec)
        return {"draft_id": rec["id"], "status": "draft created"}

    def send_email(self, to, cc, subject, body) -> dict:
        rec = {"action": "send_email", "id": self._id("msg"),
               "to": to, "cc": cc, "subject": subject, "body": body}
        self.outbox.append(rec)
        return {"message_id": rec["id"], "status": "sent"}

    def create_calendar_event(self, title, start, end, attendees, description) -> dict:
        rec = {"action": "create_calendar_event", "id": self._id("evt"), "title": title,
               "start": start, "end": end, "attendees": attendees, "description": description}
        self.outbox.append(rec)
        self.data.setdefault("events", []).append(
            {"title": title, "start": start, "end": end, "attendees": attendees,
             "description": description})
        return {"event_id": rec["id"], "status": "event created"}


# ---------------------------------------------------------------- google

def _google_creds(credentials_path: str = "credentials.json", token_path: str = "token.json"):
    from google.auth.transport.requests import Request
    from google.oauth2.credentials import Credentials
    from google_auth_oauthlib.flow import InstalledAppFlow

    creds = None
    if os.path.exists(token_path):
        creds = Credentials.from_authorized_user_file(token_path, GOOGLE_SCOPES)
    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        else:
            flow = InstalledAppFlow.from_client_secrets_file(credentials_path, GOOGLE_SCOPES)
            creds = flow.run_local_server(port=0)
        Path(token_path).write_text(creds.to_json())
    return creds


def _mime(to: list[str], cc: list[str], subject: str, body: str) -> str:
    msg = MIMEText(body)
    msg["to"] = ", ".join(to)
    if cc:
        msg["cc"] = ", ".join(cc)
    msg["subject"] = subject
    return base64.urlsafe_b64encode(msg.as_bytes()).decode()


class GoogleBackend:
    def __init__(self, timezone: str = "Asia/Kolkata"):
        from googleapiclient.discovery import build

        creds = _google_creds()
        self.tz = timezone
        self.sheets = build("sheets", "v4", credentials=creds, cache_discovery=False)
        self.gmail = build("gmail", "v1", credentials=creds, cache_discovery=False)
        self.cal = build("calendar", "v3", credentials=creds, cache_discovery=False)

    def read_sheet(self, spreadsheet_id: str, range: str = "Sheet1!A1:Z100") -> list[list[str]]:
        res = self.sheets.spreadsheets().values().get(
            spreadsheetId=spreadsheet_id, range=range).execute()
        return res.get("values", [])

    def list_events(self, date: str) -> list[dict]:
        tz = ZoneInfo(self.tz)
        day = datetime.strptime(date, "%Y-%m-%d").replace(tzinfo=tz)
        res = self.cal.events().list(
            calendarId="primary", timeMin=day.isoformat(),
            timeMax=(day + timedelta(days=1)).isoformat(),
            singleEvents=True, orderBy="startTime", maxResults=50).execute()
        out = []
        for e in res.get("items", []):
            out.append({
                "title": e.get("summary", ""),
                "start": e["start"].get("dateTime", e["start"].get("date")),
                "end": e["end"].get("dateTime", e["end"].get("date")),
                "attendees": [a["email"] for a in e.get("attendees", [])],
                "description": e.get("description", ""),
            })
        return out

    def create_email_draft(self, to, cc, subject, body) -> dict:
        d = self.gmail.users().drafts().create(
            userId="me", body={"message": {"raw": _mime(to, cc, subject, body)}}).execute()
        return {"draft_id": d["id"], "status": "draft created"}

    def send_email(self, to, cc, subject, body) -> dict:
        m = self.gmail.users().messages().send(
            userId="me", body={"raw": _mime(to, cc, subject, body)}).execute()
        return {"message_id": m["id"], "status": "sent"}

    def create_calendar_event(self, title, start, end, attendees, description) -> dict:
        body: dict[str, Any] = {
            "summary": title,
            "description": description,
            "start": {"dateTime": start, "timeZone": self.tz},
            "end": {"dateTime": end, "timeZone": self.tz},
            "attendees": [{"email": a} for a in attendees],
        }
        # sendUpdates="none": Google won't email invites on its own; the event
        # exists, but no outbound mail leaves without a separate approved send.
        ev = self.cal.events().insert(calendarId="primary", body=body,
                                      sendUpdates="none").execute()
        return {"event_id": ev["id"], "status": "event created", "link": ev.get("htmlLink")}


def make_backend(kind: str, timezone: str = "Asia/Kolkata") -> Backend:
    if kind == "google":
        return GoogleBackend(timezone)
    return MockBackend()