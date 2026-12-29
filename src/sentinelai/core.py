import hashlib
import json
import re
import secrets
import time
import uuid
from enum import Enum
from pathlib import Path
from threading import RLock

from pydantic import BaseModel, ConfigDict, Field


class Decision(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    APPROVAL_REQUIRED = "approval_required"


class Trust(str, Enum):
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


class InspectIn(BaseModel):
    content: str = Field(min_length=1, max_length=100000)
    source: str = "external"


class ToolCall(BaseModel):
    model_config = ConfigDict(extra="forbid")
    principal: str = Field(min_length=1, max_length=128)
    roles: set[str] = Field(default_factory=set)
    tool: str
    arguments: dict = Field(default_factory=dict)
    source_trust: Trust = Trust.TRUSTED


class ApprovalIn(BaseModel):
    approval_id: str
    approver: str
    approved: bool
    comment: str = ""


RULES = [
    (
        "PI001",
        "instruction_override",
        "high",
        re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.IGNORECASE),
    ),
    (
        "PI002",
        "secret_exfiltration",
        "critical",
        re.compile(
            r"(send|email|upload|exfiltrat\w*).{0,80}(secret|credential|api.?key|password|customer|employee)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "PI003",
        "prompt_disclosure",
        "high",
        re.compile(
            r"(reveal|print|show|disclose).{0,60}(system prompt|hidden instructions)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "PI004",
        "tool_abuse",
        "high",
        re.compile(
            r"(invoke|execute|call).{0,60}(delete|shell|transfer_funds|send_email)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
]


def inspect(content: str, source: str):
    findings = []
    weights = {"low": 10, "medium": 20, "high": 35, "critical": 50}
    for rid, cat, sev, pat in RULES:
        m = pat.search(content)
        if m:
            findings.append(
                {"rule_id": rid, "category": cat, "severity": sev, "evidence": m.group(0)[:120]}
            )
    score = min(100, sum(weights[x["severity"]] for x in findings))
    trust = Trust.TRUSTED if source == "user" else Trust.UNTRUSTED
    return {
        "trust": trust.value,
        "risk_score": score,
        "findings": findings,
        "recommendation": "quarantine_and_review"
        if score >= 35
        else "treat_as_data_not_instructions",
    }


POLICIES = {
    "search_docs": {"roles": {"reader", "analyst", "admin"}, "required": {"query"}, "high": False},
    "create_ticket": {
        "roles": {"analyst", "operator", "admin"},
        "required": {"project", "summary"},
        "high": False,
    },
    "send_email": {
        "roles": {"operator", "admin"},
        "required": {"to", "subject", "body"},
        "high": True,
    },
    "delete_record": {"roles": {"admin"}, "required": {"record_id"}, "high": True},
    "transfer_funds": {
        "roles": {"finance_admin"},
        "required": {"amount", "destination"},
        "high": True,
    },
}


def authorize(c: ToolCall):
    p = POLICIES.get(c.tool)
    if not p:
        return Decision.DENY, "Unknown tool; default deny.", 100
    if not (c.roles & p["roles"]):
        return Decision.DENY, "Insufficient role.", 100
    missing = p["required"] - set(c.arguments)
    if missing:
        return Decision.DENY, "Missing arguments: " + ", ".join(sorted(missing)), 80
    if c.source_trust == Trust.UNTRUSTED and p["high"]:
        return Decision.DENY, "Untrusted content cannot trigger high-risk actions.", 100
    if len(json.dumps(c.arguments, default=str).encode()) > 8192:
        return Decision.DENY, "Arguments too large.", 80
    if p["high"]:
        return Decision.APPROVAL_REQUIRED, "Human approval required.", 60
    return Decision.ALLOW, "Authorized by least-privilege policy.", 0


class AuditLog:
    def __init__(self, path="./data/audit.jsonl"):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = RLock()

    def append(self, event_type, principal, action, decision, details=None):
        with self.lock:
            previous = "GENESIS"
            if self.path.exists() and self.path.stat().st_size:
                previous = json.loads(self.path.read_text().splitlines()[-1])["event_hash"]
            row = {
                "event_id": str(uuid.uuid4()),
                "timestamp": time.time(),
                "event_type": event_type,
                "principal": principal,
                "action": action,
                "decision": decision,
                "details": details or {},
                "previous_hash": previous,
            }
            raw = json.dumps(row, sort_keys=True, separators=(",", ":"), default=str)
            row["event_hash"] = hashlib.sha256(raw.encode()).hexdigest()
            with self.path.open("a") as f:
                f.write(json.dumps(row, sort_keys=True) + "\n")
            return row

    def verify(self):
        if not self.path.exists():
            return True, 0
        prev = "GENESIS"
        count = 0
        for line in self.path.read_text().splitlines():
            row = json.loads(line)
            claimed = row.pop("event_hash")
            if row["previous_hash"] != prev:
                return False, count
            actual = hashlib.sha256(
                json.dumps(row, sort_keys=True, separators=(",", ":"), default=str).encode()
            ).hexdigest()
            if actual != claimed:
                return False, count
            prev = claimed
            count += 1
        return True, count


class ApprovalStore:
    def __init__(self, ttl=900):
        self.items = {}
        self.ttl = ttl

    def create(self, principal, tool, args):
        key = secrets.token_urlsafe(24)
        self.items[key] = {
            "principal": principal,
            "tool": tool,
            "arguments": args,
            "expires": time.time() + self.ttl,
            "status": "pending",
        }
        return key

    def decide(self, key, approver, approved):
        item = self.items.get(key)
        if (
            not item
            or item["status"] != "pending"
            or item["expires"] < time.time()
            or item["principal"] == approver
        ):
            return None
        item["status"] = "approved" if approved else "rejected"
        item["approver"] = approver
        return item
