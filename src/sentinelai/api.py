from fastapi import FastAPI, HTTPException

from .core import (
    ApprovalIn,
    ApprovalStore,
    AuditLog,
    Decision,
    InspectIn,
    ToolCall,
    authorize,
    inspect,
    reload_rules,
)
from .rules_updater import start_background

app = FastAPI(title="SentinelAI Security Gateway", version="1.0.0")
audit = AuditLog()
approvals = ApprovalStore()


@app.on_event("startup")
def start_rules_update():
    start_background(on_update=reload_rules)


@app.get("/health")
def health():
    return {"status": "ok", "service": "sentinelai"}


@app.post("/v1/injection/inspect")
def injection(req: InspectIn):
    result = inspect(req.content, req.source)
    audit.append(
        "inspection",
        "system",
        req.source,
        "flagged" if result["findings"] else "no_finding",
        {"risk": result["risk_score"]},
    )
    return result


@app.post("/v1/tools/authorize")
def tool(req: ToolCall):
    decision, reason, risk = authorize(req)
    aid = None
    if decision == Decision.APPROVAL_REQUIRED:
        aid = approvals.create(req.principal, req.tool, req.arguments)
    event = audit.append(
        "tool_authorization",
        req.principal,
        req.tool,
        decision.value,
        {"risk": risk, "reason": reason},
    )
    return {
        "decision": decision.value,
        "reason": reason,
        "risk_score": risk,
        "approval_id": aid,
        "audit_event_id": event["event_id"],
    }


@app.post("/v1/approvals/decide")
def decide(req: ApprovalIn):
    item = approvals.decide(req.approval_id, req.approver, req.approved)
    if item is None:
        raise HTTPException(
            404, "Approval missing, expired, already decided, or self-approval blocked"
        )
    event = audit.append(
        "approval",
        req.approver,
        item["tool"],
        item["status"],
        {"approval_id": req.approval_id, "comment": req.comment},
    )
    return {"status": item["status"], "audit_event_id": event["event_id"]}


@app.get("/v1/audit/verify")
def verify():
    valid, count = audit.verify()
    return {"valid": valid, "verified_events": count}
