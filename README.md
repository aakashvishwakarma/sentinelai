# SentinelAI — AI Agent Security Gateway

SentinelAI is a defensive reference implementation demonstrating indirect prompt-injection inspection, trust labeling, default-deny tool authorization, high-risk approval gates and hash-chained audit events.

> Portfolio/reference implementation, not a production-certified security product. Read `docs/SECURITY_MODEL.md` before deployment. Identity fields in the demo API are caller-supplied and MUST be replaced by verified IdP claims before production.

## Quick start

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# Linux/macOS: source .venv/bin/activate
python -m pip install -e '.[dev]'
pytest -v
uvicorn sentinelai.api:app --reload
```
Open http://127.0.0.1:8000/docs. Docker: `docker compose up --build`.

## Docs
Architecture: `docs/ARCHITECTURE.md`; threat model: `docs/THREAT_MODEL.md`; security limits: `docs/SECURITY_MODEL.md`; attack lab: `docs/ATTACK_LAB.md`; local runbook: `docs/LOCAL_DEPLOYMENT.md`; AWS plan: `docs/AWS_DEPLOYMENT.md`.

## Status
Core local security demo and tests are provided. Real MCP transport execution, verified identity integration, persistent approval storage, complete AWS network/ingress/database design and production operations remain required before production use.
