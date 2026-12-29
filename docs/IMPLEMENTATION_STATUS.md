# Implementation status and production backlog

## Implemented in this repository
- FastAPI content inspection and tool authorization endpoints.
- External-source trust labeling and heuristic injection rules.
- Default-deny tool registry, role checks, argument-size guard and high-risk approval requirement.
- In-memory approval flow with separation-of-duties check.
- Local SHA-256 hash-chained audit file and verification endpoint.
- Optional Bedrock Converse adapter and transport-neutral MCP authorization gateway.
- Streamlit audit viewer, Docker Compose, GitHub Actions test workflow and ECS/Fargate Terraform scaffold.
- Unit/security tests and architecture, attack-lab, API and deployment documentation.

## Not yet production-complete
- MCP SDK transport/session wiring and actual MCP server interoperability.
- Verified OIDC/JWT identity integration (the demo API accepts role claims in request bodies).
- Persistent approval database, distributed locking and replay/idempotency controls.
- Real tool adapters and per-tool JSON schemas / semantic argument validation.
- Full AWS ingress (ALB/API Gateway + TLS/WAF), VPC endpoints, secrets, task role, durable audit sink, alarms and autoscaling.
- DLP/secret scanner, robust semantic injection evaluation, red-team corpus expansion and benchmark report.
- Terraform validation and cloud deployment have not been run against an AWS account.

This distinction is intentional: passing local tests is not proof of production security.
