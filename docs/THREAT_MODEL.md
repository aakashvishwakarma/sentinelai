# Threat model

Assets: secrets, customer data, internal documents, tool permissions, approvals and audit history.

| Threat | Control | Residual risk |
|---|---|---|
| Indirect prompt injection | External-source untrusted label, heuristic inspection, constrained authority | Detection is bypassable; trust boundaries remain essential |
| Unauthorized tools | Registered tool list, default deny, role intersection | Caller identity must be verified by an IdP |
| Dangerous arguments | Required argument checks and size cap | Add per-tool typed schemas and business validation |
| Self approval | Separation-of-duties check | Integrate enterprise identity and approval workflow |
| Audit edits | SHA-256 event hash chain | External anchoring and immutable retention required |
| Secret leakage | Avoid raw prompts/credentials in audit | Add DLP and secret scanning integrations |

Assumptions: API behind authenticated ingress; tools cannot be called directly; runtime secrets come from a secret manager. Current API's principal/roles fields are demonstration-only, not authentication.
