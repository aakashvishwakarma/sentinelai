# Security model and limitations

- Unknown tools are denied by default.
- Roles must intersect the registered tool's allowed roles.
- High-risk actions require a second human approver.
- Untrusted content cannot trigger high-risk actions.
- Audit events are SHA-256 hash chained.

Prompt injection patterns are heuristics, not comprehensive detection. Hash chaining detects modification/reordering but not deletion of the entire tail or rollback. Approval state is in-memory and will be lost on restart. API role claims are currently caller-supplied. This implementation must not be exposed publicly or used for real destructive actions without verified authentication, durable storage, replay protection, per-tool schemas, rate limits, network isolation, external audit anchoring and security review.
