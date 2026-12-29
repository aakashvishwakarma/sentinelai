# Architecture

```mermaid
flowchart TD
 U[User / Application] --> API[FastAPI Gateway]
 API --> INJ[Content Inspection + Trust Labels]
 INJ --> AG[Agent / Model Adapter]
 AG --> MCP[MCP Tool Permission Gateway]
 MCP --> AUTH[Identity + Role Checks]
 AUTH --> POL[Default-Deny Policy Engine]
 POL -->|Deny| BLOCK[Block]
 POL -->|Approval required| HUMAN[Human Approval]
 POL -->|Allow| TOOL[Registered Tool Adapter]
 HUMAN -->|Approved| TOOL
 HUMAN -->|Rejected / expired| BLOCK
 TOOL --> AUDIT[Hash-Chained Audit]
 BLOCK --> AUDIT
 AUDIT --> DASH[Dashboard / SIEM]
```

## Trust boundaries
External pages, emails, retrieved documents and tool outputs are untrusted. The LLM does not authorize its own actions. Tool execution must only be reachable through the policy gateway. Approval is required for high-impact actions.

## Sequence diagram
```mermaid
sequenceDiagram
 participant A as Agent
 participant S as SentinelAI
 participant P as Policy Engine
 participant H as Approver
 participant T as Tool
 A->>S: Proposed tool call + identity claims
 S->>P: Validate tool, role, args, trust
 P-->>S: Deny / allow / approval required
 alt Approval required
 S->>H: Approval request
 H-->>S: Decision
 end
 opt Authorized
 S->>T: Execute through gateway
 T-->>S: Result
 end
 S-->>A: Controlled result
```
