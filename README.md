# AegisOps Agent

**Accountable Incident Triage, Permission-Gated Execution & Rollback Recovery System** — built for **[Agents that act. Systems that answer.](https://accountable-agents.devpost.com/)** (*StudentChakra Hackathon, Track: Agent Infrastructure / Community & Operations*).

## Live Links
- **Live Web Application:** https://nitnx.github.io/aegis-ops-agent/
- **GitHub Repository:** https://github.com/nitnx/aegis-ops-agent
- **1080p Demo Video (incl. live recovery from an incorrect decision):** [v1.0.0 Release](https://github.com/nitnx/aegis-ops-agent/releases/tag/v1.0.0) · [Direct CDN MP4](https://cdn.jsdelivr.net/gh/nitnx/aegis-ops-agent@main/demo/aegis-ops-demo.mp4)

---

## 1. Decision Map (5 Typed, Inspectable Decisions)
1. **`ClassificationDecision`** (`Structured Weighted NLP Scorer`): Classifies arbitrary unseen incident text across 5 operational domains (`security_auth`, `database_outage`, `api_latency`, `billing_fraud`, `frontend_regression`) with calibrated confidence (`0–1`) and top-2 runner-up margin (`src/core/agentEngine.ts`). Chosen for deterministic auditability and margin-based ambiguity detection.
2. **`SeverityDecision`** (`Rule + Impact Scoring Matrix`): Computes weighted impact (`0–100`) -> `SEV1..SEV4` from affected users, auth/DB risk multipliers, and outage keywords so polite phrasing never hides critical severity.
3. **`RoutingAndPermissionDecision`** (`Deterministic RBAC & Blast-Radius Guard`): Routes to owning on-call team and enforces strict permission tiers (`AUTO_ALLOWED`, `NEEDS_HUMAN_APPROVAL`, `DENIED_DESTRUCTIVE`).
4. **`EscalationDecision`** (`Confidence Threshold < 0.72 & Policy Gate`): Automatically stops execution (`AWAITING_HUMAN`) when confidence `< 0.72`, runner-up margin `< 0.15`, `SEV1`, or missing RBAC authorization.
5. **Execution & Recovery State Machine (`ActionAuditEntry`)**: Every state transition increments `systemStateVersion` with pre/post snapshots, enabling 1-click **Undo / Rollback** or **"Mark Decision Wrong & Recover"** human re-routing.

## 2. Accountability Layer
- **System State & Audit Log:** Every workflow run records immutable `ActionAuditEntry` snapshots (`stateSnapshotBefore -> stateSnapshotAfter`).
- **Permissions & Access Control:** Destructive schema actions (`drop_stale_table`) are permanently blocked (`DENIED_DESTRUCTIVE`), even for admin roles.
- **Human Escalation & Recovery:** Operators can **Approve** paused escalations, execute **1-Click Undo / Rollback**, or click **Mark Decision Wrong & Recover** to override an inaccurate agent routing and notify the correct team cleanly.

## 3. Testing Evidence (12 Automated Cases incl. 4 Failure Cases)
Run `npm test` to execute `tests/aegis.test.ts` (**12 passing Vitest cases**):
- **4 Failure-Oriented Tests (#9–#12):**
  - `#9` Destructive `drop_stale_table` blocked unconditionally (`BLOCKED_PERMISSION`)
  - `#10` Underspecified/malformed negative user count rejected (`REJECTED_INVALID_INPUT`)
  - `#11` Ambiguous multi-domain tie escalated (`escalateToHuman: true`)
  - `#12` **Wrong Decision Recovery Example:** Agent initially classifies multi-signal webhook timeout under API latency; `recoverOrOverrideRun(..., 'override_wrong_decision', 'billing_fraud')` overrides to `Payments Reliability` with `OVERRIDDEN_BY_HUMAN` audit trail.

## Quick Start
```bash
npm install
npm test
npm run build
npm run dev -- --port 5179
```
