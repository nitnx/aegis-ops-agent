export type IncidentDomain =
  | 'security_auth'
  | 'database_outage'
  | 'api_latency'
  | 'billing_fraud'
  | 'frontend_regression'

export type SeverityLevel = 'SEV1' | 'SEV2' | 'SEV3' | 'SEV4'

export type PermissionTier = 'AUTO_ALLOWED' | 'NEEDS_HUMAN_APPROVAL' | 'DENIED_DESTRUCTIVE'

export type AgentRole = 'triage_bot' | 'senior_sre_human'

export type ExecutionStatus =
  | 'EXECUTED'
  | 'AWAITING_HUMAN'
  | 'BLOCKED_PERMISSION'
  | 'REJECTED_INVALID_INPUT'
  | 'ROLLED_BACK'
  | 'OVERRIDDEN_BY_HUMAN'

export interface IncidentInput {
  id: string
  rawText: string
  affectedUsersEstimate: number
  actorRole: AgentRole
  requestedAction: 'tag_and_notify' | 'throttle_edge_ip' | 'rollback_canary' | 'drop_stale_table'
}

export interface ClassificationDecision {
  type: 'ClassificationDecision'
  method: 'Structured Weighted NLP Scorer'
  primaryDomain: IncidentDomain
  runnerUpDomain: IncidentDomain
  confidence: number // 0..1
  margin: number
  matchedSignals: string[]
}

export interface SeverityDecision {
  type: 'SeverityDecision'
  method: 'Deterministic Policy + Impact Scoring Matrix'
  severity: SeverityLevel
  impactScore: number // 0..100
  rationale: string
}

export interface RoutingAndPermissionDecision {
  type: 'RoutingAndPermissionDecision'
  method: 'RBAC Policy + Blast-Radius Guard'
  ownerTeam: string
  permission: PermissionTier
  reason: string
}

export interface EscalationDecision {
  type: 'EscalationDecision'
  method: 'Confidence Threshold (<0.72) + Blast-Radius Gate'
  escalateToHuman: boolean
  triggers: string[]
}

export interface ActionAuditEntry {
  stepId: string
  ts: string
  actor: string
  action: string
  outcome: ExecutionStatus
  stateSnapshotBefore: string
  stateSnapshotAfter: string
  reversible: boolean
}

export interface AgentWorkflowRun {
  runId: string
  input: IncidentInput
  status: ExecutionStatus
  systemStateVersion: number
  classification: ClassificationDecision
  severity: SeverityDecision
  routing: RoutingAndPermissionDecision
  escalation: EscalationDecision
  auditLog: ActionAuditEntry[]
  recoveryNotes: string
}
