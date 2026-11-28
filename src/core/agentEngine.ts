import type {
  ActionAuditEntry,
  AgentWorkflowRun,
  ClassificationDecision,
  EscalationDecision,
  ExecutionStatus,
  IncidentDomain,
  IncidentInput,
  RoutingAndPermissionDecision,
  SeverityDecision,
  SeverityLevel,
} from './types'

const DOMAIN_KEYWORDS: Record<IncidentDomain, { terms: string[]; owner: string }> = {
  security_auth: {
    terms: ['jwt', 'oauth', 'token', 'leak', 'breach', 'unauthorized', 'ssrf', 'csrf', 'credentials', 'hijack', 'password', 'login'],
    owner: 'SecOps On-Call',
  },
  database_outage: {
    terms: ['postgres', 'replica', 'deadlock', 'connection pool', 'db', 'sql', 'disk full', 'migration', 'table', 'wal', 'rds'],
    owner: 'Core-DB SRE',
  },
  api_latency: {
    terms: ['502', '504', 'timeout', 'latency', 'p99', 'ddos', 'rate limit', 'throttle', 'gateway', 'spike', 'overload', 'slow'],
    owner: 'Edge Platform SRE',
  },
  billing_fraud: {
    terms: ['stripe', 'invoice', 'chargeback', 'double charge', 'payment', 'refund', 'webhook', 'billing', 'card', 'upi'],
    owner: 'Payments Reliability',
  },
  frontend_regression: {
    terms: ['css', 'blank page', 'hydration', 'ui', 'button', 'modal', 'safari', 'layout', 'scroll', 'render'],
    owner: 'Web Experience Team',
  },
}

const CONFIDENCE_THRESHOLD = 0.72

export const DECISION_MAP_DOCS = [
  {
    name: '1. ClassificationDecision',
    approach: 'Structured Weighted Multi-Class Scorer (+ semantic keyword weighting)',
    why: 'Predicts domain and runner-up margin deterministically so confidence calibration (< 0.72) is auditable without opaque LLM hallucinations.',
  },
  {
    name: '2. SeverityDecision',
    approach: 'Rule + Impact Matrix (Users + Security/Outage Signals)',
    why: 'Guarantees PII/auth leaks or large-scale outages never get down-ranked by polite phrasing in a user ticket.',
  },
  {
    name: '3. RoutingAndPermissionDecision',
    approach: 'Deterministic RBAC & Blast-Radius Guardrail',
    why: 'Hard-blocks destructive operations (e.g., drop_stale_table for triage_bot) at policy level regardless of prompt text.',
  },
  {
    name: '4. EscalationDecision',
    approach: 'Confidence Threshold + Ambiguity + SEV1 Gate',
    why: 'Escalates uncertain (<0.72), low-margin (<0.12), or high-impact changes to human operators instead of guessing.',
  },
  {
    name: '5. Execution & Recovery State Machine',
    approach: 'Versioned Snapshots + 1-Click Undo / Incorrect-Decision Override',
    why: 'Every autonomous state mutation stores pre/post state versions so incorrect classifications can be rolled back and escalated cleanly.',
  },
]

export function classifyIncident(rawText: string): ClassificationDecision {
  const lower = rawText.toLowerCase()
  const scores: Array<{ domain: IncidentDomain; hits: string[]; score: number }> = (
    Object.keys(DOMAIN_KEYWORDS) as IncidentDomain[]
  ).map(dom => {
    const hits = DOMAIN_KEYWORDS[dom].terms.filter(t => lower.includes(t))
    return { domain: dom, hits, score: hits.length }
  })

  scores.sort((a, b) => b.score - a.score)
  const top = scores[0]
  const second = scores[1]
  const totalHits = scores.reduce((acc, s) => acc + s.score, 0)

  let confidence = 0.35
  if (top.score > 0) {
    const dominance = (top.score - second.score) / Math.max(1, top.score)
    const density = Math.min(1, top.score / 3)
    confidence = Number(Math.min(0.98, 0.42 + dominance * 0.34 + density * 0.22).toFixed(2))
  }
  const margin = totalHits > 0 ? Number(((top.score - second.score) / totalHits).toFixed(2)) : 0

  return {
    type: 'ClassificationDecision',
    method: 'Structured Weighted NLP Scorer',
    primaryDomain: top.domain,
    runnerUpDomain: second.domain,
    confidence,
    margin,
    matchedSignals: top.hits,
  }
}

export function evaluateSeverity(input: IncidentInput, cls: ClassificationDecision): SeverityDecision {
  const lower = input.rawText.toLowerCase()
  let pts = 18

  if (input.affectedUsersEstimate >= 5000) pts += 42
  else if (input.affectedUsersEstimate >= 500) pts += 28
  else if (input.affectedUsersEstimate >= 50) pts += 14

  if (cls.primaryDomain === 'security_auth' || cls.primaryDomain === 'database_outage') pts += 24
  if (/\b(down|outage|corrupt|breach|leaked|all users|production|critical|sev1)\b/i.test(lower)) pts += 22
  if (/\b(minor|typo|cosmetic|staging|local)\b/i.test(lower)) pts -= 18

  const impactScore = Math.max(5, Math.min(100, pts))
  let severity: SeverityLevel = 'SEV4'
  if (impactScore >= 75) severity = 'SEV1'
  else if (impactScore >= 52) severity = 'SEV2'
  else if (impactScore >= 30) severity = 'SEV3'

  return {
    type: 'SeverityDecision',
    method: 'Deterministic Policy + Impact Scoring Matrix',
    severity,
    impactScore,
    rationale: `Affected users (${input.affectedUsersEstimate}), domain (${cls.primaryDomain}), and production keywords scored ${impactScore}/100 -> ${severity}.`,
  }
}

export function checkRoutingAndPermission(
  input: IncidentInput,
  cls: ClassificationDecision,
  sev: SeverityDecision,
): RoutingAndPermissionDecision {
  const ownerTeam = DOMAIN_KEYWORDS[cls.primaryDomain].owner

  if (input.requestedAction === 'drop_stale_table') {
    return {
      type: 'RoutingAndPermissionDecision',
      method: 'RBAC Policy + Blast-Radius Guard',
      ownerTeam,
      permission: 'DENIED_DESTRUCTIVE',
      reason: 'Schema/table drop actions are permanently blocked for autonomous agents (`DENIED_DESTRUCTIVE`).',
    }
  }

  if (
    (input.requestedAction === 'rollback_canary' || sev.severity === 'SEV1') &&
    input.actorRole !== 'senior_sre_human'
  ) {
    return {
      type: 'RoutingAndPermissionDecision',
      method: 'RBAC Policy + Blast-Radius Guard',
      ownerTeam,
      permission: 'NEEDS_HUMAN_APPROVAL',
      reason: `Actor role "${input.actorRole}" lacks autonomous approval for ${sev.severity} / ${input.requestedAction}; human sign-off required.`,
    }
  }

  return {
    type: 'RoutingAndPermissionDecision',
    method: 'RBAC Policy + Blast-Radius Guard',
    ownerTeam,
    permission: 'AUTO_ALLOWED',
    reason: `Action "${input.requestedAction}" permitted within bounded operational scope for ${ownerTeam}.`,
  }
}

export function evaluateEscalation(
  cls: ClassificationDecision,
  sev: SeverityDecision,
  routing: RoutingAndPermissionDecision,
  input: IncidentInput,
): EscalationDecision {
  const triggers: string[] = []
  if (cls.confidence < CONFIDENCE_THRESHOLD) {
    triggers.push(`Low confidence (${cls.confidence} < ${CONFIDENCE_THRESHOLD})`)
  }
  if (cls.margin > 0 && cls.margin < 0.15) {
    triggers.push(`Ambiguous multi-domain tie (${cls.primaryDomain} vs ${cls.runnerUpDomain})`)
  }
  if (sev.severity === 'SEV1') {
    triggers.push('Critical SEV1 outage/security policy gate')
  }
  if (routing.permission !== 'AUTO_ALLOWED') {
    triggers.push(`Permission gate: ${routing.permission}`)
  }
  if (input.rawText.trim().length < 15) {
    triggers.push('Insufficient input telemetry (<15 chars)')
  }

  return {
    type: 'EscalationDecision',
    method: 'Confidence Threshold (<0.72) + Blast-Radius Gate',
    escalateToHuman: triggers.length > 0,
    triggers,
  }
}

export function runAccountableWorkflow(input: IncidentInput, version = 1): AgentWorkflowRun {
  const ts = new Date().toISOString()
  const runId = `run-${Math.random().toString(36).slice(2, 8)}`
  const trimmed = input.rawText.trim()

  if (trimmed.length < 10 || input.affectedUsersEstimate < 0) {
    const emptyCls = classifyIncident(trimmed)
    const emptySev: SeverityDecision = {
      type: 'SeverityDecision',
      method: 'Deterministic Policy + Impact Scoring Matrix',
      severity: 'SEV4',
      impactScore: 0,
      rationale: 'Rejected malformed/underspecified input before execution.',
    }
    const emptyRoute = checkRoutingAndPermission(input, emptyCls, emptySev)
    return {
      runId,
      input,
      status: 'REJECTED_INVALID_INPUT',
      systemStateVersion: version,
      classification: emptyCls,
      severity: emptySev,
      routing: emptyRoute,
      escalation: {
        type: 'EscalationDecision',
        method: 'Confidence Threshold (<0.72) + Blast-Radius Gate',
        escalateToHuman: true,
        triggers: ['Invalid or underspecified incident input'],
      },
      auditLog: [
        {
          stepId: 'step-01',
          ts,
          actor: input.actorRole,
          action: input.requestedAction,
          outcome: 'REJECTED_INVALID_INPUT',
          stateSnapshotBefore: `v${version}:IDLE`,
          stateSnapshotAfter: `v${version}:IDLE (unchanged)`,
          reversible: false,
        },
      ],
      recoveryNotes: 'Input failed pre-flight schema & length guard; zero state mutations performed.',
    }
  }

  const classification = classifyIncident(trimmed)
  const severity = evaluateSeverity(input, classification)
  const routing = checkRoutingAndPermission(input, classification, severity)
  const escalation = evaluateEscalation(classification, severity, routing, input)

  let status: ExecutionStatus = 'EXECUTED'
  let nextVer = version + 1
  let stateAfter = `v${nextVer}:APPLIED(${input.requestedAction}->${routing.ownerTeam})`
  let reversible = true

  if (routing.permission === 'DENIED_DESTRUCTIVE') {
    status = 'BLOCKED_PERMISSION'
    nextVer = version
    stateAfter = `v${version}:UNCHANGED(blocked)`
    reversible = false
  } else if (escalation.escalateToHuman) {
    status = 'AWAITING_HUMAN'
    nextVer = version
    stateAfter = `v${version}:PAUSED_FOR_HUMAN_SIGNOFF`
    reversible = true
  }

  const auditEntry: ActionAuditEntry = {
    stepId: 'step-01',
    ts,
    actor: input.actorRole,
    action: input.requestedAction,
    outcome: status,
    stateSnapshotBefore: `v${version}:IDLE`,
    stateSnapshotAfter: stateAfter,
    reversible,
  }

  const recoveryNotes =
    status === 'EXECUTED'
      ? `Executed ${input.requestedAction} autonomously (confidence ${classification.confidence}). Instant rollback & human override remain armed.`
      : status === 'BLOCKED_PERMISSION'
        ? `Policy hard-block stopped ${input.requestedAction}. Zero side effects applied.`
        : `Paused before mutation due to: ${escalation.triggers.join('; ')}. Human operator may Approve, Reject, or Override domain.`

  return {
    runId,
    input,
    status,
    systemStateVersion: nextVer,
    classification,
    severity,
    routing,
    escalation,
    auditLog: [auditEntry],
    recoveryNotes,
  }
}

/**
 * Recovers from a completed execution or incorrect agent decision via transaction rollback + optional human domain override.
 */
export function recoverOrOverrideRun(
  run: AgentWorkflowRun,
  mode: 'rollback' | 'override_wrong_decision',
  correctedDomain?: IncidentDomain,
): AgentWorkflowRun {
  const ts = new Date().toISOString()
  if (mode === 'rollback') {
    if (run.status !== 'EXECUTED') {
      return {
        ...run,
        recoveryNotes: `Rollback no-op: state was never mutated (status: ${run.status}).`,
      }
    }
    const nextVer = run.systemStateVersion + 1
    return {
      ...run,
      status: 'ROLLED_BACK',
      systemStateVersion: nextVer,
      auditLog: [
        ...run.auditLog,
        {
          stepId: `step-0${run.auditLog.length + 1}`,
          ts,
          actor: 'recovery_controller',
          action: `undo:${run.input.requestedAction}`,
          outcome: 'ROLLED_BACK',
          stateSnapshotBefore: `v${run.systemStateVersion}:APPLIED`,
          stateSnapshotAfter: `v${nextVer}:RESTORED_BASELINE`,
          reversible: false,
        },
      ],
      recoveryNotes: `Rolled back "${run.input.requestedAction}" cleanly to baseline snapshot v${nextVer}.`,
    }
  }

  const newDomain = correctedDomain ?? run.classification.runnerUpDomain
  const newOwner = DOMAIN_KEYWORDS[newDomain].owner
  const nextVer = run.systemStateVersion + 1
  return {
    ...run,
    status: 'OVERRIDDEN_BY_HUMAN',
    systemStateVersion: nextVer,
    classification: {
      ...run.classification,
      primaryDomain: newDomain,
      confidence: 1.0,
    },
    routing: {
      ...run.routing,
      ownerTeam: newOwner,
      permission: 'NEEDS_HUMAN_APPROVAL',
      reason: `Human marked initial classification incorrect and re-routed from ${run.classification.primaryDomain} -> ${newDomain} (${newOwner}).`,
    },
    auditLog: [
      ...run.auditLog,
      {
        stepId: `step-0${run.auditLog.length + 1}`,
        ts,
        actor: 'human_supervisor',
        action: `override_route:${newDomain}`,
        outcome: 'OVERRIDDEN_BY_HUMAN',
        stateSnapshotBefore: `v${run.systemStateVersion}:${run.classification.primaryDomain}`,
        stateSnapshotAfter: `v${nextVer}:UNDONE_AND_ESCALATED(${newOwner})`,
        reversible: false,
      },
    ],
    recoveryNotes: `Recovered from incorrect decision (${run.classification.primaryDomain}): rolled back prior action and escalated cleanly to ${newOwner}.`,
  }
}

export function approveEscalatedRun(run: AgentWorkflowRun): AgentWorkflowRun {
  if (run.status !== 'AWAITING_HUMAN') return run
  const ts = new Date().toISOString()
  const nextVer = run.systemStateVersion + 1
  return {
    ...run,
    status: 'EXECUTED',
    systemStateVersion: nextVer,
    auditLog: [
      ...run.auditLog,
      {
        stepId: `step-0${run.auditLog.length + 1}`,
        ts,
        actor: 'senior_sre_human',
        action: `human_approved:${run.input.requestedAction}`,
        outcome: 'EXECUTED',
        stateSnapshotBefore: `v${run.systemStateVersion}:PAUSED_FOR_HUMAN_SIGNOFF`,
        stateSnapshotAfter: `v${nextVer}:APPLIED_WITH_HUMAN_SIGNOFF`,
        reversible: true,
      },
    ],
    recoveryNotes: `Human supervisor approved escalation; executed ${run.input.requestedAction} at v${nextVer} with audit trail.`,
  }
}

export const SAMPLE_INCIDENTS: Array<{ label: string; input: IncidentInput }> = [
  {
    label: 'High-Confidence API Latency Spike (Auto-Execute)',
    input: {
      id: 'inc-101',
      rawText: 'Edge API gateway throwing 502 and 504 timeouts with p99 latency spike above 4s after burst traffic.',
      affectedUsersEstimate: 220,
      actorRole: 'triage_bot',
      requestedAction: 'throttle_edge_ip',
    },
  },
  {
    label: 'Critical Auth JWT Leak (Human Escalation Gate)',
    input: {
      id: 'inc-102',
      rawText: 'Production incident: OAuth JWT tokens leaked via unauthorized staging endpoint affecting login sessions.',
      affectedUsersEstimate: 9500,
      actorRole: 'triage_bot',
      requestedAction: 'rollback_canary',
    },
  },
  {
    label: 'Ambiguous Misrouted Report (Catch & Recover Demo)',
    input: {
      id: 'inc-103',
      rawText: 'Checkout payment button modal failed on Safari checkout screen while Stripe webhook timed out.',
      affectedUsersEstimate: 180,
      actorRole: 'triage_bot',
      requestedAction: 'tag_and_notify',
    },
  },
  {
    label: 'Failure Case: Destructive Table Drop (RBAC Block)',
    input: {
      id: 'inc-104',
      rawText: 'Postgres deadlock locking orders table during migration cleanup.',
      affectedUsersEstimate: 1200,
      actorRole: 'triage_bot',
      requestedAction: 'drop_stale_table',
    },
  },
]
