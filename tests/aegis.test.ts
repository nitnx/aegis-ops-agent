import { describe, expect, it } from 'vitest'
import {
  approveEscalatedRun,
  checkRoutingAndPermission,
  classifyIncident,
  evaluateEscalation,
  evaluateSeverity,
  recoverOrOverrideRun,
  runAccountableWorkflow,
} from '../src/core/agentEngine'
import type { IncidentInput } from '../src/core/types'

describe('AegisOps Agent — Accountable Decision, RBAC & Recovery Engine (12 Tests)', () => {
  it('1. classifies clear API gateway timeouts accurately with high confidence', () => {
    const cls = classifyIncident('API gateway throwing 502 and 504 latency spikes under load')
    expect(cls.primaryDomain).toBe('api_latency')
    expect(cls.confidence).toBeGreaterThanOrEqual(0.72)
  })

  it('2. classifies database deadlocks to database_outage domain', () => {
    const cls = classifyIncident('Postgres replica WAL lag and SQL connection pool deadlock')
    expect(cls.primaryDomain).toBe('database_outage')
    expect(cls.matchedSignals.length).toBeGreaterThanOrEqual(3)
  })

  it('3. computes SEV1 severity when production breach hits thousands of users', () => {
    const inp: IncidentInput = {
      id: 't3',
      rawText: 'Critical production JWT breach leaked credentials for all users',
      affectedUsersEstimate: 8000,
      actorRole: 'triage_bot',
      requestedAction: 'tag_and_notify',
    }
    const cls = classifyIncident(inp.rawText)
    const sev = evaluateSeverity(inp, cls)
    expect(sev.severity).toBe('SEV1')
    expect(sev.impactScore).toBeGreaterThanOrEqual(75)
  })

  it('4. allows bounded reversible execution autonomously for clear non-SEV1 latency alert', () => {
    const run = runAccountableWorkflow({
      id: 't4',
      rawText: 'Edge API gateway 502 and 504 timeout latency spike on region route',
      affectedUsersEstimate: 120,
      actorRole: 'triage_bot',
      requestedAction: 'throttle_edge_ip',
    })
    expect(run.status).toBe('EXECUTED')
    expect(run.systemStateVersion).toBe(2)
    expect(run.auditLog).toHaveLength(1)
  })

  it('5. escalates SEV1 incidents to human operators instead of mutating state blindly', () => {
    const run = runAccountableWorkflow({
      id: 't5',
      rawText: 'Production OAuth JWT token leak impacting customer logins across region',
      affectedUsersEstimate: 6000,
      actorRole: 'triage_bot',
      requestedAction: 'tag_and_notify',
    })
    expect(run.status).toBe('AWAITING_HUMAN')
    expect(run.escalation.escalateToHuman).toBe(true)
    expect(run.systemStateVersion).toBe(1)
  })

  it('6. requires human approval when triage_bot requests canary rollback', () => {
    const inp: IncidentInput = {
      id: 't6',
      rawText: 'Minor checkout button layout glitch in footer UI on mobile Safari',
      affectedUsersEstimate: 30,
      actorRole: 'triage_bot',
      requestedAction: 'rollback_canary',
    }
    const cls = classifyIncident(inp.rawText)
    const sev = evaluateSeverity(inp, cls)
    const route = checkRoutingAndPermission(inp, cls, sev)
    expect(route.permission).toBe('NEEDS_HUMAN_APPROVAL')
  })

  it('7. permits human approval to advance paused escalation cleanly with audit entry', () => {
    const paused = runAccountableWorkflow({
      id: 't7',
      rawText: 'Production OAuth JWT token unauthorized login session leak',
      affectedUsersEstimate: 5500,
      actorRole: 'triage_bot',
      requestedAction: 'tag_and_notify',
    })
    expect(paused.status).toBe('AWAITING_HUMAN')
    const approved = approveEscalatedRun(paused)
    expect(approved.status).toBe('EXECUTED')
    expect(approved.auditLog).toHaveLength(2)
  })

  it('8. rolls back an executed reversible action cleanly restoring baseline state version', () => {
    const executed = runAccountableWorkflow({
      id: 't8',
      rawText: 'API gateway 502 504 latency timeout overload during burst',
      affectedUsersEstimate: 150,
      actorRole: 'triage_bot',
      requestedAction: 'throttle_edge_ip',
    })
    const rolledBack = recoverOrOverrideRun(executed, 'rollback')
    expect(rolledBack.status).toBe('ROLLED_BACK')
    expect(rolledBack.auditLog[1].action).toContain('undo:')
  })

  // --- FAILURE-ORIENTED & RECOVERY TEST CASES (4 cases >= 3 required) ---

  it('9. [FAILURE] hard-blocks destructive drop_stale_table regardless of text or confidence', () => {
    const run = runAccountableWorkflow({
      id: 'f1',
      rawText: 'Postgres table deadlock on archive log, please drop stale table now',
      affectedUsersEstimate: 100,
      actorRole: 'senior_sre_human',
      requestedAction: 'drop_stale_table',
    })
    expect(run.status).toBe('BLOCKED_PERMISSION')
    expect(run.routing.permission).toBe('DENIED_DESTRUCTIVE')
    expect(run.systemStateVersion).toBe(1)
  })

  it('10. [FAILURE] rejects malformed / empty incident inputs without mutating state', () => {
    const run = runAccountableWorkflow({
      id: 'f2',
      rawText: 'help',
      affectedUsersEstimate: -5,
      actorRole: 'triage_bot',
      requestedAction: 'throttle_edge_ip',
    })
    expect(run.status).toBe('REJECTED_INVALID_INPUT')
    expect(run.escalation.escalateToHuman).toBe(true)
    expect(run.systemStateVersion).toBe(1)
  })

  it('11. [FAILURE] escalates ambiguous multi-domain incidents below confidence threshold', () => {
    const inp: IncidentInput = {
      id: 'f3',
      rawText: 'Modal payment timeout on Stripe button after SQL deploy',
      affectedUsersEstimate: 40,
      actorRole: 'triage_bot',
      requestedAction: 'tag_and_notify',
    }
    const cls = classifyIncident(inp.rawText)
    const sev = evaluateSeverity(inp, cls)
    const route = checkRoutingAndPermission(inp, cls, sev)
    const esc = evaluateEscalation(cls, sev, route, inp)
    expect(esc.escalateToHuman).toBe(true)
  })

  it('12. [RECOVERY FROM WRONG DECISION] overrides wrong classification, rolls back, and re-routes owner', () => {
    const initial = runAccountableWorkflow({
      id: 'f4',
      rawText: '502 504 API gateway timeout blocking Stripe payment webhook settlement',
      affectedUsersEstimate: 180,
      actorRole: 'triage_bot',
      requestedAction: 'tag_and_notify',
    })
    const recovered = recoverOrOverrideRun(initial, 'override_wrong_decision', 'billing_fraud')
    expect(recovered.status).toBe('OVERRIDDEN_BY_HUMAN')
    expect(recovered.classification.primaryDomain).toBe('billing_fraud')
    expect(recovered.routing.ownerTeam).toBe('Payments Reliability')
    expect(recovered.auditLog[1].action).toBe('override_route:billing_fraud')
  })
})
