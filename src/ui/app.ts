import {
  approveEscalatedRun,
  DECISION_MAP_DOCS,
  recoverOrOverrideRun,
  runAccountableWorkflow,
  SAMPLE_INCIDENTS,
} from '../core/agentEngine'
import type { AgentRole, AgentWorkflowRun, IncidentDomain, IncidentInput } from '../core/types'

function esc(txt: string): string {
  return txt
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
}

interface AppState {
  tab: 'console' | 'decision_map' | 'accountability'
  draftInput: IncidentInput
  currentRun: AgentWorkflowRun
  overrideDomain: IncidentDomain
}

export function mountAegisApp(root: HTMLElement): void {
  const initialInput: IncidentInput = { ...SAMPLE_INCIDENTS[0].input }
  const state: AppState = {
    tab: 'console',
    draftInput: initialInput,
    currentRun: runAccountableWorkflow(initialInput, 1),
    overrideDomain: 'billing_fraud',
  }

  function render(): void {
    const run = state.currentRun

    root.innerHTML = `
      <div class="ao-shell">
        <header class="ao-header">
          <div class="ao-brand">
            <div class="ao-logo">AO</div>
            <div>
              <h1>AegisOps Agent</h1>
              <p>Accountable Decision Pipeline · Confidence Gates, RBAC Permissions &amp; Rollback Recovery</p>
            </div>
          </div>
          <div class="ao-tabs">
            <button id="tab-console" class="ao-tab ${state.tab === 'console' ? 'active' : ''}" type="button">Live Workflow &amp; Recovery</button>
            <button id="tab-map" class="ao-tab ${state.tab === 'decision_map' ? 'active' : ''}" type="button">Decision Map (5 Typed)</button>
            <button id="tab-acc" class="ao-tab ${state.tab === 'accountability' ? 'active' : ''}" type="button">Accountability &amp; Tests</button>
          </div>
        </header>

        ${
          state.tab === 'console'
            ? `
          <div class="ao-grid">
            <section class="ao-card">
              <h2>1. Arbitrary Input or Test Scenario</h2>
              <div class="ao-presets">
                ${SAMPLE_INCIDENTS.map(
                  (s, idx) => `<button class="ao-btn secondary" data-sample="${idx}" type="button">${esc(s.label)}</button>`,
                ).join('')}
              </div>

              <label class="ao-label">Raw Unseen Incident / Ticket Text</label>
              <textarea id="in-text" class="ao-textarea">${esc(state.draftInput.rawText)}</textarea>

              <div class="ao-form-row">
                <div>
                  <label class="ao-label">Actor Role (RBAC)</label>
                  <select id="in-role" class="ao-select">
                    <option value="triage_bot" ${state.draftInput.actorRole === 'triage_bot' ? 'selected' : ''}>triage_bot (Restricted)</option>
                    <option value="senior_sre_human" ${state.draftInput.actorRole === 'senior_sre_human' ? 'selected' : ''}>senior_sre_human (Admin)</option>
                  </select>
                </div>
                <div>
                  <label class="ao-label">Affected Users</label>
                  <input id="in-users" class="ao-input" type="number" value="${state.draftInput.affectedUsersEstimate}" />
                </div>
              </div>

              <div style="margin-bottom:14px">
                <label class="ao-label">Requested Workflow Action</label>
                <select id="in-action" class="ao-select">
                  <option value="throttle_edge_ip" ${state.draftInput.requestedAction === 'throttle_edge_ip' ? 'selected' : ''}>throttle_edge_ip (Reversible)</option>
                  <option value="tag_and_notify" ${state.draftInput.requestedAction === 'tag_and_notify' ? 'selected' : ''}>tag_and_notify (Reversible)</option>
                  <option value="rollback_canary" ${state.draftInput.requestedAction === 'rollback_canary' ? 'selected' : ''}>rollback_canary (Requires Senior/Approval)</option>
                  <option value="drop_stale_table" ${state.draftInput.requestedAction === 'drop_stale_table' ? 'selected' : ''}>drop_stale_table (Destructive Hard-Block)</option>
                </select>
              </div>

              <button id="btn-run-agent" class="ao-btn" style="width:100%" type="button">Execute Accountable Agent Pipeline</button>
            </section>

            <section class="ao-card">
              <h2>
                <span>2. Typed Decisions, State &amp; Recovery</span>
                <span style="font-family:var(--mono);font-size:12px;color:var(--sky)">State v${run.systemStateVersion} · ${run.runId}</span>
              </h2>

              <div class="ao-banner ${run.status}">
                <div style="display:flex;justify-content:space-between;align-items:center">
                  <strong style="font-family:var(--mono);font-size:16px">STATUS: ${run.status}</strong>
                  <span style="font-family:var(--mono);font-size:12.5px">Confidence: ${(run.classification.confidence * 100).toFixed(0)}%</span>
                </div>
                <div style="margin-top:6px;font-size:13px">${esc(run.recoveryNotes)}</div>
              </div>

              <div class="ao-decisions">
                <div class="ao-dcard">
                  <div class="ao-dcard-title">1. ClassificationDecision</div>
                  <div class="ao-dcard-val">${run.classification.primaryDomain} (${(run.classification.confidence * 100).toFixed(0)}%)</div>
                  <div class="ao-dcard-sub">Runner-up: ${run.classification.runnerUpDomain} (margin ${run.classification.margin}) · Signals: ${esc(run.classification.matchedSignals.join(', ') || 'none')}</div>
                </div>
                <div class="ao-dcard">
                  <div class="ao-dcard-title">2. SeverityDecision</div>
                  <div class="ao-dcard-val">${run.severity.severity} · Impact ${run.severity.impactScore}/100</div>
                  <div class="ao-dcard-sub">${esc(run.severity.rationale)}</div>
                </div>
                <div class="ao-dcard">
                  <div class="ao-dcard-title">3. RoutingAndPermissionDecision</div>
                  <div class="ao-dcard-val">${esc(run.routing.ownerTeam)} · ${run.routing.permission}</div>
                  <div class="ao-dcard-sub">${esc(run.routing.reason)}</div>
                </div>
                <div class="ao-dcard">
                  <div class="ao-dcard-title">4. EscalationDecision</div>
                  <div class="ao-dcard-val">${run.escalation.escalateToHuman ? 'ESCALATE TO HUMAN' : 'AUTONOMOUS SAFE'}</div>
                  <div class="ao-dcard-sub">${esc(run.escalation.triggers.join(' | ') || 'All confidence & permission checks satisfied.')}</div>
                </div>
              </div>

              <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px;align-items:center">
                ${
                  run.status === 'AWAITING_HUMAN'
                    ? `<button id="btn-approve" class="ao-btn emerald" type="button">Human Approve &amp; Execute</button>`
                    : ''
                }
                <button id="btn-rollback" class="ao-btn amber" type="button">1-Click Undo / Rollback</button>
                <select id="override-dom" class="ao-select" style="width:auto">
                  ${(['billing_fraud', 'frontend_regression', 'database_outage', 'security_auth', 'api_latency'] as IncidentDomain[]).map(
                    d => `<option value="${d}" ${state.overrideDomain === d ? 'selected' : ''}>${d}</option>`,
                  ).join('')}
                </select>
                <button id="btn-override" class="ao-btn rose" type="button">Mark Decision Wrong &amp; Recover</button>
              </div>

              <div style="font-size:12px;color:var(--muted);margin-bottom:8px;text-transform:uppercase">Immutable Action &amp; State Audit Log</div>
              ${run.auditLog
                .map(
                  e => `
                <div class="ao-audit-item">
                  <strong>[${e.stepId}] ${e.outcome}</strong> · actor=${esc(e.actor)} · action=${esc(e.action)}<br/>
                  <span style="color:var(--muted)">${esc(e.stateSnapshotBefore)} → ${esc(e.stateSnapshotAfter)}</span>
                </div>
              `,
                )
                .join('')}
            </section>
          </div>
        `
            : state.tab === 'decision_map'
              ? `
            <section class="ao-card">
              <h2>Decision Map — Why Rules, Scoring Models &amp; Thresholds Are Combined</h2>
              <div class="ao-decisions">
                ${DECISION_MAP_DOCS.map(
                  d => `
                  <div class="ao-dcard">
                    <div class="ao-dcard-title">${esc(d.name)}</div>
                    <div class="ao-dcard-val">${esc(d.approach)}</div>
                    <div class="ao-dcard-sub">${esc(d.why)}</div>
                  </div>
                `,
                ).join('')}
              </div>
            </section>
          `
              : `
            <section class="ao-card">
              <h2>Accountability Layer &amp; 12-Case Automated Test Evidence</h2>
              <div class="ao-decisions">
                <div class="ao-dcard">
                  <div class="ao-dcard-title">Permissions &amp; Access Controls</div>
                  <div class="ao-dcard-val">RBAC + Hard-Blocked Destructive Guard</div>
                  <div class="ao-dcard-sub">Destructive operations (drop_stale_table) return BLOCKED_PERMISSION across all roles; SEV1 / rollback_canary requires senior_sre_human or explicit human sign-off.</div>
                </div>
                <div class="ao-dcard">
                  <div class="ao-dcard-title">Recovery &amp; Wrong-Decision Handling</div>
                  <div class="ao-dcard-val">Versioned Snapshots + Human Override</div>
                  <div class="ao-dcard-sub">Every execution increments systemStateVersion with pre/post snapshots; operators can Undo cleanly or Mark Decision Wrong to recover &amp; re-route.</div>
                </div>
              </div>
              <div class="ao-audit-item">
                <strong>Vitest Suite: tests/aegis.test.ts (12 Automated Tests — 4 Failure-Oriented Cases)</strong><br/>
                <span style="color:#34d399">Covers:</span> Auto-execution, SEV1 human gate, confidence &lt; 0.72 escalation, tie-margin detection, RBAC destructive hard-block, underspecified input rejection, state rollback, wrong-decision human override recovery, and approval workflow.
              </div>
            </section>
          `
        }
      </div>
    `

    root.querySelector('#tab-console')?.addEventListener('click', () => {
      state.tab = 'console'
      render()
    })
    root.querySelector('#tab-map')?.addEventListener('click', () => {
      state.tab = 'decision_map'
      render()
    })
    root.querySelector('#tab-acc')?.addEventListener('click', () => {
      state.tab = 'accountability'
      render()
    })

    root.querySelectorAll<HTMLButtonElement>('[data-sample]').forEach(btn => {
      btn.addEventListener('click', () => {
        const s = SAMPLE_INCIDENTS[Number(btn.dataset.sample)]
        if (!s) return
        state.draftInput = { ...s.input }
        state.currentRun = runAccountableWorkflow(state.draftInput, state.currentRun.systemStateVersion)
        render()
      })
    })

    root.querySelector('#btn-run-agent')?.addEventListener('click', () => {
      state.draftInput = {
        id: `inc-${Date.now().toString().slice(-4)}`,
        rawText: root.querySelector<HTMLTextAreaElement>('#in-text')?.value ?? '',
        affectedUsersEstimate: Number(root.querySelector<HTMLInputElement>('#in-users')?.value ?? 0),
        actorRole: (root.querySelector<HTMLSelectElement>('#in-role')?.value ?? 'triage_bot') as AgentRole,
        requestedAction: (root.querySelector<HTMLSelectElement>('#in-action')?.value ?? 'tag_and_notify') as IncidentInput['requestedAction'],
      }
      state.currentRun = runAccountableWorkflow(state.draftInput, state.currentRun.systemStateVersion)
      render()
    })

    root.querySelector('#btn-approve')?.addEventListener('click', () => {
      state.currentRun = approveEscalatedRun(state.currentRun)
      render()
    })

    root.querySelector('#btn-rollback')?.addEventListener('click', () => {
      state.currentRun = recoverOrOverrideRun(state.currentRun, 'rollback')
      render()
    })

    root.querySelector<HTMLSelectElement>('#override-dom')?.addEventListener('change', e => {
      state.overrideDomain = (e.target as HTMLSelectElement).value as IncidentDomain
    })

    root.querySelector('#btn-override')?.addEventListener('click', () => {
      state.currentRun = recoverOrOverrideRun(state.currentRun, 'override_wrong_decision', state.overrideDomain)
      render()
    })
  }

  render()
}
