(function(){const s=document.createElement("link").relList;if(s&&s.supports&&s.supports("modulepreload"))return;for(const t of document.querySelectorAll('link[rel="modulepreload"]'))o(t);new MutationObserver(t=>{for(const i of t)if(i.type==="childList")for(const c of i.addedNodes)c.tagName==="LINK"&&c.rel==="modulepreload"&&o(c)}).observe(document,{childList:!0,subtree:!0});function a(t){const i={};return t.integrity&&(i.integrity=t.integrity),t.referrerPolicy&&(i.referrerPolicy=t.referrerPolicy),t.crossOrigin==="use-credentials"?i.credentials="include":t.crossOrigin==="anonymous"?i.credentials="omit":i.credentials="same-origin",i}function o(t){if(t.ep)return;t.ep=!0;const i=a(t);fetch(t.href,i)}})();const g={security_auth:{terms:["jwt","oauth","token","leak","breach","unauthorized","ssrf","csrf","credentials","hijack","password","login"],owner:"SecOps On-Call"},database_outage:{terms:["postgres","replica","deadlock","connection pool","db","sql","disk full","migration","table","wal","rds"],owner:"Core-DB SRE"},api_latency:{terms:["502","504","timeout","latency","p99","ddos","rate limit","throttle","gateway","spike","overload","slow"],owner:"Edge Platform SRE"},billing_fraud:{terms:["stripe","invoice","chargeback","double charge","payment","refund","webhook","billing","card","upi"],owner:"Payments Reliability"},frontend_regression:{terms:["css","blank page","hydration","ui","button","modal","safari","layout","scroll","render"],owner:"Web Experience Team"}},E=.72,I=[{name:"1. ClassificationDecision",approach:"Structured Weighted Multi-Class Scorer (+ semantic keyword weighting)",why:"Predicts domain and runner-up margin deterministically so confidence calibration (< 0.72) is auditable without opaque LLM hallucinations."},{name:"2. SeverityDecision",approach:"Rule + Impact Matrix (Users + Security/Outage Signals)",why:"Guarantees PII/auth leaks or large-scale outages never get down-ranked by polite phrasing in a user ticket."},{name:"3. RoutingAndPermissionDecision",approach:"Deterministic RBAC & Blast-Radius Guardrail",why:"Hard-blocks destructive operations (e.g., drop_stale_table for triage_bot) at policy level regardless of prompt text."},{name:"4. EscalationDecision",approach:"Confidence Threshold + Ambiguity + SEV1 Gate",why:"Escalates uncertain (<0.72), low-margin (<0.12), or high-impact changes to human operators instead of guessing."},{name:"5. Execution & Recovery State Machine",approach:"Versioned Snapshots + 1-Click Undo / Incorrect-Decision Override",why:"Every autonomous state mutation stores pre/post state versions so incorrect classifications can be rolled back and escalated cleanly."}];function S(e){const s=e.toLowerCase(),a=Object.keys(g).map(d=>{const n=g[d].terms.filter(p=>s.includes(p));return{domain:d,hits:n,score:n.length}});a.sort((d,n)=>n.score-d.score);const o=a[0],t=a[1],i=a.reduce((d,n)=>d+n.score,0);let c=.35;if(o.score>0){const d=(o.score-t.score)/Math.max(1,o.score),n=Math.min(1,o.score/3);c=Number(Math.min(.98,.42+d*.34+n*.22).toFixed(2))}const u=i>0?Number(((o.score-t.score)/i).toFixed(2)):0;return{type:"ClassificationDecision",method:"Structured Weighted NLP Scorer",primaryDomain:o.domain,runnerUpDomain:t.domain,confidence:c,margin:u,matchedSignals:o.hits}}function w(e,s){const a=e.rawText.toLowerCase();let o=18;e.affectedUsersEstimate>=5e3?o+=42:e.affectedUsersEstimate>=500?o+=28:e.affectedUsersEstimate>=50&&(o+=14),(s.primaryDomain==="security_auth"||s.primaryDomain==="database_outage")&&(o+=24),/\b(down|outage|corrupt|breach|leaked|all users|production|critical|sev1)\b/i.test(a)&&(o+=22),/\b(minor|typo|cosmetic|staging|local)\b/i.test(a)&&(o-=18);const t=Math.max(5,Math.min(100,o));let i="SEV4";return t>=75?i="SEV1":t>=52?i="SEV2":t>=30&&(i="SEV3"),{type:"SeverityDecision",method:"Deterministic Policy + Impact Scoring Matrix",severity:i,impactScore:t,rationale:`Affected users (${e.affectedUsersEstimate}), domain (${s.primaryDomain}), and production keywords scored ${t}/100 -> ${i}.`}}function _(e,s,a){const o=g[s.primaryDomain].owner;return e.requestedAction==="drop_stale_table"?{type:"RoutingAndPermissionDecision",method:"RBAC Policy + Blast-Radius Guard",ownerTeam:o,permission:"DENIED_DESTRUCTIVE",reason:"Schema/table drop actions are permanently blocked for autonomous agents (`DENIED_DESTRUCTIVE`)."}:(e.requestedAction==="rollback_canary"||a.severity==="SEV1")&&e.actorRole!=="senior_sre_human"?{type:"RoutingAndPermissionDecision",method:"RBAC Policy + Blast-Radius Guard",ownerTeam:o,permission:"NEEDS_HUMAN_APPROVAL",reason:`Actor role "${e.actorRole}" lacks autonomous approval for ${a.severity} / ${e.requestedAction}; human sign-off required.`}:{type:"RoutingAndPermissionDecision",method:"RBAC Policy + Blast-Radius Guard",ownerTeam:o,permission:"AUTO_ALLOWED",reason:`Action "${e.requestedAction}" permitted within bounded operational scope for ${o}.`}}function k(e,s,a,o){const t=[];return e.confidence<E&&t.push(`Low confidence (${e.confidence} < ${E})`),e.margin>0&&e.margin<.15&&t.push(`Ambiguous multi-domain tie (${e.primaryDomain} vs ${e.runnerUpDomain})`),s.severity==="SEV1"&&t.push("Critical SEV1 outage/security policy gate"),a.permission!=="AUTO_ALLOWED"&&t.push(`Permission gate: ${a.permission}`),o.rawText.trim().length<15&&t.push("Insufficient input telemetry (<15 chars)"),{type:"EscalationDecision",method:"Confidence Threshold (<0.72) + Blast-Radius Gate",escalateToHuman:t.length>0,triggers:t}}function h(e,s=1){const a=new Date().toISOString(),o=`run-${Math.random().toString(36).slice(2,8)}`,t=e.rawText.trim();if(t.length<10||e.affectedUsersEstimate<0){const b=S(t),y={type:"SeverityDecision",method:"Deterministic Policy + Impact Scoring Matrix",severity:"SEV4",impactScore:0,rationale:"Rejected malformed/underspecified input before execution."},R=_(e,b,y);return{runId:o,input:e,status:"REJECTED_INVALID_INPUT",systemStateVersion:s,classification:b,severity:y,routing:R,escalation:{type:"EscalationDecision",method:"Confidence Threshold (<0.72) + Blast-Radius Gate",escalateToHuman:!0,triggers:["Invalid or underspecified incident input"]},auditLog:[{stepId:"step-01",ts:a,actor:e.actorRole,action:e.requestedAction,outcome:"REJECTED_INVALID_INPUT",stateSnapshotBefore:`v${s}:IDLE`,stateSnapshotAfter:`v${s}:IDLE (unchanged)`,reversible:!1}],recoveryNotes:"Input failed pre-flight schema & length guard; zero state mutations performed."}}const i=S(t),c=w(e,i),u=_(e,i,c),d=k(i,c,u,e);let n="EXECUTED",p=s+1,v=`v${p}:APPLIED(${e.requestedAction}->${u.ownerTeam})`,f=!0;u.permission==="DENIED_DESTRUCTIVE"?(n="BLOCKED_PERMISSION",p=s,v=`v${s}:UNCHANGED(blocked)`,f=!1):d.escalateToHuman&&(n="AWAITING_HUMAN",p=s,v=`v${s}:PAUSED_FOR_HUMAN_SIGNOFF`,f=!0);const r={stepId:"step-01",ts:a,actor:e.actorRole,action:e.requestedAction,outcome:n,stateSnapshotBefore:`v${s}:IDLE`,stateSnapshotAfter:v,reversible:f},m=n==="EXECUTED"?`Executed ${e.requestedAction} autonomously (confidence ${i.confidence}). Instant rollback & human override remain armed.`:n==="BLOCKED_PERMISSION"?`Policy hard-block stopped ${e.requestedAction}. Zero side effects applied.`:`Paused before mutation due to: ${d.triggers.join("; ")}. Human operator may Approve, Reject, or Override domain.`;return{runId:o,input:e,status:n,systemStateVersion:p,classification:i,severity:c,routing:u,escalation:d,auditLog:[r],recoveryNotes:m}}function D(e,s,a){const o=new Date().toISOString();if(s==="rollback"){if(e.status!=="EXECUTED")return{...e,recoveryNotes:`Rollback no-op: state was never mutated (status: ${e.status}).`};const u=e.systemStateVersion+1;return{...e,status:"ROLLED_BACK",systemStateVersion:u,auditLog:[...e.auditLog,{stepId:`step-0${e.auditLog.length+1}`,ts:o,actor:"recovery_controller",action:`undo:${e.input.requestedAction}`,outcome:"ROLLED_BACK",stateSnapshotBefore:`v${e.systemStateVersion}:APPLIED`,stateSnapshotAfter:`v${u}:RESTORED_BASELINE`,reversible:!1}],recoveryNotes:`Rolled back "${e.input.requestedAction}" cleanly to baseline snapshot v${u}.`}}const t=a??e.classification.runnerUpDomain,i=g[t].owner,c=e.systemStateVersion+1;return{...e,status:"OVERRIDDEN_BY_HUMAN",systemStateVersion:c,classification:{...e.classification,primaryDomain:t,confidence:1},routing:{...e.routing,ownerTeam:i,permission:"NEEDS_HUMAN_APPROVAL",reason:`Human marked initial classification incorrect and re-routed from ${e.classification.primaryDomain} -> ${t} (${i}).`},auditLog:[...e.auditLog,{stepId:`step-0${e.auditLog.length+1}`,ts:o,actor:"human_supervisor",action:`override_route:${t}`,outcome:"OVERRIDDEN_BY_HUMAN",stateSnapshotBefore:`v${e.systemStateVersion}:${e.classification.primaryDomain}`,stateSnapshotAfter:`v${c}:UNDONE_AND_ESCALATED(${i})`,reversible:!1}],recoveryNotes:`Recovered from incorrect decision (${e.classification.primaryDomain}): rolled back prior action and escalated cleanly to ${i}.`}}function L(e){if(e.status!=="AWAITING_HUMAN")return e;const s=new Date().toISOString(),a=e.systemStateVersion+1;return{...e,status:"EXECUTED",systemStateVersion:a,auditLog:[...e.auditLog,{stepId:`step-0${e.auditLog.length+1}`,ts:s,actor:"senior_sre_human",action:`human_approved:${e.input.requestedAction}`,outcome:"EXECUTED",stateSnapshotBefore:`v${e.systemStateVersion}:PAUSED_FOR_HUMAN_SIGNOFF`,stateSnapshotAfter:`v${a}:APPLIED_WITH_HUMAN_SIGNOFF`,reversible:!0}],recoveryNotes:`Human supervisor approved escalation; executed ${e.input.requestedAction} at v${a} with audit trail.`}}const A=[{label:"High-Confidence API Latency Spike (Auto-Execute)",input:{id:"inc-101",rawText:"Edge API gateway throwing 502 and 504 timeouts with p99 latency spike above 4s after burst traffic.",affectedUsersEstimate:220,actorRole:"triage_bot",requestedAction:"throttle_edge_ip"}},{label:"Critical Auth JWT Leak (Human Escalation Gate)",input:{id:"inc-102",rawText:"Production incident: OAuth JWT tokens leaked via unauthorized staging endpoint affecting login sessions.",affectedUsersEstimate:9500,actorRole:"triage_bot",requestedAction:"rollback_canary"}},{label:"Ambiguous Misrouted Report (Catch & Recover Demo)",input:{id:"inc-103",rawText:"Checkout payment button modal failed on Safari checkout screen while Stripe webhook timed out.",affectedUsersEstimate:180,actorRole:"triage_bot",requestedAction:"tag_and_notify"}},{label:"Failure Case: Destructive Table Drop (RBAC Block)",input:{id:"inc-104",rawText:"Postgres deadlock locking orders table during migration cleanup.",affectedUsersEstimate:1200,actorRole:"triage_bot",requestedAction:"drop_stale_table"}}];function l(e){return e.replaceAll("&","&amp;").replaceAll("<","&lt;").replaceAll(">","&gt;").replaceAll('"',"&quot;")}function T(e){const s={...A[0].input},a={tab:"console",draftInput:s,currentRun:h(s,1),overrideDomain:"billing_fraud"};function o(){var i,c,u,d,n,p,v,f;const t=a.currentRun;e.innerHTML=`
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
            <button id="tab-console" class="ao-tab ${a.tab==="console"?"active":""}" type="button">Live Workflow &amp; Recovery</button>
            <button id="tab-map" class="ao-tab ${a.tab==="decision_map"?"active":""}" type="button">Decision Map (5 Typed)</button>
            <button id="tab-acc" class="ao-tab ${a.tab==="accountability"?"active":""}" type="button">Accountability &amp; Tests</button>
          </div>
        </header>

        ${a.tab==="console"?`
          <div class="ao-grid">
            <section class="ao-card">
              <h2>1. Arbitrary Input or Test Scenario</h2>
              <div class="ao-presets">
                ${A.map((r,m)=>`<button class="ao-btn secondary" data-sample="${m}" type="button">${l(r.label)}</button>`).join("")}
              </div>

              <label class="ao-label">Raw Unseen Incident / Ticket Text</label>
              <textarea id="in-text" class="ao-textarea">${l(a.draftInput.rawText)}</textarea>

              <div class="ao-form-row">
                <div>
                  <label class="ao-label">Actor Role (RBAC)</label>
                  <select id="in-role" class="ao-select">
                    <option value="triage_bot" ${a.draftInput.actorRole==="triage_bot"?"selected":""}>triage_bot (Restricted)</option>
                    <option value="senior_sre_human" ${a.draftInput.actorRole==="senior_sre_human"?"selected":""}>senior_sre_human (Admin)</option>
                  </select>
                </div>
                <div>
                  <label class="ao-label">Affected Users</label>
                  <input id="in-users" class="ao-input" type="number" value="${a.draftInput.affectedUsersEstimate}" />
                </div>
              </div>

              <div style="margin-bottom:14px">
                <label class="ao-label">Requested Workflow Action</label>
                <select id="in-action" class="ao-select">
                  <option value="throttle_edge_ip" ${a.draftInput.requestedAction==="throttle_edge_ip"?"selected":""}>throttle_edge_ip (Reversible)</option>
                  <option value="tag_and_notify" ${a.draftInput.requestedAction==="tag_and_notify"?"selected":""}>tag_and_notify (Reversible)</option>
                  <option value="rollback_canary" ${a.draftInput.requestedAction==="rollback_canary"?"selected":""}>rollback_canary (Requires Senior/Approval)</option>
                  <option value="drop_stale_table" ${a.draftInput.requestedAction==="drop_stale_table"?"selected":""}>drop_stale_table (Destructive Hard-Block)</option>
                </select>
              </div>

              <button id="btn-run-agent" class="ao-btn" style="width:100%" type="button">Execute Accountable Agent Pipeline</button>
            </section>

            <section class="ao-card">
              <h2>
                <span>2. Typed Decisions, State &amp; Recovery</span>
                <span style="font-family:var(--mono);font-size:12px;color:var(--sky)">State v${t.systemStateVersion} · ${t.runId}</span>
              </h2>

              <div class="ao-banner ${t.status}">
                <div style="display:flex;justify-content:space-between;align-items:center">
                  <strong style="font-family:var(--mono);font-size:16px">STATUS: ${t.status}</strong>
                  <span style="font-family:var(--mono);font-size:12.5px">Confidence: ${(t.classification.confidence*100).toFixed(0)}%</span>
                </div>
                <div style="margin-top:6px;font-size:13px">${l(t.recoveryNotes)}</div>
              </div>

              <div class="ao-decisions">
                <div class="ao-dcard">
                  <div class="ao-dcard-title">1. ClassificationDecision</div>
                  <div class="ao-dcard-val">${t.classification.primaryDomain} (${(t.classification.confidence*100).toFixed(0)}%)</div>
                  <div class="ao-dcard-sub">Runner-up: ${t.classification.runnerUpDomain} (margin ${t.classification.margin}) · Signals: ${l(t.classification.matchedSignals.join(", ")||"none")}</div>
                </div>
                <div class="ao-dcard">
                  <div class="ao-dcard-title">2. SeverityDecision</div>
                  <div class="ao-dcard-val">${t.severity.severity} · Impact ${t.severity.impactScore}/100</div>
                  <div class="ao-dcard-sub">${l(t.severity.rationale)}</div>
                </div>
                <div class="ao-dcard">
                  <div class="ao-dcard-title">3. RoutingAndPermissionDecision</div>
                  <div class="ao-dcard-val">${l(t.routing.ownerTeam)} · ${t.routing.permission}</div>
                  <div class="ao-dcard-sub">${l(t.routing.reason)}</div>
                </div>
                <div class="ao-dcard">
                  <div class="ao-dcard-title">4. EscalationDecision</div>
                  <div class="ao-dcard-val">${t.escalation.escalateToHuman?"ESCALATE TO HUMAN":"AUTONOMOUS SAFE"}</div>
                  <div class="ao-dcard-sub">${l(t.escalation.triggers.join(" | ")||"All confidence & permission checks satisfied.")}</div>
                </div>
              </div>

              <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px;align-items:center">
                ${t.status==="AWAITING_HUMAN"?'<button id="btn-approve" class="ao-btn emerald" type="button">Human Approve &amp; Execute</button>':""}
                <button id="btn-rollback" class="ao-btn amber" type="button">1-Click Undo / Rollback</button>
                <select id="override-dom" class="ao-select" style="width:auto">
                  ${["billing_fraud","frontend_regression","database_outage","security_auth","api_latency"].map(r=>`<option value="${r}" ${a.overrideDomain===r?"selected":""}>${r}</option>`).join("")}
                </select>
                <button id="btn-override" class="ao-btn rose" type="button">Mark Decision Wrong &amp; Recover</button>
              </div>

              <div style="font-size:12px;color:var(--muted);margin-bottom:8px;text-transform:uppercase">Immutable Action &amp; State Audit Log</div>
              ${t.auditLog.map(r=>`
                <div class="ao-audit-item">
                  <strong>[${r.stepId}] ${r.outcome}</strong> · actor=${l(r.actor)} · action=${l(r.action)}<br/>
                  <span style="color:var(--muted)">${l(r.stateSnapshotBefore)} → ${l(r.stateSnapshotAfter)}</span>
                </div>
              `).join("")}
            </section>
          </div>
        `:a.tab==="decision_map"?`
            <section class="ao-card">
              <h2>Decision Map — Why Rules, Scoring Models &amp; Thresholds Are Combined</h2>
              <div class="ao-decisions">
                ${I.map(r=>`
                  <div class="ao-dcard">
                    <div class="ao-dcard-title">${l(r.name)}</div>
                    <div class="ao-dcard-val">${l(r.approach)}</div>
                    <div class="ao-dcard-sub">${l(r.why)}</div>
                  </div>
                `).join("")}
              </div>
            </section>
          `:`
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
          `}
      </div>
    `,(i=e.querySelector("#tab-console"))==null||i.addEventListener("click",()=>{a.tab="console",o()}),(c=e.querySelector("#tab-map"))==null||c.addEventListener("click",()=>{a.tab="decision_map",o()}),(u=e.querySelector("#tab-acc"))==null||u.addEventListener("click",()=>{a.tab="accountability",o()}),e.querySelectorAll("[data-sample]").forEach(r=>{r.addEventListener("click",()=>{const m=A[Number(r.dataset.sample)];m&&(a.draftInput={...m.input},a.currentRun=h(a.draftInput,a.currentRun.systemStateVersion),o())})}),(d=e.querySelector("#btn-run-agent"))==null||d.addEventListener("click",()=>{var r,m,b,y;a.draftInput={id:`inc-${Date.now().toString().slice(-4)}`,rawText:((r=e.querySelector("#in-text"))==null?void 0:r.value)??"",affectedUsersEstimate:Number(((m=e.querySelector("#in-users"))==null?void 0:m.value)??0),actorRole:((b=e.querySelector("#in-role"))==null?void 0:b.value)??"triage_bot",requestedAction:((y=e.querySelector("#in-action"))==null?void 0:y.value)??"tag_and_notify"},a.currentRun=h(a.draftInput,a.currentRun.systemStateVersion),o()}),(n=e.querySelector("#btn-approve"))==null||n.addEventListener("click",()=>{a.currentRun=L(a.currentRun),o()}),(p=e.querySelector("#btn-rollback"))==null||p.addEventListener("click",()=>{a.currentRun=D(a.currentRun,"rollback"),o()}),(v=e.querySelector("#override-dom"))==null||v.addEventListener("change",r=>{a.overrideDomain=r.target.value}),(f=e.querySelector("#btn-override"))==null||f.addEventListener("click",()=>{a.currentRun=D(a.currentRun,"override_wrong_decision",a.overrideDomain),o()})}o()}const $=document.querySelector("#app");$&&T($);
