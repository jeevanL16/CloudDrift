import { useState } from "react";
import { diffLines } from "diff";
import {
  Activity,
  ArrowDownToLine,
  Check,
  ChevronRight,
  Clock,
  FileDiff,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import {
  Code,
  Copy,
  CoverageList,
  Empty,
  Panel,
  Select,
  Status,
} from "./components";
import {
  confidenceName,
  formatDate,
  formatTime,
  maskId,
  short,
  stringify,
  title,
} from "./data";
import type {
  Baseline,
  Change,
  ConsoleState,
  Finding,
  Plan,
  Resource,
} from "./data";

const jsonToken =
  /("(?:[^"\\]|\\.)*"(?=\s*:)|"(?:[^"\\]|\\.)*"|\b(?:true|false|null)\b|-?\b\d+(?:\.\d+)?\b)/g;
const lex = (line: string) =>
  line.split(jsonToken).map((value, index) => (
    <span
      key={index}
      className={
        index % 2
          ? value.startsWith('"')
            ? /^\s*:/.test(line.slice(line.indexOf(value) + value.length))
              ? "token-key"
              : "token-string"
            : "token-value"
          : undefined
      }
    >
      {value}
    </span>
  ));

export function Diff({ before, after }: { before: unknown; after: unknown }) {
  const [side, setSide] = useState(true);
  const [expanded, setExpanded] = useState(new Set<number>());
  const left = before === null ? "" : stringify(before);
  const right = after === null ? "" : stringify(after);
  const blocks = diffLines(left ? `${left}\n` : "", right ? `${right}\n` : "");
  let prev = 0,
    next = 0;
  return (
    <div className="diff">
      <div className="diff-toolbar">
        <div className="segmented" aria-label="Comparison layout">
          <button aria-pressed={side} onClick={() => setSide(true)}>
            Side by side
          </button>
          <button aria-pressed={!side} onClick={() => setSide(false)}>
            Inline
          </button>
        </div>
        <div className="button-group">
          {before !== null && <Copy value={left} label="Copy baseline" />}
          {after !== null && <Copy value={right} label="Copy observed" />}
        </div>
      </div>
      <div
        className={`diff-content ${side ? "side" : "inline"}`}
        tabIndex={0}
        role="region"
        aria-label="Configuration diff"
      >
        <div className="diff-labels">
          {side ? (
            <>
              <strong>Approved baseline</strong>
              <strong>Observed configuration</strong>
            </>
          ) : (
            <strong>Approved baseline → Observed configuration</strong>
          )}
        </div>
        {blocks.map((block, section) => {
          const lines = block.value.replace(/\n$/, "").split("\n");
          const oldStart = prev,
            newStart = next;
          if (!block.added) prev += lines.length;
          if (!block.removed) next += lines.length;
          if (
            !block.added &&
            !block.removed &&
            lines.length > 7 &&
            !expanded.has(section)
          )
            return (
              <button
                className="diff-fold"
                key={section}
                onClick={() => setExpanded(new Set([...expanded, section]))}
              >
                Show {lines.length} unchanged lines
              </button>
            );
          return (
            <div key={section}>
              {!block.added && !block.removed && lines.length > 7 && (
                <button
                  className="diff-fold"
                  onClick={() =>
                    setExpanded(
                      new Set(
                        [...expanded].filter((number) => number !== section),
                      ),
                    )
                  }
                >
                  Collapse {lines.length} unchanged lines
                </button>
              )}
              {lines.map((line, index) => {
                const old = block.added ? "" : oldStart + index + 1,
                  current = block.removed ? "" : newStart + index + 1;
                const state = block.added
                  ? "added"
                  : block.removed
                    ? "removed"
                    : "";
                return side ? (
                  <div className="diff-row" key={index}>
                    <div className={block.removed ? "removed" : ""}>
                      <small>{old}</small>
                      <code>{!block.added && lex(line)}</code>
                    </div>
                    <div className={block.added ? "added" : ""}>
                      <small>{current}</small>
                      <code>{!block.removed && lex(line)}</code>
                    </div>
                  </div>
                ) : (
                  <div className={`inline-row ${state}`} key={index}>
                    <small>{old}</small>
                    <small>{current}</small>
                    <span aria-hidden="true">
                      {block.added ? "+" : block.removed ? "−" : " "}
                    </span>
                    <code>{lex(line)}</code>
                  </div>
                );
              })}
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function ChangeDetail({
  change,
  findings,
}: {
  change: Change;
  findings: Finding[];
}) {
  const explanations = [
    ...new Set(
      findings
        .filter((f) => f.resource.key === change.key && f.state !== "resolved")
        .map((f) => f.explanation),
    ),
  ];
  return (
    <Panel
      title="Baseline comparison"
      detail={`Revision ${short(change.baseline_id)}`}
      action={<Status value={change.type} />}
    >
      <div className="content">
        <div className="change-summary">
          <FileDiff size={18} />
          <div>
            <strong>
              {change.diff.length} recorded{" "}
              {change.diff.length === 1 ? "difference" : "differences"}
            </strong>
            {explanations.length ? (
              explanations.map((text) => <p key={text}>{text}</p>)
            ) : (
              <p>Review the observed fields against the approved snapshot.</p>
            )}
          </div>
        </div>
        <Diff
          before={change.before?.config ?? null}
          after={change.after?.config ?? null}
        />
        <details className="disclosure">
          <summary>Recorded field paths</summary>
          <ul className="paths">
            {change.diff.map((diff, i) => (
              <li key={i}>
                <details className="diff-field">
                  <summary>
                    <Status value={diff.op} /> <code>{diff.path}</code>
                  </summary>
                  <Code value={{ before: diff.before, after: diff.after }} />
                </details>
              </li>
            ))}
          </ul>
        </details>
      </div>
    </Panel>
  );
}

export function FindingDetails({
  finding,
  change,
  plan,
  compact = false,
}: {
  finding: Finding;
  change?: Change;
  plan?: Plan;
  compact?: boolean;
}) {
  const { resource } = finding;
  return (
    <div className="detail-stack">
      <div className="status-line">
        <Status value={finding.severity} />
        <Status value={finding.state} />
        <code>{finding.rule}</code>
      </div>
      <h3>{finding.title}</h3>
      <dl className="facts">
        <dt>Resource</dt>
        <dd>{resource.name}</dd>
        <dt>Identifier</dt>
        <dd>
          <code title={resource.id}>{maskId(resource.id)}</code>
        </dd>
        <dt>First observed</dt>
        <dd>{formatDate(finding.first)}</dd>
        <dt>Attribution</dt>
        <dd>{confidenceName(finding)}</dd>
        <dt>Verification</dt>
        <dd>
          {plan?.verification?.status
            ? title(plan.verification.status)
            : "Unavailable"}
        </dd>
      </dl>
      <section>
        <h4>Why it matters</h4>
        <p>{finding.explanation}</p>
      </section>
      <section>
        <h4>Recommended response</h4>
        <p>{finding.guidance}</p>
      </section>
      {change && compact && (
        <div className="summary-pair">
          <div>
            <h4>Approved baseline</h4>
            <Code value={change.before?.config ?? null} />
          </div>
          <div>
            <h4>Observed configuration</h4>
            <Code value={change.after?.config ?? null} />
          </div>
        </div>
      )}
      <details className="disclosure">
        <summary>Finding evidence</summary>
        <Code value={finding.evidence} />
      </details>
    </div>
  );
}

export function Timeline({
  finding,
  baseline,
  plan,
}: {
  finding: Finding;
  baseline?: Baseline;
  plan?: Plan;
}) {
  const { attribution } = finding;
  const top =
    (attribution.confidence === "exact" ||
      attribution.confidence === "strong") &&
    attribution.candidates.length
      ? attribution.candidates[0].event
      : undefined;
  const items: { label: string; time?: string; detail: string }[] = [];
  if (baseline)
    items.push({
      label: "Baseline captured",
      time: baseline.created,
      detail: `Revision ${short(baseline.id)}`,
    });
  if (top?.success)
    items.push({
      label: "AWS management event",
      time: top.time,
      detail: `${top.name} · ${confidenceName(finding)}`,
    });
  items.push({
    label: "Finding observed",
    time: finding.first,
    detail: finding.rule,
  });
  if (attribution.candidates.length)
    items.push({
      label: "Candidate evidence recorded",
      detail: `${attribution.candidates.length} correlated · ${confidenceName(finding)}`,
    });
  if (plan?.approval)
    items.push({
      label: "Rollback approved",
      time:
        typeof plan.approval.time === "string" ? plan.approval.time : undefined,
      detail: `Plan ${short(plan.id)}`,
    });
  if (plan?.verification?.status === "verified")
    items.push({
      label: "Configuration restored and verified",
      time:
        typeof plan.verification.time === "string"
          ? plan.verification.time
          : undefined,
      detail: "Independent read-back passed",
    });
  return (
    <ol className="lifecycle">
      {items.map((item) => (
        <li key={item.label}>
          <Check size={13} />
          <div>
            <strong>{item.label}</strong>
            <small>{item.detail}</small>
          </div>
          {item.time && <time>{formatDate(item.time)}</time>}
        </li>
      ))}
    </ol>
  );
}

export function EventTimeline({ finding }: { finding: Finding }) {
  const { attribution } = finding;
  return (
    <Panel
      title="CloudTrail events"
      detail={attribution.reason}
      action={
        <Status value={attribution.confidence}>
          {confidenceName(finding)}
        </Status>
      }
    >
      {attribution.candidates.length ? (
        <ol className="event-timeline">
          {[...attribution.candidates]
            .sort((a, b) => a.event.time.localeCompare(b.event.time))
            .map(({ event, reasons }) => (
              <li key={event.id}>
                <div className="timeline-time">
                  <time title={formatDate(event.time)}>
                    {formatTime(event.time)}
                  </time>
                  <small>UTC</small>
                </div>
                <span className="timeline-marker">
                  <Activity size={14} />
                </span>
                <details className="event-card">
                  <summary>
                    <div>
                      <strong>{event.name}</strong>
                      <small>
                        {event.service} · {event.region}
                      </small>
                    </div>
                    <Status
                      value={
                        event.success === true
                          ? "complete"
                          : event.success === false
                            ? "failed"
                            : "unknown"
                      }
                    >
                      {event.success === true
                        ? "Succeeded"
                        : event.success === false
                          ? "Failed"
                          : "Outcome unknown"}
                    </Status>
                    <ChevronRight size={15} />
                  </summary>
                  <div className="event-detail">
                    <dl className="facts">
                      <dt>Time</dt>
                      <dd>{formatDate(event.time)}</dd>
                      <dt>Actor</dt>
                      <dd>
                        {event.actor.arn ||
                          event.actor.userName ||
                          event.actor.principalId ||
                          "Unavailable"}
                      </dd>
                      <dt>Source IP</dt>
                      <dd>{event.ip || "Unavailable"}</dd>
                      <dt>User agent</dt>
                      <dd>{event.agent || "Unavailable"}</dd>
                      <dt>Event ID</dt>
                      <dd>
                        <code>{event.id}</code>
                      </dd>
                      <dt>Targets</dt>
                      <dd>
                        {event.targets.join(", ") || finding.resource.name}
                      </dd>
                    </dl>
                    <ul>
                      {reasons.map((reason) => (
                        <li key={reason}>{reason}</li>
                      ))}
                    </ul>
                    <details>
                      <summary className="nested-summary">
                        Sanitized event JSON
                      </summary>
                      <Code value={event} />
                    </details>
                  </div>
                </details>
              </li>
            ))}
        </ol>
      ) : (
        <Empty
          heading={
            attribution.coverage.some((c) => !c.complete)
              ? "Event evidence unavailable"
              : "No matching CloudTrail events"
          }
        >
          {attribution.coverage.length
            ? "See retrieval coverage for gaps or API errors."
            : "This finding has no stored investigation."}
        </Empty>
      )}
      {attribution.coverage.length > 0 && (
        <details className="coverage-disclosure">
          <summary>Event History retrieval coverage</summary>
          <CoverageList items={attribution.coverage} />
        </details>
      )}
    </Panel>
  );
}

const quoted = (value: string) => `'${value.replaceAll("'", "''")}'`;

export function RemediationView({
  finding,
  plans,
  mode,
  cli,
  busy,
  preview,
}: {
  finding?: Finding;
  plans: Plan[];
  mode: string;
  cli: ConsoleState["cli"];
  busy: boolean;
  preview: () => void;
}) {
  const [selection, setSelection] = useState("");
  const plan = plans.find((p) => p.id === selection) ?? plans[0];
  const verification = plan?.verification?.status;
  const current =
    mode === "live" && finding?.current && finding.state === "open";
  const flags = ` --data-dir ${quoted(cli.data_dir)}${cli.config ? ` --config ${quoted(cli.config)}` : ""}`;
  const confirmed = plan
    ? `--plan-id ${plan.id} --confirm ${plan.hash}${flags}`
    : "";
  const commands =
    plan && mode === "live" && ["preview", "approved"].includes(plan.status)
      ? [
          ...(plan.status === "preview"
            ? [
                `clouddrift remediate approve ${confirmed} --operator 'YOUR_LABEL' --reason 'REVIEWED_REASON'`,
              ]
            : []),
          `clouddrift remediate apply ${confirmed}`,
          `clouddrift verify --plan-id ${plan.id}${flags}`,
        ].join("\n")
      : "";
  if (!finding) return <Empty heading="No finding selected" />;
  return (
    <div className="stack">
      <Panel
        title="Rollback workflow"
        detail={finding.resource.name}
        action={
          current && (
            <button
              className="button primary"
              disabled={busy}
              onClick={preview}
            >
              <Terminal size={16} />
              {busy ? "Preparing preview…" : "Preview exact rollback"}
            </button>
          )
        }
      >
        <ol className="workflow">
          {["Review", "Preview", "Approve", "Execute", "Verify"].map(
            (label, index) => {
              const done = [
                true,
                !!plan?.operation,
                !!plan?.approval,
                !!plan?.execution,
                verification === "verified",
              ][index];
              const state =
                index === 4 && verification
                  ? title(verification)
                  : done
                    ? "Recorded"
                    : "Pending";
              return (
                <li className={done ? "done" : ""} key={label}>
                  <span>
                    {done ? <Check size={17} /> : <span className="dot" />}
                  </span>
                  <div>
                    <strong>{label}</strong>
                    <small>{state}</small>
                  </div>
                </li>
              );
            },
          )}
        </ol>
        <div className="content tight">
          <p>{finding.guidance}</p>
          {mode === "live" && !finding.current && (
            <p className="muted">
              This observation is historical. Select its latest scan for a new
              preview.
            </p>
          )}
        </div>
      </Panel>
      {plan ? (
        <>
          <Panel
            title="Rollback record"
            detail={
              plan.operation
                ? plan.operation.replaceAll("_", " ")
                : "Eligibility review"
            }
            action={<Status value={verification ?? plan.status} />}
          >
            <div className="content stack">
              <div className="toolbar inline-toolbar">
                <Select
                  label="Plan record"
                  value={plan.id}
                  onChange={setSelection}
                  options={plans.map((p) => ({
                    value: p.id,
                    label: `${short(p.id)} · ${p.status}`,
                  }))}
                />
              </div>
              <dl className="facts">
                <dt>Target</dt>
                <dd>{plan.target.name}</dd>
                <dt>Plan ID</dt>
                <dd>
                  <code>{plan.id}</code>
                </dd>
                <dt>Created</dt>
                <dd>{formatDate(plan.created)}</dd>
                <dt>Expires</dt>
                <dd>{formatDate(plan.expires)}</dd>
              </dl>
              <section>
                <h3>Eligibility and safety checks</h3>
                <p>{plan.rationale}</p>
                <ul className="check-list">
                  {plan.reasons.map((reason) => (
                    <li key={reason}>
                      <ShieldCheck size={15} />
                      {reason}
                    </li>
                  ))}
                </ul>
              </section>
              <Diff before={plan.target.config} after={plan.desired.config} />
              {commands && (
                <section className="cli-handoff">
                  <h3>CLI approval and execution</h3>
                  <p>
                    Review the target, arguments, and expiry before approving
                    the exact hash. AWS writes require the separately enabled
                    lab and CLI approval.
                  </p>
                  <Copy value={commands} label="Copy CLI commands" />
                  <pre className="code" tabIndex={0}>
                    {commands}
                  </pre>
                </section>
              )}
              <details className="disclosure">
                <summary>Exact operation arguments</summary>
                <Code value={plan.arguments} />
              </details>
            </div>
          </Panel>
          <Panel
            title="Verification evidence"
            action={verification && <Status value={verification} />}
          >
            <div className="content">
              {plan.approval && (
                <details className="disclosure">
                  <summary>Recorded approval</summary>
                  <Code value={plan.approval} />
                </details>
              )}
              {plan.execution && (
                <details className="disclosure">
                  <summary>Execution response</summary>
                  <Code value={plan.execution} />
                </details>
              )}
              {plan.verification ? (
                <details open className="disclosure">
                  <summary>
                    <ArrowDownToLine size={15} /> Independent read-back result
                  </summary>
                  <Code value={plan.verification} />
                </details>
              ) : (
                <Empty heading="Verification pending">
                  A successful read-back is required for verified status.
                </Empty>
              )}
            </div>
          </Panel>
        </>
      ) : (
        <Panel title="Rollback evidence">
          <Empty heading="No rollback plan for this observation">
            A plan can be previewed for the latest eligible open finding in an
            AWS workspace.
          </Empty>
        </Panel>
      )}
    </div>
  );
}

export function ResourceFacts({ resource }: { resource: Resource }) {
  return (
    <dl className="facts">
      <dt>Resource ID</dt>
      <dd>
        <code title={resource.id}>{maskId(resource.id)}</code>{" "}
        <Copy value={resource.id} label="Copy ID" />
      </dd>
      <dt>ARN</dt>
      <dd>
        <code title={resource.arn}>{resource.arn}</code>{" "}
        <Copy value={resource.arn} label="Copy ARN" />
      </dd>
      <dt>Last observed</dt>
      <dd>
        <Clock size={14} /> {formatDate(resource.observed)}
      </dd>
    </dl>
  );
}
