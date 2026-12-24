import { useEffect, useState } from "react";
import {
  ArrowDownToLine,
  ArrowUpRight,
  Check,
  ChevronRight,
  CircleCheck,
  FileDiff,
  Layers,
  Network,
  Printer,
  Search,
  Settings2,
  Shield,
  ShieldAlert,
} from "lucide-react";
import type { ReactNode } from "react";
import {
  Code,
  CoverageList,
  Empty,
  Notice,
  Panel,
  Select,
  Status,
  Table,
} from "./components";
import type { Column } from "./components";
import {
  api,
  active,
  confidenceName,
  formatDate,
  formatDay,
  kindName,
  match,
  rank,
  regionName,
  severities,
  short,
  title,
} from "./data";
import type {
  Baseline,
  Change,
  ConsoleState,
  Coverage,
  Finding,
  Report,
  Resource,
  Snapshot,
  Values,
} from "./data";
import { ResourceGraph } from "./graph";
import {
  ChangeDetail,
  EventTimeline,
  FindingDetails,
  RemediationView,
  Timeline,
} from "./investigation";

export type Page =
  | "overview"
  | "inventory"
  | "map"
  | "findings"
  | "drift"
  | "investigation"
  | "remediation"
  | "baselines"
  | "evidence"
  | "history"
  | "settings";
export interface Workspace {
  report: Report;
  state: ConsoleState;
  snapshots: Snapshot[];
  resources: Resource[];
  coverage: Coverage[];
  findings: Finding[];
  changes: Change[];
  scopes: Set<string>;
  params: URLSearchParams;
  go: (page: Page, params?: Record<string, string>) => void;
  filter: (key: string, value: string) => void;
  inspect: (resource: Resource) => void;
  openFinding: (finding: Finding) => void;
  action: (
    operation: string,
    values: Values,
    success: string,
  ) => Promise<string | null>;
  busy: string;
}

export function LinkButton({
  children,
  onClick,
}: {
  children: ReactNode;
  onClick: () => void;
}) {
  return (
    <button className="text-button inline-link" onClick={onClick}>
      {children}
      <ArrowUpRight size={14} />
    </button>
  );
}

function resourceLabel(resource: Resource, callback: () => void) {
  return (
    <button className="resource-label text-button" onClick={callback}>
      <span
        className={
          resource.kind === "ec2.security-group"
            ? "entity-icon network"
            : "entity-icon iam"
        }
      >
        {resource.kind === "ec2.security-group" ? (
          <Shield size={16} />
        ) : (
          <Layers size={16} />
        )}
      </span>
      <span>
        <strong>{resource.name}</strong>
        <small>{kindName(resource.kind)}</small>
      </span>
    </button>
  );
}

function SearchField({
  label,
  placeholder,
  value,
  onChange,
}: {
  label: string;
  placeholder: string;
  value: string;
  onChange: (value: string) => void;
}) {
  return (
    <label className="search-field">
      <Search size={16} />
      <span className="sr-only">{label}</span>
      <input
        value={value}
        placeholder={placeholder}
        onChange={(e) => onChange(e.target.value)}
      />
    </label>
  );
}

export function Overview(w: Workspace) {
  const open = w.findings.filter((f) => f.state === "open").sort(rank);
  const highest = open.filter(
    (f) => f.severity === "high" || f.severity === "critical",
  );
  const verified = w.report.plans.filter(
    (p) =>
      p.verification?.status === "verified" &&
      w.findings.some((f) => f.id === p.finding_id),
  );
  const coverage = w.coverage.filter((c) => c.complete).length;
  const counts = severities.map((severity) => ({
    severity,
    count: open.filter((f) => f.severity === severity).length,
  }));
  const changeLimit = w.changes.slice(0, 4);
  const activeScope = w.params.get("region") || "";
  const hist = w.state.scans
    .filter(
      (entry) =>
        entry.start <= w.report.scan.start &&
        entry.scopes.some((s) => w.scopes.has(s)),
    )
    .slice(0, 10)
    .reverse();
  const trend = hist.map((scan) => ({
    ...scan,
    value: scan.activity.filter(
      (item) =>
        w.scopes.has(item.scope) &&
        (!activeScope || item.region === activeScope),
    ).length,
  }));
  const max = Math.max(1, ...trend.map((item) => item.value));
  const related = [
    ...new Map(open.map((f) => [f.resource.key, f.resource])).values(),
  ]
    .sort(
      (a, b) =>
        open.filter((f) => f.resource.key === b.key).length -
        open.filter((f) => f.resource.key === a.key).length,
    )
    .slice(0, 5);
  const activity = w.findings
    .filter(
      (f) => f.attribution.coverage.length || f.attribution.candidates.length,
    )
    .sort((a, b) => b.last.localeCompare(a.last))
    .slice(0, 4);
  return (
    <div className="stack overview">
      <section className="metric-strip" aria-label="Security posture summary">
        {[
          {
            label: "Monitored resources",
            value: w.resources.length,
            icon: Layers,
            route: "inventory",
          },
          {
            label: "Open findings",
            value: open.length,
            icon: ShieldAlert,
            route: "findings",
            filters: { state: "open" },
          },
          {
            label: "Critical & high",
            value: highest.length,
            icon: Shield,
            route: "findings",
            filters: { state: "open", severity: "urgent" },
            tone: "high",
          },
          {
            label: "Configuration changes",
            value: w.changes.length,
            icon: FileDiff,
            route: "drift",
          },
          {
            label: "Verified remediations",
            value: verified.length,
            icon: CircleCheck,
            route: "remediation",
            filters: verified.length
              ? { finding: verified[0].finding_id }
              : undefined,
          },
          {
            label: "Scan coverage",
            value: `${coverage}/${w.coverage.length}`,
            icon: Check,
            route: "history",
            tone:
              coverage === w.coverage.length && coverage ? "success" : "medium",
          },
        ].map((metric) => (
          <button
            key={metric.label}
            className="metric"
            onClick={() =>
              w.go(
                metric.route as Page,
                metric.filters as Record<string, string> | undefined,
              )
            }
          >
            <span className="metric-label">
              <metric.icon size={15} />
              {metric.label}
            </span>
            <span className={`metric-value ${metric.tone ?? ""}`}>
              {metric.value}
            </span>
            <ArrowUpRight size={14} className="metric-arrow" />
          </button>
        ))}
      </section>
      <div className="overview-grid">
        <Panel
          title="Resource relationships"
          detail="Observed account, IAM and regional resources"
          action={<LinkButton onClick={() => w.go("map")}>Open map</LinkButton>}
          className="map-panel"
        >
          <ResourceGraph
            compact
            snapshots={w.snapshots}
            findings={w.findings}
            changes={w.changes}
            onInspect={w.inspect}
          />
        </Panel>
        <Panel
          title="Finding severity"
          detail="Open findings in this scope"
          action={
            <LinkButton onClick={() => w.go("findings", { state: "open" })}>
              View findings
            </LinkButton>
          }
        >
          <div className="severity-chart" aria-label="Open severity breakdown">
            {counts.map(({ severity, count }) => (
              <button
                className={`severity-row tone-${severity}`}
                key={severity}
                title={`${count} ${severity} open findings`}
                onClick={() => w.go("findings", { state: "open", severity })}
              >
                <span>
                  <i />
                  {title(severity)}
                </span>
                <span className="severity-track">
                  <i
                    style={{
                      width: `${open.length ? (count / open.length) * 100 : 0}%`,
                    }}
                  />
                </span>
                <strong>{count}</strong>
              </button>
            ))}
          </div>
          <div className="priority">
            <h3>Highest priority</h3>
            {open.length ? (
              open.slice(0, 2).map((item) => (
                <button
                  className="activity-row"
                  key={item.id}
                  onClick={() => w.openFinding(item)}
                >
                  <div>
                    <strong>{item.title}</strong>
                    <small>{item.resource.name}</small>
                  </div>
                  <ChevronRight size={16} />
                </button>
              ))
            ) : (
              <p className="muted">No open findings in this scope.</p>
            )}
          </div>
        </Panel>
      </div>
      <div className="overview-grid">
        <Panel
          title="Recent configuration changes"
          action={
            <LinkButton onClick={() => w.go("drift")}>Compare drift</LinkButton>
          }
        >
          {changeLimit.length ? (
            <div className="activity-list">
              {changeLimit.map((change) => (
                <button
                  className="activity-row"
                  key={change.key}
                  onClick={() => w.go("drift", { resource: change.key })}
                >
                  <span className="entity-icon">
                    <FileDiff size={16} />
                  </span>
                  <div>
                    <strong>{(change.after ?? change.before)?.name}</strong>
                    <small>
                      {kindName((change.after ?? change.before)?.kind ?? "")} ·{" "}
                      {change.diff.length} differences
                    </small>
                  </div>
                  <Status value={change.type} />
                  <ChevronRight size={15} />
                </button>
              ))}
            </div>
          ) : (
            <Empty heading="No comparable changes for this scan" />
          )}
        </Panel>
        <Panel
          title="Collection coverage"
          action={
            <LinkButton onClick={() => w.go("history")}>
              Scan history
            </LinkButton>
          }
        >
          <CoverageList items={w.coverage} />
        </Panel>
      </div>
      <div className="overview-grid balanced">
        <Panel
          title="Open findings over time"
          detail="Stored observations in the matched scope"
        >
          {trend.length >= 2 ? (
            <div className="trend" aria-label="Historical open findings">
              {trend.map((item) => (
                <button
                  key={item.id}
                  title={`${formatDate(item.start)} · ${item.value} open${item.complete ? "" : " · partial"}`}
                  onClick={() =>
                    w.go("findings", { scan: item.id, state: "open" })
                  }
                >
                  <strong>{item.value}</strong>
                  <span
                    className={!item.complete ? "partial-bar" : ""}
                    style={{ height: `${10 + (75 * item.value) / max}px` }}
                  />
                  <small>
                    {formatDay(item.start)}
                    {!item.complete ? " · partial" : ""}
                  </small>
                </button>
              ))}
            </div>
          ) : (
            <Empty heading="History needs two comparable scans" />
          )}
        </Panel>
        <Panel title="Investigation activity">
          {activity.length ? (
            <div className="activity-list">
              {activity.map((item) => (
                <button
                  className="activity-row"
                  key={item.id}
                  onClick={() => w.go("investigation", { finding: item.id })}
                >
                  <div>
                    <strong>{item.resource.name}</strong>
                    <small>
                      {item.rule} · {formatDate(item.last)}
                    </small>
                  </div>
                  <Status value={item.attribution.confidence}>
                    {confidenceName(item)}
                  </Status>
                </button>
              ))}
            </div>
          ) : (
            <Empty heading="No stored investigations" />
          )}
        </Panel>
      </div>
      {related.length > 0 && (
        <Panel title="Most affected resources">
          <div className="activity-list">
            {related.map((resource) => (
              <div className="activity-row" key={resource.key}>
                {resourceLabel(resource, () => w.inspect(resource))}
                <LinkButton
                  onClick={() => w.go("findings", { resource: resource.key })}
                >
                  {open.filter((f) => f.resource.key === resource.key).length}{" "}
                  open
                </LinkButton>
              </div>
            ))}
          </div>
        </Panel>
      )}
    </div>
  );
}

export function Inventory(w: Workspace) {
  const query = w.params.get("q") ?? "";
  const kind = w.params.get("kind") ?? "";
  const status = w.params.get("status") ?? "";
  const [hidden, setHidden] = useState<string[]>(() => {
    try {
      return JSON.parse(localStorage.getItem("cd-columns") || "[]") as string[];
    } catch {
      return [];
    }
  });
  const states = new Map(
    w.snapshots.flatMap((s) =>
      s.resources.map(
        (r) =>
          [
            r.key,
            s.coverage.find(
              (c) => c.segment === `${r.kind.split(".")[0]}:${r.region}`,
            )?.complete
              ? w.report.baseline_keys[s.scope]?.includes(r.key)
                ? "baselined"
                : "unbaselined"
              : "unknown",
          ] as const,
      ),
    ),
  );
  const rows = w.resources.filter(
    (r) =>
      match(query, r.name, r.arn, r.id) &&
      (!kind || kind === r.kind) &&
      (!status || status === states.get(r.key)),
  );
  const findings = (item: Resource) =>
    w.findings.filter((f) => f.resource.key === item.key && active(f)).length;
  const columns: Column<Resource>[] = [
    {
      id: "resource",
      label: "Resource",
      cell: (r) => resourceLabel(r, () => w.inspect(r)),
      sort: (r) => r.name,
    },
    {
      id: "region",
      label: "Region",
      cell: (r) => <code>{regionName(r.region)}</code>,
      sort: (r) => r.region,
    },
    {
      id: "status",
      label: "Configuration",
      cell: (r) => <Status value={states.get(r.key) ?? "unknown"} />,
      sort: (r) => states.get(r.key) ?? "",
    },
    {
      id: "findings",
      label: "Active findings",
      cell: (r) => (
        <button
          className="text-button numeric"
          onClick={() => w.go("findings", { resource: r.key })}
        >
          {findings(r)}
        </button>
      ),
      sort: findings,
    },
    {
      id: "observed",
      label: "Last observed",
      cell: (r) => <time>{formatDate(r.observed)}</time>,
      sort: (r) => r.observed,
    },
    {
      id: "id",
      label: "Identifier",
      cell: (r) => (
        <code className="truncated" title={r.arn}>
          {r.arn}
        </code>
      ),
      sort: (r) => r.id,
    },
  ];
  function toggle(id: string) {
    const next = hidden.includes(id)
      ? hidden.filter((value) => value !== id)
      : [...hidden, id];
    setHidden(next);
    localStorage.setItem("cd-columns", JSON.stringify(next));
  }
  return (
    <Panel
      title="Resource explorer"
      detail={`${rows.length} of ${w.resources.length} observed resources`}
      action={
        <div className="button-group">
          <button className="button" onClick={() => w.go("map")}>
            <Network size={16} />
            Relationship view
          </button>
          <button className="button" onClick={() => w.go("evidence")}>
            <ArrowDownToLine size={16} />
            Export evidence
          </button>
        </div>
      }
    >
      <div className="toolbar">
        <SearchField
          label="Search inventory"
          placeholder="Search names, ARNs, identifiers"
          value={query}
          onChange={(value) => w.filter("q", value)}
        />
        <Select
          label="Resource type"
          value={kind}
          onChange={(value) => w.filter("kind", value)}
          empty="All types"
          options={[...new Set(w.resources.map((r) => r.kind))].map(
            (value) => ({ value, label: kindName(value) }),
          )}
        />
        <Select
          label="Configuration"
          value={status}
          onChange={(value) => w.filter("status", value)}
          empty="Any status"
          options={["baselined", "unbaselined", "unknown"]}
        />
        <details className="column-options">
          <summary className="button">
            <Settings2 size={16} />
            Columns
          </summary>
          <div>
            {columns.slice(1).map((col) => (
              <label key={col.id}>
                <input
                  type="checkbox"
                  checked={!hidden.includes(col.id)}
                  onChange={() => toggle(col.id)}
                />
                {col.label}
              </label>
            ))}
          </div>
        </details>
      </div>
      <Table
        name="Resource inventory"
        rows={rows}
        columns={columns.filter((col) => !hidden.includes(col.id))}
        id={(r) => r.key}
      />
    </Panel>
  );
}

export function MapPage(w: Workspace) {
  return (
    <Panel
      title="Observed topology"
      detail={`${w.resources.length} monitored resources`}
      action={
        <LinkButton onClick={() => w.go("inventory")}>Table view</LinkButton>
      }
    >
      <ResourceGraph
        key={`${w.report.scan.id}-${w.params.get("scope")}-${w.params.get("region")}`}
        snapshots={w.snapshots}
        findings={w.findings}
        changes={w.changes}
        onInspect={w.inspect}
      />
    </Panel>
  );
}

export function Findings(w: Workspace) {
  const query = w.params.get("q") ?? "",
    severity = w.params.get("severity") ?? "",
    state = w.params.get("state") ?? "",
    rule = w.params.get("rule") ?? "",
    kind = w.params.get("kind") ?? "",
    since = w.params.get("since") ?? "",
    until = w.params.get("until") ?? "";
  const resource = w.params.get("resource");
  const rows = w.findings
    .filter(
      (f) =>
        match(query, f.title, f.rule, f.resource.name, f.resource.arn) &&
        (!severity ||
          (severity === "urgent"
            ? ["critical", "high"].includes(f.severity)
            : f.severity === severity)) &&
        (!state || f.state === state) &&
        (!resource || f.resource.key === resource) &&
        (!rule || f.rule === rule) &&
        (!kind || f.resource.kind === kind) &&
        (!since || f.first.slice(0, 10) >= since) &&
        (!until || f.first.slice(0, 10) <= until),
    )
    .sort(rank);
  const columns: Column<Finding>[] = [
    {
      id: "severity",
      label: "Severity",
      cell: (f) => <Status value={f.severity} />,
      sort: (f) => severities.indexOf(f.severity),
    },
    {
      id: "finding",
      label: "Finding",
      cell: (f) => (
        <button
          className="text-button table-main"
          onClick={() => w.openFinding(f)}
        >
          <strong>{f.title}</strong>
          <small>{f.rule}</small>
        </button>
      ),
      sort: (f) => f.title,
    },
    {
      id: "resource",
      label: "Resource",
      cell: (f) => (
        <button className="text-button" onClick={() => w.inspect(f.resource)}>
          {f.resource.name}
        </button>
      ),
      sort: (f) => f.resource.name,
    },
    {
      id: "scope",
      label: "Service / region",
      cell: (f) => (
        <span>
          {f.resource.kind.startsWith("iam.") ? "IAM" : "EC2"}{" "}
          <small>{regionName(f.resource.region)}</small>
        </span>
      ),
      sort: (f) => f.resource.region,
    },
    {
      id: "detected",
      label: "First observed",
      cell: (f) => <time>{formatDate(f.first)}</time>,
      sort: (f) => f.first,
    },
    {
      id: "state",
      label: "Status",
      cell: (f) => <Status value={f.state} />,
      sort: (f) => f.state,
    },
    {
      id: "confidence",
      label: "Attribution",
      cell: (f) => (
        <Status value={f.attribution.confidence}>{confidenceName(f)}</Status>
      ),
      sort: confidenceName,
    },
  ];
  return (
    <Panel
      title="Finding queue"
      detail={`${rows.length} matching observations`}
      action={
        resource && (
          <button className="button" onClick={() => w.filter("resource", "")}>
            Clear resource filter
          </button>
        )
      }
    >
      <div className="toolbar wrap">
        <SearchField
          label="Search findings"
          placeholder="Search findings or resources"
          value={query}
          onChange={(v) => w.filter("q", v)}
        />
        <Select
          label="Severity"
          value={severity}
          empty="All severities"
          options={[
            { value: "urgent", label: "Critical & high" },
            ...severities,
          ]}
          onChange={(v) => w.filter("severity", v)}
        />
        <Select
          label="Status"
          value={state}
          empty="All statuses"
          options={["open", "unknown", "exempt", "resolved"]}
          onChange={(v) => w.filter("state", v)}
        />
        <Select
          label="Rule"
          value={rule}
          empty="All rules"
          options={[...new Set(w.findings.map((f) => f.rule))].sort()}
          onChange={(v) => w.filter("rule", v)}
        />
        <Select
          label="Resource type"
          value={kind}
          empty="All types"
          options={[...new Set(w.findings.map((f) => f.resource.kind))].map(
            (value) => ({ value, label: kindName(value) }),
          )}
          onChange={(v) => w.filter("kind", v)}
        />
        <label className="select-label">
          Detected from
          <input
            aria-label="Detected from"
            type="date"
            value={since}
            onChange={(e) => w.filter("since", e.target.value)}
          />
        </label>
        <label className="select-label">
          Detected through
          <input
            aria-label="Detected through"
            type="date"
            value={until}
            onChange={(e) => w.filter("until", e.target.value)}
          />
        </label>
      </div>
      <Table
        name="Security findings"
        rows={rows}
        columns={columns}
        id={(f) => f.id}
      />
    </Panel>
  );
}

export function Drift(w: Workspace) {
  const selected =
    w.changes.find((c) => c.key === w.params.get("resource")) ?? w.changes[0];
  return (
    <div className="split-workspace">
      <Panel
        title="Changed resources"
        detail={`${w.changes.length} comparable changes`}
      >
        {w.changes.length ? (
          <div className="selection-list">
            {w.changes.map((c) => (
              <button
                key={c.key}
                aria-pressed={c.key === selected?.key}
                onClick={() => w.filter("resource", c.key)}
              >
                <div>
                  <strong>{(c.after ?? c.before)?.name}</strong>
                  <small>
                    {c.diff.length}{" "}
                    {c.diff.length === 1
                      ? "field difference"
                      : "field differences"}
                  </small>
                </div>
                <Status value={c.type} />
              </button>
            ))}
          </div>
        ) : (
          <Empty heading="No configuration differences">
            Select a scan with a comparable approved baseline.
          </Empty>
        )}
      </Panel>
      {selected ? (
        <ChangeDetail
          key={selected.key}
          change={selected}
          findings={w.findings}
        />
      ) : (
        <Panel title="Baseline comparison">
          <Empty heading="Comparison unavailable" />
        </Panel>
      )}
    </div>
  );
}

function choose(w: Workspace, planned = false) {
  const findings = [...w.findings].sort(
    (a, b) =>
      Number(a.state === "resolved") - Number(b.state === "resolved") ||
      rank(a, b),
  );
  const finding =
    findings.find((f) => f.id === w.params.get("finding")) ??
    (planned
      ? findings.find((f) => w.report.plans.some((p) => p.finding_id === f.id))
      : findings.find((f) => f.attribution.candidates.length)) ??
    findings[0];
  const picker = (
    <Select
      label="Selected finding"
      value={finding?.id ?? ""}
      empty={finding ? undefined : "No findings"}
      options={findings.map((f) => ({
        value: f.id,
        label: `${f.rule} · ${f.resource.name}`,
      }))}
      onChange={(v) => w.filter("finding", v)}
    />
  );
  return { finding, picker };
}

export function Investigation(w: Workspace) {
  const { finding, picker } = choose(w);
  if (!finding)
    return (
      <Panel title="Investigation workspace">
        <Empty heading="No findings to investigate" />
      </Panel>
    );
  const change = w.changes.find((c) => c.key === finding.resource.key);
  const plan = w.report.plans.find((p) => p.finding_id === finding.id);
  const baseline = w.report.baseline_revisions.find(
    (b) => b.id === finding.baseline_id,
  );
  return (
    <div className="stack">
      <div className="page-toolbar">
        {picker}
        <div className="button-group">
          <button
            className="button"
            onClick={() => w.inspect(finding.resource)}
          >
            Inspect resource
          </button>
          {w.state.mode === "live" && finding.current && (
            <button
              className="button primary"
              disabled={!!w.busy}
              onClick={() =>
                void w.action(
                  "investigate",
                  { scan_id: w.report.scan.id, finding_id: finding.id },
                  "CloudTrail evidence refreshed",
                )
              }
            >
              {w.busy === "investigate"
                ? "Retrieving Event History…"
                : "Refresh CloudTrail evidence"}
            </button>
          )}
        </div>
      </div>
      <div className="investigation-grid">
        <EventTimeline finding={finding} />
        <Panel title="Investigation lifecycle">
          <Timeline finding={finding} plan={plan} baseline={baseline} />
        </Panel>
      </div>
      <Panel
        title="Finding context"
        action={
          <LinkButton
            onClick={() => w.go("remediation", { finding: finding.id })}
          >
            Review remediation
          </LinkButton>
        }
      >
        <div className="content">
          <FindingDetails finding={finding} plan={plan} />
        </div>
      </Panel>
      {change && <ChangeDetail change={change} findings={[finding]} />}
    </div>
  );
}

export function Remediation(w: Workspace) {
  const { finding, picker } = choose(w, true);
  return (
    <div className="stack">
      <div className="page-toolbar">{picker}</div>
      <RemediationView
        key={finding?.id}
        finding={finding}
        plans={w.report.plans.filter((p) => p.finding_id === finding?.id)}
        mode={w.state.mode}
        cli={w.state.cli}
        busy={!!w.busy}
        preview={() => {
          if (finding)
            void w.action(
              "preview",
              { scan_id: w.report.scan.id, finding_id: finding.id },
              "Rollback preview recorded",
            );
        }}
      />
    </div>
  );
}

export function Baselines({
  state,
  report,
  action,
  busy,
  refresh,
}: {
  state: ConsoleState;
  report: Report | null;
  action: Workspace["action"];
  busy: string;
  refresh: number;
}) {
  const [records, setRecords] = useState<Baseline[]>([]);
  const [select, setSelect] = useState("");
  const [scope, setScope] = useState("");
  const [operator, setOperator] = useState("");
  const [reason, setReason] = useState("");
  const [ack, setAck] = useState(false);
  const [details, setDetails] = useState<{
    id: string;
    resources: Resource[];
    risks: string[];
  } | null>(null);
  const [resource, setResource] = useState("");
  const [error, setError] = useState("");
  useEffect(() => {
    const c = new AbortController();
    api<Baseline[]>("baselines", undefined, c.signal)
      .then(setRecords)
      .catch((e) => {
        if (!c.signal.aborted) setError(e.message);
      });
    return () => c.abort();
  }, [refresh]);
  const selected = records.find((b) => b.id === select) ?? records[0];
  const id = selected?.id;
  useEffect(() => {
    if (!id) return;
    const c = new AbortController();
    api<{ resources: Resource[]; risks: string[] }>(
      `baselines/${id}`,
      undefined,
      c.signal,
    )
      .then((d) => setDetails({ ...d, id }))
      .catch((e) => {
        if (!c.signal.aborted) setError(e.message);
      });
    return () => c.abort();
  }, [id, refresh]);
  const detail = details?.id === id ? details : null;
  const chosen =
    detail?.resources.find((r) => r.key === resource) ?? detail?.resources[0];
  const scopes =
    report?.scan.snapshots.filter((part) =>
      part.coverage.every((c) => c.complete),
    ) ?? [];
  return (
    <div className="stack">
      {error && <Notice>{error}</Notice>}
      {state.mode === "live" && report && scopes.length > 0 && (
        <div className="page-toolbar">
          <Select
            label="Draft scope"
            value={scope || scopes[0].scope}
            options={scopes.map((s) => ({
              value: s.scope,
              label: `${s.identity.account} · ${s.identity.profile}`,
            }))}
            onChange={setScope}
          />
          <button
            className="button primary"
            disabled={!!busy}
            onClick={async () => {
              const result = await action(
                "draft",
                { scan_id: report.scan.id, scope: scope || scopes[0].scope },
                "Local baseline draft saved",
              );
              if (result) setSelect(result);
            }}
          >
            Create baseline draft
          </button>
        </div>
      )}
      <Panel
        title="Baseline revisions"
        detail="Approved snapshots are the comparison source"
      >
        <Table
          name="Baseline history"
          rows={records}
          id={(item) => item.id}
          columns={[
            {
              id: "id",
              label: "Revision",
              cell: (item) => (
                <button
                  className="text-button"
                  onClick={() => {
                    setSelect(item.id);
                    setOperator("");
                    setReason("");
                    setAck(false);
                  }}
                >
                  <code>{short(item.id)}</code>
                </button>
              ),
              sort: (item) => item.id,
            },
            {
              id: "state",
              label: "Status",
              cell: (item) => <Status value={item.status} />,
            },
            { id: "account", label: "Account", cell: (item) => item.account },
            {
              id: "created",
              label: "Created",
              cell: (item) => formatDate(item.created),
              sort: (item) => item.created,
            },
            { id: "count", label: "Resources", cell: (item) => item.resources },
          ]}
        />
      </Panel>
      {selected && (
        <Panel
          title={`Revision ${short(selected.id)}`}
          action={<Status value={selected.status} />}
        >
          <div className="content stack">
            <dl className="facts">
              <dt>Scope</dt>
              <dd>{selected.segments.join(", ")}</dd>
              <dt>Integrity hash</dt>
              <dd>
                <code>{selected.hash}</code>
              </dd>
              <dt>Approved</dt>
              <dd>{formatDate(selected.approved)}</dd>
              {selected.reason && (
                <>
                  <dt>Reason</dt>
                  <dd>{selected.reason}</dd>
                </>
              )}
            </dl>
            {chosen && detail && (
              <>
                <Select
                  label="Baseline resource"
                  value={chosen.key}
                  onChange={setResource}
                  options={detail.resources.map((r) => ({
                    value: r.key,
                    label: r.name,
                  }))}
                />
                <Code value={chosen.config} />
              </>
            )}
            {selected.status === "draft" && state.mode === "live" && detail && (
              <form
                className="review-form"
                onSubmit={(event) => {
                  event.preventDefault();
                  void action(
                    "approve-baseline",
                    {
                      id: selected.id,
                      hash: selected.hash,
                      operator,
                      reason,
                      acknowledge: ack,
                    },
                    "Local baseline approved",
                  );
                }}
              >
                <h3>Approve this local revision</h3>
                {detail.risks.length > 0 && (
                  <Notice>{detail.risks.join(" · ")}</Notice>
                )}
                <label>
                  Operator
                  <input
                    required
                    maxLength={128}
                    value={operator}
                    onChange={(e) => setOperator(e.target.value)}
                  />
                </label>
                <label>
                  Reason
                  <input
                    required
                    maxLength={1000}
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                  />
                </label>
                {detail.risks.length > 0 && (
                  <label className="checkbox">
                    <input
                      required
                      checked={ack}
                      type="checkbox"
                      onChange={(e) => setAck(e.target.checked)}
                    />
                    I reviewed the posture risks
                  </label>
                )}
                <button
                  className="button primary"
                  type="submit"
                  disabled={!!busy}
                >
                  Approve revision
                </button>
              </form>
            )}
          </div>
        </Panel>
      )}
    </div>
  );
}

export function EvidenceCenter(w: Workspace) {
  const [sharing, setSharing] = useState(true);
  const [integrity, setIntegrity] = useState<Record<string, string>>({});
  async function check(id: string) {
    setIntegrity((previous) => ({ ...previous, [id]: "Checking…" }));
    try {
      const result = await api<{ valid: boolean }>(`exports/${id}/integrity`);
      setIntegrity((previous) => ({
        ...previous,
        [id]: result.valid ? "Manifest verified" : "Integrity check failed",
      }));
    } catch (e) {
      setIntegrity((previous) => ({
        ...previous,
        [id]: e instanceof Error ? e.message : "Verification failed",
      }));
    }
  }
  return (
    <div className="stack">
      <Panel
        title="Evidence bundles"
        detail="Exports cover the complete selected scan across its accounts and Regions."
        action={
          <button className="button" onClick={() => window.print()}>
            <Printer size={17} />
            Print audit view
          </button>
        }
      >
        <div className="toolbar wrap">
          <label className="checkbox">
            <input
              type="checkbox"
              checked={sharing}
              onChange={(e) => setSharing(e.target.checked)}
            />
            Pseudonymize identifiers for sharing
          </label>
          <button
            className="button primary"
            disabled={!!w.busy}
            onClick={() =>
              void w.action(
                "export",
                { scan_id: w.report.scan.id, format: "json", public: sharing },
                "JSON evidence bundle saved",
              )
            }
          >
            <ArrowDownToLine size={16} />
            Generate JSON
          </button>
          <button
            className="button"
            disabled={!!w.busy}
            onClick={() =>
              void w.action(
                "export",
                {
                  scan_id: w.report.scan.id,
                  format: "markdown",
                  public: sharing,
                },
                "Markdown evidence bundle saved",
              )
            }
          >
            <ArrowDownToLine size={16} />
            Generate Markdown
          </button>
        </div>
        {!w.report.exports.length ? (
          <Empty heading="No exported bundles for this scan" />
        ) : (
          <div className="activity-list">
            {w.report.exports.map((entry) => (
              <div className="evidence-row" key={entry.id}>
                <div>
                  <strong>
                    {entry.public ? "Pseudonymized evidence" : "Local evidence"}{" "}
                    · {short(entry.id)}
                  </strong>
                  <small>{formatDate(entry.created)}</small>
                  <small role="status">{integrity[entry.id]}</small>
                </div>
                <div className="button-group">
                  {[...Object.keys(entry.files), "manifest.json"].map(
                    (file) => (
                      <a
                        className="button compact"
                        download={file}
                        key={file}
                        href={`/api/exports/${entry.id}/${file}`}
                      >
                        <ArrowDownToLine size={14} />
                        {file}
                      </a>
                    ),
                  )}
                  <button
                    className="button compact"
                    onClick={() => void check(entry.id)}
                  >
                    Verify integrity
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </Panel>
      <div className="overview-grid balanced">
        <Panel title="Incident and remediation records">
          <div className="activity-list">
            {w.findings.length ? (
              w.findings.map((item) => (
                <div className="activity-row" key={item.id}>
                  <div>
                    <strong>{item.title}</strong>
                    <small>
                      {item.resource.name} · {formatDate(item.first)}
                    </small>
                  </div>
                  <div className="button-group">
                    <LinkButton
                      onClick={() =>
                        w.go("investigation", { finding: item.id })
                      }
                    >
                      Investigation
                    </LinkButton>
                    {w.report.plans.some((p) => p.finding_id === item.id) && (
                      <LinkButton
                        onClick={() =>
                          w.go("remediation", { finding: item.id })
                        }
                      >
                        Rollback
                      </LinkButton>
                    )}
                  </div>
                </div>
              ))
            ) : (
              <Empty heading="No incident observations" />
            )}
          </div>
        </Panel>
        <Panel title="Baseline and coverage">
          <div className="content">
            <h3>Compared revisions</h3>
            {w.report.baseline_revisions.length ? (
              w.report.baseline_revisions.map((item) => (
                <p key={item.id}>
                  <code>{short(item.id)}</code> · approved{" "}
                  {formatDate(item.approved)}
                </p>
              ))
            ) : (
              <p className="muted">No compared baseline for this scan.</p>
            )}
            <LinkButton onClick={() => w.go("drift")}>
              Before and after evidence
            </LinkButton>
          </div>
          <CoverageList items={w.coverage} />
        </Panel>
      </div>
    </div>
  );
}

export function HistoryPage({
  state,
  report,
  go,
}: {
  state: ConsoleState;
  report: Report | null;
  go: Workspace["go"];
}) {
  return (
    <div className="stack">
      <Panel title="Stored scans" detail="Select a run to inspect its evidence">
        <Table
          name="Scan history"
          rows={state.scans}
          id={(s) => s.id}
          pageSize={10}
          columns={[
            {
              id: "run",
              label: "Scan",
              cell: (s) => (
                <button
                  className="text-button"
                  onClick={() => go("overview", { scan: s.id })}
                >
                  <code>{short(s.id)}</code>
                  {report?.scan.id === s.id && <small>Selected</small>}
                </button>
              ),
              sort: (s) => s.id,
            },
            {
              id: "start",
              label: "Started (UTC)",
              cell: (s) => <time>{formatDate(s.start)}</time>,
              sort: (s) => s.start,
            },
            {
              id: "coverage",
              label: "Collection",
              cell: (s) => (
                <Status value={s.complete ? "complete" : "partial"} />
              ),
            },
            {
              id: "resources",
              label: "Resources",
              cell: (s) => s.resources,
              sort: (s) => s.resources,
            },
            {
              id: "open",
              label: "Open findings",
              cell: (s) => s.open,
              sort: (s) => s.open,
            },
            {
              id: "changes",
              label: "Changes",
              cell: (s) => s.changes,
              sort: (s) => s.changes,
            },
          ]}
        />
      </Panel>
      {report && (
        <Panel title="Selected scan coverage">
          <CoverageList
            items={report.scan.snapshots.flatMap((s) => s.coverage)}
          />
        </Panel>
      )}
    </div>
  );
}

export function Settings({
  state,
  theme,
  setTheme,
  small,
  setSmall,
}: {
  state: ConsoleState;
  theme: string;
  setTheme: (theme: string) => void;
  small: boolean;
  setSmall: (v: boolean) => void;
}) {
  return (
    <div className="overview-grid balanced">
      <Panel title="Appearance">
        <div className="content stack">
          <Select
            label="Console theme"
            value={theme}
            options={["dark", "light"]}
            onChange={setTheme}
          />
          <label className="checkbox">
            <input
              type="checkbox"
              checked={small}
              onChange={(e) => setSmall(e.target.checked)}
            />
            Use compact navigation on desktop
          </label>
        </div>
      </Panel>
      <Panel title="Workspace source">
        <div className="content">
          <dl className="facts">
            <dt>Mode</dt>
            <dd>
              {state.mode === "fixture"
                ? "Offline fixtures"
                : "Stored AWS observations"}
            </dd>
            <dt>Profiles</dt>
            <dd>{state.profiles.join(", ") || "Fixture workspace"}</dd>
            <dt>Connects on</dt>
            <dd>Loopback</dd>
            <dt>Remediation</dt>
            <dd>CLI approval and execution</dd>
            <dt>Local data</dt>
            <dd>
              <code>{state.cli.data_dir}</code>
            </dd>
          </dl>
        </div>
      </Panel>
    </div>
  );
}
