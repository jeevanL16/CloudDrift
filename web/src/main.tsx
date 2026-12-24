import "@fontsource-variable/inter";
import "@fontsource/jetbrains-mono/400.css";
import "@fontsource/jetbrains-mono/500.css";
import "./style.css";
import { useEffect, useState } from "react";
import type { MouseEvent, ReactNode } from "react";
import { createRoot } from "react-dom/client";
import {
  Activity,
  ArrowRight,
  BookOpen,
  ChevronRight,
  ClipboardCheck,
  Clock,
  Cloud,
  Database,
  FileDiff,
  FileText,
  Globe2,
  History,
  Layers,
  LayoutDashboard,
  Menu,
  Moon,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  Radar,
  RefreshCw,
  Search,
  Settings2,
  ShieldAlert,
  Sun,
  X,
} from "lucide-react";
import {
  Code,
  Dialog,
  Empty,
  Notice,
  Panel,
  Select,
  Status,
} from "./components";
import { api, formatDate, kindName, match, regionName, short } from "./data";
import type { ConsoleState, Finding, Report, Resource } from "./data";
import { FindingDetails, ResourceFacts } from "./investigation";
import { relationships } from "./graph";
import {
  Baselines,
  Drift,
  EvidenceCenter,
  Findings,
  HistoryPage,
  Inventory,
  Investigation,
  MapPage,
  Overview,
  Remediation,
  Settings,
} from "./pages";
import type { Page, Workspace } from "./pages";

const groups = [
  [
    "Monitor",
    [
      ["overview", "Security Overview", LayoutDashboard],
      ["inventory", "Cloud Inventory", Database],
      ["map", "Resource Map", Network],
    ],
  ],
  [
    "Investigate",
    [
      ["findings", "Security Findings", ShieldAlert],
      ["drift", "Configuration Drift", FileDiff],
      ["investigation", "CloudTrail Investigation", Radar],
    ],
  ],
  [
    "Respond",
    [
      ["remediation", "Remediation", ClipboardCheck],
      ["baselines", "Baselines", BookOpen],
    ],
  ],
  [
    "Audit",
    [
      ["evidence", "Evidence & Reports", FileText],
      ["history", "Scan History", History],
    ],
  ],
  ["System", [["settings", "Settings", Settings2]]],
] as const;
const navigation = groups.flatMap(([group, items]) =>
  items.map(([route, label, Icon]) => ({ group, route, label, Icon })),
);
const descriptors: Record<Page, string> = {
  overview: "AWS configuration posture for the selected scan.",
  inventory:
    "Inspect observed IAM identities, policies and regional security groups.",
  map: "Explore observed AWS resources and their configuration relationships.",
  findings:
    "Prioritize configuration findings and inspect their supporting evidence.",
  drift: "Compare observed configuration against the approved baseline.",
  investigation:
    "Review candidate CloudTrail events, confidence and retrieval coverage.",
  remediation: "Review scoped rollback plans and independent verification.",
  baselines:
    "Inspect baseline revisions and approve local comparison snapshots.",
  evidence: "Review, export and verify the selected scan’s evidence.",
  history: "Open saved scan results and inspect collection coverage.",
  settings:
    "Configure display preferences and review the console’s local scope.",
};

function App() {
  const [location, setLocation] = useState(
    () => window.location.pathname + window.location.search,
  );
  const [state, setState] = useState<ConsoleState>();
  const [report, setReport] = useState<Report>();
  const [stateError, setStateError] = useState("");
  const [error, setError] = useState("");
  const [version, setVersion] = useState(0);
  const [busy, setBusy] = useState("");
  const [toast, setToast] = useState("");
  const [theme, setTheme] = useState(() =>
    localStorage.getItem("cd-theme") === "light" ? "light" : "dark",
  );
  const [small, setSmall] = useState(
    () => localStorage.getItem("cd-nav") === "compact",
  );
  const [mobile, setMobile] = useState(false);
  const [palette, setPalette] = useState(false);
  const [query, setQuery] = useState("");
  const url = new URL(location, window.location.origin);
  const route =
    navigation.find((item) => `/${item.route}` === url.pathname) ??
    navigation[0];
  const page = route.route;
  const params = url.searchParams;
  const scanId =
    state?.scans.find((s) => s.id === params.get("scan"))?.id ??
    state?.scans[0]?.id;
  const current = report?.scan.id === scanId ? report : undefined;
  const selectedScope =
    current?.scan.snapshots.find((s) => s.scope === params.get("scope"))
      ?.scope ?? "";
  const snapshots =
    current?.scan.snapshots.filter(
      (s) => !selectedScope || selectedScope === s.scope,
    ) ?? [];
  const regionOptions = [
    ...new Set(
      snapshots.flatMap((s) =>
        s.coverage
          .map((c) => c.segment.split(":")[1])
          .filter((v) => v && v !== "discovery"),
      ),
    ),
  ].sort();
  const region = regionOptions.includes(params.get("region") ?? "")
    ? (params.get("region") ?? "")
    : "";
  const scopeIds = new Set(snapshots.map((s) => s.scope));
  const visible = snapshots.map((s) => ({
    ...s,
    resources: s.resources.filter((r) => !region || r.region === region),
    coverage: s.coverage.filter(
      (c) => !region || c.segment.endsWith(`:${region}`),
    ),
  }));
  const resources = visible.flatMap((s) => s.resources);
  const findings =
    current?.findings.filter(
      (f) => scopeIds.has(f.scope) && (!region || f.resource.region === region),
    ) ?? [];
  const keys = new Set(
    snapshots.flatMap((s) => [
      ...s.resources.map((r) => r.key),
      ...(current?.baseline_keys[s.scope] ?? []),
    ]),
  );
  const changes =
    current?.scan.changes.filter(
      (c) =>
        keys.has(c.key) &&
        (!region || (c.after ?? c.before)?.region === region),
    ) ?? [];
  const coverage = visible.flatMap((s) => s.coverage);
  const accounts = [...new Set(snapshots.map((s) => s.identity.account))];
  const complete = state?.scans.find(
    (s) => s.complete && (!selectedScope || s.scopes.includes(selectedScope)),
  );

  function updateLocation(next: URL, replace = false) {
    const value = next.pathname + next.search;
    if (replace) window.history.replaceState(null, "", value);
    else if (value !== window.location.pathname + window.location.search)
      window.history.pushState(null, "", value);
    setLocation(value);
  }

  function go(destination: Page, options: Record<string, string> = {}) {
    const previous = new URL(window.location.href);
    const next = new URL(`/${destination}`, window.location.origin);
    for (const key of ["scan", "scope", "region"]) {
      const value = previous.searchParams.get(key);
      if (value) next.searchParams.set(key, value);
    }
    for (const [key, value] of Object.entries(options)) {
      if (value) next.searchParams.set(key, value);
      else next.searchParams.delete(key);
    }
    updateLocation(next);
    setMobile(false);
    window.scrollTo({ top: 0 });
  }

  function filter(key: string, value: string) {
    const next = new URL(window.location.href);
    if (value) next.searchParams.set(key, value);
    else next.searchParams.delete(key);
    if (["scan", "scope", "region"].includes(key)) {
      next.searchParams.delete("inspect");
      next.searchParams.delete("detail");
    }
    updateLocation(next, key === "q");
  }

  function closeDrawer() {
    const next = new URL(window.location.href);
    next.searchParams.delete("inspect");
    next.searchParams.delete("detail");
    updateLocation(next, true);
  }
  function closeNavigation() {
    setMobile(false);
    window.requestAnimationFrame(() =>
      document.querySelector<HTMLButtonElement>(".mobile-toggle")?.focus(),
    );
  }
  function openResource(resource: Resource) {
    const next = new URL(window.location.href);
    next.searchParams.delete("detail");
    next.searchParams.set("inspect", resource.key);
    updateLocation(next);
  }
  function openFinding(finding: Finding) {
    const next = new URL(window.location.href);
    next.searchParams.delete("inspect");
    next.searchParams.set("detail", finding.id);
    updateLocation(next);
  }
  function navigationClick(event: MouseEvent, destination: Page) {
    if (
      event.ctrlKey ||
      event.metaKey ||
      event.shiftKey ||
      event.altKey ||
      event.button !== 0
    )
      return;
    event.preventDefault();
    go(destination);
  }

  useEffect(() => {
    const back = () => {
      setLocation(window.location.pathname + window.location.search);
      setMobile(false);
    };
    const hotkey = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setQuery("");
        setPalette((value) => !value);
      }
    };
    window.addEventListener("popstate", back);
    window.addEventListener("keydown", hotkey);
    return () => {
      window.removeEventListener("popstate", back);
      window.removeEventListener("keydown", hotkey);
    };
  }, []);
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("cd-theme", theme);
  }, [theme]);
  useEffect(() => {
    localStorage.setItem("cd-nav", small ? "compact" : "expanded");
  }, [small]);
  useEffect(() => {
    document.title = `${route.label} | CloudDrift`;
  }, [route.label]);
  useEffect(() => {
    if (!mobile) return;
    document
      .querySelector<HTMLAnchorElement>('.sidebar a[aria-current="page"]')
      ?.focus();
    const key = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        closeNavigation();
      }
    };
    const desktop = window.matchMedia("(min-width: 801px)");
    const resize = () => {
      if (desktop.matches) setMobile(false);
    };
    window.addEventListener("keydown", key);
    desktop.addEventListener("change", resize);
    return () => {
      window.removeEventListener("keydown", key);
      desktop.removeEventListener("change", resize);
    };
  }, [mobile]);
  useEffect(() => {
    const c = new AbortController();
    api<ConsoleState>("state", undefined, c.signal)
      .then((result) => {
        setState(result);
        setStateError("");
      })
      .catch((e) => {
        if (!c.signal.aborted) setStateError(e.message);
      });
    return () => c.abort();
  }, [version]);
  useEffect(() => {
    if (!scanId) return;
    const c = new AbortController();
    api<Report>(`scans/${scanId}`, undefined, c.signal)
      .then((result) => {
        setReport(result);
        setError("");
      })
      .catch((e) => {
        if (!c.signal.aborted) setError(e.message);
      });
    return () => c.abort();
  }, [scanId, version]);
  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => setToast(""), 4500);
    return () => window.clearTimeout(timer);
  }, [toast]);

  const action: Workspace["action"] = async (operation, body, success) => {
    setBusy(operation);
    setError("");
    try {
      const result = await api<{ id: string }>(operation, body);
      if (operation === "scan") {
        const next = new URL(window.location.href);
        next.searchParams.set("scan", result.id);
        next.searchParams.delete("inspect");
        next.searchParams.delete("detail");
        updateLocation(next);
      }
      if (
        ["export", "investigate", "preview"].includes(operation) &&
        typeof body.scan_id === "string"
      ) {
        setReport(await api<Report>(`scans/${body.scan_id}`));
      } else setVersion((value) => value + 1);
      setToast(success);
      return result.id;
    } catch (e) {
      setError(e instanceof Error ? e.message : "CloudDrift request failed");
      return null;
    } finally {
      setBusy("");
    }
  };

  const workspace: Workspace | undefined =
    current && state
      ? {
          report: current,
          state,
          snapshots: visible,
          resources,
          coverage,
          findings,
          changes,
          scopes: scopeIds,
          params,
          go,
          filter,
          inspect: openResource,
          openFinding,
          action,
          busy,
        }
      : undefined;
  const views = {
    overview: Overview,
    inventory: Inventory,
    map: MapPage,
    findings: Findings,
    drift: Drift,
    investigation: Investigation,
    remediation: Remediation,
    evidence: EvidenceCenter,
  };
  let view: ReactNode;
  if (stateError)
    view = (
      <Panel title="Workspace unavailable">
        <Empty heading="Could not open CloudDrift">{stateError}</Empty>
        <div className="content">
          <button className="button" onClick={() => setVersion((v) => v + 1)}>
            Retry
          </button>
        </div>
      </Panel>
    );
  else if (!state)
    view = <div aria-label="Loading workspace" className="skeleton" />;
  else if (page === "settings")
    view = (
      <Settings
        state={state}
        theme={theme}
        setTheme={setTheme}
        small={small}
        setSmall={setSmall}
      />
    );
  else if (page === "history")
    view = <HistoryPage state={state} report={current ?? null} go={go} />;
  else if (page === "baselines")
    view = (
      <Baselines
        state={state}
        report={current ?? null}
        busy={busy}
        action={action}
        refresh={version}
      />
    );
  else if (!scanId)
    view = (
      <Panel title="Start monitoring">
        <Empty heading="No saved scans">
          {state.mode === "fixture"
            ? "Run clouddrift demo --fixtures to populate this fixture workspace."
            : "Run a read-only scan to collect the configured AWS scope."}
        </Empty>
      </Panel>
    );
  else if (!workspace)
    view = error ? (
      <Empty heading="Scan could not be loaded" />
    ) : (
      <div aria-label="Loading scan" className="skeleton" />
    );
  else {
    const View = views[page];
    view = <View {...workspace} />;
  }

  const inspectKey = params.get("inspect");
  const selectedResource =
    current?.scan.snapshots
      .flatMap((s) => s.resources)
      .find((r) => r.key === inspectKey) ??
    current?.findings.find((f) => f.resource.key === inspectKey)?.resource;
  const selectedFinding = current?.findings.find(
    (f) => f.id === params.get("detail"),
  );
  const availableResources =
    current?.scan.snapshots.flatMap((s) => s.resources) ?? [];
  const matches = [
    ...navigation
      .filter((item) => match(query, item.label, item.group))
      .map((item) => ({
        key: item.route,
        name: item.label,
        detail: item.group,
        Icon: item.Icon,
        run: () => go(item.route),
      })),
    ...availableResources
      .filter((r) => match(query, r.name, r.arn, r.id))
      .slice(0, 10)
      .map((r) => ({
        key: r.key,
        name: r.name,
        detail: `${kindName(r.kind)} · ${regionName(r.region)}`,
        Icon: Layers,
        run: () =>
          go("inventory", {
            inspect: r.key,
            scope:
              current?.scan.snapshots.find((s) =>
                s.resources.some((item) => item.key === r.key),
              )?.scope ?? "",
            region: r.region,
          }),
      })),
    ...(query
      ? (current?.findings
          .filter((f) => match(query, f.title, f.rule, f.resource.name))
          .slice(0, 8)
          .map((f) => ({
            key: f.id,
            name: f.title,
            detail: `${f.rule} · ${f.resource.name}`,
            Icon: ShieldAlert,
            run: () =>
              go("findings", {
                detail: f.id,
                scope: f.scope,
                region: f.resource.region,
              }),
          })) ?? [])
      : []),
  ];

  return (
    <div className={`shell ${small ? "collapsed" : ""}`}>
      <a href="#main" className="skip-link">
        Skip to content
      </a>
      {mobile && (
        <button
          className="mobile-scrim"
          aria-label="Close navigation"
          tabIndex={-1}
          onClick={closeNavigation}
        />
      )}
      <aside className={`sidebar ${mobile ? "mobile-open" : ""}`}>
        <div className="brand-row">
          <a
            className="brand"
            href="/overview"
            onClick={(e) => navigationClick(e, "overview")}
          >
            <img alt="" src="/mark.svg" width="36" height="36" />
            <span>CloudDrift</span>
          </a>
          <button
            className="icon-button collapse"
            aria-label={small ? "Expand navigation" : "Collapse navigation"}
            aria-expanded={!small}
            onClick={() => setSmall(!small)}
          >
            {small ? <PanelLeftOpen size={17} /> : <PanelLeftClose size={17} />}
          </button>
          <button
            className="icon-button mobile-close"
            aria-label="Close navigation"
            onClick={closeNavigation}
          >
            <X size={20} />
          </button>
        </div>
        <nav aria-label="Workspace">
          {groups.map(([group, items]) => (
            <div className="nav-group" key={group}>
              <p>{group}</p>
              {items.map(([destination, label, Icon]) => (
                <a
                  key={destination}
                  href={`/${destination}`}
                  aria-current={page === destination ? "page" : undefined}
                  aria-label={label}
                  title={label}
                  onClick={(event) => navigationClick(event, destination)}
                >
                  <Icon size={17} />
                  <span>{label}</span>
                </a>
              ))}
            </div>
          ))}
        </nav>
        <div className="sidebar-status">
          <Cloud size={16} />
          <span>Local workspace</span>
        </div>
      </aside>
      <div className="shell-body" inert={mobile || undefined}>
        <header className="topbar">
          <button
            className="icon-button mobile-toggle"
            aria-label="Open navigation"
            aria-expanded={mobile}
            onClick={() => setMobile(!mobile)}
          >
            <Menu size={22} />
          </button>
          <nav className="bread" aria-label="Breadcrumb">
            <a href="/overview" onClick={(e) => navigationClick(e, "overview")}>
              {route.group}
            </a>
            <ChevronRight size={13} />
            <span aria-current="page">{route.label}</span>
          </nav>
          <button
            className="global-search"
            onClick={() => {
              setQuery("");
              setPalette(true);
            }}
            aria-label="Open command palette"
          >
            <Search size={16} />
            <span>Search anything</span>
            <kbd>Ctrl K</kbd>
          </button>
          <div className="top-actions">
            <span
              className={`source ${state?.mode === "fixture" ? "fixture" : ""}`}
            >
              <span />
              {state?.mode === "fixture"
                ? "DEMO / FIXTURE"
                : state
                  ? "Stored AWS"
                  : "Local"}
            </span>
            <button
              className="icon-button theme-switch"
              aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
              onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
            >
              {theme === "dark" ? <Sun size={18} /> : <Moon size={18} />}
            </button>
            {state?.mode === "live" && (
              <button
                className="button primary scan-action"
                disabled={!!busy}
                onClick={() => void action("scan", {}, "Read-only scan saved")}
              >
                <RefreshCw size={16} />
                <span>
                  {busy === "scan" ? "Scanning AWS…" : "Run read-only scan"}
                </span>
              </button>
            )}
          </div>
        </header>
        <main id="main" tabIndex={-1} className="main">
          <div className="page-header">
            <div>
              <h1>{route.label}</h1>
              <p>{descriptors[page]}</p>
              <p className="print-source">
                {state?.mode === "fixture"
                  ? "DEMO / FIXTURE"
                  : "Stored AWS scan"}
                {current
                  ? ` · ${short(current.scan.id)} · ${formatDate(current.scan.start)}`
                  : ""}
              </p>
            </div>
            <div className="last-scan">
              <Clock size={15} />
              <span>
                Last successful scan<strong>{formatDate(complete?.end)}</strong>
              </span>
            </div>
          </div>
          {state && state.scans.length > 0 && (
            <div className="scope-bar">
              <div className="scope-context">
                <Globe2 size={17} />
                <span>
                  AWS account
                  <code>
                    {accounts.length === 1
                      ? accounts[0]
                      : accounts.length
                        ? `${accounts.length} accounts`
                        : "—"}
                  </code>
                </span>
              </div>
              {current && current.scan.snapshots.length > 1 && (
                <Select
                  label="Account scope"
                  value={selectedScope}
                  onChange={(value) => filter("scope", value)}
                  empty="All accounts"
                  options={current.scan.snapshots.map((s) => ({
                    value: s.scope,
                    label: s.identity.account,
                  }))}
                />
              )}
              <Select
                label="Region"
                value={region}
                empty="All regions"
                options={regionOptions.map((value) => ({
                  value,
                  label: regionName(value),
                }))}
                onChange={(value) => filter("region", value)}
              />
              <Select
                label="Selected scan"
                value={scanId ?? ""}
                onChange={(value) => filter("scan", value)}
                options={state.scans.map((s) => ({
                  value: s.id,
                  label: `${formatDate(s.start)} · ${short(s.id)}`,
                }))}
              />
              <span className="scope-status">
                <Status
                  value={
                    state.scans.find((s) => s.id === scanId)?.complete
                      ? "complete"
                      : "partial"
                  }
                />
              </span>
            </div>
          )}
          {current &&
            (Object.keys(current.scan.errors).length > 0 ||
              coverage.some((c) => !c.complete)) && (
              <Notice>
                Collection is incomplete. Counts reflect observed records and
                may be lower than the actual scope.{" "}
                {Object.values(current.scan.errors).join(" · ")}
              </Notice>
            )}
          {busy && (
            <p className="operation-status" role="status">
              <Activity size={17} />
              {busy === "scan"
                ? "Scanning the configured read-only scope…"
                : busy === "investigate"
                  ? "Retrieving scoped Event History…"
                  : "Saving local operation…"}
            </p>
          )}
          {error && (
            <div className="error" role="alert">
              {error}
              <button
                className="button compact"
                onClick={() => {
                  setError("");
                  setVersion((v) => v + 1);
                }}
              >
                Retry
              </button>
            </div>
          )}
          <div key={page} className="page-content">
            {view}
          </div>
        </main>
      </div>
      {selectedResource && (
        <Dialog
          key={selectedResource.key}
          drawer
          title="Resource details"
          onClose={closeDrawer}
        >
          <div className="detail-stack">
            <div>
              <div className="status-line">
                <Status
                  value={
                    selectedResource.kind.startsWith("iam.") ? "iam" : "network"
                  }
                >
                  {kindName(selectedResource.kind)}
                </Status>
                <code>{regionName(selectedResource.region)}</code>
              </div>
              <h3 className="drawer-title">{selectedResource.name}</h3>
            </div>
            <ResourceFacts resource={selectedResource} />
            <section>
              <h4>Known relationships</h4>
              {relationships(selectedResource).length ? (
                <ul className="relationship-details">
                  {relationships(selectedResource).map((item, index) => (
                    <li key={index}>
                      <strong>{item.label}</strong>
                      <code>{item.value}</code>
                    </li>
                  ))}
                </ul>
              ) : (
                <p>There are no recorded relationships for this resource.</p>
              )}
            </section>
            <section>
              <h4>Findings and related Event History</h4>
              {current?.findings
                .filter((f) => f.resource.key === selectedResource.key)
                .map((item) => (
                  <div className="drawer-finding" key={item.id}>
                    <button
                      className="text-button"
                      onClick={() => openFinding(item)}
                    >
                      {item.title}
                    </button>
                    <Status value={item.severity} />
                    {item.attribution.candidates.length > 0 && (
                      <button
                        className="text-button inline-link"
                        onClick={() =>
                          go("investigation", { finding: item.id })
                        }
                      >
                        {item.attribution.candidates.length} candidate events{" "}
                        <ArrowRight size={14} />
                      </button>
                    )}
                  </div>
                ))}
            </section>
            <div className="button-group">
              {current?.scan.changes.some(
                (c) => c.key === selectedResource.key,
              ) && (
                <button
                  className="button"
                  onClick={() =>
                    go("drift", { resource: selectedResource.key })
                  }
                >
                  Compare baseline
                </button>
              )}
              <button
                className="button"
                onClick={() =>
                  go("findings", { resource: selectedResource.key })
                }
              >
                View resource findings
              </button>
            </div>
            <details className="disclosure">
              <summary>Observed configuration</summary>
              <Code value={selectedResource.config} />
            </details>
          </div>
        </Dialog>
      )}
      {selectedFinding && (
        <Dialog
          key={selectedFinding.id}
          title="Finding details"
          drawer
          onClose={closeDrawer}
        >
          <div className="detail-stack">
            <FindingDetails
              compact
              finding={selectedFinding}
              change={current?.scan.changes.find(
                (c) => c.key === selectedFinding.resource.key,
              )}
              plan={current?.plans.find(
                (p) => p.finding_id === selectedFinding.id,
              )}
            />
            <div className="button-group">
              <button
                className="button primary"
                onClick={() =>
                  go("investigation", { finding: selectedFinding.id })
                }
              >
                Open investigation
                <ArrowRight size={15} />
              </button>
              <button
                className="button"
                onClick={() => openResource(selectedFinding.resource)}
              >
                Inspect resource
              </button>
              <button
                className="button"
                onClick={() =>
                  go("remediation", { finding: selectedFinding.id })
                }
              >
                Review rollback
              </button>
            </div>
            {selectedFinding.attribution.candidates.length > 0 && (
              <section>
                <h4>Candidate events</h4>
                <ul>
                  {selectedFinding.attribution.candidates.map((c) => (
                    <li key={c.event.id}>
                      {c.event.name} · {formatDate(c.event.time)}
                    </li>
                  ))}
                </ul>
              </section>
            )}
          </div>
        </Dialog>
      )}
      {palette && (
        <Dialog title="Search the console" onClose={() => setPalette(false)}>
          <div className="command">
            <label className="search-field">
              <Search size={19} />
              <span className="sr-only">
                Search pages, resources and findings
              </span>
              <input
                autoFocus
                value={query}
                placeholder="Find a page, AWS resource, ARN, or finding…"
                onChange={(e) => setQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "ArrowDown") {
                    e.preventDefault();
                    e.currentTarget
                      .closest(".command")
                      ?.querySelector<HTMLButtonElement>(
                        ".command-results button",
                      )
                      ?.focus();
                  }
                  if (e.key === "Enter" && matches[0]) {
                    setPalette(false);
                    matches[0].run();
                  }
                }}
              />
            </label>
            <div
              className="command-results"
              aria-label="Search results"
              onKeyDown={(e) => {
                if (!["ArrowDown", "ArrowUp"].includes(e.key)) return;
                e.preventDefault();
                const buttons = Array.from(
                  e.currentTarget.querySelectorAll("button"),
                );
                const index = buttons.indexOf(
                  document.activeElement as HTMLButtonElement,
                );
                const next = index + (e.key === "ArrowDown" ? 1 : -1);
                if (next < 0)
                  e.currentTarget
                    .closest(".command")
                    ?.querySelector("input")
                    ?.focus();
                else buttons[next]?.focus();
              }}
            >
              {matches.length ? (
                matches.map((item) => (
                  <button
                    key={item.key}
                    onClick={() => {
                      setPalette(false);
                      item.run();
                    }}
                  >
                    <item.Icon size={17} />
                    <span>
                      <strong>{item.name}</strong>
                      <small>{item.detail}</small>
                    </span>
                    <ArrowRight size={14} />
                  </button>
                ))
              ) : (
                <Empty heading="No search results" />
              )}
            </div>
          </div>
        </Dialog>
      )}
      {toast && (
        <div className="toast" role="status">
          <span>{toast}</span>
          <button
            className="icon-button"
            aria-label="Dismiss notification"
            onClick={() => setToast("")}
          >
            <X size={16} />
          </button>
        </div>
      )}
    </div>
  );
}

createRoot(document.getElementById("root")!).render(<App />);
