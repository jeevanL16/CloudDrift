import { useEffect, useRef, useState } from "react";
import {
  Box,
  ChevronDown,
  ChevronRight,
  Cloud,
  Globe2,
  KeyRound,
  Layers,
  ListTree,
  Maximize,
  Minus,
  Plus,
  Shield,
  ShieldCheck,
  Workflow,
} from "lucide-react";
import type { PointerEvent } from "react";
import { Empty, Select } from "./components";
import {
  active,
  kindName,
  list,
  maskId,
  match,
  regionName,
  severities,
  values,
} from "./data";
import type { Change, Finding, Resource, Snapshot } from "./data";

type Kind =
  | "account"
  | "region"
  | "iam"
  | "group"
  | "role"
  | "policy"
  | "rule"
  | "reference";
interface Tree {
  id: string;
  label: string;
  detail: string;
  kind: Kind;
  children: Tree[];
  resource?: Resource;
  changed?: boolean;
  relation?: true;
}
interface Point extends Tree {
  x: number;
  y: number;
  parent?: string;
}
const icons = {
  account: Cloud,
  region: Globe2,
  iam: Layers,
  group: Shield,
  role: KeyRound,
  policy: Workflow,
  rule: ShieldCheck,
  reference: Box,
};
const nodeW = 169,
  nodeH = 56,
  stepX = 211,
  stepY = 82;

export function relationships(
  resource: Resource,
): { label: string; value: string }[] {
  const cfg = resource.config;
  const rows = Object.keys(values(cfg.attachments)).map((arn) => ({
    label: "Managed policy attachment",
    value: arn,
  }));
  rows.push(
    ...Object.keys(values(cfg.inline)).map((name) => ({
      label: "Inline policy",
      value: name,
    })),
  );
  const boundary = values(cfg.boundary).arn;
  if (typeof boundary === "string")
    rows.push({ label: "Permissions boundary", value: boundary });
  if (typeof cfg.vpc === "string")
    rows.push({ label: "VPC reference", value: cfg.vpc });
  for (const raw of Object.values(values(cfg.rules))) {
    const entry = values(raw),
      rule = values(entry.semantic);
    const endpoints =
      typeof rule.target === "string"
        ? rule.target
        : String(values(rule.target).GroupId ?? "");
    const protocol =
      rule.protocol === "-1"
        ? "All protocols"
        : `${String(rule.protocol).toUpperCase()}${rule.from != null ? `/${rule.from}${rule.from !== rule.to ? `–${rule.to}` : ""}` : ""}`;
    for (const instance of list(entry.instances)) {
      const id = values(instance).id;
      if (typeof id === "string")
        rows.push({
          label: `${String(rule.direction)} rule`,
          value: `${protocol} · ${endpoints} · ${id}`,
        });
    }
  }
  return rows;
}

function tree(
  snapshots: Snapshot[],
  changes: Set<string>,
  accept: (r: Resource) => boolean,
): Tree[] {
  return snapshots.flatMap((snapshot) => {
    const resources = snapshot.resources.filter(accept);
    if (!resources.length) return [];
    const regions = [...new Set(resources.map((r) => r.region))].sort((a, b) =>
      a === "global" ? -1 : b === "global" ? 1 : a.localeCompare(b),
    );
    return [
      {
        id: snapshot.scope,
        label: "AWS account",
        detail: snapshot.identity.account,
        kind: "account",
        children: regions.map((region) => {
          const assets = resources.filter((r) => r.region === region);
          return {
            id: `${snapshot.scope}/${region}`,
            label: regionName(region),
            detail: `${assets.length} observed`,
            kind: region === "global" ? "iam" : "region",
            children: assets.map((resource) => ({
              id: resource.key,
              label: resource.name,
              detail: kindName(resource.kind),
              resource,
              kind:
                resource.kind === "ec2.security-group"
                  ? "group"
                  : resource.kind === "iam.policy"
                    ? "policy"
                    : "role",
              changed: changes.has(resource.key),
              children: relationships(resource).map(
                ({ label, value }, index) => ({
                  id: `${resource.key}/${index}`,
                  label: label.includes("rule")
                    ? value.split(" · ").slice(0, 2).join(" · ")
                    : (value.split("/").at(-1) ?? value),
                  detail: label,
                  kind: label.includes("rule")
                    ? "rule"
                    : label.includes("VPC")
                      ? "reference"
                      : "policy",
                  resource,
                  relation: true,
                  children: [],
                }),
              ),
            })),
          };
        }),
      },
    ];
  });
}

function layout(
  roots: Tree[],
  collapsed: Set<string>,
  expanded: Set<string>,
  vertical: boolean,
) {
  const points: Point[] = [];
  let leaf = 0;
  function visit(node: Tree, depth: number, parent?: string): number {
    const children =
      collapsed.has(node.id) || (node.resource && !expanded.has(node.id))
        ? []
        : node.children;
    const center = children.length
      ? children.map((child) => visit(child, depth + 1, node.id))
      : [leaf++ * (vertical ? nodeW + 13 : stepY) + (vertical ? 9 : 24)];
    const axis = (center[0] + center[center.length - 1]) / 2;
    points.push({
      ...node,
      x: vertical ? axis : depth * stepX + 24,
      y: vertical ? depth * (nodeH + 21) + 12 : axis,
      parent,
    });
    return axis;
  }
  roots.forEach((root) => visit(root, 0));
  return {
    points,
    width: Math.max(
      1,
      ...points.map((node) => node.x + nodeW + (vertical ? 9 : 24)),
    ),
    height: Math.max(1, ...points.map((node) => node.y + nodeH + 12)),
  };
}

export function ResourceGraph({
  snapshots,
  findings,
  changes,
  onInspect,
  compact = false,
  selected,
}: {
  snapshots: Snapshot[];
  findings: Finding[];
  changes: Change[];
  onInspect: (r: Resource) => void;
  compact?: boolean;
  selected?: string;
}) {
  const [query, setQuery] = useState("");
  const [kind, setKind] = useState("");
  const [severity, setSeverity] = useState("");
  const [focus, setFocus] = useState(false);
  const [asList, setList] = useState(false);
  const [collapsed, setCollapsed] = useState(new Set<string>());
  const [expanded, setExpanded] = useState(() => {
    const resources = snapshots.flatMap((snapshot) => snapshot.resources);
    const simple =
      resources.length <= 6 &&
      resources.reduce(
        (count, resource) => count + relationships(resource).length,
        0,
      ) <= 10;
    return new Set(
      !compact && window.innerWidth >= 1100 && simple
        ? resources.map((r) => r.key)
        : [],
    );
  });
  const [picked, setPicked] = useState<string>();
  const [transform, setTransform] = useState<{
    x: number;
    y: number;
    scale: number;
  } | null>(null);
  const [size, setSize] = useState({ width: 670, height: 314 });
  const viewport = useRef<HTMLDivElement>(null);
  const drag = useRef<{
    x: number;
    y: number;
    initialX: number;
    initialY: number;
    scale: number;
  } | null>(null);
  useEffect(() => {
    const element = viewport.current;
    if (!element) return;
    const observer = new ResizeObserver(([entry]) =>
      setSize({
        width: entry.contentRect.width,
        height: entry.contentRect.height,
      }),
    );
    observer.observe(element);
    return () => observer.disconnect();
  }, [asList]);
  const changed = new Set(changes.map((c) => c.key));
  const priorities = new Map<string, Set<string>>();
  for (const item of findings.filter(active)) {
    if (!priorities.has(item.resource.key))
      priorities.set(item.resource.key, new Set());
    priorities.get(item.resource.key)?.add(item.severity);
  }
  const accepts = (r: Resource) =>
    match(
      query,
      r.name,
      r.arn,
      r.id,
      ...relationships(r).map((i) => i.value),
    ) &&
    (!kind || r.kind === kind) &&
    (!severity || priorities.get(r.key)?.has(severity) === true) &&
    (!focus || changed.has(r.key) || priorities.has(r.key));
  const roots = tree(snapshots, changed, accepts);
  const vertical = size.width < 480;
  const { points, width, height } = layout(
    roots,
    collapsed,
    expanded,
    vertical,
  );
  const scale = Math.max(
    0.29,
    Math.min(1.13, (size.width - 18) / width, (size.height - 18) / height),
  );
  const fit = {
    x: Math.max(8, (size.width - width * scale) / 2),
    y: Math.max(8, (size.height - height * scale) / 2),
    scale,
  };
  const position = transform ?? fit;
  const positions = new Map(points.map((point) => [point.id, point]));
  const zoom = (amount: number) =>
    setTransform({
      ...position,
      scale: Math.min(2, Math.max(0.25, position.scale + amount)),
    });
  const toggle = (node: Tree) => {
    setTransform(null);
    const setter = node.resource ? setExpanded : setCollapsed;
    setter((previous) => {
      const next = new Set(previous);
      if (next.has(node.id)) next.delete(node.id);
      else next.add(node.id);
      return next;
    });
  };
  function select(node: Tree) {
    if (node.resource) {
      setPicked(node.resource.key);
      onInspect(node.resource);
    } else toggle(node);
  }
  const highlighted = (node: Point) =>
    !!node.resource && node.resource.key === (selected ?? picked);
  function pointerDown(event: PointerEvent<HTMLDivElement>) {
    if (event.button !== 0 || (event.target as HTMLElement).closest("button"))
      return;
    drag.current = {
      x: event.clientX,
      y: event.clientY,
      initialX: position.x,
      initialY: position.y,
      scale: position.scale,
    };
    event.currentTarget.setPointerCapture(event.pointerId);
  }
  function pointerMove(event: PointerEvent<HTMLDivElement>) {
    if (drag.current)
      setTransform({
        x: drag.current.initialX + event.clientX - drag.current.x,
        y: drag.current.initialY + event.clientY - drag.current.y,
        scale: drag.current.scale,
      });
  }
  return (
    <div className={compact ? "graph compact-graph" : "graph"}>
      {!compact && (
        <div className="toolbar graph-filters">
          <label className="search-field">
            <span className="sr-only">Search map resources</span>
            <input
              placeholder="Find a resource or policy…"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setTransform(null);
              }}
            />
          </label>
          <Select
            label="Resource type"
            value={kind}
            empty="All types"
            options={[
              ...new Set(
                snapshots.flatMap((s) => s.resources.map((r) => r.kind)),
              ),
            ].map((value) => ({ value, label: kindName(value) }))}
            onChange={(value) => {
              setKind(value);
              setTransform(null);
            }}
          />
          <Select
            label="Severity"
            value={severity}
            empty="All severities"
            options={severities}
            onChange={(value) => {
              setSeverity(value);
              setTransform(null);
            }}
          />
          <button
            className="button"
            aria-pressed={focus}
            onClick={() => {
              setFocus(!focus);
              setTransform(null);
            }}
          >
            Affected only
          </button>
          <button
            className="button"
            aria-pressed={asList}
            onClick={() => setList(!asList)}
          >
            <ListTree size={16} />
            {asList ? "Show map" : "Show list"}
          </button>
        </div>
      )}
      {!points.length && (
        <Empty heading="No observed relationships">
          Try a different scope or clear a filter.
        </Empty>
      )}
      {asList ? (
        <ul className="relationship-list">
          {roots.map((account) => (
            <li key={account.id}>
              <strong>
                {account.label} · {account.detail}
              </strong>
              <ul>
                {account.children.map((region) => (
                  <li key={region.id}>
                    <strong>{region.label}</strong>
                    <ul>
                      {region.children.map((item) => (
                        <li key={item.id}>
                          <button
                            className="text-button"
                            onClick={() => select(item)}
                          >
                            {item.label} · {item.detail}
                          </button>
                          {item.children.length > 0 && (
                            <ul>
                              {item.children.map((child) => (
                                <li key={child.id}>
                                  {child.detail} · {child.label}
                                </li>
                              ))}
                            </ul>
                          )}
                        </li>
                      ))}
                    </ul>
                  </li>
                ))}
              </ul>
            </li>
          ))}
        </ul>
      ) : (
        <div
          className="graph-viewport"
          hidden={!points.length}
          ref={viewport}
          onPointerDown={pointerDown}
          onPointerMove={pointerMove}
          onPointerUp={() => {
            drag.current = null;
          }}
          onLostPointerCapture={() => {
            drag.current = null;
          }}
        >
          <div
            className="graph-stage"
            style={{
              width,
              height,
              transform: `translate(${position.x}px, ${position.y}px) scale(${position.scale})`,
            }}
          >
            <svg
              className="graph-edges"
              width={width}
              height={height}
              aria-hidden="true"
            >
              {points.map((node) => {
                const from = node.parent
                  ? positions.get(node.parent)
                  : undefined;
                if (!from) return null;
                const bright =
                  node.changed || highlighted(node) ? "edge-active" : "";
                if (vertical) {
                  const start = from.y + nodeH,
                    bend = (start + node.y) / 2,
                    fromX = from.x + nodeW / 2,
                    toX = node.x + nodeW / 2;
                  return (
                    <path
                      key={node.id}
                      className={bright}
                      d={`M${fromX},${start} C${fromX},${bend} ${toX},${bend} ${toX},${node.y}`}
                    />
                  );
                }
                const start = from.x + nodeW,
                  bend = (start + node.x) / 2,
                  fromY = from.y + nodeH / 2,
                  toY = node.y + nodeH / 2;
                return (
                  <path
                    key={node.id}
                    className={bright}
                    d={`M${start},${fromY} C${bend},${fromY} ${bend},${toY} ${node.x},${toY}`}
                  />
                );
              })}
            </svg>
            {points.map((node) => {
              const Icon = icons[node.kind];
              const open = node.resource
                ? expanded.has(node.id)
                : !collapsed.has(node.id);
              return (
                <div
                  className={`graph-node ${node.kind}${node.changed ? " changed" : ""}${highlighted(node) ? " selected" : ""}`}
                  key={node.id}
                  style={{
                    left: node.x,
                    top: node.y,
                    width: nodeW,
                    height: nodeH,
                  }}
                >
                  <button
                    className="node-main"
                    aria-pressed={node.resource ? highlighted(node) : undefined}
                    title={
                      node.resource
                        ? `${node.label} · ${maskId(node.resource.id)}`
                        : node.label
                    }
                    onClick={() => select(node)}
                  >
                    <span className="node-icon">
                      <Icon size={17} />
                    </span>
                    <span>
                      <strong>{node.label}</strong>
                      <small>{node.detail}</small>
                    </span>
                  </button>
                  {node.children.length > 0 && (
                    <button
                      className="node-expand"
                      aria-expanded={open}
                      aria-label={`${open ? "Collapse" : "Expand"} ${node.label}`}
                      onClick={() => toggle(node)}
                    >
                      {open ? (
                        <ChevronDown size={14} />
                      ) : (
                        <ChevronRight size={14} />
                      )}
                    </button>
                  )}
                </div>
              );
            })}
          </div>
          {points.length > 0 && (
            <div className="graph-controls" aria-label="Map zoom controls">
              <button aria-label="Zoom out" onClick={() => zoom(-0.15)}>
                <Minus size={15} />
              </button>
              <output aria-label="Zoom level">
                {Math.round(position.scale * 100)}%
              </output>
              <button aria-label="Zoom in" onClick={() => zoom(0.15)}>
                <Plus size={15} />
              </button>
              <button
                aria-label="Fit to screen"
                onClick={() => setTransform(null)}
              >
                <Maximize size={14} />
              </button>
            </div>
          )}
        </div>
      )}
      <div className="graph-legend">
        <span>
          <i />
          Observed relationship
        </span>
        <span>
          <i className="is-drift" />
          Configuration drift
        </span>
        {!compact && (
          <span>
            Edges describe observed configuration. Reachability requires
            separate evidence.
          </span>
        )}
      </div>
    </div>
  );
}
