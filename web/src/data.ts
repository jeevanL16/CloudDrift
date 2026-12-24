export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "exact" | "strong" | "ambiguous" | "unknown";
export type Mode = "live" | "fixture";
export type Values = Record<string, unknown>;
export interface Resource {
  key: string;
  id: string;
  name: string;
  arn: string;
  region: string;
  kind: string;
  account: string;
  observed: string;
  config: Values;
}
export interface Coverage {
  segment: string;
  complete: boolean;
  count: number;
  seconds: number;
  errors: string[];
  start?: string | null;
  end?: string | null;
}
export interface Snapshot {
  scope: string;
  identity: { account: string; partition: string; profile: string };
  coverage: Coverage[];
  resources: Resource[];
}
export interface EventRecord {
  id: string;
  name: string;
  time: string;
  service: string;
  region: string;
  actor: Record<string, string>;
  targets: string[];
  ip?: string;
  agent?: string;
  success?: boolean;
  error?: string;
}
export interface Attribution {
  confidence: Confidence;
  reason: string;
  coverage: Coverage[];
  candidates: { event: EventRecord; reasons: string[] }[];
}
export interface Finding {
  id: string;
  rule: string;
  title: string;
  explanation: string;
  guidance: string;
  resource: Resource;
  state: string;
  severity: Severity;
  first: string;
  last: string;
  current: boolean;
  scope: string;
  baseline_id: string | null;
  evidence: Values;
  attribution: Attribution;
}
export interface Difference {
  path: string;
  op: string;
  before: unknown;
  after: unknown;
}
export interface Change {
  key: string;
  type: string;
  baseline_id: string;
  before: Resource | null;
  after: Resource | null;
  diff: Difference[];
}
export interface Plan {
  id: string;
  finding_id: string;
  hash: string;
  status: string;
  operation: string | null;
  created: string;
  expires: string;
  arguments: Values;
  rationale: string;
  reasons: string[];
  target: Resource;
  desired: Resource;
  approval: Values | null;
  execution: Values | null;
  verification: (Values & { status: string }) | null;
}
export interface Baseline {
  id: string;
  hash: string;
  status: string;
  approved: string | null;
  created: string;
  scan_id: string | null;
  scope: string;
  account: string;
  resources: number;
  segments: string[];
  operator?: string;
  reason?: string;
}
export interface Evidence {
  id: string;
  files: Record<string, string>;
  created: string;
  public: boolean;
}
export interface Report {
  scan: {
    id: string;
    start: string;
    end: string | null;
    snapshots: Snapshot[];
    errors: Record<string, string>;
    changes: Change[];
    baselines: Record<string, string>;
  };
  findings: Finding[];
  plans: Plan[];
  baseline_revisions: Baseline[];
  baseline_keys: Record<string, string[]>;
  exports: Evidence[];
}
export interface ScanHead {
  id: string;
  start: string;
  end: string | null;
  complete: boolean;
  resources: number;
  open: number;
  changes: number;
  scopes: string[];
  activity: { scope: string; region: string }[];
}
export interface ConsoleState {
  mode: Mode;
  scans: ScanHead[];
  profiles: string[];
  cli: { data_dir: string; config: string | null };
}

export const severities: Severity[] = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
];
export const active = (f: Finding) =>
  f.state === "open" || f.state === "unknown";
export const rank = (a: Finding, b: Finding) =>
  severities.indexOf(a.severity) - severities.indexOf(b.severity);
export const title = (value: string) =>
  value ? value[0].toUpperCase() + value.slice(1) : "";
export const regionName = (region: string) =>
  region === "global" ? "Global IAM" : region;
export const short = (value: string) => value.slice(0, 8);
export const maskId = (id: string) =>
  id.length > 12 ? `${id.slice(0, 6)}…${id.slice(-4)}` : id;
export const kindName = (kind: string) =>
  ({
    "iam.role": "IAM role",
    "iam.user": "IAM user",
    "iam.group": "IAM group",
    "iam.policy": "IAM policy",
    "ec2.security-group": "Security group",
  })[kind] ?? kind;
export const confidenceName = (f: Finding) =>
  f.attribution.confidence === "exact"
    ? "Confirmed"
    : f.attribution.confidence === "strong"
      ? "Probable"
      : f.attribution.confidence === "ambiguous"
        ? "Ambiguous"
        : f.attribution.coverage.some((c) => !c.complete)
          ? "Evidence unavailable"
          : f.attribution.coverage.length
            ? "Unattributed"
            : "Pending";
export const formatDate = (value?: string | null) =>
  value
    ? new Intl.DateTimeFormat("en-GB", {
        month: "short",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        hourCycle: "h23",
        timeZone: "UTC",
      }).format(new Date(value)) + " UTC"
    : "—";
export const formatDay = (value: string) =>
  new Intl.DateTimeFormat("en-GB", {
    month: "short",
    day: "2-digit",
    timeZone: "UTC",
  }).format(new Date(value));
export const formatTime = (value: string) =>
  new Intl.DateTimeFormat("en-GB", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23",
    timeZone: "UTC",
  }).format(new Date(value));
export const values = (obj: unknown): Values =>
  obj && typeof obj === "object" && !Array.isArray(obj) ? (obj as Values) : {};
export const list = (obj: unknown): unknown[] =>
  Array.isArray(obj) ? obj : [];
export const stringify = (data: unknown) =>
  JSON.stringify(data, null, 2) ?? "null";
export const match = (query: string, ...content: string[]) =>
  content.join(" ").toLowerCase().includes(query.trim().toLowerCase());

export async function api<T>(
  path: string,
  body?: Values,
  signal?: AbortSignal,
): Promise<T> {
  const res = await fetch(
    `/api/${path}`,
    body === undefined
      ? { signal }
      : {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CloudDrift-Request": "console",
          },
          body: JSON.stringify(body),
          signal,
        },
  );
  const result = await res.json();
  if (!res.ok) throw new Error(result.error ?? "CloudDrift request failed");
  return result as T;
}
