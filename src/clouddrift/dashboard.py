"""Loopback Streamlit interface over versioned local CloudDrift records."""

import json
import os
import sqlite3
from collections import Counter
from pathlib import Path

import streamlit as st

from clouddrift.config import load_config
from clouddrift.model import Attribution, Baseline, DriftError, Finding, Scan, now
from clouddrift.remediation import Remediation
from clouddrift.report import export, plans_for_scan, sanitize
from clouddrift.service import Service
from clouddrift.storage import Store

PAGES = (
    "Overview",
    "Resource Inventory",
    "Drift Findings",
    "Investigation",
    "Remediation",
    "Reports",
)
STYLES = """
<style>
    .block-container { max-width: 1536px; padding-top: 2rem; }
    [data-testid="stSidebar"] { border-right: 1px solid #d5dee8; }
    [data-testid="stMetric"] {
        border: 1px solid #d5dee8; border-top: 3px solid #19787b;
        border-radius: 9px; padding: 0.9rem 1.05rem;
    }
    [data-testid="stMetricValue"] { font-variant-numeric: tabular-nums; }
    [data-testid="stDataFrame"] { border-radius: 8px; }
    [data-testid="stText"] { white-space: pre-wrap; overflow-wrap: anywhere; }
</style>
"""


def payload(record):
    value = record.model_dump(mode="json") if hasattr(record, "model_dump") else record
    redacted = sanitize(value)
    if isinstance(value, dict) and isinstance(value.get("tags"), dict):
        redacted["tags"] = {key: sanitize(val, key=key) for key, val in value["tags"].items()}
    return redacted


def table(rows, **kwargs):
    st.dataframe(rows, width="stretch", hide_index=True, **kwargs)


def coverage(scan, snapshots):
    rows = [
        {
            "Account": part.identity.account,
            "Profile": part.collector(item.segment).profile,
            "Scope": item.segment,
            "Status": "Complete" if item.complete else "Incomplete",
            "Resources": item.count,
            "Seconds": round(item.seconds, 3),
            "Errors": ", ".join(item.errors),
        }
        for part in snapshots
        for item in part.coverage
    ]
    if rows:
        table(rows)
    for profile, reason in scan.errors.items():
        st.warning(f"{profile} · {reason}")


def overview(store, scan, snapshots, findings, history):
    resources = [item for part in snapshots for item in part.resources]
    active = [item for item in findings if item.state in {"open", "unknown"}]
    counts = Counter(item.severity for item in active)
    statuses = Counter(item.state for item in findings)
    cards = st.columns(4)
    cards[0].metric("Resources observed", len(resources))
    cards[1].metric("Open findings", statuses["open"])
    cards[2].metric("Unknown findings", statuses["unknown"])
    segments = [item for part in snapshots for item in part.coverage]
    cards[3].metric(
        "Complete segments", f"{sum(item.complete for item in segments)}/{len(segments)}"
    )
    if any(not part.complete for part in snapshots) or scan.errors:
        st.warning("Some collection failed. Metrics reflect observed records and may undercount.")
    if snapshots and not resources:
        st.info(
            "No resources were observed in this scan selection. Review collection coverage below."
        )
    left, right = st.columns(2)
    with left:
        st.subheader("Severity")
        if counts:
            chart = [{"Severity": name, "Count": count} for name, count in counts.items()]
            st.bar_chart(chart, x="Severity", y="Count", color="#19787b")
        else:
            st.caption("No open or unknown findings in this selection.")
    with right:
        st.subheader("Active findings by rule")
        if active:
            breakdown = Counter((item.rule, item.title) for item in active)
            table(
                [
                    {"Rule": key, "Finding": title, "Count": count}
                    for (key, title), count in breakdown.items()
                ]
            )
        else:
            st.caption("No active findings in this selection.")
    st.subheader("Collection coverage")
    coverage(scan, snapshots)
    st.subheader("Baseline revisions")
    for part in snapshots:
        base_id = scan.baselines.get(part.scope)
        with st.expander(f"{part.identity.account} · {part.identity.profile}"):
            st.text(part.identity.arn)
            if base_id:
                baseline = store.get("baseline", base_id, Baseline)
                age = (now() - baseline.approved).days
                st.text(
                    f"{baseline.id} · approved {baseline.approved.isoformat()} · {age} days old"
                )
            else:
                st.info("The scan has no comparable approved baseline for this scope.")
    st.subheader("Scan history")
    account_keys = {item.identity.tenant for item in snapshots}
    rows = []
    for item in history:
        matches = [part for part in item.snapshots if part.identity.tenant in account_keys]
        if matches or (not account_keys and item.errors):
            rows.append(
                {
                    "Scan ID": item.id,
                    "Started (UTC)": item.start.isoformat(),
                    "Accounts": len(matches),
                    "Resources": sum(len(part.resources) for part in matches),
                    "Status": "Incomplete"
                    if item.errors or any(not part.complete for part in matches)
                    else "Complete",
                }
            )
    if rows:
        table(rows)


def inventory(store, scan, snapshots):
    resources = [(item, part) for part in snapshots for item in part.resources]
    left, center, right = st.columns([2, 1, 1])
    search = left.text_input("Search names, ARNs or tags").casefold()
    kinds = center.multiselect("Resource type", sorted({item.kind for item, _ in resources}))
    regions = right.multiselect("Region", sorted({item.region for item, _ in resources}))
    rows, matching = [], {}
    baselines = {
        part.scope: {
            item.key
            for item in store.get(
                "baseline", scan.baselines[part.scope], Baseline
            ).snapshot.resources
        }
        for part in snapshots
        if part.scope in scan.baselines
    }
    for item, part in resources:
        if (kinds and item.kind not in kinds) or (regions and item.region not in regions):
            continue
        if search and search not in f"{item.name} {item.arn} {item.tags}".casefold():
            continue
        covered = next(c.complete for c in part.coverage if c.segment == item.segment)
        state = (
            "Unknown"
            if not covered
            else "Baselined"
            if item.key in baselines.get(part.scope, set())
            else "Unbaselined"
        )
        rows.append(
            {
                "Resource": item.name,
                "Type": item.kind,
                "Region": item.region,
                "Account": item.account,
                "Baseline": state,
                "ID": item.id,
            }
        )
        matching[item.key] = item
    if rows:
        table(rows)
        selected = st.selectbox(
            "Inspect resource",
            list(matching),
            format_func=lambda key: f"{matching[key].name} · {matching[key].region} · {matching[key].account}",
        )
        st.json(payload(matching[selected]), expanded=False)
    else:
        st.info("No resources match the current selection.")
    st.subheader("Collection coverage")
    coverage(scan, snapshots)


def choose_finding(findings, key):
    lookup = {item.id: item for item in findings}
    if not lookup:
        st.info("No findings match the current selection.")
        return None
    selected = st.selectbox(
        "Select finding",
        list(lookup),
        key=key,
        format_func=lambda ident: f"{lookup[ident].rule} · {lookup[ident].resource.name} · {ident[:10]}",
    )
    return lookup[selected]


def drift(scan, findings):
    left, center, right = st.columns(3)
    severities = left.multiselect("Severity", ["critical", "high", "medium", "low", "info"])
    states = center.multiselect("Status", ["open", "unknown", "exempt", "resolved"])
    rules = right.multiselect("Rule", sorted({item.rule for item in findings}))
    matching = [
        item
        for item in findings
        if (not severities or item.severity in severities)
        and (not states or item.state in states)
        and (not rules or item.rule in rules)
    ]
    if matching:
        table(
            [
                {
                    "Target": item.resource.name,
                    "Rule": item.rule,
                    "Severity": item.severity,
                    "Status": item.state,
                    "Confidence": item.attribution.confidence,
                    "First observed": item.first.isoformat(),
                    "Last observed": item.last.isoformat(),
                }
                for item in matching
            ]
        )
    item = choose_finding(matching, "drift-selection")
    if item:
        st.subheader(item.title)
        colors = {
            "critical": "red",
            "high": "orange",
            "medium": "yellow",
            "low": "blue",
            "info": "gray",
        }
        st.badge(item.severity.title(), color=colors[item.severity])
        st.text(item.explanation)
        st.text(item.guidance)
        st.json(payload(item.evidence), expanded=False)
        changes = [change for change in scan.changes if change.key == item.resource.key]
        if changes:
            st.subheader("Baseline comparison")
            for change in changes:
                diff, before, after = st.tabs(("Change list", "Approved baseline", "Observed"))
                with diff:
                    table(
                        [
                            {
                                "Path": item["path"],
                                "Operation": item["op"],
                                "Before": json.dumps(item["before"], ensure_ascii=False),
                                "After": json.dumps(item["after"], ensure_ascii=False),
                            }
                            for item in payload(change.diff)
                        ]
                    )
                with before:
                    if change.before is None:
                        st.caption("The resource was absent from the approved baseline.")
                    else:
                        st.json(payload(change.before), expanded=False)
                with after:
                    if change.after is None:
                        st.caption("Complete collection confirmed the resource was absent.")
                    else:
                        st.json(payload(change.after), expanded=False)
        else:
            st.caption("A comparable configuration change is unavailable for this finding.")


def is_current(store, item):
    try:
        return store.get("finding", item.id, Finding).scan_id == item.scan_id
    except DriftError:
        return False


def investigation(store, service, findings):
    item = choose_finding(findings, "investigation-selection")
    if not item:
        return
    if service:
        if not is_current(store, item):
            st.caption(
                "This observation is historical. Select its latest scan to refresh evidence."
            )
        elif st.button("Refresh CloudTrail evidence", type="primary"):
            with st.spinner("Retrieving scoped CloudTrail Event History…"):
                item = service.investigate(item.id, scan_id=item.scan_id)
    st.subheader(f"Confidence · {item.attribution.confidence}")
    st.text(item.attribution.reason)
    if item.attribution.coverage:
        table([payload(record) for record in item.attribution.coverage])
    if item.attribution.candidates:
        if item.attribution.confidence in {"exact", "strong"}:
            best = item.attribution.candidates[0]["event"]
            st.text(f"Leading candidate · {best['name']} · {best['id']}")
        for candidate in sorted(item.attribution.candidates, key=lambda row: row["event"]["time"]):
            event = candidate["event"]
            with st.expander(f"{event['time']} · {event['name']} · {event['region']}"):
                st.json(payload(candidate))
    else:
        st.info("No candidate events are recorded for this observation.")


def remediation(store, service, scan, findings):
    st.info(
        "This view previews and audits lab rollback plans. Review, approval and apply are available through the CLI."
    )
    item = choose_finding(findings, "remediation-selection")
    if not item:
        return
    if service and item.state == "open":
        if not is_current(store, item):
            st.caption(
                "This observation is historical. Select its latest scan to preview a rollback."
            )
        elif st.button("Preview exact rollback", type="primary"):
            with st.spinner("Reading the target and checking lab eligibility…"):
                Remediation(service).plan(item.id, scan_id=item.scan_id)
    plans = plans_for_scan(store, scan, {item.id})
    if not plans:
        st.caption("No plans have been recorded for this finding.")
    for plan in plans:
        verified = (plan.verification or {}).get("status", "pending")
        with st.expander(f"{plan.status} · verification {verified} · {plan.id}"):
            st.json(payload(plan))
            if plan.status == "preview":
                st.code(
                    f"clouddrift remediate approve --plan-id {plan.id} --confirm {plan.hash} --operator YOUR_LABEL --reason REVIEWED_REASON"
                )


def reports(store, scan):
    st.caption("Exports include the full selected scan, including every account it covered.")
    public = st.checkbox("Pseudonymize identifiers for sharing", value=True)
    format_name = st.selectbox("Format", ("json", "markdown"))
    if st.button("Generate scan evidence", type="primary"):
        record = export(store, scan.id, format_name, public)
        st.success(f"Saved evidence and manifest · {record['id']}")
    entries = [json.loads(entry) for entry in store.raw("export", scope=scan.id)]
    for entry in entries:
        folder = store.root / "exports" / entry["id"]
        if folder.resolve() != folder or not folder.is_dir():
            continue
        with st.expander(f"{entry['created']} · {entry['id']}"):
            for filename in (*entry["files"], "manifest.json"):
                path = folder / filename
                if (
                    filename in {"report.json", "report.md", "manifest.json"}
                    and path.resolve() == path
                    and path.is_file()
                ):
                    st.download_button(
                        filename,
                        path.read_bytes(),
                        file_name=filename,
                        key=f"{entry['id']}-{filename}",
                    )


def main():
    st.set_page_config(page_title="CloudDrift", layout="wide", initial_sidebar_state="auto")
    st.markdown(STYLES, unsafe_allow_html=True)
    mode = os.environ.get("CLOUDDRIFT_UI_MODE", "live")
    with st.sidebar:
        st.title("CloudDrift")
        page = st.radio("Workspace", PAGES, label_visibility="collapsed")
    st.title(page)
    if mode == "fixture":
        st.badge("DEMO / FIXTURE", color="orange")
    elif mode == "live":
        st.badge("STORED AWS SCANS · READ ONLY", color="blue")
    try:
        if mode not in {"fixture", "live"}:
            raise DriftError("Choose live or fixture storage")
        store = Store(Path(os.environ.get("CLOUDDRIFT_UI_ROOT", ".clouddrift")), mode)
        config_path = os.environ.get("CLOUDDRIFT_UI_CONFIG")
        service = (
            Service(store, load_config(Path(config_path) if config_path else None))
            if mode == "live"
            else None
        )
        if service and st.sidebar.button("Run read-only scan", width="stretch"):
            with st.spinner("Discovering resources in the configured scope…"):
                service.scan()
        history = store.list("scan", Scan)
        if not history:
            st.info(
                "No saved scans. Run a read-only scan to begin."
                if service
                else "No saved fixture scans. Run clouddrift demo --fixtures to load the demo."
            )
            return
        scans = {scan.id: scan for scan in history}
        current = st.sidebar.selectbox(
            "Scan",
            list(scans),
            format_func=lambda key: f"{scans[key].start:%Y-%m-%d %H:%M:%S UTC} · {key[:8]}",
        )
        scan = scans[current]
        accounts = sorted({item.identity.tenant for item in scan.snapshots})
        selected = st.sidebar.multiselect(
            "Account", accounts, default=accounts, key=f"accounts-{current}"
        )
        snapshots = [item for item in scan.snapshots if item.identity.tenant in selected]
        scopes = {item.scope for item in snapshots}
        findings = []
        for item in scan.findings:
            if item.scope in scopes:
                try:
                    attribution = store.get("attribution", f"{scan.id}:{item.id}", Attribution)
                    item = item.model_copy(update={"attribution": attribution})
                except DriftError:
                    pass
                findings.append(item)
        st.caption(f"Scan {scan.id} · {scan.start:%Y-%m-%d %H:%M:%S} UTC")
        if page == "Overview":
            overview(store, scan, snapshots, findings, history)
        elif page == "Resource Inventory":
            inventory(store, scan, snapshots)
        elif page == "Drift Findings":
            drift(scan, findings)
        elif page == "Investigation":
            investigation(store, service, findings)
        elif page == "Remediation":
            remediation(store, service, scan, findings)
        else:
            reports(store, scan)
    except (DriftError, OSError, sqlite3.Error) as exc:
        st.error(str(exc) if isinstance(exc, DriftError) else type(exc).__name__)


if __name__ == "__main__":
    main()
