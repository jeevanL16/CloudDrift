# Two-minute CloudDrift demonstration

Run `.\Start-CloudDrift.ps1 -Fixture` from the repository root after installing the Python environment. Open the displayed loopback URL. In **Scan History**, select the scan with detected changes, then return to **Security Overview**. The **DEMO / FIXTURE** badge identifies the source throughout.

| Time | Action and talking point |
| --- | --- |
| 0:00–0:20 | Open **Security Overview**. Point out the monitored inventory, open findings, actual coverage and the selected scan. Explain that findings and counts come from the SQLite run. |
| 0:20–0:40 | Open **Resource Map** and expand the security group. Inspect a resource to see observed rules and VPC references. Explain that topology shows observed configuration and references. |
| 0:40–1:00 | Select the high-severity finding and open **Configuration Drift**. Show side-by-side baseline and observed configuration, then switch to inline view. Discuss why configuration evidence alone cannot establish effective access or reachability. |
| 1:00–1:20 | Open **CloudTrail Investigation**. Expand a candidate and review the timestamp, target and matching reasons. Mention how ambiguous or incomplete attribution appears. |
| 1:20–1:40 | Open **Remediation**. Show the recorded preview, approval, execution response and verified read-back. Explain that AWS rollback writes require the separately authorized CLI workflow. |
| 1:40–2:00 | Open **Evidence & Reports**, generate a pseudonymized bundle, verify its manifest and show the printable audit view. End with the difference between the fixture demonstration and the separate AWS validation. |
