# Dashboards

A Microsoft Sentinel workbook that visualizes the kit's two **behavioral** hunts — the
TeamViewer process tree and unmanaged/portable execution. These are post-exploitation / abuse
leads, **not** a CVE-2026-125690 signature (the chain's mechanics are withheld). Treat hits as
leads, tuned to baseline — see [`../hunting/HUNTING.md`](../hunting/HUNTING.md).

| File | Platform | Panels |
|---|---|---|
| `sentinel/teamviewer-detection-workbook.json` | Microsoft Sentinel workbook | Headline tiles (process-tree hits, unmanaged exec, devices affected); TeamViewer → shell/LOLBin over time + latest hits; unmanaged/portable execution |

The queries mirror [`../detections/siem-edr/sentinel-teamviewer-process-tree.kql`](../detections/siem-edr/sentinel-teamviewer-process-tree.kql)
and [`sentinel-teamviewer-unmanaged-exec.kql`](../detections/siem-edr/sentinel-teamviewer-unmanaged-exec.kql).

## Microsoft Sentinel

**Data needed:**
- `DeviceProcessEvents` from the Microsoft Defender XDR connector (every panel).

**Import:** Sentinel → **Workbooks** → **Add workbook** → **Edit** → **Advanced editor**
(`</>`) → paste the contents of `sentinel/teamviewer-detection-workbook.json` → **Apply** →
**Save**. Pick your workspace and a time range; the headline tiles and charts populate from
`DeviceProcessEvents`.

**Tuning.** TeamViewer is legitimate software, so expect benign hits — allow-list known-good
operator/session pairs and your sanctioned install paths (the same tuning the KQL files
describe). The workbook surfaces leads; correlate with an inbound session and a VULNERABLE
build before escalating.
