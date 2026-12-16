# Hunting notes — TeamViewer abuse (behavioral, NOT CVE-2026-125690 signatures)

> **Read this first.** CVE-2026-125690's mechanics are **not public** (TeamViewer withheld
> them), so **none** of the hunts below is a signature for that specific chain. They are
> generic remote-access-abuse and anomaly hunts that are useful around any critical
> TeamViewer flaw — for finding *misuse* or *post-compromise* activity, and for reducing the
> blast radius while you patch. Tune every threshold to your own baseline; TeamViewer is
> legitimate software in many estates, so these are **leads, not alerts**. The one grounded,
> CVE-specific action is version triage (`../detections/CVE-2026-125690-IOCs.md`,
> `../tools/`).

## 1. Anomalous child processes of the TeamViewer client

Remote code execution surfaces as the TeamViewer process tree spawning things it normally
does not. Hunt EDR/Sysmon process-creation where the parent is a TeamViewer binary
(`TeamViewer.exe`, `TeamViewer_Service.exe`, `tv_w32.exe`, `tv_x64.exe`, `TeamViewer_Desktop.exe`;
Linux `teamviewerd` / `TeamViewer`; macOS `TeamViewer`) and the child is a shell/LOLBin:

- Windows: `cmd.exe`, `powershell.exe`, `pwsh.exe`, `wscript/cscript`, `mshta`, `rundll32`,
  `regsvr32`, `certutil`, `bitsadmin`, `curl`, `net`, `whoami`, `nltest`.
- Linux/macOS: `sh`, `bash`, `python*`, `curl`, `wget`, `nc`, `osascript`.

A TeamViewer process launching a scripting host or downloader, especially shortly after an
inbound connection, is worth immediate triage. (Baseline: some admin workflows legitimately
drive scripts through TeamViewer — confirm the operator and the session.)

A ready-to-run query for this is in
[`../detections/siem-edr/sentinel-teamviewer-process-tree.kql`](../detections/siem-edr/sentinel-teamviewer-process-tree.kql)
(Microsoft Sentinel / Defender XDR, `DeviceProcessEvents`). The companion
[`sentinel-teamviewer-unmanaged-exec.kql`](../detections/siem-edr/sentinel-teamviewer-unmanaged-exec.kql)
covers section 2 (portable/QuickSupport binaries run from unmanaged paths).

## 2. Unexpected or unauthorized installs / versions

- New TeamViewer installs or services appearing on hosts that should not have them (service
  `TeamViewer`; Windows registry `HKLM\SOFTWARE\TeamViewer`; Linux `/opt/teamviewer`; macOS
  `/Applications/TeamViewer.app`).
- Portable/QuickSupport binaries dropped outside a managed install path (e.g. user `Downloads`,
  `%TEMP%`, `/tmp`) — a common way to run remote-access tooling without installing it.
- Any build **below the fixed version** for its branch (run the `tools/` scanners fleet-wide
  and alert on `VULNERABLE`).

## 3. Reachability / network exposure

- TeamViewer clients reachable from untrusted networks on TCP **5938** (primary) or the
  **443 / 80** fallbacks. The CVE is `AV:N` with no auth, so inbound reachability is the
  exposure that matters.
- Unusual volumes of inbound connection attempts to TeamViewer-listening hosts.
- Note: TeamViewer traffic is an encrypted proprietary protocol — you can see *reachability
  and flow metadata*, not request contents. Do not expect a payload signature.

## 4. Configuration, access-list and persistence changes

- Changes to TeamViewer **unattended-access** assignments, allowlists, or the
  **connection-approval** policy (TeamViewer's own server-side mitigation for this CVE).
- New TeamViewer account grants, new devices added to a tenant, or 2FA disabled.
- New local accounts, scheduled tasks/cron, or autostart entries created in the same window
  as a TeamViewer session — generic persistence that a post-RCE actor would leave behind.

## 5. Correlate, don't single-alert

The highest-fidelity signal is a **combination**: a *vulnerable* TeamViewer build (from
triage) + *inbound* reachability + an *anomalous child process* or *config change* in the same
window. Any one alone is noisy. Record confirmed true/false positives and feed them back into
your baseline.
