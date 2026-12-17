# teamviewer-RCE

[![validate](https://github.com/BLuef0x27/teamviewer-RCE/actions/workflows/validate.yml/badge.svg)](https://github.com/BLuef0x27/teamviewer-RCE/actions/workflows/validate.yml)

Blue-team **triage and hunting** kit for critical remote-code-execution CVEs in the TeamViewer
clients, starting with **CVE-2026-125690** — a **CVSS 10.0** unauthenticated RCE *chain* in the
TeamViewer **Remote, Tensor and ONE** clients.

> **TeamViewer is legitimate remote-access software.** This kit is about the *vulnerability* —
> finding unpatched clients and abuse of the flaw — **not** about detecting TeamViewer as a
> threat. (Contrast the tool-detection kits for genuinely malicious frameworks.) The name says
> "RCE," not "detection," for exactly that reason.

> **Scope — read this.** TeamViewer **deliberately withheld the technical details** of
> CVE-2026-125690 to give customers time to patch, and the client speaks a proprietary,
> encrypted protocol. So there are **no public request markers, no protocol signature and no
> IOCs** to match on. This kit does **not** ship fabricated detections. What it ships is the
> grounded work you *can* do today: **version/exposure triage against the published fixed-
> version matrix**, **behavioral hunting** for remote-access abuse, and **compensating
> controls** — plus an explicit **PENDING** placeholder for signatures, to be filled only when
> a primary source publishes the mechanics.

## CVE-2026-125690 at a glance

| | |
|---|---|
| Severity | **CVSS 3.1 10.0 — Critical** (`AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H`) |
| Type | Chain → **unauthenticated** RCE, no user interaction |
| Affected | TeamViewer **Remote, Tensor, ONE** clients (desktop + mobile + SDK) |
| Not affected | TeamViewer **DEX, Frontline, Engage** |
| Exploited | **No** indication in the wild as of the advisory; TeamViewer added server-side connection-approval |
| Fixed | mainline **15.84.7**; LTS **15.64.12 / 14.7.48883 / 13.2.36233 (Win) / .154025 (Linux) / .154024 (macOS)**; see the matrix |
| Advisory | TeamViewer **TV-2026-1017** |

Full facts, the complete fixed-version matrix, exploitation status and compensating controls:
[`detections/CVE-2026-125690-IOCs.md`](detections/CVE-2026-125690-IOCs.md).

## What's in the kit

```
detections/CVE-2026-125690-IOCs.md   Source-cited facts, fixed-version matrix, detection posture
detections/siem-edr/                 Microsoft Sentinel / Defender XDR behavioral hunts (KQL) - NOT CVE signatures
tools/check_teamviewer_version.py    Cross-platform (stdlib) version-triage scanner
tools/Check-TeamViewerVersion.ps1    Windows version-triage (reads HKLM, read-only)
tools/tests/                         Unit tests for the version-triage logic
hunting/HUNTING.md                   Behavioral hunts (remote-access abuse; NOT CVE signatures)
dashboards/sentinel/                 Microsoft Sentinel workbook charting the two behavioral hunts
.github/workflows/validate.yml       CI: Python tests + PowerShell lint + YAML sanity
```

## Quick start

Check one build:

```bash
python3 -I tools/check_teamviewer_version.py --version 15.84.6
# VULNERABLE: TeamViewer 15.84.6 (full_client/linux, current channel)
#   affected by CVE-2026-125690; update to 15.84.7 or later
```

Auto-detect the local install (reads the registry on Windows, Info.plist on macOS,
`/opt/teamviewer/version` on Linux):

```bash
python3 -I tools/check_teamviewer_version.py --json
```

```powershell
.\tools\Check-TeamViewerVersion.ps1            # auto-detect from HKLM
.\tools\Check-TeamViewerVersion.ps1 -Version 15.64.11   # evaluate a supplied build
```

Exit codes (Python CLI): `0` not vulnerable, `1` vulnerable, `2` unknown/undetermined. Fleet
the scanner through your config-management tool and alert on exit `1`.

## Priorities

1. **Patch** every TeamViewer client to the fixed build for its branch (the matrix). This is
   the fix; everything else buys time.
2. **Inventory** with the `tools/` scanners and chase down every `VULNERABLE` host.
3. **Reduce exposure**: keep connection-approval on, restrict inbound reachability to clients,
   enforce allowlists/2FA, remove legacy installs.
4. **Hunt** for abuse/post-compromise with `hunting/HUNTING.md` and the ready-to-run
   Sentinel / Defender XDR KQL in `detections/siem-edr/` — as leads, tuned to baseline. The
   `dashboards/` Sentinel workbook charts those hits (import steps in `dashboards/README.md`).

## Sources

- CVE record (CNA: TeamViewer): <https://www.cve.org/CVERecord?id=CVE-2026-125690>
- TeamViewer bulletin **TV-2026-1017**:
  <https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1017/>

Every claim in this kit traces to one of those primary sources. If you can add or refute an
indicator with a primary source, open an issue with the citation — no fabricated IOCs.

## License

[Apache-2.0](LICENSE).
