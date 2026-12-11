# Security Analyzer - Agent Instructions

## Project Overview
Windows security analyzer (Batch + PowerShell) that detects BotNet, crypto-miners, malware, and persistence mechanisms. Runs 4 modules orchestrated by `EJECUTAR_ANALISIS.bat`.

## Entry Point & Execution
- **Main entry**: `EJECUTAR_ANALISIS.bat` — MUST run as Administrator (checked at line 8-13)
- **Execution order**: Module 1 (batch) → Module 2 (PS) → Module 3 (PS, VT) → Module 4 (PS, HTML)
- **Output directory**: `reports/` (created automatically at `%~dp0reports`)
- **Score persistence**: `reports/score.txt` (key=value format: `SCORE=X`, `ALERTAS=Y`) — shared across all modules

## Module Details

| Module | File | Type | Purpose |
|--------|------|------|---------|
| 1 | `modulo1_base.bat` | Batch | Processes, network, registry Run keys, tasks, services, HOSTS, temp files, users, Defender, Firewall |
| 2 | `modulo2_profundo.ps1` | PowerShell | Process hashes, unexpected critical-process paths, duplicate system procs, DLLs in critical procs, WMI filter/consumer/binding review, privacy-aware PS history indicators, Defender status, local event timeline, service/driver ACL and signature review, selected autoruns/BITS, local TCP/UDP/DNS/HOSTS/proxy/routes/Firewall inventory, P4 OS/security posture and registered software inventory, P5 bounded local binary inventory, advanced registry persistence, recent EXEs in critical paths |
| 3 | `modulo3_virustotal.ps1` | PowerShell | Queries selected SHA256 hashes only; local cache, daily/minute quotas, bounded retries/timeouts, no file uploads |
| 4 | `modulo4_html.ps1` | PowerShell | Generates self-contained HTML dashboard with risk level, module statuses/durations, alert tables, tabbed full logs |
| 0 | `modulo0_config.ps1` | PowerShell | Validated central configuration; local file roots only; no secrets |
| 0 | `modulo0_p5.ps1` | PowerShell | Bounded local file inventory; optional explicitly configured local YARA |
| 0 | `modulo0_vt.ps1` | PowerShell | VirusTotal candidate selection, result normalization, cache and quota state |

## Critical Requirements
- **Admin rights required** — script checks via `net session` and exits if not elevated
- **VirusTotal API key** (optional): use `%USERPROFILE%\.vtapikey` or `SECURITY_ANALYZER_VT_API_KEY`/`VT_API_KEY`; never pass or log the key
- **VirusTotal disclosure**: only selected SHA256 hashes are sent; no file content, paths, usernames, or logs are uploaded
- **Local inventory**: P5 scans selected local roots within configured file/time/depth/size caps; does not execute files
- **YARA**: disabled unless explicitly selected and configured with local executable/rules; Defender scans are not launched
- **PowerShell ExecutionPolicy**: bypassed via `-ExecutionPolicy Bypass` in launcher
- **Windows 10/11 only** — uses WMIC, `Get-WmiObject`, `Get-CimInstance`, registry paths specific to Windows

## Scoring System
- Each alert adds points (see `README.txt` lines 108-128 for full table)
- Risk levels: 0-9=BAJO, 10-29=BAJO-MEDIO, 30-59=MEDIO, 60+=ALTO
- Score accumulates across modules via `reports/score.txt`

## Common Tasks

### Run full analysis
```cmd
EJECUTAR_ANALISIS.bat
```
(Right-click → "Run as administrator")

### Run single module (for debugging)
```cmd
# Module 1
modulo1_base.bat "reports" "reports\score.txt"

# Module 2
powershell -ExecutionPolicy Bypass -File modulo2_profundo.ps1 -OutDir "reports" -ScoreFile "reports\score.txt"

# Module 3 (needs VT API key)
powershell -ExecutionPolicy Bypass -File modulo3_virustotal.ps1 -OutDir "reports" -ScoreFile "reports\score.txt"

# Module 4
powershell -ExecutionPolicy Bypass -File modulo4_html.ps1 -OutDir "reports" -ScoreFile "reports\score.txt" -HtmlOut "reports\reporte_seguridad.html"
```

### Reset state between runs
Delete `reports/` folder or just `reports/score.txt` and `reports/data_raw.txt`

## File Structure
```
SecurityAnalyzer/
├── EJECUTAR_ANALISIS.bat      # Main launcher (run as Admin)
├── modulo1_base.bat           # Module 1: base system analysis
├── modulo2_profundo.ps1       # Module 2: deep PowerShell analysis
├── modulo3_virustotal.ps1     # Module 3: VirusTotal hash check
├── modulo4_html.ps1           # Module 4: HTML report generator
├── modulo0_config.ps1         # Validated local central configuration
├── modulo0_p5.ps1             # Bounded local file inventory
├── modulo0_vt.ps1             # VT selection, normalization, cache/quota helpers
├── modulo0_estado.ps1         # Structured M1 status/duration writer
├── crear_reporte_zip.ps1      # Allowlisted reports ZIP
├── tests/                     # Offline P0-P5/P7 fixtures
├── README.txt                 # Full documentation
└── reports/                   # Output (auto-created)
    ├── modulo1_base.txt
    ├── modulo2_profundo.txt
    ├── modulo3_virustotal.txt
    ├── virustotal_resultados.txt
    ├── hashes_procesos.csv    # Inter-module data (M2→M3)
    ├── archivos_p5.csv/json   # Bounded local binary inventory
    ├── moduloN_estado.json    # Structured module status/duration/version
    ├── virustotal_estado.json # VT outcomes and unqueried candidate counts
    ├── score.txt              # Shared score state
    └── reporte_seguridad.html # Final HTML report
```

## Known Limitations
- No rootkit detection (hidden processes invisible to OS)
- VT module requires internet; skipped if no API key
- DLL analysis may fail on protected processes (anticheat, AV, LSA Protected)
- Score is heuristic, not a definitive verdict

## Development Notes
- All paths use `$PSScriptRoot` (PS) or `%~dp0` (batch) for portability
- Score file format: `SCORE=<int>\nALERTAS=<int>` — modules read/parse manually
- Module 2 exports `hashes_procesos.csv` for Module 3 consumption
- Module 2 P1 settings: `SECURITY_ANALYZER_EVENT_DAYS` (7, 1-30),
  `SECURITY_ANALYZER_EVENT_LIMIT` (200, 10-500),
  `SECURITY_ANALYZER_HISTORY_LINES` (50, 1-500), and
  `SECURITY_ANALYZER_PRIVACY_MODE` (enabled by default)
- Module 2 does not change Windows event auditing/retention or start Defender scans
- Optional local persistence exceptions use `security_analyzer_exceptions.json`
  (or `SECURITY_ANALYZER_EXCEPTIONS_FILE`); exceptions annotate, never suppress,
  findings or score.
- Module 2 may read local registry/CIM, service, task, WMI, BITS, COM and other Windows-provider data; it must never execute discovered commands/payloads or change those settings. P4's Windows Update Agent query is offline (`Online=false`), uses cached metadata only, and does not install updates.
- Module 2 network inventory is local-only; known ports are context, never a score by themselves, and source limits/statuses are included in `red_p3.json`.
- Module 2 P4 inventory is read-only and writes `postura_p4.json`; Windows Update is queried offline from local metadata only, which may be stale. Software inventory covers registered Uninstall/Appx sources, so portable/unregistered software remains an explicit coverage limitation.
- Central configuration lives in ignored `security_analyzer_config.json` (or `SECURITY_ANALYZER_CONFIG_FILE`); values are range-checked and credentials are rejected. Default P5 limits are 1500 files, 60 seconds, depth 3, 100 MB/file. Network roots and reparse points are excluded.
- Module 3 queries prioritized process hashes and P2 persistence targets; random sampling defaults to zero. Cache/quota data stays under `%LOCALAPPDATA%\SecurityAnalyzer` and is not included in reports or the ZIP. Corrupt quota state fails closed.
- P5 writes `archivos_p5.json`/`.csv`; hashes are sent to VirusTotal only through M3 with a valid key. A cached result does not mean an API request was launched during this run.
- The ZIP script includes a fixed allowlist of expected report artifacts and excludes arbitrary files, local config, credentials, temp files, and prior ZIPs.
- No kernel driver, memory inspection, or rootkit guarantee is implemented. Use a maintained EDR/forensic provider for that scope.
- Optional `security_analyzer_p4_config.json` (or `SECURITY_ANALYZER_P4_CONFIG`) disables known recommendation IDs or overrides their display text only; it cannot change checks or system settings and is ignored by Git.
- Module 4 uses focusable info icons with plain-language explanations for report sections and scored findings.
- HTML report is fully self-contained (embedded CSS/JS, no external deps)