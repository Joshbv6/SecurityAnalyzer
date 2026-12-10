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
| 2 | `modulo2_profundo.ps1` | PowerShell | Process hashes, hollowing, duplicate system procs, DLLs in critical procs, WMI persistence, PS history patterns, connection→process map, kernel drivers, advanced registry persistence, recent EXEs in critical paths |
| 3 | `modulo3_virustotal.ps1` | PowerShell | Queries VirusTotal API for SHA256 hashes from Module 2; respects 4 req/min, 500/day free tier limits |
| 4 | `modulo4_html.ps1` | PowerShell | Generates self-contained HTML dashboard with risk level, alert tables, tabbed full logs |

## Critical Requirements
- **Admin rights required** — script checks via `net session` and exits if not elevated
- **VirusTotal API key** (optional but recommended): create `%USERPROFILE%\.vtapikey` with 64-char key on one line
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
├── README.txt                 # Full documentation
└── reports/                   # Output (auto-created)
    ├── modulo1_base.txt
    ├── modulo2_profundo.txt
    ├── modulo3_virustotal.txt
    ├── virustotal_resultados.txt
    ├── hashes_procesos.csv    # Inter-module data (M2→M3)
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
- HTML report is fully self-contained (embedded CSS/JS, no external deps)