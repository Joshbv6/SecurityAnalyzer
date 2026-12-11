# ================================================================
#  MODULO 4 - Generador de Reporte HTML
#  Parametros: -OutDir -ScoreFile -HtmlOut
#  Genera un reporte HTML autocontenido con dashboard visual
# ================================================================
#param(
#    [string]$OutDir    = "$env:USERPROFILE\Desktop\SecurityAnalyzer_Report",
#    [string]$ScoreFile = "$env:USERPROFILE\Desktop\SecurityAnalyzer_Report\score.txt",
#    [string]$HtmlOut   = "$env:USERPROFILE\Desktop\SecurityAnalyzer_Report\reporte_seguridad.html"
#)

param(
    [string]$OutDir    = "$PSScriptRoot\reports",
    [string]$ScoreFile = "$PSScriptRoot\reports\score.txt",
    [string]$HtmlOut   = "$PSScriptRoot\reports\reporte_seguridad.html",
    [long]$AnalysisStartUnixMs = 0
)



# Leer score final
$Score = 0
$Alertas = 0

if (Test-Path -LiteralPath $ScoreFile) {
    Get-Content -LiteralPath $ScoreFile -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_ -match "^SCORE=(-?\d+)") {
            $Score = [int]$Matches[1]
        }
        elseif ($_ -match "^ALERTAS=(\d+)") {
            $Alertas = [int]$Matches[1]
        }
    }
}

$AnalysisDurationText = "No medida (ejecuta el análisis desde el lanzador)"
if ($AnalysisStartUnixMs -gt 0) {
    $elapsedMilliseconds = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() - $AnalysisStartUnixMs
    if ($elapsedMilliseconds -lt 0) {
        throw "La marca de inicio del análisis no es válida."
    }

    $analysisDuration = [TimeSpan]::FromMilliseconds($elapsedMilliseconds)
    $durationParts = @()
    if ($analysisDuration.Days -gt 0) {
        $durationParts += "$($analysisDuration.Days) d"
    }
    if ($analysisDuration.Hours -gt 0) {
        $durationParts += "$($analysisDuration.Hours) h"
    }
    if ($analysisDuration.Minutes -gt 0) {
        $durationParts += "$($analysisDuration.Minutes) min"
    }
    $durationParts += "$($analysisDuration.Seconds) s"
    $AnalysisDurationText = $durationParts -join " "
}

# Calcular nivel de riesgo
$RiesgoLabel = "BAJO"
$RiesgoColor = "#2ecc71"
$RiesgoIcon = "[OK]"

if ($Score -ge 60) {
    $RiesgoLabel = "ALTO"
    $RiesgoColor = "#e74c3c"
    $RiesgoIcon = "[X]"
}
elseif ($Score -ge 30) {
    $RiesgoLabel = "MEDIO"
    $RiesgoColor = "#e67e22"
    $RiesgoIcon = "[!]"
}
elseif ($Score -ge 10) {
    $RiesgoLabel = "BAJO-MEDIO"
    $RiesgoColor = "#f1c40f"
    $RiesgoIcon = "[!]"
}

# Porcentaje para la barra (cap a 100 visual)
$ScoreVis = [Math]::Min($Score, 100)

# Leer logs de cada modulo
function Read-LogSection {
    param([string]$path, [string]$tag)
    if (Test-Path $path) {
        $lines = @(Get-Content $path -Encoding UTF8 -ErrorAction SilentlyContinue)
        $scoreEntries = @(
            foreach ($line in $lines) {
                if ($line -match '\[ALERT\]\s*\[\+(?<Points>\d+)\s+pts\]\s*(?<Reason>.*)$') {
                    [PSCustomObject]@{
                        Points = [int]$Matches["Points"]
                        Reason = $Matches["Reason"]
                        Details = @()
                    }
                }
            }
        )
        $alertLines = @($lines | Where-Object {
            $_ -match "\[!!!\]" -or $_ -match "\[ALERT\]\s*\[\+\d+\s+pts\]"
        })
        if ($scoreEntries.Count -gt 0) {
            $alertLines = @($lines | Where-Object {
                $_ -match '\[ALERT\]\s*\[\+\d+\s+pts\]'
            })
        }
        $scoreTotal = ($scoreEntries | Measure-Object -Property Points -Sum).Sum
        $allEscaped = $lines | ForEach-Object { [System.Web.HttpUtility]::HtmlEncode($_) }
        return @{
            Alertas = $alertLines | ForEach-Object { [System.Web.HttpUtility]::HtmlEncode($_) }
            Full    = $allEscaped -join "`n"
            Count   = if ($scoreEntries.Count -gt 0) { $scoreEntries.Count } else { $alertLines.Count }
            Scores  = $scoreEntries
            ScoreTotal = if ($null -eq $scoreTotal) { 0 } else { [int]$scoreTotal }
        }
    }
    return @{ Alertas = @(); Full = "(modulo no ejecutado)"; Count = 0; Scores = @(); ScoreTotal = 0 }
}

Add-Type -AssemblyName System.Web

$m1 = Read-LogSection (Join-Path $OutDir "modulo1_base.txt")        "M1"
$m2 = Read-LogSection (Join-Path $OutDir "modulo2_profundo.txt")     "M2"
$m3 = Read-LogSection (Join-Path $OutDir "modulo3_virustotal.txt")   "M3"
$vt = Read-LogSection (Join-Path $OutDir "virustotal_resultados.txt") "VT"

# Info del sistema
$sysName   = $env:COMPUTERNAME
$sysUser   = $env:USERNAME
$sysDate   = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$sysOS     = (Get-CimInstance Win32_OperatingSystem).Caption
$sysUptime = (Get-Date) - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
$sysUptimeStr = "{0}d {1}h {2}m" -f $sysUptime.Days, $sysUptime.Hours, $sysUptime.Minutes

# Construir las filas de alertas
function Build-AlertRows {
    param([array]$alertas, [string]$modulo)
    if (-not $alertas -or $alertas.Count -eq 0) {
        return "<tr><td colspan='2' style='color:#2ecc71;padding:8px'>[OK] Sin alertas criticas en este modulo</td></tr>"
    }
    $rows = ""
    foreach ($a in $alertas) {
        $clean = $a -replace "\[(!!!|ALERT)\]\s*", ""
        $rows += "<tr><td style='color:#e74c3c;font-weight:bold;padding:6px 10px;width:80px'>[!] ALERTA</td><td style='padding:6px 10px;font-family:monospace;font-size:0.85em'>$clean</td></tr>`n"
    }
    return $rows
}

function Format-ScoredEventCount {
    param([int]$Count)
    if ($Count -eq 1) {
        return "1 evento"
    }
    return "$Count eventos"
}

function Build-ScoringRows {
    param(
        [array]$Entries,
        [string]$Module
    )
    if (-not $Entries -or $Entries.Count -eq 0) {
        return "<tr><td colspan='3' class='empty-row'>No hay incrementos de puntuación registrados en el log.</td></tr>"
    }

    $rows = ""
    foreach ($entry in $Entries) {
        $reason = [System.Web.HttpUtility]::HtmlEncode([string]$entry.Reason)
        $detailsHtml = ""
        if ($entry.Details -and $entry.Details.Count -gt 0) {
            $detailItems = ""
            foreach ($detail in $entry.Details) {
                $encodedDetail = [System.Web.HttpUtility]::HtmlEncode([string]$detail)
                $detailItems += "<li>$encodedDetail</li>"
            }
            $detailsHtml = "<div class='score-detail-label'>Archivos detectados:</div><ul class='score-details'>$detailItems</ul>"
        }
        $rows += "<tr><td>$Module</td><td class='points-cell'>+$($entry.Points) pts</td><td>$reason$detailsHtml</td></tr>`n"
    }
    return $rows
}

function Get-TempExecutablePaths {
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) {
        return @()
    }

    $paths = New-Object System.Collections.Generic.List[string]
    $inTempSection = $false
    foreach ($line in Get-Content -LiteralPath $Path -Encoding UTF8 -ErrorAction SilentlyContinue) {
        $trimmedLine = $line.Trim()
        if (-not $inTempSection) {
            if ($trimmedLine -eq "[EJECUTABLES EN TEMP]") {
                $inTempSection = $true
            }
            continue
        }

        if ($trimmedLine -match '^\[ALERT\]\s*\[\+\d+\s+pts\]' -or $trimmedLine -eq "[USUARIOS]") {
            break
        }
        if ($trimmedLine -match '(?i)\.(exe|ps1|vbs)$') {
            $paths.Add($trimmedLine)
        }
    }

    return $paths.ToArray()
}

function Get-TaskRows {
    param(
        [string]$Path,
        [array]$ScoredEntries
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        return @()
    }

    $scoredTaskNames = @{}
    foreach ($entry in $ScoredEntries) {
        if ($entry.Reason -match "^Accion sospechosa en tarea programada '(?<Name>.*)':") {
            $scoredTaskNames[$Matches["Name"]] = $true
        }
    }
    if ($scoredTaskNames.Count -eq 0) {
        return @()
    }

    $tasks = New-Object System.Collections.Generic.List[object]
    $seenTasks = @{}
    foreach ($line in Get-Content -LiteralPath $Path -Encoding UTF8 -ErrorAction SilentlyContinue) {
        if ($line -match '^\s*Tarea=(?<Name>.*?)\s+\|\s+Estado=(?<State>.*?)\s+\|\s+Oculta=(?<Hidden>.*?)\s+\|\s+Frecuencia=(?<Frequency>.*?)\s+\|\s+UltimaEjecucion=(?<Last>.*?)\s+\|\s+ProximaEjecucion=(?<Next>.*)$') {
            $name = $Matches["Name"]
            if (-not $scoredTaskNames.ContainsKey($name)) {
                continue
            }
            if ($seenTasks.ContainsKey($name)) {
                continue
            }

            $nextRun = $Matches["Next"] -replace '\s+\|\s+(?:Sin acciones|Ejecuta=.*|Accion sin ruta ejecutable.*)$', ''
            $seenTasks[$name] = $true
            $tasks.Add([PSCustomObject]@{
                Name = $name
                State = $Matches["State"]
                Hidden = $Matches["Hidden"]
                Frequency = $Matches["Frequency"]
                LastRun = $Matches["Last"]
                NextRun = $nextRun
            })
        }
    }
    return $tasks.ToArray()
}

function Build-TaskRows {
    param([array]$Tasks)

    if (-not $Tasks -or $Tasks.Count -eq 0) {
        return "<tr><td colspan='6' class='empty-row'>No hay tareas programadas que hayan sumado puntos en Módulo 2.</td></tr>"
    }

    $rows = ""
    foreach ($task in $Tasks) {
        $name = [System.Web.HttpUtility]::HtmlEncode([string]$task.Name)
        $state = [System.Web.HttpUtility]::HtmlEncode([string]$task.State)
        $hidden = [System.Web.HttpUtility]::HtmlEncode([string]$task.Hidden)
        $frequency = [System.Web.HttpUtility]::HtmlEncode([string]$task.Frequency)
        $lastRun = [System.Web.HttpUtility]::HtmlEncode([string]$task.LastRun)
        $nextRun = [System.Web.HttpUtility]::HtmlEncode([string]$task.NextRun)
        $rows += "<tr><td>$name</td><td>$state</td><td>$hidden</td><td>$frequency</td><td>$lastRun</td><td>$nextRun</td></tr>`n"
    }
    return $rows
}

$alertasM1 = Build-AlertRows $m1.Alertas "M1"
$alertasM2 = Build-AlertRows $m2.Alertas "M2"
$alertasM3 = Build-AlertRows $m3.Alertas "M3"
$tempExecutables = @(Get-TempExecutablePaths -Path (Join-Path $OutDir "modulo1_base.txt"))
if ($tempExecutables.Count -gt 0) {
    foreach ($entry in $m1.Scores) {
        if ($entry.Reason -match '(?i)\d+\s+ejecutables?\s+en\s+TEMP') {
            $entry.Details = $tempExecutables
        }
    }
}
$m2Tasks = @(Get-TaskRows -Path (Join-Path $OutDir "modulo2_profundo.txt") -ScoredEntries $m2.Scores)
$taskRowsM2 = Build-TaskRows -Tasks $m2Tasks
$scoreRowsM1 = Build-ScoringRows $m1.Scores "Módulo 1"
$scoreRowsM2 = Build-ScoringRows $m2.Scores "Módulo 2"
$scoreRowsM3 = Build-ScoringRows $m3.Scores "Módulo 3"
$scoreRowsAll = ""
if ($m1.Scores.Count -gt 0) { $scoreRowsAll += Build-ScoringRows $m1.Scores "Módulo 1" }
if ($m2.Scores.Count -gt 0) { $scoreRowsAll += Build-ScoringRows $m2.Scores "Módulo 2" }
if ($m3.Scores.Count -gt 0) { $scoreRowsAll += Build-ScoringRows $m3.Scores "Módulo 3" }
if ([string]::IsNullOrWhiteSpace($scoreRowsAll)) {
    $scoreRowsAll = "<tr><td colspan='3' class='empty-row'>No hay incrementos de puntuación registrados en los logs.</td></tr>"
}
$scoreTraced = $m1.ScoreTotal + $m2.ScoreTotal + $m3.ScoreTotal
$scoreDifference = $Score - $scoreTraced
$tracedAlertCount = $m1.Count + $m2.Count + $m3.Count
$untracedAlertCount = $Alertas - $tracedAlertCount
$totalAlertas = $Alertas
$m1EventCountLabel = Format-ScoredEventCount -Count $m1.Count
$m2EventCountLabel = Format-ScoredEventCount -Count $m2.Count
$m3EventCountLabel = Format-ScoredEventCount -Count $m3.Count
$scoreDifferenceLabel = if ($scoreDifference -gt 0) { "+$scoreDifference pts" } else { "$scoreDifference pts" }

if ($scoreDifference -eq 0) {
    $scoreTraceNotice = "<p class='trace-ok'>Trazabilidad completa: las entradas registradas suman $scoreTraced pts, igual que el score acumulado.</p>"
}
elseif ($scoreDifference -gt 0) {
    $scoreTraceNotice = "<p class='trace-warning'>Faltan $scoreDifference pts de atribuir: el score acumulado no tiene entradas explicativas por esa cantidad en los logs de módulos.</p>"
}
else {
    $scoreTraceNotice = "<p class='trace-warning'>Las entradas registradas exceden el score acumulado en $([Math]::Abs($scoreDifference)) pts. Comprueba que los logs y score.txt pertenezcan a la misma ejecución.</p>"
}

if ($untracedAlertCount -gt 0) {
    $scoreTraceNotice += "<p class='trace-warning'>El contador global registra $Alertas alertas, pero solo $tracedAlertCount eventos puntuados tienen detalle en los logs; faltan $untracedAlertCount entradas.</p>"
}

# ================================================================
#  HTML
# ================================================================
$html = @"
<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Security Analyzer - Reporte de Seguridad</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: 'Segoe UI', Arial, sans-serif; background: #0f1117; color: #cdd6f4; min-height: 100vh; }

  /* HEADER */
  .header { background: linear-gradient(135deg, #1e1e2e 0%, #181825 100%); padding: 30px 40px; border-bottom: 2px solid #313244; }
  .header h1 { font-size: 1.8em; color: #cba6f7; letter-spacing: 2px; }
  .header .subtitle { color: #6c7086; font-size: 0.9em; margin-top: 5px; }
  .header .meta { display: flex; gap: 30px; margin-top: 15px; flex-wrap: wrap; }
  .header .meta span { color: #89b4fa; font-size: 0.85em; }
  .header .meta b { color: #cdd6f4; }

  /* LAYOUT */
  .container { max-width: 1300px; margin: 0 auto; padding: 30px 20px; }
  .grid-top { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 20px; margin-bottom: 30px; }
  .grid-mid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-bottom: 30px; }

  /* CARDS */
  .card { background: #1e1e2e; border: 1px solid #313244; border-radius: 12px; padding: 20px; }
  .card h2 { font-size: 0.85em; color: #6c7086; text-transform: uppercase; letter-spacing: 1px; margin-bottom: 12px; }

  /* SCORE CARD */
  .score-card { background: #1e1e2e; border: 2px solid $RiesgoColor; border-radius: 12px; padding: 25px; text-align: center; }
  .score-big { font-size: 4em; font-weight: 900; color: $RiesgoColor; line-height: 1; }
  .score-label { font-size: 1.4em; font-weight: bold; color: $RiesgoColor; margin: 8px 0; }
  .score-sub { font-size: 0.8em; color: #6c7086; }
  .risk-bar-bg { background: #313244; border-radius: 8px; height: 10px; margin: 15px 0; overflow: hidden; }
  .risk-bar { height: 10px; border-radius: 8px; background: $RiesgoColor; width: ${ScoreVis}%; transition: width 1s; }

  /* STAT CARDS */
  .stat { background: #1e1e2e; border: 1px solid #313244; border-radius: 12px; padding: 20px; text-align: center; }
  .stat-num { font-size: 2.5em; font-weight: 900; }
  .stat-label { font-size: 0.8em; color: #6c7086; margin-top: 5px; }
  .stat-red { color: #e74c3c; }
  .stat-blue { color: #89b4fa; }
  .stat-green { color: #2ecc71; }

  /* ALERT TABLE */
  .alert-table { width: 100%; border-collapse: collapse; }
  .alert-table tr:nth-child(even) { background: #181825; }
  .alert-table tr:hover { background: #262640; }

  /* LOG VIEWER */
  .log-viewer { background: #11111b; border: 1px solid #313244; border-radius: 8px; padding: 15px; font-family: 'Consolas', monospace; font-size: 0.78em; overflow-x: auto; white-space: pre; color: #a6adc8; max-height: 400px; overflow-y: auto; }
  .log-viewer .alerta { color: #f38ba8; }

  /* Module navigation */
  .module-tabs { display: flex; gap: 8px; margin: 8px 0 18px; flex-wrap: wrap; }
  .module-tab-btn { background: #181825; border: 1px solid #313244; border-radius: 8px; padding: 11px 18px; cursor: pointer; font-size: 0.9em; color: #a6adc8; transition: all 0.2s; }
  .module-tab-btn.active { background: #313244; color: #cba6f7; border-color: #cba6f7; }
  .module-tab-btn:hover { color: #cdd6f4; border-color: #89b4fa; }
  .module-panel { display: none; }
  .module-panel.active { display: block; }
  .module-summary-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; }
  .module-summary-item { display: flex; justify-content: space-between; align-items: center; gap: 12px; padding: 14px; border: 1px solid #313244; border-radius: 8px; background: #181825; }
  .module-summary-item span { color: #a6adc8; }
  .module-summary-item b { color: #89b4fa; white-space: nowrap; }
  .scoring-table, .task-table { width: 100%; border-collapse: collapse; font-size: 0.88em; }
  .scoring-table th, .scoring-table td, .task-table th, .task-table td { border-bottom: 1px solid #313244; padding: 9px 10px; text-align: left; vertical-align: top; }
  .scoring-table th, .task-table th { color: #89b4fa; background: #181825; position: sticky; top: 0; }
  .scoring-table tr:nth-child(even), .task-table tr:nth-child(even) { background: #181825; }
  .points-cell { color: #f38ba8; font-weight: bold; white-space: nowrap; }
  .score-detail-label { color: #a6adc8; font-size: 0.9em; margin-top: 6px; }
  .score-details { margin: 4px 0 0 20px; font-family: 'Consolas', monospace; overflow-wrap: anywhere; }
  .empty-row { color: #6c7086; padding: 12px; }
  .trace-warning { color: #f9e2af; background: #3d3010; border: 1px solid #f1c40f; border-radius: 8px; margin-top: 12px; padding: 10px 12px; }
  .trace-ok { color: #a6e3a1; background: #1a3d1a; border: 1px solid #2ecc71; border-radius: 8px; margin-top: 12px; padding: 10px 12px; }
  .table-scroll { overflow: auto; max-height: 460px; border: 1px solid #313244; border-radius: 8px; }
  .task-details summary { color: #89b4fa; cursor: pointer; font-weight: bold; margin-bottom: 12px; }

  /* MISC */
  .section-title { font-size: 1.1em; color: #89b4fa; border-bottom: 1px solid #313244; padding-bottom: 8px; margin-bottom: 15px; display: flex; align-items: center; gap: 8px; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 20px; font-size: 0.75em; font-weight: bold; }
  .badge-red { background: #3d1a1a; color: #e74c3c; border: 1px solid #e74c3c; }
  .badge-green { background: #1a3d1a; color: #2ecc71; border: 1px solid #2ecc71; }
  .badge-yellow { background: #3d3010; color: #f1c40f; border: 1px solid #f1c40f; }
  .footer { text-align: center; padding: 20px; color: #45475a; font-size: 0.8em; border-top: 1px solid #313244; margin-top: 20px; }
  .vt-status { padding: 10px 15px; border-radius: 8px; font-size: 0.85em; margin-bottom: 10px; }
  .vt-ok { background: #1a3d1a; border: 1px solid #2ecc71; color: #2ecc71; }
  .vt-warn { background: #3d3010; border: 1px solid #f1c40f; color: #f1c40f; }

  @media (max-width: 768px) {
    .grid-top, .grid-mid, .module-summary-grid { grid-template-columns: 1fr; }
    .header { padding: 20px; }
  }
</style>
</head>
<body>

<!-- HEADER -->
<div class="header">
  <h1>SECURITY ANALYZER v2.0</h1>
  <div class="subtitle">Analisis de BotNet / Mineria de Criptomonedas / Malware / Persistencia</div>
  <div class="meta">
    <span>Equipo: <b>$sysName</b></span>
    <span>Usuario: <b>$sysUser</b></span>
    <span>OS: <b>$sysOS</b></span>
    <span>Fecha del análisis: <b>$sysDate</b></span>
    <span>Tiempo encendido: <b>$sysUptimeStr</b></span>
    <span>Duración del análisis (Módulos 1–3): <b>$AnalysisDurationText</b></span>
  </div>
</div>

<div class="container">

  <!-- FILA SUPERIOR: Score + Stats -->
  <div class="grid-top">

    <!-- Score card -->
    <div class="score-card">
      <h2>NIVEL DE RIESGO</h2>
      <div class="score-big">$RiesgoIcon</div>
      <div class="score-label">$RiesgoLabel</div>
      <div class="risk-bar-bg"><div class="risk-bar"></div></div>
      <div style="font-size:0.9em; color:#6c7086">Puntuacion acumulada: <b style="color:$RiesgoColor">$Score pts</b></div>
      <div class="score-sub" style="margin-top:8px">0 = Sin riesgo detectado &nbsp;|&nbsp; 100+ = Compromiso probable</div>
    </div>

    <!-- Total alertas -->
    <div class="stat">
      <h2>ALERTAS DETECTADAS</h2>
      <div class="stat-num stat-red">$totalAlertas</div>
      <div class="stat-label">Indicadores sospechosos encontrados</div>
    </div>

    <!-- Modulos ejecutados -->
    <div class="stat">
      <h2>MODULOS EJECUTADOS</h2>
      <div class="stat-num stat-blue">4</div>
      <div class="stat-label">Base - PowerShell - VirusTotal - HTML</div>
    </div>

  </div>

  <div class="module-tabs" role="tablist" aria-label="Módulos del informe">
    <button class="module-tab-btn active" id="tab-summary" role="tab" aria-selected="true" aria-controls="panel-summary" onclick="showModuleTab('panel-summary',this)">Módulo 4 · Resumen</button>
    <button class="module-tab-btn" id="tab-m1" role="tab" aria-selected="false" aria-controls="panel-m1" onclick="showModuleTab('panel-m1',this)">Módulo 1 · Base</button>
    <button class="module-tab-btn" id="tab-m2" role="tab" aria-selected="false" aria-controls="panel-m2" onclick="showModuleTab('panel-m2',this)">Módulo 2 · Profundo</button>
    <button class="module-tab-btn" id="tab-m3" role="tab" aria-selected="false" aria-controls="panel-m3" onclick="showModuleTab('panel-m3',this)">Módulo 3 · VirusTotal</button>
  </div>

  <section class="module-panel active" id="panel-summary" role="tabpanel" aria-labelledby="tab-summary">
    <div class="card" style="margin-bottom:18px; border-color:$RiesgoColor">
      <div class="section-title">Recomendación</div>
      $(
        if ($Score -ge 60) {
          "<p style='color:#e74c3c'>[!!] <b>RIESGO ALTO.</b> Revisa las alertas de cada módulo antes de tomar medidas; la puntuación es heurística y puede incluir falsos positivos.</p>"
        } elseif ($Score -ge 30) {
          "<p style='color:#e67e22'>[!] <b>RIESGO MEDIO.</b> Revisa los hallazgos y confirma su ruta, firma y contexto.</p>"
        } elseif ($Score -ge 10) {
          "<p style='color:#f1c40f'>[!] <b>RIESGO BAJO-MEDIO.</b> Revisa los indicadores menores.</p>"
        } else {
          "<p style='color:#2ecc71'>[OK] <b>RIESGO BAJO.</b> No se detectaron indicadores críticos automáticamente; el resultado no garantiza ausencia de infección.</p>"
        }
      )
    </div>
    <div class="card">
      <div class="section-title">Puntuación registrada por módulo</div>
      <div class="module-summary-grid">
        <div class="module-summary-item"><span>Módulo 1 · Análisis base</span><b>$($m1.ScoreTotal) pts · $m1EventCountLabel</b></div>
        <div class="module-summary-item"><span>Módulo 2 · Análisis profundo</span><b>$($m2.ScoreTotal) pts · $m2EventCountLabel</b></div>
        <div class="module-summary-item"><span>Módulo 3 · VirusTotal</span><b>$($m3.ScoreTotal) pts · $m3EventCountLabel</b></div>
      </div>
      <p class="score-sub" style="margin-top:14px">El contador global de alertas es $Alertas. Los eventos por módulo cuentan las entradas de puntuación registradas en sus logs.</p>
    </div>

    <div class="card" style="margin-top:18px">
      <div class="section-title">Trazabilidad de todos los puntos</div>
      <div class="table-scroll">
        <table class="scoring-table">
          <thead><tr><th>Módulo</th><th>Puntos</th><th>Hallazgo que los generó</th></tr></thead>
          <tbody>
            $scoreRowsAll
          </tbody>
        </table>
      </div>
      <div class="table-scroll" style="margin-top:14px">
        <table class="scoring-table">
          <thead><tr><th>Origen</th><th>Eventos/alertas</th><th>Puntos</th></tr></thead>
          <tbody>
            <tr><td>Módulo 1 · Base</td><td>$($m1.Count)</td><td>$($m1.ScoreTotal)</td></tr>
            <tr><td>Módulo 2 · Profundo</td><td>$($m2.Count)</td><td>$($m2.ScoreTotal)</td></tr>
            <tr><td>Módulo 3 · VirusTotal</td><td>$($m3.Count)</td><td>$($m3.ScoreTotal)</td></tr>
            <tr><td>Total trazado en logs</td><td>$tracedAlertCount</td><td>$scoreTraced</td></tr>
            <tr><td>Score global (score.txt)</td><td>$Alertas</td><td>$Score</td></tr>
            <tr><td>Sin traza en logs</td><td>$untracedAlertCount</td><td>$scoreDifferenceLabel</td></tr>
          </tbody>
        </table>
      </div>
      $scoreTraceNotice
      <p class="score-sub" style="margin-top:10px">La puntuación es heurística: cada fila muestra un incremento registrado, no una confirmación de malware. Si hay puntos sin traza, los TXT proceden de una versión que no registraba todos los incrementos o pertenecen a ejecuciones distintas.</p>
    </div>
  </section>

  <section class="module-panel" id="panel-m1" role="tabpanel" aria-labelledby="tab-m1">
    <div class="card" style="margin-bottom:18px">
      <div class="section-title">Módulo 1 · Análisis base <span class="badge $(if($m1.Count -gt 0){'badge-red'}else{'badge-green'})">$($m1.ScoreTotal) pts · $m1EventCountLabel</span></div>
      <table class="alert-table">$alertasM1</table>
    </div>
    <div class="card" style="margin-bottom:18px">
      <div class="section-title">Trazabilidad de puntuación · Módulo 1 · $($m1.ScoreTotal) pts</div>
      <div class="table-scroll">
        <table class="scoring-table">
          <thead><tr><th>Módulo</th><th>Puntos</th><th>Hallazgo que los generó</th></tr></thead>
          <tbody>$scoreRowsM1</tbody>
        </table>
      </div>
    </div>
    <div class="card">
      <div class="section-title">Registro completo · Módulo 1</div>
      <div class="log-viewer">$($m1.Full)</div>
    </div>
  </section>

  <section class="module-panel" id="panel-m2" role="tabpanel" aria-labelledby="tab-m2">
    <div class="card" style="margin-bottom:18px">
      <div class="section-title">Módulo 2 · Análisis profundo <span class="badge $(if($m2.Count -gt 0){'badge-red'}else{'badge-green'})">$($m2.ScoreTotal) pts · $m2EventCountLabel</span></div>
      <table class="alert-table">$alertasM2</table>
    </div>
    <div class="card" style="margin-bottom:18px">
      <div class="section-title">Trazabilidad de puntuación · Módulo 2 · $($m2.ScoreTotal) pts</div>
      <div class="table-scroll">
        <table class="scoring-table">
          <thead><tr><th>Módulo</th><th>Puntos</th><th>Hallazgo que los generó</th></tr></thead>
          <tbody>$scoreRowsM2</tbody>
        </table>
      </div>
    </div>
    <div class="card" style="margin-bottom:18px">
      <details class="task-details">
        <summary>Tareas sospechosas que sumaron puntos · $($m2Tasks.Count) tareas (abrir tabla)</summary>
        <div class="table-scroll">
          <table class="task-table">
            <thead><tr><th>Tarea</th><th>Estado</th><th>Oculta</th><th>Frecuencia / desencadenante</th><th>Última ejecución</th><th>Próxima ejecución</th></tr></thead>
            <tbody>$taskRowsM2</tbody>
          </table>
        </div>
      </details>
    </div>
    <div class="card">
      <div class="section-title">Registro completo · Módulo 2</div>
      <div class="log-viewer">$($m2.Full)</div>
    </div>
  </section>

  <section class="module-panel" id="panel-m3" role="tabpanel" aria-labelledby="tab-m3">
    <div class="card" style="margin-bottom:18px">
      <div class="section-title">Módulo 3 · VirusTotal <span class="badge $(if($m3.Count -gt 0){'badge-red'}else{'badge-green'})">$($m3.ScoreTotal) pts · $m3EventCountLabel</span></div>
      $(
        if ((Get-Content (Join-Path $OutDir "modulo3_virustotal.txt") -ErrorAction SilentlyContinue) -match "API Key no configurada") {
          '<div class="vt-status vt-warn">[!] VirusTotal no ejecutado - API Key no configurada.<br>Guarda la clave en <code>%USERPROFILE%\.vtapikey</code> y vuelve a ejecutar.</div>'
        } else {
          '<div class="vt-status vt-ok">[OK] Consulta de VirusTotal ejecutada. Revisa el resultado y el número de hashes consultados.</div>'
        }
      )
      <table class="alert-table">$alertasM3</table>
    </div>
    <div class="card" style="margin-bottom:18px">
      <div class="section-title">Trazabilidad de puntuación · Módulo 3 · $($m3.ScoreTotal) pts</div>
      <div class="table-scroll">
        <table class="scoring-table">
          <thead><tr><th>Módulo</th><th>Puntos</th><th>Hallazgo que los generó</th></tr></thead>
          <tbody>$scoreRowsM3</tbody>
        </table>
      </div>
    </div>
    <div class="card" style="margin-bottom:18px">
      <div class="section-title">Registro completo · Módulo 3</div>
      <div class="log-viewer">$($m3.Full)</div>
    </div>
    <div class="card">
      <div class="section-title">Resultados detallados de VirusTotal</div>
      <div class="log-viewer">$($vt.Full)</div>
    </div>
  </section>

  <!-- FOOTER -->
  <div class="footer">
    Security Analyzer v2.0 &nbsp;-&nbsp; Generado el $sysDate &nbsp;-&nbsp;
    El ZIP con los archivos del informe se guarda en reports/reporte_seguridad.zip. &nbsp;-&nbsp;
    Este reporte es orientativo. Una puntuación baja no garantiza ausencia de infección. &nbsp;-&nbsp;
    Consulta siempre con un especialista ante dudas.
  </div>

</div><!-- /container -->

<script>
function showTab(id, btn) {
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById(id).classList.add('active');
  btn.classList.add('active');
}

function showModuleTab(id, btn) {
  document.querySelectorAll('.module-panel').forEach(function(panel) {
    panel.classList.remove('active');
  });
  document.querySelectorAll('.module-tab-btn').forEach(function(tab) {
    tab.classList.remove('active');
    tab.setAttribute('aria-selected', 'false');
  });
  document.getElementById(id).classList.add('active');
  btn.classList.add('active');
  btn.setAttribute('aria-selected', 'true');
}

// Resaltar lineas de alerta en los logs de cada módulo
document.querySelectorAll('.log-viewer').forEach(function(el) {
  el.innerHTML = el.textContent.split('\n').map(function(line) {
    if (line.indexOf('[!!!]') !== -1 || line.indexOf('[ALERT]') !== -1) {
      return '<span style="color:#f38ba8;font-weight:bold">' + line + '</span>';
    } else if (line.indexOf('[OK]') !== -1) {
      return '<span style="color:#a6e3a1">' + line + '</span>';
    } else if (line.indexOf('[BLOQUE') !== -1 || line.indexOf('[A]') !== -1 || line.indexOf('[B]') !== -1 || line.indexOf('[MODULO') !== -1) {
      return '<span style="color:#89b4fa;font-weight:bold">' + line + '</span>';
    }
    return line;
  }).join('\n');
});
</script>

</body>
</html>
"@

$html | Out-File -FilePath $HtmlOut -Encoding UTF8 -Force
Write-Host "`n  [M4] Reporte HTML generado: $HtmlOut" -ForegroundColor Cyan

# Score final al fichero (sin cambios en M4)
Set-Content $ScoreFile "SCORE=$Score`nALERTAS=$Alertas"


exit 0
