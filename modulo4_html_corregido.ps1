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
    [string]$HtmlOut   = "$PSScriptRoot\reports\reporte_seguridad.html"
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
        $lines = Get-Content $path -Encoding UTF8 -ErrorAction SilentlyContinue
        $alertLines   = $lines | Where-Object { $_ -match "\[!!!\]" }
        $allEscaped   = $lines | ForEach-Object { [System.Web.HttpUtility]::HtmlEncode($_) }
        return @{
            Alertas = $alertLines | ForEach-Object { [System.Web.HttpUtility]::HtmlEncode($_) }
            Full    = $allEscaped -join "`n"
            Count   = if ($alertLines) { @($alertLines).Count } else { 0 }
        }
    }
    return @{ Alertas = @(); Full = "(modulo no ejecutado)"; Count = 0 }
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
        $clean = $a -replace "\[!!!\]\s*", ""
        $rows += "<tr><td style='color:#e74c3c;font-weight:bold;padding:6px 10px;width:80px'>[!] ALERTA</td><td style='padding:6px 10px;font-family:monospace;font-size:0.85em'>$clean</td></tr>`n"
    }
    return $rows
}

$alertasM1 = Build-AlertRows $m1.Alertas "M1"
$alertasM2 = Build-AlertRows $m2.Alertas "M2"
$alertasM3 = Build-AlertRows $m3.Alertas "M3"
$totalAlertas = $m1.Count + $m2.Count + $m3.Count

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

  /* TABS */
  .tabs { display: flex; gap: 5px; margin-bottom: -1px; flex-wrap: wrap; }
  .tab-btn { background: #181825; border: 1px solid #313244; border-bottom: none; border-radius: 8px 8px 0 0; padding: 8px 18px; cursor: pointer; font-size: 0.85em; color: #6c7086; transition: all 0.2s; }
  .tab-btn.active { background: #1e1e2e; color: #cba6f7; border-bottom: 1px solid #1e1e2e; }
  .tab-btn:hover { color: #cdd6f4; }
  .tab-panel { display: none; }
  .tab-panel.active { display: block; }
  .tab-wrapper { border: 1px solid #313244; border-radius: 0 8px 8px 8px; padding: 15px; background: #1e1e2e; }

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
    .grid-top, .grid-mid { grid-template-columns: 1fr; }
    .header { padding: 20px; }
  }
</style>
</head>
<body>

<!-- HEADER -->
<div class="header">
  <h1>SECURITY SECURITY ANALYZER v2.0</h1>
  <div class="subtitle">Analisis de BotNet / Mineria de Criptomonedas / Malware / Persistencia</div>
  <div class="meta">
    <span>Equipo Equipo: <b>$sysName</b></span>
    <span>Usuario Usuario: <b>$sysUser</b></span>
    <span>OS OS: <b>$sysOS</b></span>
    <span>Fecha Analisis: <b>$sysDate</b></span>
    <span>Uptime Uptime: <b>$sysUptimeStr</b></span>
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

  <!-- RECOMENDACION segun nivel -->
  <div class="card" style="margin-bottom:25px; border-color:$RiesgoColor">
    <div class="section-title">Recomendacion Recomendacion</div>
    $(
      if ($Score -ge 60) {
        "<p style='color:#e74c3c'>[!!] <b>RIESGO ALTO.</b> Se han detectado multiples indicadores criticos. El sistema puede estar comprometido. Recomendaciones urgentes:</p><ul style='margin-top:10px;padding-left:20px;line-height:2'><li>Desconecta el equipo de la red inmediatamente.</li><li>Realiza un escaneo completo con un antivirus de rescate (p. ej. Kaspersky Rescue Disk, ESET SysRescue).</li><li>Revisa los hashes detectados como maliciosos en VirusTotal.</li><li>Considera reinstalar el sistema operativo si se confirma la infeccion.</li></ul>"
      } elseif ($Score -ge 30) {
        "<p style='color:#e67e22'>[!] <b>RIESGO MEDIO.</b> Se detectaron indicadores que requieren atencion. Recomendaciones:</p><ul style='margin-top:10px;padding-left:20px;line-height:2'><li>Revisa las alertas de cada modulo en detalle.</li><li>Ejecuta un escaneo completo con Windows Defender o Malwarebytes.</li><li>Verifica manualmente los procesos y conexiones marcados.</li></ul>"
      } elseif ($Score -ge 10) {
        "<p style='color:#f1c40f'>[!] <b>RIESGO BAJO-MEDIO.</b> Hay indicadores menores. Revisa el reporte y considera un escaneo preventivo.</p>"
      } else {
        "<p style='color:#2ecc71'>[OK] <b>RIESGO BAJO.</b> No se detectaron indicadores criticos automaticamente. El sistema parece limpio. Recuerda: este analisis es orientativo; un rootkit avanzado puede no ser visible.</p>"
      }
    )
  </div>

  <!-- ALERTAS POR MODULO -->
  <div class="grid-mid">

    <!-- Modulo 1 -->
    <div class="card">
      <div class="section-title">M1 Modulo 1 - Analisis Base <span class="badge $(if($m1.Count -gt 0){'badge-red'}else{'badge-green'})">$($m1.Count) alertas</span></div>
      <table class="alert-table">$alertasM1</table>
    </div>

    <!-- Modulo 2 -->
    <div class="card">
      <div class="section-title">PowerShell Modulo 2 - Analisis PowerShell <span class="badge $(if($m2.Count -gt 0){'badge-red'}else{'badge-green'})">$($m2.Count) alertas</span></div>
      <table class="alert-table">$alertasM2</table>
    </div>

  </div>

  <!-- VIRUSTOTAL -->
  <div class="card" style="margin-bottom:25px">
    <div class="section-title">VT Modulo 3 - VirusTotal <span class="badge $(if($m3.Count -gt 0){'badge-red'}else{'badge-green'})">$($m3.Count) alertas</span></div>
    $(
      if ((Get-Content (Join-Path $OutDir "modulo3_virustotal.txt") -ErrorAction SilentlyContinue) -match "API Key no configurada") {
        '<div class="vt-status vt-warn">[!] VirusTotal no ejecutado - API Key no configurada.<br>Guarda tu clave gratuita en <code>%USERPROFILE%\.vtapikey</code> y vuelve a ejecutar.</div>'
      } else {
        '<div class="vt-status vt-ok">[OK] Verificacion VirusTotal ejecutada. Revisa los detalles en el log completo.</div>'
      }
    )
    <table class="alert-table">$alertasM3</table>
  </div>

  <!-- LOGS COMPLETOS CON TABS -->
  <div class="card">
    <div class="section-title">Logs Logs Completos</div>

    <div class="tabs">
      <button class="tab-btn active" onclick="showTab('t1',this)">Base Base</button>
      <button class="tab-btn" onclick="showTab('t2',this)">PowerShell PowerShell</button>
      <button class="tab-btn" onclick="showTab('t3',this)">VT VirusTotal</button>
      <button class="tab-btn" onclick="showTab('t4',this)">Recomendacion VT Resultados</button>
    </div>

    <div class="tab-wrapper">
      <div id="t1" class="tab-panel active">
        <div class="log-viewer">$($m1.Full)</div>
      </div>
      <div id="t2" class="tab-panel">
        <div class="log-viewer">$($m2.Full)</div>
      </div>
      <div id="t3" class="tab-panel">
        <div class="log-viewer">$($m3.Full)</div>
      </div>
      <div id="t4" class="tab-panel">
        <div class="log-viewer">$($vt.Full)</div>
      </div>
    </div>
  </div>

  <!-- FOOTER -->
  <div class="footer">
    Security Analyzer v2.0 &nbsp;-&nbsp; Generado el $sysDate &nbsp;-&nbsp;
    Este reporte es orientativo. Una puntuacion baja no garantiza ausencia de infeccion. &nbsp;-&nbsp;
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

// Resaltar lineas de alerta en los log viewers
document.querySelectorAll('.log-viewer').forEach(function(el) {
  el.innerHTML = el.textContent.split('\n').map(function(line) {
    if (line.indexOf('[!!!]') !== -1) {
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
