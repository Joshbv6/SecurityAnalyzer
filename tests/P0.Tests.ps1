$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root "modulo0_hallazgos.ps1")
$action = [PSCustomObject]@{ Execute = "fixture.exe" }
if ($action.Execute -ne "fixture.exe") { throw "El helper colisiona con el objeto Action de una tarea." }

$temp = Join-Path ([IO.Path]::GetTempPath()) ("SecurityAnalyzer-P0-" + [Guid]::NewGuid())
New-Item -ItemType Directory -Path $temp | Out-Null
try {
    $script:FindingsPath = Join-Path $temp "hallazgos.jsonl"
    Set-Content -LiteralPath $script:FindingsPath -Value "" -Encoding UTF8

    $first = Add-SecurityFinding -Module "M1" -Category "prueba" -Title "Hallazgo uno" -Points 20 -Evidence "fixture"
    $second = Add-SecurityFinding -Module "M1" -Category "prueba" -Title "Hallazgo uno" -Points 20 -Evidence "fixture"
    if (-not $first -or $second) { throw "El contrato no detecta duplicados correctamente." }
    $items = Get-SecurityFindings -Path $script:FindingsPath
    $structuredSum = ($items | Measure-Object -Property points -Sum).Sum
    if ($structuredSum -ne 20) { throw "La suma estructurada no coincide." }
    if (-not (Test-VtApiKeyFormat ("A" * 64))) { throw "Clave valida ficticia rechazada." }
    if (Test-VtApiKeyFormat "clave-corta") { throw "Clave invalida aceptada." }
    if (Test-VtApiKeyFormat "") { throw "Clave ausente aceptada." }

    $reportDir = Join-Path $temp "report"
    New-Item -ItemType Directory -Path $reportDir | Out-Null
    @("SCORE=70", "ALERTAS=2") | Set-Content (Join-Path $reportDir "score.txt")
    @(
        "[PROCESOS]",
        "  [ALERT] [+45 pts] RAT/BOTNET ACTIVO: agent.exe",
        "  [PROCESO_RUTA] Proceso=agent.exe | PID=1234 | Ruta=C:\Temp\agent.exe"
    ) | Set-Content (Join-Path $reportDir "modulo1_base.txt")
    @(
        "[I] TAREAS PROGRAMADAS Y FIRMAS",
        "  Tarea=\CronicaForever | Estado=Ready | Oculta=False | Frecuencia=Por horario (repite cada 1 min) | UltimaEjecucion=2026-12-11 17:00:00 | ProximaEjecucion=2026-12-11 17:01:00 | Ejecuta=C:\Program Files\Cronica\run.exe | Argumentos= | Objetivo=C:\Program Files\Cronica\run.exe | Firma=Valid",
        "  Tarea=\TempTask | Estado=Ready | Oculta=False | Frecuencia=Diaria | UltimaEjecucion=2026-12-11 17:00:00 | ProximaEjecucion=2026-12-12 17:00:00 | Ejecuta=C:\Temp\bad.exe | Argumentos= | Objetivo=C:\Temp\bad.exe | Firma=NotSigned",
        "  [ALERT] [+25 pts] Accion sospechosa en tarea programada '\TempTask': C:\Temp\bad.exe (firma: NotSigned)"
    ) | Set-Content (Join-Path $reportDir "modulo2_profundo.txt")
    "API Key no configurada" | Set-Content (Join-Path $reportDir "modulo3_virustotal.txt")
    "VIRUSTOTAL: NO EJECUTADO (sin API Key)" | Set-Content (Join-Path $reportDir "virustotal_resultados.txt")

    $htmlPath = Join-Path $reportDir "reporte.html"
    & (Join-Path $root "modulo4_html.ps1") -OutDir $reportDir `
        -ScoreFile (Join-Path $reportDir "score.txt") -HtmlOut $htmlPath
    $html = Get-Content -LiteralPath $htmlPath -Raw
    foreach ($expected in @("Ruta=C:\Temp\agent.exe", "CronicaForever", "repite cada 1 min", "TempTask")) {
        if ($html -notmatch [regex]::Escape($expected)) {
            throw "El HTML no muestra el dato esperado: $expected"
        }
    }
    $taskTable = [regex]::Match($html, '(?s)<table class="task-table">(.*?)</table>')
    if (-not $taskTable.Success -or $taskTable.Groups[1].Value -match "CronicaForever") {
        throw "La tabla HTML debe excluir tareas que no sumaron puntos."
    }
    if ($taskTable.Groups[1].Value -notmatch "TempTask") { throw "La tabla debe incluir la tarea que sumo puntos." }
    Write-Host "P0 and report inventory tests OK"
} finally {
    Remove-Item -LiteralPath $temp -Recurse -Force
}
