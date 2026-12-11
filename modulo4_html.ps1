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

$moduleStartTime = Get-Date

# Leer score final
$Score = 0
$Alertas = 0
$originalOutDir = $OutDir
. (Join-Path $PSScriptRoot "modulo0_hallazgos.ps1")
$OutDir = $originalOutDir
$script:FindingsPath = Join-Path $OutDir "hallazgos.jsonl"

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
        $structured = @(Get-SecurityFindings -Path $script:FindingsPath | Where-Object { $_.module -eq $tag })
        $scoreEntries = @(
            foreach ($finding in $structured) {
                [PSCustomObject]@{
                    Points = [int]$finding.points
                    Reason = [string]$finding.title
                    Details = @()
                    Severity = [string]$finding.severity
                    Confidence = [string]$finding.confidence
                    Evidence = [string]$finding.evidence
                    CheckStatus = [string]$finding.check_status
                }
            }
        )
        if ($scoreEntries.Count -eq 0) {
            $scoreEntries = @(
                foreach ($line in $lines) {
                    if ($line -match '\[ALERT\]\s*\[\+(?<Points>\d+)\s+pts\]\s*(?<Reason>.*)$') {
                        [PSCustomObject]@{
                            Points = [int]$Matches["Points"]
                            Reason = $Matches["Reason"]
                            Details = @()
                            Severity = "media"
                            Confidence = "media"
                            Evidence = $line
                            CheckStatus = "hallazgo"
                        }
                    }
                }
            )
        }
        $alertLines = @()
        $lastAlertIndex = -1
        foreach ($line in $lines) {
            $isAlert = if ($scoreEntries.Count -gt 0) {
                $line -match '\[ALERT\]\s*\[\+\d+\s+pts\]'
            } else {
                $line -match "\[!!!\]" -or $line -match "\[ALERT\]\s*\[\+\d+\s+pts\]"
            }
            if ($isAlert) {
                $alertLines += $line
                $lastAlertIndex = $alertLines.Count - 1
            } elseif ($lastAlertIndex -ge 0 -and $line -match '^\s*\[PROCESO_RUTA\]') {
                $alertLines[$lastAlertIndex] += " | " + $line.Trim()
            } elseif (-not [string]::IsNullOrWhiteSpace($line)) {
                $lastAlertIndex = -1
            }
        }
        $scoreTotal = ($scoreEntries | Measure-Object -Property Points -Sum).Sum
        $allEscaped = $lines | ForEach-Object { [System.Web.HttpUtility]::HtmlEncode($_) }
        return @{
            Alertas = $alertLines
            Full    = $allEscaped -join "`n"
            Count   = if ($scoreEntries.Count -gt 0) { $scoreEntries.Count } else { $alertLines.Count }
            Scores  = $scoreEntries
            ScoreTotal = if ($null -eq $scoreTotal) { 0 } else { [int]$scoreTotal }
        }
    }
    return @{ Alertas = @(); Full = "(modulo no ejecutado)"; Count = 0; Scores = @(); ScoreTotal = 0 }
}

Add-Type -AssemblyName System.Web

function Get-VirusTotalStatus {
    $vtLogPath = Join-Path $OutDir "modulo3_virustotal.txt"
    $vtResultPath = Join-Path $OutDir "virustotal_resultados.txt"
    $vtStatusPath = Join-Path $OutDir "virustotal_estado.json"
    $vtLog = ""
    $vtResults = ""
    if (Test-Path -LiteralPath $vtLogPath) {
        $vtLog = Get-Content -LiteralPath $vtLogPath -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $vtResultPath) {
        $vtResults = Get-Content -LiteralPath $vtResultPath -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
    }

    if (Test-Path -LiteralPath $vtStatusPath -PathType Leaf) {
        $statusDocument = Read-OptionalJson -Path $vtStatusPath
        if ($statusDocument.Available) {
            $data = $statusDocument.Data
            $reason = [string]$data.TerminalReason
            if (-not $data.Launched) {
                if ($data.CacheHitCount -gt 0) {
                    $label = "MÓDULO EJECUTADO · SOLO CACHÉ LOCAL"
                    $detail = "VirusTotal no hizo solicitudes de red; $($data.CacheHitCount) resultados se recuperaron de la caché local."
                }
                elseif ($data.Status -eq "omitida") {
                    $label = "MÓDULO EJECUTADO · VT NO CONSULTADO"
                    $detail = "El módulo se ejecutó, pero VirusTotal no se consultó: $reason"
                }
                else {
                    $label = "MÓDULO EJECUTADO · SIN CONSULTAS"
                    $detail = "No se realizaron consultas a la API de VirusTotal: $reason"
                }
                return @{
                    Launched = $false; Label = $label; Css = "vt-warn"
                    Detail = "$detail Hashes candidatos: $($data.SelectedCount); sin seleccionar: $($data.UnselectedCount)."
                }
            }
            $partial = $data.Status -eq "parcial"
            $label = if ($partial) { "VIRUSTOTAL CONSULTADO · PARCIAL" } else { "VIRUSTOTAL CONSULTADO" }
            $detail = "VirusTotal recibió $($data.QueriedHashCount) hashes únicos en $($data.QueryCount) solicitudes; $($data.CacheHitCount) resultados vinieron de caché. Sin consultar por selección/límites: $($data.UnselectedCount)."
            if ($reason) { $detail += " Motivo: $reason" }
            if ($data.Sampled) { $detail += " Se usó una muestra reproducible con semilla $($data.SampleSeed); no representa un escaneo completo." }
            return @{
                Launched = $true; Label = $label; Css = $(if ($partial) { "vt-warn" } else { "vt-ok" })
                Detail = $detail
            }
        }
    }

    if ($vtLog -match "API Key no configurada|VIRUSTOTAL: NO EJECUTADO \(sin API Key\)") {
        return @{
            Launched = $false
            Label = "NO LANZADO"
            Css = "vt-warn"
            Detail = "VirusTotal no se lanzó porque no había una API Key configurada. No se realizó ninguna consulta de red."
        }
    }
    if ($vtLog -match "API Key invalida|VIRUSTOTAL: NO EJECUTADO \(API Key invalida\)") {
        return @{
            Launched = $false
            Label = "NO LANZADO"
            Css = "vt-warn"
            Detail = "VirusTotal no se lanzó porque la API Key tenía un formato inválido. No se realizó ninguna consulta de red."
        }
    }
    if ($vtLog -match "Total a verificar:|SHA256\s*:|Verificando \d+ hashes") {
        $consulted = @($vtResults -split "`n" | Where-Object { $_ -match "SHA256\s*:" }).Count
        $hasErrors = $vtLog -match "Limite de tasa|Error consultando VT|Error parseando respuesta VT"
        return @{
            Launched = $true
            Label = $(if ($hasErrors) { "LANZADO - PARCIAL" } else { "LANZADO" })
            Css = $(if ($hasErrors) { "vt-warn" } else { "vt-ok" })
            Detail = "VirusTotal se lanzó y pudo consultar la API. Resultados con SHA256 registrados: $consulted."
        }
    }
    if ($vtLog -match "MODULO 3|VIRUSTOTAL") {
        return @{
            Launched = $false
            Label = "ESTADO INDETERMINADO"
            Css = "vt-warn"
            Detail = "No se pudo determinar si se realizaron consultas. Revisa el registro completo del módulo."
        }
    }
    return @{
        Launched = $false
        Label = "NO EJECUTADO"
        Css = "vt-warn"
        Detail = "No se encontró registro del módulo 3; no se puede afirmar que VirusTotal fue lanzado."
    }
}

function Read-OptionalJson {
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) {
        return [PSCustomObject]@{ Available = $false; Data = $null; Error = "No se genero este artefacto en la ejecucion." }
    }
    try {
        $data = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        return [PSCustomObject]@{ Available = $true; Data = $data; Error = "" }
    }
    catch {
        return [PSCustomObject]@{ Available = $false; Data = $null; Error = "No se pudo leer el artefacto: $($_.Exception.Message)" }
    }
}

function Read-JsonLines {
    param([string]$Path)

    $items = @()
    $errors = @()
    if (-not (Test-Path -LiteralPath $Path)) {
        return [PSCustomObject]@{ Items = $items; Errors = @("No se genero el archivo de eventos.") }
    }
    $lineNumber = 0
    foreach ($line in Get-Content -LiteralPath $Path -Encoding UTF8 -ErrorAction Stop) {
        $lineNumber++
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try {
            $items += ($line | ConvertFrom-Json -ErrorAction Stop)
        }
        catch {
            $errors += "Linea ${lineNumber}: $($_.Exception.Message)"
        }
    }
    return [PSCustomObject]@{ Items = $items; Errors = $errors }
}

function ConvertTo-HtmlText {
    param([AllowNull()][object]$Value)
    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { return "No disponible" }
    return [System.Web.HttpUtility]::HtmlEncode([string]$Value)
}

function Get-InfoIconHtml {
    param([Parameter(Mandatory = $true)][string]$Text)

    $safeText = [System.Web.HttpUtility]::HtmlEncode($Text)
    return "<span class='info-icon' tabindex='0' role='img' aria-label='Informacion: $safeText' data-tip=""$safeText"">i</span>"
}

function Build-DefenderHtml {
    param([object]$Document)

    if (-not $Document.Available) {
        $message = ConvertTo-HtmlText $Document.Error
        return "<div class='vt-status vt-warn'>Estado Defender: no disponible. $message</div>"
    }
    $data = $Document.Data
    $status = ConvertTo-HtmlText $data.Status
    $rows = ""
    $fields = @(
        @{ Label = "Antivirus habilitado"; Value = $data.AntivirusEnabled },
        @{ Label = "Proteccion en tiempo real"; Value = $data.RealTimeProtectionEnabled },
        @{ Label = "Antispyware habilitado"; Value = $data.AntispywareEnabled },
        @{ Label = "Version de firmas"; Value = $data.SignatureVersion },
        @{ Label = "Ultima actualizacion de firmas"; Value = $data.SignatureLastUpdated },
        @{ Label = "Antiguedad de firmas (dias)"; Value = $data.SignatureAgeDays }
    )
    foreach ($field in $fields) {
        $value = if ($null -eq $field.Value) { "No disponible" } else { [string]$field.Value }
        $rows += "<tr><td>$(ConvertTo-HtmlText $field.Label)</td><td>$(ConvertTo-HtmlText $value)</td></tr>`n"
    }

    $exclusionHtml = ""
    foreach ($kind in @("Paths","Processes","Extensions")) {
        foreach ($value in @($data.Exclusions.$kind)) {
            if ([string]::IsNullOrWhiteSpace([string]$value)) { continue }
            $exclusionHtml += "<li><b>$(ConvertTo-HtmlText $kind):</b> $(ConvertTo-HtmlText $value)</li>`n"
        }
    }
    if ([string]::IsNullOrWhiteSpace($exclusionHtml)) {
        $exclusionHtml = "<li>No se devolvieron exclusiones (estado: $(ConvertTo-HtmlText $data.Exclusions.Status)).</li>"
    }

    $sourceHtml = ""
    if ($data.Sources) {
        foreach ($sourceName in $data.Sources.PSObject.Properties.Name) {
            $source = $data.Sources.$sourceName
            $sourceHtml += "<tr><td>$(ConvertTo-HtmlText $sourceName)</td><td>$(ConvertTo-HtmlText $source.Status)</td><td>$(ConvertTo-HtmlText $source.Detail)</td></tr>`n"
        }
    }
    $detectionHtml = ""
    foreach ($detection in @($data.Detections.Items)) {
        $resources = @($detection.Resources | ForEach-Object { ConvertTo-HtmlText $_ }) -join "<br>"
        $detectionHtml += "<tr><td>$(ConvertTo-HtmlText $detection.DetectedAt)</td><td>$(ConvertTo-HtmlText $detection.ThreatName)</td><td>$(ConvertTo-HtmlText $detection.ThreatId)</td><td>$(ConvertTo-HtmlText $detection.ActionSuccess)</td><td>$resources</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($detectionHtml)) {
        $detectionHtml = "<tr><td colspan='5'>Sin detecciones devueltas por la consulta (no es prueba de equipo limpio).</td></tr>"
    }

    return @"
<div class="vt-status vt-warn">Consulta Defender: <b>$status</b>. Los datos de servicio por si solos no garantizan proteccion efectiva.</div>
<div class="table-scroll"><table class="scoring-table"><thead><tr><th>Comprobacion</th><th>Valor</th></tr></thead><tbody>$rows</tbody></table></div>
<div class="section-title" style="margin-top:12px">Exclusiones configuradas · no implican malicia por si solas $(Get-InfoIconHtml 'Rutas, procesos o extensiones que Microsoft Defender deja fuera de algunas comprobaciones. Pueden tener una razon administrativa o de compatibilidad; revisalas con su contexto.')</div>
<ul>$exclusionHtml</ul>
<div class="section-title" style="margin-top:12px">Disponibilidad de fuentes Defender $(Get-InfoIconHtml 'Muestra si Windows permitio consultar el servicio, las preferencias y los eventos. Una fuente no disponible no significa que Defender este desactivado.')</div>
<div class="table-scroll"><table class="scoring-table"><thead><tr><th>Fuente</th><th>Estado</th><th>Detalle</th></tr></thead><tbody>$sourceHtml</tbody></table></div>
<div class="section-title" style="margin-top:12px">Detecciones recientes $(Get-InfoIconHtml 'Historial local de detecciones devuelto por Defender dentro del periodo consultado. La ausencia de filas no demuestra que nunca hubiera detecciones.')</div>
<div class="table-scroll"><table class="scoring-table"><thead><tr><th>Fecha</th><th>Deteccion</th><th>ID</th><th>Accion correcta</th><th>Recursos</th></tr></thead><tbody>$detectionHtml</tbody></table></div>
"@
}

function Build-TimelineHtml {
    param(
        [object]$StatusDocument,
        [object[]]$Events,
        [string[]]$ReadErrors
    )

    $sourceHtml = ""
    if ($StatusDocument.Available) {
        foreach ($source in @($StatusDocument.Data.Sources)) {
            $sourceHtml += "<tr><td>$(ConvertTo-HtmlText $source.Channel)</td><td>$(ConvertTo-HtmlText $source.Status)</td><td>$(ConvertTo-HtmlText $source.Count)</td><td>$(ConvertTo-HtmlText $source.Detail)</td></tr>`n"
        }
    }
    else {
        $sourceHtml = "<tr><td colspan='4'>$(ConvertTo-HtmlText $StatusDocument.Error)</td></tr>"
    }
    foreach ($errorMessage in $ReadErrors) {
        $sourceHtml += "<tr><td>eventos_cronologia.jsonl</td><td>error</td><td>-</td><td>$(ConvertTo-HtmlText $errorMessage)</td></tr>`n"
    }

    $eventHtml = ""
    foreach ($event in $Events) {
        $eventHtml += "<tr><td>$(ConvertTo-HtmlText $event.Timestamp)</td><td>$(ConvertTo-HtmlText $event.Category)</td><td>$(ConvertTo-HtmlText $event.Provider)</td><td>$(ConvertTo-HtmlText $event.EventId)</td><td>$(ConvertTo-HtmlText $event.User)</td><td>$(ConvertTo-HtmlText $event.Summary)</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($eventHtml)) {
        $eventHtml = "<tr><td colspan='6'>No hay eventos recuperados. Consulta el estado de cada canal; esto no demuestra ausencia de actividad.</td></tr>"
    }

    return @"
<div class="score-sub">Ventana: $(ConvertTo-HtmlText $StatusDocument.Data.Since) · limite: $(ConvertTo-HtmlText $StatusDocument.Data.MaximumEvents). El mensaje original del evento y sus argumentos no se incluyen.</div>
<details class="task-details"><summary>Estado de fuentes de eventos $(Get-InfoIconHtml 'Indica que registros de Windows se pudieron consultar, cuantos eventos se leyeron y si hubo restricciones. Los canales dependen de la version y configuracion del equipo.')</summary><div class="table-scroll"><table class="scoring-table"><thead><tr><th>Canal</th><th>Estado</th><th>Eventos</th><th>Detalle</th></tr></thead><tbody>$sourceHtml</tbody></table></div></details>
<details class="task-details"><summary>Cronologia · $($Events.Count) eventos (orden ascendente) $(Get-InfoIconHtml 'Eventos locales seleccionados y ordenados por fecha para facilitar una revision temporal. Se muestra un resumen normalizado, no el mensaje original completo.')</summary><div class="table-scroll"><table class="scoring-table"><thead><tr><th>Fecha</th><th>Categoria</th><th>Proveedor</th><th>ID</th><th>Usuario/SID</th><th>Resumen normalizado</th></tr></thead><tbody>$eventHtml</tbody></table></div></details>
"@
}

function Build-HistoryHtml {
    param([object]$Document)

    if (-not $Document.Available) {
        return "<div class='vt-status vt-warn'>Resumen de historial no disponible: $(ConvertTo-HtmlText $Document.Error)</div>"
    }
    $data = $Document.Data
    $sourceRows = ""
    $indicatorRows = ""
    $rawDetails = ""
    foreach ($source in @($data.Sources)) {
        $sourceRows += "<tr><td>$(ConvertTo-HtmlText $source.Source)</td><td>$(ConvertTo-HtmlText $source.User)</td><td>$(ConvertTo-HtmlText $source.Status)</td><td>$(ConvertTo-HtmlText $source.LinesAnalyzed)/$(ConvertTo-HtmlText $source.LastN)</td><td>$(ConvertTo-HtmlText $source.CollectedAt)</td><td>$(if ($source.SourceTimestampsAvailable) { 'disponibles' } else { 'no disponibles en PSReadLine' })</td></tr>`n"
        foreach ($indicator in @($source.Indicators)) {
            $lineNumbers = @($indicator.Lines) -join ", "
            $indicatorRows += "<tr><td>$(ConvertTo-HtmlText $indicator.Category)</td><td>$(ConvertTo-HtmlText $lineNumbers)</td><td>$(ConvertTo-HtmlText $indicator.Summary)</td></tr>`n"
        }
        foreach ($rawLine in @($source.RawLines)) {
            $rawDetails += "$(ConvertTo-HtmlText ('[' + $rawLine.Line + '] ' + $rawLine.Text))`n"
        }
    }
    if ([string]::IsNullOrWhiteSpace($indicatorRows)) {
        $indicatorRows = "<tr><td colspan='3'>No se encontraron patrones combinados que requieran revision en las lineas revisadas. No es una garantia de ausencia de actividad.</td></tr>"
    }
    $privacyState = if ($data.PrivacyMode) { "Activada; contenido crudo omitido." } else { "Desactivada explicitamente; contenido con redaccion basica disponible." }
    if ([string]::IsNullOrWhiteSpace($rawDetails)) {
        $rawHtml = ""
    }
    else {
        $rawHtml = "<details class='task-details'><summary>Lineas revisadas (modo privacidad desactivado)</summary><pre class='log-viewer'>$rawDetails</pre></details>"
    }

    return @"
<div class="vt-status $(if ($data.PrivacyMode) { 'vt-ok' } else { 'vt-warn' })">Privacidad del historial: <b>$(ConvertTo-HtmlText $privacyState)</b> No se ejecuta ningun comando del historial.</div>
<div class="table-scroll"><table class="scoring-table"><thead><tr><th>Fuente</th><th>Usuario</th><th>Estado</th><th>Lineas revisadas</th><th>Recopilado</th><th>Fechas de comandos</th></tr></thead><tbody>$sourceRows</tbody></table></div>
<div class="section-title" style="margin-top:12px">Indicadores para revision manual · no generan puntuacion $(Get-InfoIconHtml 'Patrones de texto que merecen comprobacion humana; no ejecutan el historial ni identifican malware por si solos.')</div>
<div class="table-scroll"><table class="scoring-table"><thead><tr><th>Indicador</th><th>Lineas en ventana</th><th>Motivo</th></tr></thead><tbody>$indicatorRows</tbody></table></div>
$rawHtml
"@
}

function Build-P2PersistenceHtml {
    param([object]$Document)

    if (-not $Document.Available) {
        return "<div class='vt-status vt-warn'>Inventario P2 no disponible: $(ConvertTo-HtmlText $Document.Error)</div>"
    }
    $data = $Document.Data
    $summary = @(
        "Servicios: $(@($data.Services.Items).Count)",
        "Drivers: $(@($data.Drivers.Items).Count)",
        "Autoarranques: $(@($data.Autoruns.Items).Count)",
        "Tareas: $($data.Tasks.TotalTasks)",
        "Acciones de tareas inventariadas: $($data.Tasks.TotalActions)",
        "Acciones de tareas puntuadas: $($data.Tasks.ScoredActions)",
        "Trabajos BITS: $(@($data.Bits.Items).Count)"
    ) -join " · "
    $summaryHtml = "<div class='vt-status vt-warn'>Estado del inventario: <b>$(ConvertTo-HtmlText $data.Status)</b>. $([System.Web.HttpUtility]::HtmlEncode($summary)). Las excepciones locales son anotaciones; no ocultan entradas ni eliminan puntos.</div>"

    $serviceRows = ""
    foreach ($item in @($data.Services.Items)) {
        $events = @($item.RelatedEvents | ForEach-Object {
            "$(ConvertTo-HtmlText $_.Timestamp) · ID $(ConvertTo-HtmlText $_.EventId) · $(ConvertTo-HtmlText $_.Summary)"
        }) -join "<br>"
        $aclEvidence = "Archivo ($($item.FileAcl.Status), propietario=$($item.FileAcl.Owner)): " + (@($item.FileAcl.Rules | ForEach-Object { "$($_.Identity) $($_.Type) $($_.Rights) heredada=$($_.Inherited)" }) -join "; ") + " | Carpeta ($($item.DirectoryAcl.Status), propietario=$($item.DirectoryAcl.Owner)): " + (@($item.DirectoryAcl.Rules | ForEach-Object { "$($_.Identity) $($_.Type) $($_.Rights) heredada=$($_.Inherited)" }) -join "; ")
        $serviceRows += "<tr><td>$(ConvertTo-HtmlText $item.Name)<br>$(ConvertTo-HtmlText $item.DisplayName)</td><td>$(ConvertTo-HtmlText $item.State) / $(ConvertTo-HtmlText $item.StartMode)<br>$(ConvertTo-HtmlText $item.Account) · PID $(ConvertTo-HtmlText $item.ProcessId)</td><td>$(ConvertTo-HtmlText $item.Command)<br>Args: $(ConvertTo-HtmlText $item.Arguments)<br>Destino: $(ConvertTo-HtmlText $item.Target)<br>Ruta: $(ConvertTo-HtmlText $item.PathStatus) $(ConvertTo-HtmlText $item.PathError)</td><td>$(ConvertTo-HtmlText $item.SignatureStatus)<br>$(ConvertTo-HtmlText $item.Signer)<br>SHA256: $(ConvertTo-HtmlText $item.SHA256) · $(ConvertTo-HtmlText $item.HashStatus) $(ConvertTo-HtmlText $item.HashError)</td><td>Escritura potencial: $(ConvertTo-HtmlText $item.PotentiallyWritable)<br>$(ConvertTo-HtmlText $aclEvidence)<br>Ruta no entrecomillada: $(ConvertTo-HtmlText $item.UnquotedPathWithSpaces)</td><td>$events</td><td>$(if ($item.Exception) { ConvertTo-HtmlText $item.Exception.Reason } else { "—" })</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($serviceRows)) { $serviceRows = "<tr><td colspan='7'>No hay servicios recuperados o la fuente no estuvo disponible.</td></tr>" }
    $unmatchedRows = ""
    foreach ($event in @($data.Services.UnmatchedChangeEvents)) {
        $unmatchedRows += "<tr><td>$(ConvertTo-HtmlText $event.Timestamp)</td><td>$(ConvertTo-HtmlText $event.EventId)</td><td>$(ConvertTo-HtmlText $event.Subject)</td><td>$(ConvertTo-HtmlText $event.Summary)</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($unmatchedRows)) { $unmatchedRows = "<tr><td colspan='4'>No hay eventos de cambios de servicio sin coincidencia en el inventario actual.</td></tr>" }
    $servicesHtml = "<details class='task-details'><summary>Servicios y eventos de cambios · $(@($data.Services.Items).Count) · estado $(ConvertTo-HtmlText $data.Services.Status) $(Get-InfoIconHtml 'Un servicio es un programa que Windows puede iniciar automaticamente o mantener en segundo plano. Se revisan ruta, cuenta, firma y permisos; los eventos 7040/7045 pueden señalar cambios recientes.')</summary><div class='score-sub'>Las ACL se presentan como evidencia de permisos potenciales; no equivalen a un calculo completo de acceso efectivo.</div><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Servicio</th><th>Estado / inicio / cuenta</th><th>Comando y destino</th><th>Firma / hash</th><th>ACL / ruta</th><th>Eventos System 7040/7045 correlacionados</th><th>Excepcion local</th></tr></thead><tbody>$serviceRows</tbody></table></div><details class='task-details'><summary>Cambios de servicio sin coincidencia · $(@($data.Services.UnmatchedChangeEvents).Count) $(Get-InfoIconHtml 'Eventos que registran instalacion o cambio de un servicio, pero que no se pudieron asociar con el inventario actual. Puede ser un servicio eliminado o un nombre que no se obtuvo del evento.')</summary><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Fecha</th><th>ID</th><th>Servicio</th><th>Resumen</th></tr></thead><tbody>$unmatchedRows</tbody></table></div></details></details>"

    $driverRows = ""
    foreach ($item in @($data.Drivers.Items)) {
        $aclEvidence = "Archivo: " + (@($item.FileAcl.Rules | ForEach-Object { "$($_.Identity) $($_.Type) $($_.Rights)" }) -join "; ") + " | Carpeta: " + (@($item.DirectoryAcl.Rules | ForEach-Object { "$($_.Identity) $($_.Type) $($_.Rights)" }) -join "; ")
        $driverRows += "<tr><td>$(ConvertTo-HtmlText $item.Name)</td><td>Cargado: $(ConvertTo-HtmlText $item.Loaded)<br>Estado: $(ConvertTo-HtmlText $item.State)<br>Inicio: $(ConvertTo-HtmlText $item.StartMode)<br>Tipo: $(ConvertTo-HtmlText $item.ServiceType)</td><td>$(ConvertTo-HtmlText $item.Command)<br>$(ConvertTo-HtmlText $item.Target)<br>Ruta: $(ConvertTo-HtmlText $item.PathStatus) $(ConvertTo-HtmlText $item.PathError)</td><td>$(ConvertTo-HtmlText $item.SignatureStatus)<br>$(ConvertTo-HtmlText $item.Signer)<br>SHA256: $(ConvertTo-HtmlText $item.SHA256) · $(ConvertTo-HtmlText $item.HashStatus) $(ConvertTo-HtmlText $item.HashError)</td><td>Escritura potencial: $(ConvertTo-HtmlText $item.PotentiallyWritable)<br>$(ConvertTo-HtmlText $aclEvidence)<br>Ruta no entrecomillada: $(ConvertTo-HtmlText $item.UnquotedPathWithSpaces)</td><td>$(if ($item.Exception) { ConvertTo-HtmlText $item.Exception.Reason } else { "—" })</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($driverRows)) { $driverRows = "<tr><td colspan='6'>No hay drivers recuperados o la fuente no estuvo disponible.</td></tr>" }
    $driversHtml = "<details class='task-details'><summary>Drivers · $(@($data.Drivers.Items).Count) $(Get-InfoIconHtml 'Los drivers permiten que Windows interactue con hardware y componentes de bajo nivel. Se comparan estado de carga, inicio, ruta, firma y permisos; un driver de terceros no es malicioso por estar fuera de Windows.')</summary><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Driver</th><th>Carga / inicio</th><th>Comando y ruta</th><th>Firma / editor / hash</th><th>ACL / entrecomillado</th><th>Excepcion local</th></tr></thead><tbody>$driverRows</tbody></table></div><p class='score-sub'>Una ruta fuera de System32/SysWOW64 no se trata por si sola como maliciosa; se presenta junto con firma y permisos.</p></details>"

    $autorunRows = ""
    foreach ($item in @($data.Autoruns.Items)) {
        $resolvedTarget = if ($item.ReferencedTarget) { $item.ReferencedTarget } else { $item.Target }
        $aclEvidence = "Archivo: " + (@($item.FileAcl.Rules | ForEach-Object { "$($_.Identity) $($_.Type) $($_.Rights)" }) -join "; ") + " | Carpeta: " + (@($item.DirectoryAcl.Rules | ForEach-Object { "$($_.Identity) $($_.Type) $($_.Rights)" }) -join "; ")
        $autorunRows += "<tr><td>$(ConvertTo-HtmlText $item.Name)<br>$(ConvertTo-HtmlText $item.Scope)</td><td>$(ConvertTo-HtmlText $item.Origin)<br>Contexto: $(ConvertTo-HtmlText $item.UserContext)</td><td>$(ConvertTo-HtmlText $item.Command)<br>Args: $(ConvertTo-HtmlText $item.Arguments)<br>Destino resuelto: $(ConvertTo-HtmlText $resolvedTarget)<br>Ruta: $(ConvertTo-HtmlText $item.PathStatus) $(ConvertTo-HtmlText $item.PathError)</td><td>$(ConvertTo-HtmlText $item.SignatureStatus)<br>$(ConvertTo-HtmlText $item.Signer)<br>SHA256: $(ConvertTo-HtmlText $item.SHA256) · $(ConvertTo-HtmlText $item.HashStatus) $(ConvertTo-HtmlText $item.HashError)</td><td>Escritura potencial: $(ConvertTo-HtmlText $item.PotentiallyWritable)<br>Existe: $(ConvertTo-HtmlText $item.Exists)<br>$(ConvertTo-HtmlText $aclEvidence)<br>Ruta no entrecomillada: $(ConvertTo-HtmlText $item.UnquotedPathWithSpaces)</td><td>$(if ($item.Exception) { ConvertTo-HtmlText $item.Exception.Reason } else { "—" })</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($autorunRows)) { $autorunRows = "<tr><td colspan='6'>No se recuperaron entradas de estas ubicaciones; revisa el estado de las fuentes.</td></tr>" }
    $autorunsHtml = "<details class='task-details'><summary>Registro y carpetas Startup · $(@($data.Autoruns.Items).Count) entradas $(Get-InfoIconHtml 'Son lugares donde Windows puede iniciar programas al arrancar o al iniciar sesion, incluidos algunos valores del Registro y accesos directos. El inventario no ejecuta esos programas.')</summary><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Entrada</th><th>Origen / contexto</th><th>Comando / argumentos / destino</th><th>Firma / editor / hash</th><th>ACL / estado de ruta</th><th>Excepcion local</th></tr></thead><tbody>$autorunRows</tbody></table></div>"
    $sourceRows = ""
    foreach ($source in @($data.Autoruns.Sources)) {
        $sourceRows += "<tr><td>$(ConvertTo-HtmlText $source.Source)</td><td>$(ConvertTo-HtmlText $source.Status)</td><td>$(ConvertTo-HtmlText $source.Detail)</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($sourceRows)) { $sourceRows = "<tr><td colspan='3'>No se devolvio el estado de las fuentes.</td></tr>" }
    $autorunsHtml += "<details class='task-details'><summary>Disponibilidad de ubicaciones $(Get-InfoIconHtml 'Cada fila es una ubicacion consultada. No existe significa que la clave o carpeta no esta presente; error o parcial indica que no se pudo revisar completamente.')</summary><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Ubicacion</th><th>Estado</th><th>Detalle</th></tr></thead><tbody>$sourceRows</tbody></table></div></details></details>"

    $wmiRows = ""
    foreach ($item in @($data.Wmi.Consumers)) {
        $scriptEvidence = if ($item.ScriptTextPresent) { "Script inline · $($item.ScriptTextLength) chars · SHA256=$(ConvertTo-HtmlText $item.ScriptSHA256) · $(ConvertTo-HtmlText $item.ScriptTextSummary)" } else { "No aplica" }
        $wmiRows += "<tr><td>$(ConvertTo-HtmlText $item.Name)<br>$(ConvertTo-HtmlText $item.Type)<br>$(ConvertTo-HtmlText $scriptEvidence)</td><td>$(ConvertTo-HtmlText ($item.BoundFilters -join ', '))</td><td>$(ConvertTo-HtmlText $item.Command)<br>Args: $(ConvertTo-HtmlText $item.Arguments)<br>Host: $(ConvertTo-HtmlText $item.HostTarget)<br>Destino: $(ConvertTo-HtmlText $item.Target)</td><td>$(ConvertTo-HtmlText $item.SignatureStatus)<br>$(ConvertTo-HtmlText $item.Signer)<br>SHA256: $(ConvertTo-HtmlText $item.SHA256) · $(ConvertTo-HtmlText $item.HashStatus) $(ConvertTo-HtmlText $item.HashError)</td><td>$(ConvertTo-HtmlText ($item.ReviewReasons -join '; '))</td><td>$(if ($item.Exception) { ConvertTo-HtmlText $item.Exception.Reason } else { "—" })</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($wmiRows)) { $wmiRows = "<tr><td colspan='6'>No hay consumidores WMI recuperados. Verifica los estados de las fuentes.</td></tr>" }
    $wmiSourceRows = ""
    foreach ($source in @($data.Wmi.Sources)) {
        $wmiSourceRows += "<tr><td>$(ConvertTo-HtmlText $source.Source)</td><td>$(ConvertTo-HtmlText $source.Status)</td><td>$(ConvertTo-HtmlText $source.Count)</td><td>$(ConvertTo-HtmlText $source.Error)</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($wmiSourceRows)) { $wmiSourceRows = "<tr><td colspan='4'>Estado de fuente no disponible.</td></tr>" }
    $wmiHtml = "<div class='score-sub'>WMI: $(ConvertTo-HtmlText $data.Wmi.Status). $(ConvertTo-HtmlText $data.Wmi.Baseline) Los filtros, consumidores y bindings se evalúan conjuntamente; el numero de objetos por si solo no suma puntos.</div><details class='task-details'><summary>Consumidores, relaciones y evidencia $(Get-InfoIconHtml 'WMI es una tecnologia de Windows que permite reaccionar a eventos del sistema. Un filtro define cuando se activa, un consumidor que hace y un binding los conecta. La relacion conjunta ayuda a distinguir configuraciones conocidas de otras que requieren revision.')</summary><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Consumidor</th><th>Filtros vinculados</th><th>Comando / destino</th><th>Firma / hash</th><th>Motivos de revision</th><th>Excepcion local</th></tr></thead><tbody>$wmiRows</tbody></table></div></details><details class='task-details'><summary>Fuentes WMI consultadas $(Get-InfoIconHtml 'Cada fuente es una clase de objetos WMI leida: filtros (condiciones), consumidores (acciones) y bindings (relaciones). Se cuentan para mostrar cobertura; el numero de objetos por si solo no indica una amenaza. Error/no disponible significa que esa clase no se pudo inspeccionar.')</summary><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Clase</th><th>Estado</th><th>Objetos</th><th>Error</th></tr></thead><tbody>$wmiSourceRows</tbody></table></div></details>"

    $taskRows = ""
    foreach ($item in @($data.Tasks.Items | Where-Object { $_.Scored })) {
        $taskRows += "<tr><td>$(ConvertTo-HtmlText $item.Name)<br>$(ConvertTo-HtmlText $item.State) / $(ConvertTo-HtmlText $item.Frequency)<br>Ultima: $(ConvertTo-HtmlText $item.LastRun) · Proxima: $(ConvertTo-HtmlText $item.NextRun)</td><td>$(ConvertTo-HtmlText $item.Execute)<br>Args: $(ConvertTo-HtmlText $item.Arguments)<br>Destino: $(ConvertTo-HtmlText $item.Target)</td><td>$(ConvertTo-HtmlText $item.SignatureStatus)<br>$(ConvertTo-HtmlText $item.Signer)<br>SHA256: $(ConvertTo-HtmlText $item.SHA256)</td><td>$(ConvertTo-HtmlText ($item.ScoreReasons -join '; '))</td><td>$(if ($item.Exception) { ConvertTo-HtmlText $item.Exception.Reason } else { "—" })</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($taskRows)) { $taskRows = "<tr><td colspan='5'>No hay acciones de tareas que hayan sumado puntos; el inventario completo se conserva en el log del Modulo 2.</td></tr>" }
    $tasksHtml = "<details class='task-details'><summary>Acciones de tareas con puntuacion · $(@($data.Tasks.Items | Where-Object { $_.Scored }).Count) $(Get-InfoIconHtml 'Las tareas programadas ejecutan acciones en horarios o eventos concretos. Esta tabla muestra solo las acciones que aportaron puntos; el inventario completo y las acciones sin puntos permanecen en el log.')</summary><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Tarea / frecuencia / ejecucion</th><th>Comando / destino</th><th>Firma / editor / hash</th><th>Motivo puntuado</th><th>Excepcion local</th></tr></thead><tbody>$taskRows</tbody></table></div></details>"

    $bitsRows = ""
    foreach ($item in @($data.Bits.Items)) {
        $bitsRows += "<tr><td>$(ConvertTo-HtmlText $item.Name)<br>$(ConvertTo-HtmlText $item.JobId)</td><td>$(ConvertTo-HtmlText $item.State)<br>$(ConvertTo-HtmlText $item.Owner)</td><td>$(ConvertTo-HtmlText $item.RemoteName)</td><td>$(ConvertTo-HtmlText $item.LocalName)<br>Ruta: $(ConvertTo-HtmlText $item.LocalPathStatus)<br>$(ConvertTo-HtmlText $item.LocalSignatureStatus) · $(ConvertTo-HtmlText $item.LocalSigner)<br>SHA256: $(ConvertTo-HtmlText $item.LocalSHA256)</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($bitsRows)) { $bitsRows = "<tr><td colspan='4'>No se devolvieron trabajos BITS (estado: $(ConvertTo-HtmlText $data.Bits.Status)). $(ConvertTo-HtmlText $data.Bits.Error)</td></tr>" }
    $bitsHtml = "<details class='task-details'><summary>Trabajos BITS · $(@($data.Bits.Items).Count) $(Get-InfoIconHtml 'BITS es el servicio de Windows que transfiere archivos en segundo plano. Se muestran trabajos, origen y destino para que el analista pueda reconocer descargas inesperadas; su presencia no es maliciosa por si misma.')</summary><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Trabajo</th><th>Estado / propietario</th><th>Origen remoto</th><th>Destino local / firma</th></tr></thead><tbody>$bitsRows</tbody></table></div></details>"

    $exceptionRows = ""
    foreach ($item in @($data.Exceptions.Entries)) {
        $exceptionRows += "<tr><td>$(ConvertTo-HtmlText $item.Scope)</td><td>$(ConvertTo-HtmlText $item.Match)</td><td>$(ConvertTo-HtmlText $item.Reason)</td><td>$(ConvertTo-HtmlText $item.CreatedAt)</td><td>$(ConvertTo-HtmlText $item.ExpiresAt)</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($exceptionRows)) { $exceptionRows = "<tr><td colspan='5'>No hay excepciones locales configuradas.</td></tr>" }
    foreach ($errorMessage in @($data.Exceptions.Errors)) {
        $exceptionRows += "<tr><td colspan='5' class='empty-row'>Error de excepciones: $(ConvertTo-HtmlText $errorMessage)</td></tr>`n"
    }
    $exceptionHtml = "<details class='task-details'><summary>Excepciones locales · $(ConvertTo-HtmlText $data.Exceptions.Status) $(Get-InfoIconHtml 'Notas locales que ayudan a explicar un elemento conocido. No lo eliminan del informe ni anulan los puntos; incluyen el motivo, fecha y alcance para que se puedan revisar.')</summary><div class='score-sub'>Ruta: $(ConvertTo-HtmlText $data.Exceptions.Path). Una coincidencia se registra como contexto, pero no oculta ni elimina hallazgos o puntos.</div><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Alcance</th><th>Coincidencia exacta</th><th>Motivo</th><th>Creada</th><th>Expira</th></tr></thead><tbody>$exceptionRows</tbody></table></div></details>"

    return "$summaryHtml$servicesHtml$driversHtml$autorunsHtml$wmiHtml$tasksHtml$bitsHtml$exceptionHtml"
}

function Build-P3NetworkHtml {
    param([object]$Document)

    if (-not $Document.Available) {
        return "<div class='vt-status vt-warn'>Inventario de red P3 no disponible: $(ConvertTo-HtmlText $Document.Error)</div>"
    }
    $data = $Document.Data
    $summary = "TCP escuchando/establecido: $(@($data.TcpEndpoints).Count) · UDP: $(@($data.UdpEndpoints).Count) · DNS: $(@($data.DnsEntries).Count) · HOSTS: $(@($data.HostsEntries).Count) · Rutas: $(@($data.Routes).Count) · Reglas Firewall: $(@($data.Firewall.Rules).Count)"
    $summaryHtml = "<div class='vt-status vt-warn'>Estado del inventario de red: <b>$(ConvertTo-HtmlText $data.Status)</b>. $(ConvertTo-HtmlText $summary) La recopilacion es local y no escanea otros equipos.</div>"

    $tcpRows = ""
    foreach ($item in @($data.TcpEndpoints)) {
        $remoteEndpoint = if ([string]::IsNullOrWhiteSpace([string]$item.RemoteAddress)) {
            "No aplica (escuchando)"
        }
        else {
            "$(ConvertTo-HtmlText $item.RemoteAddress):$(ConvertTo-HtmlText $item.RemotePort)<br>$(ConvertTo-HtmlText $item.RemoteFamily) · $(ConvertTo-HtmlText $item.RemoteScope)"
        }
        $tcpRows += "<tr><td>$(ConvertTo-HtmlText $item.State)</td><td>$(ConvertTo-HtmlText $item.LocalAddress):$(ConvertTo-HtmlText $item.LocalPort)<br>$(ConvertTo-HtmlText $item.LocalFamily) · $(ConvertTo-HtmlText $item.LocalScope)</td><td>$remoteEndpoint</td><td>$(ConvertTo-HtmlText $item.ProcessId) · $(ConvertTo-HtmlText $item.ProcessName)<br>$(ConvertTo-HtmlText $item.ProcessPath)<br>Ruta: $(ConvertTo-HtmlText $item.PathStatus)</td><td>$(ConvertTo-HtmlText $item.SignatureStatus)<br>$(ConvertTo-HtmlText $item.Signer)<br>$(ConvertTo-HtmlText $item.SignatureError)</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($tcpRows)) { $tcpRows = "<tr><td colspan='5'>Sin conexiones TCP devueltas por la fuente; revisa su estado abajo.</td></tr>" }
    $tcpHtml = "<details class='task-details'><summary>Conexiones TCP · $(@($data.TcpEndpoints).Count) $(Get-InfoIconHtml 'Muestra los puertos TCP locales en escucha y las conexiones establecidas, incluyendo el extremo remoto y el proceso propietario cuando Windows permite identificarlo. Un puerto en escucha no implica por si solo actividad maliciosa.')</summary><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Estado</th><th>Direccion / puerto local</th><th>Direccion / puerto remoto</th><th>PID / proceso / ruta</th><th>Firma / editor</th></tr></thead><tbody>$tcpRows</tbody></table></div></details>"

    $udpRows = ""
    foreach ($item in @($data.UdpEndpoints)) {
        $udpRows += "<tr><td>$(ConvertTo-HtmlText $item.LocalAddress):$(ConvertTo-HtmlText $item.LocalPort)<br>$(ConvertTo-HtmlText $item.LocalFamily) · $(ConvertTo-HtmlText $item.LocalScope)</td><td>$(ConvertTo-HtmlText $item.ProcessId) · $(ConvertTo-HtmlText $item.ProcessName)<br>$(ConvertTo-HtmlText $item.ProcessPath)<br>Ruta: $(ConvertTo-HtmlText $item.PathStatus)</td><td>$(ConvertTo-HtmlText $item.SignatureStatus)<br>$(ConvertTo-HtmlText $item.Signer)<br>$(ConvertTo-HtmlText $item.SignatureError)</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($udpRows)) { $udpRows = "<tr><td colspan='3'>Sin endpoints UDP devueltos por la fuente; revisa su estado abajo.</td></tr>" }
    $udpHtml = "<details class='task-details'><summary>Endpoints UDP · $(@($data.UdpEndpoints).Count) $(Get-InfoIconHtml 'UDP no mantiene una sesion como TCP. Aqui se muestran direcciones y puertos locales donde un proceso puede recibir datagramas; no se infiere un destino remoto.')</summary><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Direccion / puerto local</th><th>PID / proceso / ruta</th><th>Firma / editor</th></tr></thead><tbody>$udpRows</tbody></table></div></details>"

    $dnsRows = ""
    foreach ($item in @($data.DnsEntries)) {
        $dnsRows += "<tr><td>$(ConvertTo-HtmlText $item.RecordName)</td><td>$(ConvertTo-HtmlText $item.RecordType)</td><td>$(ConvertTo-HtmlText $item.Data)<br>$(ConvertTo-HtmlText $item.AddressClass)</td><td>$(ConvertTo-HtmlText $item.TimeToLive)</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($dnsRows)) { $dnsRows = "<tr><td colspan='4'>La fuente no devolvio entradas; consulta el estado de la cache DNS.</td></tr>" }
    $dnsHtml = "<details class='task-details'><summary>Cache DNS local · $(@($data.DnsEntries).Count) $(Get-InfoIconHtml 'Son respuestas DNS que Windows conserva temporalmente tras resolver nombres. No equivalen a conexiones activas ni prueban que un dominio sea malicioso.')</summary><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Nombre</th><th>Tipo</th><th>Dato / clasificacion</th><th>TTL</th></tr></thead><tbody>$dnsRows</tbody></table></div></details>"

    $hostsRows = ""
    foreach ($item in @($data.HostsEntries)) {
        $hostsRows += "<tr><td>$(ConvertTo-HtmlText $item.Line)</td><td>$(ConvertTo-HtmlText $item.Address)<br>$(ConvertTo-HtmlText $item.Family) · $(ConvertTo-HtmlText $item.Class)</td><td>$(ConvertTo-HtmlText ($item.Hostnames -join ', '))</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($hostsRows)) { $hostsRows = "<tr><td colspan='3'>No se recuperaron asignaciones activas del archivo HOSTS.</td></tr>" }
    $hostsHtml = "<details class='task-details'><summary>Archivo HOSTS · $(@($data.HostsEntries).Count) $(Get-InfoIconHtml 'HOSTS es un archivo local que puede asociar nombres de dominio con direcciones IP y prevalecer sobre DNS. Se muestran solo las lineas activas interpretables; una entrada no es maliciosa automaticamente.')</summary><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Linea</th><th>Direccion / clasificacion</th><th>Nombres asociados</th></tr></thead><tbody>$hostsRows</tbody></table></div></details>"

    $proxyRows = ""
    foreach ($item in @($data.Proxies)) {
        $proxyRows += "<tr><td>$(ConvertTo-HtmlText $item.Source)</td><td>$(ConvertTo-HtmlText $item.Status)<br>$(ConvertTo-HtmlText $item.Enabled)</td><td>$(ConvertTo-HtmlText $item.Server)<br>$(ConvertTo-HtmlText $item.AutoConfigUrl)<br>$(ConvertTo-HtmlText $item.Detail)</td><td>$(ConvertTo-HtmlText $item.AutoDetect)<br>$(ConvertTo-HtmlText $item.BypassList)</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($proxyRows)) { $proxyRows = "<tr><td colspan='4'>No se recupero la configuracion de proxy.</td></tr>" }
    $proxyHtml = "<details class='task-details'><summary>Proxies de usuario y sistema · $(@($data.Proxies).Count) $(Get-InfoIconHtml 'Un proxy reenvia parte del trafico web a otro servidor. Se consulta la configuracion del usuario y WinHTTP del sistema; tener proxy configurado no es sospechoso por si mismo.')</summary><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Origen</th><th>Estado / habilitado</th><th>Servidor / PAC / detalle</th><th>Deteccion automatica / excepciones</th></tr></thead><tbody>$proxyRows</tbody></table></div></details>"

    $routeRows = ""
    foreach ($item in @($data.Routes)) {
        $routeRows += "<tr><td>$(ConvertTo-HtmlText $item.DestinationPrefix)</td><td>$(ConvertTo-HtmlText $item.NextHop)<br>$(ConvertTo-HtmlText $item.NextHopClass)</td><td>$(ConvertTo-HtmlText $item.InterfaceAlias) · $(ConvertTo-HtmlText $item.InterfaceIndex)</td><td>$(ConvertTo-HtmlText $item.RouteMetric)<br>$(ConvertTo-HtmlText $item.Protocol) · $(ConvertTo-HtmlText $item.PolicyStore)</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($routeRows)) { $routeRows = "<tr><td colspan='4'>No se recuperaron rutas; revisa el estado de la fuente.</td></tr>" }
    $routesHtml = "<details class='task-details'><summary>Rutas de red locales · $(@($data.Routes).Count) $(Get-InfoIconHtml 'La tabla de rutas indica por que interfaz y siguiente salto Windows enviaria el trafico para distintos destinos. No prueba que haya trafico circulando.')</summary><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Destino</th><th>Siguiente salto</th><th>Interfaz</th><th>Metrica / origen</th></tr></thead><tbody>$routeRows</tbody></table></div></details>"

    $profileRows = ""
    foreach ($item in @($data.Firewall.Profiles)) {
        $profileRows += "<tr><td>$(ConvertTo-HtmlText $item.Name)</td><td>$(ConvertTo-HtmlText $item.Enabled)</td><td>$(ConvertTo-HtmlText $item.DefaultInboundAction)</td><td>$(ConvertTo-HtmlText $item.DefaultOutboundAction)</td><td>$(ConvertTo-HtmlText $item.PolicyStoreSourceType)</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($profileRows)) { $profileRows = "<tr><td colspan='5'>No se recuperaron perfiles; consulta el estado de Firewall.</td></tr>" }
    $firewallRuleRows = ""
    foreach ($item in @($data.Firewall.Rules)) {
        $firewallRuleRows += "<tr><td>$(ConvertTo-HtmlText $item.Name)<br>Habilitada: $(ConvertTo-HtmlText $item.Enabled)<br>$(ConvertTo-HtmlText $item.PolicyStoreSource) · $(ConvertTo-HtmlText $item.PolicyStoreSourceType)</td><td>$(ConvertTo-HtmlText $item.Profile)<br>$(ConvertTo-HtmlText $item.Direction) · $(ConvertTo-HtmlText $item.Action)</td><td>$(ConvertTo-HtmlText ($item.Applications -join ', '))</td><td>$(ConvertTo-HtmlText ($item.Protocols -join ', '))<br>Local: $(ConvertTo-HtmlText ($item.LocalPorts -join ', '))<br>Remoto: $(ConvertTo-HtmlText ($item.RemotePorts -join ', '))</td><td>Local: $(ConvertTo-HtmlText ($item.LocalAddresses -join ', '))<br>Remoto: $(ConvertTo-HtmlText ($item.RemoteAddresses -join ', '))</td><td>$(ConvertTo-HtmlText $item.FilterStatus)</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($firewallRuleRows)) { $firewallRuleRows = "<tr><td colspan='6'>No se recuperaron reglas; consulta los estados de perfil y reglas.</td></tr>" }
    $firewallHtml = "<details class='task-details'><summary>Firewall de Windows · $(ConvertTo-HtmlText $data.Firewall.Status) · $(@($data.Firewall.Rules).Count) reglas $(Get-InfoIconHtml 'ActiveStore representa las reglas combinadas que Windows expone como aplicables. Se separan perfiles, entrada/salida, permitir/bloquear, programa, puertos y origen local o de directiva. Una fuente inaccesible no equivale a Firewall desactivado.')</summary><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Perfil</th><th>Habilitado</th><th>Accion predeterminada entrada</th><th>Accion predeterminada salida</th><th>Origen</th></tr></thead><tbody>$profileRows</tbody></table></div><details class='task-details'><summary>Reglas efectivas · $(@($data.Firewall.Rules).Count)</summary><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Regla / origen local-GPO</th><th>Perfil / direccion / accion</th><th>Programa</th><th>Protocolo / puertos</th><th>Direcciones</th><th>Filtros</th></tr></thead><tbody>$firewallRuleRows</tbody></table></div></details></details>"

    $sourceRows = ""
    foreach ($source in @($data.Sources)) {
        $sourceRows += "<tr><td>$(ConvertTo-HtmlText $source.Source)</td><td>$(ConvertTo-HtmlText $source.Status)</td><td>$(ConvertTo-HtmlText $source.Count)</td><td>$(ConvertTo-HtmlText $source.Detail)</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($sourceRows)) { $sourceRows = "<tr><td colspan='4'>No se devolvio el estado de las fuentes.</td></tr>" }
    $sourcesHtml = "<details class='task-details'><summary>Fuentes y disponibilidad $(Get-InfoIconHtml 'Esta tabla indica que consultas locales se completaron. Parcial, error o no compatible significan que falta evidencia; no se deben leer como un resultado limpio.')</summary><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Fuente</th><th>Estado</th><th>Registros</th><th>Detalle / limite</th></tr></thead><tbody>$sourceRows</tbody></table></div></details>"
    return "$summaryHtml$tcpHtml$udpHtml$dnsHtml$hostsHtml$proxyHtml$routesHtml$firewallHtml$sourcesHtml"
}

function Build-P4PostureHtml {
    param([object]$Document)

    if (-not $Document.Available) {
        return "<div class='vt-status vt-warn'>Evaluacion de postura P4 no disponible: $(ConvertTo-HtmlText $Document.Error)</div>"
    }
    $data = $Document.Data
    $summary = "Estado: $($data.Status) · actualizaciones de seguridad en cache: $($data.Updates.Data.PendingSecurityUpdateCount) · cuentas locales habilitadas: $($data.Accounts.Data.EnabledUserCount) · software registrado: $($data.Software.Data.Total) · recomendaciones: $(@($data.Recommendations).Count)"
    $summaryHtml = "<div class='vt-status vt-warn'><b>$(ConvertTo-HtmlText $summary)</b>. Este inventario es local, no cambia configuraciones ni instala actualizaciones y no suma puntos. Un dato ausente o parcial no significa que la configuracion este deshabilitada ni que el equipo este al dia.</div>"

    $os = $data.OperatingSystem.Data
    $osRows = ""
    foreach ($field in @(
        @{ Label = "Producto"; Value = $os.Caption },
        @{ Label = "Edicion"; Value = $os.Edition },
        @{ Label = "Version"; Value = $os.DisplayVersion },
        @{ Label = "Version de Windows"; Value = $os.Version },
        @{ Label = "Build / revision"; Value = "$($os.Build).$($os.UpdateBuildRevision)" },
        @{ Label = "Arquitectura"; Value = $os.Architecture },
        @{ Label = "Tipo de instalacion"; Value = $os.InstallationType },
        @{ Label = "Ultimo inicio"; Value = $os.LastBootUpTime }
    )) {
        $osRows += "<tr><td>$(ConvertTo-HtmlText $field.Label)</td><td>$(ConvertTo-HtmlText $field.Value)</td></tr>`n"
    }
    $osHtml = "<details class='task-details'><summary>Sistema operativo · estado $(ConvertTo-HtmlText $data.OperatingSystem.Status) $(Get-InfoIconHtml 'Muestra edicion, version, build y revision del sistema local. Estos datos identifican el equipo, pero no determinan por si solos si recibe soporte o tiene todos los parches.')</summary><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Dato</th><th>Valor</th></tr></thead><tbody>$osRows</tbody></table><p class='score-sub'>$(ConvertTo-HtmlText $data.OperatingSystem.Detail)</p></div></details>"

    $updateRows = ""
    foreach ($item in @($data.Updates.Data.PendingSecurityUpdates)) {
        $kb = @($item.KBArticleIDs) -join ", "
        $updateRows += "<tr><td>$(ConvertTo-HtmlText $item.Title)</td><td>$(ConvertTo-HtmlText $kb)</td><td>$(ConvertTo-HtmlText ($item.Categories -join ', '))</td><td>Descargada: $(ConvertTo-HtmlText $item.IsDownloaded)<br>Reinicio: $(ConvertTo-HtmlText $item.RebootRequired)</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($updateRows)) {
        $updateRows = "<tr><td colspan='4'>La cache local no enumero actualizaciones de seguridad pendientes; esto no confirma que el equipo este completamente actualizado.</td></tr>"
    }
    $hotfixRows = ""
    foreach ($item in @($data.Updates.Data.InstalledHotfixes)) {
        $hotfixRows += "<tr><td>$(ConvertTo-HtmlText $item.Id)</td><td>$(ConvertTo-HtmlText $item.Description)</td><td>$(ConvertTo-HtmlText $item.InstalledOn)</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($hotfixRows)) { $hotfixRows = "<tr><td colspan='3'>No se recuperaron hotfixes instalados; revisa el estado de la fuente.</td></tr>" }
    $updatesHtml = "<details class='task-details'><summary>Estado de actualizaciones · fuente $(ConvertTo-HtmlText $data.Updates.Status) $(Get-InfoIconHtml 'Windows Update se consulta en modo sin conexion, usando solo los metadatos locales disponibles. La cache puede estar desactualizada: una lista vacia no demuestra que todos los parches esten instalados ni busca en Internet.')</summary><p class='score-sub'>$(ConvertTo-HtmlText $data.Updates.Data.UpdateAgentDetail) $(ConvertTo-HtmlText $data.Updates.Data.CacheFreshness) Hotfixes instalados recogidos: $(@($data.Updates.Data.InstalledHotfixes).Count). $(if ($data.Updates.Data.PendingListTruncated) { 'Lista de pendientes truncada por limite.' })</p><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Actualizacion de seguridad pendiente en cache</th><th>KB</th><th>Categoria</th><th>Estado</th></tr></thead><tbody>$updateRows</tbody></table></div><details class='task-details'><summary>Hotfixes instalados recuperados · $(@($data.Updates.Data.InstalledHotfixes).Count) · estado $(ConvertTo-HtmlText $data.Updates.Data.HotfixStatus)</summary><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Identificador</th><th>Descripcion</th><th>Instalado</th></tr></thead><tbody>$hotfixRows</tbody></table></div></details></details>"

    $accountData = $data.Accounts.Data
    $userRows = ""
    foreach ($item in @($accountData.Users)) {
        $userRows += "<tr><td>$(ConvertTo-HtmlText $item.Name)</td><td>$(ConvertTo-HtmlText $item.Enabled)</td><td>$(if ($item.IsBuiltInGuest) { 'Cuenta invitado integrada' } else { '—' })</td><td>$(ConvertTo-HtmlText $item.LastLogon)</td><td>$(ConvertTo-HtmlText $item.SID)</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($userRows)) { $userRows = "<tr><td colspan='5'>No se recuperaron cuentas locales; revisa el estado de la fuente.</td></tr>" }
    $administratorRows = ""
    foreach ($item in @($accountData.Administrators)) {
        $administratorRows += "<tr><td>$(ConvertTo-HtmlText $item.Name)</td><td>$(ConvertTo-HtmlText $item.ObjectClass)</td><td>$(ConvertTo-HtmlText $item.PrincipalSource)</td><td>$(ConvertTo-HtmlText $item.SID)</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($administratorRows)) { $administratorRows = "<tr><td colspan='4'>No se recuperaron miembros del grupo local de administradores.</td></tr>" }
    $policyLines = @($accountData.LoginPolicyLines | ForEach-Object { ConvertTo-HtmlText $_ }) -join "<br>"
    if ([string]::IsNullOrWhiteSpace($policyLines)) { $policyLines = "No disponible" }
    $accountsHtml = "<details class='task-details'><summary>Cuentas y politicas de inicio de sesion · estado $(ConvertTo-HtmlText $data.Accounts.Status) $(Get-InfoIconHtml 'Se enumeran las cuentas locales, el grupo Administradores identificado por su SID integrado y la politica devuelta por net accounts. Los nombres son datos sensibles; las politicas de dominio pueden requerir revision aparte.')</summary><p class='score-sub'>Cuentas habilitadas: $(ConvertTo-HtmlText $accountData.EnabledUserCount) · Invitado: $(ConvertTo-HtmlText $accountData.GuestAccountEnabled) ($(ConvertTo-HtmlText $accountData.GuestStatus)) · Cuentas: $(ConvertTo-HtmlText $accountData.UsersStatus) · Administradores: $(ConvertTo-HtmlText $accountData.AdministratorsStatus) · Politica: $(ConvertTo-HtmlText $accountData.LoginPolicyStatus)</p><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Cuenta local</th><th>Habilitada</th><th>Tipo</th><th>Ultimo inicio reportado</th><th>SID</th></tr></thead><tbody>$userRows</tbody></table></div><details class='task-details'><summary>Miembros del grupo Administradores · $(@($accountData.Administrators).Count)</summary><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Miembro</th><th>Tipo</th><th>Origen</th><th>SID</th></tr></thead><tbody>$administratorRows</tbody></table></div></details><div class='score-sub'><b>Politica local de cuentas (salida de Windows):</b><br>$policyLines</div></details>"

    $remote = $data.RemoteAccess.Data
    $remoteRows = @(
        "<tr><td>RDP</td><td>$(ConvertTo-HtmlText $remote.RDP.Status)</td><td>Habilitado: $(ConvertTo-HtmlText $remote.RDP.Enabled)<br>NLA obligatoria: $(ConvertTo-HtmlText $remote.RDP.NlaRequired)<br>Origen de politica: $(ConvertTo-HtmlText $remote.RDP.PolicySource)</td><td>$(ConvertTo-HtmlText $remote.RDP.Detail)</td></tr>",
        "<tr><td>WinRM</td><td>$(ConvertTo-HtmlText $remote.WinRM.Status)</td><td>Estado: $(ConvertTo-HtmlText $remote.WinRM.State)<br>Inicio: $(ConvertTo-HtmlText $remote.WinRM.StartType)<br>Autoconfiguracion: $(ConvertTo-HtmlText $remote.WinRM.AutoConfig)<br>Filtros: $(ConvertTo-HtmlText $remote.WinRM.IPv4Filter) / $(ConvertTo-HtmlText $remote.WinRM.IPv6Filter)<br>Origen de politica: $(ConvertTo-HtmlText $remote.WinRM.PolicySource)</td><td>$(ConvertTo-HtmlText $remote.WinRM.Detail)</td></tr>",
        "<tr><td>SMB</td><td>$(ConvertTo-HtmlText $remote.SMB.Status)</td><td>SMB1: $(ConvertTo-HtmlText $remote.SMB.SMB1Enabled)<br>SMB2: $(ConvertTo-HtmlText $remote.SMB.SMB2Enabled)<br>Cifrado: $(ConvertTo-HtmlText $remote.SMB.EncryptData)<br>Firma obligatoria: $(ConvertTo-HtmlText $remote.SMB.RequireSecuritySignature)<br>Firma habilitada: $(ConvertTo-HtmlText $remote.SMB.EnableSecuritySignature)<br>Origen de politica: $(ConvertTo-HtmlText $remote.SMB.PolicySource)</td><td>$(ConvertTo-HtmlText $remote.SMB.Detail)</td></tr>"
    ) -join "`n"
    $remoteHtml = "<details class='task-details'><summary>Acceso remoto y comparticion · estado $(ConvertTo-HtmlText $data.RemoteAccess.Status) $(Get-InfoIconHtml 'Se revisan ajustes locales de Escritorio remoto (RDP), WinRM y servidor SMB. Un servicio habilitado no prueba que sea accesible desde otra red; se muestran fuentes y limites para contextualizarlo.')</summary><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Componente</th><th>Estado de fuente</th><th>Configuracion observada</th><th>Detalle</th></tr></thead><tbody>$remoteRows</tbody></table></div></details>"

    $protectionRows = ""
    $protectionRows += "<tr><td>UAC</td><td>$(ConvertTo-HtmlText $data.Protections.Data.UAC.Status)</td><td>EnableLUA: $(ConvertTo-HtmlText $data.Protections.Data.UAC.EnableLUA)<br>Aviso de elevacion: $(ConvertTo-HtmlText $data.Protections.Data.UAC.ConsentPromptBehaviorAdmin)<br>Escritorio seguro: $(ConvertTo-HtmlText $data.Protections.Data.UAC.PromptOnSecureDesktop)<br>Origen de politica: $(ConvertTo-HtmlText $data.Protections.Data.UAC.PolicySource)</td><td>$(ConvertTo-HtmlText $data.Protections.Data.UAC.Detail)</td></tr>"
    foreach ($profile in @($data.Protections.Data.Firewall.Profiles)) {
        $protectionRows += "<tr><td>Firewall $(ConvertTo-HtmlText $profile.Name)</td><td>$(ConvertTo-HtmlText $data.Protections.Data.Firewall.Status)</td><td>Habilitado: $(ConvertTo-HtmlText $profile.Enabled)<br>Entrada: $(ConvertTo-HtmlText $profile.DefaultInboundAction)<br>Salida: $(ConvertTo-HtmlText $profile.DefaultOutboundAction)<br>Origen: $(ConvertTo-HtmlText $profile.PolicyStoreSourceType)</td><td>$(ConvertTo-HtmlText $data.Protections.Data.Firewall.Detail)</td></tr>"
    }
    if (@($data.Protections.Data.Firewall.Profiles).Count -eq 0) {
        $protectionRows += "<tr><td>Firewall</td><td>$(ConvertTo-HtmlText $data.Protections.Data.Firewall.Status)</td><td>No se recuperaron perfiles.</td><td>$(ConvertTo-HtmlText $data.Protections.Data.Firewall.Detail)</td></tr>"
    }
    $protectionRows += "<tr><td>Secure Boot</td><td>$(ConvertTo-HtmlText $data.Protections.Data.SecureBoot.Status)</td><td>Habilitado: $(ConvertTo-HtmlText $data.Protections.Data.SecureBoot.Enabled)</td><td>$(ConvertTo-HtmlText $data.Protections.Data.SecureBoot.Detail)</td></tr>"
    $protectionRows += "<tr><td>TPM</td><td>$(ConvertTo-HtmlText $data.Protections.Data.TPM.Status)</td><td>Presente: $(ConvertTo-HtmlText $data.Protections.Data.TPM.Present)<br>Listo: $(ConvertTo-HtmlText $data.Protections.Data.TPM.Ready)<br>Habilitado: $(ConvertTo-HtmlText $data.Protections.Data.TPM.Enabled)<br>Version: $(ConvertTo-HtmlText $data.Protections.Data.TPM.SpecVersion)<br>Fabricante: $(ConvertTo-HtmlText $data.Protections.Data.TPM.ManufacturerId)</td><td>$(ConvertTo-HtmlText $data.Protections.Data.TPM.Detail)</td></tr>"
    $protectionRows += "<tr><td>VBS / Integridad de memoria</td><td>$(ConvertTo-HtmlText $data.Protections.Data.DeviceGuard.Status)</td><td>VBS: $(ConvertTo-HtmlText $data.Protections.Data.DeviceGuard.VbsStatus)<br>Propiedades disponibles: $(ConvertTo-HtmlText ($data.Protections.Data.DeviceGuard.AvailableSecurityProperties -join ', '))<br>Servicios configurados: $(ConvertTo-HtmlText ($data.Protections.Data.DeviceGuard.ConfiguredSecurityServices -join ', '))<br>Servicios en ejecucion: $(ConvertTo-HtmlText ($data.Protections.Data.DeviceGuard.RunningSecurityServices -join ', '))</td><td>$(ConvertTo-HtmlText $data.Protections.Data.DeviceGuard.Detail)</td></tr>"
    $protectionsHtml = "<details class='task-details'><summary>Protecciones de plataforma · estado $(ConvertTo-HtmlText $data.Protections.Status) $(Get-InfoIconHtml 'Consulta UAC, Firewall por perfil, Secure Boot, TPM y los campos de VBS/Device Guard que Windows expone. No disponible o no compatible no equivale a deshabilitado; la politica de la organizacion puede controlar estos ajustes. Solo se indica origen GPO cuando la fuente lo devuelve; para otros controles aparece como no determinado.')</summary><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Control</th><th>Fuente</th><th>Configuracion observada</th><th>Detalle / limitacion</th></tr></thead><tbody>$protectionRows</tbody></table></div></details>"

    $softwareRows = ""
    foreach ($item in @($data.Software.Data.Items)) {
        $softwareRows += "<tr><td>$(ConvertTo-HtmlText $item.Name)</td><td>$(ConvertTo-HtmlText $item.Version)</td><td>$(ConvertTo-HtmlText $item.Publisher)</td><td>$(ConvertTo-HtmlText $item.InstallDate)</td><td>$(ConvertTo-HtmlText $item.Source)</td><td>$(ConvertTo-HtmlText $item.InstallLocation)</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($softwareRows)) { $softwareRows = "<tr><td colspan='6'>No se recuperaron aplicaciones; revisa el estado de cada fuente.</td></tr>" }
    $softwareSourceRows = ""
    foreach ($source in @($data.Software.Data.Sources)) {
        $softwareSourceRows += "<tr><td>$(ConvertTo-HtmlText $source.Source)</td><td>$(ConvertTo-HtmlText $source.Status)</td><td>$(ConvertTo-HtmlText $source.Count)</td><td>$(ConvertTo-HtmlText $source.Detail)</td></tr>`n"
    }
    $softwareHtml = "<details class='task-details'><summary>Software instalado · $($data.Software.Data.Total) registros · cobertura $(ConvertTo-HtmlText $data.Software.Data.Coverage) · fuente $(ConvertTo-HtmlText $data.Software.Status) $(Get-InfoIconHtml 'Inventario de registros de desinstalacion de Windows en vistas 32/64 bits y paquetes Appx. No detecta de forma fiable aplicaciones portables o instalaciones que no se registraron; por eso la cobertura se marca parcial. No se usa Win32_Product, que podria iniciar reparaciones MSI.')</summary><p class='score-sub'>$(ConvertTo-HtmlText $data.Software.Detail) $(if ($data.Software.Data.Truncated) { 'La tabla esta truncada por el limite de filas.' })</p><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Aplicacion</th><th>Version</th><th>Editor</th><th>Fecha</th><th>Fuente</th><th>Ubicacion registrada</th></tr></thead><tbody>$softwareRows</tbody></table></div><details class='task-details'><summary>Fuentes de inventario y disponibilidad</summary><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Fuente</th><th>Estado</th><th>Registros</th><th>Detalle</th></tr></thead><tbody>$softwareSourceRows</tbody></table></div></details></details>"

    $recommendationRows = ""
    foreach ($item in @($data.Recommendations)) {
        $recommendationRows += "<tr><td>$(ConvertTo-HtmlText $item.Category)<br><code>$(ConvertTo-HtmlText $item.Id)</code></td><td>$(ConvertTo-HtmlText $item.Reason)</td><td>$(ConvertTo-HtmlText $item.Text)</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($recommendationRows)) {
        $recommendationRows = "<tr><td colspan='3'>No se generaron recomendaciones a partir de las fuentes disponibles. Esto no es una garantia de configuracion segura.</td></tr>"
    }
    $recommendationsHtml = "<details class='task-details' open><summary>Recomendaciones contextuales · $(@($data.Recommendations).Count) · configuracion $(ConvertTo-HtmlText $data.RecommendationConfiguration.Status) $(Get-InfoIconHtml 'Las sugerencias se basan unicamente en datos observados. No cambian el sistema ni determinan por si solas que exista una vulnerabilidad. Se pueden personalizar o desactivar localmente mediante el fichero de configuracion P4.')</summary><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Categoria / ID</th><th>Motivo observado</th><th>Sugerencia revisable</th></tr></thead><tbody>$recommendationRows</tbody></table></div><p class='score-sub'>Configuracion: $(ConvertTo-HtmlText $data.RecommendationConfiguration.Path). $(ConvertTo-HtmlText $data.RecommendationConfiguration.Error)</p></details>"

    $sourceRows = ""
    foreach ($name in @("OperatingSystem", "Updates", "Accounts", "RemoteAccess", "Protections", "Software", "RecommendationConfiguration")) {
        $section = $data.$name
        $detail = if ($section.Detail) { $section.Detail } elseif ($section.Error) { $section.Error } else { "" }
        $sourceRows += "<tr><td>$(ConvertTo-HtmlText $name)</td><td>$(ConvertTo-HtmlText $section.Status)</td><td>$(ConvertTo-HtmlText $detail)</td></tr>`n"
    }
    $sourcesHtml = "<details class='task-details'><summary>Cobertura y disponibilidad de fuentes $(Get-InfoIconHtml 'Los estados analizada, parcial, error y no compatible describen cuanto pudo consultarse. La ausencia de datos siempre debe leerse junto al estado de su fuente.')</summary><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Comprobacion</th><th>Estado</th><th>Detalle / limitacion</th></tr></thead><tbody>$sourceRows</tbody></table></div><p class='score-sub'>$(ConvertTo-HtmlText $data.Scope)</p></details>"

    return "$summaryHtml$osHtml$updatesHtml$accountsHtml$remoteHtml$protectionsHtml$softwareHtml$recommendationsHtml$sourcesHtml"
}

function Build-P5InventoryHtml {
    param([object]$Document)

    if (-not $Document.Available) {
        return "<div class='vt-status vt-warn'>Inventario local P5 no disponible: $(ConvertTo-HtmlText $Document.Error)</div>"
    }
    $data = $Document.Data
    $summary = "Estado: $($data.Status) · archivos: $($data.TotalCandidates) · hashes SHA256: $($data.HashedCount) · errores: $($data.ErrorCount) · duracion: $($data.DurationSeconds)s"
    $summaryHtml = "<div class='vt-status vt-warn'><b>$(ConvertTo-HtmlText $summary)</b>. Este inventario es local y de solo lectura: no ejecuta archivos ni envia muestras o hashes por si solo.</div>"

    $itemRows = ""
    $items = @($data.Items)
    foreach ($item in @($items | Select-Object -First 200)) {
        $pe = if ($item.Pe.Machine) { "$($item.Pe.Machine) / $($item.Pe.Subsystem)" } else { $item.Pe.Status }
        $yara = if (@($item.Yara.Matches).Count -gt 0) { @($item.Yara.Matches) -join ", " } else { $item.Yara.Status }
        $itemRows += "<tr><td>$(ConvertTo-HtmlText $item.Name)<br><span class='score-sub'>$(ConvertTo-HtmlText $item.Path)</span></td><td>$(ConvertTo-HtmlText $item.Source)<br>$(ConvertTo-HtmlText $item.ReferenceName)</td><td><code>$(ConvertTo-HtmlText $item.SHA256)</code></td><td>$(ConvertTo-HtmlText $item.SignatureStatus)<br>$(ConvertTo-HtmlText $item.Signer)</td><td>$(ConvertTo-HtmlText $item.Length) bytes<br>$(ConvertTo-HtmlText $pe)</td><td>$(ConvertTo-HtmlText $yara)</td><td>$(ConvertTo-HtmlText $item.Status)<br>$(ConvertTo-HtmlText $item.Error)</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($itemRows)) {
        $itemRows = "<tr><td colspan='7'>No hay archivos candidatos registrados. Revisa el estado de las fuentes y los limites.</td></tr>"
    }
    $truncated = if ($items.Count -gt 200) {
        "Se muestran los primeros 200 de $($items.Count) registros. El inventario completo se conserva en archivos_p5.csv y archivos_p5.json."
    } else {
        "Inventario completo: archivos_p5.csv y archivos_p5.json."
    }
    $itemsHtml = "<details class='task-details'><summary>Archivos candidatos · $($items.Count) registros $(Get-InfoIconHtml 'Se incluyen binarios de ubicaciones locales limitadas y destinos referenciados por persistencia P2. Se registran hash, firma y metadatos PE; un archivo sin firma no es automaticamente malicioso.') </summary><p class='score-sub'>$(ConvertTo-HtmlText $truncated)</p><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Archivo / ruta</th><th>Origen</th><th>SHA256</th><th>Firma / firmante</th><th>Tamano / PE</th><th>YARA</th><th>Estado</th></tr></thead><tbody>$itemRows</tbody></table></div></details>"

    $sourceRows = ""
    foreach ($source in @($data.Sources)) {
        $sourceRows += "<tr><td>$(ConvertTo-HtmlText $source.Source)</td><td>$(ConvertTo-HtmlText $source.Status)</td><td>$(ConvertTo-HtmlText $source.Detail)</td></tr>`n"
    }
    if ([string]::IsNullOrWhiteSpace($sourceRows)) {
        $sourceRows = "<tr><td colspan='3'>No se consultaron fuentes de archivos.</td></tr>"
    }
    $sourcesHtml = "<details class='task-details'><summary>Fuentes, referencias y limites $(Get-InfoIconHtml 'Las ubicaciones se limitan por cantidad, tiempo, profundidad y tamano; las unidades de red y enlaces/reparse points se omiten. Parcial significa que falta cobertura, no que la ubicacion este limpia.') </summary><p class='score-sub'>Referencias P2: $(ConvertTo-HtmlText $data.References.Status) · $(@($data.References.Count)) encontradas · faltantes/no locales: $(ConvertTo-HtmlText $data.References.MissingCount). Analizador opcional: $(ConvertTo-HtmlText $data.Analyzer.Name) / $(ConvertTo-HtmlText $data.Analyzer.Status). Paradas: $(ConvertTo-HtmlText $data.Limits.StopReason)</p><p class='score-sub'>Limites: $($data.Limits.MaxFiles) archivos, $($data.Limits.MaxSeconds)s, profundidad $($data.Limits.MaxDepth), $($data.Limits.MaxFileSizeMB) MB por archivo. Omitidos por tamano: $($data.SkippedLargeCount); enlaces/reparse: $($data.SkippedReparseCount); inaccesibles: $($data.InaccessibleCount).</p><div class='table-scroll'><table class='scoring-table'><thead><tr><th>Fuente</th><th>Estado</th><th>Detalle</th></tr></thead><tbody>$sourceRows</tbody></table></div><p class='score-sub'>$(ConvertTo-HtmlText $data.Scope)</p></details>"
    return "$summaryHtml$itemsHtml$sourcesHtml"
}

$m1 = Read-LogSection (Join-Path $OutDir "modulo1_base.txt")        "M1"
$m2 = Read-LogSection (Join-Path $OutDir "modulo2_profundo.txt")     "M2"
$m3 = Read-LogSection (Join-Path $OutDir "modulo3_virustotal.txt")   "M3"
$vt = Read-LogSection (Join-Path $OutDir "virustotal_resultados.txt") "VT"
$vtStatus = Get-VirusTotalStatus
$defenderDocument = Read-OptionalJson (Join-Path $OutDir "defender_estado.json")
$eventStatusDocument = Read-OptionalJson (Join-Path $OutDir "eventos_estado.json")
$eventData = Read-JsonLines (Join-Path $OutDir "eventos_cronologia.jsonl")
$historyDocument = Read-OptionalJson (Join-Path $OutDir "historial_ps_resumen.json")
$p2PersistenceDocument = Read-OptionalJson (Join-Path $OutDir "persistencia_p2.json")
$p3NetworkDocument = Read-OptionalJson (Join-Path $OutDir "red_p3.json")
$p4PostureDocument = Read-OptionalJson (Join-Path $OutDir "postura_p4.json")
$p5InventoryDocument = Read-OptionalJson (Join-Path $OutDir "archivos_p5.json")
$defenderHtml = Build-DefenderHtml -Document $defenderDocument
$timelineHtml = Build-TimelineHtml -StatusDocument $eventStatusDocument -Events $eventData.Items -ReadErrors $eventData.Errors
$historyHtml = Build-HistoryHtml -Document $historyDocument
$p2PersistenceHtml = Build-P2PersistenceHtml -Document $p2PersistenceDocument
$p3NetworkHtml = Build-P3NetworkHtml -Document $p3NetworkDocument
$p4PostureHtml = Build-P4PostureHtml -Document $p4PostureDocument
$p5InventoryHtml = Build-P5InventoryHtml -Document $p5InventoryDocument
$moduleStatusParts = @()
foreach ($module in @("M1", "M2", "M3")) {
    $moduleNumber = $module.Substring(1)
    $moduleStateDocument = Read-OptionalJson (Join-Path $OutDir "modulo${moduleNumber}_estado.json")
    if ($moduleStateDocument.Available) {
        $state = $moduleStateDocument.Data
        $moduleStatusParts += (
            "$module $(ConvertTo-HtmlText $state.Status) · $(ConvertTo-HtmlText $state.DurationSeconds)s · " +
            "v$(ConvertTo-HtmlText $state.Version) · errores $(ConvertTo-HtmlText $state.ErrorCount)"
        )
    }
    else {
        $moduleStatusParts += "$module estado no disponible"
    }
}
$moduleStatusText = $moduleStatusParts -join " | "

$structuredFindings = @(Get-SecurityFindings -Path $script:FindingsPath)
$structuredScore = 0
$structuredAlertCount = 0
foreach ($finding in $structuredFindings) {
    if ([int]$finding.points -gt 0) {
        $structuredScore += [int]$finding.points
        $structuredAlertCount++
    }
}
if ($structuredFindings.Count -gt 0) {
    $Score = $structuredScore
    $Alertas = $structuredAlertCount
}
if ($Score -ge 60) {
    $RiesgoLabel = "ALTO"; $RiesgoColor = "#e74c3c"; $RiesgoIcon = "[X]"
} elseif ($Score -ge 30) {
    $RiesgoLabel = "MEDIO"; $RiesgoColor = "#e67e22"; $RiesgoIcon = "[!] "
} elseif ($Score -ge 10) {
    $RiesgoLabel = "BAJO-MEDIO"; $RiesgoColor = "#f1c40f"; $RiesgoIcon = "[!] "
} else {
    $RiesgoLabel = "BAJO"; $RiesgoColor = "#2ecc71"; $RiesgoIcon = "[OK]"
}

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
        $clean = [System.Web.HttpUtility]::HtmlEncode($clean)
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
        $severity = if ($entry.PSObject.Properties["Severity"]) { [System.Web.HttpUtility]::HtmlEncode([string]$entry.Severity) } else { "media" }
        $confidence = if ($entry.PSObject.Properties["Confidence"]) { [System.Web.HttpUtility]::HtmlEncode([string]$entry.Confidence) } else { "media" }
        $detailsHtml = ""
        if ($entry.Details -and $entry.Details.Count -gt 0) {
            $detailItems = ""
            foreach ($detail in $entry.Details) {
                $encodedDetail = [System.Web.HttpUtility]::HtmlEncode([string]$detail)
                $detailItems += "<li>$encodedDetail</li>"
            }
            $detailsHtml = "<div class='score-detail-label'>Archivos detectados:</div><ul class='score-details'>$detailItems</ul>"
        }
        $reasonInfo = Get-InfoIconHtml -Text "Estos puntos son una regla heuristica aplicada a la evidencia registrada, no una confirmacion automatica de malware. Revisa severidad, confianza, detalle y contexto."
        $rows += "<tr><td>$Module</td><td class='points-cell'>+$($entry.Points) pts</td><td>$reason $reasonInfo<div class='score-detail-label'>Severidad: $severity · Confianza: $confidence</div>$detailsHtml</td></tr>`n"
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
        return "<tr><td colspan='6' class='empty-row'>No hay tareas programadas que hayan sumado puntos en el Modulo 2.</td></tr>"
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
  .info-icon { position: relative; display: inline-flex; align-items: center; justify-content: center; flex: 0 0 18px; width: 18px; height: 18px; border: 1px solid #89b4fa; border-radius: 50%; background: #181825; color: #89b4fa; font: bold 12px/1 'Segoe UI', Arial, sans-serif; text-decoration: none; cursor: help; vertical-align: middle; }
  .info-icon::after { content: attr(data-tip); display: none; position: absolute; z-index: 20; left: 50%; bottom: calc(100% + 8px); transform: translateX(-50%); width: min(320px, 80vw); padding: 10px 12px; border: 1px solid #89b4fa; border-radius: 8px; background: #11111b; color: #cdd6f4; font: normal 12px/1.45 'Segoe UI', Arial, sans-serif; text-align: left; white-space: normal; box-shadow: 0 8px 24px rgba(0,0,0,.45); }
  .info-icon:hover::after, .info-icon:focus::after { display: block; }
  .info-icon:focus { outline: 2px solid #cba6f7; outline-offset: 2px; }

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
    <span>Estado / duración por módulo: <b>$moduleStatusText</b></span>
  </div>
</div>

<div class="container">

  <!-- FILA SUPERIOR: Score + Stats -->
  <div class="grid-top">

    <!-- Score card -->
    <div class="score-card">
      <h2>NIVEL DE RIESGO $(Get-InfoIconHtml 'Resumen heuristico de los puntos acumulados. No es una probabilidad matematica ni una confirmacion de infeccion; abre la trazabilidad para revisar las pruebas concretas.')</h2>
      <div class="score-big">$RiesgoIcon</div>
      <div class="score-label">$RiesgoLabel</div>
      <div class="risk-bar-bg"><div class="risk-bar"></div></div>
      <div style="font-size:0.9em; color:#6c7086">Puntuacion acumulada: <b style="color:$RiesgoColor">$Score pts</b></div>
      <div class="score-sub" style="margin-top:8px">0 = Sin riesgo detectado &nbsp;|&nbsp; 100+ = Compromiso probable $(Get-InfoIconHtml 'Los puntos se asignan con reglas heuristicas. Un cero significa que estas comprobaciones no sumaron puntos, no que se haya demostrado que el equipo esta limpio.')</div>
    </div>

    <!-- Total alertas -->
    <div class="stat">
      <h2>ALERTAS DETECTADAS $(Get-InfoIconHtml 'Cantidad de hallazgos que aportaron puntos segun los registros de esta ejecucion. Revisa cada fila y su evidencia antes de actuar.')</h2>
      <div class="stat-num stat-red">$totalAlertas</div>
      <div class="stat-label">Indicadores sospechosos encontrados</div>
    </div>

    <!-- Modulos ejecutados -->
    <div class="stat">
      <h2>MODULOS EJECUTADOS $(Get-InfoIconHtml 'Indica los componentes del analizador que generan o presentan resultados. La disponibilidad de cada fuente se muestra dentro del modulo correspondiente.')</h2>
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
      <div class="section-title">Recomendación $(Get-InfoIconHtml 'Orientacion inicial derivada del score. No sustituye revisar las alertas, rutas, firmas y estados de las fuentes.') </div>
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
      <div class="section-title">Puntuación registrada por módulo $(Get-InfoIconHtml 'Resume puntos y eventos puntuados por modulo. VirusTotal puede no haberse lanzado; revisa su estado separado.') </div>
      <div class="module-summary-grid">
        <div class="module-summary-item"><span>Módulo 1 · Análisis base</span><b>$($m1.ScoreTotal) pts · $m1EventCountLabel</b></div>
        <div class="module-summary-item"><span>Módulo 2 · Análisis profundo</span><b>$($m2.ScoreTotal) pts · $m2EventCountLabel</b></div>
        <div class="module-summary-item"><span>Módulo 3 · VirusTotal · $($vtStatus.Label)</span><b>$($m3.ScoreTotal) pts · $m3EventCountLabel</b></div>
      </div>
      <p class="score-sub" style="margin-top:14px">El contador global de alertas es $Alertas. Los eventos por módulo cuentan las entradas de puntuación registradas en sus logs.</p>
    </div>

    <div class="card" style="margin-top:18px">
      <div class="section-title">Trazabilidad de todos los puntos $(Get-InfoIconHtml 'Cada fila explica que evidencia genero un incremento. Compara los subtotales con el score global y revisa cualquier diferencia.') </div>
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
      <div class="section-title">Módulo 1 · Análisis base $(Get-InfoIconHtml 'Revisa indicadores rapidos del equipo: procesos, conexiones, persistencia basica, archivos, usuarios y configuracion. Sus reglas son señales para confirmar, no un diagnostico definitivo.') <span class="badge $(if($m1.Count -gt 0){'badge-red'}else{'badge-green'})">$($m1.ScoreTotal) pts · $m1EventCountLabel</span></div>
      <table class="alert-table">$alertasM1</table>
    </div>
    <div class="card" style="margin-bottom:18px">
      <div class="section-title">Trazabilidad de puntuación · Módulo 1 · $($m1.ScoreTotal) pts $(Get-InfoIconHtml 'Detalle de los incrementos de score atribuidos al analisis base y la evidencia asociada.') </div>
      <div class="table-scroll">
        <table class="scoring-table">
          <thead><tr><th>Módulo</th><th>Puntos</th><th>Hallazgo que los generó</th></tr></thead>
          <tbody>$scoreRowsM1</tbody>
        </table>
      </div>
    </div>
    <div class="card">
      <div class="section-title">Registro completo · Módulo 1 $(Get-InfoIconHtml 'Salida textual de las comprobaciones del modulo base. Usa la busqueda del navegador para localizar una seccion y contrasta los estados.') </div>
      <div class="log-viewer">$($m1.Full)</div>
    </div>
  </section>

  <section class="module-panel" id="panel-m2" role="tabpanel" aria-labelledby="tab-m2">
    <div class="card" style="margin-bottom:18px">
      <div class="section-title">Módulo 2 · Análisis profundo $(Get-InfoIconHtml 'Comprobaciones locales mas detalladas: procesos, eventos, Defender, persistencia, red, postura del equipo y PowerShell. No realiza remediacion ni ejecuta elementos encontrados.') <span class="badge $(if($m2.Count -gt 0){'badge-red'}else{'badge-green'})">$($m2.ScoreTotal) pts · $m2EventCountLabel</span></div>
      <table class="alert-table">$alertasM2</table>
    </div>
    <div class="card" style="margin-bottom:18px">
      <div class="section-title">Trazabilidad de puntuación · Módulo 2 · $($m2.ScoreTotal) pts $(Get-InfoIconHtml 'Detalle de los incrementos de score del analisis profundo. La evidencia concreta debe guiar la revision, no solo el total.') </div>
      <div class="table-scroll">
        <table class="scoring-table">
          <thead><tr><th>Módulo</th><th>Puntos</th><th>Hallazgo que los generó</th></tr></thead>
          <tbody>$scoreRowsM2</tbody>
        </table>
      </div>
    </div>
    <div class="card" style="margin-bottom:18px">
      <details class="task-details">
        <summary>Tareas sospechosas que sumaron puntos · $($m2Tasks.Count) tareas (abrir tabla) $(Get-InfoIconHtml 'Windows ejecuta tareas programadas por hora, inicio de sesion o eventos. Solo se listan aqui las que aportaron puntos; la frecuencia por si sola no significa que sean maliciosas.') </summary>
        <p class="score-sub">La frecuencia por sí sola no suma puntos. El inventario completo, incluidas las tareas sin hallazgos puntuados, está en el registro del Módulo 2.</p>
        <div class="table-scroll">
          <table class="task-table">
            <thead><tr><th>Tarea</th><th>Estado</th><th>Oculta</th><th>Frecuencia / desencadenante</th><th>Última ejecución</th><th>Próxima ejecución</th></tr></thead>
            <tbody>$taskRowsM2</tbody>
          </table>
        </div>
      </details>
    </div>
    <div class="card" style="margin-bottom:18px">
      <div class="section-title">Persistencia y autoarranque · P2 $(Get-InfoIconHtml 'Inventario de mecanismos que pueden iniciar servicios, drivers, tareas o programas automaticamente. Los elementos son evidencia para revisar y no se ejecutan durante el analisis.') </div>
      $p2PersistenceHtml
    </div>
    <div class="card" style="margin-bottom:18px">
      <div class="section-title">Red y superficie de exposición · P3 $(Get-InfoIconHtml 'Inventario local de conexiones, puertos, procesos, DNS, HOSTS, proxies, rutas y reglas de Firewall. No se consultan ni escanean otros equipos.') </div>
      $p3NetworkHtml
    </div>
    <div class="card" style="margin-bottom:18px">
      <div class="section-title">Configuración y postura del equipo · P4 $(Get-InfoIconHtml 'Resume version y actualizaciones, cuentas, acceso remoto, protecciones de plataforma y software registrado. Es una revision local de solo lectura; los datos faltantes se marcan y no se interpretan como seguros.') </div>
      $p4PostureHtml
    </div>
    <div class="card" style="margin-bottom:18px">
      <div class="section-title">Inventario local de archivos · P5 $(Get-InfoIconHtml 'Revisa binarios locales dentro de limites configurados y los destinos asociados a persistencia. Solo calcula hashes y metadatos: no ejecuta archivos ni sube muestras. VirusTotal es una consulta separada y opcional de hashes.') </div>
      $p5InventoryHtml
    </div>
    <div class="card" style="margin-bottom:18px">
      <div class="section-title">Microsoft Defender · estado y actividad $(Get-InfoIconHtml 'Consulta el estado que Windows expone, las exclusiones y detecciones recientes. Un dato disponible no garantiza que el equipo este protegido.') </div>
      $defenderHtml
    </div>
    <div class="card" style="margin-bottom:18px">
      <div class="section-title">Cronología de eventos del equipo $(Get-InfoIconHtml 'Muestra eventos locales seleccionados dentro de una ventana temporal. La auditoria puede no estar habilitada y los registros pueden haberse eliminado o rotado.') </div>
      $timelineHtml
    </div>
    <div class="card" style="margin-bottom:18px">
      <div class="section-title">Historial de PowerShell · revision defensiva $(Get-InfoIconHtml 'Busca patrones que merecen revision en las ultimas lineas guardadas. No ejecuta comandos; la privacidad esta activada por defecto.') </div>
      $historyHtml
    </div>
    <div class="card">
      <div class="section-title">Registro completo · Módulo 2 $(Get-InfoIconHtml 'Log de texto con el detalle de las fuentes y comprobaciones del modulo. Los datos pueden incluir rutas, usuarios e IPs locales: trata el informe como sensible.') </div>
      <div class="log-viewer">$($m2.Full)</div>
    </div>
  </section>

  <section class="module-panel" id="panel-m3" role="tabpanel" aria-labelledby="tab-m3">
    <div class="card" style="margin-bottom:18px">
      <div class="section-title">Módulo 3 · VirusTotal $(Get-InfoIconHtml 'Consulta hashes SHA256 seleccionados en el servicio externo VirusTotal. Los hashes consultados se divulgan a ese proveedor; revisa primero si la consulta se lanzo y cuantas muestras se enviaron.') <span class="badge $(if($m3.Count -gt 0){'badge-red'}else{'badge-green'})">$($m3.ScoreTotal) pts · $m3EventCountLabel</span></div>
      <div class="vt-status $($vtStatus.Css)">
        <b>Estado de lanzamiento: $($vtStatus.Label)</b><br>
        $([System.Web.HttpUtility]::HtmlEncode([string]$vtStatus.Detail))
      </div>
      <table class="alert-table">$alertasM3</table>
    </div>
    <div class="card" style="margin-bottom:18px">
      <div class="section-title">Trazabilidad de puntuación · Módulo 3 · $($m3.ScoreTotal) pts $(Get-InfoIconHtml 'Detalle de los incrementos atribuidos a los resultados de reputacion consultados.') </div>
      <div class="table-scroll">
        <table class="scoring-table">
          <thead><tr><th>Módulo</th><th>Puntos</th><th>Hallazgo que los generó</th></tr></thead>
          <tbody>$scoreRowsM3</tbody>
        </table>
      </div>
    </div>
    <div class="card" style="margin-bottom:18px">
      <div class="section-title">Registro completo · Módulo 3 $(Get-InfoIconHtml 'Log de decisiones, limites y errores del modulo de VirusTotal. Comprueba los estados no consultado, parcial y error.') </div>
      <div class="log-viewer">$($m3.Full)</div>
    </div>
    <div class="card">
      <div class="section-title">Resultados detallados de VirusTotal $(Get-InfoIconHtml 'Resultados por hash consultado. Desconocido o no consultado no significa que el archivo sea seguro.') </div>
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
$moduleState = [PSCustomObject]@{
    Module = "M4"; Version = "2.0"; CollectedAt = (Get-Date).ToUniversalTime().ToString("o")
    DurationSeconds = [Math]::Round(((Get-Date) - $moduleStartTime).TotalSeconds, 2)
    Status = "analizada"; ErrorCount = 0
}
$moduleState | ConvertTo-Json -Depth 4 |
    Set-Content -LiteralPath (Join-Path $OutDir "modulo4_estado.json") -Encoding UTF8 -ErrorAction Stop


exit 0
