# ================================================================
# MODULO 3 - Reputacion de hashes en VirusTotal
# Solo se envian hashes SHA256; nunca se suben archivos.
# ================================================================
param(
    [string]$OutDir = (Join-Path $PSScriptRoot "reports"),
    [string]$ScoreFile = (Join-Path $OutDir "score.txt")
)

$ErrorActionPreference = "Stop"
$moduleStartTime = Get-Date
if (-not (Test-Path -LiteralPath $OutDir -PathType Container)) {
    New-Item -ItemType Directory -Path $OutDir -Force -ErrorAction Stop | Out-Null
}

$originalOutDir = $OutDir
. (Join-Path $PSScriptRoot "modulo0_config.ps1")
. (Join-Path $PSScriptRoot "modulo0_hallazgos.ps1")
. (Join-Path $PSScriptRoot "modulo0_vt.ps1")
$OutDir = $originalOutDir
$script:FindingsPath = Join-Path $OutDir "hallazgos.jsonl"
$configuration = Initialize-AnalyzerConfiguration -ScriptRoot $PSScriptRoot
$settings = $configuration.Settings

$logPath = Join-Path $OutDir "modulo3_virustotal.txt"
$resultPath = Join-Path $OutDir "virustotal_resultados.txt"
$statusPath = Join-Path $OutDir "virustotal_estado.json"
$separator = "=" * 64
$score = 0
$alerts = 0
if (Test-Path -LiteralPath $ScoreFile -PathType Leaf) {
    try {
        foreach ($line in Get-Content -LiteralPath $ScoreFile -ErrorAction Stop) {
            if ($line -match '^SCORE=(-?\d+)$') { $score = [int]$Matches[1] }
            elseif ($line -match '^ALERTAS=(\d+)$') { $alerts = [int]$Matches[1] }
        }
    }
    catch {
        throw "No se pudo leer el score acumulado; M3 se detiene para evitar sobrescribirlo."
    }
}

Set-Content -LiteralPath $logPath -Value "" -Encoding UTF8
Set-Content -LiteralPath $resultPath -Value "" -Encoding UTF8
Add-Content -LiteralPath $logPath -Value $separator
Add-Content -LiteralPath $logPath -Value "MODULO 3 - REPUTACION VIRUSTOTAL"
Add-Content -LiteralPath $logPath -Value "Fecha: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Add-Content -LiteralPath $logPath -Value $separator

function Write-VtLog {
    param([string]$Message, [string]$Level = "INFO")
    Add-Content -LiteralPath $logPath -Value "[$Level] $Message"
    Write-Host "  [M3][$Level] $Message"
}

function Add-VtScore {
    param(
        [int]$Points,
        [string]$Title,
        [object]$Candidate,
        [object]$Analysis
    )
    $added = Add-SecurityFinding -Module "M3" -Category "reputacion" -Title $Title `
        -Severity "alta" -Confidence "media" -Points $Points `
        -Path $Candidate.Path -Process $Candidate.Name -Hash $Candidate.SHA256 `
        -Evidence "VirusTotal: malicious=$($Analysis.Malicious), suspicious=$($Analysis.Suspicious)." `
        -CheckStatus "hallazgo" `
        -Recommendation "Verificar el archivo y su contexto con herramientas locales o un profesional; no eliminarlo solo por esta reputacion."
    if ($added) {
        $script:score += $Points
        $script:alerts++
        Write-VtLog "[+$Points pts] $Title" "ALERT"
    }
    else {
        Write-VtLog "Hallazgo ya registrado; no se vuelven a sumar sus puntos: $Title" "WARN"
    }
}

$processRows = @()
$fileRows = @()
$processCsv = Join-Path $OutDir "hashes_procesos.csv"
$fileCsv = Join-Path $OutDir "archivos_p5.csv"
if (Test-Path -LiteralPath $processCsv -PathType Leaf) {
    try { $processRows = @(Import-Csv -LiteralPath $processCsv -Encoding UTF8 -ErrorAction Stop) }
    catch { Write-VtLog "No se pudo leer hashes_procesos.csv; se omiten esos candidatos." "WARN" }
}
else {
    Write-VtLog "No existe hashes_procesos.csv; no se calcularan hashes de procesos en M3." "WARN"
}
if (Test-Path -LiteralPath $fileCsv -PathType Leaf) {
    try { $fileRows = @(Import-Csv -LiteralPath $fileCsv -Encoding UTF8 -ErrorAction Stop) }
    catch { Write-VtLog "No se pudo leer archivos_p5.csv; se omiten esos candidatos." "WARN" }
}

$selection = Get-VtCandidates -ProcessRows $processRows -FileRows $fileRows `
    -SampleSize $settings.vtSampleSize -SampleSeed $settings.vtSampleSeed `
    -MaxHashes $settings.vtMaxHashes
$candidates = @($selection.Items)
$startTime = $moduleStartTime
$deadline = $startTime.AddSeconds($settings.moduleTimeoutSeconds)
$lastRequestAt = $null
$results = New-Object System.Collections.Generic.List[object]
$queryCount = 0
$queriedHashCount = 0
$cacheHitCount = 0
$dailyUsage = $null
$cacheEntries = @{}
$cacheWriteDisabled = $false
$cacheReadStatus = "omitida"
$cachePath = ""
$quotaPath = ""
$mutex = $null
$ownsMutex = $false
$keyResult = Resolve-VtApiKey
$keyConfigured = -not [string]::IsNullOrWhiteSpace($keyResult.Key)
$keyValid = $keyConfigured -and $keyResult.Valid
$launched = $keyValid
$terminalReason = ""

Write-VtLog "Hashes validos elegibles=$($selection.EligibleCount); candidatos priorizados=$($selection.CandidateCount); seleccionados=$($selection.SelectedCount); no seleccionados=$($selection.UnselectedCount); muestra aleatoria=$($selection.WasSampled)."
if ($selection.WasSampled) {
    Write-VtLog "Muestra reproducible con semilla $($settings.vtSampleSeed); no representa un escaneo completo."
}
if (-not $keyConfigured) {
    $terminalReason = "No se configuro una API Key; no se realizo ninguna solicitud."
    Write-VtLog $terminalReason "WARN"
}
elseif (-not $keyValid) {
    $terminalReason = "El formato de la API Key no es valido; no se realizo ninguna solicitud."
    Write-VtLog $terminalReason "WARN"
}
else {
    Write-VtLog "API Key configurada localmente; su valor y ubicacion no se registran."
}

if ($keyValid -and $candidates.Count -gt 0) {
    $stateDirectory = Get-VtStateDirectory
    if ([string]::IsNullOrWhiteSpace($stateDirectory.Path)) {
        $terminalReason = $stateDirectory.Error
        $launched = $false
        Write-VtLog $terminalReason "ERROR"
    }
    else {
        $cachePath = Join-Path $stateDirectory.Path "virustotal-cache.json"
        $quotaPath = Join-Path $stateDirectory.Path "virustotal-daily-usage.json"
        $cacheDocument = Read-VtCache -Path $cachePath
        $cacheEntries = $cacheDocument.Entries
        $cacheReadStatus = if ($cacheDocument.Warning) { "parcial" } else { "analizada" }
        if ($cacheDocument.Warning) { Write-VtLog $cacheDocument.Warning "WARN" }
        if ($settings.vtCacheDays -gt 0) {
            foreach ($cachedHash in @($cacheEntries.Keys)) {
                $cachedAt = [DateTime]::MinValue
                if (-not [DateTime]::TryParse([string]$cacheEntries[$cachedHash].CheckedAt, [ref]$cachedAt) -or
                    $cachedAt -gt (Get-Date).AddMinutes(5) -or
                    ((Get-Date) - $cachedAt).TotalDays -gt $settings.vtCacheDays) {
                    $cacheEntries.Remove($cachedHash)
                }
            }
        }
        $dailyUsage = Read-VtDailyUsage -Path $quotaPath
        if (-not $dailyUsage.Valid) {
            $terminalReason = "El contador diario local esta corrupto; no se consultara VT para evitar exceder la cuota."
            $launched = $false
            Write-VtLog $terminalReason "ERROR"
        }
        else {
            try {
                $mutex = New-Object Threading.Mutex($false, "Local\SecurityAnalyzer-VirusTotal-Quota")
                try { $ownsMutex = $mutex.WaitOne(0) }
                catch [Threading.AbandonedMutexException] { $ownsMutex = $true }
            }
            catch {
                $ownsMutex = $false
            }
            if (-not $ownsMutex) {
                $terminalReason = "Otro analisis usa la cuota VT local; este modulo no realizara solicitudes simultaneas."
                $launched = $false
                Write-VtLog $terminalReason "WARN"
            }
        }
    }
}

if ($keyValid -and $candidates.Count -gt 0 -and $ownsMutex) {
    $rateInterval = [Math]::Ceiling(60.0 / $settings.vtRequestsPerMinute)
    foreach ($candidate in $candidates) {
        $hash = [string]$candidate.SHA256
        $cached = $false
        if ($settings.vtCacheDays -gt 0 -and $cacheEntries.ContainsKey($hash)) {
            $checkedAt = [DateTime]::MinValue
            if ([DateTime]::TryParse([string]$cacheEntries[$hash].CheckedAt, [ref]$checkedAt) -and
                $checkedAt -le (Get-Date).AddMinutes(5) -and
                ((Get-Date) - $checkedAt).TotalDays -le $settings.vtCacheDays) {
                $cachedAnalysis = $cacheEntries[$hash].Analysis
                $cachedCountsValid = $true
                foreach ($countName in @("Malicious", "Suspicious", "Undetected", "Harmless", "Total")) {
                    $parsedCount = 0
                    if (-not [int]::TryParse([string]$cachedAnalysis.$countName, [ref]$parsedCount) -or $parsedCount -lt 0) {
                        $cachedCountsValid = $false
                    }
                }
                if ($cachedAnalysis.Status -in @("malicious", "suspicious", "undetected", "harmless", "unknown") -and $cachedCountsValid) {
                    $analysis = $cachedAnalysis
                    $cached = $true
                    $cacheHitCount++
                }
                else {
                    $cacheEntries.Remove($hash)
                }
            }
        }

        if ($cached) {
            $result = [PSCustomObject]@{
                Name = $candidate.Name; Path = $candidate.Path; Source = $candidate.Source
                SHA256 = $hash; Status = [string]$analysis.Status; Malicious = [int]$analysis.Malicious
                Suspicious = [int]$analysis.Suspicious; Undetected = [int]$analysis.Undetected
                Harmless = [int]$analysis.Harmless; Total = [int]$analysis.Total
                ThreatName = [string]$analysis.ThreatName; AnalysisDate = [string]$analysis.AnalysisDate
                Detections = @($analysis.Detections); FromCache = $true; Error = ""
            }
        }
        else {
            $analysis = $null
            $requestError = ""
            $attempted = 0
            for ($attempt = 0; $attempt -le $settings.vtRetries; $attempt++) {
                if ((Get-Date) -ge $deadline) {
                    $requestError = "Se alcanzo el tiempo maximo del modulo."
                    break
                }
                $currentUsageDate = Get-Date -Format "yyyy-MM-dd"
                if ($dailyUsage.Date -ne $currentUsageDate) {
                    $dailyUsage.Date = $currentUsageDate
                    $dailyUsage.Count = 0
                }
                if ($dailyUsage.Count -ge $settings.vtDailyLimit) {
                    $requestError = "Se alcanzo el limite diario local configurado."
                    break
                }
                if ($null -ne $lastRequestAt) {
                    $waitSeconds = [Math]::Ceiling($rateInterval - ((Get-Date) - $lastRequestAt).TotalSeconds)
                    if ($waitSeconds -gt 0) {
                        $remaining = ($deadline - (Get-Date)).TotalSeconds
                        if ($waitSeconds -ge $remaining) {
                            $requestError = "El tiempo restante no permite respetar el limite por minuto."
                            break
                        }
                        Start-Sleep -Seconds $waitSeconds
                    }
                }
                $nextCount = $dailyUsage.Count + 1
                if (-not (Save-VtDailyUsage -Path $quotaPath -Date $dailyUsage.Date -Count $nextCount)) {
                    $requestError = "No se pudo guardar el contador diario; se cancela la consulta para respetar la cuota."
                    break
                }
                $dailyUsage.Count = $nextCount
                $attempted++
                if ($attempted -eq 1) { $queriedHashCount++ }
                $queryCount++
                $timeout = [Math]::Min($settings.vtTimeoutSeconds, [Math]::Max(1, [int][Math]::Floor(($deadline - (Get-Date)).TotalSeconds)))
                $outcome = Invoke-VtRequest -Hash $hash -ApiKey $keyResult.Key -TimeoutSeconds $timeout
                $lastRequestAt = Get-Date
                if ($outcome.Status -eq "success") {
                    $analysis = ConvertFrom-VtResponse -Response $outcome.Response
                    break
                }
                elseif ($outcome.Status -eq "unknown") {
                    $analysis = ConvertFrom-VtResponse -Response $null
                    break
                }
                elseif ($outcome.Retryable -and $attempt -lt $settings.vtRetries) {
                    continue
                }
                else {
                    $requestError = $outcome.Error
                    break
                }
            }
            if ($null -eq $analysis) {
                $result = [PSCustomObject]@{
                    Name = $candidate.Name; Path = $candidate.Path; Source = $candidate.Source
                    SHA256 = $hash; Status = "error"; Malicious = 0; Suspicious = 0; Undetected = 0
                    Harmless = 0; Total = 0; ThreatName = ""; AnalysisDate = ""
                    Detections = @(); FromCache = $false; Error = $requestError
                }
                if ([string]::IsNullOrWhiteSpace($terminalReason) -and $requestError) { $terminalReason = $requestError }
            }
            else {
                $result = [PSCustomObject]@{
                    Name = $candidate.Name; Path = $candidate.Path; Source = $candidate.Source
                    SHA256 = $hash; Status = [string]$analysis.Status; Malicious = [int]$analysis.Malicious
                    Suspicious = [int]$analysis.Suspicious; Undetected = [int]$analysis.Undetected
                    Harmless = [int]$analysis.Harmless; Total = [int]$analysis.Total
                    ThreatName = [string]$analysis.ThreatName; AnalysisDate = [string]$analysis.AnalysisDate
                    Detections = @($analysis.Detections); FromCache = $false; Error = [string]$analysis.Error
                }
                if ($settings.vtCacheDays -gt 0 -and -not $result.Error -and -not $cacheWriteDisabled) {
                    $cacheEntries[$hash] = [PSCustomObject]@{
                        CheckedAt = (Get-Date).ToString("o")
                        Analysis = [PSCustomObject]@{
                            Status = $result.Status; Malicious = $result.Malicious; Suspicious = $result.Suspicious
                            Undetected = $result.Undetected; Harmless = $result.Harmless; Total = $result.Total
                            ThreatName = $result.ThreatName; AnalysisDate = $result.AnalysisDate
                            Detections = @($result.Detections)
                        }
                    }
                    $cacheWarning = Save-VtCache -Path $cachePath -Entries $cacheEntries
                    if ($cacheWarning) {
                        Write-VtLog $cacheWarning "WARN"
                        $cacheWriteDisabled = $true
                    }
                }
            }
        }

        $results.Add($result)
        $statsLine = "Estado VT=$($result.Status); malicious=$($result.Malicious); suspicious=$($result.Suspicious); undetected=$($result.Undetected); harmless=$($result.Harmless)"
        Add-Content -LiteralPath $resultPath -Value "ARCHIVO: $($result.Name)"
        Add-Content -LiteralPath $resultPath -Value "ORIGEN: $($result.Source)"
        Add-Content -LiteralPath $resultPath -Value "SHA256: $hash"
        Add-Content -LiteralPath $resultPath -Value "RUTA: $($result.Path)"
        Add-Content -LiteralPath $resultPath -Value $statsLine
        if ($result.FromCache) { Add-Content -LiteralPath $resultPath -Value "RESULTADO: cache local" }
        if ($result.Error) { Add-Content -LiteralPath $resultPath -Value "DETALLE: $($result.Error)" }
        if ($result.ThreatName) { Add-Content -LiteralPath $resultPath -Value "FAMILIA: $($result.ThreatName)" }
        foreach ($detection in @($result.Detections)) {
            Add-Content -LiteralPath $resultPath -Value "MOTOR: $($detection.Engine) | $($detection.Result)"
        }
        Add-Content -LiteralPath $resultPath -Value ""

        if ($result.Status -eq "malicious" -or $result.Status -eq "suspicious") {
            if ($result.Malicious -ge 10) {
                Add-VtScore -Points 50 -Title "Hash detectado como malicioso por $($result.Malicious) motores VT: $($result.Name)" -Candidate $candidate -Analysis $result
            }
            elseif ($result.Malicious -ge 3) {
                Add-VtScore -Points 30 -Title "Hash detectado como malicioso por $($result.Malicious) motores VT: $($result.Name)" -Candidate $candidate -Analysis $result
            }
            elseif ($result.Malicious -gt 0 -or $result.Suspicious -gt 2) {
                Add-VtScore -Points 15 -Title "Hash con detecciones en VirusTotal: $($result.Name) (malicious=$($result.Malicious), suspicious=$($result.Suspicious))" -Candidate $candidate -Analysis $result
            }
        }
        Write-VtLog "$($candidate.Name): $statsLine$(if ($result.FromCache) { ' [cache]' })"
        if ($result.Status -eq "error" -and $result.Error -match "limite diario|tiempo maximo|tiempo restante|contador diario") {
            $terminalReason = $result.Error
            break
        }
    }
}

foreach ($candidate in $candidates | Select-Object -Skip $results.Count) {
    $results.Add([PSCustomObject]@{
        Name = $candidate.Name; Path = $candidate.Path; Source = $candidate.Source
        SHA256 = $candidate.SHA256; Status = "not_queried"; Malicious = 0; Suspicious = 0
        Undetected = 0; Harmless = 0; Total = 0; ThreatName = ""; AnalysisDate = ""
        Detections = @(); FromCache = $false
        Error = if ($terminalReason) { $terminalReason } else { "No se realizo la consulta por el estado de cuota o disponibilidad." }
    })
}

if ($ownsMutex -and $mutex) {
    try { $mutex.ReleaseMutex() } catch { }
}
if ($mutex) { $mutex.Dispose() }

$canQuery = $launched
$vtLaunched = ($queryCount -gt 0)
$status = if (-not $keyConfigured -or -not $keyValid) { "omitida" }
elseif (-not $canQuery) { "parcial" }
elseif (@($results | Where-Object { $_.Status -in @("error", "not_queried") -or $_.Error }).Count -gt 0) { "parcial" }
elseif ($cacheReadStatus -eq "parcial") { "parcial" }
elseif ($candidates.Count -eq 0) { "analizada" }
else { "analizada" }
if (-not $terminalReason -and $candidates.Count -eq 0) {
    $terminalReason = "No habia hashes priorizados y el muestreo aleatorio esta desactivado o vacio."
}
elseif (-not $terminalReason -and $queryCount -eq 0 -and $cacheHitCount -gt 0) {
    $terminalReason = "Los resultados seleccionados se recuperaron de la cache; no hubo solicitudes de red."
}
$resultDocument = [PSCustomObject]@{
    Module = "M3"
    Version = "2.0"
    CollectedAt = (Get-Date).ToString("o")
    DurationSeconds = [Math]::Round(((Get-Date) - $startTime).TotalSeconds, 2)
    Status = $status
    ModuleExecuted = $true
    Launched = [bool]$vtLaunched
    QueryCount = $queryCount
    QueriedHashCount = $queriedHashCount
    CacheHitCount = $cacheHitCount
    CandidateCount = $selection.CandidateCount
    EligibleCount = $selection.EligibleCount
    SelectedCount = $selection.SelectedCount
    UnselectedCount = $selection.UnselectedCount
    Sampled = [bool]$selection.WasSampled
    SampleSeed = if ($selection.WasSampled) { $settings.vtSampleSeed } else { $null }
    DailyLimit = $settings.vtDailyLimit
    RequestsPerMinute = $settings.vtRequestsPerMinute
    MaxHashes = $settings.vtMaxHashes
    TerminalReason = $terminalReason
    ErrorCount = @($results | Where-Object { $_.Status -eq "error" }).Count
    Results = @($results.ToArray())
}
try {
    $resultDocument | ConvertTo-Json -Depth 10 |
        Set-Content -LiteralPath $statusPath -Encoding UTF8 -ErrorAction Stop
    $moduleState = [PSCustomObject]@{
        Module = "M3"; Version = "2.0"; CollectedAt = (Get-Date).ToUniversalTime().ToString("o")
        DurationSeconds = [Math]::Round(((Get-Date) - $startTime).TotalSeconds, 2)
        Status = $status; ErrorCount = $resultDocument.ErrorCount
        Sources = @(
            [PSCustomObject]@{ Name = "VirusTotal API"; Status = if ($vtLaunched) { $status } elseif ($status -eq "omitida") { "omitida" } else { "parcial" } }
            [PSCustomObject]@{ Name = "Cache local"; Status = $cacheReadStatus }
        )
    }
    $moduleState | ConvertTo-Json -Depth 6 |
        Set-Content -LiteralPath (Join-Path $OutDir "modulo3_estado.json") -Encoding UTF8 -ErrorAction Stop
}
catch {
    Write-VtLog "No se pudo guardar virustotal_estado.json." "ERROR"
}
Add-Content -LiteralPath $logPath -Value "Resumen: estado=$status; consultados=$queryCount; cache=$cacheHitCount; candidatos=$($selection.SelectedCount); sin seleccionar=$($selection.UnselectedCount)."
Add-Content -LiteralPath $logPath -Value "[ESTADO] Modulo=ejecutado; VT_lanzado=$vtLaunched; hashes_consultados=$queriedHashCount; solicitudes=$queryCount; cache=$cacheHitCount; motivo=$terminalReason"
Set-Content -LiteralPath $ScoreFile -Value "SCORE=$score`nALERTAS=$alerts" -Encoding ASCII
Write-Host "  [M3] Finalizado: $queryCount solicitudes; $cacheHitCount desde cache; estado $status."
