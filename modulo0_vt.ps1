function Get-VtCandidates {
    param(
        [object[]]$ProcessRows = @(),
        [object[]]$FileRows = @(),
        [int]$SampleSize = 0,
        [int]$SampleSeed = 0,
        [int]$MaxHashes = 20
    )

    $prioritized = @{}
    $all = @{}
    foreach ($row in $ProcessRows) {
        $hash = ([string]$row.SHA256).Trim().ToLowerInvariant()
        if ($hash -notmatch '^[a-f0-9]{64}$') { continue }
        $candidate = [PSCustomObject]@{
            Name = [string]$row.Nombre; Path = [string]$row.Ruta
            SHA256 = $hash; Source = "Proceso"; Reason = "Proceso sospechoso o sin firma"
        }
        if (-not $all.ContainsKey($hash)) { $all[$hash] = $candidate }
        if ([string]$row.Sospecha -match '^(?i:true|1)$' -or [string]$row.Firmado -match '^(?i:false|0)$') {
            $prioritized[$hash] = $candidate
        }
    }
    foreach ($row in $FileRows) {
        $hash = ([string]$row.SHA256).Trim().ToLowerInvariant()
        if ($hash -notmatch '^[a-f0-9]{64}$') { continue }
        $candidate = [PSCustomObject]@{
            Name = [string]$row.Name; Path = [string]$row.Path
            SHA256 = $hash; Source = "Archivo P5"; Reason = "Binario referenciado por persistencia P2"
        }
        if (-not $all.ContainsKey($hash)) { $all[$hash] = $candidate }
        if ([string]$row.ReferencedByPersistence -match '^(?i:true|1)$') {
            $prioritized[$hash] = $candidate
        }
    }

    $wasSampled = $false
    if ($prioritized.Count -gt 0) {
        $selected = @($prioritized.Values | Sort-Object SHA256)
    }
    elseif ($SampleSize -gt 0) {
        $wasSampled = $true
        $random = New-Object System.Random($SampleSeed)
        $selected = @($all.Values | Sort-Object SHA256)
        for ($index = $selected.Count - 1; $index -gt 0; $index--) {
            $swapIndex = $random.Next($index + 1)
            $temporary = $selected[$index]
            $selected[$index] = $selected[$swapIndex]
            $selected[$swapIndex] = $temporary
        }
        $selected = @($selected | Select-Object -First ([Math]::Min($SampleSize, $selected.Count)))
    }
    else {
        $selected = @()
    }
    $candidateCount = $selected.Count
    $selected = @($selected | Select-Object -First $MaxHashes)
    return [PSCustomObject]@{
        Items = $selected
        CandidateCount = $candidateCount
        SelectedCount = $selected.Count
        UnselectedCount = [Math]::Max(0, $all.Count - $selected.Count)
        WasSampled = $wasSampled
        EligibleCount = $all.Count
    }
}

function ConvertFrom-VtResponse {
    param([AllowNull()][object]$Response)

    if ($null -eq $Response) {
        return [PSCustomObject]@{
            Status = "unknown"; Malicious = 0; Suspicious = 0; Undetected = 0; Harmless = 0
            Total = 0; ThreatName = ""; AnalysisDate = ""; Detections = @()
        }
    }
    try {
        $attributes = $Response.data.attributes
        $stats = $attributes.last_analysis_stats
        if ($null -eq $attributes -or $null -eq $stats) { throw "Respuesta sin estadisticas de analisis." }
        $malicious = [int]$stats.malicious
        $suspicious = [int]$stats.suspicious
        $undetected = [int]$stats.undetected
        $harmless = [int]$stats.harmless
        $status = if ($malicious -gt 0) { "malicious" }
        elseif ($suspicious -gt 0) { "suspicious" }
        elseif ($undetected -gt 0) { "undetected" }
        elseif ($harmless -gt 0) { "harmless" }
        else { "unknown" }
        $detections = @()
        if ($attributes.last_analysis_results) {
            $detections = @($attributes.last_analysis_results.PSObject.Properties |
                Where-Object { $_.Value.category -in @("malicious", "suspicious") } |
                ForEach-Object { [PSCustomObject]@{ Engine = $_.Name; Result = [string]$_.Value.result } })
        }
        return [PSCustomObject]@{
            Status = $status; Malicious = $malicious; Suspicious = $suspicious
            Undetected = $undetected; Harmless = $harmless
            Total = $malicious + $suspicious + $undetected + $harmless
            ThreatName = [string]$attributes.meaningful_name
            AnalysisDate = [string]$attributes.last_analysis_date
            Detections = $detections
        }
    }
    catch {
        return [PSCustomObject]@{
            Status = "unknown"; Malicious = 0; Suspicious = 0; Undetected = 0; Harmless = 0
            Total = 0; ThreatName = ""; AnalysisDate = ""; Detections = @()
            Error = "La respuesta de VirusTotal no contenia estadisticas utilizables."
        }
    }
}

function Invoke-VtRequest {
    param(
        [Parameter(Mandatory = $true)][string]$Hash,
        [Parameter(Mandatory = $true)][string]$ApiKey,
        [Parameter(Mandatory = $true)][int]$TimeoutSeconds,
        [scriptblock]$RequestInvoker
    )

    $uri = "https://www.virustotal.com/api/v3/files/$Hash"
    $headers = @{ "x-apikey" = $ApiKey }
    try {
        if ($RequestInvoker) {
            $response = & $RequestInvoker $uri $headers $TimeoutSeconds
        }
        else {
            $response = Invoke-RestMethod -Uri $uri -Headers $headers -Method Get `
                -TimeoutSec $TimeoutSeconds -ErrorAction Stop
        }
        return [PSCustomObject]@{ Status = "success"; Response = $response; Retryable = $false; Error = "" }
    }
    catch {
        $statusCode = 0
        try { $statusCode = [int]$_.Exception.Response.StatusCode } catch { }
        if ($statusCode -eq 404) {
            return [PSCustomObject]@{ Status = "unknown"; Response = $null; Retryable = $false; Error = "" }
        }
        $retryable = ($statusCode -eq 429 -or $statusCode -ge 500 -or
            $_.Exception -is [System.TimeoutException] -or
            $_.Exception -is [System.Net.WebException])
        $errorText = if ($statusCode -eq 429) { "VirusTotal rechazo la solicitud por limite de tasa." }
        elseif ($statusCode -ge 500) { "VirusTotal devolvio un error temporal del servicio." }
        else { "La solicitud a VirusTotal fallo o excedio el tiempo limite." }
        return [PSCustomObject]@{
            Status = "error"; Response = $null; Retryable = $retryable; Error = $errorText
        }
    }
}

function Get-VtStateDirectory {
    if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        return [PSCustomObject]@{ Path = ""; Error = "LOCALAPPDATA no esta disponible; no se puede mantener el limite diario con seguridad." }
    }
    $path = Join-Path $env:LOCALAPPDATA "SecurityAnalyzer"
    try {
        if (-not (Test-Path -LiteralPath $path -PathType Container)) {
            New-Item -ItemType Directory -Path $path -Force -ErrorAction Stop | Out-Null
        }
        return [PSCustomObject]@{ Path = $path; Error = "" }
    }
    catch {
        return [PSCustomObject]@{ Path = ""; Error = "No se pudo preparar el almacenamiento local de cuota y cache." }
    }
}

function Read-VtCache {
    param([Parameter(Mandatory = $true)][string]$Path)

    $entries = @{}
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return [PSCustomObject]@{ Entries = $entries; Warning = "" }
    }
    try {
        $document = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        foreach ($property in $document.PSObject.Properties) {
            if ($property.Name -match '^[a-f0-9]{64}$') { $entries[$property.Name] = $property.Value }
        }
        return [PSCustomObject]@{ Entries = $entries; Warning = "" }
    }
    catch {
        return [PSCustomObject]@{ Entries = $entries; Warning = "La cache VT local esta corrupta o no se pudo leer; se omitira y se reconstruira." }
    }
}

function Save-VtCache {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][object]$Entries)

    $temporaryPath = "$Path.$([Guid]::NewGuid().ToString('N')).tmp"
    try {
        $Entries | ConvertTo-Json -Depth 8 |
            Set-Content -LiteralPath $temporaryPath -Encoding UTF8 -ErrorAction Stop
        Move-Item -LiteralPath $temporaryPath -Destination $Path -Force -ErrorAction Stop
        return ""
    }
    catch {
        if (Test-Path -LiteralPath $temporaryPath) {
            Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue
        }
        return "No se pudo guardar la cache VT local."
    }
}

function Read-VtDailyUsage {
    param([Parameter(Mandatory = $true)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return [PSCustomObject]@{ Valid = $true; Date = (Get-Date -Format "yyyy-MM-dd"); Count = 0 }
    }
    try {
        $document = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        $storedDate = [DateTime]::MinValue
        if (-not [DateTime]::TryParseExact(
            [string]$document.Date,
            "yyyy-MM-dd",
            [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::None,
            [ref]$storedDate
        )) {
            throw "Fecha diaria invalida."
        }
        if ($storedDate.Date -gt (Get-Date).Date) { throw "Fecha diaria futura invalida." }
        $count = 0
        if ($storedDate.Date -lt (Get-Date).Date) {
            return [PSCustomObject]@{ Valid = $true; Date = (Get-Date -Format "yyyy-MM-dd"); Count = 0 }
        }
        if (-not [int]::TryParse([string]$document.Count, [ref]$count) -or $count -lt 0) {
            throw "Conteo diario invalido."
        }
        return [PSCustomObject]@{ Valid = $true; Date = [string]$document.Date; Count = $count }
    }
    catch {
        return [PSCustomObject]@{ Valid = $false; Date = (Get-Date -Format "yyyy-MM-dd"); Count = 0 }
    }
}

function Save-VtDailyUsage {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Date,
        [Parameter(Mandatory = $true)][int]$Count
    )

    $temporaryPath = "$Path.$([Guid]::NewGuid().ToString('N')).tmp"
    try {
        [PSCustomObject]@{ Date = $Date; Count = $Count } | ConvertTo-Json |
            Set-Content -LiteralPath $temporaryPath -Encoding UTF8 -ErrorAction Stop
        Move-Item -LiteralPath $temporaryPath -Destination $Path -Force -ErrorAction Stop
        return $true
    }
    catch {
        if (Test-Path -LiteralPath $temporaryPath) {
            Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue
        }
        return $false
    }
}
