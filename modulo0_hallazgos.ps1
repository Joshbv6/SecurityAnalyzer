param(
    [ValidateSet("Reset", "ImportLog", "ProcessPaths", "Validate")]
    [string]$Operation = "Validate",
    [string]$OutDir = "$PSScriptRoot\reports",
    [string]$LogPath,
    [string]$Module,
    [string]$ProcessName
)

$FindingsPath = Join-Path $OutDir "hallazgos.jsonl"

function Test-SecurityFinding {
    param([object]$Finding)

    $required = @("id","module","category","title","severity","confidence","points","timestamp","evidence","check_status","recommendation")
    foreach ($name in $required) {
        $property = $Finding.PSObject.Properties | Where-Object { $_.Name -eq $name } | Select-Object -First 1
        if ($null -eq $property -or [string]::IsNullOrWhiteSpace([string]$Finding.$name)) {
            return [PSCustomObject]@{ Valid = $false; Error = "Campo requerido ausente: $name" }
        }
    }
    if ($Finding.points -isnot [long] -and $Finding.points -isnot [int]) {
        return [PSCustomObject]@{ Valid = $false; Error = "points debe ser entero" }
    }
    if ([int]$Finding.points -lt 0) {
        return [PSCustomObject]@{ Valid = $false; Error = "points no puede ser negativo" }
    }
    if ($Finding.severity -notin @("critica","alta","media","baja","informativa")) {
        return [PSCustomObject]@{ Valid = $false; Error = "severity invalida" }
    }
    if ($Finding.confidence -notin @("alta","media","baja","desconocida")) {
        return [PSCustomObject]@{ Valid = $false; Error = "confidence invalida" }
    }
    if ($Finding.check_status -notin @("analizada","hallazgo","parcial","omitida","no compatible","error")) {
        return [PSCustomObject]@{ Valid = $false; Error = "check_status invalido" }
    }
    return [PSCustomObject]@{ Valid = $true; Error = "" }
}

function Get-SecurityFindings {
    param([string]$Path = $script:FindingsPath)
    $items = @()
    if (-not (Test-Path -LiteralPath $Path)) { return $items }
    foreach ($line in Get-Content -LiteralPath $Path -Encoding UTF8) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try {
            $finding = $line | ConvertFrom-Json
            $check = Test-SecurityFinding $finding
            if ($check.Valid) { $items = @($items) + @($finding) }
        } catch {}
    }
    return $items
}

function Add-SecurityFinding {
    param(
        [Parameter(Mandatory=$true)][string]$Module,
        [Parameter(Mandatory=$true)][string]$Category,
        [Parameter(Mandatory=$true)][string]$Title,
        [ValidateSet("critica","alta","media","baja","informativa")][string]$Severity="media",
        [ValidateSet("alta","media","baja","desconocida")][string]$Confidence="media",
        [int]$Points=0,
        [string]$Path,
        [string]$Process,
        [string]$Task,
        [string]$Hash,
        [string]$Signature,
        [string]$Evidence,
        [ValidateSet("analizada","hallazgo","parcial","omitida","no compatible","error")][string]$CheckStatus="hallazgo",
        [string]$Recommendation="Revisar manualmente la evidencia y confirmar el contexto."
    )

    $timestamp = Get-Date -Format "yyyy-MM-ddTHH:mm:ssK"
    $stable = "$Module|$Category|$Title|$Path|$Process|$Task|$Hash|$Evidence"
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $bytes = [Text.Encoding]::UTF8.GetBytes($stable)
    $idBytes = $sha.ComputeHash($bytes)
    $id = (-join ($idBytes | ForEach-Object { $_.ToString("x2") })).Substring(0,16)

    $finding = [ordered]@{
        id=$id; module=$Module; category=$Category; title=$Title
        severity=$Severity; confidence=$Confidence; points=$Points
        timestamp=$timestamp; path=$Path; process=$Process; task=$Task
        hash=$Hash; signature=$Signature; evidence=$Evidence
        check_status=$CheckStatus; recommendation=$Recommendation
    }
    $check = Test-SecurityFinding ([PSCustomObject]$finding)
    if (-not $check.Valid) { throw $check.Error }

    $existing = Get-SecurityFindings -Path $script:FindingsPath
    if ($existing.id -contains $id) { return $false }
    ([PSCustomObject]$finding | ConvertTo-Json -Compress -Depth 4) |
        Add-Content -LiteralPath $script:FindingsPath -Encoding UTF8
    return $true
}

function Test-VtApiKeyFormat {
    param([AllowNull()][string]$ApiKey)
    if ([string]::IsNullOrWhiteSpace($ApiKey)) { return $false }
    return [regex]::IsMatch($ApiKey.Trim(), '^[A-Za-z0-9]{64}$')
}

function Resolve-VtApiKey {
    $fromEnv = $env:SECURITY_ANALYZER_VT_API_KEY
    if ([string]::IsNullOrWhiteSpace($fromEnv)) { $fromEnv = $env:VT_API_KEY }
    if (-not [string]::IsNullOrWhiteSpace($fromEnv)) {
        $key = $fromEnv.Trim()
        return [PSCustomObject]@{ Key=$key; Source="variable de entorno"; Valid=(Test-VtApiKeyFormat $key) }
    }
    $file = Join-Path $env:USERPROFILE ".vtapikey"
    if (Test-Path -LiteralPath $file) {
        try {
            $key = (Get-Content -LiteralPath $file -Raw -ErrorAction Stop).Trim()
            return [PSCustomObject]@{ Key=$key; Source=$file; Valid=(Test-VtApiKeyFormat $key) }
        } catch {
            return [PSCustomObject]@{ Key=""; Source=$file; Valid=$false }
        }
    }
    return [PSCustomObject]@{ Key=""; Source="ninguna"; Valid=$false }
}

if ($MyInvocation.InvocationName -ne ".") {
    switch ($Operation) {
        "Reset" { Set-Content -LiteralPath $FindingsPath -Value "" -Encoding UTF8 }
        "ImportLog" {
            if (-not (Test-Path -LiteralPath $LogPath)) { break }
            foreach ($line in Get-Content -LiteralPath $LogPath -Encoding UTF8) {
                if ($line -match '\[ALERT\]\s*\[\+(?<points>\d+)\s+pts\]\s*(?<title>.*)$') {
                    try {
                        Add-SecurityFinding -Module $Module -Category "modulo1" -Title $Matches["title"] `
                            -Severity "media" -Confidence "media" -Points ([int]$Matches["points"]) `
                            -Evidence $line.Trim() -CheckStatus "hallazgo"
                    } catch {}
                }
            }
        }
        "ProcessPaths" {
            if ([string]::IsNullOrWhiteSpace($ProcessName)) {
                throw "ProcessName es obligatorio para ProcessPaths."
            }
            $escapedName = $ProcessName.Replace("'", "''")
            try {
                $processes = @(Get-CimInstance -ClassName Win32_Process -Filter "Name='$escapedName'" -ErrorAction Stop)
            } catch {
                Write-Output "  [ERROR_PROCESO_RUTA] No se pudo consultar '$ProcessName': $($_.Exception.Message)"
                exit 1
            }
            if ($processes.Count -eq 0) {
                Write-Output "  [WARN_PROCESO_RUTA] No se encontró una instancia de '$ProcessName' al consultar PID y ruta."
            }
            foreach ($process in $processes) {
                $path = [string]$process.ExecutablePath
                if ([string]::IsNullOrWhiteSpace($path)) {
                    $path = "No disponible (Windows no expuso la ruta o faltan permisos)"
                }
                Write-Output "  [PROCESO_RUTA] Proceso=$ProcessName | PID=$($process.ProcessId) | Ruta=$path"
            }
        }
        "Validate" {
            $invalid = @()
            $seen = @{}
            foreach ($finding in Get-SecurityFindings -Path $FindingsPath) {
                if ($seen.ContainsKey($finding.id)) { $invalid += "ID duplicado: $($finding.id)" }
                $seen[$finding.id] = $true
            }
            if ($invalid.Count -gt 0) { throw ($invalid -join "; ") }
        }
    }
}
