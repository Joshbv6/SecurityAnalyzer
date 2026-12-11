param(
    [Parameter(Mandatory = $true)]
    [string]$OutDir
)

$Log = Join-Path $OutDir "modulo1_base.txt"
$ErrorActionPreference = "Continue"
$Sep = "=" * 64

function Get-FileSignatureInfo {
    param([string]$Path)

    try {
        $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $signer = ""
        if ($null -ne $signature.SignerCertificate) {
            $signer = $signature.SignerCertificate.Subject
        }

        return [PSCustomObject]@{
            Status = [string]$signature.Status
            Signer = $signer
        }
    }
    catch {
        return [PSCustomObject]@{
            Status = "Unavailable"
            Signer = $_.Exception.Message
        }
    }
}

function Get-TaskTargetPath {
    param(
        [string]$Execute,
        [string]$Arguments
    )

    $target = [Environment]::ExpandEnvironmentVariables([string]$Execute).Trim()
    $argumentsExpanded = [Environment]::ExpandEnvironmentVariables([string]$Arguments)
    $hostName = [IO.Path]::GetFileName($target).ToLowerInvariant()

    if ($hostName -match '^(powershell|pwsh|wscript|cscript|cmd|rundll32|regsvr32|python|pythonw|py)\.exe$') {
        $scriptMatch = [regex]::Match(
            $argumentsExpanded,
            '(?i)"(?<path>[^"]+\.(?:ps1|vbs|js|bat|cmd|exe|dll|py))"|(?<path>[A-Z]:\\[^\s"]+\.(?:ps1|vbs|js|bat|cmd|exe|dll|py))'
        )
        if ($scriptMatch.Success) {
            $target = $scriptMatch.Groups["path"].Value
        }
    }

    $target = $target.Trim('"')
    $target = $target -replace '^(?:\\\?\?\\|\\\\\?\\)', ''
    if ($target -match '^\\SystemRoot\\') {
        $target = Join-Path $env:windir $target.Substring(12)
    }

    if (-not [IO.Path]::IsPathRooted($target)) {
        $command = Get-Command -Name $target -CommandType Application -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if ($null -ne $command) {
            $target = $command.Source
        }
    }

    return $target
}

Add-Content -LiteralPath $Log -Value ""
Add-Content -LiteralPath $Log -Value "[FIRMAS DIGITALES - MODULO 1]"
Add-Content -LiteralPath $Log -Value $Sep

$knownFindings = @(
    "xmrig", "minerd", "cpuminer", "cgminer", "bfgminer", "nicehashminer",
    "ethminer", "nbminer", "phoenixminer", "teamredminer", "lolminer",
    "gminer", "t-rex", "kawpowminer", "wildrig", "cryptonight", "claymore",
    "excavator", "cast_xmr", "srbminer", "darkcomet", "njrat", "nanocore",
    "remcos", "asyncrat", "quasarrat", "emotet", "trickbot", "dridex",
    "agent", "loic", "hoic", "pyloris", "slowloris", "hulk"
)

Add-Content -LiteralPath $Log -Value "Firmas de procesos detectados por indicadores conocidos:"
$matchedProcesses = @(
    Get-Process -ErrorAction SilentlyContinue |
    Where-Object { $knownFindings -contains $_.ProcessName.ToLowerInvariant() }
)

foreach ($process in $matchedProcesses) {
    $path = $null
    try {
        $path = $process.Path
    }
    catch {
        $path = $null
    }

    if ([string]::IsNullOrWhiteSpace($path)) {
        Add-Content -LiteralPath $Log -Value (
            "  [FIRMA NO DISPONIBLE] $($process.ProcessName) PID=$($process.Id): ruta inaccesible"
        )
        continue
    }

    $signature = Get-FileSignatureInfo -Path $path
    Add-Content -LiteralPath $Log -Value (
        "  [FIRMA] $($process.ProcessName) PID=$($process.Id) | Firma=$($signature.Status) | Firmante=$($signature.Signer) | Ruta=$path"
    )
}

Add-Content -LiteralPath $Log -Value ""
Add-Content -LiteralPath $Log -Value "Firmas de autoarranques desde TEMP:"
try {
    $runKey = Get-ItemProperty -LiteralPath "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -ErrorAction Stop
    foreach ($property in $runKey.PSObject.Properties) {
        if ($property.Name -match '^PS') {
            continue
        }

        $command = [Environment]::ExpandEnvironmentVariables([string]$property.Value)
        if ($command -notmatch '(?i)\\(Temp|AppData\\Local\\Temp)\\') {
            continue
        }

        $pathMatch = [regex]::Match(
            $command,
            '(?i)^\s*"(?<path>[^"]+\.(?:exe|com|bat|cmd|ps1|vbs|py))"|^\s*(?<path>[^\s"]+\.(?:exe|com|bat|cmd|ps1|vbs|py))'
        )
        $target = ""
        if ($pathMatch.Success) {
            $runArguments = $command.Substring($pathMatch.Length)
            $target = Get-TaskTargetPath `
                -Execute $pathMatch.Groups["path"].Value `
                -Arguments $runArguments
        }
        $signatureStatus = "No verificable"
        $signer = ""

        if ($target -and (Test-Path -LiteralPath $target -PathType Leaf)) {
            $signature = Get-FileSignatureInfo -Path $target
            $signatureStatus = $signature.Status
            $signer = $signature.Signer
        }

        Add-Content -LiteralPath $Log -Value (
            "  [FIRMA] Run\$($property.Name) | Objetivo=$target | Firma=$signatureStatus | Firmante=$signer"
        )
    }
}
catch {
    Add-Content -LiteralPath $Log -Value (
        "  [!] No se pudieron revisar las firmas de autoarranques: $($_.Exception.Message)"
    )
}

Add-Content -LiteralPath $Log -Value ""
Add-Content -LiteralPath $Log -Value "Firmas de ejecutables y scripts encontrados en TEMP:"
$tempPaths = @($env:TEMP, "$env:windir\Temp") |
    Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
    Select-Object -Unique
$tempFiles = @()

foreach ($tempPath in $tempPaths) {
    if (Test-Path -LiteralPath $tempPath -PathType Container) {
        $tempFiles += Get-ChildItem -LiteralPath $tempPath -File -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.Extension -match '^\.(exe|ps1|vbs)$' }
    }
}

foreach ($file in ($tempFiles | Sort-Object -Property FullName -Unique)) {
    $signature = Get-FileSignatureInfo -Path $file.FullName
    Add-Content -LiteralPath $Log -Value (
        "  [FIRMA] $($file.FullName) | Firma=$($signature.Status) | Firmante=$($signature.Signer)"
    )
}

Add-Content -LiteralPath $Log -Value ""
Add-Content -LiteralPath $Log -Value "Firmas de acciones de tareas programadas sospechosas:"
try {
    $tasks = @(Get-ScheduledTask -ErrorAction Stop)
    foreach ($task in $tasks) {
        foreach ($action in @($task.Actions)) {
            $execute = [Environment]::ExpandEnvironmentVariables([string]$action.Execute)
            $arguments = [Environment]::ExpandEnvironmentVariables([string]$action.Arguments)
            if ([string]::IsNullOrWhiteSpace($execute)) {
                continue
            }

            $target = Get-TaskTargetPath -Execute $execute -Arguments $arguments
            $writablePath = $target -match '(?i)\\(AppData|Temp|Downloads)\\|\\Users\\Public\\|\\ProgramData\\'
            $suspiciousArguments = $arguments -match '(?i)(?:^|\s)-(?:enc|encodedcommand)\b|DownloadString|FromBase64String|Invoke-WebRequest|Start-BitsTransfer|IEX\s*\('

            if (-not ($writablePath -or $suspiciousArguments)) {
                continue
            }

            $signatureStatus = "No verificable"
            $signer = ""
            if (Test-Path -LiteralPath $target -PathType Leaf) {
                $signature = Get-FileSignatureInfo -Path $target
                $signatureStatus = $signature.Status
                $signer = $signature.Signer
            }

            $level = if ($signatureStatus -eq "Valid") { "REVISION" } else { "!!!" }
            Add-Content -LiteralPath $Log -Value (
                "  [$level] Tarea=$($task.TaskPath)$($task.TaskName) | Ejecuta=$execute | Argumentos=$arguments | Objetivo=$target | Firma=$signatureStatus | Firmante=$signer"
            )
        }
    }
}
catch {
    Add-Content -LiteralPath $Log -Value (
        "  [!] No se pudieron analizar las acciones de tareas programadas: $($_.Exception.Message)"
    )
}

Add-Content -LiteralPath $Log -Value $Sep
