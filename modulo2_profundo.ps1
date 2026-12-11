# ================================================================
# MODULO 2 - Analisis Profundo con PowerShell
# Parametros:
#   -OutDir <ruta>
#   -ScoreFile <ruta>
#
# Enfoque:
#   - Inventario y hash SHA256 de procesos
#   - Comprobacion de rutas de procesos del sistema
#   - Recuento de procesos unicos
#   - Inspeccion de DLL cargadas
#   - Persistencia WMI
#   - Historial de PowerShell
#   - Conexion de procesos con IPs publicas
#   - Drivers
#   - Claves de persistencia del Registro
#   - Ejecutables modificados recientemente
#
# Nota:
#   Este modulo no modifica Defender, AMSI ni las politicas de
#   seguridad del sistema.
# ================================================================

# ================================================================
# MODULO 2 - Analisis Profundo con PowerShell
# ================================================================

param(
    [string]$OutDir,
    [string]$ScoreFile
)

# Valores por defecto
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $PSScriptRoot "reports"
}

if ([string]::IsNullOrWhiteSpace($ScoreFile)) {
    $ScoreFile = Join-Path $OutDir "score.txt"
}

$ErrorActionPreference = "Continue"

# ----------------------------------------------------------------
# Preparar directorios
# ----------------------------------------------------------------

if (-not (Test-Path -LiteralPath $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
}

$Log = Join-Path $OutDir "modulo2_profundo.txt"
$Sep = "=" * 64

# ----------------------------------------------------------------
# Leer score acumulado
# ----------------------------------------------------------------

$Score = 0
$Alertas = 0

if (Test-Path -LiteralPath $ScoreFile) {
    try {
        foreach ($line in Get-Content -LiteralPath $ScoreFile -ErrorAction Stop) {

            if ($line -match '^SCORE=(-?\d+)$') {
                $Score = [int]$Matches[1]
            }

            elseif ($line -match '^ALERTAS=(\d+)$') {
                $Alertas = [int]$Matches[1]
            }
        }
    }
    catch {
        Add-Content -LiteralPath $Log -Value "ERROR leyendo ScoreFile: $($_.Exception.Message)"
    }
}

# ----------------------------------------------------------------
# Funciones
# ----------------------------------------------------------------

function Write-Log {
    param(
        [string]$Message,
        [ValidateSet("INFO", "OK", "ALERT", "WARN")]
        [string]$Level = "INFO"
    )

    $Line = "  [$Level] $Message"

    try {
        Add-Content -LiteralPath $Log -Value $Line
    }
    catch {
        # No detener el analisis por un problema de escritura
    }

    switch ($Level) {
        "ALERT" {
            Write-Host $Line -ForegroundColor Red
        }
        "OK" {
            Write-Host $Line -ForegroundColor Green
        }
        "WARN" {
            Write-Host $Line -ForegroundColor Yellow
        }
        default {
            Write-Host $Line
        }
    }
}

function Add-Score {
    param(
        [int]$Points,
        [string]$Reason
    )

    $script:Score += $Points
    $script:Alertas += 1

    Write-Log "[+$Points pts] $Reason" "ALERT"
}

function Test-PublicIPv4 {
    param(
        [string]$IPAddress
    )

    if ([string]::IsNullOrWhiteSpace($IPAddress)) {
        return $false
    }

    # Elimina corchetes de IPv6, si aparecen
    $IP = $IPAddress.Trim("[]")

    if ($IP -notmatch '^\d{1,3}(\.\d{1,3}){3}$') {
        return $false
    }

    $parts = $IP.Split('.') | ForEach-Object { [int]$_ }

    if ($parts.Count -ne 4) {
        return $false
    }

    # Rangos privados / reservados habituales
    if ($parts[0] -eq 10) {
        return $false
    }

    if ($parts[0] -eq 127) {
        return $false
    }

    if ($parts[0] -eq 169 -and $parts[1] -eq 254) {
        return $false
    }

    if ($parts[0] -eq 192 -and $parts[1] -eq 168) {
        return $false
    }

    if ($parts[0] -eq 172 -and $parts[1] -ge 16 -and $parts[1] -le 31) {
        return $false
    }

    if ($parts[0] -eq 0) {
        return $false
    }

    # Multicast
    if ($parts[0] -ge 224 -and $parts[0] -le 239) {
        return $false
    }

    return $true
}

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
    $commandText = $target
    $commandMatch = [regex]::Match(
        $target,
        '(?i)^\s*"(?<path>[^"]+\.(?:exe|com|bat|cmd|ps1|vbs|js|dll|py))"|^\s*(?<path>[A-Z]:\\.*?\.(?:exe|com|bat|cmd|ps1|vbs|js|dll|py))(?=\s|,|$)'
    )
    if ($commandMatch.Success) {
        $target = $commandMatch.Groups["path"].Value
        if ([string]::IsNullOrWhiteSpace($argumentsExpanded)) {
            $argumentsExpanded = $commandText.Substring($commandMatch.Length)
        }
    }
    else {
        $target = $target.Trim('"')
    }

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

function Format-TaskInterval {
    param([string]$Interval)

    if ([string]::IsNullOrWhiteSpace($Interval)) {
        return ""
    }

    try {
        $duration = [System.Xml.XmlConvert]::ToTimeSpan($Interval)
        $parts = @()
        if ($duration.Days -gt 0) {
            $parts += "$($duration.Days) d"
        }
        if ($duration.Hours -gt 0) {
            $parts += "$($duration.Hours) h"
        }
        if ($duration.Minutes -gt 0) {
            $parts += "$($duration.Minutes) min"
        }
        if ($duration.Seconds -gt 0) {
            $parts += "$($duration.Seconds) s"
        }
        if ($parts.Count -eq 0) {
            return $Interval
        }

        return ($parts -join " ")
    }
    catch {
        return $Interval
    }
}

function Get-TaskFrequency {
    param($Task)

    $descriptions = @()
    foreach ($trigger in @($Task.Triggers)) {
        if ($null -eq $trigger) {
            continue
        }

        $triggerType = [string]$trigger.CimClass
        if ($triggerType -match ':([^:]+)$') {
            $triggerType = $Matches[1]
        }

        switch -Regex ($triggerType) {
            'DailyTrigger$' {
                $description = "Diaria (cada $($trigger.DaysInterval) dia(s))"
                break
            }
            'WeeklyTrigger$' {
                $description = "Semanal (cada $($trigger.WeeksInterval) semana(s); dias: $($trigger.DaysOfWeek))"
                break
            }
            'MonthlyDOWTrigger$' {
                $description = "Mensual por dia de semana (semanas: $($trigger.WeeksOfMonth); dias: $($trigger.DaysOfWeek); meses: $($trigger.MonthsOfYear))"
                break
            }
            'MonthlyTrigger$' {
                $description = "Mensual (dias: $($trigger.DaysOfMonth); meses: $($trigger.MonthsOfYear))"
                break
            }
            'LogonTrigger$' {
                $description = "Al iniciar sesion"
                if (-not [string]::IsNullOrWhiteSpace([string]$trigger.UserId)) {
                    $description += " de $($trigger.UserId)"
                }
                break
            }
            'BootTrigger$' {
                $description = "Al iniciar Windows"
                break
            }
            'RegistrationTrigger$' {
                $description = "Al registrar o actualizar la tarea"
                break
            }
            'EventTrigger$' {
                $description = "Al producirse el evento configurado"
                break
            }
            'SessionStateChangeTrigger$' {
                $description = "Al cambiar el estado de sesion"
                break
            }
            'TimeTrigger$' {
                if ([string]::IsNullOrWhiteSpace([string]$trigger.Repetition.Interval)) {
                    $description = "Una vez (por horario)"
                }
                else {
                    $description = "Por horario"
                }
                break
            }
            default {
                $description = "Trigger $triggerType"
            }
        }

        $repeatInterval = Format-TaskInterval -Interval ([string]$trigger.Repetition.Interval)
        if (-not [string]::IsNullOrWhiteSpace($repeatInterval)) {
            $description += " (repite cada $repeatInterval)"
        }
        if (-not $trigger.Enabled) {
            $description += " [deshabilitado]"
        }
        if (-not [string]::IsNullOrWhiteSpace([string]$trigger.StartBoundary)) {
            $description += " desde $($trigger.StartBoundary)"
        }

        $descriptions += $description
    }

    if ($descriptions.Count -eq 0) {
        return "Sin disparadores registrados (posible ejecucion bajo demanda)"
    }

    return ($descriptions -join "; ")
}

# ----------------------------------------------------------------
# Cabecera
# ----------------------------------------------------------------

Set-Content -LiteralPath $Log -Value ""
Add-Content -LiteralPath $Log -Value $Sep
Add-Content -LiteralPath $Log -Value "  MODULO 2 - ANALISIS PROFUNDO POWERSHELL"
Add-Content -LiteralPath $Log -Value "  Fecha: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Add-Content -LiteralPath $Log -Value "  Equipo: $env:COMPUTERNAME"
Add-Content -LiteralPath $Log -Value "  Usuario: $env:USERNAME"
Add-Content -LiteralPath $Log -Value $Sep
Add-Content -LiteralPath $Log -Value ""

# ================================================================
# BLOQUE A - HASHES SHA256 DE PROCESOS
# ================================================================

Write-Host "`n  [M2-A] Calculando hashes SHA256 de procesos activos..." -ForegroundColor Cyan
Add-Content -LiteralPath $Log -Value "[A] HASHES SHA256 DE PROCESOS"
Add-Content -LiteralPath $Log -Value $Sep

$processList = New-Object System.Collections.Generic.List[object]
$seenPaths = @{}

$runningProcesses = Get-Process -ErrorAction SilentlyContinue

foreach ($proc in $runningProcesses) {

    $path = $null

    try {
        $path = $proc.Path
    }
    catch {
        continue
    }

    if ([string]::IsNullOrWhiteSpace($path)) {
        continue
    }

    if ($seenPaths.ContainsKey($path)) {
        continue
    }

    $seenPaths[$path] = $true

    try {
        $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash

        $signatureStatus = "Unknown"

        try {
            $signature = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
            $signatureStatus = [string]$signature.Status
        }
        catch {
            $signatureStatus = "Unavailable"
        }

        $isSystemPath = $path -match '^[A-Za-z]:\\Windows\\'
        $isUserWritablePath = $path -match '\\Users\\[^\\]+\\(AppData\\|Downloads\\|Desktop\\|Temp\\)|\\Users\\Public\\|\\ProgramData\\'

        $entry = [PSCustomObject]@{
            PID       = $proc.Id
            Nombre    = $proc.ProcessName
            Ruta      = $path
            SHA256    = $hash
            Firma     = $signatureStatus
            Firmado   = ($signatureStatus -eq "Valid")
            Sospecha  = $false
            Motivo    = ""
        }

        # Indicador defensivo:
        # ejecutable sin firma valida en una ubicacion normalmente escribible
        if (($signatureStatus -ne "Valid") -and $isUserWritablePath) {

            $entry.Sospecha = $true
            $entry.Motivo = "Ejecutable sin firma valida en ruta escribible"

            Add-Score 15 `
                "Proceso no firmado en ruta escribible: $($proc.ProcessName) -> $path"
        }

        # Indicador complementario:
        # ejecutable de proceso de sistema fuera de Windows
        if ($proc.ProcessName -match '^(svchost|lsass|csrss|winlogon|services|smss|wininit|spoolsv)$') {

            if (-not $isSystemPath) {

                $entry.Sospecha = $true
                $entry.Motivo = "Proceso de sistema fuera de ruta Windows"

                Add-Score 40 `
                    "Proceso de sistema fuera de una ruta Windows: $($proc.ProcessName) -> $path"
            }
        }

        $processList.Add($entry)

        Add-Content -LiteralPath $Log -Value (
            "  PID:{0,-6} {1,-25} Firma:{2,-12} SHA256:{3}" -f
            $proc.Id,
            $proc.ProcessName,
            $signatureStatus,
            $hash
        )

        Add-Content -LiteralPath $Log -Value "         Ruta: $path"

        if ($entry.Sospecha) {
            Add-Content -LiteralPath $Log -Value "         [!!!] SOSPECHOSO: $($entry.Motivo)"
        }

        Add-Content -LiteralPath $Log -Value ""
    }
    catch {
        Add-Content -LiteralPath $Log -Value (
            "  PID:{0,-6} {1,-25} [Error: {2}]" -f
            $proc.Id,
            $proc.ProcessName,
            $_.Exception.Message
        )
    }
}

# Exportar hashes
$hashCsv = Join-Path $OutDir "hashes_procesos.csv"

try {
    $processList | Export-Csv `
        -LiteralPath $hashCsv `
        -NoTypeInformation `
        -Encoding UTF8

    Write-Log "Hashes exportados a: $hashCsv" "OK"
}
catch {
    Write-Log "No se pudo exportar el CSV de hashes: $($_.Exception.Message)" "WARN"
}

Add-Content -LiteralPath $Log -Value ""

# ================================================================
# BLOQUE B - PROCESOS DEL SISTEMA Y DUPLICADOS
# ================================================================

Write-Host "`n  [M2-B] Comprobando rutas de procesos criticos..." -ForegroundColor Cyan

Add-Content -LiteralPath $Log -Value "[B] PROCESOS DEL SISTEMA"
Add-Content -LiteralPath $Log -Value $Sep

$systemProcessExpected = @{
    "svchost"  = "C:\Windows\System32\svchost.exe"
    "lsass"    = "C:\Windows\System32\lsass.exe"
    "csrss"    = "C:\Windows\System32\csrss.exe"
    "winlogon" = "C:\Windows\System32\winlogon.exe"
    "explorer" = "C:\Windows\explorer.exe"
    "taskhostw" = "C:\Windows\System32\taskhostw.exe"
    "services" = "C:\Windows\System32\services.exe"
    "smss"    = "C:\Windows\System32\smss.exe"
    "wininit" = "C:\Windows\System32\wininit.exe"
    "spoolsv" = "C:\Windows\System32\spoolsv.exe"
}

foreach ($procName in $systemProcessExpected.Keys) {

    $found = Get-Process -Name $procName -ErrorAction SilentlyContinue

    foreach ($proc in @($found)) {

        try {
            $realPath = $proc.Path
        }
        catch {
            $realPath = $null
        }

        if ([string]::IsNullOrWhiteSpace($realPath)) {
            Add-Content -LiteralPath $Log -Value (
                "  $procName PID=$($proc.Id): ruta no disponible"
            )
            continue
        }

        $expectedPath = $systemProcessExpected[$procName]

        Add-Content -LiteralPath $Log -Value (
            "  $procName PID=$($proc.Id) -> $realPath"
        )

        if ($realPath.TrimEnd('\').ToLowerInvariant() -ne $expectedPath.TrimEnd('\').ToLowerInvariant()) {

            $message = (
                "Ruta inesperada en proceso de sistema '$procName': " +
                "'$realPath' (esperada: '$expectedPath')"
            )

            Write-Log $message "ALERT"
            Add-Score 40 $message
        }
    }
}

# Procesos que normalmente son unicos
$uniqueProcesses = @(
    "lsass",
    "wininit",
    "services",
    "smss"
)

foreach ($name in $uniqueProcesses) {

    $instances = @(Get-Process -Name $name -ErrorAction SilentlyContinue)

    if ($instances.Count -gt 1) {

        $message = (
            "Proceso normalmente unico '$name' tiene " +
            "$($instances.Count) instancias"
        )

        Write-Log $message "ALERT"
        Add-Score 35 $message
    }
}

Add-Content -LiteralPath $Log -Value ""

# ================================================================
# BLOQUE C - DLL CARGADAS
# ================================================================

Write-Host "`n  [M2-C] Analizando DLLs cargadas por procesos criticos..." -ForegroundColor Cyan

Add-Content -LiteralPath $Log -Value "[C] DLLS EN PROCESOS CRITICOS"
Add-Content -LiteralPath $Log -Value $Sep

$criticalProcesses = @(
    "lsass",
    "svchost",
    "explorer",
    "winlogon",
    "services"
)

foreach ($name in $criticalProcesses) {

    $procs = Get-Process -Name $name -ErrorAction SilentlyContinue

    foreach ($proc in @($procs)) {

        Add-Content -LiteralPath $Log -Value (
            "  Proceso: $($proc.ProcessName) (PID $($proc.Id))"
        )

        try {

            foreach ($module in $proc.Modules) {

                $dllPath = $module.FileName

                if ([string]::IsNullOrWhiteSpace($dllPath)) {
                    continue
                }

                Add-Content -LiteralPath $Log -Value (
                    "    DLL: $dllPath"
                )

                $outsideWindows = $dllPath -notmatch '^[A-Za-z]:\\Windows\\'
                $writableLocation = $dllPath -match '\\AppData\\|\\Temp\\|\\Users\\Public\\|\\ProgramData\\'

                if ($outsideWindows -and $writableLocation) {

                    $message = (
                        "DLL en ubicacion escribible dentro de proceso critico: " +
                        "$($proc.ProcessName) -> $dllPath"
                    )
                    $signature = Get-FileSignatureInfo -Path $dllPath
                    $message += " | Firma: $($signature.Status)"

                    if ($signature.Status -eq "Valid") {
                        Add-Content -LiteralPath $Log -Value (
                            "    [INFO] DLL en ruta escribible con firma valida: $dllPath | Firmante: $($signature.Signer)"
                        )
                    }
                    else {
                        Write-Log $message "ALERT"
                        Add-Score 25 $message
                    }
                }
            }
        }
        catch {
            Add-Content -LiteralPath $Log -Value (
                "    [!] No se pudieron enumerar los modulos: " +
                $_.Exception.Message
            )
        }

        Add-Content -LiteralPath $Log -Value ""
    }
}

# ================================================================
# BLOQUE D - PERSISTENCIA WMI
# ================================================================

Write-Host "`n  [M2-D] Buscando persistencia mediante WMI..." -ForegroundColor Cyan

Add-Content -LiteralPath $Log -Value "[D] PERSISTENCIA WMI"
Add-Content -LiteralPath $Log -Value $Sep

$wmiFilters = @()
$wmiConsumers = @()
$wmiBindings = @()

try {
    $wmiFilters = @(Get-CimInstance `
        -Namespace "root/subscription" `
        -ClassName "__EventFilter" `
        -ErrorAction SilentlyContinue)
}
catch {}

try {
    $wmiConsumers = @(Get-CimInstance `
        -Namespace "root/subscription" `
        -ClassName "__EventConsumer" `
        -ErrorAction SilentlyContinue)
}
catch {}

try {
    $wmiBindings = @(Get-CimInstance `
        -Namespace "root/subscription" `
        -ClassName "__FilterToConsumerBinding" `
        -ErrorAction SilentlyContinue)
}
catch {}

$totalWmi = (
    $wmiFilters.Count +
    $wmiConsumers.Count +
    $wmiBindings.Count
)

if ($totalWmi -gt 0) {

    Add-Content -LiteralPath $Log -Value (
        "  Total: $totalWmi"
    )

    foreach ($item in $wmiFilters) {

        Add-Content -LiteralPath $Log -Value "  -- Event Filter --"

        foreach ($propertyName in @("Name", "Query", "EventNamespace")) {

            if ($item.PSObject.Properties.Name -contains $propertyName) {
                Add-Content -LiteralPath $Log -Value (
                    "    $propertyName = $($item.$propertyName)"
                )
            }
        }
    }

    foreach ($item in $wmiConsumers) {

        Add-Content -LiteralPath $Log -Value "  -- Event Consumer --"
        $wmiCommand = [string]$item.ExecutablePath
        if ([string]::IsNullOrWhiteSpace($wmiCommand)) {
            $wmiCommand = [string]$item.ScriptFileName
        }
        if ([string]::IsNullOrWhiteSpace($wmiCommand)) {
            $wmiCommand = [string]$item.CommandLineTemplate
        }

        $wmiSignatureStatus = "No verificable (script inline o ruta ausente)"
        if (-not [string]::IsNullOrWhiteSpace($wmiCommand)) {
            $wmiTarget = Get-TaskTargetPath `
                -Execute $wmiCommand `
                -Arguments ([string]$item.CommandLineTemplate)
            if (Test-Path -LiteralPath $wmiTarget -PathType Leaf) {
                $wmiSignature = Get-FileSignatureInfo -Path $wmiTarget
                $wmiSignatureStatus = "$($wmiSignature.Status) | $($wmiSignature.Signer)"
            }
            else {
                $wmiSignatureStatus = "No verificable: $wmiTarget"
            }
        }

        foreach ($propertyName in @(
            "Name",
            "CommandLineTemplate",
            "ExecutablePath",
            "ScriptFileName",
            "ScriptText"
        )) {

            if ($item.PSObject.Properties.Name -contains $propertyName) {

                $value = $item.$propertyName

                if ($null -ne $value -and "$value".Length -gt 0) {
                    Add-Content -LiteralPath $Log -Value (
                        "    $propertyName = $value"
                    )
                }
            }
        }

        Add-Content -LiteralPath $Log -Value "    Firma del objetivo: $wmiSignatureStatus"
    }

    foreach ($item in $wmiBindings) {

        Add-Content -LiteralPath $Log -Value (
            "  -- Binding: $($item.Filter) -> $($item.Consumer)"
        )
    }

    $standardScmSubscription = (
        $wmiFilters.Count -eq 1 -and
        $wmiFilters[0].Name -eq "SCM Event Log Filter" -and
        $wmiConsumers.Count -eq 1 -and
        $wmiConsumers[0].Name -eq "SCM Event Log Consumer" -and
        $wmiBindings.Count -eq 1 -and
        ([string]$wmiBindings[0].Filter) -match "SCM Event Log Filter" -and
        ([string]$wmiBindings[0].Consumer) -match "SCM Event Log Consumer"
    )

    if ($standardScmSubscription) {
        Write-Log "La suscripcion WMI corresponde al registro de eventos SCM de Windows." "OK"
    }
    else {
        Write-Log "Se encontraron $totalWmi objetos de suscripcion WMI; revisar manualmente." "ALERT"
        Add-Score 30 "Se detectaron objetos de suscripcion WMI"
    }
}
else {

    Write-Log "No se detectaron objetos de suscripcion WMI." "OK"
}

Add-Content -LiteralPath $Log -Value ""

# ================================================================
# BLOQUE E - HISTORIAL DE POWERSHELL
# ================================================================

Write-Host "`n  [M2-E] Revisando historial de PowerShell..." -ForegroundColor Cyan

Add-Content -LiteralPath $Log -Value "[E] HISTORIAL DE POWERSHELL"
Add-Content -LiteralPath $Log -Value $Sep

$historyPaths = @(
    "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt",
    "$env:USERPROFILE\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
) | Select-Object -Unique

foreach ($historyPath in $historyPaths) {

    if (-not (Test-Path -LiteralPath $historyPath)) {

        Add-Content -LiteralPath $Log -Value (
            "  Historial no encontrado: $historyPath"
        )

        continue
    }

    Add-Content -LiteralPath $Log -Value (
        "  Historial: $historyPath"
    )

    try {

        $historyLines = @(Get-Content -LiteralPath $historyPath -ErrorAction Stop)

        Add-Content -LiteralPath $Log -Value (
            "  Lineas: $($historyLines.Count)"
        )

        # Registrar las ultimas lineas para permitir una revision manual.
        # No se ejecuta ningun comando del historial.
        $tail = $historyLines | Select-Object -Last 50

        foreach ($line in $tail) {
            Add-Content -LiteralPath $Log -Value (
                "    $line"
            )
        }

    }
    catch {

        Add-Content -LiteralPath $Log -Value (
            "  [!] No se pudo leer el historial: " +
            $_.Exception.Message
        )
    }
}

Add-Content -LiteralPath $Log -Value ""

# ================================================================
# BLOQUE F - CONEXIONES ACTIVAS
# ================================================================

Write-Host "`n  [M2-F] Mapeando conexiones activas a procesos..." -ForegroundColor Cyan

Add-Content -LiteralPath $Log -Value "[F] CONEXIONES ACTIVAS -> PROCESO"
Add-Content -LiteralPath $Log -Value $Sep

$pidProcMap = @{}

foreach ($proc in Get-Process -ErrorAction SilentlyContinue) {
    $pidProcMap[$proc.Id] = $proc.ProcessName
}

try {

    $connections = @(
        Get-NetTCPConnection `
            -State Established `
            -ErrorAction SilentlyContinue
    )

    Add-Content -LiteralPath $Log -Value (
        "  Conexiones TCP establecidas: $($connections.Count)"
    )

    foreach ($conn in $connections) {

        $remoteAddress = [string]$conn.RemoteAddress
        $remotePort = $conn.RemotePort
        $pid = [int]$conn.OwningProcess

        if ($pidProcMap.ContainsKey($pid)) {
            $procName = $pidProcMap[$pid]
        }
        else {
            $procName = "Desconocido"
        }

        Add-Content -LiteralPath $Log -Value (
            "  $remoteAddress`:$remotePort  PID:$pid  Proceso:$procName"
        )

        $systemProcess = $procName -match `
            '^(lsass|smss|csrss|wininit|services|spoolsv)$'

        if (
            $systemProcess -and
            (Test-PublicIPv4 -IPAddress $remoteAddress)
        ) {

            $message = (
                "Proceso de sistema '$procName' conectado a IP publica " +
                "$remoteAddress`:$remotePort"
            )

            Write-Log $message "ALERT"
            Add-Score 30 $message
        }
    }
}
catch {

    Add-Content -LiteralPath $Log -Value (
        "  [!] Get-NetTCPConnection no disponible: " +
        $_.Exception.Message
    )

    # Compatibilidad con sistemas donde no este disponible
    try {

        $netstatLines = @(netstat -ano | Select-String "ESTABLISHED")

        foreach ($line in $netstatLines) {

            Add-Content -LiteralPath $Log -Value (
                "  NETSTAT: $($line.Line.Trim())"
            )
        }
    }
    catch {}
}

Add-Content -LiteralPath $Log -Value ""

# ================================================================
# BLOQUE G - DRIVERS
# ================================================================

Write-Host "`n  [M2-G] Revisando drivers del sistema..." -ForegroundColor Cyan

Add-Content -LiteralPath $Log -Value "[G] DRIVERS"
Add-Content -LiteralPath $Log -Value $Sep

try {

    $drivers = @(
        Get-CimInstance `
            -ClassName Win32_SystemDriver `
            -ErrorAction SilentlyContinue |
        Select-Object Name, State, PathName, StartMode
    )

    Add-Content -LiteralPath $Log -Value (
        "  Drivers encontrados: $($drivers.Count)"
    )

    foreach ($drv in $drivers) {

        Add-Content -LiteralPath $Log -Value (
            "  {0,-30} {1,-10} {2,-10} {3}" -f `
            $drv.Name,
            $drv.State,
            $drv.StartMode,
            $drv.PathName
        )

        if ([string]::IsNullOrWhiteSpace($drv.PathName)) {
            continue
        }

        # Quitar comillas y argumentos comunes para poder analizar la ruta.
        $normalizedPath = [Environment]::ExpandEnvironmentVariables($drv.PathName.Trim())

        if ($normalizedPath.StartsWith('"')) {
            $endQuote = $normalizedPath.IndexOf('"', 1)

            if ($endQuote -gt 0) {
                $normalizedPath = $normalizedPath.Substring(1, $endQuote - 1)
            }
        }
        else {
            $normalizedPath = ($normalizedPath -split '\s+')[0]
        }

        $normalizedPath = $normalizedPath.Trim('"')
        $normalizedPath = $normalizedPath -replace '^(?:\\\?\?\\|\\\\\?\\)', ''
        if ($normalizedPath -match '^\\SystemRoot\\') {
            $normalizedPath = Join-Path $env:windir $normalizedPath.Substring(12)
        }

        $windowsRootPattern = [regex]::Escape($env:windir.TrimEnd('\'))
        $standardPath = $normalizedPath -match `
            "^$windowsRootPattern\\(System32|SysWOW64)\\"

        if (-not $standardPath) {
            $signatureStatus = "No verificable"
            if (Test-Path -LiteralPath $normalizedPath -PathType Leaf) {
                $signature = Get-FileSignatureInfo -Path $normalizedPath
                $signatureStatus = $signature.Status
            }

            $message = (
                "Driver fuera de una ruta Windows habitual: " +
                "$($drv.Name) -> $($drv.PathName) | Firma: $signatureStatus"
            )

            if ($signatureStatus -eq "Valid") {
                Add-Content -LiteralPath $Log -Value (
                    "    [INFO] Driver fuera de ruta Windows habitual con firma valida: $($drv.Name) | Firma: $signatureStatus"
                )
            }
            else {
                Write-Log $message "WARN"
                Add-Score 20 $message
            }
        }
    }
}
catch {

    Add-Content -LiteralPath $Log -Value (
        "  [!] No se pudieron consultar los drivers: " +
        $_.Exception.Message
    )
}

Add-Content -LiteralPath $Log -Value ""

# ================================================================
# BLOQUE H - PERSISTENCIA EN REGISTRO
# ================================================================

Write-Host "`n  [M2-H] Revisando claves de persistencia..." -ForegroundColor Cyan

Add-Content -LiteralPath $Log -Value "[H] PERSISTENCIA EN REGISTRO"
Add-Content -LiteralPath $Log -Value $Sep

$registryKeys = @(
    "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
    "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager",
    "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
    "HKCU:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SharedTaskScheduler",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
)

foreach ($key in $registryKeys) {

    Add-Content -LiteralPath $Log -Value "  Clave: $key"

    try {

        $item = Get-ItemProperty `
            -LiteralPath $key `
            -ErrorAction Stop

        foreach ($property in $item.PSObject.Properties) {

            if ($property.Name -match '^PS') {
                continue
            }

            $value = $property.Value

            Add-Content -LiteralPath $Log -Value (
                "    {0,-35} = {1}" -f
                $property.Name,
                $value
            )

            # Validaciones defensivas de Winlogon
            if ($key -match 'Winlogon') {

                if ($property.Name -eq "Userinit") {

                    $normalized = "$value".Replace('"', '').Trim()

                    if ($normalized -notmatch `
                        '^C:\\Windows\\system32\\userinit\.exe,?$') {
                        $target = Get-TaskTargetPath -Execute "$value" -Arguments ""
                        $signatureStatus = "No verificable"
                        if (Test-Path -LiteralPath $target -PathType Leaf) {
                            $signature = Get-FileSignatureInfo -Path $target
                            $signatureStatus = $signature.Status
                        }

                        $message = (
                            "Winlogon\Userinit tiene un valor inesperado: $value (objetivo: $target, firma: $signatureStatus)"
                        )

                        Write-Log $message "ALERT"
                        Add-Score 40 $message
                    }
                }

                elseif ($property.Name -eq "Shell") {

                    if ("$value".Trim() -ne "explorer.exe") {
                        $target = Get-TaskTargetPath -Execute "$value" -Arguments ""
                        $signatureStatus = "No verificable"
                        if (Test-Path -LiteralPath $target -PathType Leaf) {
                            $signature = Get-FileSignatureInfo -Path $target
                            $signatureStatus = $signature.Status
                        }

                        $message = (
                            "Winlogon\Shell tiene un valor inesperado: $value (objetivo: $target, firma: $signatureStatus)"
                        )

                        Write-Log $message "ALERT"
                        Add-Score 40 $message
                    }
                }
            }
        }
    }
    catch {

        Add-Content -LiteralPath $Log -Value (
            "    [Sin acceso o clave no existente]"
        )
    }

    Add-Content -LiteralPath $Log -Value ""
}

# ================================================================
# BLOQUE I - TAREAS PROGRAMADAS Y FIRMAS DE ACCIONES
# ================================================================

Write-Host "`n  [M2-I] Analizando acciones y firmas de tareas programadas..." -ForegroundColor Cyan
Add-Content -LiteralPath $Log -Value "[I] TAREAS PROGRAMADAS Y FIRMAS"
Add-Content -LiteralPath $Log -Value $Sep

try {
    $scheduledTasks = @(Get-ScheduledTask -ErrorAction Stop)
    Add-Content -LiteralPath $Log -Value "  Tareas analizadas: $($scheduledTasks.Count)"

    foreach ($task in $scheduledTasks) {
        $taskName = "$($task.TaskPath)$($task.TaskName)"
        $frequency = Get-TaskFrequency -Task $task
        $lastRun = "No disponible"
        $nextRun = "No disponible"

        try {
            $taskInfo = Get-ScheduledTaskInfo -InputObject $task -ErrorAction Stop
            if ($taskInfo.LastRunTime -gt [datetime]"2000-01-01") {
                $lastRun = $taskInfo.LastRunTime.ToString("yyyy-MM-dd HH:mm:ss")
            }
            else {
                $lastRun = "Nunca registrada"
            }

            if ($taskInfo.NextRunTime -gt [datetime]"2000-01-01") {
                $nextRun = $taskInfo.NextRunTime.ToString("yyyy-MM-dd HH:mm:ss")
            }
            else {
                $nextRun = "No programada"
            }
        }
        catch {
            Add-Content -LiteralPath $Log -Value (
                "  [WARN] No se pudo obtener la ultima/proxima ejecucion de '$taskName': $($_.Exception.Message)"
            )
        }

        $taskSummary = (
            "Tarea=$taskName | Estado=$($task.State) | Oculta=$($task.Settings.Hidden) | Frecuencia=$frequency | UltimaEjecucion=$lastRun | ProximaEjecucion=$nextRun"
        )

        if (@($task.Actions).Count -eq 0) {
            Add-Content -LiteralPath $Log -Value "  $taskSummary | Sin acciones"
            continue
        }

        foreach ($action in @($task.Actions)) {
            $execute = [Environment]::ExpandEnvironmentVariables([string]$action.Execute)
            $arguments = [Environment]::ExpandEnvironmentVariables([string]$action.Arguments)
            if ([string]::IsNullOrWhiteSpace($execute)) {
                Add-Content -LiteralPath $Log -Value (
                    "  $taskSummary | Accion sin ruta ejecutable"
                )
                continue
            }

            $target = Get-TaskTargetPath -Execute $execute -Arguments $arguments
            $writablePath = $target -match '(?i)\\(AppData|Temp|Downloads)\\|\\Users\\Public\\|\\ProgramData\\'
            $suspiciousArguments = $arguments -match '(?i)(?:^|\s)-(?:enc|encodedcommand)\b|DownloadString|FromBase64String|Invoke-WebRequest|Start-BitsTransfer|IEX\s*\('
            $signatureStatus = "No verificable"
            $signer = ""

            if (Test-Path -LiteralPath $target -PathType Leaf) {
                $signature = Get-FileSignatureInfo -Path $target
                $signatureStatus = $signature.Status
                $signer = $signature.Signer
            }

            $taskLine = (
                "  $taskSummary | Ejecuta=$execute | Argumentos=$arguments | Objetivo=$target | Firma=$signatureStatus | Firmante=$signer"
            )

            if ($suspiciousArguments -or ($writablePath -and $signatureStatus -ne "Valid")) {
                Add-Content -LiteralPath $Log -Value $taskLine
                $message = "Accion sospechosa en tarea programada '$taskName': $target (firma: $signatureStatus)"
                Add-Score 25 $message
            }
            else {
                Add-Content -LiteralPath $Log -Value $taskLine
            }
        }
    }
}
catch {
    Write-Log "No se pudieron consultar las tareas programadas: $($_.Exception.Message)" "WARN"
}

Add-Content -LiteralPath $Log -Value ""

# ================================================================
# BLOQUE J - EJECUTABLES MODIFICADOS RECIENTEMENTE
# ================================================================

Write-Host ""
Write-Host "  [M2-J] Buscando ejecutables modificados recientemente..." -ForegroundColor Cyan

Add-Content -LiteralPath $Log -Value "[J] EJECUTABLES RECIENTES"
Add-Content -LiteralPath $Log -Value $Sep

# ----------------------------------------------------------------
# Configuracion
# ----------------------------------------------------------------

$hoursBack = 72
$since = (Get-Date).AddHours(-$hoursBack)

$criticalPaths = @(
    "C:\Windows\System32",
    "C:\Windows\SysWOW64",
    $env:APPDATA,
    (Join-Path $env:LOCALAPPDATA "Temp"),
    "C:\ProgramData"
) |
Where-Object {
    -not [string]::IsNullOrWhiteSpace($_)
} |
Select-Object -Unique

$totalPaths = $criticalPaths.Count
$currentPath = 0

# Contadores para mostrar un resumen
$totalFilesChecked = 0
$totalRecentFiles = 0

# ----------------------------------------------------------------
# Recorrer directorios
# ----------------------------------------------------------------

foreach ($basePath in $criticalPaths) {

    $currentPath++

    if (-not (Test-Path -LiteralPath $basePath -PathType Container)) {
        Write-Host (
            "  [$currentPath/$totalPaths] Omitido (no existe): $basePath"
        ) -ForegroundColor DarkGray

        continue
    }

    Write-Host ""
    Write-Host (
        "  [$currentPath/$totalPaths] Analizando: $basePath"
    ) -ForegroundColor Yellow

    Add-Content -LiteralPath $Log -Value ""
    Add-Content -LiteralPath $Log -Value (
        "  Directorio: $basePath (ultimas $hoursBack horas)"
    )

    $foundInPath = 0

    try {

        # ------------------------------------------------------------
        # Analisis incremental:
        # no esperamos a reunir todos los resultados antes de informar.
        # ------------------------------------------------------------

        $files = Get-ChildItem `
            -LiteralPath $basePath `
            -Filter "*.exe" `
            -File `
            -Recurse `
            -ErrorAction SilentlyContinue

        foreach ($file in $files) {

            $totalFilesChecked++

            # Mostrar progreso cada 250 archivos.
            if (($totalFilesChecked % 250) -eq 0) {

                Write-Host (
                    "      Revisados: $totalFilesChecked archivos..." 
                ) -ForegroundColor DarkGray
            }

            # Comprobar fecha sin crear pipelines adicionales.
            if ($file.LastWriteTime -le $since) {
                continue
            }

            $foundInPath++
            $totalRecentFiles++

            $signature = Get-FileSignatureInfo -Path $file.FullName
            $line = (
                "    [NUEVO/MOD] {0} ({1:yyyy-MM-dd HH:mm} / {2} bytes) | Firma: {3} | Firmante: {4}" -f `
                $file.FullName,
                $file.LastWriteTime,
                $file.Length,
                $signature.Status,
                $signature.Signer
            )

            Add-Content -LiteralPath $Log -Value $line

            Write-Host (
                "      [+] Encontrado: $($file.FullName)"
            ) -ForegroundColor White

            # System32 / SysWOW64
            if (
                $basePath -match '\\System32$|\\SysWOW64$' -and
                $signature.Status -notin @("Valid", "Unavailable", "NotSupported")
            ) {

                $message = (
                    "Ejecutable modificado recientemente en una carpeta critica: " +
                    $file.FullName +
                    " | Firma: " + $signature.Status
                )

                Write-Log $message "ALERT"
                Add-Score 30 $message
            }
            elseif ($basePath -match '\\System32$|\\SysWOW64$') {
                $signatureReview = if ($signature.Status -eq "Valid") {
                    "firma valida"
                }
                else {
                    "firma no verificable ($($signature.Status))"
                }
                Add-Content -LiteralPath $Log -Value (
                    "    [INFO] Ejecutable reciente en carpeta critica con ${signatureReview}: $($file.FullName)"
                )
            }
        }

        if ($foundInPath -eq 0) {

            Add-Content -LiteralPath $Log -Value (
                "    [OK] Sin ejecutables modificados en las ultimas $hoursBack horas."
            )

            Write-Host (
                "      [OK] Ningun ejecutable reciente encontrado."
            ) -ForegroundColor Green
        }
        else {

            Add-Content -LiteralPath $Log -Value (
                "    Total recientes en esta ruta: $foundInPath"
            )

            Write-Host (
                "      [!] Ejecutables recientes encontrados: $foundInPath"
            ) -ForegroundColor Yellow
        }
    }
    catch {

        $errorMessage = (
            "Error inspeccionando '$basePath': " +
            $_.Exception.Message
        )

        Add-Content -LiteralPath $Log -Value (
            "    [!] $errorMessage"
        )

        Write-Host (
            "      [!] $errorMessage"
        ) -ForegroundColor Red
    }
}

# ----------------------------------------------------------------
# Resumen
# ----------------------------------------------------------------

Add-Content -LiteralPath $Log -Value ""
Add-Content -LiteralPath $Log -Value $Sep
Add-Content -LiteralPath $Log -Value (
    "  BLOQUE I FINALIZADO"
)
Add-Content -LiteralPath $Log -Value (
    "  Archivos EXE revisados: $totalFilesChecked"
)
Add-Content -LiteralPath $Log -Value (
    "  Ejecutables recientes: $totalRecentFiles"
)
Add-Content -LiteralPath $Log -Value $Sep

Write-Host ""
Write-Host "  [M2-I] Finalizado." -ForegroundColor Cyan
Write-Host "      Archivos EXE revisados: $totalFilesChecked"
Write-Host "      Ejecutables recientes:   $totalRecentFiles"
Write-Host ""


# ================================================================
# GUARDAR SCORE FINAL
# ================================================================

try {

    Set-Content `
        -LiteralPath $ScoreFile `
        -Value @(
            "SCORE=$Score"
            "ALERTAS=$Alertas"
        ) `
        -Encoding UTF8

}
catch {

    Write-Log `
        "No se pudo guardar el archivo de puntuacion: $($_.Exception.Message)" `
        "WARN"
}

Add-Content -LiteralPath $Log -Value $Sep
Add-Content -LiteralPath $Log -Value (
    "  MODULO 2 COMPLETADO - Score acumulado: $Score | Alertas: $Alertas"
)
Add-Content -LiteralPath $Log -Value $Sep

Write-Host ""
Write-Host (
    "  [M2] Modulo 2 completado. Score: $Score | Alertas: $Alertas"
) -ForegroundColor Cyan
Write-Host ""

# Devolver explicitamente OK al launcher
exit 0
```
