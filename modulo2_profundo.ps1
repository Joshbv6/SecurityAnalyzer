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

$moduleWatch = [Diagnostics.Stopwatch]::StartNew()
$m2OperationalErrorCount = 0
$m2ProcessInventoryStatus = "analizada"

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
$originalOutDir = $OutDir
. (Join-Path $PSScriptRoot "modulo0_config.ps1")
. (Join-Path $PSScriptRoot "modulo0_hallazgos.ps1")
. (Join-Path $PSScriptRoot "modulo0_p1.ps1")
. (Join-Path $PSScriptRoot "modulo0_p2.ps1")
. (Join-Path $PSScriptRoot "modulo0_p3.ps1")
. (Join-Path $PSScriptRoot "modulo0_p4.ps1")
. (Join-Path $PSScriptRoot "modulo0_p5.ps1")
$OutDir = $originalOutDir
$analyzerConfiguration = Initialize-AnalyzerConfiguration -ScriptRoot $PSScriptRoot
$script:FindingsPath = Join-Path $OutDir "hallazgos.jsonl"
$p2ExceptionsPath = [Environment]::GetEnvironmentVariable("SECURITY_ANALYZER_EXCEPTIONS_FILE")
if ([string]::IsNullOrWhiteSpace($p2ExceptionsPath)) {
    $p2ExceptionsPath = Join-Path $PSScriptRoot "security_analyzer_exceptions.json"
}
elseif (-not [IO.Path]::IsPathRooted($p2ExceptionsPath)) {
    $p2ExceptionsPath = Join-Path $PSScriptRoot $p2ExceptionsPath
}
$p2ExceptionPolicy = Get-P2ExceptionPolicy -Path $p2ExceptionsPath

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
    Add-SecurityFinding -Module "M2" -Category "profundo" -Title $Reason `
        -Severity "media" -Confidence "media" -Points $Points -Evidence $Reason `
        -CheckStatus "hallazgo"
    Write-Log "[+$Points pts] $Reason" "ALERT"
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
Add-Content -LiteralPath $Log -Value "[CONFIGURACION CENTRAL]"
Add-Content -LiteralPath $Log -Value "  Estado: $($analyzerConfiguration.Status) | Archivo: $(Protect-SensitiveText -Text $analyzerConfiguration.Path)"
foreach ($configurationWarning in $analyzerConfiguration.Warnings) {
    Add-Content -LiteralPath $Log -Value "  [WARN] $(Protect-SensitiveText -Text $configurationWarning)"
    Write-Host "  [CONFIG] $(Protect-SensitiveText -Text $configurationWarning)" -ForegroundColor Yellow
}
$configurationSummary = [PSCustomObject]@{
    Status = $analyzerConfiguration.Status
    Warnings = $analyzerConfiguration.Warnings
    Settings = [PSCustomObject]@{
        EventDays = $analyzerConfiguration.Settings.eventDays
        EventLimit = $analyzerConfiguration.Settings.eventLimit
        HistoryLines = $analyzerConfiguration.Settings.historyLines
        PrivacyMode = $analyzerConfiguration.Settings.privacyMode
        FileScanEnabled = $analyzerConfiguration.Settings.fileScanEnabled
        FileRootCount = @($analyzerConfiguration.Settings.fileRoots).Count
        FileMaxFiles = $analyzerConfiguration.Settings.fileMaxFiles
        FileMaxSeconds = $analyzerConfiguration.Settings.fileMaxSeconds
        FileMaxDepth = $analyzerConfiguration.Settings.fileMaxDepth
        FileMaxSizeMB = $analyzerConfiguration.Settings.fileMaxSizeMB
        FileAnalyzer = $analyzerConfiguration.Settings.fileAnalyzer
        VtCacheDays = $analyzerConfiguration.Settings.vtCacheDays
        VtDailyLimit = $analyzerConfiguration.Settings.vtDailyLimit
        VtRequestsPerMinute = $analyzerConfiguration.Settings.vtRequestsPerMinute
        VtMaxHashes = $analyzerConfiguration.Settings.vtMaxHashes
        VtRetries = $analyzerConfiguration.Settings.vtRetries
        VtTimeoutSeconds = $analyzerConfiguration.Settings.vtTimeoutSeconds
        VtSampleSize = $analyzerConfiguration.Settings.vtSampleSize
        ModuleTimeoutSeconds = $analyzerConfiguration.Settings.moduleTimeoutSeconds
    }
}
try {
    $configurationSummary | ConvertTo-Json -Depth 6 |
        Set-Content -LiteralPath (Join-Path $OutDir "configuracion_analisis.json") -Encoding UTF8
}
catch {
    $configError = Protect-SensitiveText -Text $_.Exception.Message
    Add-Content -LiteralPath $Log -Value "  [ERROR] No se pudo guardar configuracion_analisis.json: $configError"
}

# ================================================================
# BLOQUE A - HASHES SHA256 DE PROCESOS
# ================================================================

Write-Host "`n  [M2-A] Calculando hashes SHA256 de procesos activos..." -ForegroundColor Cyan
Add-Content -LiteralPath $Log -Value "[A] HASHES SHA256 DE PROCESOS"
Add-Content -LiteralPath $Log -Value $Sep

$processList = New-Object System.Collections.Generic.List[object]
$seenPaths = @{}

try {
    $runningProcesses = @(Get-Process -ErrorAction Stop)
}
catch {
    $runningProcesses = @()
    $m2ProcessInventoryStatus = "error"
    $m2OperationalErrorCount++
    Write-Log "No se pudo enumerar los procesos activos; las comprobaciones dependientes quedan incompletas." "WARN"
}

foreach ($proc in $runningProcesses) {

    $path = $null

    try {
        $path = $proc.Path
    }
    catch {
        $m2OperationalErrorCount++
        Write-Log "No se pudo leer la ruta del proceso PID $($proc.Id); se omite su hash." "WARN"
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

    $found = @($runningProcesses | Where-Object { $_.ProcessName -ieq $procName })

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

    $instances = @($runningProcesses | Where-Object { $_.ProcessName -ieq $name })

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

    $procs = @($runningProcesses | Where-Object { $_.ProcessName -ieq $name })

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
$wmiSourceStatuses = @()
$wmiQueries = @(
    [PSCustomObject]@{ ClassName = "__EventFilter"; ResultName = "Filters" },
    [PSCustomObject]@{ ClassName = "__EventConsumer"; ResultName = "Consumers" },
    [PSCustomObject]@{ ClassName = "__FilterToConsumerBinding"; ResultName = "Bindings" }
)
foreach ($query in $wmiQueries) {
    try {
        $records = @(Get-CimInstance -Namespace "root/subscription" -ClassName $query.ClassName -ErrorAction Stop)
        $wmiSourceStatuses += [PSCustomObject]@{ Source = $query.ClassName; Status = "analizada"; Count = $records.Count; Error = "" }
        switch ($query.ResultName) {
            "Filters" { $wmiFilters = $records }
            "Consumers" { $wmiConsumers = $records }
            "Bindings" { $wmiBindings = $records }
        }
    }
    catch {
        $errorMessage = Protect-SensitiveText -Text $_.Exception.Message
        $wmiSourceStatuses += [PSCustomObject]@{ Source = $query.ClassName; Status = "error"; Count = 0; Error = $errorMessage }
        Add-Content -LiteralPath $Log -Value "  [ERROR] No se pudo consultar $($query.ClassName): $errorMessage"
    }
}

$wmiAssessment = Get-P2WmiAssessment -Filters $wmiFilters -Consumers $wmiConsumers -Bindings $wmiBindings
$wmiAssessment | Add-Member -NotePropertyName Sources -NotePropertyValue $wmiSourceStatuses -Force
Add-Content -LiteralPath $Log -Value "  Baseline: $($wmiAssessment.Baseline)"
Add-Content -LiteralPath $Log -Value "  Estado WMI: $($wmiAssessment.Status) | filtros=$($wmiFilters.Count) consumidores=$($wmiConsumers.Count) bindings=$($wmiBindings.Count)"
foreach ($consumer in $wmiAssessment.Consumers) {
    $exception = Get-P2ExceptionMatch -Policy $p2ExceptionPolicy -Scope "wmi" -Name $consumer.Name -Origin "root/subscription\$($consumer.Name)"
    $consumer | Add-Member -NotePropertyName Exception -NotePropertyValue $exception -Force
}
foreach ($filter in $wmiFilters) {
    Add-Content -LiteralPath $Log -Value "  [FILTER] $($filter.Name) | Namespace=$($filter.EventNamespace) | Query=$(Protect-SensitiveText -Text ([string]$filter.Query))"
}
foreach ($consumer in $wmiAssessment.Consumers) {
    Add-Content -LiteralPath $Log -Value "  [CONSUMER] $($consumer.Name) | Tipo=$($consumer.Type) | Filtros=$($consumer.BoundFilters -join ',') | Objetivo=$($consumer.Target) | Firma=$($consumer.SignatureStatus) | Firmante=$($consumer.Signer) | SHA256=$($consumer.SHA256)"
    foreach ($reason in $consumer.ReviewReasons) {
        Add-Content -LiteralPath $Log -Value "    [REVISION] $reason"
    }
    if ($null -ne $consumer.Exception) {
        Add-Content -LiteralPath $Log -Value "    [EXCEPCION LOCAL] $($consumer.Exception.Reason) | creada=$($consumer.Exception.CreatedAt) | expira=$($consumer.Exception.ExpiresAt)"
    }
}
foreach ($binding in $wmiAssessment.Bindings) {
    Add-Content -LiteralPath $Log -Value "  [BINDING] $($binding.Filter) -> $($binding.Consumer)"
}
if ($wmiAssessment.IsKnownBaseline) {
    Write-Log "La suscripcion WMI coincide con la linea base SCM documentada." "OK"
}
elseif ($wmiFilters.Count -eq 0 -and $wmiConsumers.Count -eq 0 -and $wmiBindings.Count -eq 0 -and @($wmiSourceStatuses | Where-Object Status -eq "error").Count -eq 0) {
    Write-Log "No se detectaron suscripciones WMI." "OK"
}
elseif ($wmiAssessment.ScoreEligible) {
    foreach ($consumer in $wmiAssessment.ScoreableConsumers) {
        $wmiReason = $consumer.ScoreReasons -join "; "
        Write-Log "Consumidor WMI vinculado requiere revision: $($consumer.Name) | $wmiReason" "ALERT"
        Add-Score 30 "Consumidor WMI '$($consumer.Name)': $wmiReason"
    }
}
else {
    Write-Log "La suscripcion WMI no coincide con la baseline conocida; se registra para revision sin puntuar solo por cantidad." "WARN"
}

Add-Content -LiteralPath $Log -Value ""

# ================================================================
# BLOQUE E - HISTORIAL DE POWERSHELL
# ================================================================

Write-Host "`n  [M2-E] Revisando historial de PowerShell..." -ForegroundColor Cyan

Add-Content -LiteralPath $Log -Value "[E] HISTORIAL DE POWERSHELL"
Add-Content -LiteralPath $Log -Value $Sep

$historyLimit = Get-AnalyzerBoundedSetting -Name "SECURITY_ANALYZER_HISTORY_LINES" -Default 50 -Minimum 1 -Maximum 500
$privacyMode = Get-AnalyzerPrivacyMode
if (-not $historyLimit.Valid) {
    Add-Content -LiteralPath $Log -Value "  [WARN] $($historyLimit.Message)"
}
if (-not $privacyMode.Valid) {
    Add-Content -LiteralPath $Log -Value "  [WARN] $($privacyMode.Message)"
}

$historyPaths = @(
    "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt",
    "$env:USERPROFILE\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
) | Select-Object -Unique

$historyReviews = @()
foreach ($historyPath in $historyPaths) {
    $historyItem = $null
    $historyAvailabilityError = $null
    try {
        $historyItem = Get-Item -LiteralPath $historyPath -ErrorAction Stop
    }
    catch {
        $historyAvailabilityError = Protect-SensitiveText -Text $_.Exception.Message
        $historyMissing = (
            $_.CategoryInfo.Category -eq "ObjectNotFound" -or
            $_.Exception -is [System.IO.FileNotFoundException] -or
            $_.Exception -is [System.IO.DirectoryNotFoundException]
        )
        $historyReviews += [PSCustomObject]@{
            Status = if ($historyMissing) { "no disponible" } else { "error" }
            Source = $historyPath
            User = $env:USERNAME
            CollectedAt = (Get-Date).ToString("o")
            SourceTimestampsAvailable = $false
            LinesAnalyzed = 0
            LastN = $historyLimit.Value
            PrivacyMode = $privacyMode.Enabled
            Indicators = @()
            RawLines = @()
            Message = if ($historyMissing) { "No se encontro el archivo de historial." } else { $historyAvailabilityError }
        }
        if ($historyMissing) {
            Add-Content -LiteralPath $Log -Value "  Historial no encontrado: $historyPath"
        }
        else {
            Add-Content -LiteralPath $Log -Value "  [ERROR] No se pudo consultar '$historyPath': $historyAvailabilityError"
        }
        continue
    }

    try {
        if ($historyItem.PSIsContainer) {
            throw "La ruta del historial no es un archivo."
        }
        $historyLines = @(Get-Content -LiteralPath $historyPath -Tail $historyLimit.Value -ErrorAction Stop)
        $review = Get-PowerShellHistoryReview -Lines $historyLines -Source $historyPath `
            -User $env:USERNAME -LastN $historyLimit.Value -PrivacyEnabled $privacyMode.Enabled
        $historyReviews += $review
        Add-Content -LiteralPath $Log -Value (
            "  Historial: estado=$($review.Status) | usuario=$($review.User) | lineas revisadas=$($review.LinesAnalyzed)/$($review.LastN) | privacidad=$($review.PrivacyMode)"
        )
        Add-Content -LiteralPath $Log -Value (
            "  Tiempos de cada comando en la fuente: no disponibles; recopilado=$($review.CollectedAt)"
        )
        if ($review.Indicators.Count -eq 0) {
            Add-Content -LiteralPath $Log -Value "  Sin patrones combinados que requieran revision en esta ventana; no es una garantia de ausencia de actividad."
        }
        foreach ($indicator in $review.Indicators) {
            Add-Content -LiteralPath $Log -Value (
                "  [REVISION] $($indicator.Category) | lineas en ventana=$($indicator.Lines -join ',') | $($indicator.Summary)"
            )
        }
        if (-not $review.PrivacyMode) {
            Add-Content -LiteralPath $Log -Value "  [PRIVACIDAD DESACTIVADA] Lineas crudas con redaccion basica; revisa el resultado antes de compartir."
            foreach ($rawLine in $review.RawLines) {
                Add-Content -LiteralPath $Log -Value "    [$($rawLine.Line)] $($rawLine.Text)"
            }
        }
    }
    catch {
        $errorMessage = Protect-SensitiveText -Text $_.Exception.Message
        $historyReviews += [PSCustomObject]@{
            Status = "error"
            Source = $historyPath
            User = $env:USERNAME
            CollectedAt = (Get-Date).ToString("o")
            SourceTimestampsAvailable = $false
            LinesAnalyzed = 0
            LastN = $historyLimit.Value
            PrivacyMode = $privacyMode.Enabled
            Indicators = @()
            RawLines = @()
            Message = $errorMessage
        }
        Add-Content -LiteralPath $Log -Value (
            "  [ERROR] No se pudo leer '$historyPath': $errorMessage"
        )
    }
}

if ($historyReviews.Count -eq 0) {
    $historyReviews = @([PSCustomObject]@{
        Status = "no disponible"
        Source = "PSReadLine"
        User = $env:USERNAME
        CollectedAt = (Get-Date).ToString("o")
        SourceTimestampsAvailable = $false
        LinesAnalyzed = 0
        LastN = $historyLimit.Value
        PrivacyMode = $privacyMode.Enabled
        Indicators = @()
        RawLines = @()
        Message = "No se encontraron fuentes de historial disponibles."
    })
}
$historyReport = [PSCustomObject]@{
    PrivacyMode = $privacyMode.Enabled
    LastN = $historyLimit.Value
    Sources = $historyReviews
}
try {
    $historyReport | ConvertTo-Json -Depth 8 |
        Set-Content -LiteralPath (Join-Path $OutDir "historial_ps_resumen.json") -Encoding UTF8
}
catch {
    Add-Content -LiteralPath $Log -Value "  [ERROR] No se pudo guardar historial_ps_resumen.json: $($_.Exception.Message)"
}

Add-Content -LiteralPath $Log -Value ""

# ================================================================
# BLOQUE F - RED Y SUPERFICIE DE EXPOSICION
# ================================================================

Write-Host "`n  [M2-F] Inventariando red local y Firewall..." -ForegroundColor Cyan

Add-Content -LiteralPath $Log -Value "[F] RED LOCAL, PROCESOS Y FIREWALL (P3)"
Add-Content -LiteralPath $Log -Value $Sep

try {
    $p3Network = Get-P3NetworkInventory
    foreach ($source in $p3Network.Sources) {
        Add-Content -LiteralPath $Log -Value "  [FUENTE RED] $($source.Source) | $($source.Status) | Registros=$($source.Count) | $($source.Detail)"
    }
    foreach ($endpoint in $p3Network.TcpEndpoints) {
        Add-Content -LiteralPath $Log -Value (
            "  [TCP] Estado=$($endpoint.State) | Local=$($endpoint.LocalAddress):$($endpoint.LocalPort) ($($endpoint.LocalScope)) | Remoto=$($endpoint.RemoteAddress):$($endpoint.RemotePort) ($($endpoint.RemoteScope)) | PID=$($endpoint.ProcessId) | Proceso=$($endpoint.ProcessName) | Ruta=$($endpoint.ProcessPath) | Firma=$($endpoint.SignatureStatus) | Firmante=$($endpoint.Signer) | ErrorFirma=$($endpoint.SignatureError)"
        )
        $remoteClassification = Get-P3AddressClassification -Address $endpoint.RemoteAddress
        if (
            $endpoint.State -eq "Establecida" -and
            $endpoint.ProcessName -match '^(lsass|smss|csrss|wininit|services|spoolsv)$' -and
            $remoteClassification.IsPublic
        ) {
            $message = "Proceso de sistema '$($endpoint.ProcessName)' conectado a IP publica $($endpoint.RemoteAddress):$($endpoint.RemotePort)"
            Write-Log $message "ALERT"
            Add-Score 30 $message
        }
    }
    foreach ($endpoint in $p3Network.UdpEndpoints) {
        Add-Content -LiteralPath $Log -Value (
            "  [UDP] $($endpoint.LocalAddress):$($endpoint.LocalPort) ($($endpoint.LocalScope)) | PID=$($endpoint.ProcessId) | Proceso=$($endpoint.ProcessName) | Ruta=$($endpoint.ProcessPath) | Firma=$($endpoint.SignatureStatus) | Firmante=$($endpoint.Signer) | ErrorFirma=$($endpoint.SignatureError)"
        )
    }
    foreach ($entry in $p3Network.DnsEntries) {
        Add-Content -LiteralPath $Log -Value "  [DNS CACHE] $($entry.RecordName) | Tipo=$($entry.RecordType) | Dato=$($entry.Data) ($($entry.AddressClass)) | TTL=$($entry.TimeToLive)"
    }
    foreach ($entry in $p3Network.HostsEntries) {
        Add-Content -LiteralPath $Log -Value "  [HOSTS P3] Linea=$($entry.Line) | $($entry.Address) ($($entry.Class)) | Nombres=$($entry.Hostnames -join ', ')"
    }
    foreach ($proxy in $p3Network.Proxies) {
        Add-Content -LiteralPath $Log -Value "  [PROXY] $($proxy.Source) | $($proxy.Status) | Activo=$($proxy.Enabled) | Servidor=$($proxy.Server) | PAC=$($proxy.AutoConfigUrl) | Bypass=$($proxy.BypassList) | Detalle=$($proxy.Detail)"
    }
    foreach ($route in $p3Network.Routes) {
        Add-Content -LiteralPath $Log -Value "  [RUTA] $($route.DestinationPrefix) | NextHop=$($route.NextHop) ($($route.NextHopClass)) | Interfaz=$($route.InterfaceAlias) | Metrica=$($route.RouteMetric) | Protocolo=$($route.Protocol) | Store=$($route.PolicyStore)"
    }
    foreach ($profile in $p3Network.Firewall.Profiles) {
        Add-Content -LiteralPath $Log -Value "  [FIREWALL PERFIL] $($profile.Name) | Habilitado=$($profile.Enabled) | Entrada=$($profile.DefaultInboundAction) | Salida=$($profile.DefaultOutboundAction) | Origen=$($profile.PolicyStoreSourceType)"
    }
    foreach ($rule in $p3Network.Firewall.Rules) {
        Add-Content -LiteralPath $Log -Value "  [FIREWALL REGLA] $($rule.Name) | Enabled=$($rule.Enabled) | Perfil=$($rule.Profile) | Direccion=$($rule.Direction) | Accion=$($rule.Action) | Programa=$($rule.Applications -join ', ') | Protocolo=$($rule.Protocols -join ', ') | PuertoLocal=$($rule.LocalPorts -join ', ') | PuertoRemoto=$($rule.RemotePorts -join ', ') | Local=$($rule.LocalAddresses -join ', ') | Remoto=$($rule.RemoteAddresses -join ', ') | Store=$($rule.PolicyStoreSource)/$($rule.PolicyStoreSourceType) | Filtros=$($rule.FilterStatus)"
    }
    Add-Content -LiteralPath $Log -Value "  Estado global del inventario de red: $($p3Network.Status)."
    Add-Content -LiteralPath $Log -Value "  $($p3Network.Scoring) No se escanearon otros equipos."
    try {
        $p3Network | ConvertTo-Json -Depth 10 |
            Set-Content -LiteralPath (Join-Path $OutDir "red_p3.json") -Encoding UTF8
    }
    catch {
        $writeError = Protect-SensitiveText -Text $_.Exception.Message
        Add-Content -LiteralPath $Log -Value "  [ERROR] No se pudo guardar red_p3.json: $writeError"
    }
}
catch {
    $networkError = Protect-SensitiveText -Text $_.Exception.Message
    Add-Content -LiteralPath $Log -Value "  [ERROR] No se pudo completar el inventario de red P3: $networkError"
}

Add-Content -LiteralPath $Log -Value ""

# ================================================================
# BLOQUE P4 - CONFIGURACION Y POSTURA DEL EQUIPO
# ================================================================

Write-Host "`n  [M2-P4] Revisando postura y configuracion local..." -ForegroundColor Cyan

Add-Content -LiteralPath $Log -Value "[P4] CONFIGURACION Y POSTURA DEL EQUIPO"
Add-Content -LiteralPath $Log -Value $Sep

try {
    $p4Assessment = Get-P4PostureAssessment -ScriptRoot $PSScriptRoot
    foreach ($sectionName in @(
        "OperatingSystem", "Updates", "Accounts", "RemoteAccess", "Protections", "Software",
        "RecommendationConfiguration"
    )) {
        $section = $p4Assessment.$sectionName
        $detail = if ($section.Detail) { $section.Detail } elseif ($section.Error) { $section.Error } else { "" }
        Add-Content -LiteralPath $Log -Value "  [FUENTE P4] $sectionName | $($section.Status) | $detail"
    }
    Add-Content -LiteralPath $Log -Value "  Estado global P4: $($p4Assessment.Status)"
    Add-Content -LiteralPath $Log -Value (
        "  Windows=$($p4Assessment.OperatingSystem.Data.Caption) $($p4Assessment.OperatingSystem.Data.DisplayVersion) " +
        "Build=$($p4Assessment.OperatingSystem.Data.Build). Parches de seguridad en cache local=" +
        "$($p4Assessment.Updates.Data.PendingSecurityUpdateCount). Cuentas locales=" +
        "$($p4Assessment.Accounts.Data.Users.Count); administradores locales=" +
        "$($p4Assessment.Accounts.Data.Administrators.Count). Software registrado=" +
        "$($p4Assessment.Software.Data.Total) (cobertura $($p4Assessment.Software.Data.Coverage))."
    )
    foreach ($recommendation in $p4Assessment.Recommendations) {
        Add-Content -LiteralPath $Log -Value (
            "  [RECOMENDACION P4] $($recommendation.Id) | $($recommendation.Category) | " +
            "$($recommendation.Reason) | $($recommendation.Text)"
        )
    }
    Add-Content -LiteralPath $Log -Value (
        "  P4 es inventario de solo lectura y no suma puntos. Las actualizaciones pendientes " +
        "se consultan solo desde la cache local de Windows Update."
    )
    try {
        $p4Assessment | ConvertTo-Json -Depth 12 |
            Set-Content -LiteralPath (Join-Path $OutDir "postura_p4.json") -Encoding UTF8
    }
    catch {
        $writeError = Protect-SensitiveText -Text $_.Exception.Message
        Add-Content -LiteralPath $Log -Value "  [ERROR] No se pudo guardar postura_p4.json: $writeError"
    }
}
catch {
    $p4Error = Protect-SensitiveText -Text $_.Exception.Message
    Add-Content -LiteralPath $Log -Value "  [ERROR] No se pudo completar la evaluacion P4: $p4Error"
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
            -ErrorAction Stop |
        Select-Object Name, State, Started, PathName, StartMode, ServiceType
    )
    $p2DriverStatus = "analizada"

    Add-Content -LiteralPath $Log -Value (
        "  Drivers encontrados: $($drivers.Count)"
    )

    $p2Drivers = @()
    foreach ($drv in $drivers) {
        if ([string]::IsNullOrWhiteSpace($drv.PathName)) {
            $p2Drivers += [PSCustomObject]@{
                Scope = "driver"; Name = [string]$drv.Name; Loaded = [bool]$drv.Started
                State = [string]$drv.State; StartMode = [string]$drv.StartMode; ServiceType = [string]$drv.ServiceType
                Command = ""; Target = ""; Arguments = ""; PathStatus = "no disponible"; PathError = ""; SignatureStatus = "no disponible"; Signer = ""; SHA256 = ""; HashStatus = "no disponible"; HashError = ""
                PotentiallyWritable = $null; UnquotedPathWithSpaces = $false; ReviewReasons = @("No se obtuvo una ruta ejecutable.")
            }
            continue
        }

        $evidence = Get-P2CommandEvidence -Command ([string]$drv.PathName)
        $windowsRoot = [regex]::Escape($env:windir.TrimEnd('\'))
        $standardPath = $evidence.Target -match "^$windowsRoot\\(System32|SysWOW64)\\"
        $reviewReasons = @()
        if ($evidence.UnquotedPathWithSpaces) { $reviewReasons += "Ruta no entrecomillada con espacios." }
        if ($evidence.PotentiallyWritable) { $reviewReasons += "ACL permite escritura potencial al contexto actual o a grupos amplios." }
        if ($evidence.SignatureStatus -ne "Valid") { $reviewReasons += "Firma no valida/no disponible." }
        $exception = Get-P2ExceptionMatch -Policy $p2ExceptionPolicy -Scope "driver" -Name ([string]$drv.Name) -Origin ([string]$evidence.Target)
        $driverRecord = [PSCustomObject]@{
            Scope = "driver"
            Name = [string]$drv.Name
            Loaded = [bool]$drv.Started
            State = [string]$drv.State
            StartMode = [string]$drv.StartMode
            ServiceType = [string]$drv.ServiceType
            Command = $evidence.Command
            Target = $evidence.Target
            Arguments = $evidence.Arguments
            PathStatus = $evidence.PathStatus
            PathError = $evidence.PathError
            SignatureStatus = $evidence.SignatureStatus
            Signer = $evidence.Signer
            SHA256 = $evidence.SHA256
            HashStatus = $evidence.HashStatus
            HashError = $evidence.HashError
            PotentiallyWritable = $evidence.PotentiallyWritable
            FileAcl = $evidence.FileAcl
            DirectoryAcl = $evidence.DirectoryAcl
            UnquotedPathWithSpaces = $evidence.UnquotedPathWithSpaces
            ReviewReasons = $reviewReasons
            Exception = $exception
        }
        $p2Drivers += $driverRecord
        Add-Content -LiteralPath $Log -Value (
            "  Driver=$($drv.Name) | Cargado=$($drv.Started) | Estado=$($drv.State) | Inicio=$($drv.StartMode) | Tipo=$($drv.ServiceType) | Ruta=$($evidence.Target) | Firma=$($evidence.SignatureStatus) | Firmante=$($evidence.Signer) | EscrituraPotencial=$($evidence.PotentiallyWritable) | SHA256=$($evidence.SHA256)"
        )
        foreach ($reason in $reviewReasons) {
            Add-Content -LiteralPath $Log -Value "    [REVISION] $reason"
        }
        if ($null -ne $exception) {
            Add-Content -LiteralPath $Log -Value "    [EXCEPCION LOCAL] $($exception.Reason) | creada=$($exception.CreatedAt) | expira=$($exception.ExpiresAt)"
        }

        if (-not $standardPath -and $evidence.SignatureStatus -ne "Valid") {
            $message = "Driver fuera de System32/SysWOW64 y firma no valida: $($drv.Name) -> $($evidence.Target)"
            Write-Log $message "WARN"
            Add-Score 20 $message
        }
    }
}
catch {
    $driverError = Protect-SensitiveText -Text $_.Exception.Message
    Add-Content -LiteralPath $Log -Value "  [ERROR] No se pudieron consultar los drivers: $driverError"
    $p2Drivers = @()
    $p2DriverStatus = "error"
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

$p2TaskActions = @()
$p2TaskStatus = "analizada"
$p2ScheduledTaskCount = 0
$p2TaskActionCount = 0
try {
    $scheduledTasks = @(Get-ScheduledTask -ErrorAction Stop)
    $p2ScheduledTaskCount = $scheduledTasks.Count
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
        $exception = Get-P2ExceptionMatch -Policy $p2ExceptionPolicy -Scope "task" -Name $taskName -Origin "Tarea=$taskName"

        if (@($task.Actions).Count -eq 0) {
            Add-Content -LiteralPath $Log -Value "  $taskSummary | Sin acciones"
            if ($null -ne $exception) {
                Add-Content -LiteralPath $Log -Value "    [EXCEPCION LOCAL] $($exception.Reason) | creada=$($exception.CreatedAt) | expira=$($exception.ExpiresAt) | no oculta ni elimina hallazgo"
            }
            $p2TaskActions += [PSCustomObject]@{
                Scope = "task"; Name = $taskName; State = [string]$task.State; Hidden = [bool]$task.Settings.Hidden
                Frequency = $frequency; LastRun = $lastRun; NextRun = $nextRun; Execute = ""; Arguments = ""
                Target = ""; PathStatus = "no disponible"; PathError = ""; SignatureStatus = "no disponible"; Signer = ""; SHA256 = ""; FileAcl = $null
                HashStatus = "no disponible"; HashError = ""
                DirectoryAcl = $null; UnquotedPathWithSpaces = $false; PotentiallyWritable = $null
                HasAction = $false; Scored = $false; ScoreReasons = @(); Exception = $exception
            }
            continue
        }

        foreach ($action in @($task.Actions)) {
            $p2TaskActionCount++
            $execute = [Environment]::ExpandEnvironmentVariables([string]$action.Execute)
            $arguments = [Environment]::ExpandEnvironmentVariables([string]$action.Arguments)
            if ([string]::IsNullOrWhiteSpace($execute)) {
                Add-Content -LiteralPath $Log -Value (
                    "  $taskSummary | Accion sin ruta ejecutable"
                )
                $p2TaskActions += [PSCustomObject]@{
                    Scope = "task"; Name = $taskName; State = [string]$task.State; Hidden = [bool]$task.Settings.Hidden
                    Frequency = $frequency; LastRun = $lastRun; NextRun = $nextRun; Execute = ""
                    Arguments = Protect-SensitiveText -Text $arguments; Target = ""; SignatureStatus = "no disponible"
                    PathStatus = "no disponible"; PathError = ""
                    Signer = ""; SHA256 = ""; HashStatus = "no disponible"; HashError = ""; FileAcl = $null; DirectoryAcl = $null
                    UnquotedPathWithSpaces = $false; PotentiallyWritable = $null; Scored = $false
                    HasAction = $true; ScoreReasons = @(); Exception = $exception
                }
                continue
            }

            $target = Get-TaskTargetPath -Execute $execute -Arguments $arguments
            $executionEvidence = Get-P2CommandEvidence -Command $execute -Arguments $arguments
            $targetEvidence = if ($target -ne $executionEvidence.Target) {
                Get-P2CommandEvidence -Command $target
            }
            else {
                $executionEvidence
            }
            $writablePath = $target -match '(?i)\\(AppData|Temp|Downloads)\\|\\Users\\Public\\|\\ProgramData\\'
            $suspiciousArguments = $arguments -match '(?i)(?:^|\s)-(?:enc|encodedcommand)\b|DownloadString|FromBase64String|Invoke-WebRequest|Start-BitsTransfer|IEX\s*\('
            $signatureStatus = $targetEvidence.SignatureStatus
            $signer = $targetEvidence.Signer
            $scoreReasons = @()
            if ($suspiciousArguments) { $scoreReasons += "Argumentos con patron de descarga/ejecucion o carga codificada." }
            if ($writablePath -and $signatureStatus -ne "Valid") {
                $scoreReasons += "Objetivo en ubicacion comun de usuario (AppData/Temp/Downloads/ProgramData/Users Public) y firma no valida."
            }
            $points = if ($scoreReasons.Count -gt 0) { 25 } else { 0 }

            $taskLine = (
                "  $taskSummary | Ejecuta=$(Protect-SensitiveText -Text $execute) | Argumentos=$(Protect-SensitiveText -Text $arguments) | Objetivo=$target | Firma=$signatureStatus | Firmante=$signer | SHA256=$($targetEvidence.SHA256) | EscrituraACL=$($targetEvidence.PotentiallyWritable) | Motivos=$($scoreReasons -join '; ')"
            )

            if ($points -gt 0) {
                Add-Content -LiteralPath $Log -Value $taskLine
                $message = "Accion sospechosa en tarea programada '$taskName': $target (firma: $signatureStatus; $($scoreReasons -join '; '))"
                Add-Score 25 $message
            }
            else {
                Add-Content -LiteralPath $Log -Value $taskLine
            }
            if ($null -ne $exception) {
                Add-Content -LiteralPath $Log -Value "    [EXCEPCION LOCAL] $($exception.Reason) | creada=$($exception.CreatedAt) | expira=$($exception.ExpiresAt) | no oculta ni elimina hallazgo"
            }
            $p2TaskActions += [PSCustomObject]@{
                Scope = "task"
                Name = $taskName
                State = [string]$task.State
                Hidden = [bool]$task.Settings.Hidden
                Frequency = $frequency
                LastRun = $lastRun
                NextRun = $nextRun
                Execute = $executionEvidence.Command
                Arguments = $executionEvidence.Arguments
                Target = $targetEvidence.Target
                PathStatus = $targetEvidence.PathStatus
                PathError = $targetEvidence.PathError
                ReferencedTarget = $executionEvidence.ReferencedTarget
                SignatureStatus = $signatureStatus
                Signer = $signer
                SHA256 = $targetEvidence.SHA256
                HashStatus = $targetEvidence.HashStatus
                HashError = $targetEvidence.HashError
                FileAcl = $targetEvidence.FileAcl
                DirectoryAcl = $targetEvidence.DirectoryAcl
                UnquotedPathWithSpaces = $executionEvidence.UnquotedPathWithSpaces
                PotentiallyWritable = $targetEvidence.PotentiallyWritable
                Scored = ($points -gt 0)
                HasAction = $true
                ScoreReasons = $scoreReasons
                Exception = $exception
            }
        }
    }
}
catch {
    $taskError = Protect-SensitiveText -Text $_.Exception.Message
    Write-Log "No se pudieron consultar las tareas programadas: $taskError" "WARN"
    $p2TaskStatus = "error"
}

Add-Content -LiteralPath $Log -Value ""

# ================================================================
# BLOQUE K - POSTURA DE DEFENDER Y CRONOLOGIA DE EVENTOS
# ================================================================

$eventDaysSetting = Get-AnalyzerBoundedSetting -Name "SECURITY_ANALYZER_EVENT_DAYS" -Default 7 -Minimum 1 -Maximum 30
$eventLimitSetting = Get-AnalyzerBoundedSetting -Name "SECURITY_ANALYZER_EVENT_LIMIT" -Default 200 -Minimum 10 -Maximum 500
$eventSince = (Get-Date).AddDays(-$eventDaysSetting.Value)
if (-not $eventDaysSetting.Valid) {
    Add-Content -LiteralPath $Log -Value "  [WARN] $($eventDaysSetting.Message)"
}
if (-not $eventLimitSetting.Valid) {
    Add-Content -LiteralPath $Log -Value "  [WARN] $($eventLimitSetting.Message)"
}

Write-Host "`n  [M2-K] Consultando estado de Defender y cronologia local..." -ForegroundColor Cyan
Add-Content -LiteralPath $Log -Value "[K] DEFENDER Y CRONOLOGIA DE EVENTOS"
Add-Content -LiteralPath $Log -Value $Sep
Add-Content -LiteralPath $Log -Value (
    "  Ventana de eventos: ultimos $($eventDaysSetting.Value) dias | limite global: $($eventLimitSetting.Value) eventos"
)

$defenderAssessment = Get-DefenderAssessment -Since $eventSince
try {
    $defenderAssessment | ConvertTo-Json -Depth 8 |
        Set-Content -LiteralPath (Join-Path $OutDir "defender_estado.json") -Encoding UTF8
}
catch {
    Add-Content -LiteralPath $Log -Value "  [ERROR] No se pudo guardar defender_estado.json: $($_.Exception.Message)"
}
Add-Content -LiteralPath $Log -Value "  [DEFENDER] Estado global de consulta: $($defenderAssessment.Status)"
Add-Content -LiteralPath $Log -Value "    Antivirus habilitado: $(if ($null -eq $defenderAssessment.AntivirusEnabled) { 'no disponible' } else { $defenderAssessment.AntivirusEnabled })"
Add-Content -LiteralPath $Log -Value "    Proteccion en tiempo real: $(if ($null -eq $defenderAssessment.RealTimeProtectionEnabled) { 'no disponible' } else { $defenderAssessment.RealTimeProtectionEnabled })"
Add-Content -LiteralPath $Log -Value "    Antispyware habilitado: $(if ($null -eq $defenderAssessment.AntispywareEnabled) { 'no disponible' } else { $defenderAssessment.AntispywareEnabled })"
Add-Content -LiteralPath $Log -Value "    Version de firmas: $(if ($defenderAssessment.SignatureVersion) { $defenderAssessment.SignatureVersion } else { 'no disponible' })"
Add-Content -LiteralPath $Log -Value "    Ultima actualizacion de firmas: $(if ($defenderAssessment.SignatureLastUpdated) { $defenderAssessment.SignatureLastUpdated } else { 'no disponible' }) | antiguedad dias: $(if ($null -ne $defenderAssessment.SignatureAgeDays) { $defenderAssessment.SignatureAgeDays } else { 'no disponible' })"
foreach ($sourceName in $defenderAssessment.Sources.Keys) {
    $sourceStatus = $defenderAssessment.Sources[$sourceName]
    Add-Content -LiteralPath $Log -Value "    Fuente $sourceName : $($sourceStatus.Status) | $($sourceStatus.Detail)"
}
foreach ($exclusion in $defenderAssessment.Exclusions.Paths) {
    Add-Content -LiteralPath $Log -Value "    [EXCLUSION RUTA] $exclusion"
}
foreach ($exclusion in $defenderAssessment.Exclusions.Processes) {
    Add-Content -LiteralPath $Log -Value "    [EXCLUSION PROCESO] $exclusion"
}
foreach ($exclusion in $defenderAssessment.Exclusions.Extensions) {
    Add-Content -LiteralPath $Log -Value "    [EXCLUSION EXTENSION] $exclusion"
}
if ($defenderAssessment.Detections.Items.Count -eq 0) {
    Add-Content -LiteralPath $Log -Value "    Detecciones recientes: ninguna devuelta por la consulta; no equivale a un equipo limpio."
}
foreach ($detection in $defenderAssessment.Detections.Items) {
    Add-Content -LiteralPath $Log -Value "    [DETECCION DEFENDER] $($detection.DetectedAt) | $($detection.ThreatName) | ThreatID=$($detection.ThreatId) | Accion correcta=$($detection.ActionSuccess)"
    foreach ($resource in $detection.Resources) {
        Add-Content -LiteralPath $Log -Value "      Recurso: $resource"
    }
}
foreach ($defenderError in $defenderAssessment.Errors) {
    Add-Content -LiteralPath $Log -Value "    [ERROR DEFENDER] $defenderError"
}

$eventTimeline = Get-SecurityEventTimeline -Since $eventSince -MaximumEvents $eventLimitSetting.Value
$eventStatusPath = Join-Path $OutDir "eventos_estado.json"
$eventLinesPath = Join-Path $OutDir "eventos_cronologia.jsonl"
try {
    [PSCustomObject]@{
        Since = $eventTimeline.Since
        MaximumEvents = $eventTimeline.MaximumEvents
        Sources = $eventTimeline.Sources
        EventsReturned = $eventTimeline.Events.Count
    } | ConvertTo-Json -Depth 6 |
        Set-Content -LiteralPath $eventStatusPath -Encoding UTF8
    Set-Content -LiteralPath $eventLinesPath -Value "" -Encoding UTF8
    foreach ($event in $eventTimeline.Events) {
        $event | ConvertTo-Json -Compress -Depth 4 |
            Add-Content -LiteralPath $eventLinesPath -Encoding UTF8
    }
}
catch {
    Add-Content -LiteralPath $Log -Value "  [ERROR] No se pudo guardar la cronologia: $($_.Exception.Message)"
}
foreach ($source in $eventTimeline.Sources) {
    Add-Content -LiteralPath $Log -Value "  [FUENTE_EVENTOS] $($source.Channel) | estado=$($source.Status) | eventos=$($source.Count) | $($source.Detail)"
}
foreach ($event in $eventTimeline.Events) {
    Add-Content -LiteralPath $Log -Value "  [CRONOLOGIA] $($event.Timestamp) | $($event.Category) | $($event.Provider) | ID=$($event.EventId) | Usuario=$($event.User) | $($event.Summary)"
}
Add-Content -LiteralPath $Log -Value "  No se habilito auditoria ni se modifico la retencion de eventos."
Add-Content -LiteralPath $Log -Value ""

# ================================================================
# BLOQUE P2 - SERVICIOS Y AUTOARRANQUE
# ================================================================

Write-Host "`n  [M2-P2] Inventariando servicios y ubicaciones de autoarranque..." -ForegroundColor Cyan
Add-Content -LiteralPath $Log -Value "[P2] SERVICIOS, DRIVERS Y AUTOARRANQUE"
Add-Content -LiteralPath $Log -Value $Sep
Add-Content -LiteralPath $Log -Value "  Politica de excepciones locales: $($p2ExceptionPolicy.Status) | ruta=$($p2ExceptionPolicy.Path)"
foreach ($policyError in $p2ExceptionPolicy.Errors) {
    Add-Content -LiteralPath $Log -Value "  [ERROR EXCEPCIONES] $policyError"
}

$p2Services = @()
$p2ServiceStatus = "analizada"
try {
    $serviceRecords = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)
    foreach ($service in $serviceRecords) {
        $evidence = Get-P2CommandEvidence -Command ([string]$service.PathName)
        $reasons = @()
        if ($evidence.UnquotedPathWithSpaces) { $reasons += "Ruta ImagePath no entrecomillada con espacios." }
        if ($evidence.PotentiallyWritable) { $reasons += "ACL concede escritura potencial al contexto actual o a grupos amplios." }
        if ($evidence.SignatureStatus -ne "Valid") { $reasons += "Firma no valida/no disponible." }
        $serviceEvents = @(
            $eventTimeline.Events | Where-Object {
                $_.Channel -eq "System" -and $_.EventId -in @(7040,7045) -and
                [string]::Equals([string]$_.Subject, [string]$service.Name, [StringComparison]::OrdinalIgnoreCase)
            }
        )
        $exception = Get-P2ExceptionMatch -Policy $p2ExceptionPolicy -Scope "service" `
            -Name ([string]$service.Name) -Origin "Win32_Service\$($service.Name)"
        $serviceRecord = [PSCustomObject]@{
            Scope = "service"
            Name = [string]$service.Name
            DisplayName = [string]$service.DisplayName
            Account = [string]$service.StartName
            StartMode = [string]$service.StartMode
            State = [string]$service.State
            ProcessId = [int]$service.ProcessId
            Command = $evidence.Command
            Arguments = $evidence.Arguments
            Target = $evidence.Target
            PathStatus = $evidence.PathStatus
            PathError = $evidence.PathError
            SignatureStatus = $evidence.SignatureStatus
            Signer = $evidence.Signer
            SHA256 = $evidence.SHA256
            HashStatus = $evidence.HashStatus
            HashError = $evidence.HashError
            FileAcl = $evidence.FileAcl
            DirectoryAcl = $evidence.DirectoryAcl
            PotentiallyWritable = $evidence.PotentiallyWritable
            UnquotedPathWithSpaces = $evidence.UnquotedPathWithSpaces
            ReviewReasons = $reasons
            RelatedEvents = @($serviceEvents | ForEach-Object {
                [PSCustomObject]@{ Timestamp = $_.Timestamp; EventId = $_.EventId; Summary = $_.Summary }
            })
            Exception = $exception
        }
        $p2Services += $serviceRecord
        Add-Content -LiteralPath $Log -Value (
            "  Servicio=$($service.Name) | Nombre=$($service.DisplayName) | Cuenta=$($service.StartName) | Inicio=$($service.StartMode) | Estado=$($service.State) | PID=$($service.ProcessId) | Ejecutable=$($evidence.Target) | Argumentos=$($evidence.Arguments) | Firma=$($evidence.SignatureStatus) | Firmante=$($evidence.Signer) | SHA256=$($evidence.SHA256) | EscrituraACL=$($evidence.PotentiallyWritable) | NoEntrecomillada=$($evidence.UnquotedPathWithSpaces) | Eventos7040/7045=$($serviceEvents.Count)"
        )
        foreach ($reason in $reasons) {
            Add-Content -LiteralPath $Log -Value "    [REVISION] $reason"
        }
        foreach ($serviceEvent in $serviceEvents) {
            Add-Content -LiteralPath $Log -Value "    [EVENTO RELACIONADO] $($serviceEvent.Timestamp) | ID=$($serviceEvent.EventId) | $($serviceEvent.Summary)"
        }
        if ($null -ne $exception) {
            Add-Content -LiteralPath $Log -Value "    [EXCEPCION LOCAL] $($exception.Reason) | creada=$($exception.CreatedAt) | expira=$($exception.ExpiresAt) | no oculta ni elimina hallazgo"
        }
    }
}
catch {
    $p2ServiceStatus = "error"
    $serviceError = Protect-SensitiveText -Text $_.Exception.Message
    Add-Content -LiteralPath $Log -Value "  [ERROR] No se pudieron consultar servicios: $serviceError"
}
$p2ServiceEventsUnmatched = @(
    $eventTimeline.Events | Where-Object {
        $_.Channel -eq "System" -and $_.EventId -in @(7040,7045) -and
        -not ($p2Services.Name -contains [string]$_.Subject)
    }
)

$p2Autoruns = Get-P2AutorunRegistryInventory
$p2Startup = Get-P2StartupInventory
$p2AutorunEntries = @()
foreach ($entry in $p2Autoruns.Entries) {
    $evidence = Get-P2CommandEvidence -Command ([string]$entry.Command)
    $targetEvidence = if (-not [string]::IsNullOrWhiteSpace($evidence.ReferencedTarget)) {
        Get-P2CommandEvidence -Command $evidence.ReferencedTarget
    }
    else {
        $evidence
    }
    $exception = Get-P2ExceptionMatch -Policy $p2ExceptionPolicy -Scope "autorun" `
        -Name ([string]$entry.Name) -Origin ([string]$entry.Origin)
    $p2AutorunEntries += [PSCustomObject]@{
        Scope = $entry.Scope
        Name = $entry.Name
        Origin = $entry.Origin
        RegistrationValue = $entry.RegistrationValue
        Command = $evidence.Command
        Arguments = $evidence.Arguments
        Target = $targetEvidence.Target
        HostTarget = $evidence.Target
        PathStatus = $targetEvidence.PathStatus
        PathError = $targetEvidence.PathError
        ReferencedTarget = $evidence.ReferencedTarget
        UserContext = $entry.UserContext
        Exists = $targetEvidence.Exists
        SignatureStatus = $targetEvidence.SignatureStatus
        Signer = $targetEvidence.Signer
        SHA256 = $targetEvidence.SHA256
        HashStatus = $targetEvidence.HashStatus
        HashError = $targetEvidence.HashError
        FileAcl = $targetEvidence.FileAcl
        DirectoryAcl = $targetEvidence.DirectoryAcl
        PotentiallyWritable = $targetEvidence.PotentiallyWritable
        UnquotedPathWithSpaces = $evidence.UnquotedPathWithSpaces
        Exception = $exception
    }
}
foreach ($entry in $p2Startup.Entries) {
    $evidence = Get-P2CommandEvidence -Command ([string]$entry.Command) -Arguments ([string]$entry.Arguments)
    $targetEvidence = if (-not [string]::IsNullOrWhiteSpace($evidence.ReferencedTarget)) {
        Get-P2CommandEvidence -Command $evidence.ReferencedTarget
    }
    else {
        $evidence
    }
    $exception = Get-P2ExceptionMatch -Policy $p2ExceptionPolicy -Scope "autorun" `
        -Name ([string]$entry.Name) -Origin ([string]$entry.Origin)
    $p2AutorunEntries += [PSCustomObject]@{
        Scope = $entry.Scope
        Name = $entry.Name
        Origin = $entry.Origin
        RegistrationValue = ""
        Command = $evidence.Command
        Arguments = $evidence.Arguments
        Target = if ($entry.Target -and $entry.Target -ne $entry.Command) { $entry.Target } else { $targetEvidence.Target }
        HostTarget = $evidence.Target
        ReferencedTarget = $evidence.ReferencedTarget
        UserContext = $entry.UserContext
        Exists = $targetEvidence.Exists
        PathStatus = $targetEvidence.PathStatus
        PathError = $targetEvidence.PathError
        SignatureStatus = $targetEvidence.SignatureStatus
        Signer = $targetEvidence.Signer
        SHA256 = $targetEvidence.SHA256
        FileAcl = $targetEvidence.FileAcl
        DirectoryAcl = $targetEvidence.DirectoryAcl
        PotentiallyWritable = $targetEvidence.PotentiallyWritable
        UnquotedPathWithSpaces = $evidence.UnquotedPathWithSpaces
        Exception = $exception
    }
}

$p2Bits = Get-P2BitsInventory
$p2BitEntries = @()
foreach ($bit in $p2Bits.Entries) {
    $localEvidence = Get-P2CommandEvidence -Command ([string]$bit.LocalName)
    $p2BitEntries += [PSCustomObject]@{
        Scope = "BITS"
        Name = $bit.Name
        Origin = "BITS job $($bit.JobId)"
        UserContext = $bit.Owner
        State = $bit.State
        RemoteName = $bit.RemoteName
        LocalName = $bit.LocalName
        LocalPathStatus = $localEvidence.PathStatus
        LocalSignatureStatus = $localEvidence.SignatureStatus
        LocalSigner = $localEvidence.Signer
        LocalSHA256 = $localEvidence.SHA256
        LocalHashStatus = $localEvidence.HashStatus
        LocalHashError = $localEvidence.HashError
    }
}

$p2AutorunSources = @($p2Autoruns.Sources) + @($p2Startup.Sources)
$p2AutorunFailures = @($p2AutorunSources | Where-Object { $_.Status -eq "error" })
$p2OverallPartial = (
    $p2ServiceStatus -eq "error" -or $p2DriverStatus -eq "error" -or
    $p2TaskStatus -eq "error" -or $p2Bits.Status -in @("error","no compatible") -or
    $p2AutorunFailures.Count -gt 0 -or @($wmiSourceStatuses | Where-Object Status -eq "error").Count -gt 0 -or
    $p2ExceptionPolicy.Status -in @("error","parcial")
)

$p2WmiReview = @()
foreach ($consumer in $wmiAssessment.Consumers) {
    $p2WmiReview += [PSCustomObject]@{
        Scope = "wmi"
        Name = $consumer.Name
        Origin = "root/subscription\$($consumer.Name)"
        Type = $consumer.Type
        ScriptTextPresent = $consumer.ScriptTextPresent
        ScriptTextLength = $consumer.ScriptTextLength
        ScriptTextSummary = $consumer.ScriptTextSummary
        ScriptSHA256 = $consumer.ScriptSHA256
        Command = $consumer.Command
        Arguments = $consumer.Arguments
        Target = $consumer.Target
        HostTarget = $consumer.HostTarget
        SignatureStatus = $consumer.SignatureStatus
        Signer = $consumer.Signer
        SHA256 = $consumer.SHA256
        HashStatus = $consumer.HashStatus
        HashError = $consumer.HashError
        BoundFilters = $consumer.BoundFilters
        ReviewReasons = $consumer.ReviewReasons
        ScoreReasons = $consumer.ScoreReasons
        Exception = $consumer.Exception
    }
}

$p2Audit = [PSCustomObject]@{
    CollectedAt = (Get-Date).ToString("o")
    Status = if ($p2OverallPartial) { "parcial" } else { "analizada" }
    Exceptions = $p2ExceptionPolicy
    Services = [PSCustomObject]@{
        Status = $p2ServiceStatus; Items = $p2Services; UnmatchedChangeEvents = $p2ServiceEventsUnmatched
    }
    Drivers = [PSCustomObject]@{ Status = $p2DriverStatus; Items = $p2Drivers }
    Autoruns = [PSCustomObject]@{
        Status = if ($p2AutorunFailures.Count -gt 0) { "parcial" } else { "analizada" }
        Sources = $p2AutorunSources
        Items = $p2AutorunEntries
    }
    Bits = [PSCustomObject]@{ Status = $p2Bits.Status; Items = $p2BitEntries; Error = $p2Bits.Error }
    Wmi = [PSCustomObject]@{
        Status = $wmiAssessment.Status
        Baseline = $wmiAssessment.Baseline
        HasKnownBaseline = $wmiAssessment.HasKnownBaseline
        Sources = $wmiAssessment.Sources
        Filters = @($wmiAssessment.Filters | ForEach-Object {
            [PSCustomObject]@{ Name = $_.Name; Query = Protect-SensitiveText -Text ([string]$_.Query); Namespace = [string]$_.EventNamespace }
        })
        Consumers = $p2WmiReview
        Bindings = $wmiAssessment.Bindings
    }
    Tasks = [PSCustomObject]@{
        Status = $p2TaskStatus
        TotalTasks = $p2ScheduledTaskCount
        TotalActions = $p2TaskActionCount
        ScoredActions = @($p2TaskActions | Where-Object { $_.Scored }).Count
        Items = $p2TaskActions
    }
    Events = [PSCustomObject]@{ WindowDays = $eventDaysSetting.Value; RelatedServiceChanges = @($eventTimeline.Events | Where-Object { $_.Channel -eq "System" -and $_.EventId -in @(7040,7045) }) }
}
try {
    $p2Audit | ConvertTo-Json -Depth 12 |
        Set-Content -LiteralPath (Join-Path $OutDir "persistencia_p2.json") -Encoding UTF8
}
catch {
    $p2WriteError = Protect-SensitiveText -Text $_.Exception.Message
    Add-Content -LiteralPath $Log -Value "  [ERROR] No se pudo guardar persistencia_p2.json: $p2WriteError"
}
Add-Content -LiteralPath $Log -Value "  [P2 RESUMEN] Servicios=$($p2Services.Count) | Drivers=$($p2Drivers.Count) | Autoarranques=$($p2AutorunEntries.Count) | Tareas=$p2ScheduledTaskCount | Acciones de tarea=$p2TaskActionCount | BITS=$($p2BitEntries.Count) | WMI status=$($wmiAssessment.Status)"
foreach ($source in $p2AutorunSources) {
    Add-Content -LiteralPath $Log -Value "  [FUENTE AUTOARRANQUE] $($source.Source) | $($source.Status) | $($source.Detail)"
}
foreach ($entry in $p2AutorunEntries) {
    Add-Content -LiteralPath $Log -Value "  [AUTOARRANQUE] $($entry.Scope) | $($entry.Name) | Origen=$($entry.Origin) | Contexto=$($entry.UserContext) | Comando=$($entry.Command) | Args=$($entry.Arguments) | Destino=$($entry.Target) | Firma=$($entry.SignatureStatus) | Firmante=$($entry.Signer) | SHA256=$($entry.SHA256) | EscrituraACL=$($entry.PotentiallyWritable) | Registro=$($entry.RegistrationValue)"
    if ($null -ne $entry.Exception) {
        Add-Content -LiteralPath $Log -Value "    [EXCEPCION LOCAL] $($entry.Exception.Reason) | creada=$($entry.Exception.CreatedAt) | expira=$($entry.Exception.ExpiresAt) | no oculta ni elimina hallazgo"
    }
}
foreach ($entry in $p2BitEntries) {
    Add-Content -LiteralPath $Log -Value "  [BITS] $($entry.Name) | Estado=$($entry.State) | Propietario=$($entry.Owner) | Remoto=$($entry.RemoteName) | Local=$($entry.LocalName) | Firma=$($entry.LocalSignatureStatus) | SHA256=$($entry.LocalSHA256)"
}
foreach ($unmatchedEvent in $p2ServiceEventsUnmatched) {
    Add-Content -LiteralPath $Log -Value "  [CAMBIO DE SERVICIO SIN COINCIDENCIA EN INVENTARIO] $($unmatchedEvent.Timestamp) | ID=$($unmatchedEvent.EventId) | Servicio=$($unmatchedEvent.Subject)"
}
Add-Content -LiteralPath $Log -Value "  Ninguna entrada de servicio, tarea, WMI o autoarranque fue ejecutada o modificada."
Add-Content -LiteralPath $Log -Value ""

Write-Host "`n  [M2-P5] Inventariando archivos locales acotados..." -ForegroundColor Cyan
Add-Content -LiteralPath $Log -Value "[P5] INVENTARIO LOCAL DE ARCHIVOS"
Add-Content -LiteralPath $Log -Value $Sep
try {
    $p5Inventory = Get-P5FileInventory -OutDir $OutDir -ScriptRoot $PSScriptRoot `
        -Configuration $analyzerConfiguration
}
catch {
    $p5Error = Protect-SensitiveText -Text $_.Exception.Message
    $p5Inventory = [PSCustomObject]@{
        CollectedAt = (Get-Date).ToString("o"); DurationSeconds = 0; Status = "error"; Items = @()
        TotalCandidates = 0; HashedCount = 0; ErrorCount = 1; InaccessibleCount = 1
        SkippedLargeCount = 0; SkippedReparseCount = 0
        Limits = [PSCustomObject]@{ MaxFiles = 0; MaxSeconds = 0; MaxDepth = 0; MaxFileSizeMB = 0; StopReason = $p5Error }
        References = [PSCustomObject]@{ Status = "error"; Detail = $p5Error; Count = 0; MissingCount = 0 }
        Sources = @()
        Analyzer = [PSCustomObject]@{ Name = $analyzerConfiguration.Settings.fileAnalyzer; Status = "error"; YaraErrorCount = 0 }
        Scope = "Inventario local no disponible por un error de ejecucion."
    }
}
try {
    $p5Inventory | ConvertTo-Json -Depth 10 |
        Set-Content -LiteralPath (Join-Path $OutDir "archivos_p5.json") -Encoding UTF8
    $p5Inventory.Items | Select-Object Name, Path, Source, ReferenceName, ReferencedByPersistence,
        Length, CreationTimeUtc, LastWriteTimeUtc, SHA256, SignatureStatus, Signer,
        UserWritableLocation, Status |
        Export-Csv -LiteralPath (Join-Path $OutDir "archivos_p5.csv") -NoTypeInformation -Encoding UTF8
}
catch {
    $p5WriteError = Protect-SensitiveText -Text $_.Exception.Message
    Add-Content -LiteralPath $Log -Value "  [ERROR] No se pudieron guardar los resultados P5: $p5WriteError"
}
Add-Content -LiteralPath $Log -Value (
    "  [P5 RESUMEN] Estado=$($p5Inventory.Status) | archivos=$($p5Inventory.TotalCandidates) | " +
    "hashes=$($p5Inventory.HashedCount) | errores=$($p5Inventory.ErrorCount) | " +
    "duracion=$($p5Inventory.DurationSeconds)s | analizador=$($p5Inventory.Analyzer.Name)/$($p5Inventory.Analyzer.Status)"
)
Add-Content -LiteralPath $Log -Value (
    "  Limites: archivos=$($p5Inventory.Limits.MaxFiles), tiempo=$($p5Inventory.Limits.MaxSeconds)s, " +
    "profundidad=$($p5Inventory.Limits.MaxDepth), tamano=$($p5Inventory.Limits.MaxFileSizeMB)MB; " +
    "omitidos grandes=$($p5Inventory.SkippedLargeCount), reparse=$($p5Inventory.SkippedReparseCount), " +
    "inaccesibles=$($p5Inventory.InaccessibleCount). $($p5Inventory.Limits.StopReason)"
)
foreach ($source in $p5Inventory.Sources) {
    Add-Content -LiteralPath $Log -Value "  [FUENTE P5] $($source.Source) | $($source.Status) | $($source.Detail)"
}
Add-Content -LiteralPath $Log -Value "  [P5 ALCANCE] $($p5Inventory.Scope)"
Add-Content -LiteralPath $Log -Value "  Los archivos no se ejecutan y no se envian a terceros en este modulo."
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
            -ErrorAction Stop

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
        $m2OperationalErrorCount++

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
$moduleWatch.Stop()
$moduleSources = @(
    [PSCustomObject]@{ Name = "Procesos"; Status = [string]$m2ProcessInventoryStatus }
    [PSCustomObject]@{ Name = "Persistencia P2"; Status = [string]$p2Audit.Status }
    [PSCustomObject]@{ Name = "Red P3"; Status = [string]$p3Network.Status }
    [PSCustomObject]@{ Name = "Postura P4"; Status = [string]$p4Assessment.Status }
    [PSCustomObject]@{ Name = "Archivos P5"; Status = [string]$p5Inventory.Status }
)
$moduleStatus = if ($m2OperationalErrorCount -gt 0 -or
    @($moduleSources | Where-Object { $_.Status -in @("error", "parcial", "no compatible", "omitida") }).Count -gt 0) {
    "parcial"
} else { "analizada" }
$moduleErrorCount = [int]$p5Inventory.ErrorCount + $m2OperationalErrorCount +
    @($moduleSources | Where-Object { $_.Status -eq "error" }).Count
$moduleState = [PSCustomObject]@{
    Module = "M2"; Version = "2.0"; CollectedAt = (Get-Date).ToUniversalTime().ToString("o")
    DurationSeconds = [Math]::Round($moduleWatch.Elapsed.TotalSeconds, 2)
    Status = $moduleStatus; ErrorCount = $moduleErrorCount; Score = $Score; Alerts = $Alertas
    Sources = $moduleSources
}
try {
    $moduleState | ConvertTo-Json -Depth 6 |
        Set-Content -LiteralPath (Join-Path $OutDir "modulo2_estado.json") -Encoding UTF8 -ErrorAction Stop
    Add-Content -LiteralPath $Log -Value (
        "  Estado M2=$moduleStatus | duracion=$($moduleState.DurationSeconds)s | errores=$moduleErrorCount | version=$($moduleState.Version)"
    )
}
catch {
    Write-Log "No se pudo guardar modulo2_estado.json." "WARN"
}
Add-Content -LiteralPath $Log -Value (
    "  [ESTADO] historial=parcial/revision manual | ruta-proceso=analizada | memoria=hollowing no compatible"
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
