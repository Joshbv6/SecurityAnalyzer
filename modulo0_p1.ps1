function Get-AnalyzerBoundedSetting {
    param(
        [string]$Name,
        [int]$Default,
        [int]$Minimum,
        [int]$Maximum
    )

    $raw = [Environment]::GetEnvironmentVariable($Name)
    if ([string]::IsNullOrWhiteSpace($raw) -and (Get-Command Get-AnalyzerConfigurationValue -ErrorAction SilentlyContinue)) {
        $configurationKey = switch ($Name) {
            "SECURITY_ANALYZER_EVENT_DAYS" { "eventDays" }
            "SECURITY_ANALYZER_EVENT_LIMIT" { "eventLimit" }
            "SECURITY_ANALYZER_HISTORY_LINES" { "historyLines" }
            default { "" }
        }
        if ($configurationKey) {
            $raw = [string](Get-AnalyzerConfigurationValue -Name $configurationKey -DefaultValue $Default)
        }
    }
    if ([string]::IsNullOrWhiteSpace($raw)) {
        return [PSCustomObject]@{ Value = $Default; Valid = $true; Message = "" }
    }
    $parsed = 0
    $parsedSuccessfully = [int]::TryParse($raw, [ref]$parsed)
    if (-not $parsedSuccessfully -or $parsed -lt $Minimum -or $parsed -gt $Maximum) {
        return [PSCustomObject]@{
            Value = $Default
            Valid = $false
            Message = "$Name debe ser un entero entre $Minimum y $Maximum; se usa el valor predeterminado $Default."
        }
    }
    return [PSCustomObject]@{ Value = $parsed; Valid = $true; Message = "" }
}

function Get-AnalyzerPrivacyMode {
    $raw = [Environment]::GetEnvironmentVariable("SECURITY_ANALYZER_PRIVACY_MODE")
    if ([string]::IsNullOrWhiteSpace($raw)) {
        $enabled = $true
        if (Get-Command Get-AnalyzerConfigurationValue -ErrorAction SilentlyContinue) {
            $enabled = [bool](Get-AnalyzerConfigurationValue -Name "privacyMode" -DefaultValue $true)
        }
        return [PSCustomObject]@{ Enabled = $enabled; Valid = $true; Message = "" }
    }
    if ($raw -match '^(?i:0|false|no|off)$') {
        return [PSCustomObject]@{ Enabled = $false; Valid = $true; Message = "" }
    }
    if ($raw -match '^(?i:1|true|yes|on)$') {
        return [PSCustomObject]@{ Enabled = $true; Valid = $true; Message = "" }
    }
    return [PSCustomObject]@{
        Enabled = $true
        Valid = $false
        Message = "SECURITY_ANALYZER_PRIVACY_MODE invalido; se mantiene la privacidad activada."
    }
}

function Protect-SensitiveText {
    param([AllowNull()][string]$Text)

    if ($null -eq $Text) { return "" }
    $safe = $Text -replace '(?i)(\b(?:password|passwd|pwd|token|secret|api[_-]?key)\b\s*[:=]\s*)("[^"]*"|''[^'']*''|[^\s;,]+)', '$1[REDACTED]'
    $safe = $safe -replace '(?i)(\bBearer\s+)[A-Za-z0-9._~+/-]+=*', '$1[REDACTED]'
    $safe = $safe -replace '(?i)(-(?:password|token|secret|apikey)\s+)(?:"[^"]*"|''[^'']*''|\S+)', '$1[REDACTED]'
    return $safe
}

function Get-HistoryLineIndicators {
    param([string[]]$Lines)

    $indicators = @()
    $downloadLines = @()
    $executionLines = @()
    for ($index = 0; $index -lt $Lines.Count; $index++) {
        $line = [string]$Lines[$index]
        $lineNumber = $index + 1
        $download = $line -match '(?i)\b(?:Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer|DownloadString|curl(?:\.exe)?|wget(?:\.exe)?)\b'
        $execution = $line -match '(?i)\b(?:IEX|Invoke-Expression)\b'
        if ($download) { $downloadLines += $lineNumber }
        if ($execution) { $executionLines += $lineNumber }

        if ($line -match '(?i)\b(?:powershell|pwsh)(?:\.exe)?\b.*\s-(?:enc|encodedcommand)\b') {
            $indicators += [PSCustomObject]@{
                Category = "Comando PowerShell codificado"
                Lines = @($lineNumber)
                Summary = "Revisar el uso de una carga PowerShell codificada."
            }
        }
        if ($download -and $execution) {
            $indicators += [PSCustomObject]@{
                Category = "Descarga y ejecucion en memoria"
                Lines = @($lineNumber)
                Summary = "La misma linea combina un patron de descarga y otro de ejecucion dinamica."
            }
        }
        if (
            $line -match '(?i)\b(?:Set-MpPreference|Add-MpPreference|Remove-MpPreference)\b' -and
            $line -match '(?i)\b(?:DisableRealtimeMonitoring|Exclusion(?:Path|Process|Extension))\b'
        ) {
            $indicators += [PSCustomObject]@{
                Category = "Cambio de configuracion de Defender"
                Lines = @($lineNumber)
                Summary = "La linea combina un cmdlet de configuracion con un ajuste de proteccion o exclusion."
            }
        }
        $taskPersistence = $line -match '(?i)\b(?:Register-ScheduledTask|New-ScheduledTask|schtasks(?:\.exe)?\s+/create)\b'
        $registryPersistence = (
            $line -match '(?i)\b(?:Set-ItemProperty|New-ItemProperty|reg(?:\.exe)?\s+add)\b' -and
            $line -match '(?i)(?:CurrentVersion\\(?:Run|RunOnce)|\\Winlogon\b)'
        )
        if ($taskPersistence -or $registryPersistence) {
            $indicators += [PSCustomObject]@{
                Category = "Persistencia configurada"
                Lines = @($lineNumber)
                Summary = "La linea combina una operacion de persistencia con una tarea o ubicacion de autoarranque."
            }
        }
        if (
            $line -match '(?i)\b(?:sekurlsa|mimikatz|procdump(?:\.exe)?|comsvcs\.dll)\b' -and
            $line -match '(?i)\b(?:lsass|sam|ntds)\b'
        ) {
            $indicators += [PSCustomObject]@{
                Category = "Acceso a material de credenciales"
                Lines = @($lineNumber)
                Summary = "La linea combina una herramienta o tecnica de volcado con un objetivo sensible."
            }
        }
    }

    for ($index = 0; $index -lt ($Lines.Count - 1); $index++) {
        $firstLine = [string]$Lines[$index]
        $nextLine = [string]$Lines[$index + 1]
        if (
            $firstLine -match '(?i)\b(?:Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer|DownloadString|curl(?:\.exe)?|wget(?:\.exe)?)\b' -and
            $nextLine -match '(?i)\b(?:IEX|Invoke-Expression)\b'
        ) {
            $indicators += [PSCustomObject]@{
                Category = "Descarga y ejecucion en memoria"
                Lines = @(($index + 1), ($index + 2))
                Summary = "Lineas contiguas combinan un patron de descarga y otro de ejecucion dinamica."
            }
        }
    }

    $seen = @{}
    $unique = @()
    foreach ($indicator in $indicators) {
        $key = "$($indicator.Category)|$($indicator.Lines -join ',')"
        if (-not $seen.ContainsKey($key)) {
            $seen[$key] = $true
            $unique += $indicator
        }
    }
    return $unique
}

function Get-PowerShellHistoryReview {
    param(
        [string[]]$Lines,
        [string]$Source,
        [string]$User,
        [int]$LastN = 50,
        [bool]$PrivacyEnabled = $true
    )

    $window = @($Lines | Select-Object -Last $LastN)
    $indicators = @(Get-HistoryLineIndicators -Lines $window)
    $rawLines = @()
    if (-not $PrivacyEnabled) {
        for ($index = 0; $index -lt $window.Count; $index++) {
            $rawLines += [PSCustomObject]@{
                Line = $index + 1
                Text = Protect-SensitiveText -Text ([string]$window[$index])
            }
        }
    }
    return [PSCustomObject]@{
        Status = if ($window.Count -gt 0) { "analizada" } else { "parcial" }
        Source = $Source
        User = $User
        CollectedAt = (Get-Date).ToString("o")
        SourceTimestampsAvailable = $false
        LinesAnalyzed = $window.Count
        LastN = $LastN
        PrivacyMode = $PrivacyEnabled
        Indicators = $indicators
        RawLines = $rawLines
        Message = if ($window.Count -eq 0) { "No se pudieron leer lineas del historial." } else { "El historial es evidencia para revision; los indicadores no son un veredicto." }
    }
}

function Get-ObjectPropertyValue {
    param([object]$Object, [string]$Name)

    if ($null -eq $Object) { return $null }
    $property = $Object.PSObject.Properties | Where-Object { $_.Name -eq $Name } | Select-Object -First 1
    if ($null -eq $property) { return $null }
    return $property.Value
}

function Get-DefenderAssessment {
    param([datetime]$Since)

    $result = [ordered]@{
        CollectedAt = (Get-Date).ToString("o")
        Status = "parcial"
        Since = $Since.ToString("o")
        AntivirusEnabled = $null
        RealTimeProtectionEnabled = $null
        AntispywareEnabled = $null
        SignatureVersion = $null
        SignatureLastUpdated = $null
        SignatureAgeDays = $null
        Exclusions = [ordered]@{ Status = "no disponible"; Paths = @(); Processes = @(); Extensions = @() }
        Detections = [ordered]@{ Status = "no disponible"; Items = @() }
        Sources = [ordered]@{}
        Errors = @()
    }

    $statusCommand = Get-Command -Name "Get-MpComputerStatus" -ErrorAction SilentlyContinue
    if ($null -eq $statusCommand) {
        $result.Sources.Status = [PSCustomObject]@{ Status = "no compatible"; Detail = "Get-MpComputerStatus no esta disponible en este equipo." }
    }
    else {
        try {
            $computerStatus = Get-MpComputerStatus -ErrorAction Stop | Select-Object -First 1
            if ($null -eq $computerStatus) { throw "Get-MpComputerStatus no devolvio datos." }
            $result.AntivirusEnabled = Get-ObjectPropertyValue -Object $computerStatus -Name "AntivirusEnabled"
            $result.RealTimeProtectionEnabled = Get-ObjectPropertyValue -Object $computerStatus -Name "RealTimeProtectionEnabled"
            $result.AntispywareEnabled = Get-ObjectPropertyValue -Object $computerStatus -Name "AntispywareEnabled"
            $result.SignatureVersion = Get-ObjectPropertyValue -Object $computerStatus -Name "AntivirusSignatureVersion"
            $signatureUpdated = Get-ObjectPropertyValue -Object $computerStatus -Name "AntivirusSignatureLastUpdated"
            if ($signatureUpdated -is [datetime]) {
                $result.SignatureLastUpdated = $signatureUpdated.ToString("o")
                $result.SignatureAgeDays = [Math]::Max(0, [int][Math]::Floor(((Get-Date) - $signatureUpdated).TotalDays))
            }
            $missing = @()
            foreach ($field in @("AntivirusEnabled","RealTimeProtectionEnabled","AntispywareEnabled","AntivirusSignatureVersion","AntivirusSignatureLastUpdated")) {
                if ($null -eq (Get-ObjectPropertyValue -Object $computerStatus -Name $field)) { $missing += $field }
            }
            $result.Sources.Status = [PSCustomObject]@{
                Status = if ($missing.Count -eq 0) { "analizada" } else { "parcial" }
                Detail = if ($missing.Count -eq 0) { "Estado disponible." } else { "Campos no disponibles: $($missing -join ', ')" }
            }
        }
        catch {
            $message = Protect-SensitiveText -Text $_.Exception.Message
            $result.Errors += "Get-MpComputerStatus: $message"
            $result.Sources.Status = [PSCustomObject]@{ Status = "error"; Detail = $message }
        }
    }

    $preferenceCommand = Get-Command -Name "Get-MpPreference" -ErrorAction SilentlyContinue
    if ($null -eq $preferenceCommand) {
        $result.Sources.Preferences = [PSCustomObject]@{ Status = "no compatible"; Detail = "Get-MpPreference no esta disponible en este equipo." }
    }
    else {
        try {
            $preferences = Get-MpPreference -ErrorAction Stop | Select-Object -First 1
            $result.Exclusions.Paths = @((Get-ObjectPropertyValue $preferences "ExclusionPath") | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
            $result.Exclusions.Processes = @((Get-ObjectPropertyValue $preferences "ExclusionProcess") | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
            $result.Exclusions.Extensions = @((Get-ObjectPropertyValue $preferences "ExclusionExtension") | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
            $result.Exclusions.Status = "analizada"
            $result.Sources.Preferences = [PSCustomObject]@{ Status = "analizada"; Detail = "Preferencias y exclusiones consultadas." }
        }
        catch {
            $message = Protect-SensitiveText -Text $_.Exception.Message
            $result.Errors += "Get-MpPreference: $message"
            $result.Exclusions.Status = "error"
            $result.Sources.Preferences = [PSCustomObject]@{ Status = "error"; Detail = $message }
        }
    }

    $detectionCommand = Get-Command -Name "Get-MpThreatDetection" -ErrorAction SilentlyContinue
    if ($null -eq $detectionCommand) {
        $result.Sources.Detections = [PSCustomObject]@{ Status = "no compatible"; Detail = "Get-MpThreatDetection no esta disponible en este equipo." }
    }
    else {
        try {
            $allDetections = @(Get-MpThreatDetection -ErrorAction Stop)
            $recent = @(
                foreach ($detection in $allDetections) {
                    $detectedAt = Get-ObjectPropertyValue -Object $detection -Name "InitialDetectionTime"
                    if ($detectedAt -is [datetime] -and $detectedAt -ge $Since) {
                        $threatId = Get-ObjectPropertyValue -Object $detection -Name "ThreatID"
                        $threatName = Get-ObjectPropertyValue -Object $detection -Name "ThreatName"
                        $resources = @(Get-ObjectPropertyValue -Object $detection -Name "Resources" | Select-Object -First 10)
                        [PSCustomObject]@{
                            DetectedAt = $detectedAt.ToString("o")
                            ThreatId = [string]$threatId
                            ThreatName = if ([string]::IsNullOrWhiteSpace([string]$threatName)) { "Nombre no disponible" } else { [string]$threatName }
                            ActionSuccess = Get-ObjectPropertyValue -Object $detection -Name "ActionSuccess"
                            Resources = @($resources | ForEach-Object { Protect-SensitiveText -Text ([string]$_) })
                        }
                    }
                }
            ) | Sort-Object DetectedAt -Descending | Select-Object -First 50
            $result.Detections.Items = @($recent)
            $result.Detections.Status = "analizada"
            $result.Sources.Detections = [PSCustomObject]@{ Status = "analizada"; Detail = "Detecciones consultadas desde la ventana solicitada." }
        }
        catch {
            $message = Protect-SensitiveText -Text $_.Exception.Message
            $result.Errors += "Get-MpThreatDetection: $message"
            $result.Detections.Status = "error"
            $result.Sources.Detections = [PSCustomObject]@{ Status = "error"; Detail = $message }
        }
    }

    $sourceStatuses = @($result.Sources.Values | ForEach-Object { $_.Status })
    if ($sourceStatuses.Count -gt 0 -and @($sourceStatuses | Where-Object { $_ -eq "analizada" }).Count -eq $sourceStatuses.Count) {
        $result.Status = "analizada"
    }
    elseif (@($sourceStatuses | Where-Object { $_ -notin @("no compatible") }).Count -eq 0) {
        $result.Status = "no compatible"
    }
    else {
        $result.Status = "parcial"
    }
    return [PSCustomObject]$result
}

function Get-NormalizedEventSummary {
    param(
        [string]$Channel,
        [int]$EventId
    )

    switch ($Channel) {
        "Microsoft-Windows-PowerShell/Operational" { return "Actividad de PowerShell (contenido y argumentos omitidos)." }
        "Microsoft-Windows-TaskScheduler/Operational" {
            switch ($EventId) {
                100 { return "Tarea programada iniciada." }
                102 { return "Tarea programada finalizada." }
                106 { return "Tarea registrada." }
                140 { return "Tarea actualizada." }
                141 { return "Tarea eliminada." }
                200 { return "Accion de tarea iniciada." }
                201 { return "Accion de tarea finalizada." }
                default { return "Actividad de Task Scheduler." }
            }
        }
        "System" {
            switch ($EventId) {
                7036 { return "Cambio de estado de servicio." }
                7040 { return "Cambio del tipo de inicio de servicio." }
                7045 { return "Instalacion de servicio." }
                default { return "Actividad de servicios del sistema." }
            }
        }
        "Microsoft-Windows-Windows Defender/Operational" {
            switch ($EventId) {
                1116 { return "Defender detecto una amenaza; revisar detalles del evento." }
                1117 { return "Defender registro una accion sobre una amenaza." }
                5001 { return "La proteccion en tiempo real se deshabilito." }
                5004 { return "Cambio de configuracion de proteccion de Defender." }
                5007 { return "Cambio de configuracion de Defender." }
                default { return "Actividad de Microsoft Defender." }
            }
        }
        "Security" { return "Creacion de proceso auditada (detalles omitidos)." }
        default { return "Evento del sistema; mensaje original omitido." }
    }
}

function Get-SecurityEventTimeline {
    param(
        [datetime]$Since,
        [int]$MaximumEvents = 200
    )

    $sources = @(
        [PSCustomObject]@{ Channel = "Microsoft-Windows-PowerShell/Operational"; Ids = @(4103,4104) }
        [PSCustomObject]@{ Channel = "Microsoft-Windows-TaskScheduler/Operational"; Ids = @(100,102,106,140,141,200,201) }
        [PSCustomObject]@{ Channel = "System"; Ids = @(7036,7040,7045) }
        [PSCustomObject]@{ Channel = "Microsoft-Windows-Windows Defender/Operational"; Ids = @(1116,1117,5001,5004,5007,5008,5010,5012) }
        [PSCustomObject]@{ Channel = "Security"; Ids = @(4688) }
    )
    $events = @()
    $statuses = @()
    foreach ($source in $sources) {
        try {
            $null = Get-WinEvent -ListLog $source.Channel -ErrorAction Stop
        }
        catch {
            $message = Protect-SensitiveText -Text $_.Exception.Message
            $statuses += [PSCustomObject]@{
                Channel = $source.Channel
                Status = "no disponible"
                Count = 0
                Detail = "Canal no disponible o acceso denegado: $message"
            }
            continue
        }
        try {
            $records = @(Get-WinEvent -FilterHashtable @{
                LogName = $source.Channel
                StartTime = $Since
                Id = $source.Ids
            } -MaxEvents $MaximumEvents -ErrorAction Stop)
            foreach ($record in $records) {
                if ($null -eq $record.TimeCreated) { continue }
                $subject = ""
                $recordProperties = @()
                if ($record.PSObject.Properties.Name -contains "Properties") {
                    $recordProperties = @($record.Properties)
                }
                if ($source.Channel -eq "System" -and [int]$record.Id -in @(7040,7045) -and $recordProperties.Count -gt 0) {
                    $subject = Protect-SensitiveText -Text ([string]$recordProperties[0].Value)
                }
                $events += [PSCustomObject]@{
                    Timestamp = $record.TimeCreated.ToString("o")
                    Channel = $source.Channel
                    Provider = Protect-SensitiveText -Text ([string]$record.ProviderName)
                    EventId = [int]$record.Id
                    User = if ([string]::IsNullOrWhiteSpace([string]$record.UserId)) { "No disponible" } else { Protect-SensitiveText -Text ([string]$record.UserId) }
                    Subject = $subject
                    Category = switch ($source.Channel) {
                        "Microsoft-Windows-PowerShell/Operational" { "PowerShell" }
                        "Microsoft-Windows-TaskScheduler/Operational" { "Tarea programada" }
                        "System" { "Servicio del sistema" }
                        "Microsoft-Windows-Windows Defender/Operational" { "Defender" }
                        "Security" { "Creacion de proceso" }
                    }
                    Summary = Get-NormalizedEventSummary -Channel $source.Channel -EventId ([int]$record.Id)
                }
            }
            $statuses += [PSCustomObject]@{
                Channel = $source.Channel
                Status = if ($records.Count -gt 0) { "analizada" } else { "sin eventos" }
                Count = $records.Count
                Detail = if ($records.Count -gt 0) { "Eventos filtrados por ventana e ID." } elseif ($source.Channel -eq "Security") { "Sin eventos 4688; la auditoria de creacion de procesos o su retencion no esta confirmada." } else { "Sin eventos de los IDs seleccionados en la ventana; no demuestra ausencia de actividad." }
            }
        }
        catch {
            $isEmpty = $_.FullyQualifiedErrorId -match "NoMatchingEventsFound"
            $message = Protect-SensitiveText -Text $_.Exception.Message
            $statuses += [PSCustomObject]@{
                Channel = $source.Channel
                Status = if ($isEmpty) { "sin eventos" } else { "error" }
                Count = 0
                Detail = if ($isEmpty -and $source.Channel -eq "Security") {
                    "Sin eventos 4688; la auditoria de creacion de procesos o su retencion no esta confirmada."
                } elseif ($isEmpty) {
                    "Sin eventos de los IDs seleccionados en la ventana; no demuestra ausencia de actividad."
                } else {
                    "No se pudo consultar el canal: $message"
                }
            }
        }
    }
    $ordered = @($events | Sort-Object { [datetime]$_.Timestamp })
    if ($ordered.Count -gt $MaximumEvents) {
        $ordered = @($ordered | Select-Object -Last $MaximumEvents)
    }
    return [PSCustomObject]@{
        Since = $Since.ToString("o")
        MaximumEvents = $MaximumEvents
        Events = $ordered
        Sources = $statuses
    }
}
