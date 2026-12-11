$script:AnalyzerConfiguration = $null

function Initialize-AnalyzerConfiguration {
    param(
        [string]$ScriptRoot = $PSScriptRoot,
        [switch]$Force
    )

    if ($script:AnalyzerConfiguration -and -not $Force) {
        return $script:AnalyzerConfiguration
    }

    $defaults = [ordered]@{
        eventDays = 7
        eventLimit = 200
        historyLines = 50
        privacyMode = $true
        fileScanEnabled = $true
        fileRoots = @()
        fileMaxFiles = 1500
        fileMaxSeconds = 60
        fileMaxDepth = 3
        fileMaxSizeMB = 100
        fileAnalyzer = "none"
        yaraExecutable = ""
        yaraRulesFile = ""
        vtCacheDays = 7
        vtDailyLimit = 500
        vtRequestsPerMinute = 4
        vtMaxHashes = 20
        vtRetries = 2
        vtTimeoutSeconds = 20
        vtSampleSize = 0
        vtSampleSeed = 0
        moduleTimeoutSeconds = 900
    }
    $ranges = @{
        eventDays = @(1, 30)
        eventLimit = @(10, 500)
        historyLines = @(1, 500)
        fileMaxFiles = @(1, 10000)
        fileMaxSeconds = @(5, 600)
        fileMaxDepth = @(0, 8)
        fileMaxSizeMB = @(1, 2048)
        vtCacheDays = @(0, 90)
        vtDailyLimit = @(1, 500)
        vtRequestsPerMinute = @(1, 4)
        vtMaxHashes = @(1, 500)
        vtRetries = @(0, 3)
        vtTimeoutSeconds = @(5, 60)
        vtSampleSize = @(0, 100)
        vtSampleSeed = @([int]::MinValue, [int]::MaxValue)
        moduleTimeoutSeconds = @(60, 3600)
    }
    $configuration = [ordered]@{}
    foreach ($name in $defaults.Keys) { $configuration[$name] = $defaults[$name] }
    $warnings = @()
    $configuredPath = [Environment]::GetEnvironmentVariable("SECURITY_ANALYZER_CONFIG_FILE")
    $path = if ([string]::IsNullOrWhiteSpace($configuredPath)) {
        Join-Path $ScriptRoot "security_analyzer_config.json"
    } elseif ([IO.Path]::IsPathRooted($configuredPath)) {
        $configuredPath
    } else {
        Join-Path $ScriptRoot $configuredPath
    }

    if (Test-Path -LiteralPath $path) {
        try {
            $document = Get-Content -LiteralPath $path -Raw -Encoding UTF8 -ErrorAction Stop |
                ConvertFrom-Json -ErrorAction Stop
            foreach ($property in $document.PSObject.Properties) {
                $name = $property.Name
                if (-not $defaults.Contains($name)) {
                    if ($name -match '(?i)api.?key|password|token|secret|credential') {
                        $warnings += "Se rechazo una propiedad relacionada con secretos; las claves no se aceptan en esta configuracion."
                    }
                    else {
                        $warnings += "Una propiedad de configuracion desconocida fue ignorada."
                    }
                    continue
                }

                $value = $property.Value
                if ($ranges.ContainsKey($name)) {
                    $parsed = 0
                    if (-not [int]::TryParse([string]$value, [ref]$parsed) -or
                        $parsed -lt $ranges[$name][0] -or $parsed -gt $ranges[$name][1]) {
                        $warnings += "Valor de '$name' fuera de rango; se usa el valor predeterminado."
                        continue
                    }
                    $configuration[$name] = $parsed
                    continue
                }

                switch ($name) {
                    { $_ -in @("privacyMode", "fileScanEnabled") } {
                        if ($value -isnot [bool]) {
                            $warnings += "Valor de '$name' debe ser booleano; se usa el valor predeterminado."
                        }
                        else {
                            $configuration[$name] = [bool]$value
                        }
                    }
                    "fileRoots" {
                        $roots = @($value)
                        if ($roots.Count -gt 20 -or @($roots | Where-Object {
                            $_ -isnot [string] -or [string]::IsNullOrWhiteSpace($_) -or $_.Length -gt 32767 -or $_ -match '^\\\\'
                        }).Count -gt 0) {
                            $warnings += "fileRoots debe contener hasta 20 rutas locales; se ignora la lista."
                        }
                        else {
                            $configuration[$name] = @($roots | ForEach-Object {
                                [Environment]::ExpandEnvironmentVariables([string]$_)
                            })
                        }
                    }
                    "fileAnalyzer" {
                        if ([string]$value -notin @("none", "yara")) {
                            $warnings += "fileAnalyzer solo admite 'none' o 'yara'; se usa el valor predeterminado."
                        }
                        else {
                            $configuration[$name] = [string]$value
                        }
                    }
                    { $_ -in @("yaraExecutable", "yaraRulesFile") } {
                        if ($value -isnot [string] -or [string]$value -match '^\\\\' -or [string]$value.Length -gt 32767) {
                            $warnings += "Valor de '$name' debe ser una ruta local; se ignora."
                        }
                        else {
                            $configuration[$name] = [Environment]::ExpandEnvironmentVariables([string]$value)
                        }
                    }
                }
            }
        }
        catch {
            $warnings += "No se pudo leer el archivo de configuracion; se usan valores predeterminados."
        }
    }
    elseif (-not [string]::IsNullOrWhiteSpace($configuredPath)) {
        $warnings += "La ruta SECURITY_ANALYZER_CONFIG_FILE no existe; se usan valores predeterminados."
    }

    $script:AnalyzerConfiguration = [PSCustomObject]@{
        Status = if ($warnings.Count -gt 0) { "parcial" } else { "analizada" }
        Path = $path
        Settings = [PSCustomObject]$configuration
        Warnings = $warnings
        SecretValuesAllowed = $false
    }
    return $script:AnalyzerConfiguration
}

function Get-AnalyzerConfigurationValue {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [object]$DefaultValue
    )

    $configuration = Initialize-AnalyzerConfiguration
    $property = $configuration.Settings.PSObject.Properties[$Name]
    if ($null -eq $property) { return $DefaultValue }
    return $property.Value
}
