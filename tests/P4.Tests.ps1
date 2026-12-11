$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root "modulo0_p1.ps1")
. (Join-Path $root "modulo0_config.ps1")
. (Join-Path $root "modulo0_p4.ps1")

$helperSource = Get-Content -LiteralPath (Join-Path $root "modulo0_p4.ps1") -Raw -Encoding UTF8
if ($helperSource -notmatch '\$searcher\.Online\s*=\s*\$false' -or
    $helperSource -match '(?i)\bAdd-Score\b|\.Download\(|\.Install\(') {
    throw "La consulta de actualizaciones debe ser offline y no instalar ni puntuar."
}
if ($null -ne (Get-P4OptionalBoolean -InputObject ([PSCustomObject]@{}) -PropertyName "missing")) {
    throw "Un booleano ausente se convirtio implicitamente en false."
}
if ((Get-P4OptionalBoolean -InputObject ([PSCustomObject]@{ Enabled = $false }) -PropertyName "Enabled") -ne $false) {
    throw "No se preservo un booleano false conocido."
}

$temp = Join-Path ([IO.Path]::GetTempPath()) ("SecurityAnalyzer-P4-" + [Guid]::NewGuid())
New-Item -ItemType Directory -Path $temp | Out-Null
$originalConfigPath = $env:SECURITY_ANALYZER_P4_CONFIG
try {
    $script:mockP4Data = [PSCustomObject]@{
        Protections = [PSCustomObject]@{
            Data = [PSCustomObject]@{
                UAC = [PSCustomObject]@{ Status = "analizada"; EnableLUA = $false }
                Firewall = [PSCustomObject]@{
                    Profiles = @([PSCustomObject]@{ Name = "Domain"; Enabled = $false })
                }
                SecureBoot = [PSCustomObject]@{ Status = "analizada"; Enabled = $false }
                DeviceGuard = [PSCustomObject]@{
                    Status = "analizada"; AvailableSecurityProperties = @(2)
                    ConfiguredSecurityServices = @(2); RunningSecurityServices = @()
                }
            }
        }
        RemoteAccess = [PSCustomObject]@{
            Data = [PSCustomObject]@{
                RDP = [PSCustomObject]@{ Status = "analizada"; Enabled = $true; NlaRequired = $false }
                WinRM = [PSCustomObject]@{ Status = "analizada"; State = "Running" }
                SMB = [PSCustomObject]@{
                    Status = "analizada"; SMB1Enabled = $true; RequireSecuritySignature = $false
                }
            }
        }
        Accounts = [PSCustomObject]@{
            Status = "analizada"; Data = [PSCustomObject]@{ GuestAccountEnabled = $true }
        }
        Updates = [PSCustomObject]@{
            Data = [PSCustomObject]@{ PendingSecurityUpdateCount = 2 }
        }
    }

    $configPath = Join-Path $temp "p4-config.json"
    [PSCustomObject]@{
        disabledRecommendationIds = @("rdp-enabled")
        textOverrides = [PSCustomObject]@{
            "guest-enabled" = "Texto de recomendacion personalizado"
        }
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $configPath -Encoding UTF8
    $env:SECURITY_ANALYZER_P4_CONFIG = $configPath
    $recommendationConfig = Get-P4RecommendationConfig -ScriptRoot $temp
    if ($recommendationConfig.Status -ne "configurada") { throw "No se cargo la configuracion local de recomendaciones." }
    $recommendations = @(Get-P4Recommendations -Data $script:mockP4Data -Configuration $recommendationConfig)
    if ($recommendations.Id -contains "rdp-enabled") { throw "Una recomendacion desactivada aparecio en el resultado." }
    $guestRecommendation = @($recommendations | Where-Object { $_.Id -eq "guest-enabled" })
    if ($guestRecommendation.Count -ne 1 -or $guestRecommendation[0].Text -ne "Texto de recomendacion personalizado") {
        throw "No se aplico el texto personalizado a la recomendacion."
    }
    foreach ($requiredId in @(
        "uac-disabled", "firewall-profile-disabled", "secureboot-disabled",
        "memory-integrity-not-running", "rdp-nla-disabled", "winrm-running",
        "smb1-enabled", "smb-signing-not-required", "guest-enabled", "security-updates-pending"
    )) {
        if ($recommendations.Id -notcontains $requiredId) { throw "Falta la recomendacion contextual esperada: $requiredId" }
    }
    $env:SECURITY_ANALYZER_P4_CONFIG = Join-Path $temp "missing-config.json"
    $missingConfig = Get-P4RecommendationConfig -ScriptRoot $temp
    if ($missingConfig.Status -ne "error" -or $missingConfig.DisabledIds.Count -ne 0) {
        throw "Una ruta de configuracion inexistente no se hizo visible o desactivo los valores predeterminados."
    }
    @'
{"disabledRecommendationIds":["unknown-recommendation"]}
'@ | Set-Content -LiteralPath $configPath -Encoding UTF8
    $env:SECURITY_ANALYZER_P4_CONFIG = $configPath
    $unknownIdConfig = Get-P4RecommendationConfig -ScriptRoot $temp
    if ($unknownIdConfig.Status -ne "error" -or [string]::IsNullOrWhiteSpace($unknownIdConfig.Error)) {
        throw "Un ID de recomendacion desconocido no produjo un error visible."
    }

    @("SCORE=0", "ALERTAS=0") | Set-Content (Join-Path $temp "score.txt")
    "Fixture modulo 1" | Set-Content (Join-Path $temp "modulo1_base.txt")
    "Fixture modulo 2" | Set-Content (Join-Path $temp "modulo2_profundo.txt")
    "API Key no configurada" | Set-Content (Join-Path $temp "modulo3_virustotal.txt")
    "VIRUSTOTAL: NO EJECUTADO (sin API Key)" | Set-Content (Join-Path $temp "virustotal_resultados.txt")
    [PSCustomObject]@{
        id = "p4-fixture-finding"; module = "M1"; category = "fixture"; title = "Fixture scored finding"
        severity = "media"; confidence = "media"; points = 5; timestamp = "2026-12-11T00:00:00Z"
        evidence = "Fixture evidence"; check_status = "hallazgo"; recommendation = "Review fixture"
    } | ConvertTo-Json -Compress | Set-Content (Join-Path $temp "hallazgos.jsonl") -Encoding UTF8

    $document = [PSCustomObject]@{
        CollectedAt = "2026-12-11T00:00:00Z"
        Status = "parcial"
        Scope = "Inventario local de solo lectura."
        OperatingSystem = [PSCustomObject]@{
            Status = "analizada"; Detail = ""
            Data = [PSCustomObject]@{
                Caption = "Windows 11 Pro"; Edition = "Professional"; DisplayVersion = "24H2"
                Version = "10.0"; Build = "26100"; UpdateBuildRevision = "1"
                Architecture = "64-bit"; InstallationType = "Client"; LastBootUpTime = "2026-12-11"
            }
        }
        Updates = [PSCustomObject]@{
            Status = "parcial"; Detail = "Cache local"
            Data = [PSCustomObject]@{
                PendingSecurityUpdateCount = 1; PendingSecurityUpdates = @(
                    [PSCustomObject]@{
                        Title = "Actualizacion de seguridad fixture"; KBArticleIDs = @("KB123456")
                        Categories = @("Security Updates"); IsDownloaded = $false; RebootRequired = $false
                    }
                )
                InstalledHotfixes = @([PSCustomObject]@{ Id = "KB654321"; Description = "Security Update"; InstalledOn = "2026-12-01" })
                HotfixStatus = "analizada"; UpdateAgentDetail = "Busqueda local"; CacheFreshness = "Antiguedad desconocida."
                PendingListTruncated = $false
            }
        }
        Accounts = [PSCustomObject]@{
            Status = "parcial"; Detail = ""
            Data = [PSCustomObject]@{
                EnabledUserCount = 1; UsersStatus = "analizada"; AdministratorsStatus = "analizada"
                GuestAccountEnabled = $false; GuestStatus = "analizada"; LoginPolicyStatus = "analizada"
                Users = @([PSCustomObject]@{
                    Name = "CuentaFixture"; Enabled = $true; IsBuiltInGuest = $false
                    LastLogon = "2026-12-10"; SID = "S-1-5-21-1"
                })
                Administrators = @([PSCustomObject]@{
                    Name = "PC\\CuentaFixture"; ObjectClass = "User"; PrincipalSource = "Local"; SID = "S-1-5-21-1"
                })
                LoginPolicyLines = @("Longitud minima de contrasena: 12")
            }
        }
        RemoteAccess = [PSCustomObject]@{
            Status = "parcial"; Detail = ""
            Data = [PSCustomObject]@{
                RDP = [PSCustomObject]@{
                    Status = "analizada"; Enabled = $true; NlaRequired = $true
                    PolicySource = "no determinada"; Detail = ""
                }
                WinRM = [PSCustomObject]@{
                    Status = "no compatible"; State = ""; StartType = ""; AutoConfig = $null
                    IPv4Filter = ""; IPv6Filter = ""; PolicySource = "no determinada"; Detail = "Fuente no compatible"
                }
                SMB = [PSCustomObject]@{
                    Status = "analizada"; SMB1Enabled = $false; SMB2Enabled = $true; EncryptData = $false
                    RequireSecuritySignature = $true; EnableSecuritySignature = $true
                    PolicySource = "no determinada"; Detail = ""
                }
            }
        }
        Protections = [PSCustomObject]@{
            Status = "parcial"; Detail = ""
            Data = [PSCustomObject]@{
                UAC = [PSCustomObject]@{
                    Status = "analizada"; EnableLUA = $true; ConsentPromptBehaviorAdmin = 5
                    PromptOnSecureDesktop = $true; PolicySource = "no determinada"; Detail = ""
                }
                Firewall = [PSCustomObject]@{
                    Status = "analizada"; Detail = ""
                    Profiles = @([PSCustomObject]@{
                        Name = "Domain"; Enabled = $true; DefaultInboundAction = "Block"
                        DefaultOutboundAction = "Allow"; PolicyStoreSourceType = "GroupPolicy"
                    })
                }
                SecureBoot = [PSCustomObject]@{ Status = "analizada"; Enabled = $true; Detail = "" }
                TPM = [PSCustomObject]@{
                    Status = "analizada"; Present = $true; Ready = $true; Enabled = $true
                    SpecVersion = "2.0"; ManufacturerId = "Fixture"; Detail = ""
                }
                DeviceGuard = [PSCustomObject]@{
                    Status = "parcial"; VbsStatus = 2; AvailableSecurityProperties = @(2)
                    ConfiguredSecurityServices = @(2); RunningSecurityServices = @(); Detail = "Policy"
                }
            }
        }
        Software = [PSCustomObject]@{
            Status = "parcial"; Detail = "No incluye software portable."
            Data = [PSCustomObject]@{
                Total = 1; Coverage = "parcial"; Truncated = $false
                Items = @([PSCustomObject]@{
                    Name = "AppFixture"; Version = "1.2.3"; Publisher = "EditorFixture"
                    InstallDate = "20261201"; Source = "Uninstall-LocalMachine-Registry64"
                    InstallLocation = "C:\\Program Files\\Fixture"
                })
                Sources = @([PSCustomObject]@{
                    Source = "Appx-AllUsers"; Status = "analizada"; Count = 1; Detail = ""
                })
            }
        }
        RecommendationConfiguration = [PSCustomObject]@{
            Status = "configurada"; Path = $configPath; Error = ""
        }
        Recommendations = @(
            [PSCustomObject]@{
                Id = "html-escape-fixture"; Category = "Prueba"
                Reason = "Motivo <script>alert(1)</script>"
                Text = "Texto <script>no ejecutar</script>"
            }
        )
    }
    $document | ConvertTo-Json -Depth 12 | Set-Content (Join-Path $temp "postura_p4.json") -Encoding UTF8
    $htmlPath = Join-Path $temp "reporte.html"
    & (Join-Path $root "modulo4_html.ps1") -OutDir $temp `
        -ScoreFile (Join-Path $temp "score.txt") -HtmlOut $htmlPath
    $html = Get-Content -LiteralPath $htmlPath -Raw
    foreach ($expected in @(
        "postura del equipo", "Windows 11 Pro", "Actualizacion de seguridad fixture",
        "CuentaFixture", "RDP", "NLA obligatoria", "SMB1", "Secure Boot", "TPM",
        "Integridad de memoria", "AppFixture", "cobertura", "no determinada", "GroupPolicy",
        "Motivo &lt;script&gt;alert(1)&lt;/script&gt;", "Texto &lt;script&gt;no ejecutar&lt;/script&gt;",
        "cache puede estar desactualizada", "data-tip="
    )) {
        if ($html -notmatch [regex]::Escape($expected)) {
            throw "El HTML no muestra correctamente el dato P4 esperado: $expected"
        }
    }
    if ($html -match "<script>alert\(1\)</script>" -or $html -match "<script>no ejecutar</script>") {
        throw "El HTML no codifico texto dinamico P4."
    }

    Write-Host "P4 recommendation configuration and HTML fixture checks OK"
}
finally {
    if ([string]::IsNullOrWhiteSpace($originalConfigPath)) {
        Remove-Item Env:\SECURITY_ANALYZER_P4_CONFIG -ErrorAction SilentlyContinue
    }
    else {
        $env:SECURITY_ANALYZER_P4_CONFIG = $originalConfigPath
    }
    Remove-Item -LiteralPath $temp -Recurse -Force
}
