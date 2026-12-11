function New-P4Section {
    param(
        [string]$Status,
        [string]$Detail,
        [object]$Data
    )

    [PSCustomObject]@{
        Status = $Status
        Detail = $Detail
        Data = $Data
    }
}

function Get-P4OptionalBoolean {
    param(
        [AllowNull()][object]$InputObject,
        [string]$PropertyName
    )

    if ($null -eq $InputObject) { return $null }
    $property = $InputObject.PSObject.Properties[$PropertyName]
    if ($null -eq $property -or $null -eq $property.Value) { return $null }
    return [bool]$property.Value
}

function Get-P4ErrorStatus {
    param([string]$Message)

    if ($Message -match '(?i)not recognized|not found|no se reconoce|no se encuentra|not supported|not applicable|no compatible') {
        return "no compatible"
    }
    return "error"
}

function Get-P4SafeError {
    param([string]$Message)

    if (Get-Command Protect-SensitiveText -ErrorAction SilentlyContinue) {
        return Protect-SensitiveText -Text $Message
    }
    return $Message
}

function Get-P4OperatingSystem {
    $os = $null
    $registry = $null
    $errors = @()

    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    }
    catch {
        $errors += "CIM Win32_OperatingSystem: $(Get-P4SafeError $_.Exception.Message)"
    }

    try {
        $registry = Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -ErrorAction Stop
    }
    catch {
        $errors += "Registro de version: $(Get-P4SafeError $_.Exception.Message)"
    }

    $data = [PSCustomObject]@{
        Caption = if ($os) { [string]$os.Caption } else { "" }
        Edition = if ($registry) { [string]$registry.EditionID } else { "" }
        DisplayVersion = if ($registry) { [string]$registry.DisplayVersion } else { "" }
        Version = if ($os) { [string]$os.Version } else { "" }
        Build = if ($registry) { [string]$registry.CurrentBuildNumber } elseif ($os) { [string]$os.BuildNumber } else { "" }
        UpdateBuildRevision = if ($registry -and $null -ne $registry.UBR) { [string]$registry.UBR } else { "" }
        Architecture = if ($os) { [string]$os.OSArchitecture } else { "" }
        InstallationType = if ($registry) { [string]$registry.InstallationType } else { "" }
        LastBootUpTime = if ($os) { [string]$os.LastBootUpTime } else { "" }
    }
    $status = if ($errors.Count -eq 0) { "analizada" } elseif ($os -or $registry) { "parcial" } else { "error" }
    return New-P4Section -Status $status -Detail ($errors -join "; ") -Data $data
}

function Get-P4UpdateStatus {
    $hotfixes = @()
    $pending = @()
    $errors = @()
    $hotfixStatus = "analizada"
    $updateAgentStatus = "analizada"
    $updateAgentDetail = "Busqueda local; no se consulta Internet ni se descarga contenido."

    try {
        $hotfixes = @(
            Get-HotFix -ErrorAction Stop |
                Sort-Object -Property InstalledOn -Descending |
                Select-Object -First 50 |
                ForEach-Object {
                    [PSCustomObject]@{
                        Id = [string]$_.HotFixID
                        Description = [string]$_.Description
                        InstalledOn = if ($_.InstalledOn) { ([datetime]$_.InstalledOn).ToString("yyyy-MM-dd") } else { "" }
                    }
                }
        )
    }
    catch {
        $hotfixStatus = Get-P4ErrorStatus $_.Exception.Message
        $errors += "Inventario de hotfixes: $(Get-P4SafeError $_.Exception.Message)"
    }

    try {
        $session = New-Object -ComObject Microsoft.Update.Session -ErrorAction Stop
        $searcher = $session.CreateUpdateSearcher()
        $searcher.Online = $false
        $searchResult = $searcher.Search("IsInstalled=0 and Type='Software'")
        if ($searchResult.ResultCode -notin @(2, 3)) {
            throw "Windows Update Agent devolvio ResultCode=$($searchResult.ResultCode)."
        }

        foreach ($update in $searchResult.Updates) {
            $categories = @(
                foreach ($category in $update.Categories) {
                    [string]$category.Name
                }
            )
            $categoryIds = @(
                foreach ($category in $update.Categories) {
                    [string]$category.CategoryID
                }
            )
            $isSecurityUpdate = ($categoryIds -contains "0FA1201D-4330-4FA8-8AE9-B877473B6441") -or
                (($categories -join " ") -match '(?i)security update|actualizaci[oó]n(?:es)? de seguridad')
            $record = [PSCustomObject]@{
                Title = [string]$update.Title
                Categories = $categories
                KBArticleIDs = @($update.KBArticleIDs | ForEach-Object { [string]$_ })
                IsSecurityUpdate = [bool]$isSecurityUpdate
                IsDownloaded = [bool]$update.IsDownloaded
                RebootRequired = [bool]$update.RebootRequired
            }
            $pending += $record
        }
    }
    catch {
        $updateAgentStatus = Get-P4ErrorStatus $_.Exception.Message
        $updateAgentDetail = "No se pudo consultar la cache local de Windows Update: $(Get-P4SafeError $_.Exception.Message)"
        $errors += $updateAgentDetail
    }

    $securityPending = @($pending | Where-Object { $_.IsSecurityUpdate })
    $data = [PSCustomObject]@{
        InstalledHotfixes = $hotfixes
        HotfixStatus = $hotfixStatus
        PendingUpdates = @($pending | Select-Object -First 100)
        PendingUpdateCount = $pending.Count
        PendingSecurityUpdates = @($securityPending | Select-Object -First 100)
        PendingSecurityUpdateCount = $securityPending.Count
        UpdateAgentStatus = $updateAgentStatus
        UpdateAgentDetail = $updateAgentDetail
        CacheFreshness = "La antiguedad de los metadatos locales no se puede confirmar."
        PendingListTruncated = ($pending.Count -gt 100)
    }
    $successfulSources = 0
    if ($hotfixStatus -eq "analizada") { $successfulSources++ }
    if ($updateAgentStatus -eq "analizada") { $successfulSources++ }
    $status = if ($successfulSources -eq 2) { "analizada" }
    elseif ($successfulSources -gt 0) { "parcial" }
    elseif ($hotfixStatus -eq "no compatible" -and $updateAgentStatus -eq "no compatible") { "no compatible" }
    else { "error" }
    return New-P4Section -Status $status -Detail ($errors -join "; ") -Data $data
}

function Get-P4LocalAccounts {
    $users = @()
    $administrators = @()
    $policyLines = @()
    $userStatus = "analizada"
    $administratorStatus = "analizada"
    $policyStatus = "analizada"
    $errors = @()

    try {
        $users = @(
            Get-LocalUser -ErrorAction Stop |
                Sort-Object -Property Name |
                ForEach-Object {
                    [PSCustomObject]@{
                        Name = [string]$_.Name
                        Enabled = [bool]$_.Enabled
                        SID = [string]$_.SID
                        LastLogon = if ($_.LastLogon) { ([datetime]$_.LastLogon).ToString("o") } else { "" }
                        IsBuiltInGuest = ([string]$_.SID -match '-501$')
                    }
                }
        )
    }
    catch {
        $userStatus = Get-P4ErrorStatus $_.Exception.Message
        $errors += "Cuentas locales: $(Get-P4SafeError $_.Exception.Message)"
    }

    try {
        $administrators = @(
            Get-LocalGroupMember -SID "S-1-5-32-544" -ErrorAction Stop |
                ForEach-Object {
                    [PSCustomObject]@{
                        Name = [string]$_.Name
                        ObjectClass = [string]$_.ObjectClass
                        PrincipalSource = [string]$_.PrincipalSource
                        SID = [string]$_.SID
                    }
                }
        )
    }
    catch {
        $administratorStatus = Get-P4ErrorStatus $_.Exception.Message
        $errors += "Grupo local de administradores: $(Get-P4SafeError $_.Exception.Message)"
    }

    try {
        $netPath = Join-Path $env:SystemRoot "System32\net.exe"
        if (-not (Test-Path -LiteralPath $netPath)) {
            throw "net.exe no esta disponible."
        }
        $policyLines = @(& $netPath accounts 2>&1 | ForEach-Object { [string]$_ })
        if ($LASTEXITCODE -ne 0) {
            throw "net accounts devolvio codigo $LASTEXITCODE."
        }
    }
    catch {
        $policyStatus = Get-P4ErrorStatus $_.Exception.Message
        $errors += "Politica local de cuentas: $(Get-P4SafeError $_.Exception.Message)"
    }

    $guestEnabled = $null
    $guest = @($users | Where-Object { $_.IsBuiltInGuest })
    if ($guest.Count -gt 0) { $guestEnabled = [bool]$guest[0].Enabled }
    $data = [PSCustomObject]@{
        UsersStatus = $userStatus
        Users = $users
        EnabledUserCount = @($users | Where-Object { $_.Enabled }).Count
        AdministratorsStatus = $administratorStatus
        Administrators = $administrators
        GuestAccountEnabled = $guestEnabled
        GuestStatus = if ($userStatus -ne "analizada") { $userStatus } elseif ($guest.Count -gt 0) { "analizada" } else { "no disponible" }
        LoginPolicyStatus = $policyStatus
        LoginPolicyLines = $policyLines
    }
    $sourceStatuses = @($userStatus, $administratorStatus, $policyStatus)
    $status = if (@($sourceStatuses | Where-Object { $_ -eq "error" }).Count -gt 0) {
        if ($users.Count -gt 0 -or $administrators.Count -gt 0 -or $policyLines.Count -gt 0) { "parcial" } else { "error" }
    } elseif (@($sourceStatuses | Where-Object { $_ -ne "analizada" }).Count -gt 0) { "parcial" } else { "analizada" }
    return New-P4Section -Status $status -Detail ($errors -join "; ") -Data $data
}

function Get-P4RemoteAccess {
    $rdp = [PSCustomObject]@{ Status = "error"; Enabled = $null; NlaRequired = $null; PolicySource = "no determinada"; Detail = "" }
    $winrm = [PSCustomObject]@{ Status = "error"; State = ""; StartType = ""; AutoConfig = $null; IPv4Filter = ""; IPv6Filter = ""; PolicySource = "no determinada"; Detail = "" }
    $smb = [PSCustomObject]@{ Status = "error"; SMB1Enabled = $null; SMB2Enabled = $null; EncryptData = $null; RequireSecuritySignature = $null; EnableSecuritySignature = $null; PolicySource = "no determinada"; Detail = "" }

    try {
        $rdpKey = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -ErrorAction Stop
        $nlaKey = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -ErrorAction Stop
        $rdpEnabled = $null
        if ($null -ne $rdpKey.fDenyTSConnections) {
            $rdpEnabled = ($rdpKey.fDenyTSConnections -eq 0)
        }
        $rdp = [PSCustomObject]@{
            Status = if ($null -eq $rdpEnabled -or $null -eq $nlaKey.UserAuthentication) { "parcial" } else { "analizada" }
            Enabled = $rdpEnabled
            NlaRequired = if ($null -ne $nlaKey.UserAuthentication) { [bool]($nlaKey.UserAuthentication -eq 1) } else { $null }
            PolicySource = "no determinada por la fuente consultada"
            Detail = ""
        }
    }
    catch {
        $rdp.Status = Get-P4ErrorStatus $_.Exception.Message
        $rdp.Detail = Get-P4SafeError $_.Exception.Message
    }

    try {
        $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='WinRM'" -ErrorAction Stop
        if (-not $service) { throw "El servicio WinRM no se encontro." }
        $configPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service"
        $config = Get-ItemProperty -LiteralPath $configPath -ErrorAction SilentlyContinue
        $winrm = [PSCustomObject]@{
            Status = if ($null -ne $config) { "analizada" } else { "parcial" }
            State = [string]$service.State
            StartType = [string]$service.StartMode
            AutoConfig = if ($config -and $null -ne $config.AllowAutoConfig) { [bool]($config.AllowAutoConfig -eq 1) } else { $null }
            IPv4Filter = if ($config) { [string]$config.IPv4Filter } else { "" }
            IPv6Filter = if ($config) { [string]$config.IPv6Filter } else { "" }
            PolicySource = "no determinada por la fuente consultada"
            Detail = if ($config) { "" } else { "No se pudo leer toda la configuracion WSMan del registro." }
        }
    }
    catch {
        $winrm.Status = Get-P4ErrorStatus $_.Exception.Message
        $winrm.Detail = Get-P4SafeError $_.Exception.Message
    }

    try {
        $smbConfig = Get-SmbServerConfiguration -ErrorAction Stop
        $smb = [PSCustomObject]@{
            Status = "analizada"
            SMB1Enabled = Get-P4OptionalBoolean -InputObject $smbConfig -PropertyName "EnableSMB1Protocol"
            SMB2Enabled = Get-P4OptionalBoolean -InputObject $smbConfig -PropertyName "EnableSMB2Protocol"
            EncryptData = Get-P4OptionalBoolean -InputObject $smbConfig -PropertyName "EncryptData"
            RequireSecuritySignature = Get-P4OptionalBoolean -InputObject $smbConfig -PropertyName "RequireSecuritySignature"
            EnableSecuritySignature = Get-P4OptionalBoolean -InputObject $smbConfig -PropertyName "EnableSecuritySignature"
            PolicySource = "no determinada por la fuente consultada"
            Detail = ""
        }
    }
    catch {
        $smb.Status = Get-P4ErrorStatus $_.Exception.Message
        $smb.Detail = Get-P4SafeError $_.Exception.Message
    }

    $statuses = @($rdp.Status, $winrm.Status, $smb.Status)
    $status = if (@($statuses | Where-Object { $_ -eq "analizada" }).Count -eq $statuses.Count) { "analizada" }
    elseif (@($statuses | Where-Object { $_ -in @("analizada", "parcial") }).Count -gt 0) { "parcial" }
    elseif (@($statuses | Where-Object { $_ -eq "no compatible" }).Count -eq $statuses.Count) { "no compatible" }
    else { "error" }
    return New-P4Section -Status $status -Detail "" -Data ([PSCustomObject]@{ RDP = $rdp; WinRM = $winrm; SMB = $smb })
}

function Get-P4ProtectionSettings {
    $uac = [PSCustomObject]@{ Status = "error"; EnableLUA = $null; ConsentPromptBehaviorAdmin = $null; PromptOnSecureDesktop = $null; PolicySource = "no determinada"; Detail = "" }
    $firewall = [PSCustomObject]@{ Status = "error"; Profiles = @(); Detail = "" }
    $secureBoot = [PSCustomObject]@{ Status = "error"; Enabled = $null; Detail = "" }
    $tpm = [PSCustomObject]@{ Status = "error"; Present = $null; Ready = $null; Enabled = $null; Activated = $null; SpecVersion = ""; ManufacturerId = ""; Detail = "" }
    $deviceGuard = [PSCustomObject]@{ Status = "error"; VbsStatus = $null; AvailableSecurityProperties = @(); ConfiguredSecurityServices = @(); RunningSecurityServices = @(); Detail = "" }

    try {
        $key = Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -ErrorAction Stop
        $enableLUA = if ($null -ne $key.EnableLUA) { [bool]($key.EnableLUA -eq 1) } else { $null }
        $consentBehavior = if ($null -ne $key.ConsentPromptBehaviorAdmin) { [int]$key.ConsentPromptBehaviorAdmin } else { $null }
        $secureDesktop = if ($null -ne $key.PromptOnSecureDesktop) { [bool]($key.PromptOnSecureDesktop -eq 1) } else { $null }
        $uac = [PSCustomObject]@{
            Status = if ($null -ne $enableLUA -and $null -ne $consentBehavior -and $null -ne $secureDesktop) { "analizada" } else { "parcial" }
            EnableLUA = $enableLUA
            ConsentPromptBehaviorAdmin = $consentBehavior
            PromptOnSecureDesktop = $secureDesktop
            PolicySource = "no determinada por la fuente consultada"
            Detail = ""
        }
    }
    catch {
        $uac.Status = Get-P4ErrorStatus $_.Exception.Message
        $uac.Detail = Get-P4SafeError $_.Exception.Message
    }

    try {
        $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
        $firewall = [PSCustomObject]@{
            Status = if ($profiles.Count -gt 0) { "analizada" } else { "parcial" }
            Profiles = @($profiles | ForEach-Object {
                [PSCustomObject]@{
                    Name = [string]$_.Name
                    Enabled = [bool]$_.Enabled
                    DefaultInboundAction = [string]$_.DefaultInboundAction
                    DefaultOutboundAction = [string]$_.DefaultOutboundAction
                    PolicyStoreSourceType = [string]$_.PolicyStoreSourceType
                }
            })
            Detail = ""
        }
    }
    catch {
        $firewall.Status = Get-P4ErrorStatus $_.Exception.Message
        $firewall.Detail = Get-P4SafeError $_.Exception.Message
    }

    try {
        $secureBoot.Enabled = [bool](Confirm-SecureBootUEFI -ErrorAction Stop)
        $secureBoot.Status = "analizada"
    }
    catch {
        $secureBoot.Status = Get-P4ErrorStatus $_.Exception.Message
        $secureBoot.Detail = Get-P4SafeError $_.Exception.Message
    }

    try {
        $tpmInfo = Get-Tpm -ErrorAction Stop
        $tpmPresent = Get-P4OptionalBoolean -InputObject $tpmInfo -PropertyName "TpmPresent"
        $tpmReady = Get-P4OptionalBoolean -InputObject $tpmInfo -PropertyName "TpmReady"
        $tpmEnabled = Get-P4OptionalBoolean -InputObject $tpmInfo -PropertyName "TpmEnabled"
        $tpmActivated = Get-P4OptionalBoolean -InputObject $tpmInfo -PropertyName "TpmActivated"
        $tpm = [PSCustomObject]@{
            Status = if ($null -ne $tpmPresent -and $null -ne $tpmReady -and $null -ne $tpmEnabled) { "analizada" } else { "parcial" }
            Present = $tpmPresent
            Ready = $tpmReady
            Enabled = $tpmEnabled
            Activated = $tpmActivated
            SpecVersion = [string]$tpmInfo.SpecVersion
            ManufacturerId = [string]$tpmInfo.ManufacturerId
            Detail = ""
        }
    }
    catch {
        $tpm.Status = Get-P4ErrorStatus $_.Exception.Message
        $tpm.Detail = Get-P4SafeError $_.Exception.Message
    }

    try {
        $guard = Get-CimInstance -Namespace "root\Microsoft\Windows\DeviceGuard" -ClassName Win32_DeviceGuard -ErrorAction Stop
        if (-not $guard) { throw "Win32_DeviceGuard no devolvio informacion." }
        $deviceGuard = [PSCustomObject]@{
            Status = "analizada"
            VbsStatus = [int]$guard.VirtualizationBasedSecurityStatus
            AvailableSecurityProperties = @($guard.AvailableSecurityProperties | ForEach-Object { [int]$_ })
            ConfiguredSecurityServices = @($guard.SecurityServicesConfigured | ForEach-Object { [int]$_ })
            RunningSecurityServices = @($guard.SecurityServicesRunning | ForEach-Object { [int]$_ })
            Detail = ""
        }
    }
    catch {
        $deviceGuard.Status = Get-P4ErrorStatus $_.Exception.Message
        $deviceGuard.Detail = Get-P4SafeError $_.Exception.Message
    }

    $checks = @($uac.Status, $firewall.Status, $secureBoot.Status, $tpm.Status, $deviceGuard.Status)
    $status = if (@($checks | Where-Object { $_ -eq "analizada" }).Count -eq $checks.Count) { "analizada" }
    elseif (@($checks | Where-Object { $_ -in @("analizada", "parcial") }).Count -gt 0) { "parcial" }
    elseif (@($checks | Where-Object { $_ -eq "no compatible" }).Count -eq $checks.Count) { "no compatible" }
    else { "error" }
    return New-P4Section -Status $status -Detail "" -Data ([PSCustomObject]@{
        UAC = $uac; Firewall = $firewall; SecureBoot = $secureBoot; TPM = $tpm; DeviceGuard = $deviceGuard
    })
}

function Get-P4InstalledSoftware {
    $items = @()
    $sources = @()
    $errors = @()
    $views = @([Microsoft.Win32.RegistryView]::Registry32)
    if ([Environment]::Is64BitOperatingSystem) {
        $views = @([Microsoft.Win32.RegistryView]::Registry64) + $views
    }
    foreach ($hiveName in @("LocalMachine", "CurrentUser")) {
        $hive = if ($hiveName -eq "LocalMachine") { [Microsoft.Win32.RegistryHive]::LocalMachine } else { [Microsoft.Win32.RegistryHive]::CurrentUser }
        foreach ($view in $views) {
            $viewName = [string]$view
            $baseKey = $null
            $uninstallKey = $null
            $sourceName = "Uninstall-$hiveName-$viewName"
            try {
                $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, $view)
                $uninstallKey = $baseKey.OpenSubKey("SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")
                if ($null -eq $uninstallKey) {
                    $sources += [PSCustomObject]@{ Source = $sourceName; Status = "analizada"; Count = 0; Detail = "No existe la ubicacion de desinstalacion." }
                    continue
                }

                $count = 0
                $keyErrors = 0
                foreach ($subKeyName in $uninstallKey.GetSubKeyNames()) {
                    $appKey = $null
                    try {
                        $appKey = $uninstallKey.OpenSubKey($subKeyName)
                        if ($null -eq $appKey) { continue }
                        $displayName = [string]$appKey.GetValue("DisplayName", "")
                        if ([string]::IsNullOrWhiteSpace($displayName) -or $appKey.GetValue("SystemComponent", 0) -eq 1) { continue }
                        $items += [PSCustomObject]@{
                            Name = $displayName
                            Version = [string]$appKey.GetValue("DisplayVersion", "")
                            Publisher = [string]$appKey.GetValue("Publisher", "")
                            InstallDate = [string]$appKey.GetValue("InstallDate", "")
                            InstallLocation = [string]$appKey.GetValue("InstallLocation", "")
                            Source = $sourceName
                        }
                        $count++
                    }
                    catch {
                        $errors += "${sourceName}: $(Get-P4SafeError $_.Exception.Message)"
                        $keyErrors++
                    }
                    finally {
                        if ($appKey) { $appKey.Dispose() }
                    }
                }
                $sources += [PSCustomObject]@{
                    Source = $sourceName
                    Status = if ($keyErrors -gt 0) { "parcial" } else { "analizada" }
                    Count = $count
                    Detail = if ($keyErrors -gt 0) { "$keyErrors subclave(s) no pudieron leerse." } else { "" }
                }
            }
            catch {
                $errorText = Get-P4SafeError $_.Exception.Message
                $errors += "${sourceName}: $errorText"
                $sources += [PSCustomObject]@{ Source = $sourceName; Status = (Get-P4ErrorStatus $_.Exception.Message); Count = 0; Detail = $errorText }
            }
            finally {
                if ($uninstallKey) { $uninstallKey.Dispose() }
                if ($baseKey) { $baseKey.Dispose() }
            }
        }
    }

    try {
        $appxPackages = @(Get-AppxPackage -AllUsers -ErrorAction Stop)
        foreach ($package in $appxPackages) {
            $items += [PSCustomObject]@{
                Name = [string]$package.Name
                Version = [string]$package.Version
                Publisher = [string]$package.Publisher
                InstallDate = ""
                InstallLocation = [string]$package.InstallLocation
                Source = "Appx-AllUsers"
            }
        }
        $sources += [PSCustomObject]@{ Source = "Appx-AllUsers"; Status = "analizada"; Count = $appxPackages.Count; Detail = "" }
    }
    catch {
        $errorText = Get-P4SafeError $_.Exception.Message
        $errors += "Appx-AllUsers: $errorText"
        $sources += [PSCustomObject]@{ Source = "Appx-AllUsers"; Status = (Get-P4ErrorStatus $_.Exception.Message); Count = 0; Detail = $errorText }
    }

    $total = $items.Count
    $limit = 1000
    $items = @($items | Select-Object -First $limit)
    $status = "parcial"
    $detail = "Fuentes Windows: claves Uninstall de las vistas 32/64 bits para HKLM/HKCU y paquetes Appx de todos los usuarios. No incluye de forma fiable software portable o no registrado."
    if ($total -gt $limit) {
        $status = "parcial"
        $detail += " Inventario limitado a $limit de $total entradas."
    }
    if ($errors.Count -gt 0) { $detail += " Algunas claves o fuentes no se pudieron leer." }
    return New-P4Section -Status $status -Detail $detail -Data ([PSCustomObject]@{
        Items = $items
        Total = $total
        Limit = $limit
        Truncated = ($total -gt $limit)
        Coverage = "parcial"
        Sources = $sources
        Errors = $errors
    })
}

function Get-P4RecommendationConfig {
    param([string]$ScriptRoot)

    $configuredPath = [Environment]::GetEnvironmentVariable("SECURITY_ANALYZER_P4_CONFIG")
    $path = if ([string]::IsNullOrWhiteSpace($configuredPath)) {
        Join-Path $ScriptRoot "security_analyzer_p4_config.json"
    } elseif ([IO.Path]::IsPathRooted($configuredPath)) {
        $configuredPath
    } else {
        Join-Path $ScriptRoot $configuredPath
    }

    if (-not (Test-Path -LiteralPath $path)) {
        if (-not [string]::IsNullOrWhiteSpace($configuredPath)) {
            return [PSCustomObject]@{
                Status = "error"; Path = $path; DisabledIds = @(); TextOverrides = @{}
                Error = "Se solicito una configuracion P4 que no existe; se mantienen las recomendaciones predeterminadas."
            }
        }
        return [PSCustomObject]@{
            Status = "predeterminada"; Path = $path; DisabledIds = @(); TextOverrides = @{}; Error = ""
        }
    }
    try {
        $config = Get-Content -LiteralPath $path -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        $knownIds = @(
            "uac-disabled", "firewall-profile-disabled", "secureboot-disabled",
            "memory-integrity-not-running", "rdp-enabled", "rdp-nla-disabled",
            "winrm-running", "smb1-enabled", "smb-signing-not-required",
            "guest-enabled", "security-updates-pending"
        )
        $disabled = @()
        if ($null -ne $config.disabledRecommendationIds) {
            $disabled = @($config.disabledRecommendationIds | ForEach-Object {
                if ($knownIds -notcontains [string]$_) { throw "ID de recomendacion desconocido o no valido: $_" }
                [string]$_
            })
        }
        $overrides = @{}
        if ($null -ne $config.textOverrides) {
            foreach ($property in $config.textOverrides.PSObject.Properties) {
                if ($knownIds -notcontains $property.Name -or
                    [string]::IsNullOrWhiteSpace([string]$property.Value) -or
                    [string]$property.Value.Length -gt 500) {
                    throw "La configuracion de texto de recomendaciones no es valida."
                }
                $overrides[$property.Name] = [string]$property.Value
            }
        }
        return [PSCustomObject]@{
            Status = "configurada"; Path = $path; DisabledIds = $disabled; TextOverrides = $overrides; Error = ""
        }
    }
    catch {
        return [PSCustomObject]@{
            Status = "error"; Path = $path; DisabledIds = @(); TextOverrides = @{}
            Error = Get-P4SafeError $_.Exception.Message
        }
    }
}

function New-P4Recommendation {
    param(
        [string]$Id,
        [string]$Category,
        [string]$Text,
        [string]$Reason
    )

    [PSCustomObject]@{ Id = $Id; Category = $Category; Text = $Text; Reason = $Reason }
}

function Get-P4Recommendations {
    param(
        [object]$Data,
        [object]$Configuration
    )

    $recommendations = @()
    $checks = $Data.Protections.Data
    if ($checks.UAC.Status -in @("analizada", "parcial") -and $checks.UAC.EnableLUA -eq $false) {
        $recommendations += New-P4Recommendation "uac-disabled" "UAC" "Revisar la politica de UAC y mantener la virtualizacion de elevacion habilitada cuando sea compatible." "EnableLUA esta desactivado."
    }
    foreach ($profile in @($checks.Firewall.Profiles | Where-Object { -not $_.Enabled })) {
        $recommendations += New-P4Recommendation "firewall-profile-disabled" "Firewall" "Revisar con el administrador si debe habilitarse el Firewall para este perfil de red." "El perfil $($profile.Name) aparece deshabilitado."
    }
    if ($checks.SecureBoot.Status -eq "analizada" -and $checks.SecureBoot.Enabled -eq $false) {
        $recommendations += New-P4Recommendation "secureboot-disabled" "Secure Boot" "Comprobar compatibilidad de firmware y politica del dispositivo antes de habilitar Secure Boot." "La comprobacion UEFI devolvio desactivado."
    }
    if ($checks.DeviceGuard.Status -eq "analizada" -and
        @($checks.DeviceGuard.ConfiguredSecurityServices) -contains 2 -and
        @($checks.DeviceGuard.RunningSecurityServices) -notcontains 2) {
        $recommendations += New-P4Recommendation "memory-integrity-not-running" "Integridad de memoria" "Investigar por que Integridad de memoria (HVCI) esta configurada pero no aparece en ejecucion; validar hardware, controladores y politica de la organizacion." "HVCI aparece configurada, pero el servicio de seguridad 2 no figura en ejecucion."
    }

    $remote = $Data.RemoteAccess.Data
    if ($remote.RDP.Status -in @("analizada", "parcial") -and $remote.RDP.Enabled -eq $true) {
        $recommendations += New-P4Recommendation "rdp-enabled" "RDP" "Si el acceso remoto no es necesario, deshabilitarlo mediante la politica aprobada; si se necesita, limitar redes y usuarios autorizados." "RDP aparece habilitado; esto no demuestra que sea accesible desde Internet."
        if ($remote.RDP.NlaRequired -eq $false) {
            $recommendations += New-P4Recommendation "rdp-nla-disabled" "RDP" "Habilitar Autenticacion a nivel de red (NLA) cuando los clientes y la politica lo permitan." "La configuracion de NLA aparece deshabilitada."
        }
    }
    if ($remote.WinRM.Status -eq "analizada" -and $remote.WinRM.State -eq "Running") {
        $recommendations += New-P4Recommendation "winrm-running" "WinRM" "Confirmar que WinRM es necesario y restringir sus listeners, firewall y permisos de administracion." "El servicio WinRM aparece en ejecucion; no se ha probado su accesibilidad remota."
    }
    if ($remote.SMB.Status -eq "analizada" -and $remote.SMB.SMB1Enabled -eq $true) {
        $recommendations += New-P4Recommendation "smb1-enabled" "SMB" "Evaluar deshabilitar SMB1 tras comprobar compatibilidad de equipos y aplicaciones." "El servidor SMB informa SMB1 habilitado."
    }
    if ($remote.SMB.Status -eq "analizada" -and $remote.SMB.RequireSecuritySignature -eq $false) {
        $recommendations += New-P4Recommendation "smb-signing-not-required" "SMB" "Revisar el requisito de firma SMB segun el rol del equipo y la politica administrada." "La firma SMB no aparece como obligatoria."
    }
    if ($Data.Accounts.Status -eq "analizada" -and $Data.Accounts.Data.GuestAccountEnabled -eq $true) {
        $recommendations += New-P4Recommendation "guest-enabled" "Cuentas locales" "Deshabilitar la cuenta Invitado integrada si no existe una necesidad aprobada." "La cuenta local integrada Guest (SID terminado en 501) aparece habilitada."
    }
    if ($Data.Updates.Data.PendingSecurityUpdateCount -gt 0) {
        $recommendations += New-P4Recommendation "security-updates-pending" "Actualizaciones" "Revisar las actualizaciones de seguridad ofrecidas por la cache local y aplicarlas mediante el proceso de mantenimiento aprobado." "La cache local de Windows Update enumera $($Data.Updates.Data.PendingSecurityUpdateCount) actualizacion(es) de seguridad no instaladas; la cache podria estar desactualizada."
    }

    $filtered = @()
    foreach ($recommendation in $recommendations) {
        if ($Configuration.DisabledIds -contains $recommendation.Id) { continue }
        if ($Configuration.TextOverrides.ContainsKey($recommendation.Id)) {
            $recommendation.Text = $Configuration.TextOverrides[$recommendation.Id]
        }
        $filtered += $recommendation
    }
    return $filtered
}

function Get-P4PostureAssessment {
    param([string]$ScriptRoot = $PSScriptRoot)

    $operatingSystem = Get-P4OperatingSystem
    $updates = Get-P4UpdateStatus
    $accounts = Get-P4LocalAccounts
    $remoteAccess = Get-P4RemoteAccess
    $protections = Get-P4ProtectionSettings
    $software = Get-P4InstalledSoftware
    $configuration = Get-P4RecommendationConfig -ScriptRoot $ScriptRoot

    $data = [PSCustomObject]@{
        CollectedAt = (Get-Date).ToString("o")
        Status = "analizada"
        OperatingSystem = $operatingSystem
        Updates = $updates
        Accounts = $accounts
        RemoteAccess = $remoteAccess
        Protections = $protections
        Software = $software
        RecommendationConfiguration = $configuration
        Recommendations = @()
        Scope = "Inventario de solo lectura; no modifica politicas ni instala actualizaciones. Windows Update consulta metadatos locales y puede activar su agente a demanda."
    }
    $allStatuses = @(
        $operatingSystem.Status, $updates.Status, $accounts.Status, $remoteAccess.Status,
        $protections.Status, $software.Status, $configuration.Status
    )
    if (@($allStatuses | Where-Object { $_ -notin @("analizada", "predeterminada", "configurada") }).Count -gt 0) {
        $data.Status = "parcial"
    }
    $data.Recommendations = @(Get-P4Recommendations -Data $data -Configuration $configuration)
    return $data
}
