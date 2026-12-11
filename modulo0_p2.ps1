if ($null -eq $script:P2FileMetadataCache) {
    $script:P2FileMetadataCache = @{}
}

function ConvertTo-P2FilePath {
    param([AllowNull()][string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) { return "" }
    $resolved = [Environment]::ExpandEnvironmentVariables($Path.Trim().Trim('"'))
    $resolved = $resolved -replace '^(?:\\\?\?\\|\\\\\?\\)', ''
    if ($resolved -match '^\\SystemRoot\\') {
        $resolved = Join-Path $env:windir $resolved.Substring(12)
    }
    elseif ($resolved -match '^(?i:System32|SysWOW64)\\') {
        $resolved = Join-Path $env:windir $resolved
    }
    return $resolved
}

function Get-P2AclWriteAssessment {
    param([string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return [PSCustomObject]@{ Status = "no disponible"; PotentialWrite = $null; Owner = ""; Rules = @(); Grants = @() }
    }
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $knownSids = @($identity.User.Value) + @($identity.Groups | ForEach-Object { $_.Value }) + @(
            "S-1-1-0",
            "S-1-5-11",
            "S-1-5-32-545"
        )
        $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
        $writeMask = [int](
            [Security.AccessControl.FileSystemRights]::Write -bor
            [Security.AccessControl.FileSystemRights]::Modify -bor
            [Security.AccessControl.FileSystemRights]::FullControl -bor
            [Security.AccessControl.FileSystemRights]::AppendData -bor
            [Security.AccessControl.FileSystemRights]::CreateFiles -bor
            [Security.AccessControl.FileSystemRights]::CreateDirectories -bor
            [Security.AccessControl.FileSystemRights]::Delete
        )
        $grants = @()
        $rules = @()
        foreach ($rule in $acl.Access) {
            $rules += [PSCustomObject]@{
                Identity = [string]$rule.IdentityReference
                Type = [string]$rule.AccessControlType
                Rights = [string]$rule.FileSystemRights
                Inherited = [bool]$rule.IsInherited
                Inheritance = [string]$rule.InheritanceFlags
            }
            if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
            if (([int]$rule.FileSystemRights -band $writeMask) -eq 0) { continue }
            try {
                $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
            }
            catch {
                continue
            }
            if ($knownSids -contains $sid) {
                $grants += [PSCustomObject]@{
                    Identity = [string]$rule.IdentityReference
                    Rights = [string]$rule.FileSystemRights
                    Inherited = [bool]$rule.IsInherited
                }
            }
        }
        return [PSCustomObject]@{
            Status = "analizada"
            PotentialWrite = ($grants.Count -gt 0)
            Owner = [string]$acl.Owner
            Rules = $rules
            Grants = $grants
        }
    }
    catch {
        return [PSCustomObject]@{
            Status = "error"
            PotentialWrite = $null
            Owner = ""
            Rules = @()
            Grants = @()
            Error = Protect-SensitiveText -Text $_.Exception.Message
        }
    }
}

function Get-P2CommandEvidence {
    param(
        [AllowNull()][string]$Command,
        [AllowNull()][string]$Arguments = ""
    )

    $commandText = [Environment]::ExpandEnvironmentVariables(([string]$Command).Trim())
    $argumentsText = Protect-P2CommandText -Text ([Environment]::ExpandEnvironmentVariables([string]$Arguments))
    $path = $commandText
    $parsedArguments = $argumentsText
    $quoted = $false
    if ($commandText -match '^\s*"(?<path>[^"]+)"\s*(?<args>.*)$') {
        $path = $Matches.path
        if ([string]::IsNullOrWhiteSpace($parsedArguments)) { $parsedArguments = $Matches.args }
        $quoted = $true
    }
    elseif ($commandText -match '^\s*(?<path>.+?\.(?:exe|com|sys|dll|bat|cmd|ps1|vbs|js|py))(?=\s|$)(?:\s+(?<args>.*))?$') {
        $path = $Matches.path
        if ([string]::IsNullOrWhiteSpace($parsedArguments)) { $parsedArguments = $Matches.args }
    }
    $path = ConvertTo-P2FilePath -Path $path
    $isUnquotedWithSpaces = (-not $quoted -and $path -match '\s')

    $hostName = [IO.Path]::GetFileName($path).ToLowerInvariant()
    $referencedTarget = ""
    if ($hostName -match '^(?:powershell|pwsh|wscript|cscript|cmd|rundll32|regsvr32|python|pythonw|py)\.exe$') {
        $targetMatch = [regex]::Match(
            $parsedArguments,
            '(?i)(?:"(?<path>[A-Z]:\\[^"]+\.(?:exe|dll|bat|cmd|ps1|vbs|js|py))"|(?<path>[A-Z]:\\[^\s"]+\.(?:exe|dll|bat|cmd|ps1|vbs|js|py)))'
        )
        if ($targetMatch.Success) {
            $referencedTarget = ConvertTo-P2FilePath -Path $targetMatch.Groups["path"].Value
        }
    }
    $parsedArguments = Protect-P2CommandText -Text $parsedArguments

    if (-not [string]::IsNullOrWhiteSpace($path) -and -not [IO.Path]::IsPathRooted($path)) {
        $commandInfo = Get-Command -Name $path -CommandType Application -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if ($null -ne $commandInfo) { $path = $commandInfo.Source }
    }

    if (-not [string]::IsNullOrWhiteSpace($path) -and $script:P2FileMetadataCache.ContainsKey($path)) {
        $metadata = $script:P2FileMetadataCache[$path]
    }
    else {
        $exists = $false
        $pathStatus = "no disponible"
        $pathError = ""
        if (-not [string]::IsNullOrWhiteSpace($path)) {
            try {
                $targetItem = Get-Item -LiteralPath $path -ErrorAction Stop
                $exists = (-not $targetItem.PSIsContainer)
                $pathStatus = if ($exists) { "existe" } else { "no es archivo" }
            }
            catch {
                $pathStatus = if ($_.CategoryInfo.Category -eq "ObjectNotFound") { "no existe" } else { "error" }
                $pathError = Protect-SensitiveText -Text $_.Exception.Message
            }
        }
        $signatureStatus = "no disponible"
        $signer = ""
        $hash = ""
        $hashStatus = "no disponible"
        $hashError = ""
        $fileAcl = [PSCustomObject]@{ Status = "no disponible"; PotentialWrite = $null; Owner = ""; Rules = @(); Grants = @() }
        $directoryAcl = [PSCustomObject]@{ Status = "no disponible"; PotentialWrite = $null; Owner = ""; Rules = @(); Grants = @() }
        if ($exists) {
            try {
                $signature = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
                $signatureStatus = [string]$signature.Status
                if ($null -ne $signature.SignerCertificate) {
                    $signer = [string]$signature.SignerCertificate.Subject
                }
            }
            catch {
                $signatureStatus = "error"
                $signer = Protect-SensitiveText -Text $_.Exception.Message
            }
            try {
                $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash
                $hashStatus = "analizada"
            }
            catch {
                $hashStatus = "error"
                $hashError = Protect-SensitiveText -Text $_.Exception.Message
            }
            $fileAcl = Get-P2AclWriteAssessment -Path $path
            $parent = [System.IO.Path]::GetDirectoryName($path)
            if (-not [string]::IsNullOrWhiteSpace($parent) -and (Test-Path -LiteralPath $parent -PathType Container)) {
                $directoryAcl = Get-P2AclWriteAssessment -Path $parent
            }
        }
        $metadata = [PSCustomObject]@{
            Exists = $exists
            PathStatus = $pathStatus
            PathError = $pathError
            SignatureStatus = $signatureStatus
            Signer = $signer
            SHA256 = $hash
            HashStatus = $hashStatus
            HashError = $hashError
            FileAcl = $fileAcl
            DirectoryAcl = $directoryAcl
        }
        if (-not [string]::IsNullOrWhiteSpace($path)) { $script:P2FileMetadataCache[$path] = $metadata }
    }

    return [PSCustomObject]@{
        Command = Protect-P2CommandText -Text $commandText
        Arguments = $parsedArguments
        Target = $path
        ReferencedTarget = $referencedTarget
        Exists = $metadata.Exists
        PathStatus = $metadata.PathStatus
        PathError = $metadata.PathError
        UnquotedPathWithSpaces = $isUnquotedWithSpaces
        SignatureStatus = $metadata.SignatureStatus
        Signer = $metadata.Signer
        SHA256 = $metadata.SHA256
        HashStatus = $metadata.HashStatus
        HashError = $metadata.HashError
        FileAcl = $metadata.FileAcl
        DirectoryAcl = $metadata.DirectoryAcl
        PotentiallyWritable = ($metadata.FileAcl.PotentialWrite -eq $true -or $metadata.DirectoryAcl.PotentialWrite -eq $true)
    }
}

function Protect-P2CommandText {
    param([AllowNull()][string]$Text)

    $safe = Protect-SensitiveText -Text $Text
    return [regex]::Replace(
        $safe,
        '(?i)(^|\s)(?<switch>-encodedcommand|-encodedarguments|-enc)\s+(?:"[^"]*"|''[^'']*''|[^\s;,]+)',
        [System.Text.RegularExpressions.MatchEvaluator]{
            param($match)
            return $match.Groups[1].Value + $match.Groups["switch"].Value + " [REDACTED]"
        }
    )
}

function Get-P2ExceptionPolicy {
    param([string]$Path)

    try {
        $policyFile = Get-Item -LiteralPath $Path -ErrorAction Stop
    }
    catch {
        if ($_.CategoryInfo.Category -eq "ObjectNotFound") {
            return [PSCustomObject]@{ Status = "no configuradas"; Path = $Path; Entries = @(); Errors = @() }
        }
        return [PSCustomObject]@{
            Status = "error"
            Path = $Path
            Entries = @()
            Errors = @(Protect-SensitiveText -Text $_.Exception.Message)
        }
    }
    if ($policyFile.PSIsContainer) {
        return [PSCustomObject]@{
            Status = "error"
            Path = $Path
            Entries = @()
            Errors = @("La ruta de excepciones apunta a una carpeta, no a un archivo.")
        }
    }
    try {
        $document = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        $entries = @()
        $errors = @()
        foreach ($entry in @($document.exceptions)) {
            if (
                [string]::IsNullOrWhiteSpace([string]$entry.scope) -or
                [string]::IsNullOrWhiteSpace([string]$entry.match) -or
                [string]::IsNullOrWhiteSpace([string]$entry.reason) -or
                [string]::IsNullOrWhiteSpace([string]$entry.createdAt)
            ) {
                $errors += "Cada excepcion requiere scope, match, reason y createdAt."
                continue
            }
            if ([string]$entry.scope -notin @("task","service","driver","autorun","wmi")) {
                $errors += "Alcance no admitido en la excepcion '$($entry.match)'."
                continue
            }
            $parsedDate = [datetime]::MinValue
            if (-not [datetime]::TryParse([string]$entry.createdAt, [ref]$parsedDate)) {
                $errors += "Fecha createdAt invalida en la excepcion '$($entry.match)'."
                continue
            }
            $expiry = $null
            if (-not [string]::IsNullOrWhiteSpace([string]$entry.expiresAt)) {
                $parsedExpiry = [datetime]::MinValue
                if (-not [datetime]::TryParse([string]$entry.expiresAt, [ref]$parsedExpiry)) {
                    $errors += "Fecha expiresAt invalida en la excepcion '$($entry.match)'."
                    continue
                }
                $expiry = $parsedExpiry.ToString("o")
            }
            $entries += [PSCustomObject]@{
                Scope = [string]$entry.scope
                Match = [string]$entry.match
                Reason = Protect-SensitiveText -Text ([string]$entry.reason)
                CreatedAt = $parsedDate.ToString("o")
                ExpiresAt = $expiry
            }
        }
        return [PSCustomObject]@{
            Status = if ($errors.Count -gt 0) { "parcial" } else { "cargadas" }
            Path = $Path
            Entries = $entries
            Errors = $errors
        }
    }
    catch {
        return [PSCustomObject]@{
            Status = "error"
            Path = $Path
            Entries = @()
            Errors = @(Protect-SensitiveText -Text $_.Exception.Message)
        }
    }
}

function Get-P2ExceptionMatch {
    param(
        [object]$Policy,
        [string]$Scope,
        [string]$Name,
        [string]$Origin
    )

    foreach ($entry in @($Policy.Entries)) {
        if ($entry.Scope -ne $Scope) { continue }
        if ($entry.ExpiresAt -and [datetime]$entry.ExpiresAt -lt (Get-Date)) { continue }
        if (
            [string]::Equals($entry.Match, $Name, [StringComparison]::OrdinalIgnoreCase) -or
            [string]::Equals($entry.Match, $Origin, [StringComparison]::OrdinalIgnoreCase)
        ) {
            return $entry
        }
    }
    return $null
}

function Get-P2RegistryKeyValues {
    param(
        [Microsoft.Win32.RegistryHive]$Hive,
        [Microsoft.Win32.RegistryView]$View,
        [string]$Path,
        [string[]]$ValueNames
    )

    $entries = @()
    $status = "no disponible"
    $errorMessage = ""
    $base = $null
    $key = $null
    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($Hive, $View)
        $key = $base.OpenSubKey($Path, $false)
        if ($null -eq $key) {
            return [PSCustomObject]@{ Status = "no existe"; Entries = @(); Error = "" }
        }
        $names = if ($ValueNames -contains "*") { @($key.GetValueNames()) } else { @($ValueNames) }
        foreach ($name in $names) {
            if (-not ($key.GetValueNames() -contains $name)) { continue }
            $value = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($value -is [array]) { $value = $value -join "; " }
            elseif ($value -is [byte[]]) { $value = "[binary data: $($value.Length) bytes]" }
            $entries += [PSCustomObject]@{
                ValueName = if ([string]::IsNullOrWhiteSpace($name)) { "(Default)" } else { $name }
                Value = Protect-P2CommandText -Text ([string]$value)
            }
        }
        $status = "analizada"
    }
    catch {
        $status = "error"
        $errorMessage = Protect-SensitiveText -Text $_.Exception.Message
    }
    finally {
        if ($null -ne $key) { $key.Dispose() }
        if ($null -ne $base) { $base.Dispose() }
    }
    return [PSCustomObject]@{ Status = $status; Entries = $entries; Error = $errorMessage }
}

function Get-P2AutorunRegistryInventory {
    $entries = @()
    $sources = @()
    $views = @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)
    $definitions = @(
        [PSCustomObject]@{ Hive = "CurrentUser"; Path = "Software\Microsoft\Windows\CurrentVersion\Run"; Values = @("*") },
        [PSCustomObject]@{ Hive = "CurrentUser"; Path = "Software\Microsoft\Windows\CurrentVersion\RunOnce"; Values = @("*") },
        [PSCustomObject]@{ Hive = "LocalMachine"; Path = "Software\Microsoft\Windows\CurrentVersion\Run"; Values = @("*") },
        [PSCustomObject]@{ Hive = "LocalMachine"; Path = "Software\Microsoft\Windows\CurrentVersion\RunOnce"; Values = @("*") },
        [PSCustomObject]@{ Hive = "LocalMachine"; Path = "Software\Microsoft\Windows NT\CurrentVersion\Winlogon"; Values = @("Shell","Userinit","Taskman") },
        [PSCustomObject]@{ Hive = "LocalMachine"; Path = "Software\Microsoft\Windows NT\CurrentVersion\Windows"; Values = @("AppInit_DLLs","LoadAppInit_DLLs","LoadAppInit_DLLs_64") },
        [PSCustomObject]@{ Hive = "CurrentUser"; Path = "Software\Microsoft\Windows NT\CurrentVersion\Windows"; Values = @("AppInit_DLLs","LoadAppInit_DLLs","LoadAppInit_DLLs_64") },
        [PSCustomObject]@{ Hive = "LocalMachine"; Path = "SYSTEM\CurrentControlSet\Control\Session Manager"; Values = @("BootExecute") },
        [PSCustomObject]@{ Hive = "LocalMachine"; Path = "SYSTEM\CurrentControlSet\Control\Lsa"; Values = @("Security Packages","Authentication Packages","Notification Packages") },
        [PSCustomObject]@{ Hive = "LocalMachine"; Path = "SYSTEM\CurrentControlSet\Control\SecurityProviders"; Values = @("SecurityProviders") },
        [PSCustomObject]@{ Hive = "LocalMachine"; Path = "SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls"; Values = @("*") },
        [PSCustomObject]@{ Hive = "CurrentUser"; Path = "Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Extensions\Approved"; Values = @("*") },
        [PSCustomObject]@{ Hive = "LocalMachine"; Path = "Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Extensions\Approved"; Values = @("*") },
        [PSCustomObject]@{ Hive = "CurrentUser"; Path = "Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"; Values = @("*") },
        [PSCustomObject]@{ Hive = "LocalMachine"; Path = "Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"; Values = @("*") },
        [PSCustomObject]@{ Hive = "LocalMachine"; Path = "Software\Microsoft\Windows\CurrentVersion\Explorer\SharedTaskScheduler"; Values = @("*") },
        [PSCustomObject]@{ Hive = "LocalMachine"; Path = "Software\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad"; Values = @("*") },
        [PSCustomObject]@{ Hive = "CurrentUser"; Path = "Software\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad"; Values = @("*") },
        [PSCustomObject]@{ Hive = "LocalMachine"; Path = "Software\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks"; Values = @("*") },
        [PSCustomObject]@{ Hive = "CurrentUser"; Path = "Software\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks"; Values = @("*") },
        [PSCustomObject]@{ Hive = "CurrentUser"; Path = "Software\Microsoft\Windows\CurrentVersion\Explorer\SharedTaskScheduler"; Values = @("*") }
    )
    foreach ($view in $views) {
        foreach ($definition in $definitions) {
            $hive = [Microsoft.Win32.RegistryHive][Enum]::Parse([Microsoft.Win32.RegistryHive], $definition.Hive)
            $result = Get-P2RegistryKeyValues -Hive $hive -View $view -Path $definition.Path -ValueNames $definition.Values
            $source = "$($definition.Hive)\$($definition.Path) [$view]"
            $sources += [PSCustomObject]@{ Source = $source; Status = $result.Status; Detail = $result.Error }
            foreach ($value in $result.Entries) {
                $commandValue = $value.Value
                $clsid = if ($value.ValueName -match '^\{[0-9A-Fa-f-]{36}\}$') { $value.ValueName } else { $commandValue }
                if ($clsid -match '^\{[0-9A-Fa-f-]{36}\}$' -and $definition.Path -match '(?:Shell Extensions|ShellExecuteHooks|SharedTaskScheduler)') {
                    $comPath = Get-P2ComServerPath -Clsid $clsid -View $view
                    if (-not [string]::IsNullOrWhiteSpace($comPath)) {
                        $commandValue = $comPath
                    }
                    elseif ($value.ValueName -match '^\{[0-9A-Fa-f-]{36}\}$') {
                        $commandValue = "[CLSID $clsid]"
                    }
                }
                $entries += [PSCustomObject]@{
                    Scope = "autorun"
                    Name = $value.ValueName
                    Origin = $source
                    Command = $commandValue
                    RegistrationValue = $value.Value
                    UserContext = if ($definition.Hive -eq "CurrentUser") { [Environment]::UserName } else { "Equipo" }
                }
            }
        }

        foreach ($subKeyDefinition in @(
            [PSCustomObject]@{ Hive = "LocalMachine"; Path = "Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"; ValueName = "Debugger" },
            [PSCustomObject]@{ Hive = "CurrentUser"; Path = "Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"; ValueName = "Debugger" },
            [PSCustomObject]@{ Hive = "LocalMachine"; Path = "Software\Microsoft\Windows NT\CurrentVersion\SilentProcessExit"; ValueName = "MonitorProcess" },
            [PSCustomObject]@{ Hive = "CurrentUser"; Path = "Software\Microsoft\Windows NT\CurrentVersion\SilentProcessExit"; ValueName = "MonitorProcess" }
        )) {
            $base = $null
            $parentKey = $null
            try {
                $hive = [Microsoft.Win32.RegistryHive][Enum]::Parse([Microsoft.Win32.RegistryHive], $subKeyDefinition.Hive)
                $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, $view)
                $parentKey = $base.OpenSubKey($subKeyDefinition.Path, $false)
                if ($null -eq $parentKey) {
                    $sources += [PSCustomObject]@{
                        Source = "$($subKeyDefinition.Hive)\$($subKeyDefinition.Path) [$view]"
                        Status = "no existe"
                        Detail = ""
                    }
                    continue
                }
                $childNames = @($parentKey.GetSubKeyNames() | Select-Object -First 500)
                foreach ($childName in $childNames) {
                    $childResult = Get-P2RegistryKeyValues -Hive $hive -View $view -Path "$($subKeyDefinition.Path)\$childName" -ValueNames @($subKeyDefinition.ValueName)
                    foreach ($value in $childResult.Entries) {
                        $origin = "$hive\$($subKeyDefinition.Path)\$childName [$view]"
                        $entries += [PSCustomObject]@{
                            Scope = "autorun"
                            Name = $childName
                            Origin = $origin
                            Command = $value.Value
                            RegistrationValue = $value.Value
                            UserContext = "Equipo"
                        }
                    }
                }
                $sources += [PSCustomObject]@{
                    Source = "$($subKeyDefinition.Hive)\$($subKeyDefinition.Path) [$view]"
                    Status = "analizada"
                    Detail = "Subclaves inspeccionadas: $($childNames.Count) (maximo 500)."
                }
            }
            catch {
                $sources += [PSCustomObject]@{
                    Source = "$($subKeyDefinition.Hive)\$($subKeyDefinition.Path) [$view]"
                    Status = "error"
                    Detail = Protect-SensitiveText -Text $_.Exception.Message
                }
            }
            finally {
                if ($null -ne $parentKey) { $parentKey.Dispose() }
                if ($null -ne $base) { $base.Dispose() }
            }
        }

        $userClsidPath = "Software\Classes\CLSID"
        $machineClsidPath = "Software\Classes\CLSID"
        $base = $null
        $userClsidRoot = $null
        try {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::CurrentUser, $view)
            $userClsidRoot = $base.OpenSubKey($userClsidPath, $false)
            if ($null -ne $userClsidRoot) {
                foreach ($clsid in @($userClsidRoot.GetSubKeyNames() | Select-Object -First 500)) {
                    foreach ($serverKey in @("InprocServer32","LocalServer32")) {
                        $userResult = Get-P2RegistryKeyValues -Hive ([Microsoft.Win32.RegistryHive]::CurrentUser) -View $view -Path "$userClsidPath\$clsid\$serverKey" -ValueNames @("")
                        if ($userResult.Entries.Count -eq 0) { continue }
                        $machineResult = Get-P2RegistryKeyValues -Hive ([Microsoft.Win32.RegistryHive]::LocalMachine) -View $view -Path "$machineClsidPath\$clsid\$serverKey" -ValueNames @("")
                        $userValue = [string]$userResult.Entries[0].Value
                        $machineValue = if ($machineResult.Entries.Count -gt 0) { [string]$machineResult.Entries[0].Value } else { "" }
                        if (-not [string]::Equals($userValue, $machineValue, [StringComparison]::OrdinalIgnoreCase)) {
                            $entries += [PSCustomObject]@{
                                Scope = "autorun"
                                Name = $clsid
                                Origin = "HKCU\$userClsidPath\$clsid\$serverKey [$view] (override de COM)"
                                Command = $userValue
                                UserContext = [Environment]::UserName
                            }
                        }
                    }
                }
            }
            $sources += [PSCustomObject]@{
                Source = "HKCU\$userClsidPath [$view] (overrides COM)"
                Status = "analizada"
                Detail = "Comparada con registros COM de equipo; maximo 500 CLSID."
            }
        }
        catch {
            $sources += [PSCustomObject]@{
                Source = "HKCU\$userClsidPath [$view]"
                Status = "error"
                Detail = Protect-SensitiveText -Text $_.Exception.Message
            }
        }
        finally {
            if ($null -ne $userClsidRoot) { $userClsidRoot.Dispose() }
            if ($null -ne $base) { $base.Dispose() }
        }
    }

    return [PSCustomObject]@{ Entries = $entries; Sources = $sources }
}

function Get-P2ComServerPath {
    param([string]$Clsid, [Microsoft.Win32.RegistryView]$View)

    $normalizedClsid = $Clsid.Trim("{}")
    foreach ($hive in @([Microsoft.Win32.RegistryHive]::CurrentUser, [Microsoft.Win32.RegistryHive]::LocalMachine)) {
        foreach ($serverKey in @("InprocServer32","LocalServer32")) {
            $result = Get-P2RegistryKeyValues -Hive $hive -View $View `
                -Path "Software\Classes\CLSID\{$normalizedClsid}\$serverKey" -ValueNames @("")
            if ($result.Entries.Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$result.Entries[0].Value)) {
                return [string]$result.Entries[0].Value
            }
        }
    }
    return ""
}

function Get-P2StartupInventory {
    $files = @()
    $sources = @()
    $locations = @(
        [PSCustomObject]@{ Path = [Environment]::GetFolderPath("Startup"); Context = [Environment]::UserName },
        [PSCustomObject]@{ Path = [Environment]::GetFolderPath("CommonStartup"); Context = "Todos los usuarios" }
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_.Path) } | Sort-Object Path -Unique
    foreach ($location in $locations) {
        try {
            $startupItem = Get-Item -LiteralPath $location.Path -ErrorAction Stop
        }
        catch {
            $isMissing = $_.CategoryInfo.Category -eq "ObjectNotFound"
            $sources += [PSCustomObject]@{
                Source = $location.Path
                Status = if ($isMissing) { "no existe" } else { "error" }
                Detail = if ($isMissing) { "" } else { Protect-SensitiveText -Text $_.Exception.Message }
            }
            continue
        }
        if (-not $startupItem.PSIsContainer) {
            $sources += [PSCustomObject]@{ Source = $location.Path; Status = "error"; Detail = "La ruta Startup no es una carpeta." }
            continue
        }
        try {
            $children = @(Get-ChildItem -LiteralPath $location.Path -File -ErrorAction Stop | Select-Object -First 500)
            $sources += [PSCustomObject]@{ Source = $location.Path; Status = "analizada"; Detail = "$($children.Count) archivos; maximo 500." }
            foreach ($child in $children) {
                $command = $child.FullName
                $arguments = ""
                $target = $child.FullName
                if ($child.Extension -ieq ".lnk") {
                    $shell = $null
                    try {
                        $shell = New-Object -ComObject WScript.Shell -ErrorAction Stop
                        $shortcut = $shell.CreateShortcut($child.FullName)
                        if (-not [string]::IsNullOrWhiteSpace([string]$shortcut.TargetPath)) {
                            $command = [string]$shortcut.TargetPath
                            $arguments = [string]$shortcut.Arguments
                            $target = [string]$shortcut.TargetPath
                        }
                    }
                    catch {
                        $arguments = "No se pudo resolver el acceso directo: $(Protect-SensitiveText -Text $_.Exception.Message)"
                    }
                    finally {
                        if ($null -ne $shell -and [Runtime.InteropServices.Marshal]::IsComObject($shell)) {
                            [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
                        }
                    }
                }
                $files += [PSCustomObject]@{
                    Scope = "autorun"
                    Name = $child.Name
                    Origin = $location.Path
                    Command = Protect-SensitiveText -Text $command
                    Arguments = Protect-SensitiveText -Text $arguments
                    Target = $target
                    UserContext = $location.Context
                    Extension = $child.Extension
                }
            }
        }
        catch {
            $sources += [PSCustomObject]@{
                Source = $location.Path
                Status = "error"
                Detail = Protect-SensitiveText -Text $_.Exception.Message
            }
        }
    }
    return [PSCustomObject]@{ Entries = $files; Sources = $sources }
}

function Get-P2BitsInventory {
    if ($null -eq (Get-Command -Name Get-BitsTransfer -ErrorAction SilentlyContinue)) {
        return [PSCustomObject]@{ Status = "no compatible"; Entries = @(); Error = "Get-BitsTransfer no esta disponible." }
    }
    try {
        $jobs = @(Get-BitsTransfer -AllUsers -ErrorAction Stop | Select-Object -First 500)
        $entries = @()
        foreach ($job in $jobs) {
            foreach ($file in @($job.FileList)) {
                $entries += [PSCustomObject]@{
                    Name = [string]$job.DisplayName
                    JobId = [string]$job.JobId
                    Owner = [string]$job.OwnerAccount
                    State = [string]$job.JobState
                    Description = Protect-SensitiveText -Text ([string]$job.Description)
                    RemoteName = Protect-SensitiveText -Text ([string]$file.RemoteName)
                    LocalName = [string]$file.LocalName
                }
            }
            if (@($job.FileList).Count -eq 0) {
                $entries += [PSCustomObject]@{
                    Name = [string]$job.DisplayName
                    JobId = [string]$job.JobId
                    Owner = [string]$job.OwnerAccount
                    State = [string]$job.JobState
                    Description = Protect-SensitiveText -Text ([string]$job.Description)
                    RemoteName = ""
                    LocalName = ""
                }
            }
        }
        return [PSCustomObject]@{ Status = "analizada"; Entries = $entries; Error = "" }
    }
    catch {
        return [PSCustomObject]@{
            Status = "error"
            Entries = @()
            Error = Protect-SensitiveText -Text $_.Exception.Message
        }
    }
}

function Get-P2WmiAssessment {
    param(
        [object[]]$Filters,
        [object[]]$Consumers,
        [object[]]$Bindings
    )

    $knownScmFilter = @($Filters | Where-Object { $_.Name -eq "SCM Event Log Filter" }).Count -eq 1
    $knownScmConsumer = @($Consumers | Where-Object {
        $_.Name -eq "SCM Event Log Consumer" -and $_.CimClass.CimClassName -eq "NTEventLogEventConsumer"
    }).Count -eq 1
    $knownScmBinding = @($Bindings | Where-Object {
        ([string]$_.Filter) -match 'Name\s*=\s*"SCM Event Log Filter"' -and
        ([string]$_.Consumer) -match 'Name\s*=\s*"SCM Event Log Consumer"'
    }).Count -eq 1
    $hasKnownBaseline = $knownScmFilter -and $knownScmConsumer -and $knownScmBinding
    $knownBaseline = $hasKnownBaseline -and $Filters.Count -eq 1 -and $Consumers.Count -eq 1 -and $Bindings.Count -eq 1
    $consumerEvidence = @()
    foreach ($consumer in $Consumers) {
        $consumerType = [string]$consumer.CimClass.CimClassName
        $consumerName = [string]$consumer.Name
        $boundFilters = @()
        foreach ($binding in $Bindings) {
            $bindingConsumer = [regex]::Match([string]$binding.Consumer, '(?i)Name\s*=\s*"(?<name>[^"]+)"')
            if ($bindingConsumer.Success -and [string]::Equals($bindingConsumer.Groups["name"].Value, $consumerName, [StringComparison]::OrdinalIgnoreCase)) {
                $bindingFilter = [regex]::Match([string]$binding.Filter, '(?i)Name\s*=\s*"(?<name>[^"]+)"')
                if ($bindingFilter.Success) { $boundFilters += $bindingFilter.Groups["name"].Value }
            }
        }
        $command = [string]$consumer.ExecutablePath
        if ([string]::IsNullOrWhiteSpace($command)) { $command = [string]$consumer.ScriptFileName }
        if ([string]::IsNullOrWhiteSpace($command)) { $command = [string]$consumer.CommandLineTemplate }
        $scriptText = [string]$consumer.ScriptText
        $scriptSummary = ""
        $scriptHash = ""
        if (-not [string]::IsNullOrWhiteSpace($scriptText)) {
            $sha256 = [Security.Cryptography.SHA256]::Create()
            try {
                $scriptHash = [BitConverter]::ToString($sha256.ComputeHash([Text.Encoding]::UTF8.GetBytes($scriptText))).Replace("-", "")
            }
            finally {
                $sha256.Dispose()
            }
            $scriptSummary = "Contenido omitido; revisar localmente."
        }
        $evidence = Get-P2CommandEvidence -Command $command -Arguments ([string]$consumer.CommandLineTemplate)
        $targetEvidence = if (-not [string]::IsNullOrWhiteSpace($evidence.ReferencedTarget)) {
            Get-P2CommandEvidence -Command $evidence.ReferencedTarget
        }
        else {
            $evidence
        }
        $reasons = @()
        $scoreReasons = @()
        if ($boundFilters.Count -eq 0) { $reasons += "Consumidor sin binding conocido; revisar estructura." }
        if ($consumerType -match "ActiveScriptEventConsumer") { $reasons += "Consumidor de script activo." }
        if ($boundFilters.Count -gt 0 -and $targetEvidence.PotentiallyWritable -and $targetEvidence.SignatureStatus -ne "Valid") {
            $reasons += "Objetivo potencialmente escribible sin firma valida."
            $scoreReasons += "Objetivo potencialmente escribible sin firma valida."
        }
        if ($boundFilters.Count -gt 0 -and $evidence.Arguments -match '(?i)-(?:enc|encodedcommand)\b|DownloadString|FromBase64String|IEX\s*\(') {
            $reasons += "Argumentos con patron de carga dinamica/codificada."
            $scoreReasons += "Argumentos con patron de carga dinamica/codificada."
        }
        $consumerEvidence += [PSCustomObject]@{
            Name = $consumerName
            Type = $consumerType
            ScriptTextPresent = (-not [string]::IsNullOrWhiteSpace($scriptText))
            ScriptTextLength = $scriptText.Length
            ScriptTextSummary = $scriptSummary
            ScriptSHA256 = $scriptHash
            Command = $evidence.Command
            Arguments = $evidence.Arguments
            Target = $targetEvidence.Target
            HostTarget = $evidence.Target
            SignatureStatus = $targetEvidence.SignatureStatus
            Signer = $targetEvidence.Signer
            SHA256 = $targetEvidence.SHA256
            HashStatus = $targetEvidence.HashStatus
            HashError = $targetEvidence.HashError
            PotentiallyWritable = $targetEvidence.PotentiallyWritable
            BoundFilters = $boundFilters
            ReviewReasons = $reasons
            ScoreReasons = $scoreReasons
        }
    }
    $suspicious = @($consumerEvidence | Where-Object { $_.ReviewReasons.Count -gt 0 })
    $scoreable = @($consumerEvidence | Where-Object { $_.ScoreReasons.Count -gt 0 })
    return [PSCustomObject]@{
        Status = if ($knownBaseline) { "linea base conocida" } elseif ($hasKnownBaseline) { "baseline SCM presente; hay elementos adicionales" } elseif ($Filters.Count -eq 0 -and $Consumers.Count -eq 0 -and $Bindings.Count -eq 0) { "sin suscripciones" } else { "requiere revision" }
        Baseline = "Se reconoce solo el trio SCM Event Log Filter/Consumer/Binding con consumidor NTEventLogEventConsumer."
        IsKnownBaseline = $knownBaseline
        HasKnownBaseline = $hasKnownBaseline
        Filters = @($Filters)
        Consumers = $consumerEvidence
        Bindings = @($Bindings | ForEach-Object { [PSCustomObject]@{ Filter = [string]$_.Filter; Consumer = [string]$_.Consumer } })
        SuspiciousConsumers = $suspicious
        ScoreEligible = ($scoreable.Count -gt 0)
        ScoreableConsumers = $scoreable
    }
}
