function Test-P3AddressInCidr {
    param(
        [System.Net.IPAddress]$Address,
        [string]$Cidr
    )

    $parts = $Cidr.Split("/")
    $network = [System.Net.IPAddress]::Parse($parts[0])
    $prefixLength = [int]$parts[1]
    $addressBytes = $Address.GetAddressBytes()
    $networkBytes = $network.GetAddressBytes()
    if ($addressBytes.Length -ne $networkBytes.Length) { return $false }

    $wholeBytes = [int][Math]::Floor($prefixLength / 8)
    $remainingBits = $prefixLength % 8
    for ($index = 0; $index -lt $wholeBytes; $index++) {
        if ($addressBytes[$index] -ne $networkBytes[$index]) { return $false }
    }
    if ($remainingBits -gt 0) {
        $mask = [byte]((255 -shl (8 - $remainingBits)) -band 255)
        if (($addressBytes[$wholeBytes] -band $mask) -ne ($networkBytes[$wholeBytes] -band $mask)) {
            return $false
        }
    }
    return $true
}

function Get-P3AddressClassification {
    param([AllowNull()][string]$Address)

    $parsedAddress = $null
    if ([string]::IsNullOrWhiteSpace($Address) -or
        -not [System.Net.IPAddress]::TryParse($Address.Trim("[]"), [ref]$parsedAddress)) {
        return [PSCustomObject]@{ Address = [string]$Address; Family = "desconocida"; Class = "no valida"; IsPublic = $false }
    }
    if ($parsedAddress.IsIPv4MappedToIPv6) {
        $parsedAddress = $parsedAddress.MapToIPv4()
    }

    if ($parsedAddress.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        if (
            $parsedAddress.ToString() -eq "192.0.0.9" -or
            $parsedAddress.ToString() -eq "192.0.0.10"
        ) {
            return [PSCustomObject]@{ Address = $parsedAddress.ToString(); Family = "IPv4"; Class = "publica"; IsPublic = $true }
        }
        $ranges = @(
            @{ Cidr = "127.0.0.0/8"; Class = "loopback" },
            @{ Cidr = "10.0.0.0/8"; Class = "privada" },
            @{ Cidr = "172.16.0.0/12"; Class = "privada" },
            @{ Cidr = "192.168.0.0/16"; Class = "privada" },
            @{ Cidr = "169.254.0.0/16"; Class = "link-local" },
            @{ Cidr = "100.64.0.0/10"; Class = "reservada/compartida" },
            @{ Cidr = "0.0.0.0/8"; Class = "reservada" },
            @{ Cidr = "192.0.0.0/24"; Class = "reservada" },
            @{ Cidr = "192.0.2.0/24"; Class = "reservada/documentacion" },
            @{ Cidr = "192.88.99.0/24"; Class = "reservada" },
            @{ Cidr = "198.18.0.0/15"; Class = "reservada/pruebas" },
            @{ Cidr = "198.51.100.0/24"; Class = "reservada/documentacion" },
            @{ Cidr = "203.0.113.0/24"; Class = "reservada/documentacion" },
            @{ Cidr = "224.0.0.0/4"; Class = "reservada/multicast" },
            @{ Cidr = "240.0.0.0/4"; Class = "reservada" }
        )
        foreach ($range in $ranges) {
            if (Test-P3AddressInCidr -Address $parsedAddress -Cidr $range.Cidr) {
                return [PSCustomObject]@{
                    Address = $parsedAddress.ToString(); Family = "IPv4"; Class = $range.Class; IsPublic = $false
                }
            }
        }
        return [PSCustomObject]@{ Address = $parsedAddress.ToString(); Family = "IPv4"; Class = "publica"; IsPublic = $true }
    }

    if ($parsedAddress.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        if ([System.Net.IPAddress]::IsLoopback($parsedAddress)) {
            $classification = "loopback"
        }
        elseif ($parsedAddress.Equals([System.Net.IPAddress]::IPv6Any)) {
            $classification = "reservada/no especificada"
        }
        elseif (Test-P3AddressInCidr -Address $parsedAddress -Cidr "fc00::/7") {
            $classification = "privada"
        }
        elseif (Test-P3AddressInCidr -Address $parsedAddress -Cidr "fe80::/10") {
            $classification = "link-local"
        }
        elseif (Test-P3AddressInCidr -Address $parsedAddress -Cidr "ff00::/8") {
            $classification = "reservada/multicast"
        }
        elseif (
            (Test-P3AddressInCidr -Address $parsedAddress -Cidr "2001::/23") -or
            (Test-P3AddressInCidr -Address $parsedAddress -Cidr "2001:db8::/32") -or
            (Test-P3AddressInCidr -Address $parsedAddress -Cidr "2002::/16")
        ) {
            $classification = "reservada/especial"
        }
        elseif (Test-P3AddressInCidr -Address $parsedAddress -Cidr "2000::/3") {
            $classification = "publica"
        }
        else {
            $classification = "reservada"
        }
        return [PSCustomObject]@{
            Address = $parsedAddress.ToString()
            Family = "IPv6"
            Class = $classification
            IsPublic = ($classification -eq "publica")
        }
    }

    return [PSCustomObject]@{
        Address = $parsedAddress.ToString(); Family = "desconocida"; Class = "no compatible"; IsPublic = $false
    }
}

function ConvertTo-P3EndpointRecord {
    param(
        [string]$Protocol,
        [string]$State,
        [string]$LocalAddress,
        [int]$LocalPort,
        [string]$RemoteAddress,
        [int]$RemotePort,
        [int]$ProcessId,
        [hashtable]$Processes
    )

    $process = if ($Processes.ContainsKey($ProcessId)) { $Processes[$ProcessId] } else { $null }
    $localClassification = Get-P3AddressClassification -Address $LocalAddress
    $remoteClassification = if ([string]::IsNullOrWhiteSpace($RemoteAddress)) {
        [PSCustomObject]@{ Address = ""; Family = ""; Class = "no aplica"; IsPublic = $false }
    }
    else {
        Get-P3AddressClassification -Address $RemoteAddress
    }
    return [PSCustomObject]@{
        Protocol = $Protocol
        State = $State
        LocalAddress = $localClassification.Address
        LocalPort = $LocalPort
        LocalFamily = $localClassification.Family
        LocalScope = $localClassification.Class
        RemoteAddress = $remoteClassification.Address
        RemotePort = $RemotePort
        RemoteFamily = $remoteClassification.Family
        RemoteScope = $remoteClassification.Class
        ProcessId = $ProcessId
        ProcessName = if ($process) { $process.Name } else { "Desconocido" }
        ProcessPath = if ($process) { $process.Path } else { "" }
        PathStatus = if ($process) { $process.PathStatus } else { "no disponible" }
        SignatureStatus = if ($process) { $process.SignatureStatus } else { "no disponible" }
        Signer = if ($process) { $process.Signer } else { "" }
        SignatureError = if ($process -and $process.PSObject.Properties["SignatureError"]) { $process.SignatureError } else { "" }
    }
}

function ConvertTo-P3TcpState {
    param([string]$State)

    if ([string]::Equals($State, "Listen", [StringComparison]::OrdinalIgnoreCase)) { return "Escuchando" }
    if ([string]::Equals($State, "Established", [StringComparison]::OrdinalIgnoreCase)) { return "Establecida" }
    return $State
}

function ConvertFrom-P3HostsLines {
    param([string[]]$Lines)

    $entries = @()
    $lineNumber = 0
    foreach ($line in $Lines) {
        $lineNumber++
        $content = ($line -split "#", 2)[0].Trim()
        if ([string]::IsNullOrWhiteSpace($content)) { continue }
        $parts = @($content -split "\s+" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        if ($parts.Count -lt 2) { continue }
        $classification = Get-P3AddressClassification -Address $parts[0]
        if ($classification.Class -eq "no valida") { continue }
        $entries += [PSCustomObject]@{
            Address = $classification.Address
            Family = $classification.Family
            Class = $classification.Class
            Hostnames = @($parts | Select-Object -Skip 1)
            Line = $lineNumber
        }
    }
    return $entries
}

function ConvertTo-P3FirewallRuleRecord {
    param(
        [object]$Rule,
        [object[]]$ApplicationFilters = @(),
        [object[]]$PortFilters = @(),
        [object[]]$AddressFilters = @(),
        [string]$FilterStatus = "analizada"
    )

    $applications = @($ApplicationFilters | ForEach-Object { $_.Program } | Where-Object { $_ } | Select-Object -Unique)
    $protocols = @($PortFilters | ForEach-Object { $_.Protocol } | Where-Object { $_ } | Select-Object -Unique)
    $localPorts = @($PortFilters | ForEach-Object { $_.LocalPort } | Where-Object { $_ } | Select-Object -Unique)
    $remotePorts = @($PortFilters | ForEach-Object { $_.RemotePort } | Where-Object { $_ } | Select-Object -Unique)
    $localAddresses = @($AddressFilters | ForEach-Object { $_.LocalAddress } | Where-Object { $_ } | Select-Object -Unique)
    $remoteAddresses = @($AddressFilters | ForEach-Object { $_.RemoteAddress } | Where-Object { $_ } | Select-Object -Unique)
    return [PSCustomObject]@{
        Name = [string]$Rule.DisplayName
        Enabled = [string]$Rule.Enabled
        Profile = [string]$Rule.Profile
        Direction = [string]$Rule.Direction
        Action = [string]$Rule.Action
        PolicyStoreSource = [string]$Rule.PolicyStoreSource
        PolicyStoreSourceType = [string]$Rule.PolicyStoreSourceType
        Applications = $applications
        Protocols = $protocols
        LocalPorts = $localPorts
        RemotePorts = $remotePorts
        LocalAddresses = $localAddresses
        RemoteAddresses = $remoteAddresses
        FilterStatus = $FilterStatus
    }
}

function Get-P3ProcessInventory {
    $processes = @{}
    $errors = @()
    $status = "analizada"
    try {
        $processRows = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)
        foreach ($row in $processRows) {
            $processId = [int]$row.ProcessId
            $processName = [IO.Path]::GetFileNameWithoutExtension([string]$row.Name)
            $path = [string]$row.ExecutablePath
            $pathStatus = if ([string]::IsNullOrWhiteSpace($path)) { "no disponible" } else { "existe" }
            $processes[$processId] = [PSCustomObject]@{
                Name = $processName
                Path = $path
                PathStatus = $pathStatus
                SignatureStatus = "no consultada"
                Signer = ""
                SignatureError = ""
            }
        }
    }
    catch {
        $status = "error"
        $errors += "Inventario Win32_Process: $(Protect-SensitiveText -Text $_.Exception.Message)"
        try {
            foreach ($process in @(Get-Process -ErrorAction Stop)) {
                $path = ""
                $pathStatus = "no disponible"
                try {
                    $path = [string]$process.Path
                    if (-not [string]::IsNullOrWhiteSpace($path)) { $pathStatus = "existe" }
                }
                catch {
                    $pathStatus = "acceso denegado/no disponible"
                }
                $processes[[int]$process.Id] = [PSCustomObject]@{
                    Name = [string]$process.ProcessName
                    Path = $path
                    PathStatus = $pathStatus
                    SignatureStatus = "no consultada"
                    Signer = ""
                    SignatureError = ""
                }
            }
            $status = "parcial"
        }
        catch {
            $errors += "Inventario alternativo de procesos: $(Protect-SensitiveText -Text $_.Exception.Message)"
        }
    }
    return [PSCustomObject]@{ Processes = $processes; Status = $status; Count = $processes.Count; Errors = $errors }
}

function Set-P3ProcessSignatureEvidence {
    param(
        [hashtable]$Processes,
        [int[]]$ProcessIds
    )

    $signatureCache = @{}
    foreach ($processId in @($ProcessIds | Select-Object -Unique)) {
        if (-not $Processes.ContainsKey($processId)) { continue }
        $process = $Processes[$processId]
        if ([string]::IsNullOrWhiteSpace([string]$process.Path)) {
            $process.SignatureStatus = "no disponible"
            continue
        }
        $pathKey = [string]$process.Path
        if (-not $signatureCache.ContainsKey($pathKey)) {
            try {
                $signature = Get-AuthenticodeSignature -LiteralPath $pathKey -ErrorAction Stop
                $signatureCache[$pathKey] = [PSCustomObject]@{
                    Status = [string]$signature.Status
                    Signer = if ($null -ne $signature.SignerCertificate) { [string]$signature.SignerCertificate.Subject } else { "" }
                    Error = ""
                }
            }
            catch {
                $signatureCache[$pathKey] = [PSCustomObject]@{
                    Status = "error"
                    Signer = ""
                    Error = Protect-SensitiveText -Text $_.Exception.Message
                }
            }
        }
        $process.SignatureStatus = $signatureCache[$pathKey].Status
        $process.Signer = $signatureCache[$pathKey].Signer
        $process.SignatureError = $signatureCache[$pathKey].Error
    }
}

function Get-P3FirewallInventory {
    $profiles = @()
    $rules = @()
    $sources = @()
    $errors = @()
    $profileStatus = "no compatible"
    $ruleStatus = "no compatible"
    if ($null -eq (Get-Command -Name Get-NetFirewallProfile -ErrorAction SilentlyContinue)) {
        $sources += [PSCustomObject]@{ Source = "Perfiles de Firewall (ActiveStore)"; Status = "no compatible"; Count = 0; Detail = "Get-NetFirewallProfile no esta disponible." }
    }
    else {
        try {
            $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop |
                Select-Object -Property Name, Enabled, DefaultInboundAction, DefaultOutboundAction, PolicyStoreSourceType)
            $profileStatus = "analizada"
            $sources += [PSCustomObject]@{ Source = "Perfiles de Firewall (ActiveStore)"; Status = $profileStatus; Count = $profiles.Count; Detail = "Estado efectivo combinado disponible." }
        }
        catch {
            $profileStatus = "error"
            $message = Protect-SensitiveText -Text $_.Exception.Message
            $errors += $message
            $sources += [PSCustomObject]@{ Source = "Perfiles de Firewall (ActiveStore)"; Status = $profileStatus; Count = 0; Detail = $message }
        }
    }
    if ($null -eq (Get-Command -Name Get-NetFirewallRule -ErrorAction SilentlyContinue)) {
        $sources += [PSCustomObject]@{ Source = "Reglas de Firewall (ActiveStore)"; Status = "no compatible"; Count = 0; Detail = "Get-NetFirewallRule no esta disponible." }
    }
    else {
        try {
            $ruleRows = @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop | Select-Object -First 500)
            $ruleStatus = "analizada"
            foreach ($rule in $ruleRows) {
                $applicationFilters = @()
                $portFilters = @()
                $addressFilters = @()
                $filterStatus = "analizada"
                try {
                    $applicationFilters = @(Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop)
                    $portFilters = @(Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop)
                    $addressFilters = @(Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop)
                }
                catch {
                    $filterStatus = "error"
                    $errors += "Filtros para '$($rule.DisplayName)': $(Protect-SensitiveText -Text $_.Exception.Message)"
                }
                $rules += ConvertTo-P3FirewallRuleRecord -Rule $rule `
                    -ApplicationFilters $applicationFilters -PortFilters $portFilters `
                    -AddressFilters $addressFilters -FilterStatus $filterStatus
            }
            $detail = if ($ruleRows.Count -ge 500) { "Limite de 500 reglas; inventario potencialmente truncado." } else { "Reglas efectivas combinadas." }
            if ($ruleRows.Count -ge 500) { $ruleStatus = "parcial" }
            $sources += [PSCustomObject]@{ Source = "Reglas de Firewall (ActiveStore)"; Status = $ruleStatus; Count = $rules.Count; Detail = $detail }
        }
        catch {
            $ruleStatus = "error"
            $message = Protect-SensitiveText -Text $_.Exception.Message
            $errors += $message
            $sources += [PSCustomObject]@{ Source = "Reglas de Firewall (ActiveStore)"; Status = $ruleStatus; Count = 0; Detail = $message }
        }
    }
    $status = if ($profileStatus -eq "error" -or $ruleStatus -eq "error") {
        "error"
    }
    elseif ($profileStatus -ne "analizada" -or $ruleStatus -ne "analizada") {
        "parcial/no disponible"
    }
    elseif (@($rules | Where-Object { $_.FilterStatus -eq "error" }).Count -gt 0) {
        "parcial"
    }
    else {
        "analizada"
    }
    return [PSCustomObject]@{
        Status = $status
        Profiles = $profiles
        Rules = $rules
        Sources = $sources
        Errors = $errors
    }
}

function Get-P3NetworkInventory {
    $sources = @()
    $tcpEndpoints = @()
    $udpEndpoints = @()
    $dnsEntries = @()
    $hostsEntries = @()
    $proxyItems = @()
    $routes = @()
    $errors = @()
    $processInventory = Get-P3ProcessInventory
    $sources += [PSCustomObject]@{
        Source = "Procesos propietarios"
        Status = $processInventory.Status
        Count = $processInventory.Count
        Detail = @($processInventory.Errors) -join "; "
    }

    foreach ($protocol in @("TCP","UDP")) {
        $commandName = if ($protocol -eq "TCP") { "Get-NetTCPConnection" } else { "Get-NetUDPEndpoint" }
        if ($null -eq (Get-Command -Name $commandName -ErrorAction SilentlyContinue)) {
            $sources += [PSCustomObject]@{ Source = "$protocol local"; Status = "no compatible"; Count = 0; Detail = "$commandName no esta disponible." }
            continue
        }
        try {
            if ($protocol -eq "TCP") {
                $rows = @(Get-NetTCPConnection -State Listen,Established -ErrorAction Stop | Select-Object -First 2500)
                foreach ($row in $rows) {
                    $state = ConvertTo-P3TcpState -State ([string]$row.State)
                    $remoteAddress = if ($state -eq "Escuchando") { "" } else { [string]$row.RemoteAddress }
                    $remotePort = if ($state -eq "Escuchando") { 0 } else { [int]$row.RemotePort }
                    $tcpEndpoints += ConvertTo-P3EndpointRecord -Protocol "TCP" -State $state `
                        -LocalAddress ([string]$row.LocalAddress) -LocalPort ([int]$row.LocalPort) `
                        -RemoteAddress $remoteAddress -RemotePort $remotePort `
                        -ProcessId ([int]$row.OwningProcess) -Processes $processInventory.Processes
                }
            }
            else {
                $rows = @(Get-NetUDPEndpoint -ErrorAction Stop | Select-Object -First 2500)
                foreach ($row in $rows) {
                    $udpEndpoints += ConvertTo-P3EndpointRecord -Protocol "UDP" -State "Endpoint UDP (sin sesion remota)" `
                        -LocalAddress ([string]$row.LocalAddress) -LocalPort ([int]$row.LocalPort) `
                        -RemoteAddress "" -RemotePort 0 -ProcessId ([int]$row.OwningProcess) `
                        -Processes $processInventory.Processes
                }
            }
            $truncated = $rows.Count -ge 2500
            $status = if ($truncated) { "parcial" } else { "analizada" }
            $detail = if ($protocol -eq "TCP") { "Estados Listen y Established." } else { "Los endpoints UDP no implican una conexion persistente." }
            if ($truncated) { $detail += " Limite de 2500 endpoints; inventario potencialmente truncado." }
            $sources += [PSCustomObject]@{ Source = "$protocol local"; Status = $status; Count = $rows.Count; Detail = $detail }
        }
        catch {
            $message = Protect-SensitiveText -Text $_.Exception.Message
            $errors += $message
            $sources += [PSCustomObject]@{ Source = "$protocol local"; Status = "error"; Count = 0; Detail = $message }
        }
    }

    $allEndpoints = @($tcpEndpoints) + @($udpEndpoints)
    $endpointProcessIds = @($allEndpoints | ForEach-Object { [int]$_.ProcessId })
    Set-P3ProcessSignatureEvidence -Processes $processInventory.Processes -ProcessIds $endpointProcessIds
    foreach ($endpoint in $allEndpoints) {
        if ($processInventory.Processes.ContainsKey([int]$endpoint.ProcessId)) {
            $process = $processInventory.Processes[[int]$endpoint.ProcessId]
            $endpoint.SignatureStatus = $process.SignatureStatus
            $endpoint.Signer = $process.Signer
        }
    }

    if ($null -eq (Get-Command -Name Get-DnsClientCache -ErrorAction SilentlyContinue)) {
        $sources += [PSCustomObject]@{ Source = "Cache DNS"; Status = "no compatible"; Count = 0; Detail = "Get-DnsClientCache no esta disponible." }
    }
    else {
        try {
            $dnsRows = @(Get-DnsClientCache -ErrorAction Stop | Select-Object -First 500)
            foreach ($row in $dnsRows) {
                $classification = Get-P3AddressClassification -Address ([string]$row.Data)
                $dnsEntries += [PSCustomObject]@{
                    HostName = [string]$row.Entry
                    RecordName = [string]$row.Name
                    RecordType = [string]$row.Type
                    Data = [string]$row.Data
                    AddressClass = if ($classification.Class -eq "no valida") { "no aplica" } else { $classification.Class }
                    TimeToLive = [string]$row.TimeToLive
                }
            }
            $status = if ($dnsRows.Count -ge 500) { "parcial" } else { "analizada" }
            $detail = if ($dnsRows.Count -ge 500) { "Limite de 500 registros; inventario potencialmente truncado." } else { "Cache DNS local consultada." }
            $sources += [PSCustomObject]@{ Source = "Cache DNS"; Status = $status; Count = $dnsRows.Count; Detail = $detail }
        }
        catch {
            $message = Protect-SensitiveText -Text $_.Exception.Message
            $errors += $message
            $sources += [PSCustomObject]@{ Source = "Cache DNS"; Status = "error"; Count = 0; Detail = $message }
        }
    }

    $hostsPath = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"
    try {
        $hostsLines = @(Get-Content -LiteralPath $hostsPath -TotalCount 5001 -ErrorAction Stop)
        $hostsTruncated = $hostsLines.Count -gt 5000
        if ($hostsTruncated) { $hostsLines = @($hostsLines | Select-Object -First 5000) }
        $hostsEntries = @(ConvertFrom-P3HostsLines -Lines $hostsLines)
        $hostsStatus = if ($hostsTruncated) { "parcial" } else { "analizada" }
        $hostsDetail = if ($hostsTruncated) { "$hostsPath; limite de 5000 lineas." } else { $hostsPath }
        $sources += [PSCustomObject]@{ Source = "Archivo HOSTS"; Status = $hostsStatus; Count = $hostsEntries.Count; Detail = $hostsDetail }
    }
    catch {
        $message = Protect-SensitiveText -Text $_.Exception.Message
        $errors += $message
        $sources += [PSCustomObject]@{ Source = "Archivo HOSTS"; Status = "error"; Count = 0; Detail = $message }
    }

    try {
        $userProxyPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        $userProxy = Get-ItemProperty -LiteralPath $userProxyPath -ErrorAction Stop
        $proxyItems += [PSCustomObject]@{
            Source = "Proxy de usuario (Internet Settings)"
            Status = "analizada"
            Enabled = [string]$userProxy.ProxyEnable
            Server = Protect-SensitiveText -Text ([string]$userProxy.ProxyServer)
            AutoConfigUrl = Protect-SensitiveText -Text ([string]$userProxy.AutoConfigURL)
            AutoDetect = [string]$userProxy.AutoDetect
            BypassList = Protect-SensitiveText -Text ([string]$userProxy.ProxyOverride)
            Detail = ""
        }
        $sources += [PSCustomObject]@{ Source = "Proxy de usuario"; Status = "analizada"; Count = 1; Detail = $userProxyPath }
    }
    catch {
        $message = Protect-SensitiveText -Text $_.Exception.Message
        $errors += $message
        $proxyItems += [PSCustomObject]@{ Source = "Proxy de usuario (Internet Settings)"; Status = "error"; Enabled = ""; Server = ""; AutoConfigUrl = ""; AutoDetect = ""; BypassList = ""; Detail = $message }
        $sources += [PSCustomObject]@{ Source = "Proxy de usuario"; Status = "error"; Count = 0; Detail = $message }
    }
    $netshPath = Join-Path $env:SystemRoot "System32\netsh.exe"
    if (-not (Test-Path -LiteralPath $netshPath -PathType Leaf)) {
        $sources += [PSCustomObject]@{ Source = "Proxy WinHTTP"; Status = "no compatible"; Count = 0; Detail = "netsh.exe no esta disponible." }
    }
    else {
        try {
            $winHttpOutput = @(& $netshPath winhttp show proxy 2>&1)
            if ($LASTEXITCODE -ne 0) { throw "netsh winhttp devolvio codigo $LASTEXITCODE." }
            $detail = Protect-SensitiveText -Text ($winHttpOutput -join " ")
            $proxyItems += [PSCustomObject]@{
                Source = "Proxy del sistema (WinHTTP)"
                Status = "analizada"
                Enabled = "configuracion mostrada"
                Server = ""
                AutoConfigUrl = ""
                AutoDetect = ""
                BypassList = ""
                Detail = $detail
            }
            $sources += [PSCustomObject]@{ Source = "Proxy WinHTTP"; Status = "analizada"; Count = 1; Detail = "Configuracion de solo lectura." }
        }
        catch {
            $message = Protect-SensitiveText -Text $_.Exception.Message
            $errors += $message
            $proxyItems += [PSCustomObject]@{ Source = "Proxy del sistema (WinHTTP)"; Status = "error"; Enabled = ""; Server = ""; AutoConfigUrl = ""; AutoDetect = ""; BypassList = ""; Detail = $message }
            $sources += [PSCustomObject]@{ Source = "Proxy WinHTTP"; Status = "error"; Count = 0; Detail = $message }
        }
    }

    if ($null -eq (Get-Command -Name Get-NetRoute -ErrorAction SilentlyContinue)) {
        $sources += [PSCustomObject]@{ Source = "Rutas locales"; Status = "no compatible"; Count = 0; Detail = "Get-NetRoute no esta disponible." }
    }
    else {
        try {
            $routeRows = @(Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop | Select-Object -First 500)
            foreach ($row in $routeRows) {
                $nextHop = Get-P3AddressClassification -Address ([string]$row.NextHop)
                $routes += [PSCustomObject]@{
                    DestinationPrefix = [string]$row.DestinationPrefix
                    NextHop = [string]$row.NextHop
                    NextHopClass = $nextHop.Class
                    InterfaceAlias = [string]$row.InterfaceAlias
                    InterfaceIndex = [string]$row.InterfaceIndex
                    RouteMetric = [string]$row.RouteMetric
                    Protocol = [string]$row.Protocol
                    PolicyStore = [string]$row.PolicyStore
                }
            }
            $status = if ($routeRows.Count -ge 500) { "parcial" } else { "analizada" }
            $detail = if ($routeRows.Count -ge 500) { "Limite de 500 rutas; inventario potencialmente truncado." } else { "Tabla de rutas activa local." }
            $sources += [PSCustomObject]@{ Source = "Rutas locales"; Status = $status; Count = $routeRows.Count; Detail = $detail }
        }
        catch {
            $message = Protect-SensitiveText -Text $_.Exception.Message
            $errors += $message
            $sources += [PSCustomObject]@{ Source = "Rutas locales"; Status = "error"; Count = 0; Detail = $message }
        }
    }

    $firewall = Get-P3FirewallInventory
    $sources += $firewall.Sources
    $errors += $firewall.Errors
    $incomplete = @($sources | Where-Object { $_.Status -in @("error","no compatible","parcial","parcial/no disponible") }).Count -gt 0
    return [PSCustomObject]@{
        CollectedAt = (Get-Date).ToString("o")
        Status = if ($incomplete) { "parcial" } else { "analizada" }
        Limits = [PSCustomObject]@{
            TcpEndpoints = 2500; UdpEndpoints = 2500; DnsEntries = 500; Routes = 500; FirewallRules = 500
        }
        Sources = $sources
        Errors = $errors
        Processes = [PSCustomObject]@{
            Status = $processInventory.Status; Count = $processInventory.Count
        }
        TcpEndpoints = $tcpEndpoints
        UdpEndpoints = $udpEndpoints
        DnsEntries = $dnsEntries
        HostsEntries = $hostsEntries
        Proxies = $proxyItems
        Routes = $routes
        Firewall = $firewall
        Scoring = "Los puertos conocidos son contexto, no generan puntos por si solos."
    }
}
