$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root "modulo0_p1.ps1")
. (Join-Path $root "modulo0_p2.ps1")
. (Join-Path $root "modulo0_p3.ps1")

$addressFixtures = @(
    @{ Address = "10.1.2.3"; Class = "privada"; Public = $false },
    @{ Address = "172.31.255.255"; Class = "privada"; Public = $false },
    @{ Address = "172.32.0.1"; Class = "publica"; Public = $true },
    @{ Address = "127.0.0.1"; Class = "loopback"; Public = $false },
    @{ Address = "169.254.1.1"; Class = "link-local"; Public = $false },
    @{ Address = "100.64.0.1"; Class = "reservada/compartida"; Public = $false },
    @{ Address = "192.0.0.8"; Class = "reservada"; Public = $false },
    @{ Address = "192.0.0.9"; Class = "publica"; Public = $true },
    @{ Address = "192.0.2.10"; Class = "reservada/documentacion"; Public = $false },
    @{ Address = "8.8.8.8"; Class = "publica"; Public = $true },
    @{ Address = "::1"; Class = "loopback"; Public = $false },
    @{ Address = "fd00::1"; Class = "privada"; Public = $false },
    @{ Address = "fe80::1"; Class = "link-local"; Public = $false },
    @{ Address = "ff02::1"; Class = "reservada/multicast"; Public = $false },
    @{ Address = "2001:db8::1"; Class = "reservada/especial"; Public = $false },
    @{ Address = "2001:4860:4860::8888"; Class = "publica"; Public = $true },
    @{ Address = "::ffff:192.168.1.10"; Class = "privada"; Public = $false }
)
foreach ($fixture in $addressFixtures) {
    $result = Get-P3AddressClassification -Address $fixture.Address
    if ($result.Class -ne $fixture.Class -or $result.IsPublic -ne $fixture.Public) {
        throw "Clasificacion incorrecta de $($fixture.Address): $($result.Class)."
    }
}
if ((Get-P3AddressClassification -Address "not-an-ip").Class -ne "no valida") {
    throw "Una direccion invalida no se marco como tal."
}

$processMap = @{
    21 = [PSCustomObject]@{
        Name = "FixtureProcess"; Path = "C:\Fixture\fixture.exe"; PathStatus = "existe"
        SignatureStatus = "Valid"; Signer = "CN=Fixture"
    }
}
$tcpFixture = ConvertTo-P3EndpointRecord -Protocol "TCP" -State "Establecida" `
    -LocalAddress "192.168.1.10" -LocalPort 51515 -RemoteAddress "2001:4860:4860::8888" `
    -RemotePort 443 -ProcessId 21 -Processes $processMap
if ($tcpFixture.ProcessName -ne "FixtureProcess" -or $tcpFixture.RemoteFamily -ne "IPv6" -or
    $tcpFixture.RemoteScope -ne "publica" -or $tcpFixture.RemotePort -ne 443) {
    throw "No se enriquecio correctamente el endpoint TCP IPv6 con proceso y destino."
}
$listener = ConvertTo-P3EndpointRecord -Protocol "TCP" -State (ConvertTo-P3TcpState -State "Listen") `
    -LocalAddress "::" -LocalPort 443 -RemoteAddress "" -RemotePort 0 `
    -ProcessId 21 -Processes $processMap
if ($listener.State -ne "Escuchando" -or $listener.RemoteAddress -ne "" -or $listener.LocalFamily -ne "IPv6") {
    throw "No se clasifico correctamente un socket TCP IPv6 en escucha."
}
$unknownProcess = ConvertTo-P3EndpointRecord -Protocol "UDP" -State "Endpoint UDP" `
    -LocalAddress "0.0.0.0" -LocalPort 53 -RemoteAddress "" -RemotePort 0 `
    -ProcessId 404 -Processes $processMap
if ($unknownProcess.ProcessName -ne "Desconocido" -or $unknownProcess.PathStatus -ne "no disponible") {
    throw "Un PID sin ruta accesible no se conservo como dato incompleto."
}

$hosts = @(ConvertFrom-P3HostsLines -Lines @(
    "# comentario",
    "127.0.0.1 localhost # local",
    "203.0.113.9 ejemplo.invalid alias.invalid",
    "linea invalida"
))
if ($hosts.Count -ne 2 -or $hosts[1].Address -ne "203.0.113.9" -or
    $hosts[1].Hostnames.Count -ne 2 -or $hosts[1].Class -ne "reservada/documentacion") {
    throw "El parser de HOSTS no separo direcciones, alias y comentarios."
}

$firewallRule = ConvertTo-P3FirewallRuleRecord `
    -Rule ([PSCustomObject]@{
        DisplayName = "<script>fixture</script>"; Enabled = $true; Profile = "Domain"
        Direction = "Inbound"; Action = "Block"; PolicyStoreSource = "contoso.local"
        PolicyStoreSourceType = "GroupPolicy"
    }) `
    -ApplicationFilters @([PSCustomObject]@{ Program = "C:\Fixture\fixture.exe" }) `
    -PortFilters @([PSCustomObject]@{ Protocol = "TCP"; LocalPort = "443"; RemotePort = "Any" }) `
    -AddressFilters @([PSCustomObject]@{ LocalAddress = "Any"; RemoteAddress = "10.0.0.0/8" })
if ($firewallRule.Direction -ne "Inbound" -or $firewallRule.Action -ne "Block" -or
    $firewallRule.PolicyStoreSourceType -ne "GroupPolicy" -or $firewallRule.LocalPorts[0] -ne "443") {
    throw "No se conservaron los campos clave de la regla de Firewall."
}
$module1Text = Get-Content -LiteralPath (Join-Path $root "modulo1_base.bat") -Raw
$knownPortSection = [regex]::Match($module1Text, '(?s)set "PUERTOS_C2=.*?:: ---- REGISTRO ----').Value
if ([string]::IsNullOrWhiteSpace($knownPortSection) -or
    $knownPortSection -match '(?i)set /a SCORE\+=|set /a ALERTAS\+=' -or
    $knownPortSection -notmatch 'no se puntua sin proceso y estado') {
    throw "Los puertos conocidos siguen sumando puntos sin contexto de proceso y estado."
}

$temp = Join-Path ([IO.Path]::GetTempPath()) ("SecurityAnalyzer-P3-" + [Guid]::NewGuid())
New-Item -ItemType Directory -Path $temp | Out-Null
try {
    @("SCORE=0", "ALERTAS=0") | Set-Content (Join-Path $temp "score.txt")
    "Fixture modulo 1" | Set-Content (Join-Path $temp "modulo1_base.txt")
    "Fixture modulo 2" | Set-Content (Join-Path $temp "modulo2_profundo.txt")
    "API Key no configurada" | Set-Content (Join-Path $temp "modulo3_virustotal.txt")
    "VIRUSTOTAL: NO EJECUTADO (sin API Key)" | Set-Content (Join-Path $temp "virustotal_resultados.txt")
    [PSCustomObject]@{
        id = "p3-fixture-finding"; module = "M1"; category = "fixture"; title = "Fixture scored finding"
        severity = "media"; confidence = "media"; points = 5; timestamp = "2026-12-11T00:00:00Z"
        evidence = "Fixture evidence"; check_status = "hallazgo"; recommendation = "Review fixture"
    } | ConvertTo-Json -Compress | Set-Content (Join-Path $temp "hallazgos.jsonl") -Encoding UTF8
    $document = [PSCustomObject]@{
        Status = "parcial"
        Sources = @([PSCustomObject]@{ Source = "TCP local"; Status = "analizada"; Count = 1; Detail = "fixture" })
        TcpEndpoints = @($tcpFixture)
        UdpEndpoints = @($unknownProcess)
        DnsEntries = @([PSCustomObject]@{
            RecordName = "example.invalid"; RecordType = "A"; Data = "203.0.113.9"
            AddressClass = "reservada/documentacion"; TimeToLive = "00:01:00"
        })
        HostsEntries = $hosts
        Proxies = @([PSCustomObject]@{
            Source = "Proxy de usuario"; Status = "analizada"; Enabled = "1"
            Server = "proxy.example:8080"; AutoConfigUrl = ""; AutoDetect = "0"
            BypassList = "localhost"; Detail = ""
        })
        Routes = @([PSCustomObject]@{
            DestinationPrefix = "0.0.0.0/0"; NextHop = "192.168.1.1"; NextHopClass = "privada"
            InterfaceAlias = "Ethernet"; InterfaceIndex = "3"; RouteMetric = "25"; Protocol = "NetMgmt"; PolicyStore = "ActiveStore"
        })
        Firewall = [PSCustomObject]@{
            Status = "analizada"
            Profiles = @([PSCustomObject]@{
                Name = "Domain"; Enabled = $true; DefaultInboundAction = "Block"
                DefaultOutboundAction = "Allow"; PolicyStoreSourceType = "GroupPolicy"
            })
            Rules = @($firewallRule)
        }
    }
    $document | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $temp "red_p3.json") -Encoding UTF8
    $htmlPath = Join-Path $temp "reporte.html"
    & (Join-Path $root "modulo4_html.ps1") -OutDir $temp `
        -ScoreFile (Join-Path $temp "score.txt") -HtmlOut $htmlPath
    $html = Get-Content -LiteralPath $htmlPath -Raw
    foreach ($expected in @(
        "Red y superficie de exposici",
        "Conexiones TCP",
        "Endpoints UDP",
        "Cache DNS local",
        "Archivo HOSTS",
        "Proxies de usuario y sistema",
        "Rutas de red locales",
        "Firewall de Windows",
        "Fuentes y disponibilidad",
        "proceso propietario",
        "no escanea otros equipos",
        "data-tip=",
        "Estos puntos son una regla heuristica",
        "Fixture scored finding"
    )) {
        if ($html -notmatch [regex]::Escape($expected)) { throw "El reporte no muestra la informacion P3/ayuda esperada: $expected" }
    }
    if ($html -match "<script>fixture</script>" -or $html -notmatch "&lt;script&gt;fixture&lt;/script&gt;") {
        throw "El nombre dinamico de regla de Firewall no se codifico en HTML."
    }
    if ($html -notmatch "Fuente no disponible|parcial") {
        throw "El estado de cobertura parcial no aparece en el reporte."
    }

    Write-Host "P3 network classification, endpoint, HOSTS, firewall and HTML fixtures OK"
}
finally {
    Remove-Item -LiteralPath $temp -Recurse -Force
}
