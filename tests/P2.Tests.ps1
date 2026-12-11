$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root "modulo0_p1.ps1")
. (Join-Path $root "modulo0_p2.ps1")

function Get-AuthenticodeSignature {
    [CmdletBinding()]
    param([string]$LiteralPath)
    if ($LiteralPath -like "*SignedFixture.ps1") {
        return [PSCustomObject]@{
            Status = "Valid"
            SignerCertificate = [PSCustomObject]@{ Subject = "CN=Fixture Publisher" }
        }
    }
    return [PSCustomObject]@{ Status = "NotSigned"; SignerCertificate = $null }
}

$temp = Join-Path ([IO.Path]::GetTempPath()) ("SecurityAnalyzer-P2-" + [Guid]::NewGuid())
New-Item -ItemType Directory -Path $temp | Out-Null
try {
    $unsignedPath = Join-Path $temp "Unsigned Fixture.ps1"
    $signedPath = Join-Path $temp "SignedFixture.ps1"
    "Write-Output 'fixture only'" | Set-Content -LiteralPath $unsignedPath -Encoding UTF8
    "Write-Output 'fixture only'" | Set-Content -LiteralPath $signedPath -Encoding UTF8

    $unquoted = Get-P2CommandEvidence -Command "$unsignedPath -Mode check"
    if (-not $unquoted.UnquotedPathWithSpaces) { throw "No se detecto el ImagePath sin comillas con espacios." }
    if ($unquoted.Target -ne $unsignedPath -or $unquoted.Arguments -ne "-Mode check") {
        throw "No se separaron la ruta ejecutable y los argumentos."
    }
    if ($unquoted.SignatureStatus -ne "NotSigned" -or $unquoted.HashStatus -ne "analizada" -or $unquoted.SHA256.Length -ne 64) {
        throw "No se conservaron firma y hash del archivo fixture sin ejecutar."
    }
    $quoted = Get-P2CommandEvidence -Command "`"$signedPath`" -Mode check"
    if ($quoted.UnquotedPathWithSpaces -or $quoted.SignatureStatus -ne "Valid" -or $quoted.Signer -ne "CN=Fixture Publisher") {
        throw "La ruta entrecomillada o el editor fixture se evaluaron incorrectamente."
    }
    if ($quoted.FileAcl.Status -ne "analizada" -or $quoted.FileAcl.Rules.Count -eq 0) {
        throw "No se recogieron ACL del archivo de fixture."
    }
    $encodedEvidence = Get-P2CommandEvidence -Command "powershell.exe -EncodedCommand ZgA="
    if ($encodedEvidence.Command -match "ZgA=" -or $encodedEvidence.Arguments -match "ZgA=") {
        throw "Un payload PowerShell codificado quedo expuesto en la evidencia P2."
    }

    $exceptionFile = Join-Path $temp "exceptions.json"
    [PSCustomObject]@{
        exceptions = @(
            [PSCustomObject]@{
                scope = "service"
                match = "FixtureService"
                reason = "Servicio de prueba documentado"
                createdAt = "2026-01-01"
                expiresAt = "2099-01-01"
            }
        )
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $exceptionFile -Encoding UTF8
    $policy = Get-P2ExceptionPolicy -Path $exceptionFile
    if ($policy.Status -ne "cargadas") { throw "No se cargo la politica local de excepciones." }
    if (-not (Get-P2ExceptionMatch -Policy $policy -Scope "service" -Name "fixtureservice" -Origin "Win32_Service\FixtureService")) {
        throw "La excepcion exacta por nombre no se pudo resolver."
    }
    if (Get-P2ExceptionMatch -Policy $policy -Scope "service" -Name "OtherFixtureService" -Origin "Win32_Service\OtherFixtureService") {
        throw "Una excepcion coincidida parcialmente se aplico indebidamente."
    }

    $scmFilter = [PSCustomObject]@{ Name = "SCM Event Log Filter"; Query = "SELECT * FROM Win32_Service"; EventNamespace = "root\cimv2" }
    $scmConsumer = [PSCustomObject]@{
        Name = "SCM Event Log Consumer"
        CimClass = [PSCustomObject]@{ CimClassName = "NTEventLogEventConsumer" }
        CommandLineTemplate = ""
        ScriptText = ""
    }
    $scmBinding = [PSCustomObject]@{
        Filter = '__EventFilter.Name="SCM Event Log Filter"'
        Consumer = '__EventConsumer.Name="SCM Event Log Consumer"'
    }
    $baseline = Get-P2WmiAssessment -Filters @($scmFilter) -Consumers @($scmConsumer) -Bindings @($scmBinding)
    if (-not $baseline.IsKnownBaseline -or $baseline.ScoreEligible) {
        throw "La suscripcion SCM de baseline no se reconocio correctamente."
    }

    $unboundConsumer = [PSCustomObject]@{
        Name = "KnownManagementConsumer"
        CimClass = [PSCustomObject]@{ CimClassName = "ActiveScriptEventConsumer" }
        ScriptText = "Set-ItemProperty -Path HKCU:\Fixture"
    }
    $baselineWithExtra = Get-P2WmiAssessment -Filters @($scmFilter) `
        -Consumers @($scmConsumer, $unboundConsumer) -Bindings @($scmBinding)
    if (-not $baselineWithExtra.HasKnownBaseline -or $baselineWithExtra.ScoreEligible) {
        throw "Un elemento adicional no se comparo con la baseline ni quedo libre de puntuacion por cantidad."
    }
    $unbound = Get-P2WmiAssessment -Filters @() -Consumers @($unboundConsumer) -Bindings @()
    if ($unbound.ScoreEligible -or $unbound.Consumers[0].BoundFilters.Count -ne 0) {
        throw "Un consumidor WMI no vinculado genero un puntaje."
    }
    $boundConsumer = [PSCustomObject]@{
        Name = "FixtureCommandConsumer"
        CimClass = [PSCustomObject]@{ CimClassName = "CommandLineEventConsumer" }
        ExecutablePath = $unsignedPath
        CommandLineTemplate = ""
        ScriptText = ""
    }
    $fixtureFilter = [PSCustomObject]@{ Name = "FixtureFilter"; Query = "SELECT * FROM Win32_ProcessStartTrace"; EventNamespace = "root\cimv2" }
    $fixtureBinding = [PSCustomObject]@{
        Filter = '__EventFilter.Name="FixtureFilter"'
        Consumer = '__EventConsumer.Name="FixtureCommandConsumer"'
    }
    $linked = Get-P2WmiAssessment -Filters @($fixtureFilter) -Consumers @($boundConsumer) -Bindings @($fixtureBinding)
    if (-not $linked.ScoreEligible -or $linked.ScoreableConsumers[0].BoundFilters -notcontains "FixtureFilter") {
        throw "El consumidor WMI vinculado con objetivo unsigned/escribible no se identifico."
    }

    function Get-P2RegistryKeyValues {
        param(
            [Microsoft.Win32.RegistryHive]$Hive,
            [Microsoft.Win32.RegistryView]$View,
            [string]$Path,
            [string[]]$ValueNames
        )
        if ($Path -match '\\InprocServer32$') {
            return [PSCustomObject]@{
                Status = "analizada"
                Error = ""
                Entries = @([PSCustomObject]@{ ValueName = "(Default)"; Value = $signedPath })
            }
        }
        return [PSCustomObject]@{ Status = "no existe"; Error = ""; Entries = @() }
    }
    $comServer = Get-P2ComServerPath -Clsid "{12345678-1234-1234-1234-123456789ABC}" `
        -View ([Microsoft.Win32.RegistryView]::Registry64)
    if ($comServer -ne $signedPath) { throw "No se resolvio el servidor COM desde el registro fixture." }

    function Get-BitsTransfer {
        [CmdletBinding()]
        param([switch]$AllUsers)
        [PSCustomObject]@{
            DisplayName = "Fixture BITS download"
            JobId = "fixture-job-id"
            OwnerAccount = "fixture-user"
            JobState = "Suspended"
            Description = "Fixture only"
            FileList = @([PSCustomObject]@{
                RemoteName = "https://example.invalid/fixture.bin"
                LocalName = $signedPath
            })
        }
    }
    $bitsFixture = Get-P2BitsInventory
    if ($bitsFixture.Status -ne "analizada" -or $bitsFixture.Entries.Count -ne 1 -or
        $bitsFixture.Entries[0].RemoteName -ne "https://example.invalid/fixture.bin") {
        throw "El inventario BITS no proceso correctamente el fixture de trabajo."
    }

    $reportDir = Join-Path $temp "report"
    New-Item -ItemType Directory -Path $reportDir | Out-Null
    @("SCORE=0", "ALERTAS=0") | Set-Content (Join-Path $reportDir "score.txt")
    "Fixture modulo 1" | Set-Content (Join-Path $reportDir "modulo1_base.txt")
    "Fixture modulo 2" | Set-Content (Join-Path $reportDir "modulo2_profundo.txt")
    "API Key no configurada" | Set-Content (Join-Path $reportDir "modulo3_virustotal.txt")
    "VIRUSTOTAL: NO EJECUTADO (sin API Key)" | Set-Content (Join-Path $reportDir "virustotal_resultados.txt")
    @() | Set-Content (Join-Path $reportDir "hallazgos.jsonl") -Encoding UTF8
    $acl = Get-P2AclWriteAssessment -Path $temp
    $p2Document = [PSCustomObject]@{
        CollectedAt = (Get-Date).ToString("o")
        Status = "analizada"
        Exceptions = $policy
        Services = [PSCustomObject]@{
            Status = "analizada"
            Items = @([PSCustomObject]@{
                Name = "FixtureService"; DisplayName = "Fixture service"; State = "Running"; StartMode = "Auto"
                Account = "LocalSystem"; ProcessId = 42; Command = $unsignedPath; Arguments = "-Mode check"
                Target = $unsignedPath; PathStatus = "existe"; PathError = ""; SignatureStatus = "NotSigned"
                Signer = ""; SHA256 = $unquoted.SHA256; HashStatus = "analizada"; HashError = ""
                FileAcl = $unquoted.FileAcl; DirectoryAcl = $unquoted.DirectoryAcl
                PotentiallyWritable = $unquoted.PotentiallyWritable; UnquotedPathWithSpaces = $true
                RelatedEvents = @([PSCustomObject]@{ Timestamp = "2026-12-11T12:00:00"; EventId = 7045; Summary = "<b>fixture-xss</b>" })
                Exception = $policy.Entries[0]
            })
            UnmatchedChangeEvents = @()
        }
        Drivers = [PSCustomObject]@{ Status = "analizada"; Items = @() }
        Autoruns = [PSCustomObject]@{
            Status = "analizada"
            Sources = @([PSCustomObject]@{ Source = "HKCU\Run"; Status = "analizada"; Detail = "fixture" })
            Items = @([PSCustomObject]@{
                Scope = "autorun"; Name = "FixtureRun"; Origin = "HKCU\Run"; UserContext = "fixture-user"
                Command = "`"$signedPath`""; Arguments = ""; Target = $signedPath; ReferencedTarget = ""
                PathStatus = "existe"; PathError = ""; Exists = $true; SignatureStatus = "Valid"
                Signer = "CN=Fixture Publisher"; SHA256 = $quoted.SHA256; HashStatus = "analizada"; HashError = ""
                PotentiallyWritable = $false; UnquotedPathWithSpaces = $false; FileAcl = $quoted.FileAcl
                DirectoryAcl = $acl; Exception = $null; RegistrationValue = ""
            })
        }
        Bits = [PSCustomObject]@{ Status = "analizada"; Error = ""; Items = @() }
        Wmi = [PSCustomObject]@{
            Status = "requiere revision"
            Baseline = "Se reconoce el trio SCM."
            Sources = @([PSCustomObject]@{ Source = "__EventConsumer"; Status = "analizada"; Count = 1; Error = "" })
            Filters = @($fixtureFilter)
            Consumers = @([PSCustomObject]@{
                Name = "FixtureCommandConsumer"; Type = "CommandLineEventConsumer"; ScriptTextPresent = $false
                ScriptTextLength = 0; ScriptTextSummary = ""; ScriptSHA256 = ""; BoundFilters = @("FixtureFilter")
                Command = $unsignedPath; Arguments = ""; HostTarget = $unsignedPath; Target = $unsignedPath
                SignatureStatus = "NotSigned"; Signer = ""; SHA256 = $unquoted.SHA256
                HashStatus = "analizada"; HashError = ""; ReviewReasons = @("Objetivo bajo revisión.")
                Exception = $null
            })
            Bindings = @($fixtureBinding)
        }
        Tasks = [PSCustomObject]@{
            Status = "analizada"; TotalTasks = 1; TotalActions = 2; ScoredActions = 1
            Items = @(
                [PSCustomObject]@{
                    Name = "Fixture scored task"; Scored = $false; State = "Ready"; Frequency = "Diaria"
                    LastRun = "Nunca"; NextRun = "Manana"; Execute = $signedPath; Arguments = "-BenignActionShouldStayHidden"
                    Target = $signedPath; SignatureStatus = "Valid"; Signer = "CN=Fixture Publisher"
                    SHA256 = $quoted.SHA256; ScoreReasons = @(); Exception = $null
                },
                [PSCustomObject]@{
                    Name = "Fixture scored task"; Scored = $true; State = "Ready"; Frequency = "Cada minuto"
                    LastRun = "Hoy"; NextRun = "Manana"; Execute = "powershell.exe"; Arguments = $encodedEvidence.Arguments
                    Target = $unsignedPath; SignatureStatus = "NotSigned"; Signer = ""
                    SHA256 = $unquoted.SHA256; ScoreReasons = @("Argumentos codificados."); Exception = $null
                }
            )
        }
        Events = [PSCustomObject]@{ WindowDays = 7; RelatedServiceChanges = @() }
    }
    $p2Document | ConvertTo-Json -Depth 12 | Set-Content (Join-Path $reportDir "persistencia_p2.json") -Encoding UTF8

    $htmlPath = Join-Path $reportDir "reporte.html"
    & (Join-Path $root "modulo4_html.ps1") -OutDir $reportDir `
        -ScoreFile (Join-Path $reportDir "score.txt") -HtmlOut $htmlPath
    $html = Get-Content -LiteralPath $htmlPath -Raw
    foreach ($expected in @(
        "Persistencia y autoarranque",
        "Servicios y eventos de cambios",
        "FixtureService",
        "7045",
        "Registro y carpetas Startup",
        "Firma / editor / hash",
        "Consumidores, relaciones y evidencia",
        "WMI es una tecnologia",
        "FixtureCommandConsumer",
        "Acciones de tareas con puntuacion",
        "Fixture scored task",
        "Motivo puntuado",
        "Excepciones locales"
    )) {
        if ($html -notmatch [regex]::Escape($expected)) { throw "El reporte P2 no muestra el dato esperado: $expected" }
    }
    if ($html -match "BenignActionShouldStayHidden") { throw "El HTML mostro una accion que no sumo puntos." }
    if ($html -match "ZgA=" -or $html -notmatch "-EncodedCommand \[REDACTED\]") {
        throw "El HTML no redacto el payload codificado conservando su indicador."
    }
    if ($html -match "<b>fixture-xss</b>" -or $html -notmatch "&lt;b&gt;fixture-xss&lt;/b&gt;") {
        throw "El resumen de un evento se inserto en HTML sin codificar."
    }
    if ($html -notmatch "Las excepciones.*no ocultan") { throw "El HTML no aclara que las excepciones no suprimen hallazgos." }

    Write-Host "P2 service/driver/autorun/WMI/task fixtures and HTML checks OK"
} finally {
    Remove-Item -LiteralPath $temp -Recurse -Force
}
