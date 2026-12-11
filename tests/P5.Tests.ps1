$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root "modulo0_p1.ps1")
. (Join-Path $root "modulo0_p4.ps1")
. (Join-Path $root "modulo0_p5.ps1")
. (Join-Path $root "modulo0_vt.ps1")

$temp = Join-Path ([IO.Path]::GetTempPath()) ("SecurityAnalyzer-P5-" + [Guid]::NewGuid())
New-Item -ItemType Directory -Path $temp | Out-Null
try {
    $scanRoot = Join-Path $temp "scan"
    $outDir = Join-Path $temp "reports"
    New-Item -ItemType Directory -Path $scanRoot, $outDir | Out-Null
    [PSCustomObject]@{
        Status = "analizada"
        Services = [PSCustomObject]@{ Items = @() }
        Drivers = [PSCustomObject]@{ Items = @() }
        Autoruns = [PSCustomObject]@{ Items = @() }
        Tasks = [PSCustomObject]@{ Items = @() }
        Bits = [PSCustomObject]@{ Items = @() }
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $outDir "persistencia_p2.json") -Encoding UTF8

    $settings = [PSCustomObject]@{
        fileScanEnabled = $true; fileRoots = @($scanRoot); fileMaxFiles = 1
        fileMaxSeconds = 10; fileMaxDepth = 0; fileMaxSizeMB = 1
        fileAnalyzer = "none"; yaraExecutable = ""; yaraRulesFile = ""
    }
    $configuration = [PSCustomObject]@{ Settings = $settings }
    $disabledSettings = $settings.PSObject.Copy()
    $disabledSettings.fileScanEnabled = $false
    $disabledConfiguration = [PSCustomObject]@{ Settings = $disabledSettings }
    $disabled = Get-P5FileInventory -OutDir $outDir -ScriptRoot $root -Configuration $disabledConfiguration
    if ($disabled.Status -ne "omitida" -or $disabled.Items.Count -ne 0) {
        throw "Desactivar el inventario no produjo un resultado omitido sin archivos."
    }

    $fixtureBytes = New-Object byte[] 96
    [Array]::Copy([Text.Encoding]::ASCII.GetBytes("NoPE-P5-fixture"), $fixtureBytes, 15)
    $fixturePath = Join-Path $scanRoot "fixture.exe"
    [IO.File]::WriteAllBytes($fixturePath, $fixtureBytes)
    $inventory = Get-P5FileInventory -OutDir $outDir -ScriptRoot $root -Configuration $configuration
    if ($inventory.Items.Count -ne 1 -or $inventory.Items[0].Name -ne "fixture.exe") {
        throw "El escaneo limitado no incluyo exactamente el binario fixture."
    }
    $expectedHash = (Get-FileHash -LiteralPath $fixturePath -Algorithm SHA256).Hash
    if ($inventory.Items[0].SHA256 -ne $expectedHash -or $inventory.HashedCount -ne 1) {
        throw "El SHA256 del inventario no coincide con el fixture local."
    }
    if ($inventory.Items[0].Pe.Status -ne "no PE") {
        throw "Un archivo sin cabecera PE valida no se clasifico correctamente."
    }
    $validPeBytes = New-Object byte[] 512
    [Array]::Copy([Text.Encoding]::ASCII.GetBytes("MZ"), $validPeBytes, 2)
    [Array]::Copy([BitConverter]::GetBytes([int]0x80), 0, $validPeBytes, 0x3C, 4)
    [Array]::Copy([Text.Encoding]::ASCII.GetBytes("PE`0`0"), 0, $validPeBytes, 0x80, 4)
    [Array]::Copy([BitConverter]::GetBytes([UInt16]0x8664), 0, $validPeBytes, 0x84, 2)
    [Array]::Copy([BitConverter]::GetBytes([UInt16]3), 0, $validPeBytes, 0x86, 2)
    [Array]::Copy([BitConverter]::GetBytes([UInt16]0xF0), 0, $validPeBytes, 0x94, 2)
    [Array]::Copy([BitConverter]::GetBytes([UInt16]0x20B), 0, $validPeBytes, 0x98, 2)
    [Array]::Copy([BitConverter]::GetBytes([UInt16]3), 0, $validPeBytes, 0xDC, 2)
    $validPePath = Join-Path $scanRoot "valid-pe-fixture.exe"
    [IO.File]::WriteAllBytes($validPePath, $validPeBytes)
    $validPe = Get-P5PeMetadata -Path $validPePath
    if ($validPe.Status -ne "analizada" -or $validPe.Machine -ne "x64" -or
        $validPe.OptionalHeader -ne "PE32+" -or $validPe.Subsystem -ne "Windows CUI") {
        throw "El parser PE no interpreto correctamente una cabecera PE fixture."
    }
    if ($inventory.Limits.MaxFiles -ne 1 -or $inventory.Status -ne "parcial") {
        throw "No se reporto el limite de archivos alcanzado como cobertura parcial."
    }
    $invalidYaraConfiguration = [PSCustomObject]@{
        Settings = [PSCustomObject]@{
            fileScanEnabled = $true; fileRoots = @($scanRoot); fileMaxFiles = 1
            fileMaxSeconds = 10; fileMaxDepth = 0; fileMaxSizeMB = 1
            fileAnalyzer = "yara"; yaraExecutable = ""; yaraRulesFile = ""
        }
    }
    $invalidYara = Get-P5FileInventory -OutDir $outDir -ScriptRoot $root `
        -Configuration $invalidYaraConfiguration
    if ($invalidYara.Analyzer.Status -ne "parcial" -or $invalidYara.Items[0].Yara.Status -ne "error") {
        throw "Una configuracion YARA opt-in incompleta no se mostro como error."
    }
    if ($inventory.Items[0].Yara.Status -ne "omitida") {
        throw "YARA debe permanecer desactivado por defecto."
    }
    $hashA = "a" * 64
    $hashB = "b" * 64
    $hashC = "c" * 64
    $selection = Get-VtCandidates `
        -ProcessRows @(
            [PSCustomObject]@{ Nombre = "proc.exe"; Ruta = "C:\proc.exe"; SHA256 = $hashA; Sospecha = "True" },
            [PSCustomObject]@{ Nombre = "duplicate.exe"; Ruta = "C:\duplicate.exe"; SHA256 = $hashA; Firmado = "False" }
        ) `
        -FileRows @(
            [PSCustomObject]@{ Name = "persist.exe"; Path = "C:\persist.exe"; SHA256 = $hashB; ReferencedByPersistence = "True" },
            [PSCustomObject]@{ Name = "ordinary.exe"; Path = "C:\ordinary.exe"; SHA256 = $hashC; ReferencedByPersistence = "False" }
        ) -MaxHashes 10
    if ($selection.EligibleCount -ne 3 -or $selection.CandidateCount -ne 2 -or $selection.Items.Count -ne 2) {
        throw "La seleccion VT no deduplico hashes o no priorizo persistencia/procesos sospechosos."
    }
    $sampleA = Get-VtCandidates -ProcessRows @(
        [PSCustomObject]@{ Nombre = "one.exe"; SHA256 = $hashA },
        [PSCustomObject]@{ Nombre = "two.exe"; SHA256 = $hashB },
        [PSCustomObject]@{ Nombre = "three.exe"; SHA256 = $hashC }
    ) -SampleSize 2 -SampleSeed 17 -MaxHashes 10
    $sampleB = Get-VtCandidates -ProcessRows @(
        [PSCustomObject]@{ Nombre = "one.exe"; SHA256 = $hashA },
        [PSCustomObject]@{ Nombre = "two.exe"; SHA256 = $hashB },
        [PSCustomObject]@{ Nombre = "three.exe"; SHA256 = $hashC }
    ) -SampleSize 2 -SampleSeed 17 -MaxHashes 10
    if (-not $sampleA.WasSampled -or (($sampleA.Items.SHA256 -join ",") -ne ($sampleB.Items.SHA256 -join ","))) {
        throw "La muestra VT no fue reproducible con la semilla configurada."
    }
    $response = [PSCustomObject]@{
        data = [PSCustomObject]@{
            attributes = [PSCustomObject]@{
                last_analysis_stats = [PSCustomObject]@{ malicious = 1; suspicious = 2; undetected = 10; harmless = 3 }
                last_analysis_results = [PSCustomObject]@{
                    FixtureAV = [PSCustomObject]@{ category = "malicious"; result = "fixture-detection" }
                }
                meaningful_name = "fixture-threat"; last_analysis_date = "2026-01-01"
            }
        }
    }
    $analysis = ConvertFrom-VtResponse -Response $response
    if ($analysis.Status -ne "malicious" -or $analysis.Total -ne 16 -or $analysis.Detections[0].Engine -ne "FixtureAV") {
        throw "La normalizacion de resultados VT no preservo clase, totales o motores."
    }
    $suspiciousAnalysis = ConvertFrom-VtResponse -Response ([PSCustomObject]@{
        data = [PSCustomObject]@{ attributes = [PSCustomObject]@{
            last_analysis_stats = [PSCustomObject]@{ malicious = 0; suspicious = 1; undetected = 3; harmless = 0 }
        } }
    })
    $undetectedAnalysis = ConvertFrom-VtResponse -Response ([PSCustomObject]@{
        data = [PSCustomObject]@{ attributes = [PSCustomObject]@{
            last_analysis_stats = [PSCustomObject]@{ malicious = 0; suspicious = 0; undetected = 3; harmless = 0 }
        } }
    })
    $harmlessAnalysis = ConvertFrom-VtResponse -Response ([PSCustomObject]@{
        data = [PSCustomObject]@{ attributes = [PSCustomObject]@{
            last_analysis_stats = [PSCustomObject]@{ malicious = 0; suspicious = 0; undetected = 0; harmless = 3 }
        } }
    })
    $unknownAnalysis = ConvertFrom-VtResponse -Response ([PSCustomObject]@{ data = [PSCustomObject]@{ attributes = [PSCustomObject]@{} } })
    if ($suspiciousAnalysis.Status -ne "suspicious" -or $undetectedAnalysis.Status -ne "undetected" -or
        $harmlessAnalysis.Status -ne "harmless" -or $unknownAnalysis.Status -ne "unknown") {
        throw "Las clases suspicious, undetected, harmless o unknown no se distinguieron."
    }
    $vtTestKey = "fixture-secret-not-for-logs"
    $notFoundInvoker = {
        param($uri, $headers, $timeout)
        $exception = New-Object System.Exception("fixture 404")
        $exception | Add-Member -MemberType NoteProperty -Name Response -Value ([PSCustomObject]@{ StatusCode = 404 })
        throw $exception
    }
    $rateLimitInvoker = {
        param($uri, $headers, $timeout)
        $exception = New-Object System.Exception("fixture 429")
        $exception | Add-Member -MemberType NoteProperty -Name Response -Value ([PSCustomObject]@{ StatusCode = 429 })
        throw $exception
    }
    $serverErrorInvoker = {
        param($uri, $headers, $timeout)
        $exception = New-Object System.Exception("fixture 503")
        $exception | Add-Member -MemberType NoteProperty -Name Response -Value ([PSCustomObject]@{ StatusCode = 503 })
        throw $exception
    }
    $timeoutInvoker = {
        param($uri, $headers, $timeout)
        throw (New-Object System.TimeoutException("fixture timeout"))
    }
    $clientErrorInvoker = {
        param($uri, $headers, $timeout)
        $exception = New-Object System.Exception("fixture 400")
        $exception | Add-Member -MemberType NoteProperty -Name Response -Value ([PSCustomObject]@{ StatusCode = 400 })
        throw $exception
    }
    $notFound = Invoke-VtRequest -Hash $hashA -ApiKey $vtTestKey -TimeoutSeconds 5 -RequestInvoker $notFoundInvoker
    $rateLimit = Invoke-VtRequest -Hash $hashA -ApiKey $vtTestKey -TimeoutSeconds 5 -RequestInvoker $rateLimitInvoker
    $serverError = Invoke-VtRequest -Hash $hashA -ApiKey $vtTestKey -TimeoutSeconds 5 -RequestInvoker $serverErrorInvoker
    $timeout = Invoke-VtRequest -Hash $hashA -ApiKey $vtTestKey -TimeoutSeconds 5 -RequestInvoker $timeoutInvoker
    $clientError = Invoke-VtRequest -Hash $hashA -ApiKey $vtTestKey -TimeoutSeconds 5 -RequestInvoker $clientErrorInvoker
    if ($notFound.Status -ne "unknown" -or -not $rateLimit.Retryable -or
        -not $serverError.Retryable -or -not $timeout.Retryable -or $clientError.Retryable) {
        throw "Las respuestas 404, 429, 5xx, timeout o error permanente no se clasificaron correctamente."
    }
    if (($rateLimit.Error + $serverError.Error + $timeout.Error + $clientError.Error) -match [regex]::Escape($vtTestKey)) {
        throw "La respuesta de error VT expuso la clave ficticia."
    }
    $successInvoker = {
        param($uri, $headers, $timeout)
        if ($uri -notmatch [regex]::Escape($hashA) -or $headers["x-apikey"] -ne $vtTestKey -or $timeout -ne 5) {
            throw "La solicitud simulada no recibio parametros esperados."
        }
        return $response
    }
    $success = Invoke-VtRequest -Hash $hashA -ApiKey $vtTestKey -TimeoutSeconds 5 -RequestInvoker $successInvoker
    if ($success.Status -ne "success" -or $success.Response.data.attributes.meaningful_name -ne "fixture-threat") {
        throw "La solicitud VT simulada no devolvio la respuesta esperada."
    }
    $cachePath = Join-Path $temp "vt-cache.json"
    $cache = @{ ($hashA) = [PSCustomObject]@{ CheckedAt = (Get-Date).ToString("o"); Analysis = $analysis } }
    if (Save-VtCache -Path $cachePath -Entries $cache) { throw "No se pudo persistir la cache VT temporal." }
    $loadedCache = Read-VtCache -Path $cachePath
    if ($loadedCache.Warning -or -not $loadedCache.Entries.ContainsKey($hashA)) {
        throw "La cache VT no se pudo volver a leer."
    }
    if (Save-VtCache -Path $cachePath -Entries $cache) { throw "No se pudo actualizar la cache existente." }
    $corruptCachePath = Join-Path $temp "corrupt-vt-cache.json"
    "{ invalid json" | Set-Content -LiteralPath $corruptCachePath
    $corruptCache = Read-VtCache -Path $corruptCachePath
    if ([string]::IsNullOrWhiteSpace($corruptCache.Warning)) {
        throw "Una cache VT corrupta no produjo una advertencia visible."
    }
    $quotaPath = Join-Path $temp "vt-quota.json"
    if (-not (Save-VtDailyUsage -Path $quotaPath -Date (Get-Date -Format "yyyy-MM-dd") -Count 3)) {
        throw "No se pudo persistir el contador diario VT temporal."
    }
    $quota = Read-VtDailyUsage -Path $quotaPath
    if (-not $quota.Valid -or $quota.Count -ne 3) { throw "El contador diario VT no se recupero correctamente." }
    if (-not (Save-VtDailyUsage -Path $quotaPath -Date (Get-Date -Format "yyyy-MM-dd") -Count 4) -or
        (Read-VtDailyUsage -Path $quotaPath).Count -ne 4) {
        throw "No se pudo actualizar el contador diario existente."
    }
    [PSCustomObject]@{ Date = (Get-Date).AddDays(1).ToString("yyyy-MM-dd"); Count = 0 } |
        ConvertTo-Json | Set-Content -LiteralPath $quotaPath
    if ((Read-VtDailyUsage -Path $quotaPath).Valid) {
        throw "Una fecha futura en el contador diario no detuvo las consultas."
    }

    @("SCORE=0", "ALERTAS=0") | Set-Content -LiteralPath (Join-Path $outDir "score.txt")
    "Fixture modulo 1" | Set-Content -LiteralPath (Join-Path $outDir "modulo1_base.txt")
    "Fixture modulo 2" | Set-Content -LiteralPath (Join-Path $outDir "modulo2_profundo.txt")
    [PSCustomObject]@{
        Nombre = "fixture-process.exe"; Ruta = $fixturePath; SHA256 = $hashA; Sospecha = "True"; Firmado = "False"
    } | Export-Csv -LiteralPath (Join-Path $outDir "hashes_procesos.csv") -NoTypeInformation -Encoding UTF8
    $inventory | ConvertTo-Json -Depth 10 |
        Set-Content -LiteralPath (Join-Path $outDir "archivos_p5.json") -Encoding UTF8
    $inventory.Items | Select-Object Name, Path, Source, ReferenceName, ReferencedByPersistence,
        Length, CreationTimeUtc, LastWriteTimeUtc, SHA256, SignatureStatus, Signer,
        UserWritableLocation, Status |
        Export-Csv -LiteralPath (Join-Path $outDir "archivos_p5.csv") -NoTypeInformation -Encoding UTF8
    $oldSecurityKey = $env:SECURITY_ANALYZER_VT_API_KEY
    $oldVtKey = $env:VT_API_KEY
    try {
        $env:SECURITY_ANALYZER_VT_API_KEY = "fixture-invalid-api-key"
        $env:VT_API_KEY = ""
        & (Join-Path $root "modulo3_virustotal.ps1") -OutDir $outDir `
            -ScoreFile (Join-Path $outDir "score.txt")
    }
    finally {
        $env:SECURITY_ANALYZER_VT_API_KEY = $oldSecurityKey
        $env:VT_API_KEY = $oldVtKey
    }
    $vtStatus = Get-Content -LiteralPath (Join-Path $outDir "virustotal_estado.json") -Raw |
        ConvertFrom-Json
    $module3State = Get-Content -LiteralPath (Join-Path $outDir "modulo3_estado.json") -Raw |
        ConvertFrom-Json
    if ($vtStatus.Launched -or $vtStatus.QueryCount -ne 0 -or
        @($vtStatus.Results | Where-Object { $_.Status -ne "not_queried" }).Count -gt 0) {
        throw "La clave VT invalida no evito o no describio correctamente la consulta."
    }
    if ($module3State.Status -ne "omitida" -or $module3State.Module -ne "M3" -or
        $module3State.DurationSeconds -lt 0) {
        throw "M3 no produjo su estado estructurado con duracion."
    }
    if ((Get-Content -LiteralPath (Join-Path $outDir "modulo3_virustotal.txt") -Raw) -match "fixture-invalid-api-key") {
        throw "El valor ficticio de la API Key aparecio en el log."
    }
    $oldLocalAppData = $env:LOCALAPPDATA
    $oldValidTestKey = $env:SECURITY_ANALYZER_VT_API_KEY
    $oldVtTestKey = $env:VT_API_KEY
    $priorInvokeFunction = Get-Item Function:\Invoke-RestMethod -ErrorAction SilentlyContinue
    $global:SecurityAnalyzerVtMockCalls = 0
    $global:SecurityAnalyzerVtMockResponse = [PSCustomObject]@{
        data = [PSCustomObject]@{
            attributes = [PSCustomObject]@{
                last_analysis_stats = [PSCustomObject]@{ malicious = 1; suspicious = 2; undetected = 10; harmless = 0 }
                last_analysis_results = [PSCustomObject]@{
                    FixtureAV = [PSCustomObject]@{ category = "malicious"; result = "mock-threat" }
                }
                meaningful_name = "mock-threat"; last_analysis_date = "2026-01-02"
            }
        }
    }
    function global:Invoke-RestMethod {
        [CmdletBinding()]
        param([string]$Uri, [hashtable]$Headers, [string]$Method, [int]$TimeoutSec)
        $global:SecurityAnalyzerVtMockCalls++
        if ($Uri -notmatch '^https://www\.virustotal\.com/api/v3/files/[a-f0-9]{64}$' -or
            [string]::IsNullOrWhiteSpace($Headers["x-apikey"]) -or $Method -ne "Get" -or $TimeoutSec -lt 1) {
            throw "VT mock received unexpected request metadata."
        }
        return $global:SecurityAnalyzerVtMockResponse
    }
    try {
        $env:LOCALAPPDATA = Join-Path $temp "local-appdata"
        $env:SECURITY_ANALYZER_VT_API_KEY = "A" * 64
        $env:VT_API_KEY = ""
        & (Join-Path $root "modulo3_virustotal.ps1") -OutDir $outDir `
            -ScoreFile (Join-Path $outDir "score.txt")
        $firstVtStatus = Get-Content -LiteralPath (Join-Path $outDir "virustotal_estado.json") -Raw |
            ConvertFrom-Json
        $firstScore = Get-Content -LiteralPath (Join-Path $outDir "score.txt") -Raw
        if ($global:SecurityAnalyzerVtMockCalls -ne 1 -or $firstVtStatus.QueriedHashCount -ne 1 -or
            $firstVtStatus.Results[0].Status -ne "malicious" -or $firstScore -notmatch "SCORE=15") {
            throw "La consulta VT simulada no produjo el hallazgo/score esperado."
        }
        & (Join-Path $root "modulo3_virustotal.ps1") -OutDir $outDir `
            -ScoreFile (Join-Path $outDir "score.txt")
        $cachedVtStatus = Get-Content -LiteralPath (Join-Path $outDir "virustotal_estado.json") -Raw |
            ConvertFrom-Json
        $cachedScore = Get-Content -LiteralPath (Join-Path $outDir "score.txt") -Raw
        if ($global:SecurityAnalyzerVtMockCalls -ne 1 -or $cachedVtStatus.QueryCount -ne 0 -or
            $cachedVtStatus.CacheHitCount -ne 1 -or $cachedVtStatus.Launched -or
            $cachedScore -notmatch "SCORE=15") {
            throw "La cache VT no evito la segunda solicitud o duplico puntuacion."
        }
    }
    finally {
        $env:LOCALAPPDATA = $oldLocalAppData
        $env:SECURITY_ANALYZER_VT_API_KEY = $oldValidTestKey
        $env:VT_API_KEY = $oldVtTestKey
        if ($priorInvokeFunction) {
            Set-Item Function:\Invoke-RestMethod -Value $priorInvokeFunction.ScriptBlock
        }
        else {
            Remove-Item Function:\Invoke-RestMethod -ErrorAction SilentlyContinue
        }
        Remove-Variable SecurityAnalyzerVtMockCalls, SecurityAnalyzerVtMockResponse -Scope Global -ErrorAction SilentlyContinue
    }
    $htmlPath = Join-Path $outDir "reporte.html"
    & (Join-Path $root "modulo4_html.ps1") -OutDir $outDir `
        -ScoreFile (Join-Path $outDir "score.txt") -HtmlOut $htmlPath
    $html = Get-Content -LiteralPath $htmlPath -Raw
    foreach ($expected in @("Inventario local de archivos", "fixture.exe", $expectedHash, "YARA", "SOLO CACH")) {
        if ($html -notmatch [regex]::Escape($expected)) {
            throw "El reporte HTML no contiene el dato P5 esperado: $expected"
        }
    }
    Write-Host "P5 local inventory fixtures passed"
}
finally {
    Remove-Item -LiteralPath $temp -Recurse -Force
}
