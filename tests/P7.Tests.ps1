$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root "modulo0_config.ps1")
$temp = Join-Path ([IO.Path]::GetTempPath()) ("SecurityAnalyzer-P7-" + [Guid]::NewGuid())
New-Item -ItemType Directory -Path $temp | Out-Null
$originalConfigPath = $env:SECURITY_ANALYZER_CONFIG_FILE
try {
    $configPath = Join-Path $temp "central-config.json"
    [PSCustomObject]@{
        vtMaxHashes = 0
        vtSampleSize = 2
        fileRoots = @("\\server\share")
        apiKey = "config-secret-fixture"
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $configPath -Encoding UTF8
    $env:SECURITY_ANALYZER_CONFIG_FILE = $configPath
    $configuration = Initialize-AnalyzerConfiguration -ScriptRoot $temp -Force
    if ($configuration.Settings.vtMaxHashes -ne 20 -or $configuration.Settings.vtSampleSize -ne 2) {
        throw "La configuracion central no valido rangos o no aplico un valor valido."
    }
    if (@($configuration.Settings.fileRoots).Count -ne 0) {
        throw "La configuracion central acepto una raiz de red."
    }
    $warningsText = @($configuration.Warnings) -join " "
    if ($warningsText -match "config-secret-fixture|apiKey") {
        throw "La configuracion central expuso el nombre/valor de una propiedad secreta."
    }

    $reports = Join-Path $temp "reports"
    New-Item -ItemType Directory -Path $reports | Out-Null
    $startUnixMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() - 1500
    & (Join-Path $root "modulo0_estado.ps1") -OutDir $reports -Module M1 `
        -StartUnixMs $startUnixMs -Status parcial -ErrorCount 2
    $moduleState = Get-Content -LiteralPath (Join-Path $reports "modulo1_estado.json") -Raw |
        ConvertFrom-Json
    if ($moduleState.Module -ne "M1" -or $moduleState.Status -ne "parcial" -or
        $moduleState.ErrorCount -ne 2 -or $moduleState.DurationSeconds -lt 1) {
        throw "El estado estructurado del modulo no registro estado, duracion y errores."
    }
    "Fixture HTML" | Set-Content -LiteralPath (Join-Path $reports "reporte_seguridad.html")
    "SCORE=0`nALERTAS=0" | Set-Content -LiteralPath (Join-Path $reports "score.txt")
    "fixture,csv" | Set-Content -LiteralPath (Join-Path $reports "archivos_p5.csv")
    "do-not-include" | Set-Content -LiteralPath (Join-Path $reports "credential.txt")
    "local configuration" | Set-Content -LiteralPath (Join-Path $reports "security_analyzer_config.json")
    $nested = Join-Path $reports "temporary"
    New-Item -ItemType Directory -Path $nested | Out-Null
    "temporary data" | Set-Content -LiteralPath (Join-Path $nested "sample.tmp")
    "old archive" | Set-Content -LiteralPath (Join-Path $reports "reporte_seguridad.zip")

    & (Join-Path $root "crear_reporte_zip.ps1") -OutDir $reports
    $zipPath = Join-Path $reports "reporte_seguridad.zip"
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($zipPath)
    try {
        $entries = @($archive.Entries | ForEach-Object { $_.FullName })
    }
    finally {
        $archive.Dispose()
    }
    foreach ($expected in @("reporte_seguridad.html", "score.txt", "archivos_p5.csv")) {
        if ($entries -notcontains $expected) { throw "Falta el artefacto permitido en el ZIP: $expected" }
    }
    foreach ($forbidden in @("credential.txt", "security_analyzer_config.json", "temporary/sample.tmp", "reporte_seguridad.zip")) {
        if ($entries -contains $forbidden) { throw "El ZIP incluyo contenido no permitido: $forbidden" }
    }
    if (@(Get-ChildItem -LiteralPath $reports -Filter "*.tmp" -File).Count -gt 0) {
        throw "Quedaron archivos temporales de empaquetado."
    }

    $emptyReports = Join-Path $temp "empty-reports"
    New-Item -ItemType Directory -Path $emptyReports | Out-Null
    "private" | Set-Content -LiteralPath (Join-Path $emptyReports "unlisted.txt")
    $previousZip = Join-Path $emptyReports "reporte_seguridad.zip"
    "previous-report" | Set-Content -LiteralPath $previousZip
    $failedAsExpected = $false
    try { & (Join-Path $root "crear_reporte_zip.ps1") -OutDir $emptyReports }
    catch { $failedAsExpected = $true }
    if (-not $failedAsExpected -or (Get-Content -LiteralPath $previousZip -Raw).Trim() -ne "previous-report") {
        throw "Un directorio sin artefactos permitidos debe fallar sin reemplazar el ZIP anterior."
    }
    Write-Host "P7 ZIP allowlist fixtures passed"
}
finally {
    if ([string]::IsNullOrWhiteSpace($originalConfigPath)) {
        Remove-Item Env:\SECURITY_ANALYZER_CONFIG_FILE -ErrorAction SilentlyContinue
    }
    else {
        $env:SECURITY_ANALYZER_CONFIG_FILE = $originalConfigPath
    }
    Remove-Item -LiteralPath $temp -Recurse -Force
}
