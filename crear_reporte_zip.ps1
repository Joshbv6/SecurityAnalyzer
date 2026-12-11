param(
    [string]$OutDir
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $PSScriptRoot "reports"
}

if (-not (Test-Path -LiteralPath $OutDir -PathType Container)) {
    throw "No existe la carpeta de informes: $OutDir"
}

$resolvedOutDir = (Resolve-Path -LiteralPath $OutDir -ErrorAction Stop).Path.TrimEnd('\')
$zipPath = Join-Path $resolvedOutDir "reporte_seguridad.zip"

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$files = @(
    Get-ChildItem -LiteralPath $resolvedOutDir -File -Recurse -Force -ErrorAction Stop |
    Where-Object { $_.FullName -ne $zipPath }
)

if ($files.Count -eq 0) {
    throw "No hay archivos para incluir en el ZIP: $resolvedOutDir"
}

if (Test-Path -LiteralPath $zipPath) {
    Remove-Item -LiteralPath $zipPath -Force -ErrorAction Stop
}

$archive = [System.IO.Compression.ZipFile]::Open(
    $zipPath,
    [System.IO.Compression.ZipArchiveMode]::Create
)

try {
    foreach ($file in $files) {
        $entryName = $file.FullName.Substring($resolvedOutDir.Length).TrimStart('\').Replace('\', '/')
        [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
            $archive,
            $file.FullName,
            $entryName,
            [System.IO.Compression.CompressionLevel]::Optimal
        ) | Out-Null
    }
}
finally {
    $archive.Dispose()
}

Write-Host "ZIP generado: $zipPath"
Write-Host "Archivos incluidos: $($files.Count)"
