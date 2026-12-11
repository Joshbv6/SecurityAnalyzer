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
$temporaryZipPath = Join-Path $resolvedOutDir (".reporte_seguridad-" + [Guid]::NewGuid().ToString("N") + ".tmp")
$allowedNames = @(
    "modulo1_base.txt", "modulo1_estado.json",
    "modulo2_profundo.txt", "modulo2_estado.json",
    "modulo3_virustotal.txt", "modulo3_estado.json", "virustotal_resultados.txt", "virustotal_estado.json",
    "reporte_seguridad.html", "modulo4_estado.json",
    "hashes_procesos.csv", "archivos_p5.csv", "archivos_p5.json",
    "score.txt", "data_raw.txt", "hallazgos.jsonl", "configuracion_analisis.json",
    "defender_estado.json", "eventos_estado.json", "eventos_cronologia.jsonl",
    "historial_ps_resumen.json", "persistencia_p2.json", "red_p3.json", "postura_p4.json"
)

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$files = New-Object System.Collections.Generic.List[object]
foreach ($name in $allowedNames) {
    $path = Join-Path $resolvedOutDir $name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
    $file = Get-Item -LiteralPath $path -Force -ErrorAction Stop
    if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
    $files.Add($file)
}

if ($files.Count -eq 0) {
    throw "No hay archivos para incluir en el ZIP: $resolvedOutDir"
}

$backupPath = "$temporaryZipPath.backup"
try {
    $archive = [System.IO.Compression.ZipFile]::Open(
        $temporaryZipPath,
        [System.IO.Compression.ZipArchiveMode]::Create
    )
    try {
        foreach ($file in $files) {
            [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $archive,
                $file.FullName,
                $file.Name,
                [System.IO.Compression.CompressionLevel]::Optimal
            ) | Out-Null
        }
    }
    finally {
        $archive.Dispose()
    }

    if (Test-Path -LiteralPath $zipPath -PathType Leaf) {
        [IO.File]::Replace($temporaryZipPath, $zipPath, $backupPath)
        Remove-Item -LiteralPath $backupPath -Force -ErrorAction Stop
    }
    else {
        [IO.File]::Move($temporaryZipPath, $zipPath)
    }
}
catch {
    if (Test-Path -LiteralPath $temporaryZipPath) {
        Remove-Item -LiteralPath $temporaryZipPath -Force -ErrorAction Stop
    }
    if (Test-Path -LiteralPath $backupPath -PathType Leaf) {
        if (-not (Test-Path -LiteralPath $zipPath -PathType Leaf)) {
            [IO.File]::Move($backupPath, $zipPath)
        }
        else {
            Remove-Item -LiteralPath $backupPath -Force -ErrorAction Stop
        }
    }
    throw "No se pudo publicar el ZIP nuevo; el paquete anterior se conserva si existia."
}

Write-Host "ZIP generado: $zipPath"
Write-Host "Archivos incluidos: $($files.Count)"
