param(
    [Parameter(Mandatory = $true)][string]$OutDir,
    [Parameter(Mandatory = $true)][ValidateSet("M1", "M2", "M3", "M4")][string]$Module,
    [Parameter(Mandatory = $true)][long]$StartUnixMs,
    [Parameter(Mandatory = $true)][ValidateSet("analizada", "parcial", "omitida", "error")][string]$Status,
    [int]$ErrorCount = 0,
    [string]$Version = "2.0"
)

$now = [DateTimeOffset]::UtcNow
$duration = if ($StartUnixMs -gt 0) {
    [Math]::Round(($now.ToUnixTimeMilliseconds() - $StartUnixMs) / 1000.0, 2)
} else {
    0
}
$state = [PSCustomObject]@{
    Module = $Module
    Version = $Version
    CollectedAt = $now.ToString("o")
    DurationSeconds = $duration
    Status = $Status
    ErrorCount = [Math]::Max(0, $ErrorCount)
}
$destination = Join-Path $OutDir ("modulo{0}_estado.json" -f $Module.Substring(1))
$state | ConvertTo-Json -Depth 4 |
    Set-Content -LiteralPath $destination -Encoding UTF8 -ErrorAction Stop
