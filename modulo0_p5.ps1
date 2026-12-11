$script:P5BinaryExtensions = @(".exe", ".dll", ".sys", ".com", ".scr", ".ocx", ".cpl")

function Get-P5PeMetadata {
    param([Parameter(Mandatory = $true)][string]$Path)

    $stream = $null
    $reader = $null
    try {
        $stream = [IO.File]::Open(
            $Path,
            [IO.FileMode]::Open,
            [IO.FileAccess]::Read,
            [IO.FileShare]::ReadWrite
        )
        if ($stream.Length -lt 64) {
            return [PSCustomObject]@{ Status = "no PE"; Machine = ""; Sections = $null; TimestampUtc = ""; Subsystem = "" }
        }
        $reader = New-Object IO.BinaryReader($stream)
        if ($reader.ReadUInt16() -ne 0x5A4D) {
            return [PSCustomObject]@{ Status = "no PE"; Machine = ""; Sections = $null; TimestampUtc = ""; Subsystem = "" }
        }
        $stream.Position = 0x3C
        $peOffset = $reader.ReadInt32()
        if ($peOffset -lt 64 -or $peOffset -gt 1048576 -or ($peOffset + 26) -gt $stream.Length) {
            return [PSCustomObject]@{ Status = "invalido"; Machine = ""; Sections = $null; TimestampUtc = ""; Subsystem = "" }
        }
        $stream.Position = $peOffset
        if ($reader.ReadUInt32() -ne 0x00004550) {
            return [PSCustomObject]@{ Status = "invalido"; Machine = ""; Sections = $null; TimestampUtc = ""; Subsystem = "" }
        }
        $machineValue = $reader.ReadUInt16()
        $sectionCount = $reader.ReadUInt16()
        $timestamp = $reader.ReadUInt32()
        $stream.Position = $peOffset + 20
        $optionalHeaderSize = [int]$reader.ReadUInt16()
        $stream.Position = $peOffset + 24
        $optionalMagic = $reader.ReadUInt16()
        $subsystem = $null
        if ($optionalHeaderSize -ge 70 -and ($peOffset + 24 + $optionalHeaderSize) -le $stream.Length) {
            $stream.Position = $peOffset + 24 + 68
            $subsystem = [int]$reader.ReadUInt16()
        }
        $machineNames = @{
            0x014c = "x86"; 0x8664 = "x64"; 0x01c0 = "ARM"; 0x01c4 = "ARMv7"
            0xaa64 = "ARM64"; 0x0200 = "IA64"
        }
        $subsystemNames = @{ 2 = "Windows GUI"; 3 = "Windows CUI"; 1 = "Native"; 10 = "EFI application" }
        $timestampText = ""
        if ($timestamp -gt 0) {
            try { $timestampText = [DateTimeOffset]::FromUnixTimeSeconds([long]$timestamp).UtcDateTime.ToString("o") } catch { }
        }
        return [PSCustomObject]@{
            Status = "analizada"
            Machine = if ($machineNames.ContainsKey([int]$machineValue)) { $machineNames[[int]$machineValue] } else { "0x{0:X4}" -f $machineValue }
            Sections = [int]$sectionCount
            TimestampUtc = $timestampText
            Subsystem = if ($null -ne $subsystem -and $subsystemNames.ContainsKey([int]$subsystem)) {
                $subsystemNames[[int]$subsystem]
            } elseif ($null -ne $subsystem) { "0x{0:X4}" -f $subsystem } else { "" }
            OptionalHeader = if ($optionalMagic -eq 0x10b) { "PE32" } elseif ($optionalMagic -eq 0x20b) { "PE32+" } else { "desconocido" }
        }
    }
    catch {
        return [PSCustomObject]@{
            Status = "error"; Machine = ""; Sections = $null; TimestampUtc = ""; Subsystem = ""
            Error = Get-P4SafeError $_.Exception.Message
        }
    }
    finally {
        if ($reader) { $reader.Dispose() } elseif ($stream) { $stream.Dispose() }
    }
}

function Test-P5LocalPath {
    param([string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path) -or $Path.StartsWith("\\")) { return $false }
    try {
        $fullPath = [IO.Path]::GetFullPath([Environment]::ExpandEnvironmentVariables($Path))
        $root = [IO.Path]::GetPathRoot($fullPath)
        if ([string]::IsNullOrWhiteSpace($root)) { return $false }
        $drive = New-Object IO.DriveInfo($root)
        return $drive.DriveType -eq [IO.DriveType]::Fixed
    }
    catch {
        return $false
    }
}

function Get-P5ReferencePaths {
    param([string]$OutDir)

    $references = @()
    $errors = @()
    $auditPath = Join-Path $OutDir "persistencia_p2.json"
    if (-not (Test-Path -LiteralPath $auditPath)) {
        return [PSCustomObject]@{ Items = @(); Status = "parcial"; Detail = "No se encontro el inventario estructurado P2."; }
    }
    try {
        $audit = Get-Content -LiteralPath $auditPath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        foreach ($service in @($audit.Services.Items)) {
            foreach ($path in @($service.Target, $service.Path)) {
                if (-not [string]::IsNullOrWhiteSpace([string]$path)) {
                    $references += [PSCustomObject]@{ Path = [string]$path; Source = "Servicio"; Name = [string]$service.Name }
                }
            }
        }
        foreach ($driver in @($audit.Drivers.Items)) {
            foreach ($path in @($driver.Target, $driver.Path)) {
                if (-not [string]::IsNullOrWhiteSpace([string]$path)) {
                    $references += [PSCustomObject]@{ Path = [string]$path; Source = "Driver"; Name = [string]$driver.Name }
                }
            }
        }
        foreach ($autorun in @($audit.Autoruns.Items)) {
            foreach ($path in @($autorun.ReferencedTarget, $autorun.Target)) {
                if (-not [string]::IsNullOrWhiteSpace([string]$path)) {
                    $references += [PSCustomObject]@{ Path = [string]$path; Source = "Autoarranque"; Name = [string]$autorun.Name }
                }
            }
        }
        foreach ($task in @($audit.Tasks.Items)) {
            foreach ($path in @($task.Target, $task.Execute)) {
                if (-not [string]::IsNullOrWhiteSpace([string]$path)) {
                    $references += [PSCustomObject]@{ Path = [string]$path; Source = "Tarea"; Name = [string]$task.Name }
                }
            }
        }
        foreach ($job in @($audit.Bits.Items)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$job.LocalName)) {
                $references += [PSCustomObject]@{ Path = [string]$job.LocalName; Source = "BITS"; Name = [string]$job.Name }
            }
        }
        return [PSCustomObject]@{
            Items = $references
            Status = if ($audit.Status -eq "analizada") { "analizada" } else { "parcial" }
            Detail = if ($audit.Status -eq "analizada") { "" } else { "El inventario P2 esta marcado como $($audit.Status)." }
        }
    }
    catch {
        $errors += Get-P4SafeError $_.Exception.Message
        return [PSCustomObject]@{ Items = @(); Status = "error"; Detail = ($errors -join "; ") }
    }
}

function Get-P5YaraMatch {
    param(
        [string]$Executable,
        [string]$RulesFile,
        [string]$Path,
        [int]$TimeoutSeconds
    )

    if (-not (Test-Path -LiteralPath $Executable -PathType Leaf) -or
        -not (Test-Path -LiteralPath $RulesFile -PathType Leaf)) {
        return [PSCustomObject]@{ Status = "no disponible"; Matches = @(); Detail = "No se encontro el ejecutable YARA o el fichero de reglas configurado." }
    }
    if (-not (Test-P5LocalPath $Executable) -or -not (Test-P5LocalPath $RulesFile)) {
        return [PSCustomObject]@{ Status = "no compatible"; Matches = @(); Detail = "YARA y las reglas deben estar en unidades locales fijas." }
    }

    $process = $null
    try {
        $startInfo = New-Object Diagnostics.ProcessStartInfo
        $startInfo.FileName = [IO.Path]::GetFullPath($Executable)
        $startInfo.Arguments = '"' + [IO.Path]::GetFullPath($RulesFile) + '" "' + [IO.Path]::GetFullPath($Path) + '"'
        $startInfo.UseShellExecute = $false
        $startInfo.CreateNoWindow = $true
        $startInfo.RedirectStandardOutput = $true
        $startInfo.RedirectStandardError = $true
        $process = New-Object Diagnostics.Process
        $process.StartInfo = $startInfo
        if (-not $process.Start()) { throw "No se pudo iniciar YARA." }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit([Math]::Max(1, $TimeoutSeconds) * 1000)) {
            $process.Kill()
            $process.WaitForExit()
            return [PSCustomObject]@{ Status = "error"; Matches = @(); Detail = "Tiempo limite YARA agotado para este archivo." }
        }
        $stdout = $stdoutTask.Result.Trim()
        $stderr = $stderrTask.Result.Trim()
        if ($process.ExitCode -ne 0) {
            return [PSCustomObject]@{ Status = "error"; Matches = @(); Detail = (Protect-SensitiveText -Text $stderr) }
        }
        return [PSCustomObject]@{
            Status = "analizada"
            Matches = @($stdout -split "`r?`n" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
            Detail = (Protect-SensitiveText -Text $stderr)
        }
    }
    catch {
        return [PSCustomObject]@{ Status = "error"; Matches = @(); Detail = (Get-P4SafeError $_.Exception.Message) }
    }
    finally {
        if ($process) { $process.Dispose() }
    }
}

function Add-P5Candidate {
    param(
        [object]$State,
        [string]$Path,
        [string]$Source,
        [string]$ReferenceName
    )

    if ($State.Items.Count -ge $State.Settings.fileMaxFiles) {
        $State.LimitReason = "Limite de archivos alcanzado."
        return
    }
    if ($State.Watch.Elapsed.TotalSeconds -ge $State.Settings.fileMaxSeconds) {
        $State.LimitReason = "Tiempo maximo de escaneo alcanzado."
        return
    }
    try {
        $fullPath = [IO.Path]::GetFullPath([Environment]::ExpandEnvironmentVariables($Path))
        if (-not (Test-P5LocalPath $fullPath)) { return }
        $key = $fullPath.ToLowerInvariant()
        if ($State.SeenPaths.ContainsKey($key)) { return }
        $State.SeenPaths[$key] = $true
        $file = Get-Item -LiteralPath $fullPath -ErrorAction Stop
        if (-not $file.PSIsContainer -and
            ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            $State.SkippedReparseCount++
            return
        }
        if ($file.PSIsContainer -or $script:P5BinaryExtensions -notcontains $file.Extension.ToLowerInvariant()) { return }
        if ($file.Length -gt ($State.Settings.fileMaxSizeMB * 1MB)) {
            $State.SkippedLargeCount++
            return
        }

        $hash = (Get-FileHash -LiteralPath $fullPath -Algorithm SHA256 -ErrorAction Stop).Hash
        $signatureStatus = "error"
        $signer = ""
        $signatureError = ""
        try {
            $signature = Get-AuthenticodeSignature -LiteralPath $fullPath -ErrorAction Stop
            $signatureStatus = [string]$signature.Status
            if ($signature.SignerCertificate) { $signer = [string]$signature.SignerCertificate.Subject }
        }
        catch {
            $signatureError = Get-P4SafeError $_.Exception.Message
        }
        $pe = Get-P5PeMetadata -Path $fullPath
        $isUserLocation = $fullPath -match '(?i)\\(AppData|Temp|Startup|ProgramData|Users\\[^\\]+\\Downloads)\\'
        $result = [PSCustomObject]@{
            Path = $fullPath
            Name = $file.Name
            Source = $Source
            ReferenceName = $ReferenceName
            ReferencedByPersistence = $Source.StartsWith("Persistencia/")
            Length = [long]$file.Length
            CreationTimeUtc = $file.CreationTimeUtc.ToString("o")
            LastWriteTimeUtc = $file.LastWriteTimeUtc.ToString("o")
            SHA256 = [string]$hash
            SignatureStatus = $signatureStatus
            Signer = $signer
            SignatureError = $signatureError
            Pe = $pe
            UserWritableLocation = [bool]$isUserLocation
            Yara = [PSCustomObject]@{ Status = $State.YaraStatus; Matches = @(); Detail = "" }
            Status = if ($signatureStatus -eq "error" -or $pe.Status -eq "error") { "parcial" } else { "analizada" }
            Error = if ($signatureError) { $signatureError } else { [string]$pe.Error }
        }
        if ($State.YaraEnabled) {
            $remaining = [Math]::Max(1, [int][Math]::Floor($State.Settings.fileMaxSeconds - $State.Watch.Elapsed.TotalSeconds))
            $result.Yara = Get-P5YaraMatch -Executable $State.Settings.yaraExecutable `
                -RulesFile $State.Settings.yaraRulesFile -Path $fullPath -TimeoutSeconds ([Math]::Min(5, $remaining))
            if ($result.Yara.Status -in @("error", "no compatible", "no disponible")) {
                $State.YaraErrorCount++
            }
        }
        $State.Items.Add($result)
        if (($State.Items.Count % 100) -eq 0) {
            Write-Progress -Activity "Inventario local P5" -Status "$($State.Items.Count) archivos; $([int]$State.Watch.Elapsed.TotalSeconds) s" -PercentComplete ([Math]::Min(99, [int](100 * $State.Items.Count / $State.Settings.fileMaxFiles)))
        }
    }
    catch {
        $State.InaccessibleCount++
        $State.Items.Add([PSCustomObject]@{
            Path = $Path; Name = [IO.Path]::GetFileName($Path); Source = $Source
            ReferenceName = $ReferenceName; ReferencedByPersistence = $Source.StartsWith("Persistencia/")
            Length = $null; CreationTimeUtc = ""; LastWriteTimeUtc = ""; SHA256 = ""
            SignatureStatus = "error"; Signer = ""; SignatureError = ""
            Pe = [PSCustomObject]@{ Status = "error"; Error = "" }
            UserWritableLocation = $null; Yara = [PSCustomObject]@{ Status = $State.YaraStatus; Matches = @(); Detail = "" }
            Status = "error"; Error = Get-P4SafeError $_.Exception.Message
        })
    }
}

function Get-P5FileInventory {
    param(
        [string]$OutDir,
        [string]$ScriptRoot = $PSScriptRoot,
        [object]$Configuration = (Initialize-AnalyzerConfiguration -ScriptRoot $PSScriptRoot)
    )

    $watch = [Diagnostics.Stopwatch]::StartNew()
    $settings = $Configuration.Settings
    if (-not $settings.fileScanEnabled) {
        $watch.Stop()
        return [PSCustomObject]@{
            CollectedAt = (Get-Date).ToString("o"); DurationSeconds = 0; Status = "omitida"
            Items = @(); TotalCandidates = 0; HashedCount = 0; ErrorCount = 0; InaccessibleCount = 0
            SkippedLargeCount = 0; SkippedReparseCount = 0
            Limits = [PSCustomObject]@{
                MaxFiles = $settings.fileMaxFiles; MaxSeconds = $settings.fileMaxSeconds
                MaxDepth = $settings.fileMaxDepth; MaxFileSizeMB = $settings.fileMaxSizeMB
                StopReason = "El inventario de archivos esta desactivado en la configuracion."
            }
            References = [PSCustomObject]@{ Status = "omitida"; Detail = "Analisis desactivado."; Count = 0 }
            Sources = @()
            Analyzer = [PSCustomObject]@{ Name = $settings.fileAnalyzer; Status = "omitida"; YaraErrorCount = 0 }
            Scope = "Inventario local desactivado mediante configuracion."
        }
    }
    $references = Get-P5ReferencePaths -OutDir $OutDir
    $items = New-Object System.Collections.Generic.List[object]
    $sourceStats = @{}
    $seenPaths = @{}
    $missingReferences = 0
    $yaraErrors = 0
    $yaraEnabled = ($settings.fileAnalyzer -eq "yara")
    $yaraExe = [string]$settings.yaraExecutable
    $yaraRules = [string]$settings.yaraRulesFile
    $yaraStatus = if ($yaraEnabled) { "analizada" } else { "omitida" }
    if ($yaraEnabled -and ([string]::IsNullOrWhiteSpace($yaraExe) -or [string]::IsNullOrWhiteSpace($yaraRules))) {
        $yaraStatus = "error"
        $yaraErrors++
    }
    $yaraEnabled = $yaraEnabled -and $yaraStatus -eq "analizada"

    $roots = @()
    $rootIndex = 0
    foreach ($path in @($settings.fileRoots)) {
        $rootIndex++
        $configuredRoot = [Environment]::ExpandEnvironmentVariables([string]$path)
        if (-not [IO.Path]::IsPathRooted($configuredRoot)) {
            $configuredRoot = Join-Path $ScriptRoot $configuredRoot
        }
        $roots += [PSCustomObject]@{ Path = $configuredRoot; Source = "Configurada-$rootIndex" }
    }
    $defaultRoots = @(
        @{ Path = $env:TEMP; Source = "TEMP-Usuario" },
        @{ Path = (Join-Path $env:SystemRoot "Temp"); Source = "TEMP-Windows" },
        @{ Path = (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Startup"); Source = "Startup-Usuario" },
        @{ Path = (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\Startup"); Source = "Startup-Equipo" },
        @{ Path = $env:LOCALAPPDATA; Source = "AppData-Local" },
        @{ Path = $env:APPDATA; Source = "AppData-Roaming" },
        @{ Path = $env:ProgramData; Source = "ProgramData" }
    )
    foreach ($root in $defaultRoots) {
        if (-not [string]::IsNullOrWhiteSpace([string]$root.Path)) {
            $roots += [PSCustomObject]@{ Path = [string]$root.Path; Source = [string]$root.Source }
        }
    }

    $referenceCandidates = @()
    foreach ($reference in $references.Items) {
        $referencePath = [Environment]::ExpandEnvironmentVariables(([string]$reference.Path).Trim().Trim('"'))
        if ([IO.Path]::GetExtension($referencePath) -in $script:P5BinaryExtensions) {
            $referenceCandidates += [PSCustomObject]@{
                Path = $referencePath
                Source = "Persistencia/$($reference.Source)"
                ReferenceName = $reference.Name
            }
        }
    }

    $state = [PSCustomObject]@{
        Settings = $settings; Watch = $watch; Items = $items; SeenPaths = $seenPaths
        LimitReason = ""; SkippedLargeCount = 0; SkippedReparseCount = 0
        InaccessibleCount = 0; YaraErrorCount = $yaraErrors
        YaraEnabled = $yaraEnabled; YaraStatus = $yaraStatus
    }

    foreach ($reference in $referenceCandidates) {
        if ($watch.Elapsed.TotalSeconds -ge $settings.fileMaxSeconds -or $items.Count -ge $settings.fileMaxFiles) { break }
        if (-not (Test-P5LocalPath $reference.Path) -or
            -not (Test-Path -LiteralPath $reference.Path -PathType Leaf)) {
            $missingReferences++
            continue
        }
        Add-P5Candidate -State $state -Path $reference.Path -Source $reference.Source -ReferenceName $reference.ReferenceName
    }

    foreach ($root in $roots) {
        if ($watch.Elapsed.TotalSeconds -ge $settings.fileMaxSeconds -or $items.Count -ge $settings.fileMaxFiles) {
            if ([string]::IsNullOrWhiteSpace($state.LimitReason)) { $state.LimitReason = "Se alcanzo el limite global de tiempo o archivos." }
            break
        }
        $rootPath = [Environment]::ExpandEnvironmentVariables($root.Path)
        if (-not (Test-P5LocalPath $rootPath)) {
            $sourceStats[$root.Source] = "no compatible: ruta no local o unidad no fija"
            continue
        }
        if (-not (Test-Path -LiteralPath $rootPath -PathType Container)) {
            $sourceStats[$root.Source] = "no disponible: la carpeta no existe"
            continue
        }

        $stack = New-Object 'System.Collections.Generic.Stack[object]'
        $stack.Push([PSCustomObject]@{ Path = [IO.Path]::GetFullPath($rootPath); Depth = 0 })
        $visitedRoot = $false
        $sourceIncomplete = $false
        while ($stack.Count -gt 0) {
            if ($watch.Elapsed.TotalSeconds -ge $settings.fileMaxSeconds) {
                $state.LimitReason = "Tiempo maximo de escaneo alcanzado."
                $sourceIncomplete = $true
                break
            }
            if ($items.Count -ge $settings.fileMaxFiles) {
                $state.LimitReason = "Limite de archivos alcanzado."
                $sourceIncomplete = $true
                break
            }
            $current = $stack.Pop()
            try {
                $directory = Get-Item -LiteralPath $current.Path -ErrorAction Stop
                if (($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                    $state.SkippedReparseCount++
                    $sourceIncomplete = $true
                    continue
                }
                $visitedRoot = $true
                foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($directory.FullName)) {
                    if ($watch.Elapsed.TotalSeconds -ge $settings.fileMaxSeconds) {
                        $state.LimitReason = "Tiempo maximo de escaneo alcanzado."
                        $sourceIncomplete = $true
                        break
                    }
                    if ($items.Count -ge $settings.fileMaxFiles) {
                        $state.LimitReason = "Limite de archivos alcanzado."
                        $sourceIncomplete = $true
                        break
                    }
                    try {
                        $entryInfo = Get-Item -LiteralPath $entry -ErrorAction Stop
                        if (($entryInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                            $state.SkippedReparseCount++
                            $sourceIncomplete = $true
                            continue
                        }
                        if ($entryInfo.PSIsContainer) {
                            if ($current.Depth -lt $settings.fileMaxDepth) {
                                $stack.Push([PSCustomObject]@{ Path = $entryInfo.FullName; Depth = $current.Depth + 1 })
                            }
                            continue
                        }
                        Add-P5Candidate -State $state -Path $entryInfo.FullName -Source $root.Source -ReferenceName ""
                    }
                    catch {
                        $state.InaccessibleCount++
                        $sourceIncomplete = $true
                    }
                }
            }
            catch {
                $state.InaccessibleCount++
                $sourceIncomplete = $true
            }
        }
        if (-not $sourceStats.ContainsKey($root.Source)) {
            $sourceStats[$root.Source] = if ($visitedRoot -and -not $sourceIncomplete) {
                "analizada"
            } else {
                "parcial: hubo rutas inaccesibles o enlaces omitidos"
            }
        }
    }
    Write-Progress -Activity "Inventario local P5" -Completed
    $watch.Stop()

    $sourceRows = @(
        foreach ($sourceName in ($sourceStats.Keys | Sort-Object -Unique)) {
            [PSCustomObject]@{
                Source = $sourceName
                Status = if ($sourceStats[$sourceName] -like "analizada*") { "analizada" } else { "parcial" }
                Detail = [string]$sourceStats[$sourceName]
            }
        }
    )
    $errors = @($items | Where-Object { $_.Status -ne "analizada" }).Count
    $status = if ($errors -gt 0 -or $state.InaccessibleCount -gt 0 -or $state.LimitReason -or
        $missingReferences -gt 0 -or $references.Status -ne "analizada" -or
        @($sourceRows | Where-Object { $_.Status -ne "analizada" }).Count -gt 0 -or $state.YaraErrorCount -gt 0) { "parcial" } else { "analizada" }
    return [PSCustomObject]@{
        CollectedAt = (Get-Date).ToString("o")
        DurationSeconds = [Math]::Round($watch.Elapsed.TotalSeconds, 2)
        Status = $status
        Items = @($items.ToArray())
        TotalCandidates = $items.Count
        HashedCount = @($items | Where-Object { $_.SHA256 }).Count
        ErrorCount = $errors + $state.InaccessibleCount + $state.YaraErrorCount
        InaccessibleCount = $state.InaccessibleCount
        SkippedLargeCount = $state.SkippedLargeCount
        SkippedReparseCount = $state.SkippedReparseCount
        Limits = [PSCustomObject]@{
            MaxFiles = $settings.fileMaxFiles
            MaxSeconds = $settings.fileMaxSeconds
            MaxDepth = $settings.fileMaxDepth
            MaxFileSizeMB = $settings.fileMaxSizeMB
            StopReason = $state.LimitReason
        }
        References = [PSCustomObject]@{ Status = if ($missingReferences -gt 0) { "parcial" } else { $references.Status }; Detail = $references.Detail; Count = $references.Items.Count; MissingCount = $missingReferences }
        Sources = $sourceRows
        Analyzer = [PSCustomObject]@{
            Name = $settings.fileAnalyzer
            Status = if ($state.YaraErrorCount -gt 0) { "parcial" } else { $yaraStatus }
            YaraErrorCount = $state.YaraErrorCount
        }
        Scope = "Solo archivos locales; no se ejecutan los binarios. Se registran hash, firma y metadatos PE. Los datos no se envian fuera del equipo."
    }
}
