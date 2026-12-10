# ================================================================
#  MODULO 3 - Verificacion de Hashes en VirusTotal
#  API publica gratuita: 4 peticiones/min, 500/dia
#  Parametros: -OutDir <ruta> -ScoreFile <ruta>
#
#  COMO OBTENER TU API KEY GRATUITA:
#    1. Regístrate en https://www.virustotal.com
#    2. Ve a tu perfil -> API Key
#    3. Pega la clave en el parametro $VtApiKey de este script
#       o guárdala en %USERPROFILE%\.vtapikey (una sola línea)
# ================================================================
#param(
#    [string]$OutDir    = "$env:USERPROFILE\Desktop\SecurityAnalyzer_Report",
#    [string]$ScoreFile = "$env:USERPROFILE\Desktop\SecurityAnalyzer_Report\score.txt",
#    [string]$VtApiKey  = "API_KEY_AQUI"  # Reemplaza con tu API Key de VirusTotal (gratuita)
#)

param(
    [string]$OutDir    = "$PSScriptRoot\reports",
    [string]$ScoreFile = "$PSScriptRoot\reports\score.txt",
    [string]$VtApiKey  = "API_KEY_AQUI"  # Reemplaza con tu API Key de VirusTotal (gratuita)
)

$Log    = Join-Path $OutDir "modulo3_virustotal.txt"
$Sep    = "=" * 64
$VtOut  = Join-Path $OutDir "virustotal_resultados.txt"

# Leer score actual
$Score = 0; $Alertas = 0
Get-Content $ScoreFile | ForEach-Object {
    if ($_ -match "^SCORE=(\d+)")   { $Score   = [int]$Matches[1] }
    if ($_ -match "^ALERTAS=(\d+)") { $Alertas = [int]$Matches[1] }
}

function Write-Log {
    param([string]$msg, [string]$level = "INFO")
    $line = "  [$level] $msg"
    Add-Content -Path $Log -Value $line
    if ($level -eq "ALERT") { Write-Host $line -ForegroundColor Red }
    elseif ($level -eq "OK") { Write-Host $line -ForegroundColor Green }
    else { Write-Host $line }
}

function Add-Score {
    param([int]$pts, [string]$motivo)
    $Script:Score   += $pts
    $Script:Alertas += 1
    Write-Log "[+$pts pts] $motivo" "ALERT"
}

Add-Content $Log ""
Add-Content $Log $Sep
Add-Content $Log "  MODULO 3 - VERIFICACION VIRUSTOTAL"
Add-Content $Log "  Fecha: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Add-Content $Log $Sep
Add-Content $Log ""

# ================================================================
#  CARGAR API KEY
# ================================================================
$keyFile = Join-Path $env:USERPROFILE ".vtapikey"

if ([string]::IsNullOrEmpty($VtApiKey)) {
    if (Test-Path $keyFile) {
        $VtApiKey = (Get-Content $keyFile -Raw).Trim()
        Write-Log "API Key cargada desde $keyFile" "OK"
    }
}

if ([string]::IsNullOrEmpty($VtApiKey)) {
    Write-Host ""
    Write-Host "  ================================================================" -ForegroundColor Yellow
    Write-Host "   MODULO 3: API Key de VirusTotal no configurada." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "   Para activar este modulo:" -ForegroundColor Yellow
    Write-Host "    1. Registrate en https://www.virustotal.com (gratuito)" -ForegroundColor Yellow
    Write-Host "    2. Copia tu API Key desde tu perfil" -ForegroundColor Yellow
    Write-Host "    3. Guardala en: $keyFile" -ForegroundColor Yellow
    Write-Host "       (fichero de texto con solo la clave en la primera linea)" -ForegroundColor Yellow
    Write-Host "  ================================================================" -ForegroundColor Yellow
    Write-Host ""

    Add-Content $Log "  [!] API Key no configurada. Modulo omitido."
    Add-Content $Log "  Para activar: guarda tu VT API Key en $keyFile"
    Add-Content $Log ""

    # Generar resumen sin VT
    Add-Content $VtOut "VIRUSTOTAL: NO EJECUTADO (sin API Key)"
    Add-Content $VtOut "Configura la API Key en: $keyFile"

    Set-Content $ScoreFile "SCORE=$Score`nALERTAS=$Alertas"
    exit 0
}

# ================================================================
#  CARGAR HASHES DEL MODULO 2
# ================================================================
$hashCsv = Join-Path $OutDir "hashes_procesos.csv"
if (-not (Test-Path $hashCsv)) {
    Write-Log "No se encontro hashes_procesos.csv del Modulo 2. Generando ahora..." "INFO"

    # Generar hashes en el momento si no existen
    $rows = @()
    Get-Process | Where-Object { $_.Path } | ForEach-Object {
        try {
            $h = (Get-FileHash $_.Path -Algorithm SHA256 -ErrorAction Stop).Hash
            $rows += [PSCustomObject]@{ Nombre = $_.Name; Ruta = $_.Path; SHA256 = $h; Sospecha = $false }
        } catch {}
    }
    $rows | Export-Csv -Path $hashCsv -NoTypeInformation -Encoding UTF8
}

$procesos = Import-Csv $hashCsv -Encoding UTF8
Write-Log "Cargados $($procesos.Count) hashes de procesos para verificar." "INFO"
Add-Content $Log ""

# ================================================================
#  FILTRAR: solo procesos marcados como sospechosos + sin firma
#  Para no agotar el limite gratuito (500/dia, 4/min)
# ================================================================
$paraVerificar = $procesos | Where-Object { $_.Sospecha -eq "True" -or $_.Firmado -eq "False" }

# Si no hay sospechosos, tomar una muestra aleatoria de hasta 20
if (-not $paraVerificar -or @($paraVerificar).Count -eq 0) {
    Write-Log "Sin procesos marcados como sospechosos. Verificando muestra aleatoria de 20." "INFO"
    $paraVerificar = $procesos | Get-Random -Count ([Math]::Min(20, $procesos.Count))
}

$total     = @($paraVerificar).Count
$verificados = 0
$maliciosos  = 0

Write-Host "`n  [M3] Verificando $total hashes en VirusTotal (4 req/min - puede tardar)..."
Add-Content $Log "  Total a verificar: $total"
Add-Content $Log $Sep
Add-Content $Log ""

Add-Content $VtOut "RESULTADOS VIRUSTOTAL - $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Add-Content $VtOut $Sep
Add-Content $VtOut ""

# ================================================================
#  FUNCION CONSULTA VT
# ================================================================
function Invoke-VTHash {
    param([string]$hash, [string]$apiKey)

    $uri     = "https://www.virustotal.com/api/v3/files/$hash"
    $headers = @{ "x-apikey" = $apiKey }

    try {
        $resp = Invoke-RestMethod -Uri $uri -Headers $headers -Method GET -ErrorAction Stop
        return $resp
    } catch {
        $code = $_.Exception.Response.StatusCode.value__
        if ($code -eq 404) { return $null }         # Hash desconocido en VT
        if ($code -eq 429) { return "RATELIMIT" }   # Limite alcanzado
        return "ERROR:$_"
    }
}

# ================================================================
#  BUCLE PRINCIPAL DE VERIFICACION
# ================================================================
$hashesVistos = @{}  # evitar repetir el mismo hash

foreach ($proc in $paraVerificar) {
    $hash = $proc.SHA256
    if ([string]::IsNullOrEmpty($hash)) { continue }
    if ($hashesVistos.ContainsKey($hash)) { continue }
    $hashesVistos[$hash] = $true

    $verificados++
    $nombre = $proc.Nombre
    $ruta   = $proc.Ruta

    Write-Host ("  [{0}/{1}] {2,-30} {3}" -f $verificados, $total, $nombre, $hash.Substring(0,16) + "...")

    $resultado = Invoke-VTHash -hash $hash -apiKey $VtApiKey

    # Respetar limite de velocidad: 4 peticiones/minuto = 1 cada 15s
    Start-Sleep -Seconds 16

    if ($resultado -eq "RATELIMIT") {
        Write-Log "Limite de tasa alcanzado. Esperando 65 segundos..." "INFO"
        Start-Sleep -Seconds 65
        $resultado = Invoke-VTHash -hash $hash -apiKey $VtApiKey
    }

    if ($null -eq $resultado) {
        # Hash no conocido por VT (puede ser software muy nuevo o personalizado)
        $linea = "  [?] DESCONOCIDO EN VT: $nombre | $hash"
        Write-Log "Hash no encontrado en VT: $nombre" "INFO"
        Add-Content $Log $linea
        Add-Content $VtOut $linea
        Add-Content $VtOut "      Ruta: $ruta"
        Add-Content $VtOut ""
        continue
    }

    if ($resultado -is [string] -and $resultado.StartsWith("ERROR")) {
        Write-Log "Error consultando VT para $nombre : $resultado" "INFO"
        Add-Content $Log "  [!] Error VT: $nombre - $resultado"
        continue
    }

    # Parsear respuesta
    try {
        $stats     = $resultado.data.attributes.last_analysis_stats
        $malicious = [int]($stats.malicious)
        $suspicious= [int]($stats.suspicious)
        $undetected= [int]($stats.undetected)
        $total_av  = $malicious + $suspicious + $undetected + [int]($stats.harmless)
        $nombre_vt = $resultado.data.attributes.meaningful_name
        $fecha_vt  = $resultado.data.attributes.last_analysis_date

        $lineaResumen = ("  ARCHIVO : {0}" -f $nombre)
        $lineaHash    = ("  SHA256  : {0}" -f $hash)
        $lineaRuta    = ("  Ruta    : {0}" -f $ruta)
        $lineaVT      = ("  VT      : {0}/{1} motores detectan amenaza" -f ($malicious + $suspicious), $total_av)

        Add-Content $Log $lineaResumen
        Add-Content $Log $lineaHash
        Add-Content $Log $lineaVT
        Add-Content $VtOut $lineaResumen
        Add-Content $VtOut $lineaHash
        Add-Content $VtOut $lineaRuta
        Add-Content $VtOut $lineaVT

        if ($malicious -gt 0 -or $suspicious -gt 2) {
            $maliciosos++
            $msg = "$nombre detectado por $malicious motores como MALICIOSO (sospechoso: $suspicious)"
            Write-Log $msg "ALERT"
            Add-Content $Log "  [!!!] $msg"
            Add-Content $VtOut "  [!!!] MALICIOSO - $msg"

            if ($malicious -ge 10) {
                Add-Score 50 "Hash detectado como malicioso por $malicious AVs en VT: $nombre"
            } elseif ($malicious -ge 3) {
                Add-Score 30 "Hash detectado por $malicious AVs en VT: $nombre"
            } else {
                Add-Score 15 "Hash sospechoso en VT ($suspicious engines): $nombre"
            }

            # Obtener nombres de familias de malware detectadas
            try {
                $nombres_malware = $resultado.data.attributes.popular_threat_classification.suggested_threat_label
                if ($nombres_malware) {
                    Add-Content $Log "  Familia: $nombres_malware"
                    Add-Content $VtOut "  Familia: $nombres_malware"
                }
            } catch {}

        } elseif ($malicious -eq 0 -and $suspicious -le 2) {
            Write-Log "$nombre - Limpio en VT ($undetected sin deteccion)" "OK"
            Add-Content $VtOut "  [OK] Limpio en VirusTotal"
        }

        # Mostrar motores que detectaron algo
        if ($malicious -gt 0) {
            Add-Content $VtOut "  Motores que detectaron:"
            $resultado.data.attributes.last_analysis_results.PSObject.Properties |
                Where-Object { $_.Value.category -in @("malicious","suspicious") } |
                ForEach-Object {
                    Add-Content $VtOut ("    - {0,-25}: {1}" -f $_.Name, $_.Value.result)
                }
        }

        Add-Content $Log ""
        Add-Content $VtOut ""

    } catch {
        Write-Log "Error parseando respuesta VT para $nombre : $_" "INFO"
    }
}

# ================================================================
#  RESUMEN VIRUSTOTAL
# ================================================================
Add-Content $VtOut $Sep
Add-Content $VtOut "  RESUMEN: $verificados hashes verificados | $maliciosos detectados como maliciosos"
Add-Content $VtOut $Sep

Add-Content $Log ""
Add-Content $Log $Sep
Add-Content $Log "  RESUMEN VT: $verificados verificados | $maliciosos maliciosos detectados"
Add-Content $Log $Sep

Write-Host "`n  [M3] Verificacion VT completada: $verificados hashes | $maliciosos maliciosos"

# ================================================================
#  GUARDAR SCORE
# ================================================================
Set-Content $ScoreFile "SCORE=$Score`nALERTAS=$Alertas"
