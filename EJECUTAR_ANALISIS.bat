@echo off
:: ================================================================
::  SECURITY ANALYZER v2.0 - Lanzador Principal
::  Orquesta los 4 modulos de analisis en orden
::  Requiere: Ejecutar como Administrador
:: ================================================================

net session >nul 2>&1
if %errorLevel% NEQ 0 (
    echo.
    echo  [!] ERROR: Ejecutar como Administrador.
    pause & exit /b 1
)

setlocal enabledelayedexpansion

:: Directorio donde están los scripts (mismo que este .bat)
set "DIR=%~dp0"
if "%DIR:~-1%"=="\" set "DIR=%DIR:~0,-1%"
set "OUTDIR=%DIR%\reports"

:: Crear carpeta de salida
if not exist "%OUTDIR%" mkdir "%OUTDIR%"

:: Ficheros de datos intermedios (JSON simple en .txt)
set "DATA_FILE=%OUTDIR%\data_raw.txt"
set "SCORE_FILE=%OUTDIR%\score.txt"
set "HTML_OUT=%OUTDIR%\reporte_seguridad.html"
set "ZIP_OUT=%OUTDIR%\reporte_seguridad.zip"

:: Limpiar ejecuciones anteriores
if exist "%DATA_FILE%" del "%DATA_FILE%"
if exist "%SCORE_FILE%" del "%SCORE_FILE%"

:: Variables globales de puntuacion (se pasan entre modulos via archivo)
echo SCORE=0>  "%SCORE_FILE%"
echo ALERTAS=0>> "%SCORE_FILE%"

cls
echo.
echo  ================================================================
echo   SECURITY ANALYZER v2.0
echo   Analisis de BotNet / Mineria / Malware / Persistencia
echo  ================================================================
echo.
echo  Carpeta de salida: %OUTDIR%
echo.
echo  Modulos que se ejecutaran:
echo    [1] Analisis Base del Sistema (bat)
echo    [2] Analisis Profundo con PowerShell
echo    [3] Verificacion de Hashes en VirusTotal
echo    [4] Generacion de Reporte HTML
echo.
echo  Tiempo estimado: 2-5 minutos segun el sistema.
echo.
pause

:: Medir solo el tiempo del analisis (modulos 1-3), sin contar la espera inicial.
set "ANALYSIS_START_UNIX_MS="
for /f "delims=" %%T in ('powershell -NoProfile -Command "[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()"') do set "ANALYSIS_START_UNIX_MS=%%T"

:: ---- MODULO 1: Analisis base ----
echo.
echo  [MODULO 1/4] Ejecutando analisis base del sistema...
set "M1_START_UNIX_MS="
for /f "delims=" %%T in ('powershell -NoProfile -Command "[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()"') do set "M1_START_UNIX_MS=%%T"
if not defined M1_START_UNIX_MS set "M1_START_UNIX_MS=0"

call "%DIR%\modulo1_base.bat" "%OUTDIR%" "%SCORE_FILE%"

set "M1_ERROR=%ERRORLEVEL%"
set "M1_STATUS=analizada"
set "M1_ERRORS=0"
if not "%M1_ERROR%"=="0" (
    set "M1_STATUS=error"
    set "M1_ERRORS=1"
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%DIR%\modulo0_estado.ps1" -OutDir "%OUTDIR%" -Module M1 -StartUnixMs !M1_START_UNIX_MS! -Status !M1_STATUS! -ErrorCount !M1_ERRORS!
if errorlevel 1 (
    echo [!!!] No se pudo guardar el estado del Modulo 1.
    pause
    exit /b 1
)

if "%M1_ERROR%"=="0" goto M1_OK

echo [!!!] MODULO 1 FALLIDO
echo ERRORLEVEL=%M1_ERROR%
pause
exit /b 1

:M1_OK
echo [OK] MODULO 1 completado correctamente.
echo.

:: ---- MODULO 2: PowerShell profundo ----
echo.
echo  [MODULO 2/4] Ejecutando analisis profundo (PowerShell)...
powershell -ExecutionPolicy Bypass -File "%DIR%\modulo2_profundo.ps1" -OutDir "%OUTDIR%" -ScoreFile "%SCORE_FILE%"

set "M2_ERROR=%ERRORLEVEL%"

if "%M2_ERROR%"=="0" goto M2_OK

echo [!!!] MODULO 2 FALLIDO
echo ERRORLEVEL=%M2_ERROR%
pause
exit /b 1

:M2_OK
echo [OK] MODULO 2 completado correctamente.
echo.

:: ---- MODULO 3: VirusTotal hashes ----
echo.
echo  [MODULO 3/4] Verificando hashes contra VirusTotal...
powershell -ExecutionPolicy Bypass -File "%DIR%\modulo3_virustotal.ps1" -OutDir "%OUTDIR%" -ScoreFile "%SCORE_FILE%"
set "M3_ERROR=%ERRORLEVEL%"

if "%M3_ERROR%"=="0" goto M3_OK

echo [!!!] MODULO 3 FALLIDO
echo ERRORLEVEL=%M3_ERROR%
pause
exit /b 1

:M3_OK
echo [OK] MODULO 3 completado correctamente.
echo.

:: ---- MODULO 4: Generar HTML ----
echo.
echo  [MODULO 4/4] Generando reporte HTML...
if defined ANALYSIS_START_UNIX_MS (
    powershell -ExecutionPolicy Bypass -File "%DIR%\modulo4_html.ps1" -OutDir "%OUTDIR%" -ScoreFile "%SCORE_FILE%" -HtmlOut "%HTML_OUT%" -AnalysisStartUnixMs !ANALYSIS_START_UNIX_MS!
) else (
    powershell -ExecutionPolicy Bypass -File "%DIR%\modulo4_html.ps1" -OutDir "%OUTDIR%" -ScoreFile "%SCORE_FILE%" -HtmlOut "%HTML_OUT%"
)

set "M4_ERROR=%ERRORLEVEL%"

if "%M4_ERROR%"=="0" goto M4_OK

echo [!!!] MODULO 4 FALLIDO
echo ERRORLEVEL=%M4_ERROR%
pause
exit /b 1

:M4_OK
echo [OK] MODULO 4 completado correctamente.
echo.

:: ---- Crear ZIP con todos los resultados ----
echo.
echo  [ZIP] Comprimiendo los archivos de reports...
powershell -NoProfile -ExecutionPolicy Bypass -File "%DIR%\crear_reporte_zip.ps1" -OutDir "%OUTDIR%"
set "ZIP_ERROR=%ERRORLEVEL%"

if "%ZIP_ERROR%"=="0" goto ZIP_OK

echo [!!!] No se pudo crear el archivo ZIP.
echo ERRORLEVEL=%ZIP_ERROR%
pause
exit /b 1

:ZIP_OK
echo [OK] Archivo ZIP creado: %ZIP_OUT%
echo  Revisa los datos sensibles antes de compartir el paquete.
echo.

:: ---- Abrir reporte ----
echo.
echo  ================================================================
echo   Analisis completado.
echo   Reporte: %HTML_OUT%
echo   ZIP:     %ZIP_OUT%
echo  ================================================================
echo.
start "" "%HTML_OUT%"

endlocal
pause
exit /b 0
