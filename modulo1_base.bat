@echo off
:: ================================================================
::  MODULO 1 - Analisis Base del Sistema
::  Parametros: %1 = OutDir, %2 = ScoreFile
:: ================================================================
setlocal enabledelayedexpansion

set "OUTDIR=%~1"
set "SCORE_FILE=%~2"
set "LOG=%OUTDIR%\modulo1_base.txt"
set "LINEA================================================================"

:: Inicializar contrato estructurado de hallazgos
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0modulo0_hallazgos.ps1" -Operation Reset -OutDir "%OUTDIR%"

:: Inicializar variables de score
set "SCORE=0"
set "ALERTAS=0"

:: Leer score actual
for /f "usebackq tokens=1,2 delims==" %%A in ("%SCORE_FILE%") do (
    if "%%A"=="SCORE"   set "SCORE=%%B"
    if "%%A"=="ALERTAS" set "ALERTAS=%%B"
)

echo. > "%LOG%"
echo %LINEA% >> "%LOG%"
echo  MODULO 1 - ANALISIS BASE DEL SISTEMA >> "%LOG%"
echo  Fecha: %DATE%  Hora: %TIME% >> "%LOG%"
echo  Equipo: %COMPUTERNAME%   Usuario: %USERNAME% >> "%LOG%"
echo %LINEA% >> "%LOG%"
echo. >> "%LOG%"

:: ---- Info del sistema ----
echo  [M1] Recopilando informacion del sistema...
echo [SISTEMA] >> "%LOG%"
systeminfo | findstr /i "Nombre OS Version Fabricante Procesador Memoria" >> "%LOG%" 2>nul
echo. >> "%LOG%"

:: ---- PROCESOS ----
echo  [M1] Analizando procesos...
echo [PROCESOS] >> "%LOG%"

set "PROC_MINEROS=xmrig.exe minerd.exe cpuminer.exe cgminer.exe bfgminer.exe nicehashminer.exe ethminer.exe nbminer.exe phoenixminer.exe teamredminer.exe lolminer.exe gminer.exe t-rex.exe kawpowminer.exe wildrig.exe cryptonight.exe claymore.exe excavator.exe cast_xmr.exe srbminer.exe"
set "PROC_BOTNET=darkcomet.exe njrat.exe nanocore.exe remcos.exe asyncrat.exe quasarrat.exe emotet.exe trickbot.exe dridex.exe agent.exe"
set "PROC_DDOS=loic.exe hoic.exe pyloris.exe slowloris.exe hulk.exe"

for %%P in (%PROC_MINEROS%) do (
    tasklist /FI "IMAGENAME eq %%P" 2>nul | find /i "%%P" >nul
    if !errorlevel! EQU 0 (
        echo  [ALERT] [+35 pts] MINERO ACTIVO: %%P >> "%LOG%"
        echo  [ALERTA] Minero detectado: %%P
        set /a SCORE+=35
        set /a ALERTAS+=1
    )
)

for %%P in (%PROC_BOTNET%) do (
    tasklist /FI "IMAGENAME eq %%P" 2>nul | find /i "%%P" >nul
    if !errorlevel! EQU 0 (
        echo  [ALERT] [+45 pts] RAT/BOTNET ACTIVO: %%P >> "%LOG%"
        powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0modulo0_hallazgos.ps1" -Operation ProcessPaths -ProcessName "%%P" -OutDir "%OUTDIR%" >> "%LOG%" 2>&1
        echo  [ALERTA CRITICA] RAT/BotNet detectado: %%P
        set /a SCORE+=45
        set /a ALERTAS+=1
    )
)

for %%P in (%PROC_DDOS%) do (
    tasklist /FI "IMAGENAME eq %%P" 2>nul | find /i "%%P" >nul
    if !errorlevel! EQU 0 (
        echo  [ALERT] [+40 pts] HERRAMIENTA DDoS ACTIVA: %%P >> "%LOG%"
        echo  [ALERTA CRITICA] DDoS tool detectada: %%P
        set /a SCORE+=40
        set /a ALERTAS+=1
    )
)

echo. >> "%LOG%"
echo -- Lista completa de procesos -- >> "%LOG%"
tasklist /FO CSV >> "%LOG%" 2>nul
echo. >> "%LOG%"

:: ---- CPU ----
echo  [M1] Midiendo uso de CPU...
for /f "tokens=2 delims==" %%C in ('wmic cpu get loadpercentage /value 2^>nul ^| findstr "="') do set "CPU_USO=%%C"
if defined CPU_USO (
    echo [CPU] Uso actual: !CPU_USO!%% >> "%LOG%"
    if !CPU_USO! GTR 85 (
        echo  [ALERT] [+20 pts] CPU ELEVADA: !CPU_USO!%% - Posible mineria >> "%LOG%"
        echo  [ALERTA] CPU al !CPU_USO!%%
        set /a SCORE+=20
        set /a ALERTAS+=1
    ) else (
        echo  [OK] CPU normal: !CPU_USO!%%
    )
)
echo. >> "%LOG%"

:: ---- RED ----
echo  [M1] Analizando conexiones de red...
echo [RED - CONEXIONES ACTIVAS] >> "%LOG%"
netstat -ano >> "%LOG%" 2>nul
echo. >> "%LOG%"

set "PUERTOS_C2=4444 5555 6666 6667 6668 6669 1080 31337 54321 65535 9001 9030"
set "PUERTOS_MINERIA=3333 3334 4444 5555 7777 8333 9999 14444 14433 45560"

echo [RED - PUERTOS CONOCIDOS (CONTEXTO)] >> "%LOG%"
for %%P in (%PUERTOS_C2%) do (
    netstat -ano | findstr /C:":%%P " >nul 2>&1
    if !errorlevel! EQU 0 (
        echo  [INFO] Puerto habitual de C2 observado: %%P. Se muestra como contexto, no se puntua sin proceso y estado. >> "%LOG%"
        netstat -ano | findstr /C:":%%P " >> "%LOG%"
    )
)

for %%P in (%PUERTOS_MINERIA%) do (
    netstat -ano | findstr /C:":%%P " >nul 2>&1
    if !errorlevel! EQU 0 (
        echo  [INFO] Puerto habitual de mineria observado: %%P. Se muestra como contexto, no se puntua sin proceso y estado. >> "%LOG%"
        netstat -ano | findstr /C:":%%P " >> "%LOG%"
    )
)
echo. >> "%LOG%"

:: ---- REGISTRO ----
echo  [M1] Revisando claves de autoarranque...
echo [REGISTRO - AUTOARRANQUE] >> "%LOG%"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" >> "%LOG%" 2>nul
reg query "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" >> "%LOG%" 2>nul
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" >> "%LOG%" 2>nul
reg query "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" >> "%LOG%" 2>nul
reg query "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run" >> "%LOG%" 2>nul
echo. >> "%LOG%"

:: Rutas sospechosas en Run
for /f "tokens=* skip=2" %%R in ('reg query "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" 2^>nul') do (
    echo %%R | findstr /i "\\temp\\ \\tmp\\ \\appdata\\local\\temp" >nul
    if !errorlevel! EQU 0 (
        echo  [ALERT] [+20 pts] Autoarranque desde Temp: %%R >> "%LOG%"
        echo  [ALERTA] Autoarranque desde Temp: %%R
        set /a SCORE+=20
        set /a ALERTAS+=1
    )
)

:: ---- TAREAS PROGRAMADAS ----
echo  [M1] Revisando tareas programadas...
echo [TAREAS PROGRAMADAS] >> "%LOG%"
schtasks /query /fo CSV /nh >> "%LOG%" 2>nul
echo. >> "%LOG%"

:: Revisar firmas de hallazgos y acciones de tareas con Authenticode
echo  [M1] Comprobando firmas digitales de hallazgos...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0modulo1_firmas.ps1" -OutDir "%OUTDIR%"
if errorlevel 1 (
    echo  [!] No se pudo completar la comprobacion de firmas. >> "%LOG%"
    echo  [!] No se pudo completar la comprobacion de firmas.
)

:: ---- SERVICIOS ----
echo  [M1] Revisando servicios...
echo [SERVICIOS] >> "%LOG%"
sc query type= all state= all >> "%LOG%" 2>nul
echo. >> "%LOG%"

:: ---- HOSTS ----
echo  [M1] Revisando archivo HOSTS...
echo [ARCHIVO HOSTS] >> "%LOG%"
type "C:\Windows\System32\drivers\etc\hosts" >> "%LOG%" 2>nul
echo. >> "%LOG%"

for /f "tokens=*" %%H in ('findstr /v "^#" "C:\Windows\System32\drivers\etc\hosts" 2^>nul ^| findstr /r "[0-9]"') do (
    echo %%H | findstr /v "127.0.0.1\|::1\|0.0.0.0\| localhost" >nul
    if !errorlevel! EQU 0 (
        echo  [ALERT] [+15 pts] Entrada HOSTS no estandar: %%H >> "%LOG%"
        echo  [ALERTA] Entrada extraña en HOSTS: %%H
        set /a SCORE+=15
        set /a ALERTAS+=1
    )
)

:: ---- DNS ----
echo [DNS] >> "%LOG%"
ipconfig /all | findstr /i "DNS" >> "%LOG%" 2>nul
echo. >> "%LOG%"

:: ---- TEMP ejecutables ----
echo  [M1] Inspeccionando carpetas temporales...
echo [EJECUTABLES EN TEMP] >> "%LOG%"
set "EXES_TEMP=0"
for /f %%F in ('dir /s /b "%TEMP%\*.exe" "%TEMP%\*.ps1" "%TEMP%\*.vbs" "C:\Windows\Temp\*.exe" 2^>nul ^| find /c /v ""') do set "EXES_TEMP=%%F"
dir /s /b "%TEMP%\*.exe" "%TEMP%\*.ps1" "%TEMP%\*.vbs" "C:\Windows\Temp\*.exe" >> "%LOG%" 2>nul
if !EXES_TEMP! GTR 0 (
    echo  [ALERT] [+10 pts] !EXES_TEMP! ejecutables en TEMP >> "%LOG%"
    echo  [ALERTA] !EXES_TEMP! ejecutables en carpeta TEMP
    set /a SCORE+=10
    set /a ALERTAS+=1
)
echo. >> "%LOG%"

:: ---- USUARIOS ----
echo  [M1] Revisando cuentas de usuario...
echo [USUARIOS] >> "%LOG%"
net user >> "%LOG%" 2>nul
net localgroup Administrators >> "%LOG%" 2>nul
net localgroup Administradores >> "%LOG%" 2>nul
echo. >> "%LOG%"

:: ---- DEFENDER ----
echo  [M1] Comprobando Windows Defender...
echo [WINDOWS DEFENDER] >> "%LOG%"
sc query WinDefend >> "%LOG%" 2>nul
sc query WinDefend | findstr "RUNNING" >nul 2>&1
if !errorlevel! NEQ 0 (
    echo  [ALERT] [+20 pts] Defender DETENIDO >> "%LOG%"
    echo  [ALERTA] Windows Defender NO esta activo
    set /a SCORE+=20
    set /a ALERTAS+=1
)
echo. >> "%LOG%"

:: ---- FIREWALL ----
echo [FIREWALL] >> "%LOG%"
netsh advfirewall show allprofiles >> "%LOG%" 2>nul
echo. >> "%LOG%"

:: Guardar score actualizado
echo SCORE=!SCORE!>  "%SCORE_FILE%"
echo ALERTAS=!ALERTAS!>> "%SCORE_FILE%"

:: Exportar hallazgos estructurados conservando el TXT legible
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0modulo0_hallazgos.ps1" -Operation ImportLog -OutDir "%OUTDIR%" -LogPath "%LOG%" -Module "M1"
if errorlevel 1 (
    echo  [!] No se pudo validar el contrato estructurado de hallazgos. >> "%LOG%"
)

echo  [M1] Modulo 1 completado. Score actual: !SCORE! / Alertas: !ALERTAS!
echo   [ESTADO] comprobaciones=analizada; herramientas o permisos faltantes deben revisarse como parcial/error >> "%LOG%"

endlocal & exit /b 0
