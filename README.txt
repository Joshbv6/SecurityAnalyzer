================================================================
  SECURITY ANALYZER v2.0
  Analisis de BotNet / Mineria / Malware / Persistencia
  Compatible con Windows 10 / Windows 11
================================================================

ESTRUCTURA DE ARCHIVOS
-----------------------
SecurityAnalyzer/
  EJECUTAR_ANALISIS.bat     <- PUNTO DE ENTRADA PRINCIPAL
  modulo1_base.bat          <- Analisis del sistema en batch
  modulo2_profundo.ps1      <- Analisis profundo con PowerShell
  modulo3_virustotal.ps1    <- Verificacion de hashes en VirusTotal
  modulo4_html.ps1          <- Generacion del reporte HTML
  README.txt                <- Este archivo

COMO EJECUTAR
-------------
1. Copia toda la carpeta SecurityAnalyzer/ a tu escritorio
   o a cualquier ruta local (evita rutas de red).

2. Haz CLIC DERECHO sobre EJECUTAR_ANALISIS.bat
   y selecciona "Ejecutar como administrador".

3. Espera entre 2 y 5 minutos segun el sistema y la
   velocidad de tu conexion (si VT esta activado).

4. El reporte HTML se abrira automaticamente en tu
   navegador al finalizar.

   Tambien puedes encontrar todos los ficheros en:
   \reports


CONFIGURAR VIRUSTOTAL (OPCIONAL PERO RECOMENDADO)
--------------------------------------------------
El Modulo 3 verifica los hashes SHA256 de los ejecutables
activos contra la base de datos de VirusTotal.

Para activarlo necesitas una API Key GRATUITA:

  1. Ve a https://www.virustotal.com y crea una cuenta.
  2. Inicia sesion y ve a tu perfil (esquina superior derecha).
  3. Haz clic en "API Key".
  4. Copia la clave (cadena de 64 caracteres).
  5. Crea el archivo:   C:\Users\TU_USUARIO\.vtapikey
     (puedes hacerlo con el Bloc de notas: Archivo -> Guardar como)
  6. Pega SOLO la clave en ese archivo y guarda.

  Limites de la API gratuita:
    - 4 peticiones por minuto
    - 500 peticiones por dia
  El script respeta estos limites automaticamente.


QUE ANALIZA CADA MODULO
------------------------

MODULO 1 - Analisis Base (batch)
  - Procesos activos (mineros, RATs, DDoS tools)
  - Conexiones de red y puertos C2/mineria
  - Claves de registro de autoarranque
  - Tareas programadas
  - Servicios de Windows
  - Archivo HOSTS y DNS
  - Ejecutables en carpetas temporales
  - Cuentas de usuario y administradores
  - Estado de Windows Defender y Firewall

MODULO 2 - Analisis Profundo (PowerShell)
  - Hashes SHA256 de todos los procesos con firma digital
  - Deteccion de Process Hollowing (proceso del sistema
    corriendo desde ruta incorrecta)
  - Procesos del sistema con multiples instancias
  - DLLs cargadas en procesos criticos desde rutas anomalas
  - Subscripciones WMI (metodo de persistencia avanzado)
  - Historial de PowerShell con patrones de malware
    (IEX, DownloadString, EncodedCommand, AMSI bypass...)
  - Mapa conexiones -> proceso con deteccion de procesos
    del sistema con IPs externas
  - Drivers del kernel en rutas no estandar
  - Claves de registro de persistencia avanzada
    (Winlogon, Image File Execution Options, BootExecute...)
  - Ejecutables nuevos/modificados en rutas criticas
    (ultimas 72 horas)

MODULO 3 - VirusTotal
  - Calcula SHA256 de todos los ejecutables en memoria
  - Prioriza procesos sin firma digital o en rutas sospechosas
  - Consulta la API de VT y muestra:
      * Numero de motores que detectan amenaza
      * Nombres de familias de malware
      * Motores especificos que alertaron
  - Respeta los limites de la API gratuita automaticamente

MODULO 4 - Reporte HTML
  - Dashboard visual con nivel de riesgo
  - Barra de puntuacion con colores (verde/amarillo/rojo)
  - Tabla de alertas por modulo
  - Logs completos con pestanas y resaltado de alertas
  - Recomendaciones segun el nivel detectado


SISTEMA DE PUNTUACION
----------------------
Cada alerta suma puntos al score total:

  Proceso minero conocido activo          +35 pts
  RAT / BotNet activo                     +45 pts
  Herramienta DDoS activa                 +40 pts
  Puerto C2 activo                        +20 pts
  Puerto de mineria activo                +25 pts
  Process Hollowing detectado             +40 pts
  Proceso del sistema duplicado           +35 pts
  DLL en proceso critico desde Temp       +25 pts
  Subscripciones WMI activas              +30 pts
  Comando malicioso en historial PS       +20 pts
  Proceso sistema con IP externa          +30 pts
  Driver en ruta no estandar              +35 pts
  Winlogon Shell/Userinit alterado        +40 pts
  EXE reciente en System32                +30 pts
  Hash malicioso en VT (>10 AVs)          +50 pts
  Hash malicioso en VT (3-10 AVs)         +30 pts
  Hash sospechoso en VT (<3 AVs)          +15 pts
  Autoarranque desde ruta Temp            +20 pts
  Windows Defender desactivado            +20 pts
  CPU > 85%%                               +20 pts
  Ejecutables en carpeta TEMP             +10 pts

  Niveles de riesgo:
    0-9   pts  -> BAJO         (verde)
    10-29 pts  -> BAJO-MEDIO   (amarillo claro)
    30-59 pts  -> MEDIO        (naranja)
    60+   pts  -> ALTO         (rojo)


LIMITACIONES CONOCIDAS
----------------------
- No detecta rootkits que ocultan procesos al SO.
- Los nombres de malware modernos son aleatorios;
  el script detecta comportamiento, no solo nombres.
- La verificacion VT requiere conexion a Internet.
- Algunos analisis de DLLs pueden fallar en procesos
  protegidos (anticheat, antivirus, LSA Protected).
- La puntuacion es orientativa, no un veredicto definitivo.
  Un score bajo no garantiza ausencia de infeccion.


PRIVACIDAD
----------
Este script NO envia datos a ningun servidor excepto:
- Los hashes SHA256 de ejecutables a VirusTotal
  (si la API Key esta configurada).
Los hashes son identificadores anonimos del fichero,
no contienen el contenido del archivo.


================================================================
  Para soporte o mejoras, revisa el codigo fuente documentado.
================================================================
