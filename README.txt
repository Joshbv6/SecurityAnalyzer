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
  modulo1_firmas.ps1        <- Firmas de hallazgos del Modulo 1
  modulo2_profundo.ps1      <- Analisis profundo con PowerShell
  modulo3_virustotal.ps1    <- Verificacion de hashes en VirusTotal
  modulo4_html.ps1          <- Generacion del reporte HTML por pestañas
  modulo0_config.ps1        <- Configuracion central validada, sin secretos
  modulo0_p5.ps1            <- Inventario local limitado de archivos
  modulo0_vt.ps1             <- Seleccion, cache y limites de reputacion VT
  modulo0_estado.ps1         <- Estado estructurado y duracion del Modulo 1
  modulo0_p1.ps1            <- Funciones compartidas de Defender, eventos e historial
  modulo0_p4.ps1            <- Inventario local de configuracion y postura P4
  crear_reporte_zip.ps1     <- Empaquetado de reports al finalizar
  tests/                    <- Fixtures offline P0-P5/P7
  README.txt                <- Este archivo

COMO EJECUTAR
-------------
1. Copia toda la carpeta SecurityAnalyzer/ a tu escritorio
   o a cualquier ruta local (evita rutas de red).

2. Haz CLIC DERECHO sobre EJECUTAR_ANALISIS.bat
   y selecciona "Ejecutar como administrador".

3. Espera el tiempo necesario segun el equipo, los limites de
   inventario y VirusTotal. Las consultas a VT se limitan y pueden tardar;
   los resultados recientes se pueden reutilizar desde cache local.

4. El reporte HTML se abrira automaticamente en tu
   navegador al finalizar.

   Tambien puedes encontrar todos los ficheros en:
   \reports
   \reports\reporte_seguridad.zip (paquete listo para compartir)


CONFIGURAR VIRUSTOTAL (OPCIONAL PERO RECOMENDADO)
--------------------------------------------------
El Modulo 3 verifica los hashes SHA256 de los ejecutables
priorizados de procesos activos (M2) y binarios referenciados por persistencia
P2 (P5) contra la base de datos de VirusTotal.

Para activarlo necesitas una API Key GRATUITA:

  1. Ve a https://www.virustotal.com y crea una cuenta.
  2. Inicia sesion y ve a tu perfil (esquina superior derecha).
  3. Haz clic en "API Key".
  4. Copia la clave (cadena de 64 caracteres).
  5. Crea el archivo:   C:\Users\TU_USUARIO\.vtapikey
     (puedes hacerlo con el Bloc de notas: Archivo -> Guardar como)
  6. Pega SOLO la clave en ese archivo y guarda.

  Tambien puedes definir `SECURITY_ANALYZER_VT_API_KEY` o `VT_API_KEY`.
  El script valida el formato de 64 caracteres sin mostrar ni registrar
  el valor. Si falta o es invalida, VT se omite y el informe indica
  "no consultado", no "limpio".

  Limites de la API gratuita:
    - 4 peticiones por minuto
    - 500 peticiones por dia
  El script respeta estos limites automaticamente.


QUE ANALIZA CADA MODULO
------------------------

MODULO 1 - Analisis Base (batch)
  - Procesos activos (mineros, RATs, DDoS tools), con PID y ruta del
    ejecutable para procesos RAT/BotNet detectados cuando Windows los expone
  - Conexiones de red y puertos C2/mineria conocidos como contexto
  - Claves de registro de autoarranque
  - Tareas programadas: inventario y acciones ejecutadas
  - Firma Authenticode de procesos indicadores conocidos, archivos en TEMP
    y acciones/autoarranques sospechosos
  - Inventario de servicios de Windows
  - Archivo HOSTS y DNS
  - Ejecutables en carpetas temporales
  - Cuentas de usuario y administradores
  - Estado de Windows Defender y Firewall

MODULO 2 - Analisis Profundo (PowerShell)
  - Hashes SHA256 de procesos activos accesibles, con firma y contexto
  - Ruta inesperada de proceso critico (comparacion de rutas;
    no inspeccion de memoria ni deteccion real de process hollowing)
  - Procesos del sistema con multiples instancias
  - DLLs cargadas en procesos criticos desde rutas anomalas
  - Subscripciones WMI (metodo de persistencia avanzado)
  - Analisis defensivo de las ultimas N lineas del historial de PowerShell;
    solo busca patrones combinados, no ejecuta comandos ni suma puntos
  - Estado de Defender: proteccion en tiempo real, antiguedad de firmas,
    exclusiones y detecciones recientes cuando los cmdlets estan disponibles
  - Cronologia local de eventos de PowerShell, tareas, servicios, Defender
    y creacion de procesos (Security/4688 cuando se puede consultar)
  - Servicios y drivers: comando, cuenta/inicio/estado, firma, hash SHA256,
    ACL de archivo/carpeta, ruta no entrecomillada y cambios recientes
  - Autoarranques de Run/RunOnce (vistas 32/64), Startup, Winlogon, IFEO,
    AppInit/AppCert, LSA, ubicaciones shell/COM seleccionadas, BITS, tareas
    y servicios; se inspeccionan sin ejecutarlos
  - WMI: filtros, consumidores y bindings correlacionados con baseline SCM;
    el numero de objetos por si solo no suma puntos
  - Red local P3: TCP en escucha/establecido y endpoints UDP con PID,
    nombre, ruta y firma cuando es accesible; IPv4/IPv6 clasificados como
    privados, reservados, loopback, link-local o publicos
  - Cache DNS, archivo HOSTS, proxies de usuario/WinHTTP y rutas locales
  - Perfiles y reglas efectivas de Firewall con direccion, accion, programa,
    puertos y origen local/directiva cuando Windows lo informa
  - Postura P4: version/build, hotfixes y actualizaciones de seguridad en
    cache local; cuentas y administradores locales, invitado y politicas de
    cuenta; RDP/WinRM/SMB; UAC, Firewall, Secure Boot, TPM y Device Guard
  - Inventario de software registrado por Windows (Uninstall 32/64 bits y
    Appx); cobertura parcial declarada para aplicaciones portables/no registradas
  - Inventario P5 local acotado: binarios referenciados por persistencia P2,
    TEMP, Startup, AppData/ProgramData y raices locales configuradas
  - SHA256, firma/firmante, fechas, tamano y metadatos PE basicos; no ejecuta
    los archivos y no puntua por ubicacion o ausencia de firma por si solas
  - Limites visibles de cantidad, tiempo, profundidad y tamano; junctions,
    enlaces/reparse points y unidades de red se omiten
  - YARA local solo si se habilita expresamente y se configuran el ejecutable
    y reglas. YARA no se instala ni se activa por defecto; no se lanza Defender
    para evitar escaneos o acciones de remediacion no solicitadas
  - Claves de registro de persistencia avanzada
    (Winlogon, Image File Execution Options, BootExecute...)
  - Ejecutables nuevos/modificados en rutas criticas
    (ultimas 72 horas)
  - Acciones y frecuencia de tareas programadas, ultima/proxima ejecucion,
    argumentos sospechosos y firma Authenticode
  - El HTML muestra tareas que sumaron puntos; el registro completo del
    modulo incluye el inventario. La frecuencia por si sola no indica
    actividad maliciosa ni suma puntos
  - Firma y estado de confianza de procesos activos, DLLs y ejecutables recientes

MODULO 3 - VirusTotal
  - Consulta solo hashes SHA256 de procesos sospechosos/sin firma y binarios
    referenciados por mecanismos de persistencia P2
  - No sube archivos ni calcula hashes de procesos por su cuenta
  - La muestra aleatoria esta desactivada por defecto; si se configura, usa
    una semilla reproducible y el informe declara que es una muestra
  - Cache local por hash durante 7 dias, en
    %LOCALAPPDATA%\SecurityAnalyzer (fuera de reports y del ZIP)
  - Limites configurables por ejecucion/dia/minuto, timeout y reintentos
    limitados; se mantiene un contador diario local y un bloqueo para evitar
    ejecuciones concurrentes que excedan la cuota
  - Distingue malicious, suspicious, undetected, harmless, unknown, error y
    hashes no consultados. Las detecciones y desconocidos no significan lo
    mismo; las consultas divulgan el hash al proveedor

MODULO 4 - Reporte HTML
  - Pestañas por módulo: Módulos 1-3 y resumen del Módulo 4
  - Dashboard visual con nivel de riesgo
  - Barra de puntuacion con colores (verde/amarillo/rojo)
  - Tabla de alertas por modulo
  - Trazabilidad de cada incremento de puntos, desglose por modulo y aviso
    cuando los logs no permiten reconciliar el score total
  - Duracion total M1-M3 y estado/duracion/version de esos modulos; M4 guarda
    su propia duracion en `modulo4_estado.json`
  - Tabla de tareas sospechosas de Módulo 2 con frecuencia y ultima/proxima ejecucion
  - Rutas de los archivos encontrados en TEMP junto al incremento de puntuacion
  - Estado/actividad de Defender, cronologia local de eventos e indicadores
    del historial de PowerShell dentro de la pestaña del Módulo 2
  - Estado P4, software y recomendaciones en `reports\postura_p4.json`
    y dentro de la pestaña del Módulo 2
  - Inventario P2 desplegable de servicios, drivers, autoarranques,
    consumidores WMI, BITS y solo las acciones de tareas que puntuaron
  - Inventario de red P3 y ayudas contextuales con iconos de informacion
    para explicar comprobaciones y limites en lenguaje sencillo
  - Postura P4 con fuente/estado por comprobacion, recomendaciones explicadas
    y software instalado; no modifica el sistema ni suma puntos
  - Log completo dentro de la pestaña correspondiente
  - Recomendaciones segun el nivel detectado
  - ZIP con una lista permitida de artefactos conocidos de reports; excluye
    archivos ajenos, configuraciones locales, temporales y el ZIP anterior

Las listas de puertos conocidos de Módulo 1 son contexto y no suman puntos
por si solas. P3 consulta solo el equipo local; limita TCP/UDP a 2500 filas
por tipo, DNS y rutas a 500 filas, Firewall a 500 reglas y HOSTS a 5000 lineas.
Un limite alcanzado o una fuente no disponible se muestra como parcial/error;
no significa que no haya actividad.

CONFIGURACION P4
----------------
Las recomendaciones se generan segun valores observados, no cambian politicas
y no afectan al score. Opcionalmente, crea `security_analyzer_p4_config.json`
junto al script o define `SECURITY_ANALYZER_P4_CONFIG` con la ruta al JSON:

  {
    "disabledRecommendationIds": ["rdp-enabled"],
    "textOverrides": {
      "guest-enabled": "Texto aprobado por la organizacion"
    }
  }

Los IDs se muestran junto a cada recomendacion del HTML. Esta configuracion
solo puede desactivar recomendaciones conocidas o cambiar su texto; no cambia
las comprobaciones. El archivo local predeterminado esta excluido de Git.

La busqueda de actualizaciones usa el agente de Windows Update en modo sin
conexion (`Online=false`), sin consultar Internet ni descargar parches; los
resultados reflejan solo los metadatos locales disponibles, cuya antiguedad
puede ser desconocida. Un listado vacio no demuestra que todos los parches
esten instalados. Las politicas de inicio de sesion se obtienen de `net
accounts`; politicas de dominio pueden requerir una revision aparte. El
origen de politica se indica solo cuando la fuente de Windows lo informa;
cuando no se puede determinar, aparece expresamente como no determinado.
El inventario de software cubre registros Uninstall y paquetes Appx, no
aplicaciones portables o instalaciones no registradas. Ninguna consulta P4
envia datos fuera del equipo, instala actualizaciones ni cambia politicas o
protecciones. La consulta sin conexion puede activar el agente local de
Windows Update a demanda.

CONFIGURACION DE MEJORAS P1
---------------------------
Estas opciones son variables de entorno opcionales. Los valores fuera del
rango permitido se registran como advertencia y se usa el valor por defecto.

  SECURITY_ANALYZER_EVENT_DAYS       Ventana de eventos: 7 dias (1-30)
  SECURITY_ANALYZER_EVENT_LIMIT      Maximo de eventos: 200 (10-500)
  SECURITY_ANALYZER_HISTORY_LINES    Lineas de historial: 50 (1-500)
  SECURITY_ANALYZER_PRIVACY_MODE     Privacidad: activada por defecto.
                                     Use 0/false/no/off para incluir las lineas
                                     con redaccion basica en el log y JSON.
  SECURITY_ANALYZER_EXCEPTIONS_FILE  Ruta opcional al JSON de excepciones
                                     locales; por defecto, junto al script.

El archivo de excepciones es opcional, local y no versionado:

  {
    "exceptions": [
      {
        "scope": "service",
        "match": "NombreExactoDelServicio",
        "reason": "Motivo revisable",
        "createdAt": "2026-12-11",
        "expiresAt": "2027-12-11"
      }
    ]
  }

Los alcances admitidos son task, service, driver, autorun y wmi. La coincidencia
es exacta por nombre u origen. Las excepciones se muestran en el informe y en
el log, pero nunca ocultan entradas ni eliminan puntos.

Los eventos se consultan en los canales locales disponibles. Security/4688
depende de que la auditoria y retencion ya esten configuradas; el analizador
no las habilita ni cambia. Los mensajes originales y argumentos de eventos
se omiten. PSReadLine no proporciona fecha por comando; solo se guarda cuando
se recopilo el historial. Ninguna consulta de Defender inicia un escaneo.
Las ACL muestran reglas que pueden conceder escritura al usuario/grupos;
no sustituyen un calculo completo de acceso efectivo. Los servicios y drivers
fuera de rutas estandar se muestran junto con firma y permisos; la ruta por si
sola no es un veredicto. Los trabajos BITS y las entradas de autoarranque son
evidencia para revision, no hallazgos maliciosos automaticos. En el inventario
P2 se conserva el indicador `-EncodedCommand`/`-EncodedArguments`, pero se
redacta su contenido en logs y reportes.

CONFIGURACION CENTRAL P5-P7
---------------------------
La configuracion es opcional, local y no versionada. Crea
`security_analyzer_config.json` junto a los scripts o define
`SECURITY_ANALYZER_CONFIG_FILE` con la ruta del JSON. No se admiten claves,
contraseñas, tokens ni credenciales en este archivo; los valores desconocidos
o fuera de rango generan advertencia y usan valores seguros predeterminados.

  {
    "eventDays": 7,
    "eventLimit": 200,
    "historyLines": 50,
    "privacyMode": true,
    "fileScanEnabled": true,
    "fileRoots": ["D:\\Aplicaciones"],
    "fileMaxFiles": 1500,
    "fileMaxSeconds": 60,
    "fileMaxDepth": 3,
    "fileMaxSizeMB": 100,
    "fileAnalyzer": "none",
    "vtCacheDays": 7,
    "vtDailyLimit": 500,
    "vtRequestsPerMinute": 4,
    "vtMaxHashes": 20,
    "vtRetries": 2,
    "vtTimeoutSeconds": 20,
    "vtSampleSize": 0,
    "vtSampleSeed": 0,
    "moduleTimeoutSeconds": 900
  }

Las raices configuradas deben ser rutas locales en unidades fijas; no se
siguen rutas UNC, unidades de red ni junctions/reparse points. P5 revisa
binarios referenciados por persistencia P2 y ubicaciones locales seleccionadas,
con limites por cantidad/tiempo/profundidad/tamano. El inventario no ejecuta
archivos, no puntua por ubicacion o ausencia de firma, y no envia datos a VT.
YARA solo se ejecuta con `fileAnalyzer: "yara"` y rutas locales validas a su
ejecutable y reglas. No se instala YARA ni se inicia Defender automaticamente.

VT consulta SHA256 seleccionados, no archivos: procesos sospechosos o sin
firma y binarios vinculados a persistencia. El muestreo aleatorio esta apagado
por defecto (`vtSampleSize: 0`). Si se activa, el informe indica semilla,
hashes sin consultar y que es una muestra. La cache local y el contador diario
se guardan en `%LOCALAPPDATA%\SecurityAnalyzer`; no entran al ZIP. Si el
contador esta corrupto o no se puede mantener, las consultas se detienen para
no exceder deliberadamente la cuota. Los limites configurados no deben
superar la cuota que permita el plan del usuario.

El informe HTML muestra el estado, duracion y version de los modulos 1-3; los
JSON `moduloN_estado.json` conservan estado estructurado y cantidad de errores.
P5 escribe `archivos_p5.json` y `archivos_p5.csv`; el HTML limita la tabla
visible a 200 filas y remite al CSV para el inventario completo. El ZIP usa
una lista permitida de artefactos conocidos de `reports/`; no empaqueta
archivos arbitrarios, configuracion central, claves ni cache local.

El proyecto no inspecciona memoria ni puede garantizar deteccion de
rootkits/bootkits. No instala un driver kernel propio. Un analisis de
integridad, memoria o deteccion avanzada requiere un proveedor EDR/forense
mantenido y una integracion independiente; las comprobaciones de usuario no
sustituyen una respuesta profesional a incidentes.


SISTEMA DE PUNTUACION
----------------------
La tabla completa, condiciones exactas, unidad de recuento y casos que no
suman puntos están documentados en [GUIA_PUNTUACION.md](./GUIA_PUNTUACION.md).
Cada regla es heurística: el score no es una probabilidad ni una confirmación
de infección. Los puertos conocidos de C2/minería son contexto y no puntúan
por sí solos.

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
- Una firma Authenticode valida no garantiza que el archivo sea benigno;
  "sin firma" o "no verificable" tampoco demuestra por si solo que sea malware.
- Defender, los eventos y los patrones del historial pueden estar incompletos
  por permisos, servicio, configuracion de auditoria o retencion.
- P4 no verifica actualizaciones contra un catalogo en linea; la cache local
  puede estar desactualizada. La cobertura de software no incluye de forma
  fiable aplicaciones portables/no registradas y las politicas GPO no siempre
  se pueden atribuir desde el valor efectivo.
- Los indicadores del historial son evidencia para revision, no un veredicto;
  la redaccion basica del modo privacidad desactivado no garantiza detectar
  todos los secretos.


PRIVACIDAD
----------
Este script NO envia datos a ningun servidor excepto:
- Los hashes SHA256 seleccionados a VirusTotal
  (si la API Key es valida y hay hashes seleccionados). Los hashes no
  contienen el contenido del archivo, pero pueden coincidir con muestras
  conocidas y revelar informacion sobre el software o archivo local.
- Las consultas incluyen hashes de procesos priorizados y de archivos
  referenciados por persistencia. No se envian rutas, nombres, usuarios ni
  muestras de archivos.
- Los resultados reducidos de VT y el contador diario se guardan en la
  carpeta local de datos de la aplicacion del usuario; no se incluyen en el
  ZIP. La clave permanece en su fuente local y nunca se copia a informes.
- El historial se analiza localmente. Por defecto, no se guarda su contenido
  crudo; se conservan el resumen y las lineas que activaron indicadores.
  Si se desactiva privacidad, se guardan lineas con redaccion basica.
- La cronologia y el reporte local pueden incluir rutas, usuarios/SID,
  nombres de amenazas y otros datos del equipo; revisalos antes de compartir.
- El informe P4 incluye nombres de cuentas locales, miembros administradores,
  versiones de software y ubicaciones registradas; revisalo antes de compartir.
- El ZIP contiene solo artefactos permitidos, pero puede incluir logs, rutas,
  cuentas, hashes y otros datos del reporte; revisalo antes de compartirlo.


================================================================
  Para soporte o mejoras, revisa el codigo fuente documentado.
================================================================
