# Roadmap de Security Analyzer

## Objetivo

Evolucionar Security Analyzer de un conjunto de comprobaciones heuristicas a una herramienta de triage local, explicable, segura y mantenible para Windows 10/11. El objetivo no es prometer deteccion completa: un escaner en espacio de usuario no puede garantizar que un equipo este limpio ni sustituir a Microsoft Defender, un EDR, analisis forense o una respuesta profesional a incidentes.

Este documento esta pensado para agentes que implementen mejoras. No autoriza por si solo a ejecutar analisis privilegiados, enviar datos a terceros, modificar el equipo analizado o realizar acciones de remediacion.

## Como trabajar con este roadmap

1. Empezar por los elementos P0 y seguir el orden de dependencias indicado.
2. Elegir una mejora autocontenida por cambio; no reescribir los modulos enteros como parte de una mejora puntual.
3. Antes de editar, revisar el lanzador, el modulo afectado, el formato actual de los logs y `README.txt`/`AGENTS.md`.
4. Mantener el modo predeterminado de solo lectura. Las acciones que cambien el sistema requieren una solicitud y confirmacion explicitas, y no forman parte del alcance de este roadmap.
5. Probar con fixtures y directorios temporales. No sobrescribir `reports/` ni ejecutar el analisis completo durante las pruebas.
6. Documentar cobertura, permisos requeridos, datos recogidos, limitaciones y resultados parciales. Un comando no disponible o un acceso denegado nunca debe aparecer como resultado limpio.
7. Actualizar las casillas de este documento solamente cuando el cambio este implementado y validado.

## Estado actual revisado

| Componente | Cobertura actual | Limite importante |
|---|---|---|
| [Lanzador](./EJECUTAR_ANALISIS.bat) | Ejecuta los modulos 1-4 y comprueba elevacion. | La elevacion no garantiza que todos los proveedores de datos esten disponibles. |
| [Modulo 1](./modulo1_base.bat) y [helper de firmas](./modulo1_firmas.ps1) | Indicadores de procesos conocidos, CPU, puertos seleccionados, claves Run, tareas, servicios, HOSTS/DNS, TEMP, usuarios/grupos, servicio Defender y perfiles de Firewall; firmas en ciertos archivos y acciones. | Los puertos son una lista fija; servicios y Firewall se inventarian sin una revision completa de sus rutas, ACL o reglas. |
| [Modulo 2](./modulo2_profundo.ps1) | Hashes y firmas de procesos, P2, red P3, postura P4 y un inventario P5 local acotado de binarios. | La comparacion de rutas no examina memoria. Las fuentes dependen de canales/permisos y tienen limites; un resultado parcial no equivale a equipo limpio. |
| [Modulo 3](./modulo3_virustotal.ps1) | Consulta hashes seleccionados con cache local, cuota diaria/minuto, reintentos y estados diferenciados. | Solo divulga los hashes consultados cuando hay clave valida; no envia archivos, rutas ni logs. Muestra/cache no equivalen a escaneo completo. |
| [Modulo 4](./modulo4_html.ps1) | Dashboard HTML, logs, trazabilidad de puntos, explicaciones contextuales, inventarios P2-P5 y ZIP con allowlist. | Es presentacion, no un motor de deteccion. La exactitud depende de los datos que entregan los otros modulos. |

### Diferencias que deben corregirse pronto

- La comparacion de rutas de procesos no es deteccion de Process Hollowing.
- El estado de Defender, las exclusiones, firmas y detecciones son evidencia local parcial, no garantia de proteccion.
- Una firma Authenticode valida no prueba que un archivo sea benigno; una firma ausente o no verificable tampoco prueba que sea malicioso.
- El score es una heuristica. Los puntos, severidad, confianza y evidencia deben permanecer diferenciados.

## P0 — Seguridad del proyecto y exactitud de resultados

### P0.1 Credenciales y VirusTotal

- [x] Retirar cualquier clave API literal del codigo y revocar/rotar las claves que hayan estado en el repositorio o en archivos compartidos.
- [x] Cargar la clave solo desde una fuente local no versionada (por ejemplo, `%USERPROFILE%\.vtapikey`) o una variable de entorno; validar formato sin imprimir el valor.
- [x] Asegurar que la clave no aparece en logs, HTML, excepciones, ZIP ni argumentos de proceso.
- [x] Comprobar `.gitignore` y documentar que la consulta a VirusTotal divulga al proveedor los hashes consultados. No subir archivos ni otros indicadores a terceros por defecto.
- [x] Hacer que la ausencia de clave omita VT de forma explicita y que el informe diga “no consultado”, nunca “limpio”.

**Aceptacion:** una busqueda automatizada de secretos no encuentra claves activas; las pruebas cubren clave ausente, invalida y valida usando valores ficticios; no se realiza ninguna solicitud de red con VT desactivado.

### P0.2 Alinear nombres, claims y resultados

- [x] Cambiar “Process Hollowing” por “ruta inesperada de proceso critico” hasta que exista analisis de memoria real.
- [x] Documentar el historial de PowerShell como revision manual hasta implementar deteccion de patrones.
- [x] Revisar `README.txt`, `AGENTS.md`, mensajes de consola y tablas de puntuacion para que describan el mismo comportamiento que el codigo.
- [x] Mostrar por cada comprobacion uno de estos estados: `analizada`, `hallazgo`, `parcial`, `omitida`, `no compatible` o `error`.
- [x] Registrar errores de acceso/herramientas ausentes con su causa. No convertir errores silenciosos en un resultado limpio.

**Aceptacion:** para cada fila del resumen se puede identificar que codigo la implementa, que evidencia la respalda y que significa que la comprobacion no se pudo completar.

### P0.3 Contrato comun de hallazgos y score

- [x] Definir un formato estructurado de hallazgo que puedan producir todos los modulos, conservando los TXT para lectura humana.
- [x] Campos minimos: identificador, modulo, categoria, titulo, severidad, confianza, puntos, fecha/hora, ruta/proceso/tarea relacionada, hash y firma cuando existan, evidencia, estado de comprobacion y recomendacion.
- [x] Hacer que el HTML calcule subtotales y total desde ese registro comun, no desde texto libre ni contadores independientes.
- [x] Evitar sumar dos veces un mismo hallazgo por emitir tanto una alerta como un mensaje de puntuacion.
- [x] Separar severidad tecnica, confianza y puntos; no usar un score como veredicto de infeccion.

**Aceptacion:** pruebas con varios hallazgos verifican que la suma por modulo coincide exactamente con el total; entradas duplicadas, incompletas o con puntos invalidos se detectan claramente.

## P1 — Mejorar deteccion local de alto valor

### P1.1 Estado y actividad de Microsoft Defender

- [x] Consultar, cuando cmdlets y permisos esten disponibles, estado de proteccion en tiempo real, antiguedad de firmas, ultima actualizacion, exclusiones y detecciones recientes.
- [x] Revisar exclusiones de rutas, procesos y extensiones como evidencia para el analista; no asumir que toda exclusion es maliciosa.
- [x] Leer eventos de Microsoft Defender para detecciones, acciones y cambios de configuracion, limitados a una ventana configurable.
- [x] Reportar campos no disponibles por edicion, servicio o permisos como `parcial/no disponible`.
- [x] Mantener cualquier escaneo antivirus bajo demanda como opcion explicita; no lanzar escaneos largos silenciosamente.

**Aceptacion:** fixtures cubren Defender activo/inactivo, firmas antiguas, exclusiones y falta de permisos; el informe no llama “protegido” a un equipo solo porque el servicio este iniciado.

### P1.2 Eventos y cronologia

- [x] Anadir lectura de eventos relevantes de canales PowerShell, Task Scheduler, System y Defender; de Security solo cuando el usuario tenga permiso y la auditoria exista.
- [x] Priorizar creacion de procesos (si esta auditada), instalacion/cambio de servicios, ejecucion de tareas, detecciones Defender y cambios de persistencia.
- [x] Usar una ventana temporal definida (por defecto, por ejemplo, 7 dias) y limites de cantidad para evitar informes inmanejables.
- [x] Guardar proveedor, ID de evento, fecha, usuario cuando exista y un resumen normalizado; incluir ejemplos de Event ID solo como referencias sujetas a version/configuracion.
- [x] No habilitar auditoria ni cambiar retencion de logs automaticamente.
- [x] Redactar argumentos o datos sensibles antes de incluirlos en HTML/ZIP.

**Aceptacion:** en un entorno de prueba con eventos conocidos, el informe ordena cronologicamente los hallazgos; ausencia de auditoria se informa y no se interpreta como ausencia de actividad.

### P1.3 Analisis defensivo del historial de PowerShell

- [x] Revisar las ultimas N lineas sin ejecutar ningun comando.
- [x] Identificar indicadores para revision (por ejemplo, descarga/ejecucion en memoria, comandos codificados, cambios de Defender, persistencia y acceso a credenciales), evitando clasificar una palabra aislada como malware.
- [x] Correlacionar lineas relacionadas, fecha y usuario si la fuente lo permite.
- [x] Ofrecer modo de privacidad que oculte el contenido crudo y deje solo el resumen; el historial puede contener secretos.

**Aceptacion:** fixtures benignos y sospechosos prueban positivos y falsos positivos; nunca se evalua ni ejecuta contenido del historial.

## P2 — Persistencia y ejecucion automatica

### P2.1 Servicios y drivers

- [x] Para servicios: recoger ejecutable, argumentos, cuenta, tipo de inicio, estado, firma y ACL de archivo/directorios; detectar rutas escribibles y rutas no entrecomilladas con espacios.
- [x] Revisar cambios recientes y servicios instalados, correlacionando registro y eventos cuando existan.
- [x] Para drivers: diferenciar cargado/no cargado, firma, editor, ruta normalizada y tipo de inicio; permitir rutas legitimas de proveedores conocidos con evidencia.
- [x] No puntuar solo por estar fuera de `System32`; registrar por separado ruta, firma y permiso de escritura.

### P2.2 Ampliar ubicaciones de autoarranque

- [x] Cubrir Run/RunOnce de usuario y equipo, vistas de 32/64 bits, carpetas Startup, tareas, servicios, Winlogon, IFEO, AppInit/AppCert, LSA y otros mecanismos seleccionados.
- [x] Anadir COM hijacking, extensiones de shell y BITS de forma gradual, con parsers especificos y fixtures.
- [x] Para cada entrada, mostrar origen exacto, comando, objetivo resuelto, firma/hash y usuario/contexto.
- [x] No ejecutar comandos ni cargar DLLs para “probarlos”.

### P2.3 Reducir falsos positivos de WMI y tareas

- [x] Comparar suscripciones WMI con una linea base documentada; investigar consumidores y bindings conjuntamente, no puntuar por cantidad de objetos solamente.
- [x] Preservar la informacion de frecuencia y ultima ejecucion de tareas; incluir en la tabla solo las que tienen hallazgo puntuado, pero mantener el inventario completo en el log.
- [x] Explicar que argumentos, ruta, firma o permisos dispararon cada puntuacion.
- [x] Permitir excepciones locales revisables, con motivo, fecha y alcance; nunca ocultar hallazgos sin dejar registro.

**Aceptacion de P2:** implementado con fixtures para tareas con multiples acciones, rutas con espacios, argumentos codificados, ejecutables firmados/no firmados, resolucion COM/BITS y entradas WMI legitimas conocidas.

## P3 — Red y superficie de exposicion

- [x] Inventariar TCP en escucha, TCP establecido y endpoints UDP, asociados a PID, nombre, ruta y firma cuando sea posible.
- [x] Incluir IPv4 e IPv6 y clasificar direcciones privadas, reservadas, loopback y publicas usando rangos mantenidos y pruebas.
- [x] Correlacionar DNS cache, archivo HOSTS, proxy del usuario/sistema y rutas de red; mostrar direccion y puerto con proceso propietario.
- [x] Analizar reglas de Firewall por perfil, direccion, accion, programa y puerto; distinguir reglas efectivas de reglas locales/GPO no disponibles.
- [x] Mantener los puertos conocidos como una señal secundaria. No puntuar por un puerto aislado sin contexto del proceso y estado.
- [x] No escanear otros equipos de la red: el alcance por defecto es el equipo local.

**Aceptacion de P3:** fixtures cubren IPv4/IPv6, TCP escuchando/establecido, UDP, procesos sin ruta accesible, HOSTS, reglas de Firewall y rangos no publicos; las fuentes con error o limite se muestran como parciales. El inventario consulta solo el equipo local.

## P4 — Configuracion y postura del equipo

- [x] Registrar edicion, version/build y estado de actualizacion; identificar parches de seguridad ausentes sin intentar explotarlos.
- [x] Revisar cuentas habilitadas, grupos administradores, cuentas invitado, politicas de inicio de sesion y configuracion de RDP/WinRM/SMB.
- [x] Comprobar UAC, Firewall por perfil, Secure Boot, TPM, aislamiento/integridad de memoria y opciones de proteccion disponibles.
- [x] Inventariar software instalado desde las fuentes de Windows con version/editor; marcar inventario incompleto cuando haya instalaciones fuera de esas fuentes.
- [x] Anadir recomendaciones configurables y explicaciones; no cambiar politicas ni deshabilitar servicios.

**Validacion P4:** fixtures verifican recomendaciones configurables, estados parciales y codificacion HTML; los scripts PowerShell pasan parseo. Windows Update se consulta sin conexion desde la cache local (antiguedad desconocida), y las fuentes de software declaran explicitamente cobertura parcial. No se ha realizado una prueba manual privilegiada en VM Windows 10/11.

**Aceptacion:** el reporte diferencia configuracion insegura, dato no disponible y politica administrada por organizacion; no confunde falta de acceso con configuracion deshabilitada.

## P5 — Analisis de archivos y reputacion

- [x] Definir objetivos acotados: binarios referenciados por persistencia, TEMP, Startup, AppData/ProgramData y ubicaciones configurables.
- [x] Recoger SHA256, firma/firmante, fechas, tamano y metadatos PE basicos; no ejecutar archivos ni depender solo de nombres.
- [x] Limitar recursion, archivos y tiempo; excluir junctions/reparse points; mostrar progreso, fuentes, omisiones y conteos.
- [x] Habilitar YARA local solo mediante opt-in y rutas configuradas; Defender no se inicia automaticamente porque puede consumir recursos o remediar/quarantinar segun la configuracion local.
- [x] Mejorar VirusTotal con cache local por hash, limites diarios/minuto, reintentos/timeout, estados `malicious`, `suspicious`, `undetected`, `harmless`, `unknown`, `error` y `not_queried`.
- [x] Desactivar el muestreo aleatorio por defecto; la muestra opcional usa semilla reproducible y se declara junto a hashes no consultados.
- [x] No subir muestras ni contenido de archivos; las consultas externas contienen solo los hashes seleccionados y requieren clave valida.

**Aceptacion:** fixtures offline cubren 404, 429, 5xx, timeout, hash duplicado, respuestas incompletas y resultado sospechoso; las pruebas no realizan trafico real.

## P6 — Analisis avanzado y limites declarados

- [x] Documentar que una comparacion de rutas no es inspeccion de memoria; una integracion EDR/forense requiere seleccion y validacion independiente de proveedor, permisos y politica.
- [x] Declarar que rootkits/bootkits y procesos ocultos pueden requerir escaneo offline o EDR; no se promete deteccion mediante enumeracion normal.
- [x] Documentar que la integridad del sistema y la reputacion local/externa son complementarias, no prueba de limpieza. La reputacion P5 usa solo hashes y opt-in de VT.
- [x] No crear ni instalar un driver propio de kernel. Memoria/kernel quedan fuera del alcance implementado.

## P7 — Calidad, rendimiento y experiencia del analista

- [x] Centralizar configuracion P1/P5/VT y limites de ejecucion en JSON local sin secretos; validar rangos y usar defaults conservadores.
- [x] Escribir estado estructurado, version, errores y duracion por modulo; M1 lo registra el lanzador y M2-M4 generan su propio estado.
- [x] Cambiar a errores visibles las enumeraciones criticas de procesos y ejecutables recientes; P5 y los inventarios P2-P4 registran fuentes parciales/error en lugar de presentarlas como limpias.
- [x] Mostrar en HTML estados/duraciones/versiones M1-M3, findings estructurados, fuentes y datos faltantes; los errores o resultados parciales se preservan.
- [x] Mantener el ZIP mediante allowlist de nombres conocidos; no incluir archivos arbitrarios, configuracion central, claves, cache, temporales ni ZIP anterior, y advertir sobre datos sensibles.
- [x] Limitar P5 por tiempo/archivos/profundidad/tamano y VT por timeout, reintentos, concurrencia, minuto y cuota diaria; declarar los candidatos sin consultar.

**Validacion P5/P7:** fixtures P0-P5/P7 pasan en Windows PowerShell 5.1; cubren datos VT simulados sin red, estados no consultados, configuracion y allowlist ZIP. No se ha realizado validacion privilegiada manual en VM Windows 10/11.

## Requisitos transversales de seguridad y privacidad

- Modo predeterminado de solo lectura; nada de borrar, cuarentenar, detener procesos, deshabilitar tareas o cambiar Defender/Firewall.
- No enviar rutas, nombres de usuario, historial, IPs, logs ni archivos a terceros por defecto. Las consultas de reputacion deben enumerar exactamente que dato sale del equipo.
- Redactar datos personales/secretos de los logs y ZIP; ofrecer una revision antes de compartir.
- No guardar claves en el repositorio, HTML, logs, CSV ni ZIP.
- No concluir “limpio” si una comprobacion se omitio, fallo o solo cubrio una muestra.
- Cada puntuacion debe ser explicable y reproducible desde evidencia registrada. La confianza/severidad no debe derivarse automaticamente solo del score.
- No interpretar una firma valida como garantia de seguridad ni la ausencia de firma como prueba de malware.

## Matriz minima de validacion

- [x] Parseo de todos los scripts PowerShell con Windows PowerShell 5.1.
- [x] Pruebas unitarias con fixtures temporales para rutas, firmas, tareas, configuracion, logs, score, HTML, VT simulado y allowlist ZIP.
- [x] Pruebas de errores seleccionados: clave invalida, cuota/cache corrupta, datos parciales y errores simulados de VT; la cobertura de permisos/proveedores Windows requiere VM.
- [x] Pruebas existentes de no duplicacion y reconciliacion de score ejecutadas junto con P0-P4.
- [x] Pruebas de privacidad con secreto ficticio y VT invocado mediante mock; no se produjo trafico real.
- [ ] Prueba manual privilegiada en VM Windows 10 y Windows 11 antes de declarar cobertura de sistema.
- [ ] `git diff --check` y revisiones de documentacion tras cada cambio.

## Definicion de “completo”

No usar “analisis completo”, “sin malware” o “equipo limpio” como conclusion automatica. El producto debe informar exactamente que fuentes consulto, que no pudo consultar, que evidencia sustenta cada hallazgo y que limites permanecen. La completitud es una mejora incremental de cobertura y explicabilidad, no una garantia de ausencia de compromiso.
