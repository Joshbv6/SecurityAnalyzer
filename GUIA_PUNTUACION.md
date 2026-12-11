# Guía de puntuación

Esta guía describe las reglas que actualmente añaden puntos en los Módulos 1,
2 y 3. Los inventarios P4 de configuracion y postura generan recomendaciones,
pero no añaden puntos. El Módulo 4 presenta los resultados, pero no crea
hallazgos ni puntos.
Las condiciones son heurísticas: un punto indica que se activó una regla, no
que se haya confirmado una infección.

## Cómo leer el score

- Los puntos de los módulos se acumulan durante el análisis.
- Una regla puede sumar más de una vez si se cumple para varios elementos;
  la columna **Cuándo se suma** aclara la unidad de recuento.
- Reglas distintas pueden activarse sobre el mismo proceso o archivo. En
  particular, las comprobaciones de ruta de procesos del Módulo 2 son
  independientes y, en algunos casos, sus puntos se acumulan.
- Una fuente con estado `parcial`, `error` o `no compatible` puede dejar
  comprobaciones sin completar. Que no haya puntos no demuestra que el equipo
  esté limpio.
- La firma `Valid` no demuestra que un archivo sea benigno. Una firma ausente,
  inválida o no verificable tampoco demuestra que sea malicioso.

## Casos que suman puntos

| Módulo | Regla y puntos | Condición actual | Cuándo se suma / observaciones |
|---|---|---|---|
| M1 | Proceso minero conocido activo — **+35** | `tasklist` encuentra un nombre de imagen de la lista incorporada: `xmrig.exe`, `minerd.exe`, `cpuminer.exe`, `cgminer.exe`, `bfgminer.exe`, `nicehashminer.exe`, `ethminer.exe`, `nbminer.exe`, `phoenixminer.exe`, `teamredminer.exe`, `lolminer.exe`, `gminer.exe`, `t-rex.exe`, `kawpowminer.exe`, `wildrig.exe`, `cryptonight.exe`, `claymore.exe`, `excavator.exe`, `cast_xmr.exe` o `srbminer.exe`. | Una vez por cada nombre distinto de la lista que esté activo; no por cada instancia. El score se basa en el nombre del proceso, no en la ruta ni en su firma. |
| M1 | RAT/BotNet conocido activo — **+45** | `tasklist` encuentra `darkcomet.exe`, `njrat.exe`, `nanocore.exe`, `remcos.exe`, `asyncrat.exe`, `quasarrat.exe`, `emotet.exe`, `trickbot.exe`, `dridex.exe` o `agent.exe`. | Una vez por cada nombre distinto activo. La ruta se recopila como evidencia para revisión, pero no condiciona los puntos. **`agent.exe` es un nombre genérico** y puede pertenecer a software legítimo; confirma ruta, firma y contexto antes de concluir. |
| M1 | Herramienta DDoS conocida activa — **+40** | `tasklist` encuentra `loic.exe`, `hoic.exe`, `pyloris.exe`, `slowloris.exe` o `hulk.exe`. | Una vez por cada nombre distinto activo; el nombre es la condición de puntuación. |
| M1 | CPU elevada — **+20** | La lectura puntual de `wmic cpu get loadpercentage` es **mayor que 85 %**. | Una vez por ejecución. Un uso alto puede ser temporal y no demuestra minería. |
| M1 | Autoarranque desde carpeta temporal — **+20** | Una entrada de **HKCU Run** contiene `\temp\`, `\tmp\` o `\appdata\local\temp`. | Por cada línea de entrada que coincide. Esta regla no evalúa por sí sola firma, reputación ni ejecución efectiva. |
| M1 | Entrada no estándar en HOSTS — **+15** | Una línea que no comienza por `#` contiene un dígito y no coincide con las excepciones de texto `127.0.0.1`, `::1`, `0.0.0.0` o ` localhost`. | Por cada línea coincidente. Es un filtro textual sencillo, no una validación semántica de la entrada; revisa la dirección y los nombres asociados. |
| M1 | Archivos en TEMP — **+10** | Se encuentra al menos un `.exe`, `.ps1` o `.vbs` en `%TEMP%`, o un `.exe` en `C:\Windows\Temp`. | Una vez en total si el recuento es mayor que cero, no por archivo. |
| M1 | Servicio de Windows Defender detenido — **+20** | `sc query WinDefend` no devuelve el estado `RUNNING`. | Una vez. Un antivirus de terceros, una edición de Windows o una consulta fallida pueden explicar el estado; confirma el detalle del servicio. |
| M2 | Proceso sin firma válida en ruta de usuario — **+15** | Se obtiene la ruta del ejecutable; su firma no es `Valid` y la ruta coincide con `Users\<usuario>\AppData`, `Downloads`, `Desktop`, `Temp`, `Users\Public` o `ProgramData`. | Una vez por ruta de ejecutable distinta procesada. Los procesos sin ruta accesible se omiten en esta comprobación. |
| M2 | Proceso de sistema fuera de una ruta Windows — **+40** | El nombre es `svchost`, `lsass`, `csrss`, `winlogon`, `services`, `smss`, `wininit` o `spoolsv`, y la ruta no está bajo una carpeta `\Windows\`. | Por ruta de ejecutable distinta. No exige que la firma sea inválida. |
| M2 | Ruta inesperada de proceso crítico — **+40** | La ruta obtenida no coincide con la ruta esperada para `svchost`, `lsass`, `csrss`, `winlogon`, `explorer`, `taskhostw`, `services`, `smss`, `wininit` o `spoolsv`. Las rutas esperadas están definidas en el script, normalmente bajo `C:\Windows\`. | Por cada proceso en ejecución cuya ruta disponible no coincide. Es una comparación de ruta, no análisis de memoria. Puede acumularse con la regla anterior de proceso fuera de Windows. |
| M2 | Más de una instancia de un proceso normalmente único — **+35** | Hay más de una instancia de `lsass`, `wininit`, `services` o `smss`. | Una vez por cada nombre que supera una instancia; no por cada instancia adicional. |
| M2 | DLL en proceso crítico, ubicación escribible y firma no válida — **+25** | La DLL está cargada en `lsass`, `svchost`, `explorer`, `winlogon` o `services`; está fuera de `C:\Windows\`, su ruta coincide con `AppData`, `Temp`, `Users\Public` o `ProgramData`, y su firma no es `Valid`. | Por cada módulo/DLL que cumple las condiciones. La firma `Valid` evita esta regla concreta, pero no es una garantía de benignidad. |
| M2 | Consumidor WMI vinculado con evidencia de riesgo — **+30** | El consumidor tiene al menos un filtro vinculado y se cumple **una** de estas condiciones: (1) el archivo objetivo es potencialmente escribible por el usuario/grupos revisados y su firma no es `Valid`; o (2) sus argumentos contienen `-enc`/`-EncodedCommand`, `DownloadString`, `FromBase64String` o `IEX(`. | Una vez por consumidor aunque coincidan ambas condiciones. Un consumidor sin binding, la cantidad de objetos o una suscripción distinta de la línea base, por sí solos, solo quedan para revisión. |
| M2 / P3 | Proceso crítico con conexión TCP establecida a IP pública — **+30** | La conexión está en estado **Establecida**, el proceso se llama `lsass`, `smss`, `csrss`, `wininit`, `services` o `spoolsv`, y la dirección IP remota se clasifica como pública. | Por conexión coincidente. No depende de que el puerto sea conocido ni de la firma del proceso; revisa destino, ruta, firma y contexto. La clasificación incluye IPv4 e IPv6. |
| M2 / P2 | Driver fuera de `System32`/`SysWOW64` y firma no válida — **+20** | El destino del driver no está bajo esas carpetas y el estado de firma es distinto de `Valid`. | Por driver que cumple ambas condiciones. `No firmado`, `no disponible` o `error` también son distintos de `Valid`; un resultado no verificable puede producir este punto y merece revisión. Una ruta externa por sí sola no puntúa. |
| M2 / P2 | Valor Winlogon `Userinit` inesperado — **+40** | El valor, tras quitar comillas y espacios exteriores, no coincide con `C:\Windows\system32\userinit.exe` con coma final opcional. | Por valor que incumple la comparación. El script registra el objetivo y la firma cuando puede obtenerlos, pero no los usa para impedir esta puntuación. |
| M2 / P2 | Valor Winlogon `Shell` inesperado — **+40** | El valor de `Shell`, tras quitar espacios exteriores, no es `explorer.exe`. | Por valor que incumple la comparación; un shell alternativo configurado intencionalmente requiere confirmación manual. |
| M2 / P2 | Acción sospechosa de tarea programada — **+25** | Una acción tiene argumentos que coinciden con `-enc`/`-EncodedCommand`, `DownloadString`, `FromBase64String`, `Invoke-WebRequest`, `Start-BitsTransfer` o `IEX(`; **o**, alternativamente, el objetivo está bajo `AppData`, `Temp`, `Downloads`, `ProgramData` o `Users\Public` y su firma no es `Valid`. | Una vez por acción. Si coinciden varios motivos en la misma acción, sigue siendo +25. La ruta se clasifica por ubicación; esta regla no requiere que la ACL confirme escritura efectiva. Las tareas sin acción ejecutable no puntúan. |
| M2 | Ejecutable reciente sin firma aceptada en carpeta crítica — **+30** | Se encuentra un `.exe` modificado en las últimas **72 horas** bajo `C:\Windows\System32` o `C:\Windows\SysWOW64`, y el estado de firma no es `Valid`, `Unavailable` ni `NotSupported`. | Por archivo que cumple la condición. Los ejecutables recientes en `AppData`, `Temp` o `ProgramData` se registran, pero esta regla no les asigna puntos. |
| M3 | Hash con alta detección maliciosa en VirusTotal — **+50** | Para un hash consultado, VirusTotal devuelve **10 o más** motores en `malicious`. | Por hash consultado. El umbral real es `>= 10`. |
| M3 | Hash con detección maliciosa en VirusTotal — **+30** | Para un hash consultado, VirusTotal devuelve entre **3 y 9** motores en `malicious`. | Por hash consultado. |
| M3 | Hash marcado por pocos motores o como sospechoso — **+15** | El hash entra en la rama de revisión —`malicious > 0` o `suspicious > 2`— pero no llega a 3 detecciones `malicious`. | Por hash consultado. Incluye 1–2 detecciones `malicious`, o 0 `malicious` con más de 2 `suspicious`. |

## Hallazgos que no suman automáticamente

- Los puertos conocidos de C2/minería de Módulo 1 se muestran como contexto:
  **un puerto por sí solo no suma puntos**.
- El inventario de servicios, autoruns, BITS, la mayoría de ubicaciones de
  persistencia, endpoints TCP en escucha, UDP, DNS, HOSTS, proxies, rutas,
  reglas de Firewall y el inventario de metadatos/firmas P5 no suma puntos
  por su mera presencia.
- P5 solo aporta candidatos SHA256 para la consulta opcional de VirusTotal;
  únicamente un resultado VT efectivamente consultado puede activar las reglas
  de puntuacion M3. Un archivo referenciado, grande, sin firma o no consultado
  no recibe puntos de forma directa.
- El estado de Defender, los eventos y los indicadores del historial de
  PowerShell sirven para revisión, pero no tienen una regla de puntuación
  directa en la implementación actual.
- Las comprobaciones P4 de version/actualizaciones, cuentas, acceso remoto,
  protecciones de plataforma, software y sus recomendaciones no puntuan.
- La línea base WMI reconocida, consumidores sin binding conocido y cantidades
  de objetos WMI, por sí solos, no suman puntos.
- Un hash no consultado, desconocido, con error o con 0 detecciones `malicious`
  y hasta 2 `suspicious` no suma puntos por VirusTotal.
- Las excepciones locales de P2 son anotaciones; no ocultan entradas ni
  suprimen puntos.

## Niveles del total

| Puntos acumulados | Nivel mostrado |
|---:|---|
| 0–9 | Bajo |
| 10–29 | Bajo-medio |
| 30–59 | Medio |
| 60 o más | Alto |

El nivel es una agrupación heurística del total, no una probabilidad ni un
veredicto de infección. Revisa **Alertas detectadas**, **Trazabilidad de
puntuación**, el estado de las fuentes y la evidencia detallada del módulo.
VirusTotal solo puntúa hashes efectivamente consultados; la consulta divulga
esos hashes al proveedor.

## Fuentes de las reglas

- [Módulo 1](./modulo1_base.bat)
- [Módulo 2](./modulo2_profundo.ps1)
- [Reglas de persistencia P2](./modulo0_p2.ps1)
- [Inventario y clasificación de red P3](./modulo0_p3.ps1)
- [Inventario de configuración y postura P4](./modulo0_p4.ps1)
- [Inventario local P5](./modulo0_p5.ps1)
- [Seleccion y resultados de VirusTotal](./modulo0_vt.ps1)
- [Módulo 3 / VirusTotal](./modulo3_virustotal.ps1)
