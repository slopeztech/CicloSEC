# CicloSec: roadmap de ejecución para el uso local

## 1. Objetivo y alcance

Priorizar una versión local estable y utilizable: instalación Docker
reproducible, lanzamiento de escaneos por dashboard/API/MCP y generación de
informes por esos tres canales. Reutilizar la funcionalidad existente y
cerrar primero los recorridos completos; posponer el backlog que no bloquee
este hito. Este documento es el plan versionado canónico; `next-steps.md` es
un archivo local ignorado y no sustituye este plan.

El orden propuesto respeta las dependencias, pero no exige ejecutar pruebas
externas anticipadamente: los casos reales que requieran autorización pueden
prepararse y quedar bloqueados hasta contar con ella. No se dará por aceptado
un hito si faltan sus pruebas o decisiones. Una ejecución parcial debe mostrar
qué funciona, qué no se ha probado y por qué.

**Fuera de alcance de este documento:** declarar listo el despliegue de
producción, exponer MCP por red, habilitar infraestructura SSH o registros
remotos, y prometer cobertura universal. Esas capacidades requieren alcance y
aprobación propios. La producción requiere un plan y una aprobación separados.

## 2. Estado y reglas comunes

### Punto de partida

- Existe una base de persistencia, validación y auditoría de configuración y
  una sección parcial para superadministradores. Algunas opciones ya usan
  sobrescrituras; Beat carga su programa al arrancar e informa de señales por
  instancia, con límites explícitos. La sección permite configurar los
  programas de proveedores, pero no bloquea la sincronización manual ni los
  trabajos ya enviados. La verificación de los demás procesos y otras opciones
  siguen pendientes. Se ha probado la concurrencia de esa base con PostgreSQL.
- Las rutas web solicitadas se cambiaron al inglés; **la traducción completa
  y el selector de idioma siguen pendientes**. Revisar API y MCP sin cambiar
  sus claves ni valores contractuales.
- Hay dashboard, API, MCP local, escaneos y sincronizaciones parciales. Una
  función existente o una prueba simulada no equivale a aceptación completa.
- En el diagnóstico inicial, dashboard y API permitían solicitar escaneos, pero
  `mcp.allow_run_scan` no tenía efecto operativo; L2 habilita esa solicitud de
  forma optativa. No hay servicio común de informes de escaneos/agregados;
  SBOM no sustituye informes de resultados.
- Se probó anteriormente una imagen local autorizada. El repositorio privado
  con Dependabot queda como caso adicional del backlog, no como bloqueo del MVP;
  cualquier ejecución debe volver a acordarse y autorizarse. No se asume que
  las pruebas anteriores sigan siendo adecuadas o estén autorizadas.
- El canal de notificaciones `console` existe; interfaz, correo y webhook
  todavía no son canales operativos completos.
- La última entrega dejó Beat detenido. Comprobar su estado real antes de
  actuar: la presencia de tareas configuradas no demuestra que esté activo.

### Reglas para cada entrega

1. Identificar alcance, archivos y contratos afectados; conservar cambios
   existentes y no modificar datos reales para preparar pruebas.
2. Escribir pruebas focalizadas para el cambio y comprobar errores, permisos y
   efectos secundarios, además del caso correcto. Usar PostgreSQL cuando se
   dependa de transacciones y bloqueos; SQLite no demuestra esas garantías.
3. Simular proveedores, mensajería y escáneres en pruebas ordinarias. Antes de
   cualquier prueba real, identificar recurso, ref o digest, datos transmitidos,
   límites y autorización; no iniciar sincronizaciones masivas por defecto.
4. No incluir secretos, código privado, SBOM privados ni respuestas sensibles en
   ejemplos, registros, evidencias o servicios externos.
5. Documentar la funcionalidad y sus límites. Una opción sin comportamiento
   verificable no se presenta como operativa.
6. Después de cada cambio o funcionalidad validada, reconstruir y reiniciar los
   servicios Docker afectados para la prueba local. Antes, comprobar tareas
   activas y reservadas, mensajes en cola y escaneos en curso; si no es seguro,
   posponer el reinicio y comunicarlo. Aplicar migraciones de forma controlada y
   verificar respuesta de los servicios actualizados. No iniciar Beat si estaba
   detenido ni eliminar volúmenes o datos para resolver fallos.
7. El reinicio de servicios desde la futura sección de configuración será
   **manual**, con instrucciones y verificación de estado; no se dará acceso al
   daemon de Docker a la web para realizarlo.

### Condición general de cierre

Marcar una fase como completada solo cuando sus tareas estén implementadas,
pasen sus pruebas, se verifiquen sus criterios de aceptación y se actualicen la
documentación y la evidencia. Registrar fecha, entorno, versión, comandos,
resultado, limitaciones y pruebas no realizadas, sin datos sensibles. Si una
prueba falla, corregirla o dejar la fase explícitamente abierta.

## 3. Orden prioritario para la versión local estable

Las cinco fases siguientes reemplazan el orden anterior para el hito local.
Las fases 01–14 detalladas más adelante quedan como backlog y solo bloquean
esta entrega cuando una dependencia concreta lo requiera.

| Fase | Resultado | Dependencias | Estado |
|---|---|---|---|
| L0 | Docker local reproducible, diagnóstico y recuperación segura | Base Compose existente | Completada |
| L1 | Recorrido de escaneo completo y coherente en dashboard/API | L0; servicio de escaneo existente | Completada |
| L2 | Solicitud de escaneo MCP optativa, autenticada y auditable | L1; configuración MCP | Completada |
| L3 | Informes compartidos, filtrados y exportables en dashboard/API/MCP | L1–L2; datos de escaneo y hallazgos | Completada |
| L4 | Aceptación local desde Docker hasta escaneo e informe | L0–L3 | En curso; aceptación bloqueada |

Cada fase se ejecuta y cierra por separado: primero inventario y pruebas
focalizadas, luego el cambio mínimo, después validación y documentación. Las
pruebas normales usan datos y escáneres simulados. Escanear repositorios,
imágenes o servicios reales requiere autorización específica; este plan no
autoriza llamadas a proveedores, cambios de red ni despliegues.

## 4. Fases ejecutables y prompts

### L0. Docker local fiable

**Objetivo:** que una instalación limpia arranque y se recupere sin perder
datos ni depender de pasos implícitos.

**Criterios de salida:** configuración Compose validada; dependencias y
migraciones ordenadas; comprobación clara de disponibilidad de web, worker,
PostgreSQL y Redis; puertos enlazados a loopback; volúmenes persistentes y
procedimiento seguro de actualización/reinicio documentado. No se afirma que
el worker o el daemon Docker aíslen escáneres del host.

**Prompt**
> Ejecuta solo la fase L0 de `roadmap2.md`. Inspecciona Dockerfile, Compose,
> scripts de instalación, configuración, migraciones y diagnósticos. Corrige
> únicamente los bloqueos reproducibles de instalación, arranque, health/readiness
> y recuperación local; conserva datos, `.env`, configuración y puertos ajenos.
> Añade pruebas automatizadas de configuración y arranque con dependencias
> aisladas, y documenta Windows/Docker Desktop y Linux/Docker Engine. No ejecutes
> `down --volumes`, no reinicies servicios compartidos, no inicies Beat ni
> escáneres y no presentes Compose como sandbox. Cierra la fase solo con evidencia
> reproducible, comandos, plataforma y límites.

**Cierre L0 (2026-03-16):** completada. Validado `docker compose config
--quiet`, `bash -n scripts/setup.sh`, análisis sintáctico de PowerShell y las
16 pruebas de `tests/unit/test_doctor.py` con SQLite en memoria. Arranque
aislado con Docker 29.8.2 y Compose 5.6.0; PostgreSQL, Redis, web y worker
quedaron saludables, el diagnóstico local confirmó login HTTP 200 y versiones
Trivy 0.76.2 / OSV-Scanner 2.7.1. También se confirmó `docker compose up
--wait` con la migración completada. El bootstrap Docker ahora espera el estado
saludable de todos los servicios antes de ejecutar el diagnóstico. No se
iniciaron Beat ni escaneos, y el worker no se validó contra el daemon Docker
para escaneos reales. La comprobación se hizo con un proyecto Compose aislado;
no se tocaron los servicios compartidos. La ruta Bash pasó la comprobación
sintáctica, pero no pudo probarse en ejecución en este host: su cliente Docker
Linux no tenía acceso a `/var/run/docker.sock`; la ruta PowerShell/Docker
Desktop sí completó el arranque.

### L1. Escaneos desde dashboard y API

**Objetivo:** completar el flujo ya existente con un único contrato de
solicitud, estados y errores.

**Criterios de salida:** un operador puede solicitar un escaneo de un activo
registrado desde UI o API; ambas vías usan el mismo servicio, autorización,
auditoría, límites de cola, detección de duplicados y estados. Puede consultar
el progreso/resultado y entender solicitudes parciales, fallidas o inciertas.
No se aceptan rutas, URLs, comandos o imágenes arbitrarias como objetivo.

**Prompt**
> Ejecuta solo la fase L1 de `roadmap2.md`. Audita `POST /api/scans/`, la vista
> de escaneo del dashboard y el servicio de cola antes de cambiar nada. Reutiliza
> el servicio de aplicación; no dupliques reglas entre DRF y la web. Cierra las
> diferencias de permisos, confirmación, auditoría, duplicados, errores de
> despacho, estado y cancelación que las pruebas demuestren. Los objetivos deben
> ser activos registrados y habilitados. Añade pruebas para roles, CSRF,
> concurrencia PostgreSQL, cola llena y entrega incierta usando broker/escáneres
> simulados. Actualiza API y guía local. No lances escaneos reales.

**Cierre L1 (2026-12-04):** API y dashboard comparten la admisión, el
bloqueo del operador y activo, la auditoría, el control de capacidad y la
cancelación. Se corrigió el error 500 si un activo se elimina después de su
validación: ambos canales devuelven 404 sin reservar ni publicar el trabajo.
Se añadieron pruebas de CSRF, resultado fallido visible desde ambos canales y
admisión concurrente API/dashboard con operadores y activos diferentes.

Validación en Windows con PostgreSQL 16.16 y Redis 7.4.12 aislados en Docker,
puertos dinámicos en loopback y datos efímeros: **126 pruebas pasaron**, sin
omitidas en la selección, incluidas concurrencia PostgreSQL, roles, auditoría,
cola llena, entregas inciertas, cobertura parcial y una entrega cancelada
procesada por Celery contra el Redis aislado. Los envíos y escáneres del resto
de la selección se simularon; no se analizaron activos reales ni se contactó
a proveedores. Ruff y comprobación sintáctica Pylance pasaron.

Para repetir la selección, configura `CICLOSEC_DATABASE_URL` y
`CICLOSEC_TEST_REDIS_URL` apuntando **solo** a instancias de prueba aisladas y
ejecuta:

```powershell
uv run --no-sync pytest -q tests/integration/test_scan_scheduling.py tests/integration/test_web_dashboard.py tests/unit/test_scanners.py -k "scan_operation_role_matrix or manual_scan_request or scan_actions or concurrent_scan_cancellations or scan_request_requires_session_csrf or scan_request_handles_asset_removed_after_validation or requested_scan_failure_is_visible_on_both_channels or concurrent_dashboard_and_api_share_queue_capacity or live_scan_revocation or workspace_scan_action or workspace_explains or scan_queue_status or queue_uncertain or unconfirmed_initial or initial_confirmation or scan_cancellation or authenticated_user_cancels or scan_request or simultaneous_requests_respect_configured_queue_capacity or simultaneous_scan_requests_for_same_asset or cancelled_scan_delivery_is_ignored_by_celery_worker or queued_scan_for_disabled_asset_does_not_access_its_source or scanner_partial_result_keeps_sbom_and_warnings"
```

La validación usa clientes HTTP de Django/DRF, no un navegador ni un escaneo
real; la aceptación de extremo a extremo en Docker sigue correspondiendo a L4.

### L2. Escaneos desde MCP local

**Objetivo:** habilitar de forma explícita el mismo flujo de escaneo por MCP
`stdio`, sin abrir un transporte remoto ni ejecutar escáneres dentro del servidor.

**Criterios de salida:** herramienta optativa deshabilitada por defecto;
requiere `mcp.allow_run_scan`, `confirm: true`, credenciales MCP de un usuario
staff activo y `asset_id` registrado. Encola el mismo servicio que UI/API,
audita el actor y revalida permiso/configuración al reservar el trabajo; devuelve
identificadores/estado sin declarar éxito antes del worker y permite consultar
el progreso. La respuesta no incluye credenciales, código fuente ni salida cruda.

**Prompt**
> Ejecuta solo la fase L2 de `roadmap2.md`. Verifica primero que
> `mcp.allow_run_scan` no tiene aún comportamiento operativo. Añade una
> herramienta MCP de solicitud de escaneo que llame al servicio común de L1 y
> reutilice `mcp.allow_run_scan`, desactivado por defecto. Exige `confirm: true`
> y `CICLOSEC_MCP_ADMIN_USERNAME`/`CICLOSEC_MCP_ADMIN_PASSWORD` para una cuenta
> staff activa; acepta solo `asset_id` registrado. Audita el actor y bloquea/
> revalida configuración y permisos antes de reservar/enviar el trabajo, según
> los patrones transaccionales existentes. Mantén `stdio` local; no habilites
> MCP remoto, comandos/URLs/rutas arbitrarias ni ejecución del escáner dentro
> del proceso MCP. Prueba revocación, confirmación inválida, activo no autorizado,
> duplicado, cola llena, publicación incierta y consulta posterior con el SDK.
> Todo escaneo o efecto externo debe estar simulado. Documenta permisos y límites.

**Cierre L2 (2026-12-04):** `run_scan` permite solicitar un escaneo de un
activo registrado por MCP local, desactivado por defecto y con confirmación,
autenticación staff, bloqueo y revalidación de permisos, auditoría y admisión
compartida con API/dashboard. El resultado distingue aceptación, publicación
pendiente o incierta, duplicado y cola llena; `list_scan_history` consulta la
evolución. El SDK ignora argumentos adicionales, que no cambian el activo.

Validación en Windows con PostgreSQL 16 aislado en Docker: **181 pruebas
pasaron**, incluidas revocaciones concurrentes y protocolo MCP/stdio, con
334 pruebas fuera de la selección. Ruff, mypy en los seis módulos modificados
y `git diff --check` pasaron. Para repetir, apunta `CICLOSEC_DATABASE_URL`
exclusivamente a PostgreSQL de prueba aislado y ejecuta:

```powershell
uv run --no-sync pytest -q tests\unit\test_mcp_server.py tests\unit\test_mcp_services.py tests\integration\test_mcp_protocol.py tests\integration\test_scan_scheduling.py tests\integration\test_web_dashboard.py tests\unit\test_scanners.py -k "mcp or scan_operation_role_matrix or manual_scan_request or scan_actions or concurrent_scan_cancellations or scan_request_requires_session_csrf or scan_request_handles_asset_removed_after_validation or requested_scan_failure_is_visible_on_both_channels or concurrent_dashboard_and_api_share_queue_capacity or live_scan_revocation or workspace_scan_action or workspace_explains or scan_queue_status or queue_uncertain or unconfirmed_initial or initial_confirmation or scan_cancellation or authenticated_user_cancels or scan_request or simultaneous_requests_respect_configured_queue_capacity or simultaneous_scan_requests_for_same_asset"
```

La publicación y los escáneres se simularon: no se ejecutaron escaneos reales
ni se contactó a proveedores. La aceptación completa Docker sigue en L4.

### L3. Informes por dashboard, API y MCP

**Objetivo:** generar bajo demanda el mismo informe para un escaneo individual
o un agregado por activo/período, sin duplicar consultas ni reglas de formato.

**Alcance de formatos:** interpretar “todos los formatos posibles” como un
conjunto inicial finito y ampliable: HTML, PDF, JSON, CSV, XLSX, Markdown y
SARIF 2.1.0. CycloneDX/SPDX siguen siendo formatos de SBOM, no formatos de
informe. Dashboard y API ofrecen vista/descarga; MCP genera el mismo contenido
estructurado y ofrece cada formato solicitado mediante el mecanismo de
contenido/recurso que soporte el SDK. No usar rutas locales arbitrarias, base64
sin límites ni guardar informes indefinidamente; si una salida binaria no puede
transportarse con seguridad, documentarla como bloqueo, no reducir el formato
silenciosamente.

**Criterios de salida:** servicio común con DTO tipado y renderizadores
intercambiables; JSON versionado; filtros y límites explícitos; respuestas
coherentes para escaneo y agregado; control de permisos; sanitización de
secretos/código/salida cruda; CSV/XLSX protegidos contra fórmulas; SARIF validado.
Las exportaciones grandes se limitan o paginan con error explícito. Dashboard y
API reutilizan sus permisos de lectura; MCP queda opt-in
(`mcp.allow_report_generation`, desactivado por defecto), requiere credenciales
de staff activo y audita actor/alcance/formato sin almacenar el contenido.

**Prompt**
> Ejecuta solo la fase L3 de `roadmap2.md`. Diseña e implementa un servicio de
> informes compartido por dashboard, API y MCP, con un modelo tipado y
> renderizadores independientes. Debe cubrir escaneo individual y agregación
> por activo/período, y los formatos HTML, PDF, JSON, CSV, XLSX, Markdown y
> SARIF 2.1.0. Añade `mcp.allow_report_generation`, desactivado por defecto, y
> exige credenciales `CICLOSEC_MCP_ADMIN_USERNAME`/`CICLOSEC_MCP_ADMIN_PASSWORD`
> de staff activo antes de devolver datos. Verifica el SDK instalado y prueba
> formatos textuales y binarios con cliente local; usa contenido/recurso MCP
> acotado, nunca rutas del host. Mantén filtros y permisos, límites de tamaño y
> paginación y redacción consistentes; evita exponer secretos, código o salida
> cruda; protege CSV/XLSX contra inyección de fórmulas. Prueba cada renderer con
> fixtures, esquemas/lectores independientes y casos límite. Documenta qué formatos
> soporta cada canal, errores y compatibilidad. No envíes informes a terceros.

**Cierre L3 (2026-12-04):** dashboard, API y MCP comparten un DTO versionado,
filtros y siete renderizadores. MCP requiere habilitación y staff activo,
revalida la autorización bajo bloqueo y audita alcance/formato sin guardar el
contenido; transporta texto o binarios como recurso embebido acotado. Se
rechazan informes con más de 500 escaneos, 5000 hallazgos o 1 000 000 bytes,
sin truncar. El informe omite nombres, rutas, evidencia y texto arbitrario; los
identificadores de avisos se limitan al formato CVE/GHSA. El agregado incluye
hallazgos históricos repetidos y no acredita que estén vigentes.

Validación en Windows con PostgreSQL 16 aislado en Docker: **213 pruebas
pasaron** en la selección de regresión MCP, informes, configuración y
escaneos; se ejecutaron después **27 pruebas** focalizadas de informes y
protocolo, incluidas las fronteras reales de registros y bytes, permisos y bloqueos.
Se validó SARIF contra su esquema publicado con una fixture, y PDF/XLSX/CSV
con lectores independientes; se probó `stdio` real con datos sintéticos.
Ruff, mypy y la comprobación de migraciones pasaron. No se ejecutaron escaneos
ni se enviaron informes a terceros. La aceptación Docker integral sigue en L4.

Para repetir las pruebas focalizadas, apunta `CICLOSEC_DATABASE_URL` a una base
de prueba aislada y `CICLOSEC_TEST_SARIF_SCHEMA` a una copia local del
[esquema SARIF](https://json.schemastore.org/sarif-2.1.0.json), y ejecuta:

```powershell
uv run --no-sync pytest -q tests\unit\test_scan_reports.py tests\integration\test_reports.py tests\integration\test_mcp_protocol.py
```

### L4. Aceptación del hito local

**Objetivo:** demostrar un recorrido repetible desde el arranque Docker hasta
el informe, y publicar límites conocidos.

**Criterios de salida:** desde la guía limpia se levantan servicios; un activo
registrado produce un único escaneo y un informe coherente por cada canal
autorizado; fallos de worker/cola y datos parciales se muestran sin pérdida ni
falsos éxitos; formatos acordados se validan; instalación y operación se pueden
repetir en las plataformas declaradas. No equivale a aprobación de producción.

**Prompt**
> Ejecuta solo la fase L4 de `roadmap2.md`. Con un proyecto Compose aislado,
> sintetiza primero el recorrido Docker → login → activo de prueba → escaneo →
> resultado → informe. Verifica dashboard/API/MCP, permisos, duplicados,
> recuperación de fallo y todos los formatos definidos en L3. Usa únicamente
> fixtures o un objetivo local cuyo propietario y alcance se hayan autorizado
> para esta ejecución; no uses repositorios privados, no contactes proveedores
> y no inicies servicios compartidos. Registra versiones, comandos, resultado,
> límites y pruebas omitidas. Corrige bloqueos P0 y repite el recorrido; no
> declares estabilidad con pruebas simuladas solamente.

**Avance de aceptación — no cerrada:** en Windows/Docker Desktop se construyó
la aplicación y se arrancó un proyecto Compose aislado con PostgreSQL 16,
Redis 7, migración, web y worker; Docker 29.8.2, Compose 5.6.0, Trivy 0.76.2
y OSV-Scanner 2.7.1. La red del worker era interna y solo se autorizó el
socket Docker para una imagen sintética local `scratch`. Para alcanzar la web
desde el navegador se usó un proxy temporal en loopback: no se validó con ello
la guía limpia sin modificaciones.

Playwright comprobó login válido e inválido, registro del activo y lectura por
API. El worker detenido conservó la petición y, al reiniciarse, procesó la
imagen autorizada: guardó su digest y un SBOM CycloneDX, pero el resultado fue
**parcial**, con diagnóstico `image_findings_unavailable`. La caché no tenía
base de vulnerabilidades; no se dispone del error original de Trivy y no se
atribuye definitivamente el fallo a esa ausencia. No se consultaron
proveedores ni se trató el resultado parcial como cobertura completa.

Con el worker detenido se verificaron una segunda petición en cola, el rechazo
de duplicados por API y MCP, y la prevención en dashboard; se canceló esa
petición antes de reiniciar y el worker ignoró su entrega posterior. Se
comprobaron los siete formatos de L3 por dashboard, API y MCP stdio sobre el
escaneo real parcial, la correspondencia del DTO, el contenido PDF/XLSX y la
auditoría MCP. Se verificaron permisos de lector y anónimo y credenciales MCP
incorrectas. El informe detallado de aquella ejecución se conservó en el
directorio de sesión L4.

**Avance adicional:** se ejecutó el instalador Docker de PowerShell desde una
copia limpia sin `.env` ni configuración previa; creó ambos archivos, construyó
la imagen y pasó las comprobaciones y el diagnóstico. Un override aisló la red,
retiró los puertos publicados y cambió el nombre de la imagen: esa ejecución
no demostró el acceso por el puerto predeterminado de la guía.

Redis usa ahora AOF con sincronización por escritura y el volumen `redis_data`.
Tres pruebas con PostgreSQL y Redis desechables pasaron: caída del worker,
pérdida de mensajes con Redis sin persistencia y conservación de un mensaje
tras recrear Redis con la configuración Compose; un worker lo reclamó después.
La fuente de escaneo de estas pruebas está simulada. Docker Desktop necesitó
una red puente dedicada con publicación exclusiva en loopback. La persistencia
no protege frente a borrado del volumen o fallo de disco y la actualización de
un Redis anterior requiere vaciar o resolver la cola antes de recrearlo.

**Recorrido repetible:** se incorporó una prueba optativa de navegador/API/MCP
con fixture y Compose aislados. En Windows pasó con un escaneo real de imagen
sintética, SBOM persistido, permisos y siete formatos; el resultado fue parcial,
sin hallazgos de Trivy. El worker estuvo solo en una red interna. También se
comprobó el login en `127.0.0.1:8000` desde una copia limpia mediante el
instalador Docker, usando un override para aislar el worker y la etiqueta de
imagen. La prueba no verifica todavía un escaneo completo ni sustituye las
pruebas independientes de duplicados y recuperación.

**Pendiente para cerrar L4:** comprobar la guía sin override y la instalación
y operación en Linux/Docker Engine; establecer una base local de
vulnerabilidades autorizada y verificar un escaneo completo con componentes y
hallazgos representativos sin contactar proveedores durante el escaneo. La
prueba con imagen vacía y resultado parcial no demuestra cobertura real de
vulnerabilidades. Antes de desmontar el proyecto aislado se
comprobó que la cola y las tareas activas/reservadas estaban vacías; se
eliminaron solo sus recursos y las imágenes creadas para esta ejecución.

## 5. Backlog detallado posterior al MVP

Las áreas 01–14 siguientes conservan investigación y criterios existentes,
pero ya no imponen un recorrido lineal previo a la versión local. Ejecutar solo
las tareas que bloqueen L0–L4; reordenar lo demás después de aceptar el MVP.

## Fases detalladas del backlog

### 01. Configuración

**Objetivo:** una sección segura y modular que administre las opciones
existentes y refleje qué configuración utiliza cada proceso.

**Estado:** la fase 2 de `next-steps.md` queda cerrada para las opciones
existentes y los estados comprobables. El [catálogo de configuración](docs/DEVELOPMENT.md#configuration-catalogue-and-precedence)
documenta consumidores, precedencia y opciones sin efecto operativo. Esta fase
del roadmap permanece en curso: idiomas y capacidades futuras siguen fuera de
la sección y no hay observación por instancia de web, workers o MCP externo.
No se han desplegado automáticamente los cambios recientes.

**Pasos**
1. Completar el catálogo de opciones: tipo, validación, sensibilidad,
   categoría, proceso consumidor y si requiere reinicio. Distinguir opciones
   editables de configuración externa y capacidades aún no implementadas.
2. Conectar las sobrescrituras persistentes a web, API, workers, Beat y MCP;
   combinar con YAML y validar la configuración completa. Evitar consultas a
   tablas inexistentes durante migraciones o arranque inicial.
3. Aplicar comprobaciones de autorización antes de efectos sensibles. Ante un
   error de base de datos o validación, no recurrir silenciosamente a una
   configuración que pueda conceder permisos.
4. Añadir sección `/settings/` para idioma, cuentas, escaneos, inteligencia,
   MCP, notificaciones y opciones generales. Solo superadministradores pueden
   modificar opciones sensibles; exigir confirmación y registrar los cambios.
5. Mostrar revisión deseada y estado verificable de cada instancia: aplicada,
   pendiente, detenida cuando se pueda comprobar, o desconocida. Explicar cómo
   reiniciar manualmente los procesos afectados, incluido MCP fuera de Compose.
6. Mantener secretos y credenciales fuera de los formularios y de los eventos
   de auditoría. Documentar precedencia y recuperación.

**Fallos y cautelas:** versiones distintas entre procesos; Beat con programa
antiguo; un proceso desconocido no es uno detenido; pérdida de conexión a la
base; cambios concurrentes; valores incompatibles; cambios de permisos durante
un trabajo ya iniciado. No anunciar una revocación como aplicada si no puede
verificarse en los procesos pertinentes.

**Pruebas:** persistencia tras reinicios; validación y secreto no expuesto;
escrituras concurrentes en PostgreSQL; usuario anónimo, normal, staff y
superadministrador; CSRF y confirmación; migraciones desde una base sin tablas;
worker, Beat y MCP con revisiones distintas; estado desconocido y fallo de
aplicación. No iniciar Beat ni acciones externas durante estas pruebas.

**Cierre:** opciones admitidas operativas, permisos y auditoría verificados, y
ningún servicio presentado como actualizado sin evidencia.

### 02. Usuarios y permisos

**Objetivo:** administrar cuentas y aplicar de manera consistente la matriz de
acceso del hito local.

**Estado:** la fase de permisos de `next-steps.md` queda cerrada para las
operaciones existentes y las decisiones aprobadas, con pruebas aisladas en
PostgreSQL y Redis. Este apartado del roadmap conserva como pendientes las
capacidades futuras indicadas a continuación; no implica despliegue ni
preparación para producción.

**Matriz objetivo:** las operaciones disponibles y sus condiciones concretas
se detallan en la [matriz vigente](docs/API.md#matriz-de-acceso-vigente).
Las capacidades todavía inexistentes no se presentan como implementadas:

| Acción | Anónimo | Lector | Operador | Administrador |
|---|---|---|---|---|
| Iniciar sesión | Sí | Sí | Sí | Sí |
| Consultar panel, activos, historial, componentes, hallazgos y frescura | No | Sí | Sí | Sí |
| Crear, editar, habilitar o deshabilitar activos y fuentes | No | No | Sí | Sí |
| Solicitar escaneo o sincronización manual autorizada | No | No | Sí | Sí |
| Revisar, asignar o registrar decisiones sobre hallazgos | No | No | Sí | Sí |
| Exportar un SBOM completo | Pendiente | Pendiente | Pendiente | Pendiente |
| Administrar usuarios | No | No | No | Sí |
| Administrar canales de notificación | Pendiente | Pendiente | Pendiente | Pendiente |
| Revertir una equivalencia desde UI/API | Pendiente | Pendiente | Pendiente | Pendiente |

Como asignación aprobada, los usuarios no staff serán lectores, los staff
operadores y los superadministradores administrarán cuentas y configuración;
no se modificarán cuentas existentes automáticamente. Los permisos no
especificados requieren una decisión explícita. Para borrados se ha acordado
restringir la eliminación de activos y fuentes a superadministradores, con
confirmación, y no permitir eliminar cuentas. Los cambios de activos y fuentes,
la solicitud y cancelación de escaneos y el acceso al administrador Django
disponen de controles iniciales. Al crear o editar activos y fuentes desde UI
o API, y al solicitar, programar o cancelar escaneos, el actor se comprueba
de nuevo bajo bloqueo PostgreSQL antes de guardar; la validación previa de
formularios y serializers no es atómica con esa comprobación. Este control no
cubre comandos ni accesos directos a la base. Las altas y guardados por UI/API
quedan registrados con actor, canal y tipo e ID del recurso, sin valores; el
fallo de auditoría revierte la escritura. El historial no es inmutable ni
reconstruye cambios anteriores. Un listado de solo lectura en Django admin,
limitado a superadministradores activos, muestra los eventos reconocidos de
activos, fuentes, solicitudes manuales, cancelaciones y cambios de programación
de todos los actores, sin valores de recursos. Las solicitudes manuales y
cancelaciones UI/API registran actor, canal e ID de escaneo en la misma
transacción; si falla la auditoría, no se conserva la reserva ni se cancela el
escaneo. La habilitación o reautorización y deshabilitación efectiva registran
el ID del activo en la misma transacción; fallar la auditoría revierte el cambio.
Estos eventos no acreditan entrega ni ejecución; las pausas automáticas y
escaneos programados no se atribuyen a usuarios. En escaneos,
revocarlo después no cancela lo ya aceptado ni deshabilita programaciones.
La reversión solo está disponible mediante consola con operador autodeclarado,
sin autenticación de roles de sesión; no existe aún en UI, API ni MCP.
Los formularios de cuentas de Django admin
protegen al último superadministrador activo en PostgreSQL; no protegen cambios
efectuados por comandos externos o mediante acceso directo a la base. Los
grupos tienen confirmación y auditoría en Django admin; la guía de implementación
describe la recuperación interactiva local. Las decisiones de hallazgos desde
UI y API admiten operadores y superadministradores activos; su servicio
recomprueba al actor con bloqueo PostgreSQL antes de guardar la auditoría. MCP
conserva sus requisitos de habilitación, credenciales y staff, que se
revalidan para escrituras incluso si el actor sigue siendo superadministrador.
La sincronización manual admite operadores y superadministradores activos y
revalida al actor antes de reservar trabajos; audita actor, canal y resultado de
la reserva por proveedor. Una revocación posterior no cancela trabajos ya
aceptados; los registros históricos previos no se atribuyen retroactivamente.
La guía de API inventaría los datos que ve un lector: no hay aislamiento por
activo y los textos y metadatos persistidos pueden contener información
sensible. Las API de activos, fuentes, escaneos y hallazgos indican a los
clientes que no almacenen las respuestas en caché; no eliminan datos ya
guardados ni controlan clientes o registros externos. MCP no autentica un
usuario Django por cada lectura, por lo que su host debe ser de confianza.
Las fuentes GitHub solo pueden seleccionar el token predeterminado o nombres
autorizados explícitamente en el YAML local. Los workers actualizados verifican
la política antes de usar la credencial; las fuentes anteriores con nombres
no autorizados quedan bloqueadas hasta corregirlas o autorizarlas. El cambio
requiere una actualización coordinada de web y workers, sin modificar fuentes
automáticamente.

**Pasos**
1. Contrastar la matriz anterior con los permisos reales de Django y las
   decisiones recientes: la gestión de cuentas, activación y roles existentes
   queda restringida a superadministradores. Resolver explícitamente cualquier
   cambio de comportamiento necesario antes de retirar permisos actuales.
2. Diseñar la correspondencia de roles y permisos por operación, incluida
   exportación de SBOM, solicitudes de escaneo, sincronización, decisiones y
   reversión. Restringir en servidor tanto UI como API; ocultar botones no basta.
3. Implementar gestión de usuarios y roles con confirmación, auditoría y
   comprobación del actor dentro de la transacción. No permitir desactivar o
   degradar al último superadministrador activo, ni por cambios concurrentes.
4. Definir recuperación administrativa, sesiones de usuarios desactivados y
   protección contra escalada; no mostrar ni registrar contraseñas.

**Fallos y cautelas:** permisos antiguos más amplios; asignación indirecta de
privilegios mediante grupos; dos administradores modificándose simultáneamente;
sesiones vigentes tras desactivación; pérdida del último superadministrador.

**Pruebas:** matriz completa de operaciones permitidas y denegadas en UI y API,
anónimo, usuario inactivo, manipulación de parámetros, CSRF y confirmación;
cambios simultáneos con PostgreSQL; auditoría sin secretos; inicio y revocación
de sesión. Verificar efectos de cambios de rol sobre cuentas existentes.

**Cierre:** cada acción tiene permiso documentado y pruebas positivas y
negativas; ningún flujo permite escalada o deja el sistema sin administración.

### 03. Idiomas

**Objetivo:** interfaz completa en español e inglés mediante un mecanismo
estándar, modular y ampliable.

**Pasos**
1. Inventariar textos de plantillas, formularios, vistas, JavaScript,
   diagnósticos, ayudas, errores, etiquetas y datos generados persistidos.
2. Configurar internacionalización de Django, catálogos y selector visible.
   Guardar preferencia individual; usar el idioma compatible del navegador o
   sistema cuando no exista preferencia, con inglés como alternativa.
3. Traducir la interfaz completa, incluidos estados dinámicos y accesibilidad.
   Los datos externos se muestran como proporcionados y se identifica ese límite.
4. Mantener navegación y rutas en inglés. Fijar mensajes de API y MCP en inglés
   independientemente del idioma web, sin traducir claves ni valores contractuales.
5. Incluir y comprobar catálogos compilados en la imagen Docker; preservar y
   representar correctamente explicaciones históricas que no puedan traducirse.

**Fallos y cautelas:** cadenas sin marcar; plurales y fechas; traducción tardía
de JavaScript; HTML `lang`; rutas de redirección inseguras; catálogos ausentes
en la imagen; confundir datos de proveedores con textos de la aplicación.

**Pruebas:** negociación `es`, `en` y lenguaje no soportado; persistencia y
cambio de preferencia; CSRF; todas las páginas y errores en ambos idiomas;
fragmentos de actualización automática; pruebas de contratos API/MCP y de
catálogos desde el contenedor. Revisar manualmente las traducciones.

**Cierre:** inventario completo revisado, selector persistente y cobertura de
pantallas probada en los dos idiomas; limitaciones históricas explícitas.

### 04. Instalación y recuperación local

**Objetivo:** instalar, actualizar, diagnosticar y recuperar el entorno sin
perder datos en las plataformas declaradas.

**Pasos**
1. Definir matriz de Windows y Linux, instalación nativa y Docker, arquitectura,
   prerrequisitos y versiones realmente soportadas.
2. Ejecutar instalación limpia y segunda ejecución en entornos aislados;
   verificar que no sobrescribe configuración, secretos ni datos.
3. Probar actualización y migraciones, reinicio del equipo, diagnóstico,
   interrupciones y recuperación; documentar un rollback compatible con la base.
4. Verificar descargas y checksums, espacio, puertos y servicios. Registrar
   limitaciones de Windows ARM y del worker nativo cuando correspondan.

**Fallos y cautelas:** daemon caído, puertos ocupados, espacio insuficiente,
checksum incorrecto, dependencias ausentes, PostgreSQL o Redis inaccesible,
migración incompatible y recuperación destructiva.

**Pruebas:** instalación y repetición por combinación soportada; ejecución sin
caché donde sea posible; fallos controlados y recuperación; reinicio real del
equipo cuando esté autorizado; conservación de una marca sintética en base de
datos. No borrar volúmenes ni sobrescribir instalaciones ajenas.

**Cierre:** matriz de plataformas con evidencia y guía de instalación,
diagnóstico, actualización y rollback verificadas.

### 05. Escaneos y trabajos

**Objetivo:** ejecuciones autorizadas, limitadas, observables y recuperables sin
duplicaciones silenciosas.

**Pasos**
1. Revisar el ciclo de vida y la entrega al broker: en cola, en ejecución,
   completo, parcial, fallido, cancelado e incierto.
2. Diseñar recuperación de worker interrumpido, reentregas y reinicios de
   Redis sin afirmar que un estado o una antigüedad prueban la muerte del
   proceso. Evitar repetir acciones externas a ciegas.
3. Definir límites de CPU, memoria, disco, tiempo, salida y concurrencia;
   separar lo medido, lo sugerido y lo realmente impuesto por plataforma.
4. Diseñar limpieza de temporales solo cuando se pueda verificar que no están
   en uso; contemplar procesos huérfanos y procesos que escapen del grupo.
5. Validar programación optativa, confirmación de fuente, pausas y recuperación
   en workers actualizados; documentar cancelación y mantenimiento.

**Fallos y cautelas:** entrega incierta o perdida, worker vivo pero no
respondiente, reentrega, cola llena, Redis sin persistencia, caída durante
escritura, procesos escapados y eliminación de temporales aún usados. Docker
daemon y red requieren autorización y no constituyen un sandbox.

**Pruebas:** concurrencia y duplicados con PostgreSQL/Redis; dos workers;
reentrega, reinicio del broker y worker, límite de salida y timeout; ejecución
simulada que deja hijos y temporales; validación Windows y Linux; comprobación
de que un trabajo existente no es sobrescrito ni relanzado sin revisión.

**Cierre:** límites y recuperación documentados y demostrados en entornos
aislados, con estados y limitaciones visibles en dashboard, API y MCP.

**Avance:** los nuevos checkout de GitHub registran la huella del ZIP
descargado, no un commit verificado. Se validaron 416 pruebas con PostgreSQL y
Redis propios, dos pruebas de reinicio de servicios propios y procesos
sintéticos Windows y Linux. La ejecución Linux no fue la suite completa.
Continúan abiertos la limpieza segura de temporales usados por procesos
escapados y los límites efectivos de CPU, memoria, disco y red. No desplegado.
Se ha elegido diseñar aislamiento verificable para Linux y Windows, con
escáneres sin red; es un diseño pendiente, no una garantía implementada.
Los nuevos trabajos conservan sus temporales para revisión, también ante
fallos; las pruebas sintéticas con archivos abiertos pasaron en Windows y Linux.
Esto consume disco y no reemplaza el aislamiento ni verifica que estén libres.
Errores de creación de directorio y archivos ZIP corruptos o incompatibles
producen fallos registrados antes de iniciar los escáneres.

### 06. GitHub y Dependabot

**Objetivo:** validar acceso mínimo y resultados para repositorios autorizados,
incluido un caso privado y alertas habilitadas.

**Pasos**
1. Acordar repositorio privado, ref, caso público y prueba Dependabot; precisar
   la autorización y los límites antes de cada ejecución real.
2. Configurar localmente credenciales de solo lectura sin introducir sus valores
   en formularios, documentación o evidencias.
3. Comprobar checkout, identidad de fuente, integridad del inventario y lectura
   de Dependabot por separado. Distinguir cero alertas de fuente no disponible.
4. Documentar destinos y metadatos transmitidos, restricciones de red y
   comportamiento parcial. Validar la referencia o commit real cuando esté
   soportado sin prometer inmutabilidad de una rama móvil.

**Fallos y cautelas:** 401, 403, 404, 429, ref inexistente, credencial sin
permiso, alertas deshabilitadas, red caída, redirecciones inseguras y cambio de
fuente. Un 403 o 404 no prueba por sí solo la causa.

**Pruebas:** casos simulados de errores y redirecciones; privado autorizado con
Dependabot habilitado y token mínimo; repositorio con y sin dependencias;
secreto sintético redactado; resultado parcial visible sin revelar código ni
credenciales. Registrar solo evidencia saneada.

**Cierre:** caso privado y Dependabot probados realmente, con resultados y
limitaciones visibles en UI y API. Sin caso autorizado, mantener fase abierta.

**Avance simulado:** una respuesta Dependabot con una alerta inválida se marca
no disponible sin guardar alertas parciales, preservando las demás fuentes. Se
validaron cero alertas frente a fuente no disponible y límites mediante
fixtures. Los checkout nuevos resuelven la ref mediante GitHub y solicitan el
ZIP por el SHA informado; si falla la resolución, el escaneo se detiene.
No se verifica criptográficamente el ZIP contra ese SHA. La aceptación real
sigue bloqueada hasta obtener autorización.

### 07. SBOM y ecosistemas

**Objetivo:** inventarios, exportaciones y evaluación de afectación verificables
para los formatos y ecosistemas comprometidos.

**Pasos**
1. Preservar CycloneDX JSON 1.2–1.7 y SPDX 2.2/2.3 JSON; investigar
   validación segura para CycloneDX 1.0–1.1 y completar el objetivo de
   CycloneDX XML 1.5–1.7, SPDX 2.2/2.3 tag-value y SPDX 3.0 JSON-LD.
   Investigar herramientas y esquemas antes de implementar cada formato.
2. Para npm, PyPI, Maven, NuGet, Go, Composer, RubyGems, Cargo y paquetes del
   sistema, preparar fixtures representativas con versiones resueltas.
3. Probar importación, persistencia, relaciones, checksum y exportación con
   permisos adecuados. Informar pérdidas o rechazar conversiones no equivalentes.
4. Distinguir alcance desconocido, dependencias de desarrollo, versiones no
   resueltas e inventario vacío de una cobertura completa.
5. Validar imagen local autorizada, digest inmutable y resultados sin asumir
   que pruebas anteriores sustituyen la aceptación final.

**Fallos y cautelas:** archivo malformado o excesivo, XML inseguro, grafo
cíclico, paquetes duplicados, pérdida de relaciones, rangos no resueltos,
datos sensibles en exportación y atribución incorrecta de versiones.

**Pruebas:** válidos e inválidos por formato y versión; límites; round-trip y
pérdidas informadas; afectado y no afectado por ecosistema; dependencia de
desarrollo; fuente modificada; permisos de exportación; imagen permitida y
fuera de allowlist. No ejecutar código del repositorio para inventariarlo.

**Cierre:** tabla de soporte y evidencia reproducible para cada formato y
ecosistema aprobado; cualquier limitación permanece visible.

**Avance sintético:** se probaron CycloneDX JSON 1.2–1.7, SPDX JSON 2.2/2.3,
límites, relaciones de grafo, versión/alcance desconocidos y PURLs de nueve
ecosistemas. La serialización conserva el formato de origen; las conversiones
CycloneDX↔SPDX se rechazan por pérdida potencial. MCP solo lista componentes
normalizados y no exporta documentos completos. La evidencia sintética no
certifica cobertura de manifiestos ni los casos autorizados; esta fase sigue
abierta hasta acordar prioridades y validar cobertura con evidencia adecuada.
La biblioteca instalada valida CycloneDX JSON 1.2–1.7; 1.0–1.1 se rechazan
explícitamente hasta disponer de validadores seguros para esas versiones.
En Windows/SQLite pasaron 134 pruebas SBOM/correlación/API (16 omitidas por
PostgreSQL), 188 pruebas de escáneres (18 omitidas por plataforma/servicios y
una prueba Trivy real excluida) y 139 pruebas MCP/protocolo/dashboard. Ruff,
formato, mypy y MkDocs estricto pasaron; no hubo despliegue.

### 08. Inteligencia

**Objetivo:** fuentes actualizables y recuperables con cobertura y frescura
explicadas, y equivalencias revisables.

**Pasos**
1. Revisar CISA KEV, OSV, GitHub Advisories, NVD y EPSS: ventanas, límites,
   frecuencia, cobertura real, retiros y fallos.
2. Mejorar reanudación, coordinación y presupuesto de lotes de OSV sin iniciar
   importaciones completas ni saltar cursores sin autorización.
3. Mostrar último intento, último éxito, frescura y cobertura temporal;
   distinguir fuentes locales y CVE relacionados con activos propios.
4. Revisar equivalencias automáticas, ambigüedades, historial y reversión con
   sus dependencias; mantener identidades y evidencia histórica.
5. Completar la solicitud manual por fuente, sus permisos, confirmación,
   progreso y estados parciales o inciertos.

**Avance verificado (Windows, SQLite y proveedores simulados):** la correlación
conserva estado potencial y marca evidencia de alcance incompleto; la frescura
expone ventanas, instantáneas y límites de EPSS en UI/API/MCP. La sincronización
manual admite un proveedor o todos, y omitir `provider` mantiene el contrato
anterior. Se admite `Retry-After` numérico y HTTP-date. Pasaron 260 pruebas
enfocadas (4 omisiones por concurrencia/row locks PostgreSQL), además de 5
pruebas dirigidas del contrato manual; Ruff, mypy y MkDocs estricto pasaron.
No se contactaron proveedores.

**Pendiente para cierre:** las 12 pruebas de coordinación requieren una base
PostgreSQL de pruebas aislada y se omitieron aquí. No se verificaron brokers,
hosts MCP ni sincronizaciones en vivo; la fase queda abierta hasta validar la
coordinación en el entorno autorizado, sin inferir cobertura real del proveedor.

**Fallos y cautelas:** proveedor caído o limitado, índice reordenado, lote
interrumpido, cursor inconsistente, alias ambiguos, datos desactualizados y
entrega incierta. Cobertura parcial no equivale a catálogo global completo.

**Pruebas:** 429, datos inválidos y redes simuladas; interrupciones antes y
después de checkpoints; reanudación sin omisiones; coordinación en PostgreSQL;
fusión, reversión y bloqueo ante cambios posteriores; revisión de un caso
real solo con alcance explícito.

**Cierre:** sincronización acotada y recuperable, estados fiables y
equivalencias auditables, con cobertura y límites documentados.

### 09. Hallazgos y riesgo

**Objetivo:** diferenciar evidencia técnica, afectación, severidad, riesgo y
decisiones humanas sin perder historial.

**Pasos**
1. Validar correlación por ecosistema y rangos; dejar como potencial o pendiente
   lo que no pueda determinarse.
2. Mantener orden por riesgo, desempate estable y prioridad desconocida visible;
   conservar filtros y paginación.
3. Completar permisos, asignación, motivo, historial y decisiones humanas sin
   sobrescribir evidencia técnica.
4. Definir comportamiento ante nueva evidencia o recurrencia, incluida
   reapertura cuando corresponda, antes de implementarlo.
5. Mantener tareas urgentes derivadas de datos existentes, explicando por qué
   requieren atención y sin crear tareas independientes implícitas.

**Fallos y cautelas:** versión ausente o límite ambiguo, datos obsoletos,
duplicados, evidencia nueva tras una excepción, actualización concurrente y
asumir que puntuación equivale a explotación confirmada.

**Pruebas:** dentro y fuera de rangos, versiones desconocidas, datos antiguos,
desempates y paginación, decisiones concurrentes, permisos por rol,
reapertura acordada y preservación de la evidencia previa.

**Cierre:** resultados y prioridades explicables, decisiones auditables y
comportamiento frente a nueva evidencia comprobado.

### 10. API y MCP

**Objetivo:** contratos documentados, consistentes, acotados y seguros para
clientes autorizados.

**Pasos**
1. Inventariar operaciones y contratos existentes, documentar campos y errores,
   permisos, filtros, orden y paginación; añadir lo que falte al esquema.
2. Diseñar autenticación de clientes automatizados antes de implementarla;
   preservar sesiones y CSRF donde corresponda.
3. Sanitizar datos internos de escaneos y errores mediante una migración o
   versión compatible, sin cambiar silenciosamente los consumidores existentes.
4. Validar MCP `stdio` con un host real aprobado, paridad de servicios y
   separación de protocolo y diagnósticos. Es de solo lectura por defecto.
   Las acciones existentes de sincronización de inteligencia y revisión de
   hallazgos son optativas: verificar sus controles, confirmación y auditoría.
   No habilitar escaneos MCP fuera de L2, con la opción explícita desactivada
   por defecto y los controles indicados allí. No exponer transporte remoto.
5. Comprobar que mensajes de protocolo son ingleses y que identificadores,
   claves y valores permanecen estables.

**Fallos y cautelas:** respuestas no acotadas, paginación bajo escrituras,
exposición de metadatos, ruptura de clientes, credenciales en logs, proceso MCP
con privilegios excesivos y envíos a clientes externos no autorizados.

**Pruebas:** contratos y compatibilidad, matriz de roles y CSRF, límites y
parámetros inválidos, redacción, servicios caídos, clientes REST/MCP reales y
acciones optativas deshabilitadas por defecto. Medir consultas paginadas con
10.000 hallazgos; acordar umbrales antes de considerarla prueba de capacidad.

**Cierre:** recorridos documentados y probados con clientes reales, sin
regresiones de contrato ni exposición no autorizada.

### 11. Dashboard y accesibilidad

**Objetivo:** recorridos completos y comprensibles, con actualización
automática cuando sea posible.

**Pasos**
1. Revisar panel, activos, escaneos, SBOM, hallazgos, inteligencia,
   informes, integraciones y configuración; conectar solo acciones disponibles.
2. Mantener panel con tareas urgentes, CVE locales y relacionados, fecha y
   frescura; explicar riesgo, severidad, afectación y datos incompletos.
3. Completar estados de carga, vacío, parcial, error, progreso y recuperación;
   evitar envíos duplicados y conservar filtros, paginación y foco.
4. Extender actualización sin recarga donde sea viable, conservando el
   comportamiento básico si falla JavaScript o la red.
5. Verificar navegación con teclado, lectores de pantalla, etiquetas, contraste,
   móvil y escritorio; integrar pruebas de navegador repetibles.
6. Añadir generación/vista/descarga de informes según L3; conservar filtros y
   permisos y no duplicar lógica de renderizado en plantillas.

**Fallos y cautelas:** refresco que destruye el foco o formularios, datos
obsoletos aparentando actualidad, respuesta tardía que sobrescribe otra más
reciente, peticiones duplicadas y mensajes inaccesibles.

**Pruebas:** login/logout, filtros, paginación y solicitudes simuladas; caída y
recuperación de red; pestaña oculta; foco durante refresco; 375, 768 y 1440 px
y zoom al 200 %; teclado, contraste y lector de pantalla. No iniciar escaneos
reales sin autorización.

**Cierre:** recorridos acordados probados y accesibles; la interfaz distingue
errores, vacíos y cobertura incompleta sin depender de F5.

### 12. Notificaciones

**Objetivo:** completar los canales de interfaz, correo y webhook previstos,
además del canal de consola existente.

**Pasos**
1. Definir eventos, destinatarios, permisos, contenido mínimo, retención y
   tratamiento de información sensible para cada canal.
2. Diseñar entrega, deduplicación, historial, fallos y reintentos; separar el
   resultado de la operación original del resultado de su notificación.
3. Implementar notificaciones en interfaz y configurar correo y webhook como
   canales externos desactivados por defecto.
4. Incorporar en configuración solo controles funcionales y una prueba de envío
   explícita; mantener credenciales protegidas y fuera de logs y formularios.
5. Documentar destinos autorizados, límites y cómo deshabilitar cada canal.

**Fallos y cautelas:** mensajes duplicados, reintentos infinitos, pérdida de
entrega, destinatario incorrecto, filtración de datos privados y endpoints
webhook inseguros. Una notificación fallida no debe cambiar un escaneo.

**Pruebas:** cada evento y canal con transporte simulado; duplicados, fallo
transitorio y permanente, reintentos limitados, desactivación, permisos y
redacción. Los envíos reales requieren autorización y destinatario de prueba.

**Cierre:** canales previstos verificables y documentados, con fallos visibles
y sin envíos externos activados por defecto.

### 13. Seguridad, copias y recuperación

**Objetivo:** reducir riesgos conocidos y demostrar recuperación de datos sin
poner en peligro la instalación existente.

**Pasos**
1. Revisar sesiones, roles, CSRF, secretos, registros, cargas, procesos,
   extracción de archivos, red de proveedores y acceso al daemon Docker.
2. Priorizar y corregir los hallazgos relevantes; documentar los riesgos que
   no puedan eliminarse y la decisión sobre ellos.
3. Definir copia cifrada de PostgreSQL y configuración necesaria, permisos,
   retención, gestión de claves y responsables. No almacenar claves junto a
   las copias sin protección.
4. Ensayar restauración en una base y volumen aislados, comprobar migraciones,
   usuarios, activos, SBOM y hallazgos, y practicar rollback.
5. Establecer objetivos de recuperación acordados y registrar los resultados
   sin divulgar secretos ni datos privados.

**Fallos y cautelas:** copia corrupta o incompleta, clave ausente, disco lleno,
restauración sobre datos activos, privilegios excesivos, código malicioso y
exposición accidental de logs o exportaciones.

**Pruebas:** controles de acceso, entradas y archivos maliciosos controlados,
backup cifrado y restauración real aislada; backup corrupto, credencial
ausente e interrupción; comprobación de permisos y contenido saneado.

**Cierre:** incidencias críticas abordadas, procedimiento repetible y al menos
una restauración aislada verificada.

### 14. Aceptación integral

**Objetivo:** demostrar que el hito local funciona de extremo a extremo en el
alcance y las plataformas aprobados una vez completadas las áreas del backlog.

**Pasos**
1. Confirmar los cierres L0–L3; ejecutar además cualquier tarea del backlog
   01–14 que haya quedado como dependencia explícita. Acordar activos, usuarios,
   formatos y límites del recorrido.
2. En una instalación aislada, repetir dos veces: inicio de sesión → activo de
   prueba autorizado → solicitud por dashboard/API/MCP → escaneo → consulta
   de resultado → informe individual y agregado por los canales habilitados.
3. Incluir repositorio privado con Dependabot, imagen local autorizada y casos
   de permisos; realizar las operaciones externas solo con aprobación concreta.
4. Ejecutar pruebas de proyecto, PostgreSQL/Redis, navegador, accesibilidad,
   idioma, recuperación y restauración; registrar versiones y entorno.
5. Revisar limitaciones y evidencias saneadas con la persona responsable.

**Fallos y cautelas:** omitir un caso P0, confundir mocks con integración real,
usar credenciales excesivas, publicar evidencia privada o declarar cobertura
universal por un resultado concreto.

**Pruebas:** dos recorridos felices completos; fallos de acceso, red, worker y
proveedores; estados parciales y recuperación; permisos y seguridad; ambas
lenguas; formatos y plataformas aprobados. Usar datos sintéticos cuando sea posible.

**Cierre:** todos los criterios incluidos satisfechos, incidencias bloqueantes
cerradas, limitaciones aceptadas y guía suficiente para una nueva instalación.
La aceptación local no implica que producción esté preparada.

## 6. Registro de ejecución

Para cada fase y entrega, anotar en el seguimiento correspondiente:

- Fecha, fase, alcance y versión.
- Estado: pendiente, en curso, bloqueada o completada.
- Cambios y migraciones aplicadas; servicios reconstruidos y reiniciados.
- Pruebas ejecutadas, número de casos y resultados; diferenciar pruebas
  simuladas, locales reales y externas autorizadas.
- Fallos, riesgos, limitaciones, decisiones y siguiente paso.
- Ubicación de evidencia saneada, sin credenciales ni datos privados.

No marcar una fase como terminada por completar únicamente su implementación;
deben cumplirse también sus pruebas, documentación y criterios de cierre.
