# API local

La API REST de datos usa autenticación Django y no expone intencionadamente
los valores de variables de entorno usadas como credenciales.
Los lectores activos
pueden consultar activos, fuentes y escaneos; los operadores (`is_staff`) y
superadministradores activos pueden crearlos o modificarlos, solicitar
escaneos y cancelar los que están en cola. Solo los superadministradores activos
pueden borrar activos o fuentes mediante la API. Estos cambios restringen
operaciones que antes podía realizar cualquier usuario autenticado; no modifican
las cuentas existentes.

## Matriz de acceso vigente

Las columnas de lector, operador y administrador suponen cuentas activas. Un
superadministrador activo es administrador incluso si no es `staff`; un
usuario activo `staff` que no es superadministrador es operador. Los permisos
individuales o de grupos no elevan estos roles. Una cuenta inactiva no puede
autenticarse con el backend Django predeterminado; las sesiones existentes
dejan de autenticarla en la siguiente petición.

| Operación y canal | Anónimo | Inactivo | Lector | Operador | Administrador |
|---|---|---|---|---|---|
| Iniciar sesión web | Sí | No | Sí | Sí | Sí |
| Documentos estáticos `/api/docs/` y `/api/openapi.json` | Sí | Sí | Sí | Sí | Sí |
| Consultar panel, activos, fuentes, historial, hallazgos, componentes, inteligencia e integraciones en UI y API | No | No | Sí | Sí | Sí |
| Consultar programación y estado de cola por API | No | No | Sí | Sí | Sí |
| Generar informes de escaneos por UI/API | No | No | Sí | Sí | Sí |
| Crear o editar activos y fuentes en UI/API | No | No | No | Sí | Sí |
| Borrar activos o fuentes por API | No | No | No | No | Sí |
| Solicitar, programar o cancelar un escaneo en cola en UI/API | No | No | No | Sí¹ | Sí |
| Solicitar cancelación de escaneo web o IP en ejecución en UI/API | No | No | No | Sí | Sí |
| Revisar o asignar un hallazgo en UI/API | No | No | No | Sí | Sí |
| Solicitar sincronización manual o consultar su estado detallado en API | No | No | No | Sí | Sí |
| Consultar y modificar configuración en UI | No | No | No | No | Sí |
| Gestionar cuentas, grupos y consultar auditorías por API | No | No | No | No | Sí |
| Gestionar proyectos, versiones y asignaciones por API | No | No | No | No | Sí |
| Django admin: cuentas, grupos y auditorías disponibles | No | No | No | No | Sí |
| Borrar cuentas desde Django admin | No | No | No | No | No |

Las escrituras están sujetas también a confirmación, configuración, estado
del recurso y restricciones de integridad cuando corresponda. La programación
habilitada y los trabajos ya aceptados no se cancelan automáticamente al revocar
un rol. Las peticiones web y las API autenticadas mediante sesión exigen CSRF
para métodos inseguros; DRF también admite autenticación Basic, que no usa
protección CSRF de sesión. No exponga estas credenciales ni el servicio sin
un transporte y despliegue apropiadamente protegidos.
¹ Solo un superadministrador puede habilitar o reautorizar la programación IP;
un operador puede deshabilitarla.

### Configuración por API

Un superadministrador activo puede consultar `GET /api/configuration/`. Devuelve
la revisión y exclusivamente las opciones editables, sin variables de credenciales.
Para modificar opciones, envía `POST /api/configuration/` con
`{"revision": 0, "changes": {"notifications.enabled": false}, "confirm": true}`.
La revisión se obtiene de la lectura; un cambio concurrente devuelve `409`.
Los cambios utilizan la misma validación, bloqueo y auditoría que el dashboard.

### Cuentas, grupos y auditoría por API

Las rutas `/api/admin/accounts/` y `/api/admin/groups/` permiten listar y crear;
las rutas `/{id}/` permiten consultar y modificar mediante `PATCH`. Los grupos
se pueden borrar con `DELETE` y `{"confirm": true}`; las cuentas no se pueden
borrar. `POST /api/admin/accounts/{id}/password/` cambia o deshabilita la
contraseña. Las operaciones de escritura exigen `confirm: true`; los campos de
contraseña son `password1`, `password2` y `usable_password`. Las contraseñas y
sus hashes no aparecen en respuestas ni auditorías. Emplea transporte seguro.

`GET /api/admin/permissions/` lista identificadores de permisos para asignarlos
a grupos o cuentas. Las listas aceptan `limit` (1–100) y `offset`.
`GET /api/admin/audit/?kind=actions|configuration|reports|intelligence` ofrece
auditoría paginada y redactada. Los mensajes arbitrarios y los valores antiguos
de configuración no se devuelven. Las operaciones revalidan al superadministrador
bajo bloqueo y conservan la protección del último administrador con contraseña.

### Portafolio por API y UI (fase 1)

Solo un superadministrador activo puede consultar y administrar proyectos y
versiones mediante API; la interfaz web equivalente está en `/portfolio/`.
`GET /api/admin/projects/` y
`GET /api/admin/projects/{id}/versions/` devuelven `total`, `limit`, `offset`
e `items`; aceptan `limit` de 1 a 100 y `offset` no negativo.
`GET /api/admin/projects/{id}/` consulta un proyecto.
`GET /api/admin/assets/{id}/project/` y `GET /api/admin/scans/{id}/version/`
consultan su asignación; devuelven `null` si aún no está clasificada.

Las escrituras exigen el booleano JSON `"confirm": true`:

- `POST /api/admin/projects/`: `{"name":"Producto","parent_id":null,"archived":false,"confirm":true}`.
- `PUT /api/admin/projects/{id}/`: los mismos campos para sustituir los datos.
- `POST /api/admin/projects/{id}/versions/`:
  `{"project_id":1,"name":"1.0","confirm":true}`; el ID debe coincidir con la URL.
- `PUT /api/admin/projects/{id}/versions/{version_id}/`:
  `{"name":"1.1","archived":false,"confirm":true}`.
- `POST /api/admin/assets/{id}/project/`: `{"project_id":1,"confirm":true}`.
- `POST /api/admin/scans/{id}/version/`: `{"version_id":1,"confirm":true}`.
- `PUT /api/admin/projects/{id}/groups/{group_id}/`:
  `{"can_read":true,"can_operate":false,"can_export_sbom":false,"confirm":true}`.
- `DELETE /api/admin/projects/{id}/groups/{group_id}/`: `{"confirm":true}`.

`GET /api/admin/project-tags/` lista etiquetas. `POST` en esa ruta crea una
etiqueta con `{"name":"producción","confirm":true}`; `PUT` y `DELETE` en
`/api/admin/project-tags/{id}/` permiten cambiar su nombre o eliminarla.
Antes de eliminarla hay que desvincularla de todos los proyectos.
`GET /api/admin/projects/{id}/tags/` lista sus etiquetas; `PUT` y `DELETE` en
`/api/admin/projects/{id}/tags/{tag_id}/` las vinculan o desvinculan y
requieren `{"confirm":true}`. Las listas están paginadas.

`GET /api/admin/projects/{id}/groups/` lista las asignaciones directas,
paginadas. Los permisos de un proyecto se heredan a sus hijos;
`can_export_sbom` y `can_export_vex` son concesiones de exportación
independientes. Cambiar o revocar una
asignación queda auditado. Los ámbitos compartidos aplican estos grants a las
lecturas de activos, escaneos, hallazgos, SBOM, informes e historial que ya
están conectadas; aún debe verificarse la cobertura completa de cada ruta.
El aislamiento sigue desactivado por defecto y no debe habilitarse hasta que
esa verificación termine.

Los nombres de proyectos son únicos sin distinguir mayúsculas; los de versiones
son únicos por proyecto. No se admiten ciclos ni asignaciones a proyectos o
versiones archivados. Un activo con historial no puede trasladarse a otro
proyecto y un escaneo clasificado no puede reasignarse. Asignar un activo no
clasifica automáticamente sus escaneos históricos. Las operaciones se auditan
y revalidan al administrador bajo bloqueo.

### Métricas históricas de proyecto (F12, parcial)

`GET /api/projects/{id}/metric-snapshots/` lista instantáneas inmutables
visibles para el usuario autenticado; acepta `project_version_id`, `limit`
(1–100) y `offset`. `POST` en la misma ruta captura una observación nueva y
requiere `{"confirm":true}`; `project_version_id` limita el alcance a activos
con escaneos asignados a esa versión. La respuesta incluye cobertura, reglas de
cálculo, huella de origen y recuentos de componentes, vulnerabilidades, riesgo
y violaciones de políticas. Solo los escaneos más recientes con estado
`succeeded` o `partial` aportan métricas; la cobertura identifica datos
parciales y no inventa historia anterior.

`GET /api/projects/{id}/metric-snapshots/compare/?before_id={id}&after_id={id}`
compara dos capturas cronológicas (desempate por ID) del mismo proyecto,
versión y versión de cálculo. Las lecturas respetan el permiso de proyecto; la
captura requiere permiso `operate` cuando el aislamiento está activo y, en modo
heredado, un operador `staff` activo. La interfaz autenticada está en
`/trends/`.

El endpoint de superadministración `GET /api/admin/operations/metrics/` expone
contadores agregados de escaneos, cola de notificaciones y estados de frescura
de fuentes habilitadas; no incluye IDs, etiquetas por proyecto/proveedor ni
secretos. Para comprobar disponibilidad de PostgreSQL, Redis, workers y web,
usa `manage.py ciclosec_doctor --mode native` (o `--mode docker`); las métricas
de cola no demuestran que un worker esté activo.

`GET /api/projects/{id}/metric-badge/` entrega un SVG con el recuento de
vulnerabilidades de la instantánea del proyecto; acepta `project_version_id`
para una versión concreta. Requiere autenticación activa y permiso de lectura
del proyecto; no es una insignia pública ni se habilita acceso anónimo. La
respuesta es privada y no se almacena en caché; sin instantánea responde 404.

**El aislamiento por proyecto no está verificado ni se puede activar**. Hay
filtros conectados a varias lecturas de activos, escaneos, hallazgos, SBOM,
informes e historial, pero la cobertura de todas las rutas y agregados todavía
no se ha certificado. La administración del portafolio por UI y MCP sí está
disponible para superadministradores; no equivale a autorización por proyecto
para usuarios normales. No utilice estas asignaciones como frontera de
seguridad hasta que la verificación concluya y se retire la barrera de
activación.

### Identidades CI e importación SBOM/VEX

Un superadministrador activo puede listar o crear identidades mediante
`/api/admin/ci-identities/`. La creación requiere `name`, `project_id`,
`expires_at` con zona horaria, `can_import_sbom`, `can_export_sbom` y
`confirm: true`; `can_import_vex` es opcional y falso por defecto. Debe estar
habilitado al menos un permiso de SBOM, VEX o evaluación de políticas.
La respuesta contiene el token una única vez; la lista no contiene el token
ni su hash. La rotación se solicita con `POST /api/admin/ci-identities/{id}/rotate/`
y `expires_at` y `confirm: true`; la revocación mediante
`POST /api/admin/ci-identities/{id}/revoke/` y `confirm: true`. Ambos invalidan
el token anterior; una identidad revocada no puede rotarse.

El token CI se envía en `Authorization: Bearer ...` únicamente a las rutas CI.
Su alcance es un proyecto exacto, no sus descendientes; no autentica las rutas
generales. No registre el token ni lo incluya en argumentos de procesos.

`POST /api/ci/projects/{project_id}/sbom-imports/` acepta multipart con
`asset_id`, `version_id`, `idempotency_key`, `format` (`cyclonedx` o `spdx`) y
`file`. El activo y la versión deben pertenecer al proyecto. Cada campo debe
aparecer exactamente una vez; el SBOM JSON no puede superar 10 MiB. Una clave
idempotente se limita a 128 caracteres ASCII alfanuméricos, punto, guion,
guion bajo o dos puntos; reutilizarla con datos distintos devuelve `409`.
La respuesta `202` representa la aceptación, no una importación terminada.
La cola admite hasta diez trabajos activos y devuelve `429` si está llena.
Celery y su programador deben estar activos para procesar y recuperar trabajos.

`GET /api/ci/projects/{project_id}/sbom-imports/{id}/` consulta el estado de
un trabajo de la propia identidad que tenga permiso de importación. La rotación,
caducidad o revocación previa a la publicación impide completar su trabajo.
El escaneo creado por una importación es parcial: no se ha ejecutado un
escaneo de seguridad.

`GET /api/ci/projects/{project_id}/sbom-imports/{id}/original/` exige el
permiso independiente de exportación y permite descargar importaciones
completadas de ese proyecto, incluso de otra identidad, si se conoce el ID.
Verifica el checksum y audita la descarga; `X-Content-SHA256` contiene el hash
de los bytes originales. Solo están disponibles originales conservados por
estas importaciones.
El middleware ASGI limita a 10 MiB más 64 KiB el cuerpo multipart completo
antes de que Django lo almacene, comprueba los bytes recibidos frente a
`Content-Length` y rechaza cuerpos mayores con `413`. No protege despliegues
WSGI ni un proxy anterior que almacene el cuerpo: configure también límites,
tiempos de espera, concurrencia y TLS en la infraestructura antes de exponer
estas rutas.

Un superadministrador activo puede importar, consultar, cancelar y descargar
originales de importaciones desde `/sbom/imports/`. Las escrituras requieren
CSRF y confirmación; la descarga se audita. Las funciones equivalentes de MCP
requieren opciones independientes, desactivadas por defecto, descritas en
[MCP](MCP.md#optional-sbom-import-and-export). Estas interfaces no activan el
aislamiento por proyecto para usuarios.

### Intercambio CycloneDX VEX/VDR

Se aceptan documentos CycloneDX JSON 1.4–1.7; la lista efectiva se configura
en `vex.allowed_spec_versions` (por defecto 1.4–1.7) y se limita a versiones
con validador instalado. `vex.max_document_bytes` y `vex.max_statements`
controlan los límites. Los formatos XML, OpenVEX y CSAF no se aceptan en esta
integración. VEX requiere un estado de análisis válido por vulnerabilidad;
VDR permite registros sin ese estado. VEX expresa el estado y la justificación
de una afirmación de explotabilidad; VDR sirve para divulgar registros de
vulnerabilidades y no requiere esas afirmaciones. SARIF, documentado en
informes, representa resultados de análisis y no sustituye ninguno de los dos.

Los emisores se administran por superusuarios en `/api/inventory/vex/issuers/`.
La creación requiere `confirm: true`, `project_id`, `name`, `key_id`,
`public_key_pem` y algoritmos asimétricos permitidos. El emisor y su clave
pública quedan asociados a un proyecto exacto; se rechazan firmas ausentes,
no válidas, con opciones JSF no admitidas o con una clave revocada/no
allowlisted. Se soportan ES256/384/512, RS256/384/512, PS256/384/512,
Ed25519 y Ed448. La revocación explícita usa
`POST /api/inventory/vex/issuers/{id}/revoke/`. El nombre del proveedor dentro
del documento no prueba su identidad.

`POST /api/inventory/vex/imports/` acepta multipart con `asset_id`,
`version_id`, `profile` (`vex` o `vdr`) y `file`. Requiere permiso de operación
sobre el activo, coincidencia de proyecto entre activo y versión, esquema
válido, referencias de componentes/PURL comprobables y firma JSF asociada a un
emisor confiable. La respuesta identifica el checksum, emisor y número de
afirmaciones; la repetición del mismo contenido dentro de la versión devuelve
el registro existente. `GET /api/inventory/vex/imports/` lista documentos
visibles y `GET /api/inventory/vex/imports/{id}/` expone sus afirmaciones
normalizadas.

Las afirmaciones permanecen como evidencia separada; no crean, aceptan ni
revocan `FindingDecision`. Los conflictos de estado se marcan sin resolverlos
automáticamente. Un operador autorizado puede registrar una revisión
`accepted`/`rejected` con motivo en
`POST /api/inventory/vex/statements/{id}/review/`; el historial se conserva.
Las identidades CI requieren el permiso independiente `can_import_vex` y
`POST /api/ci/projects/{project_id}/vex-imports/`; `can_import_sbom` no basta.

La exportación `POST /api/inventory/vex/export/` exige `confirm: true`, una
versión, perfil, versión CycloneDX y una selección explícita de IDs. Requiere
la concesión de proyecto `can_export_vex`; solo incluye afirmaciones revisadas
como `accepted`, sin conflictos y de esa versión. La entrega se audita con
checksum y selección, no se almacena el archivo. Por ahora se genera JSON
CycloneDX **sin firma** (el proveedor no se vuelve a firmar); la respuesta lo
indica en `X-VEX-Signature: unsigned`. Los campos exportados se reconstruyen
desde una lista acotada de vulnerabilidad/afectación/estado y no incluyen
secretos, documentos originales ni claves privadas.

La UI `/vex/` comparte la importación, revisión y exportación con los permisos
del proyecto; la gestión de claves se limita a superusuarios. MCP dispone de
`import_vex`, `list_vex_imports`, `review_vex_statement` y `export_vex`,
desactivados por defecto y con opt-ins distintos para importar y exportar.

### Notificaciones y conectores de salida

Las rutas de notificación se administran exclusivamente como superusuario
activo:

- `GET` y `POST /api/admin/notifications/routes/` enumeran y crean rutas.
- `GET`, `PUT` y `DELETE /api/admin/notifications/routes/{id}/` consultan,
  actualizan o deshabilitan una ruta. Las operaciones de escritura requieren
  `confirm: true`; crear una ruta no la habilita (`enabled` empieza en `false`).
- `GET /api/admin/notifications/routes/{id}/preview/` muestra el esquema y un
  ejemplo sintético, sin enviar datos.
- `POST /api/admin/notifications/routes/{id}/test/` con `{"confirm": true}`
  prueba explícitamente el canal y registra el resultado sin crear un evento
  operativo.
- `GET /api/admin/notifications/deliveries/?status=pending&limit=50` consulta
  entregas e intentos. `status` acepta `pending`, `sending`, `delivered` o
  `dead`; `limit` admite de 1 a 100 y por defecto es 50.

El cuerpo de creación/actualización contiene `confirm`, `name`, `channel`
(`email` o `webhook`), `project_id` (entero o `null`), `event_types`,
`minimum_severity` (`all`, `low`, `medium`, `high`, `critical`),
`summary_interval` (`none`, `daily`, `weekly`) y `enabled`. Los tipos de evento
son `import_succeeded`, `new_vulnerability`,
`policy_violation`, `provider_failure`, `source_stale` y `outbox_backlog`.
Los eventos ordinarios requieren un proyecto; los eventos operativos
(`provider_failure`, `source_stale`, `outbox_backlog`) admiten exclusivamente
rutas globales (`project_id: null`). Los eventos salen de una lista allowlist
de identificadores y severidad, nunca de rutas locales, salida bruta de
herramientas, evidencia completa ni credenciales.

Una ruta de correo especifica `email_address`. El servidor SMTP y el remitente
se configuran fuera de la base de datos mediante `CICLOSEC_SMTP_HOST`,
`CICLOSEC_SMTP_PORT` (587 por defecto), `CICLOSEC_SMTP_USERNAME`,
`CICLOSEC_SMTP_PASSWORD`, `CICLOSEC_SMTP_USE_TLS` (por defecto `true`),
`CICLOSEC_SMTP_USE_SSL` (por defecto `false`) y
`CICLOSEC_NOTIFICATION_FROM_EMAIL`. Se exige STARTTLS o SSL, nunca ambos a la
vez; el remitente también debe ser una dirección válida. Los valores no
configurados impiden el envío y dejan un código de error seguro en el historial.

Una ruta webhook puede usar los nombres de variables
`webhook_url_env` y `signing_secret_env`, o las referencias
`webhook_url_secret_provider`/`webhook_url_secret_name` y
`signing_secret_provider`/`signing_secret_name`. Cada valor requiere una única
fuente; no se pueden combinar la variable y la referencia para el mismo campo.
Los proveedores aceptados son los habilitados en `workflow_secrets`, y
`environment` solo permite nombres incluidos en `allowed_environment_names`.
Se guardan referencias, nunca valores; el worker resuelve URL y firma al
entregar. Las rutas existentes por variables de entorno siguen siendo válidas.
Por ejemplo, se pueden configurar
`CICLOSEC_SECURITY_WEBHOOK_URL` y `CICLOSEC_SECURITY_WEBHOOK_SECRET` y guardar
esos nombres en la ruta. El secreto HMAC debe tener al menos 32 bytes. Solo se
aceptan URLs HTTPS en el puerto 443, con DNS que resuelva exclusivamente a
direcciones públicas; se fija la IP validada al conectar, se valida el
certificado TLS y no se siguen redirecciones. El cuerpo JSON se firma con
HMAC-SHA256; el encabezado `X-CicloSec-Signature` lleva
`sha256=<hexadecimal>` y `X-CicloSec-Event-Id` identifica el evento para
deduplicar en el receptor. El timeout de webhook es 8 segundos.

Los eventos y entregas se crean junto con la transacción que los origina. El
worker Celery procesa hasta 50 entregas por ciclo, cada minuto; aplica reintento
exponencial, hasta cinco intentos, y conserva los intentos y la cola de fallos.
La entrega es de tipo *al menos una vez*: un worker puede perder confirmación
después de que el destino haya recibido el mensaje, por lo que el receptor debe
deduplicar por `event_id`. El outbox limita las entregas pendientes a 10 000 y
cada payload se limita a 16 KiB. Las rutas pueden filtrar por severidad y
generar resúmenes diarios/semanales con hasta diez eventos incluidos por
resumen; estos se generan en el mismo ciclo periódico. Un problema de entrega
no revierte ni altera el resultado del escaneo o de la evaluación.

El monitor periódico revisa fuentes de inteligencia habilitadas cada cinco
minutos y encola un aviso de severidad alta al detectar una fuente obsoleta
(deduplicado hasta la siguiente sincronización exitosa). También genera un
aviso global por hora cuando hay al menos 8 000 entregas pendientes/en curso
o alguna entrega en dead letter. Estos avisos requieren una ruta global
habilitada y `notifications.enabled: true`.

`GET /api/report-history/` pagina el historial propio; un superadministrador
puede consultar el de todos. `DELETE /api/report-history/{id}/` requiere
`{"confirm": true}`, aplica el mismo alcance y registra la eliminación.

`GET /api/intelligence/providers/{provider}/` devuelve cobertura, recuentos y
una página de ejecuciones (`limit` y `offset`). Omite mensajes de error crudos
y cursores arbitrarios; `has_error` indica si una ejecución registró un error.

`GET /api/intelligence/private-advisories/?project_id=42` lista avisos del
proyecto; un lector ve únicamente revisiones publicadas. `POST` en la misma ruta
crea una revisión inicial y requiere `confirm: true` y `change_reason`.
`GET /api/intelligence/private-advisories/{id}/?project_id=42` consulta el aviso
y el historial visible. `POST` en
`/api/intelligence/private-advisories/{id}/revisions/?project_id=42` añade una
revisión inmutable; cada versión conserva actor, fecha y motivo. Con aislamiento
activo, leer exige `can_read` y escribir `can_operate`; sin aislamiento, ambas
operaciones requieren un operador activo. Los avisos se almacenan separados de
los registros globales de proveedores. `related_vulnerability_id` es un enlace
opcional a una vulnerabilidad pública; no publica ni copia la descripción
privada. `affected_scope_complete` distingue una enumeración exhaustiva de
versiones conocidas de una lista parcial o desconocida; no se infiere que una
lista vacía signifique ausencia de afectación. La interfaz web está en
`/private-advisories/`.

`GET /api/findings/` permite filtrar por `asset`, `scan`, `affected_status`,
`source` y `search` (identificador, paquete o nombre de activo). `sort=risk`
ordena por prioridad; `sort=recent` conserva el orden cronológico por defecto.

`GET /api/inventory/impact/` busca ocurrencias de componentes del inventario
SBOM por `purl`, `name`, `version` o `vulnerability` (se requiere al menos uno).
Los filtros de texto son parciales, no distinguen mayúsculas y admiten hasta
512 caracteres. `limit` acepta 1–100 (por defecto 25) y `offset` no es negativo.
La respuesta paginada incluye proyecto, versión, activo, ocurrencia y hallazgos
de vulnerabilidad asociados. El alcance de activos autorizados se aplica antes
del conteo; no se revelan ocurrencias ni totales de proyectos no autorizados.

`GET /api/inventory/graph/?sbom_document_id={id}` devuelve el grafo desde las
raíces conocidas, junto con nodos aislados de relación desconocida. `max_depth`
está limitado a 0–10 (por defecto 3) y `max_nodes` a 1–500 (por defecto 200).
La respuesta indica `truncated`, `incomplete` y `cycle_detected`; la presencia
de componentes de relación desconocida o un límite alcanzado evita presentar
el grafo como completo.

`GET /api/inventory/compare/` compara
`before_sbom_document_id` y `after_sbom_document_id`, ambos visibles para el
actor. Acepta `limit` de 1–100 y `offset` no negativo. La identidad PURL se
compara sin su versión para detectar actualizaciones; las identidades sin PURL,
duplicadas o con versiones desconocidas se marcan como ambiguas en vez de
inferir un cambio. La respuesta incluye recuentos y una página determinista de
cambios añadidos, eliminados, actualizados, relaciones de dependencia añadidas
o eliminadas, cambios de relación directa/transitiva y casos ambiguos.

`GET /api/inventory/licenses/?asset_id=42&scan_run_id=123&status=valid` devuelve
una página del inventario de licencias declaradas. `scan_run_id` y `status` son
opcionales; los estados válidos son `valid`, `custom`, `unknown`, `invalid`,
`no_assertion` y `none`. `limit` admite 1–100 y `offset` no es negativo. Cada
declaración conserva expresión original y normalizada, procedencia, ubicación,
estado de análisis, identificadores sin resolver, grupos y snapshot/atribución
del catálogo. `unknown`, `NOASSERTION` y `NONE` no equivalen a permiso legal.

`GET /api/inventory/licenses/catalog/` expone la versión, checksum, fuente,
atribución e identificadores del catálogo local; `GET
/api/inventory/licenses/groups/` lista grupos editables. Los grupos se mantienen
en la administración web Django, restringida a superadministradores.
`GET /api/inventory/licenses/export/?asset_id=42&scan_run_id=123` devuelve CSV
y, cuando el aislamiento por proyecto está activo, exige el permiso de proyecto
`can_export_sbom`; la descarga tiene un máximo de 100 000 declaraciones. No
incluye textos de licencias. La exportación describe evidencia declarada, no
emite conclusiones jurídicas, y cada entrega se audita sin guardar el CSV.

`GET /api/inventory/services/?asset_id=42&scan_run_id=123` consulta los servicios
CycloneDX normalizados del último SBOM o del escaneo seleccionado. Devuelve
proveedor, grupo, versión, autenticación, frontera de confianza y flujos con su
clasificación y referencias; SPDX no declara servicios en esta integración.
La paginación admite `limit` de 1–100 y `offset` no negativo. Los endpoints y
URLs de proveedor se ocultan por defecto: la respuesta conserva sus recuentos y
marca `endpoints_redacted`. Solo una solicitud explícita
`include_endpoints=true` los incluye, y requiere `can_export_sbom` cuando el
aislamiento por proyecto está activo. El endpoint no resuelve DNS, contacta ni
verifica hosts. `/sbom/` presenta los mismos metadatos con URLs ocultas; los
usuarios con permiso de exportación pueden seguir un enlace explícito para
solicitar la respuesta API que las incluye.

No existe una operación general de exportación SBOM de escaneos históricos
ni una de reversión de equivalencias.
El comando de reversión de consola usa un operador
autodeclarado y queda fuera de esta matriz. Los canales MCP tienen una frontera
de confianza distinta, descrita en [MCP](MCP.md).

## Dominios y servicios web

Registra un activo `domain` o `web_service` en `/api/assets/` y crea su fuente
en `/api/web-targets/` con `asset` y `host`. Para un servicio web también son
obligatorios `scheme` (`http` o `https`), `port` y `path_scope` (prefijo de
ruta). El host se normaliza a IDNA; no se admiten direcciones IP, nombres
locales, credenciales, puertos embebidos ni URLs en ese campo.
El prefijo representa una ruta y sus subrutas por segmentos: `/app` no
autoriza `/application`. Las sondas aplican este límite antes de cada solicitud.

Un operador crea un desafío mediante
`POST /api/web-targets/{id}/challenge/` con
`{"method":"dns","confirm":true}` o `{"method":"https","confirm":true}`.
El valor devuelto caduca en 24 horas. Para DNS se publica como TXT exacto en
`_ciclosec-verification.<host>`; para HTTPS, como contenido exacto de
`https://<host>/.well-known/ciclosec-verification.txt`, sin redirecciones.
El método HTTPS usa siempre el puerto 443 del host, independientemente del
puerto de servicio registrado. Después, `POST /api/web-targets/{id}/verify/`
con `{"confirm":true}` comprueba el desafío. Los resultados son `verified`
(200), `mismatch` (422), `stale` (409) o `unavailable` (503). La comprobación
requiere resolución DNS y, para HTTPS, conexión saliente explícita.
Un resultado DNS `mismatch` también puede deberse a un TXT anterior conservado
por una caché; comprueba el nombre y el valor publicados y espera antes de
reintentar el mismo desafío. El resultado no demuestra por sí solo que exista
un problema de caché, ni confirma cuándo se propagará el cambio.

HTTPS resuelve direcciones IPv4 públicas y conecta a una IP validada sin
resolverla de nuevo; conserva SNI y validación TLS, no usa proxies ni sigue
redirecciones. No se admiten destinos IPv6, respuestas comprimidas ni chunked.
Existen límites de tiempo y tamaño. Estos controles no garantizan la seguridad
del enrutamiento ni autentican DNSSEC.

La verificación dura 30 días y cualquier cambio de host, esquema, puerto o
ruta la invalida, incluso si luego se revierte. Cada desafío, resultado y cambio
de fuente se audita sin guardar el valor del desafío en el historial.
`GET /api/web-targets/{id}/history/` pagina con `limit` y `offset` (máximo
100). `GET /api/web-targets/{id}/export/` descarga el alcance y una página de
historial JSON, sin el desafío; incluye el total para solicitar más páginas.
La salida contiene dominios y datos de auditoría que pueden ser sensibles.
Un operador puede solicitar un escaneo bajo demanda con `POST /api/scans/` y
`{"asset": ID}` cuando esté habilitado y la prueba esté vigente. La operación
autoriza consultas DNS y hasta dos GET al origen y ruta registrados; no sigue
redirecciones. La programación web requiere autorización independiente por
activo. La cola
guarda la identidad del alcance, la prueba y el documento; se comprueban de
nuevo antes de cada operación de red y antes de guardar resultados.

Para un servicio web, `GET /api/web-targets/{id}/openapi/` permite a operadores
consultar el hash y la revisión del alcance. `POST` multipart al mismo endpoint,
con `file`, `confirm=true` y `source_revision`, sube o reemplaza un documento
JSON/YAML de hasta 1 MiB. Para eliminarlo se envía `operation=delete`,
`confirm=true` y `source_revision`. No se devuelve el contenido. El documento
se guarda en la base de datos y puede contener información sensible; su
eliminación no borra copias de seguridad. Tras cambiar el alcance debe subirse
de nuevo para volver a analizarlo. Se rechazan referencias externas y varias
construcciones YAML; véase [Spectral](../tools/spectral/README.md).

La sonda consulta A, AAAA, CAA y los TXT de SPF y `_dmarc` mediante el resolver
configurado. Para SPF y DMARC solo cuenta registros que comienzan con la versión
correspondiente; no evalúa su política ni busca DMARC en dominios superiores.
Un NXDOMAIN sin evidencia SOA se informa como no disponible. Solo conecta
a una IPv4 pública validada y fijada. No valida DNSSEC ni CAA heredado. TLS
valida la cadena y el nombre, e informa la caducidad y el protocolo negociado,
no todos los protocolos admitidos. Cabeceras, atributos de cookies,
disponibilidad, redirección y `security.txt` son observaciones limitadas: no se
almacenan cuerpos ni valores y `security.txt` se omite si queda fuera del
alcance. Los checks y advertencias figuran en `metadata.web_checks` y
`warnings`. Se devuelve estado parcial cuando una comprobación necesaria falla.
Spectral usa un ruleset local reducido, no una auditoría exhaustiva, y requiere
la imagen aislada instalada y autorización del daemon Docker; si no está
disponible, el escaneo queda parcial. Sin documento se omite Spectral.

## Resultados de escáner

`GET /api/scans/{id}/coverage/` devuelve estados y datos normalizados por
fuente sin mensajes de error ni metadatos arbitrarios.
Las fuentes desconocidas se agrupan como `unknown`, sin mostrar su nombre.

El detalle de un escaneo completado puede incluir `metadata.scanner_executions`
para las herramientas que generan hallazgos. Cada entrada contiene `status`,
`finding_count`, `duration_ms`, `version` y `diagnostic`; el recuento y la
versión pueden ser `null` si no están disponibles. La duración no incluye la
consulta de versión. No incluye salida completa ni texto de errores. Si falla
antes de guardar resultados, este campo puede no estar presente. `source_results`
conserva su formato existente y también identifica Trivy en imágenes locales.
Estos datos no prueban cobertura completa ni frescura de las bases de datos.

Si un administrador habilita Ruff, sus resultados tienen `source: "ruff"` y
`kind: "code_quality"`; no son vulnerabilidades confirmadas ni reciben una
puntuación de vulnerabilidad. Se conservan regla, ruta relativa y línea, no
mensajes ni fragmentos de código. Un fallo de Ruff deja el escaneo parcial.

Semgrep, cuando está habilitado, devuelve `source: "semgrep"` y
`kind: "code_security"`. Sus coincidencias requieren revisión y no equivalen a
un CVE ni prueban explotabilidad. Se conservan regla, ruta y línea, no código
ni mensajes originales. En Windows nativo el análisis está bloqueado y la
fuente se informa como no disponible.

Gitleaks, si está habilitado, añade hallazgos `source: "gitleaks"` y
`kind: "secret"` con la regla genérica. Son posibles secretos, no una
confirmación: pueden coincidir con hallazgos de Trivy y producir falsos
positivos. Solo se conserva la regla, la ruta y la línea, no el valor detectado.

Hadolint, cuando está habilitado, devuelve `source: "hadolint"` y
`kind: "code_quality"` para Dockerfiles; sus avisos requieren revisión y no
demuestran por sí solos una vulnerabilidad. Se conservan regla, ruta y línea.

Checkov devuelve `source: "checkov"` y `kind: "code_security"`, con regla,
ruta y línea sin contenido del archivo. `source_results` y
`scanner_executions` incluyen `scope: "local_snapshot"`; el escaneo general
queda parcial porque la cobertura de módulos externos no está verificada.

Los hallazgos `source: "continuous_intelligence"` se generan en segundo plano
al reevaluar los avisos sincronizados y SBOM importados, sin volver a escanear
el repositorio. La detección actual es idempotente para cada ocurrencia de un
documento SBOM y grupo canónico de vulnerabilidad. Solo crea hallazgos para
versiones afectadas o con alcance desconocido; una versión verificablemente no
afectada no crea uno nuevo. Los rangos no verificables permanecen como
`potential`, no como confirmados. La vinculación estable entre versiones
sucesivas del proyecto, el cursor durable de reanudación y el tratamiento de
avisos retirados siguen pendientes en F3.

## Informes de escaneos

Un lector activo puede abrir **Informes** en el dashboard, o solicitar
`GET /api/reports/?scan_id=123&format=json`. Para un agregado usa, por ejemplo,
`GET /api/reports/?asset_id=42&start=2026-01-01T00:00:00Z&end=2027-01-01T00:00:00Z&format=csv`.
Se exige exactamente un `scan_id` o `asset_id`; `start` y `end` son opcionales,
solo para un activo, requieren zona horaria y filtran por fecha de solicitud del
escaneo: inicio inclusivo, fin exclusivo. `affected_status` es opcional y
filtra hallazgos, no escaneos. El agregado incluye cada ejecución seleccionada,
por lo que un hallazgo repetido en distintos escaneos se cuenta varias veces;
no representa necesariamente el estado actual del activo.

`format` es obligatorio y admite `html`, `pdf`, `json`, `csv`, `xlsx`,
`markdown` y `sarif` (SARIF 2.1.0); HTML se visualiza y los demás se descargan.
JSON usa `schema_version: "1.5"`. El mismo DTO alimenta ambos
canales y MCP. La versión 1.1 añadió `ports`, `web_checks` y `analysis_type`;
la 1.2 añade diagnósticos normalizados por escaneo, sin errores ni avisos crudos.
La 1.3 añade cobertura por fuente: estado, recuento, duración, versión numérica
y código de diagnóstico reconocido cuando estén disponibles. Omite campos
arbitrarios y las versiones que no se ajustan al formato numérico reconocido.
La 1.4 añade el detalle opcional de declaraciones de licencias. La 1.5 añade
la tendencia opcional de métricas históricas agregadas del proyecto.
Los consumidores estrictos de versiones anteriores deben actualizarse.
CSV/XLSX añaden columnas al final y filas
de tipo `port`, `web_check` y `source`; SARIF incluye estas observaciones en las
propiedades de la ejecución, nunca como resultados de vulnerabilidad.
Por defecto la salida contiene identificadores, estados, fechas, resumen de incidencias,
clasificación e identificadores CVE/GHSA con formato reconocido. Omite nombres
de activos y paquetes, versiones de paquetes, rutas, descripciones, evidencia, código,
credenciales, salida cruda y metadatos arbitrarios; consulta el hallazgo por
su ID en CicloSec para más detalle. El informe no equivale a un SBOM ni acredita
cobertura completa cuando los escaneos son parciales, fallidos o pendientes.

Por decisión del usuario, todos los formatos incluyen por defecto las
observaciones TCP seleccionadas: puerto, estado, servicio, producto, versión
y método de detección. Producto y versión pueden proceder de respuestas de
servicios y contener información sensible o texto remoto; protege el informe
y compártelo solo con destinatarios autorizados. Un puerto abierto no es una
vulnerabilidad, `table` es una estimación por número y `probed` identifica
sondas activas. También se incluyen las comprobaciones web y sus resultados
estructurados permitidos, sin URLs de redirección, cuerpos, cookies ni
cabeceras sin redactar. Los filtros de afectación solo aplican a hallazgos.
El estado de cada escaneo debe consultarse antes de interpretar una lista de
observaciones vacía o parcial; no implica que todos los puertos estén cerrados.

HTML, PDF y Markdown incluyen resumen de severidades, escaneos, recomendaciones
orientativas y enlaces a NVD o GitHub Advisory Database construidos localmente
solo para identificadores válidos. XLSX añade una hoja de resumen y filtros.
Las recomendaciones no prueban afectación ni una versión corregida. Los enlaces
no se consultan al generar el informe; abrirlos implica contactar al sitio externo.

Opcionalmente, marca **Incluir nombres y versiones de paquetes** en el dashboard
o usa `include_packages=true` en API para HTML, PDF, Markdown o XLSX. Se incluyen
los nombres y versiones registrados para hallazgos de vulnerabilidad, que pueden
ser sensibles o contener texto aportado por el escáner; no se incluyen para
hallazgos de secretos. Comparte el archivo únicamente con destinatarios de
confianza. Rutas, títulos, evidencia cruda y versiones corregidas siguen excluidos.
En PDF, los caracteres de paquetes no representables por la fuente integrada se
muestran como secuencias Unicode (por ejemplo, `\u4f8b`), sin perder su valor.
La opción se rechaza para JSON, CSV y SARIF; sus contratos no cambian.

`include_licenses=true` es una opción explícita para formatos JSON, CSV, SARIF,
HTML, PDF, XLSX y Markdown. Añade expresiones declaradas, estado, procedencia,
ubicación de origen y versión/atribución del catálogo hasta 5 000 declaraciones.
La salida deja constancia de que la clasificación sintáctica no es una
conclusión jurídica. La opción queda registrada en el historial y se conserva
al regenerar el informe; los datos de paquetes y licencias pueden ser sensibles.

`include_project_metrics=true` añade a todos los formatos la última instantánea
del proyecto y, cuando existe una anterior con la misma versión de cálculo, su
diferencia numérica. Para informes de un escaneo asignado a una versión usa esa
versión; para informes de activo usa el alcance completo del proyecto. La
opción requiere identidad autenticada con acceso de lectura al proyecto, está
desactivada por defecto y se registra en el historial/auditoría. Solo se
incluyen métricas agregadas y cobertura, no IDs de snapshot, huellas ni
identidad de quien capturó los datos. Si no existen instantáneas, el informe
indica que no hay tendencia disponible.

La opción independiente `include_evidence=true` incluye en todos los formatos
solo indicadores normalizados de correlación para vulnerabilidades: proveedor,
estado de la fuente, coincidencia de paquete, resultado de versión y alcance
incompleto. Se omiten identificadores, nombres, rutas y evidencia cruda de la
correlación, así como cualquier evidencia de hallazgos de secretos. La opción
queda registrada en el historial y la auditoría; por defecto está desactivada.

El límite por solicitud es 500 escaneos, 5000 hallazgos, 5000 observaciones
TCP y 1 000 000 bytes por
salida; se responde 400 si se excede cualquiera, sin truncar. Acota el período o
el estado de afectación. Los CSV/XLSX neutralizan valores que puedan interpretarse
como fórmulas. Parámetros repetidos, desconocidos o inválidos también devuelven
400. Los informes ordinarios no se guardan en el servidor; el navegador o cliente
puede guardar su propia copia y debe protegerla. El motor de Flujos en desarrollo
mantiene sus informes accesibles hasta 24 horas para su recogida: bloquea el
acceso al caducar y una tarea periódica elimina el contenido caducado. La limpieza
física requiere que Beat y el worker estén activos; los metadatos de auditoría se
conservan. Los informes de Flujos pueden recogerse desde el dashboard y,
cuando estén autorizados, mediante MCP o CI.
La consulta puede cambiar mientras
se generan datos si hay escaneos en curso; no es una instantánea histórica.

El dashboard guarda únicamente metadatos de informes generados con éxito por
dashboard, API y MCP (actor, fecha, alcance, formato y opciones de paquetes y
evidencia), no
el archivo. Cada usuario activo ve y puede borrar sus registros; los
superadministradores ven y pueden borrar todos. Se conservan sin límite hasta
borrado manual. Regenerar crea un informe nuevo con datos actuales y puede
fallar si el recurso ya no existe. La migración incorpora la auditoría MCP
previa disponible; los informes anteriores de API y dashboard no se pueden
reconstruir. Borrar una entrada no borra la auditoría MCP independiente.
Si no se pueden guardar los metadatos no se entrega el informe (503 en HTTP).
La interfaz interpreta las fechas locales en la zona horaria configurada del
servidor y rechaza horas ambiguas o inexistentes; la API sigue requiriendo
ISO 8601 con zona horaria explícita.

Para validar SARIF sin acceso de red durante la prueba, descarga previamente el
[esquema SARIF 2.1.0](https://json.schemastore.org/sarif-2.1.0.json) y define
`CICLOSEC_TEST_SARIF_SCHEMA` con su ruta local. Después ejecuta
`uv run --no-sync pytest -q tests/unit/test_scan_reports.py`; sin esa variable
solo se omite la comprobación frente al esquema externo.

## Escrituras y auditoría

El `DELETE` de activos, repositorios e imágenes requiere un cuerpo JSON
`{"confirm": true}` y autenticación; si se usa una sesión, también CSRF. Se
vuelve a comprobar al
actor en la transacción y se registra una entrada de auditoría sin el nombre o
la referencia del recurso; si la auditoría falla, el borrado se revierte. Las
relaciones protegidas, por ejemplo el historial de escaneos, impiden el borrado
y devuelven 409. Borrar un activo puede también borrar sus fuentes asociadas.

La variable `credential_env` de una fuente de repositorio debe coincidir con
`github.token_env` o figurar en `github.allowed_credential_envs`, configurada
por un administrador en el YAML local. Un valor vacío usa el predeterminado.
UI y API rechazan nombres no autorizados; los workers actualizados vuelven a
comprobar la política antes de usar una credencial. Fuentes anteriores no se
modifican y sus escaneos se bloquean hasta corregirlas o autorizarlas. El YAML
se carga al inicio de cada proceso: una actualización requiere coordinación
entre web y workers y no revoca automáticamente trabajos ya iniciados.

Al crear o modificar activos y fuentes desde UI o API se comprueba y bloquea
al operador dentro de la transacción, antes de guardar. La validación de los
formularios y serializers ocurre antes de ese bloqueo. En PostgreSQL, una
revocación confirmada antes de adquirirlo impide guardar; la API responde 403
con `operator_permission_revoked`. Si la operación obtiene el bloqueo primero,
puede terminar antes de que se confirme la revocación. Esta garantía no cubre
comandos de consola ni escrituras directas en la base de datos; SQLite no ofrece
la misma garantía concurrente.

Las altas y guardados de activos y fuentes por UI o API registran en el
historial administrativo de Django el actor, la fecha, el canal, el tipo, el ID
y si fue alta o guardado, sin valores de campos ni nombres o referencias del
recurso. La UI registra tanto el activo como la fuente, incluso si un formulario
no cambió sus valores; la API registra el recurso solicitado. Si falla la
auditoría, se revierte toda la escritura.

Los superadministradores activos pueden consultar **Auditoría de activos y
escaneos** en Django admin, en un listado de solo lectura que incluye acciones
de otros operadores. Muestra fecha, actor, tipo e ID, acción y canal; permite
filtrar por tipo de acción de Django y buscar por usuario o ID, sin mostrar
valores ni representaciones del recurso. El filtro agrupa cancelaciones, cambios
de programación y guardados como modificaciones, y solicitudes y altas como
adiciones; la columna de acción los distingue. Incluye únicamente los eventos
reconocidos de alta y guardado de activos y fuentes por UI/API, borrado
confirmado por API, solicitud manual de escaneos por UI/API/MCP, cancelación
de escaneos en cola por UI/API y cambios
de programación por UI/API; no muestra registros de otros tipos o formatos. No
hay detalle individual, edición ni borrado desde esa vista. Un borrado en
cascada no genera una entrada independiente por cada fuente asociada. El
historial depende de la protección y retención de la base: no es inmutable, no
cubre comandos o cambios directos y no reconstruye cambios anteriores.

Al solicitar un escaneo, habilitar o deshabilitar su programación o cancelar
uno en cola, UI y API comprueban y bloquean al actor en la misma transacción
que realiza el cambio. En PostgreSQL, una revocación confirmada antes de
obtener ese bloqueo impide el cambio; la API responde 403 con el código
`operator_permission_revoked`. Si el cambio se confirma primero, una
revocación posterior no cancela los trabajos aceptados ni deshabilita
programaciones existentes. SQLite no ofrece la misma garantía concurrente.

Al solicitar manualmente un escaneo desde UI/API/MCP, la reserva y su evento de
auditoría se confirman juntos antes de publicar la tarea. Si falla la auditoría,
no se conserva la reserva ni se publica la tarea. El evento registra actor,
fecha, ID de escaneo y canal, sin copiar datos de la fuente; acredita la
reserva, no la entrega ni la ejecución. Si el envío resulta incierto y se
devuelve 503, la reserva y su evento permanecen. Los rechazos no crean eventos;
los escaneos programados y las solicitudes anteriores no se atribuyen
retroactivamente.
MCP requiere además sus opciones habilitadas, confirmación y credenciales de
una cuenta `staff` activa; consulta [MCP](MCP.md#optional-scan-requests).

### Solicitudes manuales de escaneo

`POST /api/scans/` recibe `{"asset": <id>}` y utiliza únicamente la fuente
registrada para ese activo habilitado; no utiliza URL, ruta, comando o
referencia de imagen proporcionados en la solicitud como objetivo. Los campos
adicionales se ignoran. El dashboard usa la misma
admisión. El envío del formulario es la acción de solicitud; no requiere
un campo `confirm`. Para sesiones se exige CSRF en ambos canales.

La respuesta `202` incluye el ID y el estado registrado, no garantiza que el
worker haya empezado o terminado. Consulta `GET /api/scans/<id>/` y
`GET /api/scans/queue-status/`, o Historial en el dashboard. Un activo
inválido o deshabilitado produce `400`; si desaparece después de validarse,
`404`. Una solicitud duplicada produce `409` con `scan_id`; una cola llena,
`429`; y una entrega no confirmada puede producir `503` con `scan_id`. En
este último caso inspecciona el escaneo y el worker antes de actuar: no
reintentes automáticamente.

`POST /api/scans/<id>/cancel-queued/` requiere `{"confirm": true}` y solo
cancela un escaneo no iniciado. No elimina el mensaje del broker ni detiene
un worker en ejecución; los workers actualizados descartan las entregas de
escaneos cancelados. El dashboard ofrece la misma acción confirmada.
Para escaneos web en cola o ejecución, `POST /api/scans/<id>/cancel-web/`
requiere la misma confirmación. Un `202` significa solicitud pendiente, no
detención confirmada: el worker termina la operación en curso, limpia Spectral
y confirma `cancelled`; si no puede confirmar la limpieza, informa `failed`.

Al habilitar o reautorizar una programación desde UI/API se registra actor,
fecha, ID del activo y canal en la misma transacción que la programación y la
reserva del primer escaneo, antes de publicar la tarea. Al deshabilitar una
programación activa se registra el cambio en la misma transacción. Si falla la
auditoría, el cambio se revierte y no se publica el primer escaneo. Deshabilitar
una programación inexistente o ya deshabilitada no crea un evento y no cancela
trabajos existentes. Un envío inicial incierto no revierte la habilitación ni
su auditoría. El evento no copia la fuente autorizada ni prueba entrega,
ejecución o actividad de Beat; pausas automáticas y cambios anteriores no
generan eventos retroactivos.

Al cancelar un escaneo en cola por UI/API, la cancelación y su evento de
auditoría se guardan en la misma transacción; si falla la auditoría, la
cancelación se revierte. El evento registra actor, fecha, ID de escaneo y
canal, sin copiar metadatos ni detalles del activo. El ID del actor también
se conserva en los metadatos del escaneo, visibles en las lecturas habituales.
Intentos denegados, conflictos y cancelaciones anteriores no generan nuevos
eventos.

El administrador Django queda limitado a superadministradores activos y no
permite borrar cuentas. La creación, edición y cambio de contraseña de cuentas
exigen confirmación y registran la acción mediante el historial de Django, en
la misma transacción; no se registran contraseñas. En PostgreSQL, estas
operaciones se serializan y comprueban de nuevo que el actor siga siendo un
superadministrador activo. No se permite desactivar ni degradar al último
superadministrador activo, ni eliminar el último acceso mediante contraseña
utilizable desde estos formularios.

Esta protección cubre los formularios de cuentas de Django admin, no comandos
de mantenimiento, acceso directo a la base de datos ni herramientas externas.
Requiere PostgreSQL para la garantía concurrente y la fila persistente de
configuración; si falta, los cambios fallan. La creación y edición de grupos
requieren confirmación; su borrado individual o masivo exige la confirmación
específica de Django y retira sus asociaciones con usuarios. El evento de
auditoría guarda IDs de permisos antes y después, o los IDs y número de miembros
al borrar, sin guardar el nombre del grupo. Si falla la auditoría, la operación
se revierte. Estas garantías cubren Django admin, no cambios externos.

No hay una ruta web, API ni herramienta MCP para exportar un SBOM completo.
La función interna solo permite serializar en su formato original; rechaza
conversiones entre CycloneDX y SPDX porque pueden perder relaciones, alcance y
metadatos. MCP permite listar componentes normalizados, no descargar el
documento original.

La reversión de equivalencias no tiene ruta UI, API o MCP actualmente. El
comando de mantenimiento existente acepta un operador autodeclarado y no
aplica la matriz de roles de sesión; requiere acceso controlado a la consola.

La sincronización manual de inteligencia y su estado requieren un operador o
superadministrador activo; el `POST /api/intelligence/sync/` exige además
`{"confirm": true}` y CSRF para sesiones. Puede incluir `provider` con uno de
`nvd`, `osv`, `github_advisories`, `cisa_kev`, `epss`, `debian_osv`,
`ubuntu_osv`, `redhat_osv` o `alpine_osv`; si se omite, solicita
todos los proveedores. Antes de crear las reservas, el
servicio bloquea y comprueba al actor en PostgreSQL. Si la revocación se
confirma antes del bloqueo, no se reservan ni publican trabajos. Una vez
confirmadas las reservas, la publicación puede continuar aunque se revoque al
actor; no se cancelan trabajos ya aceptados. La consulta de estado comprueba
el usuario actual, pero no bloquea cambios de rol durante toda la lectura.
Cada solicitud confirmada y autorizada registra, por proveedor, el actor,
canal, fecha, identificador de solicitud, reserva y resultado de la reserva
(`reserved`, `duplicate` o `conflict`). Los eventos se guardan en la misma
transacción y antes de publicar; si falla la auditoría no se publica nada.
El resultado de reserva no demuestra entrega ni ejecución. El historial es
consultable en Django admin por superadministradores y allí es de solo lectura.
No se registran intentos denegados ni se atribuyen reservas anteriores a la
migración; el acceso directo a la base puede modificar los registros. MCP
conserva su habilitación y autenticación de cuenta staff propias.
Cuando una sincronización programa varias publicaciones posteriores, el aviso
de entrega pendiente permanece hasta confirmar todas; un fallo de publicación
deja la entrega como incierta y no se vuelve a publicar automáticamente.

La sincronización de inteligencia en Flujos admite todos esos proveedores y
la selección de todos. OSV, EPSS y las distribuciones OSV conservan la reserva
durante sus continuaciones; cada entrega comprueba de nuevo la autorización y
las entregas antiguas no se ejecutan. Un paso no termina correctamente hasta
confirmar todas las reservas y publicaciones posteriores. La publicación
incierta no se repite automáticamente; un administrador puede marcar el paso
como incierto desde el dashboard. Una reserva existente de un proveedor sin
continuaciones se observa sin volver a publicarla ni alterar la autorización de
su solicitante original. Para un proveedor con continuaciones, una reserva ya
existente se trata como conflicto porque no se puede garantizar el seguimiento
de su cadena. Un resultado parcial no se considera un paso exitoso. Cuando se
seleccionan todos los proveedores, un fallo no reintenta automáticamente el
paso completo para evitar repetir proveedores que ya terminaron.

## Flujos

El dashboard de superadministrador permite definir versiones con escaneos de
activos, sincronizaciones de inteligencia, informes, evaluación de políticas,
creación de cuentas y activación o desactivación de cuentas existentes;
configurar dependencias, condiciones, reintentos y
continuación tras errores; y consultar ejecuciones.
La creación de usuarios afecta a cuentas globales, admite usuarios estándar,
personal y superadministradores y crea siempre una contraseña inutilizable. Un
superadministrador debe establecerla posteriormente. Un nombre ya existente
provoca un fallo sin modificar la cuenta. Las definiciones no contienen contraseñas.
La acción `manage_secret` permite escribir un valor efímero en un gestor,
copiarlo entre gestores habilitados o borrar un secreto con confirmación exacta.
Admite HashiCorp Vault KV v2, AWS Secrets Manager, Azure Key Vault y Google
Secret Manager; las variables de entorno permitidas solo son fuentes de lectura.
Los gestores y nombres de variables están deshabilitados por defecto en
`workflow_secrets` de `config/ciclosec.yaml`. Los SDK usan las credenciales
ambientales o la identidad del worker; no se guardan credenciales de los
proveedores en el flujo.
Los pasos de escaneo de repositorios aceptan opcionalmente
`credential_secret_provider` y `credential_secret_name`. El worker resuelve
esa referencia para checkout y Dependabot solo en memoria; no se incluye en
argumentos Celery, metadatos de escaneo ni logs. Si no se especifica, se
mantiene la credencial configurada en el activo.

Los valores enviados para una escritura no se guardan en la base de datos ni
se incluyen en argumentos de tareas: el servidor los cifra con AES-GCM y una
clave URL-safe Base64 de 32 bytes en Redis, caducan a los 15 minutos y se
consumen una sola vez. Configura esa clave mediante la variable indicada por
`workflow_secrets.encryption_key_env` (por defecto
`CICLOSEC_WORKFLOW_SECRETS_KEY`) y protege Redis como infraestructura sensible.
La base solo conserva operación, proveedor y hash del nombre. El borrado y su
posible recuperación dependen del proveedor. Si una caída ocurre después de
enviar una operación al proveedor pero antes de
confirmar su respuesta, el paso queda incierto y no se repite automáticamente;
verifica el estado en el proveedor antes de volver a ejecutar el flujo.

Beat y el worker deben estar activos: el procesador revisa las ejecuciones cada
minuto. El dashboard permite programar cada flujo con un intervalo de 5 a
10080 minutos. Cada programación queda fijada a una versión aunque se edite
posteriormente; vuelve a programarla para adoptar la versión actual. No se
solapan ejecuciones del mismo flujo y se omiten los periodos vencidos, sin
recuperación en ráfaga. Los pasos que requieren valores efímeros introducidos
manualmente no se pueden programar; usa fuentes de entorno autorizadas u otro
gestor configurado.
La evaluación de políticas utiliza un escaneo del proyecto, existente o generado
por un paso de escaneo previo. Permite escoger qué resultados (`pass`, `warn`,
`fail`, `unknown`) hacen fallar el paso; por defecto ninguno lo hace. Un
resultado `unknown` no significa que la política haya pasado. El dashboard
muestra el resultado, el estado de ejecución y el número de políticas evaluadas.
El panel de ejecuciones se actualiza sin reemplazar los formularios de ejecución
y aprobación CI; si no hay conexión en directo utiliza sondeo de respaldo. Cada
ejecución indica su origen (interno, MCP, CI o programado) y el operador o
identidad asociados.
Un resultado o entrega inciertos no se repiten automáticamente; puede requerirse
intervención administrativa. Los informes caducan a las 24 horas.

MCP ofrece `run_workflow(alias, confirm)`, `get_workflow_run(run_id)` y
`get_workflow_run_report(run_id, step_id)`. Requiere MCP habilitado,
`mcp.allow_workflow_execution`, credenciales de superadministrador activas y
los permisos MCP correspondientes a todas las acciones del flujo
(`allow_run_scan`, `allow_intelligence_sync`, `allow_report_generation`,
`allow_account_management`, `allow_secret_management` o
`allow_policy_evaluation`).
Los permisos se vuelven a comprobar antes de iniciar cada acción. Las consultas
MCP solo acceden a ejecuciones MCP solicitadas por el mismo operador.
`run_workflow` admite `secret_values` como mapa opcional de claves de entrada a
valores efímeros para los pasos que los declaren; el mapa debe coincidir
exactamente con la versión del flujo y no aparece en la respuesta.
Activar o desactivar una cuenta es una operación global; se respetan las
protecciones del último superadministrador y no se permite desactivar al
operador que solicitó el flujo.

Para CI, crea una identidad del proyecto con `can_execute_workflows: true` en
`POST /api/admin/ci-identities/` y aprueba en el dashboard la versión actual
para esa identidad. Cambiar la versión, rotar la credencial, revocar o caducar
la identidad, archivar el proyecto o desactivar al aprobador impide iniciar
acciones posteriores. No se cancelan efectos externos que ya hayan comenzado.
Los flujos que crean cuentas requieren además `can_create_workflow_users: true`
en la identidad y aprobación explícita para la versión. Este permiso autoriza
crear cuentas **globales**, incluso superadministradores, y se comprueba de nuevo
antes de cada creación. Por defecto está desactivado; solo puede establecerse al
crear una identidad que también tenga `can_execute_workflows`.
Los pasos de gestión de secretos exigen además `can_manage_workflow_secrets: true`,
desactivado por defecto y separado de los permisos de ejecución y gestión de
usuarios; la aprobación de versión se vuelve a comprobar al iniciar cada paso.
Los flujos que evalúan políticas requieren además `can_evaluate_policy: true`,
comprobado al aprobar la versión y antes de cada evaluación.
Activar o desactivar cuentas requiere `can_manage_workflow_users: true`,
desactivado por defecto y separado del permiso de creación. Es un permiso global
pese a que la identidad CI pertenezca a un proyecto; exige aprobación de versión
y se comprueba de nuevo antes de cada cambio.

* `POST /api/ci/projects/{project_id}/workflow-runs/`: Bearer CI y JSON
  `{"alias":"analisis","idempotency_key":"ejecucion-123","confirm":true}`.
  Si la versión requiere valores de entrada efímeros, incluye
  `"secret_values":{"credential":"valor"}`; exige el permiso CI de secretos.
  Devuelve `202` con `id`, `alias`, `version`, `status` y `steps`. Repetir la
  misma clave para la misma identidad y versión devuelve la misma ejecución;
  reutilizarla para otra versión produce `409`.
* `GET /api/ci/projects/{project_id}/workflow-runs/{run_id}/`: consulta
  el estado de una ejecución creada por esa identidad y revisión de credencial.
* `GET /api/ci/projects/{project_id}/workflow-runs/{run_id}/reports/{step_id}/`:
  descarga el informe no caducado si la aprobación y el alcance siguen vigentes.

Ejemplo para un runner de GitHub Actions que puede acceder de forma privada al
servidor CicloSec; almacena `CICLOSEC_URL` y `CICLOSEC_CI_TOKEN` como secretos
y sustituye el proyecto, alias y paso de informe:

```yaml
steps:
  - name: Ejecutar flujo CicloSec
    shell: bash
    env:
      CICLOSEC_URL: ${{ secrets.CICLOSEC_URL }}
      CICLOSEC_CI_TOKEN: ${{ secrets.CICLOSEC_CI_TOKEN }}
      PROJECT_ID: "1"
      ALIAS: "analisis"
    run: |
      set -euo pipefail
      base="${CICLOSEC_URL%/}/api/ci/projects/${PROJECT_ID}/workflow-runs"
      body=$(jq -n --arg alias "$ALIAS" --arg key "${GITHUB_RUN_ID}-${GITHUB_JOB}" \
        '{alias:$alias,idempotency_key:$key,confirm:true}')
      result=$(curl --fail-with-body --silent --show-error \
        -H "Authorization: Bearer $CICLOSEC_CI_TOKEN" \
        -H "Content-Type: application/json" -d "$body" "$base/")
      run_id=$(printf '%s' "$result" | jq -er '.id')
      for attempt in $(seq 1 120); do
        result=$(curl --fail-with-body --silent --show-error \
          -H "Authorization: Bearer $CICLOSEC_CI_TOKEN" "$base/$run_id/")
        state=$(printf '%s' "$result" | jq -er '.status')
        case "$state" in
          succeeded) break ;;
          failed|uncertain) echo "Flujo: $state" >&2; exit 1 ;;
          running) sleep 10 ;;
          *) echo "Estado desconocido: $state" >&2; exit 1 ;;
        esac
      done
      test "$state" = succeeded
      curl --fail-with-body --silent --show-error \
        -H "Authorization: Bearer $CICLOSEC_CI_TOKEN" \
        "$base/$run_id/reports/informe/" -o ciclosec-report
```

Las fuentes devueltas por `GET /api/dashboard/` y la herramienta MCP
`get_intelligence_freshness` incluyen `coverage_basis`, `coverage_start_at`,
`coverage_end_at` y `coverage_complete`. `coverage_basis` usa `time_window`,
`snapshot`, `local_aliases` o `unknown`. La bandera describe el alcance acotado
del cursor, no cobertura histórica global; EPSS no demuestra integridad del
catálogo externo. La evidencia de correlación también
marca `scope_incomplete` cuando no se pudo interpretar todo el alcance de un
aviso.
Los proveedores de distribución son espejos de ecosistema OSV, con ventana
inicial de 30 días y cobertura no verificada; no envían inventarios locales ni
confirman automáticamente la afectación de paquetes de distribución. Su
programación está desactivada por defecto. Consulta
[procedencia y licencias](SECURITY_SCAN_EXPANSION_PLAN.md#fase-5--proveedores-de-inteligencia-adicionales).

## Lecturas y privacidad

Las lecturas de activos, fuentes, escaneos y hallazgos permiten acceso a todo
usuario activo autenticado; no existe aislamiento por activo. En particular:

| Ruta | Datos accesibles al lector |
|---|---|
| `/api/assets/`, `/api/repositories/`, `/api/container-images/` | Identidad, fuente, referencia de imagen y digest; los repositorios incluyen el **nombre** de la variable de credencial. |
| `/api/assets/{id}/sbom/` | Componentes normalizados y checksum, no el documento SBOM completo. |
| `/api/assets/{id}/scan-schedule/` | Estado y fuente de la programación, incluido el nombre de la variable de credencial del repositorio. |
| `/api/scans/` | Estado, mensajes de error, advertencias y metadatos de ejecución persistidos. |
| `/api/findings/` | Ruta, evidencia persistida, riesgo y decisiones humanas, incluidos sus motivos e IDs de usuario. |

Las rutas de detalle y listados correspondientes comparten estos permisos.
Para nuevas descargas de repositorio, los metadatos incluyen
`repository_resolved_commit`, el SHA de commit informado por GitHub al resolver
la ref, y `repository_archive_sha256`, la huella SHA-256 de los bytes del ZIP
descargado. El ZIP se solicita por el SHA resuelto; no se verifica
criptográficamente que corresponda a ese commit ni que el contenido analizado
no haya cambiado después de la extracción. Si falla la resolución de la ref,
el escaneo falla antes de descargar o analizar. Los escaneos anteriores, los
checkout locales y las descargas fallidas pueden carecer de estos metadatos.
Los nuevos trabajos registrados con un directorio temporal incluyen
`temporary_directory_retained: true` y `temporary_directory_name`: indican
que se conservó para revisión, no que siga existiendo ni esté libre. El nombre
corresponde al directorio temporal del worker que ejecutó ese trabajo.
Si no puede crearlo, el escaneo queda fallido con el código
`temporary_directory_unavailable`, sin incluir detalles internos del sistema.
En `source_results.github_dependabot`, `available` con `finding_count: 0`
significa que la consulta no devolvió alertas; `unavailable` con
`finding_count: null` indica que no se pudo obtener o interpretar el resultado.
Si una alerta es inválida no se guardan alertas de esa respuesta; los demás
resultados válidos del escaneo se conservan.
Los campos de texto y JSON pueden contener datos sensibles introducidos por
herramientas o usuarios: no se garantiza que su contenido esté libre de secretos.
No escriba credenciales en motivos ni comparta resultados sin revisar. Las
cuentas lectoras deben considerarse autorizadas para todos esos datos.
Las nuevas advertencias por fallos opcionales de OSV-Scanner, Trivy,
Dependabot, consulta de versiones y correlación usan mensajes fijos sin texto
de excepciones y conservan sus códigos de diagnóstico. Las advertencias de
Dependabot ofrecen orientación general, no el estado HTTP específico. Las
advertencias históricas no se modifican; otros mensajes de error, metadatos,
evidencias y texto persistido no disponen de la misma garantía.
Los nuevos resúmenes de fallos de credenciales, descarga de repositorio,
generación o validación de SBOM de repositorio e imagen usan mensajes fijos
sin texto de excepción y conservan sus códigos de diagnóstico. El resumen de
descarga ofrece orientación general, no el estado HTTP específico; el fallo
de imagen no distingue en el resumen si falló Docker o el escáner. Los
resúmenes históricos no se modifican.
`/api/intelligence/sync/` requiere operador también para consultar su estado;
`/api/openapi.json` y `/api/docs/` son documentos estáticos públicos, no
inventario. Las herramientas MCP tienen límites distintos descritos en
[MCP](MCP.md).

Las respuestas de las API de activos, fuentes, escaneos y hallazgos incluyen
`Cache-Control: ... no-store, private`, también en errores gestionados por
estas vistas. Los errores no controlados pueden generarse fuera de ellas. Esto solicita
que los clientes y cachés conformes no las almacenen; no elimina datos ya
guardados ni controla registros, capturas, extensiones o clientes que ignoren
las cabeceras.

## Paginación compatible

Los listados de activos, fuentes, escaneos y hallazgos siguen siendo listas
cuando no se incluyen parámetros. Para consultas acotadas, use `limit` y
`offset`:

- `limit`: entero entre 1 y 100.
- `offset`: entero mayor o igual que cero.

Con ambos mecanismos disponibles, la respuesta es:

```json
{"total": 10000, "limit": 100, "offset": 0, "items": []}
```

El orden es estable. Los filtros no modifican el significado de los IDs.

## Filtros

- Assets: `kind`, `enabled`, `search`.
- Repositories: `search`.
- Container images: `search`.
- Scans: `asset`, `status`.
- Findings: `asset`, `affected_status`, `source`, `search`.

## Operación de revisión

La consulta de hallazgos requiere una cuenta activa. Las decisiones desde
la interfaz o `POST /api/findings/{id}/decision/` requieren un operador activo
(`is_staff`) o un superadministrador activo, incluso si no es staff. El
servicio bloquea y comprueba de nuevo al actor antes de guardar la decisión y
su evento de auditoría en una misma transacción. En PostgreSQL, una revocación
confirmada antes de adquirir ese bloqueo impide la decisión; si la revisión
adquiere el bloqueo primero, puede terminar antes de la revocación. SQLite no
ofrece la misma garantía concurrente. La autenticación MCP conserva sus
requisitos propios de habilitación, credenciales y staff.

El cuerpo de la solicitud REST usa:

```json
{
  "status": "false_positive",
  "reason": "Verified as test fixture",
  "assignee": 1,
  "justification_type": "false_positive",
  "comment": "Confirmed against the deployed component",
  "expires_at": null
}
```

Estados válidos: `open`, `assigned`, `accepted_risk`, `false_positive`, `closed`.
Tipos de justificación: `accepted_risk`, `false_positive`, `mitigated`,
`not_applicable`, `duplicate` y `other`. `assignee_id` también se acepta como
alias de `assignee`. La decisión se audita y no modifica el estado técnico ni
el riesgo calculado. Si un hallazgo tiene CVE canónico y PURL exacto, su
decisión efectiva puede heredarse únicamente dentro del mismo proyecto y la
misma identidad; la versión del componente está incluida en el PURL. Una
decisión vencida o revocada no reactiva decisiones anteriores.

## Motor de políticas y gates CI

Las políticas de seguridad son declarativas y versionadas. Un administrador
activo puede consultar y crear políticas en `/api/policies/`, crear una versión
inmutable en `/api/policies/{id}/versions/`, habilitarla o deshabilitarla en
`/api/policies/{id}/enable/` y reevaluar lotes acotados en
`/api/policies/{id}/reevaluate/`. Las operaciones administrativas requieren
`confirm: true`; los cambios de definición, estado y excepciones se auditan.
Las reglas iniciales cubren licencias denegadas, umbrales de
severidad y EPSS, CISA KEV, componentes denegados, antigüedad y obsolescencia.
No se ejecutan expresiones arbitrarias. `unknown` no equivale a `pass`, y las
ejecuciones parciales se identifican explícitamente.

Un operador autorizado puede evaluar un escaneo con
`POST /api/policy-evaluations/` (`asset_id`, `scan_run_id`) y consultar
resultados visibles mediante `GET /api/policy-evaluations/results/?asset_id=…`.
Las violaciones visibles se consultan en `GET /api/policy-violations/`; se
pueden filtrar por `asset_id`, `outcome`, `state` y `review_status`
(`unreviewed`, `expired` o un estado humano), con paginación `limit`/`offset`.
`POST /api/policy-violations/{id}/review/` requiere `confirm: true`, un estado
y un motivo; acepta justificación tipada, comentario, responsable y
vencimiento. La revisión se audita sin cambiar el resultado técnico de la
regla y revalida el permiso de operación del proyecto al guardar.
El endpoint CI `POST /api/ci/projects/{project_id}/policy-evaluations/` requiere
una identidad CI con permiso específico de evaluación, activo dentro del
proyecto, y un `fail_on` explícito, por ejemplo `["fail", "unknown"]`. La
respuesta separa `compliance_failed` y `exit_code` de `technical_error`;
errores técnicos se devuelven como errores HTTP, no como una aprobación.

Las excepciones se crean en `/api/policy-exceptions/` con versión y regla
explícitas, alcance de proyecto/activo/componente, motivo y vencimiento; la
revocación auditada usa `/api/policy-exceptions/{id}/revoke/`. Expirar o
revocar una excepción cambia la evidencia de entrada. Con políticas activas,
completar un escaneo o importar un SBOM programa su evaluación; las
sincronizaciones de inteligencia disparan reevaluación por lotes. Los lotes
pueden repetirse de forma idempotente.

## Contrato

El contrato versionado está disponible en `/api/openapi.json` y su página de
ejemplos en `/api/docs/`. Los endpoints pueden cambiar solo mediante migración
compatible o nueva versión del contrato.
# Inventario IP

`POST /api/assets/` permite el tipo `ip_address`. `POST /api/ip-targets/`
registra su IP pública individual, lista explícita de puertos TCP y límites
`max_ports`, `timeout_seconds`, `interval_seconds` y `port_delay_seconds`.
Un superusuario debe llamar a `POST /api/ip-targets/{id}/authorization/` con
`operation` (`authorize` o `revoke`), `source_revision`, `confirm: true` y,
para autorizar, una `reference` no sensible. La autorización es una declaración
auditada, no una prueba técnica de propiedad. El historial paginado está en
`GET /api/ip-targets/{id}/history/`; el alcance exacto de cada evento se consulta
en `GET /api/ip-targets/{id}/history/{event_id}/`. Los cambios lo invalidan.
La solicitud manual habitual en `POST /api/scans/` exige autorización vigente;
`GET /api/scans/{id}/ports/` devuelve observaciones TCP paginadas.
`POST /api/scans/{id}/cancel-ip/` con `confirm: true` solicita la detención:
un `202` significa pendiente, no detenido. Un superusuario puede autorizar
programación por IP; se respetan el alcance, la caducidad y el intervalo mínimo.
Los límites y advertencias de Nmap figuran en el plan de expansión.
