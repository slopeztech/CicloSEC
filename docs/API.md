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
| Crear o editar activos y fuentes en UI/API | No | No | No | Sí | Sí |
| Borrar activos o fuentes por API | No | No | No | No | Sí |
| Solicitar, programar o cancelar un escaneo en cola en UI/API | No | No | No | Sí | Sí |
| Revisar o asignar un hallazgo en UI/API | No | No | No | Sí | Sí |
| Solicitar sincronización manual o consultar su estado detallado en API | No | No | No | Sí | Sí |
| Consultar y modificar configuración en UI | No | No | No | No | Sí |
| Django admin: cuentas, grupos y auditorías disponibles | No | No | No | No | Sí |
| Borrar cuentas desde Django admin | No | No | No | No | No |

Las escrituras están sujetas también a confirmación, configuración, estado
del recurso y restricciones de integridad cuando corresponda. La programación
habilitada y los trabajos ya aceptados no se cancelan automáticamente al revocar
un rol. Las peticiones web y las API autenticadas mediante sesión exigen CSRF
para métodos inseguros; DRF también admite autenticación Basic, que no usa
protección CSRF de sesión. No exponga estas credenciales ni el servicio sin
un transporte y despliegue apropiadamente protegidos.

No existe una operación UI/API/MCP de exportación SBOM completa ni una de
reversión de equivalencias. El comando de reversión de consola usa un operador
autodeclarado y queda fuera de esta matriz. Los canales MCP tienen una frontera
de confianza distinta, descrita en [MCP](MCP.md).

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
confirmado por API, solicitud manual o cancelación de escaneos en cola y cambios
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

Al solicitar manualmente un escaneo desde UI/API, la reserva y su evento de
auditoría se confirman juntos antes de publicar la tarea. Si falla la auditoría,
no se conserva la reserva ni se publica la tarea. El evento registra actor,
fecha, ID de escaneo y canal, sin copiar datos de la fuente; acredita la
reserva, no la entrega ni la ejecución. Si el envío resulta incierto y se
devuelve 503, la reserva y su evento permanecen. Los rechazos no crean eventos;
los escaneos programados y las solicitudes anteriores no se atribuyen
retroactivamente.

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

La conversión de SBOM existe como función interna, pero no hay una ruta web,
API ni herramienta MCP para exportar un documento completo. MCP sí permite
listar componentes normalizados; eso no equivale a una exportación completa.

La reversión de equivalencias no tiene ruta UI, API o MCP actualmente. El
comando de mantenimiento existente acepta un operador autodeclarado y no
aplica la matriz de roles de sesión; requiere acceso controlado a la consola.

La sincronización manual de inteligencia y su estado requieren un operador o
superadministrador activo; el `POST /api/intelligence/sync/` exige además
`{"confirm": true}` y CSRF para sesiones. Antes de crear las reservas, el
servicio bloquea y comprueba al actor en PostgreSQL. Si la revocación se
confirma antes del bloqueo, no se reservan ni publican trabajos. Una vez
confirmadas las reservas, la publicación puede continuar aunque se revoque al
actor: no se cancelan trabajos ya aceptados. La consulta de estado comprueba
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
  "assignee": 1
}
```

Estados válidos: `open`, `assigned`, `accepted_risk`, `false_positive`, `closed`.
La decisión se audita y no modifica el estado técnico ni el riesgo calculado.

## Contrato

El contrato versionado está disponible en `/api/openapi.json` y su página de
ejemplos en `/api/docs/`. Los endpoints pueden cambiar solo mediante migración
compatible o nueva versión del contrato.
