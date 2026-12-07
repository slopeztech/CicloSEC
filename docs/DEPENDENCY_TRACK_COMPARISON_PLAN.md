# Plan de capacidades SCA inspirado en Dependency-Track

Fecha de investigación: 6 de diciembre de 2026.

## Alcance y fuentes

Este plan compara capacidades funcionales, no propone copiar código ni datos
de Dependency-Track. La referencia principal es la documentación oficial de
la línea estable 4.x; se utiliza la documentación `next` de v5 únicamente como
referencia futura, no como prueba de disponibilidad en una versión estable.
Según el [repositorio oficial](https://github.com/DependencyTrack/dependency-track),
v5 está en fase candidata a publicación. Los resultados de la comparación son
una revisión del código y la documentación de CicloSec, no una certificación
exhaustiva de ambos productos.

Fuentes principales:

1. [Capacidades oficiales de Dependency-Track](https://docs.dependencytrack.org/).
2. [Carga de BOM desde CI/CD](https://docs.dependencytrack.org/usage/cicd/).
3. [Políticas de licencia, seguridad y operación](https://docs.dependencytrack.org/usage/policy-compliance/).
4. [Notificaciones](https://docs.dependencytrack.org/integrations/notifications/).
5. [Cambios de la versión 4.14](https://docs.dependencytrack.org/2026/03/09/v4.14.0/).
6. [Documentación futura de v5](https://dependencytrack.github.io/docs/next/).
7. Evidencia local: [arquitectura](ARCHITECTURE.md), [API](API.md),
   [MCP](MCP.md), [implementación](IMPLEMENTATION.md), [modelos de inventario](../src/ciclosec/inventory/models.py)
   y [reevaluación de hallazgos](../src/ciclosec/findings/services.py).

## Punto de partida y brechas

Estados: **parcial** indica que existe una base reutilizable, no equivalencia
funcional; **no identificado** significa que no se encontró una superficie
equivalente durante esta revisión.

| Capacidad de referencia | CicloSec hoy | Brecha |
| --- | --- | --- |
| Inventario de proyectos, versiones, jerarquía y etiquetas | Parcial: activos y fuentes; SBOM ligados a escaneos | No se identificó un catálogo explícito de versiones, jerarquías ni etiquetas. |
| Carga de SBOM desde CI y exportación completa | Parcial: validación interna CycloneDX JSON 1.2–1.7 y SPDX JSON 2.2/2.3; documentos y grafo persistidos | No se identificó carga externa; no hay descarga completa por UI/API/MCP. No asumir soporte XML. |
| Análisis continuo del portafolio | Parcial: sincronización de inteligencia y reevaluación de hallazgos existentes | `reevaluate_findings` recorre hallazgos guardados; no demuestra creación de hallazgos nuevos para componentes sin detección previa. |
| Búsqueda inversa componente/vulnerabilidad en el portafolio | Búsqueda paginada API/MCP; grafo SBOM acotado; comparación determinista de inventarios | La autorización por proyecto depende del aislamiento general, que permanece bloqueado hasta certificar F1/F2. |
| Licencias y políticas globales/por proyecto | Parcial: SBOM original y puntuación `risk-v1` | No se identificó inventario normalizado de licencias ni motor de políticas y violaciones. La puntuación de riesgo no es una política de cumplimiento. |
| Componentes obsoletos y verificación de integridad | Parcial: identidad y versión, sin garantía de alcance completo | No se identificaron consultas de última versión, antigüedad ni verificación de hashes frente a repositorios. |
| Triaje y auditoría | Parcial: decisiones humanas e historial por hallazgo | La decisión está vinculada al hallazgo de una ejecución; faltan decisiones portables entre versiones y gestión de excepciones de políticas. |
| Intercambio VEX/VDR | No identificado | No hay importación/exportación VEX ni reglas de confianza y reconciliación. SARIF no equivale a VEX. |
| Alertas e integraciones | Parcial: resumen por consola, sin entrega durable | No se identificaron webhook, correo, resúmenes ni integración con sistemas de vulnerabilidades. |
| Tendencias | Parcial: datos históricos de escaneos e informes | No se identificaron series temporales históricas de riesgo por proyecto, versión y portafolio. |
| Identidad y aislamiento | Parcial: cuentas, grupos, roles, auditoría y sesiones | La [API documenta lecturas sin aislamiento por activo](API.md#lecturas-y-privacidad); no se identificaron identidades de CI de alcance limitado, OIDC o LDAP. |
| Inteligencia y comparación de versiones | Parcial: NVD, OSV, GitHub, KEV, EPSS y espejos OSV de distribuciones | Cobertura inicial limitada; no se identificaron todos los comparadores y fuentes de referencia. Los espejos de distribuciones no confirman por sí solos la afectación. |
| Vulnerabilidades privadas | Parcial: modelo de vulnerabilidades y avisos | No se identificó un flujo de creación, control de acceso y correlación de avisos privados. |
| Servicios declarados en BOM | Parcial: activos y comprobaciones web independientes | No se identificó inventario de servicios CycloneDX con flujos, clasificación y límites de confianza. |
| Operación e integraciones CI | Parcial: Docker, Celery, API y MCP | Faltan, como producto documentado, identidad de pipeline, carga de BOM, resultados de gate, métricas operativas y conectores. |

CicloSec también cubre superficies fuera de Dependency-Track, como secretos,
SAST, IaC y escaneos web/IP. Las fases siguientes deben conservar esas
capacidades; no se plantea sustituir el producto por una herramienta SCA.

## Principios y decisiones de diseño

- Mantener el monolito modular Django, PostgreSQL, Celery y Redis; no introducir
  servicios independientes salvo evidencia de necesidad.
- La UI, la API y MCP tendrán capacidades equivalentes cuando sea seguro.
  Las escrituras MCP continuarán siendo optativas, autenticadas y con
  confirmación; su frontera de confianza no se equipara automáticamente a la
  de la API. Los resultados sensibles y documentos completos requieren
  autorización y opción explícita.
- No exportar credenciales ni valores de secretos detectados. Identidades de
  paquetes, rutas, SBOM, proveedores y destinos de alertas pueden ser
  sensibles. No enviar inventarios a terceros sin configuración y autorización
  explícitas; mostrar qué se enviará y a quién.
- Mantener el estado `unknown` cuando falten datos de versión, alcance,
  licencia, fuente o distribución. No presentar ausencia de evidencia como
  ausencia de riesgo.
- Cada importación, evaluación y entrega tendrá identidad, versión de reglas,
  procedencia, estado observable e idempotencia. Auditar cambios sensibles
  sin registrar tokens, contenido arbitrario ni secretos.
- Migraciones aditivas y compatibles con datos existentes; ningún borrado,
  reescaneo, sincronización masiva ni envío externo automático al activar.
- Los límites numéricos de los criterios siguientes son **objetivos propuestos
  de aceptación**, no rendimientos actuales medidos. Ajustarlos tras pruebas
  con datos representativos.

## Dependencias y orden recomendado

```text
F0 seguridad y baseline
  ├─ F1 proyectos/versiones y permisos ─ F2 SBOM/CI ─ F3 análisis continuo
  │                                      ├─ F4 impacto y grafo
  │                                      ├─ F5 licencias ─ F6 políticas
  │                                      ├─ F7 triaje ─ F8 VEX/VDR
  │                                      └─ F10 servicios SBOM
  ├─ F9 notificaciones (consume eventos de F2/F3/F6/F7)
  ├─ F11 inteligencia y comparación de versiones (alimenta F3)
  └─ F12 métricas e integraciones (consume resultados anteriores)
F13 endurecimiento y aceptación de extremo a extremo
```

### F0. Baseline, autorización y diseño de compatibilidad

**Objetivo:** establecer garantías antes de ampliar datos e integraciones.

1. Inventariar rutas, herramientas MCP, permisos, capacidad, colas, datos
   reales y despliegue; ejecutar pruebas y migraciones en PostgreSQL aislado.
2. Acordar límites de confianza: operador, lector, administrador, pipeline y
   ámbito de proyecto; documentar quién puede acceder a SBOM completos.
3. Diseñar migraciones aditivas, controles de carga, retención y rollback.
   Documentar restricciones existentes de cobertura y privacidad.

**Aceptación:** matriz UI/API/MCP y permisos aprobada; pruebas de regresión
reproducibles; plan de backup/restauración probado en una copia sintética;
ningún dato de producción en fixtures.

#### F0: línea base y decisiones

Estado: **línea base completada y matriz aprobada**. Permanecen pendientes los
controles operativos de producción indicados abajo. Esta sección describe el
estado observado y decisiones de diseño; no activa aislamiento, importaciones
ni borrado de datos.

**Inventario de superficies.** La [matriz UI/API](API.md#matriz-de-acceso-vigente)
y la [matriz de herramientas MCP](MCP.md#capability-mapping) son el inventario
de operaciones existente. Las rutas de UI están en
[`web/urls.py`](../src/ciclosec/web/urls.py), las rutas principales de API en
[`project/urls.py`](../src/ciclosec/project/urls.py), y las herramientas MCP en
[`mcp/server.py`](../src/ciclosec/mcp/server.py). Estas referencias describen
capacidades actuales, no implican paridad perfecta de payloads ni permisos.

| Principal o canal | Límite vigente | Diseño acordado para las fases siguientes |
| --- | --- | --- |
| Lector activo UI/API | Lee los activos globales y sus datos accesibles; no existe aislamiento por activo. Puede generar informes. | Ver solo proyectos autorizados cuando se active el aislamiento. La descarga SBOM completa requerirá permiso específico. |
| Operador activo UI/API | `staff` o superusuario activo; puede operar activos y escaneos sujeto a controles específicos. | Operar únicamente proyectos y acciones autorizados; no heredar permisos globales silenciosamente. |
| Administrador UI/API | Superusuario activo; administra cuentas y configuración. Las rutas individuales mantienen sus propias restricciones. | Administrar ámbitos y asignaciones; registrar los cambios y proteger el último administrador. |
| Pipeline | No existe identidad específica de pipeline de alcance por proyecto. | Crear identidad independiente con permisos mínimos, expiración y revocación; no reutilizar la contraseña de un usuario. |
| MCP general de lectura | El host y su conexión stdio son la frontera de confianza; no se autentica un usuario por llamada ni se filtra por proyecto. | El aislamiento por proyecto exige identidad y autorización efectivas en MCP; no declarar protegido el canal hasta implementarlo y probarlo. |
| MCP administrativo o de escritura | Opt-in por operación y cuenta activa `staff`; algunas operaciones requieren además superusuario y confirmación. | Conservar opt-ins, autenticación, confirmación y revalidación; añadir alcance de proyecto. |

El usuario eligió **migración gradual**: preservar la visibilidad actual hasta
configurar asignaciones y activar expresamente el aislamiento. Esta
compatibilidad mantiene el riesgo de acceso global durante la transición; la
interfaz deberá advertirlo. Al activar el aislamiento, ninguna operación,
agregado, reporte o herramienta MCP podrá eludirlo. La activación debe fallar
si no se han configurado accesos administrativos recuperables; cualquier
vuelta al modo global requiere confirmación, autorización y auditoría.

El usuario delegó las otras decisiones. Se adopta como propuesta de mínima
exposición un **permiso específico de exportación SBOM** por proyecto y
retención **indefinida por defecto**, sin limpieza automática hasta aprobar
una política configurable. El permiso no existe todavía. No equivale a
autorizar exportaciones masivas ni a divulgar secretos. Estas decisiones
pueden revisarse antes de implementar F1/F2.

**Observación operativa del 6 de diciembre de 2026.** El despliegue local
observado usa PostgreSQL, Redis, web, worker y Beat; web y worker estaban
saludables. La configuración efectiva indicaba un máximo de 1 escaneo
simultáneo, 10 en cola y timeout de 180 segundos; son valores de ese
despliegue, no valores universales. La cola visible tenía 0 mensajes y Redis
5 mensajes sin confirmar; esto no demuestra pérdida ni entrega y requiere
seguimiento operativo. Los límites de importación interna son 10 MiB y
100 000 componentes. No se identificó un procedimiento probado de backup de
producción ni política automática general de retención. La cobertura de
inteligencia y privacidad mantienen las limitaciones de [API](API.md#lecturas-y-privacidad)
y [arquitectura](ARCHITECTURE.md).

**Migración y rollback propuestos:**

1. Añadir modelos e índices sin borrar ni modificar identificadores actuales.
   Asociar datos existentes a proyectos mediante una migración verificable;
   los casos ambiguos quedan pendientes, nunca asignados por conjetura.
2. Desplegar primero código compatible con esquema antiguo y nuevo, efectuar
   backup verificado y migración controlada, y comprobar recuentos, relaciones
   y lecturas antiguas antes de activar cualquier opción.
3. Ensayar el cambio de permisos en staging con usuarios y datos sintéticos.
   La activación solo procede tras revisar asignaciones y acceso de emergencia.
4. Antes de un rollback, parar de forma coordinada nuevos cambios y trabajos,
   evaluar compatibilidad de esquema y pérdidas desde la copia. Revertir la
   aplicación solo si la versión anterior admite el esquema; en caso contrario,
   restaurar en un destino aislado y acordar recuperación. No restaurar sobre
   la base activa ni destruir datos sin autorización y plan de reconciliación.

**Backup y restauración propuestos:**

1. Establecer responsables, frecuencia, retención, RPO/RTO y destino cifrado
   externo al host; controlar acceso y rotación de claves. Incluir PostgreSQL
   y, si las futuras fases lo requieren, objetos externos y configuración.
   No incluir tokens ni volcados sin cifrar en el repositorio o en informes.
2. La copia debe ser consistente y registrar versión de PostgreSQL, versión de
   aplicación, migraciones y checksum; verificar espacio, fallos y restauración
   periódica. Redis y sus mensajes en vuelo requieren un procedimiento aparte;
   un volcado PostgreSQL no los recupera.
3. Probar restauración en PostgreSQL desechable y aislado, sin conexiones a la
   base ni redes de producción. Comprobar migraciones, relaciones, checksum de
   SBOM, permisos y datos sintéticos. Ensayar recuperación de colas por separado
   antes de afirmar continuidad completa.
4. Para producción, validar el procedimiento, cifrado, restauración,
   reconciliación, RPO/RTO y responsabilidades en staging; la prueba
   sintética por sí sola no acredita una copia recuperable de producción.

**Controles iniciales para futuras cargas:** reutilizar el validador existente,
rechazar JSON inválido, claves duplicadas y límites excedidos, conservar el
documento y checksum sin convertir formatos, autenticar y autorizar antes de
aceptar la carga, procesar idempotentemente y limitar cola y almacenamiento.
No transmitir el documento ni activar análisis de red por defecto. Los límites
HTTP, cuotas por proyecto y retención concreta se definirán y medirán en F2;
el límite del parser no sustituye un límite de tamaño del servidor HTTP.

**Validación del 6 de diciembre de 2026:**

- Se aplicaron todas las migraciones a PostgreSQL 16 desechable y aislado.
  Una copia lógica `pg_dump -Fc` de datos sintéticos se restauró con
  `pg_restore --exit-on-error` en otra base del mismo contenedor. Se comprobaron
  el enlace activo–escaneo–documento, el payload y checksum sintéticos
  almacenados, el estado del escaneo y el historial de migraciones. Esto no
  prueba cifrado, restauración de colas, permisos ni recuperación de producción.
- Las suites seleccionadas de SBOM, cuentas, informes y MCP pasaron en
  PostgreSQL: **114 pruebas**. Se corrigió una prueba de programación MCP que
  dependía de que la configuración local autorizase escáneres con red; el
  despacho permanece simulado en la prueba.
- `makemigrations --check --dry-run`, validación OpenAPI y `manage.py check`
  pasaron con configuración aislada; Ruff pasó sobre la prueba modificada.
- Para repetir la regresión, usar PostgreSQL desechable con credenciales
  sintéticas, `CICLOSEC_CONFIG_PATH` apuntando a `config\ciclosec.yaml.example`,
  `CICLOSEC_DATABASE_URL` a esa instancia y valores sintéticos para
  `CICLOSEC_DJANGO_SECRET_KEY` y `CICLOSEC_REDIS_URL`; nunca apuntar pytest
  a la base real. Con el entorno aislado configurado, ejecutar:

  ```powershell
  .\.venv\Scripts\python.exe -m pytest tests\unit\test_sbom.py tests\integration\test_sbom_persistence.py tests\integration\test_account_api.py tests\unit\test_mcp_server.py tests\integration\test_mcp_protocol.py tests\integration\test_reports.py -q
  ```

- La matriz fue aprobada por el usuario el 6 de diciembre de 2026. Siguen
  pendientes la política operativa de copias cifradas y recuperación de colas,
  y el seguimiento de los cinco
  mensajes Redis sin confirmar observados. No se modificaron servicios ni
  datos reales durante esta validación.

### F1. Portafolio, versiones y acceso por proyecto

**Objetivo:** identificar el producto y la versión de un inventario sin
confundirlos con un escaneo.

1. Incorporar proyecto, versión, etiqueta y relación padre/hijo; impedir
   ciclos y ambigüedades de identidad. Definir archivado y permisos de borrado.
2. Asociar explícitamente activos y SBOM existentes, conservando sus IDs,
   historial y procedencia. La asignación automática solo se hará cuando sea
   inequívoca; el resto quedará pendiente de revisión.
3. Añadir pertenencia de grupos a proyectos y permisos efectivos en consultas,
   búsquedas agregadas, informes y MCP; evitar filtraciones por contadores o
   referencias cruzadas. Migración con modo compatible para instalaciones
   existentes y activación controlada del aislamiento.
4. Crear identidades de servicio de alcance mínimo para CI: secreto aleatorio
   mostrado una vez, hash en base de datos, caducidad, rotación y revocación;
   autorización separada para crear proyectos/versiones automáticamente.

**Aceptación:** jerarquía sin ciclos; usuario y token de proyecto A no leen ni
modifican B por ningún canal; revocación probada concurrentemente en
PostgreSQL; los datos anteriores siguen accesibles según el modo de migración.

**Decisiones de implementación aprobadas:** un activo pertenece como máximo a
un proyecto y sus escaneos pueden asociarse a versiones de ese proyecto; los
permisos se heredan de padres a hijos. Los datos históricos sin asignar serán
visibles solo para administradores una vez activado el aislamiento. Hasta que
todos los canales apliquen las mismas restricciones, el aislamiento no debe
poder activarse.

**Avance parcial:** modelos aditivos de proyectos, versiones, etiquetas y
asignaciones de permisos de grupos heredables; administración API/UI/MCP de
proyectos, versiones, etiquetas, grants y clasificaciones; y vínculos
opcionales de activos y escaneos. Los cambios requieren confirmación,
revalidación del administrador y auditoría. La jerarquía se serializa mediante
bloqueo en las operaciones de portafolio; el acceso directo al ORM no debe
utilizarse para modificarla. Un activo con historial no puede trasladarse y un
escaneo clasificado no puede reasignarse. No se han aplicado las migraciones al
despliegue. Hay identidades CI para un proyecto exacto, con permisos
independientes de importación y exportación, expiración, rotación y revocación,
administradas por API. Ámbitos compartidos filtran algunas lecturas cuando se
activa el aislamiento, pero la cobertura integral de rutas, agregados, UI, API
y MCP aún no está certificada. La activación está bloqueada y el modo global
sigue vigente; F1 no está terminada. Una prueba de integración SQLite verifica
lecturas de activos, escaneos, hallazgos y SBOM en UI/API/MCP, además de
fuentes por API y un informe autorizado mediante el servicio. Esto no sustituye
la auditoría de cada ruta ni las pruebas concurrentes en PostgreSQL.

### F2. Entrada y salida segura de SBOM

**Objetivo:** consumir inventarios generados en CI y recuperar los originales.

1. Reutilizar `inventory/sbom.py`: carga multipart autenticada de CycloneDX y
   SPDX JSON ya soportados, con validación, checksum, límites actuales y
   detección de duplicados. XML se evaluará aparte, con pruebas específicas.
2. Crear ejecución de importación con estados `accepted`, `processing`,
   `succeeded`, `partial`, `failed`, `cancelled`; procesar fuera de la petición,
   con clave idempotente y respuesta consultable por API/MCP/UI.
3. Conservar archivo original y grafo; publicar descarga explícita autorizada
   del formato original y checksum. No convertir formatos si se pierden
   relaciones o metadatos. La descarga y sus riesgos deben quedar auditados.
4. Documentar integración CI genérica y ejemplos GitHub Actions, GitLab y
   Azure DevOps sin secretos en argumentos, registros o ejemplos reales.

**Aceptación:** carga repetida no duplica datos; archivos inválidos, demasiado
grandes o ajenos al proyecto se rechazan; importaciones interrumpidas se
recuperan; descarga reproduce el original y checksum; UI/API/MCP y OpenAPI
coinciden con sus límites de confianza.

**Avance parcial:** la ingesta interna puede conservar opcionalmente los bytes
originales de un SBOM validado y su SHA-256 independiente del checksum del JSON
normalizado. Los bytes que superan el límite se rechazan antes de decodificar.
La recuperación verifica ese checksum; documentos
anteriores o ingresados como objetos no tienen original recuperable. La
conservación no está activada para los escaneos existentes. La migración es
aditiva y no se ha desplegado.

El núcleo interno de importación admite solicitudes administrativas limitadas
a diez trabajos activos, claves idempotentes, validación, cancelación y
recuperación por concesión caducada. Celery vuelve a intentar los trabajos
pendientes o abandonados; las entregas duplicadas no deben duplicar resultados.
Una importación crea una ejecución **parcial** que advierte que no se ha
realizado un escaneo de seguridad. Una API CI autenticada por proyecto permite
enviar, consultar y descargar importaciones; la exportación requiere permiso
independiente y se audita. Un superadministrador también dispone de una
interfaz web y herramientas MCP con permisos separados para importación y
exportación. La documentación y las limitaciones están en
[API](API.md#identidades-ci-e-importación-sbom-parcial).

**Pendiente:** validar autorización de usuarios por proyecto y sus límites
operativos en cualquier proxy anterior o despliegue WSGI; ejemplos CI seguros
y validación operativa con Celery y Redis reales. Las interfaces administrativas
UI/MCP existen, pero no sustituyen autorización por proyecto para usuarios no
administradores. No se considera F2 completa.

El middleware ASGI limita los bytes multipart recibidos antes del almacenamiento
de Django. No limita el buffering de proxies externos ni los recursos agregados
por conexiones concurrentes.

### F3. Detección continua de vulnerabilidades

**Objetivo:** detectar avisos nuevos sobre SBOM existentes sin reescanear el
repositorio ni enviar inventarios.

1. Modelar un hallazgo estable por proyecto/versión, ocurrencia e identidad de
   vulnerabilidad, independiente de la ejecución que lo descubrió; enlazar
   con hallazgos anteriores sin fusionar decisiones ambiguas.
2. Construir índices PURL/ecosistema/versión y mapear avisos nuevos a
   componentes candidatos; aplicar rangos y alcance verificables. Crear
   hallazgos nuevos de forma idempotente, no solo reevaluar los existentes.
3. Procesar cambios por lotes y cursor durable; manejar alias, retirada de
   aviso, nueva versión de SBOM, reintentos y actualización concurrente.
   Preservar evidencia, fecha de detección y cobertura incompleta.
4. Separar conclusión técnica y decisión humana; no cerrar una decisión ni
   marcar no afectado sin evidencia.

**Aceptación:** importar un SBOM sin hallazgo y después un aviso sintético
crea exactamente un hallazgo; la repetición no duplica; versión no afectada,
desconocida, alias y fuente incompleta producen el estado correcto; la prueba
no accede a proveedores ni a repositorios externos.

**Avance inicial (F3 en curso):** el worker de reevaluación ahora descubre
hallazgos de avisos activos para ocurrencias de SBOM, usa la identidad canónica
de vulnerabilidad y una huella determinista por ocurrencia, y vuelve a evaluar
su aplicabilidad y riesgo con el correlador existente. El procesamiento se
activa tras una importación correcta y tras sincronizaciones de inteligencia.
Pruebas sintéticas verifican idempotencia, alias fusionados, rangos
desconocidos, fuentes no disponibles y versiones que no deben generar un
hallazgo; no contactan servicios externos.

**Pendiente:** persistir cursor/lease para reanudar lotes, restringir candidatos
con índices sin cargar todos los componentes y avisos en memoria, enlazar
hallazgos inequívocos entre SBOM sucesivos y resolver explícitamente avisos
retirados. F3 no está terminada.

### F4. Impacto, inventario y grafo

1. Búsqueda paginada por PURL, nombre, versión y vulnerabilidad: proyectos,
   versiones, activos y ocurrencias afectadas. Restringir cada resultado antes
   de calcular totales.
2. Mostrar dependencias directas, transitivas y desconocidas; navegar el grafo
   acotando profundidad y número de nodos. Tratar grafos incompletos y ciclos.
3. Comparar dos inventarios: componentes añadidos, eliminados, actualizados y
   relaciones cambiadas; indicar versiones o identidades ambiguas.

**Implementación F4 completada:** búsqueda paginada por PURL, nombre,
versión o vulnerabilidad mediante API (`/api/inventory/impact/`) y MCP
(`search_component_impact`). El filtrado de activos autorizados se aplica
antes del conteo y el test de integración cubre paginación, filtro de
vulnerabilidad y exclusión de otro proyecto. También se implementaron el grafo
acotado (`/api/inventory/graph/`, `get_sbom_dependency_graph`) y la comparación
determinista (`/api/inventory/compare/`, `compare_sbom_inventories`), que marca
identidades o versiones ambiguas. Las pruebas de integración verifican ciclos,
límites, clasificación de cambios y aislamiento de proyectos. Una prueba con
100 000 ocurrencias verifica que la consulta devuelve una sola fila paginada y
calcula el total sin materializar todos los resultados. F4 cumple sus criterios;
la activación general de aislamiento sigue bloqueada hasta certificar F1/F2.

**Aceptación:** un componente compartido aparece en todos los proyectos
autorizados y nunca en los no autorizados; comparación determinista y grafo
parcial etiquetado; consultas paginadas probadas con 100 000 ocurrencias
sintéticas sin cargar el portafolio completo en memoria.

### F5. Licencias y cumplimiento

1. Normalizar licencias declaradas y expresiones SPDX del BOM, preservando
   datos originales, procedencia y estado desconocido; no inferir licencias.
2. Gestionar grupos editables de licencias y versiones del catálogo SPDX,
   respetando sus condiciones de distribución.
3. Evaluar correctamente `AND`, `OR` y `WITH`, licencias personalizadas y
   expresiones inválidas; separar declaración de conclusión jurídica.
4. Mostrar inventario, filtros, evidencia y exportación autorizada en
   UI/API/MCP e informes.

**Aceptación:** pruebas de expresiones simples, duales y excepciones;
licencias ausentes no se clasifican como permitidas; actualización de catálogo
no altera silenciosamente decisiones anteriores.

**Implementación F5 completada:** se normalizan y conservan declaraciones
CycloneDX/SPDX, procedencia, ubicación, estado desconocido y snapshot local
inmutable del catálogo SPDX, con atribución CC-BY-4.0 y sin textos de licencias.
Los grupos editables se gestionan desde Django admin; API/MCP exponen catálogo
y grupos. El inventario paginado con filtro de estado, evidencia y CSV
autorizado está disponible en UI/API/MCP; las exportaciones API/MCP guardan
actor, SBOM, checksum, snapshots del catálogo, canal y recuento, nunca el CSV.
Los informes incorporan licencias solo con `include_licenses=true`, hasta
5 000 declaraciones; actualizan el esquema JSON a 1.4 y registran la opción
en el historial. Ninguna clasificación expresa una conclusión legal.
La exportación exige el permiso de exportación SBOM del proyecto cuando el
aislamiento está activo. La validación dirigida cubre inventario, filtrado,
descarga autorizada, MCP, informes y tipado/esquema de Django.

### F6. Motor de políticas y gates CI

1. Definir políticas versionadas globales, por proyecto y etiqueta; condiciones
   iniciales: licencia, severidad, KEV, EPSS, componente prohibido, antigüedad
   y obsolescencia cuando existan datos suficientes.
2. Soportar resultados `pass`, `warn`, `fail`, `unknown` y ejecución parcial;
   conservar violaciones por versión de política y evidencia normalizada.
   `unknown` no se convierte implícitamente en `pass`.
3. Reevaluar ante cambio de BOM, inteligencia o política, por lotes
   idempotentes. Excepciones con motivo, actor, alcance y vencimiento.
4. API y MCP para simulación, administración y resultados; UI de revisión;
   endpoint CI con resultado estable y criterio explícito de fallo.

**Aceptación:** mismas entradas y versión de política producen el mismo
resultado; aislamiento, expiración, concurrencia, datos desconocidos y
reevaluación comprobados; CI puede distinguir fallo de cumplimiento de fallo
técnico. Sin ejecución de expresiones arbitrarias ni `eval`.

**Estado de implementación:** completada. Incluye evaluación determinista y
versiones inmutables, ámbitos global/proyecto/etiqueta, excepciones auditadas y
temporales, API/MCP, revisión UI, permiso CI dedicado y reevaluación por lotes.
Con políticas activas, los escaneos finalizados e importaciones SBOM programan
la evaluación del escaneo; las sincronizaciones de inteligencia programan una
reevaluación por lotes. Los umbrales de antigüedad y
obsolescencia permanecen `unknown` hasta disponer de metadatos de publicación o
versiones más recientes confiables; ninguna ausencia de datos se interpreta
como aprobación. La prueba de idempotencia concurrente está limitada a
PostgreSQL y no se ejecutó en este entorno porque el servidor local de pruebas
no estaba disponible; debe ejecutarse en CI/PostgreSQL antes del despliegue.

### F7. Triaje persistente y auditoría

**Estado: completada.** Las decisiones de hallazgos y las revisiones de
violaciones de políticas quedan auditadas con justificación tipada, comentario,
responsable, vencimiento y eventos de aprobación/revocación. Las decisiones
portables se limitan al mismo proyecto, CVE canónico y PURL exacto, incluida
la versión del componente; no se heredan por nombre ni entre proyectos.

1. Mantener el historial actual y asociar decisiones portables a la identidad
   estable de F3. Heredar solo dentro del mismo proyecto para el mismo CVE
   canónico y PURL exacto, incluida la versión; nunca propagar por nombre.
2. Añadir justificación tipada, comentarios, responsable, vencimiento y
   eventos de aprobación/revocación; proteger información sensible.
3. Permitir revisión de violaciones de política y consulta filtrada por activo,
   resultado, estado y revisión en UI, API y MCP; revalidar permisos bajo
   bloqueo y mantener la decisión humana separada del resultado técnico.

**Aceptación:** un reescaneo conserva la revisión solo si coincide la identidad
autorizada; revocar, caducar o actualizar reglas deja trazabilidad sin borrar
el estado técnico; las pruebas cubren identidad exacta, separación por
proyecto, vencimiento, revocación y autorización. Las carreras de bloqueo
requieren validación adicional en PostgreSQL.

### F8. VEX y VDR interoperables

1. Definir una versión CycloneDX VEX concreta y perfiles soportados; validar
   esquema, límites, referencias, versión y procedencia antes de procesar.
2. Importar afirmaciones de proveedores como evidencia separada de decisiones
   locales. Requerir revisión o confianza explícita y gestionar conflictos,
   emisor, alcance y revocación; no asumir autenticidad por el formato.
3. Exportar VEX/VDR únicamente con selección expresa, autorización y auditoría;
   advertir datos de producto y componentes incluidos. No exportar secretos.

**Aceptación:** ida y vuelta con fixtures conformes; referencias incorrectas,
emisor no autorizado y conflictos no modifican silenciosamente el triaje;
documentación diferencia VEX, VDR y SARIF.

**Estado: completada.** Se implementó intercambio CycloneDX JSON 1.4–1.7
configurable, importación con firma JSF obligatoria y allowlist de claves por
proyecto, revisión de afirmaciones separada del triaje local, detección visible
de conflictos y exportación explícita auditada de afirmaciones aceptadas. La
exportación es JSON sin firma y lo declara en la respuesta; no incluye el
documento original ni claves privadas. Validación focalizada: pruebas VEX,
configuración, CI y permisos de proyecto: 85 pruebas pasaron en SQLite; ocho
casos de concurrencia se omitieron porque requieren bloqueo PostgreSQL.
`manage.py check`, la comprobación de migraciones, Ruff y MyPy también pasaron.

### F9. Notificaciones y conectores de salida

1. Outbox transaccional para eventos de importación, nueva vulnerabilidad,
   política y fallo de proveedor; deduplicación, reintento con backoff,
   límite, historial y cola de fallos. No prometer entrega exactamente una vez.
2. Implementar primero webhook HTTPS y correo; reglas por proyecto, evento,
   severidad y resumen programado. Slack/Teams/Jira y DefectDojo se añaden
   mediante adaptadores independientes después de probar el núcleo.
3. Destinos desactivados por defecto, autorización administrativa y secreto
   fuera de respuestas/logs; protección SSRF y DNS rebinding, sin redirecciones
   inseguras, límites de tiempo/tamaño y prevención de inyección en mensajes.
4. Mostrar una vista previa de los campos a compartir y auditoría de
   configuración. Una prueba de conexión será explícita, no automática.

**Aceptación:** transacción fallida no genera entrega; reintentos y duplicados
son observables; un destino no autorizado nunca recibe datos; caída del canal
no modifica la evaluación ni filtra secretos.

**Estado:** implementación y documentación terminadas. La validación disponible
con SQLite pasó 116 pruebas y omitió 3 pruebas de concurrencia exclusivas de
PostgreSQL; una prueba dependiente de Redis se excluyó. El PostgreSQL configurado
en este entorno no respondió, así que queda pendiente repetir esas comprobaciones
con PostgreSQL y Redis disponibles antes de cerrar formalmente la aceptación.

### F10. Servicios declarados en SBOM

1. Diseñar entidades para servicios CycloneDX, proveedor, endpoints,
   autenticación, clasificación y flujos, sin confundirlos con activos web
   autorizados para escaneo.
2. Importar y consultar únicamente campos soportados, conservando desconocidos
   en el documento original. No sondear endpoints ni realizar verificaciones
   de propiedad por el mero hecho de importar un BOM.
3. Controles de acceso por proyecto y redacción de endpoints sensibles.

**Aceptación:** BOM con servicios conserva relaciones soportadas; importarlo
no causa actividad de red; consultas y exportaciones aplican permisos.

**Estado: completada.** Servicios CycloneDX normalizados y persistidos por
documento, consulta paginada en API/UI/MCP, aislamiento por proyecto y URLs
redactadas por defecto. La importación se prueba sin resolución DNS ni
conexiones de red. Validación de cierre en SQLite: 8 pruebas focalizadas
pasaron; `manage.py check`, la comprobación de migraciones, Ruff y MyPy
pasaron. Las pruebas que requieren PostgreSQL quedan pendientes de ejecutarse
con PostgreSQL disponible.

### F11. Inteligencia, versiones y avisos privados

1. Ampliar gradualmente la cobertura histórica de proveedores actuales con
   cursores verificables, límites y estado por ventana. No afirmar cobertura
   global completa por un cursor incremental.
2. Incorporar comparadores por ecosistema basados en implementaciones
   verificadas y pruebas oficiales; añadir reconocimiento conservador de
   distribución y backports cuando el PURL y la fuente aporten contexto.
3. Revisar CVSS v4 y metadatos de severidad sin cambiar retroactivamente la
   explicación de riesgos anteriores. Fuentes adicionales o comerciales
   requieren evaluación de licencia, credenciales, coste y datos enviados.
4. Crear avisos privados autorizados, versionados y auditables; definir
   visibilidad por proyecto y reconciliación con avisos públicos sin publicar
   el contenido privado.

**Aceptación:** pruebas con versiones Debian/RPM y ecosistemas soportados,
incluidos backports y rangos indeterminados; no se confirma afectación cuando
falta contexto; avisos privados no aparecen fuera de su ámbito.

**Avance:** la cobertura acotada de proveedores, los metadatos CVSS v4 y la
correlación conservadora existentes se mantienen; las pruebas cubren ventanas
incompletas y evitan confirmar afectación con identidad o rango indeterminado.
Se añadieron avisos privados por proyecto con revisiones inmutables, motivo y
actor auditados, publicación/retiro, enlace opcional a una vulnerabilidad
pública, UI, API y consulta MCP autenticada. Los borradores solo son visibles
a operadores del proyecto. Los avisos publicados y enlazados participan en la
reevaluación de hallazgos solo dentro de su proyecto; la lista de versiones
explícita no se trata como exhaustiva salvo que `affected_scope_complete` sea
verdadero. Se añadieron comparadores Debian/RPM con contexto de distribución
obligatorio para interpretar rangos OSV y backports; sin ese contexto la
afectación sigue indeterminada. Publicar, revisar o retirar un aviso programa
la reevaluación tras el commit; si el broker no confirma el despacho, se
registra un error explícito. La fase sigue **parcial**: falta ampliar y
validar comparadores para otras distribuciones, incluidos casos Alpine.

### F12. Tendencias, operaciones e integraciones

1. **Parcial:** registrar instantáneas inmutables de métricas por proyecto/
   versión con fecha, reglas, huella y cobertura; exponer componentes,
   vulnerabilidades, riesgo y violaciones. No reconstruir historia no
   observada como si fuese real.
2. **Completo:** añadir historial y comparación en UI/API/MCP; captura en UI/API,
   informes con tendencia optativa en UI/API/MCP y badge SVG autenticado por
   proyecto/versión. Ningún badge expone información anónima por defecto.
3. **Completo:** publicar métricas agregadas de cola, outbox y frescura de fuentes
   sin etiquetas de alta cardinalidad ni secretos; generar alertas deduplicadas
   de fuente obsoleta y saturación del outbox. La comprobación de salud de
   PostgreSQL, Redis, workers y web sigue disponible en `ciclosec_doctor`.
4. **Evaluado:** preferir OIDC para una integración futura; LDAP queda como
   alternativa si el directorio no ofrece federación. Se documentaron mapeo
   explícito de grupos, cuenta local de emergencia, revocación y gates para
   proveedores simulados en [SSO_EVALUATION.md](SSO_EVALUATION.md). No se activa
   SSO sin conocer el IdP y aprobar sus claims/políticas. Federación de
   identidad de workloads es una opción posterior inspirada en v5, no requisito
   de v4.

**Estado:** completado para el alcance F12. Las instantáneas, tendencias y comparaciones cuentan con
permisos por proyecto; las pruebas cubren captura, inmutabilidad, deltas,
UI/API/MCP y acceso de lectura. Los informes pueden incluir tendencias de forma
optativa y el badge requiere sesión y permiso de lectura. Se añadió una prueba
de restauración física `pg_dump`/`pg_restore` para CI PostgreSQL; el ensayo de
backup/restore de producción sigue siendo un gate de despliegue de F13. Las
métricas operativas y alertas usan agregados de baja cardinalidad y rutas
globales. La integración de SSO permanece deliberadamente desactivada hasta
aprobar un IdP y sus políticas.

### F13. Cierre y validación de producto

1. Recorrer CI autenticado → importación SBOM → aviso nuevo → hallazgo →
   política → triaje → informe/VEX → notificación autorizada.
2. Ejecutar regresión de repositorios, imágenes, web, IP, API, MCP, permisos,
   migraciones y restauración en PostgreSQL/Redis aislados.
3. Probar límites, reinicios, entregas duplicadas, concurrencia, revocación,
   protección SSRF y ausencia de secretos en logs y exportaciones.
4. Publicar matriz UI/API/MCP, OpenAPI, procedimientos de activación y
   rollback, compatibilidad de formatos, cobertura real y omisiones conocidas.

**Aceptación:** todas las historias anteriores pasan por los canales
aplicables; no hay filtraciones entre proyectos; ningún fallo parcial se
presenta como éxito; los servicios y datos existentes sobreviven a la
migración y restauración. El despliegue real requiere ventana y autorización
separadas.

## Entregas y estimación orientativa

| Entrega | Fases | Valor observable | Esfuerzo orientativo |
| --- | --- | --- | --- |
| A | F0–F2 | Proyectos, control de acceso y SBOM desde CI | 8–14 semanas-persona |
| B | F3–F4 y parte de F11 | Detección continua e impacto global | 8–14 semanas-persona |
| C | F5–F8 | Licencias, políticas, triaje y VEX | 12–20 semanas-persona |
| D | F9–F13 y resto de F11 | Alertas, servicios, tendencias, conectores y cierre | 12–20 semanas-persona |

Estimación exploratoria, no compromiso: 40–68 semanas-persona en total,
incluyendo pruebas y documentación, pero no certificación, operación de
producción ni costes/licencias de proveedores. Algunas fases pueden
paralelizarse una vez satisfechas sus dependencias; duración de calendario y
coste requieren definir equipo, volumen, ecosistemas, SLA y alcance de
seguridad. Evitar ejecutar todas las fases en paralelo sobre los mismos
modelos o migraciones.

## Decisiones antes de ejecutar

1. ¿Se desea aislamiento obligatorio por proyecto para instalaciones
   existentes, o una migración gradual compatible?
2. ¿Qué formatos y versiones de SBOM/VEX, ecosistemas y volumen real de
   proyectos constituyen la primera entrega?
3. ¿Qué canales externos y proveedores comerciales están autorizados, con qué
   datos y presupuesto?
4. ¿Qué política de retención, requisitos de despliegue y SLA se aplican?
5. ¿Las decisiones de triaje pueden heredarse entre versiones o proyectos, y
   bajo qué aprobación?

Hasta responder estas decisiones, el orden y los criterios anteriores son una
propuesta; no deben interpretarse como funcionalidades ya implementadas ni
como autorización para transmitir datos o desplegar cambios.
