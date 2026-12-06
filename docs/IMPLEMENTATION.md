# Guía de implementación y pruebas

Esta guía describe cómo ejecutar CicloSec localmente y cómo preparar un
despliegue de producción en Linux con Docker Compose. Las dos rutas no tienen
el mismo nivel de soporte: **la ejecución local está implementada; producción
todavía no está lista para exposición pública**. Consulta los bloqueos de
producción antes de desplegar.

## 1. Preparación automática local

### 1.1 Requisito del host

- Docker Desktop o Docker Engine con daemon activo; el modo Docker requiere
  Docker Compose v2.17 o posterior (`up --wait`).
- PowerShell 5.1+ en Windows o Bash en Linux/macOS.
- Acceso a un repositorio autorizado solo si luego vas a probar escaneos reales.

No hace falta instalar Python, `uv`, Trivy ni OSV-Scanner manualmente. El modo
nativo instala `uv`, Python 3.12, las dependencias bloqueadas y los escáneres
verificados dentro del entorno del proyecto. El modo Docker instala las
dependencias Python y los escáneres en la imagen. Docker es el único requisito
manual del host; se necesita para PostgreSQL y Redis en ambos modos.

Si actualizas una instalación anterior sin volumen persistente de Redis,
detén nuevas solicitudes y vacía o resuelve primero la cola. El instalador
puede recrear Redis y perder los mensajes que solo existan en ese contenedor.

Desde la raíz del proyecto, ejecuta una opción:

```powershell
.\scripts\setup.ps1
```

```bash
bash scripts/setup.sh
```

Para ejecutar web y worker en contenedores en lugar del entorno Python local:

```powershell
.\scripts\setup.ps1 -Docker
```

```bash
bash scripts/setup.sh --docker
```

El bootstrap crea `.env` y `config/ciclosec.yaml` solo si no existen. En el
primer uso genera contraseñas y una clave Django local; no sobrescribe
configuración previa. Si `.env` existente aún contiene placeholders, la
instalación se detiene para evitar iniciar servicios con secretos inseguros.
Antes de repetir la instalación, comprueba que no hay trabajos activos ni
reservados: el modo Docker puede reconstruir la imagen, recrear web y worker
y ejecutar migraciones. El modo nativo también arranca servicios y ejecuta
migraciones. No uses la reinstalación para recuperar trabajos interrumpidos.
Los escáneres se descargan de sus releases oficiales, se verifican con los
manifiestos SHA-256 y quedan en el entorno que ejecuta el worker.
Antes de reemplazar un escáner existente, el instalador comprueba la versión
del nuevo ejecutable en el mismo sistema de archivos. Si falla la descarga,
el checksum o esa comprobación, conserva el ejecutable anterior e informa
del error.
Se necesita salida HTTPS a Astral, GitHub, PyPI y los registros de imágenes
Docker para instalar los componentes.

No se instala Docker automáticamente: requiere privilegios del sistema y
puede necesitar reiniciar servicios o el equipo. La aplicación no configura
tokens de GitHub ni habilita escaneos bajo demanda.

El modo nativo de Windows requiere arquitectura AMD64 porque Trivy y
OSV-Scanner no publican ambos binarios para Windows ARM64 en las versiones
fijadas. En Windows ARM, usa el modo Docker con contenedores Linux ARM64.

### 1.2 Ejecutar el modo nativo

El script nativo deja instalados el entorno Python, los escáneres, PostgreSQL,
Redis y las migraciones. Crea una cuenta local:

```powershell
uv run python manage.py createsuperuser
```

Inicia la web y el worker en terminales separadas:

```powershell
uv run uvicorn ciclosec.project.asgi:application --host 127.0.0.1 --port 8000 --loop ciclosec.project.event_loop:new_event_loop
```

```powershell
uv run celery -A ciclosec.project.celery:app worker --loglevel INFO --pool solo
```

En Windows se usa `solo`: el pool predeterminado falla al crear procesos. Este
pool ejecuta una tarea a la vez; mientras está ocupado puede no responder al
ping del diagnóstico. En Linux o macOS, usa el pool predeterminado:

```bash
uv run celery -A ciclosec.project.celery:app worker --loglevel INFO
```

PostgreSQL y Redis se ejecutan en Docker y sus puertos de host están enlazados
a loopback (`5433` y `6380` por defecto). Los volúmenes `postgres_data` y
`redis_data` persisten al detener los servicios; no uses
`docker compose down --volumes` para resolver
problemas de conexión. En instalaciones nuevas la URL nativa de PostgreSQL usa
`127.0.0.1`, como el puerto publicado por Compose. Si una instalación existente
usa `localhost` y tarda en conectar, cambia solo el host de
`CICLOSEC_DATABASE_URL` en tu `.env` local a `127.0.0.1`; conserva el resto
de la URL y no compartas sus credenciales. El instalador no modifica `.env`.

### 1.3 Ejecutar el modo Docker

El modo Docker construye una imagen local con Python, las dependencias del
proyecto y ambos escáneres; valida la configuración Compose, aplica migraciones
y arranca web y worker:

```powershell
docker compose --profile app ps
```

Web y worker publican su estado de salud en Compose: la web comprueba la página
de inicio de sesión y el worker responde al ping de Celery. El bootstrap usa
`docker compose up --wait` para esperar a que web, worker, PostgreSQL y Redis
estén saludables; después ejecuta `ciclosec_doctor`, que además verifica el
login, las migraciones, Redis, worker y escáneres. Así, un proceso iniciado no
se confunde con un servicio listo. El ping demuestra que el worker responde,
no que una tarea concreta vaya a completarse.

Docker Compose pasa las credenciales de proveedor del `.env` solo al worker;
la web, las migraciones y Beat reciben únicamente la configuración que
necesitan para Django, PostgreSQL y Redis.

Abre `http://127.0.0.1:8000/` y crea una cuenta con:

```powershell
docker compose exec web python manage.py createsuperuser
```

Beat no se inicia por defecto porque ejecuta sincronizaciones contra
proveedores externos. Si vas a probarlas, inicia una sola instancia:

```powershell
docker compose --profile scheduler up -d beat
```

### Recuperar el acceso de administración local

Si no queda acceso administrativo, un responsable autorizado puede crear una
cuenta de recuperación desde la máquina local. Es un procedimiento de
emergencia **fuera de línea**, no una operación para realizar automáticamente:

1. Coordina una ventana de mantenimiento sin solicitudes ni cambios de cuentas;
   controla el acceso físico y a la consola. Identifica y verifica que la base
   y configuración seleccionadas pertenecen a la instalación correcta. Conserva
   una copia de seguridad disponible y verificada; no borres volúmenes ni
   modifiques directamente las tablas para recuperar el acceso.
2. Usa la instalación y dependencias ya disponibles, con PostgreSQL operativo.
   No inicies Beat, workers ni escaneos para esta tarea. Si la configuración o
   las migraciones presentan errores, detente e investiga antes de continuar.
3. En una terminal interactiva y privada, ejecuta desde la raíz en modo nativo:

   ```powershell
   uv run --no-sync python manage.py createsuperuser
   ```

   En modo Docker, con PostgreSQL y la red de la instalación ya disponibles y
   la imagen local existente, usa en su lugar:

   ```powershell
   docker compose --profile app run --rm --no-deps --pull never web python manage.py createsuperuser
   ```

   El contenedor temporal no publica los puertos del servicio web salvo que se
   añada `--service-ports`; no lo añadas. No uses `--noinput`, `-T` ni pases la
   contraseña en argumentos, variables de entorno, archivos o registros.
   Introduce un nombre nuevo y una contraseña fuerte mediante los prompts
   ocultos. Si no hay terminal, Django puede indicar que omitió la creación
   aunque el comando termine correctamente: comprueba el mensaje.
4. Cuando sea seguro habilitar de nuevo la web local, verifica el inicio de
   sesión y el acceso a `/admin/`; revisa las cuentas anteriores sin borrar
   ninguna. Si falla, detente y no repitas cambios a ciegas.
5. El comando de consola **no crea un evento de auditoría de Django admin**:
   registra manualmente en el canal seguro de mantenimiento quién autorizó y
   ejecutó la recuperación, cuándo, qué instalación y cuenta se usaron y el
   resultado. No registres contraseñas ni secretos.

La protección contra la pérdida del último superadministrador solo cubre los
formularios de Django admin con PostgreSQL; los comandos de consola y el
acceso directo a la base pueden eludirla. La recuperación de una configuración
o copia dañada exige un procedimiento separado; no la repares borrando datos.

### 1.4 Diagnóstico local sin iniciar trabajos

En modo nativo, con la configuración local ya preparada:

```powershell
uv run --no-sync python manage.py ciclosec_doctor --mode native
```

En Docker, construye primero la imagen de la versión que se va a comprobar y
ejecuta un contenedor temporal con la configuración del worker:

```powershell
docker compose --profile app build worker
docker compose --profile app run --rm --no-deps -T worker python manage.py ciclosec_doctor --mode docker
```

El diagnóstico comprueba la configuración cargada, el espacio del sistema de
archivos **del proceso**, la conexión y migraciones de la base de datos, el
broker Redis, la respuesta de un worker, la página de acceso y las versiones
de los escáneres presentes en el proceso. Si la base de datos responde, también
informa los conteos de cola y los últimos cinco escaneos por ID y estado,
marcando si hay un error registrado. No incluye nombres de activos ni texto de
errores crudos. El estado de la cola es una instantánea de PostgreSQL, no una
comprobación de entrega al broker. El comando no muestra credenciales, aplica
migraciones, inicia escaneos ni activa Beat. En el contenedor temporal, las
versiones comprobadas son las de la imagen utilizada, no una prueba de que
todos los workers activos ejecuten esa imagen.

Por defecto exige 1024 MiB libres en el sistema de archivos del proceso; usa
`--min-free-mib <cantidad>` para adaptar el umbral. Esta medida no garantiza
espacio en el volumen de PostgreSQL ni en todos los directorios temporales.
Para el modo nativo, `--web-port <puerto>` permite comprobar otro puerto; en
Docker se utiliza por defecto el puerto interno 8000, aunque el puerto
publicado en el host sea distinto. `--json` produce resultados estructurados.
El comando devuelve un código distinto de cero si falla una comprobación
requerida. Si Django no puede cargar la configuración, se detiene antes del
diagnóstico: corrígela localmente sin compartir su contenido.
Para PostgreSQL se limita a tres segundos cada intento de conexión si no hay
un `connect_timeout` configurado. Este límite no cubre consultas bloqueadas:
si el diagnóstico se queda esperando, revisa PostgreSQL y el estado de Docker
sin reiniciar ni eliminar servicios o volúmenes en uso.

Cuando hay tareas periódicas configuradas, Beat aparece como **no verificado**,
no como activo ni detenido, y el diagnóstico muestra cómo comprobarlo según
el modo de ejecución. En Docker, consulta
`docker compose --profile scheduler ps beat` para comprobar el estado del
contenedor; que exista un proceso no demuestra que sus tareas programadas
hayan terminado correctamente. En modo nativo, comprueba el proceso y su
historial de sincronización por separado. Si no hay tareas periódicas
configuradas, Beat se informa como no necesario. El diagnóstico nunca lo
inicia. Si Redis está inaccesible, el estado del worker queda como desconocido;
si la base de datos falla, también el de migraciones.

Si la instalación o el diagnóstico fallan:

- **Daemon inaccesible:** comprueba `docker info` y el contexto activo de
  Docker. Arranca Docker Desktop o Engine si corresponde; no elimines datos
  para resolver un fallo de conexión al daemon.
- **Puerto ocupado:** identifica qué proceso lo utiliza antes de detener
  nada. Puedes elegir otro puerto en `.env`; comprueba también que las URL
  nativas de PostgreSQL o Redis apunten al puerto elegido. Repite la
  instalación solo cuando sea seguro recrear servicios.
- **PostgreSQL o Redis no disponibles:** consulta `docker compose ps` y los
  logs del servicio afectado. Recupera el servicio sin eliminar volúmenes y
  vuelve a ejecutar el diagnóstico. Revisa los logs localmente antes de
  compartirlos: podrían contener información sensible.

### 1.5 Actualizar o volver a una versión anterior

1. Revisa la versión, sus migraciones y la compatibilidad con los datos.
   Comprueba que no hay trabajos activos ni reservados y acuerda la ventana de
   mantenimiento; no reinicies un worker mientras analiza un activo.
2. Crea una copia protegida de la base de datos y de la configuración necesaria
   y ensaya su restauración en un entorno aislado. No publiques los archivos
   de credenciales. La copia local sin cifrar de una prueba anterior no es un
   procedimiento de backup de producción.
3. Conserva una copia o imagen identificada de la versión anterior. Prepara la
   nueva versión e instala sus dependencias mediante los scripts indicados
   arriba; aplica migraciones una sola vez. Comprueba el diagnóstico y el
   recorrido de inicio de sesión.
4. Si hay que volver atrás, evalúa primero la compatibilidad del esquema.
   Revertir la imagen no deshace migraciones; cuando sea necesario, restaura
   una copia probada mediante un procedimiento aprobado, sin sobrescribir la
   única copia ni eliminar volúmenes como método de recuperación.

Estos pasos son una guía local; falta validar un procedimiento automatizado,
cifrado y ensayado para producción.

### 1.6 Registrar un repositorio autorizado

La entrada `github.repositories` del YAML de ejemplo **no crea activos**. Los
activos y sus fuentes se registran en la base de datos desde la interfaz
autenticada o mediante la API.

El tipo de un activo existente no se puede cambiar desde la UI ni la API.
Las referencias de repositorio e imagen se validan al guardarlas, pero esto no
comprueba acceso, existencia ni autorización para un escaneo.

1. Añade a `.env` el token fino de GitHub que usará el worker:

   ```dotenv
   CICLOSEC_GITHUB_TOKEN=<token-local>
   ```

   Dale solo los permisos necesarios en el repositorio de prueba: **Contents:
   read** y **Dependabot alerts: read**. Si prefieres otro nombre de variable,
   un administrador debe autorizarlo en `config/ciclosec.yaml` antes de usarlo
   en `credential_env`:

   ```yaml
   github:
     token_env: CICLOSEC_GITHUB_TOKEN
     allowed_credential_envs:
       - MI_TOKEN_GITHUB
   ```

   La lista contiene solo nombres, nunca valores. El nombre `github.token_env`
   ya está permitido; la lista adicional está vacía por defecto. No autorices
   variables de base de datos, claves de Django ni otros secretos que no sean
   tokens GitHub. Este archivo debe estar protegido frente a operadores que no
   deban administrar la política. La configuración se carga al iniciar cada
   proceso: web y worker deben usar la misma política y reiniciarse de manera
   coordinada en una ventana autorizada. Un proceso anterior o un trabajo ya
   iniciado no se actualiza automáticamente.

   Las fuentes existentes no se modifican. Si usan un nombre no autorizado,
   corregir la fuente o añadir el nombre a la lista antes de escanearlas.
   En modo Docker, recrea el worker para que lea la nueva variable de entorno:

   ```powershell
   docker compose --profile app up -d --force-recreate worker
   ```

2. Inicia el servidor local y autentícate en el navegador; después puedes usar
   la API navegable de DRF en `/api/` o un cliente HTTP que mantenga la sesión
   autenticada.

   ```powershell
   uv run uvicorn ciclosec.project.asgi:application --host 127.0.0.1 --port 8000 --loop ciclosec.project.event_loop:new_event_loop
   ```

3. En **Activos → Registrar activo**, elige **Repositorio GitHub** y completa
   los datos del activo, propietario, repositorio, rama y, opcionalmente, el
   nombre de la variable del token. La interfaz guarda el activo y su fuente
   juntos; no introduzcas el valor del token en el formulario. También puedes
   editar los datos desde el detalle del activo.

   Como alternativa, crea un activo con `POST /api/assets/`. Ejemplo de cuerpo
   JSON:

   ```json
   {
     "name": "backend-prueba",
     "kind": "repository",
     "environment": "test",
     "exposure": "unknown",
     "enabled": true
   }
   ```

   Guarda el `id` de la respuesta.

4. Si utilizaste la API en el paso anterior, crea la fuente con
   `POST /api/repositories/`, usando el ID anterior y solo un repositorio
   autorizado:

   ```json
   {
     "asset": 1,
     "owner": "mi-organizacion",
     "repository_name": "repositorio-prueba",
     "ref": "main",
     "credential_env": "CICLOSEC_GITHUB_TOKEN"
   }
   ```

   Si omites `credential_env`, se usa el nombre definido por
   `github.token_env` (por defecto `CICLOSEC_GITHUB_TOKEN`). Guarda únicamente
   el **nombre autorizado** de la variable en la base; nunca el valor del token.

### 1.7 Habilitar y ejecutar escaneos

Los escaneos manuales están deshabilitados por defecto. Para la prueba local,
edita `config/ciclosec.yaml` y habilita:

```yaml
scanning:
  execution:
    allow_on_demand: true
```

Reinicia la web y el worker después de cambiar la configuración. En modo
nativo en Windows, arranca o reinicia ambos procesos y usa `solo` para el worker:

```powershell
uv run celery -A ciclosec.project.celery:app worker --loglevel INFO --pool solo
```

En Linux o macOS, usa el comando nativo sin `--pool solo`.

En modo Docker, reinicia la web y el worker para que vuelvan a leer el YAML
montado:

```powershell
docker compose --profile app restart web worker
```

Arranca el planificador de inteligencia en una tercera terminal en modo nativo:

```powershell
uv run celery -A ciclosec.project.celery:app beat --loglevel INFO
```

En modo Docker, Beat es opcional y no se inicia automáticamente:

```powershell
docker compose --profile scheduler up -d beat
```

Debe haber un worker conectado al mismo Redis/PostgreSQL que la aplicación.
Beat programa las sincronizaciones de inteligencia habilitadas; no inicies
varias instancias de Beat sobre la misma configuración.

En el dashboard (`http://127.0.0.1:8000/`), usa **Solicitar escaneo** para el
activo registrado. También puedes enviar `POST /api/scans/` con
`{"asset": <id>}`. La API valida que el activo esté habilitado y tenga su
fuente configurada antes de encolar el trabajo. Solo se usa esa fuente
registrada; las rutas, URLs, comandos o imágenes adicionales en el cuerpo no
se utilizan como objetivo. Solicitar desde el botón o el POST es la acción explícita y no
requiere un campo adicional de confirmación. Las sesiones requieren CSRF.
Si el activo desaparece después de validarse, la solicitud devuelve `404`
sin crear ni enviar un escaneo.
También se puede solicitar desde MCP local cuando se habilita expresamente;
consulta [MCP](MCP.md#optional-scan-requests) para permisos, confirmación y
estados de entrega.

Si deshabilitas el activo antes de que empiece un trabajo en cola, el worker
lo registra como fallido sin acceder a su fuente. Si el trabajo ya se ha
iniciado, deshabilitar el activo no lo cancela; revisa su estado en Historial.

Solo se acepta una solicitud mientras no haya otro escaneo de ese activo en
cola o en ejecución. La API responde `409` con `scan_id` si ya existe uno;
el dashboard enlaza a su detalle. Una vez finalizado se puede solicitar otro.
En PostgreSQL las solicitudes concurrentes se coordinan mediante el bloqueo
del activo. SQLite no ofrece esa misma garantía de bloqueo.

Esta protección no recupera trabajos bloqueados tras una interrupción ni
confirma que una tarea en cola haya llegado al worker. Si falla el envío a
la cola, el resultado puede ser incierto: el broker podría haber recibido
la tarea. El dashboard enlaza al escaneo y, mientras siga en cola, muestra
un aviso. La API devuelve `503` con `scan_id` si el fallo se detecta antes
de responder; los metadatos de un trabajo que todavía esté en cola incluyen
`dispatch_uncertain: true`. No se guarda el mensaje interno del broker.

Si existe una transacción externa, la API puede responder `202` antes de que
se intente el envío tras la confirmación; consulta después el historial.
Un `202` no confirma que el worker haya recibido o iniciado la tarea. Si
falla el envío o una solicitud devuelve un error, revisa el escaneo y el
worker antes de actuar. No cambies manualmente el estado ni reintentes
automáticamente. Una interrupción antes del envío también puede dejar un
trabajo en cola: en los trabajos nuevos se conserva el marcador de envío
inicial pendiente. Los trabajos anteriores pueden carecer del marcador y la
recuperación automática sigue pendiente.

Para recuperar manualmente un trabajo que sigue **en cola y no ha empezado**,
abre su detalle en Historial, marca la confirmación y pulsa **Cancelar escaneo
en cola**. La API ofrece `POST /api/scans/<id>/cancel-queued/` con
`{"confirm": true}`. Se conserva el historial, la hora y el identificador
del usuario que lo canceló. Esta acción está disponible para operadores y
superadministradores activos. Consulta la [matriz de acceso](API.md#matriz-de-acceso-vigente)
para los demás canales y operaciones.

La cancelación en cola no borra el mensaje de Redis ni detiene un escaneo en curso.
Los workers actualizados descartarán cualquier entrega posterior de ese
trabajo. Si ya empezó o su estado es inconsistente, la cancelación se
rechaza; no cambies manualmente la base de datos. Para solicitar otro escaneo
hay que hacerlo explícitamente. Esta protección requiere que **todos** los
workers ejecuten la versión actual y que PostgreSQL coordine el bloqueo;
SQLite no ofrece la misma garantía concurrente. Este mecanismo no recupera
trabajos ya iniciados.

En PostgreSQL, los workers coordinan el inicio de escaneos para respetar
`scanning.execution.max_concurrent_scans`. Si no hay capacidad, el trabajo
permanece en cola y Celery vuelve a intentar reclamarlo cada diez segundos;
no se garantiza el orden de atención. Un trabajo interrumpido que siga en
ejecución ocupa capacidad hasta su recuperación. Si no se puede confirmar el
envío del reintento, se marca como entrega incierta, sin repetirlo a ciegas.
La garantía requiere que todos los workers usen la versión nueva, la misma
base PostgreSQL y el mismo límite. SQLite no ofrece el mismo bloqueo.

`scanning.execution.max_queued_scans` limita los escaneos registrados en
cola; su valor predeterminado es 50 y puede cambiarse a cualquier entero
positivo en la configuración. Los escaneos en ejecución no cuentan para
ese límite. Al llenarse, la API responde `429` y el dashboard explica que
no se creó ni envió la solicitud. Una cancelación o el inicio de un trabajo
libera capacidad; reducir el límite no elimina los pendientes existentes.

Esta protección coordina solicitudes mediante PostgreSQL; requiere que todas
las instancias web y los workers estén actualizados y compartan configuración.
SQLite no garantiza la misma coordinación. El límite cuenta registros de
escaneo, no mensajes físicos de Redis ni trabajos de inteligencia, por lo que
no constituye un límite de memoria del broker.

Historial muestra la capacidad global y los envíos sin confirmar, incluso
cuando se filtra por activo; cada trabajo afectado se señala mientras siga
en cola. La API autenticada `GET /api/scans/queue-status/` devuelve
`queued_count`, `queued_limit`, `running_count`, `running_limit`,
`delivery_uncertain_count` y `queue_full`, sin metadatos internos ni caché.
Se marca el envío inicial como pendiente desde la creación del trabajo hasta
que el broker acepta el mensaje; también se marca un error posterior de
entrega. Solo cuentan marcadores booleanos `true` en trabajos en cola.
Las cifras son una instantánea de registros de la base de datos,
no confirman la salud del broker ni del worker y pueden cambiar. Los límites
mostrados proceden de la configuración de la instancia web; todas las
instancias deben compartir la misma configuración.

En Compose, Redis usa AOF con sincronización en cada escritura y el volumen
`redis_data`; esto conserva los mensajes ante una recreación normal del
contenedor si el volumen se conserva. No garantiza la supervivencia de un
fallo de disco, un volumen borrado o una escritura fallida. Antes de actualizar
una instalación que no tenía este volumen, detén nuevas solicitudes y vacía
o resuelve la cola: recrear el Redis antiguo puede perder sus mensajes.
`docker compose down --volumes` también elimina `redis_data`.

Si Redis se interrumpe o reinicia, revisa **todos** los escaneos en cola,
incluso los que no tengan aviso: una aceptación anterior no demuestra que
el mensaje siga existiendo. Tras comprobar el estado de workers y broker,
un usuario puede cancelar un trabajo que siga en cola y solicitar otro
explícitamente; cancelar no elimina mensajes antiguos, que los workers
actualizados deben descartar. No repetir a ciegas trabajos iniciados.

Para verificar la recuperación con servicios Docker desechables y sin ejecutar
escáneres reales, con las imágenes `postgres:16-alpine` y `redis:7-alpine` ya
disponibles localmente, desde PowerShell:

```powershell
$env:CICLOSEC_TEST_WORKER_RESTART = "1"
$env:PYTHON_DOTENV_DISABLED = "1"
$env:CICLOSEC_CONFIG_PATH = "config\ciclosec.yaml.example"
$env:CICLOSEC_DJANGO_SECRET_KEY = "isolated-test-only"
$env:CICLOSEC_DATABASE_URL = "sqlite:///:memory:"
$env:CICLOSEC_REDIS_URL = "redis://127.0.0.1:1/0"
uv run --no-sync pytest tests\integration\test_scan_worker_restart.py -q
```

La prueba crea recursos etiquetados propios, no descarga imágenes y simula la
fuente de escaneo. Comprueba también la pérdida sin persistencia y el
procesamiento de un mensaje conservado tras recrear Redis con la configuración
de Compose. Docker Desktop puede requerir una red puente dedicada con puertos
en loopback cuando una red interna no publica los puertos.

Historial y el detalle distinguen la hora de solicitud de la hora de inicio;
un guion indica que no se registró inicio. El estado en curso y su antigüedad
no prueban que el worker siga activo ni que el escaneo se haya interrumpido.
Comprueba el worker y sus procesos antes de actuar.

#### Recuperar un escaneo iniciado durante mantenimiento

Este procedimiento es solo para un operador con acceso local a la base de
datos. **No detecta si un worker sigue vivo ni lo detiene**. Si un worker
antiguo o uno de sus procesos sigue activo o se reanuda, puede continuar
trabajando y sobrescribir los resultados: no ejecutes el comando hasta
comprobar la parada de todos los workers y sus procesos de escaneo en todos
los hosts. Coordina una ventana de mantenimiento; no confíes en la edad del
trabajo, el estado del broker o una única comprobación de contenedores.

1. Identifica el escaneo y la base de datos correctos; verifica que el
   trabajo realmente se interrumpió. Detén y comprueba todos los workers y
   procesos de escaneo, incluidos procesos huérfanos y workers fuera de
   Compose. Si no puedes comprobarlo, no continúes.
2. Desde una instalación actualizada y configurada para esa misma base,
   ejecuta el comando con el ID revisado y un nombre de operador, sin secretos:

   ```powershell
   uv run --no-sync python manage.py recover_interrupted_scan 123 --operator "operador" --confirm-all-workers-and-scanners-stopped
   ```

   En Compose puede usarse la imagen actualizada con
   `docker compose --profile app run --rm --no-deps -T worker python manage.py recover_interrupted_scan 123 --operator "operador" --confirm-all-workers-and-scanners-stopped`.
   Este contenedor ejecuta el comando, no un worker. No uses una imagen antigua.
3. Comprueba en Historial que el escaneo quedó fallido. La operación conserva
   su inicio y evidencia, registra la hora, el operador autodeclarado y la
   confirmación; no demuestra la causa, detiene procesos, elimina mensajes ni
   inicia otro escaneo. Rechaza estados o metadatos inconsistentes. El operador
   autodeclarado no sustituye un registro externo protegido.
4. Antes de reanudar, actualiza **todos** los workers y aplica las migraciones
   pendientes en la ventana acordada. Los workers actualizados descartarán
   reentregas de ese escaneo; un worker antiguo podría no hacerlo. Solo
   solicita otro escaneo explícitamente tras revisar la situación.

PostgreSQL serializa intentos concurrentes de recuperación; SQLite no ofrece
esa garantía. El bloqueo no protege frente a un worker que no se haya
detenido: es imprescindible la comprobación operativa anterior.

Si una tarea se entrega de nuevo después de haber reclamado el escaneo, el
worker no vuelve a acceder al activo y registra la entrega duplicada. El
resultado de esa tarea indica `disposition: already_claimed` y el estado
registrado; `running` no significa que el escaneo haya terminado. Consulta
el estado del escaneo en Historial o en la API, no solo el resultado de
Celery: una entrega duplicada puede figurar como exitosa mientras el escaneo
original aún está en curso, incluso con el mismo identificador de tarea.
La reentrega no recupera un trabajo cuyo worker se haya interrumpido:
puede permanecer en ejecución hasta que el operador realice el procedimiento
de mantenimiento anterior.

#### Programación optativa por activo

La programación está deshabilitada hasta que un operador o superadministrador
activo la autorice para un activo. En su detalle, confirma la fuente y pulsa **Habilitar
programación**. En IP, únicamente un superadministrador puede habilitarla; la
autorización administrativa de la IP y sus puertos debe estar vigente.
Se solicita un primer escaneo de inmediato; se rechaza la
habilitación si el activo ya tiene uno en cola o en ejecución, si la cola
está llena o si la fuente no es válida. Para la API, consulta primero
`GET /api/assets/<id>/scan-schedule/` y revisa `source`; envía después
`POST` a la misma ruta con `{"enabled": true, "confirm": true,
"source_fingerprint": "<valor recibido>"}`. Si la fuente cambió desde la
consulta, la autorización se rechaza. La consulta requiere autenticación;
para deshabilitarla, usa `{"enabled": false}`. Solo operadores y
superadministradores activos pueden cambiarla;
deshabilitar no cancela trabajos existentes.

Esta autorización es independiente de `allow_on_demand`: aunque los
escaneos manuales estén deshabilitados, un administrador puede autorizar
programación. Las fuentes y credenciales siguen necesitando la configuración
y permisos existentes. Beat consulta la programación cada minuto; los
intervalos `scanning.schedules.repositories`, `container_images`, `web_targets`
y `ip_targets` son
globales por tipo y se cuentan desde el último escaneo completado con éxito
o con la única limitación parcial del alcance local de Checkov.
Si se omite una clave se usa `24h`. Se comparten los límites de cola y
concurrencia de los escaneos manuales. Un trabajo activo o una cola llena
aplaza la siguiente ejecución; tras una caída no se acumulan ejecuciones
atrasadas, y se admite como máximo una mientras el activo esté ocupado.
Para IP también se respeta el intervalo mínimo por dirección; si aún no ha
transcurrido, se espera sin pausar. Si caduca la verificación web o autorización
IP, se pausa y se requiere reautorización explícita de la programación.

Un resultado fallido o parcial, incluso de un escaneo manual, pausa la
programación hasta que un administrador la reanude expresamente. Como única
excepción, la cobertura parcial de Checkov por módulos externos no pausa la
programación si todas las fuentes están disponibles y no hay otros avisos o
diagnósticos. El escaneo sigue figurando como parcial. Cancelar
el último escaneo programado también la pausa. Los cambios de fuente
realizados mediante la aplicación requieren nueva autorización, incluso si
se revierten. Los workers actualizados comparan la fuente autorizada antes
de acceder a ella; no modificues fuentes directamente en la base de datos.
Reanudar solicita de inmediato un nuevo escaneo y vuelve a rechazar si hay
otro activo o la cola está llena. Una respuesta `503` indica entrega
incierta, no un fallo seguro: consulta el historial antes de actuar.

Para utilizar esta función hay que aplicar las migraciones pendientes y
actualizar conjuntamente la web, Beat y **todos** los workers en una ventana
acordada. Un worker antiguo no garantiza la protección de la fuente.
SQLite no ofrece la misma coordinación concurrente que PostgreSQL. Las
pruebas locales con fuentes simuladas no sustituyen la aceptación en un
entorno real.

El detalle de un escaneo fallido o parcial muestra explicaciones fijas para
los diagnósticos conocidos, sin reproducir los errores o avisos internos. Las
ejecuciones antiguas y los códigos desconocidos muestran una explicación
genérica. Los registros locales pueden contener más detalles: revísalos con
cuidado antes de compartirlos. Esto no modifica las respuestas de la API.
La API de lectura de escaneos conserva su contrato anterior y puede incluir
errores, avisos y metadatos internos sin sanear. Trata sus respuestas como
sensibles y limita el acceso a usuarios de confianza.
El detalle también muestra la versión registrada de las herramientas o indica
que no está disponible; no se inventa una versión cuando no se pudo obtener.

Los procesos de escáner tienen un límite de tiempo por comando y límites
separados para stdout y stderr; las salidas normales usan un máximo de
16 MiB por flujo y algunas consultas usan límites menores. Si una salida
supera su límite, se interrumpe el proceso principal sin esperar a que
termine de llenar un bloque de lectura. Un error de lectura se informa sin
reproducir su detalle interno.

En Windows, el proceso se inicia mediante un intermediario dentro de un
Job Object antes de lanzar el escáner. Los procesos asociados se detienen
al superar el límite o al cerrar el trabajo, incluso si un hijo mantiene
abiertas las tuberías. Si Windows no permite crear o asignar el Job Object,
el escáner no se inicia. Esto no es un aislamiento de seguridad y no
controla servicios externos ni procesos ajenos al Job Object.

En Linux, cada comando comienza en una sesión y un grupo de procesos propios.
Al finalizar o superar un límite se termina ese grupo, incluidos los hijos
que permanezcan en él. Un hijo puede escapar creando otra sesión o grupo:
si conserva las tuberías, se limita la espera de limpieza y se informa el
error, pero no se garantiza su terminación. Las operaciones de grupo tampoco
son un sandbox ni controlan servicios externos.

Esta protección presupone que ningún otro componente del proceso worker
recolecta el proceso hijo del escáner. Si se detecta que ya fue recolectado,
no se envía la señal al grupo; una recolección concurrente entre la comprobación
y la señal no se puede descartar. El límite de tiempo se aplica a cada comando,
no al flujo completo, y la limpieza puede añadir espera. Supervisa los procesos
y sigue el procedimiento de mantenimiento antes de recuperar una ejecución
interrumpida.

Los límites anteriores no imponen una cuota de CPU, memoria ni espacio de
disco. La descarga de GitHub limita el ZIP a 256 MiB, el contenido declarado y
extraído a 512 MiB y el número de entradas a 100 000; esto no limita el espacio
de trabajo de los escáneres ni el disco total utilizado. Los límites de cola y
concurrencia dependen de la coordinación y configuración descritas arriba.
Estas garantías son las mismas para Windows y Linux, salvo el control de
procesos específico indicado. No hay un límite global para toda la ejecución.

Los nuevos checkout y trabajos de imagen conservan sus directorios temporales,
incluido el ZIP descargado, tanto al terminar como al fallar. El ZIP se guarda
fuera del directorio que analizan los escáneres. El detalle del escaneo y la
API indican el nombre del directorio retenido; también se registra en el log
del worker. Está dentro del directorio temporal de ese proceso y host, que
puede ser distinto entre workers o desaparecer con un contenedor efímero. El
nombre incluye el ID del escaneo y un sufijo aleatorio. Una interrupción entre
la creación y el registro en base puede dejar un directorio sin metadatos.

Esta retención evita borrar automáticamente directorios que puedan seguir
ocupados, pero no aísla los procesos ni garantiza disponibilidad de los datos.
Puede conservar código, secretos o cachés sensibles y llenar el disco: protege
los permisos del directorio temporal, supervisa espacio y retención, y acuerda
su revisión operativa. No uses el worker para fuentes no confiables sin
aislamiento externo adecuado. Antes de eliminar restos manualmente, identifica
el directorio y verifica que ningún proceso o servicio lo use; si no puedes
comprobarlo, no lo elimines. Los workers antiguos mantienen su comportamiento
anterior hasta actualizarse; no se modifican temporales históricos.
Si el worker no puede crear el directorio, el escaneo falla antes de acceder
al repositorio o al daemon y muestra un diagnóstico fijo para revisar espacio
y permisos. Un ZIP con datos corruptos también falla sin iniciar escáneres;
el directorio y los archivos descargados o parcialmente extraídos se conservan.

#### Diseño pendiente: aislamiento verificable por ejecución

Este diseño es un objetivo, **no una función implementada**. Debe cubrir tanto
Linux como Windows. Trivy y OSV-Scanner operarían sin red, con bases locales
preparadas previamente; la cobertura seguiría siendo parcial y su frescura no
estaría verificada. La descarga autorizada de GitHub y Dependabot permanecerían
fuera del entorno de escaneo y conservarían sus permisos y controles actuales.
No se deben transmitir credenciales, configuraciones del worker ni acceso a
la base o al broker al entorno que analiza el contenido.

El entorno de cada ejecución necesitaría una identidad no reutilizable, entrada
de solo lectura, espacio temporal privado y límites efectivos y comprobables de
CPU, memoria, espacio y duración. Debe impedir que los procesos analizados
salgan del entorno o habiliten red. En Linux se requiere una frontera que
controle también procesos fuera del grupo; en Windows, un Job Object por sí
solo no restringe red ni acceso al sistema de archivos. Los mecanismos concretos
y sus requisitos de privilegios aún deben seleccionarse y probarse en cada
plataforma. El aislamiento debe fallar cerrado si no se puede establecer o
verificar, no volver silenciosamente al modo actual.

El escaneo de imágenes necesita una separación adicional: el entorno que
analiza contenido no puede recibir el socket ni las credenciales del daemon
Docker. Debe resolverse cómo obtener una instantánea local identificada y
limitada sin descargar imágenes ni conceder acceso al daemon al escáner.
Ni un contenedor ni un daemon Docker se consideran por sí mismos una frontera
de seguridad suficiente.

La limpieza automática solo se permitiría después de que un supervisor de
confianza confirme la terminación de todos los procesos y servicios capaces de
usar el espacio de esa identidad, incluso tras caída del worker. Si no puede
demostrarlo, debe conservar el temporal y señalarlo para revisión; la edad, el
estado del escaneo y la mera desaparición del proceso principal no bastan.
Hay que probar procesos hijos y escapados, pérdida del supervisor, reinicio y
directorios ocupados en ambas plataformas antes de habilitarla. No se ha
establecido todavía cómo garantizar estas condiciones ni se han activado los
controles descritos.

Para desarrollar y validar esa frontera se propone un laboratorio dedicado con
un host Linux y otro Windows, separados de la instalación existente. Cada uno
necesita virtualización disponible, un supervisor local de confianza y una
máquina virtual desechable por prueba; no debe compartirse el daemon Docker,
el broker, la base ni las credenciales de CicloSec con las máquinas de prueba.
Las máquinas de escaneo no deben tener red ni carpetas compartidas con el host.
El supervisor debe transferir solo entradas sintéticas y recoger salidas
limitadas mediante un canal controlado, sin ejecutar contenido del repositorio.
CPU y memoria deben limitarse desde el hipervisor y el almacenamiento temporal
mediante un disco virtual acotado. La provisión y los mecanismos concretos de
transferencia y destrucción segura todavía requieren diseño y validación.

La aceptación debe comprobar desde fuera de cada máquina la falta de red y
acceso al host, los límites configurados, la finalización de todos los procesos
al detenerla y el rechazo de limpieza cuando el supervisor o el estado de la
máquina sean inciertos. Debe incluir procesos hijos que creen otra sesión,
archivos abiertos, caída del worker o supervisor y reinicios. Para imágenes,
la extracción local y acotada mediante un componente confiable debe verificarse
por separado; el escáner no debe poder acceder al daemon. Estas pruebas no
equivalen a demostrar seguridad absoluta. Ninguna máquina ni característica
del sistema se ha instalado o configurado para este diseño.

La navegación incluye **Activos**, **Hallazgos**, **SBOM**, **Historial**,
**Informes**, **Inteligencia** y **API y MCP**. Desde el detalle de un activo o escaneo
puedes abrir el inventario o filtrar sus hallazgos. Un SBOM vacío no demuestra
que no existan dependencias. La página de inteligencia muestra la frescura y
los resultados registrados; no inicia sincronizaciones automáticamente.

La cobertura separa **Fuente modificada o ausente** e **Identidad desconocida**:
ninguna cuenta como escaneo reciente. Los escaneos históricos sin identidad
suficiente quedan como desconocidos; sus datos se conservan. Los trabajos en
cola, en curso o fallidos mantienen su estado correspondiente. Coincidir con
la referencia registrada no verifica que una rama o etiqueta móvil conserve
el mismo contenido. La API y MCP añaden `source_changed` y `source_unknown`
a los contadores de cobertura.

En el inventario SBOM se conserva la consulta de escaneos históricos. El
dashboard indica si la fuente de ese SBOM coincide con la actual, cambió o
es desconocida; la API y MCP devuelven respectivamente `source_status` como
`matched`, `changed` o `unknown`. Sin SBOM, el valor es `null`. Esta
comparación no confirma que la rama o etiqueta mantenga el mismo contenido.

Los hallazgos y sus conteos incluyen ejecuciones históricas. El dashboard
muestra la comparación de su fuente con la actual; la API y MCP la exponen
como `asset_source_status` (`matched`, `changed` o `unknown`). Una referencia
coincidente no prueba que el hallazgo siga vigente ni que se haya corregido.

Desde **Informes** o los detalles del activo o escaneo se puede generar y
descargar un informe sin ejecutar otro escaneo. Consulta los formatos, filtros,
límites y datos omitidos en [API](API.md#informes-de-escaneos); para habilitar
el acceso MCP y su auditoría, consulta [MCP](MCP.md#optional-report-generation).

Comprueba el resultado en:

- Dashboard: `/`
- Historial: `GET /api/scans/`
- Capacidad global de escaneos: `GET /api/scans/queue-status/`
- Hallazgos: `GET /api/findings/`
- SBOM normalizado: `GET /api/assets/<id>/sbom/`
- Cobertura, activos, escaneos, hallazgos y frescura: `GET /api/dashboard/`

El escaneo de repositorio usa Trivy y OSV-Scanner; Dependabot puede quedar
parcial si GitHub no está disponible o el token carece del permiso requerido.
Si alguna alerta recibida no se puede normalizar, la fuente Dependabot se
marca como no disponible y no se guardan alertas de esa respuesta; se
conservan el SBOM y los resultados válidos de las demás fuentes. Una respuesta
válida sin alertas figura como disponible con cero hallazgos.

Para preparar la aceptación real, el propietario debe acordar por separado los
activos público y privado, sus referencias o commits, la ventana de ejecución,
los destinatarios de resultados y quién revocará la credencial. Confirma que
Dependabot está habilitado para el caso elegido y autoriza explícitamente las
conexiones y los datos que puedan salir a cada destino antes de ejecutar.
Configura el token de lectura mínima solo en el entorno local autorizado; no
lo incluyas en formularios, conversaciones, evidencias ni registros.

Realiza la aceptación en un entorno dedicado, sin reutilizar el worker activo.
El modo de bases locales no impone aislamiento de red y la fase de aislamiento
verificable sigue pendiente. Si los destinos o el entorno no están autorizados,
no inicies la prueba. Registra solo estados, conteos y versiones saneados, sin
código ni token; comprueba por separado checkout y Dependabot. La huella del
ZIP no demuestra el commit efectivo. Revoca el token conforme al acuerdo y
trata los temporales retenidos como datos sensibles: no los elimines hasta
comprobar que no están en uso.

La consulta de Dependabot rechaza redirecciones y enlaces de paginación ajenos
al endpoint esperado; el rechazo también deja el resultado parcial.
La descarga del repositorio acepta la redirección inicial solo a
`codeload.github.com`, sin reenviar el token, y rechaza redirecciones
posteriores; si esto ocurre, el checkout falla.
El flujo completo sigue necesitando red para descargar el repositorio y
consultar Dependabot. Con el modo de bases locales desactivado, la
documentación de OSV-Scanner 2.7.1 indica que puede enviar a `osv.dev` nombres,
versiones, ecosistemas y huellas de archivos; la resolución de dependencias
puede consultar `deps.dev` y registros de paquetes. OSV indica que no envía
código fuente. Trivy 0.76.2 puede descargar bases desde registros OCI,
consultar Maven Central para identificar paquetes Java y contactar
`check.trivy.dev` para telemetría y comprobaciones de versión. GitHub recibe
el token en sus peticiones API; la descarga desde `codeload.github.com` no
lo reenvía. Son destinos documentados, no una medición exhaustiva del tráfico.
Consulta la [privacidad de OSV-Scanner 2.7.1](https://github.com/google/osv-scanner/blob/v2.7.1/README.md#data-sources-and-privacy),
la [conectividad de Trivy 0.76.2](https://github.com/aquasecurity/trivy/blob/v0.76.2/docs/guide/advanced/air-gap.md)
y su [documentación de telemetría](https://github.com/aquasecurity/trivy/blob/v0.76.2/docs/guide/advanced/telemetry.md).

El worker exige autorización global explícita para escanear repositorios.
`scanning.execution.repository_scanner_use_local_databases` configura OSV-Scanner
en modo `scan source --offline` y Trivy sin actualizaciones de base, consultas Maven,
comprobación de versiones ni telemetría. Hace falta haber preparado las bases
locales de antemano. CicloSec no valida su antigüedad y marca estos escaneos
como parciales. El checkout del repositorio y Dependabot aún acceden a GitHub;
no es un modo de red aislado.

La opción `scanning.execution.allow_repository_scanners_with_network` está
desactivada por defecto. Sin ella, un escaneo de repositorio falla antes del
checkout y de ejecutar los escáneres. Para habilitarla en la configuración
local, solo después de autorizar las posibles transmisiones para **todos** los
repositorios de ese worker:

```yaml
scanning:
  execution:
    allow_repository_scanners_with_network: true
```

No es un cortafuegos ni limita destinos o datos; no afecta a imágenes ni a
otras conexiones. Si falta la autorización en web, la API rechaza nuevas
solicitudes y activaciones con HTTP 403 y código
`repository_scanner_network_not_authorized`. Si falta en Beat, una
programación vencida se pausa y requiere reanudación explícita. El worker
comprueba independientemente los trabajos ya encolados y los rechaza antes del
checkout. Actualiza y configura web, Beat y todos los workers: cada proceso lee
su propia configuración y web no puede comprobar la del worker. Los procesos
ya iniciados no quedan aislados.
Si una respuesta de Trivy contiene tipos inválidos en las listas de
vulnerabilidades o secretos, se rechaza ese resultado: el escaneo de
repositorio queda parcial y conserva el SBOM y los demás hallazgos válidos.
El SBOM generado se valida antes de iniciar los escáneres opcionales o
consultar Dependabot. Si es inválido, el escaneo falla sin ejecutar esas
etapas; la propia generación del SBOM aún puede usar la red.
El historial de nuevas ejecuciones registra proveedor, propietario,
repositorio y ref originales, sin credenciales. Si al terminar la fuente ya
no coincide, el checkout y Dependabot siguen usando la configuración original
y el resultado queda parcial con un aviso en el detalle. No se detecta una
edición intermedia que se haya revertido antes de terminar.
La ref registrada puede ser móvil. Para nuevos checkout, el worker realiza una
consulta adicional a GitHub para resolverla y solicita el ZIP por el SHA
devuelto; si la resolución falla, no descarga ni analiza el repositorio. La
consulta requiere acceso de lectura al contenido del repositorio y está sujeta
a errores y límites de la API. Se registra ese SHA en
`repository_resolved_commit` y la huella de los bytes descargados en
`repository_archive_sha256`. Esto no verifica criptográficamente que el ZIP
corresponda al commit ni que el contenido extraído no haya cambiado antes del
análisis. Una descarga fallida, un checkout local o un escaneo anterior pueden
carecer de estos metadatos.
El SBOM de repositorio solicita a Trivy incluir dependencias de desarrollo en
los ecosistemas que admite. Trivy puede no identificar su alcance en el
CycloneDX; no interpretes un alcance desconocido como dependencia de
producción. Esto no modifica las opciones del escaneo de vulnerabilidades de
Trivy. Los manifiestos sin versiones resueltas pueden seguir sin generar un
inventario completo.
Si el SBOM no contiene componentes pero hay hallazgos de dependencias, el
escaneo queda parcial y muestra un diagnóstico; conserva los hallazgos y el
SBOM. Una versión informada por un escáner sin una ocurrencia del SBOM no
confirma qué versión está presente: la aplicabilidad permanece potencial o
pendiente hasta disponer de evidencia suficiente.
Un fallo al generar el SBOM requerido marca el escaneo como fallido. Un
escaneo completo con cero hallazgos no significa que el activo esté protegido
si la cobertura o la inteligencia están incompletas o atrasadas.

La importación valida CycloneDX JSON 1.2–1.7 y SPDX JSON 2.2/2.3, dentro de
los límites de 10 MiB y 100 000 componentes. Se conserva el documento original
con checksum y se normalizan identidades, versiones, alcance disponible y
relaciones. Si el campo de versión está ausente, se usa la versión del PURL;
si ambos declaran versiones distintas, se rechaza el documento. Si ninguno
aporta versión, se presenta como desconocida, igual que las relaciones que no
se pueden derivar del grafo. El campo
`scope` no equivale por sí solo a dependencia de desarrollo; los escáneres
pueden no identificar ese alcance.
No se ofrece descarga completa por UI/API/MCP. La serialización interna solo
permite el formato importado: la conversión CycloneDX↔SPDX se rechaza porque
el modelo normalizado no conserva todos los metadatos ni semánticas de origen.
Los componentes normalizados disponibles por API/MCP no sustituyen al SBOM
completo. La cobertura de ecosistemas debe leerse como identidades de paquetes
reconocidas, no como prueba de que todos los manifiestos o versiones de un
ecosistema se inventarían.

### 1.8 Sincronización de inteligencia

Beat ejecuta las tareas con sus cadencias configuradas. Para comprobar los
proveedores, consulta el panel o la respuesta de `GET /api/dashboard/`.
Un operador o superadministrador activo puede solicitar la actualización
de una fuente o de todas desde **Inteligencia**, confirmando que se contactarán
fuentes externas. La API ofrece `POST /api/intelligence/sync/` con
`{"confirm": true}` y, opcionalmente, un `provider` (`nvd`, `osv`,
`github_advisories`, `cisa_kev` o `epss`); si se omite, consulta todas.
`GET /api/intelligence/sync/` permite consultar la última solicitud manual por
proveedor. La respuesta `202` indica envío, `409` una
solicitud ya activa y `503` un estado no verificable o una entrega incierta;
comprueba los resultados individuales antes de repetir. La solicitud no
garantiza que las fuentes se actualicen ni que su cobertura sea completa.
El panel, `GET /api/dashboard/` y `get_intelligence_freshness` exponen el
fundamento, ventana temporal y estado de cobertura de cada fuente; esos datos
describen el alcance del cursor, no cobertura histórica global. EPSS identifica
explícitamente que su cobertura local de aliases no verifica el catálogo externo.
También puede habilitarse expresamente la acción en MCP; consulta [MCP.md](MCP.md).
La autorización se comprueba de nuevo antes de reservar los trabajos. Una
revocación posterior no cancela reservas ya confirmadas ni su publicación;
una auditoría transaccional registra actor, canal y resultado de cada reserva
por proveedor antes de publicar. Un fallo de auditoría impide la publicación.
Los superadministradores pueden consultar esos registros en el administrador
Django, en `/admin/intelligence/manualsyncauditentry/`; allí no pueden
editarlos ni borrarlos. No se asigna un actor a reservas anteriores a la
migración, ni se registran intentos denegados. El acceso directo a la base
puede modificar el historial; protégelo mediante permisos y copias.
La escritura y los workers de inteligencia requieren PostgreSQL; SQLite no
ofrece esta coordinación. Aplica las migraciones y actualiza web, Beat y
**todos** los workers conjuntamente antes de habilitar estas acciones. Un
estado parcial manual puede corresponder al primer lote: consulta también las
sincronizaciones posteriores. Si un envío o continuación queda sin confirmar,
investiga antes de repetir; no se libera automáticamente por antigüedad.

Los nuevos fallos de proveedor guardan un resumen general en el historial y
en el estado de la fuente, sin copiar el texto de la excepción. El resumen no
distingue causas como errores HTTP, formato o límites. Los registros históricos
no se modifican. Las tareas Celery reintentan y terminan con una excepción de
proveedor de mensaje general, sin encadenar la excepción original. Las
llamadas directas a funciones del proveedor aún propagan su error original.
Otros errores, registros, resultados de Celery y campos persistidos no se
consideran sanitizados; protégelos.
La tarea Celery de reevaluación de hallazgos también sustituye los errores de
correlación por un mensaje general y conserva el fallo; la operación revierte
su transacción. Las llamadas directas al servicio mantienen su error original.

Las entregas Celery coordinan cada proveedor mediante un bloqueo transaccional
en PostgreSQL. Las llamadas directas a funciones del proveedor o a `.run()`
no ofrecen la misma garantía ni crean la auditoría de solicitudes manuales;
no las uses simultáneamente con workers. Si se
pierde la conexión, el proceso anterior podría seguir activo aunque su
transacción ya no pueda confirmar cambios.
También puedes solicitar una sincronización manual desde una consola con el
worker activo; esta vía directa no registra actor en la auditoría anterior.
Por ejemplo:

```powershell
uv run celery -A ciclosec.project.celery:app call ciclosec.intelligence.tasks.sync_cisa_kev_task
```

Los proveedores consultan servicios externos y requieren salida de red. NVD y
GitHub tienen cobertura histórica reciente. EPSS descarga el catálogo público y
filtra localmente los CVE conocidos sin transmitir su lista; su integridad y
cobertura no están verificadas y las puntuaciones ausentes se conservan. Una
continuación puede leer otra versión diaria del catálogo. Los resultados no
representan un catálogo global completo. La reevaluación actualiza hallazgos
sobre SBOM guardados, sin volver a ejecutar escáneres.

#### Revisar y revertir equivalencias

Cuando un aviso OSV declara alias ya asociados a vulnerabilidades distintas,
CicloSec puede agruparlas sin borrar las identidades ni mover sus referencias.
La decisión registra el aviso, la ejecución, los integrantes y una instantánea
de sus alias, avisos y hallazgos. Si hay varios CVE distintos o se intenta
repetir una equivalencia previamente revertida, la importación se detiene para
revisión en lugar de fusionar automáticamente.

Con la migración aplicada, inspecciona el historial y sus dependencias:

```powershell
docker compose exec -T worker python manage.py vulnerability_merges
docker compose exec -T worker python manage.py vulnerability_merges --show 1
```

El detalle muestra como máximo 100 participantes, su número total y las
cantidades de referencias registradas y actuales. La información completa
permanece en la base de datos.

Para revertir una decisión revisada, usa su ID y proporciona operador y motivo:

```powershell
docker compose exec -T worker python manage.py vulnerability_merges --reverse 1 --operator "operador" --reason "motivo de la revision"
```

La reversión y la reevaluación de los hallazgos afectados son transaccionales.
Se rechaza si existen fusiones posteriores activas o si han cambiado las
referencias desde la instantánea, incluso si el cambio podría ser legítimo;
revisa esas dependencias antes de intervenir. No hay una opción de reversión
forzada. El nombre del operador es autodeclarado en la consola; el historial
local no sustituye un registro externo protegido contra manipulaciones.
Este comando de mantenimiento no autentica el operador mediante una cuenta
Django y no aplica los roles de UI/API: limita su ejecución a administradores
del sistema autorizados. No existe actualmente una ruta web, REST o MCP para
revertir equivalencias.

### 1.9 Prueba opcional de imágenes Docker locales

Solo usa imágenes locales de prueba y habilita el acceso al daemon de Docker
explícitamente. No montes ni expongas el socket de Docker para hacer esta
prueba desde un contenedor.

1. Descarga o construye explícitamente una imagen de prueba autorizada y
   confirma que está presente localmente:

   ```powershell
   docker image inspect nginx:1.27
   ```

2. En `config/ciclosec.yaml`, configura el permiso general y la allowlist:

   ```yaml
   scanning:
     execution:
       allow_on_demand: true

   docker:
     enabled: true
     allow_local_daemon: true
     images:
       - reference: nginx:1.27
   ```

3. Registra un activo por `POST /api/assets/`:

   ```json
   {
     "name": "nginx-prueba",
     "kind": "container_image",
     "environment": "test",
     "exposure": "unknown",
     "enabled": true
   }
   ```

4. Crea la fuente por `POST /api/container-images/`, sustituyendo `asset` por
   el ID devuelto y usando la referencia exacta de la allowlist:

   ```json
   {
     "asset": 2,
     "image_reference": "nginx:1.27"
   }
   ```

5. Solicita el análisis desde el dashboard y confirma el resultado por digest.

CicloSec exige que la imagen esté ya en el daemon local y restringe Trivy a la
fuente Docker local. La configuración concede al proceso acceso al daemon, que
es una capacidad privilegiada; desactívala al terminar la prueba.

Al cambiar la referencia de imagen o reasignar su fuente a otro activo se
eliminan el digest y la fecha anteriores. Los escaneos históricos conservan su
referencia y digest originales. Si la fuente cambia durante un escaneo, este
queda parcial con una advertencia y no asigna su digest a la fuente modificada.
Un digest anterior a esta corrección no demuestra que la referencia no haya
cambiado: vuelve a verificarlo mediante un escaneo autorizado cuando proceda.
Para instalar esta versión, sigue el procedimiento de actualización de la
sección 1.5: detén trabajos activos, aplica la migración y actualiza web y
todos los workers juntos; un worker antiguo no incorpora esta protección.

### 1.10 Pruebas y diagnóstico

Desde la raíz:

```powershell
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy src/ciclosec
uv run mkdocs build --strict
```

#### Recorrido de aceptación local aislado

La prueba optativa `tests\integration\test_local_browser_journey.py` registra
una imagen sintética, solicita un escaneo real desde el navegador y comprueba
el SBOM, permisos y siete formatos por dashboard, API y MCP. Acepta tanto un
resultado completo como uno parcial explícito: **no demuestra cobertura de
vulnerabilidades**. Las pruebas de cola y recuperación se ejecutan por
separado con `test_scan_worker_restart.py`.

Usa exclusivamente un proyecto Compose desechable y cuentas sintéticas, con
Docker local, Node, Playwright para Node y Chromium ya disponibles. La
construcción de la aplicación puede descargar dependencias y escáneres
oficiales; requiere autorización de red. El escaneo usa una red interna y no
debe consultar proveedores. El socket Docker concede acceso privilegiado al
daemon: ejecuta esta prueba solo en un entorno local confiable. No uses
credenciales ni activos reales. La prueba crea datos y no los elimina; cada
ejecución necesita una base aislada nueva.

Ejemplo PowerShell desde la raíz, eligiendo un puerto loopback libre:

```powershell
docker info | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Docker no está disponible" }
$fixture = (Resolve-Path "tests\fixtures\local_acceptance").Path
$id = [guid]::NewGuid().ToString("N")
$project = "ciclosec-l4-$id"
$env:CICLOSEC_TEST_APP_IMAGE = "ciclosec:l4-$id"
$env:CICLOSEC_TEST_CONFIG_PATH = "$fixture\config.yaml"
$env:CICLOSEC_TEST_WEB_PORT = "38493"
$env:POSTGRES_DB = "ciclosec_acceptance"
$env:POSTGRES_USER = "ciclosec_acceptance"
$env:POSTGRES_PASSWORD = "synthetic_acceptance_test_only"
$env:CICLOSEC_DJANGO_SECRET_KEY = "synthetic_acceptance_key_test_only"
$composeArgs = @(
  "compose", "--project-name", $project, "--env-file", "$fixture\docker.env.example",
  "-f", "docker-compose.yml", "-f", "$fixture\compose.override.yaml", "--profile", "app"
)
$image = "ciclosec-l4-fixture:901da1fd"
docker image inspect $image 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) { throw "La etiqueta de prueba ya existe; no sobrescribir" }
docker build --network none --tag $image $fixture
if ($LASTEXITCODE -ne 0) { throw "No se pudo construir la imagen sintética" }
docker @composeArgs up -d --build --wait --wait-timeout 180
if ($LASTEXITCODE -ne 0) { throw "No se pudo iniciar el proyecto aislado" }
docker @composeArgs exec -T web python manage.py shell -c "from django.contrib.auth import get_user_model; U=get_user_model(); U.objects.create_superuser(username='l4-admin', password='synthetic-l4-test-only'); U.objects.create_user(username='l4-reader', password='synthetic-l4-test-only')"
if ($LASTEXITCODE -ne 0) { throw "No se pudieron crear las cuentas sintéticas" }

$env:PYTHON_DOTENV_DISABLED = "1"
$env:CICLOSEC_CONFIG_PATH = (Resolve-Path "config\ciclosec.yaml.example").Path
$env:CICLOSEC_DATABASE_URL = "sqlite:///:memory:"
$env:CICLOSEC_REDIS_URL = "redis://127.0.0.1:1/0"
$env:CICLOSEC_TEST_LOCAL_JOURNEY = "1"
$env:CICLOSEC_TEST_LOCAL_URL = "http://127.0.0.1:$($env:CICLOSEC_TEST_WEB_PORT)"
$env:CICLOSEC_TEST_LOCAL_IMAGE = $image
$env:CICLOSEC_TEST_LOCAL_IMAGE_ID = docker image inspect $image --format '{{.Id}}'
if ($LASTEXITCODE -ne 0) { throw "No se pudo inspeccionar la imagen sintética" }
$env:CICLOSEC_TEST_LOCAL_ADMIN = "l4-admin"
$env:CICLOSEC_TEST_LOCAL_ADMIN_PASSWORD = "synthetic-l4-test-only"
$env:CICLOSEC_TEST_LOCAL_READER = "l4-reader"
$env:CICLOSEC_TEST_LOCAL_READER_PASSWORD = "synthetic-l4-test-only"
$env:CICLOSEC_TEST_LOCAL_WEB_CONTAINER = "$project-web-1"
uv run --no-sync pytest tests\integration\test_local_browser_journey.py -q
```

Node debe poder resolver el módulo `playwright`; si se instaló fuera del
proyecto, configura `NODE_PATH` para esa instalación. Opcionalmente,
`CICLOSEC_TEST_CHROMIUM_PATH` selecciona un Chromium existente. La prueba
verifica antes de escanear que la URL es loopback, el daemon Docker es local,
el contenedor web pertenece al proyecto de prueba, el worker usa únicamente
redes internas y tanto el host como el worker ven el ID exacto de la imagen.
Estas comprobaciones no sustituyen el aislamiento ni la autorización del
entorno. El override requiere una versión de Compose compatible con `!reset`
y `!override`.

Al terminar, comprueba los trabajos activos y reservados y la cola con los
comandos siguientes. Solo si están vacíos y el proyecto y las etiquetas son
los creados por esta prueba, elimina sus recursos; `down --volumes` borra
todos los datos de ese proyecto:

```powershell
docker @composeArgs exec -T worker celery -A ciclosec.project.celery:app inspect active
docker @composeArgs exec -T worker celery -A ciclosec.project.celery:app inspect reserved
docker @composeArgs exec -T redis redis-cli LLEN celery
docker @composeArgs down --volumes
docker image rm $env:CICLOSEC_TEST_APP_IMAGE $image
```

Problemas habituales:

- **GitHub indica HTTP 404 al descargar el repositorio:** comprueba el
  repositorio, la ref y el acceso del token. GitHub también puede responder
  404 cuando oculta un repositorio privado; el código no identifica por sí
  solo cuál de estas causas se produjo.
- **GitHub indica un posible límite de API:** espera y revisa los límites de
  la cuenta antes de solicitar otra operación. No se reintenta automáticamente.
- **Dependabot indica HTTP 403:** comprueba por separado que las alertas estén
  habilitadas y que el token tenga acceso; el código no confirma la causa. Si
  el análisis del repositorio terminó, se conserva como parcial con su SBOM.
- **No se lee `config/ciclosec.yaml`:** copia el ejemplo y comprueba
  `CICLOSEC_CONFIG_PATH` si usas una ruta distinta.
- **Error al conectar a PostgreSQL/Redis:** revisa `docker compose ps`, la
  salud de los servicios y las URLs/puertos en `.env`.
- **El scan permanece en cola:** confirma que Celery worker está conectado al
  mismo Redis y que tiene Trivy y OSV-Scanner en su `PATH`.
- **GitHub responde 401/403:** revisa el nombre de variable configurado y los
  permisos del token en el repositorio; no copies el token a los logs o al
  ticket.
- **Imagen no encontrada:** la imagen debe existir localmente y la referencia
  debe coincidir exactamente con `docker.images`.

## 2. Producción en Linux con Docker Compose

### 2.1 Estado actual: todavía no desplegar públicamente

El repositorio **no incluye todavía un despliegue de aplicación listo para
producción**:

- `Dockerfile` y el perfil Compose `app` son solo para desarrollo local:
  usan Uvicorn para el servicio ASGI local y no incluyen proxy TLS ni una
  configuración de servidor preparada para producción.
- El perfil `scheduler` ejecuta Beat localmente; no es una configuración de
  producción con límites, cierre ordenado ni supervisión.
- Django fija `ALLOWED_HOSTS` en `localhost` y `127.0.0.1`; no hay configuración
  de hosts de producción, `CSRF_TRUSTED_ORIGINS`, cookies seguras, HSTS ni
  directorio/flujo de publicación de estáticos.
- La autenticación es la de Django; no hay alta pública, MFA ni limitación de
  intentos integrada.
- No se ha implementado ni validado un procedimiento de backup/restauración
  de producción.

`application.environment: production` desactiva `DEBUG`, pero **no resuelve
estos bloqueos**. La configuración local es solo para desarrollo. No expongas el servidor
de desarrollo, PostgreSQL, Redis o el daemon Docker a Internet.

### 2.2 Pasos requeridos antes de un despliegue

1. **Preparar la aplicación para producción.** Crear una imagen endurecida
   distinta de la imagen local y configurar un servidor ASGI. Mantener versiones
   controladas de Trivy/OSV-Scanner. Separar servicios `web`, `worker` y una
   única instancia `beat`, con
   healthchecks, límites de recursos, cierre ordenado y logs operativos
   redactados.
2. **Completar la configuración de Django.** Hacer configurables y validables
   `ALLOWED_HOSTS` y los orígenes CSRF; habilitar cookies seguras y políticas
   HTTPS detrás de un proxy confiable; servir estáticos de forma explícita.
   Revisar `python manage.py check --deploy` y resolver sus avisos antes de
   publicar.
3. **Diseñar el Compose de producción.** Mantener PostgreSQL y Redis en una red
   interna, sin puertos publicados al host. Publicar solo el proxy inverso
   HTTPS (80 únicamente para redirección, si se decide). No reutilizar el
   Compose local sin revisar redes, volúmenes, imágenes, puertos y permisos.
4. **Restringir acceso y secretos.** Poner la aplicación detrás de VPN,
   allowlist de red o un mecanismo de identidad aprobado para usuarios
   internos. Provisionar `CICLOSEC_DJANGO_SECRET_KEY`, credenciales de DB/Redis
   y tokens GitHub fuera del repositorio, con acceso mínimo y rotación. Un
   archivo de variables local no debe quedar dentro de la imagen ni bajo
   control de versiones.
5. **Aislar los workers.** Aplicar límites de CPU/memoria/tiempo, espacio
   temporal y egress permitido a los escaneos. No montar el socket Docker del
   host por conveniencia: su acceso equivale a privilegios elevados. Definir
   un modelo explícito y aprobado antes de escanear imágenes en producción.
6. **Definir continuidad operativa.** Establecer retención y capacidad para
   SBOM/base de datos, copias cifradas de PostgreSQL, monitorización de colas y
   sincronizaciones, alertas, actualización de imágenes y restauraciones
   ensayadas. No considerar un backup válido hasta probar su restauración.
7. **Validar un entorno de staging.** Usar datos/secretos de staging,
   `DEBUG=False`, dominio de prueba y TLS; migrar con una única tarea
   controlada, ejecutar un recorrido de activo autorizado → scan → SBOM →
   hallazgo → reevaluación y ensayar backup/restore y rollback.
8. **Aprobar la salida a producción.** Confirmar controles de red/autenticación,
   `check --deploy`, migraciones, healthchecks, límites de escaneo, registros
   sin secretos, restauración probada y responsables operativos. Hasta completar
   estos criterios, el destino admisible es local o un staging aislado, no una
   instalación pública.

Cuando la imagen y el Compose de aplicación existan, documenta sus comandos
reales de build, migración y rollout aquí; no copies comandos de desarrollo
como procedimiento de producción.

## 3. Pendientes conocidos

- La aceptación end-to-end con GitHub privado y Dependabot sigue pendiente.
  Selecciona un repositorio autorizado y configura el token localmente.
- La cobertura histórica/global de NVD/GitHub y la cobertura global de EPSS
  son parciales.
- La fase de despliegue/operación de producción aún no está implementada ni
  validada.
