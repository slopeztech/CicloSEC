# Adaptador Spectral local

`validate_openapi(content: bytes) -> None` valida UTF-8 JSON/YAML antes de guardar;
`scan_openapi(content, timeout_seconds=...) -> SpectralResult` repite esa validación.
Ambos lanzan `SpectralError` sin incluir el contenido. `MAX_OPENAPI_BYTES` es 1 MiB;
también se limitan profundidad, eventos y tamaño normalizado. Solo se aceptan OpenAPI
3.0/3.1 y Swagger 2.0. Se rechazan claves duplicadas, anclas/alias, etiquetas YAML
explícitas, valores no JSON y referencias salvo fragmentos JSON Pointer internos.
Se rechazan también directivas de resolución de esquemas (`$id`, `$schema`,
`$dynamicRef`, `$recursiveRef`, `$anchor` y `id` textual); los fragmentos
porcentualmente codificados no se aceptan. Es una validación de seguridad, no una
validación completa de conformidad OpenAPI.

El integrador debe autorizar explícitamente el acceso al daemon antes de llamar a
`scan_openapi`; el adaptador no decide esa autorización. Solo Linux está soportado.
No se ejecutan analizadores en el host, se recibe únicamente contenido en memoria y
se copia un JSON normalizado mediante stdin a un volumen Docker anónimo. No hay
bind mounts, red, capacidades ni privilegios; ambos contenedores tienen usuario
no root, raíz de solo lectura y límites de memoria, CPU y procesos. El analizador
monta el volumen de solo lectura; se eliminan contenedores y volumen al finalizar.
Una interrupción abrupta del proceso o fallo del daemon puede impedir la limpieza y
requiere revisión administrativa. El contexto Docker y su daemon son confiables.

Construcción manual previa, desde la raíz del repositorio:

```
docker build -t ciclosec-spectral:6.15.0-offline-v1 tools\spectral
```

La imagen fija la base por digest y Spectral y sus dependencias mediante npm lock.
La etiqueta de perfil identifica la imagen esperada, no autentica su procedencia:
debe construirla un administrador de confianza. No se hace pull ni build al escanear.
El ruleset incluido es fijo y deliberadamente reducido: comprueba información
básica y `paths`; no es el conjunto completo de reglas de Spectral ni una auditoría
de seguridad exhaustiva. No se aceptan reglas ni runners aportados por el usuario.

`SpectralResult` contiene `version` y `findings`; cada hallazgo solo tiene `rule`,
`severity`, `location` y `title` genérico. `location` contiene línea y columna de
inicio y final, base cero, **en el JSON normalizado**, no en el fichero original.
Se descartan mensajes, rutas semánticas, nombres y stderr. La salida se limita a
1 MiB y 1000 hallazgos; resultados desconocidos o incompletos fallan de forma cerrada.
El tiempo permitido es de 1 a 600 segundos, más tiempo acotado para Docker y limpieza.
