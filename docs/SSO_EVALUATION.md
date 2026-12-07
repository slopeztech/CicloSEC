# Evaluación de OIDC y LDAP

## Alcance y estado observado

La aplicación usa el flujo de sesión de Django: `AuthenticationMiddleware`,
vistas de inicio/cierre de sesión y autenticación local. No hay un
`AUTHENTICATION_BACKENDS` propio, cliente OIDC/LDAP ni configuración de
proveedores en el proyecto. El acceso por grupos y los permisos por proyecto
ya existen, pero no se sincronizan con un directorio externo. Véanse
[`project/settings.py`](../src/ciclosec/project/settings.py),
[`web/urls.py`](../src/ciclosec/web/urls.py) y
[`assets/access.py`](../src/ciclosec/assets/access.py).

## Resultado de la evaluación

| Opción | Encaje | Riesgos/condiciones |
| --- | --- | --- |
| OIDC | Recomendado como primera integración para un despliegue nuevo o federado. | Usar una biblioteca Django mantenida; flujo Authorization Code con PKCE; validar emisor, audiencia, `state`, `nonce`, firma y caducidad; identificar usuarios por `(issuer, sub)`, nunca solo por correo. |
| LDAP | Alternativa solo si el directorio corporativo no ofrece federación OIDC. | Exigir LDAPS y validar el certificado; bind de servicio de solo lectura; limitar bases de búsqueda y grupos; no almacenar ni registrar contraseñas de usuarios. |
| Ambos | No recomendado para la primera entrega. | Duplica resolución de identidad, mapeo de grupos y procedimientos de revocación sin una necesidad confirmada. |

El mapeo debe ser explícito y de mínimo privilegio. Solo grupos configurados
pueden conceder roles o `ProjectGroupGrant`; una afirmación desconocida o un
proveedor no disponible no concede acceso. Los cambios de grupos y la
desactivación externa deben reflejarse antes de la siguiente autorización.
No se deben mapear claims de administrador de forma implícita.

Se recomienda conservar una cuenta local de emergencia, separada de las
cuentas federadas, con acceso restringido por red, credenciales rotadas,
monitorización y un procedimiento de uso auditado. La autenticación local no se
debe deshabilitar hasta probar login, logout, expiración y recuperación con el
proveedor real.

La revocación requiere invalidar la sesión local además de cerrar la sesión
del proveedor. Desactivar un usuario debe impedir nuevas autorizaciones; la
revocación de grupos debe retirar los permisos derivados, sin depender de un
token o una sesión ya emitidos.

## Matriz de simulación para la futura integración

El repositorio todavía no contiene un cliente OIDC ni LDAP; por ello no se
afirma haber ejecutado pruebas de protocolo contra servidores simulados. Esta
matriz es el gate de aceptación de la integración, no evidencia de una
integración ya implementada.

| Escenario | Resultado requerido |
| --- | --- |
| OIDC: login válido y usuario con grupos permitidos | Sesión local asociada al `(issuer, sub)` esperado y permisos mínimos explícitos. |
| OIDC: `issuer`, audiencia, firma, `state` o `nonce` incorrectos; token caducado | Rechazo sin crear sesión ni conceder permisos. |
| OIDC: usuario o grupo desactivado/revocado | Acceso denegado en la siguiente autorización y sesiones locales invalidadas según la política aprobada. |
| LDAP: certificado inválido, usuario desactivado o servidor no disponible | Fallo cerrado; no se registra la contraseña ni se otorga acceso por caché indefinida. |
| LDAP: usuario en grupo permitido/no permitido | Mapeo exacto de grupos configurados; ningún privilegio administrativo implícito. |
| Cuenta local de emergencia | Login y revocación probados de forma independiente del IdP, con evento auditable. |

**Decisión F12:** adoptar OIDC como dirección preferida y mantener LDAP como
alternativa condicionada a una necesidad corporativa. No se añade backend ni
dependencia en esta fase: faltan el IdP, sus claims/grupos autorizados, la
política de alta de usuarios y la política operativa de emergencia. Estos
valores deben acordarse antes de implementar o habilitar SSO.
