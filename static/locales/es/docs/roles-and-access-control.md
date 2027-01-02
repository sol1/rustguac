---
source_sha256: 4fdf86be51b49d6d7f98e7d82f79922104f0973e638af0e5295bca8a836ad613
---

# Roles y control de acceso

## Roles y permisos

Cada comprobación en el servidor pide un **permiso**, y un rol es un conjunto de permisos con nombre. Hay cuatro roles integrados, y cada uno concede todo lo que concede el inferior:

| Rol | Añade | Descripción |
|------|------|-------------|
| **viewer** | `docs.view` | Leer la documentación. Puede iniciar sesión, pero no puede abrir Conexiones. |
| **operator** | `connections.connect`, `credentials.self` | Abrir Conexiones y conectarse a entradas de las carpetas a las que tiene acceso, y guardar sus propias variables de credenciales. |
| **poweruser** | `connections.adhoc`, `recordings.view`, `reports.view`, `tokens.self` | Conexiones ad hoc (**Conectar a un host**), grabaciones de sus propias sesiones, informes y sus propios tokens de API. |
| **admin** | todos los permisos | Todo, incluido cualquier permiso añadido en una versión posterior. |

Los permisos y lo que permiten:

| Permiso | Permite |
|---|---|
| `connections.connect` | Ver carpetas y entradas en Conexiones, conectarse a ellas, y listar y finalizar tus propias sesiones y contenedores VDI |
| `credentials.self` | Guardar tus propias variables de credenciales |
| `connections.adhoc` | Sesiones ad hoc a cualquier host, enlaces `/api/connect` ad hoc y la comprobación de la clave de host SSH que usan |
| `recordings.view` | Listar y reproducir grabaciones de tus propias sesiones (las de todos si además tienes `sessions.view_all`), y listar registros de terminal |
| `reports.view` | Informes |
| `tokens.self` | Crear y revocar tus propios tokens de API |
| `connections.edit` | Crear, editar, mover, copiar y eliminar entradas y carpetas, y las credenciales predeterminadas de las carpetas. Ve todas las carpetas y se conecta a ellas |
| `folders.manage_access` | Cambiar quién puede abrir una carpeta (quien tenga este permiso puede darse acceso a cualquier carpeta) |
| `connections.unrestricted` | Las sesiones ad hoc y por enlace omiten la [política ad hoc](api.md#post-apisessions) |
| `sessions.view_all` | Ver, obtener la miniatura y finalizar la sesión de cualquiera. Con `recordings.view`, también listar y reproducir las grabaciones de cualquiera |
| `sessions.shadow` | Controlar la sesión de otra persona y ver sus enlaces de compartición |
| `recordings.delete` | Eliminar grabaciones |
| `admin.users` | Gestionar usuarios y los tokens de API emitidos para ellos. Crear un token para alguien te permite actuar como esa persona (ver más abajo), así que concédelo solo a quien confiarías para iniciar sesión como cualquier usuario que no tenga más permisos que él |
| `admin.roles` | Asignar roles a los usuarios y ver las asignaciones de grupo a rol (cambiarlas requiere todos los permisos) |
| `admin.audit` | Registros de auditoría |
| `admin.system` | Estado detallado del sistema |
| `docs.view` | Documentación |

`GET /api/me` devuelve los `roles` y `permissions` de quien hace la llamada.

### Roles personalizados

Los administradores pueden crear sus propios roles a partir de estos permisos: **Admin > Roles**, la API o la CLI. Un rol personalizado se puede asignar a usuarios, asociar a grupos OIDC y usar para limitar tokens de API, igual que uno integrado. La sección Roles ofrece dos puntos de partida, ambos editables antes de guardar:

| Plantilla | Permisos | Para |
|---|---|---|
| Editor de conexiones | `connections.connect`, `connections.edit`, `credentials.self`, `docs.view` | Gestionar las conexiones de todo el sitio, sin configuración de acceso a carpetas, informes, grabaciones ni administración. Consulta la nota de abajo sobre lo que un editor puede alcanzar |
| Solo conectar | `connections.connect` | Personal externo que solo ve las carpetas que se le asignan y se conecta. Las entradas que usa necesitan credenciales almacenadas o solicitadas, ya que no puede guardar las suyas. |

`connections.edit` es un permiso delicado: un editor no puede leer las contraseñas y claves almacenadas, pero decide adónde se conectan las entradas. Las credenciales predeterminadas de una carpeta se prestan a cualquier entrada de la carpeta que no tenga credenciales propias, incluida una que cree un editor, y una entrada que usa [variables de credenciales](credential-variables.md) envía los valores de cada usuario que se conecta al host que nombra. Un editor que apunta una entrada a un host suyo los recibe. Los secretos almacenados de una entrada no se llevan a un destino nuevo: una actualización hecha por cualquiera que no sea un admin completo y que cambia adónde se conecta una entrada descarta los secretos que omite (consulta [`PUT .../entries/:entry`](api.md#put-apiaddressbookfoldersscopefolderentriesentry-admin)). Las listas de redes permitidas siguen aplicándose a los destinos de las entradas, y la propia dirección de rustguac se rechaza en todas partes. Da `connections.edit` solo a personas a las que confiarías las credenciales que usan las carpetas.

Reglas que mantienen esto seguro:

- **Nadie puede conceder lo que no tiene.** Se rechaza un rol, una asignación de rol, una asignación de grupo o un límite de token si concedería un permiso que no tiene quien hace el cambio.
- **Nadie cambia su propio rol**, ni edita o elimina un rol que esté usando.
- **Nadie desactiva, activa, elimina, fuerza el cierre de sesión ni cambia el rol de un usuario que tenga más permisos que él**, ni crea, lista o revoca los tokens de API de ese usuario. En un cambio de rol también cuenta el rol propio del usuario, incluso mientras una asignación de grupo lo sustituye: vuelve a aplicarse cuando la asignación deja de aplicarse.
- **La imagen y el entorno de una entrada VDI son cosa de un admin completo.** La imagen es lo que se ejecuta en el escritorio, y `container_env` entra en un contenedor cuyo entrypoint se ejecuta como root (basta `BASH_ENV` para ejecutar un comando ahí), con el directorio personal de cada usuario montado. Así que establecer o cambiar el `container_image` o el `container_env` de una entrada (al crearla o actualizarla, en el host o en cualquier protocolo VDI) requiere todos los permisos; cualquier otro, incluido un editor de conexiones, recibe `403` y no se escribe nada. Volver a guardar una entrada con ambos sin cambios, o quitarlos, funciona para cualquier editor. Con `PUT ...?move=true`, un cuerpo que establezca cualquiera de los dos requiere un admin completo, porque la entrada almacenada solo se encuentra con el traslado.
- **Las asignaciones de grupo son política del sitio: solo un admin completo las cambia.** Crear, cambiar o eliminar una asignación de grupo a rol requiere todos los permisos (un usuario admin, o una clave de API de admin sin rol). Una asignación sustituye el rol propio de todos los miembros de su grupo, incluidas las personas que se unan más tarde y los usuarios cuyos grupos aún no están registrados (alguien añadido antes de su primer inicio de sesión), así que no se puede saber a quién afecta en el momento de crearla. Cualquiera con `admin.roles` puede seguir viendo las asignaciones: la página de administración se las muestra en solo lectura a cualquier otra persona, y un rol que usa una asignación lo tiene que trasladar y eliminar un admin completo.
- **Nadie cambia un rol personalizado de forma que cambie los permisos de un usuario que tenga más permisos que él, o que pasaría a tener más.** Una edición de rol llega a todos los que lo tienen, así que cambiar o eliminar un rol personalizado (incluido trasladar a sus titulares a otro rol) se rechaza cuando algún usuario afectado tiene, o acabaría teniendo, un permiso que le falta a quien hace el cambio. Un usuario tiene un rol directamente o a través de una asignación de grupo (según su último inicio de sesión), y el propietario de un token de API limitado a un rol cuenta como titular de ese rol. Cambiar o eliminar un rol personalizado también se rechaza cuando concede actualmente un permiso que esa persona no tiene. El rechazo indica cuántos usuarios se ven afectados, y solo los nombra a quien puede gestionar usuarios (`admin.users`). Los administradores, que tienen todos los permisos, no están limitados por esto.
- **Un token creado para otra persona solo funciona mientras su creador tenga todos los permisos que tiene ese usuario.** Un token actúa como su propietario: sus credenciales, sesiones y acceso a carpetas van con él, y un límite en sus permisos no lo restringe. Por eso quien lo crea debe tener todo lo que tiene el propietario, algo que se comprueba al crear el token y de nuevo cada vez que se usa. Si el propietario obtiene más tarde un permiso que el creador no tiene (un rol nuevo, o un grupo OIDC asociado a uno), o el creador se desactiva o se elimina (para una clave de API de admin: desactivada, caducada o eliminada), el token deja de funcionar. Un creador eliminado y creado de nuevo con el mismo correo electrónico es una cuenta nueva y no cuenta. La lista de tokens de usuario de la administración muestra quién creó cada token en **Creado por**, y marca como **rechazado** uno que haya dejado de funcionar por este motivo (`minted_by` y `maker_ok` en `GET /api/admin/user-tokens`).
- **`admin.users` puede actuar como cualquiera que no tenga más permisos que su titular.** Un token creado para un usuario lleva su identidad: sus credenciales almacenadas, sus sesiones y las carpetas abiertas a su correo electrónico o a sus grupos, incluso las que el creador no puede ver. Para eso sirven los tokens para otros usuarios (automatización y cuentas de servicio que actúan como un usuario concreto), así que trata `admin.users` como la capacidad de iniciar sesión como cualquiera de esos usuarios. El registro de auditoría de tokens registra quién creó cada token y para quién.
- **El límite de un token sigue a su rol.** Editar un rol personalizado usado como `max_role` de un token, o eliminarlo y trasladar sus tokens a otro rol, cambia de inmediato lo que esos tokens pueden hacer.
- **Dar de baja a alguien en el proveedor de identidad no llega a rustguac por sí solo.** Sus pertenencias a grupos se leen al iniciar sesión, así que sus tokens de API conservan los grupos de su último inicio de sesión. Cuando alguien se va, desactívalo o elimínalo en rustguac, lo que detiene sus inicios de sesión y sus tokens de inmediato.
- **Un token no puede crear otro token**, ni para su propietario ni para nadie más. Los tokens se crean desde un inicio de sesión (o, para otros usuarios, con una clave de API de admin); una petición hecha con un token de API de usuario a `POST /api/me/tokens` o `POST /api/admin/user-tokens` se rechaza, de modo que un token filtrado no puede dejar otros tokens atrás cuando se revoca.
- **Se conserva la última forma de gestionar roles.** Se rechaza un cambio que dejaría sin ninguna clave de API de admin activa con `admin.roles` (una clave sin rol lo tiene) y sin ningún usuario activo con `admin.roles`.
- **Los roles integrados no se pueden cambiar**, y sus nombres (en mayúsculas o minúsculas) no se pueden usar para roles personalizados.
- **Un rol en uso no se puede eliminar sin más.** Sus usuarios, asignaciones de grupo, límites de token y claves de API de admin tienen que pasar antes a otro rol (la página de administración lo ofrece; la CLI tiene `--reassign-to`). El rol definido como `[oidc] default_role` no se puede eliminar.
- **Los permisos nuevos están desactivados para los roles personalizados.** Un permiso añadido en una versión posterior no se concede a ningún rol personalizado hasta que un admin lo añade. `admin` recibe todos los permisos automáticamente.

Los nombres de rol son letras minúsculas, dígitos, `-` y `_`, y no se pueden cambiar después de crearlos; el nombre visible sí.

### Ver lo que alguien puede hacer

**Admin > Usuarios > acceso** muestra el rol propio de un usuario, qué asignaciones de grupo se le aplican (con sus grupos según su último inicio de sesión), los roles en vigor y qué rol concede cada permiso. Lo mismo está disponible como `GET /api/users/{email}/access` y `rustguac show-user --email ...`.


## Vías de autenticación

rustguac admite tres métodos de autenticación, que se prueban en este orden: clave de API de admin, token de API de usuario, cookie de sesión OIDC.

### Administradores con clave de API

Una clave de API tiene todos los permisos salvo que se le asigne un rol con `--role`, en cuyo caso solo tiene los permisos de ese rol (integrado o personalizado). Las claves creadas antes de la 1.14.3 no tienen rol y conservan el acceso completo de admin. Las claves de API están pensadas para automatización, CI/CD y administración del sistema.

```bash
# Crear un administrador con clave de API
rustguac add-admin --name automation

# Una clave para un script de informes que solo puede leer informes
rustguac add-role --name report-reader --perm reports.view
rustguac add-admin --name reports --role report-reader

# Con restricciones de IP y caducidad
rustguac add-admin --name ci-bot \
  --allowed-ips "10.0.0.0/8,192.168.1.0/24" \
  --expires "2026-12-31T00:00:00Z"
```

`--if-none` crea el administrador solo cuando todavía no existe ninguna cuenta de administrador y, en caso contrario, termina correctamente sin crear nada. Está pensado para el aprovisionamiento en el primer arranque, como el entrypoint de un contenedor, y funciona dondequiera que apunte `db_path`:

```bash
rustguac add-admin --name docker-admin --if-none
```

`--key-file` usa una clave que ya tienes en lugar de generar una, de modo que un backend y rustguac pueden compartir una clave de un almacén de secretos, como un secreto montado de Docker o Kubernetes. La clave necesita al menos 32 caracteres ASCII visibles sin espacios, y no se muestra. Usa una aleatoria:

```bash
openssl rand -hex 32 > rustguac-api-key
rustguac add-admin --name backend --role poweruser --key-file rustguac-api-key
```

### Tokens de API de usuario

Los tokens de API de usuario se autentican como el usuario OIDC propietario del token, con un rol efectivo limitado por el `max_role` del token. Los tokens usan la misma cabecera `Authorization: Bearer <token>` que las claves de API de admin: rustguac prueba primero las claves de admin y luego los tokens de usuario. Consulta [Tokens de API de usuario](#user-api-tokens) más abajo para más detalles.

### Usuarios OIDC

A los usuarios OIDC se les asigna un rol mediante tres mecanismos (por orden de precedencia):

1. **Asignaciones de grupo a rol**: los grupos coincidentes conceden la unión de los permisos de todos los roles asignados, y sustituyen el rol directo del usuario mientras coincidan. La pertenencia a grupos se registra al iniciar sesión; las asignaciones vigentes se evalúan en cada petición. Un rol asignado nunca se guarda como rol propio del usuario, así que termina cuando la asignación deja de coincidir.
2. **Asignación manual de rol**: los administradores pueden definir el rol propio de un usuario mediante la CLI, la API o la página de administración. Se aplica siempre que no coincida ninguna asignación, y los inicios de sesión no lo cambian (salvo que `sync_role_on_login` esté activado, ver más abajo).
3. **Rol predeterminado**: los usuarios nuevos reciben como rol propio el `default_role` de la configuración OIDC en su primer inicio de sesión (predeterminado: `operator`).

#### Roles gestionados por SSO

Las asignaciones de grupo siempre conceden la unión de los permisos de todos los roles
coincidentes, y sustituyen el rol directo propio del usuario. Sin asignaciones coincidentes, se aplica el
rol directo. De forma predeterminada, un usuario sin coincidencias conserva ese rol y `default_role` se aplica
solo al crear una cuenta.

Para restablecer al valor predeterminado configurado el rol directo de los usuarios sin coincidencias al iniciar sesión:

```toml
[oidc]
# Se omiten los demás ajustes del proveedor.
default_role = "operator"
sync_role_on_login = true
```

La sincronización solo añade ese restablecimiento cuando no coincide ninguna asignación de grupo, incluso para
usuarios existentes con roles asignados manualmente. Los grupos coincidentes siguen concediendo
todos sus roles asignados, sea cual sea el ajuste de sincronización. Por ejemplo, un usuario asignado
a la vez a un rol de soporte y a un rol de auditoría recibe ambos conjuntos de permisos.
El rol directo, incluido `default_role`, no es un mínimo ni una concesión adicional
mientras coincida alguna asignación. Esto también se aplica a los usuarios aprovisionados de antemano con
`auto_create_users = false`; las cuentas desactivadas y las comprobaciones de identidad siguen impidiendo el inicio de sesión.

La sincronización requiere que el claim de grupos configurado esté presente en el
ID token validado. Un claim ausente o inutilizable conserva el rol almacenado y registra una advertencia;
un array vacío explícito sincroniza al valor predeterminado. Si aparece esa advertencia, revisa la asignación de claims
del proveedor y los ajustes de exceso de grupos (group overage).

Por ejemplo, asignar `remote-admins` a `admin` promociona a sus miembros al iniciar sesión. Quitar
esa pertenencia los devuelve a `operator` en el siguiente inicio de sesión si no coincide ninguna otra
asignación. Cambiar el valor predeterminado también actualiza a los usuarios existentes sin coincidencias en su siguiente
inicio de sesión. Si restablecer el rol propio de un usuario eliminaría el último acceso de usuario con `admin.roles`
y no queda ninguna clave de API de admin utilizable, rustguac conserva el rol propio de ese usuario
y registra una advertencia. Los roles personalizados con `admin.roles` también cuentan como administradores de roles.
Esta salvaguarda solo cubre el restablecimiento del rol propio: un rol que procede de
una asignación de grupo termina cuando el usuario deja el grupo, sea cual sea el ajuste, así que conserva
una clave de API de admin o un admin asignado directamente para la recuperación. Lo mismo ocurre al
renombrar el grupo o el claim de grupos en el proveedor de identidad: si todos los titulares
de `admin.roles` lo obtienen mediante una asignación, nadie lo conserva.

Sin sincronización, el mismo usuario vuelve en su siguiente inicio de sesión a su propio
rol: `default_role` para una cuenta creada al iniciar sesión, o el que haya definido un admin.

`default_role` debe nombrar un rol integrado o personalizado existente. Un nombre desconocido
impide que el servidor arranque, también cuando `sync_role_on_login` es false.

Los errores al consultar o guardar el rol rechazan el inicio de sesión en lugar de emitir una sesión
con privilegios obsoletos. La sincronización se ejecuta en un inicio de sesión OIDC nuevo, no en cada
petición ni en cada renovación de token. No consulta periódicamente al proveedor de identidad ni termina
las sesiones de escritorio remoto existentes; los cambios de pertenencia no son una revocación inmediata.
Los administradores locales con clave de API no se ven afectados.

#### Solo los usuarios que hayas añadido

Con `auto_create_users = false` en `[oidc]`, rustguac no crea cuentas al iniciar sesión: primero hay que añadir al usuario con `rustguac add-user --email <email> --role <role>`, `POST /api/users` o **Añadir usuario** en la página de administración. Cualquier otra persona que se autentique en el proveedor de identidad vuelve a la página de inicio de sesión con "No tienes una cuenta aquí". De forma predeterminada se conserva el rol que eligió el admin, pero las asignaciones de grupo a rol siguen aplicándose. Con la sincronización de roles activada, los usuarios aprovisionados de antemano sin coincidencias también reciben `default_role`, con la salvaguarda del último administrador.

```bash
rustguac add-user --email jsmith@example.com --role operator --name "J Smith"
```

Los correos electrónicos se comparan sin distinguir mayúsculas y minúsculas, así que da igual si el proveedor envía `JSmith@Example.com` o `jsmith@example.com`, y dos usuarios no pueden diferenciarse solo en mayúsculas. La comparación también ignora los caracteres Unicode de aspecto similar: los correos se comparan tras la normalización NFKC y el paso completo a minúsculas de Unicode, así que `ZOË@example.com` y `zoë@example.com`, o un correo escrito con el signo de kelvin (U+212A) en lugar de `k`, son una misma identidad, y se ignoran los espacios al principio y al final. La misma comparación decide los escritorios VDI, los `allowed_users` de las carpetas, la propiedad de las sesiones y los favoritos.

El primer inicio de sesión de un usuario lo vincula a la cuenta del proveedor (subject OIDC) que lo hizo. Ese primer inicio de sesión debe traer el correo del usuario exactamente, o con otras mayúsculas ASCII: uno de aspecto similar (que solo difiere en mayúsculas Unicode o en caracteres de aspecto similar) no inicia sesión como un usuario con el que nadie ha iniciado sesión todavía, así que no puede apropiarse de una cuenta creada de antemano. La persona ve "Este inicio de sesión no coincide con la cuenta usada aquí anteriormente" y el log nombra el correo. Si de verdad es esa persona, el usuario se añadió con otra grafía: elimínalo y, como admin completo, vuelve a añadirlo con `--reuse-deleted-identity` (o `reuse_deleted_identity` en la API), escrito tal como lo envía el proveedor. Una vez vinculado un usuario, los inicios de sesión que traen su subject son suyos, se escriba como se escriba.

Los usuarios creados antes de la 1.17.4 que ahora son la misma identidad (solo es posible con correos que difieren en mayúsculas no ASCII o en caracteres de aspecto similar) se registran como advertencia al arrancar; elimina o desactiva el que no debería existir.

#### Cómo se asocia un inicio de sesión a un usuario

Los usuarios se buscan por correo electrónico, pero un correo por sí solo no prueba quién es alguien: algunos proveedores de identidad permiten que las personas definan o cambien su propia dirección. Por eso, la primera vez que un usuario inicia sesión, rustguac registra el **subject** de su cuenta en el proveedor (el claim OIDC `sub`, un identificador permanente que el proveedor nunca reutiliza), y a partir de entonces solo esa misma cuenta del proveedor puede iniciar sesión como ese usuario. Un inicio de sesión con el mismo correo pero con otro subject se rechaza con "Este inicio de sesión no coincide con la cuenta usada aquí anteriormente", y se registra como advertencia. Esto se aplica tanto si `auto_create_users` está activado como si no.

Un usuario añadido por un admin que todavía no ha iniciado sesión no tiene subject, así que su primer inicio de sesión lo registra.

rustguac también rechaza un inicio de sesión cuando el proveedor marca explícitamente el correo como no verificado (`email_verified: false`), con "Tu proveedor de identidad indica que tu dirección de correo electrónico no está verificada" en la página de inicio de sesión y una advertencia en el log. Los proveedores que no envían el claim se siguen aceptando como antes.

Algunos proveedores envían `false` para todo el mundo. La asignación `email` predeterminada de authentik lo hace, así que se rechazan todos los inicios de sesión hasta que se cambie la asignación; la [guía de configuración de Authentik](integrations.md#authentik-setup-guide) tiene una asignación que lo marca como verificado. Si no se puede cambiar el proveedor, `allow_unverified_email = true` en `[oidc]` acepta estos inicios de sesión. Hazlo solo si los usuarios no pueden definir su propio correo en el proveedor: un usuario añadido por un admin que nunca ha iniciado sesión todavía no tiene subject, así que la cuenta se la queda el primero a quien el proveedor dé ese correo. rustguac registra una advertencia al arrancar mientras esté activado.

#### Cambiar a otro proveedor de identidad

El subject de cada usuario cambia cuando cambias de proveedor (por ejemplo de JumpCloud a Entra ID), así que tras el cambio se rechazaría a todo el mundo. Borra el subject registrado de cada usuario y su siguiente inicio de sesión registrará el nuevo:

```bash
rustguac reset-oidc-subject --email jsmith@example.com
```

Se conservan su rol, sus asignaciones de grupo, sus tokens y sus credenciales. Esto solo está en la CLI a propósito: requiere acceso de shell al host de rustguac, y cada uso se escribe en el registro de auditoría de la CLI. El mismo comando arregla el caso de un único usuario cuya cuenta en el proveedor se eliminó y se volvió a crear.

#### Eliminar usuarios

Eliminar un usuario (página Admin, `DELETE /api/users/:email` o `rustguac delete-user`) registra su correo como eliminado. Su directorio personal de VDI y sus variables de credenciales se quedan donde están para que un admin se ocupe de ellos, y algunas carpetas pueden seguir nombrando el correo en `allowed_users`, así que el correo no se entrega sin más a quien se cree después con él:

- Se rechaza crear un usuario con ese correo (o con uno de aspecto similar, ver arriba), desde la página Admin, la API y `rustguac add-user`.
- Un inicio de sesión OIDC con ese correo no crea una cuenta, ni siquiera con `auto_create_users = true`; la persona ve "No tienes una cuenta aquí", y el log indica que el correo se eliminó. Esto cubre el caso de una organización que da la dirección de un antiguo empleado a otra persona.
- `POST /api/sessions` con ese correo como `owner` se rechaza (`403`), porque la sesión abriría el escritorio VDI y el directorio personal del usuario eliminado.
- Un admin completo puede crear el usuario de nuevo a propósito: `rustguac add-user ... --reuse-deleted-identity`, o `"reuse_deleted_identity": true` en `POST /api/users`. El usuario nuevo es una identidad nueva: un nombre de cuenta VDI nuevo (y por tanto un directorio personal nuevo y vacío; el antiguo se queda con su nombre antiguo y nunca se vuelve a entregar), sin variables de credenciales (se guardan con una clave nueva; las antiguas se quedan en Vault para limpiarlas a mano), ninguna de las grabaciones del usuario eliminado (el `.meta` de cada grabación nombra la identidad de su propietario, y las grabaciones anteriores a la 1.17.4, que solo nombran el correo, no se muestran a un usuario creado de esta forma), y los contenedores VDI del usuario eliminado se quitan. Las listas `allowed_users` de carpetas y entradas son configuración del sitio y no se cambian: una carpeta que nombraba el correo también admite al usuario nuevo, así que revísalas. La reutilización se escribe en el registro de auditoría.

Al actualizar a la 1.17.4, los usuarios eliminados antes se registran como eliminados cuando el registro de auditoría tiene su eliminación: el registro de auditoría de administración (eliminaciones desde la página Admin o la API, registradas desde la 1.14.0) o el registro de auditoría de la CLI (`rustguac delete-user`, registrado desde la 1.10.0), ambos conservados durante 90 días. Un correo que solo tiene una cuenta VDI o sesiones, como alguien para quien un backend abre sesiones con `owner` y que nunca ha iniciado sesión, no se registra como eliminado. Tampoco se registra una eliminación que los registros ya no tienen: antes de crear un usuario cuyo correo pueda haber pertenecido a alguien eliminado hace mucho, busca un directorio personal VDI y variables de credenciales con ese correo y apártalos primero.

Si puede que quieras recuperar a alguien, desactívalo en lugar de eliminarlo: un usuario desactivado conserva su correo, nadie más puede quedárselo, y al activarlo de nuevo se restaura todo.

## Control de acceso a los endpoints

### Gestión de sesiones

| Endpoint | Rol requerido | Notas |
|----------|--------------|-------|
| `POST /api/sessions` | poweruser | Crear sesiones ad hoc. A quienes no son admin se les aplica la [política ad hoc](security.md#ad-hoc-sessions-from-non-admins) |
| `GET /api/sessions` | operator | Listar todas las sesiones |
| `GET /api/sessions/:id` | operator | Ver los detalles de una sesión |
| `DELETE /api/sessions/:id` | operator | Quienes no son admin solo pueden eliminar sus propias sesiones |

### Conexiones

| Endpoint | Rol requerido | Notas |
|----------|--------------|-------|
| `GET /api/addressbook/folders` | operator | Filtrado por pertenencia a grupos OIDC |
| `GET /api/addressbook/folders/:scope/:folder/entries` | operator | Requiere acceso de grupo a la carpeta |
| `POST .../entries/:entry/connect` | operator | Crea una sesión a partir de una entrada de conexiones |
| `POST /api/addressbook/adhoc/connect` | poweruser | Conexión ad hoc descrita como una entrada (Conectar a un host); solo las variables de credenciales propias de quien llama, sin credenciales predeterminadas de carpeta. Funciona sin Vault |
| `POST /api/addressbook/folders` | admin | Crear carpetas. `409` si la carpeta existe; una carpeta existente se cambia con `PUT` |
| `PUT /api/addressbook/folders/:scope/:folder` | admin | Actualizar la configuración de una carpeta |
| `DELETE /api/addressbook/folders/:scope/:folder` | admin | Eliminar carpetas |
| `POST /api/addressbook/folders/:scope/:folder/move` | admin | Mover o renombrar una carpeta con todo lo que contiene. También requiere `folders.manage_access` |
| `POST .../entries` | admin | Crear entradas. Definir `allowed_groups` / `allowed_users` requiere `folders.manage_access`; un `container_image` / `container_env` VDI requiere un admin completo |
| `PUT .../entries/:entry` | admin | Actualizar entradas. Cambiar `allowed_groups` / `allowed_users` requiere `folders.manage_access`; establecer o cambiar un `container_image` / `container_env` VDI requiere un admin completo |
| `DELETE .../entries/:entry` | admin | Eliminar entradas |
| `POST .../entries/:entry/move`, `.../copy`, `POST /api/addressbook/bulk`, `PUT .../entries/:entry?move=true` | admin | Mover o copiar entradas con sus credenciales. Llevar credenciales almacenadas a una carpeta con un público más amplio, o a otro ámbito, requiere `folders.manage_access` (consulta [Herencia](#inheritance)) |

### Grabaciones

| Endpoint | Rol requerido | Notas |
|----------|--------------|-------|
| `GET /api/recordings` | `recordings.view` | Lista las grabaciones de las propias sesiones de quien llama; las de todos con `sessions.view_all` |
| `GET /api/recordings/:name`, `.../mp4` | `recordings.view` | Descargar o convertir una que quien llama puede listar; cualquier otra da `404` |
| `DELETE /api/recordings/:name` | `recordings.delete` | Eliminar una grabación |

Una grabación pertenece al usuario que abrió su sesión, según lo registra su archivo asociado `.meta`. Antes de la 1.17.4, `recordings.view` listaba y reproducía todas las grabaciones, incluidas las de sesiones en carpetas que quien las ve no puede abrir. Un rol personalizado pensado para revisar las grabaciones de todos (un auditor, por ejemplo) ahora necesita también `sessions.view_all`; las grabaciones sin archivo `.meta`, o con uno que no nombra a ningún usuario, solo se muestran con `sessions.view_all`. Los [informes](reports.md) siguen listando todas las sesiones, con un enlace a su grabación que solo se reproduce para quienes pueden verla.

### Gestión de usuarios

| Endpoint | Rol requerido |
|----------|--------------|
| `GET /api/users` | admin |
| `POST /api/users` | admin |
| `PUT /api/users/:email/role` | admin |
| `DELETE /api/users/:email` | admin |
| `POST /api/users/:email/disable` | admin |
| `POST /api/users/:email/enable` | admin |
| `DELETE /api/users/:email/sessions` | admin |

### Asignaciones de grupo a rol

| Endpoint | Rol requerido |
|----------|--------------|
| `GET /api/admin/group-mappings` | `admin.roles` |
| `POST /api/admin/group-mappings` | todos los permisos (admin completo) |
| `PUT /api/admin/group-mappings/:id` | todos los permisos (admin completo) |
| `DELETE /api/admin/group-mappings/:id` | todos los permisos (admin completo) |

### Tokens de API de usuario (autoservicio)

| Endpoint | Rol requerido | Notas |
|----------|--------------|-------|
| `POST /api/me/tokens` | poweruser | Crear un token de API personal |
| `GET /api/me/tokens` | operator | Listar los tokens propios (solo metadatos) |
| `DELETE /api/me/tokens/:id` | poweruser | Revocar un token propio |

Los operators pueden ver sus tokens (creados por un admin en su nombre), pero no pueden crearlos ni revocarlos.

### Tokens de API de usuario (administración)

| Endpoint | Rol requerido | Notas |
|----------|--------------|-------|
| `POST /api/admin/user-tokens` | admin | Crear un token para cualquier usuario |
| `GET /api/admin/user-tokens` | admin | Listar todos los tokens de usuario |
| `DELETE /api/admin/user-tokens/:id` | admin | Revocar cualquier token de usuario |
| `GET /api/admin/token-audit` | admin | Ver el registro de auditoría de tokens |

### Endpoints públicos

| Endpoint | Autenticación requerida | Notas |
|----------|--------------|-------|
| `GET /api/health` | Ninguna | Siempre devuelve 200 |
| `GET /api/auth/status` | Ninguna | Devuelve si OIDC está activado |
| `GET /api/me` | Cualquier usuario autenticado | Devuelve la información del usuario actual |
| `GET /api/docs` | `docs.view` | La documentación que se muestra en la página Documentación. Antes de la 1.14 no requería inicio de sesión |

## Control de acceso a carpetas

Cada carpeta de Conexiones decide quién puede verla, en su entrada `.config` de Vault:

- `allowed_groups`: grupos OIDC que pueden ver la carpeta.
- `allowed_users`: usuarios individuales que pueden ver la carpeta, por correo electrónico de inicio de sesión (comparado sin distinguir mayúsculas y minúsculas). No hace falta que el usuario haya iniciado sesión antes de figurar en la lista: el acceso se comprueba a partir de su identidad cuando usa rustguac.

Un usuario puede ver una carpeta si alguno de sus grupos está en `allowed_groups` **o** su correo electrónico está en `allowed_users`.

- **Los administradores**, y cualquiera con `connections.edit`, omiten estas comprobaciones y ven todas las carpetas.
- **Todos los demás** solo ven las carpetas que les conceden acceso.
- Si ambas listas están vacías, la carpeta solo es visible para los administradores y los editores de conexiones.
- Cambiar `allowed_groups`, `allowed_users` o `inherit_from_parent` requiere `folders.manage_access`. Sin él, una carpeta nueva de nivel superior empieza con ambas listas vacías y una subcarpeta nueva hereda el acceso de su carpeta superior.
- Las carpetas a las que el usuario no tiene acceso se **ocultan** del árbol, no se muestran para luego denegarlas. Esto se aplica en todos los niveles, incluidas las subcarpetas.
- Una carpeta a la que el usuario no tiene acceso se sigue mostrando si lleva a una subcarpeta a la que sí lo tiene, de modo que un acceso concedido más abajo nunca queda huérfano fuera del árbol. Sus propias entradas siguen ocultas; el usuario abre la subcarpeta. Por ejemplo, una carpeta `users/jsmith` compartida con `jsmith@example.com` muestra `users` en el árbol de jsmith aunque `users` en sí sea solo para administradores.
- La lista de usuarios permitidos solo se muestra a los administradores. Un usuario que puede abrir una carpeta no ve quién más puede hacerlo.

Como la configuración de las carpetas está en Vault, se aplica en todas las instancias de rustguac que comparten ese Vault.

### Herencia

Una subcarpeta creada con `inherit_from_parent: true` (el valor predeterminado para subcarpetas nuevas) concede acceso a cualquiera que tenga acceso a su carpeta superior. Una subcarpeta con `inherit_from_parent: false` queda controlada únicamente por sus propios `allowed_groups` y `allowed_users`, con independencia de la carpeta superior.

Mover una carpeta (**mover carpeta** en Conexiones, o [`POST .../move`](api.md#post-apiaddressbookfoldersscopefoldermove-admin)) conserva sus propias reglas, pero una carpeta que hereda adopta el público de su nueva carpeta superior, así que requiere `folders.manage_access` y muestra quién puede abrir la carpeta antes y después del traslado.

Mover o copiar una entrada que almacena credenciales (una contraseña, una clave, un secreto de gateway, de contenedor o de Proxmox, o la contraseña o la clave de un host de salto) sigue la misma idea: sin `folders.manage_access` solo puede ir a una carpeta del mismo ámbito cuyo público no sea más amplio que el de su carpeta actual, es decir, que todo grupo y usuario que admite la carpeta de destino (también por herencia) lo admita también la de origen. Cualquier otra cosa se rechaza con `403` y no se escribe nada. Esto cubre Mover, Clonar, mover y copiar en bloque, y `PUT ...?move=true`. Las entradas sin credenciales almacenadas, y las referencias `$variable` (que son las de cada usuario que se conecta), se mueven libremente. Crear una carpeta nunca cambia una existente (`409`).

Las mismas reglas delimitan las [credenciales predeterminadas de carpeta](credential-variables.md#folder-default-credentials): las credenciales predeterminadas definidas en una carpeta superior solo pasan a una subcarpeta que hereda y no concede grupos ni usuarios propios. Aislar una carpeta, o compartirla con alguien a quien la carpeta superior no incluye, mantiene los secretos de la carpeta superior fuera de ella.

### Ejemplos

Una carpeta con `allowed_groups: ["engineering", "devops"]`:
- Un usuario con los grupos OIDC `["engineering", "marketing"]` **puede** acceder a ella (engineering coincide)
- Un usuario con los grupos OIDC `["marketing", "sales"]` **no puede** acceder a ella (no hay coincidencia)
- Un admin **siempre puede** acceder a ella, sean cuales sean sus grupos

Una carpeta por usuario, por ejemplo una VM personal:
```json
{ "allowed_groups": [], "allowed_users": ["jsmith@example.com"] }
```
Solo jsmith (y los administradores) pueden verla. Créala con `POST /api/addressbook/folders`, añade la VM como entrada, y jsmith la encontrará en Conexiones en su primer inicio de sesión.

## Acceso a entradas y protocolos

Dentro de una carpeta, una entrada puede restringir quién la ve y la usa, y cada uno de sus [protocolos](api.md#multi-protocol-entries) también, con las mismas listas `allowed_groups` / `allowed_users` que el `.config` de una carpeta, comparadas de la misma forma. La carpeta sigue siendo el límite: estas reglas solo la restringen, nunca dejan entrar a nadie que no pueda abrir la carpeta. Los administradores, y cualquiera con `connections.edit`, las omiten, igual que omiten el acceso a carpetas.

- Un protocolo con regla propia (cualquiera de las dos listas definida, aunque esté vacía) la usa. Una regla vacía abre ese protocolo a todos los que pueden abrir la carpeta.
- Un protocolo sin regla propia sigue la regla del host.
- Si el host tampoco tiene regla, todos los que pueden abrir la carpeta pueden usarlo, como antes.

Ten en cuenta que una regla vacía aquí significa lo contrario que un `.config` de carpeta vacío. Una carpeta cuyas listas están vacías no deja entrar a nadie (aparte de los administradores), mientras que una regla vacía en una entrada o un protocolo no restringe nada: todos los que pueden abrir la carpeta pueden usarlo. Así que quitar el último grupo de la regla de un host abre la entrada a toda la carpeta.
- Una entrada se muestra cuando al menos uno de sus protocolos se muestra, y solo lista esos protocolos.

Con una regla de host y una regla de protocolo que permiten o deniegan cada una a un usuario, y los demás protocolos de la entrada siguiendo al host:

| Host | Protocolo | Host visible | Protocolo visible |
|------|----------|--------------|------------------|
| Permitir | Permitir | sí | sí |
| Permitir | Denegar | sí | no |
| Denegar | Permitir | sí | sí |
| Denegar | Denegar | no | no |

(Una entrada cuyo único protocolo está denegado no tiene nada que mostrar y se oculta.)

```json
{
  "hostname": "10.0.0.10",
  "allowed_groups": ["sysadmins"],
  "protocols": [
    { "type": "rdp" },
    { "type": "ssh", "allowed_groups": ["netops"] },
    { "type": "web", "allowed_groups": [], "allowed_users": [] }
  ]
}
```

`sysadmins` ve RDP y la interfaz web, `netops` ve SSH y la interfaz web, y todos los demás que pueden abrir la carpeta solo ven la interfaz web.

Las reglas se comprueban en el servidor en todos los puntos por los que una entrada sale de él: los listados de carpetas, `GET /api/addressbook`, el índice de búsqueda, la lista de variables de credenciales, el endpoint de conexión y `/api/connect`. Un protocolo que un usuario no puede usar se responde como si no existiera. El feed de cambios de la libreta de direcciones solo nombra carpetas, y las sesiones activas, las miniaturas y las grabaciones solo son visibles para el usuario que las abrió (y para `sessions.view_all`, que tienen los administradores), así que ninguno de ellos muestra un protocolo a quien no podría abrirlo. Las reglas de una entrada o un protocolo solo se muestran a quienes tienen `connections.edit`, las mismas personas que ven los usuarios permitidos de una carpeta.

### Cambiar las reglas de entradas y protocolos

Como con una carpeta, cambiar quién puede usar una entrada requiere `folders.manage_access`:

- Sin él, una entrada se puede seguir creando y editando. Un cuerpo que omite las reglas, o que las envía tal como están almacenadas (en cualquier orden, con los usuarios en mayúsculas o minúsculas), se guarda y las reglas quedan como están. Uno que las cambiaría se rechaza con `403` y no se escribe nada: definir una regla en una entrada nueva, cambiar o borrar la regla del host, o definir, cambiar o quitar la regla propia de un protocolo. Quitar un protocolo está permitido, ya que eso no le quita acceso a nadie que lo conserve. Una regla en un cuerpo `PUT ...?move=true` se rechaza antes de que se mueva nada.
- En el editor, las reglas se muestran pero no se pueden cambiar, y al guardar quedan como están.
- Una regla protege la entrada y el protocolo en los que está, no el host que hay detrás: cualquiera con `connections.edit` puede añadir otra entrada, u otro protocolo, para el mismo host. Limita en consecuencia quién tiene `connections.edit`.

Una actualización que renombra un protocolo con regla propia debe enviar `renamed_from` (consulta [Entradas multiprotocolo](api.md#multi-protocol-entries)), para que la regla vaya con él. Sin él, la actualización parece que quita el protocolo y añade uno nuevo, y el nuevo seguiría la regla del host, que puede ser más amplia. Una actualización así se rechaza con `400`, la envíe quien la envíe, salvo que el protocolo nuevo defina una regla propia.

Una actualización (`PUT .../entries/:entry`) conserva las reglas que omite, igual que conserva los secretos y `external_id`, de modo que un cuerpo de sincronización sin ellas (como el del webhook de NetBox) nunca las borra:

| En el cuerpo | En el host | En un protocolo |
|-------------|-------------|---------------|
| campo omitido | se conserva como está almacenado | se conserva como está almacenado (del protocolo con el mismo nombre, o de su `renamed_from`) |
| una lista | sustituye esa lista | sustituye esa lista |
| `[]` (ambas listas) | borra la regla: todos los que pueden abrir la carpeta | una regla propia vacía: el protocolo está abierto a todos los que pueden abrir la carpeta |
| `null` | se conserva como está almacenado | elimina la regla propia del protocolo, que vuelve a seguir la del host |

`POST .../entries` sustituye la entrada completa, así que sus reglas son las que diga el cuerpo.

Las versiones anteriores de rustguac no conocen estas reglas. Una entrada que tenga alguna se almacena en un formato que no pueden leer, así que la omiten en lugar de mostrársela a todo el mundo (consulta [Migración](migration.md#multi-protocol-entries)).

## Asignaciones de grupo a rol

Los administradores pueden configurar la asignación automática de roles según la pertenencia a grupos OIDC. Se gestiona en la página de administración, mediante la API o con el comando de CLI `map-group`.

### Cómo funciona

1. Cuando un usuario inicia sesión mediante OIDC, sus pertenencias a grupos se extraen del JWT y se registran.
2. Sus grupos se comparan con la tabla `group_role_mappings`.
3. Si algún grupo coincide, el usuario recibe **todos los roles** a los que se asignan sus grupos (la unión de los permisos de esos roles), y estos sustituyen el rol definido en el usuario.
4. Si ningún grupo coincide, se aplica el rol propio del usuario.

Para los roles integrados, la unión equivale al rol coincidente más alto, que es como siempre se han resuelto las asignaciones. Los permisos se calculan en cada petición a partir de los grupos registrados en el último inicio de sesión del usuario y de las asignaciones vigentes, así que un cambio de asignación se aplica de inmediato, también a las sesiones y los tokens de API ya en uso; un cambio en los grupos de alguien en el proveedor de identidad se aplica en su siguiente inicio de sesión.

Un rol asignado nunca se escribe en el rol propio del usuario. Cuando ya no coincide ninguna asignación (el usuario dejó el grupo, o la asignación se eliminó o ahora apunta a otro rol), vuelve a aplicarse su rol propio. Donde haya que mostrar un único rol para un usuario con asignación (`GET /api/me`, la cabecera de la página), es el rol integrado coincidente más alto, o el primer rol personalizado coincidente por nombre.

Las versiones anteriores a esta escribían el rol asignado en el rol propio del usuario en cada inicio de sesión, así que permanecía después de que la asignación dejara de aplicarse. En el primer arranque tras actualizar con `[oidc]` configurado, rustguac busca usuarios cuyos grupos registrados siguen coincidiendo con asignaciones y cuyo rol propio es el que habría escrito un inicio de sesión. Nunca le da a ninguno de ellos más de lo que habría sido su rol propio:

- Si el registro de auditoría de administración o de la CLI muestra que un rol se le asignó por última vez directamente (siguiendo las eliminaciones de roles que lo reasignaron), y no concede nada que no conceda el rol registrado, ese rol vuelve a ser su rol propio.
- Si no, si `default_role` no concede nada que no conceda el rol registrado, su rol propio pasa a ser `default_role`.
- Si no, se conserva su rol propio y se le incluye en una lista para revisión (por ejemplo, un grupo `contractors` asignado a `viewer` con `default_role = "operator"`, o un contratista al que en su día se asignó directamente `admin`).

Para ellos no cambia nada mientras se aplique la asignación. Cada cambio y cada usuario a revisar se lista en stderr y en el registro de auditoría de administración (actor `upgrade`, acciones `user.role` y `user.role.review`). Un rol registrado a partir de una asignación que ya no coincidía al actualizar no se puede distinguir de uno asignado directamente y se conserva: revisa en **Admin > Usuarios** si hay roles propios más altos de lo previsto.

Solo un admin completo (todos los permisos: un usuario admin, o una clave de API de admin sin rol) puede crear, cambiar o eliminar una asignación mediante la página de administración o la API, y se rechaza un cambio que dejaría sin nadie capaz de gestionar roles. La CLI (`map-group`) se ejecuta como root y no está limitada.

### Ejemplo

| Grupo OIDC | Rol asignado |
|-----------|-------------|
| `sysadmin` | admin |
| `engineering` | poweruser |
| `support` | operator |

Un usuario con los grupos `["engineering", "support"]` recibe todo lo que conceden `poweruser` y `operator`, es decir, `poweruser`. Con roles personalizados la unión se suma: un usuario que está a la vez en un grupo `reporter` y en un grupo `recordings` recibe los permisos de ambos roles.

### Gestionar asignaciones desde la CLI

```bash
# Asignar un grupo a un rol
rustguac map-group --group sysadmin --role admin

# Cambiar el rol al que se asigna un grupo existente
rustguac map-group --group sysadmin --role poweruser --force

# Los roles deben ser uno de: admin, poweruser, operator, viewer
```

Cada grupo OIDC solo puede tener una asignación. Ejecutar `map-group` sobre un grupo que ya está asignado a un rol *distinto* deja intacta la asignación existente y termina con un código distinto de cero, de modo que una ejecución de aprovisionamiento desatendida no puede cambiar en silencio quién tiene acceso:

```
$ rustguac map-group --group sysadmin --role admin
Group 'sysadmin' is already mapped to role 'poweruser'. Re-run with --force to change it to 'admin'.
```

Añade `--force` para cambiarla. Asignar un grupo al rol que ya tiene no hace nada y termina con cero, así que repetir el mismo script de aprovisionamiento es seguro.

Los cambios de asignación afectan a los permisos en las peticiones siguientes usando los grupos registrados en el último inicio de sesión del usuario; los miembros de un grupo cuya asignación se elimina vuelven de inmediato a su rol propio. Los cambios de pertenencia a grupos en el proveedor de identidad requieren otro inicio de sesión. Cambiar una asignación no termina las sesiones remotas existentes; finaliza esas sesiones por separado al revocar el acceso.

Las asignaciones creadas de esta forma son idénticas a las creadas en la página de administración o mediante la API, y se listan junto a ellas.

## Tokens de API de usuario

Los tokens de API de usuario permiten a los usuarios OIDC autenticarse mediante un token bearer para automatización y scripts (por ejemplo, crear sesiones ad hoc desde CI/CD, o integrarse con herramientas de monitorización).

### Quién puede crear tokens

| Rol del usuario | Autoservicio | Un admin los crea para él |
|-----------|-------------|----------------------|
| admin | Sí | Sí |
| poweruser | Sí | Sí |
| operator | No | Sí |
| viewer | No | No |

El caso de uso principal son los powerusers que crean tokens para la automatización de cuentas de servicio, y los administradores que crean tokens para determinados operators que necesitan acceso a la API.

### Rol efectivo

Cada token tiene un límite `max_role` opcional, un rol integrado o personalizado. Un token solo recibe los permisos que permiten a la vez su propietario y su límite:

```
token permissions = user's current permissions ∩ permissions of max_role
```

Esto significa que:
- Un poweruser que crea un token con `max_role: operator` obtiene acceso de nivel operator al usar ese token
- Si un admin rebaja más tarde al usuario a operator, el acceso efectivo del token se reduce en consecuencia
- El `max_role` nunca puede conceder más acceso del que el usuario tiene actualmente, y un límite solo puede ser un rol que no conceda nada más allá de lo que tiene su propietario

### Interfaz de gestión de tokens

- **Página Tokens** (`/tokens.html`): autoservicio para que los powerusers y los administradores creen, vean y revoquen sus propios tokens. Los operators pueden ver los tokens creados para ellos.
- **Página de administración** (`/admin.html`): los administradores pueden crear tokens para cualquier usuario, ver todos los tokens de todos los usuarios, revocar cualquier token y ver el registro de auditoría.

## CLI de gestión de usuarios

```bash
# Listar todos los usuarios OIDC
rustguac list-users

# Añadir un usuario antes de su primer inicio de sesión (necesario con auto_create_users = false)
rustguac add-user --email user@example.com --role operator --name "A User"

# Olvidar la cuenta del proveedor de identidad a la que está vinculado un usuario, tras una
# migración de proveedor o una cuenta del proveedor recreada (ver "Cambiar a otro
# proveedor de identidad" más arriba)
rustguac reset-oidc-subject --email user@example.com

# Definir el rol de un usuario
rustguac set-role --email user@example.com --role poweruser

# Desactivar un usuario (bloquea el inicio de sesión)
rustguac disable-user --email user@example.com

# Eliminar un usuario
rustguac delete-user --email user@example.com
```

Eliminar un usuario, aquí o desde la página de administración, deja sus [variables de credenciales](credential-variables.md#deleting-a-user) guardadas en Vault; `delete-user` muestra la clave que hay que eliminar a mano.

Para reactivar un usuario desactivado se usa la página de administración o la API (`POST /api/users/{email}/enable`); no existe el subcomando `enable-user`. Tenlo en cuenta antes de desactivar tu propia cuenta desde la shell.

## CLI de gestión de roles

```bash
# Listar los roles integrados y personalizados con sus permisos
rustguac list-roles

# Crear un rol personalizado (repite --perm para cada permiso)
rustguac add-role --name connection-editor --display-name "Connection editor" \
    --perm connections.connect --perm connections.edit --perm credentials.self --perm docs.view

# Mostrar lo que puede hacer un usuario y por qué
rustguac show-user --email jsmith@example.com

# Eliminar un rol, trasladando antes sus usuarios, asignaciones de grupo y límites de token
rustguac delete-role --name connection-editor --reassign-to operator
```

`add-user`, `set-role` y `map-group` también aceptan nombres de roles personalizados. La CLI es la vía de recuperación, así que las reglas sobre conceder solo lo que tienes no se le aplican; queda registrada en el registro de auditoría de la CLI.

## CLI de gestión de administradores (clave de API)

```bash
# Crear un administrador
rustguac add-admin --name myadmin

# Con restricciones de IP
rustguac add-admin --name myadmin --allowed-ips "10.0.0.0/8,192.168.1.0/24"

# Con caducidad
rustguac add-admin --name myadmin --expires "2026-12-31T00:00:00Z"

# Limitado a los permisos de un rol
rustguac add-admin --name reports --role report-reader

# Con una clave que ya tienes, en lugar de una generada
rustguac add-admin --name backend --key-file /run/secrets/rustguac-api-key

# Listar administradores
rustguac list-admins

# Desactivar/activar
rustguac disable-admin --name myadmin
rustguac enable-admin --name myadmin

# Rotar la clave (genera una clave nueva e invalida la anterior de inmediato)
rustguac rotate-key --name myadmin

# Eliminar
rustguac delete-admin --name myadmin
```

## Registro de auditoría de la CLI

Los comandos de la CLI actúan directamente sobre la base de datos, así que nunca pasan por la API autenticada ni por su registro de auditoría. Sin un registro propio, una concesión de rol o una eliminación de cuenta hecha desde una shell no dejaría ningún rastro. Por eso los comandos de administradores, de roles de usuario y de asignaciones de grupo anteriores escriben en la tabla `cli_audit_log`.

| Se registra | Nunca se registra |
|----------|----------------|
| La acción, su objetivo y una marca de tiempo | Claves de API |
| Detalles no sensibles, como el rol concedido o si se definieron una lista de IP permitidas y una caducidad | Contraseñas |
| El usuario del sistema operativo que ejecutó el comando | Valores completos de los campos |

El actor se toma de `SUDO_USER` cuando está presente, de modo que una acción ejecutada mediante `sudo` se atribuye a la persona que la ejecutó y no a `root`; si no, se usa `USER` y después `LOGNAME`. Solo se registran las acciones correctas; un comando que no supera la validación o que no encuentra nada que cambiar no escribe ninguna entrada.

Todavía no hay interfaz para este registro. Léelo con `sqlite3`:

```bash
sqlite3 -header -column /opt/rustguac/data/rustguac.db \
  "SELECT created_at, os_user, action, target, details
     FROM cli_audit_log ORDER BY id DESC LIMIT 20;"
```

```
created_at           os_user  action       target  details
-------------------  -------  -----------  ------  ------------------------------
2026-09-19 04:11:02  alice    map_group    staff   role=viewer
2026-09-19 04:11:05  alice    remap_group  staff   from=viewer to=admin
2026-09-19 04:11:07  alice    add_admin    ops     ip_allowlist=true expiry=false
2026-09-19 04:11:09  alice    rotate_key   ops
```

Las entradas están sujetas a la misma limpieza por retención que los registros de auditoría de la API y se eliminan a los 90 días.
