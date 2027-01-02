---
source_sha256: 6a8b4fd19f0a48368fb23afb7ccc3c356af233b012d6b11f84011080a1d2d415
---

# Referencia de configuración

rustguac lee un archivo de configuración TOML. Todas las opciones tienen valores predeterminados razonables y son opcionales.

```bash
rustguac --config /opt/rustguac/config.toml serve
```

Consulta `config.example.toml` para una referencia con comentarios completos.

## Opciones del servidor

| Clave | Predeterminado | Descripción |
|-----|---------|-------------|
| `listen_addr` | `127.0.0.1:8089` | Dirección y puerto en los que escuchar |
| `guacd_addr` | `127.0.0.1:4822` | Dirección TCP de guacd |
| `recording_path` | `./recordings` | Directorio de grabaciones de sesiones |
| `static_path` | `./static` | Directorio de archivos web estáticos |
| `db_path` | `./rustguac.db` | Ruta de la base de datos SQLite |
| `site_title` | `rustguac` | Título de la pestaña del navegador y de la cabecera de la página |
| `http_header_timeout_secs` | `30` | Segundos que puede tardar una conexión en enviar una cabecera de petición completa (la primera, y cada una de las siguientes en una conexión keep-alive) antes de que rustguac la cierre; también cuánto tiempo puede estar una conexión HTTP/2 sin ninguna petición en curso. No afecta a las sesiones WebSocket. Consulta [Límites de conexión](security.md#connection-limits) |
| `http_body_timeout_secs` | `60` | Segundos que puede tardar en llegar completo el cuerpo de una petición, desde su cabecera, antes de que rustguac rechace la petición y cierre la conexión. No afecta a las descargas ni a las sesiones WebSocket. Consulta [Límites de conexión](security.md#connection-limits) |

## Tiempos de espera de las sesiones

| Clave | Predeterminado | Descripción |
|-----|---------|-------------|
| `session_pending_timeout_secs` | `60` | Segundos antes de que caduquen las sesiones pendientes |
| `session_max_duration_secs` | `28800` (8h) | Duración máxima de una sesión activa |
| `auth_session_ttl_secs` | `86400` (24h) | TTL de la cookie de sesión de autenticación OIDC |

## Opciones de las sesiones web en modo host

Estas claves de nivel superior solo se aplican a las sesiones web en modo host (Xvnc y Chromium en la máquina de rustguac). Desde la 1.16, las sesiones web se ejecutan en contenedores de forma predeterminada; consulta la [sección `[web]`](#web-section).

| Clave | Predeterminado | Descripción |
|-----|---------|-------------|
| `xvnc_path` | `Xvnc` | Ruta del binario de Xvnc |
| `chromium_path` | `chromium` | Ruta del binario de Chromium |
| `display_range_start` | `100` | Primer número de pantalla X |
| `display_range_end` | `199` | Último número de pantalla X |
| `cdp_port_range_start` | `9200` | Primer puerto del Chrome DevTools Protocol (para scripts de inicio de sesión) |
| `cdp_port_range_end` | `9299` | Último puerto CDP |
| `login_scripts_dir` | `/opt/rustguac/scripts` | Directorio que contiene los scripts de inicio de sesión |
| `login_script_timeout_secs` | `120` | Tiempo máximo de ejecución de los scripts de inicio de sesión antes de terminarlos |
| `pre_connect_scripts_dir` | `/opt/rustguac/pre-connect` | Directorio de [scripts previos a la conexión](integrations.md#pre-connect-scripts) que una entrada puede nombrar; solo pueden ejecutarse los ejecutables de aquí |
| `pre_connect_timeout_secs` | `120` | Cuánto tiempo puede ejecutarse un script previo a la conexión antes de terminarlo y de que la conexión falle |

## Listas de redes permitidas para las conexiones

Rangos CIDR que controlan a qué hosts pueden conectarse las sesiones. Todos permiten de forma predeterminada solo localhost.

**Importante:** son claves TOML de nivel superior y deben aparecer *antes* de cualquier cabecera `[section]`. Las claves colocadas después de una cabecera de sección (por ejemplo, `[tls]`) pertenecen a esa sección y se ignoran sin aviso.

| Clave | Predeterminado | Descripción |
|-----|---------|-------------|
| `ssh_allowed_networks` | `["127.0.0.0/8", "::1/128"]` | Destinos SSH permitidos (además de los primeros hosts de salto y las comprobaciones de claves de host en el uso ad hoc por parte de no administradores) |
| `rdp_allowed_networks` | `["127.0.0.0/8", "::1/128"]` | Destinos RDP permitidos |
| `vnc_allowed_networks` | `["127.0.0.0/8", "::1/128"]` | Destinos VNC y SPICE permitidos (además de los hosts de la API de Proxmox VE y de proxy SPICE en el uso ad hoc por parte de no administradores; consulta [SPICE y Proxmox VE](spice-and-proxmox.md#network-allowlists)) |
| `web_allowed_networks` | `["127.0.0.0/8", "::1/128"]` | Destinos permitidos para las sesiones web. Modo contenedor: el proxy de rustguac lo comprueba para cada dirección a la que se conecta una página. Modo host: el host de la URL, comprobado al iniciar la sesión. |

Una entrada que lo abarca todo (`0.0.0.0/0`, `::/0`), o cualquier entrada más amplia que un `/8` (IPv4) o un `/10` (IPv6), no cubre las direcciones de loopback, link-local (incluido el servicio de metadatos de la nube en `169.254.169.254`), no especificadas ni otras direcciones de metadatos de la nube; añádelas explícitamente, en una entrada al menos así de estrecha, si una sesión las necesita. Las direcciones IPv6 mapeadas de IPv4 se comprueban como IPv4, así que `::/0` no admite IPv4. `127.0.0.2` nunca se permite. Consulta [Listas de redes permitidas](security.md#network-allowlists-ssrf-protection), incluida la nota sobre la actualización desde la 1.17.3 o anteriores.

## Proxies de confianza

| Clave | Predeterminado | Descripción |
|-----|---------|-------------|
| `trusted_proxies` | `[]` | CIDR de los proxies inversos cuyo X-Forwarded-For se considera de confianza (se lee de derecha a izquierda, saltando los saltos de confianza) |
| `rate_limit` | `false` | Activa la limitación de peticiones de la API. No es necesaria detrás de un proxy inverso que ya limite las peticiones. |
| `session_history_retention_days` | `90` | Días que se conserva el historial de sesiones en la base de datos. 0 = conservarlo para siempre. |

## Sección `[tls]`

Configura TLS para el servidor web y/o la conexión con guacd. No hay ningún interruptor `enabled`: la presencia de los campos correspondientes determina el comportamiento:

- **HTTPS del servidor**: indica tanto `cert_path` como `key_path` para servir HTTPS. Omítelos para servir HTTP sin cifrar (útil detrás de un proxy inverso que termina TLS, como Traefik/HAProxy).
- **TLS de guacd**: indica `guacd_cert_path` para conectarte a guacd por TLS. Es independiente del HTTPS del servidor.

Todos los campos son opcionales. La sección `[tls]` puede contener cualquier combinación.

| Clave | Descripción |
|-----|-------------|
| `cert_path` | Ruta del certificado HTTPS (PEM). Para HTTPS deben estar definidos tanto `cert_path` como `key_path`. |
| `key_path` | Ruta de la clave privada HTTPS (PEM). Para HTTPS deben estar definidos tanto `cert_path` como `key_path`. |
| `guacd_cert_path` | Certificado de confianza para la conexión TLS con guacd (independiente del HTTPS del servidor) |

**Ejemplos:**

HTTPS + TLS de guacd (alojado por ti):
```toml
[tls]
cert_path = "/opt/rustguac/tls/cert.pem"
key_path = "/opt/rustguac/tls/key.pem"
guacd_cert_path = "/opt/rustguac/tls/cert.pem"
```

Servidor HTTP + TLS de guacd (detrás de un proxy inverso):
```toml
[tls]
guacd_cert_path = "/opt/rustguac/tls/guacd-cert.pem"
```

Solo HTTPS (guacd en localhost, sin necesidad de TLS):
```toml
[tls]
cert_path = "/opt/rustguac/tls/cert.pem"
key_path = "/opt/rustguac/tls/key.pem"
```

## Sección `[oidc]`

Activa la autenticación OpenID Connect. Cuando está configurada, la interfaz web muestra un botón de inicio de sesión. La autenticación con clave de API sigue funcionando junto con OIDC.

| Clave | Predeterminado | Descripción |
|-----|---------|-------------|
| `issuer_url` | - | URL del emisor (issuer) del proveedor OIDC (obligatoria) |
| `client_id` | - | ID de cliente OIDC (obligatorio) |
| `client_secret` | - | Secreto de cliente OIDC (o usa la variable de entorno `OIDC_CLIENT_SECRET`) |
| `redirect_uri` | - | URI de redirección: `https://your-host/auth/callback` (obligatoria) |
| `default_role` | `operator` | Rol directo asignado a los usuarios nuevos en su primer inicio de sesión. Debe ser un rol integrado o personalizado existente; un rol desconocido impide que el servidor arranque aunque la sincronización esté desactivada. |
| `sync_role_on_login` | `false` | Restablece al iniciar sesión el rol directo de los usuarios sin coincidencia a `default_role`, incluidas las degradaciones. Los grupos que coinciden siempre conceden la unión de los roles asignados en lugar del rol directo, mientras sigan coincidiendo; un rol asignado nunca se guarda como rol directo. El rol directo del último administrador de roles está protegido. Consulta [Roles gestionados por SSO](roles-and-access-control.md#sso-managed-roles) |
| `auto_create_users` | `true` | Crea una cuenta en el primer inicio de sesión OIDC. Con `false`, solo pueden iniciar sesión los usuarios que ya están en la base de datos; añádelos con `rustguac add-user`, `POST /api/users` o la página Admin. Consulta [Solo los usuarios que hayas añadido](roles-and-access-control.md#only-users-you-have-added) |
| `auto_login` | `false` | Envía la página de inicio de sesión directamente al proveedor de identidad. `/login` sigue mostrando la página manual, para cambiar de cuenta o iniciar sesión con una clave de API; un error de SSO detiene la redirección para que no entre en bucle. |
| `groups_claim` | `groups` | Nombre del claim del JWT que contiene la pertenencia a grupos. Un nombre de grupo puede contener comas (un DN de LDAP); se conserva entero. |
| `extra_scopes` | `[]` | Scopes OIDC adicionales que solicitar |
| `ca_cert` | - | Ruta del certificado de CA (PEM) para verificar el proveedor OIDC |
| `tls_skip_verify` | `false` | Omite la verificación TLS (solo para depuración: expone secretos a ataques MITM) |

**Nota:** `issuer_url` debe coincidir **exactamente** con el URI del emisor descubierto, incluidos los puertos predeterminados y las barras finales. Por ejemplo, `https://idp.example.com/` y `https://idp.example.com` pueden tratarse como emisores distintos. Consulta `.well-known/openid-configuration` de tu proveedor para ver el valor canónico.

## Sección `[vault]`

Activa las conexiones respaldadas por Vault. Usa AppRole de forma predeterminada, lo que
requiere la variable de entorno `VAULT_SECRET_ID`. Configura `[vault.jwt_auth]` para usar
en su lugar un JWT de carga de trabajo; el modo JWT no requiere un role ID ni un SecretID de AppRole.

| Clave | Predeterminado | Descripción |
|-----|---------|-------------|
| `addr` | - | Dirección del servidor Vault (obligatoria) |
| `role_id` | - | Role ID de AppRole (obligatorio salvo que se configure `jwt_auth`) |
| `mount` | `secret` | Ruta de montaje de KV v2 |
| `base_path` | `rustguac` | Ruta base bajo el montaje |
| `namespace` | - | Namespace de Vault Enterprise / OpenBao |
| `instance_name` | - | Nombre de instancia para las entradas con ámbito de instancia |
| `tls_skip_verify` | `false` | Omite la verificación del certificado TLS (solo para desarrollo) |
| `ca_cert` | - | Ruta de un certificado de CA personalizado (PEM) para verificar el servidor Vault |
| `client_cert` | - | Ruta del certificado de cliente (PEM) para mTLS |
| `client_key` | - | Ruta de la clave privada del cliente (PEM) para mTLS (obligatoria si se define `client_cert`) |

### Autenticación con JWT de carga de trabajo

```toml
[vault]
addr = "https://vault.example.com:8200"
mount = "secret"
base_path = "rustguac"

[vault.jwt_auth]
mount = "workload-jwt"
role = "rustguac"
path = "/var/run/secrets/vault/token"
```

| Clave | Predeterminado | Descripción |
|-----|---------|-------------|
| `mount` | (obligatorio) | El montaje del método de autenticación JWT, no el montaje KV, por ejemplo `jwt` o `auth-k8s/jwt` |
| `role` | (obligatorio) | El rol en ese montaje |
| `path` | | Un archivo que contiene el JWT |
| `token_command` | | Un programa y sus argumentos que imprimen el JWT, y nada más, en stdout. Se ejecuta directamente, nunca a través de un shell; su salida nunca se registra |
| `token_command_timeout_secs` | `10` | Cuánto tiempo puede ejecutarse `token_command` antes de terminarlo |

Indica exactamente uno de `path` y `token_command`. El token se vuelve a obtener en
cada inicio de sesión y reautenticación, así que siempre se usa el token rotado.
El modo JWT tiene prioridad sobre AppRole y nunca recurre a él cuando el token
falta, está vacío o es rechazado. Los comandos `import-guacamole` y `vault-migrate`
inician sesión de la misma forma.
Úsalo con la autenticación JWT de Vault/OpenBao configurada para verificar el emisor del token,
la audiencia y la identidad exacta de la carga de trabajo. Es independiente del inicio de sesión OIDC de los usuarios.

El mismo bloque anidado funciona como `[vault_shared.jwt_auth]` y
`[vault_local.jwt_auth]`; solo los backends en modo AppRole necesitan su variable de entorno con el SecretID.
Consulta [Integraciones](integrations.md#workload-jwt-authentication) para configuraciones con Kubernetes,
Nomad, SPIRE y máquinas virtuales en la nube.

### Varios backends de Vault (recuperación ante desastres)

De forma predeterminada, el único `[vault]` sirve tanto el ámbito compartido como el de instancia (local)
de la libreta de direcciones. Para la recuperación ante desastres en una flota, puedes dar a cada ámbito su propio Vault
para que, si uno no está accesible, no arrastre al otro. Añade uno o
ambos de los bloques opcionales de abajo; cada uno admite las mismas claves que `[vault]`.

| Bloque | Sirve | Variable de entorno del Secret ID |
|-------|--------|-------------------|
| `[vault]` | Predeterminado/alternativa para cualquier ámbito sin un backend dedicado; también aloja la clave LUKS | `VAULT_SECRET_ID` |
| `[vault_shared]` | El ámbito `shared` | `VAULT_SHARED_SECRET_ID` |
| `[vault_local]` | El ámbito `instance` (local) | `VAULT_LOCAL_SECRET_ID` |

Un `[vault]` solo, sin sustituciones, se comporta exactamente como un despliegue con un único Vault,
así que nada cambia en las instalaciones existentes. Cada backend se conecta, reintenta y
renueva su token de forma independiente. Si un backend dedicado no está accesible, ese
ámbito aparece como temporalmente no disponible en el árbol de Conexiones mientras los
demás ámbitos siguen funcionando.

Cuando se usa `[vault_local]`, define su `instance_name` con el valor bajo el que se guardaron
originalmente los datos, para que las rutas `instance/<name>/` coincidan. Dividir un
despliegue existente con un único Vault es una copia única con el subcomando
`vault-migrate` (consulta
[Dividir en varios Vault](migration.md#splitting-to-multiple-vaults-disaster-recovery)).

```toml
# Vault principal/local (siempre accesible en esta instancia)
[vault]
addr = "https://127.0.0.1:8200"
role_id = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
instance_name = "dc1"

# Vault central opcional compartido por toda la flota
[vault_shared]
addr = "https://vault-central.example.com:8200"
role_id = "yyyyyyyy-yyyy-yyyy-yyyy-yyyyyyyyyyyy"
```

Opción de nivel superior relacionada:

| Clave | Predeterminado | Descripción |
|-----|---------|-------------|
| `user_credentials_default_scope` | `local` | Dónde se guarda una nueva variable de credenciales por usuario cuando hay más de un backend configurado: `local` (se queda en esta instancia y sobrevive a una caída del Vault central) o `shared` (se propaga a toda la flota). Se ignora con un único Vault. |

## Sección `[drive]`

Activa la transferencia de archivos para RDP (redirección de unidades) y SSH (SFTP).

| Clave | Predeterminado | Descripción |
|-----|---------|-------------|
| `enabled` | `false` | Activa la unidad/transferencia de archivos |
| `drive_path` | `./drives` | Directorio base para el almacenamiento por sesión |
| `drive_name` | `Shared Drive` | Nombre que se muestra en la sesión RDP remota |
| `allow_download` | `true` | Permite descargar archivos desde el equipo remoto |
| `allow_upload` | `true` | Permite subir archivos al equipo remoto |
| `cleanup_on_close` | `true` | Elimina el directorio de la unidad de la sesión al desconectar |
| `retention_secs` | `0` | Retraso antes de la limpieza (0 = inmediata) |
| `luks_device` | - | Ruta del archivo contenedor LUKS |
| `luks_name` | `rustguac-drives` | Nombre en device-mapper |
| `luks_key_path` | - | Ruta KV de Vault de la clave de cifrado LUKS |

## Sección `[rdp]`

Valores predeterminados específicos de RDP y política administrativa.

| Clave | Predeterminado | Descripción |
|-----|---------|-------------|
| `default_auth_pkg` | `ntlm` | Paquete de autenticación NLA/CredSSP (`ntlm`, `kerberos` o `negotiate`) |
| `allow_printing` | `false` | Permite la redirección de impresoras RDP. Los trabajos de impresión entregan datos remotos al navegador, así que esta política controlada por el administrador se aplica incluso cuando las descargas de archivos están desactivadas. |
| `printing_method` | `download` | Cómo trata el navegador los PDF de impresión: `download` guarda el PDF como archivo; `trigger_print` abre el diálogo de impresión local del navegador. Este último añade un permiso de marco `blob:` solo a las páginas de cliente con la impresión activada. |

## Sección `[proxmox]`

Cómo confía rustguac en el certificado de una API de Proxmox VE. Las sesiones de Proxmox lo verifican salvo que la entrada o la solicitud establezca `proxmox_verify_tls = false`. Proxmox trae una CA de clúster autofirmada, así que un clúster cuyo certificado de API no procede de una CA en la que la máquina de rustguac ya confía necesita una de estas líneas. Consulta [Verificación TLS para Proxmox](spice-and-proxmox.md#tls-verification-for-proxmox).

| Clave | Predeterminado | Descripción |
|-----|---------|-------------|
| `ca_file` | ninguno | Archivo PEM de certificados de CA en los que confiar además de los del sistema, por ejemplo una copia del `/etc/pve/pve-root-ca.pem` de un nodo. El certificado de la API debe seguir llevando el nombre de host (o la dirección) que se usa en `proxmox_url`. |
| `tls_fingerprints` | `[]` | Huellas SHA-256 de certificados de API que se aceptan tal cual, sean cuales sean su emisor o sus nombres, por ejemplo `["AB:CD:...:EF"]` (los dos puntos son opcionales). Una por nodo cuando `proxmox_url` apunta a nodos distintos. |

```toml
[proxmox]
ca_file = "/etc/rustguac/pve-root-ca.pem"
# o
tls_fingerprints = ["AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89"]
```

## Sección `[theme]`

Personaliza el aspecto de la interfaz: ajuste base, colores individuales y logotipo. Todos los campos son opcionales. Un ejemplo mínimo:

```toml
[theme]
preset = "light"
logo_url = "/acme-logo.png"
themes_dir = "/etc/rustguac/themes"
allowed_presets = ["light", "dark"]
hide_title = false
primary_color = "#003366"
accent_color = "#FF6600"
```

Claves adicionales de `[theme]`: `themes_dir` carga archivos `.toml` sueltos y plugins de directorio fuera de `static_path`, `allowed_presets` limita el selector de temas de Preferencias a los ids indicados (manteniendo válido `preset`), y `hide_title` oculta visualmente el título de la cabecera cuando se usa un logotipo con el nombre.

**Consulta [themes.md](themes.md) para la referencia completa**: lista de ajustes integrados, todos los campos que se pueden sustituir, el selector por usuario, los plugins de directorio y las reglas de seguridad de los recursos.

Coloca el archivo del logotipo en el directorio `static_path` (por ejemplo, `/opt/rustguac/static/acme-logo.png`). En Docker, móntalo como volumen:
```
-v /path/to/acme-logo.png:/opt/rustguac/static/acme-logo.png:ro
```

## Sección `[i18n]`

Configura las traducciones de la interfaz cargadas desde disco. Todos los campos son opcionales; si se omiten y no hay archivos de idioma adicionales, rustguac se queda en el inglés integrado sin peticiones adicionales.

| Clave | Tipo | Predeterminado | Descripción |
|-----|------|---------|-------------|
| `default_locale` | string | `"en"` | Código de idioma predeterminado cuando no coincide ninguna elección del usuario ni del navegador. |
| `locales_dir` | string | (sin definir) | Directorio externo de paquetes `<lang>.json` o `<lang>/locale.json`. Sustituye a `<static_path>/locales/`. |
| `detect_browser` | bool | `true` | Compara con `navigator.languages` antes de recurrir a `default_locale`. rustguac incluye alemán, español, polaco y ruso, así que con `true` un navegador que prefiere uno de ellos lo muestra; configura `false` para mantener `default_locale` salvo que un usuario elija otro idioma en Preferencias. |

Consulta [i18n.md](i18n.md) para el formato de los paquetes, las reglas de precedencia y un ejemplo de montaje en Docker.

## Sección `[recording]`

Controla el comportamiento de la grabación de sesiones y la gestión del disco.

| Clave | Tipo | Predeterminado | Descripción |
|-----|------|---------|-------------|
| `path` | string | `recording_path` | Ruta de los archivos de grabación. Sustituye al `recording_path` de nivel superior. |
| `enabled` | bool | `true` | Si la grabación está activada globalmente. |
| `max_disk_percent` | integer | `80` | Elimina las grabaciones más antiguas cuando el uso del disco supera este porcentaje. 0 = desactivado. |
| `max_recordings` | integer | `0` | Conserva como máximo este número de grabaciones en total. 0 = sin límite. |
| `rotation_interval_secs` | integer | `300` | Con qué frecuencia (en segundos) se ejecuta la comprobación de rotación. |
| `typescript_path` | string | (sin definir) | Directorio para los archivos de registro de terminal SSH (texto bruto del terminal). Sin definir = desactivado. Ver más abajo. |
| `typescript_name` | string | `{connection}-{user}-{date}-{time}` | Plantilla del nombre de archivo de los registros de terminal. Los tokens se enumeran más abajo. |
| `create_typescript_path` | bool | `false` | Pide a guacd que cree `typescript_path` si no existe. |
| `mp4_enabled` | bool | `true` | Ofrece las grabaciones como descargas MP4 (ver más abajo). Se desactiva por sí solo cuando guacenc no está instalado. |
| `guacenc_path` | string | `/opt/rustguac/bin/guacenc` | El binario de guacenc que convierte las grabaciones. |
| `mp4_cache_path` | string | `<path>/mp4-cache` | Dónde se guardan los MP4 convertidos. |
| `mp4_cache_hours` | integer | `24` | Elimina un MP4 convertido este número de horas después de crearse. |
| `mp4_max_jobs` | integer | `1` | Conversiones que se ejecutan a la vez; las demás esperan su turno. |
| `mp4_timeout_secs` | integer | `1800` | Abandona una conversión tras este número de segundos. |
| `mp4_bitrate` | integer | `2000000` | Tasa de bits del vídeo, en bits por segundo. |
| `mp4_max_width`, `mp4_max_height` | integer | `1920`, `1080` | Tamaño máximo del vídeo. Las grabaciones más grandes se reducen para caber, conservando su proporción. |

```toml
[recording]
enabled = true
max_disk_percent = 80
max_recordings = 1000
rotation_interval_secs = 300
```

### Registro de terminal SSH

La grabación gráfica anterior captura la sesión como un flujo de Guacamole
reproducible. Para las sesiones SSH puedes además escribir un
**registro de terminal** (typescript): un log en texto plano de toda la salida del terminal, compatible
con las herramientas estándar `script` / `scriptreplay` y fácil de
filtrar con grep. Está pensado para auditoría y cumplimiento normativo (un registro legible
de lo que se escribió y se vio en un switch o un servidor).

El registro de terminal **se activa por conexión y está desactivado de forma predeterminada**. Hacen falta
dos cosas: `typescript_path` debe estar definido aquí (el "dónde" global),
y la entrada de conexión concreta debe tener marcada **Activar el registro de terminal
para esta sesión** en su Configuración de grabación (página Conexiones, solo
entradas SSH). Una conexión con la casilla sin marcar, o cualquier sesión que no sea
SSH, no escribe ningún registro de terminal. Las conexiones SSH ad hoc (Conectar a un host) no tienen
entrada; para un usuario que no es administrador, nunca graban un registro de terminal.

El registro de terminal lo genera guacd, así que el proceso guacd debe poder escribir en
`typescript_path`. En una instalación estándar, guacd se ejecuta con el mismo usuario `rustguac`
que el servicio principal, así que una ruta de la que es propietario funciona sin más; `create_typescript_path
= true` permite que guacd cree el directorio. guacd escribe dos archivos por sesión,
`NAME` y `NAME.timing`.

Cuando existen registros de terminal, la página Grabaciones muestra una sección **Registros de terminal SSH**
(poweruser o superior) que enumera cada uno con su nombre, tamaño y hora. Esto
es **solo un listado, a propósito**: el contenido de texto nunca se puede descargar a través de
la interfaz web (un registro de terminal puede contener contraseñas escritas en prompts o secretos
mostrados en pantalla), así que un poweruser puede confirmar que se grabó una sesión,
mientras que obtener el log real sigue requiriendo acceso directo al
host o al almacenamiento de rustguac.

```toml
[recording]
typescript_path = "/opt/rustguac/data/typescripts"
typescript_name = "{connection}-{user}-{date}-{time}"
create_typescript_path = true
```

**Tokens del nombre de archivo.** guacd no aplica plantillas a los nombres de los registros de terminal (usa
el nombre tal cual y solo añade un sufijo numérico para no
sobrescribir un archivo existente). Por eso rustguac expande sus propios tokens
en `typescript_name` antes de entregárselo, para que cada archivo sea identificable:

| Token | Se expande a |
|-------|-----------|
| `{user}` | Nombre de usuario de la sesión |
| `{connection}` | Nombre de la entrada de la libreta de direcciones (recurre al nombre de host en las sesiones ad hoc) |
| `{host}` | Nombre de host de destino |
| `{date}` | Fecha de conexión, UTC `YYYYMMDD` |
| `{time}` | Hora de conexión, UTC `HHMMSS` |
| `{session}` | Los 8 primeros caracteres del id de sesión |

Los valores sustituidos se depuran a `[A-Za-z0-9_-]` (todo lo demás
pasa a ser `-`), así que nombres de usuario como `alice@example.com` y nombres de entrada
de texto libre siempre se reducen a un nombre base seguro sin separadores de ruta.
Los `{tokens}` desconocidos se dejan sin tocar.

> **Nota:** estos son tokens propios de rustguac, no de guacd, y no tienen
> relación con las [variables de credenciales](credential-variables.md) (que usan la
> sintaxis `$name` y solo se aplican a los campos de credenciales de las entradas de conexión).
> Los tokens propios de guacd `${GUAC_*}` **no** se interpretan en los registros de terminal.

El registro de pulsaciones de teclas en la grabación *gráfica* (`recording-include-keys`
de guacd, que se puede analizar con `guaclog`) es un mecanismo aparte
que depende de la grabación gráfica realizada por guacd, que rustguac no
usa (graba él mismo el flujo que pasa por el proxy). Por eso no está conectado;
el registro de terminal es la vía soportada para la auditoría en texto.

### Descargas MP4

Una grabación `.guac` solo se reproduce en el reproductor propio de rustguac. La página Grabaciones
también puede darte un MP4 que se reproduce en cualquier sitio (VLC, un navegador, un editor
de vídeo): haz clic en **mp4** junto a una grabación. rustguac la convierte en
segundo plano con `guacenc`, que viene con guacamole-server, y el archivo
se descarga cuando está listo. Convertir una sesión larga lleva un rato, así que el
botón muestra **convirtiendo...** hasta entonces.

- Pueden obtener el MP4 las mismas personas que pueden descargar la grabación: el usuario
  que abrió la sesión y los admins (consulta
  [Grabaciones](roles-and-access-control.md#recordings)).
- Una grabación cuya sesión sigue en curso no se convierte, ya que el
  archivo no está terminado.
- Los archivos convertidos se guardan en `mp4_cache_path` durante `mp4_cache_hours`, así que una
  segunda descarga es instantánea, y se eliminan cuando se elimina su grabación. Cuando la
  rotación necesita espacio en disco, los elimina todos antes de tocar ninguna
  grabación.
- El vídeo tiene el tamaño propio de la grabación, reducido para caber en
  `mp4_max_width` x `mp4_max_height`.
- El botón solo aparece cuando guacenc está instalado. Forma parte del
  `.deb`, de la imagen de Docker y de `install.sh` desde la 1.11.1; en una compilación sin
  él, el botón no se muestra.

Para convertir grabaciones tú mismo, por ejemplo un lote para una auditoría, ejecuta
guacenc en el host de rustguac. Escribe `<recording>.m4v` (un archivo MP4)
junto al archivo de entrada, así que copia antes las grabaciones a algún sitio con permiso de escritura:

```bash
cp /opt/rustguac/recordings/<id>.guac /tmp/
/opt/rustguac/bin/guacenc -s 1920x1080 -r 2000000 /tmp/<id>.guac
# -> /tmp/<id>.guac.m4v
```

guacenc informa de los fallos en su salida pero termina con 0 en cualquier caso, así que comprueba
que el archivo `.m4v` existe.

#### Cifrado en reposo (LUKS)

Los registros de terminal se escriben en texto plano. Para cifrarlos en reposo sin infraestructura
adicional, apunta `typescript_path` a un subdirectorio del
volumen de unidades cifrado con LUKS que rustguac ya gestiona (consulta la
[sección `[drive]`](#drive-section)). rustguac abre y monta ese volumen al
arrancar (con la clave obtenida de Vault) y lo desmonta al apagarse, así que el directorio
está disponible siempre que rustguac está en ejecución, y los archivos están cifrados en el
dispositivo de bloques en reposo (equipo apagado, robo del disco, copias de seguridad del dispositivo de bloques).

```toml
[drive]
drive_path = "/mnt/rustguac-drives"
luks_device = "/dev/disk/by-uuid/..."   # tu volumen LUKS
luks_key_path = "secret/rustguac/luks"  # ruta KV de Vault que contiene la clave

[recording]
typescript_path = "/mnt/rustguac-drives/typescripts"
create_typescript_path = true
```

Esta es hoy la forma recomendada de proteger los registros de terminal en reposo. Ten en cuenta sus
límites: mientras rustguac está en ejecución el volumen está montado, así que los archivos son
texto plano para cualquiera con acceso al host (el mismo modelo de amenazas que la función de
unidades), y es una sola clave para todo el volumen en lugar de una por conexión.
El cifrado por archivo con clave por conexión se sigue como una solicitud de función
aparte, a la espera de que haya demanda.

## Sección `[web]`

Cómo se ejecutan las sesiones web. **Todas las claves son opcionales, y también la sección:** sin ninguna sección `[web]`, las sesiones web se ejecutan en contenedores con los valores predeterminados de abajo. Consulta [Sesiones de navegador web](web-sessions.md) para ver cómo funcionan los dos modos.

**El modo contenedor necesita** Docker en la máquina de rustguac y que el usuario `rustguac` pueda usar su socket (`sudo usermod -aG docker rustguac` y después reinicia rustguac), o el socket compatible con Docker de Podman (consulta [Podman](web-sessions.md#podman)). Si actualizas desde la 1.15 o anterior: lee primero [Actualización](web-sessions.md#upgrading-from-115-or-earlier), para saber qué puede comportarse de otra forma. Para seguir ejecutando Chromium en la máquina de rustguac como antes de la 1.16, configura `default_mode = "host"`.

| Clave | Tipo | Predeterminado | Descripción |
|-----|------|---------|-------------|
| `default_mode` | string | `"container"` | Dónde se ejecuta el navegador de una sesión web cuando su entrada no lo elige: `"container"` o `"host"`. Las sesiones ad hoc siempre usan este valor. |
| `allow_host_mode` | bool | `true` | Si las entradas pueden elegir el modo host. `false` = solo contenedores. |
| `default_browser` | string | `"chromium"` | Navegador cuando una entrada no lo elige: `"chromium"` o `"firefox"`. El modo host solo ejecuta Chromium. |
| `docker_socket` | string | `"/var/run/docker.sock"` | Socket de la API del entorno de contenedores: el de Docker o el de Podman (consulta [Podman](web-sessions.md#podman)). Docker sin root (rootless) no está soportado. |
| `pull_images` | bool | `true` | Descarga una imagen de navegador que falta: la del navegador predeterminado en segundo plano al arrancar (cuando el modo contenedor es el predeterminado), cualquier otra la primera vez que se necesita. `false` = un administrador descarga las imágenes de antemano. |
| `image_refresh_hours` | integer | `24` | Con qué frecuencia se comprueba si hay una copia más reciente de cada imagen de navegador que ya está en este host, empezando al arrancar. Las imágenes publicadas se recompilan cuando Debian publica correcciones de los navegadores, con la misma etiqueta, así que así es como esas correcciones llegan a las sesiones nuevas. Las sesiones que ya están en ejecución conservan su copia; una copia sustituida se elimina cuando ningún contenedor la usa, igual que las imágenes de navegador que `[web.images]` ya no nombra, como las de una versión anterior de rustguac. Necesita `pull_images`. `0` = nunca. |
| `socket_dir` | path | `"/run/rustguac/web"` | Directorio para los sockets de cada sesión. Como máximo 60 bytes (las rutas de socket Unix están limitadas a 108). La unidad de systemd crea `/run/rustguac`. |
| `memory_limit_mb` | integer | `2048` | Límite de memoria por contenedor de navegador, en MB. Es un tope, no una reserva. Un sitio con mucha actividad como yahoo.com ronda 1 GB en reposo; por encima del límite, el kernel mata un proceso de página y Chromium muestra "Aw, Snap" con el código de error 9. |
| `cpu_limit` | float | `2.0` | Límite de CPU por contenedor de navegador, en núcleos. `0` = sin límite. Los navegadores dibujan las páginas por software, y los sitios con mucha actividad (anuncios, vídeo) usan más de un núcleo incluso en reposo. |
| `pids_limit` | integer | `4096` | Procesos e hilos por contenedor de navegador, como protección frente a una página descontrolada. Chromium cuenta cada hilo, y un sitio con mucha actividad como yahoo.com llega a cerca de 700 mientras carga; cuando se alcanza el límite, los procesos de página fallan y la página se queda en blanco. |
| `shm_size_mb` | integer | `256` | Tamaño de `/dev/shm` por contenedor de navegador, en MB. |
| `ready_timeout_secs` | integer | `20` | Segundos de espera a la pantalla de un contenedor nuevo antes de que la sesión falle. |
| `proxy` | string | `"direct"` | Adónde va el tráfico del navegador después del proxy de rustguac: `"direct"` (rustguac se conecta al sitio) o un nombre de `[web.upstreams]`. Las entradas pueden elegir el suyo. |
| `proxy_filter` | bool | `true` | `true`: rustguac aplica primero los dominios permitidos de la entrada y `web_allowed_networks`. `false`: el tráfico se reenvía sin tocar al proxy de salida, que lo decide todo; necesita que `proxy` apunte a un proxy de salida. |
| `idle_timeout_mins` | integer | `3` | Minutos que se conserva el navegador de una sesión web después de que el espectador se desconecte, para que al volver a conectarse a la misma entrada lo recupere tal como estaba. `0` no lo conserva nunca. Consulta [Sesiones web: reconexión](web-sessions.md#reconnecting-after-a-disconnect). |
| `ca_certs` | list of paths | `[]` | Archivos PEM de certificados de CA en los que confían todas las sesiones web en contenedor, además de las raíces propias del navegador. Se leen al iniciar cada sesión. Las entradas pueden añadir los suyos. |
| `apparmor_profile` | string | *(sin definir)* | Perfil de AppArmor para los contenedores de navegador. Sin definir: el predeterminado del entorno de contenedores, salvo que bloquee los sandboxes de los navegadores, en cuyo caso los contenedores se ejecutan sin AppArmor y el log lo indica (consulta [AppArmor](web-sessions.md#apparmor)). |

`[web.images]`:

| Clave | Predeterminado | Descripción |
|-----|---------|-------------|
| `chromium` | `"sol1/rustguac-web-chromium:<version>"` | Imagen de Chromium. La predeterminada es la imagen publicada con la versión de rustguac en ejecución. |
| `firefox` | `"sol1/rustguac-web-firefox:<version>"` | Imagen de Firefox, igualmente. |

`[web.upstreams]`: proxies HTTP de salida con nombre, `name = "host:port"`. Predeterminado: ninguno. Las entradas eligen uno por su nombre en el editor.

Ejemplo: contenedores, con un Squid local delante del cual filtra rustguac:

```toml
[web]
proxy = "squid"

[web.upstreams]
squid = "127.0.0.1:3128"
```

Ejemplo: mantener el modo host como predeterminado pero permitir que las entradas usen contenedores:

```toml
[web]
default_mode = "host"
```

## Sección `[vdi]`

Activa las sesiones VDI (Virtual Desktop Infrastructure, infraestructura de escritorios virtuales) con contenedores Docker. Cada usuario recibe un escritorio Linux efímero en un contenedor Docker, al que se accede por xrdp a través de guacd.

**Requisitos previos:** Docker debe estar instalado en el host y el usuario `rustguac` debe pertenecer al grupo `docker`. Consulta [Contenedores de escritorio VDI](vdi.md) para la configuración completa.

| Clave | Tipo | Predeterminado | Descripción |
|-----|------|---------|-------------|
| `enabled` | bool | `false` | Activa las sesiones VDI. |
| `docker_socket` | string | `/var/run/docker.sock` | Ruta del socket del daemon de Docker. |
| `default_cpu_limit` | float | `0` | Límite de CPU predeterminado para los contenedores (núcleos fraccionarios, por ejemplo 2.0). 0 = sin límite. |
| `default_memory_limit` | integer | `0` | Límite de memoria predeterminado en MB. 0 = sin límite. |
| `ready_timeout_secs` | integer | `30` | Segundos de espera a que xrdp esté listo en un contenedor nuevo. |
| `port_range_start` | integer | *(ninguno)* | Primer puerto de localhost al que Docker puede vincular el RDP de VDI. Debe definirse junto con `port_range_end`. |
| `port_range_end` | integer | *(ninguno)* | Último puerto de localhost al que Docker puede vincular el RDP de VDI. Debe definirse junto con `port_range_start`. |
| `container_hook_script` | string | *(ninguno)* | Script de hook opcional para los contenedores VDI. Se llama como `<script> up <port> <container_id> <container_name>` antes de las comprobaciones de disponibilidad y como `<script> down <port> <container_id> <container_name>` antes de la eliminación. |
| `container_hook_timeout_secs` | integer | `10` | Segundos de espera al script de hook de los contenedores VDI. |
| `idle_timeout_mins` | integer | `60` | Minutos que sigue existiendo un contenedor después de que se desconecte la última sesión. 0 = eliminarlo de inmediato. |
| `allowed_images` | list | `[]` | Imágenes de Docker permitidas (coincidencia exacta). Vacía = permitir todas para las entradas y los admins; una sesión ad hoc de alguien que no es admin solo puede elegir una imagen de la lista, o recibe `default_image`. |
| `default_image` | string | *(ninguno)* | Imagen para una sesión VDI ad hoc que no nombra ninguna imagen de `allowed_images`, y para una entrada sin `container_image`. Si no se define ninguna de las dos, quien no es admin no puede iniciar VDI ad hoc. Consulta [Sesiones VDI ad hoc](vdi.md#ad-hoc-vdi-sessions). |
| `pids_limit` | integer | `4096` | Número máximo de procesos e hilos por contenedor VDI. 0 = sin límite. |
| `no_new_privileges` | bool | `true` | Inicia los contenedores VDI con `no-new-privileges` (los programas set-user-ID como `sudo` no obtienen nada). Ponlo a `false` para imágenes cuyos usuarios necesitan `sudo`. |
| `cap_add` | list | `[]` | Capacidades de Linux adicionales para los contenedores VDI, además del conjunto reducido descrito en [Refuerzo de los contenedores](vdi.md#container-hardening). |
| `home_base` | string | *(ninguno)* | Directorio base para los directorios personales persistentes de los usuarios. Cada usuario recibe `{home_base}/{username}` montado en el contenedor, con el nombre de su [nombre de cuenta VDI](vdi.md#account-names). |

```toml
[vdi]
enabled = true
idle_timeout_mins = 60
# port_range_start = 39000
# port_range_end = 39999
# container_hook_script = "/opt/rustguac/vdi-container-hook.sh"
# container_hook_timeout_secs = 10
home_base = "/vdi-homes"
# allowed_images = ["myregistry/desktop:latest"]
# default_image = "myregistry/desktop:latest"
```

## Variables de entorno

| Variable | Descripción |
|----------|-------------|
| `OIDC_CLIENT_SECRET` | Sustituye el secreto de cliente OIDC del archivo de configuración |
| `VAULT_SECRET_ID` | Secret ID de AppRole de Vault para `[vault]` |
| `VAULT_SHARED_SECRET_ID` | Secret ID de AppRole de Vault para `[vault_shared]` (solo si está configurado) |
| `VAULT_LOCAL_SECRET_ID` | Secret ID de AppRole de Vault para `[vault_local]` (solo si está configurado) |
| `RUST_LOG` | Nivel de log (por ejemplo, `info`, `debug`, `rustguac=debug`) |

### Definir variables de entorno para systemd

La unidad de systemd incluida (`rustguac.service`) no contiene de forma predeterminada una directiva `EnvironmentFile`. Para proporcionar secretos como `VAULT_SECRET_ID` y `OIDC_CLIENT_SECRET`, crea un drop-in de systemd que la sustituya:

**1. Crea el archivo de entorno** con tus secretos:

```bash
cat > /opt/rustguac/env <<'EOF'
VAULT_SECRET_ID=your-vault-secret-id
OIDC_CLIENT_SECRET=your-oidc-client-secret
EOF
chmod 600 /opt/rustguac/env
chown rustguac:rustguac /opt/rustguac/env
```

**2. Crea una sustitución de systemd** para cargar el archivo de entorno:

```bash
sudo systemctl edit rustguac
```

Esto abre un editor. Añade lo siguiente:

```ini
[Service]
EnvironmentFile=/opt/rustguac/env
```

Guarda y cierra. Esto crea un archivo drop-in en `/etc/systemd/system/rustguac.service.d/override.conf`.

**3. Recarga y reinicia:**

```bash
sudo systemctl daemon-reload
sudo systemctl restart rustguac
```

La sustitución se mantiene entre actualizaciones del paquete: `dpkg` no sobrescribe los archivos del directorio `.d/`.

### Comprobar el entorno

Para confirmar que el archivo de entorno se carga:

```bash
sudo systemctl show rustguac | grep EnvironmentFile
```

Deberías ver:

```
EnvironmentFile=/opt/rustguac/env
```
