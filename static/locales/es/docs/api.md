---
source_sha256: 751b48f5948c9e6e5eae9193e700701d91a40c893271c7497c79d45b2bc80c02
---

# Referencia de la API

Todos los endpoints de la API están bajo `/api/`. La autenticación se hace mediante la cabecera `Authorization: Bearer <api-key>`, la cabecera `X-API-Key: <key>` o la cookie de sesión OIDC.

## Estado

### `GET /api/health`

No requiere autenticación. Devuelve 200 OK mientras el servidor está en marcha.

## Conexión rápida

### `GET /api/connect`

Endpoint de conexión rápida para integraciones externas (por ejemplo, NetBox Custom Links). Crea una sesión y redirige a la página del cliente. Si el usuario no está autenticado y OIDC está configurado, redirige al inicio de sesión SSO y vuelve tras la autenticación.

**Modo ad hoc** (poweruser o superior):

    /api/connect?hostname=10.0.1.50&protocol=ssh

**Modo de conexiones** (operator o superior):

    /api/connect?scope=shared&folder=production&entry=web-server-01

| Parámetro | Tipo | Descripción |
|-----------|------|-------------|
| `protocol` | string | Modo ad hoc: `ssh`, `rdp`, `vnc` o `web` (predeterminado: ssh). Modo de conexiones: cuál de los [protocolos](#multi-protocol-entries) de la entrada se abre, por nombre (y si no, por tipo); de forma predeterminada, el primario |
| `hostname` | string | Nombre de host o IP del destino |
| `port` | integer | Puerto de destino (si se omite, se usa el predeterminado del protocolo) |
| `username` | string | Nombre de usuario (opcional) |
| `url` | string | URL de destino (sesiones web) |
| `scope` | string | Ámbito de las conexiones: `shared` o `instance` |
| `folder` | string | Nombre de la carpeta de conexiones |
| `entry` | string | Nombre de la entrada de conexiones |
| `width` | integer | Ancho de pantalla en píxeles |
| `height` | integer | Alto de pantalla en píxeles |
| `dpi` | integer | DPI de la pantalla |
| `timezone` | string | La zona horaria IANA del navegador, por ejemplo `Europe/Berlin` (opcional, consulta [zona horaria](#time-zone)) |

Cuando se indican `scope`, `folder` y `entry`, el endpoint se conecta a través de las conexiones (credenciales desde Vault). Si no, crea una sesión ad hoc. En el modo ad hoc no se pasan credenciales en la URL: si el destino requiere autenticación, el usuario verá la solicitud de inicio de sesión de guacd.

En el modo de conexiones, `&protocol=ssh` abre el protocolo SSH de la entrada; los enlaces sin él abren el primario, de modo que los enlaces creados antes de las entradas multiprotocolo siguen funcionando. Un protocolo que el usuario no puede usar se responde igual que uno que no existe (`404`).

Si la entrada de conexiones tiene `prompt_credentials: true`, o no tiene contraseña/clave almacenada y no está configurada como `no_password`, el endpoint devuelve un formulario de credenciales integrado en lugar de crear la sesión de inmediato. El usuario introduce las credenciales, que se envían por POST al endpoint de conexión y se usan solo para esa sesión (nunca se almacenan). Una entrada sin secreto propio que está cubierta por las [credenciales predeterminadas de la carpeta](credential-variables.md#folder-default-credentials) se conecta con ellas, exactamente igual que desde la página Conexiones.

Consulta [Integración con NetBox](netbox.md) para usarlo con NetBox Custom Links.

## Sesiones

### `POST /api/sessions`

Crea una sesión nueva. Requiere el rol **poweruser** o superior.

**Sesión SSH (contraseña):**

```json
{
  "session_type": "ssh",
  "hostname": "10.0.0.1",
  "port": 22,
  "username": "root",
  "password": "secret"
}
```

**Sesión SSH (par de claves efímero):**

```json
{
  "session_type": "ssh",
  "hostname": "10.0.0.1",
  "username": "root",
  "generate_keypair": true
}
```

La respuesta incluye la clave pública en el campo `banner_text`. La conexión SSH se aplaza hasta que el usuario hace clic en "Continuar" en la página del banner.

**Sesión SSH (clave privada):**

```json
{
  "session_type": "ssh",
  "hostname": "10.0.0.1",
  "username": "root",
  "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n..."
}
```

**Sesión RDP:**

```json
{
  "session_type": "rdp",
  "hostname": "10.0.0.1",
  "port": 3389,
  "username": "Administrator",
  "password": "secret",
  "ignore_cert": true,
  "domain": "EXAMPLE"
}
```

**Sesión RDP a través de un RD Gateway:**

```json
{
  "session_type": "rdp",
  "hostname": "workstation.internal",
  "port": 3389,
  "gateway_hostname": "gateway.example.com",
  "gateway_port": 443,
  "gateway_username": "alice",
  "gateway_password": "gateway-secret",
  "gateway_domain": "EXAMPLE",
  "load_balance_info": "tsv://MS Terminal Services Plugin.1.Terminal"
}
```

`gateway_port` vale 443 de forma predeterminada. Cuando hay un gateway configurado, el destino RDP se resuelve desde el lado del gateway, así que rustguac no resuelve ni comprueba el destino interno contra su lista de redes RDP permitidas local. El propio gateway debe resolverse dentro de `rdp_allowed_networks` en cada sesión. Las sesiones ad hoc restringidas fijan la conexión al gateway a la dirección IP que superó la comprobación; FreeRDP comprueba entonces el certificado del gateway contra esa IP, por lo que la validación del nombre del certificado puede fallar a menos que esté activado `ignore_cert`. Las entradas guardadas y las sesiones de administrador conservan el nombre de host del gateway para validar el certificado. Por ahora, RD Gateway no se puede combinar con hosts de salto SSH.

Sin gateway ni hosts de salto, lo mismo se aplica al propio destino RDP y SPICE: las sesiones ad hoc de usuarios que no son admin se conectan a la dirección IP que superó la comprobación de la lista de redes permitidas, así que un certificado emitido para el nombre necesita `ignore_cert` (o, para SPICE, `spice_cert_subject`), y `auth_pkg` `kerberos` se rechaza para un destino indicado por nombre. Las entradas guardadas y las sesiones de administrador conservan el nombre cuando todas las direcciones a las que resuelve están permitidas. Consulta [Listas de redes permitidas](security.md#network-allowlists-ssrf-protection).

**Sesión RDP con NLA Kerberos:**

```json
{
  "session_type": "rdp",
  "hostname": "fileserver.corp.example.com",
  "port": 3389,
  "username": "jdoe@CORP.EXAMPLE.COM",
  "password": "secret",
  "domain": "CORP.EXAMPLE.COM",
  "security": "nla",
  "auth_pkg": "kerberos",
  "kdc_url": "https://dc.corp.example.com/KdcProxy"
}
```

**Sesión VNC:**

```json
{
  "session_type": "vnc",
  "hostname": "10.0.0.1",
  "port": 5900,
  "password": "vnc-secret"
}
```

**Sesión de navegador web:**

```json
{
  "session_type": "web",
  "url": "https://example.com"
}
```

**Sesión web con autorrelleno y restricción de dominios:**

```json
{
  "session_type": "web",
  "url": "https://app.example.com",
  "username": "demo-user",
  "password": "demo-pass",
  "autofill": "[{\"url\":\"https://app.example.com\",\"username\":\"$USERNAME\",\"password\":\"$PASSWORD\"}]",
  "allowed_domains": ["app.example.com"],
  "disable_copy": true
}
```

El campo `autofill` es una cadena JSON que contiene un array de objetos con `url`, `username` y `password`. Los marcadores `$USERNAME` y `$PASSWORD` se sustituyen por las credenciales de la sesión. Varias entradas permiten cadenas de redirección SSO en las que se necesitan credenciales en dominios distintos.

**Sesión con túnel SSH de varios saltos (cualquier tipo):**

```json
{
  "session_type": "rdp",
  "hostname": "10.10.10.1",
  "port": 3389,
  "username": "Administrator",
  "password": "secret",
  "jump_hosts": [
    {
      "hostname": "bastion.example.com",
      "port": 22,
      "username": "jump-user",
      "password": "jump-pass"
    },
    {
      "hostname": "internal-gw.example.internal",
      "port": 22,
      "username": "gw-user",
      "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n..."
    }
  ]
}
```

**Sesión web con túnel SSH:**

```json
{
  "session_type": "web",
  "url": "https://internal-app.example.internal:8443/dashboard",
  "jump_hosts": [
    {
      "hostname": "bastion.example.com",
      "port": 22,
      "username": "jump-user",
      "password": "jump-pass"
    }
  ]
}
```

En las sesiones web, el túnel reenvía al host y puerto de la URL (deducido del esquema: 80 para HTTP, 443 para HTTPS, o el puerto explícito de la URL). La URL se reescribe como `{scheme}://127.0.0.2:{tunnel_port}{path}` para Chromium. Los destinos HTTPS mostrarán advertencias de certificado, ya que el nombre de host cambia.

El array `jump_hosts` define una cadena ordenada de saltos por bastiones SSH. Cada salto se conecta a través del túnel del salto anterior. El último salto reenvía al destino de la sesión. Los hosts de salto se admiten en todos los tipos de sesión.

**Los campos antiguos de host de salto único** (`jump_host`, `jump_port`, `jump_username`, `jump_password`, `jump_private_key`) se siguen aceptando por compatibilidad con versiones anteriores, pero `jump_hosts` tiene prioridad cuando se indican ambos.

**Todos los campos de sesión:**

| Campo | Tipo | Usado por | Descripción |
|-------|------|---------|-------------|
| `session_type` | string | Todos | `ssh`, `rdp`, `vnc`, `spice`, `proxmox`, `web` o `vdi` (obligatorio) |
| `hostname` | string | SSH, RDP, VNC | Nombre de host o IP del destino |
| `port` | integer | SSH, RDP, VNC | Puerto de destino (predeterminados: SSH=22, RDP=3389, VNC=5900) |
| `username` | string | SSH, RDP, VNC | Nombre de usuario para la autenticación (VNC: solo para servidores con autenticación por nombre de usuario, por ejemplo VeNCrypt, RealVNC, macOS) |
| `password` | string | SSH, RDP, VNC | Contraseña (VNC la usa como contraseña VNC) |
| `private_key` | string | SSH | Clave privada OpenSSH en PEM |
| `generate_keypair` | boolean | SSH | Genera un par de claves Ed25519 efímero |
| `url` | string | Web | URL de destino de la sesión de navegador web |
| `domain` | string | RDP | Dominio de Windows |
| `gateway_hostname` | string | RDP | Host del RD Gateway |
| `gateway_port` | integer | RDP | Puerto del RD Gateway (predeterminado 443) |
| `gateway_username` | string | RDP | Nombre de usuario del RD Gateway |
| `gateway_password` | string | RDP | Contraseña del RD Gateway |
| `gateway_domain` | string | RDP | Dominio del RD Gateway |
| `load_balance_info` | string | RDP | Cookie de equilibrio de carga del RDS Connection Broker |
| `security` | string | RDP | `tls`, `nla` o `rdp` |
| `server_layout` | string | RDP | Distribución de teclado, un nombre de mapa de teclas de guacd como `de-ch-qwertz` (consulta [distribución de teclado](overview.md#keyboard-layout)). Predeterminado: el de guacd, inglés de EE. UU. |
| `ignore_cert` | boolean | RDP | Ignora los errores de certificado TLS |
| `rdp_console` | boolean | RDP | Se conecta a la sesión de consola (admin), como `mstsc /admin`. También omite el equilibrio de carga del RD Connection Broker |
| `rdp_resize_method` | string | RDP | Qué hace un cambio de tamaño del navegador: `display-update` (predeterminado) redimensiona en el sitio, `reconnect` se reconecta con el nuevo tamaño, `none` mantiene el tamaño remoto (para servidores como GNOME Remote Desktop que terminan la sesión al cambiar de tamaño) |
| `auth_pkg` | string | RDP | Paquete de autenticación NLA: `kerberos`, `ntlm` o vacío (negociar) |
| `kdc_url` | string | RDP | URL del KDC de Kerberos o del KDC Proxy. Se ignora en las sesiones ad hoc de usuarios que no son admin |
| `kerberos_cache` | string | RDP | Ruta a la caché de credenciales de Kerberos (avanzado) |
| `color_depth` | integer | RDP | Profundidad de color en bits (8, 16, 24, 32) |
| `vnc_resize` | boolean | VNC | Pide al servidor VNC que ajuste su pantalla a la ventana del navegador (predeterminado `false`: la pantalla se escala para encajar). Solo para servidores con su propia pantalla virtual (TigerVNC, Xvnc); una consola física como UltraVNC, RealVNC o x11vnc no puede cambiar de tamaño, y la sesión se bloquea si se le pide. |
| `vnc_network` | string | VNC | Perfil de red para el enlace entre el servidor VNC y rustguac: `auto` (predeterminado), `lan`, `wan` o `slow`. Consulta [Perfiles de red VNC](overview.md#vnc-network-presets). |
| `enable_drive` | boolean | RDP, SSH | Activa la transferencia de archivos / redirección de unidad |
| `enable_printing` | boolean | RDP | Solicita la redirección de impresora. El administrador debe activar `rdp.allow_printing`; si no, la solicitud se ignora. Los PDF de impresión se descargan de forma predeterminada; con `rdp.printing_method = "trigger_print"` se abre el diálogo de impresión local del navegador sin mostrar el PDF. Usa un dispositivo RDP aparte y no requiere la transferencia de archivos de la unidad. |
| `printer_name` | string | RDP | Nombre que se muestra para la impresora redirigida (solo se usa cuando `enable_printing` es true) |
| `disable_copy` | boolean | Todos | Desactiva copiar del portapapeles (servidor → cliente) |
| `disable_paste` | boolean | Todos | Desactiva pegar en el portapapeles (cliente → servidor) |
| `autofill` | string | Web | Array JSON de credenciales de autorrelleno (ver más abajo) |
| `allowed_domains` | array | Web | Lista de dominios permitidos: el navegador solo puede acceder a estos dominios. Solo nombres de host (opcionalmente `*.name`) o direcciones IPv4; cualquier otra cosa se rechaza (consulta [Lista de dominios permitidos](web-sessions.md#configuring-allowed-domains)) |
| `login_script` | string | Web | Nombre de archivo del script de inicio de sesión (relativo a `login_scripts_dir`) |
| `jump_hosts` | array | Todos | Cadena de túnel SSH de varios saltos (ver más abajo) |
| `width` | integer | Todos | Ancho de pantalla en píxeles |
| `height` | integer | Todos | Alto de pantalla en píxeles |
| `dpi` | integer | Todos | DPI de la pantalla |
| `timezone` | string | RDP, SSH | La zona horaria IANA del navegador, por ejemplo `Europe/Berlin` (consulta [zona horaria](#time-zone)) |
| `banner` | string | Todos | Mensaje de banner que se muestra antes de iniciar la sesión |
| `ssh_font_size` | integer | SSH | Tamaño de fuente del terminal en puntos (predeterminado 12, de 6 a 72) |
| `ssh_color_scheme` | string | SSH | Colores del terminal: `gray-black` (predeterminado), `white-black`, `green-black` o `black-white` (texto sobre fondo) |
| `ssh_command` | string | SSH | Un comando que se ejecuta en lugar del shell de inicio de sesión, por ejemplo un cliente de base de datos (`psql -h db.internal -U alice appdb`). La sesión termina cuando el comando sale. Una sola línea, como máximo 4096 bytes |
| `wol_send_packet` | boolean | SSH, RDP, VNC | Envía un paquete mágico Wake-on-LAN antes de conectar |
| `wol_mac_addr` | string | SSH, RDP, VNC | Dirección MAC que se despierta (obligatoria con `wol_send_packet`) |
| `wol_broadcast_addr` | string | SSH, RDP, VNC | Dirección de difusión del paquete (predeterminada de guacd `255.255.255.255`) |
| `wol_udp_port` | integer | SSH, RDP, VNC | Puerto UDP del paquete (predeterminado de guacd 9) |
| `wol_wait_time` | integer | SSH, RDP, VNC | Segundos que se espera a que arranque el host antes de conectar (como máximo 600) |
| `owner` | string | Todos | Crea la sesión en nombre de este usuario (su correo de inicio de sesión). Solo para llamantes admin, consulta [Crear una sesión para otra persona](#creating-a-session-for-someone-else) |

`POST /api/sessions` solo acepta valores literales: no resuelve [variables de credenciales](credential-variables.md). Para conectarte con ellas, usa [`POST /api/addressbook/adhoc/connect`](#post-apiaddressbookadhocconnect).

**Sesiones creadas por usuarios que no son admin.** Una solicitud de un poweruser está sujeta a una política más estricta que una entrada de conexión o un admin; la misma política se aplica al modo ad hoc de `GET /api/connect` y a `POST /api/addressbook/adhoc/connect`:

- Cada destino se comprueba contra las listas de redes permitidas, incluidos el primer host de salto y la API de Proxmox VE y el proxy SPICE (consulta [Listas de redes permitidas](security.md#network-allowlists-ssrf-protection)).
- Se ignoran los campos que solo puede establecer una entrada de conexión: `address_book_entry`, `address_book_folder`, `entry_display_name`, `max_recordings`, `record_typescript`, `container_username`, `container_password`, `kerberos_cache`, `allow_sharing` y los campos de Wake-on-LAN (`wol_*`). Una sesión VDI siempre usa el contenedor propio del llamante.
- `enable_recording` puede activar la grabación, pero no desactivarla mientras la grabación esté activada en todo el sitio.
- `enable_drive` puede desactivar la unidad, pero no activarla mientras `[drive]` la deje desactivada.
- Los valores de `container_cpu_limit`, `container_memory_limit` y `container_idle_timeout_mins` por encima de los predeterminados de `[vdi]` (`default_cpu_limit`, `default_memory_limit`, `idle_timeout_mins`) vuelven a esos predeterminados. Un predeterminado de 0 significa sin límite y no limita nada.

Las solicitudes de admins, incluida una clave de API de admin, se usan tal como se envían.

**Campos de SPICE** (`session_type: spice`, conexión directa a un servidor SPICE):

| Campo | Tipo | Descripción |
|-------|------|-------------|
| `hostname` | string | Nombre de host o IP del servidor SPICE (obligatorio) |
| `port` | integer | Puerto SPICE (predeterminado 5900) |
| `password` | string | Contraseña / ticket de SPICE |
| `spice_tls` | boolean | Conectar usando TLS |
| `spice_tls_port` | integer | Puerto TLS, cuando es distinto de `port` (predeterminado: `port`) |
| `spice_ca_cert` | string | Certificado de CA en PEM para la verificación TLS |
| `spice_cert_subject` | string | Sujeto esperado del certificado TLS |
| `spice_proxy` | string | URL del proxy SPICE, por ejemplo `http://host:3128`. Se ignora en las sesiones ad hoc de usuarios que no son admin |
| `ignore_cert` | boolean | Acepta cualquier certificado TLS (inseguro) |
| `color_depth` | integer | Profundidad de color en bits |

**Campos de la consola de Proxmox VE** (`session_type: proxmox`, SPICE intermediado por la API de PVE):

| Campo | Tipo | Descripción |
|-------|------|-------------|
| `proxmox_url` | string | URL base de la API de PVE con esquema y puerto, por ejemplo `https://pve.example.com:8006` (obligatorio). Solo esquema, host y puerto; se rechaza una ruta, una consulta o un nombre de usuario |
| `proxmox_vmid` | integer | Id de la VM cuya consola se abre (obligatorio) |
| `proxmox_node` | string | Nodo del clúster que aloja la VM. Opcional: si se deja vacío, se resuelve automáticamente a partir del id de la VM (mediante `/cluster/resources`) |
| `proxmox_token_id` | string | Id del token de API, con el formato `user@realm!tokenname` |
| `proxmox_token_secret` | string | Secreto del token de API (la mitad UUID) |
| `proxmox_verify_tls` | boolean | Verifica el certificado TLS de PVE / del proxy SPICE (predeterminado true). Para un clúster autofirmado, confía en él con `[proxmox] ca_file` o `tls_fingerprints` en `config.toml` en lugar de ponerlo a false; consulta [Verificación TLS para Proxmox](spice-and-proxmox.md#tls-verification-for-proxmox) |

El token necesita `VM.Console` (y `VM.Audit` para la detección automática del nodo) en la VM de destino. Al conectar, rustguac llama a la API `spiceproxy` de PVE para obtener un ticket SPICE de un solo uso, así que no se almacena nada sensible aparte del token. Consulta [Sesiones SPICE y Proxmox VE](spice-and-proxmox.md) para el flujo de conexión, las opciones de TLS y la resolución de problemas.

**Campos del objeto de host de salto:**

| Campo | Tipo | Obligatorio | Descripción |
|-------|------|----------|-------------|
| `hostname` | string | Sí | Nombre de host del bastión SSH |
| `port` | integer | No | Puerto SSH (predeterminado: 22) |
| `username` | string | Sí | Nombre de usuario SSH |
| `password` | string | No | Contraseña SSH |
| `private_key` | string | No | Clave privada OpenSSH en PEM |

**Respuesta:**

```json
{
  "session_id": "550e8400-e29b-41d4-a716-446655440000",
  "status": "pending",
  "client_url": "/client/550e8400-e29b-41d4-a716-446655440000",
  "ws_url": "/ws/550e8400-e29b-41d4-a716-446655440000",
  "share_url": "/client/550e8400-e29b-41d4-a716-446655440000?token=abc123",
  "share_url_readonly": "/client/550e8400-e29b-41d4-a716-446655440000?token=def456"
}
```

- `client_url` abre la sesión en el cliente integrado (consulta [Conectarse a una sesión](#connecting-to-a-session)).
- `ws_url` es el endpoint WebSocket sin procesar para un cliente propio.
- `share_url` solo está presente cuando se permite compartir; su `token` permite a un segundo espectador **unirse** a una sesión activa con control de teclado, ratón y portapapeles (no es acceso de propietario).
- `share_url_readonly` está presente siempre que lo esté `share_url`. Se une a la misma sesión solo para ver: guacd ignora la entrada de teclado, ratón y portapapeles de ese participante. Es un token distinto, así que el destinatario no puede convertirlo en el enlace con control.
- Ambas URL de compartición solo se muestran al creador de la sesión y a los usuarios que pueden controlar sesiones de otros (`sessions.shadow`, que tienen los admins). `sessions.view_all` por sí solo lista la sesión sin ellas.

### Crear una sesión para otra persona

Un backend que crea sesiones con una clave de API y luego las abre en el navegador del propio usuario (donde el usuario ha iniciado sesión mediante OIDC) debe indicar a ese usuario como `owner` de la sesión:

```json
{
  "session_type": "ssh",
  "hostname": "10.0.0.5",
  "owner": "engineer@example.com"
}
```

- La sesión queda registrada como creada por `owner`, de modo que el historial de sesiones y los informes nombran a la persona y no a la clave de API.
- Solo `owner` puede hacer la primera conexión a la sesión (consulta [Propietario frente a unirse](#owner-vs-join)). La coincidencia se hace por el correo de inicio de sesión, sin distinguir mayúsculas y minúsculas.
- `owner` necesita `admin.users` (una clave de API de admin sin rol lo tiene). Cualquier otro recibe `403`.
- Cuando `owner` nombra a un usuario existente (comparado sin distinguir mayúsculas y minúsculas; la sesión registra su correo tal como está almacenado), ese usuario debe estar activado y no debe tener ningún permiso que el llamante no tenga, o la respuesta es `403` (`owner is disabled`, `that user holds permissions you don't`): la sesión es suya, incluidos su escritorio VDI y su directorio personal. Una clave de API de admin sin rol tiene todos los permisos. Un usuario que todavía no ha iniciado sesión no tiene ninguno, así que para él se acepta cualquier correo. Un nombre que coincide con una clave de API de admin da `403` (`owner names an admin API key`). Lo mismo ocurre con el correo de un [usuario eliminado](roles-and-access-control.md#deleting-users) con el que nadie se ha vuelto a crear (`owner is a deleted user`): su directorio personal VDI sigue asociado a él. `owner` no debe terminar en `#r` seguido de dígitos (`400`), que es como se asocia el escritorio de un usuario creado de nuevo.
- Sin `owner`, la sesión pertenece al llamante, como hasta ahora.

### `GET /api/sessions`

Lista todas las sesiones. Requiere el rol **operator** o superior.

### `GET /api/sessions/:id`

Obtiene los detalles de una sesión. Requiere el rol **operator** o superior.

### `DELETE /api/sessions/:id`

Finaliza una sesión. Requiere el rol **operator** o superior. Quien no es admin solo puede eliminar sus propias sesiones.

### `POST /api/sessions/:id/shadow`

Genera un token de corta duración que permite a un admin unirse a la sesión **activa** de otro usuario. Requiere el rol **admin**. El cuerpo es opcional:

```json
{ "read_only": true }
```

`read_only` vale `false` de forma predeterminada (control de teclado y ratón). Con `true`, el admin observa sin poder escribir ni hacer clic.

```json
{
  "url": "/client/550e8400-e29b-41d4-a716-446655440000?token=...",
  "expires_at": "2026-10-01T04:10:00+00:00",
  "ttl_seconds": 600,
  "read_only": true
}
```

El token es válido durante 10 minutos y cada uso se escribe en el registro de auditoría. Una sesión cuyo propietario aún no se ha conectado devuelve `409`: el propietario debe conectarse primero.

### `GET /api/sessions/:id/banner`

Obtiene el texto del banner de la sesión. Se autentica mediante el token de compartición (no con credenciales). Se usa para mostrar el banner del par de claves efímero.

## Conectarse a una sesión

Crear una sesión (`POST /api/sessions`) solo abre la conexión con el destino; **no** muestra nada. Después, un navegador se conecta por WebSocket para transmitir la sesión. Entender los dos papeles de conexión evita el error de integración más habitual.

### Propietario frente a unirse

- La **primera** conexión a una sesión recién creada es la conexión del **propietario**. Requiere una identidad autenticada con el rol **operator** o superior que sea la creadora de la sesión: el llamante que la creó, o el `owner` para el que se creó. Ningún otro usuario puede hacerla, ni siquiera los admins.
- Un **token de compartición** (`share_url` o `share_url_readonly`) o un **token de control** de admin solo permite a otro espectador **unirse** a una sesión que ya está activa. No es una identidad y no puede abrir la conexión del propietario.

Si la conexión del propietario no está autenticada, o está autenticada como alguien distinto del creador, rustguac rechaza el WebSocket con `403`, ningún navegador se conecta y guacd acaba informando `User is not responding` (su tiempo de espera para una sesión cuyo cliente nunca llegó, unos 15 segundos después de la creación). Si ves `User is not responding`, el navegador no se conectó como el propietario autenticado de la sesión. Un backend que crea sesiones con una clave de API para un usuario que luego se conecta con su propio inicio de sesión debe establecer `owner` (consulta [Crear una sesión para otra persona](#creating-a-session-for-someone-else)).

### Autenticar la conexión del propietario

El cliente integrado (`client_url`) autentica el WebSocket del propietario de una de estas tres formas:

1. **Cookie de sesión OIDC**: el usuario ha iniciado sesión en rustguac en ese navegador. Abre `client_url` y la cookie lo autentica.
2. **`sessionStorage.rustguac_api_key`**: el cliente canjea la clave por un ticket de un solo uso antes de conectar.
3. **Un ws-ticket en la URL**: `client_url?ticket=<ticket>`. Se usa en integraciones sin interfaz (ver más abajo).

### `POST /api/ws-ticket`

Canjea una clave de API o una sesión OIDC por un ticket WebSocket **de un solo uso y corta duración**. Requiere una identidad autenticada con el rol **operator** o superior.

```
POST /api/ws-ticket
Authorization: Bearer <api-key>
```

```json
{ "ticket": "wst_1a2b3c..." }
```

El ticket es válido durante 30 segundos, se puede usar una vez y hereda el rol del llamante. Preséntalo en el WebSocket como `/ws/{id}?ticket=<ticket>`, o en el cliente integrado como `/client/{id}?ticket=<ticket>` (el GET de la página no lo consume; el WebSocket sí).

### Integración por API sin interfaz

Cuando el navegador no tiene un inicio de sesión propio en rustguac (sin cookie OIDC), un backend que tiene una clave de API puede igualmente entregar una sesión lista para abrir sin exponer esa clave al navegador:

1. `POST /api/sessions` (clave de API Bearer) para crear la sesión.
2. `POST /api/ws-ticket` (clave de API Bearer) para generar un ticket. El ticket lleva la identidad de la clave de API, que es la creadora de la sesión, así que la conexión del propietario se acepta. No establezcas `owner` en este flujo: el ticket pertenecería entonces a alguien distinto del propietario y se rechazaría.
3. Envía el navegador a `client_url?ticket=<ticket>` (es decir, `/client/{id}?ticket=wst_...`).

El ticket de un solo uso y 30 segundos se puede poner en una URL sin riesgo; la clave de API duradera nunca sale del backend. Como guacd descarta una sesión cuyo cliente no se ha conectado en unos 15 segundos, genera el ticket y abre el navegador enseguida después de crear la sesión (al recargar, genera un ticket nuevo).

### Clientes propios

Para crear tu propio cliente, abre el WebSocket en `ws_url` con el subprotocolo `guacamole` y un parámetro de consulta `?ticket=<ticket>`, y después habla el [protocolo Guacamole](https://guacamole.apache.org/doc/gug/guacamole-protocol.html). Es el mismo endpoint que usa el cliente integrado.

## Grabaciones

### `GET /api/recordings`

Lista las grabaciones que el llamante puede ver. Requiere `recordings.view` (poweruser y superiores). Una grabación se lista para el usuario que abrió su sesión (la identidad `owner` de su archivo `.meta` asociado; una grabación anterior a la 1.17.4 solo tiene `user`, y no se lista para un usuario creado de nuevo con el correo de un usuario eliminado) y para los llamantes con `sessions.view_all` (admins), que ven todas las grabaciones. Una grabación hecha para alguien que se une con un enlace de compartición o un token de control (`<session id>.<n>.guac`) pertenece al propietario de la sesión igual que la principal, y tiene un campo `joiner` que indica quién se unió; consulta [Seguridad: sesiones compartidas](security.md#shared-sessions). Cuando la conversión a MP4 está disponible en el servidor, cada grabación tiene un campo `mp4` con el estado de su MP4 (ver más abajo); si no, el campo se omite.

### `GET /api/recordings/:name`

Sirve un archivo de grabación para reproducirlo. Mismo acceso que la lista: una grabación que el llamante no puede ver da `404`, igual que una que no existe. El nombre de archivo se valida contra el recorrido de rutas (path traversal).

### `POST /api/recordings/:name/mp4`

Inicia la conversión de una grabación a MP4 con guacenc (consulta [Descargas MP4](configuration.md#mp4-downloads)). Mismo acceso que para descargar la grabación. Respuestas: `202` `{"state":"running"}` mientras convierte (volver a pedirlo mientras está en curso no cambia nada); `200` `{"state":"ready","size_bytes":...}` cuando ya existe una copia convertida; `409` mientras la sesión de la grabación sigue en directo; `404` para una grabación desconocida; `503` cuando la conversión no está disponible en este servidor.

### `GET /api/recordings/:name/mp4/status`

En qué estado está el MP4 de una grabación: `{"state": "none" | "running" | "ready" | "failed" | "unavailable"}`, con `size_bytes` cuando está listo y `error` cuando ha fallado. Una conversión fallida se reintenta con el siguiente `POST`.

### `GET /api/recordings/:name/mp4`

Descarga el MP4 convertido (`video/mp4`, guardado como `<recording>.mp4`). `404` hasta que esté listo.

### `DELETE /api/recordings/:name`

Elimina un archivo de grabación. Requiere el rol **admin**.

## Usuarios (solo admin)

### `GET /api/users`

Lista todos los usuarios OIDC. El campo `groups` de cada usuario es la lista de grupos OIDC de su último inicio de sesión, exactamente como los envió el proveedor; `oidc_groups` es lo mismo unido con comas, mantenido para scripts antiguos (ambiguo cuando el nombre de un grupo contiene una coma, como un DN de LDAP). `role` es el rol propio del usuario, que solo se aplica mientras ninguno de sus grupos tenga una asignación; un rol asignado nunca se guarda ahí. `GET /api/users/{email}/access` muestra los roles vigentes.

### `POST /api/users`

Añade un usuario antes de su primer inicio de sesión OIDC, que es la forma en que alguien puede entrar cuando `[oidc] auto_create_users = false`.

```json
{ "email": "jsmith@example.com", "role": "operator", "name": "J Smith" }
```

`role` es el nombre de cualquier rol existente, integrado (`admin`, `poweruser`, `operator`, `viewer`) o [personalizado](roles-and-access-control.md#custom-roles); `name` es opcional y se sustituye por el nombre del proveedor al iniciar sesión. El correo debe contener `@`, tener como máximo 254 caracteres, no contener espacios ni caracteres de control y no terminar en `#r` seguido de dígitos; el nombre, como máximo 200 caracteres. Respuestas: `201` con el usuario; `400` para un correo, nombre o rol no válido (`unknown role` si ningún rol tiene ese nombre); `403` si el rol concede permisos que no tienes; `409` si ya existe un usuario con ese correo, sin distinguir mayúsculas y minúsculas ni caracteres de aspecto similar. Consulta [Cómo se asocia un inicio de sesión a un usuario](roles-and-access-control.md#how-a-login-is-matched-to-a-user).

Un correo cuyo usuario se eliminó da `409` con `"deleted": true` (consulta [Eliminar usuarios](roles-and-access-control.md#deleting-users)). Un admin completo (con todos los permisos) puede crearlo de nuevo añadiendo `"reuse_deleted_identity": true`; cualquier otro recibe `403` por ese indicador. El usuario nuevo es una identidad nueva, y la respuesta `201` lleva un `warning` que recuerda revisar las carpetas y entradas cuyo `allowed_users` nombra ese correo.

### `PUT /api/users/:email/role`

Establece el rol de un usuario.

```json
{
  "role": "poweruser"
}
```

`role` es el nombre de cualquier rol existente, integrado (`admin`, `poweruser`, `operator`, `viewer`) o [personalizado](roles-and-access-control.md#custom-roles). Un rol desconocido da `400 unknown role`; un rol que concede permisos que no tienes da `403`, y lo mismo ocurre al cambiar el rol de un usuario que tiene un permiso que tú no tienes (`that user holds permissions you don't`) o cuyo propio rol concede uno, aunque una asignación de grupo lo sustituya (`that user's own role grants permissions you don't hold`).

### `DELETE /api/users/:email`

Elimina un usuario. Sus [variables de credenciales](credential-variables.md#deleting-a-user) permanecen en Vault, que otras instancias pueden compartir; un admin las elimina a mano. El correo queda registrado como eliminado, así que no se puede volver a crear (ni por un admin, ni por la CLI, ni por un inicio de sesión OIDC) sin `reuse_deleted_identity` (consulta [Eliminar usuarios](roles-and-access-control.md#deleting-users)).

### `POST /api/users/:email/disable`

Desactiva un usuario (bloquea el inicio de sesión).

### `POST /api/users/:email/enable`

Vuelve a activar un usuario desactivado.

### `DELETE /api/users/:email/sessions`

Fuerza el cierre de sesión de un usuario eliminando todas sus sesiones de autenticación.

## Asignaciones de grupo a rol (solo admin)

### `GET /api/admin/group-mappings`

Lista todas las asignaciones de grupo a rol.

```json
[
  {
    "id": 1,
    "oidc_group": "engineering",
    "role": "poweruser",
    "created_at": "2026-01-01 00:00:00"
  }
]
```

Para listar se necesita `admin.roles`. Crear, cambiar o eliminar una asignación necesita todos los permisos (un usuario admin, o una clave de API de admin sin rol); cualquier otro recibe `403` (`only a full admin can change group mappings`). Una asignación sustituye el rol propio de todos los miembros de su grupo, incluidos quienes se unan más tarde o cuyos grupos aún no estén registrados, así que es una política del sitio.

Las solicitudes envían el grupo como `group`; las respuestas lo devuelven como `oidc_group`.

### `POST /api/admin/group-mappings`

Crea una asignación.

```json
{
  "group": "engineering",
  "role": "poweruser"
}
```

`role` puede ser un rol integrado o personalizado. Devuelve `201` con la asignación, `400 unknown role` si ningún rol tiene ese nombre, `403` si el rol concede permisos que no tienes y `409 Conflict` si ya existe una asignación para el grupo. `PUT` comprueba el rol de la misma forma.

Un cambio que dejaría a nadie capaz de gestionar roles da `409`.

Una asignación concede su rol solo mientras coincide: cambiarla o eliminarla surte efecto en la siguiente solicitud, también para las sesiones y los tokens de API ya en uso, y los miembros vuelven a su rol propio. Los cambios en los grupos de alguien en el proveedor de identidad se aplican en su siguiente inicio de sesión.

### `PUT /api/admin/group-mappings/:id`

Actualiza una asignación.

```json
{
  "group": "engineering",
  "role": "admin"
}
```

### `DELETE /api/admin/group-mappings/:id`

Elimina una asignación.

## Conexiones (requiere Vault)

### `GET /api/addressbook/folders`

Lista las carpetas visibles. Filtradas por pertenencia a grupos OIDC (los admins ven todas).

### `GET /api/addressbook/folders/:scope/:folder/entries`

Lista las entradas de una carpeta. El ámbito es `shared` o `instance`. Requiere acceso de grupo a la carpeta.

Cada entrada lista solo los protocolos que el llamante puede usar (consulta [Acceso a entradas y protocolos](roles-and-access-control.md#entry-and-protocol-access)), y una entrada sin ninguno se omite; `GET /api/addressbook` y `GET /api/addressbook/search-index` hacen lo mismo. Los campos de nivel superior (`session_type`, `hostname`, `port`, `username`, `has_credentials`, ...) describen el primero de ellos, que es el primario salvo que esté cerrado para el llamante, de modo que los clientes que no saben nada de protocolos ven lo mismo que siempre. Además:

| Campo | Descripción |
|-------|-------------|
| `protocol` | Nombre del protocolo que describen los campos de nivel superior |
| `protocols` | Cada protocolo que el llamante puede usar, en orden, cada uno con los mismos campos que la entrada (sus valores efectivos: los campos del host con los del protocolo por encima) y su nombre `protocol` |
| `allowed_groups`, `allowed_users` | Solo con `connections.edit`: la regla de acceso del host (nivel superior) o del protocolo (en `protocols`) |
| `settings` | Solo con `connections.edit`: los campos establecidos en ese nivel tal como están almacenados, para el editor (los propios del host en el nivel superior, las sustituciones del protocolo en `protocols`). Los secretos solo aparecen como indicadores `has_password`, `has_private_key`, ... |

### `POST /api/addressbook/folders/:scope/:folder/entries/:entry/connect`

Crea una sesión a partir de una entrada de conexiones. Lee las credenciales (incluidas las de los hosts de salto) desde Vault en el servidor y crea una sesión. Requiere el rol **operator** y acceso de grupo a la carpeta.

Cuerpo opcional para sustituir o aportar credenciales al conectar:

```json
{
  "protocol": "ssh",
  "username": "jdoe@CORP.EXAMPLE.COM",
  "password": "user-password",
  "domain": "CORP.EXAMPLE.COM",
  "banner": "Custom banner message",
  "width": 1920,
  "height": 1080,
  "dpi": 96,
  "timezone": "Europe/Berlin",
  "keyboard_layout": "de-ch-qwertz"
}
```

`keyboard_layout` es el teclado propio del usuario que se conecta (**Preferencias > Mi distribución de teclado** en la interfaz). Se aplica a las entradas RDP sin `server_layout` propio y a los escritorios VDI. Un nombre que guacd no conoce se ignora.

<a id="time-zone"></a>`timezone` es la zona horaria IANA del navegador (`Intl.DateTimeFormat().resolvedOptions().timeZone`), que la interfaz web envía en cada conexión. guacd la pasa a RDP, donde Windows la usa cuando el servidor permite la redirección de zona horaria, y a SSH, donde pide al servidor que establezca `TZ` (solo lo hacen los servidores con `AcceptEnv TZ`). Sin ella, o con un valor que no es un nombre de zona, la sesión recibe la zona horaria de la máquina de rustguac.

`protocol` elige uno de los protocolos de la entrada por nombre (o por tipo, cuando ningún protocolo tiene ese nombre); sin él se usa el primario, o el primer protocolo que el llamante puede usar. Un protocolo que el llamante no puede usar responde `404` como uno inexistente. La sesión registra el nombre del protocolo como `address_book_protocol`, y lo mismo hace su grabación (`protocol`).

Las credenciales solicitadas se usan solo para la sesión actual y nunca se almacenan. Las credenciales de los hosts de salto siempre provienen de la entrada de Vault y no se pueden sustituir al conectar.

### `POST /api/addressbook/adhoc/connect`

Se conecta a un host que no es una entrada guardada (una conexión ad hoc), descrito con todas las opciones que tiene una entrada. Es lo que envía **Conectar a un host** (junto al cuadro de búsqueda de cada página). Requiere el rol **poweruser** o superior. Funciona sin Vault y comparte el límite de frecuencia de creación de sesiones con `POST /api/sessions`.

```json
{
  "entry": {
    "type": "ssh",
    "hostname": "10.0.0.5",
    "username": "deploy",
    "private_key": "$my_ssh_key",
    "ssh_font_size": 14,
    "jump_hosts": [{ "hostname": "bastion.example.com", "port": 22, "username": "jump" }]
  },
  "generate_keypair": false,
  "width": 1920,
  "height": 1080,
  "screen_width": 2560,
  "screen_height": 1440,
  "dpi": 96
}
```

- `entry` admite los mismos campos que al [crear una entrada](#post-apiaddressbookfoldersscopefolderentries-admin), con la misma forma, con un único `type`: una lista `protocols` se rechaza con `400`. Su nombre, nombre visible y carpeta no se usan. Se aceptan los campos antiguos de host de salto único, como en las entradas.
- `generate_keypair` (SSH): genera un par de claves Ed25519 efímero, como con `POST /api/sessions`.
- `width`, `height`, `screen_width`, `screen_height`, `dpi`, `timezone`, `keyboard_layout`: como en el endpoint de conexión de entradas de arriba.
- Las [variables de credenciales](credential-variables.md) (`$name` en `username`, `password`, `domain`, `private_key`) se resuelven a partir de Mis credenciales **del propio llamante**, en el servidor; los valores nunca se devuelven. Una variable que el llamante no ha definido devuelve `412` con `{"error": "missing credential variables", "missing_variables": ["name"]}`. Una clave de API no tiene variables de credenciales, así que una solicitud desde una de ellas que las use devuelve `400`. Sin Vault, las referencias no se resuelven.
- Las [credenciales predeterminadas de la carpeta](credential-variables.md#folder-default-credentials) nunca se aplican: una conexión ad hoc no pertenece a ninguna carpeta.
- Las solicitudes de quienes no son admin reciben la [política ad hoc](#post-apisessions) (listas de redes permitidas en cada destino, incluidos SPICE, Proxmox y los hosts de salto; opciones exclusivas de las entradas ignoradas; límites del sitio para grabación, unidad y VDI).

La respuesta es la misma que la de `POST /api/sessions` (`201`).

### `POST /api/addressbook/folders` (admin)

Crea una carpeta.

```json
{
  "scope": "shared",
  "name": "production",
  "allowed_groups": ["engineering", "devops"],
  "allowed_users": ["oncall@example.com"],
  "description": "Production servers",
  "display_name": "Production",
  "inherit_from_parent": false
}
```

- `allowed_groups`: grupos OIDC que pueden ver la carpeta.
- `allowed_users` (opcional): correos de inicio de sesión de usuarios individuales que pueden ver la carpeta. No hace falta que hayan iniciado sesión todavía. Hasta 500 por carpeta; los vacíos y los repetidos (sin distinguir mayúsculas y minúsculas) se descartan, y una entrada que contiene espacios o caracteres de control se rechaza con `400`.
- Con ambas listas vacías, la carpeta es solo para admins. Consulta [Control de acceso a carpetas](roles-and-access-control.md#folder-access-control).
- `display_name` (opcional): un título que se muestra sobre el nombre de la carpeta en Conexiones y en los resultados de búsqueda, por ejemplo el nombre completo de un cliente sobre una clave de carpeta corta. El nombre de la carpeta sigue siendo la clave que se usa en las rutas y en la API. Se omite de la configuración almacenada cuando está vacío.
- Solo creación: si ya existe una carpeta con ese nombre, la respuesta es `409` y no se cambia nada, lo pida quien lo pida. Para cambiar una carpeta existente, usa `PUT`.
- Sin `folders.manage_access`, las listas de acceso deben estar vacías y una subcarpeta hereda el acceso de su carpeta superior. Una ruta que ya contiene entradas pero que nunca se creó como carpeta no está abierta a nadie, así que crearla como subcarpeta (lo que abriría esas entradas a los usuarios de la carpeta superior) se rechaza con `403` salvo que el llamante tenga `folders.manage_access`.

### `PUT /api/addressbook/folders/:scope/:folder` (admin)

Actualiza la configuración de la carpeta (`allowed_groups`, `allowed_users`, `description`, `display_name`, `inherit_from_parent`). Si se omite `allowed_users` o `display_name`, el valor almacenado se conserva tal cual; envía `[]` o `""` para borrarlo.

### `GET /api/addressbook/folders/:scope/:folder/config` (admin)

La configuración de acceso de la carpeta, incluido `allowed_users`. Los listados de carpetas que pueden leer los operators incluyen `allowed_groups`, pero nunca `allowed_users`.

### `DELETE /api/addressbook/folders/:scope/:folder` (admin)

Elimina una carpeta y todas sus entradas.

### `POST /api/addressbook/folders/:scope/:folder/move` (admin)

Mueve una carpeta, con todo lo que contiene, a otra carpeta padre, al nivel superior o a un nombre nuevo. Necesita `folders.manage_access` además de `connections.edit`, porque una carpeta que hereda adopta la audiencia de su nueva carpeta padre.

```json
{ "target_parent": "DevOps", "new_name": "Software", "target_scope": "shared", "dry_run": true }
```

- `target_parent`: la ruta de la nueva carpeta padre, o `""` (el valor predeterminado) para el nivel superior. Debe existir.
- `new_name` (opcional): el nombre de la carpeta en el nuevo lugar. De forma predeterminada, su nombre actual, así que `{"target_parent": "DevOps"}` mueve `Engineering/Software` a `DevOps/Software`, y `{"target_parent": "Engineering", "new_name": "Platform"}` la renombra en el sitio.
- `target_scope` (opcional): de forma predeterminada, el ámbito propio de la carpeta.
- `dry_run` (opcional): responde con lo que cambiaría y no escribe nada.

Cada entrada se mueve con sus secretos almacenados, las reglas de acceso de cada carpeta (`.config`) y las credenciales predeterminadas (`.defaults`) van con ella, y los favoritos de los usuarios la siguen. Las reglas propias de la carpeta se mueven con ella; lo que hereda proviene de la nueva carpeta padre. Una simulación indica qué cambia con eso:

```json
{
  "ok": true, "dry_run": true,
  "to": { "scope": "shared", "folder": "DevOps/Software" },
  "preview": {
    "subfolders": 1, "entries": 12,
    "access_before": { "groups": ["engineers", "software"], "users": [], "from": ["Engineering/Software", "Engineering"] },
    "access_after":  { "groups": ["devops", "software"], "users": [], "from": ["DevOps/Software", "DevOps"] },
    "access_changes": true,
    "defaults_before": [ { "session_type": "ssh", "from": "Engineering" } ],
    "defaults_after": [],
    "defaults_change": true
  }
}
```

`access_*` indica quién puede abrir la propia carpeta (las subcarpetas que heredan a través de ella cambian de la misma forma), y `defaults_*` los tipos de sesión cuyas [credenciales predeterminadas de la carpeta](credential-variables.md#folder-default-credentials) pueden tomar prestadas sus entradas, y de qué carpeta. La respuesta a un movimiento es `{"ok": true, "to": {...}, "subfolders": 1, "entries": 12, "favourites_moved": 3}`, y queda registrada en el registro de auditoría de la libreta de direcciones como `move_folder`.

Vault no puede renombrar una ruta, así que el movimiento copia cada clave y después elimina los originales. Si falla alguna copia, lo copiado se vuelve a eliminar y la carpeta se queda donde estaba (`502`, "nothing was changed"). Si la copia tiene éxito pero algunos originales no se pueden eliminar, la respuesta es `502` con `"copied": true`: la carpeta está entonces en ambos lugares, completa en el nuevo. Otras respuestas: `400` para un movimiento dentro de la propia carpeta o al lugar donde ya está, `404` si la carpeta o `target_parent` no existe, `409` si ya existe algo en la nueva ruta (nunca se sobrescribe nada) o si hay otro movimiento de carpeta en curso.

Conviene saber:

- El historial de versiones de Vault de cada entrada se queda atrás: las copias empiezan en la versión 1.
- Una entrada editada mientras se ejecuta el movimiento puede perder esa edición. Los movimientos son rápidos, pero elige un momento tranquilo para una carpeta grande.
- Un [webhook de NetBox](netbox.md) que calcula la carpeta (una por tenant) vuelve a mover sus dispositivos a la carpeta calculada a medida que se actualizan. Cambia la plantilla de carpeta del webhook para que coincida.

### `POST /api/addressbook/folders/:scope/:folder/entries` (admin)

Crea una entrada de conexión. El cuerpo incluye un campo `name` más todos los campos de la entrada:

```json
{
  "name": "prod-db",
  "type": "ssh",
  "hostname": "db.internal.example.com",
  "port": 22,
  "username": "admin",
  "password": "secret",
  "jump_hosts": [
    {
      "hostname": "bastion.example.com",
      "port": 22,
      "username": "jump-user",
      "password": "jump-pass"
    }
  ]
}
```

**Campos de las entradas de conexiones:**

| Campo | Tipo | Usado por | Descripción |
|-------|------|---------|-------------|
| `type` | string | Todos | `ssh`, `rdp`, `vnc`, `spice`, `proxmox`, `web` o `vdi` |
| `hostname` | string | SSH, RDP, VNC | Nombre de host o IP del destino |
| `port` | integer | SSH, RDP, VNC | Puerto de destino |
| `username` | string | SSH, RDP, VNC | Nombre de usuario |
| `password` | string | SSH, RDP, VNC | Contraseña |
| `private_key` | string | SSH | Clave privada OpenSSH en PEM |
| `url` | string | Web | URL de destino |
| `domain` | string | RDP | Dominio de Windows |
| `gateway_hostname` | string | RDP | Host del RD Gateway |
| `gateway_port` | integer | RDP | Puerto del RD Gateway (predeterminado 443) |
| `gateway_username` | string | RDP | Nombre de usuario del RD Gateway |
| `gateway_password` | string | RDP | Contraseña del RD Gateway |
| `gateway_domain` | string | RDP | Dominio del RD Gateway |
| `load_balance_info` | string | RDP | Cookie de equilibrio de carga del RDS Connection Broker |
| `security` | string | RDP | Modo de seguridad |
| `server_layout` | string | RDP | Distribución de teclado, un nombre de mapa de teclas de guacd como `de-ch-qwertz`. Si está vacío, se usa la distribución propia del usuario que se conecta si la ha definido; si no, la predeterminada de guacd (inglés de EE. UU.) |
| `ignore_cert` | boolean | RDP | Ignora los errores de certificado |
| `rdp_console` | boolean | RDP | Se conecta a la sesión de consola (admin), como `mstsc /admin`. También omite el equilibrio de carga del RD Connection Broker |
| `rdp_resize_method` | string | RDP | Qué hace un cambio de tamaño del navegador: `display-update` (predeterminado) redimensiona en el sitio, `reconnect` se reconecta con el nuevo tamaño, `none` mantiene el tamaño remoto (para servidores como GNOME Remote Desktop que terminan la sesión al cambiar de tamaño) |
| `auth_pkg` | string | RDP | Paquete de autenticación NLA |
| `kdc_url` | string | RDP | URL del KDC de Kerberos |
| `color_depth` | integer | RDP | Profundidad de color |
| `vnc_resize` | boolean | VNC | Ajusta la pantalla del servidor a la ventana del navegador (predeterminado `false`). Consulta [`POST /api/sessions`](#post-apisessions). |
| `vnc_network` | string | VNC | Perfil de red: `auto` (predeterminado), `lan`, `wan` o `slow`. |
| `enable_drive` | boolean | RDP, SSH | Activa la transferencia de archivos |
| `disable_copy` | boolean | Todos | Desactiva copiar del portapapeles (servidor → cliente) |
| `disable_paste` | boolean | Todos | Desactiva pegar en el portapapeles (cliente → servidor) |
| `autofill` | string | Web | Array JSON de credenciales de autorrelleno |
| `allowed_domains` | array | Web | Lista de dominios permitidos para la sesión de navegador: nombres de host (opcionalmente `*.name`) o direcciones IPv4 (consulta [Lista de dominios permitidos](web-sessions.md#configuring-allowed-domains)) |
| `login_script` | string | Web | Nombre de archivo del script de inicio de sesión |
| `display_name` | string | Todos | Nombre visible descriptivo (se muestra como banner) |
| `prompt_credentials` | boolean | Todos | Pide las credenciales al usuario al conectar |
| `no_password` | boolean | RDP, VNC | Conecta sin contraseña y sin solicitarla, para una cuenta o un servidor que no la usa, como un quiosco compartido o un inicio de sesión de invitado. Una contraseña almacenada se sigue usando; `prompt_credentials` tiene prioridad sobre esto. A una entrada así no se le prestan las credenciales predeterminadas de la carpeta |
| `ssh_command` | string | SSH | Un comando que se ejecuta en lugar del shell de inicio de sesión; la sesión termina cuando el comando sale. Se muestra a todos los que pueden ver la entrada, así que nunca pongas una contraseña en él (un cliente de base de datos puede pedirla, o leerla del host, por ejemplo `~/.pgpass`) |
| `pre_connect_script` | string | Todos salvo VDI | Nombre de archivo de un [script previo a la conexión](integrations.md#pre-connect-scripts) que se ejecuta antes de conectar, por ejemplo para encender una VM. Solo pueden ejecutarse los scripts de `pre_connect_scripts_dir`; una ruta se rechaza con `400`. `GET /api/pre-connect-scripts` (con `connections.edit`) los lista |
| `jump_hosts` | array | Todos | Cadena de túnel SSH de varios saltos (mismo formato que al crear sesiones) |
| `external_id` | string | Todos | Id estable del registro desde el que se sincroniza la entrada (el [webhook de NetBox](netbox.md#create-webhook-device-createdupdated) envía `netbox:device:<id>`). Es con lo que coincide `PUT ...?move=true`; nunca se usa para conectar. Se conserva al actualizar cuando se omite. |
| `protocols` | array | Todos | Las formas de conectarse al host, la primaria primero, en lugar de `type` (consulta [Entradas multiprotocolo](#multi-protocol-entries)) |
| `allowed_groups`, `allowed_users` | array | Todos | Restringen quién puede ver y usar la entrada dentro de la carpeta (consulta [Acceso a entradas y protocolos](roles-and-access-control.md#entry-and-protocol-access)). Establecerlos necesita `folders.manage_access`; sin él, un cuerpo con una regla se rechaza con `403` |

Para las entradas `vdi`: `container_image`, `container_env` (un objeto de variables de entorno), `container_cpu_limit`, `container_memory_limit`, `container_idle_timeout_mins`, `container_username` y `container_password` (consulta [VDI: ajustes por entrada](vdi.md#per-entry-settings)). Establecer o cambiar `container_image` o `container_env` necesita un admin completo (con todos los permisos); cualquier otro recibe `403` y no se escribe nada, aunque volver a guardar una entrada con ambos sin cambios funciona (consulta [Roles personalizados](roles-and-access-control.md#custom-roles)).

Para las entradas `spice` y `proxmox`, los campos `spice_*` y `proxmox_*` indicados en [`POST /api/sessions`](#post-apisessions) también se aplican aquí. `proxmox_token_secret` es de solo escritura: los endpoints de lectura nunca lo devuelven (un booleano `has_proxmox_token_secret` indica si hay uno almacenado), y se conserva al actualizar cuando se omite. Consulta [Sesiones SPICE y Proxmox VE](spice-and-proxmox.md) para los campos del editor y cómo se almacena el token.

#### Entradas multiprotocolo

Una entrada puede listar varios protocolos para un mismo host en lugar de un único `type`. Los campos de nivel superior son los valores predeterminados del host; cada protocolo tiene un `type`, un `name` opcional y cualquier campo de entrada, que sustituye al del host. Un valor vacío (`""` o `[]`) borra el heredado. El primer protocolo es el primario.

```json
{
  "name": "server01",
  "hostname": "10.0.0.10",
  "display_name": "server01.example.com",
  "username": "Administrator",
  "protocols": [
    { "type": "rdp", "port": 3389 },
    { "type": "ssh", "port": 22, "username": "admin", "allowed_groups": ["netops"] },
    { "type": "ssh", "name": "ssh-2222", "port": 2222 },
    { "type": "web", "url": "https://10.0.0.10/", "hostname": "" }
  ]
}
```

- `name` toma por defecto el tipo y debe ser único en la entrada (letras, dígitos, `-`, `_`, `.`). Los endpoints de conexión, las reglas de acceso, las actualizaciones y las sesiones se refieren a un protocolo por él.
- Una actualización conserva los secretos almacenados de cada protocolo emparejando nombres, así que renombrar un protocolo lo dejaría sin ellos. Para renombrar uno, envía su nombre antiguo como `renamed_from` junto al nuevo `name` (`{"type": "ssh", "name": "ssh-mgmt", "renamed_from": "ssh-2222"}`) y sus secretos se mueven con él. `renamed_from` se usa solo para esa actualización y nunca se almacena. Su [regla de acceso](roles-and-access-control.md#entry-and-protocol-access) también se mueve con él; renombrar un protocolo que tiene una regla propia sin `renamed_from` se rechaza con `400`.
- `port` se establece por protocolo y nunca se hereda: un protocolo sin él se conecta en el puerto estándar de su tipo (SSH 22, RDP 3389, VNC 5900). Un `port` de nivel superior junto a `protocols` se rechaza.
- Las credenciales se resuelven en este orden: las propias del protocolo, las del host, las [credenciales predeterminadas](credential-variables.md#folder-default-credentials) de la carpeta para el tipo del protocolo, y después se rellenan las referencias `$variable`.
- La forma de un solo protocolo (un `type` de nivel superior) se sigue aceptando en todas partes y equivale a una lista `protocols` de un elemento. Un cuerpo con `type` y `protocols` a la vez se rechaza con `400`, igual que un tipo de protocolo desconocido o dos protocolos con el mismo nombre.
- Una entrada que no pierde nada con ello se almacena en la forma de un solo protocolo, para que las instancias anteriores a esta función sigan leyéndola. Una entrada con más de un protocolo, un nombre de protocolo, una regla de acceso o un valor predeterminado del host que la forma única pondría en el protocolo (por ejemplo, un `username` del host) se almacena con `protocols`; consulta [Migración](migration.md#multi-protocol-entries) antes de crear una.

### `PUT /api/addressbook/folders/:scope/:folder/entries/:entry` (admin)

Actualiza una entrada de conexión, o la crea si no hay ninguna con ese nombre en la carpeta. Usa lectura-modificación-escritura: lee la entrada existente desde Vault y fusiona encima los campos recibidos. Las credenciales (`password`, `private_key`, `container_password`, `proxmox_token_secret`) que se omiten en la solicitud se conservan de la entrada existente, y lo mismo ocurre con `external_id`. Las credenciales de los hosts de salto se fusionan salto a salto por índice. Los secretos almacenados pertenecen al destino para el que se introdujeron: cuando la actualización cambia adónde un protocolo los envía o dónde los usa, los secretos omitidos se descartan en lugar de conservarse, y un host de salto conserva sus credenciales y su clave de host solo si el salto en esa posición mantiene su dirección (y su clave de host fijada, si la actualización envía una). Qué cuenta, por tipo:

| Tipo | Campos |
|------|--------|
| todos los tipos | `type`, saltos (dirección, clave de host fijada) |
| `ssh`, `vnc` | `hostname`, `port` |
| `rdp` | `hostname`, `port`, `domain`, `auth_pkg`, `kdc_url`, `gateway_hostname`, `gateway_port`, `gateway_domain`, `security`, `ignore_cert` |
| `spice` | `hostname`, `port`, `spice_tls`, `spice_tls_port`, `ignore_cert`, `spice_ca_cert`, `spice_cert_subject`, `spice_proxy` |
| `proxmox` | `proxmox_url`, `proxmox_node`, `proxmox_vmid`, `proxmox_verify_tls` |
| `web` | `url`, las URL de `autofill`, `allowed_domains`, `extra_json` y `ca_certs` de `web_policy`, `login_script`, `web_proxy`, `web_proxy_filter`, `web_mode` |
| `vdi` | `container_image` |

Los valores se comparan tal como se usan, así que volver a guardar una entrada sin cambios conserva sus secretos: un puerto omitido es el puerto estándar del tipo, los nombres de host y los dominios no distinguen mayúsculas y minúsculas, un texto vacío equivale a no establecido, y un indicador omitido toma su valor predeterminado. Quitar el `login_script`, el `autofill` o el `extra_json` / `ca_certs` de `web_policy` de una entrada web no envía los secretos a ningún sitio nuevo y los conserva; añadir o cambiar uno, no. Si los secretos almacenados no se pueden separar de la entrada, la respuesta es `500` y no se escribe nada. Así, alguien que puede editar entradas, pero no ver sus secretos, no puede apuntar una entrada a un host suyo para recogerlos. Un admin completo (con todos los permisos, como la clave de admin del webhook de NetBox) los conserva, para cambiar la dirección de un servidor. Las reglas de acceso (`allowed_groups`, `allowed_users`) se conservan de la misma forma: una lista que la solicitud omite se conserva, `[]` borra la del host, y en un protocolo `null` elimina su regla propia para que siga la del host (consulta [Cambiar reglas de entradas y protocolos](roles-and-access-control.md#changing-entry-and-protocol-rules)). Un llamante sin `folders.manage_access` recibe `403`, sin que se escriba nada, para un cuerpo que las cambiaría. Si la entrada existente no se puede leer por cualquier motivo distinto de que no exista, la respuesta es `502` y no se escribe nada, de modo que una solicitud sin secretos nunca sustituye a una entrada que los tiene.

Con [protocolos](#multi-protocol-entries), la lista de la solicitud es la lista de protocolos de la entrada, y los secretos se conservan por protocolo: cada protocolo conserva los que omite del protocolo almacenado con el mismo nombre, y el host conserva los suyos. Cuando la solicitud y la entrada almacenada tienen un protocolo cada una, se emparejan sean cuales sean sus nombres, así que un cuerpo antiguo de un solo protocolo que cambia el `type` de una entrada conserva sus secretos como antes. Un cuerpo de un solo protocolo (como el del webhook original de NetBox) enviado para una entrada que tiene varios protocolos los sustituye por ese único protocolo.

**`?move=true`** es para fuentes de sincronización como el [webhook de NetBox](netbox.md#create-webhook-device-createdupdated), donde la carpeta o el nombre se calculan a partir del dispositivo y pueden cambiar. Necesita `external_id` en el cuerpo y empareja el dispositivo por él, nunca por su nombre:

1. Si `:folder/:entry` existe con el mismo `external_id`, o sin ninguno (una entrada creada a mano antes de que empezara la sincronización), se actualiza en el sitio.
2. Si no, se lee cada entrada del ámbito, y la que lleva ese `external_id` se mueve a `:folder/:entry` mediante el movimiento en el servidor descrito más abajo, con credenciales y variables de credenciales incluidas, y después se aplica la actualización encima. La respuesta indica de dónde vino:

   ```json
   { "ok": true, "moved_from": { "folder": "customer-a", "name": "fw01" } }
   ```

3. Si ninguna entrada lo lleva, se crea la entrada.

Las entradas de otras carpetas que solo comparten el nombre nunca se tocan. El movimiento del paso 2 sigue la regla sobre el público de [mover una entrada](#post-apiaddressbookfoldersscopefolderentriesentrymove-admin): un llamante sin `folders.manage_access` recibe `403`, sin que se cambie nada, cuando la entrada almacena credenciales y la carpeta nueva está abierta a alguien para quien la antigua no lo está (la clave de admin del webhook de NetBox lo tiene). Respuestas: `400` sin `external_id`; `409` si `:folder/:entry` pertenece a otro `external_id`, si no tiene `external_id` mientras otra entrada del ámbito ya lleva este (adoptarla pondría el id en dos entradas), o si el `external_id` está almacenado en más de una entrada del ámbito (en ninguno de estos casos se cambia nada); `502` con `"copied": true` si el movimiento copió la entrada pero no pudo eliminar la original (entonces existe en ambas carpetas y la actualización no se aplica). El recorrido del paso 2 lee cada entrada del ámbito, pero solo ocurre cuando la entrada no está ya donde indica la solicitud, es decir, la primera vez que se ve un dispositivo y cuando se mueve.

### `GET /api/addressbook/folders/:scope/:folder/defaults` (admin)

Las credenciales predeterminadas de la carpeta, sin los secretos. Se prestan a las entradas de la carpeta (y de las subcarpetas sin credenciales propias, por tipo de sesión, pero solo a las subcarpetas que heredan el acceso y no conceden grupos ni usuarios propios) que no tienen contraseña ni clave privada propia, de modo que una entrada creada sin secretos por un webhook o una importación se puede conectar desde el momento en que existe. Las credenciales propias de una entrada siempre tienen prioridad, y una entrada configurada con `prompt_credentials` sigue pidiéndolas. Consulta [Credenciales predeterminadas de la carpeta](credential-variables.md#folder-default-credentials) para la estructura de almacenamiento, la regla de herencia y la nota sobre las entradas web.

```json
{
  "defaults": {
    "ssh": { "username": "root", "domain": null, "has_password": false, "has_private_key": true, "cover_variables": false },
    "web": { "username": null, "domain": null, "has_password": true, "has_private_key": false, "cover_variables": false }
  }
}
```

Las entradas cubiertas por los valores predeterminados de la carpeta aparecen con `has_credentials: true` e `inherited_credentials: true`.

### `PUT /api/addressbook/folders/:scope/:folder/defaults` (admin)

Establece las credenciales predeterminadas por tipo de sesión. Los tipos no mencionados conservan lo almacenado; `null` elimina un tipo. Dentro de un tipo, un campo omitido conserva el valor almacenado y `""` lo borra, la misma regla que usan los PUT de entradas para los secretos.

```json
{
  "ssh": { "username": "root", "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n..." },
  "web": { "password": "router-password" },
  "rdp": null
}
```

`"cover_variables": true` en un tipo también lo presta a las entradas que usan variables de credenciales cuando el usuario que se conecta no ha definido ninguna de ellas; consulta [Cubrir entradas que usan variables de credenciales](credential-variables.md#covering-entries-that-use-credential-variables).

Devuelve el mismo resumen que `GET`. Un tipo que se queda vacío se descarta; una carpeta que se queda sin tipos pierde por completo sus valores predeterminados. Se audita como `update_folder_defaults`.

### `DELETE /api/addressbook/folders/:scope/:folder/defaults` (admin)

Elimina las credenciales predeterminadas de la carpeta. Devuelve `204`.


### `DELETE /api/addressbook/folders/:scope/:folder/entries/:entry` (admin)

Elimina una entrada de conexión. Devuelve `404` si no existe esa entrada.

### `POST /api/addressbook/folders/:scope/:folder/entries/:entry/move` (admin)

Mueve una entrada a otra carpeta con todo lo almacenado en ella, credenciales incluidas. La entrada se escribe primero en el destino y la original se elimina solo cuando eso ha tenido éxito.

```json
{ "target_scope": "shared", "target_folder": "servers/linux" }
```

Devuelve `409` si ya existe una entrada con el mismo nombre en el destino (nunca se sobrescribe) y `400` para un ámbito, carpeta o nombre no válido. Si la copia tiene éxito pero la original no se puede eliminar, la respuesta es `502` con `"copied": true`: la entrada existe entonces en ambas carpetas.

Una entrada que almacena credenciales (cualquier campo secreto, o la contraseña o la clave de un host de salto; una referencia `$variable` no lo es) se mueve a otro ámbito, o a una carpeta abierta a alguien para quien su carpeta actual no lo está, solo para un llamante con `folders.manage_access`. Sin él, la respuesta es `403` y no se escribe nada. La misma regla se aplica a copiar, mover y copiar en bloque, y a `PUT ...?move=true`. Consulta [Herencia](roles-and-access-control.md#inheritance).

No muevas una entrada creándola en la carpeta nueva y eliminando la antigua: los endpoints de lectura nunca devuelven credenciales, así que una copia hecha de esa forma no tiene ninguna.

### `POST /api/addressbook/folders/:scope/:folder/entries/:entry/copy` (admin)

Copia una entrada, credenciales incluidas, a `target_scope`/`target_folder` con el nombre `new_name` (predeterminado: el mismo nombre). Devuelve `409` si el destino existe, y `403` según la regla sobre el público del movimiento de arriba. Aplica otros cambios a la copia con el `PUT` de arriba, que conserva las credenciales almacenadas que no recibe.

```json
{ "target_scope": "shared", "target_folder": "servers/linux", "new_name": "web01-copy" }
```

### `POST /api/addressbook/bulk` (admin)

Mueve, copia o elimina hasta 1000 entradas en una sola solicitud. Cada entrada se trata por separado, con las mismas reglas que los endpoints de una sola entrada de arriba: las credenciales van con las entradas movidas y copiadas, una entrada existente nunca se sobrescribe, y un movimiento elimina la original solo después de escribir la copia.

```json
{
  "action": "move",
  "items": [
    { "scope": "shared", "folder": "imported", "name": "web01" },
    { "scope": "shared", "folder": "imported", "name": "web02" }
  ],
  "target": { "scope": "shared", "folder": "servers/linux" },
  "on_conflict": "skip"
}
```

- `action` es `move`, `copy` o `delete`. `target` es obligatorio para `move` y `copy`.
- `on_conflict` decide qué ocurre cuando el destino ya tiene una entrada con el mismo nombre: `skip` (predeterminado) deja esa entrada donde está, `rename` usa el primer nombre libre `name-2`, `name-3`, etc. No hay opción de sobrescribir.

La respuesta indica qué le ocurrió a cada entrada, más un recuento por resultado:

```json
{
  "results": [
    { "scope": "shared", "folder": "imported", "name": "web01", "status": "moved" },
    { "scope": "shared", "folder": "imported", "name": "web02", "status": "skipped",
      "error": "an entry with that name already exists in the target folder" }
  ],
  "summary": { "moved": 1, "skipped": 1 }
}
```

`status` es uno de `moved`, `copied`, `deleted`, `skipped`, `failed` o `copied_not_removed` (un movimiento cuya copia se escribió pero cuya original no se pudo eliminar, de modo que la entrada está en ambas carpetas). Una copia renombrada también lleva `new_name`. Cada entrada sobre la que se actúa queda registrada en el registro de auditoría de la libreta de direcciones.

### `GET /api/addressbook/version?since=N`

El registro de cambios de la libreta de direcciones, respondido desde memoria: sin lectura de Vault ni de disco, así que los clientes pueden consultarlo a menudo. Requiere **operator**. `version` cuenta cada cambio correcto hecho a través de esta API en entradas, carpetas y configuración de carpetas (incluidos movimientos, copias y operaciones en bloque); `changed_at` son milisegundos Unix, `0` antes del primer cambio desde el arranque. Con `since`, `changes` lista lo que cambió después de esa versión, una fila por carpeta: `kind` es `entries` (se escribieron entradas de la carpeta), `tree` (la propia carpeta se creó, se eliminó o cambió su configuración) o `all` (no atribuible; refresca todo). Es `null` cuando se omite `since`, o cuando el registro ya no llega tan atrás (guarda los últimos cientos de cambios), y entonces el cliente debe refrescar una vez lo que muestra.

`epoch` identifica el proceso del servidor al que pertenece el registro. El contador de versiones vuelve a empezar en 0 cuando rustguac se reinicia, así que un cliente debe recordar el `epoch` que llegó con su versión y, cuando cambie, refrescar una vez lo que muestra e ignorar `changes`: tras un reinicio provienen de otro registro, aunque los números coincidan.

Para los llamantes por debajo de **admin**, las filas solo nombran carpetas que el llamante puede abrir. Una fila `entries` de cualquier otra carpeta se omite, y cada fila `tree` se sustituye por una sin ruta (`"scope": "*", "folder": ""`), ya que una carpeta que se creó, se eliminó o cambió su acceso puede ser una que el llamante no puede ver; un cliente debe tratarla como `all`. Los admins reciben cada fila tal como se registró. El filtrado lee la configuración de las carpetas solo cuando hay cambios que responder, así que una consulta sin novedades sigue sin costar ninguna lectura de Vault.

Las variables de credenciales propias de un usuario (`/api/me/credentials`) no son cambios de la libreta de direcciones y nunca aparecen aquí. El registro es por proceso: con varias instancias de rustguac sobre un mismo Vault, cada una ve solo sus propios cambios.

La página Conexiones lo consulta cada 3 segundos mientras está visible y vuelve a leer solo la carpeta que muestra, o la lista de carpetas cuando apareció o desapareció una carpeta; su índice de búsqueda solo se reconstruye la próxima vez que se usa la búsqueda.

```json
{
  "version": 17,
  "changed_at": 1760155200000,
  "epoch": 3418867302915441,
  "changes": [
    { "scope": "shared", "folder": "customers/acme", "kind": "entries" },
    { "scope": "instance", "folder": "lab", "kind": "tree" }
  ]
}
```

### `GET /api/addressbook/folder-paths` (admin)

Todas las carpetas de ambos ámbitos, como `{ "folders": [{ "scope": "shared", "path": "servers/linux" }, ...] }`. Se usa para elegir un destino en los movimientos y copias en bloque.

## Tokens de API de usuario (autoservicio)

Los tokens de API de usuario permiten a los usuarios OIDC autenticarse mediante clave de API para automatización y scripts. Los tokens heredan la identidad del usuario y están sujetos a las restricciones de rol.

### `POST /api/me/tokens`

Crea un token de API personal. Requiere el rol **poweruser** o superior. Solo está disponible para un usuario que ha iniciado sesión (OIDC): una clave de API de admin recibe `400`, y una solicitud hecha con un token de API de usuario recibe `403`, ya que un token no puede crear otro token.

```json
{
  "name": "my-ci-token",
  "max_role": "operator",
  "expires_at": "2026-12-31T23:59:59Z"
}
```

- `name`: obligatorio, 1-100 caracteres, debe ser único por usuario
- `max_role`: opcional, limita el rol efectivo del token (no puede superar el rol actual del usuario)
- `expires_at`: opcional, marca de tiempo ISO 8601

**Respuesta:**

```json
{
  "id": 1,
  "name": "my-ci-token",
  "token": "rgu_a1b2c3d4e5f6...",
  "max_role": "operator",
  "expires_at": "2026-12-31T23:59:59Z"
}
```

El campo `token` es el token en texto plano: solo se devuelve una vez, al crearlo, y no se puede recuperar después.

### Favoritos

Las entradas favoritas del llamante (#335), para un usuario que ha iniciado sesión y tiene `connections.connect`. Las claves de API de admin no tienen ninguna. Cada favorito es `{"scope": "shared", "folder": "ops/linux", "entry": "web01"}`.

| Endpoint | |
|---|---|
| `GET /api/me/favourites` | Los favoritos del llamante, del más antiguo al más reciente, en el orden en que los marcó. Las entradas que desde entonces se han movido, renombrado o dejado de compartir siguen apareciendo; la página Conexiones muestra solo las que encuentra entre las entradas que el llamante puede abrir. |
| `PUT /api/me/favourites` | Añade uno (cuerpo como arriba). Añadir uno que ya existe no es un problema; como máximo 500, después `409`. |
| `DELETE /api/me/favourites` | Quita uno (cuerpo como arriba). |

### `GET /api/me/tokens`

Lista tus propios tokens. Disponible para cualquier usuario OIDC (operator o superior). Devuelve solo los metadatos del token (nunca el token en texto plano).

### `DELETE /api/me/tokens/:id`

Revoca uno de tus propios tokens. Requiere el rol **poweruser** o superior. El token queda invalidado de inmediato.

## Tokens de API de usuario (admin)

Los admins pueden gestionar tokens de cualquier usuario, incluida la creación de tokens para operators que no pueden crear los suyos.

### `POST /api/admin/user-tokens`

Crea un token para cualquier usuario OIDC. Requiere `admin.users`, desde un inicio de sesión o una clave de API de admin: una solicitud hecha con un token de API de usuario recibe `403`. Si el usuario tiene un permiso que el llamante no tiene, la respuesta es `403` (`that user holds permissions you don't`), diga lo que diga `max_role`: el token actúa como ese usuario. El token lleva los permisos del usuario, recortados a `max_role` si se indica. Registra quién lo creó y se rechaza (`401`) mientras su propietario tenga un permiso que su creador no tiene, o mientras su creador esté desactivado o eliminado (una clave de API de admin: desactivada, caducada o eliminada).

```json
{
  "email": "operator@example.com",
  "name": "operator-automation",
  "max_role": "operator",
  "expires_at": "2026-06-30T23:59:59Z"
}
```

La respuesta es la misma que la de `POST /api/me/tokens`.

### `GET /api/admin/user-tokens`

Lista los tokens de usuario de todos los usuarios. Requiere `admin.users`. Se omiten los tokens de usuarios que tienen un permiso que el llamante no tiene. `minted_by` es el correo o el nombre de la clave de API de admin de quien creó un token para otra persona, `(unknown)` para uno creado a partir de la v1.14.0 cuyo creador no se pudo encontrar al actualizar a esta versión (se rechaza; vuelve a crearlo), o `null` cuando lo creó su propietario. `minted_by_kind` indica cuál: `user`, `key`, `unknown` o `null`. `maker_ok` es `false` cuando el token se rechaza por causa de su creador (el creador ya no tiene todo lo que tiene el propietario, o está desactivado, caducado o eliminado), la misma comprobación que hace cada solicitud; es `true` para un token creado por su propietario.

### `DELETE /api/admin/user-tokens/:id`

Revoca un token de usuario. Requiere `admin.users`; un token de un usuario que tiene un permiso que el llamante no tiene da `403`.

### `GET /api/admin/token-audit`

Muestra el registro de auditoría de tokens. Requiere el rol **admin**.

**Parámetros de consulta:**

- `limit`: máximo de entradas que se devuelven (predeterminado: 200, máximo: 1000)
- `email`: filtra por correo del usuario

Devuelve un array de eventos de auditoría con los campos: `created_at`, `user_email`, `token_name`, `action`, `ip_addr`, `details`.

## Autenticación

### `GET /api/auth/status`

No requiere autenticación. Devuelve si OIDC está activado, el título del sitio, la configuración del tema (`theme.admin_preset`, `theme.admin_colors`, `theme.presets`, `theme.preset_order` y, opcionalmente, `theme.logo_url`, `theme.preset_meta` y `theme.hide_title`) y los metadatos de los idiomas `i18n` disponibles (`default_locale`, `detect_browser` y las entradas de `locales`).

```json
{
  "oidc_enabled": true,
  "site_title": "rustguac",
  "i18n": {
    "default_locale": "en",
    "detect_browser": true,
    "locales": [
      { "code": "en", "name": "English", "english_name": "English", "dir": "ltr", "hash": "" }
    ]
  }
}
```

### `GET /api/locales/{code}`

No requiere autenticación. Sirve el catálogo JSON precargado de un código de idioma registrado (`Content-Type: application/json`, `X-Content-Type-Options: nosniff`). Envía `Cache-Control: public, max-age=31536000, immutable` cuando `?v=` coincide con el hash de arranque del idioma, `Cache-Control: no-cache` en caso contrario, y `404` para códigos desconocidos o no válidos. Consulta [i18n.md](i18n.md).

### `GET /api/docs`

Requiere `docs.view`. Acepta un `?lang=<code>` opcional y devuelve las secciones de la documentación en el orden canónico como objetos JSON con `slug`, `title`, `html`, `lang` y `outdated`. Los artículos que faltan y los valores de `lang` desconocidos o no válidos recurren, artículo por artículo, al inglés integrado (`lang: "en"`, `outdated: false`). Consulta [i18n.md](i18n.md#localized-built-in-documentation).

### `GET /theme-assets/{theme_id}/{*path}`

No requiere autenticación. Sirve recursos declarativos de la lista permitida (`.css`, `.svg`, `.png`, `.webp`, `.ico`, `.woff2`, `.woff`) de los plugins de tema de directorio registrados. Establece `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'` para `.svg`, `Cache-Control: public, max-age=31536000, immutable` cuando `?v=` coincide con el hash de arranque, y `Cache-Control: no-cache` en caso contrario. Devuelve `404` para extensiones no permitidas, temas desconocidos, recorrido de rutas o escapes mediante enlaces simbólicos. Consulta [themes.md](themes.md).

### `GET /api/me`

Devuelve la información del usuario actual. Requiere autenticación. `permissions` lista lo que el llamante puede hacer (consulta [Roles y permisos](roles-and-access-control.md#roles-and-permissions)); una clave de API de admin tiene todos los permisos, o los de su rol si se creó con `--role`. `roles` son los roles vigentes. `role` es un único rol para mostrar: el rol propio del usuario o, mientras se apliquen asignaciones de grupo, el rol integrado asignado más alto (o el primer rol personalizado asignado por nombre); para un token de API de usuario, el menor entre ese y el límite del token.

```json
{
  "name": "User Name",
  "email": "user@example.com",
  "role": "operator",
  "roles": ["operator"],
  "permissions": ["connections.connect", "credentials.self", "docs.view"],
  "groups": ["engineering"],
  "auth_type": "oidc",
  "vault_enabled": true,
  "vault_configured": true
}
```

### Roles y permisos

Todos necesitan una clave de API de admin o un usuario que tenga el permiso indicado. Los cambios quedan registrados en el registro de auditoría de administración. Consulta [Roles y permisos](roles-and-access-control.md#roles-and-permissions) para las reglas (nadie concede lo que no tiene, se conserva la última forma de gestionar roles, etc.).

| Endpoint | Necesita | |
|---|---|---|
| `GET /api/admin/permissions` | `admin.roles` o `admin.users` | Todos los permisos: `name`, `description`, `sensitive` |
| `GET /api/admin/roles` | `admin.roles` o `admin.users` | Roles integrados y personalizados con sus permisos |
| `POST /api/admin/roles` | `admin.roles` | Crea un rol personalizado: `{"name", "display_name", "description", "permissions": [...]}` |
| `PUT /api/admin/roles/{name}` | `admin.roles` | Cambia el nombre visible, la descripción y los permisos de un rol personalizado |
| `DELETE /api/admin/roles/{name}?reassign_to=ROLE` | `admin.roles` | Elimina un rol personalizado. Si está en uso, `reassign_to` es obligatorio; sin él, la respuesta es `409` con `usage` listando los usuarios, las asignaciones y los límites de tokens |
| `GET /api/users/{email}/access` | `admin.users` | El rol propio de un usuario, las asignaciones de grupo que se aplican (`group_roles`), los roles vigentes y cada permiso con los roles que lo conceden |
| `GET /api/admin/admin-audit?limit=N` | `admin.audit` | Cambios de roles, usuarios y asignaciones, los más recientes primero |
| `GET /api/me/token-roles` | con sesión iniciada | Roles a los que el llamante puede limitar sus propios tokens |

Cambiar o eliminar un rol personalizado da `403` (`that role grants permissions you don't hold`) cuando el rol, tal como está, concede un permiso que no tienes, y `403` con `count` (y `users` listándolos, para un llamante que tenga `admin.users`) cuando cambiaría los permisos de un usuario que tiene, o tendría después, un permiso que tú no tienes. Un usuario cuenta cuando tiene el rol directamente o a través de una asignación de grupo, o es propietario de un token de API limitado a él. Quien tiene todos los permisos no está limitado por esto. Eliminar con `reassign_to` un rol que usa una asignación de grupo también reescribe esa asignación, así que necesita todos los permisos, como cualquier otro cambio de asignación.

### `GET /auth/login`

Redirige al proveedor OIDC para la autenticación.

### `GET /auth/callback`

Endpoint de retorno de OIDC. Gestiona el intercambio de tokens, la creación/actualización del usuario y la creación de la sesión.

### `GET /auth/logout`

Borra la cookie de sesión y elimina la sesión de autenticación.
