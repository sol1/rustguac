---
source_sha256: 818bb1627e71928c7b53eccfd557846eb908af02546b88453dc3e2c75ae8d9ee
---

# Integración con NetBox

rustguac se integra con [NetBox](https://netbox.dev/) para ofrecer acceso de consola remota con un clic desde las páginas de dispositivos. No hace falta ningún plugin de NetBox: la integración usa las funciones integradas de NetBox Custom Links, Custom Fields y Event Rules.

**Nota:** los Custom Links y las plantillas de cuerpo de los Webhooks de NetBox usan la sintaxis de plantillas **Jinja2**. Los argumentos de los filtros van entre paréntesis, `default('ssh')`, no con la sintaxis de dos puntos de Django (`default:'ssh'`). Solo están disponibles los filtros estándar de Jinja2 (p. ej. `lower`, `default`, `split`). Los filtros de Ansible como `regex_replace` y los de Django como `cut` **no** están disponibles. Los Custom Links usan `object.cf.field_name` para los campos personalizados; las plantillas de cuerpo de los Webhooks usan `data.custom_fields.field_name` (la serialización de la API REST).

## Campos personalizados (Custom Fields)

Ve a **Customization > Custom Fields** y crea los siguientes campos. Asigna cada uno a **dcim > device** (y a **virtualization > virtual machine** si usas máquinas virtuales).

| Nombre | Tipo | Predeterminado | Descripción |
|------|------|---------|-------------|
| `console_enabled` | Boolean | false | Activación explícita: habilita los enlaces de consola remota en la página del dispositivo |
| `console_mode` | Selection: `addressbook`, `adhoc` | - | Cómo conectar: mediante una entrada de Conexiones (credenciales de Vault) o ad hoc (directamente a la IP) |
| `remote_protocol` | Selection: `ssh`, `rdp`, `vnc`, `web` | - | Protocolo para las conexiones ad hoc, y protocolo principal de una entrada sincronizada |
| `remote_port` | Integer | - | Puerto alternativo para `remote_protocol` (déjalo en blanco para usar el predeterminado del protocolo) |
| `remote_protocols` | Multiple selection: `ssh`, `rdp`, `vnc`, `web` | - | Opcional. Más protocolos para una entrada sincronizada, además de `remote_protocol` (consulta [Entradas con varios protocolos](#multi-protocol-entries)) |
| `remote_ports` | JSON | - | Opcional. Puertos para los protocolos que no usan el estándar, p. ej. `{"ssh": 2222, "web": 8443}` |

El campo `console_enabled` es el interruptor general: no aparece ningún enlace hasta que se marca. El campo `console_mode` controla qué enlace se muestra:

- **`addressbook`**: conecta mediante una entrada de Conexiones de Vault. Las credenciales se gestionan en Vault y nunca aparecen en la URL. Requiere un nombre de entrada coincidente (el nombre del dispositivo en minúsculas). Rol mínimo: **operator**.
- **`adhoc`**: conecta directamente a la IP principal del dispositivo. Sin credenciales guardadas: el usuario ve la solicitud de inicio de sesión de guacd. Rol mínimo: **poweruser**.

## Enlaces personalizados (Custom Links)

Crea **dos** Custom Links en **Customization > Custom Links**. Cada enlace solo se muestra cuando `console_mode` coincide con su modo, así que solo aparece uno por dispositivo.

### Enlace 1: consola de Conexiones (verde)

| Ajuste | Valor |
|---------|-------|
| Content Types | dcim > device, virtualization > virtual machine |
| Name | Console |
| Button class | Green |
| New window | Yes |

**Link text:**
```
{% if object.primary_ip4 and object.cf.console_enabled and object.cf.console_mode == 'addressbook' %}Console{% endif %}
```

**Link URL:**
```
https://console.example.com/api/connect?scope=shared&folder=production&entry={{ object.name | lower }}
```

Sustituye `production` por el nombre de tu carpeta de Conexiones. El nombre de la entrada debe coincidir con el nombre del dispositivo en minúsculas en Vault.

El enlace abre el protocolo principal de la entrada. Para ofrecer cada protocolo de una [entrada con varios protocolos](#multi-protocol-entries), añade `&protocol=<name>` (el nombre del protocolo, que es su tipo salvo que se le haya dado otro, p. ej. `ssh`). Crea un Custom Link por protocolo con el mismo **Group name** (p. ej. `Console`), y NetBox los muestra como un único desplegable Console:

| Name | Group name | Link text | La Link URL termina en |
|------|-----------|-----------|------------------|
| Console SSH | Console | `{% if object.cf.console_enabled and object.cf.console_mode == 'addressbook' and ('ssh' == (object.cf.remote_protocol or 'ssh') or 'ssh' in (object.cf.remote_protocols or [])) %}SSH{% endif %}` | `&protocol=ssh` |
| Console RDP | Console | igual, con `'rdp'` | `&protocol=rdp` |
| Console Web | Console | igual, con `'web'` | `&protocol=web` |

Un enlace que nombra un protocolo que el usuario no puede usar (consulta [acceso por protocolo](roles-and-access-control.md#entry-and-protocol-access)) indica que la entrada no tiene ese protocolo, igual que uno que no existe.

### Enlace 2: SSH ad hoc (contorno azul)

| Ajuste | Valor |
|---------|-------|
| Content Types | dcim > device, virtualization > virtual machine |
| Name | Quick SSH |
| Button class | Blue (outline) |
| New window | Yes |

**Link text:**
```
{% if object.primary_ip4 and object.cf.console_enabled and object.cf.console_mode == 'adhoc' %}Quick SSH{% endif %}
```

**Link URL:**
```
https://console.example.com/api/connect?hostname={{ object.primary_ip4.address.ip }}&protocol={{ object.cf.remote_protocol | default('ssh') }}{% if object.cf.remote_port %}&port={{ object.cf.remote_port }}{% endif %}
```

### Activarlo en un dispositivo

1. Edita el dispositivo en NetBox
2. Marca **Console Enabled**
3. Define **Console Mode** como `addressbook` o `adhoc`
4. (Solo ad hoc) Opcionalmente, define **Remote Protocol** y **Remote Port**
5. Guarda: el botón correspondiente aparece en la página del dispositivo

Usa la **edición masiva** (bulk edit) de NetBox para activarlo en varios dispositivos a la vez.

### Requisitos de rol

| Modo | Rol mínimo | Descripción |
|------|-------------|-------------|
| Conexiones | operator | Conecta mediante una entrada de Vault (credenciales de Vault) |
| Ad hoc | poweruser | Crea la sesión directamente hacia el nombre de host |

## Sincronización de Conexiones mediante webhooks

Sincroniza automáticamente los dispositivos de NetBox con las Conexiones de rustguac respaldadas por Vault mediante Event Rules y Webhooks. Así las entradas de Conexiones se mantienen sincronizadas con NetBox: cuando se crea o actualiza un dispositivo, se crea la entrada correspondiente en Vault.

### Filtrado: controla qué se sincroniza

Usa las **condiciones** (conditions) de las Event Rules para sincronizar solo los dispositivos que quieras. Puedes filtrar por cualquier combinación de:

**Por el campo console_enabled** (recomendado):
```json
{
  "and": [
    {"attr": "status.value", "value": "active"},
    {"attr": "custom_fields.console_enabled", "value": true}
  ]
}
```

**Por etiqueta**:
```json
{
  "and": [
    {"attr": "status.value", "value": "active"},
    {"attr": "tags.slug", "op": "contains", "value": "remote-console"}
  ]
}
```

**Por sitio**:
```json
{
  "and": [
    {"attr": "status.value", "value": "active"},
    {"attr": "site.slug", "value": "dc1"}
  ]
}
```

**Por rol del dispositivo**:
```json
{
  "and": [
    {"attr": "status.value", "value": "active"},
    {"attr": "role.slug", "value": "server"}
  ]
}
```

### Crear el webhook: dispositivo creado/actualizado

1. **Crea una Event Rule** (**Operations > Event Rules**):
   - Name: `rustguac-sync-create`
   - Content Types: dcim > device
   - Events: Object created, Object updated
   - Conditions: tu filtro (ver arriba)
   - Action type: Webhook

2. **Crea el Webhook**:
   - Name: `rustguac-sync-create`
   - URL: `https://console.example.com/api/addressbook/folders/shared/netbox-sync/entries/{{ data.name | lower }}?move=true`
   - HTTP method: PUT
   - HTTP content type: `application/json`
   - Additional headers:
     ```
     Authorization: Bearer <admin-api-key>
     ```
   - Body template (un protocolo por dispositivo; consulta [Entradas con varios protocolos](#multi-protocol-entries) para la plantilla que sincroniza varios):
     ```json
     {
       "type": "{{ data.custom_fields.remote_protocol | default('ssh') }}",
       "hostname": "{{ data.primary_ip4.address.split('/')[0] }}",
       "port": {{ data.custom_fields.remote_port | default(22) }},
       "display_name": "{{ data.name }} ({{ data.site.name }})",
       "prompt_credentials": true,
       "external_id": "netbox:device:{{ data.id }}"
     }
     ```

     **Importante:** el campo de la entrada es `type`, no `session_type` (coincide con el formato de almacenamiento en Vault). El nombre de host usa `.split('/')[0]` para quitar el prefijo CIDR de las direcciones IP de NetBox (p. ej. `10.0.0.1/24` → `10.0.0.1`). Evita los filtros `regex_replace` y `cut`: no están disponibles en el entorno Jinja2 de NetBox.

     `PUT` crea la entrada la primera vez que ve el dispositivo y la actualiza después, conservando cualquier contraseña o clave que alguien haya guardado en ella desde entonces en Vault (NetBox no lleva secretos, así que el webhook nunca envía ninguno). `external_id` es el id del dispositivo en NetBox, con un prefijo para que un dispositivo y una máquina virtual con el mismo id numérico no puedan coincidir; a partir de entonces es lo que se usa para identificar la entrada, así que renombrar el dispositivo en NetBox es un cambio de nombre aquí, no una segunda entrada junto a una huérfana.

     `?move=true` es importante cuando la carpeta se calcula a partir del dispositivo, por ejemplo una carpeta por tenant: `.../folders/shared/{{ data.tenant.slug }}/entries/{{ data.name | lower }}?move=true`. Cuando un dispositivo cambia de tenant, la entrada con su `external_id` se encuentra en la carpeta del tenant anterior y se mueve a la nueva mediante el mismo movimiento en el servidor que usa la página Conexiones, de modo que su contraseña, su clave y sus variables de credenciales la acompañan; después se aplica la actualización. Las entradas que simplemente comparten el nombre del dispositivo en otras carpetas (dos tenants pueden tener cada uno un `fw01`) nunca se modifican. Mover credenciales almacenadas a una carpeta con otro público necesita `folders.manage_access`, que tiene la clave de API de admin; una clave con un rol más limitado recibe `403` para ese movimiento y no cambia nada. Las reglas completas y las respuestas están en [`PUT .../entries/:entry`](api.md#put-apiaddressbookfoldersscopefolderentriesentry-admin).

     Con una carpeta por tenant, crea primero la carpeta de cada tenant (consulta [Preparar la carpeta](#folder-setup)). El webhook escribirá en una carpeta sin ajustes, pero solo los admins pueden verla hasta que tenga una lista `allowed_groups` o `allowed_users`.

     **Actualizar desde el webhook `POST` anterior.** `POST` escribe la entrada completa en cada creación o actualización, así que una contraseña añadida a mano a una entrada sincronizada se perdía en la siguiente sincronización. Cambia tanto la URL como el método a la plantilla de arriba. Las entradas creadas por el webhook anterior aún no tienen `external_id`; cada una lo recibe en la siguiente actualización de su dispositivo, siempre que siga en la misma carpeta y con el mismo nombre. Si el dispositivo ya se ha movido o renombrado en NetBox, recibe una entrada nueva y la antigua queda para que la elimines tú.

     La primera vez que se ve un dispositivo, rustguac lee todas las entradas del ámbito para buscar su `external_id`, así que una primera sincronización de miles de dispositivos a la vez es lenta. Las actualizaciones de un dispositivo que ya existe no necesitan ningún recorrido.

### Entradas con varios protocolos

Una entrada puede ofrecer varias formas de acceder a un mismo dispositivo, por ejemplo RDP, SSH y su interfaz web, cada una con su propio puerto y, si hace falta, sus propias credenciales y [reglas de acceso](roles-and-access-control.md#entry-and-protocol-access). Los cuerpos del webhook no llevan reglas, así que nunca cambia las reglas definidas en una entrada en rustguac: una actualización conserva las que omite. `remote_protocol` sigue siendo el protocolo principal (el que abre el enlace Console simple) y `remote_port` su puerto. Añade los campos personalizados opcionales `remote_protocols` y `remote_ports` de la tabla de arriba, y usa esta plantilla de cuerpo en lugar de la anterior:

```jinja
{%- set ip = data.primary_ip4.address.split('/')[0] -%}
{%- set primary = data.custom_fields.remote_protocol or 'ssh' -%}
{%- set ports = data.custom_fields.remote_ports or {} -%}
{%- set extra = data.custom_fields.remote_protocols or [] -%}
{%- macro proto(p, port) -%}
{"type": "{{ p }}"
{%- if p == 'web' %}, "url": "https://{{ ip }}{% if port %}:{{ port }}{% endif %}/"
{%- elif port %}, "port": {{ port }}{% endif %}}
{%- endmacro -%}
{
  "hostname": "{{ ip }}",
  "display_name": "{{ data.name }} ({{ data.site.name }})",
  "prompt_credentials": true,
  "external_id": "netbox:device:{{ data.id }}",
  "protocols": [
    {{ proto(primary, data.custom_fields.remote_port or ports.get(primary)) }}
    {%- for p in extra if p != primary %},
    {{ proto(p, ports.get(p)) }}
    {%- endfor %}
  ]
}
```

Para un dispositivo con `remote_protocol: rdp`, `remote_protocols: [ssh, web]` y `remote_ports: {"ssh": 2222, "web": 8443}` genera:

```json
{
  "hostname": "10.0.0.9",
  "display_name": "fw01 (DC1)",
  "prompt_credentials": true,
  "external_id": "netbox:device:42",
  "protocols": [
    {"type": "rdp"},
    {"type": "ssh", "port": 2222},
    {"type": "web", "url": "https://10.0.0.9:8443/"}
  ]
}
```

- Los campos del host (`hostname`, `display_name`, `prompt_credentials`, `external_id`) se aplican a todos los protocolos. Un protocolo sin puerto usa el estándar de su tipo (SSH 22, RDP 3389, VNC 5900); un protocolo web recibe en su lugar una URL.
- Un dispositivo sin los campos nuevos genera un único `{"type": "ssh"}` (o su `remote_protocol`), que se guarda exactamente igual que con la plantilla de un solo protocolo, así que puedes cambiar de plantilla sin tocar las entradas existentes.
- Las contraseñas y claves guardadas en una entrada se conservan por protocolo en cada sincronización, identificadas por el nombre del protocolo, y lo mismo ocurre con las de nivel de host.
- El cuerpo es la lista completa de protocolos: un protocolo añadido a mano en rustguac a una entrada sincronizada se elimina en la siguiente sincronización del dispositivo. Añádelo en NetBox en su lugar (`remote_protocols`).
- La plantilla de un solo protocolo de arriba sigue funcionando sin cambios. Equivale a una lista `protocols` de un solo elemento.
- Todas las instancias de rustguac que comparten el Vault deben estar en una versión que conozca las entradas con varios protocolos antes de que algún dispositivo reciba un segundo protocolo: las versiones antiguas no pueden leer esas entradas y las omiten (consulta [Migración](migration.md)).

### Crear el webhook: dispositivo eliminado

1. **Crea una Event Rule**:
   - Name: `rustguac-sync-delete`
   - Content Types: dcim > device
   - Events: Object deleted
   - Action type: Webhook

2. **Crea el Webhook**:
   - Name: `rustguac-sync-delete`
   - URL: `https://console.example.com/api/addressbook/folders/shared/netbox-sync/entries/{{ data.name | lower }}`
   - HTTP method: DELETE
   - Additional headers:
     ```
     Authorization: Bearer <admin-api-key>
     ```

   Si el webhook de creación calcula la carpeta (por ejemplo `{{ data.tenant.slug }}`), usa aquí la misma expresión. Cada actualización ya ha movido la entrada a la carpeta y el nombre actuales del dispositivo, así que es ahí donde la encuentra la eliminación.

### Preparar la carpeta

Antes de que los webhooks puedan crear entradas, crea la carpeta de destino mediante la API:

```bash
curl -X POST https://console.example.com/api/addressbook/folders \
  -H "Authorization: Bearer <admin-api-key>" \
  -H "Content-Type: application/json" \
  -d '{
    "scope": "shared",
    "name": "netbox-sync",
    "allowed_groups": ["network-ops", "sysadmins"],
    "description": "Auto-synced from NetBox"
  }'
```

## SSO compartido

Tanto NetBox como rustguac admiten autenticación OIDC. Cuando se configuran con el mismo proveedor OIDC (Authentik, Keycloak, Okta, etc.), los usuarios se autentican una vez y obtienen sesiones en ambas aplicaciones. El Custom Link de NetBox abre rustguac, que reconoce la sesión SSO existente: no hay una segunda solicitud de inicio de sesión.

## Ejemplo: configuración completa

1. Configura rustguac con OIDC (consulta [Integraciones > OIDC](integrations.md))
2. Configura NetBox con el mismo proveedor OIDC
3. Crea los cuatro campos personalizados (`console_enabled`, `console_mode`, `remote_protocol`, `remote_port`), más `remote_protocols` y `remote_ports` para las entradas con varios protocolos
4. Crea los dos Custom Links (Console verde, Quick SSH azul)
5. En los dispositivos que quieras activar: marca `console_enabled` y define `console_mode`
6. Para el modo Conexiones: asegúrate de que existen entradas coincidentes en Vault (a mano o mediante la sincronización por webhook)
7. Los usuarios hacen clic en el botón de la página de un dispositivo y llegan a una sesión
