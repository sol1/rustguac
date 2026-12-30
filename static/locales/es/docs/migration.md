---
source_sha256: acc5faebd8065e414c2c3d2268cef902b32ee455b14ded8c56e6d307a22675e8
---

# Migrar desde Apache Guacamole

rustguac puede importar conexiones desde una base de datos MySQL/MariaDB de Apache Guacamole a sus Conexiones respaldadas por Vault.

## Requisitos previos

- Una instancia de Vault/OpenBao en funcionamiento con `[vault]` configurado en `config.toml`
- La variable de entorno `VAULT_SECRET_ID` definida
- Un volcado MySQL/MariaDB de tu base de datos de Guacamole

## Paso 1: Exportar la base de datos de Guacamole

En el servidor de base de datos de Guacamole, crea un volcado SQL:

```bash
mysqldump -u guacamole_user -p guacamole_db \
  guacamole_connection \
  guacamole_connection_parameter \
  guacamole_connection_group \
  > guacamole-dump.sql
```

Solo hacen falta estas tres tablas. Se admiten tanto el formato de volcado predeterminado de varias filas como los volcados de una fila por sentencia con `--skip-extended-insert`; el volcado solo necesita sentencias `INSERT INTO` para esas tablas.

## Paso 2: Previsualizar la importación

Usa `--dry-run` para ver qué se importaría sin escribir nada:

```bash
rustguac --config /opt/rustguac/config.toml \
  import-guacamole \
  --file guacamole-dump.sql \
  --dry-run
```

Salida de ejemplo:

```
Found 42 connections (3 skipped, 39 to import)

[DRY RUN] Would import to folder "imported" (scope: shared):

  Web-Server (ssh) → 10.0.0.1:22
  Database-Primary (ssh) → 10.0.0.5:22
  Windows-DC (rdp) → 10.0.1.10:3389
  Production-DMZ-Firewall (ssh) → 10.0.2.1:22
  ...

Re-run without --dry-run to import.
```

Las conexiones con protocolos no admitidos (p. ej. telnet, kubernetes) se omiten automáticamente.

## Paso 3: Importar

```bash
VAULT_SECRET_ID=your-secret-id \
rustguac --config /opt/rustguac/config.toml \
  import-guacamole \
  --file guacamole-dump.sql \
  --folder my-servers \
  --scope shared
```

### Opciones

| Opción | Valor predeterminado | Descripción |
|------|---------|-------------|
| `--file` | (obligatorio) | Ruta al archivo SQL de mysqldump |
| `--folder` | `imported` | Carpeta de destino en Conexiones |
| `--scope` | `shared` | `shared` (visible para todas las instancias) o `instance` (solo esta instancia) |
| `--dry-run` | desactivado | Previsualiza sin escribir en Vault |
| `--map` | (ninguno) | Reescribe una subcadena en los campos de credenciales, repetible; formato `FROM=TO`. Consulta [Asignar tokens de credenciales](#mapping-credential-tokens). |

## Qué se importa

El importador asigna los parámetros de conexión de Guacamole a los campos de Conexiones de rustguac:

| Parámetro de Guacamole | Campo de Conexiones |
|--------------------|--------------------|
| `hostname` | `hostname` |
| `port` | `port` |
| `username` | `username` |
| `password` | `password` |
| `private-key` | `private_key` |
| `domain` | `domain` |
| `security` | `security` |
| `server-layout` | `server_layout` |
| `ignore-cert` | `ignore_cert` |
| `color-depth` | `color_depth` |
| `enable-drive` | `enable_drive` |
| `remote-app` | `remote_app` |
| `remote-app-dir` | `remote_app_dir` |
| `remote-app-args` | `remote_app_args` |

### Protocolos admitidos

- Conexiones **SSH**
- Conexiones **RDP** (incluida RemoteApp)
- Conexiones **VNC**

Los protocolos no admitidos (telnet, kubernetes, etc.) se omiten con una advertencia.

### Grupos de conexiones

La jerarquía de grupos de conexiones de Guacamole se aplana en prefijos del nombre de la entrada. Por ejemplo, una conexión llamada "Firewall" en el grupo "Production > DMZ" pasa a ser `Production-DMZ-Firewall`.

### Tratamiento de los nombres

- Los espacios se sustituyen por guiones
- Los caracteres especiales se eliminan
- Los nombres duplicados reciben un sufijo `-2`, `-3`
- Los nombres se truncan a 64 caracteres
- El nombre original de la conexión se conserva en el campo `display_name`

## Asignar tokens de credenciales

Apache Guacamole usa tokens de paso como `${GUAC_USERNAME}` y `${GUAC_PASSWORD}` en los parámetros de conexión, que se sustituyen por las credenciales de Guacamole del usuario que ha iniciado sesión (normalmente mediante LDAP). rustguac no tiene esos tokens; en su lugar usa [variables de credenciales](credential-variables.md) con nombre. Importado tal cual, un valor `${GUAC_USERNAME}` es solo una cadena literal que rustguac no puede resolver.

La opción `--map FROM=TO` reescribe subcadenas en los campos de credenciales (`username`, `password`, `domain`, `private_key`) mientras se importan, de modo que puedes convertir los tokens de Guacamole en variables de credenciales de rustguac en una sola pasada. La opción es repetible y los reemplazos se aplican en orden.

Por ejemplo, para hacer pasar todas las conexiones importadas por un dominio de credenciales `jumpcloud`:

```bash
rustguac --config /opt/rustguac/config.toml \
  import-guacamole \
  --file guacamole-dump.sql \
  --map '${GUAC_USERNAME}=$jumpcloud_username' \
  --map '${GUAC_PASSWORD}=$jumpcloud_password' \
  --dry-run
```

Pon cada asignación entre comillas simples para que tu shell no expanda `$`. La ejecución muestra las asignaciones, indica cuántas entradas se vieron afectadas y (con `--dry-run`) muestra el nombre de usuario resultante de cada entrada para que puedas confirmar la reescritura:

```
Credential field maps:
  ${GUAC_USERNAME} -> $jumpcloud_username
  ${GUAC_PASSWORD} -> $jumpcloud_password
Found 42 connections (3 skipped, 39 to import)
Applied credential maps to 39 of 39 imported entries.
...
  imported/web-server (ssh) → 192.0.2.10:22
    username: $jumpcloud_username
```

Después de importar, cada usuario define una vez su nombre de usuario y contraseña de `jumpcloud` en **Mis credenciales** y todas las conexiones importadas se resuelven. Consulta [Variables de credenciales](credential-variables.md) para la convención de nombres (`$<domain>_<suffix>`) y cómo las rellenan los usuarios.

`--map` es un simple reemplazo de subcadenas que se aplica solo a esos cuatro campos de credenciales (los que rustguac expande al conectar). Las contraseñas y claves nunca se muestran en la salida.

## Después de la importación

Una vez importadas, las conexiones aparecen en la interfaz de Conexiones. Puedes:

- Editar las entradas para añadir funciones que no están disponibles en Guacamole (scripts de inicio de sesión, autorrelleno, listas de dominios permitidos)
- Mover entradas entre carpetas
- Definir controles de acceso a nivel de carpeta mediante `allowed_groups`
- Activar restricciones del portapapeles por entrada (`disable_copy`/`disable_paste`)

## Notas

- La importación es aditiva: las entradas existentes en la carpeta de destino no se eliminan ni se sobrescriben. Si vuelves a ejecutar la importación, las entradas con el mismo nombre se actualizarán.
- Los permisos de usuario/grupo de Guacamole no se importan. Usa en su lugar las asignaciones de grupos OIDC de rustguac y los `allowed_groups` de las carpetas.
- Las credenciales (contraseñas, claves privadas) se importan en Vault, donde se guardan cifradas en reposo y nunca tocan el disco.

## Entradas con varios protocolos

Las entradas de conexión pueden listar varios [protocolos](api.md#multi-protocol-entries) para un mismo host (RDP, SSH y una interfaz web en el mismo servidor), con valores predeterminados a nivel de host y [acceso por protocolo](roles-and-access-control.md#entry-and-protocol-access).

No hace falta hacer nada al actualizar:

- Las entradas existentes se leen tal como están, como entradas con un solo protocolo, y se conectan exactamente igual que antes. No se reescribe nada en Vault.
- Los enlaces existentes (`/api/connect?scope=…&folder=…&entry=…`), los clientes de la API, los scripts, las importaciones y el webhook original de NetBox de un solo protocolo siguen funcionando, ya que la forma de un solo protocolo (un `type` de nivel superior) se sigue aceptando en todas partes.
- Una entrada que se puede guardar en la forma antigua sin perder nada se sigue guardando así, tanto si se guardó desde el editor como desde la API o un webhook, de modo que las instancias más antiguas la siguen leyendo.

Una entrada se guarda en la forma nueva solo cuando lo necesita: más de un protocolo, un protocolo con nombre propio, una regla de acceso en la entrada o en un protocolo, o un valor predeterminado a nivel de host como un nombre de usuario compartido. **Las versiones antiguas de rustguac no pueden leer una entrada en la forma nueva**: la omiten en sus listas y no pueden conectarse a ella. Nunca se la muestran a alguien a quien sus reglas de acceso se la ocultarían, pero falta para todos en esa instancia. Una actualización desde ellas (una edición, o el `PUT` del webhook de NetBox) se rechaza en lugar de sobrescribirla, pero crear allí una entrada nueva con el mismo nombre la reemplaza. La sincronización `?move=true` del webhook de NetBox de una instancia antigua también deja de encontrar dispositivos por `external_id` en un ámbito que contenga alguna entrada en la forma nueva, porque su recorrido se detiene en la primera entrada que no puede leer.

Por eso, cuando varias instancias de rustguac comparten un Vault (incluido un ámbito `[vault_shared]`), actualízalas todas antes de que nadie añada un segundo protocolo, un nombre de protocolo o una regla de acceso a una entrada, o cambie el webhook de NetBox a la [plantilla de varios protocolos](netbox.md#multi-protocol-entries).

No hay ningún comando de conversión masiva, ni hace falta: las entradas antiguas siguen funcionando en la forma antigua, y cada entrada pasa a la nueva solo cuando se edita para usar algo que la necesita.

## Dividir en varios Vaults (recuperación ante desastres)

Si ya usas un único Vault que da servicio a los ámbitos `shared` e `instance`
y quieres trasladar un ámbito a un Vault dedicado (consulta
[Varios backends de Vault](configuration.md#multiple-vault-backends-disaster-recovery)),
el subcomando `vault-migrate` copia el subárbol completo de un ámbito entre dos
backends configurados. Como la disposición de ámbito a ruta es idéntica en todos los
backends, se trata de una copia con la misma identidad, no de una reescritura: traslada las entradas
**y** la configuración de acceso de cada carpeta (`.config`) y sus credenciales predeterminadas
(`.defaults`), de modo que los `allowed_groups`, la herencia y las credenciales que toman prestadas las entradas
viajan con ellas.

### Paso 1: Previsualizar

Configura el bloque del nuevo backend (p. ej. `[vault_shared]`) y su
`VAULT_SHARED_SECRET_ID`, y después haz una prueba en seco de la copia:

```bash
VAULT_SECRET_ID=... VAULT_SHARED_SECRET_ID=... \
rustguac --config /opt/rustguac/config.toml \
  vault-migrate --scope shared --from vault --to vault_shared --dry-run
```

### Paso 2: Copiar

```bash
VAULT_SECRET_ID=... VAULT_SHARED_SECRET_ID=... \
rustguac --config /opt/rustguac/config.toml \
  vault-migrate --scope shared --from vault --to vault_shared
```

#### Opciones

| Opción | Valor predeterminado | Descripción |
|------|---------|-------------|
| `--scope` | (obligatorio) | `shared` o `instance` |
| `--from` / `--to` | (obligatorio) | Nombres de backend: `vault`, `vault_shared` o `vault_local` |
| `--dry-run` | desactivado | Previsualiza sin escribir en el destino |
| `--overwrite` | desactivado | Sobrescribe las entradas que ya existen en el destino (predeterminado: omitir las existentes) |
| `--users` | desactivado | Copia también todos los secretos de credenciales por usuario (`users/*`). Esto convierte esas credenciales en compartidas; normalmente se cambia credencial por credencial en Mis credenciales. |

### Paso 3: Conmutar

El enrutamiento es determinista y de origen único: una vez configurado `[vault_shared]`,
el ámbito `shared` lee solo de él, sin recurrir a `[vault]`. Por eso
el orden importa:

1. Copia primero el subárbol (paso 2).
2. Después añade el bloque `[vault_shared]` y reinicia rustguac.

Hacerlo al revés hace que las conexiones compartidas desaparezcan brevemente (los
datos están a salvo en el Vault antiguo, simplemente no se leen). Las entradas y carpetas son
de origen único; solo las credenciales por usuario se combinan entre backends, así que esas nunca
tienen un hueco.
