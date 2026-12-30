---
source_sha256: bfa6d279f9a2264f9a275cfbb541bf53c5078091b78dbc0a8cb6e1c0bbf49ce6
---

# Contenedores de escritorio VDI

rustguac puede lanzar bajo demanda contenedores Docker efímeros de escritorio. Cada usuario obtiene su propio escritorio Linux aislado, accesible desde el navegador, sin necesidad de software cliente.

## Cómo funciona

1. Un admin crea una entrada VDI en Conexiones, indicando una imagen Docker
2. Cuando un usuario hace clic en Conectar, rustguac crea un contenedor Docker a partir de esa imagen
3. El contenedor ejecuta xrdp en el puerto 3389, y guacd se conecta a él por RDP
4. El usuario ve un escritorio Linux completo en su navegador
5. Al desconectarse (cierre de la pestaña, caída de la red), el contenedor sigue en ejecución para poder reconectar
6. Al cerrar la sesión en el escritorio, el contenedor se detiene y se elimina
7. Los contenedores inactivos (sin sesión activa) se limpian automáticamente tras un tiempo de espera configurable

## Requisitos previos

VDI requiere Docker en la misma máquina que rustguac. Instala Docker y concede acceso:

```bash
# Instalar Docker (si aún no está instalado)
curl -fsSL https://get.docker.com | sh

# Permitir que el usuario rustguac gestione contenedores
sudo usermod -aG docker rustguac
sudo systemctl restart rustguac
```

También necesitas al menos una imagen Docker con xrdp descargada previamente en el host (consulta [Requisitos de la imagen Docker](#docker-image-requirements) más abajo).

## Configuración

Añade una sección `[vdi]` a tu archivo de configuración:

```toml
[vdi]
enabled = true
# docker_socket = "/var/run/docker.sock"   # predeterminado
# default_cpu_limit = 2.0                   # núcleos, 0 = sin límite
# default_memory_limit = 2048               # MB, 0 = sin límite
# ready_timeout_secs = 30                   # espera a que arranque xrdp
# port_range_start = 39000                  # rango opcional de puertos RDP en localhost
# port_range_end = 39999
# container_hook_script = "/opt/rustguac/vdi-container-hook.sh"
# container_hook_timeout_secs = 10
# idle_timeout_mins = 60                    # vida del contenedor tras la desconexión
# home_base = "/vdi-homes"                  # directorios home persistentes
# allowed_images = ["myregistry/desktop:latest"]  # lista blanca, vacía = se permiten todas
```

El usuario de sistema `rustguac` debe pertenecer al grupo `docker`:

```bash
sudo usermod -aG docker rustguac
sudo systemctl restart rustguac
```

## Requisitos de la imagen Docker

rustguac admite dos patrones para la autenticación de la imagen:

### Patrón A: mediante variables de entorno (recomendado para despliegues compartidos)

La imagen lee `VDI_USERNAME` y `VDI_PASSWORD` desde su entrypoint, llama a `useradd` / `chpasswd` para crear la cuenta e inicia xrdp. Este es el flujo predeterminado:

- `VDI_USERNAME` es el nombre de cuenta VDI del operador (consulta [Nombres de cuenta](#account-names)), normalmente todo lo que hay antes de `@` en su correo electrónico, en minúsculas, con cualquier carácter que no sea letra o dígito sustituido por `_`.
- `VDI_PASSWORD` se genera de nuevo en cada conexión (32 caracteres hexadecimales aleatorios).
- El nombre del contenedor es determinista por operador y entrada (`rustguac-vdi-<username>-<entry>_<hash>`, donde el hash abarca los nombres exactos de la cuenta y de la entrada para que nunca dos de ellos compartan nombre), de modo que las reconexiones reutilizan el mismo contenedor. El contenedor lleva una etiqueta con su propietario y solo se reutiliza para ese propietario.
- xrdp escucha en el puerto 3389 con certificados TLS configurados.

Hay una imagen de ejemplo mínima en `contrib/vdi-test-image/` (Debian + xfce4).

### Patrón B: cuenta integrada (para imágenes con credenciales fijas)

Si tu imagen tiene una cuenta de usuario fija que no respeta `VDI_USERNAME` / `VDI_PASSWORD`, define `container_username` y `container_password` en la entrada. rustguac usa esos valores para el inicio de sesión RDP en el contenedor.

**`VDI_USERNAME` / `VDI_PASSWORD` se siguen inyectando** con los valores definidos, de modo que una imagen que *además* las lea obtiene un estado coherente. Las imágenes que ignoran las variables de entorno simplemente siguen usando su cuenta integrada; rustguac solo se asegura de que el inicio de sesión RDP coincida.

El nombre del contenedor sigue siendo determinista a partir del nombre de usuario resuelto, así que varios operadores que se conecten mediante una entrada con un `container_username` fijo compartirán la misma instancia de contenedor, y el mismo directorio home bajo `home_base`. Confirma que eso es lo que quieres antes de usar el patrón B a gran escala. Un `container_username` fijo que además sea el nombre de cuenta propio de un usuario da a todos los que usan la entrada el directorio home de ese usuario, así que elige nombres que no tenga ningún usuario.

Tanto `container_username` como `container_password` admiten [variables de credenciales](credential-variables.md), de modo que el valor real de la credencial puede tomarse de las credenciales guardadas de cada operador en lugar de guardarse en texto plano en la entrada.

### Ejemplo de entrypoint

```bash
#!/bin/bash
set -e
USERNAME="${VDI_USERNAME:-user}"
PASSWORD="${VDI_PASSWORD:-password}"

if ! id "$USERNAME" &>/dev/null; then
    useradd -m -s /bin/bash "$USERNAME"
fi
echo "$USERNAME:$PASSWORD" | chpasswd
echo "xfce4-session" > /home/"$USERNAME"/.xsession
chown "$USERNAME":"$USERNAME" /home/"$USERNAME"/.xsession

# Configurar TLS para xrdp
sed -i \
    -e 's|^certificate=.*|certificate=/etc/ssl/certs/ssl-cert-snakeoil.pem|' \
    -e 's|^key_file=.*|key_file=/etc/ssl/private/ssl-cert-snakeoil.key|' \
    /etc/xrdp/xrdp.ini

mkdir -p /run/dbus
dbus-daemon --system --fork 2>/dev/null || true
xrdp-sesman --nodaemon &
exec xrdp --nodaemon
```

## Configuración en Conexiones

1. Crea una carpeta en Conexiones (o usa una existente)
2. Añade una entrada nueva de tipo **VDI (Docker)**
3. Define la **Imagen de contenedor** (p. ej. `rustguac-vdi-test:latest`)
4. Opcionalmente, define el límite de CPU, el límite de memoria, las variables de entorno y el tiempo de inactividad
5. Si la imagen tiene una cuenta de usuario integrada (patrón B, arriba), define **Nombre de usuario del contenedor** y **Contraseña del contenedor** para que coincidan; si no, déjalos en blanco y el entrypoint de la imagen creará la cuenta a partir de `VDI_USERNAME` / `VDI_PASSWORD`
6. Haz clic en Guardar

Los usuarios de los grupos permitidos de la carpeta ya pueden hacer clic en Conectar para obtener un escritorio.

## Ciclo de vida del contenedor

| Evento | Qué ocurre |
|-------|-------------|
| El usuario hace clic en Conectar | Se crea el contenedor (o se reutiliza si ya está en ejecución) |
| El usuario cierra la pestaña del navegador | El contenedor sigue en ejecución |
| Se cae la red | El contenedor sigue en ejecución (reconexión al volver a estar en línea) |
| El usuario cierra la sesión en el escritorio | El contenedor se detiene y se elimina |
| Vence el tiempo de inactividad | El proceso de limpieza en segundo plano detiene y elimina el contenedor |
| Un admin finaliza la sesión | La sesión termina, el contenedor sigue en ejecución |

## Directorios home persistentes

Define `home_base` en la configuración de VDI para activar los datos de usuario persistentes:

```toml
[vdi]
home_base = "/vdi-homes"
```

Cada usuario obtiene `{home_base}/{username}` montado como `/home/{username}` dentro del contenedor, donde `{username}` es su nombre de cuenta VDI (consulta [Nombres de cuenta](#account-names)). Los archivos persisten entre reinicios del contenedor. El directorio se crea automáticamente en el primer uso.

### Monta `home_base` con nosuid,nodev

Quien sea root dentro de un contenedor VDI puede dejar un programa set-user-ID o un nodo de dispositivo en un directorio home, y ese archivo está en el host. En un sistema de archivos montado con `nosuid,nodev` esos archivos no tienen efecto, así que `home_base` debería estar en uno así.

- **Podman** (`docker_socket` apuntando al socket de Podman): rustguac define `nosuid,nodev` en el propio montaje bind.
- **Docker** no puede definir estas opciones en un montaje bind, así que monta `home_base` con ellas en el host. rustguac lo comprueba y registra una advertencia cuando se inicia un VDI con home persistente y `home_base` no está montado con `nosuid,nodev`.

Si `home_base` no está ya en su propio sistema de archivos, móntalo con bind sobre sí mismo con esas opciones, en `/etc/fstab`:

```
/vdi-homes  /vdi-homes  none  bind,nosuid,nodev  0  0
```

y después ejecuta `sudo mount /vdi-homes` (o reinicia), y compruébalo con `findmnt -T /vdi-homes`: las opciones deberían incluir `nosuid` y `nodev`.

Las versiones de la 1.5.4 a la 1.15.0 siempre pedían `nosuid,nodev` en el montaje bind, lo que Docker rechaza (`invalid mode: nosuid,nodev`), así que un VDI con `home_base` definido solo arrancaba en Podman ([#366](https://github.com/sol1/rustguac/issues/366)).

## Nombres de cuenta

Cada identidad (correo de inicio de sesión, sin distinguir mayúsculas y minúsculas, o nombre de la clave de API de admin) obtiene su propio nombre de cuenta VDI, que se registra en la base de datos la primera vez que se necesita y se conserva a partir de entonces. El nombre es la cuenta dentro del contenedor, el sufijo del nombre del contenedor y el nombre del directorio home bajo `home_base`.

- El nombre habitual es la parte del correo anterior a `@`, en minúsculas, con cualquier carácter que no sea letra o dígito sustituido por `_` (`j.doe@example.com` obtiene `j_doe`).
- Cuando el correo de otro usuario conocido da el mismo nombre (`j.doe@example.com` y `j_doe@example.com`, o `alice@corp.com` y `alice@gmail.com`), cuando el nombre ya está registrado para otra persona, o cuando ya existe bajo `home_base` un directorio home con ese nombre sin estar registrado para nadie, el usuario obtiene en su lugar el nombre habitual seguido de `_` y 8 caracteres hexadecimales derivados de su correo (`alice_3f2a9c1e`).
- Un nombre registrado nunca se asigna a otra persona, ni siquiera después de eliminar a su usuario, de modo que un usuario creado más tarde no puede apropiarse del directorio home de un usuario existente. Un usuario eliminado y creado de nuevo con el mismo correo recupera el mismo nombre.

Las versiones anteriores derivaban el nombre solo del correo, así que dos de esos usuarios compartían un contenedor y un directorio home.

### Actualizar desde una versión anterior

En el primer arranque tras la actualización, rustguac registra en la base de datos el nombre antiguo de cada usuario, y de cualquiera del historial de sesiones que haya iniciado una sesión VDI, siempre que ningún otro de ellos comparta ese nombre. Esos usuarios conservan sus directorios home, y sus contenedores en ejecución se reutilizan.

Cuando varios de ellos comparten un nombre, ninguno lo conserva: cada uno obtiene un nombre nuevo con un hash, y un directorio home vacío. rustguac registra una advertencia al arrancar con el nombre de la cuenta compartida, y de nuevo con el nombre del directorio cuando uno de esos usuarios inicia un VDI por primera vez. El directorio antiguo puede contener archivos de más de un usuario. Un admin debería copiar lo que pertenece a ese usuario a su nuevo directorio (la advertencia de arranque lista los usuarios; la tabla `vdi_accounts` de la base de datos lista el nombre de cuenta de cada usuario, por ejemplo `sqlite3 /opt/rustguac/data/rustguac.db 'SELECT * FROM vdi_accounts'`), y corregir la propiedad de los archivos si la imagen asigna a la nueva cuenta un ID de usuario distinto, por ejemplo:

```bash
sudo mkdir -p /vdi-homes/j_doe_<hash>
sudo cp -a /vdi-homes/j_doe/. /vdi-homes/j_doe_<hash>/
```

Los contenedores creados por versiones anteriores tienen nombres sin el hash y no llevan etiqueta de propietario. Mientras siga existiendo uno creado para la cuenta de un usuario, se usa ese en lugar de iniciar un contenedor nuevo junto a él sobre el mismo directorio home. Solo lo reutiliza el usuario cuyo nombre antiguo se registró en la actualización y para cuya cuenta se creó, o una entrada con un `container_username` fijo que no coincida con el nombre de ningún usuario. Cualquier otro recibe un error que indica que el contenedor existe, hasta que lo elimine el proceso de limpieza de inactivos o un admin (`docker rm -f <name>`).

## Sesiones activas

El botón **Sesiones activas** de Conexiones abre un panel con miniaturas de las sesiones en ejecución. Las miniaturas se capturan cada 10 segundos desde la pantalla del navegador. Haz clic en una miniatura para reconectar.

Los contenedores VDI latentes (en ejecución pero sin sesión de navegador activa) también aparecen con su última miniatura capturada.

## Hook del contenedor

Define `container_hook_script` cuando rustguac necesite un comando externo para preparar
o retirar el acceso al puerto RDP asignado de un contenedor. Puede usarse para
configuración específica del despliegue que deba ocurrir después de que Docker haya asignado el puerto
y antes de que rustguac empiece a sondear xrdp.

rustguac llama al script así:

```bash
/opt/rustguac/vdi-container-hook.sh up   <port> <container_id> <container_name>
/opt/rustguac/vdi-container-hook.sh down <port> <container_id> <container_name>
```

`up` se ejecuta después de que Docker inspect encuentre el puerto RDP asignado y antes de que rustguac
compruebe si xrdp está listo en `127.0.0.1:<port>`. El script solo debería terminar
cuando el listener local esté disponible. `down` se ejecuta antes de que rustguac detenga
y elimine el contenedor. La ejecución del hook está limitada por
`container_hook_timeout_secs` (predeterminado: 10 segundos).

## Ajustes por entrada

Cada entrada VDI de Conexiones puede sobrescribir:

- **Límite de CPU** (núcleos): sobrescribe `default_cpu_limit`
- **Límite de memoria** (MB): sobrescribe `default_memory_limit`
- **Tiempo de inactividad** (minutos): sobrescribe `idle_timeout_mins`
- **Variables de entorno**: pares `KEY=VALUE` personalizados que se pasan al contenedor
- **Banner**: mensaje que se muestra antes de que empiece la sesión

## Notas de seguridad

- Las imágenes de contenedor deben estar descargadas previamente en el host Docker (no hay descarga automática)
- Usa `allowed_images` para restringir qué imágenes se pueden usar
- Los contenedores se ejecutan con el aislamiento predeterminado de Docker (sin `--privileged`)
- Las credenciales se generan automáticamente por sesión (los usuarios nunca ven la contraseña RDP)
- El usuario `rustguac` necesita acceso al socket de Docker, pero ningún otro permiso elevado
