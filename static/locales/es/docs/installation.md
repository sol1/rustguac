---
source_sha256: 71d16e20a5a8b602a2bbbaee280832656765e761d1cece5b003ec12da3fcd491
---

# Instalación

> **Plataforma de destino**: rustguac se compila y se prueba sobre **Debian 13
> (Trixie)**. Tanto el paquete `.deb` precompilado como el script `install.sh`
> dan por hecho FreeRDP 3.15+ (el `freerdp3-dev` de Debian 13). En otras
> distribuciones Linux, la vía recomendada es la imagen de Docker (opción C),
> que evita por completo el problema de ABI de FreeRDP. Consulta
> [Otras distribuciones Linux](#other-linux-distributions) más abajo.

## Opción A: paquete Debian (recomendada)

Hay paquetes `.deb` precompilados disponibles en la [página de versiones](https://github.com/sol1/rustguac/releases) para Debian 13 (Trixie) y distribuciones compatibles.

```bash
sudo apt install ./rustguac_*.deb
```

Usar `apt install` (no `dpkg -i`) garantiza que todas las dependencias de ejecución se resuelvan automáticamente.

El paquete se instala en `/opt/rustguac` y crea servicios systemd tanto para guacd como para rustguac.

### Después de la instalación

1. **Crea una clave de API de admin:**

```bash
/opt/rustguac/bin/rustguac --config /opt/rustguac/config.toml add-admin --name admin
```

Guarda la clave de API que se muestra: solo se muestra una vez.

2. **Configura**: edita `/opt/rustguac/config.toml` según necesites (consulta [Configuración](configuration.md)).

3. **Inicia los servicios:**

```bash
sudo systemctl enable --now rustguac
```

Esto inicia tanto `rustguac-guacd` (el daemon de protocolos) como `rustguac` (el proxy web).

4. **(Necesario para las conexiones) Configura Vault u OpenBao:**

La página de conexiones es la principal función de rustguac de cara al usuario. Guarda entradas SSH, RDP, VNC, de sesión web y VDI en el KV v2 de [HashiCorp Vault](https://www.vaultproject.io/) u [OpenBao](https://openbao.org/): las credenciales nunca llegan al navegador. **Sin uno de ellos, la interfaz de Conexiones no está disponible** y los usuarios solo pueden abrir conexiones ad hoc (**Conectar a un host**, junto al cuadro de búsqueda de cada página) o usar la API.

Para una instalación en un solo host, la vía más rápida es el asistente de inicio rápido incluido, que detecta automáticamente vault o bao y lo aprovisiona todo:

```bash
# Contra un Vault u OpenBao existente:
export VAULT_ADDR=https://vault.example.com:8200
export VAULT_TOKEN=hvs.xxxxxxxx
./contrib/vault-quickstart.sh

# O instala Vault localmente en esta máquina con auto-unseal en disco:
sudo ./contrib/vault-quickstart.sh --local
```

Consulta [Conexiones con Vault / OpenBao](integrations.md#vault--openbao-connections) para el procedimiento manual, mTLS, la configuración multiinstancia y la advertencia de seguridad del modo `--local`.

5. **(Opcional) Configura el almacenamiento cifrado de unidades:**

```bash
sudo /opt/rustguac/bin/drive-setup.sh
```

Consulta [Unidad / transferencia de archivos](integrations.md#drive--file-transfer--luks-encryption) para más detalles.

6. **(Opcional) Activa los contenedores de escritorio VDI:**

Si quieres usar sesiones VDI (contenedores de escritorio Docker efímeros), instala Docker y concede acceso a rustguac:

```bash
# Instalar Docker (si aún no está instalado)
curl -fsSL https://get.docker.com | sh

# Permitir que rustguac gestione contenedores
sudo usermod -aG docker rustguac
sudo systemctl restart rustguac
```

Después añade una sección `[vdi]` a tu configuración: consulta [Contenedores de escritorio VDI](vdi.md) para la configuración completa.

## Opción B: script de instalación en bare metal

Para sistemas Debian 13 recién instalados, el script de instalación compila todo desde el código fuente:

```bash
sudo ./install.sh
```

Realiza los siguientes pasos:

1. Instala los paquetes del sistema (herramientas de compilación, Xvnc, Chromium, cryptsetup, etc.)
2. Instala la cadena de herramientas de Rust (si no está presente)
3. Clona y compila guacd desde el código fuente de [guacamole-server](https://github.com/apache/guacamole-server), aplicando los parches automáticamente
4. Compila rustguac con `cargo build --release`
5. Crea el usuario de sistema `rustguac` (directorio personal: `/home/rustguac`)
6. Genera un certificado TLS autofirmado
7. Instala los binarios, los archivos estáticos y la configuración en `/opt/rustguac`
8. Configura los servicios systemd

### Opciones de instalación

| Opción | Descripción |
|------|-------------|
| `--no-tls` | Omite la generación del certificado TLS y escucha en HTTP en el puerto 8089 |
| `--hostname=FQDN` | Nombre de host para el certificado TLS (predeterminado: el nombre de host del sistema) |
| `--deps-only` | Solo instala los paquetes del sistema y termina |
| `--no-deps` | Omite la instalación de paquetes apt |

### Estructura instalada

```
/opt/rustguac/
  bin/rustguac           # Binario principal
  bin/drive-setup.sh     # Script de configuración de la unidad LUKS
  sbin/guacd             # Daemon del protocolo Guacamole
  lib/                   # Bibliotecas compartidas de guacd
  static/                # Archivos de la interfaz web
  tls/                   # Certificados TLS
  data/                  # Base de datos SQLite
  recordings/            # Grabaciones de sesiones
  config.toml            # Archivo de configuración
  env                    # Variables de entorno (VAULT_SECRET_ID, etc.)
```

### Servicios systemd

| Servicio | Descripción |
|---------|-------------|
| `rustguac-guacd` | Daemon de protocolos guacd (TLS, solo loopback) |
| `rustguac` | Proxy web rustguac (depende de guacd) |

Ambos servicios se ejecutan como el usuario `rustguac` y se reinician si fallan.

El servicio `rustguac` carga variables de entorno desde `/opt/rustguac/env` mediante la directiva `EnvironmentFile` de systemd. Úsalo para secretos como `VAULT_SECRET_ID` y `OIDC_CLIENT_SECRET`.

## Opción C: Docker

Hay imágenes precompiladas disponibles en [Docker Hub](https://hub.docker.com/r/sol1/rustguac):

```bash
docker pull sol1/rustguac:latest
# Las sesiones web inician un contenedor de navegador por sesión a través del Docker del host.
# El directorio de sesiones debe existir en el host, propiedad del usuario rustguac de la imagen:
sudo install -d -m 0700 -o $(docker run --rm --entrypoint id sol1/rustguac:latest -u rustguac) /run/rustguac/web
docker run -d --name rustguac -p 8089:8089 \
  -v /var/run/docker.sock:/var/run/docker.sock \
  --group-add $(getent group docker | cut -d: -f3) \
  -v /run/rustguac/web:/run/rustguac/web \
  --ulimit nofile=65536:65536 \
  sol1/rustguac:latest
```

`--ulimit` le da a rustguac margen para muchas conexiones; consulta [Límites de conexión](security.md#connection-limits).

La misma imagen también está en GitHub Container Registry como `ghcr.io/sol1/rustguac` (desde la 1.14.5), si prefieres descargarla desde allí.

**Las sesiones web** ejecutan cada navegador en su propio contenedor desde la 1.16, iniciado a través del Docker del host: de ahí el socket, `--group-add` (para que el usuario `rustguac` de la imagen pueda usarlo) y el directorio de sesiones, que debe estar en la misma ruta dentro y fuera porque el daemon de Docker lo resuelve en el host. `/run` se vacía al arrancar, así que vuelve a crear el directorio entonces, por ejemplo con una línea de `tmpfiles.d` (`d /run/rustguac/web 0700 <uid> <uid> -`, con el uid de `docker run --rm --entrypoint id sol1/rustguac:latest -u rustguac`). El socket da a rustguac el control del Docker del host, lo que equivale a ser root en él; VDI necesita lo mismo. SSH, RDP, VNC y SPICE no necesitan nada de esto: omite esas tres líneas si no usas sesiones web ni VDI.

Para ejecutar Chromium dentro del contenedor de rustguac en su lugar (modo host, como antes de la 1.16): define `[web] default_mode = "host"` en tu `config.toml` (consulta [Personalizar la configuración](#customizing-the-configuration)) y ejecútalo con el perfil seccomp incluido en la imagen en lugar de las líneas del socket:

```bash
docker run --rm --entrypoint cat sol1/rustguac:latest /opt/rustguac/seccomp-chromium.json > seccomp-chromium.json
docker run -d --name rustguac -p 8089:8089 --security-opt seccomp=seccomp-chromium.json \
  -v ./config.toml:/opt/rustguac/config.toml sol1/rustguac:latest
```

El perfil permite que arranque el sandbox de Chromium; el perfil predeterminado de Docker bloquea los namespaces que usa. Consulta [Sesiones web: ejecución bajo Docker](web-sessions.md#running-under-docker) para ver lo que permite y las alternativas.

Para compilar desde el código fuente en su lugar, ejecuta `docker build -t rustguac .` y usa `rustguac` como nombre de imagen en lo anterior.

La imagen de Docker:
- Usa una compilación multietapa (entorno de ejecución Debian 13 trixie-slim)
- Compila guacd desde el código fuente con los parches aplicados
- Genera un certificado TLS autofirmado para cada contenedor en el primer arranque (consulta [Certificado TLS](#tls-certificate))
- Activa TLS entre rustguac y guacd de forma predeterminada
- Sirve HTTPS en el puerto 8089 con ese certificado (o pon un proxy inverso delante)
- Se ejecuta como el usuario sin privilegios `rustguac`
- Inicia los contenedores de navegador de las sesiones web a través del socket de Docker del host cuando está montado (modo contenedor, el predeterminado)
- Incluye Chromium y el perfil seccomp para las sesiones web en modo host en `/opt/rustguac/seccomp-chromium.json`

### Certificado TLS

La imagen no contiene ninguna clave TLS. En el primer arranque, un contenedor sin un par en `/opt/rustguac/tls` genera allí sus propios `cert.pem` y `key.pem` autofirmados, que se usan para el HTTPS de la interfaz web y para el enlace con guacd.

Ese par vive en el contenedor, así que sobrevive a los reinicios pero no a `docker rm`: un contenedor recreado obtiene un certificado nuevo, y los navegadores vuelven a avisar. Para conservarlo, pon un volumen en `/opt/rustguac/tls` (como en el ejemplo de Compose más abajo). Para usar tu propio certificado, monta allí en su lugar un directorio que contenga `cert.pem` y `key.pem` (puede ser de solo lectura). Si el directorio está vacío y no se puede escribir en él, el contenedor se detiene con un error en lugar de ejecutarse sin TLS.

**Las imágenes anteriores a la 1.14.4** incluían una clave generada en tiempo de compilación, la misma en todos los contenedores de una imagen y legible por cualquiera que pudiera descargarla ([GHSA-j4r4-h9h8-fj4v](https://github.com/sol1/rustguac/security/advisories/GHSA-j4r4-h9h8-fj4v)). Si serviste HTTPS con ella, sustitúyela y deja de confiar en el certificado antiguo. Un contenedor recreado a partir de la 1.14.4 o posterior crea un par nuevo por sí mismo, pero un volumen en `/opt/rustguac/tls` conserva la clave antigua (el contenedor avisa al arrancar de que `key.pem` es legible por otros usuarios): elimina `cert.pem` y `key.pem` en él y reinicia.

### Configuración de la clave de API

En el primer arranque (cuando no existe ninguna base de datos), el contenedor genera automáticamente una clave de API de admin y la muestra en los logs:

```bash
docker logs rustguac
```

Guarda la clave que se muestra: solo se muestra una vez. Para generar claves adicionales más adelante:

```bash
docker exec rustguac /opt/rustguac/bin/rustguac \
    --config /opt/rustguac/config.toml add-admin --name my-admin
```

### Personalizar la configuración

Para que los cambios de configuración persistan entre reinicios del contenedor, monta con bind mount un `config.toml` local en el contenedor:

1. **Copia la configuración predeterminada** desde la imagen:

```bash
docker run --rm --entrypoint cat sol1/rustguac:latest /opt/rustguac/config.toml.default > config.toml
```

2. **Edita** `config.toml` según necesites (consulta [Configuración](configuration.md)):

```toml
# Ejemplo: permitir SSH a redes privadas
ssh_allowed_networks = ["127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
```

3. **Móntalo** en tu archivo de Docker Compose o en tu comando `docker run` (ver más abajo).

Si no se monta ningún archivo de configuración, el contenedor usa una configuración predeterminada integrada en el primer arranque.

### Ejemplo de Docker Compose

```yaml
services:
  rustguac:
    image: sol1/rustguac:latest
    ports:
      - "8089:8089"
    # Las sesiones web y VDI inician contenedores a través del Docker del host (consulta
    # la opción C más arriba). El grupo es el id del grupo docker del host:
    #   getent group docker | cut -d: -f3
    group_add:
      - "999"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /run/rustguac/web:/run/rustguac/web
      - ./config.toml:/opt/rustguac/config.toml
      - rustguac-data:/opt/rustguac/data
      - rustguac-recordings:/opt/rustguac/recordings
      # Conserva el par TLS del contenedor al recrearlo; o monta el tuyo propio
      - rustguac-tls:/opt/rustguac/tls
    environment:
      - RUST_LOG=info

volumes:
  rustguac-data:
  rustguac-recordings:
  rustguac-tls:
```

## Opción D: paquete RPM (compilar desde el código fuente)

Actualmente no se ofrecen paquetes RPM precompilados. Se incluyen un archivo spec de RPM (`rustguac.spec`) y un script de compilación (`build-rpm.sh`) para sistemas basados en Red Hat / Fedora / Rocky Linux. Necesitarás tener instaladas las cabeceras de desarrollo de FreeRDP 3.x.

```bash
# Instalar las dependencias de compilación (ejemplo para Rocky/RHEL 9)
sudo dnf install -y epel-release
sudo dnf config-manager --set-enabled crb
sudo dnf install -y gcc gcc-c++ make git autoconf automake libtool \
    freerdp-devel cairo-devel libjpeg-turbo-devel libpng-devel libwebp-devel \
    libssh2-devel openssl-devel libvncserver-devel pango-devel \
    pulseaudio-libs-devel rpm-build

# Compilar el RPM
bash build-rpm.sh
sudo rpm -i rustguac-*.rpm
```

Las compilaciones RPM no están probadas: las contribuciones y los comentarios son bienvenidos.

## Opción E: desarrollo

```bash
# Clonar guacamole-server junto a rustguac
git clone https://github.com/apache/guacamole-server.git ../guacamole-server

# Instalar las dependencias de compilación, compilar guacd, compilar y ejecutar rustguac
./dev.sh deps
./dev.sh build-guacd
./dev.sh start
```

Para desarrollar con TLS:

```bash
./dev.sh generate-cert

cat > config.local.toml <<EOF
[tls]
cert_path = "cert.pem"
key_path = "key.pem"
guacd_cert_path = "cert.pem"
EOF

./dev.sh start
```

## Otras distribuciones Linux

rustguac se compila y se prueba sobre Debian 13 (Trixie). En otras distribuciones
Linux la ABI de FreeRDP suele ser distinta, y el `.deb` precompilado
fallará en ejecución aunque se instale sin errores. El síntoma más
habitual es que las sesiones RDP funcionan visualmente, pero la redirección de unidades y el audio
fallan con mensajes en el log de guacd como estos:

```
Cannot create static channel "rdpdr": failed to load "guac-common-svc" plugin for FreeRDP.
Cannot create static channel "rdpsnd": failed to load "guac-common-svc" plugin for FreeRDP.
```

Se trata del cargador de plugins de FreeRDP, que falla en silencio al resolver símbolos
contra una versión de FreeRDP distinta de aquella con la que se compiló guacd.

### Recomendado: Docker (opción C más arriba)

La imagen de Docker incluye guacd, FreeRDP y todas las dependencias en un único
artefacto y funciona sin problemas en cualquier host que pueda ejecutar un daemon de Docker
reciente. Es la vía admitida para Ubuntu, RHEL/Rocky/Alma, Arch
y cualquier otra distribución que no sea Debian 13.

```bash
docker pull sol1/rustguac:latest
```

Consulta [Opción C: Docker](#option-c-docker) más arriba para la configuración completa.

### Sin probar: compilar desde el código fuente en Ubuntu 24.04 LTS

Si de verdad necesitas una instalación en bare metal en Ubuntu 24.04, puedes compilar
localmente, pero ten en cuenta que **Ubuntu 24.04 incluye FreeRDP 3.5.1**, que
es más antiguo que la versión a la que apunta nuestro directorio `patches/` (FreeRDP 3.15+, tal como
lo incluye Debian 13). Los parches no se aplicarán o se aplicarán sobre
las líneas equivocadas.

Dos opciones:

**Opción 1: omitir los parches y compilar contra el FreeRDP 3.5 del sistema.**

```bash
# Dependencias de compilación
sudo apt-get install -y \
    git build-essential autoconf automake libtool pkg-config cmake \
    libcairo2-dev libjpeg-dev libpng-dev libwebp-dev libssh2-1-dev \
    libssl-dev libvncserver-dev libpango1.0-dev libpulse-dev \
    libavcodec-dev libavformat-dev libavutil-dev libswscale-dev \
    libtelnet-dev libwebsockets-dev freerdp3-dev uuid-dev \
    chromium-browser tigervnc-standalone-server cryptsetup \
    curl ca-certificates

# Cadena de herramientas de Rust (se requiere 1.96+ para compilar rusqlite 0.40)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y

# Compilar guacd contra el FreeRDP 3.5 del sistema (sin nuestros parches para 3.15+)
git clone https://github.com/sol1/rustguac.git
git clone https://github.com/apache/guacamole-server.git
cd guacamole-server
git checkout 6719b20d   # el mismo commit fijado que usa rustguac
autoreconf -fi
./configure --prefix=/opt/rustguac --with-rdp
make -j"$(nproc)"
sudo make install

# Compilar rustguac
cd ../rustguac
cargo build --release
bash build-deb.sh
sudo dpkg -i ../rustguac_*_amd64.deb
```

La redirección de unidades, el audio y el portapapeles deberían funcionar. Los errores
específicos de 3.15 que corrigen nuestros parches no están presentes en 3.5.x, así que la
compilación sin parches sirve para esa generación de FreeRDP.

**Opción 2: instalar FreeRDP 3.15+ desde una fuente de terceros** (por ejemplo, un
PPA o compilándolo desde el código fuente) y después ejecutar `install.sh` con normalidad. Queda
fuera del alcance de esta guía.

Ninguna de las dos vías **la probamos nosotros**: no ejecutamos CI en Ubuntu 24.04
y no publicamos `.deb` para esa versión. Los problemas que surjan en Ubuntu se
atenderán en la medida de lo posible y en general se cerrarán remitiendo de nuevo
a la imagen de Docker. Si ejecutas rustguac en Ubuntu con éxito (o
sin él), los informes mediante issues de GitHub son bienvenidos y ayudan a decidir
si con el tiempo añadimos un objetivo de CI.

### Otras distribuciones

Para distribuciones basadas en RPM, consulta [Opción D: paquete RPM (compilar desde el código fuente)](#option-d-rpm-package-build-from-source).
Para todo lo demás, la imagen de Docker es el camino más sencillo.

## Dependencias del sistema

Para instalaciones en bare metal, rustguac necesita:

- **Cadena de herramientas de Rust** (1.75+)
- **guacd** (compilado desde el código fuente de guacamole-server)
- **Docker** (o Podman, consulta [Podman](web-sessions.md#podman)): para las sesiones de navegador web en modo contenedor, el predeterminado desde la 1.16; el usuario `rustguac` necesita acceso a su socket
- **Xvnc** (tigervnc-standalone-server) y **Chromium**: solo para las sesiones de navegador web en modo host
- **cryptsetup**: para el almacenamiento cifrado de unidades con LUKS
- **Ghostscript** - para la redirección opcional de impresoras RDP
- **Bibliotecas de compilación** para guacd: libcairo2, libjpeg, libpng, libwebp, libssh2, libssl, libvncserver, libpango, libpulse, ffmpeg, freerdp3

Consulta `install.sh` para ver la lista completa de paquetes.

## Parches de guacamole-server

guacd necesita parches para compilarse y funcionar correctamente con FreeRDP 3.15+ tal como lo incluye Debian 13. Estos parches están en el directorio `patches/` y todos los scripts de compilación los aplican automáticamente.

Los parches corrigen:
1. **`-Werror` de Autoconf frente a cabeceras obsoletas de FreeRDP**: FreeRDP 3.15 marca como obsoleta `codecs_free()`, lo que rompe las pruebas de compilación
2. **API obsoleta de punteros a función**: sustituye `->input->MouseEvent()` y similares por funciones seguras de FreeRDP 3.x
3. **Desreferencia de puntero NULL**: FreeRDP 3.x dispara eventos PubSub antes de que se asigne `guac_rdp_disp`
4. **Discrepancia en la disposición de structs**: los archivos fuente de canales a los que les falta `config.h` ven desplazamientos de campo incorrectos cuando el soporte SSH está activado
