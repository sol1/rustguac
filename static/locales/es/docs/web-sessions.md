---
source_sha256: 6368b07f140b0c1c6ba0915b4c25b2d0b3f6472a6e69812e78706aeec95751df
---

# Sesiones de navegador web

Las sesiones web ofrecen a los usuarios un navegador completo que se ejecuta en el servidor y se transmite a su propio navegador mediante el protocolo Guacamole. El usuario ve un navegador real e interactúa con él sin instalar nada localmente.

Esto resulta útil para:

- **Acceso web controlado**: da a los operadores acceso a aplicaciones web internas concretas sin exponer credenciales ni conceder acceso directo a la red
- **Aislamiento de credenciales**: las contraseñas y las cookies de sesión permanecen en el servidor y nunca llegan a la máquina del usuario
- **Portales tipo quiosco**: limita el navegador a un sitio concreto con una lista de dominios permitidos
- **Inicio de sesión automatizado**: rellena previamente las credenciales con el autorrelleno nativo o ejecuta un script de inicio de sesión para que el usuario llegue a una página ya autenticada

## Dos modos

| | Modo contenedor (predeterminado) | Modo host |
|---|---|---|
| Dónde se ejecuta el navegador | Un contenedor por sesión, que se elimina cuando termina la sesión | Xvnc y Chromium como el usuario `rustguac` en la máquina de rustguac |
| Navegadores | Chromium o Firefox | Chromium |
| Red | Ninguna propia. Todo pasa por el proxy de filtrado de rustguac | La red de la máquina de rustguac |
| `allowed_domains` | Lo aplica el proxy de rustguac | Se aplica dentro de Chromium (`--host-rules`) |
| `web_allowed_networks` | Se comprueba para cada dirección a la que se conecta una página | Se comprueba para el host de la URL cuando se inicia la sesión |
| Requisitos | Docker o Podman ([ver Podman](#podman)) y las imágenes del navegador | `tigervnc-standalone-server`, `chromium`, `x11-utils` |

**El modo contenedor es el predeterminado desde la 1.16**, haya o no una sección `[web]` en `config.toml`. El modo host sigue siendo compatible: configura `[web] default_mode = "host"` para que sea el predeterminado, o elígelo por entrada. Los ajustes **Se ejecuta en**, **Navegador**, **Ruta del proxy** y **Filtrado** de una entrada toman cada uno por defecto el valor del sitio. Consulta la [sección `[web]`](configuration.md#web-section) para ver todos los ajustes y sus valores predeterminados.

### Actualizar desde la 1.15 o anterior

**Las entradas web pasan al modo contenedor al actualizar**, salvo que `config.toml` indique otra cosa, incluso en servidores sin sección `[web]`. No hay recurso automático: si los contenedores no pueden ejecutarse, las sesiones web fallan (SSH, RDP, VNC y VDI no se ven afectados). Antes de actualizar un servidor que ejecuta sesiones web, haz una de estas cosas.

**Ejecutar contenedores:**

1. Instala Docker y permite que rustguac lo use: `sudo usermod -aG docker rustguac`. (O Podman; consulta [Podman](#podman).)
2. En Ubuntu 23.10 o posterior, carga el perfil de AppArmor; consulta [AppArmor](#apparmor).
3. Actualiza y reinicia rustguac. Al arrancar descarga en segundo plano la imagen del navegador predeterminado (unos 900 MB); el registro muestra `Pulled web session image`. Para descargarla por adelantado, consulta [Imágenes](#images).
4. Revisa la tarjeta **Sesiones web** de la página de administración y luego abre una o dos entradas web y repasa la lista de abajo.

**O mantén el comportamiento anterior**, Chromium en la máquina de rustguac, antes de actualizar:

```toml
[web]
default_mode = "host"
```

Después puedes pasar las entradas una a una con el ajuste **Se ejecuta en** de cada entrada, o al revés: mantener los contenedores como predeterminados y configurar **Se ejecuta en: Este host** en una entrada que necesite el modo host.

**La imagen Docker de rustguac** no tiene sección `[web]` en su configuración predeterminada, así que también usa el modo contenedor. Necesita el socket de Docker del host y el directorio de sockets montados, consulta [rustguac en Docker](#rustguac-itself-in-docker), o `default_mode = "host"` en tu configuración.

El .deb muestra un recordatorio cuando `config.toml` no tiene sección `[web]`, y la tarjeta **Sesiones web** de la página de administración avisa hasta que se añade una o hasta que los contenedores funcionan. En la 1.16 el .deb ya no instala Chromium ni TigerVNC por sí mismo (son Recommends); una actualización los conserva.

#### Qué puede comportarse de forma distinta en modo contenedor

Comprueba estos puntos en tus entradas. Cada uno tiene una solución que mantiene el modo contenedor.

- **Páginas que cargan contenido de otras redes.** Antes, `web_allowed_networks` se comprobaba una sola vez, para el host de la URL. Ahora el proxy de rustguac lo comprueba para cada conexión que hace la página. Si solo incluye rangos internos, una aplicación interna que carga scripts o fuentes desde una CDN pública, o que inicia sesión a través de un proveedor de identidad en la nube (Entra ID, Okta, Google), pierde ahora esas peticiones: las páginas se ven rotas o el inicio de sesión se detiene. Añade las redes que necesita la aplicación, o permite redes más amplias y restringe cada entrada con `allowed_domains`, que el proxy también aplica. El registro indica cada host y dirección rechazados, con el ID de sesión.
- **`allowed_domains` y localhost.** El modo host siempre permitía `127.0.0.1`. En modo contenedor, una URL `localhost` es la máquina de rustguac y debe figurar en los dominios permitidos de la entrada como cualquier otro host. La dirección de escucha de rustguac y guacd se rechazan siempre.
- **Un proxy de salida.** Si la máquina de rustguac solo llega a la web a través de un proxy, y Chromium en modo host lo tomaba de `http_proxy`/`https_proxy` del entorno de rustguac, el proxy de rustguac no usa esas variables. Indica el proxy en `[web.upstreams]` y configura `[web] proxy`; consulta [Usar Squid](#using-squid).
- **CA internas.** Una CA en la que confiaba Chromium en modo host en la máquina de rustguac no es de confianza dentro de los contenedores. Añádela a `[web] ca_certs`, o a los **Certificados de CA de confianza** de una entrada; consulta [Confiar en una CA interna](#trusting-an-internal-ca).
- **Tu propia directiva de Chromium.** Los cambios hechos en `/etc/chromium/policies/managed/rustguac.json` no llegan a los contenedores, que reciben una directiva escrita para cada sesión. Usa la **Configuración del navegador** de la entrada, incluidas las **Directivas adicionales del navegador**.
- **Scripts de inicio de sesión.** Los scripts CDP (Playwright, Puppeteer, curl a DevTools) funcionan sin cambios. Los scripts que controlan directamente la pantalla X, por ejemplo con `xdotool`, solo funcionan en modo host. Las entradas de Firefox no pueden usar scripts de inicio de sesión ni autorrelleno.
- **Fuentes.** Las imágenes incluyen DejaVu, Liberation, Noto Color Emoji y WenQuanYi (CJK). Las fuentes instaladas en la máquina de rustguac no están en los contenedores; crea tu propia imagen si necesitas otras (consulta [Imágenes](#images)).

La zona horaria del navegador es la de la máquina de rustguac, como en modo host.

#### Qué cambia aunque sigas en modo host

- **Un navegador desconectado se conserva durante 3 minutos**, de modo que al volver a conectarse a la misma entrada se recupera la misma página. Configura `[web] idle_timeout_mins = 0` para el comportamiento anterior. Consulta [Reconectar tras una desconexión](#reconnecting-after-a-disconnect).
- **Detener rustguac** finaliza las sesiones de forma limpia y las marca como "interrumpidas" en el historial, en lugar de matarlas de inmediato.

#### Acceso a Docker y seguridad

Pertenecer al grupo `docker` permite al usuario `rustguac` controlar Docker, lo que equivale a ser root en esa máquina. rustguac solo inicia los contenedores descritos en [Endurecimiento de los contenedores](#container-hardening), pero comprometer rustguac supondría comprometer la máquina. VDI siempre ha necesitado el mismo acceso. Donde eso importe, ejecuta los contenedores del navegador en Podman sin root como el usuario `rustguac` ([Podman](#podman)), que no necesita acceso de nivel root, o mantén el modo host.

## Cómo funciona el modo contenedor

```
User's browser
    │ WebSocket (Guacamole protocol)
    ▼
rustguac ──────────── guacd ── VNC ── loopback relay ──┐
    ▲                                                  │
    │ proxy.sock (filtering proxy)          vnc.sock   │
    │                                                  ▼
    └──────────────── browser container (no network) ──┘
                      Xvnc + Chromium or Firefox, kiosk mode
```

1. rustguac crea un directorio privado para la sesión (`/run/rustguac/web/<session id>`, modo 0700) que contiene la directiva del navegador, la URL y, para el autorrelleno, la semilla del perfil.
2. Inicia su proxy de filtrado en `proxy.sock` dentro de ese directorio.
3. Inicia un contenedor a partir de la imagen del navegador con `network_mode: none`, con el directorio montado en `/run/rg` y ejecutándose con el uid del usuario `rustguac`.
4. Dentro, Xvnc escucha en `vnc.sock` y la configuración de proxy del navegador apunta a un puerto de loopback retransmitido a `proxy.sock`. El contenedor no puede alcanzar nada más.
5. rustguac retransmite un puerto de loopback a `vnc.sock` para guacd, y la sesión se transmite como de costumbre.
6. Cuando termina la sesión, se eliminan el contenedor y el directorio. No se conserva nada de la sesión. (Tras una desconexión espera primero `idle_timeout_mins`, por si el usuario se vuelve a conectar; consulta [Reconectar tras una desconexión](#reconnecting-after-a-disconnect).)

Un contenedor está listo en bastante menos de un segundo una vez que su imagen está en la máquina.

### El proxy

Cada petición del navegador, HTTP o HTTPS (`CONNECT`), pasa por el proxy de rustguac, que:

1. rechaza los hosts que no están en los `allowed_domains` de la entrada (si se han configurado);
2. envía el host y el puerto de la URL de la entrada por el túnel SSH de la entrada, cuando tiene hosts de salto;
3. en caso contrario, resuelve el host y se conecta solo a una dirección dentro de `web_allowed_networks`, fijada a la dirección que comprobó. guacd y la dirección de escucha de rustguac se rechazan siempre;
4. o, con una ruta de proxy superior, entrega la petición a ese proxy (consulta [Squid](#using-squid)).

Una URL `localhost` significa la máquina de rustguac, como en modo host. Las peticiones HTTPS rechazadas muestran la página propia del navegador "This site can't be reached" (en un navegador en español, "No se puede acceder a este sitio") (`ERR_TUNNEL_CONNECTION_FAILED` en Chromium); las peticiones HTTP sin cifrar rechazadas muestran una breve página "Blocked by rustguac". Los rechazos se registran con el ID de sesión y el destino.

### Usar Squid

Indica tu proxy en `[web.upstreams]` y luego elígelo como predeterminado del sitio (`[web] proxy`) o por entrada (**Ruta del proxy**):

```toml
[web]
proxy = "squid"

[web.upstreams]
squid = "127.0.0.1:3128"
```

- **Filtrado activado** (predeterminado, recomendado): rustguac aplica primero los dominios permitidos de la entrada y luego entrega la petición a Squid. Squid resuelve y se conecta, así que sus propias reglas deciden los destinos; rustguac sigue rechazando las direcciones literales fuera de `web_allowed_networks`.
- **Filtrado desactivado** (`proxy_filter = false`, o **Filtrado: Desactivado** en una entrada): rustguac retransmite el tráfico del navegador a Squid sin tocarlo. rustguac no aplica los dominios permitidos de la entrada ni `web_allowed_networks`. Squid lo decide todo.

### Imágenes

rustguac descarga `sol1/rustguac-web-chromium:<version>` y `sol1/rustguac-web-firefox:<version>` (también en ghcr.io), que coinciden con su propia versión. La imagen del navegador predeterminado se descarga en segundo plano cuando arranca rustguac (si el modo contenedor es el predeterminado); cualquier otra se descarga la primera vez que se necesita. Para descargarlas por adelantado:

```bash
docker pull sol1/rustguac-web-chromium:<version>
docker pull sol1/rustguac-web-firefox:<version>
```

Las imágenes publicadas se reconstruyen cada vez que Debian publica una actualización de Chromium o Firefox ESR (se comprueba a diario) y se vuelven a subir con la misma etiqueta, junto con una etiqueta con fecha (`<version>-<yyyymmdd>`) a la que poder volver. rustguac busca una copia más reciente de cada imagen que ya tiene al arrancar y después cada `image_refresh_hours` (24 de forma predeterminada), de modo que las correcciones de seguridad del navegador llegan a las sesiones nuevas sin actualizar rustguac. Las sesiones que ya están en curso conservan la copia con la que se iniciaron, y una copia sustituida se elimina en cuanto ningún contenedor la usa. Las imágenes de navegador que `[web.images]` ya no nombra, como las de la versión de rustguac anterior a una actualización, se eliminan del mismo modo: cuenta cualquier imagen creada a partir de `contrib/web-images` (lleva la etiqueta `org.rustguac.web.browser`). Si dos instancias de rustguac de versiones distintas comparten un mismo entorno de ejecución de contenedores, configura `pull_images = false` en una de ellas. Para comprobarlo a mano: `docker pull sol1/rustguac-web-chromium:<version>`.

Configura `pull_images = false` si la máquina no puede acceder a un registro, y `[web.images]` para usar imágenes de tu propio registro. Los Dockerfiles están en [`contrib/web-images`](../contrib/web-images). Una imagen solo tiene que cumplir el contrato de [`contrib/web-images/entrypoint.sh`](../contrib/web-images/entrypoint.sh).

### Endurecimiento de los contenedores

Cada contenedor de navegador se ejecuta con:

- sin red (`network_mode: none`);
- el uid y el gid del usuario `rustguac`, nunca root;
- todas las capacidades eliminadas y `no-new-privileges`;
- un sistema de archivos raíz de solo lectura, con `/tmp` y el directorio personal del navegador en tmpfs;
- límites de memoria, CPU, procesos y `/dev/shm` (ajustes de `[web]`);
- el perfil seccomp predeterminado de Docker más `clone`, `unshare`, `setns` y `chroot`, que necesitan los propios sandboxes de Chromium y Firefox. Los sandboxes de los navegadores siguen activos; rustguac nunca usa `--no-sandbox`.

Los contenedores que quedan tras un fallo se eliminan cuando arranca rustguac.

### AppArmor

En hosts con AppArmor 4, Docker anterior a la 29.10 aplica un perfil predeterminado que impide que los sandboxes de los navegadores creen su espacio de nombres de usuario. La primera vez que se inicia un contenedor, rustguac lo comprueba. Si el perfil predeterminado lo bloquea, los contenedores del navegador se ejecutan sin AppArmor (las demás protecciones de arriba siguen aplicándose) y el registro dice:

```
The container runtime's default AppArmor profile blocks the user namespaces Chromium's and Firefox's sandboxes need ...
```

En Ubuntu 23.10 y posteriores, los espacios de nombres de usuario sin privilegios están restringidos para cualquier programa que no tenga un perfil de AppArmor que los permita, así que ejecutar sin AppArmor no sirve allí y rustguac registra que las sesiones web en contenedor fallarán. Carga el perfil de abajo.

Para mantener AppArmor (o, en Ubuntu, para que el modo contenedor funcione siquiera), carga el perfil que se incluye con rustguac (el perfil predeterminado de Docker más `userns`) e indícalo. El .deb e `install.sh` lo instalan como `/opt/rustguac/share/apparmor-rustguac-web`; en una copia del código fuente está en `contrib/web-images/apparmor-rustguac-web`.

```bash
sudo cp /opt/rustguac/share/apparmor-rustguac-web /etc/apparmor.d/rustguac-web
sudo apparmor_parser -r /etc/apparmor.d/rustguac-web
```

```toml
[web]
apparmor_profile = "rustguac-web"
```

### rustguac en Docker

Desde dentro de la imagen de rustguac, el modo contenedor necesita el socket de Docker y el directorio de sockets montados desde el host en la misma ruta, porque el daemon de Docker resuelve el directorio de la sesión en el host:

```bash
sudo install -d -m 0700 -o $(docker run --rm --entrypoint id sol1/rustguac:<version> -u rustguac) /run/rustguac/web
docker run ... \
  --group-add $(getent group docker | cut -d: -f3) \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v /run/rustguac/web:/run/rustguac/web \
  sol1/rustguac:<version>
```

`--group-add` permite que el usuario `rustguac` de la imagen use el socket de Docker del host; el directorio debe pertenecer al uid con el que rustguac se ejecuta dentro de su imagen (la línea `install` hace ambas cosas). `/run` se vacía al reiniciar, así que vuelve a crear el directorio en el arranque, por ejemplo con una entrada de `tmpfiles.d`. O configura `default_mode = "host"` para ejecutar Chromium dentro del contenedor de rustguac (consulta [Ejecución en Docker](#running-under-docker)).

### Podman

Podman funciona a través de su socket compatible con Docker: apunta `[web] docker_socket` a él. rustguac pregunta al entorno de ejecución qué es y se adapta: a Podman se le entrega el perfil seccomp como archivo (`socket_dir/seccomp.json`), y Podman sin root ejecuta los contenedores del navegador con `--userns=keep-id`, de modo que se ejecutan con el propio uid del usuario `rustguac` y pueden usar su directorio de sesión. Probado con Podman 5.4 (Debian 13), con y sin root, Chromium y Firefox. La primera sesión web después de arrancar rustguac tarda uno o dos segundos más en Podman, que responde despacio a las preguntas de rustguac sobre sí mismo; las sesiones posteriores se inician tan rápido como en Docker.

Con root, con el servicio Podman del sistema: permite que el grupo `rustguac` use su socket.

```bash
sudo apt install podman
sudo systemctl edit podman.socket      # añade las dos líneas de abajo
#   [Socket]
#   SocketGroup=rustguac
sudo systemctl enable --now podman.socket
sudo systemctl restart podman.socket
```

```toml
[web]
docker_socket = "/run/podman/podman.sock"
```

Sin root, como el usuario `rustguac`:

```bash
sudo apt install podman
sudo usermod --add-subuids 200000-265535 --add-subgids 200000-265535 rustguac   # si /etc/subuid no tiene una línea para rustguac
sudo loginctl enable-linger rustguac
sudo -u rustguac XDG_RUNTIME_DIR=/run/user/$(id -u rustguac) systemctl --user enable --now podman.socket
```

```toml
[web]
docker_socket = "/run/user/<rustguac's uid>/podman/podman.sock"
```

Después descarga las imágenes como el usuario `rustguac`, o deja que rustguac las descargue en la primera sesión.

Docker sin root no es compatible: asigna el usuario `rustguac` a root dentro del contenedor, los navegadores se niegan a ejecutarse como root y no tiene equivalente a `keep-id`. rustguac lo indica cuando se inicia una sesión. Usa Docker, Podman o el modo host.

## Cómo funciona el modo host

```
User's browser
    │
    │ WebSocket (Guacamole protocol)
    ▼
rustguac
    │
    │ Guacamole protocol (TCP/TLS)
    ▼
guacd
    │
    │ VNC to localhost
    ▼
Xvnc (virtual display :100–:199)
    │
    └── Chromium (kiosk mode, isolated profile)
            │
            └── https://target-app.example.com
```

1. rustguac asigna un número de pantalla X y lanza Xvnc
2. Se crea un directorio de perfil de Chromium único (`/tmp/rustguac-chromium-{uuid}`)
3. Opcionalmente, la base de datos de autorrelleno se rellena previamente con las credenciales
4. Chromium se inicia en la pantalla de Xvnc y navega a la URL configurada
5. guacd se conecta a la pantalla de Xvnc por VNC y la transmite al usuario
6. Opcionalmente, se ejecuta un script de inicio de sesión para automatizar flujos de inicio de sesión complejos
7. Cuando termina la sesión, se matan Chromium y Xvnc y se elimina el directorio del perfil (tras `idle_timeout_mins` si el espectador se desconectó; consulta [Reconectar tras una desconexión](#reconnecting-after-a-disconnect))

## Inicio rápido

### Entrada de Conexiones

Crea una entrada web en Conexiones con, como mínimo:

| Campo | Valor |
|-------|-------|
| Tipo | `web` |
| URL | `https://your-app.example.com` |

Opcionalmente, añade credenciales para el autorrelleno o los scripts de inicio de sesión:

| Campo | Valor |
|-------|-------|
| Nombre de usuario | `operator@example.com` |
| Contraseña | `secret` |

### API

```bash
curl -X POST https://rustguac.example.com/api/sessions \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "session_type": "web",
    "url": "https://your-app.example.com",
    "width": 1920,
    "height": 1080
  }'
```

### Lista de redes permitidas

De forma predeterminada, las sesiones web solo pueden conectarse a localhost. Para permitir URL externas, añade las redes de destino a `web_allowed_networks` en tu configuración:

```toml
web_allowed_networks = ["10.0.0.0/8", "172.16.0.0/12"]
```

En modo contenedor, el proxy de rustguac aplica esto a cada dirección a la que se conecta una página, no solo al host de la URL. En modo host se comprueba una sola vez, para el host de la URL, cuando se inicia la sesión. Consulta [Lista de dominios permitidos](#domain-allowlisting) para la restricción por entrada.

Para navegar por cualquier sitio público basta con `web_allowed_networks = ["0.0.0.0/0", "::/0"]`: una entrada que lo abarca todo no cubre las direcciones de loopback, link-local (incluido el servicio de metadatos de la nube en `169.254.169.254`) ni las no especificadas, así que las páginas no pueden llegar a los servicios de la máquina de rustguac ni a las credenciales de nube de la instancia. Añade esos rangos explícitamente si una sesión los necesita. Consulta [Listas de redes permitidas](security.md#network-allowlists-ssrf-protection).

### Reconectar tras una desconexión

Cuando el espectador se desconecta (una pestaña cerrada, una caída de la red, un portátil que entra en suspensión), el navegador de la sesión se conserva durante `[web] idle_timeout_mins` minutos, 3 si no se configura. Volver a conectarse a la misma entrada en ese tiempo recupera el mismo navegador: la misma página, con la sesión todavía iniciada, sin recargar nada. Pasado ese tiempo se cierra y se descarta como antes. Esto funciona en ambos modos.

Un navegador conservado solo se devuelve cuando se cumplen todas estas condiciones:

- el mismo usuario se conecta a la misma entrada (y al mismo protocolo de una entrada con varios protocolos);
- los ajustes y las credenciales de la entrada no han cambiado desde que se inició el navegador (una edición, u otra contraseña escrita en una solicitud, inicia un navegador nuevo y cierra el conservado);
- el navegador sigue en ejecución.

Para descartarlo, usa **Finalizar sesión**: en el panel **Controles** del cliente mientras estás conectado, o en la pantalla **Sesión finalizada** tras una desconexión (que también ofrece **Reconectar**). Cierra de inmediato el navegador y todo lo que esté abierto en él. Solo lo ve el propietario de la sesión, no las personas con las que se comparte la sesión.

No se conserva cuando la sesión terminó de cualquier otra forma: finalizada con Finalizar sesión, desde la página Sesiones o la API, detenida por superar `session_max_duration_secs` (que cuenta desde que el navegador se inició por primera vez, así que reconectar no lo amplía), porque el navegador se cerró o porque rustguac se detuvo. Las sesiones ad hoc nunca se conservan. Un script de inicio de sesión no se vuelve a ejecutar al reconectar, ya que el navegador sigue donde lo dejaste. La pantalla mantiene el tamaño con el que se inició; el cliente la escala a una ventana redimensionada.

Configura `idle_timeout_mins = 0` para descartar cada navegador en cuanto su espectador se va. La tarjeta Sesiones web de la página de administración muestra el ajuste y cuántos navegadores se conservan en este momento.

```toml
[web]
idle_timeout_mins = 30
```

### Configuración del navegador por entrada

Solo en modo contenedor. En el editor, despliega **Configuración del navegador** bajo Se ejecuta en / Navegador. Si se deja vacío, se aplican los valores predeterminados de rustguac.

| Ajuste | Predeterminado | Qué hace |
|---------|---------|--------------|
| **Modo quiosco** | Activado | Sin barra de direcciones, pestañas ni controles de ventana. Desactivado abre una ventana normal maximizada, donde el usuario puede escribir URL (siempre limitadas por los dominios y redes permitidos). |
| **URL bloqueadas** | ninguna | Patrones de URL que el navegador rechaza, además de los propios de rustguac (`file://`, `chrome://`, `about:config` y similares). Sintaxis de [URLBlocklist](https://chromeenterprise.google/policies/#URLBlocklist) de Chromium / WebsiteFilter de Firefox, p. ej. `example.com/admin`. |
| **URL permitidas** | ninguna | Excepciones a la lista de bloqueadas. |
| **Certificados de CA de confianza** | ninguno | Certificados PEM en los que el navegador confía para esta entrada, para sitios firmados por una CA interna. Las CA de todo el servidor van en `[web] ca_certs`. |
| **Directivas adicionales del navegador** | ninguna | Un objeto JSON de directivas empresariales de Chromium o Firefox, para cualquier cosa que no cubran los demás ajustes. Las claves que rustguac configura por sí mismo (proxy, DevTools, descargas, impresión, inicio de sesión en el navegador, etc.) se ignoran, y el registro las nombra. |

Las URL bloqueadas y permitidas son una segunda capa a nivel de navegador. Qué hosts se pueden alcanzar en absoluto lo decide el proxy de rustguac a partir de los dominios permitidos y `web_allowed_networks`.

En el JSON de la entrada son un único objeto, con todas las claves opcionales:

```json
"web_policy": {
  "kiosk": false,
  "url_blocklist": ["example.com/admin"],
  "url_allowlist": ["example.com/admin/help"],
  "ca_certs": "-----BEGIN CERTIFICATE-----\n...",
  "extra_json": "{\"HomepageLocation\": \"https://intranet.example.com\"}"
}
```

### Confiar en una CA interna

Los sitios firmados por una CA privada se abren sin errores de certificado una vez que se confía en la CA, y nadie tiene que desactivar las comprobaciones de certificados:

```toml
[web]
ca_certs = ["/opt/rustguac/certs/internal-root.pem"]
```

o por entrada, en **Configuración del navegador, Certificados de CA de confianza**. Chromium los recibe mediante su directiva `CACertificates`, Firefox mediante `Certificates.Install`. Solo en modo contenedor.

### Elegir modo, navegador y proxy por entrada

Los ajustes **Se ejecuta en**, **Navegador**, **Ruta del proxy** y **Filtrado** del editor de entradas empiezan cada uno en **Predeterminado del sitio**, que sigue a `[web]` en `config.toml` (la etiqueta muestra cuál es en ese momento). El editor avisa cuando una opción no puede ejecutarse en este servidor, por ejemplo si se eligen contenedores con Docker inaccesible, o Firefox con el modo host.

## Autorrelleno nativo

Para flujos de inicio de sesión sencillos (un formulario con campos de nombre de usuario y contraseña), el autorrelleno nativo es el método más fácil. rustguac rellena previamente la base de datos del gestor de contraseñas integrado de Chromium antes del inicio: sin scripts, sin entornos de ejecución externos, sin CDP.

Cuando el usuario hace clic en un formulario de inicio de sesión, Chromium muestra su conocido desplegable de autorrelleno con las credenciales ya cargadas.

El navegador nunca ofrece guardar una contraseña: el perfil de cada sesión se descarta al terminar la sesión, así que una contraseña guardada no se volvería a usar. Esto no afecta al autorrelleno.

### Configurar el autorrelleno

El campo `autofill` de una entrada de Conexiones es una cadena JSON que contiene un array de objetos de credenciales:

```json
[
  {
    "url": "https://your-app.example.com",
    "username": "$USERNAME",
    "password": "$PASSWORD"
  }
]
```

| Campo | Descripción |
|-------|-------------|
| `url` | URL de origen con la que Chromium compara el formulario de inicio de sesión. Debe incluir el esquema (`https://`). |
| `username` | Nombre de usuario que se rellena. Usa `$USERNAME` para sustituir el campo de nombre de usuario de la entrada. |
| `password` | Contraseña que se rellena. Usa `$PASSWORD` para sustituir el campo de contraseña de la entrada. |

Los marcadores `$USERNAME` y `$PASSWORD` se resuelven en el servidor a partir de las credenciales de la entrada antes de que se inicie Chromium. También puedes usar valores literales si las credenciales difieren del nombre de usuario y la contraseña principales de la entrada.

### Varias entradas de autorrelleno

Para cadenas de redirección SSO, en las que el usuario se redirige de un sitio a un proveedor de identidad y de vuelta, añade varias entradas:

```json
[
  {
    "url": "https://app.example.com",
    "username": "$USERNAME",
    "password": "$PASSWORD"
  },
  {
    "url": "https://idp.example.com",
    "username": "$USERNAME",
    "password": "$PASSWORD"
  }
]
```

Chromium ofrecerá el autorrelleno en ambos dominios.

### Cómo funciona internamente

rustguac crea un directorio de perfil de Chromium antes del inicio y escribe en `Default/Login Data` (una base de datos SQLite que Chromium usa para su gestor de contraseñas). Las contraseñas se cifran con el backend `os_crypt` de Chromium para Linux:

1. Se deriva una clave AES de 16 bytes mediante PBKDF2 (contraseña `"peanuts"`, sal `"saltysalt"`, 1 iteración, SHA-1)
2. Se cifra con AES-128-CBC, IV = 16 × `0x20` (caracteres de espacio)
3. Se almacena como prefijo `v10` + blob de texto cifrado

Esta es la capa de ofuscación propia de Chromium para el caso de Linux sin interfaz (sin llavero). No es una frontera de seguridad: la frontera de seguridad es que el directorio del perfil es efímero (se elimina al terminar la sesión) y solo es accesible en el servidor.

### Interfaz

En el editor de entradas de Conexiones, la sección **Autorrelleno** ofrece un constructor visual. Haz clic en **"+ Añadir sitio"** para añadir filas de credenciales. El campo URL se rellena automáticamente con la URL de destino de la entrada. Guarda la entrada y la interfaz serializa las filas a JSON.

## Lista de dominios permitidos

Cada entrada de Conexiones puede especificar una lista `allowed_domains` para restringir a qué sitios web puede acceder el navegador. En modo contenedor, el proxy de rustguac rechaza cualquier otro host, haga lo que haga la página o el usuario. En modo host se aplica dentro de Chromium mediante la opción `--host-rules`, que bloquea la resolución DNS de los dominios no permitidos.

### Configurar los dominios permitidos

En el editor de entradas de Conexiones, despliega la sección **Dominios permitidos** y añade nombres de dominio:

```
example.com
cdn.example.com
```

Los subdominios se incluyen automáticamente: añadir `example.com` también permite `*.example.com`. `*.example.com` permite solo los subdominios. En modo host, localhost (`127.0.0.1`) siempre está permitido, salvo el rango de puertos de DevTools; en modo contenedor, una URL localhost es la máquina de rustguac y debe permitirse como cualquier otro host.

Cada valor debe ser un nombre de host o una dirección IPv4:

- un nombre de host son etiquetas de letras ASCII, dígitos, `-` y `_` separadas por puntos (`wiki.example.com`, `intranet`), que opcionalmente empiezan por `*.` para permitir solo los subdominios. Introduce un nombre internacionalizado en su forma `xn--`.
- una dirección IPv4 se escribe como cuatro números simples (`10.0.0.5`), sin `*.`.

No se acepta nada más: ningún otro `*` ni `?`, ni comas ni espacios, ni puertos, rutas o `https://`, ni direcciones IPv6, ni otras formas de escribir una dirección (`127.1`, `0x7f.0.0.1`). Guardar una entrada, o iniciar una sesión mediante la API, con un valor así se rechaza con un mensaje que lo nombra. En modo host cada valor se convierte en una excepción de `--host-rules`, que Chromium lee como un patrón en una lista separada por comas, así que un valor como `*` o `a.com, EXCLUDE *` levantaba las reglas que mantienen al navegador fuera de los puertos de DevTools de otras sesiones y de la dirección de loopback propia de rustguac.

**Actualización desde la 1.17.3 o anteriores:** una entrada guardada con un valor que no se acepta sigue cargándose en el editor, pero guardarla se rechaza hasta que se corrija el valor, y conectarse a ella se rechaza con el mismo mensaje. Ningún valor así se pasa nunca a Chromium.

### Restricción en dos capas

Hay dos mecanismos independientes que controlan a qué puede acceder una sesión web:

| Capa | Configuración | Se aplica | Alcance |
|-------|--------|---------|-------|
| **`web_allowed_networks`** | `config.toml` (global) | Modo contenedor: cada conexión, por el proxy de rustguac. Modo host: el host de la URL, al crear la sesión | Rangos CIDR: controla qué direcciones se pueden alcanzar |
| **`allowed_domains`** | Entrada de Conexiones | Modo contenedor: proxy de rustguac. Modo host: dentro de Chromium | Nombres de dominio: controla a qué sitios puede acceder el navegador |

No entran en conflicto: ambos pueden estar activos a la vez para una defensa en profundidad:

- `web_allowed_networks` impide que rustguac inicie conexiones a redes no permitidas (protección contra SSRF)
- `allowed_domains` impide que el usuario navegue a sitios fuera de la lista permitida dentro de una sesión ya en marcha

**Ejemplo:** tu configuración permite `10.0.0.0/8` para las sesiones web (en el servidor). Una entrada de Conexiones para la wiki interna configura `allowed_domains: ["wiki.internal.example.com"]`. La sesión solo puede alcanzar la wiki, aunque la lista permitida del servidor admite todo el rango `10.0.0.0/8`.

### API

```bash
curl -X POST https://rustguac.example.com/api/sessions \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "session_type": "web",
    "url": "https://wiki.internal.example.com",
    "allowed_domains": ["wiki.internal.example.com"]
  }'
```

## Scripts de inicio de sesión

Para flujos de inicio de sesión complejos que el autorrelleno nativo no puede gestionar (formularios de varios pasos, CAPTCHA, SPA con mucho JavaScript, solicitudes de MFA), los scripts de inicio de sesión ofrecen automatización completa del navegador mediante el Chrome DevTools Protocol (CDP).

Un script de inicio de sesión es un ejecutable del servidor que se conecta a la instancia de Chromium ya en ejecución, automatiza el inicio de sesión y luego se desconecta, dejando al usuario en una página autenticada.

### Cómo funciona

1. La entrada de Conexiones especifica un nombre de archivo `login_script` (p. ej., `portal-login.js`)
2. Cuando se inicia la sesión, Chromium se lanza con `--remote-debugging-port={cdp_port}`. Al script se le indica dónde encontrarlo: en modo host es el propio Chromium, en `127.0.0.1`; en modo contenedor es un relé en la dirección de loopback propia de rustguac, `127.0.0.2`. En modo host el puerto permanece abierto durante toda la vida del navegador (Chromium no puede cerrarlo), pero el navegador de ninguna sesión puede llegar a él: consulta [Endurecimiento de seguridad de Chromium](#chromium-security-hardening)
3. Cuando Chromium está listo, rustguac lanza el script como proceso hijo
4. El script se conecta a Chromium por CDP, realiza la automatización y termina
5. El usuario ve la automatización en directo (todo ocurre en la pantalla VNC) y toma el control de la sesión autenticada

### Interfaz del script

**Variables de entorno:**

| Variable | Descripción |
|----------|-------------|
| `DISPLAY` | Número de pantalla X (p. ej., `:100`) |
| `RUSTGUAC_CDP_HOST` | Dirección del punto de acceso del Chrome DevTools Protocol: `127.0.0.1` en modo host, `127.0.0.2` en modo contenedor |
| `RUSTGUAC_CDP_PORT` | Puerto del Chrome DevTools Protocol (p. ej., `9200`) |
| `RUSTGUAC_URL` | URL de destino |
| `RUSTGUAC_USERNAME` | Nombre de usuario (cadena vacía si no está configurado) |
| `RUSTGUAC_PASSWORD` | Contraseña (cadena vacía si no está configurada) |
| `RUSTGUAC_SESSION_ID` | UUID de la sesión |

**Stdin (preferido para las credenciales):**

Las credenciales también se envían como JSON por stdin, lo que es más seguro que las variables de entorno (en Linux, las variables de entorno se pueden leer en `/proc/<pid>/environ`):

```json
{
  "username": "operator@example.com",
  "password": "secret",
  "url": "https://app.example.com",
  "cdp_host": "127.0.0.1",
  "cdp_port": 9200,
  "session_id": "550e8400-e29b-41d4-a716-446655440000"
}
```

**Requisitos:**

- El script debe estar en el directorio `login_scripts_dir` (predeterminado: `/opt/rustguac/scripts`)
- El script debe ser ejecutable (`chmod +x`)
- El recorrido de rutas está bloqueado: el nombre de archivo se valida con respecto al directorio de scripts
- Los scripts tienen un tiempo límite (predeterminado: 120 segundos, configurable con `login_script_timeout_secs`)
- Un fallo del script no es fatal: la sesión continúa y el usuario puede iniciar sesión manualmente

### Ejemplo: script de inicio de sesión con Playwright

Este ejemplo usa [Playwright](https://playwright.dev/) para automatizar un flujo de inicio de sesión. Lee las credenciales desde stdin, se conecta al endpoint CDP de Chromium, rellena un formulario de inicio de sesión y se desconecta.

Hay un ejemplo completo y listo para usar en [`contrib/login-scripts`](https://github.com/sol1/rustguac/tree/main/contrib/login-scripts): `demo-shopping-cart.js` inicia sesión en [saucedemo.com](https://www.saucedemo.com) (una tienda de demostración pública hecha para pruebas de automatización, usuario `standard_user`, contraseña `secret_sauce`), añade tres artículos al carrito y lo abre, y `setup-playwright.sh` instala Node.js y `playwright-core` en el directorio de scripts. Para probarlo, crea una entrada web con la URL `https://www.saucedemo.com`, esas credenciales y `login_script = demo-shopping-cart.js`.

```javascript
#!/usr/bin/env node
// login-example.js: script de inicio de sesión con Playwright para rustguac
//
// Instalación: npm install playwright-core  (en /opt/rustguac/scripts o de forma global)
// El script usa playwright-core (sin navegadores incluidos) porque Chromium ya
// está en ejecución: se conecta por CDP en lugar de lanzar un navegador nuevo.

'use strict';

const { chromium } = require('playwright-core');

// ── Leer las credenciales desde stdin (seguro) o variables de entorno (alternativa) ─────

async function getCredentials() {
    const stdinData = await readStdin();
    if (stdinData) {
        try {
            const creds = JSON.parse(stdinData);
            return {
                cdpHost:  creds.cdp_host || '127.0.0.1',
                cdpPort:  creds.cdp_port,
                url:      creds.url,
                username: creds.username,
                password: creds.password,
            };
        } catch (e) {
            console.warn('[login] Failed to parse stdin, falling back to env vars');
        }
    }
    return {
        cdpHost:  process.env.RUSTGUAC_CDP_HOST || '127.0.0.1',
        cdpPort:  parseInt(process.env.RUSTGUAC_CDP_PORT, 10),
        url:      process.env.RUSTGUAC_URL || '',
        username: process.env.RUSTGUAC_USERNAME || '',
        password: process.env.RUSTGUAC_PASSWORD || '',
    };
}

function readStdin() {
    return new Promise((resolve) => {
        const chunks = [];
        const timer = setTimeout(() => {
            process.stdin.destroy();
            resolve(chunks.join(''));
        }, 1000);
        process.stdin.setEncoding('utf8');
        process.stdin.on('data', (chunk) => chunks.push(chunk));
        process.stdin.on('end', () => { clearTimeout(timer); resolve(chunks.join('')); });
        process.stdin.on('error', () => { clearTimeout(timer); resolve(''); });
        process.stdin.resume();
    });
}

// ── Conectarse al CDP de Chromium con reintentos ──────────────────────────────

async function connectCDP(host, port, timeoutMs = 15000) {
    const url = `http://${host}:${port}`;
    const deadline = Date.now() + timeoutMs;
    let lastErr;
    while (Date.now() < deadline) {
        try {
            return await chromium.connectOverCDP(url);
        } catch (e) {
            lastErr = e;
            await new Promise(r => setTimeout(r, 500));
        }
    }
    throw new Error(`CDP not ready on port ${port}: ${lastErr?.message}`);
}

// ── Principal ────────────────────────────────────────────────────────────

async function main() {
    const creds = await getCredentials();
    if (!creds.cdpPort) {
        console.error('[login] No CDP port — exiting');
        process.exit(1);
    }

    console.log(`[login] Connecting to CDP on ${creds.cdpHost}:${creds.cdpPort}...`);
    const browser = await connectCDP(creds.cdpHost, creds.cdpPort);
    // La pestaña de la sesión. Chromium también puede listar páginas internas chrome://,
    // que el usuario nunca ve, así que se omiten.
    const pages = browser.contexts()[0]?.pages() || [];
    const page = pages.find(p => /^https?:/.test(p.url()))
        || pages.find(p => !p.url().startsWith('chrome'));
    if (!page) {
        console.error('[login] No page found');
        await browser.close();
        process.exit(1);
    }

    // Esperar a que cargue la página (puede que Chromium siga navegando)
    await page.waitForLoadState('domcontentloaded', { timeout: 15000 }).catch(() => {});

    // ── Automatiza aquí tu flujo de inicio de sesión ───────────────────────────────
    //
    // Este ejemplo rellena un formulario sencillo de nombre de usuario y contraseña.
    // Adapta los selectores y los pasos a tu aplicación de destino.

    // Rellenar el formulario de inicio de sesión
    await page.fill('#username', creds.username);
    await page.fill('#password', creds.password);

    // Enviar
    await page.click('button[type="submit"]');

    // Esperar a la navegación para confirmar que el inicio de sesión ha funcionado
    try {
        await page.waitForURL('**/dashboard**', { timeout: 10000 });
        console.log('[login] Login successful');
    } catch {
        console.error('[login] Login may have failed — user can retry manually');
    }

    // Desconectar el CDP: el navegador sigue en ejecución para el usuario
    await browser.close();
}

main().catch((err) => {
    console.error(`[login] Error: ${err.message}`);
    process.exit(1);
});
```

**Para usar este script:**

1. Guárdalo en `/opt/rustguac/scripts/login-example.js`
2. Hazlo ejecutable: `chmod +x /opt/rustguac/scripts/login-example.js`
3. Instala Playwright: `cd /opt/rustguac/scripts && npm install playwright-core`
4. Configura el campo `login_script` de una entrada de Conexiones como `login-example.js`

### Ejemplo: script de shell con curl

No todos los inicios de sesión necesitan un framework de automatización del navegador. Si la aplicación de destino acepta envíos de formularios por POST, un script de shell puede configurar las cookies directamente:

```bash
#!/bin/bash
# login-cookie.sh: configurar cookies de autenticación en Chromium por CDP
#
# Para aplicaciones en las que iniciar sesión es un simple POST que devuelve una cookie de sesión.
# Este método es más rápido que Playwright, pero solo funciona con inicios de sesión básicos por formulario.

set -euo pipefail

# Leer las credenciales desde el JSON de stdin
CREDS=$(cat)
CDP_PORT=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['cdp_port'])")
USERNAME=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['username'])")
PASSWORD=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['password'])")
URL=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['url'])")

# Enviar el formulario de inicio de sesión por POST y capturar las cookies
COOKIES=$(curl -s -c - -X POST "$URL/api/login" \
  -d "username=$USERNAME&password=$PASSWORD" \
  2>/dev/null | grep -v '^#')

# Configurar cada cookie en Chromium por CDP
# (Usa el comando CDP Network.setCookie a través del endpoint /json/protocol)
echo "[login] Cookies captured, injecting into browser..."

# Hacer que Chromium navegue para forzar una recarga con las cookies nuevas
# El usuario llega a la página autenticada
echo "[login] Done — user should see authenticated page"
```

### Combinar autorrelleno y scripts de inicio de sesión

El autorrelleno y los scripts de inicio de sesión se pueden usar juntos en la misma entrada:

- **Autorrelleno** rellena previamente el gestor de contraseñas: útil si el script falla o para inicios de sesión posteriores durante la sesión
- **Script de inicio de sesión** automatiza el flujo de inicio de sesión inicial: gestiona casos complejos como MFA, formularios con mucho JavaScript o asistentes de varios pasos

La base de datos de autorrelleno se escribe antes de que se inicie Chromium, y el script de inicio de sesión se ejecuta después. No interfieren entre sí.

### Configuración

| Clave de configuración | Predeterminado | Descripción |
|------------|---------|-------------|
| `login_scripts_dir` | `/opt/rustguac/scripts` | Directorio que contiene los scripts de inicio de sesión |
| `login_script_timeout_secs` | `120` | Tiempo máximo de ejecución del script antes de matarlo |
| `cdp_port_range_start` | `9200` | Primer puerto CDP del grupo de asignación (modo host) |
| `cdp_port_range_end` | `9299` | Último puerto CDP (modo host) |

Los scripts de inicio de sesión solo controlan Chromium. En modo contenedor, el script recibe un puerto CDP de loopback retransmitido al contenedor; los scripts que usan directamente la pantalla X (por ejemplo `xdotool`) solo funcionan en modo host.

## Control del portapapeles

Copiar y pegar en el portapapeles se pueden desactivar de forma independiente por entrada de Conexiones. Esto usa los parámetros nativos `disable-copy` y `disable-paste` de guacd.

| Campo | Efecto |
|-------|--------|
| `disable_copy` | Impide la transferencia del portapapeles del servidor al cliente (prevención de fuga de datos) |
| `disable_paste` | Impide la transferencia del portapapeles del cliente al servidor (evita pegar contenido malicioso) |

Funcionan con todos los tipos de sesión (SSH, RDP, VNC, Web), no solo con las sesiones web. Consulta [Seguridad: control del portapapeles](security.md#clipboard-control) para más detalles.

## Atajos de teclado en la sesión

La página de la sesión admite un pequeño conjunto de atajos del lado del navegador:

| Atajo | Acción | Notas |
|----------|--------|-------|
| `Ctrl+Alt+Shift` | Mostrar u ocultar el panel lateral del portapapeles | Funciona de forma global en la página de la sesión (fase de captura), también cuando la pantalla remota tiene el foco. |
| `Ctrl+V` (Windows/Linux) o `Cmd+V` (macOS) | Sincronizar el texto del portapapeles del navegador con la sesión remota y luego enviar el pegado | Si hay acceso a la API del portapapeles, rustguac lee el texto del portapapeles local y lo envía al equipo remoto antes de reenviar el evento de la tecla de pegado. |
| `Esc` (pantalla completa del navegador) | Salir de la pantalla completa | Tecla nativa de pantalla completa del navegador. rustguac puede solicitar el bloqueo del teclado en pantalla completa; si el bloqueo no está disponible, un aviso en pantalla recuerda a los usuarios que pulsen Esc. |

Comportamiento adicional:

- Actualmente no hay ninguna combinación de teclas dedicada para entrar en pantalla completa. Los usuarios pueden usar la pantalla completa al conectar configurada en la entrada, o abrir el panel del portapapeles con `Ctrl+Alt+Shift` y hacer clic en su botón **Pantalla completa** (junto a **Inicio**).
- Todas las demás pulsaciones de teclas se envían al host remoto mediante la gestión del teclado de Guacamole.
- Las opciones de directiva del portapapeles siguen aplicándose: `disable_copy` y `disable_paste` pueden bloquear los flujos correspondientes del portapapeles independientemente de los atajos locales.

## Marcadores en la URL

La URL de la entrada admite marcadores de credenciales que se codifican para URL y se sustituyen antes de que Chromium navegue:

```
https://app.example.com/login?user=$RUSTGUAC_USERNAME&pass=$RUSTGUAC_PASSWORD
```

| Marcador | Se sustituye por |
|-------------|-----------------|
| `$RUSTGUAC_USERNAME` | Nombre de usuario de la entrada (codificado para URL) |
| `$RUSTGUAC_PASSWORD` | Contraseña de la entrada (codificada para URL) |

Esto es útil para aplicaciones que aceptan credenciales como parámetros de URL (p. ej., algunas consolas web IPMI/KVM).

Solo el navegador recibe la URL rellenada. La lista de sesiones, la respuesta de la conexión y el registro muestran la URL tal como está escrita, con los marcadores. En modo host la URL rellenada sigue estando en la línea de comandos de Chromium, que otras cuentas locales de la máquina de rustguac pueden leer, y el usuario puede ver una contraseña en la consulta si llega a la barra de direcciones; donde eso importe, usa mejor el autorrelleno o un script de inicio de sesión para las contraseñas.

## Túneles SSH para sesiones web

Las sesiones web admiten [cadenas de túneles SSH de varios saltos](overview.md#ssh-tunnel--jump-hosts) para alcanzar destinos en redes aisladas. Cuando hay hosts de salto configurados, se establece una cadena de túneles SSH a través de los bastiones, y el último salto reenvía al host y al puerto de la URL. Entonces:

- **Modo contenedor:** el navegador mantiene la URL original, y el proxy de rustguac envía al túnel las peticiones para ese host y puerto. El certificado coincide, así que HTTPS funciona sin avisos. Los demás hosts que usa la página no pasan por el túnel; salen directamente, sujetos a las reglas habituales.
- **Modo host:** la URL se reescribe como `{scheme}://127.0.0.2:{tunnel_port}{path}` antes de pasarla a Chromium. Los destinos HTTPS muestran avisos de certificado, porque el nombre de host cambia a `127.0.0.2`. El navegador puede llegar a ese único puerto de `127.0.0.2` y a ningún otro. La lista de sesiones sigue mostrando la URL original.

## Endurecimiento de seguridad de Chromium

En modo contenedor, la directiva del navegador se escribe para cada sesión y el propio contenedor es la frontera; consulta [Endurecimiento de los contenedores](#container-hardening). En modo host, cada sesión web ejecuta Chromium con una directiva administrada completa y un perfil aislado. Consulta [Seguridad: endurecimiento de las sesiones web](security.md#web-session-hardening) para ver la tabla completa de directivas.

**Advertencia:** la directiva administrada de Chromium se instala de forma global en `/etc/chromium/policies/managed/rustguac.json`. Esto afecta a **todas** las instancias de Chromium de la máquina, no solo a las sesiones de rustguac. No instales rustguac en un equipo de escritorio en el que quieras usar Chromium para navegar con normalidad. rustguac está diseñado para ejecutarse en un servidor o una VM dedicados.

Restricciones principales:

- La interfaz de DevTools está bloqueada por el filtro de URL (`chrome://*` está en URLBlocklist), y las descargas, la impresión y los diálogos de archivos están desactivados
- `--host-rules` mantiene a todos los navegadores en modo host fuera del rango de puertos de DevTools en el host de loopback (así ninguna sesión puede abrir las DevTools de otro navegador, que el navegador de un script de inicio de sesión mantiene abiertas durante toda su vida) y fuera de la dirección de loopback propia de rustguac, `127.0.0.2`, salvo el túnel de host de salto de la propia sesión. Las reglas comparan los nombres de host tal como están escritos, así que un nombre DNS que resuelve a `127.0.0.2` las sortea; consulta [Listas de redes permitidas](security.md#network-allowlists-ssrf-protection) para saber a qué llega y qué hacer al respecto
- No se pueden instalar extensiones
- Los esquemas de URL peligrosos (`file://`, `chrome://`, `javascript:`) están bloqueados
- El inicio de sesión en el navegador y la sincronización están desactivados
- Cada sesión recibe un directorio de perfil nuevo basado en un UUID, que se elimina al terminar la sesión
- Chromium se ejecuta con su sandbox activado (sin `--no-sandbox`); consulta [Sandbox de Chromium](#chromium-sandbox)

## Sandbox de Chromium

Esta sección trata del modo host. En modo contenedor, rustguac da a cada contenedor de navegador el perfil seccomp que necesita su sandbox; consulta [Endurecimiento de los contenedores](#container-hardening).

Chromium se ejecuta con su sandbox activado. rustguac añade `--no-sandbox` solo cuando se ejecuta como root, cosa que no hacen ni los paquetes ni la imagen Docker.

Chromium aísla sus procesos de renderizado con espacios de nombres de Linux: cada uno se ejecuta en sus propios espacios de nombres de usuario, PID y red. Si el kernel o el entorno de ejecución de contenedores se niega a crear esos espacios de nombres, Chromium recurre al auxiliar SUID `chrome-sandbox` del paquete `chromium-sandbox`, que debe pertenecer a root con modo 4755. Si ninguno de los dos funciona, Chromium aborta al arrancar en lugar de ejecutarse sin sandbox, y la creación de la sesión web falla. rustguac registra entonces, y devuelve en el error de la API, un mensaje que empieza por `Chromium's sandbox could not start:` y nombra la causa, seguido de la salida propia de Chromium.

### Ejecución en Docker

El perfil seccomp predeterminado de Docker solo permite que un contenedor cree espacios de nombres si tiene `CAP_SYS_ADMIN`. La imagen de rustguac se ejecuta como un usuario sin privilegios que no tiene esa capacidad, así que no pueden iniciarse ni el sandbox de espacios de nombres ni el auxiliar SUID, y todas las sesiones web fallan con:

```
Chromium exited immediately (signal: 6 (SIGABRT)). Chromium's sandbox could not start: creating user, PID or network namespaces was refused. ...
```

Las sesiones SSH, RDP y VNC no se ven afectadas.

Ejecuta el contenedor con el perfil seccomp que se incluye con rustguac, [`contrib/docker/seccomp-chromium.json`](../contrib/docker/seccomp-chromium.json). Es el perfil predeterminado de Docker con un único cambio: `clone` y `unshare` pueden crear espacios de nombres de usuario, PID y red sin `CAP_SYS_ADMIN`. Los espacios de nombres de montaje, UTS, IPC y cgroup se siguen rechazando, todas las demás reglas no cambian y el perfil no concede ninguna capacidad. La relajación se aplica a todos los procesos del contenedor, no solo a Chromium, y los espacios de nombres de usuario son una vía habitual para explotar fallos del kernel, así que mantén actualizado el kernel del host de Docker. La imagen incluye una copia que corresponde a su versión:

```bash
docker run --rm --entrypoint cat sol1/rustguac:latest /opt/rustguac/seccomp-chromium.json > seccomp-chromium.json
docker run -d -p 8089:8089 --security-opt seccomp=seccomp-chromium.json sol1/rustguac:latest
```

En Docker Compose:

```yaml
services:
  rustguac:
    image: sol1/rustguac:latest
    security_opt:
      - seccomp=./seccomp-chromium.json
```

Docker lee el archivo cuando se crea el contenedor, así que tras una actualización vuelve a extraer el perfil de la imagen nueva.

El kernel del host también debe permitir los espacios de nombres de usuario sin privilegios. Si el host los restringe, por ejemplo con un sysctl o una directiva de AppArmor, el perfil por sí solo no basta y las sesiones web siguen fallando con el mismo error.

Otras opciones, y por qué se prefiere el perfil:

| Opción | Efecto |
|--------|--------|
| `--security-opt seccomp=seccomp-chromium.json` | Recomendado. Permite solo los tres tipos de espacio de nombres que necesita Chromium. |
| `--security-opt seccomp=unconfined` | También funciona, pero desactiva el filtrado de llamadas al sistema para todos los procesos del contenedor: rustguac, guacd, Xvnc y Chromium. Úsalo solo donde no se pueda usar un perfil personalizado. |
| `--cap-add SYS_ADMIN` | También funciona, pero concede montajes y muchas otras operaciones administrativas. No recomendado. |
| Ejecutar como root (`--no-sandbox`) | Desactiva por completo el sandbox de Chromium. No compatible. |

El perfil también funciona con `--security-opt no-new-privileges`, porque el sandbox de espacios de nombres no necesita el auxiliar SUID.

## Referencia de la API

### Crear una sesión web

```
POST /api/sessions
```

```json
{
  "session_type": "web",
  "url": "https://app.example.com",
  "username": "operator",
  "password": "secret",
  "width": 1920,
  "height": 1080,
  "autofill": "[{\"url\":\"https://app.example.com\",\"username\":\"$USERNAME\",\"password\":\"$PASSWORD\"}]",
  "allowed_domains": ["app.example.com"],
  "login_script": "my-login.js",
  "disable_copy": false,
  "disable_paste": false
}
```

| Campo | Tipo | Obligatorio | Descripción |
|-------|------|----------|-------------|
| `session_type` | string | Sí | Debe ser `"web"` |
| `url` | string | Sí | URL de destino (`http://` o `https://`) |
| `username` | string | No | Nombre de usuario para la sustitución en el autorrelleno o el script |
| `password` | string | No | Contraseña para la sustitución en el autorrelleno o el script |
| `width` | integer | No | Ancho del navegador en píxeles (predeterminado: 1920, rango: 640-8192) |
| `height` | integer | No | Alto del navegador en píxeles (predeterminado: 1080, rango: 480-8192) |
| `dpi` | integer | No | DPI de la pantalla (predeterminado: 96) |
| `autofill` | string | No | Array JSON de credenciales de autorrelleno (consulta [Autorrelleno nativo](#native-autofill)) |
| `allowed_domains` | array | No | Lista de dominios permitidos (consulta [Lista de dominios permitidos](#domain-allowlisting)) |
| `login_script` | string | No | Nombre de archivo del script en `login_scripts_dir` |
| `disable_copy` | boolean | No | Desactiva copiar en el portapapeles (predeterminado: false) |
| `disable_paste` | boolean | No | Desactiva pegar desde el portapapeles (predeterminado: false) |
| `jump_hosts` | array | No | Saltos del túnel SSH (consulta [Túneles SSH](#ssh-tunnels-for-web-sessions)) |
| `browser` | string | No | `"chromium"` o `"firefox"`. Predeterminado: `[web] default_browser`. Las sesiones ad hoc siempre usan los ajustes de modo y proxy del sitio. |

### Campos de las entradas de Conexiones

Al crear entradas en las conexiones de Vault (interfaz o API), están disponibles los mismos campos:

```json
{
  "type": "web",
  "url": "https://app.example.com",
  "username": "operator",
  "password": "secret",
  "display_name": "Internal App",
  "autofill": "[{\"url\":\"https://app.example.com\",\"username\":\"$USERNAME\",\"password\":\"$PASSWORD\"}]",
  "allowed_domains": ["app.example.com"],
  "login_script": "my-login.js",
  "disable_copy": false,
  "disable_paste": false,
  "enable_recording": true,
  "browser": "firefox",
  "web_mode": "container",
  "web_proxy": "squid",
  "web_proxy_filter": true
}
```

| Campo | Valores | Predeterminado (si se omite el campo) |
|-------|--------|--------------------------|
| `web_mode` | `"container"`, `"host"` | `[web] default_mode` (`"container"` si no se configura) |
| `browser` | `"chromium"`, `"firefox"` | `[web] default_browser` (`"chromium"` si no se configura) |
| `web_proxy` | `"direct"` o un nombre de `[web.upstreams]` | `[web] proxy` (`"direct"` si no se configura) |
| `web_proxy_filter` | `true`, `false` | `[web] proxy_filter` (`true` si no se configura) |
| `web_policy` | objeto, consulta [Configuración del navegador por entrada](#browser-settings-per-entry) | valores predeterminados de rustguac (quiosco activado, sin reglas adicionales) |

## Solución de problemas

**Las sesiones web fallan con "cannot reach the container runtime":**
- El modo contenedor es el predeterminado. Instala Docker y permite que rustguac lo use (`sudo usermod -aG docker rustguac` y después reinicia rustguac), o configura `[web] default_mode = "host"`. La tarjeta **Sesiones web** de la página de administración muestra lo que falta.

**"the browser container did not become ready":**
- El error incluye la última salida del contenedor. Una imagen que falta con `pull_images = false`, o un registro al que la máquina no puede acceder, también falla aquí.

**Una página con mucha actividad se queda en blanco dentro de un contenedor, se bloquea ("Aw, Snap", código de error 9) o va lenta:**
- "Aw, Snap" con el código de error 9 significa que se mató un proceso de página, casi siempre el kernel por superar `[web] memory_limit_mb` (el registro del kernel del host dice `Memory cgroup out of memory`). Aumenta el límite.
- Una página en blanco después de empezar a cargar suele significar que el proceso de página de Chromium se bloqueó porque el contenedor alcanzó `pids_limit` (procesos e hilos; el registro del kernel del host dice `fork rejected by pids controller`). Aumenta `[web] pids_limit`.
- Dibujo lento: el navegador renderiza por software, y un sitio lleno de anuncios o vídeo puede usar más de un núcleo. Aumenta `[web] cpu_limit`; `docker stats` muestra si un contenedor está en su límite de CPU.

**Una página carga en modo host pero no en un contenedor:**
- Su host, o uno de los hosts desde los que carga contenido, está fuera de `web_allowed_networks` o de `allowed_domains`. rustguac registra `Web proxy refused a request` con el destino.

**No aparece el desplegable de autorrelleno:**
- Comprueba que la `url` del JSON de autorrelleno coincide con el origen del formulario de inicio de sesión (esquema + host + puerto). Por ejemplo, `https://app.example.com` no coincidirá con un formulario en `https://app.example.com:8443`.
- Comprueba que el JSON de autorrelleno es válido: el servidor registra un aviso si falla el análisis.
- Asegúrate de que la entrada tiene configurados un nombre de usuario y una contraseña (los marcadores `$USERNAME`/`$PASSWORD` necesitan valores que sustituir).

**El bloqueo de dominios es demasiado estricto:**
- Recuerda que los subdominios se incluyen automáticamente: añadir `example.com` permite `*.example.com`.
- Puede que haya que añadir por separado los dominios de CDN (p. ej., `cdn.example.com`, `fonts.googleapis.com`).
- Revisa la barra de direcciones del navegador: si muestra "This site can't be reached" ("No se puede acceder a este sitio"), el dominio está bloqueado.

**El script de inicio de sesión no se ejecuta:**
- El script debe ser ejecutable: `chmod +x /opt/rustguac/scripts/my-script.js`
- Comprueba que la opción `login_scripts_dir` apunta al directorio correcto.
- Busca mensajes `[login-script]` en los registros de rustguac: se capturan stdout y stderr del script.
- El script tiene un tiempo límite (120 s de forma predeterminada). Aumenta `login_script_timeout_secs` si es necesario.

**La sesión web falla con "Chromium's sandbox could not start":**
- Chromium no pudo crear su sandbox y se negó a ejecutarse sin él. El mensaje nombra la causa. En Docker, ejecuta el contenedor con el perfil seccomp descrito en [Ejecución en Docker](#running-under-docker).
- En una instalación en el host, asegúrate de que los espacios de nombres de usuario sin privilegios están permitidos, o de que `/usr/lib/chromium/chrome-sandbox` (del paquete `chromium-sandbox`) pertenece a root con modo 4755.

**El navegador muestra una pantalla en blanco (modo host):**
- Puede que la pantalla de Xvnc no esté lista. Busca en los registros errores de arranque de Xvnc.
- Comprueba que `chromium_path` y `xvnc_path` en la configuración apuntan a binarios válidos.
- Asegúrate de que el usuario del sistema `rustguac` tiene un directorio personal real (`/home/rustguac`): sin él, el gestor crashpad de Chromium se bloquea.

**Banner "Controlled by automated test software" o "unsupported command-line flag" (modo host):**
- Todos los navegadores en modo host se inician con `--host-rules` (consulta [Endurecimiento de seguridad de Chromium](#chromium-security-hardening)), sobre el que Chromium muestra una barra de "unsupported command-line flag"; con `allowed_domains` definido, `--enable-automation` la sustituye por la barra de "automated test software". `CommandLineFlagSecurityWarningsEnabled: false` en la política administrada oculta las dos. Está en la política que instalan el paquete, `install.sh` y la imagen de Docker desde la 1.17.4; añádela a `/etc/chromium/policies/managed/rustguac.json` en una instalación hecha de otra forma. Las barras son estéticas.

**Errores de certificado al usar túneles SSH (modo host):**
- Es el comportamiento esperado en modo host; el modo contenedor mantiene la URL original. Al usar el túnel, la URL se reescribe como `127.0.0.2:{port}`, que no coincide con el certificado TLS del destino. El usuario puede aceptar el aviso o usar HTTP si el túnel es de confianza.
