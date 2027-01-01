---
source_sha256: 907772b515909c08547f08e629c80c94ce0f1583816711e4fdbc0ce1185bf019
---

# Descripción general

## ¿Qué es rustguac?

rustguac es un sustituto ligero, escrito en Rust, de la aplicación web Java de Apache Guacamole. Ofrece acceso remoto desde el navegador a SSH, RDP, VNC, sesiones de navegador web y contenedores de escritorio VDI a través de [guacd](https://github.com/apache/guacamole-server), el daemon del protocolo Guacamole.

rustguac se sitúa entre los navegadores web y guacd, y hace de proxy del protocolo Guacamole sobre WebSockets. Gestiona el ciclo de vida de las sesiones, la autenticación, la grabación de sesiones, la orquestación de contenedores VDI y el almacenamiento de conexiones en Vault.

La función de conexiones (la interfaz principal para el usuario) requiere HashiCorp Vault u OpenBao para almacenar las credenciales. Sin ninguno de ellos, rustguac solo ofrece conexiones ad hoc (**Conectar a un host** junto al cuadro de búsqueda, o la API). Consulta [Conexiones con Vault / OpenBao](integrations.md#vault--openbao-connections) para la configuración, incluido el script auxiliar `contrib/vault-quickstart.sh`.

## ¿Por qué no Apache Guacamole?

Apache Guacamole es una plataforma madura y con muchas funciones. rustguac es una alternativa diseñada a medida para organizaciones que quieren:

- **Sin pila Java**: rustguac es un único binario de Rust. Sin Tomcat, sin archivos WAR, sin ajustes de la JVM.
- **Diseño centrado en la seguridad**: listas de CIDR permitidos, TLS en todas partes, transferencia de archivos cifrada con LUKS, integración con Vault, limitación de peticiones, registro de auditoría.
- **Despliegue más sencillo**: un binario más guacd. Se instala con un único script o una imagen de Docker.
- **Escritorios VDI**: contenedores Docker efímeros dan a cada usuario un escritorio Linux aislado bajo demanda. No hace falta infraestructura de máquinas virtuales.
- **Conexiones en Vault**: las credenciales de las conexiones se guardan en HashiCorp Vault / OpenBao KV v2. Las credenciales nunca llegan al navegador.
- **Integración Zero Trust**: funciona con [Knocknoc](https://knocknoc.io) para un control de acceso a la red basado en la identidad en la capa de HAProxy.

## Similitudes con Apache Guacamole

rustguac y Apache Guacamole comparten la misma base:

- **guacd**: ambos usan guacd de [guacamole-server](https://github.com/apache/guacamole-server) para traducir los protocolos. Es el mismo daemon en C, probado a fondo en producción.
- **Protocolo Guacamole**: el protocolo de transmisión entre la aplicación web y guacd es idéntico. rustguac usa el mismo formato de instrucciones, la misma biblioteca de cliente JavaScript (`guac-common-js`) y el mismo entramado de WebSocket.
- **Grabación de sesiones**: las grabaciones están en el formato estándar de Guacamole y se pueden reproducir con el reproductor incluido.
- **Soporte de SSH/RDP/VNC**: los mismos backends de protocolo que proporciona guacd. rustguac añade encima los tipos de sesión de navegador web y de contenedor VDI.

## Diferencias principales con Apache Guacamole

| Función | Apache Guacamole | rustguac |
|---------|-----------------|----------|
| **Entorno de ejecución** | Java (Tomcat + Guice + Jersey) | Rust (un único binario) |
| **Base de datos** | MySQL/PostgreSQL | SQLite (integrada) |
| **Almacenamiento de credenciales** | Tablas de la base de datos | Vault KV v2 (solo en el servidor) |
| **Autenticación** | LDAP, RADIUS, TOTP, SAML, base de datos | OIDC SSO + claves de API |
| **Sesiones web** | No soportado | Chromium o Firefox en un contenedor por sesión, o en el host |
| **Claves SSH efímeras** | No soportado | Par de claves Ed25519 por sesión |
| **Cifrado de la transferencia de archivos** | No soportado | LUKS + gestión de claves en Vault |
| **Túneles SSH de varios saltos** | No soportado | Encadena varios bastiones SSH para llegar a destinos aislados |
| **Listas de redes permitidas** | No soportado | Listas de CIDR permitidos por protocolo |
| **Limitación de peticiones** | No integrada | Por IP y por endpoint (tower_governor) |
| **Integración con proxy inverso** | Genérica | Ejemplos con HAProxy + Knocknoc |
| **Compartir sesiones** | Compartir conexiones | Enlaces para compartir (solo ver o colaborativos) |
| **Control del portapapeles** | No por conexión | Desactivar copiar/pegar por entrada |
| **Autorrelleno en sesiones web** | No soportado | Autorrelleno nativo de Chromium desde credenciales de Vault |
| **Lista de dominios web permitidos** | No soportado | Restricción de dominios por entrada mediante --host-rules |
| **Contenedores VDI** | No soportado | Contenedores de escritorio Docker efímeros por usuario |

## Arquitectura

```
Browser (HTML/JS)
    |
    | WebSocket over HTTPS
    v
rustguac (Rust, axum)
    |
    | TLS (Guacamole protocol)
    v
guacd (C, from guacamole-server)
    |
    +---> SSH server (for SSH sessions)
    +---> RDP server (for RDP sessions)
    +---> VNC server (for VNC sessions)
    +---> Xvnc display (for web browser sessions)
    |         |
    |         +---> Chromium (kiosk mode)
    +---> Docker container :3389 (for VDI sessions)
              |
              +---> xrdp + desktop (xfce4, etc.)
```

Para las sesiones SSH, RDP, VNC y de navegador web, una cadena opcional de túneles SSH de varios saltos puede encaminar la conexión a través de uno o más bastiones. Las sesiones VDI se conectan a contenedores Docker locales y no usan túneles.

```
Browser -> rustguac -> SSH tunnel (hop 1) -> SSH tunnel (hop 2) -> ... -> guacd -> target
```

Ambos enlaces van cifrados de forma predeterminada: HTTPS entre los navegadores y rustguac, TLS entre rustguac y guacd.

## Tipos de sesión

### SSH

Conecta guacd directamente a un servidor SSH de destino. Admite autenticación por contraseña, por clave privada y por par de claves efímero. El terminal lo dibuja el plugin SSH de guacd con el tipo de terminal `xterm-256color`.

La transferencia de archivos SFTP está disponible directamente entre el navegador y el servidor SSH de destino (no se guarda ningún archivo en el servidor de rustguac).

Admite [cadenas opcionales de túneles SSH de varios saltos](#ssh-tunnel--jump-hosts) para llegar a destinos a través de bastiones.

El **Comando** de una entrada (`ssh_command`) ejecuta un programa en lugar del shell de inicio de sesión, y la sesión termina cuando este sale. Por ejemplo, acceso a bases de datos sin un protocolo de base de datos: una entrada SSH a un bastión que tiene los clientes instalados, con el comando `psql -h db.internal -U alice appdb` (o `mysql`, `sqlcmd`, `mongosh`, `sqlplus`). El inicio de sesión SSH viene de Vault como siempre; la contraseña de la base de datos se escribe en el prompt del cliente o se lee del bastión (`~/.pgpass`, `~/.my.cnf`), nunca se pone en el comando, que puede ver cualquiera que vea la entrada. Con la grabación del registro de terminal activada, se graba la sesión completa. El escape al shell propio de un cliente (`\!` en `psql`) sigue llegando al shell del bastión, así que, si eso importa, restringe la cuenta en el bastión (por ejemplo con `ForceCommand` en `sshd_config`).

### RDP

Conecta guacd a un servidor RDP de destino. Admite usuario/contraseña, dominio y diversas opciones de RDP (modo de seguridad, ignorar el certificado, redimensionado de la pantalla). La redirección de unidades ofrece transferencia de archivos mediante un directorio por sesión en el servidor de rustguac. La redirección opcional de impresoras envía de forma predeterminada los trabajos de impresión remotos al navegador como descargas en PDF. Configura `rdp.printing_method = "trigger_print"` para abrir el diálogo de impresión local del navegador sin mostrar el PDF. Usa un dispositivo RDP aparte, no requiere la transferencia de archivos por unidad y requiere Ghostscript en el host de guacd. Un administrador debe activar `rdp.allow_printing`.

Admite [cadenas opcionales de túneles SSH de varios saltos](#ssh-tunnel--jump-hosts) y [autenticación NLA con Kerberos](integrations.md#rdp-kerberos-nla-authentication).

**Conectar a la sesión de consola** en una entrada RDP conecta con la sesión de consola (de administración) del servidor, como `mstsc /admin`, lo que además omite el balanceo de carga de RD Connection Broker.

#### Distribución del teclado

RDP envía posiciones de teclas, no caracteres, así que guacd convierte lo que escribes en las posiciones de teclas de la distribución de teclado del escritorio remoto, y necesita conocer esa distribución. Si se deja en su valor predeterminado de EE. UU., un escritorio configurado para alemán suizo intercambia la Y y la Z y pierde las diéresis. Hay dos sitios donde configurarla:

- **En la conexión:** **Distribución del teclado** en la configuración RDP de la entrada, para una conexión que todos usan con el mismo teclado.
- **Para ti:** **Preferencias > Mi distribución de teclado** en la página Conexiones, cuando los escritorios que usas están configurados con la misma distribución que tu teclado. Se recuerda en ese navegador y se usa en cualquier conexión RDP que se haya dejado en "Predeterminado del servidor", y en los escritorios VDI.

Gana la distribución configurada en la conexión. Si no hay ninguna configurada, guacd usa inglés de EE. UU.

### VNC

Conecta guacd a un servidor VNC de destino. Admite autenticación por contraseña, y también usuario + contraseña para los servidores que lo requieren (VeNCrypt, RealVNC, Compartir pantalla de macOS). Es útil para acceder a servidores VNC existentes en la red (por ejemplo, consolas KVM/IPMI, escritorios remotos, pantallas de máquinas virtuales).

Admite [cadenas opcionales de túneles SSH de varios saltos](#ssh-tunnel--jump-hosts) para llegar a destinos VNC a través de bastiones.

**Tamaño de pantalla.** De forma predeterminada, la pantalla remota mantiene su propio tamaño y se escala para caber en la ventana del navegador. Marca **Redimensionar el escritorio remoto para ajustarlo a la ventana** solo para servidores con su propia pantalla virtual (TigerVNC, Xvnc). Una consola física (UltraVNC, RealVNC, x11vnc) no puede redimensionarse, y pedírselo bloquea la sesión.

Una pantalla remota mucho más grande que la ventana, como dos monitores vistos desde un portátil, se lee mal cuando se escala. En el panel **Controles** de la sesión, **Vista** alterna entre **Ajustar a la ventana** y **Tamaño real, con barras de desplazamiento**, que la muestra al 100 % con desplazamiento. La elección se recuerda en ese navegador y se aplica a todos los tipos de sesión.

**Portapapeles.** El texto UTF-8 (también cirílico y otras escrituras no latinas) se transfiere automáticamente en ambos sentidos cuando el servidor VNC admite la extensión RFB Extended Clipboard (`0xC0A1E5CE`), como UltraVNC, TigerVNC, un `Xvnc` local y QEMU con `qemu-vdagent`. Los servidores sin Extended Clipboard siguen usando el portapapeles clásico en `ISO8859-1`.

#### Ajustes de red predefinidos de VNC

**Red** en una conexión VNC elige cómo codifica el servidor la pantalla para rustguac, como las opciones rápidas de UltraVNC Viewer:

| Ajuste predefinido | Codificaciones (en orden) | Compresión | Calidad JPEG | Color |
|---|---|---|---|---|
| Automático (predeterminado) | negociadas | predeterminada | predeterminada | según se configure |
| LAN | Ultra, ZRLE, Hextile, CopyRect, Raw | 1 | 9 | según se configure |
| WAN | Tight, ZRLE, CopyRect | 6 | 6 | según se configure |
| Enlace lento | Tight, CopyRect | 9 | 3 | 16 bits salvo que se configure |

Este es el enlace entre el servidor VNC y rustguac. La imagen que rustguac reenvía al navegador se comprime por separado, así que un ajuste predefinido ayuda sobre todo cuando el servidor VNC está lejos de rustguac.

**Autenticación.** Funcionan: contraseña VNC, VeNCrypt (incluido usuario y contraseña sobre TLS, por ejemplo TigerVNC con PAM), Compartir pantalla de macOS y el inicio de sesión de Windows de UltraVNC (MS-Logon II, "New MS-Logon"), que permite cuentas de Active Directory. No funcionan: el cifrado RSA-AES de RealVNC o de UltraVNC (tipos de seguridad 5, 6, 129, 130), los plugins de cifrado de UltraVNC y MS-Logon III. Un servidor que solo ofrece esos falla con "Unknown authentication scheme". MS-Logon II protege la contraseña de forma débil y no cifra la sesión, así que úsalo en una red de confianza o a través de un host de salto.

### SPICE y Proxmox VE

Las sesiones SPICE conectan el plugin SPICE de guacd a un servidor SPICE, como la consola de una máquina virtual libvirt/QEMU, con TLS opcional, verificación de CA, fijación del sujeto del certificado y un proxy SPICE. Las sesiones de consola de Proxmox VE abren la consola de una máquina virtual de Proxmox VE: al conectar, rustguac obtiene un ticket SPICE de un solo uso de la API de Proxmox, así que solo se guarda el token de API.

Ambas admiten [cadenas opcionales de túneles SSH de varios saltos](#ssh-tunnel--jump-hosts). Consulta [Sesiones SPICE y Proxmox VE](spice-and-proxmox.md) para los campos de la entrada, el token de API, TLS y la resolución de problemas.

### Navegador web

Lanza una pantalla Xvnc sin interfaz y Chromium en modo quiosco, y después conecta guacd por VNC a la pantalla local. El usuario ve una sesión de navegador completa dentro de su propio navegador. Cada sesión recibe un directorio de perfil de Chromium aislado.

Las sesiones web admiten autorrelleno nativo, listas de dominios permitidos por entrada, scripts de inicio de sesión (automatización basada en CDP), control del portapapeles y refuerzo de la seguridad de Chromium. Consulta [Sesiones de navegador web](web-sessions.md) para la guía completa con ejemplos.

Admite [cadenas opcionales de túneles SSH de varios saltos](#ssh-tunnel--jump-hosts) para llegar a destinos web a través de bastiones.

### VDI (contenedores Docker)

Lanza un contenedor Docker efímero que ejecuta xrdp y un escritorio Linux, y después conecta guacd por RDP al contenedor. Cada usuario recibe un contenedor dedicado por entrada, llamado `rustguac-vdi-{username}-{entry}_{hash}`, donde `{username}` es un nombre de cuenta VDI único para ese usuario. Los contenedores siguen existiendo tras la desconexión para poder reconectar y se eliminan automáticamente tras un tiempo de inactividad.

Las sesiones VDI admiten directorios personales persistentes, límites de recursos y tiempos de inactividad por entrada, miniaturas de sesión y vistas previas de las sesiones activas en las conexiones. Consulta [Contenedores de escritorio VDI](vdi.md) para la configuración y los requisitos de las imágenes.

## En la página Conexiones

- **Favoritos:** la estrella junto a una entrada la añade a **Favoritos** en la parte superior de la página, desde cualquier carpeta, para que las conexiones que más usas estén a un clic. Los favoritos son tuyos y te acompañan entre navegadores. Uno que ya no puedes abrir (movido, renombrado, eliminado o que ya no se comparte contigo) no se muestra.
- **Sesiones activas:** un botón con el número de tus sesiones en curso. Abre un panel sobre la página para volver a unirte a ellas, compartirlas o finalizarlas. **Finalizar todas** las finaliza todas tras una única confirmación; los escritorios VDI inactivos se dejan en ejecución.

## Túnel SSH / hosts de salto

Las sesiones SSH, RDP, VNC, SPICE, Proxmox VE y de navegador web pueden encaminarse a través de uno o más bastiones SSH mediante cadenas de túneles SSH de varios saltos. Es útil cuando las máquinas de destino no son accesibles directamente desde el servidor de rustguac. Las sesiones VDI no admiten túneles (los contenedores se ejecutan en local).

Cada salto de la cadena establece una conexión SSH y crea un reenvío de puerto TCP local (`direct-tcpip`). Los saltos se encadenan en orden: cada salto se conecta a través del listener local del salto anterior. El último salto reenvía al destino real (por ejemplo, un servidor RDP en el puerto 3389).

```
You -> bastion-1:22 -> bastion-2:22 -> target:3389 RDP
```

Los hosts de salto se pueden configurar:
- **Por entrada de conexiones**: los administradores configuran la cadena de túneles en el editor de entradas
- **Por conexión ad hoc**: los powerusers añaden hosts de salto en **Conectar a un host** (junto al cuadro de búsqueda de cada página)

Cada salto admite credenciales independientes (usuario + contraseña o clave privada). Las credenciales de los hosts de salto se guardan en Vault junto con la entrada de conexiones y nunca se envían al navegador.

## Puertos

| Puerto | Servicio |
|------|---------|
| 443 | HTTPS de rustguac (predeterminado con TLS) |
| 8089 | HTTP de rustguac (cuando TLS está desactivado) |
| 4822 | guacd (TLS, solo loopback) |
| 6000-6099 | Pantallas Xvnc (`:100`-`:199`, internas, en `127.0.0.2`) |

## Estructura del proyecto

```
src/
  main.rs          Entry point, CLI, server setup
  api.rs           REST API endpoints
  auth.rs          API key + OIDC session authentication middleware
  browser.rs       Xvnc + Chromium process manager
  config.rs        TOML config loading
  db.rs            SQLite database (admins, OIDC users, sessions)
  drive.rs         Drive / file transfer + LUKS lifecycle
  guacd.rs         guacd TLS/TCP connection & protocol handshake
  oidc.rs          OpenID Connect login flow
  protocol.rs      Guacamole wire format parser
  session.rs       Session state machine
  tunnel.rs        Multi-hop SSH tunnel chain
  vault.rs         Vault/OpenBao KV v2 client (AppRole auth)
  vdi/mod.rs       VDI driver trait and container types
  vdi/docker.rs    Docker-based VDI driver (bollard)
  websocket.rs     WebSocket <-> guacd proxy
static/
  *.html           Web UI pages
  guac/            Guacamole JS client library
docs/              This documentation
patches/           guacd patches for FreeRDP 3.x
contrib/           Target server setup scripts (xrdp, audio, Windows, VDI test image)
scripts/           Utility scripts (drive-setup.sh)
```

## Documentación

### Primeros pasos
- [Guía de despliegue](deployment-guide.md) -- configuración de producción paso a paso (empieza aquí)
- [Instalación](installation.md) -- todas las opciones de instalación (Debian, Docker, bare metal, desarrollo, RPM desde el código fuente)
- [Configuración](configuration.md) -- referencia completa de config.toml

### Funciones
- [Roles y control de acceso](roles-and-access-control.md) -- jerarquía de roles de 4 niveles, grupos OIDC, tokens de API de usuario
- [Sesiones de navegador web](web-sessions.md) -- autorrelleno, listas de dominios permitidos, scripts de inicio de sesión
- [Sesiones SPICE y Proxmox VE](spice-and-proxmox.md) -- pantallas SPICE, consolas de Proxmox VE, tokens de API, TLS, resolución de problemas
- [Variables de credenciales](credential-variables.md) -- credenciales compartidas entre entradas
- [Informes](reports.md) -- analítica de sesiones, historial, exportación a CSV
- [Rendimiento de vídeo en RDP](rdp-video-performance.md) -- paso directo de H.264, canal GFX, ajuste de xrdp/Windows
- [Contenedores de escritorio VDI](vdi.md) -- escritorios Docker efímeros, requisitos de las imágenes, directorios personales persistentes

### Integraciones
- [Integraciones](integrations.md) -- OIDC, Vault, túneles SSH, Kerberos, HAProxy, Knocknoc, unidad/LUKS
- [NetBox](netbox.md) -- sincronización de conexiones mediante campos personalizados y webhooks
- [Migración desde Apache Guacamole](migration.md) -- de MySQL/MariaDB a Vault

### Referencia
- [Seguridad](security.md) -- TLS, listas de redes permitidas, cabeceras, registro de auditoría, refuerzo de la seguridad
- [Referencia de la API](api.md) -- documentación completa de la API REST
