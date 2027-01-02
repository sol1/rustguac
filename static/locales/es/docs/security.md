---
source_sha256: 4f90fc7335b08519d93c576d9e4428665ece0523cdaf1f2369c0f5042a318a05
---

# Seguridad

rustguac está diseñado con la seguridad como prioridad. Este documento describe todas las funciones de seguridad y cómo están implementadas.

## Cifrado TLS

### HTTPS para los clientes

Cuando `cert_path` y `key_path` están definidos en la sección `[tls]`, rustguac sirve HTTPS mediante rustls (una implementación de TLS moderna y segura en memoria). El script de instalación genera por defecto un certificado autofirmado.

```toml
[tls]
cert_path = "/opt/rustguac/tls/cert.pem"
key_path = "/opt/rustguac/tls/key.pem"
```

Si estás detrás de un proxy inverso que termina TLS (por ejemplo Traefik, HAProxy, nginx), puedes omitir `cert_path`/`key_path` y rustguac servirá HTTP sin cifrar.

Genera un certificado:

```bash
rustguac generate-cert --hostname your-hostname.example.com --out-dir /opt/rustguac/tls
```

### TLS de guacd

La conexión entre rustguac y guacd también se puede cifrar con TLS. Cuando `guacd_cert_path` está definido, rustguac se conecta a guacd por TLS y confía en el certificado indicado. Esto es independiente del HTTPS del servidor: puedes usar TLS con guacd sin servir HTTPS tú mismo.

**HTTPS completo + TLS de guacd:**
```toml
[tls]
cert_path = "/opt/rustguac/tls/cert.pem"
key_path = "/opt/rustguac/tls/key.pem"
guacd_cert_path = "/opt/rustguac/tls/cert.pem"
```

**Servidor HTTP + TLS de guacd** (detrás de un proxy inverso):
```toml
[tls]
guacd_cert_path = "/opt/rustguac/tls/guacd-cert.pem"
```

guacd debe iniciarse con los parámetros TLS correspondientes:

```bash
guacd -b 127.0.0.1 -l 4822 -L info -f -C /opt/rustguac/tls/cert.pem -K /opt/rustguac/tls/key.pem
```

El script de instalación configura ambos lados automáticamente.

## Intercambio de claves poscuántico

Un intercambio de claves híbrido poscuántico combina un intercambio clásico (X25519) con uno poscuántico (ML-KEM o sntrup761), de modo que el tráfico grabado hoy no pueda descifrarse más adelante con un ordenador cuántico, y la conexión sigue siendo al menos tan fuerte como el intercambio clásico por sí solo. rustguac lo prefiere en cada tramo que cifra él mismo, y recurre a un intercambio clásico cuando el otro extremo no lo admite. No hay nada que configurar.

| Tramo | Poscuántico | Notas |
|---|---|---|
| Navegador a rustguac (HTTPS) | Sí | Se prefiere `X25519MLKEM768`. Las versiones actuales de Chrome, Edge, Firefox y Safari lo admiten. |
| Proxy inverso delante de rustguac | Depende del proxy | HAProxy y nginx compilados con OpenSSL 3.5 o posterior (Debian 13) ofrecen `X25519MLKEM768` por defecto. |
| rustguac a guacd (`guacd_cert_path`) | Sí | Ambos extremos admiten `X25519MLKEM768` (guacd usa OpenSSL 3.5 en Debian 13). |
| rustguac a Vault/OpenBao y al proveedor OIDC | Si el servidor lo admite | `X25519MLKEM768` se ofrece en cada conexión HTTPS saliente. |
| Hosts de salto SSH (túneles) | Si el host de salto lo admite | `mlkem768x25519-sha256` (OpenSSH 9.9 y posteriores) y `sntrup761x25519-sha512` (OpenSSH 9.0 y posteriores) se ofrecen primero. |
| Sesiones web | Si el sitio web lo admite | El navegador de la sesión negocia su propio TLS con el sitio web. El proxy de rustguac lo deja pasar sin cambios. |
| guacd a servidores RDP | Depende del servidor | El cliente RDP de guacd (FreeRDP sobre OpenSSL 3.5) ofrece `X25519MLKEM768` con TLS 1.3. Que se use depende de la pila TLS del servidor. |
| guacd a servidores SSH | No | El cliente SSH de guacd (libssh2 1.11) no tiene intercambio de claves poscuántico. Lo más fuerte que ofrece es `curve25519-sha256`. |
| guacd a servidores VNC (TLS de VeNCrypt) | No verificado | Considérelo clásico. VNC sin más no tiene cifrado propio; acceda a él mediante un host de salto o una VPN. |

La carencia son las sesiones SSH de guacd a sus destinos. Cerrarla requiere intercambio de claves poscuántico en libssh2, o que rustguac haga esas conexiones él mismo, y ninguna de las dos cosas está prevista. Si lo necesita, [abra una incidencia](https://github.com/sol1/rustguac/issues). Mientras tanto, enrutar las sesiones SSH a través de un host de salto añade una capa poscuántica entre rustguac y el host de salto. Desde el host de salto hasta el destino, la sesión solo está protegida por el intercambio clásico de guacd.

## Listas de redes permitidas (protección contra SSRF)

Todos los destinos de sesión se validan contra listas de rangos CIDR permitidos antes de establecer las conexiones. Un nombre de host se acepta cuando resuelve al menos a una dirección dentro de un rango permitido; las direcciones fuera de la lista se ignoran, de modo que un host de doble pila cuya dirección IPv6 no figura en la lista sigue funcionando por IPv4.

Hay reglas integradas que se aplican a todas las listas, para todos los tipos de sesión y para el proxy web de rustguac:

- **Una entrada que lo abarca todo no cubre las direcciones de loopback, link-local, no especificadas ni de metadatos de la nube.** `0.0.0.0/0` y `::/0` significan "cualquier host de ahí fuera", no los servicios de la máquina de rustguac ni las credenciales de la instancia en la nube: no admiten `127.0.0.0/8`, `::1`, `169.254.0.0/16` (que contiene el servicio de metadatos de la nube en `169.254.169.254`), `fe80::/10`, las demás direcciones de metadatos (AWS `fd00:ec2::254`, GCP `fd20:ce::254`, Alibaba Cloud `100.100.100.200`, Azure `168.63.129.16`), `0.0.0.0/8` ni `::`. Lo mismo vale para cualquier entrada más amplia que un `/8` (IPv4) o un `/10` (IPv6), así que una entrada que lo abarca todo partida en dos mitades (`0.0.0.0/1` y `128.0.0.0/1`) o `fc00::/7` tampoco las admite. Para llegar a una de ellas, añádela en una entrada al menos así de estrecha, por ejemplo `127.0.0.0/8` (las listas predeterminadas lo hacen) o `169.254.169.254/32`.
- **Las direcciones IPv6 mapeadas de IPv4 se comprueban como IPv4.** `::ffff:10.0.0.5` se compara con las entradas IPv4, porque una conexión a ella va a `10.0.0.5`. Así, `::/0` solo admite IPv6, no todas las direcciones IPv4 en forma mapeada.
- **`127.0.0.2` nunca es un destino**, digan lo que digan las listas (ver más abajo).

**Actualización desde la 1.17.3 o anteriores:** una lista que dependía de `0.0.0.0/0` o `::/0` para llegar a direcciones de loopback o link-local (por ejemplo, una sesión web a un servicio del host de rustguac) ahora las rechaza. Añade el rango explícitamente, p. ej. `web_allowed_networks = ["0.0.0.0/0", "::/0", "127.0.0.0/8", "::1/128"]`. Una lista que solo nombraba formas mapeadas `::ffff:` de direcciones IPv4 necesita en su lugar los rangos IPv4. Desde la 1.17.4 lo mismo se aplica a las entradas más amplias que un `/8` o un `/10` y a las direcciones de metadatos de Alibaba, Azure y GCP. Las listas que nombran rangos concretos, incluidas las predeterminadas, se comportan como antes.

```toml
ssh_allowed_networks = ["127.0.0.0/8", "::1/128", "10.0.0.0/8"]
rdp_allowed_networks = ["127.0.0.0/8", "::1/128", "10.0.0.0/8"]
vnc_allowed_networks = ["127.0.0.0/8", "::1/128", "10.0.0.0/8"]
web_allowed_networks = ["127.0.0.0/8", "::1/128"]
```

**Valor predeterminado: solo localhost**: las cuatro listas tienen por defecto `["127.0.0.0/8", "::1/128"]`, lo que evita ataques SSRF desde el primer momento.

Qué cubre cada lista:

| Lista | Se comprueba |
|------|---------|
| `ssh_allowed_networks` | Destinos SSH. En las sesiones ad hoc de usuarios que no son admin, también el primer host de salto (rustguac se conecta a él directamente) y la consulta de la clave de host SSH |
| `rdp_allowed_networks` | Destinos RDP |
| `vnc_allowed_networks` | Destinos VNC y SPICE. En las sesiones ad hoc de usuarios que no son admin, también la URL de la API de Proxmox VE y el proxy SPICE que devuelve Proxmox |
| `web_allowed_networks` | Sesiones web. Modo contenedor: cada dirección a la que se conecta una página, comprobada por el proxy de rustguac. Modo host: el host de la URL inicial |

La dirección de loopback propia de rustguac, `127.0.0.2`, nunca es un destino, digan lo que digan las listas. Los servidores VNC de los navegadores de las sesiones web, los relés de DevTools para los scripts de inicio de sesión en modo contenedor y los túneles de hosts de salto escuchan ahí en lugar de en `127.0.0.1`, así que ninguna sesión puede apuntar al navegador o al túnel de otro usuario. No ejecutes nada más en `127.0.0.2` en una máquina con rustguac.

El modo host es la excepción que requiere más cuidado: Chromium vincula su puerto de DevTools (para los scripts de inicio de sesión, `cdp_port_range_start`..`cdp_port_range_end`, por defecto 9200-9299) solo en `127.0.0.1` y lo mantiene abierto durante toda la vida del navegador, y un navegador en modo host comparte la interfaz de loopback de la máquina. Por eso cada navegador en modo host se inicia con `--host-rules` que lo mantienen fuera del rango de DevTools en `127.0.0.1`, `localhost` (y `*.localhost`) y `::1`, fuera de `127.0.0.2` salvo su propio túnel de host de salto, y fuera de `0.0.0.0`, `::` y las direcciones mapeadas de IPv4, tanto para la URL inicial como para todo lo que una página o el usuario abra después. El proxy de los navegadores en modo contenedor rechaza el mismo rango de DevTools. Antes de la 1.17.4, un navegador en modo host podía abrir la página de DevTools de otra sesión y tomar el control del navegador de ese usuario, y llegar a los túneles de otras sesiones en `127.0.0.2`.

Estas reglas comparan el host tal como está escrito en la URL, no la dirección a la que resuelve, así que en modo host no detienen un nombre DNS que resuelve a `127.0.0.2` (un servicio público de DNS comodín como `127.0.0.2.nip.io` lo hace): un navegador en modo host todavía puede llegar así a los túneles de host de salto de otras sesiones. Los puertos de DevTools no son accesibles de esa forma, porque el servidor de DevTools de Chromium rechaza las peticiones cuyo `Host` no es una dirección IP ni `localhost`. El `allowed_domains` de una entrada limita el modo host a los nombres que lista. El modo contenedor, el predeterminado, no se ve afectado: su proxy comprueba cada dirección a la que resuelve un nombre y nunca se conecta a `127.0.0.2`. Si usuarios a los que no confías los túneles de los demás abren sesiones web en modo host, pasa esas entradas a modo contenedor o dales `allowed_domains`.

Los hosts de salto y los clústeres de Proxmox de las entradas de conexión, y de las sesiones creadas por admins, no se comprueban contra las listas (aun así no pueden ser `127.0.0.2`): los configuran los admins, y los bastiones y clústeres suelen estar fuera de las redes de destino. Las comprobaciones adicionales impiden que un poweruser use una sesión ad hoc o la consulta de la clave de host para llegar a direcciones arbitrarias.

Las conexiones SSH, VNC, RDP y SPICE, y el proxy SPICE que devuelve Proxmox VE, se establecen con la dirección que se comprobó y no con el nombre de host, de modo que un nombre no puede resolver a una dirección permitida para la comprobación y a otra distinta para la conexión. Basta un nombre con varias direcciones, o uno cuya respuesta DNS cambia entre consultas, para intentarlo, así que importa incluso con nombres que nadie ha manipulado.

Los servidores RDP y SPICE comprueban su certificado TLS contra el nombre que reciben, y el Kerberos de RDP construye a partir de él el nombre principal del servidor, así que para esos dos el nombre se conserva donde se puede. Un RD Gateway se trata igual que el servidor RDP (desde la 1.17.4; antes, el nombre del gateway de una entrada siempre se pasaba tal cual):

- **Las entradas de conexión y las sesiones de admin** conservan el nombre de host cuando todas las direcciones a las que resuelve están dentro de la lista permitida. Si alguna dirección queda fuera, rustguac se conecta en su lugar a la dirección comprobada y registra una advertencia; si entonces falla el certificado o Kerberos, añade todas las direcciones del host a la lista o usa una dirección en la entrada.
- **Las sesiones ad hoc de usuarios que no son admin** siempre se conectan a la dirección comprobada. Un certificado de servidor RDP o SPICE emitido para un nombre no coincide entonces: activa **Ignorar el certificado** (o indica el sujeto del certificado SPICE), o usa una entrada de conexión. Kerberos (`auth_pkg = "kerberos"`) no puede funcionar con una dirección, así que una sesión así se rechaza con un mensaje que lo explica; usa NTLM o negotiate, o una entrada de conexión.

Las sesiones web en modo contenedor las comprueba el proxy de rustguac en cada conexión, fijada a la dirección que comprobó. En modo host solo se comprueba la URL inicial y el navegador resuelve los nombres por su cuenta. Los destinos a los que se llega a través de hosts de salto los resuelve el bastión, por lo que solo el primer host de salto se comprueba localmente.

### Sesiones ad hoc de usuarios que no son admin

Una sesión que un poweruser crea a petición propia (**Conectar a un host** (junto al cuadro de búsqueda de cada página), `POST /api/addressbook/adhoc/connect`, `POST /api/sessions` o `GET /api/connect` sin una entrada) no es una entrada de conexión, por lo que no recibe nada de la confianza de una entrada. Además de las comprobaciones de las listas permitidas anteriores, que cubren todos los destinos que el editor de entradas puede indicar, SPICE, Proxmox VE y hosts de salto incluidos:

- Los ajustes que un admin establece en una entrada se ignoran cuando los envía un poweruser: atribución y rotación de grabaciones (`address_book_entry`, `max_recordings`), grabación del registro de terminal, uso compartido, Wake-on-LAN, una ruta de caché de credenciales Kerberos en el host de rustguac, una URL de KDC de Kerberos (`kdc_url`), un proxy SPICE (`spice_proxy`) y una cuenta VDI fija (`container_username` / `container_password`). guacd se conecta por sí mismo a un KDC o a un proxy SPICE y ninguna lista permitida los cubre, así que solo una entrada o un admin puede nombrar uno, y ni siquiera entonces `127.0.0.2`. Una sesión VDI siempre se ejecuta en el propio contenedor de quien la solicita, con su propio directorio personal.
- Una sesión VDI no toma variables de entorno de quien la solicita, y su imagen es una de `[vdi] allowed_images` o, si no, `[vdi] default_image`, nunca cualquier imagen que nombre quien la solicita (consulta [Sesiones VDI ad hoc](vdi.md#ad-hoc-vdi-sessions)).
- La grabación global del sitio no se puede desactivar para la sesión, y una unidad desactivada en `[drive]` no se puede activar.
- La CPU, la memoria y el tiempo de inactividad de VDI están limitados a los valores predeterminados de `[vdi]`.

Los admins (incluida una clave de API de admin) y las entradas de conexión gozan de confianza para establecer todos estos ajustes.

Una conexión ad hoc puede usar [variables de credenciales](credential-variables.md), pero solo las de quien la solicita: se resuelven en el servidor a partir de Mis credenciales de esa persona, y los valores nunca se envían al navegador. Las [credenciales predeterminadas de carpeta](credential-variables.md#folder-default-credentials) nunca se aplican a una conexión ad hoc, ya que pertenecen a una carpeta y una conexión ad hoc no tiene ninguna.

## Autenticación

rustguac admite dos vías de autenticación paralelas. Consulta [Roles y control de acceso](roles-and-access-control.md) para ver el sistema de roles completo.

### Autenticación con clave de API

- Las claves son valores aleatorios de 256 bits (64 caracteres hexadecimales)
- Se almacenan como hashes SHA-256 en SQLite: la clave en texto plano solo se muestra una vez, al crearla
- Se admiten en las cabeceras `Authorization: Bearer <key>` y `X-API-Key: <key>`, y en un parámetro de consulta `?key=<key>` en las páginas y en el WebSocket. Es preferible usar las cabeceras: una clave en una URL puede acabar en el historial del navegador y en los registros del proxy. La interfaz web nunca la pone ahí
- Lista opcional de IP permitidas (rangos CIDR separados por comas)
- Marca de tiempo de caducidad opcional (ISO 8601)
- Una clave sin rol tiene todos los permisos; una clave con un rol asignado (`add-admin --role`) solo tiene los permisos de ese rol

### Autenticación de sesión OIDC

- Los tokens de sesión son valores aleatorios de 256 bits, almacenados en SQLite con un TTL
- Cookie: `rustguac_session` con `HttpOnly`, `Secure` (cuando TLS está activado), `SameSite=Lax`
- TTL configurable (predeterminado: 24 horas)
- Validación de PKCE y nonce en cada flujo de inicio de sesión
- Funciona con cualquier proveedor OIDC (Authentik, Keycloak, Okta, Azure AD, Google, etc.)

### Autenticación con token de API de usuario

Los tokens de API de usuario proporcionan a los usuarios OIDC credenciales de API de larga duración para automatización y scripts, sin compartir su sesión OIDC ni las claves de API de admin.

**Formato y almacenamiento del token:**

- Los tokens tienen 60 caracteres hexadecimales con el prefijo `rgu_` (p. ej., `rgu_a1b2c3...`)
- Se almacenan como hashes SHA-256 en SQLite: el token en texto plano se muestra una vez, al crearlo, y no se puede recuperar
- El prefijo `rgu_` permite que los escáneres de secretos y las herramientas de supervisión de registros identifiquen tokens filtrados
- La validación del token usa una comparación de hashes en tiempo constante (coincidencia SHA-256 mediante consulta SQLite) para evitar ataques de temporización

**Cálculo del rol efectivo:**

Cuando un token de API de usuario se autentica, el rol efectivo se calcula como `min(user_current_role, token_max_role)`. Esto significa que:
- Si un admin degrada a un usuario de poweruser a operator, todos sus tokens existentes quedan restringidos de inmediato al nivel de acceso de operator
- El límite `max_role` de un token no puede conceder más acceso del que el usuario tiene en ese momento
- La evaluación del rol se hace en el momento de la autenticación, no en el de la creación del token
- Un token creado para otro usuario registra quién lo creó, y se rechaza mientras su propietario tenga algún permiso que su creador no tenga, o mientras su creador esté desactivado o ya no exista. Un token actúa como su propietario, por lo que esto se comprueba en cada solicitud, no solo cuando se crea el token

**Seguridad del ciclo de vida de los tokens:**

| Control | Implementación |
|---------|---------------|
| Creación | autoservicio para poweruser y superiores; un admin puede crearlos para cualquier usuario |
| Revocación | inmediata; el hash se elimina de la base de datos |
| Caducidad | marca de tiempo ISO 8601 opcional, comprobada en el momento de la autenticación |
| Usuarios desactivados | los tokens de usuarios desactivados se rechazan automáticamente |
| Eliminación de usuarios | todos los tokens se eliminan en cascada cuando se elimina el usuario |
| Limpieza | una tarea en segundo plano purga cada hora los tokens caducados |

**Superficie de ataque y mitigaciones:**

| Amenaza | Mitigación |
|--------|-----------|
| Robo o filtración de tokens | el prefijo `rgu_` permite el escaneo automatizado de secretos; se recomienda una vida útil corta; los tokens se pueden revocar de inmediato |
| Escalada de privilegios mediante un token | el rol efectivo es siempre `min(user_role, max_role)`; degradar al usuario restringe todos sus tokens. Un token no puede crear otro token, y un token creado para otra persona solo funciona mientras su creador tenga todo lo que tiene su propietario |
| Adivinación de tokens por fuerza bruta | 240 bits de entropía (60 caracteres hexadecimales), lo que hace inviable adivinarlos con o sin limitación de tasa |
| Abuso de tokens tras la baja de un usuario | eliminar al usuario elimina en cascada todos sus tokens; desactivar a un usuario bloquea todos sus tokens. Eliminar a un usuario en el proveedor de identidad no lo hace: los tokens conservan los grupos de su último inicio de sesión, así que desactiva o elimina también en rustguac a quienes se marchan |
| Movimiento lateral con un token robado | los tokens heredan la identidad del usuario: todas las acciones se registran con el correo electrónico del usuario y la IP del cliente |
| Evasión de la auditoría | la creación y la revocación de tokens se registran en `token_audit_log` con direcciones IP; cada token registra cuándo se usó por última vez |

**Registro de auditoría:**

Todas las operaciones con tokens se registran en una tabla dedicada, `token_audit_log`:
- **created**: creación de un token (por autoservicio o por un admin), con los detalles de max_role y de caducidad
- **revoked**: revocación de un token (por su propietario o por un admin), registrada con la identidad de quien lo revoca
- **admin_revoked**: revocación por parte de un admin del token de otro usuario

Los registros de auditoría se conservan 90 días y se limpian cada hora. Los admins pueden ver el registro en la interfaz de administración o con `GET /api/admin/token-audit`.

## Limitación de tasa

Las rutas de inicio de sesión y de callback de OIDC siempre tienen limitación de tasa, a 1 solicitud por segundo por IP de cliente con una ráfaga de 20.

Definir `rate_limit = true` añade límites por IP al resto de la aplicación. Está desactivado por defecto, ya que las instalaciones detrás de un proxy inverso suelen limitar ahí:

| Grupo de endpoints | Tasa | Ráfaga |
|---------------|------|-------|
| Rutas de la API (incluidas las solicitudes que fallan la autenticación) | 20/s | 100 |
| Creación de sesiones | 2/s | 10 |
| Conexiones WebSocket | 5/s | 50 |

Cada limitador usa como clave la IP de cliente resuelta. Las cabeceras de reenvío solo se tienen en cuenta si vienen de `trusted_proxies`, de modo que un cliente no puede obtener un cupo nuevo enviando un `X-Forwarded-For` distinto en cada solicitud. Detrás de un proxy, define `trusted_proxies`, o todos los usuarios compartirán el cupo del proxy.

## Cabeceras de seguridad

Todas las respuestas incluyen las siguientes cabeceras:

| Cabecera | Valor |
|--------|-------|
| Content-Security-Policy | `default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self' wss: ws:; img-src 'self' data: blob:; frame-ancestors 'none'` |
| X-Frame-Options | `DENY` |
| X-Content-Type-Options | `nosniff` |
| Strict-Transport-Security | `max-age=31536000; includeSubDomains` (cuando TLS está activado) |
| Referrer-Policy | `strict-origin-when-cross-origin` |
| Permissions-Policy | `camera=(), microphone=(), geolocation=()` |

La única excepción a las cabeceras de enmarcado se describe a continuación.

### Enmarcado y clickjacking

El clickjacking consiste en que otro sitio carga una página en un marco invisible y la coloca bajo algo inofensivo, de modo que los clics y las pulsaciones de teclado del visitante acaban en la página enmarcada mientras tiene la sesión iniciada. En la mayoría de las aplicaciones eso supone un clic no deseado en un botón. En rustguac sería peor: una **sesión en directo** enmarcada transmitiría las pulsaciones de teclado y los clics del visitante a un servidor remoto. Por eso, por defecto, ninguna página de rustguac puede ser enmarcada por nadie, ni siquiera por el propio rustguac (`frame-ancestors 'none'`, `X-Frame-Options: DENY`).

**La excepción: pantalla completa al conectar.** Un navegador solo permite pasar a pantalla completa a la pestaña que recibió el clic. Para abrir una sesión en pantalla completa con el clic en Conectar, en lugar de en una pestaña nueva que necesita un segundo clic, la página Conexiones pone su propia pestaña en pantalla completa y carga la sesión en un marco dentro de ella. Para ese caso, y solo para ese, la página de cliente de la sesión se sirve con `frame-ancestors 'self'` y `X-Frame-Options: SAMEORIGIN`:

- Solo la página de cliente de una sesión abierta desde una entrada guardada con **Abrir en pantalla completa al conectar** activado. Es un ajuste de admin en la entrada, así que el enmarcado se activa explícitamente por entrada: sin entradas así, nada en rustguac puede ser enmarcado.
- Solo por páginas del origen de rustguac. Cualquier otro sitio sigue siendo rechazado, exactamente igual que para cualquier otra página.
- Nunca una sesión ad hoc (diga lo que diga su solicitud), la sesión de una entrada normal, una sesión desconocida o finalizada, ni ninguna otra página (Conexiones, Admin, Tokens, Grabaciones y las demás).
- Quien se une a una sesión así mediante un enlace para compartir carga la misma página de cliente, de modo que también puede ser enmarcada por el origen de rustguac.

El botón **⧉** (ventana nueva) nunca usa un marco.

Sopesamos cuatro enfoques antes de decidirnos por este:

| Enfoque | A favor | En contra |
|---|---|---|
| Denegar todo enmarcado | Nada que analizar | La pantalla completa al conectar necesita una pestaña nueva y un segundo clic, y la sesión cambia de tamaño después de empezar |
| Permitir el enmarcado del mismo origen para todas las páginas | Una regla sencilla | Todas las páginas, incluidas Admin y Tokens, pasan a poder ser enmarcadas por cualquier página del origen, aunque solo el cliente lo necesita |
| Permitirlo solo para la página de cliente | Las páginas de gestión siguen sin poder enmarcarse | El cliente de cada sesión puede enmarcarse, aunque solo lo necesitan las entradas en pantalla completa |
| Permitirlo por sesión, solo para entradas con pantalla completa al conectar (elegido) | La menor exposición; desactivado salvo que un admin lo active en una entrada | Una regla más en el servidor |

**Lo que queda.** El enmarcado del mismo origen solo es un riesgo si algo distinto de rustguac puede poner una página en el origen de rustguac. Hoy nada lo hace: los archivos descargados de una sesión se guardan en disco y nunca se abren como páginas; las grabaciones las reproduce el propio script de rustguac; las sesiones web se transmiten como píxeles, no se renderizan. Un fallo de XSS ya permitiría todo lo que permite el enmarcado. El caso que hay que evitar es un **origen compartido**: si rustguac se sirve en `/` en el mismo host y puerto que otra aplicación (por ejemplo, otra aplicación en `/grafana/` detrás del mismo proxy inverso), las páginas de esa aplicación cuentan como el mismo origen. Dale a rustguac su propio nombre de host. Para descartar el enmarcado por completo, deja **Abrir en pantalla completa al conectar** desactivado en todas las entradas.

## Registro de auditoría

rustguac registra los eventos relevantes para la seguridad mediante el framework `tracing`:

- Fallos de autenticación (clave de API, token de usuario y OIDC)
- Creación, conexión y finalización de sesiones
- Eventos de conexión y desconexión de WebSocket
- Operaciones de administración (gestión de usuarios, rotación de claves)
- Direcciones IP de los clientes (resueltas a través de proxies de confianza)

Además, las operaciones con tokens de API de usuario se registran en una tabla persistente de la base de datos, `token_audit_log` (consulta [Autenticación con token de API de usuario](#user-api-token-authentication) más arriba). Esto proporciona un registro de auditoría consultable de la creación y revocación de tokens, conservado durante 90 días. Cada token registra también cuándo se usó por última vez.

## Seguridad de las sesiones

- **Tiempo de espera pendiente**: las sesiones que no reciben una conexión WebSocket en 60 segundos (configurable) se limpian automáticamente
- **Duración máxima**: las sesiones activas se finalizan tras 8 horas (configurable) para evitar sesiones abandonadas
- **Propiedad de la sesión**: los usuarios que no son admin solo pueden finalizar sus propias sesiones. Solo el usuario que creó una sesión puede hacer su primera conexión (la del propietario); los admins no pueden reclamar la sesión pendiente de otro usuario, y ven las sesiones en directo mediante tokens de control
- **Tokens para compartir**: cada sesión que se puede compartir tiene dos URL para compartir, una de solo lectura y otra con control de teclado y ratón, válidas hasta que la sesión termina. El modo de solo lectura lo impone guacd, que ignora la entrada de un participante de solo lectura

### Sesiones compartidas

Una sesión sigue en marcha mientras haya alguien conectado a ella. Cuando el propietario se va, un participante que se unió mediante un enlace para compartir o un token de control puede continuar, así que también se graba todo lo que hace quien se une:

- La conexión del propietario se graba en `<session id>.guac`, como antes.
- Quien se une con control de teclado y ratón (el enlace para compartir colaborativo o un token de control) recibe una grabación propia, `<session id>.<n>.guac`, que se escribe mientras está conectado y se numera según el orden en que se unieron los participantes. Empieza con toda la pantalla tal como estaba cuando se unió, así que se puede reproducir por sí sola. Su `.meta` nombra a quien se unió (`share link from <address>` o `shadow by <admin> from <address>`), y la lista de grabaciones lo devuelve como `joiner`. El propietario sigue siendo el `user` de la grabación.
- Quien se une solo para ver no se graba por separado: guacd ignora su entrada, así que no puede cambiar la sesión.
- La fila del historial de sesiones sigue abierta hasta que sale el último participante, y cuenta a quienes se unieron (consulta [Informes](reports.md#session-history)).

Las grabaciones de quienes se unen siguen los mismos ajustes de `[recording]` y la misma rotación que las del propietario, y nunca se eliminan por rotación mientras se están escribiendo. El **Máximo de grabaciones que conservar** de una entrada cuenta sesiones, no archivos: las grabaciones de quienes se unen a una sesión van con la del propietario, se eliminan junto con ella y nunca desplazan del recuento la grabación del propietario ni las de otras sesiones (antes de la 1.17.4 cada archivo de quien se unía contaba, así que con un límite de 1 se eliminaba la grabación del propietario, y quien tuviera un enlace de compartición y se reconectara repetidamente podía desplazar las grabaciones de otras sesiones). La rotación por entrada también omite todas las sesiones que todavía se están escribiendo. Para evitar que una sesión sobreviva a su propietario, finalízala desde **Sesiones activas** (o con `DELETE /api/sessions/:id`), lo que desconecta a todos los participantes.

## Control del portapapeles

La copia del portapapeles (servidor → cliente) y el pegado (cliente → servidor) se pueden desactivar de forma independiente en cada entrada de conexión. Para ello se usan los parámetros nativos de guacd `disable-copy` y `disable-paste`, que funcionan con todos los tipos de sesión (SSH, RDP, VNC y sesiones de navegador web).

Casos de uso:
- **Desactivar copiar**: impide que los usuarios copien datos fuera de sesiones sensibles (prevención de pérdida de datos)
- **Desactivar pegar**: impide que los usuarios peguen contenido potencialmente malicioso en sesiones remotas
- **Desactivar ambos**: aísla por completo el portapapeles entre el navegador local y la sesión remota

## Refuerzo de las sesiones web

Desde la versión 1.16, las sesiones web se ejecutan por defecto en contenedores. Cada contenedor de navegador no tiene red (su única salida es el proxy de filtrado de rustguac, que aplica a cada conexión los `allowed_domains` de la entrada y `web_allowed_networks`), se ejecuta con el uid del usuario `rustguac` con todas las capabilities eliminadas, `no-new-privileges`, una raíz de solo lectura, límites de recursos y un perfil seccomp, y se elimina con todo su contenido cuando termina la sesión (tras una desconexión, una vez transcurrido `[web] idle_timeout_mins` sin que el mismo usuario se vuelva a conectar a la misma entrada sin cambios). Consulta [Sesiones web: cómo funciona el modo contenedor](web-sessions.md#how-container-mode-works) y [Refuerzo de los contenedores](web-sessions.md#container-hardening).

Iniciar contenedores requiere acceso a Docker (el grupo `docker`), lo que equivale a ser root en la máquina de rustguac; Podman sin root como usuario `rustguac` lo evita. Consulta [Acceso a Docker y seguridad](web-sessions.md#docker-access-and-security).

El resto de esta sección describe el modo host (`[web] default_mode = "host"`, o una entrada configurada para ejecutarse en este host), en el que Chromium se ejecuta sobre Xvnc en la máquina de rustguac con estas capas:

### Política administrada de Chromium

Se instala una política administrada en `/etc/chromium/policies/managed/rustguac.json` que restringe las capacidades de Chromium. **Esta política es global**: afecta a todas las instancias de Chromium de la máquina, no solo a las sesiones de rustguac. No instales rustguac en una máquina en la que quieras usar Chromium para navegar con normalidad.

Políticas aplicadas:

| Política | Valor | Efecto |
|--------|-------|--------|
| `AllowFileSelectionDialogs` | `false` | Bloquea los diálogos de abrir/guardar archivos (impide explorar el sistema de archivos) |
| `PasswordManagerEnabled` | `false` | No ofrece guardar contraseñas (el perfil de cada sesión se descarta); las contraseñas del autorrelleno se siguen rellenando |
| `ImportSavedPasswords` | `false` | Bloquea la interfaz de importación de contraseñas (que expone un explorador de archivos) |
| `DeveloperToolsAvailability` | `0` | DevTools/CDP permitidos (necesarios para los scripts de inicio de sesión). Los usuarios no pueden abrir la interfaz de DevTools: `chrome://*` está en URLBlocklist, y `--host-rules` mantiene a todos los navegadores en modo host fuera de los puertos de DevTools (consulta [Listas de redes permitidas](#network-allowlists-ssrf-protection)). |
| `CommandLineFlagSecurityWarningsEnabled` | `false` | Oculta la barra de Chromium de "parámetro de línea de comandos no compatible", que `--host-rules` mostraría si no en todas las sesiones en modo host |
| `DownloadRestrictions` | `3` | Bloquea todas las descargas |
| `PrintingEnabled` | `false` | Desactiva la impresión |
| `EditBookmarksEnabled` | `false` | Impide editar los marcadores |
| `BrowserSignin` | `0` | Desactiva el inicio de sesión en el navegador |
| `SyncDisabled` | `true` | Desactiva Chrome Sync |
| `ExtensionInstallBlocklist` | `["*"]` | Bloquea toda instalación de extensiones |
| `URLBlocklist` | `file://*`, `chrome://*`, etc. | Bloquea los esquemas de URL peligrosos |

### Lista de dominios permitidos por entrada

Las entradas de conexión pueden especificar una lista `allowed_domains`. Cuando está definida, Chromium solo puede llegar a esos dominios (más localhost, salvo los puertos de DevTools). Todos los demás dominios se bloquean mediante el parámetro `--host-rules` de Chromium, que impide la resolución DNS de los hosts no permitidos.

Los subdominios se incluyen automáticamente: añadir `example.com` permite también `*.example.com`.

**Importante:** el campo `allowed_domains` restringe los dominios a los que puede llegar el navegador. Esto es independiente de la lista CIDR `web_allowed_networks` del servidor, que controla a qué hosts de destino se conectará rustguac al crear sesiones. Ambas pueden estar activas a la vez:

- `web_allowed_networks`: filtro CIDR del servidor aplicado al crear la sesión (controla a qué puede conectarse el servidor de rustguac)
- `allowed_domains`: restricción DNS del lado del cliente aplicada dentro de Chromium en tiempo de ejecución (controla a qué sitios puede navegar el usuario dentro de la sesión del navegador)

### Aislamiento de perfiles

Cada sesión web recibe un directorio de perfil de Chromium único (una ruta basada en un UUID dentro de `/tmp/`). El perfil se crea nuevo antes del arranque y se elimina cuando termina la sesión, o `[web] idle_timeout_mins` después de una desconexión si el usuario no se vuelve a conectar. Las credenciales guardadas en la base de datos de autocompletado solo existen durante ese tiempo.

### Sandbox

Chromium se ejecuta con su sandbox normal activado. No se usa el parámetro `--no-sandbox`. Chromium aísla sus procesos de renderizado en sus propios espacios de nombres de usuario, PID y red, y solo recurre al asistente SUID `chrome-sandbox` cuando no puede crearlos. Si ninguno de los dos puede iniciarse, Chromium se niega a ejecutarse y la sesión web falla con un error que indica la causa; nunca se ejecuta sin sandbox.

Con Docker, el perfil seccomp predeterminado bloquea estos espacios de nombres. Ejecuta el contenedor con el perfil restringido que se incluye en `contrib/docker/seccomp-chromium.json` en lugar de `seccomp=unconfined`; consulta [Sesiones web: ejecución con Docker](web-sessions.md#running-under-docker).

## Permisos de archivos

| Ruta | Modo | Propietario |
|------|------|-------|
| Directorios de unidades | 0750 (rwxr-x---) | rustguac:rustguac |
| Archivo de dispositivo LUKS | 0600 (rw-------) | rustguac:rustguac |
| Archivos de grabación | 0640 (rw-r-----) | rustguac:rustguac |
| Directorio de grabaciones | 0750 (rwxr-x---) | rustguac:rustguac |
| Clave privada TLS | 0600 (rw-------) | rustguac:rustguac |

## Protección contra inyección SQL

Todas las consultas a la base de datos usan sentencias parametrizadas mediante la macro `params!` de rusqlite. No se concatenan cadenas en las consultas SQL.

## Protección contra el recorrido de rutas

El acceso a los archivos de grabación valida los nombres de archivo para bloquear el recorrido de rutas (`/`, `\`, `..`). Las conexiones de Vault también validan los nombres de entradas y carpetas (solo caracteres alfanuméricos, guiones, guiones bajos y puntos; longitud de 1 a 64).

## Protección contra XSS

La interfaz web usa métodos de la API del DOM (`createElement`, `textContent`, `appendChild`) en lugar de `innerHTML` para el contenido proporcionado por los usuarios. Junto con la cabecera CSP, esto evita el cross-site scripting.

## Límites de tamaño del cuerpo

Los cuerpos de las solicitudes HTTP están limitados a 64 KB para evitar ataques de agotamiento de memoria.

## Límites de conexión

Una conexión que se abre y luego no envía nada, o que envía la cabecera de su petición byte a byte, se cierra tras `http_header_timeout_secs` (predeterminado 30). El mismo límite se aplica entre peticiones en una conexión HTTP/1.1 keep-alive, así que una conexión inactiva también se cierra tras ese tiempo; los navegadores y los proxies abren una nueva cuando la necesitan. Una conexión HTTP/2 (por HTTPS, o h2c desde un proxy) sin ninguna petición en curso se cierra tras el mismo tiempo; una petición cuenta como en curso hasta que se ha enviado toda su respuesta, así que los long polls y las descargas no se cortan, y una conexión que lleva una sesión WebSocket se deja abierta. El cuerpo de una petición debe llegar completo en `http_body_timeout_secs` (predeterminado 60) desde la cabecera de su petición; los cuerpos tienen como máximo 256 KB, así que eso admite enlaces de hasta unos 4 KB/s. Las descargas (cuerpos de respuesta) no tienen límite de tiempo. Una vez que una conexión es una sesión WebSocket, ya ha pasado la cabecera y el cuerpo de su petición, y ninguno de estos límites se aplica. Por HTTPS, el handshake TLS tiene su propio límite de 10 segundos. Antes de la 1.17.4 ninguno de los dos listeners tenía estos límites, así que cualquiera que pudiera llegar al puerto podía mantener conexiones abiertas, sin terminar nunca la cabecera de una petición, enviando el cuerpo de una petición con cuentagotas o dejando inactiva una conexión HTTP/2, hasta que rustguac se quedaba sin descriptores de archivo y dejaba de aceptar conexiones nuevas.

Cada conexión y el flujo de guacd de cada sesión es un descriptor de archivo. Al arrancar, rustguac eleva su límite flexible de archivos abiertos hasta el límite estricto y registra el resultado (`Open file limit`). La unidad de systemd del paquete e `install.sh` establecen `LimitNOFILE=65536`. En Docker, el límite estricto es el que el daemon da a los contenedores; establece uno explícitamente con `--ulimit nofile=65536:65536` (Compose: `ulimits: { nofile: 65536 }`).

Detrás de un proxy inverso que reutiliza las conexiones upstream (nginx `keepalive` en un bloque `upstream`, reutilización de conexiones de HAProxy), mantén el tiempo de inactividad del proxy para las conexiones upstream por debajo de `http_header_timeout_secs`, o el proxy puede enviar una petición por una conexión que rustguac acaba de cerrar.

## Compatibilidad con proxies de confianza

Cuando `trusted_proxies` está configurado, rustguac extrae la IP real del cliente de la cabecera `X-Forwarded-For` en las conexiones que proceden de rangos CIDR de proxies de confianza. Así se garantiza que las listas de IP permitidas, la limitación de tasa y el registro de auditoría funcionen correctamente detrás de proxies inversos.

La cabecera se lee desde la derecha, saltando las direcciones que son a su vez proxies de confianza. La entrada situada más a la izquierda nunca se considera de confianza por sí sola, porque un proxy que añade datos a una cabecera entrante transmite lo que el cliente haya puesto en ella.

```toml
trusted_proxies = ["127.0.0.1/32"]
```

## Gestión de credenciales

- **Credenciales de Vault**: las entradas de conexión se leen desde Vault en el servidor. Las contraseñas de conexión y las claves privadas nunca se envían al navegador.
- **Credenciales del túnel SSH**: las contraseñas y claves privadas de los hosts de salto se almacenan en Vault junto con la entrada de conexión. Se leen en el servidor al establecer la cadena de túneles y nunca se envían al navegador. En las conexiones ad hoc, las credenciales de los hosts de salto se proporcionan en la solicitud y solo existen en memoria durante la creación del túnel.
- **Claves de API**: solo se almacena el hash SHA-256. La clave en texto plano se muestra una vez, al crearla, y no se puede recuperar.
- **Tokens de API de usuario**: el mismo almacenamiento como hash SHA-256 que las claves de API de admin. El prefijo `rgu_` permite el escaneo de secretos. El texto plano solo se muestra una vez, al crearlo.
- **Secreto de cliente OIDC**: se puede proporcionar mediante la variable de entorno `OIDC_CLIENT_SECRET` en lugar del archivo de configuración.
- **Clave de cifrado LUKS**: se almacena en Vault y se pasa a cryptsetup por stdin (nunca en la línea de comandos ni en disco).
- **Claves SSH efímeras**: la clave privada solo existe en memoria durante el handshake con guacd. Nunca se guarda en disco ni la devuelve la API.
