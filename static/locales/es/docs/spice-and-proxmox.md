---
source_sha256: dee2de9a10343a54eea49ce1cc8eb99d26b99006408440471cc6a628f6900fe1
---

# Sesiones SPICE y Proxmox VE

rustguac tiene dos tipos de sesión basados en el protocolo de escritorio remoto SPICE:

- **SPICE** (`spice`) se conecta directamente a un servidor SPICE, como la consola de una VM de libvirt/QEMU. Le indicas un host, un puerto y, opcionalmente, una contraseña, además de los ajustes de TLS, CA, sujeto del certificado y proxy SPICE.
- **Consola de Proxmox VE** (`proxmox`) abre la consola de una VM de Proxmox VE. Le indicas la URL de la API de PVE, un ID de VM y un token de API. Al conectar, rustguac pide a la API de Proxmox un ticket SPICE de un solo uso y se conecta con él. El token de API es el único secreto que se almacena.

Ambos tipos pasan por el plugin SPICE de guacd, por lo que el navegador no necesita ningún cliente ni plugin SPICE.

Para las VM de Proxmox VE, usa el tipo Consola de Proxmox VE en lugar de SPICE sin más. Los tickets SPICE de Proxmox son de un solo uso y caducan a los 30 segundos aproximadamente, así que una contraseña guardada en una entrada SPICE no puede funcionar. El tipo Proxmox obtiene un ticket nuevo en cada conexión.

## Requisitos

### guacd con compatibilidad con SPICE

SPICE necesita el plugin SPICE de guacd, `libguac-client-spice`. guacamole-server upstream aún no lo incluye. rustguac lo añade con su propio parche `008-spice-protocol.patch`, que incorpora el pull request de upstream [apache/guacamole-server#688](https://github.com/apache/guacamole-server/pull/688) (GUACAMOLE-261). Compilarlo requiere `libspice-client-glib-2.0-dev`, y guacd debe configurarse `--with-spice`. Ejecutarlo requiere `libspice-client-glib-2.0-8`. Consulta [Parches de guacamole-server](installation.md#guacamole-server-patches).

| Método de instalación | SPICE en el guacd incluido |
|----------------|----------------------------|
| Paquete Debian (`.deb`) | Sí, desde la **v1.12.0**. Los paquetes de la v1.9.0 a la v1.11.0 se compilaron sin SPICE. |
| Imagen de Docker | Sí, desde la **v1.9.8**. Las imágenes de la v1.9.0 a la v1.9.7 compilaban el plugin pero no incluían la biblioteca de ejecución con la que se enlaza ([#195](https://github.com/sol1/rustguac/issues/195)). |
| `install.sh` (bare metal, Debian 13) | Sí. Instala `libspice-client-glib-2.0-dev` y compila guacd `--with-spice`. |
| RPM (`build-rpm.sh`) | No está garantizado. La compilación RPM no pasa `--with-spice` y no ejecuta la comprobación de plugins. |

El `configure` de guacd omite sin avisar un protocolo cuya biblioteca falta, incluso cuando lo pides con `--with-spice`. Así es como desapareció el plugin SPICE de las compilaciones `.deb` mencionadas arriba. Las compilaciones de Docker, `.deb` e `install.sh` ejecutan ahora `scripts/check-guacd-plugins.sh` después de `make install`, y la compilación falla si falta el plugin rdp, ssh, vnc o spice, o `guacenc`.

Para comprobar una instalación existente:

```bash
ls /opt/rustguac/lib/libguac-client-spice.so*
ldd /opt/rustguac/lib/libguac-client-spice.so.0 | grep "not found"
```

El primer comando debería mostrar el plugin, y el segundo no debería imprimir nada. Si una conexión SPICE o Proxmox falla y guacd registra `Support for protocol "spice" is not installed`, guacd no tiene un plugin SPICE que funcione. Actualiza a una versión que lo incluya (consulta la tabla anterior).

### Acceso de red

| Desde | Hacia | Usado por |
|------|----|---------|
| guacd | `hostname` y puerto (o puerto TLS) del servidor SPICE | SPICE |
| rustguac | API de PVE, normalmente `https://<node>:8006` | Proxmox VE |
| guacd | El proxy SPICE que devuelve Proxmox, normalmente `http://<node>:3128` | Proxmox VE |

rustguac y guacd se ejecutan en el mismo host, o en el mismo contenedor. rustguac también resuelve por sí mismo el `hostname` de SPICE, para la comprobación de la [lista de redes permitidas](#network-allowlists). Que el puerto 8006 funcione no basta para Proxmox: la consola en sí pasa por el proxy SPICE en el puerto 3128 ([#218](https://github.com/sol1/rustguac/issues/218)).

### Vault (para las entradas de Conexiones)

Las entradas de Conexiones, incluido el token de API de Proxmox, se almacenan en Vault u OpenBao (consulta [Conexiones con Vault / OpenBao](integrations.md#vault--openbao-connections)). Sin Vault, puedes crear igualmente ambos tipos de sesión ad hoc mediante la [API](#ad-hoc-sessions-via-the-api).

## Entradas SPICE

Los admins crean las entradas en el editor de Conexiones: elige **Nueva entrada** y establece **Tipo** en **SPICE**.

| Campo | Campo de la entrada | Descripción |
|-------|-------------|-------------|
| Nombre de host | `hostname` | Nombre de host o IP del servidor SPICE (obligatorio) |
| Puerto | `port` | Puerto SPICE (predeterminado 5900) |
| Contraseña | `password` | Contraseña / ticket SPICE. Se almacena en Vault y nunca se devuelve al navegador. |
| Profundidad de color | `color_depth` | 8, 16, 24 o 32 bits. Predeterminado: 24 bits. |
| Conectar usando TLS | `spice_tls` | Conectar por TLS. Consulta [TLS de SPICE](#spice-tls). |
| Puerto TLS | `spice_tls_port` | El puerto TLS del servidor, cuando es distinto de Puerto |
| Ignorar el certificado | `ignore_cert` | Aceptar cualquier certificado TLS (inseguro) |
| Certificado de CA | `spice_ca_cert` | Certificado de CA en PEM para verificar el certificado TLS del servidor (opcional) |
| Sujeto del certificado | `spice_cert_subject` | Sujeto esperado del certificado TLS, p. ej. `OU=..., CN=...` (opcional) |
| Proxy | `spice_proxy` | URL del proxy SPICE, p. ej. `http://proxy.example.com:3128` (opcional). Solo entradas y admins: se ignora en las sesiones ad hoc de usuarios que no son admin. Un proxy `http://` se pasa a guacd como la dirección a la que resuelve. |
| Pedir credenciales al conectar | `prompt_credentials` | Pedir las credenciales al conectar en lugar de usar las almacenadas |

Una entrada SPICE sin contraseña almacenada también las pide al conectar: su botón muestra **Iniciar sesión...** en lugar de **Conectar**. Las credenciales introducidas se usan solo para esa sesión y nunca se almacenan (consulta [Solicitud de credenciales](integrations.md#credential-prompting)).

El editor no tiene un campo Monitores para las entradas SPICE. Para dar a una entrada SPICE más de un monitor, establece `max_monitors` mediante la [API de entradas](api.md#post-apiaddressbookfoldersscopefolderentries-admin) (consulta [Varios monitores](#multi-monitor)). Si después guardas la entrada en el editor, se vuelve a eliminar `max_monitors`, así que establécelo al final.

## Entradas de consola de Proxmox VE

Establece **Tipo** en **Consola de Proxmox VE**.

| Campo | Campo de la entrada | Descripción |
|-------|-------------|-------------|
| URL de la API de PVE | `proxmox_url` | URL base de la API de PVE, con esquema y puerto, p. ej. `https://pve.example.internal:8006` (obligatorio). Solo esquema, host y puerto: se rechaza una URL con ruta, consulta o nombre de usuario. |
| Nodo | `proxmox_node` | Nodo del clúster que aloja la VM. Opcional: déjalo en blanco para [detectarlo automáticamente](#node-auto-detection). |
| ID de la VM | `proxmox_vmid` | ID de la VM QEMU cuya consola se abre (obligatorio) |
| ID del token | `proxmox_token_id` | ID del token de API, `user@realm!tokenid`, p. ej. `rustguac@pve!rustguac` |
| Secreto del token | `proxmox_token_secret` | Secreto del token de API (la parte UUID), p. ej. `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`. Solo escritura: consulta [Cómo se almacena el token](#how-the-token-is-stored). |
| Profundidad de color | `color_depth` | 8, 16, 24 o 32 bits. Predeterminado: 24 bits. |
| Monitores | `max_monitors` | De 1 a 4 en el editor. El invitado debe admitir más de una pantalla (head) SPICE. Consulta [Varios monitores](#multi-monitor). |
| Verificar el certificado TLS del clúster PVE | `proxmox_verify_tls` | Activado por defecto (una entrada sin el campo verifica). Consulta [Verificación TLS para Proxmox](#tls-verification-for-proxmox). |

En la lista de entradas, la columna Host muestra la URL de la API y el ID de la VM (`https://pve.example.internal:8006 · VM 100`). La columna Usuario muestra el ID del token. Las entradas de Proxmox nunca piden credenciales: el token es todo lo que necesitan.

## Ajustes comunes de las entradas

Estas secciones del editor se aplican a ambos tipos:

- **Portapapeles**: *Desactivar copiar del portapapeles* y *Desactivar pegar* se pasan al plugin SPICE de guacd como `disable-copy` / `disable-paste` (consulta [Control del portapapeles](security.md#clipboard-control)).
- **Configuración de grabación**: rustguac graba las sesiones SPICE y Proxmox igual que cualquier otra sesión, en formato Guacamole, y la sustitución de ajustes por entrada funciona igual. La grabación del registro de terminal es solo para SSH.
- **Túnel SSH / hosts de salto**: consulta [Túneles SSH y hosts de salto](#ssh-tunnels-and-jump-hosts).

El editor no muestra los ajustes de transferencia de archivos, Wake-on-LAN, RemoteApp ni rendimiento de vídeo para estos tipos. El audio no está activado en las sesiones SPICE: rustguac siempre envía a guacd `enable-audio=false`.

## El token de API de Proxmox

### Formato y privilegios

Un token de API de Proxmox tiene dos partes:

- **ID del token**: `user@realm!tokenid`, por ejemplo `rustguac@pve!rustguac`. Esta parte no es secreta, y rustguac la muestra en la lista de Conexiones.
- **Secreto del token**: un UUID como `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`.

rustguac las une en `user@realm!tokenid=secret` y las envía en cada solicitud a la API de PVE como una cabecera `Authorization: PVEAPIToken=...`.

En la VM de destino, el token necesita:

| Privilegio | Necesario para |
|-----------|------------|
| `VM.Console` | Abrir la consola (la llamada `spiceproxy`) |
| `VM.Audit` | La [detección automática del nodo](#node-auto-detection), cuando Nodo se deja en blanco |

Si el secreto está vacío, rustguac trata el ID del token como la cadena `id=secret` completa. La API acepta esa forma, pero no la uses en una entrada de Conexiones: el ID del token se muestra en la lista de Conexiones y se devuelve al navegador, así que un secreto puesto ahí quedaría expuesto. Usa los dos campos.

### Cómo se almacena el token

- El token se guarda con el resto de la entrada en Vault, por ejemplo en `rustguac/shared/<folder>/<entry>` (consulta [Estructura de rutas de KV v2](integrations.md#kv-v2-path-structure)).
- El secreto es **de solo escritura**. Ningún endpoint de lectura lo devuelve. En su lugar, las entradas incluyen un booleano `has_proxmox_token_secret`, y el editor muestra *(déjalo en blanco para conservar el actual)* en el campo Secreto del token.
- Guardar en el editor con el campo del secreto en blanco conserva el secreto almacenado. Las actualizaciones por la API que omiten `proxmox_token_secret` también lo conservan (consulta [`PUT .../entries/:entry`](api.md#put-apiaddressbookfoldersscopefolderentriesentry-admin)).
- Mover o clonar una entrada se hace en el servidor a partir de la entrada almacenada, por lo que el secreto del token se mantiene con ella (desde la v1.10.3).
- El ticket SPICE nunca se almacena. rustguac obtiene uno nuevo en cada conexión.

### Detección automática del nodo

La API de consola es por nodo (`/nodes/{node}/qemu/{vmid}/spiceproxy`). Si **Nodo** está en blanco, rustguac llama primero a `GET /api2/json/cluster/resources?type=vm` y toma el `node` de la VM con ese ID. Es la misma búsqueda que hace la interfaz web de Proxmox. Así puedes apuntar **URL de la API de PVE** a cualquier nodo del clúster e indicar solo el ID de la VM, y la consola se sigue abriendo después de que la VM migre a otro nodo.

Si la búsqueda no encuentra la VM, la conexión falla con `VM <id> not found in the cluster (check the VM id, or that the token can see it)`. Esto significa que el ID de la VM es incorrecto o que el token no tiene `VM.Audit` sobre la VM.

### El ticket SPICE de un solo uso y el flujo del proxy

Cada conexión ejecuta esta secuencia:

```text
Browser
    |
    | 1. Connect (Connections entry, or POST /api/sessions)
    v
rustguac ---- 2. GET /api2/json/cluster/resources?type=vm ----------> PVE API (:8006)
    |            (only when Node is blank: VM ID -> node)
    |
    |    ---- 3. POST /api2/json/nodes/{node}/qemu/{vmid}/spiceproxy --> PVE API
    |    <--- host, proxy, tls-port, password (one-time ticket),
    |         ca, host-subject
    |
    | 4. Guacamole protocol: SPICE connect args,
    |    ticket as the SPICE password
    v
guacd (SPICE plugin)
    |
    | 5. Through the SPICE proxy (HTTP CONNECT), then SPICE over TLS
    v
SPICE proxy (http://<node>:3128) ---> VM console (tls-port)
```

1. rustguac lee la entrada y su token desde Vault (o los toma de una solicitud ad hoc).
2. Si Nodo está en blanco, rustguac lo busca a partir del ID de la VM.
3. rustguac llama al endpoint `spiceproxy`. La respuesta contiene:
   - `host`: un token de enrutamiento opaco (`pvespiceproxy:...`) que el proxy SPICE usa para encontrar la VM
   - `proxy`: la URL del proxy a través del cual conectarse
   - `tls-port`: el puerto TLS que hay que usar
   - `password`: el ticket de un solo uso
   - `ca`: la CA del clúster
   - `host-subject`: el sujeto esperado del certificado
4. rustguac se los pasa a guacd de inmediato, en la misma solicitud. El ticket es válido unos 30 segundos y solo se puede usar una vez. rustguac nunca registra el token ni el ticket. Cuando una llamada a Proxmox falla, el error indica el estado HTTP y una pista, y el propio mensaje de Proxmox va solo al registro de rustguac; solo una respuesta correcta lleva un ticket, y ese nunca se incluye en un error ni en el registro.
5. guacd se conecta al proxy SPICE, que reenvía la conexión a la consola de la VM. SPICE en Proxmox es solo TLS, así que rustguac envía a guacd únicamente el puerto TLS.

La URL del proxy es la que devuelva Proxmox, y Proxmox da el **nombre** del nodo, no la dirección que usaste en `proxmox_url` (por ejemplo `http://pve.example.internal:3128`). rustguac no envía un valor `proxy` propio, así que Proxmox elige el proxy por sí mismo, por defecto el nodo que atendió la solicitud a la API. Salvo que uses hosts de salto, la máquina que ejecuta rustguac y guacd debe poder resolver ese nombre y llegar a él en el puerto 3128.

La lista Sesiones activas muestra el nombre de host de una sesión de Proxmox como el token de enrutamiento de Proxmox (`pvespiceproxy:...`), no como el nombre del nodo.

## TLS de SPICE

### Entradas SPICE directas

| Ajuste | Efecto |
|---------|--------|
| **Conectar usando TLS** desactivado | SPICE sin cifrar a `hostname:port`. |
| **Conectar usando TLS** activado | rustguac envía a guacd solo el puerto TLS y ningún puerto sin cifrar, así que la conexión es solo TLS. **Puerto TLS** es el puerto TLS del servidor. Si está en blanco, la conexión TLS usa **Puerto**. |
| **Certificado de CA** | CA en PEM usada para verificar el certificado del servidor, para servidores cuyo certificado no está firmado por una CA pública (p. ej. la CA de un clúster de libvirt o de Proxmox). |
| **Sujeto del certificado** | Fija el sujeto esperado del certificado, p. ej. `OU=PVE Cluster Node,CN=pve.example.internal`. Cuando está definido, guacd comprueba el sujeto del certificado en lugar del nombre de host. |
| **Ignorar el certificado** | Desactiva la verificación del certificado. Solo para pruebas, o para pantallas autofirmadas que no puedas verificar de otra forma. |
| **Proxy** | guacd se conecta a través de este proxy SPICE, p. ej. `http://proxy.example.com:3128`. |

### Verificación TLS para Proxmox

En las entradas de Proxmox, un único ajuste, **Verificar el certificado TLS del clúster PVE** (`proxmox_verify_tls`), controla ambas conexiones TLS. Está activado salvo que la entrada (o una solicitud a la API) lo ponga a `false`:

| | Activado (predeterminado) | Desactivado |
|-|--------------|-----|
| API de PVE (`proxmox_url`) | Verificado contra el almacén de confianza del sistema de la máquina (o contenedor) en la que se ejecuta rustguac, más `[proxmox] ca_file`, o aceptado por una huella fijada en `[proxmox] tls_fingerprints` | Certificado no verificado |
| Consola SPICE | Verificado contra la CA del clúster (`ca`) y fijado al sujeto del certificado (`host-subject`), ambos de la respuesta de `spiceproxy` | Certificado no verificado |

Con la verificación desactivada, el token de API y el ticket de consola van a quien responda en la dirección de la API, así que cualquiera en la ruta de red entre rustguac y el clúster puede recoger el token. rustguac registra una advertencia por cada sesión que se ejecuta con ella desactivada.

Proxmox incluye una CA de clúster autofirmada. Si la API de PVE no tiene un certificado de una CA en la que el host de rustguac ya confíe, añade una línea a `config.toml` (consulta la [sección `[proxmox]`](configuration.md#proxmox-section)) y reinicia rustguac:

```toml
[proxmox]
# O bien confía en la CA del clúster (copia /etc/pve/pve-root-ca.pem de cualquier nodo):
ca_file = "/etc/rustguac/pve-root-ca.pem"
# o bien fija el propio certificado de la API (una huella por URL de nodo):
tls_fingerprints = ["AB:CD:...:EF"]
```

Con `ca_file`, el certificado de la API debe llevar el nombre o la dirección que se usa en `proxmox_url`. Los certificados de nodo del propio Proxmox llevan el nombre del nodo, su FQDN y sus direcciones. Una huella fijada se acepta sean cuales sean los nombres o el emisor del certificado; la encontrarás en el nodo en **System > Certificates**, o con `openssl x509 -in /etc/pve/local/pve-ssl.pem -noout -fingerprint -sha256` en el nodo (usa `pveproxy-ssl.pem` si hay un certificado personalizado instalado). Cuando rustguac rechaza un certificado, el error indica la huella de ese certificado y estos ajustes; compara la huella con la del nodo antes de fijarla.

#### Actualizar desde la 1.17.3 o anteriores

Antes, la verificación estaba desactivada por defecto. Ahora está activada en todas las sesiones de Proxmox cuya entrada o solicitud no diga lo contrario:

- Las entradas guardadas en el editor de Conexiones con la casilla desmarcada almacenan `proxmox_verify_tls: false`, así que siguen conectándose sin verificación, con una advertencia en el log. Marca la casilla cuando el clúster sea de confianza.
- Las entradas creadas a través de la API sin el campo, y las sesiones ad hoc de la API sin él, ahora verifican. Contra un clúster autofirmado fallan con `Proxmox node lookup failed: PVE API TLS: the certificate could not be verified ...` (o `Proxmox SPICE broker failed: ...`) hasta que se define `[proxmox] ca_file` o `tls_fingerprints`.

## Túneles SSH y hosts de salto

Ambos tipos de sesión pueden pasar por una cadena de hosts de salto SSH. Configura la cadena en **Túnel SSH / hosts de salto** en el editor de entradas, o con `jump_hosts` en una solicitud a la API. Cómo funciona la cadena, y las credenciales por salto, se explican en [Túnel SSH / hosts de salto multisalto](integrations.md#ssh-tunnel--multi-hop-jump-hosts).

**SPICE.** El túnel reenvía al servidor SPICE. Con TLS activado reenvía al puerto TLS (o a Puerto cuando Puerto TLS está en blanco); si no, al puerto sin cifrar. guacd se conecta entonces al extremo local del túnel en `127.0.0.2`. El servidor presenta el mismo certificado en ambos casos, así que una comprobación de **Sujeto del certificado** sigue pasando a través del túnel. Sin un sujeto, guacd comprueba el certificado contra el nombre de host al que se conecta, `127.0.0.2`, con el que el certificado no coincidirá. En las entradas TLS con túnel, define **Sujeto del certificado**.

**Proxmox VE.** rustguac construye los túneles por sí mismo, dos a través de la misma cadena:

1. **La API de PVE.** rustguac llama a `cluster/resources` y `spiceproxy` a través de un túnel hacia el host y el puerto de la API (8006 cuando la URL no tiene puerto). Las llamadas siguen nombrando el host de la API, así que el certificado se verifica igual que en una conexión directa (con **Verificar** activado, que es lo predeterminado).
2. **El proxy SPICE.** rustguac crea un túnel hacia el host y el puerto del proxy que devuelve Proxmox (3128 cuando no tiene puerto) y apunta guacd al extremo local. La conexión TLS de SPICE va dentro del túnel CONNECT del proxy. Por tanto, con **Verificar** activado, el certificado de la consola se sigue comprobando contra la CA y el sujeto del clúster.

A través de hosts de salto, el último bastión resuelve el nombre del nodo del proxy, así que solo el bastión necesita resolverlo, no el host de rustguac. Los fallos del túnel se notifican como `Proxmox API tunnel failed: ...` o `Proxmox SPICE proxy tunnel failed: ...`.

## Listas de redes permitidas

Los destinos SPICE y Proxmox se comprueban contra `vnc_allowed_networks` (consulta [Listas de redes permitidas](security.md#network-allowlists-ssrf-protection) y [Listas de conexiones permitidas](configuration.md#connection-allowlists)). Como las demás listas permitidas, por defecto solo incluye localhost:

```toml
# Clave de nivel superior: ponla antes de cualquier cabecera [section]
vnc_allowed_networks = ["127.0.0.0/8", "::1/128", "192.0.2.0/24"]
```

Lo que se comprueba depende de quién crea la sesión:

| Destino | Entrada de Conexiones, o admin | Sesión ad hoc de un usuario que no es admin |
|--------|-----------------------------|---------------------------------|
| `hostname` de SPICE (sin hosts de salto) | `vnc_allowed_networks` | `vnc_allowed_networks` |
| Host de `proxmox_url` de Proxmox | No se comprueba | `vnc_allowed_networks` |
| Proxy SPICE devuelto por Proxmox | No se comprueba | `vnc_allowed_networks` |
| Primer host de salto | No se comprueba | `ssh_allowed_networks` |
| Cualquier cosa detrás de un host de salto | No se comprueba (lo resuelve el bastión) | No se comprueba (lo resuelve el bastión) |

Los clústeres de Proxmox de las entradas, y de las sesiones creadas por admins, no se comprueban contra la lista permitida, porque los clústeres suelen estar fuera de las redes de destino; aun así no pueden ser la propia dirección de rustguac, `127.0.0.2`. Para quienes no son admin, rustguac comprueba la URL de la API de Proxmox y el proxy SPICE porque llama él mismo a la API, y guacd se conecta después al proxy que indique la API. Todas las direcciones a las que resuelve el host de la API deben estar dentro de `vnc_allowed_networks`. Un destino de Proxmox rechazado falla con un error que empieza por `Proxmox API: host ...` o `Proxmox SPICE proxy: host ...` y termina en `not in the allowed network list` (consulta [Sesiones ad hoc de usuarios que no son admin](security.md#ad-hoc-sessions-from-non-admins)).

rustguac resuelve el host de la API una vez y hace sus llamadas a la API a esa dirección, conservando el nombre para TLS. No sigue redirecciones de la API y no usa para estas llamadas un `HTTP_PROXY` / `HTTPS_PROXY` de su entorno. Cuando la API rechaza una llamada, el error indica el código de estado HTTP y una pista (para 401 y 403); el motivo que da PVE va al log de rustguac, no a quien pidió la sesión.

A guacd se le da la dirección que superó la comprobación, nunca un nombre que volvería a resolver: siempre para el proxy SPICE, y para un `hostname` SPICE como se describe en [Listas de redes permitidas](security.md#network-allowlists-ssrf-protection). Para una sesión ad hoc de alguien que no es admin, eso significa que un certificado de servidor SPICE emitido para un nombre necesita **Sujeto del certificado** (o **Ignorar el certificado**).

## Sesiones ad hoc mediante la API

Las sesiones SPICE y Proxmox ad hoc se crean con [`POST /api/sessions`](api.md#post-apisessions), que requiere el rol **poweruser** o superior. El formulario de la página **Sesiones** y los enlaces de conexión rápida (`GET /api/connect`) solo ofrecen SSH, RDP, VNC y web (además de VDI en la página Sesiones). Ninguno de los dos puede iniciar una sesión SPICE o Proxmox.

### SPICE

```bash
curl -X POST https://rustguac.example.com/api/sessions \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "session_type": "spice",
    "hostname": "192.0.2.20",
    "port": 5900,
    "password": "xxxxxxxx"
  }'
```

Con TLS, un sujeto fijado y un proxy SPICE:

```json
{
  "session_type": "spice",
  "hostname": "192.0.2.20",
  "password": "xxxxxxxx",
  "spice_tls": true,
  "spice_tls_port": 5901,
  "spice_cert_subject": "CN=spice.example.com",
  "spice_proxy": "http://192.0.2.5:3128"
}
```

### Proxmox VE

```bash
curl -X POST https://rustguac.example.com/api/sessions \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "session_type": "proxmox",
    "proxmox_url": "https://pve.example.internal:8006",
    "proxmox_vmid": 100,
    "proxmox_token_id": "rustguac@pve!rustguac",
    "proxmox_token_secret": "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
  }'
```

`proxmox_node` se omite, así que rustguac detecta el nodo automáticamente. El certificado de la API se verifica (consulta [Verificación TLS para Proxmox](#tls-verification-for-proxmox)). La misma solicitud a través de un bastión:

```json
{
  "session_type": "proxmox",
  "proxmox_url": "https://pve.example.internal:8006",
  "proxmox_vmid": 100,
  "proxmox_token_id": "rustguac@pve!rustguac",
  "proxmox_token_secret": "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
  "jump_hosts": [
    {
      "hostname": "bastion.example.com",
      "port": 22,
      "username": "jump-user",
      "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n...\n-----END OPENSSH PRIVATE KEY-----\n"
    }
  ]
}
```

Las listas completas de campos están en [`POST /api/sessions`](api.md#post-apisessions). La respuesta contiene `client_url` y `ws_url`, como en cualquier otra sesión. rustguac obtiene el ticket de Proxmox mientras crea la sesión, así que abre la sesión sin demora. Para entregar una sesión a un navegador sin un inicio de sesión OIDC, consulta [Integración headless con la API](api.md#headless-api-integration).

Para gestionar entradas mediante la API, usa [`POST /api/addressbook/folders/:scope/:folder/entries`](api.md#post-apiaddressbookfoldersscopefolderentries-admin) con `"type": "spice"` o `"type": "proxmox"` y los mismos campos `spice_*` / `proxmox_*`.

## Varios monitores

Las sesiones SPICE y Proxmox pueden abarcar más de un monitor. `max_monitors` es el número total de monitores (predeterminado 1). A guacd se le indica `secondary-monitors = max_monitors - 1`. Establécelo con el campo **Monitores** en las entradas de Proxmox (de 1 a 4), o con `max_monitors` en una solicitud de entrada o de sesión.

El invitado debe presentar más de una pantalla (head). Un invitado Windows presenta cada pantalla como un dispositivo QXL independiente; un invitado Linux usa un único dispositivo QXL con varias pantallas. En el cliente, el panel Controles muestra los monitores. Cada monitor adicional se abre en su propia ventana del navegador, así que permite las ventanas emergentes para el sitio de rustguac. Arrastra cada ventana a una pantalla física y pulsa F11 para ponerla en pantalla completa.

## Solución de problemas

La API devuelve los fallos como `400` con `{"error": "validation error: ..."}`. El registro de rustguac contiene el mismo mensaje, bajo `Session creation failed`.

**guacd registra `Support for protocol "spice" is not installed`:**
- guacd no tiene un plugin SPICE que funcione. Esto afectó a las imágenes de Docker de la v1.9.0 a la v1.9.7 ([#195](https://github.com/sol1/rustguac/issues/195)) y a los paquetes `.deb` de la v1.9.0 a la v1.11.0. Actualiza y compruébalo con los comandos de [Requisitos](#guacd-with-spice-support).
- Para tu propia compilación de guacd, instala `libspice-client-glib-2.0-dev` y configura `--with-spice`. Sin la biblioteca, `configure` omite SPICE sin dar ningún error.

**Una conexión de Proxmox se queda colgada, aunque el nombre del nodo se detectó automáticamente:**
- Que la detección automática funcione solo demuestra que el puerto 8006 (la API) es accesible. La consola también necesita el proxy SPICE en el puerto 3128 del nodo que devuelve Proxmox ([#218](https://github.com/sol1/rustguac/issues/218)). Comprueba que la máquina que ejecuta guacd puede llegar a él.
- Comprueba el valor `proxy=` en la línea del registro de rustguac `Creating Proxmox VE SPICE console session`. Es un **nombre** de nodo (p. ej. `http://pve.example.internal:3128`) incluso cuando `proxmox_url` usa una dirección IP, porque eso es lo que devuelve la API de Proxmox. Asegúrate de que ese nombre se resuelve desde el host de rustguac (o desde dentro del contenedor con Docker). El DNS es la solución fiable. También puedes enrutar a través de un [host de salto](#ssh-tunnels-and-jump-hosts) que pueda resolver el nombre.

**`Proxmox node lookup failed: ...`:**
- `VM <id> not found in the cluster (check the VM id, or that the token can see it)`: el ID de la VM es incorrecto o el token no tiene `VM.Audit` sobre la VM.
- `PVE spiceproxy returned HTTP 401` (u otro código de estado) durante la búsqueda: el mensaje procede del mismo tipo de error que la llamada de consola, así que puede mencionar `spiceproxy` aunque la llamada que falló fuera `cluster/resources`. Comprueba el ID y el secreto del token.

**`Proxmox SPICE broker failed: PVE spiceproxy returned HTTP <code>: <hint>`:**
- La llamada `spiceproxy` falló. El error indica el código de estado, con una pista para 401 (token) y 403 (privilegios). La propia explicación de Proxmox (un nodo incorrecto, una VM que no está en ejecución, una pantalla no configurada como SPICE, la falta del privilegio `VM.Console`) está en el log de rustguac como `Proxmox VE API call refused`; no se devuelve a quien llama, ya que la respuesta podría venir de cualquier servicio en esa dirección.
- Si estableces **Nodo** a mano, debe coincidir con el nodo que aloja la VM. Déjalo en blanco para detectarlo automáticamente.

**`PVE API TLS: the certificate could not be verified ...`:**
- **Verificar el certificado TLS del clúster PVE** está activado (lo predeterminado) y rustguac no confía en el certificado de la API. Define `[proxmox] ca_file` o `tls_fingerprints` en `config.toml` y reinicia rustguac; el error indica la huella SHA-256 del certificado. Consulta [Verificación TLS para Proxmox](#tls-verification-for-proxmox).

**`PVE API transport error: ...`:**
- rustguac no pudo conectarse a la API de PVE. Las causas posibles son un host o puerto incorrectos, un cortafuegos o un tiempo de espera agotado (10 segundos para conectar, 15 segundos en total).

**`PVE spiceproxy response parse error: ...`:**
- La API respondió, pero sin los campos esperados `host`, `proxy`, `tls-port` o `password`.

**`Proxmox sessions require proxmox_url` / `Proxmox sessions require proxmox_vmid` / `hostname is required for SPICE sessions`:**
- Falta un campo obligatorio en la entrada o en la solicitud.

**`Proxmox API: ...` / `Proxmox SPICE proxy: ...` / `jump host: ...` con `not in the allowed network list`:**
- Una lista permitida rechazó la sesión ad hoc de un usuario que no es admin. Consulta [Listas de redes permitidas](#network-allowlists).

**`host ...` terminado en `not in the allowed network list` para una entrada SPICE:**
- Añade la red del servidor SPICE a `vnc_allowed_networks`. Es una clave de nivel superior, así que ponla antes de cualquier cabecera `[section]`, o se ignorará.

**El enlace de conexión rápida de una entrada SPICE o Proxmox falla con `Unknown session type: ...`:**
- `GET /api/connect` solo admite entradas SSH, RDP, VNC y web. Una entrada de Proxmox no tiene contraseña, así que el enlace puede mostrar primero un formulario de credenciales. Abre estas entradas desde la página Conexiones, o con [`POST .../entries/:entry/connect`](api.md#post-apiaddressbookfoldersscopefolderentriesentryconnect).
