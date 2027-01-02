---
source_sha256: 971f54749f0b45307a7ebd5e07282c0600072408ca1a0bb1820b4fc9103ca396
---

# Integraciones

## OIDC Single Sign-On

rustguac admite OpenID Connect para la autenticación de usuarios. Funciona con cualquier proveedor OIDC: Authentik, Keycloak, Okta, Azure AD, Google, etc.

### Configuración inicial

1. **Registra una aplicación** en tu proveedor OIDC
2. Establece la URI de redirección en `https://your-host/auth/callback`
3. Anota el ID de cliente y el secreto de cliente
4. Añade la sección `[oidc]` a tu configuración:

```toml
[oidc]
issuer_url = "https://authentik.example.com/application/o/rustguac/"
client_id = "your-client-id"
client_secret = "your-client-secret"
redirect_uri = "https://your-host/auth/callback"
default_role = "operator"
groups_claim = "groups"
extra_scopes = ["groups"]
```

### Secreto de cliente

El `client_secret` puede proporcionarse mediante la variable de entorno `OIDC_CLIENT_SECRET`, que tiene prioridad sobre el archivo de configuración. Es lo recomendado en producción:

```bash
# Para systemd
echo 'OIDC_CLIENT_SECRET=your-secret' >> /opt/rustguac/env
chmod 600 /opt/rustguac/env
```

### Grupos OIDC

rustguac extrae la pertenencia a grupos del token de ID de OIDC. El nombre del claim es configurable (por defecto: `groups`). Los grupos se usan para:

- **Asignación automática de roles** mediante asignaciones de grupo a rol (consulta [Roles y control de acceso](roles-and-access-control.md))
- **Acceso a carpetas de conexiones**: las carpetas pueden restringirse a grupos OIDC concretos

Si tu proveedor requiere scopes adicionales para incluir los grupos en el token, añádelos a `extra_scopes`:

```toml
extra_scopes = ["groups"]
```

### Flujo de inicio de sesión

1. El usuario hace clic en "Iniciar sesión con SSO" en la interfaz web, o se le redirige automáticamente
   cuando `[oidc] auto_login = true`
2. Se le redirige al proveedor OIDC con un desafío PKCE
3. Tras la autenticación, el proveedor redirige a `/auth/callback`
4. rustguac valida el token (PKCE + nonce) y extrae la información del usuario y sus grupos
5. El usuario se crea o se actualiza en la base de datos
6. Se evalúan las asignaciones de grupo a rol (gana el rol coincidente más alto)
7. Se establece una cookie de sesión y se redirige al usuario a la aplicación

Establece `auto_login = true` en `[oidc]` para iniciar este flujo en cuanto un
visitante no autenticado abra la página de inicio de sesión. La redirección espera hasta que el
proveedor esté disponible, conserva el botón manual de SSO como alternativa y
no reintenta automáticamente después de un error en el callback. Para omitir el SSO automático
y usar una clave de API, abre `/login` y despliega **Iniciar sesión con clave de API**.

### Cierre de sesión

`GET /auth/logout` borra la cookie de sesión, elimina la sesión de autenticación de la base de datos y redirige a `/login`. Esta página no inicia el inicio de sesión OIDC automático, de modo que los usuarios pueden elegir la autenticación con clave de API después de cerrar sesión.

### Guía de configuración de Authentik

[Authentik](https://goauthentik.io/) es un proveedor de identidad de código abierto recomendado que funciona bien con rustguac.

**1. Crea una asignación de scope `groups`** en Authentik (omite este paso si tu instancia ya tiene una):

Authentik no incluye por defecto una asignación de scope `groups`, por lo que el scope `groups` no se puede seleccionar en el proveedor hasta que exista una.

- Ve a **Customisation > Property Mappings > Create**
- Tipo: **Scope Mapping** (en OAuth2/OpenID)
- Nombre: `rustguac groups`
- Nombre del scope: `groups`
- Descripción (opcional): `Group memberships for rustguac`
- Expresión:

  ```python
  return {
      "groups": [group.name for group in request.user.ak_groups.all()],
  }
  ```

Esto crea un claim `groups` en el token de ID con los nombres de los grupos de Authentik del usuario. rustguac lo usa para la asignación de grupo a rol (paso 7).

**2. Crea una asignación de scope `email` que marque el correo como verificado:**

La asignación `email` predeterminada de Authentik envía `"email_verified": False` para todos los usuarios, y rustguac rechaza un inicio de sesión cuyo correo el proveedor declara no verificado (consulta [Cómo se asocia un inicio de sesión a un usuario](roles-and-access-control.md#how-a-login-is-matched-to-a-user)). Sin este paso, todos los inicios de sesión fallan con "Your identity provider says your email address is not verified".

- Ve a **Customisation > Property Mappings > Create**
- Tipo: **Scope Mapping** (en OAuth2/OpenID)
- Nombre: `rustguac email (verified)`
- Nombre del scope: `email`
- Expresión:

  ```python
  return {
      "email": request.user.email,
      "email_verified": True,
  }
  ```

Esto indica a rustguac que la dirección es de confianza, así que úsalo solo si tus usuarios no pueden cambiar su propio correo en Authentik. Comprueba que **System > Settings > Allow users to change email** esté desactivado, o que el correo de cada cuenta lo establezca un administrador o una fuente de confianza como tu directorio.

Si no puedes cambiar la asignación, `allow_unverified_email = true` en `[oidc]` en la configuración de rustguac acepta esos inicios de sesión en su lugar, con la misma advertencia.

**3. Crea un proveedor** en Authentik:

- Ve a **Applications > Providers > Create**
- Selecciona **OAuth2/OpenID Connect**
- Nombre: `rustguac`
- Flujo de autorización: elige tu flujo de autorización predeterminado (p. ej., `default-provider-authorization-implicit-consent`)
- Tipo de cliente: **Confidential**
- URI de redirección: `https://your-rustguac-host/auth/callback`
- En **Advanced protocol settings**:
  - Scopes: selecciona `openid` y `profile`, **la asignación `rustguac email (verified)` del paso 2 en lugar de la `email` predeterminada**, y la asignación `rustguac groups` del paso 1

**4. Crea una aplicación:**

- Ve a **Applications > Applications > Create**
- Nombre: `rustguac`
- Slug: `rustguac`
- Proveedor: selecciona el proveedor que acabas de crear
- URL de lanzamiento: `https://your-rustguac-host/`

**5. Anota los datos del proveedor:**

- Vuelve al proveedor y anota el **Client ID** y el **Client Secret**
- El **OpenID Configuration Issuer** será: `https://authentik.example.com/application/o/rustguac/`

**6. Configura rustguac:**

```toml
[oidc]
issuer_url = "https://authentik.example.com/application/o/rustguac/"
client_id = "your-client-id"
redirect_uri = "https://your-rustguac-host/auth/callback"
default_role = "operator"
groups_claim = "groups"
extra_scopes = ["groups"]
```

```bash
echo 'OIDC_CLIENT_SECRET=your-client-secret' >> /opt/rustguac/env
chmod 600 /opt/rustguac/env
sudo systemctl restart rustguac
```

**7. (Opcional) Configura las asignaciones de grupo a rol:**

Crea grupos en Authentik (p. ej., `rustguac-admins`, `rustguac-operators`) y asígnales usuarios. Después configura las asignaciones de grupo a rol en la página de Administración de rustguac para que la pertenencia a un grupo asigne roles automáticamente al iniciar sesión. Consulta [Roles y control de acceso](roles-and-access-control.md) para más detalles.

### Guía de configuración de Microsoft Entra ID (Azure AD)

Entra ID funciona con rustguac mediante OIDC, pero la forma en que expone la pertenencia
a grupos es distinta de Authentik / Keycloak / JumpCloud y suele confundir
a la gente.

**Diferencia clave:** Entra ID **no** tiene un scope OAuth `groups`.
Los grupos llegan como un **claim** en el token de ID, configurado en cada registro
de aplicación. Si copias `extra_scopes = ["groups"]` de la configuración de Authentik
anterior en una configuración de Entra, fallará al iniciar sesión con:

```
AADSTS650053: The application asked for scope 'groups' that doesn't exist on the resource '00000003-0000-0000-c000-000000000000'
```

**1. Registra la aplicación** en el portal de Entra:

- Ve a **Microsoft Entra ID > App registrations > New registration**
- Nombre: `rustguac` (o el que prefieras)
- Tipos de cuenta admitidos: **Single tenant** (o el que se ajuste a tu
  despliegue)
- URI de redirección: tipo **Web**, valor `https://your-rustguac-host/auth/callback`
- Anota el **Application (client) ID** y el **Directory (tenant) ID**

**2. Crea un secreto de cliente:**

- En tu nuevo registro de aplicación, ve a **Certificates & secrets > Client
  secrets > New client secret**
- Anota el **Value** (solo se muestra una vez)

**3. Añade un claim de grupos al token de ID:**

Este es el paso que sustituye al scope `groups` de Authentik.

- En tu registro de aplicación, ve a **Token configuration > Add groups claim**
- Marca **ID token**
- Elige el conjunto de grupos que se emitirá:
  - **Security groups** solo para grupos de seguridad (lo más habitual)
  - **All groups (includes distribution lists and directory roles)** si
    también necesitas las listas de distribución
- En la subsección **Group ID**: deja el valor predeterminado para emitir los
  **object IDs** de los grupos (recomendado; estables aunque se renombren), o despliega las
  opciones y elige **sAMAccountName** si prefieres nombres de
  grupo. Si eliges nombres, las asignaciones de grupo a rol que configures en
  la página de Administración de rustguac deben hacer referencia a esos nombres.
- Guarda

**4. Configura rustguac:**

```toml
[oidc]
issuer_url = "https://login.microsoftonline.com/{tenant-id}/v2.0"
client_id = "{application-client-id}"
redirect_uri = "https://your-rustguac-host/auth/callback"
default_role = "operator"
groups_claim = "groups"
# NO establezcas extra_scopes = ["groups"] para Entra. Los grupos vienen del
# claim configurado en el paso 3, no de una solicitud de scope. Deja extra_scopes
# sin definir (o [] vacío) salvo que necesites otros scopes de Entra.
```

```bash
echo 'OIDC_CLIENT_SECRET={your-client-secret}' >> /opt/rustguac/env
chmod 600 /opt/rustguac/env
sudo systemctl restart rustguac
```

Sustituye `{tenant-id}` por tu Directory (tenant) ID del paso 1. La
URL de emisor `{tenant-id}/v2.0` es obligatoria (el endpoint v1 no devuelve
los claims que rustguac espera).

**5. (Opcional) Asignaciones de grupo a rol:**

Tras tu primer inicio de sesión correcto, los grupos a los que perteneces aparecen en la
lista de **grupos vistos** de la página de Administración de rustguac. Desde ahí puedes asignar
los object IDs de los grupos (o los nombres, si elegiste sAMAccountName en el paso 3) a
roles de rustguac. Consulta [Roles y control de acceso](roles-and-access-control.md).

### Solución de problemas

- **`AADSTS650053: scope 'groups' doesn't exist`**: tienes
  `extra_scopes = ["groups"]` en tu configuración. Quítalo. Los grupos de Entra
  llegan mediante el claim configurado en el paso 3 anterior, no mediante un scope.
- **No hay grupos en el token tras iniciar sesión**: confirma que el paso 3 se guardó
  en el registro de aplicación correcto y que estás usando la
  URL de emisor `v2.0`.
- **Los grupos aparecen como object IDs, no como nombres**: es el comportamiento predeterminado. O bien
  usa los object IDs en tus asignaciones de grupo a rol (estables, recomendado)
  o cambia el claim para que emita `sAMAccountName` en el paso 3 y usa nombres.
- **`ID token verification failed` con `Signature verification failed`
  en el registro**: la línea de registro indica si el id de clave del token
  (`token_kid`) está entre las claves publicadas por el proveedor. Si no lo está,
  la causa habitual es una aplicación creada en **Enterprise applications**
  en lugar de **App registrations**: Entra firma entonces los tokens con una
  clave específica de la aplicación que el conjunto de claves estándar no contiene. Crea
  la aplicación como en el paso 1. Un reinicio también descarta una rotación de claves desde que
  rustguac arrancó.
- **El inicio de sesión funciona pero no se aplica `default_role`**: por defecto
  solo se aplica al crear una cuenta; los usuarios existentes conservan su rol guardado
  salvo que coincida una asignación de grupo. Establece `sync_role_on_login = true` para reconciliar
  también a los usuarios existentes. Consulta [Roles gestionados por SSO](roles-and-access-control.md#sso-managed-roles).

### Proxy HTTP de salida

Si rustguac tiene que llegar a tu proveedor de identidad a través de un proxy HTTP de salida (por ejemplo Squid), no hace falta ningún cambio de código ni opción de configuración. El cliente OIDC respeta las variables de entorno de proxy estándar, así que establécelas en el entorno del servicio y reinicia.

```bash
# Para systemd (el mismo archivo env que el del secreto de cliente anterior)
cat >> /opt/rustguac/env <<'EOF'
HTTPS_PROXY=http://squid.example.internal:3128
HTTP_PROXY=http://squid.example.internal:3128
NO_PROXY=127.0.0.1,localhost,.internal
EOF
systemctl restart rustguac
```

El esquema de la URL del proxy es `http://` (es tu conexión con Squid), aunque el emisor OIDC sea `https`. rustguac llega a un emisor `https` a través del proxy con un túnel HTTP `CONNECT`, que Squid permite por defecto. Las variables se leen una sola vez, cuando rustguac crea su cliente HTTP al arrancar, por lo que hace falta reiniciar después de cambiarlas.

Dos cosas a tener en cuenta:

- **La salida hacia Vault/OpenBao usa las mismas variables.** El cliente de Vault de rustguac comparte la configuración de proxy, así que un `HTTPS_PROXY` a nivel de servicio también enruta el tráfico de Vault a través de Squid. Si tu Vault es interno, añade su host a `NO_PROXY` (como con `.internal` arriba). Las conexiones a guacd son TCP local y nunca pasan por el proxy.
- **Interceptación TLS (SSL bump).** Si Squid vuelve a firmar el TLS, rustguac debe confiar en la CA de Squid. Añádela al almacén de confianza del sistema (`update-ca-certificates`) o indica a rustguac que la use directamente:

  ```toml
  [oidc]
  ca_cert = "/etc/rustguac/squid-ca.pem"
  ```

  No uses `tls_skip_verify = true` para sortear un bump: desactiva por completo la verificación de certificados y expone tu `client_secret` y tus tokens a un ataque de intermediario. Si Squid es un túnel `CONNECT` simple sin bump, el certificado del proveedor pasa de extremo a extremo y no hace falta nada más.

---

## Conexiones con Vault / OpenBao

La función de conexiones guarda las entradas de conexión en el KV v2 de [HashiCorp Vault](https://www.vaultproject.io/) o de [OpenBao](https://openbao.org/). Las credenciales se leen en el servidor y nunca se envían al navegador. **La función de conexiones requiere Vault u OpenBao** (entradas, carpetas, la página Conexiones); sin ninguno de los dos, rustguac se limita a conexiones ad hoc, mediante **Conectar a un host** (junto al cuadro de búsqueda en todas las páginas).

### Script de inicio rápido

Para una instalación nueva en un solo host, `contrib/vault-quickstart.sh` automatiza los pasos manuales que siguen. Detecta automáticamente la CLI `vault` o `bao` y admite tres modos:

| Modo | Qué hace | Para qué usarlo |
|------|-------------|------------|
| (predeterminado) | Aprovisiona un Vault existente usando `$VAULT_ADDR` y `$VAULT_TOKEN` | Vault ya desplegado |
| `--dev`   | Lanza un servidor en modo dev en memoria y lo aprovisiona | Demos, desarrollo desechable |
| `--local` | Instala Vault u OpenBao como servicio systemd con almacenamiento en archivo y auto-unseal en disco | Despliegues de rustguac en un solo host |

```bash
# Inicializar un Vault existente:
export VAULT_ADDR=https://vault.example.com:8200
export VAULT_TOKEN=hvs.xxxxxxxx
./contrib/vault-quickstart.sh

# Instalar Vault en local con auto-unseal (después de `apt install vault`):
sudo ./contrib/vault-quickstart.sh --local

# Lo mismo con OpenBao:
sudo ./contrib/vault-quickstart.sh --cli bao --local
```

El script **no** instala el binario de Vault u OpenBao: instala uno antes desde tu distribución o desde los paquetes oficiales del proyecto. Cuando termina, el script muestra el bloque `[vault]` que debes añadir a `config.toml` y la línea `VAULT_SECRET_ID` para el archivo env de systemd.

> **Advertencia de seguridad de `--local`:** la clave de unseal se guarda en disco en `/etc/vault.d/unseal-key` (o `/etc/openbao/unseal-key`) con modo 0400 root:root, y junto a ella se escribe un archivo `SECURITY.txt`. Cualquiera con root o acceso de lectura a ese archivo controla el almacén de secretos. Este compromiso es aceptable para equipos rustguac de un solo host (donde comprometer root ya supone comprometerlo todo), pero inaceptable para despliegues más críticos. Para producción real, usa auto-unseal con un KMS en la nube: [Vault](https://developer.hashicorp.com/vault/docs/configuration/seal) | [OpenBao](https://openbao.org/docs/configuration/seal/).

### Configuración de Vault

Los pasos manuales siguientes equivalen a lo que automatiza `vault-quickstart.sh`. Úsalos si quieres entender las piezas o si necesitas apartarte de los valores predeterminados (ruta de montaje, nombre de la política, TTL de AppRole).

**1. Habilita KV v2** (omítelo si ya está habilitado):

```bash
vault secrets enable -path=secret kv-v2
```

**2. Crea una política** para rustguac:

```bash
vault policy write rustguac - <<'EOF'
# Entradas de conexiones: crear, leer, actualizar, borrado lógico
path "secret/data/rustguac/*" {
  capabilities = ["create", "read", "update", "delete"]
}

# Listado de carpetas/entradas y borrado permanente
# - "list" + "read": explorar las conexiones
# - "delete": eliminar permanentemente entradas y carpetas
#   (los borrados permanentes de KV v2 pasan por la ruta metadata/, no data/)
path "secret/metadata/rustguac/*" {
  capabilities = ["list", "read", "delete"]
}
EOF
```

> **Nota:** Las dos rutas de la política son obligatorias. Un error frecuente es omitir `delete` en la ruta de metadatos, lo que provoca errores "vault access denied" al eliminar entradas o carpetas. Consulta la [documentación de la API de Vault KV v2](https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2) para más detalles sobre la separación entre las rutas `data/` y `metadata/`.

**3. Habilita la autenticación AppRole** y crea un rol:

```bash
vault auth enable approle

vault write auth/approle/role/rustguac \
    token_policies="rustguac" \
    token_ttl=1h \
    token_max_ttl=4h \
    secret_id_ttl=0

# Obtener el role_id (va en config.toml)
vault read auth/approle/role/rustguac/role-id

# Generar un secret_id (se establece como variable de entorno VAULT_SECRET_ID)
vault write -f auth/approle/role/rustguac/secret-id
```

**4. Configura rustguac:**

```toml
[vault]
addr = "https://vault.example.com:8200"
role_id = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
# mount = "secret"          # montaje KV v2 (predeterminado)
# base_path = "rustguac"    # ruta base (predeterminada)
# namespace = "my-ns"       # Vault Enterprise / OpenBao
# instance_name = "prod-1"  # entradas con ámbito de instancia
```

Establece el secret ID:

```bash
echo 'VAULT_SECRET_ID=<secret_id>' > /opt/rustguac/env
chmod 600 /opt/rustguac/env
```

### mTLS (autenticación con certificado de cliente)

Si tu servidor Vault u OpenBao requiere TLS mutuo (certificados de cliente), añade las rutas de los certificados a la sección `[vault]`:

```toml
[vault]
addr = "https://openbao.example.com:8200"
role_id = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
ca_cert = "/opt/rustguac/certs/vault-ca.pem"
client_cert = "/opt/rustguac/certs/vault-client.pem"
client_key = "/opt/rustguac/certs/vault-client-key.pem"
```

| Campo | Descripción |
|-------|-------------|
| `ca_cert` | Certificado de CA personalizado (PEM) para verificar el servidor Vault. Úsalo cuando Vault use una CA privada o autofirmada. |
| `client_cert` | Certificado de cliente (PEM) que se presenta a Vault para mTLS. |
| `client_key` | Clave privada del cliente (PEM). Obligatoria cuando se establece `client_cert`. |

Asegúrate de que el usuario de sistema `rustguac` pueda leer los archivos de certificado y de que tengan permisos restrictivos:

```bash
mkdir -p /opt/rustguac/certs
cp ca.pem client.pem client-key.pem /opt/rustguac/certs/
chown rustguac:rustguac /opt/rustguac/certs/*
chmod 600 /opt/rustguac/certs/client-key.pem
chmod 644 /opt/rustguac/certs/ca.pem /opt/rustguac/certs/client.pem
```

### Estructura de rutas de KV v2

| Ruta | Descripción |
|------|-------------|
| `rustguac/shared/<folder>/.config` | Metadatos de la carpeta: `{"allowed_groups":[...], "description":"..."}` |
| `rustguac/shared/<folder>/<entry>` | Entrada de conexión (compartida entre todas las instancias) |
| `rustguac/instance/<name>/<folder>/<entry>` | Entrada específica de una instancia (requiere `instance_name`) |

### Autenticación con JWT de carga de trabajo

Vault y OpenBao pueden verificar JWT de cargas de trabajo, incluidos los tokens proyectados
de cuentas de servicio de Kubernetes. Esto autentica el servidor rustguac ante el almacén
de secretos; no sustituye la autenticación OIDC de los usuarios del navegador.

Configura un montaje de autenticación JWT con el emisor de la carga de trabajo y un rol vinculado a la
cuenta de servicio exacta y a una audiencia dedicada. Por ejemplo, con la política KV
`rustguac` existente:

```sh
vault auth enable -path=workload-jwt jwt
vault write auth/workload-jwt/config \
  oidc_discovery_url="https://issuer.example.com" \
  bound_issuer="https://issuer.example.com"
vault write auth/workload-jwt/role/rustguac \
  role_type=jwt user_claim=sub \
  bound_subject="system:serviceaccount:remote-access:rustguac" \
  bound_audiences=vault token_policies=rustguac \
  token_ttl=5m token_max_ttl=5m token_explicit_max_ttl=5m
```

Usa la URL de emisor real de tu clúster. Sus endpoints de descubrimiento OIDC y de claves de firma
deben ser accesibles desde el almacén de secretos. No requiere una credencial de TokenReview.
Sin embargo, la verificación JWT no comprueba la revocación en Kubernetes:
los JWT de pods o cuentas de servicio eliminados siguen siendo válidos hasta que caducan, y
las sesiones de Vault/OpenBao ya emitidas tienen su propia duración. Mantén ambas cortas.

Monta un token proyectado en el contenedor de rustguac (extracto relevante de la especificación del pod):

```yaml
spec:
  serviceAccountName: rustguac
  automountServiceAccountToken: false
  containers:
    - name: rustguac
      # imagen y otros ajustes omitidos
      volumeMounts:
        - name: vault-identity
          mountPath: /var/run/secrets/vault
          readOnly: true
  volumes:
    - name: vault-identity
      projected:
        sources:
          - serviceAccountToken:
              path: token
              audience: vault
              expirationSeconds: 600
```

Configura rustguac sin `role_id` ni `VAULT_SECRET_ID`:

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

El modo JWT vuelve a leer el archivo al iniciar sesión y al reautenticarse, también después de un 403.
Un JWT ausente, vacío o rechazado no provoca un retorno a AppRole. Usa el mismo
bloque anidado en `vault_shared` o `vault_local` para backends adicionales.

#### Otras fuentes de identidad

El mismo bloque `[vault.jwt_auth]` funciona con cualquier emisor que Vault u OpenBao puedan verificar.
Apunta el montaje de autenticación a la URL de descubrimiento o a las claves de ese emisor, vincula el rol a la
identidad de la carga de trabajo y entrega el token a rustguac mediante `path` o `token_command`.

**Nomad.** Ejecuta rustguac como un job de Nomad con una identidad de carga de trabajo escrita en un archivo
y confía en el JWKS de Nomad (`https://<nomad>/.well-known/jwks.json`) en el montaje de autenticación.
Nomad renueva el token aproximadamente a la mitad de su TTL.

```hcl
identity {
  name     = "vault_default"
  aud      = ["vault"]
  ttl      = "1h"
  file     = true
  filepath = "secrets/vault.jwt"
}
```

`filepath` es relativo al directorio de trabajo de la tarea; indica a rustguac la ruta
tal como la ve la tarea (con los drivers `docker` y `exec` el directorio de secretos
es `/secrets`):

```toml
[vault.jwt_auth]
mount = "nomad-jwt"
role = "rustguac"
path = "/secrets/vault.jwt"
```

**SPIRE.** En una máquina con un agente SPIRE, `spiffe-helper` mantiene un JWT-SVID
para una audiencia en un archivo y lo renueva antes de que caduque. Confía en el proveedor
de descubrimiento OIDC del servidor SPIRE en el montaje de autenticación y vincula el rol al
SPIFFE ID de rustguac.

```
# spiffe-helper helper.conf
agent_address = "/run/spire/agent/public/api.sock"
daemon_mode = true
jwt_svids = [{ jwt_audience = "vault", jwt_svid_file_name = "/run/rustguac/vault.jwt" }]
jwt_svid_file_mode = 0600
```

```toml
[vault.jwt_auth]
mount = "spire-jwt"
role = "rustguac"
path = "/run/rustguac/vault.jwt"
```

SPIRE puede identificar una máquina sin ningún secreto guardado, por ejemplo con un TPM
(atestación de nodo `tpm_devid`), lo que incluye las VM de Proxmox con un TPM virtual.
Estamos trabajando en una configuración documentada con vTPM de Proxmox.

**VM en la nube.** Cuando la plataforma entrega a una VM un token de identidad firmado a petición
(identidad administrada de Azure, servidor de metadatos de GCP), un pequeño script puede obtenerlo.
Debe imprimir el token y nada más:

```toml
[vault.jwt_auth]
mount = "azure-jwt"
role = "rustguac"
token_command = ["/opt/rustguac/bin/fetch-vault-jwt"]
```

**Qué elimina y qué no el inicio de sesión con JWT.** Elimina el secret ID de AppRole
de larga duración del host de rustguac solo cuando la propia plataforma responde por la
carga de trabajo (Kubernetes, Nomad, atestación SPIRE, un proveedor de nube). Obtener un JWT
con un secreto de cliente de un proveedor de identidad solo traslada el secreto a otro lugar.

### Tokens gestionados externamente (Vault/OpenBao Agent)

Usa `token_file` cuando otro proceso ya se autentica ante Vault u OpenBao
y mantiene un archivo de token. Así los plugins de autenticación y las credenciales
de arranque quedan fuera de rustguac. El archivo contiene un **token de Vault/OpenBao
ya emitido**, no un JWT para intercambiar mediante `jwt_auth`.

```toml
[vault]
addr = "https://vault.example.com:8200"
mount = "secret"
base_path = "rustguac"
ca_cert = "/run/pki/ca.pem"
token_file = "/run/vault-agent/token"
```

Omite `role_id` y `jwt_auth`; combinar cualquiera de ellos con `token_file` se rechaza.
Al conectar, rustguac valida el token actual con `GET /v1/auth/token/lookup-self`.
La política del token debe permitir esa llamada (normalmente incluida en la política predeterminada).
Un token no válido deja el backend desconectado mientras el bucle de reconexión existente
reintenta, lo que permite que el token de reemplazo de un agente restablezca el acceso. En Unix, el arranque
también avisa si el archivo sink es legible por el grupo o por todos.
No se necesita `VAULT_SECRET_ID`. La misma opción funciona de forma independiente en
`[vault_shared]` y `[vault_local]`, por ejemplo cuando cada backend tiene su propio
agente, token y política de mínimo privilegio:

```toml
[vault_shared]
addr = "https://shared-vault.example.com:8200"
token_file = "/run/shared-agent/token"

[vault_local]
addr = "https://local-vault.example.com:8200"
token_file = "/run/local-agent/token"
```

**Ejemplo: una VM con auto-auth basada en certificados.** Ejecuta Vault Agent u OpenBao
Agent como servicio supervisado del host. Aprovisiona por separado el rol de autenticación por certificado
del servidor y una política KV adecuada. Una configuración mínima del agente es:

```hcl
vault {
  address = "https://vault.example.com:8200"
  ca_cert = "/run/pki/ca.pem"
}

auto_auth {
  method "cert" {
    mount_path = "auth/cert"
    config = {
      name        = "rustguac"
      ca_cert     = "/run/pki/ca.pem"
      client_cert = "/run/agent-pki/client.pem"
      client_key  = "/run/agent-pki/client-key.pem"
      reload      = true
    }
  }
  sink "file" {
    config = {
      path = "/run/vault-agent/token"
      mode = 0600
    }
  }
}
```

El agente se encarga del inicio de sesión, la renovación y la reautenticación; rustguac necesita el sink, no
la clave privada del agente. `reload` vuelve a leer el par de certificados en cada intento
de autenticación; la emisión y renovación de certificados sigue siendo responsabilidad externa. Consulta
la documentación de auto-auth por certificado de [Vault](https://developer.hashicorp.com/vault/docs/agent-and-proxy/autoauth/methods/cert)
y de [OpenBao](https://openbao.org/docs/agent-and-proxy/autoauth/methods/cert/)
para las opciones específicas de cada versión. Los demás métodos de auto-auth
del agente funcionan igual de bien: rustguac solo consume su sink de archivo.

**Ejemplo: Docker Compose u otro entorno de contenedores.** Ejecuta un agente junto a
rustguac y comparte un directorio de tokens protegido: de lectura y escritura para el agente,
de solo lectura para rustguac. Monta el **directorio**, no un archivo de token individual,
para que el reemplazo atómico siga siendo visible. Alinea UID/GID y permisos de archivo para que
rustguac pueda leer el sink sin hacerlo legible por todos. Guarda las credenciales
de arranque del agente en un montaje aparte inaccesible para rustguac. El TOML
anterior no cambia; rustguac no incluye ningún proceso de agente.

**Ejemplo: un gestor de credenciales existente.** Cualquier proceso de confianza puede mantener
el mismo archivo de token en texto plano. Escribe un archivo temporal restringido en el mismo
directorio y después renómbralo sobre el sink para evitar lecturas parciales. Proporciona un
token sin envolver, no un sobre de response-wrapping ni un objeto JSON.

Comportamiento en ejecución y límites de seguridad:

- El archivo se vuelve a abrir en cada solicitud a Vault, así que los reemplazos no requieren reinicio.
  Se eliminan los espacios en blanco al principio y al final; los archivos vacíos, mal formados, ilegibles o demasiado grandes
  (más de 64 KiB) fallan de forma cerrada, sin recurrir a otra identidad.
- Ante un 403, rustguac vuelve a leer el archivo y reintenta una sola vez solo si su token ha cambiado.
  Los tokens denegados que no han cambiado no se reintentan. Nunca registra el contenido del archivo.
- rustguac no renueva ni revoca los tokens gestionados externamente, ni llama a ningún endpoint
  de inicio de sesión. El gestor debe mantenerlos válidos y sustituirlos cuando sea necesario.
  Que el archivo sea legible no demuestra por sí solo su validez: el servidor aplica la caducidad y la
  política. Si el agente se detiene, un token válido existente puede seguir funcionando hasta que caduque.
- Usa un token de aplicación con mínimo privilegio, nunca un token root. El token es una
  credencial bearer accesible para rustguac; un montaje de solo lectura impide escrituras,
  no el robo por parte de un proceso comprometido. Prefiere almacenamiento en memoria y ten en cuenta
  la exposición en swap o volcados de memoria. Protege el directorio padre contra escrituras no confiables.
- Esto solo cambia la autenticación del backend, no el SSO de los usuarios, la autorización de carpetas,
  las rutas KV ni las credenciales de los destinos. Las opciones de TLS y de namespace existentes siguen aplicándose.

### Gestión de tokens

Con la autenticación AppRole y con JWT de carga de trabajo, rustguac gestiona los tokens de Vault automáticamente:

- Se autentica mediante AppRole (`role_id` + `secret_id`) o con el JWT de carga de trabajo configurado al arrancar
- Renueva los tokens al 50 % de su TTL
- Recurre a una reautenticación completa ante respuestas 403 Forbidden
- Reintenta cada 30 segundos si Vault no está disponible al arrancar (no es fatal)

Con `token_file`, es el gestor externo quien se encarga del ciclo de vida del token, como se describe
arriba. Si falta el sink al arrancar, se sigue el mismo comportamiento de reconexión del backend.

### Soporte multiinstancia

Cuando se establece `instance_name`, rustguac ve tanto las entradas compartidas como las entradas con ámbito de su instancia:

- Las entradas de `shared/` son visibles para todas las instancias de rustguac
- Las entradas de `instance/<name>/` solo son visibles para la instancia indicada

Esto permite que una flota de instancias de rustguac comparta entradas comunes y mantenga a la vez entradas específicas de cada instancia.

### Tipos de entrada

Las entradas de conexiones pueden ser conexiones SSH, RDP, VNC, SPICE, consola de Proxmox VE, Web o VDI (consulta [Sesiones SPICE y Proxmox VE](spice-and-proxmox.md) y [Contenedores de escritorio VDI](vdi.md)). Cada entrada guarda:

- Tipo de conexión y destino (nombre de host, puerto, URL)
- Credenciales (nombre de usuario, contraseña, clave privada)
- Ajustes específicos del protocolo (dominio, modo de seguridad, ignorar certificado, sustitución de la unidad)
- **Cadena de túneles SSH multisalto**: lista ordenada opcional de hosts bastión SSH por los que enrutar (todos los tipos de sesión excepto VDI)
- **Pedir credenciales**: si está activado, se pide a los usuarios nombre de usuario y contraseña al conectar, aunque haya credenciales guardadas
- **Conectar sin contraseña** (RDP y VNC): conecta sin contraseña y sin preguntar, para una cuenta o un servidor que no la usa, como un quiosco compartido o un inicio de sesión de invitado
- **Paquete de autenticación NLA** (solo RDP): fuerza Kerberos o NTLM para la autenticación NLA
- **URL del KDC** (solo RDP): URL del proxy del Centro de distribución de claves (KDC) de Kerberos
- **Desactivar copiar / Desactivar pegar**: desactiva de forma independiente la copia (servidor → cliente) y el pegado (cliente → servidor) del portapapeles en cada entrada (todos los tipos de sesión)
- **Autorrelleno** (solo Web): rellena de antemano la base de datos de autorrelleno nativa de Chromium con credenciales. Admite los marcadores `$USERNAME` y `$PASSWORD`. Se pueden configurar varias entradas de URL para cadenas de redirección de SSO.
- **Dominios permitidos** (solo Web): restringe los dominios a los que puede llegar el navegador. Todos los demás dominios se bloquean mediante restricción DNS. Útil para limitar el acceso de los operadores a aplicaciones web concretas.
- **Script de inicio de sesión** (solo Web): script del lado del servidor que se ejecuta después de que se lance Chromium, para automatizar inicios de sesión complejos mediante CDP

### Validación de nombres

Los nombres de carpetas y entradas se validan: solo caracteres alfanuméricos, guiones, guiones bajos y puntos. Longitud de 1 a 64. Caracteres como `/`, `\` y `..` se bloquean para impedir el recorrido de rutas (path traversal) en Vault.

### Solicitud de credenciales

Las entradas de conexiones pueden configurarse para pedir credenciales a los usuarios al conectar. Es útil para:

- **Entradas sin credenciales guardadas**: p. ej., servidores RDP en los que cada usuario tiene su propia cuenta de AD. El administrador crea la entrada solo con nombre de host y puerto, y los usuarios aportan sus propias credenciales al conectar.
- **Entradas con credenciales guardadas pero con la solicitud activada**: p. ej., un host de salto en el que las credenciales guardadas son una alternativa, pero los usuarios normalmente deberían usar las suyas.

La solicitud de credenciales aparece automáticamente cuando:
1. La entrada tiene activado **Pedir credenciales**, O
2. La entrada no tiene contraseña ni clave privada guardadas y no está configurada como **Conectar sin contraseña**

Las credenciales introducidas **nunca se guardan**: se usan solo para la sesión actual y se descartan.

En las sesiones web, las credenciales introducidas se usan para la sustitución en el autorrelleno (marcadores `$USERNAME`/`$PASSWORD`) y para pasar credenciales al script de inicio de sesión. Consulta [Sesiones de navegador web](web-sessions.md) para más detalles.

---

## Túnel SSH / hosts de salto multisalto

rustguac permite enrutar sesiones SSH, RDP, VNC, SPICE, Proxmox VE y de navegador web a través de uno o más hosts bastión SSH. Es útil cuando la máquina de destino no es accesible directamente desde el servidor rustguac, por ejemplo para acceder a un servidor RDP en un segmento de red aislado mediante una cadena de hosts bastión.

### Cómo funciona

Cada host de salto de la cadena establece una conexión SSH y crea un reenvío de puerto TCP local mediante el canal `direct-tcpip` de SSH. Los saltos se encadenan de forma secuencial:

1. **Salto 1**: rustguac se conecta por SSH a `bastion-1:22`, abre un canal `direct-tcpip` hacia `bastion-2:22` y escucha en un puerto TCP local
2. **Salto 2**: rustguac se conecta por SSH a `bastion-2:22` (a través del puerto local del salto 1), abre un canal `direct-tcpip` hacia `target:3389` y escucha en otro puerto TCP local
3. **guacd**: se conecta al último puerto local, que hace de túnel a través de toda la cadena hasta el destino

```
rustguac -> [SSH] bastion-1:22 -> [SSH] bastion-2:22 -> [TCP] target:3389
```

La cadena se establece de forma secuencial (cada salto debe conectarse antes de que empiece el siguiente) y se desmonta en orden inverso cuando termina la sesión.

### Configuración

#### Entradas de conexiones

Los administradores configuran los hosts de salto de cada entrada en el editor de conexiones. Haz clic en "Añadir host de salto" para añadir saltos a la cadena. Cada salto tiene sus propias credenciales (nombre de usuario + contraseña o clave privada). Un diagrama de flujo visual muestra la ruta del túnel.

Las credenciales de los hosts de salto se guardan en Vault junto con las demás credenciales de la entrada y nunca se envían al navegador. Al editar una entrada, las contraseñas y claves existentes de los saltos se conservan si el formulario de edición las omite (fusión de credenciales por salto según su índice).

#### Conexiones ad hoc

Los powerusers pueden añadir hosts de salto a una conexión ad hoc (**Conectar a un host** (junto al cuadro de búsqueda en todas las páginas)), que usa el mismo editor de entradas: haz clic en "Añadir host de salto" en la sección Túnel SSH. Para quienes no son administradores, el primer host de salto debe estar dentro de `ssh_allowed_networks`.

### Credenciales por salto

Cada salto de la cadena admite autenticación independiente:

| Campo | Descripción |
|-------|-------------|
| `hostname` | Nombre de host del bastión SSH (obligatorio) |
| `port` | Puerto SSH (predeterminado: 22) |
| `username` | Nombre de usuario SSH (obligatorio) |
| `password` | Contraseña SSH |
| `private_key` | Clave privada OpenSSH en formato PEM |

Debe proporcionarse al menos uno de `password` o `private_key` por salto.

### Tipos de sesión admitidos

| Tipo de sesión | Admite hosts de salto | Notas |
|-------------|---------------------|-------|
| SSH | Sí | El túnel reenvía al destino SSH |
| RDP | Sí | El túnel reenvía al destino RDP |
| VNC | Sí | El túnel reenvía al destino VNC |
| Web | Sí | El túnel reenvía al host:puerto de la URL; la URL se reescribe a `127.0.0.2:{tunnel_port}` |
| SPICE | Sí | El túnel reenvía al host SPICE; con TLS activado, a `tls_port` (o a `port` si no hay puerto TLS definido), y si no, a `port`. Consulta [SPICE y Proxmox VE](spice-and-proxmox.md#ssh-tunnels-and-jump-hosts) |
| Proxmox VE | Sí | Dos túneles: uno a la API de PVE y otro al proxy SPICE que devuelve Proxmox, cada uno a través de la cadena. Consulta [SPICE y Proxmox VE](spice-and-proxmox.md#ssh-tunnels-and-jump-hosts) |
| VDI | No aplicable | El contenedor se ejecuta en el host de rustguac, por lo que el editor de conexiones y la página Sesiones ocultan la sección de hosts de salto para VDI |

**Reescritura de URL en sesiones web:** Cuando se configuran hosts de salto para una sesión de navegador web, el túnel SSH reenvía al host y al puerto de la URL (deducido del esquema: 80 para HTTP, 443 para HTTPS, o el puerto explícito). La URL que se pasa a Chromium se reescribe como `{scheme}://127.0.0.2:{tunnel_port}{path}`. Esto significa que los destinos HTTPS mostrarán avisos de certificado, ya que el nombre de host deja de coincidir con el certificado. La URL original se sigue mostrando en la lista de sesiones.

**Proxmox VE a través de hosts de salto:** rustguac abre una cadena de túneles hacia la API de PVE (`proxmox_url`, puerto 8006 si la URL no indica ninguno) para la solicitud de consola y, después, una segunda cadena hacia el proxy SPICE indicado en la respuesta de la consola (puerto 3128 si no indica ninguno), y apunta guacd a ese reenvío local. La llamada a la API sigue nombrando el host de la API, así que su certificado se verifica igual que en una conexión directa (consulta [Verificación TLS para Proxmox](spice-and-proxmox.md#tls-verification-for-proxmox)). La conexión TLS de SPICE viaja dentro del `CONNECT` del proxy, de modo que, cuando `proxmox_verify_tls` está activado, el certificado del servidor SPICE se sigue verificando contra la CA del clúster.

**Listas de permitidos:** con hosts de salto configurados, el destino lo resuelve el bastión, no rustguac, por lo que el destino no se comprueba contra las listas de redes permitidas locales. En las sesiones ad hoc de quienes no son administradores, se comprueba en su lugar el primer host de salto contra `ssh_allowed_networks`; los hosts de salto de las entradas de conexión y de las sesiones creadas por administradores no se comprueban. Consulta [Listas de redes permitidas](security.md#network-allowlists-ssrf-protection).

### Compatibilidad con versiones anteriores

Los campos planos heredados de host de salto (`jump_host`, `jump_port`, `jump_username`, `jump_password`, `jump_private_key`) se siguen aceptando en la API y en las entradas de Vault existentes. Cuando están presentes, se normalizan automáticamente a un array `jump_hosts` de un solo elemento. El array `jump_hosts` tiene prioridad cuando se proporcionan ambos.

### Gestión de errores

Los errores de túnel incluyen el índice del salto para facilitar la depuración. Por ejemplo, si el salto 2 de una cadena de 3 saltos no logra conectarse, el mensaje de error indicará "hop 2" de forma específica. Cuando falla cualquier salto, todos los saltos establecidos previamente se desmontan de forma limpia.

---

## Scripts previos a la conexión

Una entrada guardada puede ejecutar un script antes de que rustguac se conecte a ella, por ejemplo para encender una VM que está apagada la mayor parte del tiempo mediante la API de su proveedor ([#329](https://github.com/sol1/rustguac/issues/329)). Wake-on-LAN cubre los hosts cuya tarjeta de red se despierta con un paquete mágico; un script cubre todo lo demás.

La entrada solo nombra el script. Los scripts residen en `pre_connect_scripts_dir` (por defecto `/opt/rustguac/pre-connect`), y solo pueden ejecutarse los ejecutables de ese directorio, de modo que editar conexiones nunca permite a nadie ejecutar un programa de su elección. Mantén el directorio como propiedad de root y sin permisos de escritura para el usuario `rustguac`:

```bash
sudo install -d -m 0755 /opt/rustguac/pre-connect
sudo install -m 0755 power-on.sh /opt/rustguac/pre-connect/
```

En el editor de entradas, elige el script en **Antes de conectar, ejecutar** (`pre_connect_script` en la API). Se ejecuta cuando alguien se conecta a la entrada, desde Conexiones o desde un enlace de conexión rápida, antes de crear la sesión, y no vuelve a ejecutarse ante un clic repetido que reutiliza la misma sesión pendiente. Nunca se ejecuta para una conexión ad hoc ni para un escritorio VDI.

### Qué recibe el script

- **stdin:** JSON con `scope`, `folder`, `entry`, `protocol`, `session_type`, `hostname`, `port` (el de la entrada, o el puerto estándar del protocolo cuando no define ninguno: 22, 3389, 5900) y `user` (quién se está conectando). Nunca las credenciales de la entrada.
- **Entorno:** lo mismo como `RUSTGUAC_SCOPE`, `RUSTGUAC_FOLDER`, `RUSTGUAC_ENTRY`, `RUSTGUAC_PROTOCOL`, `RUSTGUAC_SESSION_TYPE`, `RUSTGUAC_HOSTNAME`, `RUSTGUAC_PORT` y `RUSTGUAC_USER`, más `PATH`, `LANG` y `HOME`. No se transmite nada más del entorno de rustguac (contiene secretos como `VAULT_SECRET_ID`), así que un script que necesite un token de API lo lee de un archivo propio.
- Se ejecuta como el usuario `rustguac`, en su propio grupo de procesos, desde el directorio de scripts.

### Qué decide

- **Salida 0:** la conexión continúa.
- **Cualquier otro valor:** la conexión falla con `pre-connect script "power-on.sh" failed (exit N): <last line of stderr>`, así que escribe en stderr un motivo para el usuario. Todo el stderr va al registro de rustguac.
- **Sigue en ejecución después de `pre_connect_timeout_secs`** (por defecto 120): se terminan el script y todo lo que haya iniciado, y la conexión falla.

La conexión espera al script, así que un script que arranca una VM también debería esperar hasta que responda (ver abajo) en lugar de esperar un tiempo fijo.

### Ejemplo: arrancar una VM de Proxmox

```bash
#!/bin/bash
# /opt/rustguac/pre-connect/power-on.sh
# Arranca la VM con el nombre de la entrada y espera hasta que su puerto RDP o SSH responda.
set -euo pipefail
PVE=https://pve.example.com:8006
TOKEN=$(cat /etc/rustguac-pre-connect/pve-token)   # PVEAPIToken=user@pve!rustguac=...
VMID=$(case "$RUSTGUAC_ENTRY" in win11) echo 101 ;; build01) echo 102 ;; *) echo "no VM for $RUSTGUAC_ENTRY" >&2; exit 2 ;; esac)
NODE=pve1

status=$(curl -fsS -H "Authorization: $TOKEN" "$PVE/api2/json/nodes/$NODE/qemu/$VMID/status/current" | jq -r .data.status)
if [ "$status" != running ]; then
    curl -fsS -X POST -H "Authorization: $TOKEN" "$PVE/api2/json/nodes/$NODE/qemu/$VMID/status/start" >/dev/null
fi
for _ in $(seq 1 90); do
    if timeout 1 bash -c "</dev/tcp/$RUSTGUAC_HOSTNAME/$RUSTGUAC_PORT" 2>/dev/null; then exit 0; fi
    sleep 1
done
echo "VM $VMID started but $RUSTGUAC_HOSTNAME:$RUSTGUAC_PORT is not answering yet, try again in a minute" >&2
exit 1
```

## Autenticación NLA de RDP con Kerberos

rustguac incluye un guacd parcheado con soporte de NLA (Network Level Authentication) con Kerberos. Esto permite que las conexiones RDP se autentiquen con Kerberos en lugar de NTLM, lo cual es importante porque Microsoft está retirando NTLM progresivamente.

### Contexto

La NLA (Network Level Authentication) de Windows normalmente negocia el protocolo de autenticación. Por defecto, esto suele acabar en NTLM. Microsoft ha anunciado una retirada de NTLM en varias fases:

- **Fase 1** (actual): auditoría y concienciación
- **Fase 2** (segundo semestre de 2026): nuevas funciones de Kerberos, NTLMv1 bloqueado por defecto
- **Fase 3** (futura): NTLM desactivado por defecto

Las cuentas de AD del grupo de seguridad **Protected Users** ya no pueden usar NTLM en absoluto. El ajuste `auth_pkg` fuerza Kerberos para la NLA, lo que garantiza la compatibilidad a medida que NTLM queda obsoleto y permite conexiones con cuentas de Protected Users.

### Cómo funciona

FreeRDP no implementa su propia pila Kerberos. La cadena es:

```
guacd -> libfreerdp3 -> libwinpr3 (SSPI/Negotiate) -> libgssapi_krb5 -> libkrb5 (MIT Kerberos)
```

La capa WinPR de FreeRDP implementa SSPI de Windows sobre las bibliotecas MIT Kerberos del sistema. Esto significa que lee `/etc/krb5.conf`, usa la caché de credenciales del sistema y respeta las variables de entorno `KRB5_CONFIG` y `KRB5_TRACE`. El nombre de usuario y la contraseña siguen siendo necesarios: Kerberos sustituye el protocolo de autenticación en la red (NTLM -> Kerberos), no la introducción de credenciales.

### Configuración por entrada

Estos ajustes se configuran en cada entrada de conexiones en la interfaz de administración:

| Ajuste | Valores | Descripción |
|---------|--------|-------------|
| **Paquete de autenticación NLA** | `(default)`, `ntlm`, `kerberos` | Fuerza un método de autenticación NLA concreto. El valor predeterminado deja que el cliente y el servidor negocien. |
| **URL del KDC** | URL | URL del KDC o del proxy KDC. Tiene prioridad sobre DNS SRV y krb5.conf para descubrir el KDC. |
| **Pedir credenciales** | casilla | Pide a los usuarios nombre de usuario, contraseña y dominio al conectar. |
| **Conectar sin contraseña** | casilla | Conecta con el nombre de usuario de la entrada y sin contraseña, sin preguntar, para una cuenta que no la tiene, como un quiosco compartido o un inicio de sesión de invitado. Windows rechaza los inicios de sesión de red en cuentas con contraseña en blanco salvo que se desactive la directiva "Accounts: Limit local account use of blank passwords to console logon only". |

### Requisitos previos del sistema

#### Paquetes

En Debian 13, las bibliotecas de ejecución de Kerberos (`libkrb5-3`, `libgssapi-krb5-2`) ya están instaladas como dependencias de FreeRDP 3 (`libwinpr3-3`). No se necesitan paquetes adicionales para que Kerberos funcione.

Para **pruebas y depuración**, instala las herramientas de usuario de Kerberos:

```bash
apt install krb5-user
```

Esto proporciona `kinit`, `klist` y `kdestroy`, y crea `/etc/krb5.conf` durante la instalación.

#### Requisitos de red

| Puerto | Dirección | Propósito |
|------|-----------|---------|
| TCP 88 | guacd -> controlador de dominio | Kerberos AS-REQ/TGS-REQ |
| TCP 443 | guacd -> proxy KDC | Túnel HTTPS del proxy KDC (solo si se usa `kdc-url`) |
| TCP 3389 | guacd -> destino RDP | Conexión RDP |

Si usas una **URL de proxy KDC** (`kdc-url`), no se necesita acceso directo al puerto 88. El protocolo de proxy KDC encapsula los mensajes de Kerberos sobre HTTPS, lo que lo hace ideal para entornos en los que el servidor guacd está en una red distinta de la del controlador de dominio.

#### Sincronización horaria

Kerberos tiene por defecto una tolerancia de desfase de reloj de **5 minutos**. Asegúrate de que NTP esté configurado en el servidor rustguac:

```bash
timedatectl status   # comprobar que la hora está sincronizada
```

#### Requisitos de DNS

**El nombre de host del destino RDP DEBE ser un nombre de dominio completo (FQDN).** Kerberos construye un nombre principal de servicio (`TERMSRV/server.example.com@REALM`) a partir del nombre de host. Usar direcciones IP o nombres cortos NetBIOS hará que falle la obtención del ticket de Kerberos.

Para el descubrimiento automático del KDC (sin `kdc-url` ni `krb5.conf`), el dominio necesita registros DNS SRV:

```
_kerberos._tcp.EXAMPLE.COM.  SRV  0 0 88  dc1.example.com.
```

El servidor guacd en sí no necesita estar unido al dominio: solo necesita acceso de red al KDC.

### Descubrimiento del KDC: tres opciones

FreeRDP/libkrb5 encuentra el KDC en este orden de prioridad:

**Opción 1: URL de proxy KDC (lo más sencillo para redes remotas)**

Establece el campo **URL del KDC** de la entrada de conexiones en el endpoint de tu proxy KDC (p. ej., `https://dc.example.com/KdcProxy`). Esto omite por completo DNS SRV y krb5.conf. El servicio KDC Proxy de Windows Server puede cumplir esta función.

**Opción 2: registros DNS SRV (lo más sencillo dentro de la red)**

Si el servidor guacd usa los servidores DNS del dominio y existen registros SRV `_kerberos._tcp.REALM`, Kerberos descubrirá el KDC automáticamente. No hace falta ninguna configuración en el host de guacd.

**Opción 3: /etc/krb5.conf (configuración explícita)**

Si no hay registros DNS SRV disponibles y no usas un proxy KDC, crea `/etc/krb5.conf`:

```ini
[libdefaults]
    default_realm = EXAMPLE.COM
    dns_lookup_kdc = false
    dns_lookup_realm = false
    udp_preference_limit = 1

[realms]
    EXAMPLE.COM = {
        kdc = tcp/dc1.example.com
        admin_server = dc1.example.com
    }
    example.com = {
        kdc = tcp/dc1.example.com
        admin_server = dc1.example.com
    }

[domain_realm]
    .example.com = EXAMPLE.COM
    example.com = EXAMPLE.COM
```

Notas importantes sobre krb5.conf:

- **Define los reinos en mayúsculas Y en minúsculas**: GSSAPI en Linux distingue mayúsculas de minúsculas (a diferencia de Windows)
- **Usa el prefijo `tcp/`** en las entradas del KDC para forzar el transporte TCP (evita problemas con el tamaño de las respuestas UDP)
- **Un krb5.conf roto es peor que no tener ninguno**: si krb5.conf apunta a KDC inaccesibles, FreeRDP 3 puede **quedarse colgado indefinidamente** durante la autenticación (bloqueo mutuo en la capa SSPI/Negotiate). Elimina o corrige cualquier krb5.conf obsoleto.

### Formato del nombre de usuario

Usa el **formato UPN** para los nombres de usuario: `user@EXAMPLE.COM` (p. ej., `jdoe@CORP.EXAMPLE.COM`). Es más fiable con GSSAPI en Linux que el formato `DOMAIN\user`.

El campo **Dominio** debe contener el nombre de dominio de AD (p. ej., `EXAMPLE.COM`).

### Ejemplo: entrada RDP con Kerberos

Crea una entrada de conexiones con:

- **Tipo**: RDP
- **Nombre de host**: `fileserver.corp.example.com` (debe ser un FQDN)
- **Puerto**: 3389
- **Seguridad**: NLA
- **Paquete de autenticación NLA**: Kerberos
- **URL del KDC**: `https://dc.corp.example.com/KdcProxy` (si el KDC no es accesible directamente)
- **Pedir credenciales**: marcado (los usuarios aportan sus propias credenciales de AD)
- **Dominio**: `CORP.EXAMPLE.COM`

Cuando un usuario se conecta, se le piden el nombre de usuario, la contraseña y el dominio. La conexión se autenticará en el destino mediante NLA con Kerberos.

### Detalles del parche de guacd

El soporte de NLA con Kerberos lo aporta el parche `002-kerberos-nla.patch`, que añade tres parámetros de conexión al manejador RDP de guacd:

| Parámetro | Ajuste de FreeRDP 3 | Descripción |
|-----------|-------------------|-------------|
| `auth-pkg` | `AuthenticationPackageList` | `kerberos` establece `!ntlm,kerberos`; `ntlm` establece `ntlm,!kerberos`; vacío negocia |
| `kdc-url` | `KerberosKdcUrl` | URL del KDC o del proxy KDC; tiene prioridad sobre DNS SRV y krb5.conf |
| `kerberos-cache` | `KerberosCache` | Ruta a un archivo de caché de credenciales (ccache); uso avanzado |

Este parche se basa en el trabajo original de [GUACAMOLE-2057](https://issues.apache.org/jira/browse/GUACAMOLE-2057) (PR #581 de guacamole-server), adaptado para FreeRDP 3.x en Debian 13. Diferencias con el original: se eliminó la rama de código de FreeRDP 2, se corrigió una fuga de memoria de `guac_strdup()` y se corrigieron erratas.

### Solución de problemas

**Activa el rastreo de Kerberos** añadiendo al archivo de entorno de rustguac:

```bash
echo 'KRB5_TRACE=/dev/stderr' >> /opt/rustguac/env
sudo systemctl restart rustguac
# Ver la salida del rastreo:
journalctl -u rustguac -f
```

**Prueba Kerberos manualmente** desde el servidor guacd:

```bash
# Comprobar los registros DNS SRV
dig SRV _kerberos._tcp.EXAMPLE.COM

# Probar a obtener un ticket
kinit user@EXAMPLE.COM
klist

# Probar RDP directamente con xfreerdp3
xfreerdp3 /v:server.example.com /u:user@EXAMPLE.COM /d:EXAMPLE.COM \
  /auth-pkg-list:'!ntlm,kerberos' /cert:ignore
```

**Problemas habituales:**

| Problema | Causa | Solución |
|---------|-------|-----|
| La conexión se queda colgada indefinidamente | `/etc/krb5.conf` roto con entradas de KDC inaccesibles | Elimina o corrige krb5.conf, o usa `kdc-url` en su lugar |
| "Authentication failed" | Formato de nombre de usuario incorrecto, KDC inaccesible o dominio incorrecto | Usa el formato UPN (`user@REALM`), comprueba la conectividad con el KDC |
| "Clock skew too great" | Hora desincronizada más de 5 minutos | Configura NTP: `timedatectl set-ntp true` |
| Kerberos falla, sin retorno a NTLM | `auth-pkg` establecido en `kerberos` desactiva NTLM | Corrige la configuración de Kerberos, o usa el valor predeterminado (negociar) para permitir el retorno |
| "Cannot resolve host" / fallo de SPN | El nombre de host RDP es una IP o un nombre corto | Usa un FQDN (p. ej., `server.example.com`, no `server` ni `10.0.1.5`) |
| El TGT funciona pero el TGS falla | Discrepancia de SPN: el nombre de host no coincide con el objeto de equipo de AD | Comprueba que el nombre de host coincide con el nombre DNS de la cuenta de equipo de AD |

---

## Unidad / transferencia de archivos / cifrado LUKS

rustguac admite la transferencia de archivos en las sesiones RDP y SSH.

### Redirección de unidades RDP

Cuando la unidad está habilitada, cada sesión RDP obtiene un directorio propio dentro de `drive_path`. guacd lo monta como una unidad virtual visible en la sesión remota de Windows (p. ej., "Shared Drive" en el Explorador).

- Los archivos son **temporales**: el directorio de la sesión se elimina cuando termina la sesión (configurable)
- La unidad aparece como una unidad de red en la sesión de Windows
- La subida y la descarga pueden habilitarse o deshabilitarse de forma independiente

```toml
[drive]
enabled = true
drive_path = "/mnt/rustguac-drives"
drive_name = "Shared Drive"
allow_download = true
allow_upload = true
cleanup_on_close = true
retention_secs = 0

[rdp]
allow_printing = false
printing_method = "download" # o "trigger_print" para abrir el diálogo de impresión local del navegador
```

#### Comportamiento de la limpieza

| Ajuste | Predeterminado | Qué hace |
|---------|---------|-------------|
| `cleanup_on_close` | `true` | Si se elimina el directorio de unidad de la sesión cuando termina la sesión. Establécelo en `false` para dejar los archivos en disco (siguen limitados al subdirectorio con el UUID de la sesión dentro de `drive_path`). |
| `retention_secs` | `0` | Cuando `cleanup_on_close = true`, cuánto esperar tras el final de la sesión antes de eliminar el directorio. `0` lo elimina de inmediato. **No tiene efecto cuando `cleanup_on_close = false`**: sin limpieza, el temporizador de retención nunca se inicia. |

Cada sesión obtiene su propio subdirectorio dentro de `drive_path`, con el UUID de la sesión como nombre, así que los archivos no persisten *entre* sesiones ni siquiera con `cleanup_on_close = false`. La persistencia entre sesiones (un modelo de "unidad personal") no está soportada actualmente; el ajuste solo controla si los artefactos en disco de una sesión terminada permanecen.

### SFTP en SSH

En las sesiones SSH, la transferencia de archivos por SFTP se realiza directamente entre el navegador y el servidor SSH de destino a través de guacd. No se guarda ningún archivo en el servidor rustguac.

### Cifrado LUKS

Para el almacenamiento de unidades RDP, `drive_path` puede estar respaldado por un volumen cifrado con LUKS. La clave de cifrado se guarda en Vault y el volumen solo se desbloquea mientras rustguac está en ejecución.

```toml
[drive]
enabled = true
drive_path = "/mnt/rustguac-drives"
luks_device = "/opt/rustguac/drives.luks"
luks_name = "rustguac-drives"
luks_key_path = "rustguac/luks-key"
```

#### Ciclo de vida de LUKS

Al arrancar:
1. Lee la clave de cifrado del KV de Vault
2. Abre el contenedor LUKS mediante `sudo cryptsetup open --type luks --key-file=-`
3. Monta el dispositivo mapeado en `drive_path`
4. Asigna la propiedad al usuario rustguac

Al apagar:
1. Desmonta el volumen
2. Cierra el contenedor LUKS mediante `sudo cryptsetup close`

La clave se pasa a cryptsetup por stdin: nunca en la línea de comandos ni escrita en disco.

#### Configuración inicial

Ejecuta el script de configuración interactivo:

```bash
sudo /opt/rustguac/bin/drive-setup.sh
```

Esto crea el archivo contenedor LUKS, genera una clave de cifrado aleatoria, guarda la clave en Vault y configura las reglas de sudoers necesarias.

#### Reglas de sudoers

El usuario rustguac necesita permisos sudo concretos para las operaciones LUKS. Se instalan automáticamente en `/etc/sudoers.d/rustguac-drive`:

```
rustguac ALL=(root) NOPASSWD: /usr/sbin/cryptsetup open --type luks --key-file=- <device> <name>
rustguac ALL=(root) NOPASSWD: /usr/sbin/cryptsetup close <name>
rustguac ALL=(root) NOPASSWD: /usr/bin/mount -o nosuid\,nodev\,noexec /dev/mapper/<name> <mount_point>
rustguac ALL=(root) NOPASSWD: /usr/bin/umount <mount_point>
rustguac ALL=(root) NOPASSWD: /usr/bin/chown -h <uid>\:<gid> <mount_point>
```

`<uid>` y `<gid>` son los identificadores numéricos del usuario rustguac (`id -u rustguac`, `id -g rustguac`). Cada regla es un comando exacto. No uses nunca un comodín (`*`) en ellas: en sudoers un comodín también coincide con espacios, así que una regla como `chown *:* <mount_point>` permite al usuario rustguac añadir cualquier archivo al comando y apropiárselo, con lo que obtiene root. drive-setup.sh anterior a 1.17.4 instalaba una regla así; al actualizar el paquete se reescribe. El archivo del contenedor LUKS pertenece a root, ya que solo `sudo cryptsetup` lo abre. `mount` y `chown` siguen los enlaces simbólicos, así que el punto de montaje debe estar en directorios que pertenezcan a root y que otros usuarios no puedan escribir (como el predeterminado `/mnt/rustguac-drives`); rustguac se niega a montar en cualquier otro sitio. Si escribiste estas reglas a mano en un archivo distinto de `/etc/sudoers.d/rustguac-drive`, sustitúyelas por las de arriba al actualizar a 1.17.4: el comando mount ahora pasa `-o nosuid,nodev,noexec`, que las reglas antiguas no permiten.

---

## Proxy inverso HAProxy

Se proporciona una configuración de ejemplo de HAProxy en `haproxy.example.cfg`. Es el patrón de despliegue en producción recomendado.

Para configuraciones con nginx, Caddy, Apache y Traefik, consulta [reverse-proxies.md](reverse-proxies.md), y ten en cuenta el problema con `%2F` documentado allí si te encuentras con errores 404 en subcarpetas anidadas.

### Características

- **Terminación TLS** en HAProxy con conjuntos de cifrado modernos (TLS 1.2+, ECDHE)
- **Redirección de HTTP a HTTPS**
- **Gestión de X-Forwarded-For**: elimina las cabeceras entrantes y añade la IP real del cliente
- **Soporte de WebSocket**: `timeout tunnel 8h` para sesiones de larga duración, y `h2-workaround-bogus-websocket-clients` para mantener los WebSockets en HTTP/1.1 (sin ello, las sesiones de Firefox se cortan cuando HTTP/2 está activado; consulta [reverse-proxies.md](reverse-proxies.md#websockets-over-http2))
- **Comprobaciones de estado** contra `/api/health`
- **Protección contra Slowloris**: `timeout http-request 10s`
- **Cabecera HSTS**: `max-age=31536000; includeSubDomains`

### Ejemplo mínimo

```
frontend https
    bind *:443 ssl crt /etc/ssl/private/rustguac.pem alpn h2,http/1.1
    bind *:80
    http-request redirect scheme https unless { ssl_fc }
    http-request del-header X-Forwarded-For
    option forwardfor
    default_backend rustguac

backend rustguac
    option httpchk GET /api/health
    server rustguac 127.0.0.1:8089 ssl verify none check inter 30s
```

rustguac debe confiar en la IP de HAProxy:

```toml
trusted_proxies = ["127.0.0.1/32"]
```

### Doble TLS

En la configuración predeterminada, el tráfico se cifra dos veces en el loopback:
1. HAProxy termina la conexión TLS del cliente
2. HAProxy se conecta a rustguac por TLS (el propio certificado autofirmado de rustguac)

Es una doble precaución para entornos en los que incluso el tráfico de loopback debe ir cifrado.

---

## Acceso Zero Trust con Knocknoc

[Knocknoc](https://knocknoc.io) proporciona control de acceso a la red basado en la identidad. La integración funciona en la capa de HAProxy: knocknoc-agent añade y elimina dinámicamente las IP de los clientes en las ACL de HAProxy mediante el socket de administración.

### Cómo funciona

1. El usuario se autentica a través de Knocknoc (SSO, MFA, etc.)
2. knocknoc-agent añade la IP del usuario a la ACL #600 de HAProxy mediante el socket de administración
3. HAProxy permite el acceso a la página de inicio de sesión (solo la ruta `/`)
4. El usuario inicia sesión mediante OIDC (la capa de autenticación propia de rustguac)
5. Cuando la sesión de Knocknoc caduca, la IP se elimina de la ACL

### Qué queda protegido

Solo la página principal (`/`) queda protegida tras Knocknoc. Todas las demás rutas pasan a la autenticación propia de rustguac:

- `/api/*`: autenticación con clave de API o sesión OIDC
- `/auth/*`: flujo de inicio de sesión/callback de OIDC
- `/ws/*`: conexiones WebSocket (autenticación de sesión)
- `/share/*`: enlaces para compartir (autenticación con token de compartición)

Así, los callbacks de OIDC y los enlaces para compartir funcionan aunque el usuario no se haya autenticado a través de Knocknoc, mientras la interfaz de inicio de sesión queda oculta a escáneres y bots.

### Configuración de HAProxy

```
# Socket de administración para knocknoc-agent
stats socket /run/haproxy/admin.sock mode 0660 level admin

# ACL dinámica (el ID de ACL 600 debe coincidir con la configuración de Knocknoc)
acl knoc_rustguac src -u 600
acl is_root path /

# Proteger solo la página principal
use_backend rustguac if is_rustguac is_root knoc_rustguac
use_backend denied   if is_rustguac is_root
use_backend rustguac if is_rustguac
```

### Comprobar el estado de la ACL

```bash
echo "show acl #600" | socat stdio /run/haproxy/admin.sock
```
