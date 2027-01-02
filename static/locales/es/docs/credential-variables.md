---
source_sha256: 758355f63d6928cb590feda753114345fb72530036f20f519425ef3b8637d929
---

# Variables de credenciales

Las variables de credenciales permiten que las entradas de Conexiones hagan referencia a credenciales compartidas por su nombre en lugar de guardar las contraseñas directamente. Cada usuario mantiene sus propios valores de credenciales en Vault mediante el diálogo **Mis credenciales** (el enlace **Credenciales** de la navegación superior, o el menú del engranaje). Al iniciarse una sesión, rustguac sustituye las variables por los valores guardados del usuario.

Esto ofrece una experiencia parecida al paso de credenciales LDAP de Apache Guacamole (los usuarios inician sesión una vez y las sesiones simplemente funcionan) sin que rustguac tenga que conectarse a LDAP. Las credenciales permanecen en Vault, nunca en disco ni en el navegador.

## Cómo funciona

1. **El admin** crea entradas de Conexiones con referencias a variables como `$corp_username` y `$corp_password` en los campos de credenciales
2. **Los usuarios** abren **Mis credenciales** desde el menú del engranaje y rellenan sus valores (guardados por usuario en Vault)
3. **Al conectar**, rustguac sustituye las variables. Si están todas definidas, la sesión se inicia sin preguntar nada. Si falta alguna, se le pide al usuario.

## Nombres de las variables

Las variables empiezan por `$` y siguen el patrón `$<domain>_<suffix>`:

| Patrón | Propósito | Tipo de campo |
|---------|---------|------------|
| `$<domain>_username` | Nombre de usuario | Texto |
| `$<domain>_password` | Contraseña | Contraseña (oculta) |
| `$<domain>_domain` | Dominio AD/Windows | Texto |
| `$<domain>_key` | Clave privada SSH | Área de texto |

El `<domain>` es un nombre lógico que elige el admin para agrupar credenciales relacionadas, por ejemplo `corp`, `jumpcloud`, `lab` o `cloud-prod`. Varias entradas pueden hacer referencia al mismo dominio, así que los usuarios configuran sus credenciales una sola vez.

**Caracteres permitidos:** letras minúsculas, números, guiones bajos y guiones. Por ejemplo: `$corp_username`, `$jump-host_password`, `$cloud-prod_key`.

## Ejemplo

Un admin crea dos entradas de Conexiones:

- **Production SSH**: usuario `$corp_username`, contraseña `$corp_password`
- **Staging SSH**: usuario `$corp_username`, contraseña `$corp_password`

Ambas hacen referencia al mismo dominio `corp`. Un usuario abre **Mis credenciales**, rellena una vez su usuario y contraseña de `corp`, y las dos entradas funcionan sin más preguntas.

Una entrada también puede mezclar variables con valores fijos. Por ejemplo, una entrada RDP puede tener un nombre de host y un puerto fijos pero usar `$ad_username`, `$ad_password` y `$ad_domain` para las credenciales.

## Importar desde Guacamole

Al migrar desde Apache Guacamole, el comando `import-guacamole` puede convertir los tokens de paso de credenciales `${GUAC_USERNAME}` / `${GUAC_PASSWORD}` de Guacamole directamente en variables de credenciales con su opción `--map`, de modo que las conexiones importadas llegan ya enlazadas con Mis credenciales. Consulta [Asignar tokens de credenciales](migration.md#mapping-credential-tokens).

## Dónde se pueden usar las variables

Las variables de credenciales se expanden al conectar en los siguientes campos de la entrada:

| Campo | Se aplica a | Notas |
|-------|------------|-------|
| `username` | SSH, RDP, VNC, Web | Nombre de usuario de autenticación en el destino |
| `password` | SSH, RDP, VNC, Web | Contraseña de autenticación en el destino |
| `domain` | RDP | Dominio AD/Windows |
| `private_key` | SSH | Contenido de la clave privada SSH |

Las entradas VDI no pueden usar variables de credenciales: `container_username` y `container_password` son fijos en la entrada o se derivan por usuario, y una entrada con una `$variable` en cualquiera de los dos se rechaza al conectar. El nombre de cuenta elige el contenedor y el directorio personal, así que una variable permitiría a cualquier operador nombrar la cuenta de otro usuario, o `root` (consulta [Patrón B de VDI](vdi.md#pattern-b-baked-in-account-for-images-with-fixed-credentials)).

Tus valores se envían al host que nombra la entrada cuando te conectas, así que solo están tan seguros como lo sean las personas que pueden editar esa entrada: cualquiera con `connections.edit` (o con acceso de escritura a la ruta de Vault) decide adónde se conecta una entrada. Reserva las variables para credenciales que escribirías igualmente en ese host, y da `connections.edit` solo a personas a las que confiarías esas credenciales (consulta [Roles y control de acceso](roles-and-access-control.md)).

### Conexiones ad hoc

**Conectar a un host** (junto al cuadro de búsqueda en todas las páginas) (poweruser y superiores) acepta tus propias variables en sus campos de credenciales, así que una clave SSH que usas en todas partes se elige en lugar de pegarse: selecciona `$my_ssh_key` de la lista bajo el campo de clave privada, o escribe un nombre que sugiera el campo de usuario. Al navegador solo llegan los nombres de las variables; el servidor los resuelve a partir de tus Mis credenciales al conectar, exactamente igual que para una entrada guardada, y un nombre que no has definido se notifica antes de que se conecte nada.

Solo se usan tus propias variables, y las credenciales predeterminadas de carpeta nunca se aplican (una conexión ad hoc no tiene carpeta). Las variables en las credenciales del host de salto no se resuelven. Un admin que guarda una conexión ad hoc como entrada (**Guardar como entrada**) guarda las referencias `$name`, no los valores. `POST /api/sessions` no resuelve variables; consulta [`POST /api/addressbook/adhoc/connect`](api.md#post-apiaddressbookadhocconnect).

## Diálogo Mis credenciales

Ábrelo desde el enlace **Credenciales** de la barra de navegación superior, o desde el
menú del engranaje. El diálogo:

- Muestra todas las variables de credenciales usadas en las entradas a las que el usuario tiene acceso, incluidas las de las [credenciales predeterminadas de carpeta](#folder-default-credentials) que toman prestadas las entradas
- Agrupa las variables por prefijo de dominio, con cada grupo plegable
- Ofrece un cuadro de filtro (visible cuando la lista es larga) para buscar una variable por nombre o dominio
- Indica cuántas entradas usan cada variable
- Oculta los campos de contraseña y clave (los valores guardados no se muestran, pero un marcador confirma que existen)
- Desplaza su contenido mientras el título y los botones Guardar/Cerrar permanecen fijos, de modo que sigue siendo usable con muchas variables
- Admite guardados parciales: rellena lo que tengas ahora y vuelve más tarde para el resto

### Encontrar lo que falta configurar

La página Conexiones muestra las credenciales que faltan antes de que falle una conexión:

- Una etiqueta **"faltan credenciales"** marca las entradas que necesitan una variable que aún no has definido, tanto si la nombra la entrada como sus [credenciales predeterminadas de carpeta](#folder-default-credentials).
- Un aviso que se puede descartar indica cuántas credenciales quedan por configurar. El descarte se recuerda entre recargas y solo vuelve a aparecer si surge una credencial realmente nueva sin definir.

## Degradación gradual

- **Todas las variables definidas:** la sesión se inicia de inmediato, sin preguntas.
- **Faltan algunas:** al conectar se abre Mis credenciales centrado solo en las variables que faltan, y la conexión se reanuda automáticamente cuando las guardas.
- **Ninguna definida:** se pide el conjunto completo de credenciales (igual que en las entradas sin variables).

## Credenciales compartidas y locales (varios Vaults)

Cuando hay más de un backend de Vault configurado (consulta
[Varios backends de Vault](configuration.md)), cada credencial se puede guardar en
el Vault **compartido** (se propaga a todos los sitios) o mantener **local** en esta
instancia. Mis credenciales muestra una casilla **"Compartida entre sitios"** por
credencial; el valor predeterminado para una credencial nueva viene de
`user_credentials_default_scope`. Las lecturas combinan ambos backends (un valor local prevalece
sobre uno compartido del mismo nombre), y cambiar la casilla de una credencial la mueve entre
los dos.

Con un solo Vault hay un único almacén, así que la casilla se oculta y todas las
credenciales se guardan simplemente allí.

Contrapartida que conviene tener en cuenta: una credencial guardada en el Vault compartido no se resolverá
mientras ese Vault esté inaccesible, así que una conexión que haga referencia a ella falla aunque
el destino y el Vault local estén disponibles. Mantén **locales** las credenciales que un sitio nunca debe perder
(por ejemplo, los accesos de emergencia).

## Almacenamiento en Vault

Las credenciales de usuario se guardan en Vault KV v2 en:

```
<base_path>/users/<key>
```

Cada usuario tiene un único secreto de Vault (por backend) que contiene sus pares clave-valor de credenciales. Los nombres de las variables son las claves y los valores en texto plano son los valores. La política de Vault debe permitir lectura/escritura en esta ruta a los usuarios autenticados.

Con varios backends de Vault configurados, las credenciales de un usuario se reparten por ámbito: las credenciales locales están en esta ruta en el backend local, y las compartidas en la misma ruta en el backend compartido. La política `users/*` hace falta en los backends que guarden credenciales.

### La clave del usuario

La clave se forma a partir del correo electrónico que rustguac guarda para el usuario, respetando mayúsculas y minúsculas, de modo que un usuario siempre tiene la misma clave. Adopta una de dos formas:

| Correo electrónico | Clave | Ejemplo |
|-------|-----|---------|
| `local@domain`, con ambas partes usando solo letras, dígitos, `.` y `-` | `local_at_domain` | `alice@example.com` es `alice_at_example.com` |
| Cualquier otro (`+`, `_`, letras no ASCII, etc.) | `~` y el correo con cada byte que no sea letra, dígito, `.` o `-` escrito como `_` seguido de dos dígitos hexadecimales en minúscula | `bob+x@example.com` es `~bob_2bx_40example.com` |

Hay una excepción a la primera forma, descrita más abajo: una cuenta más reciente cuyo `local_at_domain` era la clave antigua de un usuario existente recibe en su lugar la forma `~`. Nunca dos correos comparten clave. Pon entre comillas en la shell las claves que empiezan por `~`, por ejemplo `vault kv get 'secret/rustguac/users/~bob_2bx_40example.com'`.

### Actualizar desde las claves antiguas

Las versiones anteriores usaban `local_at_domain` para cualquier correo, tras eliminar todo carácter que no fuera letra, dígito, `.`, `_` o `-`. Eso permitía que correos distintos compartieran clave (`bob+x@example.com` y `bobx@example.com` eran ambos `bobx_at_example.com`), de modo que un usuario podía leer o sobrescribir las credenciales de otro. Los correos de la primera forma conservan esa clave y para ellos no cambia nada.

La primera vez que esta versión abre su base de datos registra a todos los usuarios existentes y sus claves antiguas. Esas claves antiguas quedan entonces reservadas: una cuenta creada más tarde cuyo `local_at_domain` coincida con una de ellas recibe la forma `~`, así que no puede leer ni sobrescribir lo que hay guardado allí.

Un usuario registrado cuya clave ha cambiado recupera sus credenciales en el primer uso: cuando aún no hay nada guardado bajo la clave nueva y sí hay algo bajo la antigua, rustguac lo copia a la clave nueva y después elimina el secreto antiguo. Eso solo ocurre si ningún otro usuario registrado tenía la misma clave antigua, y solo cuando esta instancia puede ver a todos los usuarios de ese Vault, es decir, un único bloque `[vault]` sin `instance_name` y sin `[vault_shared]` ni `[vault_local]`. En caso contrario no se copia nada, el usuario empieza sin credenciales guardadas y rustguac registra una advertencia con ambas claves. Un admin que sepa que el secreto antiguo pertenece a ese usuario puede copiarlo a mano (leer la clave antigua, escribirla en la nueva) y después eliminar la clave antigua.

Casos que conviene conocer:

- Dos usuarios que ya compartían una clave antigua al actualizar: si uno tiene un correo simple, esa clave sigue siendo suya y sigue leyendo el secreto compartido, incluido todo lo que el otro usuario haya escrito en él. Al otro usuario, y a ambos cuando ninguno de los correos es simple, no se le copia nada.
- Los datos que dejó bajo una clave antigua un usuario eliminado antes de la actualización no se registran ni se reservan. Una cuenta posterior cuyo `local_at_domain` coincida con esa clave los ve como propios. Elimina esos restos a mano (lista `users/` en Vault y compáralo con tus usuarios).
- Con varias instancias sobre un mismo Vault, cada una solo conoce a sus propios usuarios, así que no se copia nada automáticamente. Copia los secretos antiguos a mano y elimínalos después.

### Eliminar un usuario

Las variables de credenciales están en Vault, que pueden compartir otras instancias de rustguac, así que eliminar un usuario (desde la página Admin, la API o `rustguac delete-user`) no las elimina. Un admin borra `users/<key>` (y la clave antigua del usuario, si ningún otro usuario la sigue usando) a mano cuando el usuario ya no esté en ninguna instancia. `rustguac delete-user` muestra la clave.

Un usuario creado de nuevo con el correo de un usuario eliminado (lo que requiere un admin completo, consulta [Eliminar usuarios](roles-and-access-control.md#deleting-users)) recibe una clave nueva, `users/<key>~r<id>`, de modo que las variables de credenciales del usuario eliminado nunca son suyas.

### Política de Vault necesaria

Además de la política de Conexiones existente, añade:

```hcl
# Variables de credenciales de usuario (lectura/escritura de las credenciales propias)
path "secret/data/rustguac/users/*" {
  capabilities = ["create", "read", "update", "delete"]
}
path "secret/metadata/rustguac/users/*" {
  capabilities = ["list", "read", "delete"]
}
```

## Endpoints de la API

| Método | Ruta | Rol | Descripción |
|--------|------|------|-------------|
| `GET` | `/api/me/credentials` | operator+ | Lista las variables guardadas propias (contraseñas ocultas) |
| `PUT` | `/api/me/credentials` | operator+ | Guarda/actualiza las variables propias |
| `GET` | `/api/credential-variables` | operator+ | Lista todas las variables usadas en las entradas accesibles, incluidas las de las credenciales predeterminadas de carpeta que toman prestadas, cada una con `entry_count`, el número de entradas que la necesitan |

## Credenciales predeterminadas de carpeta

Una carpeta puede prestar credenciales a las entradas que no tienen las suyas propias, por tipo de sesión. Así, una entrada creada sin secretos (un webhook de NetBox, una importación masiva) se puede conectar desde el momento en que existe, sin una segunda pasada para completarla. Los admins las definen desde el diálogo de carpeta en Conexiones ("Credenciales predeterminadas") o con los endpoints `/api/addressbook/folders/:scope/:folder/defaults` (consulta la [referencia de la API](api.md)).

### Dónde se guardan

Las credenciales predeterminadas se guardan en Vault en `<folder>/.defaults`, junto al `.config` de la carpeta:

```
<base_path>/shared/<folder>/.config      access settings
<base_path>/shared/<folder>/.defaults    default credentials, keyed by session type
```

```json
{
  "ssh": { "username": "root", "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n..." },
  "web": { "password": "router-password" }
}
```

Cada tipo puede llevar `username`, `password`, `private_key` y `domain`. Un tipo sin contraseña ni clave privada no presta nada (un nombre de usuario por sí solo no puede autenticar). La política de Vault de Conexiones existente cubre esta ruta; no hace falta cambiar la política. `.defaults` es un nombre reservado, como `.config`: nunca aparece como entrada y ninguna entrada puede llamarse así.

### Cómo se aplican

Al conectar, una entrada sin contraseña ni clave privada propias, y que no esté configurada con `prompt_credentials` ni `no_password`, toma las credenciales predeterminadas de su tipo de sesión. El `username` y el `domain` propios de la entrada prevalecen si están definidos; si no, los completan los valores predeterminados. Una entrada con su propio secreto nunca se modifica, y una entrada configurada para pedir credenciales las sigue pidiendo. Esto ocurre en las dos vías de conexión, la página Conexiones (`POST .../entries/:entry/connect`) y los enlaces de conexión rápida (`GET /api/connect?scope=...&folder=...&entry=...`), mediante el mismo resolvedor, así que una entrada que funciona desde la página funciona desde un enlace.

Las entradas cubiertas por credenciales predeterminadas aparecen con `has_credentials: true` e `inherited_credentials: true`, y muestran un marcador `[folder]` en Conexiones.

Una contraseña o un nombre de usuario predeterminados pueden ser una variable de credenciales como `$tenant_password`. Las credenciales predeterminadas se aplican antes de resolver las variables, de modo que cada usuario se conecta con su propio valor de Mis credenciales. Mis credenciales lista estas variables y el marcador "faltan credenciales" de Conexiones las señala hasta que se definen, igual que con las variables de la propia entrada.

### Cubrir entradas que usan variables de credenciales

Una entrada cuyas credenciales son variables (`$acme_username`, `$acme_password`) cuenta como si tuviera las suyas propias, así que las credenciales predeterminadas normales nunca le llegan: a un usuario que no ha definido las variables se le piden. Una carpeta puede activar, por tipo de sesión, que también cubran esas entradas: marca **para $variables** en ese tipo dentro de las credenciales predeterminadas de la carpeta (`"cover_variables": true` en la API). Entonces, al conectar:

1. Un usuario que ha definido todas las variables que usa la entrada se conecta como él mismo, igual que antes.
2. Un usuario que no ha definido **ninguna** se conecta con las credenciales predeterminadas de la carpeta para el tipo de la entrada.
3. A un usuario que ha definido algunas pero no todas se le piden las demás, igual que antes. Su nombre de usuario nunca se combina con la contraseña de la carpeta, ni al revés.

Las credenciales predeterminadas son las mismas que recibiría una entrada sin credenciales en esa carpeta, mediante la misma herencia y el mismo límite de `inherit_from_parent`, así que el respaldo no puede llegar a nadie a quien las credenciales predeterminadas no llegaran ya. No se aplica cuando:

- la entrada está configurada para pedir credenciales;
- la entrada usa una variable en un campo que las credenciales predeterminadas no pueden completar (credenciales de RD Gateway o del contenedor);
- la entrada tiene una contraseña o clave literal propia junto a sus variables;
- las credenciales predeterminadas de su tipo son a su vez variables, o no tienen contraseña ni clave.

Un nombre de usuario literal en la entrada sigue siendo suyo, igual que en una entrada sin credenciales. Las entradas cubiertas aparecen con `variables_fallback: true` y muestran `[folder]` en Conexiones en lugar de "faltan credenciales". Una conexión que usa el respaldo se registra con `credential_source="folder_defaults"`, para que puedas ver cuándo se usó la cuenta compartida.

Esto encaja con una carpeta por cliente con una cuenta de servicio compartida: los ingenieros que tienen su propia cuenta nominal para ese cliente definen las variables y se conectan como ellos mismos, y todos los demás se conectan con la cuenta de servicio, desde una sola entrada por host.

### Herencia y el límite de `inherit_from_parent`

Una subcarpeta sin `.defaults` propio usa el de su antecesor más cercano, por tipo de sesión: para cada tipo prevalece la carpeta más cercana de la ruta, y un tipo que le falte se toma de la siguiente carpeta hacia arriba.

Las credenciales predeterminadas de una carpeta padre solo llegan a una subcarpeta cuando puede abrirla exactamente el mismo público que la carpeta padre: el `.config` de la subcarpeta tiene `inherit_from_parent: true` y no concede `allowed_groups` ni `allowed_users` propios. El recorrido hacia arriba se detiene en cualquier otra carpeta:

- Una carpeta con `inherit_from_parent: false` está aislada en cuanto al acceso (consulta [Roles y control de acceso](roles-and-access-control.md#inheritance)), así que las credenciales predeterminadas de su carpeta padre no pasan a ella.
- Una carpeta que hereda pero además concede grupos o usuarios propios admite a personas que la carpeta padre no admite (el acceso es la unión de ambos), así que las credenciales predeterminadas de su carpeta padre tampoco pasan a ella. De lo contrario, un contratista añadido a `corp/partner` mediante `allowed_users` podría conectarse con la clave de `corp`.

La carpeta donde se detiene el recorrido sigue aplicando su propio `.defaults` a sus entradas y a las subcarpetas que comparten su público. Una carpeta sin `.config`, o con uno escrito antes de que existiera la opción, cuenta como no heredada, exactamente igual que la trata la comprobación de acceso.

### Migración entre Vaults

`rustguac vault-migrate` copia el `.defaults` de cada carpeta junto con su `.config`, así que una división para DR conserva las credenciales predeterminadas; la prueba en seco las lista como `[defaults] <folder>`. Al eliminar una carpeta se elimina también su `.defaults`.

### Entradas web: el usuario puede ver la contraseña

Una entrada **web** con una contraseña predeterminada hace que el autorrelleno de inicio de sesión escriba esa contraseña en la página, igual que una entrada web con su propia contraseña guardada. El usuario puede leerla en la página (un botón de mostrar contraseña, las herramientas de desarrollo del navegador, un formulario que la repite). Considera una contraseña predeterminada web como compartida con todos los que pueden conectarse a través de esa carpeta, y prefiere credenciales por entrada o por usuario (`$variables`) cuando la contraseña deba seguir siendo secreta. Las credenciales predeterminadas de SSH, RDP y VNC se pasan a guacd y nunca llegan al navegador.
