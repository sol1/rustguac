---
source_sha256: 818bb1627e71928c7b53eccfd557846eb908af02546b88453dc3e2c75ae8d9ee
---

# Integracja z NetBox

rustguac integruje się z [NetBox](https://netbox.dev/), zapewniając dostęp do zdalnej konsoli jednym kliknięciem ze stron urządzeń. Nie jest potrzebna żadna wtyczka NetBox: integracja korzysta z wbudowanych w NetBox mechanizmów Custom Links, Custom Fields i Event Rules.

**Uwaga:** Custom Links i szablony treści webhooków w NetBox używają składni szablonów **Jinja2**. Argumenty filtrów podaje się w nawiasach, czyli `default('ssh')`, a nie w składni z dwukropkiem z Django (`default:'ssh'`). Dostępne są tylko standardowe filtry Jinja2 (np. `lower`, `default`, `split`). Filtry Ansible, takie jak `regex_replace`, i filtry Django, takie jak `cut`, **nie** są dostępne. Custom Links używają dla pól niestandardowych `object.cf.field_name`; szablony treści webhooków używają `data.custom_fields.field_name` (serializacja REST API).

## Custom Fields

Należy przejść do **Customization > Custom Fields** i utworzyć poniższe pola. Każde z nich należy przypisać do **dcim > device** (oraz **virtualization > virtual machine**, jeśli używane są maszyny wirtualne).

| Nazwa | Typ | Domyślnie | Opis |
|------|------|---------|-------------|
| `console_enabled` | Boolean | false | Włączenie na żądanie: włącza linki do zdalnej konsoli na stronie urządzenia |
| `console_mode` | Selection: `addressbook`, `adhoc` | - | Sposób łączenia: przez wpis w Połączeniach (dane logowania z Vault) lub ad hoc (bezpośrednio na adres IP) |
| `remote_protocol` | Selection: `ssh`, `rdp`, `vnc`, `web` | - | Protokół dla połączeń ad hoc oraz główny protokół synchronizowanego wpisu |
| `remote_port` | Integer | - | Nadpisanie portu dla `remote_protocol` (puste oznacza domyślny port protokołu) |
| `remote_protocols` | Multiple selection: `ssh`, `rdp`, `vnc`, `web` | - | Opcjonalne. Dodatkowe protokoły synchronizowanego wpisu, oprócz `remote_protocol` (zob. [Wpisy z wieloma protokołami](#multi-protocol-entries)) |
| `remote_ports` | JSON | - | Opcjonalne. Porty dla protokołów, które nie używają standardowego portu, np. `{"ssh": 2222, "web": 8443}` |

Pole `console_enabled` jest głównym przełącznikiem: dopóki nie zostanie zaznaczone, żadne linki się nie pojawiają. Pole `console_mode` określa, który link jest wyświetlany:

- **`addressbook`**: łączy przez wpis Połączeń w Vault. Dane logowania są zarządzane w Vault i nigdy nie pojawiają się w adresie URL. Wymaga pasującej nazwy wpisu (nazwa urządzenia małymi literami). Minimalna rola: **operator**.
- **`adhoc`**: łączy bezpośrednio z głównym adresem IP urządzenia. Brak zapisanych danych logowania: użytkownik widzi okno logowania guacd. Minimalna rola: **poweruser**.

## Custom Links

Należy utworzyć **dwa** Custom Links w **Customization > Custom Links**. Każdy link jest wyświetlany tylko wtedy, gdy `console_mode` odpowiada jego trybowi, więc na urządzeniu pojawia się tylko jeden z nich.

### Link 1: Konsola Połączeń (zielony)

| Ustawienie | Wartość |
|---------|-------|
| Content Types | dcim > device, virtualization > virtual machine |
| Name | Console |
| Button class | Green |
| New window | Yes |

**Tekst linku (Link text):**
```
{% if object.primary_ip4 and object.cf.console_enabled and object.cf.console_mode == 'addressbook' %}Console{% endif %}
```

**Adres linku (Link URL):**
```
https://console.example.com/api/connect?scope=shared&folder=production&entry={{ object.name | lower }}
```

`production` należy zastąpić nazwą swojego folderu w Połączeniach. Nazwa wpisu musi odpowiadać nazwie urządzenia w Vault zapisanej małymi literami.

Link otwiera główny protokół wpisu. Aby udostępnić każdy protokół [wpisu z wieloma protokołami](#multi-protocol-entries), należy dodać `&protocol=<name>` (nazwa protokołu, czyli jego typ, o ile nie nadano mu innej nazwy, np. `ssh`). Dla każdego protokołu należy utworzyć osobny Custom Link z tą samą wartością **Group name** (np. `Console`), a NetBox pokaże je jako jedną rozwijaną listę Console:

| Name | Group name | Link text | Link URL kończy się na |
|------|-----------|-----------|------------------|
| Console SSH | Console | `{% if object.cf.console_enabled and object.cf.console_mode == 'addressbook' and ('ssh' == (object.cf.remote_protocol or 'ssh') or 'ssh' in (object.cf.remote_protocols or [])) %}SSH{% endif %}` | `&protocol=ssh` |
| Console RDP | Console | to samo, z `'rdp'` | `&protocol=rdp` |
| Console Web | Console | to samo, z `'web'` | `&protocol=web` |

Link wskazujący protokół, z którego użytkownik nie może korzystać (zob. [dostęp do protokołów](roles-and-access-control.md#entry-and-protocol-access)), zgłasza, że wpis nie ma takiego protokołu, tak samo jak dla protokołu, który nie istnieje.

### Link 2: SSH ad hoc (niebieski kontur)

| Ustawienie | Wartość |
|---------|-------|
| Content Types | dcim > device, virtualization > virtual machine |
| Name | Quick SSH |
| Button class | Blue (outline) |
| New window | Yes |

**Tekst linku (Link text):**
```
{% if object.primary_ip4 and object.cf.console_enabled and object.cf.console_mode == 'adhoc' %}Quick SSH{% endif %}
```

**Adres linku (Link URL):**
```
https://console.example.com/api/connect?hostname={{ object.primary_ip4.address.ip }}&protocol={{ object.cf.remote_protocol | default('ssh') }}{% if object.cf.remote_port %}&port={{ object.cf.remote_port }}{% endif %}
```

### Włączanie na urządzeniu

1. Edytować urządzenie w NetBox
2. Zaznaczyć **Console Enabled**
3. Ustawić **Console Mode** na `addressbook` lub `adhoc`
4. (Tylko ad hoc) Opcjonalnie ustawić **Remote Protocol** i **Remote Port**
5. Zapisać: na stronie urządzenia pojawi się odpowiedni przycisk

Aby włączyć to na wielu urządzeniach naraz, można użyć funkcji **bulk edit** w NetBox.

### Wymagane role

| Tryb | Minimalna rola | Opis |
|------|-------------|-------------|
| Połączenia | operator | Łączy przez wpis w Vault (dane logowania z Vault) |
| Ad hoc | poweruser | Tworzy sesję bezpośrednio do nazwy hosta |

## Synchronizacja Połączeń sterowana webhookami

Urządzenia z NetBox można automatycznie synchronizować z Połączeniami rustguac przechowywanymi w Vault za pomocą Event Rules i webhooków. Dzięki temu wpisy w Połączeniach pozostają zgodne z NetBox: gdy urządzenie zostanie utworzone lub zaktualizowane, w Vault tworzony jest odpowiadający mu wpis.

### Filtrowanie: kontrola nad tym, co jest synchronizowane

**Warunki** (conditions) Event Rule pozwalają synchronizować tylko wybrane urządzenia. Można filtrować według dowolnej kombinacji poniższych kryteriów:

**Według pola console_enabled** (zalecane):
```json
{
  "and": [
    {"attr": "status.value", "value": "active"},
    {"attr": "custom_fields.console_enabled", "value": true}
  ]
}
```

**Według tagu**:
```json
{
  "and": [
    {"attr": "status.value", "value": "active"},
    {"attr": "tags.slug", "op": "contains", "value": "remote-console"}
  ]
}
```

**Według lokalizacji (site)**:
```json
{
  "and": [
    {"attr": "status.value", "value": "active"},
    {"attr": "site.slug", "value": "dc1"}
  ]
}
```

**Według roli urządzenia**:
```json
{
  "and": [
    {"attr": "status.value", "value": "active"},
    {"attr": "role.slug", "value": "server"}
  ]
}
```

### Tworzenie webhooka: urządzenie utworzone/zaktualizowane

1. **Utworzyć Event Rule** (**Operations > Event Rules**):
   - Name: `rustguac-sync-create`
   - Content Types: dcim > device
   - Events: Object created, Object updated
   - Conditions: własny filtr (zob. wyżej)
   - Action type: Webhook

2. **Utworzyć webhook**:
   - Name: `rustguac-sync-create`
   - URL: `https://console.example.com/api/addressbook/folders/shared/netbox-sync/entries/{{ data.name | lower }}?move=true`
   - HTTP method: PUT
   - HTTP content type: `application/json`
   - Additional headers:
     ```
     Authorization: Bearer <admin-api-key>
     ```
   - Body template (jeden protokół na urządzenie; szablon synchronizujący kilka protokołów opisuje [Wpisy z wieloma protokołami](#multi-protocol-entries)):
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

     **Ważne:** Pole wpisu to `type`, a nie `session_type` (odpowiada formatowi przechowywania w Vault). Nazwa hosta używa `.split('/')[0]`, aby usunąć prefiks CIDR z adresów IP w NetBox (np. `10.0.0.1/24` → `10.0.0.1`). Należy unikać filtrów `regex_replace` i `cut`: nie są dostępne w środowisku Jinja2 NetBox.

     `PUT` tworzy wpis przy pierwszym napotkaniu urządzenia, a potem go aktualizuje, zachowując każde hasło lub klucz, które ktoś w międzyczasie zapisał w nim w Vault (NetBox nie przechowuje sekretów, więc webhook nigdy ich nie wysyła). `external_id` to identyfikator urządzenia w NetBox z prefiksem, dzięki któremu urządzenie i maszyna wirtualna o tym samym numerycznym identyfikatorze nie mogą się pomylić; od tej chwili wpis jest dopasowywany właśnie po nim, więc zmiana nazwy urządzenia w NetBox jest tu zmianą nazwy, a nie drugim wpisem obok osieroconego.

     `?move=true` ma znaczenie, gdy folder jest wyliczany z urządzenia, na przykład jeden folder na dzierżawcę (tenant): `.../folders/shared/{{ data.tenant.slug }}/entries/{{ data.name | lower }}?move=true`. Gdy urządzenie zmienia dzierżawcę, wpis z jego `external_id` zostaje odnaleziony w folderze dawnego dzierżawcy i przeniesiony do nowego tym samym przeniesieniem po stronie serwera, którego używa strona Połączenia, więc jego hasło, klucz i zmienne danych logowania przenoszą się razem z nim; następnie stosowana jest aktualizacja. Wpisy, które jedynie mają taką samą nazwę jak urządzenie w innych folderach (dwóch dzierżawców może mieć każdy swój `fw01`), nigdy nie są zmieniane. Przeniesienie zapisanych danych logowania do folderu o innym gronie odbiorców wymaga uprawnienia `folders.manage_access`, które ma administracyjny klucz API; klucz z węższą rolą otrzymuje przy takim przeniesieniu `403` i nic się nie zmienia. Pełne zasady i odpowiedzi opisuje [`PUT .../entries/:entry`](api.md#put-apiaddressbookfoldersscopefolderentriesentry-admin).

     Przy jednym folderze na dzierżawcę należy najpierw utworzyć folder każdego dzierżawcy (zob. [Przygotowanie folderu](#folder-setup)). Webhook zapisze dane do folderu bez ustawień, ale dopóki nie ma on listy `allowed_groups` lub `allowed_users`, widzą go tylko administratorzy.

     **Przejście ze starszego webhooka `POST`.** `POST` zapisuje cały wpis przy każdym utworzeniu lub aktualizacji, więc hasło dodane ręcznie do synchronizowanego wpisu było tracone przy następnej synchronizacji. Należy zmienić zarówno adres URL, jak i metodę zgodnie z powyższym szablonem. Wpisy utworzone przez stary webhook nie mają jeszcze `external_id`; każdy z nich otrzymuje go przy następnej aktualizacji swojego urządzenia, o ile nadal znajduje się w tym samym folderze i pod tą samą nazwą. Jeśli urządzenie zostało już przeniesione lub przemianowane w NetBox, dostaje nowy wpis, a stary pozostaje do ręcznego usunięcia.

     Przy pierwszym napotkaniu urządzenia rustguac odczytuje każdy wpis w zakresie, szukając jego `external_id`, więc pierwsza synchronizacja tysięcy urządzeń naraz jest powolna. Aktualizacje urządzenia, które już ma wpis, nie wymagają przeszukiwania.

### Wpisy z wieloma protokołami

Wpis może oferować kilka dróg dostępu do jednego urządzenia, na przykład RDP, SSH i jego interfejs webowy, każdą z własnym portem oraz, w razie potrzeby, danymi logowania i [regułami dostępu](roles-and-access-control.md#entry-and-protocol-access). Treści wysyłane przez webhook nie zawierają reguł, więc nigdy nie zmienia on reguł ustawionych na wpisie w rustguac: aktualizacja zachowuje te, które pomija. `remote_protocol` pozostaje głównym protokołem (tym, który otwiera zwykły link Console), a `remote_port` jego portem. Należy dodać opcjonalne pola niestandardowe `remote_protocols` i `remote_ports` z powyższej tabeli i użyć tego szablonu treści zamiast poprzedniego:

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

Dla urządzenia z `remote_protocol: rdp`, `remote_protocols: [ssh, web]` i `remote_ports: {"ssh": 2222, "web": 8443}` wynikiem jest:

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

- Pola hosta (`hostname`, `display_name`, `prompt_credentials`, `external_id`) dotyczą każdego protokołu. Protokół bez portu używa standardowego portu swojego typu (SSH 22, RDP 3389, VNC 5900); protokół web dostaje zamiast tego adres URL.
- Urządzenie bez nowych pól daje pojedyncze `{"type": "ssh"}` (lub swój `remote_protocol`), zapisywane dokładnie tak, jak zapisuje je szablon jednoprotokołowy, więc można zmienić szablon bez ruszania istniejących wpisów.
- Hasła i klucze zapisane we wpisie są przy każdej synchronizacji zachowywane osobno dla każdego protokołu, dopasowywane po nazwie protokołu; tak samo zachowywane są te na poziomie hosta.
- Treść jest pełną listą protokołów: protokół dodany ręcznie w rustguac do synchronizowanego wpisu zostanie usunięty przy następnej synchronizacji urządzenia. Zamiast tego należy dodać go w NetBox (`remote_protocols`).
- Powyższy szablon jednoprotokołowy nadal działa bez zmian. Jest równoważny liście `protocols` z jednym elementem.
- Każda instancja rustguac współdzieląca Vault musi działać w wersji obsługującej wpisy z wieloma protokołami, zanim jakiekolwiek urządzenie dostanie drugi protokół: starsze wersje nie potrafią odczytać takiego wpisu i go pomijają (zob. [Migracja](migration.md)).

### Tworzenie webhooka: urządzenie usunięte

1. **Utworzyć Event Rule**:
   - Name: `rustguac-sync-delete`
   - Content Types: dcim > device
   - Events: Object deleted
   - Action type: Webhook

2. **Utworzyć webhook**:
   - Name: `rustguac-sync-delete`
   - URL: `https://console.example.com/api/addressbook/folders/shared/netbox-sync/entries/{{ data.name | lower }}`
   - HTTP method: DELETE
   - Additional headers:
     ```
     Authorization: Bearer <admin-api-key>
     ```

   Jeśli webhook tworzący wylicza folder (na przykład `{{ data.tenant.slug }}`), należy użyć tutaj tego samego wyrażenia. Każda aktualizacja przeniosła już wpis do bieżącego folderu i nazwy urządzenia, więc właśnie tam znajdzie go usuwanie.

### Przygotowanie folderu

Zanim webhooki będą mogły tworzyć wpisy, należy utworzyć folder docelowy przez API:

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

## Wspólne SSO

Zarówno NetBox, jak i rustguac obsługują uwierzytelnianie OIDC. Gdy oba są skonfigurowane z tym samym dostawcą OIDC (Authentik, Keycloak, Okta itp.), użytkownicy uwierzytelniają się raz i mają sesje w obu aplikacjach. Custom Link w NetBox otwiera rustguac, który rozpoznaje istniejącą sesję SSO, więc nie pojawia się drugie okno logowania.

## Przykład: pełna konfiguracja

1. Skonfigurować rustguac z OIDC (zob. [Integracje > OIDC](integrations.md))
2. Skonfigurować NetBox z tym samym dostawcą OIDC
3. Utworzyć cztery pola niestandardowe (`console_enabled`, `console_mode`, `remote_protocol`, `remote_port`), a dla wpisów z wieloma protokołami także `remote_protocols` i `remote_ports`
4. Utworzyć dwa Custom Links (Console zielony, Quick SSH niebieski)
5. Na urządzeniach, które mają być włączone: zaznaczyć `console_enabled`, ustawić `console_mode`
6. Dla trybu Połączeń: upewnić się, że w Vault istnieją pasujące wpisy (utworzone ręcznie lub przez synchronizację webhookiem)
7. Użytkownicy klikają przycisk na stronie urządzenia i trafiają do sesji
