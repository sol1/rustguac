---
source_sha256: 818bb1627e71928c7b53eccfd557846eb908af02546b88453dc3e2c75ae8d9ee
---

# NetBox-Integration

rustguac lässt sich mit [NetBox](https://netbox.dev/) integrieren und bietet so Konsolenzugriff mit einem Klick direkt von den Geräteseiten aus. Es ist kein NetBox-Plugin erforderlich: Die Integration nutzt die in NetBox eingebauten Custom Links, Custom Fields und Event Rules.

**Hinweis:** Custom Links und Body-Templates von Webhooks verwenden in NetBox die Template-Syntax von **Jinja2**. Filterargumente stehen in Klammern, also `default('ssh')`, nicht in der Doppelpunkt-Syntax von Django (`default:'ssh'`). Es stehen nur die Standardfilter von Jinja2 zur Verfügung (z. B. `lower`, `default`, `split`). Ansible-Filter wie `regex_replace` und Django-Filter wie `cut` sind **nicht** verfügbar. Custom Links verwenden `object.cf.field_name` für Custom Fields; Body-Templates von Webhooks verwenden `data.custom_fields.field_name` (die Serialisierung der REST-API).

## Custom Fields

Gehen Sie zu **Customization > Custom Fields** und legen Sie die folgenden Felder an. Weisen Sie jedes davon **dcim > device** zu (und **virtualization > virtual machine**, wenn Sie VMs verwenden).

| Name | Typ | Standard | Beschreibung |
|------|------|---------|-------------|
| `console_enabled` | Boolean | false | Opt-in: aktiviert Konsolenlinks auf der Geräteseite |
| `console_mode` | Selection: `addressbook`, `adhoc` | - | Verbindungsart: über einen Verbindungseintrag (Anmeldedaten aus Vault) oder ad hoc (direkt zur IP) |
| `remote_protocol` | Selection: `ssh`, `rdp`, `vnc`, `web` | - | Protokoll für Ad-hoc-Verbindungen und primäres Protokoll eines synchronisierten Eintrags |
| `remote_port` | Integer | - | Abweichender Port für `remote_protocol` (leer lassen für den Standardport des Protokolls) |
| `remote_protocols` | Multiple selection: `ssh`, `rdp`, `vnc`, `web` | - | Optional. Weitere Protokolle für einen synchronisierten Eintrag, zusätzlich zu `remote_protocol` (siehe [Einträge mit mehreren Protokollen](#multi-protocol-entries)) |
| `remote_ports` | JSON | - | Optional. Ports für Protokolle, die nicht den Standardport verwenden, z. B. `{"ssh": 2222, "web": 8443}` |

Das Feld `console_enabled` ist der Hauptschalter: Solange es nicht aktiviert ist, erscheinen keine Links. Das Feld `console_mode` steuert, welcher Link angezeigt wird:

- **`addressbook`**: verbindet über einen Verbindungseintrag in Vault. Die Anmeldedaten werden in Vault verwaltet und erscheinen nie in der URL. Erfordert einen passenden Eintragsnamen (Gerätename in Kleinbuchstaben). Mindestrolle: **operator**.
- **`adhoc`**: verbindet direkt mit der primären IP des Geräts. Keine gespeicherten Anmeldedaten: Der Benutzer sieht die Anmeldeabfrage von guacd. Mindestrolle: **poweruser**.

## Custom Links

Legen Sie unter **Customization > Custom Links** **zwei** Custom Links an. Jeder Link wird nur dargestellt, wenn `console_mode` zu seinem Modus passt, sodass pro Gerät nur einer erscheint.

### Link 1: Konsole über die Verbindungen (grün)

| Einstellung | Wert |
|---------|-------|
| Content Types | dcim > device, virtualization > virtual machine |
| Name | Console |
| Button class | Green |
| New window | Ja |

**Linktext:**
```
{% if object.primary_ip4 and object.cf.console_enabled and object.cf.console_mode == 'addressbook' %}Console{% endif %}
```

**Link-URL:**
```
https://console.example.com/api/connect?scope=shared&folder=production&entry={{ object.name | lower }}
```

Ersetzen Sie `production` durch den Namen Ihres Ordners in den Verbindungen. Der Eintragsname muss dem Gerätenamen in Kleinbuchstaben in Vault entsprechen.

Der Link öffnet das primäre Protokoll des Eintrags. Um jedes Protokoll eines [Eintrags mit mehreren Protokollen](#multi-protocol-entries) anzubieten, fügen Sie `&protocol=<name>` hinzu (der Name des Protokolls, also sein Typ, sofern ihm kein anderer Name gegeben wurde, z. B. `ssh`). Legen Sie pro Protokoll einen Custom Link mit demselben **Group name** an (z. B. `Console`), dann zeigt NetBox sie als ein gemeinsames Console-Dropdown an:

| Name | Group name | Linktext | Link-URL endet auf |
|------|-----------|-----------|------------------|
| Console SSH | Console | `{% if object.cf.console_enabled and object.cf.console_mode == 'addressbook' and ('ssh' == (object.cf.remote_protocol or 'ssh') or 'ssh' in (object.cf.remote_protocols or [])) %}SSH{% endif %}` | `&protocol=ssh` |
| Console RDP | Console | ebenso, mit `'rdp'` | `&protocol=rdp` |
| Console Web | Console | ebenso, mit `'web'` | `&protocol=web` |

Ein Link, der ein Protokoll nennt, das der Benutzer nicht verwenden darf (siehe [Protokollzugriff](roles-and-access-control.md#entry-and-protocol-access)), meldet, dass der Eintrag kein solches Protokoll hat, genau wie bei einem Protokoll, das nicht existiert.

### Link 2: Ad-hoc-SSH (blau umrandet)

| Einstellung | Wert |
|---------|-------|
| Content Types | dcim > device, virtualization > virtual machine |
| Name | Quick SSH |
| Button class | Blue (outline) |
| New window | Ja |

**Linktext:**
```
{% if object.primary_ip4 and object.cf.console_enabled and object.cf.console_mode == 'adhoc' %}Quick SSH{% endif %}
```

**Link-URL:**
```
https://console.example.com/api/connect?hostname={{ object.primary_ip4.address.ip }}&protocol={{ object.cf.remote_protocol | default('ssh') }}{% if object.cf.remote_port %}&port={{ object.cf.remote_port }}{% endif %}
```

### Aktivierung an einem Gerät

1. Bearbeiten Sie das Gerät in NetBox
2. Aktivieren Sie **Console Enabled**
3. Setzen Sie **Console Mode** auf `addressbook` oder `adhoc`
4. (Nur ad hoc) Setzen Sie optional **Remote Protocol** und **Remote Port**
5. Speichern: Die passende Schaltfläche erscheint auf der Geräteseite

Verwenden Sie die **Massenbearbeitung** (bulk edit) von NetBox, um die Funktion für mehrere Geräte auf einmal zu aktivieren.

### Rollenanforderungen

| Modus | Mindestrolle | Beschreibung |
|------|-------------|-------------|
| Verbindungen | operator | Verbindet über einen Vault-Eintrag (Anmeldedaten aus Vault) |
| Ad hoc | poweruser | Erstellt eine Sitzung direkt zum Hostnamen |

## Webhook-gesteuerte Synchronisierung der Verbindungen

Synchronisieren Sie NetBox-Geräte mithilfe von Event Rules und Webhooks automatisch mit den Vault-gestützten Verbindungen von rustguac. So bleiben die Verbindungseinträge mit NetBox synchron: Wenn ein Gerät angelegt oder aktualisiert wird, wird der zugehörige Eintrag in Vault angelegt.

### Filtern: steuern, was synchronisiert wird

Verwenden Sie **Conditions** der Event Rule, um nur die gewünschten Geräte zu synchronisieren. Sie können nach einer beliebigen Kombination filtern:

**Nach dem Feld console_enabled** (empfohlen):
```json
{
  "and": [
    {"attr": "status.value", "value": "active"},
    {"attr": "custom_fields.console_enabled", "value": true}
  ]
}
```

**Nach Tag**:
```json
{
  "and": [
    {"attr": "status.value", "value": "active"},
    {"attr": "tags.slug", "op": "contains", "value": "remote-console"}
  ]
}
```

**Nach Standort**:
```json
{
  "and": [
    {"attr": "status.value", "value": "active"},
    {"attr": "site.slug", "value": "dc1"}
  ]
}
```

**Nach Geräterolle**:
```json
{
  "and": [
    {"attr": "status.value", "value": "active"},
    {"attr": "role.slug", "value": "server"}
  ]
}
```

### Webhook anlegen: Gerät angelegt/aktualisiert

1. **Legen Sie eine Event Rule an** (**Operations > Event Rules**):
   - Name: `rustguac-sync-create`
   - Content Types: dcim > device
   - Events: Object created, Object updated
   - Conditions: Ihr Filter (siehe oben)
   - Action type: Webhook

2. **Legen Sie den Webhook an**:
   - Name: `rustguac-sync-create`
   - URL: `https://console.example.com/api/addressbook/folders/shared/netbox-sync/entries/{{ data.name | lower }}?move=true`
   - HTTP method: PUT
   - HTTP content type: `application/json`
   - Additional headers:
     ```
     Authorization: Bearer <admin-api-key>
     ```
   - Body template (ein Protokoll pro Gerät; das Template, das mehrere synchronisiert, finden Sie unter [Einträge mit mehreren Protokollen](#multi-protocol-entries)):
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

     **Wichtig:** Das Feld des Eintrags heißt `type`, nicht `session_type` (es entspricht dem Speicherformat in Vault). Der Hostname verwendet `.split('/')[0]`, um das CIDR-Präfix von NetBox-IP-Adressen zu entfernen (z. B. `10.0.0.1/24` → `10.0.0.1`). Vermeiden Sie die Filter `regex_replace` und `cut`: Sie sind in der Jinja2-Umgebung von NetBox nicht verfügbar.

     `PUT` legt den Eintrag beim ersten Auftreten an und aktualisiert ihn danach, wobei ein Passwort oder Schlüssel, das bzw. den jemand inzwischen in Vault am Eintrag hinterlegt hat, erhalten bleibt (NetBox enthält keine Secrets, daher sendet der Webhook auch nie welche). `external_id` ist die NetBox-ID des Geräts, mit einem Präfix versehen, damit ein Gerät und eine virtuelle Maschine mit derselben numerischen ID nicht kollidieren; anhand dieses Werts wird der Eintrag fortan zugeordnet, sodass eine Umbenennung des Geräts in NetBox hier eine Umbenennung ist und kein zweiter Eintrag neben einem verwaisten.

     `?move=true` ist wichtig, wenn der Ordner aus dem Gerät berechnet wird, zum Beispiel ein Ordner pro Mandant: `.../folders/shared/{{ data.tenant.slug }}/entries/{{ data.name | lower }}?move=true`. Wechselt ein Gerät den Mandanten, wird der Eintrag mit seiner `external_id` im Ordner des alten Mandanten gefunden und durch dieselbe serverseitige Verschiebung wie auf der Seite Verbindungen in den neuen verschoben, sodass Passwort, Schlüssel und Anmeldedaten-Variablen mitkommen; danach wird die Aktualisierung angewendet. Einträge, die in anderen Ordnern lediglich denselben Namen wie das Gerät tragen (zwei Mandanten können jeweils ein `fw01` haben), werden nie angefasst. Gespeicherte Anmeldedaten in einen Ordner mit einem anderen Personenkreis zu verschieben erfordert `folders.manage_access`, das der Admin-API-Schlüssel hat; ein Schlüssel mit einer engeren Rolle erhält für eine solche Verschiebung `403`, und nichts ändert sich. Die vollständigen Regeln und Antworten finden Sie unter [`PUT .../entries/:entry`](api.md#put-apiaddressbookfoldersscopefolderentriesentry-admin).

     Bei einem Ordner pro Mandant legen Sie zuerst den Ordner jedes Mandanten an (siehe [Ordner einrichten](#folder-setup)). Der Webhook schreibt zwar auch in einen Ordner ohne Einstellungen, aber nur Administratoren können ihn sehen, bis er eine Liste `allowed_groups` oder `allowed_users` hat.

     **Umstieg vom älteren `POST`-Webhook.** `POST` schreibt bei jedem Anlegen oder Aktualisieren den gesamten Eintrag, sodass ein von Hand zu einem synchronisierten Eintrag hinzugefügtes Passwort bei der nächsten Synchronisierung verloren ging. Stellen Sie sowohl die URL als auch die Methode auf das obige Template um. Einträge, die der alte Webhook angelegt hat, haben noch keine `external_id`; jeder erhält sie bei der nächsten Aktualisierung seines Geräts, sofern er noch im selben Ordner und unter demselben Namen liegt. Wurde das Gerät in NetBox bereits verschoben oder umbenannt, erhält es einen neuen Eintrag, und den alten müssen Sie selbst entfernen.

     Wenn ein Gerät zum ersten Mal auftaucht, liest rustguac jeden Eintrag im Scope, um nach seiner `external_id` zu suchen; eine erste Synchronisierung von Tausenden Geräten auf einmal ist daher langsam. Aktualisierungen eines bereits vorhandenen Geräts erfordern keinen Durchlauf.

### Einträge mit mehreren Protokollen

Ein Eintrag kann mehrere Zugänge zu einem Gerät anbieten, zum Beispiel RDP, SSH und seine Weboberfläche, jeweils mit eigenem Port und bei Bedarf eigenen Anmeldedaten und [Zugriffsregeln](roles-and-access-control.md#entry-and-protocol-access). Die Bodies des Webhooks enthalten keine Regeln, daher ändert er nie Regeln, die an einem Eintrag in rustguac gesetzt wurden: Eine Aktualisierung behält die Regeln bei, die sie weglässt. `remote_protocol` bleibt das primäre Protokoll (das, was der einfache Console-Link öffnet) und `remote_port` dessen Port. Fügen Sie die optionalen Custom Fields `remote_protocols` und `remote_ports` aus der Tabelle oben hinzu und verwenden Sie dieses Body-Template anstelle des obigen:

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

Für ein Gerät mit `remote_protocol: rdp`, `remote_protocols: [ssh, web]` und `remote_ports: {"ssh": 2222, "web": 8443}` ergibt sich:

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

- Die Host-Felder (`hostname`, `display_name`, `prompt_credentials`, `external_id`) gelten für jedes Protokoll. Ein Protokoll ohne Port verwendet den Standardport seines Typs (SSH 22, RDP 3389, VNC 5900); ein Web-Protokoll erhält stattdessen eine URL.
- Ein Gerät ohne die neuen Felder ergibt ein einzelnes `{"type": "ssh"}` (oder sein `remote_protocol`), das genau so gespeichert wird wie mit dem Template für ein Protokoll; Sie können die Templates also wechseln, ohne bestehende Einträge anzufassen.
- An einem Eintrag gespeicherte Passwörter und Schlüssel bleiben bei jeder Synchronisierung pro Protokoll erhalten, zugeordnet über den Protokollnamen, ebenso alle auf Host-Ebene gespeicherten.
- Der Body ist die vollständige Liste der Protokolle: Ein Protokoll, das in rustguac von Hand zu einem synchronisierten Eintrag hinzugefügt wurde, wird bei der nächsten Synchronisierung des Geräts entfernt. Fügen Sie es stattdessen in NetBox hinzu (`remote_protocols`).
- Das obige Template für ein Protokoll funktioniert unverändert weiter. Es entspricht einer `protocols`-Liste mit einem Element.
- Jede rustguac-Instanz, die sich das Vault teilt, muss auf einer Version sein, die Einträge mit mehreren Protokollen kennt, bevor ein Gerät ein zweites Protokoll erhält: Ältere Versionen können einen solchen Eintrag nicht lesen und lassen ihn weg (siehe [Migration](migration.md)).

### Webhook anlegen: Gerät gelöscht

1. **Legen Sie eine Event Rule an**:
   - Name: `rustguac-sync-delete`
   - Content Types: dcim > device
   - Events: Object deleted
   - Action type: Webhook

2. **Legen Sie den Webhook an**:
   - Name: `rustguac-sync-delete`
   - URL: `https://console.example.com/api/addressbook/folders/shared/netbox-sync/entries/{{ data.name | lower }}`
   - HTTP method: DELETE
   - Additional headers:
     ```
     Authorization: Bearer <admin-api-key>
     ```

   Wenn der Webhook zum Anlegen den Ordner berechnet (zum Beispiel `{{ data.tenant.slug }}`), verwenden Sie hier denselben Ausdruck. Jede Aktualisierung hat den Eintrag bereits in den aktuellen Ordner und unter den aktuellen Namen des Geräts verschoben, daher findet ihn das Löschen dort.

### Ordner einrichten

Bevor Webhooks Einträge anlegen können, legen Sie den Zielordner über die API an:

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

## Gemeinsames SSO

Sowohl NetBox als auch rustguac unterstützen OIDC-Authentifizierung. Sind beide mit demselben OIDC-Provider konfiguriert (Authentik, Keycloak, Okta usw.), authentifizieren sich Benutzer einmal und erhalten Sitzungen in beiden Anwendungen. Der Custom Link in NetBox öffnet rustguac, das die bestehende SSO-Sitzung erkennt: keine zweite Anmeldeabfrage.

## Beispiel: vollständige Einrichtung

1. Konfigurieren Sie rustguac mit OIDC (siehe [Integrationen > OIDC](integrations.md))
2. Konfigurieren Sie NetBox mit demselben OIDC-Provider
3. Legen Sie die vier Custom Fields an (`console_enabled`, `console_mode`, `remote_protocol`, `remote_port`), dazu `remote_protocols` und `remote_ports` für Einträge mit mehreren Protokollen
4. Legen Sie die beiden Custom Links an (Console grün, Quick SSH blau)
5. Auf Geräten, die Sie freischalten möchten: `console_enabled` aktivieren, `console_mode` setzen
6. Für den Verbindungsmodus: Stellen Sie sicher, dass passende Einträge in Vault existieren (manuell oder per Webhook-Synchronisierung)
7. Benutzer klicken auf einer Geräteseite auf die Schaltfläche und landen in einer Sitzung
