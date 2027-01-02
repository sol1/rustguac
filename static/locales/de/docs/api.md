---
source_sha256: 751b48f5948c9e6e5eae9193e700701d91a40c893271c7497c79d45b2bc80c02
---

# API-Referenz

Alle API-Endpunkte liegen unter `/api/`. Die Authentifizierung erfolgt über den Header `Authorization: Bearer <api-key>`, den Header `X-API-Key: <key>` oder das OIDC-Sitzungscookie.

## Statusprüfung

### `GET /api/health`

Keine Authentifizierung erforderlich. Gibt 200 OK zurück, solange der Server läuft.

## Schnellverbindung

### `GET /api/connect`

Schnellverbindungs-Endpunkt für externe Integrationen (z. B. NetBox Custom Links). Legt eine Sitzung an und leitet auf die Client-Seite weiter. Ist der Benutzer nicht authentifiziert und OIDC konfiguriert, wird zur SSO-Anmeldung und nach der Authentifizierung wieder zurück weitergeleitet.

**Ad-hoc-Modus** (poweruser und höher):

    /api/connect?hostname=10.0.1.50&protocol=ssh

**Verbindungsmodus** (operator und höher):

    /api/connect?scope=shared&folder=production&entry=web-server-01

| Parameter | Typ | Beschreibung |
|-----------|------|-------------|
| `protocol` | string | Ad-hoc-Modus: `ssh`, `rdp`, `vnc` oder `web` (Standard: ssh). Verbindungsmodus: welches der [Protokolle](#multi-protocol-entries) des Eintrags geöffnet wird, nach Name (ersatzweise nach Typ); Standard ist das primäre |
| `hostname` | string | Hostname oder IP-Adresse des Ziels |
| `port` | integer | Zielport (ohne Angabe gilt der Standardport des Protokolls) |
| `username` | string | Benutzername (optional) |
| `url` | string | Ziel-URL (Websitzungen) |
| `scope` | string | Bereich der Verbindungen: `shared` oder `instance` |
| `folder` | string | Name des Verbindungsordners |
| `entry` | string | Name des Verbindungseintrags |
| `width` | integer | Anzeigebreite in Pixeln |
| `height` | integer | Anzeigehöhe in Pixeln |
| `dpi` | integer | DPI der Anzeige |
| `timezone` | string | Die IANA-Zeitzone des Browsers, z. B. `Europe/Berlin` (optional, siehe [Zeitzone](#time-zone)) |

Sind `scope`, `folder` und `entry` alle angegeben, verbindet der Endpunkt über die Verbindungen (Anmeldedaten aus Vault). Andernfalls legt er eine Ad-hoc-Sitzung an. Im Ad-hoc-Modus werden keine Anmeldedaten in der URL übergeben: Verlangt das Ziel eine Authentifizierung, sieht der Benutzer die Anmeldeaufforderung von guacd.

Im Verbindungsmodus öffnet `&protocol=ssh` das SSH-Protokoll des Eintrags; Links ohne diesen Parameter öffnen das primäre, sodass Links aus der Zeit vor Einträgen mit mehreren Protokollen weiter funktionieren. Ein Protokoll, das der Benutzer nicht verwenden darf, wird wie ein nicht vorhandenes beantwortet (`404`).

Hat der Verbindungseintrag `prompt_credentials: true`, oder hat er kein gespeichertes Passwort bzw. keinen gespeicherten Schlüssel und ist nicht auf `no_password` gesetzt, liefert der Endpunkt ein eingebettetes Formular für Anmeldedaten, statt die Sitzung sofort anzulegen. Der Benutzer gibt die Anmeldedaten ein; sie werden per POST an den Connect-Endpunkt gesendet und nur für diese Sitzung verwendet (niemals gespeichert). Ein Eintrag ohne eigenes Geheimnis, der durch [Standard-Anmeldedaten des Ordners](credential-variables.md#folder-default-credentials) abgedeckt ist, verbindet sich mit diesen, genau wie von der Seite Verbindungen aus.

Siehe [NetBox-Integration](netbox.md) für die Verwendung mit NetBox Custom Links.

## Sitzungen

### `POST /api/sessions`

Legt eine neue Sitzung an. Erfordert die Rolle **poweruser** oder höher.

**SSH-Sitzung (Passwort):**

```json
{
  "session_type": "ssh",
  "hostname": "10.0.0.1",
  "port": 22,
  "username": "root",
  "password": "secret"
}
```

**SSH-Sitzung (kurzlebiges Schlüsselpaar):**

```json
{
  "session_type": "ssh",
  "hostname": "10.0.0.1",
  "username": "root",
  "generate_keypair": true
}
```

Die Antwort enthält den öffentlichen Schlüssel im Feld `banner_text`. Die SSH-Verbindung wird erst aufgebaut, wenn der Benutzer auf der Banner-Seite auf „Weiter“ klickt.

**SSH-Sitzung (privater Schlüssel):**

```json
{
  "session_type": "ssh",
  "hostname": "10.0.0.1",
  "username": "root",
  "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n..."
}
```

**RDP-Sitzung:**

```json
{
  "session_type": "rdp",
  "hostname": "10.0.0.1",
  "port": 3389,
  "username": "Administrator",
  "password": "secret",
  "ignore_cert": true,
  "domain": "EXAMPLE"
}
```

**RDP-Sitzung über ein RD-Gateway:**

```json
{
  "session_type": "rdp",
  "hostname": "workstation.internal",
  "port": 3389,
  "gateway_hostname": "gateway.example.com",
  "gateway_port": 443,
  "gateway_username": "alice",
  "gateway_password": "gateway-secret",
  "gateway_domain": "EXAMPLE",
  "load_balance_info": "tsv://MS Terminal Services Plugin.1.Terminal"
}
```

`gateway_port` ist standardmäßig 443. Ist ein Gateway konfiguriert, wird das RDP-Ziel auf der Seite des Gateways aufgelöst; rustguac löst das innere Ziel daher weder auf noch prüft es dieses gegen seine lokale RDP-Allowlist. Das Gateway selbst muss für jede Sitzung innerhalb von `rdp_allowed_networks` aufgelöst werden. Abgeschottete Ad-hoc-Sitzungen binden die Gateway-Verbindung an die IP-Adresse, die die Prüfung bestanden hat; FreeRDP prüft das Gateway-Zertifikat dann gegen diese IP, sodass die Prüfung des Zertifikatsnamens fehlschlagen kann, sofern `ignore_cert` nicht aktiviert ist. Gespeicherte Einträge und Admin-Sitzungen behalten den Gateway-Hostnamen für die Zertifikatsprüfung bei. Ein RD-Gateway kann derzeit nicht mit SSH-Jump-Hosts kombiniert werden.

Ohne Gateway oder Jump-Hosts gilt dasselbe für das RDP- und SPICE-Ziel selbst: Ad-hoc-Sitzungen von Nicht-Admins verbinden sich mit der IP-Adresse, die die Allowlist-Prüfung bestanden hat, daher braucht ein auf den Namen ausgestelltes Zertifikat `ignore_cert` (oder bei SPICE `spice_cert_subject`), und `auth_pkg` `kerberos` wird für ein per Namen angegebenes Ziel abgelehnt. Gespeicherte Einträge und Admin-Sitzungen behalten den Namen, wenn jede Adresse, zu der er aufgelöst wird, erlaubt ist. Siehe [Netzwerk-Allowlists](security.md#network-allowlists-ssrf-protection).

**RDP-Sitzung mit Kerberos-NLA:**

```json
{
  "session_type": "rdp",
  "hostname": "fileserver.corp.example.com",
  "port": 3389,
  "username": "jdoe@CORP.EXAMPLE.COM",
  "password": "secret",
  "domain": "CORP.EXAMPLE.COM",
  "security": "nla",
  "auth_pkg": "kerberos",
  "kdc_url": "https://dc.corp.example.com/KdcProxy"
}
```

**VNC-Sitzung:**

```json
{
  "session_type": "vnc",
  "hostname": "10.0.0.1",
  "port": 5900,
  "password": "vnc-secret"
}
```

**Webbrowser-Sitzung:**

```json
{
  "session_type": "web",
  "url": "https://example.com"
}
```

**Websitzung mit automatischem Ausfüllen und Domain-Beschränkung:**

```json
{
  "session_type": "web",
  "url": "https://app.example.com",
  "username": "demo-user",
  "password": "demo-pass",
  "autofill": "[{\"url\":\"https://app.example.com\",\"username\":\"$USERNAME\",\"password\":\"$PASSWORD\"}]",
  "allowed_domains": ["app.example.com"],
  "disable_copy": true
}
```

Das Feld `autofill` ist ein JSON-String mit einem Array von Objekten mit `url`, `username` und `password`. Die Platzhalter `$USERNAME` und `$PASSWORD` werden durch die Anmeldedaten der Sitzung ersetzt. Mehrere Einträge unterstützen SSO-Weiterleitungsketten, bei denen Anmeldedaten auf verschiedenen Domains benötigt werden.

**Sitzung mit mehrstufigem SSH-Tunnel (beliebiger Typ):**

```json
{
  "session_type": "rdp",
  "hostname": "10.10.10.1",
  "port": 3389,
  "username": "Administrator",
  "password": "secret",
  "jump_hosts": [
    {
      "hostname": "bastion.example.com",
      "port": 22,
      "username": "jump-user",
      "password": "jump-pass"
    },
    {
      "hostname": "internal-gw.example.internal",
      "port": 22,
      "username": "gw-user",
      "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n..."
    }
  ]
}
```

**Websitzung mit SSH-Tunnel:**

```json
{
  "session_type": "web",
  "url": "https://internal-app.example.internal:8443/dashboard",
  "jump_hosts": [
    {
      "hostname": "bastion.example.com",
      "port": 22,
      "username": "jump-user",
      "password": "jump-pass"
    }
  ]
}
```

Bei Websitzungen leitet der Tunnel an Host und Port der URL weiter (abgeleitet aus dem Schema: 80 für HTTP, 443 für HTTPS oder ein expliziter Port in der URL). Für Chromium wird die URL in `{scheme}://127.0.0.2:{tunnel_port}{path}` umgeschrieben. HTTPS-Ziele zeigen Zertifikatswarnungen, da sich der Hostname ändert.

Das Array `jump_hosts` definiert eine geordnete Kette von SSH-Bastion-Sprüngen. Jeder Sprung verbindet sich durch den Tunnel des vorherigen Sprungs. Der letzte Sprung leitet an das Ziel der Sitzung weiter. Jump-Hosts werden für alle Sitzungstypen unterstützt.

**Veraltete Felder für einen einzelnen Jump-Host** (`jump_host`, `jump_port`, `jump_username`, `jump_password`, `jump_private_key`) werden aus Gründen der Abwärtskompatibilität weiterhin akzeptiert, `jump_hosts` hat jedoch Vorrang, wenn beide angegeben sind.

**Alle Sitzungsfelder:**

| Feld | Typ | Verwendet von | Beschreibung |
|-------|------|---------|-------------|
| `session_type` | string | Alle | `ssh`, `rdp`, `vnc`, `spice`, `proxmox`, `web` oder `vdi` (erforderlich) |
| `hostname` | string | SSH, RDP, VNC | Hostname oder IP-Adresse des Ziels |
| `port` | integer | SSH, RDP, VNC | Zielport (Standardwerte: SSH=22, RDP=3389, VNC=5900) |
| `username` | string | SSH, RDP, VNC | Benutzername für die Authentifizierung (VNC: nur für Server mit Benutzernamen-Authentifizierung, z. B. VeNCrypt, RealVNC, macOS) |
| `password` | string | SSH, RDP, VNC | Passwort (VNC verwendet es als VNC-Passwort) |
| `private_key` | string | SSH | Privater OpenSSH-Schlüssel im PEM-Format |
| `generate_keypair` | boolean | SSH | Ein kurzlebiges Ed25519-Schlüsselpaar erzeugen |
| `url` | string | Web | Ziel-URL für die Webbrowser-Sitzung |
| `domain` | string | RDP | Windows-Domain |
| `gateway_hostname` | string | RDP | Host des RD-Gateways |
| `gateway_port` | integer | RDP | Port des RD-Gateways (Standard 443) |
| `gateway_username` | string | RDP | Benutzername für das RD-Gateway |
| `gateway_password` | string | RDP | Passwort für das RD-Gateway |
| `gateway_domain` | string | RDP | Domain für das RD-Gateway |
| `load_balance_info` | string | RDP | Lastverteilungs-Cookie des RDS-Verbindungsbrokers |
| `security` | string | RDP | `tls`, `nla` oder `rdp` |
| `server_layout` | string | RDP | Tastaturlayout, ein guacd-Keymap-Name wie `de-ch-qwertz` (siehe [Tastaturlayout](overview.md#keyboard-layout)). Standard: das von guacd, US-Englisch |
| `ignore_cert` | boolean | RDP | TLS-Zertifikatsfehler ignorieren |
| `rdp_console` | boolean | RDP | Mit der Konsolensitzung (Admin) verbinden, wie `mstsc /admin`. Umgeht außerdem die Lastverteilung des RD-Verbindungsbrokers |
| `rdp_resize_method` | string | RDP | Was eine Größenänderung des Browsers bewirkt: `display-update` (Standard) ändert die Größe direkt, `reconnect` verbindet sich in der neuen Größe neu, `none` behält die entfernte Größe bei (für Server wie GNOME Remote Desktop, die die Sitzung bei einer Größenänderung beenden) |
| `auth_pkg` | string | RDP | NLA-Authentifizierungspaket: `kerberos`, `ntlm` oder leer (Aushandlung) |
| `kdc_url` | string | RDP | URL des Kerberos-KDC oder KDC-Proxys. Wird in Ad-hoc-Sitzungen von Nicht-Admins ignoriert |
| `kerberos_cache` | string | RDP | Pfad zum Kerberos-Anmeldedaten-Cache (fortgeschritten) |
| `color_depth` | integer | RDP | Farbtiefe in Bit (8, 16, 24, 32) |
| `vnc_resize` | boolean | VNC | Den VNC-Server bitten, seinen Bildschirm an das Browserfenster anzupassen (Standard `false`: der Bildschirm wird passend skaliert). Nur für Server mit eigenem virtuellem Bildschirm (TigerVNC, Xvnc); eine physische Konsole wie UltraVNC, RealVNC oder x11vnc kann ihre Größe nicht ändern, und die Sitzung bleibt hängen, wenn sie dazu aufgefordert wird. |
| `vnc_network` | string | VNC | Netzwerkvorgabe für die Strecke zwischen VNC-Server und rustguac: `auto` (Standard), `lan`, `wan` oder `slow`. Siehe [VNC-Netzwerkvorgaben](overview.md#vnc-network-presets). |
| `enable_drive` | boolean | RDP, SSH | Dateiübertragung bzw. Laufwerksumleitung aktivieren |
| `enable_printing` | boolean | RDP | Druckerumleitung anfordern. Der Administrator muss `rdp.allow_printing` aktivieren; andernfalls wird die Anforderung ignoriert. Druck-PDFs werden standardmäßig heruntergeladen; mit `rdp.printing_method = "trigger_print"` öffnet sich der lokale Druckdialog des Browsers, ohne das PDF anzuzeigen. Dafür wird ein eigenes RDP-Gerät verwendet; die Dateiübertragung über das Laufwerk ist nicht erforderlich. |
| `printer_name` | string | RDP | Angezeigter Name des umgeleiteten Druckers (nur verwendet, wenn `enable_printing` true ist) |
| `disable_copy` | boolean | Alle | Kopieren in die Zwischenablage deaktivieren (Server → Client) |
| `disable_paste` | boolean | Alle | Einfügen aus der Zwischenablage deaktivieren (Client → Server) |
| `autofill` | string | Web | JSON-Array mit Anmeldedaten zum automatischen Ausfüllen (siehe unten) |
| `allowed_domains` | array | Web | Allowlist für Domains: Der Browser kann nur diese Domains erreichen. Nur Hostnamen (optional `*.name`) oder IPv4-Adressen; alles andere wird abgelehnt (siehe [Domain-Allowlist](web-sessions.md#configuring-allowed-domains)) |
| `login_script` | string | Web | Dateiname des Anmeldeskripts (relativ zu `login_scripts_dir`) |
| `jump_hosts` | array | Alle | Mehrstufige SSH-Tunnelkette (siehe unten) |
| `width` | integer | Alle | Anzeigebreite in Pixeln |
| `height` | integer | Alle | Anzeigehöhe in Pixeln |
| `dpi` | integer | Alle | DPI der Anzeige |
| `timezone` | string | RDP, SSH | Die IANA-Zeitzone des Browsers, z. B. `Europe/Berlin` (siehe [Zeitzone](#time-zone)) |
| `banner` | string | Alle | Banner-Nachricht, die vor dem Start der Sitzung angezeigt wird |
| `ssh_font_size` | integer | SSH | Schriftgröße des Terminals in Punkt (Standard 12, 6 bis 72) |
| `ssh_color_scheme` | string | SSH | Terminalfarben: `gray-black` (Standard), `white-black`, `green-black` oder `black-white` (Text auf Hintergrund) |
| `ssh_command` | string | SSH | Ein Befehl, der statt der Login-Shell ausgeführt wird, zum Beispiel ein Datenbank-Client (`psql -h db.internal -U alice appdb`). Die Sitzung endet, wenn er sich beendet. Eine Zeile, höchstens 4096 Byte |
| `wol_send_packet` | boolean | SSH, RDP, VNC | Vor dem Verbinden ein Wake-on-LAN-Magic-Packet senden |
| `wol_mac_addr` | string | SSH, RDP, VNC | Zu weckende MAC-Adresse (erforderlich mit `wol_send_packet`) |
| `wol_broadcast_addr` | string | SSH, RDP, VNC | Broadcast-Adresse für das Paket (guacd-Standard `255.255.255.255`) |
| `wol_udp_port` | integer | SSH, RDP, VNC | UDP-Port für das Paket (guacd-Standard 9) |
| `wol_wait_time` | integer | SSH, RDP, VNC | Sekunden, die vor dem Verbinden auf den Start des Hosts gewartet wird (höchstens 600) |
| `owner` | string | Alle | Die Sitzung im Namen dieses Benutzers anlegen (seine Anmelde-E-Mail). Nur für Admin-Aufrufer, siehe [Eine Sitzung für jemand anderen anlegen](#creating-a-session-for-someone-else) |

`POST /api/sessions` akzeptiert nur literale Werte: Es löst keine [Anmeldedaten-Variablen](credential-variables.md) auf. Um sich mit ihnen zu verbinden, verwenden Sie [`POST /api/addressbook/adhoc/connect`](#post-apiaddressbookadhocconnect).

**Von Nicht-Admin-Benutzern angelegte Sitzungen.** Für eine Anfrage eines poweruser gilt eine strengere Richtlinie als für einen Verbindungseintrag oder einen Admin; dieselbe Richtlinie gilt für den Ad-hoc-Modus von `GET /api/connect` und für `POST /api/addressbook/adhoc/connect`:

- Jedes Ziel wird gegen die Netzwerk-Allowlists geprüft, einschließlich des ersten Jump-Hosts sowie der Proxmox-VE-API und des SPICE-Proxys (siehe [Netzwerk-Allowlists](security.md#network-allowlists-ssrf-protection)).
- Felder, die nur ein Verbindungseintrag setzen darf, werden ignoriert: `address_book_entry`, `address_book_folder`, `entry_display_name`, `max_recordings`, `record_typescript`, `container_username`, `container_password`, `kerberos_cache`, `allow_sharing` und die Wake-on-LAN-Felder (`wol_*`). Eine VDI-Sitzung verwendet immer den eigenen Container des Aufrufers.
- `enable_recording` kann die Aufzeichnung einschalten, aber nicht ausschalten, solange die Aufzeichnung systemweit aktiviert ist.
- `enable_drive` kann das Laufwerk ausschalten, aber nicht einschalten, solange `[drive]` es deaktiviert lässt.
- `container_cpu_limit`, `container_memory_limit` und `container_idle_timeout_mins` oberhalb der `[vdi]`-Standardwerte (`default_cpu_limit`, `default_memory_limit`, `idle_timeout_mins`) fallen auf diese Standardwerte zurück. Ein Standardwert von 0 bedeutet keine Begrenzung und begrenzt nichts.

Anfragen von Admins, einschließlich eines Admin-API-Schlüssels, werden so verwendet, wie sie gesendet wurden.

**SPICE-Felder** (`session_type: spice`, direkte Verbindung zu einem SPICE-Server):

| Feld | Typ | Beschreibung |
|-------|------|-------------|
| `hostname` | string | Hostname oder IP-Adresse des SPICE-Servers (erforderlich) |
| `port` | integer | SPICE-Port (Standard 5900) |
| `password` | string | SPICE-Passwort bzw. -Ticket |
| `spice_tls` | boolean | Über TLS verbinden |
| `spice_tls_port` | integer | TLS-Port, falls abweichend von `port` (Standard ist `port`) |
| `spice_ca_cert` | string | CA-Zertifikat im PEM-Format für die TLS-Prüfung |
| `spice_cert_subject` | string | Erwartetes Subject des TLS-Zertifikats |
| `spice_proxy` | string | URL des SPICE-Proxys, z. B. `http://host:3128`. Wird in Ad-hoc-Sitzungen von Nicht-Admins ignoriert |
| `ignore_cert` | boolean | Jedes TLS-Zertifikat akzeptieren (unsicher) |
| `color_depth` | integer | Farbtiefe in Bit |

**Felder für die Proxmox-VE-Konsole** (`session_type: proxmox`, SPICE vermittelt über die PVE-API):

| Feld | Typ | Beschreibung |
|-------|------|-------------|
| `proxmox_url` | string | Basis-URL der PVE-API einschließlich Schema und Port, z. B. `https://pve.example.com:8006` (erforderlich). Nur Schema, Host und Port; ein Pfad, eine Query oder ein Benutzername wird abgelehnt |
| `proxmox_vmid` | integer | ID der VM, deren Konsole geöffnet werden soll (erforderlich) |
| `proxmox_node` | string | Cluster-Knoten, auf dem die VM läuft. Optional: Wird automatisch aus der VM-ID ermittelt (über `/cluster/resources`), wenn das Feld leer bleibt |
| `proxmox_token_id` | string | ID des API-Tokens im Format `user@realm!tokenname` |
| `proxmox_token_secret` | string | Geheimnis des API-Tokens (die UUID-Hälfte) |
| `proxmox_verify_tls` | boolean | Das TLS-Zertifikat von PVE bzw. des SPICE-Proxys prüfen (Standard true). Vertrauen Sie einem selbstsignierten Cluster mit `[proxmox] ca_file` oder `tls_fingerprints` in `config.toml`, statt dies auf false zu setzen; siehe [TLS-Prüfung für Proxmox](spice-and-proxmox.md#tls-verification-for-proxmox) |

Das Token benötigt `VM.Console` (und `VM.Audit` für die automatische Knotenerkennung) auf der Ziel-VM. rustguac ruft beim Verbinden die PVE-API `spiceproxy` auf, um ein einmaliges SPICE-Ticket abzurufen; außer dem Token wird also nichts Sensibles gespeichert. Siehe [SPICE- und Proxmox-VE-Sitzungen](spice-and-proxmox.md) für den Verbindungsablauf, die TLS-Optionen und die Fehlersuche.

**Felder des Jump-Host-Objekts:**

| Feld | Typ | Erforderlich | Beschreibung |
|-------|------|----------|-------------|
| `hostname` | string | Ja | Hostname des SSH-Bastion-Hosts |
| `port` | integer | Nein | SSH-Port (Standard: 22) |
| `username` | string | Ja | SSH-Benutzername |
| `password` | string | Nein | SSH-Passwort |
| `private_key` | string | Nein | Privater OpenSSH-Schlüssel im PEM-Format |

**Antwort:**

```json
{
  "session_id": "550e8400-e29b-41d4-a716-446655440000",
  "status": "pending",
  "client_url": "/client/550e8400-e29b-41d4-a716-446655440000",
  "ws_url": "/ws/550e8400-e29b-41d4-a716-446655440000",
  "share_url": "/client/550e8400-e29b-41d4-a716-446655440000?token=abc123",
  "share_url_readonly": "/client/550e8400-e29b-41d4-a716-446655440000?token=def456"
}
```

- `client_url` öffnet die Sitzung im eingebauten Client (siehe [Mit einer Sitzung verbinden](#connecting-to-a-session)).
- `ws_url` ist der rohe WebSocket-Endpunkt für einen eigenen Client.
- `share_url` ist nur vorhanden, wenn Teilen erlaubt ist; sein `token` lässt einen zweiten Betrachter einer aktiven Sitzung mit Steuerung von Tastatur, Maus und Zwischenablage **beitreten** (es ist kein Eigentümerzugriff).
- `share_url_readonly` ist immer dann vorhanden, wenn `share_url` vorhanden ist. Damit tritt man derselben Sitzung nur zum Ansehen bei: guacd ignoriert die Tastatur-, Maus- und Zwischenablage-Eingaben dieses Teilnehmers. Es ist ein eigenes Token, sodass der Empfänger es nicht in den Steuerungslink umwandeln kann.
- Beide Freigabe-URLs werden nur dem Ersteller der Sitzung und Benutzern angezeigt, die Sitzungen anderer mitsteuern dürfen (`sessions.shadow`, das Admins haben). `sessions.view_all` allein listet die Sitzung ohne sie.

### Eine Sitzung für jemand anderen anlegen

Ein Backend, das Sitzungen mit einem API-Schlüssel anlegt und sie dann im eigenen Browser eines Benutzers öffnet (in dem der Benutzer über OIDC angemeldet ist), muss diesen Benutzer als `owner` der Sitzung angeben:

```json
{
  "session_type": "ssh",
  "hostname": "10.0.0.5",
  "owner": "engineer@example.com"
}
```

- Die Sitzung wird als von `owner` angelegt erfasst, sodass Sitzungsverlauf und Berichte die Person nennen und nicht den API-Schlüssel.
- Nur `owner` kann die erste Verbindung zur Sitzung herstellen (siehe [Eigentümer und Beitreten](#owner-vs-join)). Verglichen wird die Anmelde-E-Mail, ohne Beachtung der Groß- und Kleinschreibung.
- `owner` erfordert `admin.users` (ein Admin-API-Schlüssel ohne Rolle hat diese Berechtigung). Alle anderen erhalten `403`.
- Benennt `owner` einen vorhandenen Benutzer (verglichen ohne Beachtung der Groß- und Kleinschreibung; die Sitzung erfasst seine E-Mail so, wie sie gespeichert ist), muss dieser Benutzer aktiviert sein und darf keine Berechtigung haben, die dem Aufrufer fehlt, sonst lautet die Antwort `403` (`owner is disabled`, `that user holds permissions you don't`): Die Sitzung gehört ihm, einschließlich seines VDI-Desktops und Home-Verzeichnisses. Ein Admin-API-Schlüssel ohne Rolle hat jede Berechtigung. Ein Benutzer, der sich noch nicht angemeldet hat, hat keine, daher wird für ihn jede E-Mail akzeptiert. Ein Name, der einem Admin-API-Schlüssel entspricht, ergibt `403` (`owner names an admin API key`). Ebenso die E-Mail eines [gelöschten Benutzers](roles-and-access-control.md#deleting-users), mit der seitdem niemand neu angelegt wurde (`owner is a deleted user`): Sein VDI-Home-Verzeichnis ist weiterhin daran gebunden. `owner` darf nicht auf `#r` und Ziffern enden (`400`), denn so wird der Desktop eines neu angelegten Benutzers geschlüsselt.
- Ohne `owner` gehört die Sitzung wie bisher dem Aufrufer.

### `GET /api/sessions`

Listet alle Sitzungen auf. Erfordert die Rolle **operator** oder höher.

### `GET /api/sessions/:id`

Liefert die Details einer Sitzung. Erfordert die Rolle **operator** oder höher.

### `DELETE /api/sessions/:id`

Beendet eine Sitzung. Erfordert die Rolle **operator** oder höher. Nicht-Admins können nur ihre eigenen Sitzungen löschen.

### `POST /api/sessions/:id/shadow`

Erzeugt ein kurzlebiges Token, mit dem ein Admin der **aktiven** Sitzung eines anderen Benutzers beitreten kann. Erfordert die Rolle **admin**. Der Body ist optional:

```json
{ "read_only": true }
```

`read_only` ist standardmäßig `false` (Steuerung von Tastatur und Maus). Mit `true` sieht der Admin zu, ohne tippen oder klicken zu können.

```json
{
  "url": "/client/550e8400-e29b-41d4-a716-446655440000?token=...",
  "expires_at": "2026-10-01T04:10:00+00:00",
  "ttl_seconds": 600,
  "read_only": true
}
```

Das Token ist 10 Minuten gültig, und jede Verwendung wird ins Audit-Protokoll geschrieben. Eine Sitzung, mit der sich ihr Eigentümer noch nicht verbunden hat, liefert `409`: Der Eigentümer muss sich zuerst verbinden.

### `GET /api/sessions/:id/banner`

Liefert den Banner-Text einer Sitzung. Authentifiziert über das Freigabe-Token (nicht über Anmeldedaten). Wird für die Banner-Anzeige des kurzlebigen Schlüsselpaars verwendet.

## Mit einer Sitzung verbinden

Das Anlegen einer Sitzung (`POST /api/sessions`) öffnet nur die Verbindung zum Ziel; es zeigt **nichts** an. Anschließend hängt sich ein Browser über einen WebSocket an, um die Sitzung zu übertragen. Wer die beiden Verbindungsrollen versteht, vermeidet den häufigsten Integrationsfehler.

### Eigentümer und Beitreten

- Die **erste** Verbindung zu einer frisch angelegten Sitzung ist die **Eigentümer**-Verbindung. Sie erfordert eine authentifizierte Identität mit der Rolle **operator** oder höher, die der Ersteller der Sitzung ist: der Aufrufer, der sie angelegt hat, oder der `owner`, für den sie angelegt wurde. Kein anderer Benutzer kann sie herstellen, auch kein Admin.
- Ein **Freigabe-Token** (`share_url` oder `share_url_readonly`) oder ein Admin-**Shadow-Token** erlaubt einem weiteren Betrachter nur, einer bereits aktiven Sitzung **beizutreten**. Es ist keine Identität und kann die Eigentümer-Verbindung nicht öffnen.

Ist die Eigentümer-Verbindung nicht authentifiziert oder als jemand anderes als der Ersteller authentifiziert, lehnt rustguac den WebSocket mit `403` ab, kein Browser hängt sich an, und guacd meldet schließlich `User is not responding` (sein Timeout für eine Sitzung, deren Client nie angekommen ist, etwa 15 Sekunden nach dem Anlegen). Wenn Sie `User is not responding` sehen, hat sich der Browser nicht als authentifizierter Eigentümer der Sitzung verbunden. Ein Backend, das mit einem API-Schlüssel Sitzungen für einen Benutzer anlegt, der sich dann mit seiner eigenen Anmeldung verbindet, muss `owner` setzen (siehe [Eine Sitzung für jemand anderen anlegen](#creating-a-session-for-someone-else)).

### Die Eigentümer-Verbindung authentifizieren

Der eingebaute Client (`client_url`) authentifiziert den Eigentümer-WebSocket auf eine von drei Arten:

1. **OIDC-Sitzungscookie**: Der Benutzer ist in diesem Browser bei rustguac angemeldet. Öffnen Sie `client_url`, und das Cookie authentifiziert.
2. **`sessionStorage.rustguac_api_key`**: Der Client tauscht den Schlüssel vor dem Verbinden gegen ein Einmal-Ticket.
3. **Ein ws-Ticket in der URL**: `client_url?ticket=<ticket>`. Wird für Headless-Integrationen verwendet (siehe unten).

### `POST /api/ws-ticket`

Tauscht einen API-Schlüssel oder eine OIDC-Sitzung gegen ein **einmal verwendbares, kurzlebiges** WebSocket-Ticket. Erfordert eine authentifizierte Identität mit der Rolle **operator** oder höher.

```
POST /api/ws-ticket
Authorization: Bearer <api-key>
```

```json
{ "ticket": "wst_1a2b3c..." }
```

Das Ticket ist 30 Sekunden gültig, kann einmal verwendet werden und übernimmt die Rolle des Aufrufers. Übergeben Sie es am WebSocket als `/ws/{id}?ticket=<ticket>` oder am eingebauten Client als `/client/{id}?ticket=<ticket>` (der GET der Seite verbraucht es nicht, der WebSocket schon).

### Headless-API-Integration

Hat der Browser keine eigene rustguac-Anmeldung (kein OIDC-Cookie), kann ein Backend mit einem API-Schlüssel trotzdem eine sofort zu öffnende Sitzung übergeben, ohne diesen Schlüssel dem Browser preiszugeben:

1. `POST /api/sessions` (Bearer-API-Schlüssel), um die Sitzung anzulegen.
2. `POST /api/ws-ticket` (Bearer-API-Schlüssel), um ein Ticket zu erzeugen. Das Ticket trägt die Identität des API-Schlüssels, der der Ersteller der Sitzung ist, daher wird die Eigentümer-Verbindung akzeptiert. Setzen Sie in diesem Ablauf kein `owner`: Das Ticket gehörte dann jemand anderem als dem Eigentümer und würde abgelehnt.
3. Leiten Sie den Browser auf `client_url?ticket=<ticket>` (d. h. `/client/{id}?ticket=wst_...`).

Das einmal verwendbare 30-Sekunden-Ticket kann gefahrlos in eine URL gesetzt werden; der dauerhafte API-Schlüssel verlässt nie das Backend. Da guacd eine Sitzung verwirft, deren Client sich nicht innerhalb von etwa 15 Sekunden angehängt hat, erzeugen Sie das Ticket und öffnen Sie den Browser zügig nach dem Anlegen der Sitzung (bei einem Neuladen erzeugen Sie ein neues Ticket).

### Eigene Clients

Um einen eigenen Client zu bauen, öffnen Sie den WebSocket unter `ws_url` mit dem Subprotokoll `guacamole` und einem Abfrageparameter `?ticket=<ticket>` und sprechen dann das [Guacamole-Protokoll](https://guacamole.apache.org/doc/gug/guacamole-protocol.html). Es ist derselbe Endpunkt, den der eingebaute Client verwendet.

## Aufzeichnungen

### `GET /api/recordings`

Listet die Aufzeichnungen auf, die der Aufrufer sehen darf. Erfordert `recordings.view` (ab poweruser). Eine Aufzeichnung wird für den Benutzer aufgeführt, der ihre Sitzung geöffnet hat (die `owner`-Identität in ihrer `.meta`-Begleitdatei; eine Aufzeichnung von vor 1.17.4 hat nur `user` und wird für einen Benutzer, der mit der E-Mail eines gelöschten Benutzers neu angelegt wurde, nicht aufgeführt), sowie für Aufrufer mit `sessions.view_all` (Admins), die jede Aufzeichnung sehen. Eine Aufzeichnung für einen Teilnehmer über Freigabelink oder Shadow-Token (`<session id>.<n>.guac`) gehört wie die Hauptaufzeichnung dem Eigentümer der Sitzung und hat ein Feld `joiner`, das nennt, wer beigetreten ist; siehe [Sicherheit: geteilte Sitzungen](security.md#shared-sessions). Ist die MP4-Konvertierung auf dem Server verfügbar, hat jede Aufzeichnung ein Feld `mp4` mit dem Zustand ihrer MP4-Datei (siehe unten); andernfalls fehlt das Feld.

### `GET /api/recordings/:name`

Liefert eine Aufzeichnungsdatei zur Wiedergabe aus. Derselbe Zugriff wie bei der Liste: Eine Aufzeichnung, die der Aufrufer nicht sehen darf, ergibt `404`, ebenso eine, die nicht existiert. Der Dateiname wird gegen Path Traversal geprüft.

### `POST /api/recordings/:name/mp4`

Startet die Konvertierung einer Aufzeichnung nach MP4 mit guacenc (siehe [MP4-Downloads](configuration.md#mp4-downloads)). Gleicher Zugriff wie beim Herunterladen der Aufzeichnung. Antworten: `202` `{"state":"running"}` während der Konvertierung (eine erneute Anfrage während der Konvertierung ändert nichts); `200` `{"state":"ready","size_bytes":...}`, wenn bereits eine konvertierte Kopie vorliegt; `409`, solange die Sitzung der Aufzeichnung noch läuft; `404` für eine unbekannte Aufzeichnung; `503`, wenn die Konvertierung auf diesem Server nicht verfügbar ist.

### `GET /api/recordings/:name/mp4/status`

Der Stand der MP4-Datei einer Aufzeichnung: `{"state": "none" | "running" | "ready" | "failed" | "unavailable"}`, mit `size_bytes`, wenn sie fertig ist, und `error`, wenn sie fehlgeschlagen ist. Eine fehlgeschlagene Konvertierung wird beim nächsten `POST` erneut versucht.

### `GET /api/recordings/:name/mp4`

Lädt die konvertierte MP4-Datei herunter (`video/mp4`, gespeichert als `<recording>.mp4`). `404`, bis sie fertig ist.

### `DELETE /api/recordings/:name`

Löscht eine Aufzeichnungsdatei. Erfordert die Rolle **admin**.

## Benutzer (nur Admin)

### `GET /api/users`

Listet alle OIDC-Benutzer auf. `groups` eines Benutzers ist die Liste der OIDC-Gruppen aus seiner letzten Anmeldung, genau so, wie der Anbieter sie gesendet hat; `oidc_groups` ist dieselbe Liste, mit Kommas verbunden, beibehalten für ältere Skripte (mehrdeutig, wenn ein Gruppenname ein Komma enthält, etwa ein LDAP-DN). `role` ist die eigene Rolle des Benutzers, die nur gilt, solange keine seiner Gruppen eine Zuordnung hat; eine zugeordnete Rolle wird dort nie gespeichert. `GET /api/users/{email}/access` zeigt die wirksamen Rollen.

### `POST /api/users`

Legt einen Benutzer vor seiner ersten OIDC-Anmeldung an; nur so kommt jemand hinein, wenn `[oidc] auto_create_users = false` gesetzt ist.

```json
{ "email": "jsmith@example.com", "role": "operator", "name": "J Smith" }
```

`role` ist der Name einer beliebigen vorhandenen Rolle, integriert (`admin`, `poweruser`, `operator`, `viewer`) oder [selbst angelegt](roles-and-access-control.md#custom-roles); `name` ist optional und wird bei der Anmeldung durch den Namen des Anbieters ersetzt. Die E-Mail muss `@` enthalten, darf höchstens 254 Zeichen lang sein, keine Leer- oder Steuerzeichen enthalten und nicht auf `#r` und Ziffern enden; der Name höchstens 200 Zeichen. Antworten: `201` mit dem Benutzer; `400` für eine ungültige E-Mail, einen ungültigen Namen oder eine ungültige Rolle (`unknown role`, wenn keine Rolle diesen Namen hat); `403`, wenn die Rolle Berechtigungen gewährt, die Sie nicht haben; `409`, wenn bereits ein Benutzer mit dieser E-Mail existiert, ohne Beachtung der Groß- und Kleinschreibung und ähnlich aussehender Zeichen. Siehe [Wie eine Anmeldung einem Benutzer zugeordnet wird](roles-and-access-control.md#how-a-login-is-matched-to-a-user).

Eine E-Mail, deren Benutzer gelöscht wurde, ergibt `409` mit `"deleted": true` (siehe [Benutzer löschen](roles-and-access-control.md#deleting-users)). Ein Voll-Admin (jede Berechtigung) kann sie erneut anlegen, indem er `"reuse_deleted_identity": true` hinzufügt; alle anderen erhalten für dieses Flag `403`. Der neue Benutzer ist eine neue Identität, und die Antwort `201` enthält eine `warning`, die daran erinnert, Ordner und Einträge zu prüfen, deren `allowed_users` die E-Mail nennen.

### `PUT /api/users/:email/role`

Setzt die Rolle eines Benutzers.

```json
{
  "role": "poweruser"
}
```

`role` ist der Name einer beliebigen vorhandenen Rolle, integriert (`admin`, `poweruser`, `operator`, `viewer`) oder [selbst angelegt](roles-and-access-control.md#custom-roles). Eine unbekannte Rolle ergibt `400 unknown role`; eine Rolle, die Berechtigungen gewährt, die Sie nicht haben, ergibt `403`, ebenso das Ändern der Rolle eines Benutzers, der eine Berechtigung hat, die Ihnen fehlt (`that user holds permissions you don't`), oder dessen eigene Rolle eine solche gewährt, selbst während eine Gruppenzuordnung sie ersetzt (`that user's own role grants permissions you don't hold`).

### `DELETE /api/users/:email`

Löscht einen Benutzer. Seine [Anmeldedaten-Variablen](credential-variables.md#deleting-a-user) bleiben in Vault, das andere Instanzen möglicherweise mitbenutzen; ein Admin entfernt sie von Hand. Die E-Mail wird als gelöscht vermerkt, sodass sie ohne `reuse_deleted_identity` nicht erneut angelegt werden kann (weder von einem Admin noch über die CLI noch durch eine OIDC-Anmeldung) (siehe [Benutzer löschen](roles-and-access-control.md#deleting-users)).

### `POST /api/users/:email/disable`

Deaktiviert einen Benutzer (sperrt die Anmeldung).

### `POST /api/users/:email/enable`

Aktiviert einen deaktivierten Benutzer wieder.

### `DELETE /api/users/:email/sessions`

Meldet einen Benutzer zwangsweise ab, indem alle seine Anmeldesitzungen gelöscht werden.

## Gruppenzuordnungen (nur Admin)

### `GET /api/admin/group-mappings`

Listet alle Zuordnungen von Gruppen zu Rollen auf.

```json
[
  {
    "id": 1,
    "oidc_group": "engineering",
    "role": "poweruser",
    "created_at": "2026-01-01 00:00:00"
  }
]
```

Das Auflisten erfordert `admin.roles`. Das Anlegen, Ändern oder Löschen einer Zuordnung erfordert jede Berechtigung (ein Admin-Benutzer oder ein Admin-API-Schlüssel ohne Rolle); alle anderen erhalten `403` (`only a full admin can change group mappings`). Eine Zuordnung ersetzt die eigene Rolle aller Mitglieder ihrer Gruppe, auch die von Personen, die später beitreten oder deren Gruppen noch nicht erfasst sind; sie ist daher eine systemweite Richtlinie.

Anfragen senden die Gruppe als `group`; Antworten geben sie als `oidc_group` zurück.

### `POST /api/admin/group-mappings`

Legt eine Zuordnung an.

```json
{
  "group": "engineering",
  "role": "poweruser"
}
```

`role` kann eine eingebaute oder eigene Rolle sein. Gibt `201` mit der Zuordnung zurück, `400 unknown role`, wenn keine Rolle diesen Namen hat, `403`, wenn die Rolle Berechtigungen gewährt, die Sie nicht haben, und `409 Conflict`, wenn für die Gruppe bereits eine Zuordnung existiert. `PUT` prüft die Rolle auf dieselbe Weise.

Eine Änderung, nach der niemand mehr Rollen verwalten könnte, ergibt `409`.

Eine Zuordnung gewährt ihre Rolle nur, solange sie zutrifft: Ein Ändern oder Löschen wirkt ab der nächsten Anfrage, auch für bereits verwendete Sitzungen und API-Tokens, und die Mitglieder fallen auf ihre eigene Rolle zurück. Änderungen an den Gruppen einer Person beim Identitätsanbieter gelten ab ihrer nächsten Anmeldung.

### `PUT /api/admin/group-mappings/:id`

Aktualisiert eine Zuordnung.

```json
{
  "group": "engineering",
  "role": "admin"
}
```

### `DELETE /api/admin/group-mappings/:id`

Löscht eine Zuordnung.

## Verbindungen (erfordert Vault)

### `GET /api/addressbook/folders`

Listet die sichtbaren Ordner auf. Gefiltert nach OIDC-Gruppenmitgliedschaft (Admins sehen alle).

### `GET /api/addressbook/folders/:scope/:folder/entries`

Listet die Einträge eines Ordners auf. Der Bereich ist `shared` oder `instance`. Erfordert Gruppenzugriff auf den Ordner.

Jeder Eintrag listet nur die Protokolle auf, die der Aufrufer verwenden darf (siehe [Zugriff auf Einträge und Protokolle](roles-and-access-control.md#entry-and-protocol-access)), und ein Eintrag ohne solche wird weggelassen; `GET /api/addressbook` und `GET /api/addressbook/search-index` verfahren ebenso. Die Felder der obersten Ebene (`session_type`, `hostname`, `port`, `username`, `has_credentials`, ...) beschreiben das erste davon, also das primäre, sofern es dem Aufrufer nicht verschlossen ist; Clients, die nichts von Protokollen wissen, sehen so dasselbe wie bisher. Zusätzlich:

| Feld | Beschreibung |
|-------|-------------|
| `protocol` | Name des Protokolls, das die Felder der obersten Ebene beschreiben |
| `protocols` | Jedes Protokoll, das der Aufrufer verwenden darf, in Reihenfolge, jeweils mit denselben Feldern wie der Eintrag (seine wirksamen Werte: die Host-Felder, darüber die des Protokolls) und seinem `protocol`-Namen |
| `allowed_groups`, `allowed_users` | Nur mit `connections.edit`: die Zugriffsregel auf dem Host (oberste Ebene) oder auf dem Protokoll (in `protocols`) |
| `settings` | Nur mit `connections.edit`: die auf dieser Ebene gesetzten Felder so, wie sie gespeichert sind, für den Editor (die des Hosts auf der obersten Ebene, die Überschreibungen des Protokolls in `protocols`). Geheimnisse erscheinen nur als Flags `has_password`, `has_private_key`, ... |

### `POST /api/addressbook/folders/:scope/:folder/entries/:entry/connect`

Legt eine Sitzung aus einem Verbindungseintrag an. Liest die Anmeldedaten (einschließlich der Anmeldedaten der Jump-Hosts) serverseitig aus Vault und legt eine Sitzung an. Erfordert die Rolle **operator** und Gruppenzugriff auf den Ordner.

Optionaler Body, um beim Verbinden Anmeldedaten zu überschreiben oder anzugeben:

```json
{
  "protocol": "ssh",
  "username": "jdoe@CORP.EXAMPLE.COM",
  "password": "user-password",
  "domain": "CORP.EXAMPLE.COM",
  "banner": "Custom banner message",
  "width": 1920,
  "height": 1080,
  "dpi": 96,
  "timezone": "Europe/Berlin",
  "keyboard_layout": "de-ch-qwertz"
}
```

`keyboard_layout` ist die eigene Tastatur des verbindenden Benutzers (**Einstellungen > Mein Tastaturlayout** in der Oberfläche). Es gilt für RDP-Einträge ohne eigenes `server_layout` und für VDI-Desktops. Ein Name, den guacd nicht kennt, wird ignoriert.

<a id="time-zone"></a>`timezone` ist die IANA-Zeitzone des Browsers (`Intl.DateTimeFormat().resolvedOptions().timeZone`), die die Weboberfläche bei jedem Verbinden mitsendet. guacd gibt sie an RDP weiter, wo Windows sie verwendet, wenn die Zeitzonenumleitung auf dem Server erlaubt ist, und an SSH, wo sie den Server bittet, `TZ` zu setzen (das tun nur Server mit `AcceptEnv TZ`). Ohne sie oder mit einem Wert, der kein Zonenname ist, erhält die Sitzung die Zeitzone des rustguac-Rechners.

`protocol` wählt eines der Protokolle des Eintrags nach Name aus (oder nach Typ, wenn kein Protokoll diesen Namen hat); ohne diese Angabe wird das primäre verwendet bzw. das erste Protokoll, das der Aufrufer verwenden darf. Ein Protokoll, das der Aufrufer nicht verwenden darf, ergibt `404` wie ein fehlendes. Die Sitzung erfasst den Namen des Protokolls als `address_book_protocol`, und ebenso ihre Aufzeichnung (`protocol`).

Abgefragte Anmeldedaten werden nur für die aktuelle Sitzung verwendet und niemals gespeichert. Die Anmeldedaten der Jump-Hosts stammen immer aus dem Vault-Eintrag und können beim Verbinden nicht überschrieben werden.

### `POST /api/addressbook/adhoc/connect`

Verbindet mit einem Host, der kein gespeicherter Eintrag ist (eine Ad-hoc-Verbindung), beschrieben mit allen Optionen, die ein Eintrag hat. Das sendet **Mit Host verbinden** (neben dem Suchfeld auf jeder Seite). Erfordert die Rolle **poweruser** oder höher. Funktioniert ohne Vault und teilt sich das Ratenlimit für das Anlegen von Sitzungen mit `POST /api/sessions`.

```json
{
  "entry": {
    "type": "ssh",
    "hostname": "10.0.0.5",
    "username": "deploy",
    "private_key": "$my_ssh_key",
    "ssh_font_size": 14,
    "jump_hosts": [{ "hostname": "bastion.example.com", "port": 22, "username": "jump" }]
  },
  "generate_keypair": false,
  "width": 1920,
  "height": 1080,
  "screen_width": 2560,
  "screen_height": 1440,
  "dpi": 96
}
```

- `entry` akzeptiert dieselben Felder wie [das Anlegen eines Eintrags](#post-apiaddressbookfoldersscopefolderentries-admin), in derselben Form, mit einem einzelnen `type`: Eine `protocols`-Liste wird mit `400` abgelehnt. Name, Anzeigename und Ordner werden nicht verwendet. Veraltete Felder für einen einzelnen Jump-Host werden wie bei Einträgen akzeptiert.
- `generate_keypair` (SSH): ein kurzlebiges Ed25519-Schlüsselpaar erzeugen, wie bei `POST /api/sessions`.
- `width`, `height`, `screen_width`, `screen_height`, `dpi`, `timezone`, `keyboard_layout`: wie beim obigen Connect-Endpunkt für Einträge.
- [Anmeldedaten-Variablen](credential-variables.md) (`$name` in `username`, `password`, `domain`, `private_key`) werden serverseitig aus den **eigenen** Meine Anmeldedaten des Aufrufers aufgelöst; Werte werden nie zurückgegeben. Eine Variable, die der Aufrufer nicht gesetzt hat, ergibt `412` mit `{"error": "missing credential variables", "missing_variables": ["name"]}`. Ein API-Schlüssel hat keine Anmeldedaten-Variablen, daher ergibt eine Anfrage von einem solchen, die sie verwendet, `400`. Ohne Vault werden Verweise nicht aufgelöst.
- [Standard-Anmeldedaten des Ordners](credential-variables.md#folder-default-credentials) gelten nie: Eine Ad-hoc-Verbindung gehört zu keinem Ordner.
- Anfragen von Nicht-Admins unterliegen der [Ad-hoc-Richtlinie](#post-apisessions) (Netzwerk-Allowlists für jedes Ziel, einschließlich SPICE, Proxmox und Jump-Hosts; Optionen, die nur Einträgen vorbehalten sind, werden ignoriert; systemweite Grenzen für Aufzeichnung, Laufwerk und VDI).

Die Antwort ist dieselbe wie bei `POST /api/sessions` (`201`).

### `POST /api/addressbook/folders` (admin)

Legt einen Ordner an.

```json
{
  "scope": "shared",
  "name": "production",
  "allowed_groups": ["engineering", "devops"],
  "allowed_users": ["oncall@example.com"],
  "description": "Production servers",
  "display_name": "Production",
  "inherit_from_parent": false
}
```

- `allowed_groups`: OIDC-Gruppen, die den Ordner sehen können.
- `allowed_users` (optional): Anmelde-E-Mails einzelner Benutzer, die den Ordner sehen können. Sie müssen sich noch nicht angemeldet haben. Bis zu 500 pro Ordner; leere Einträge und Wiederholungen (ohne Beachtung der Groß- und Kleinschreibung) werden verworfen, und ein Eintrag mit Leer- oder Steuerzeichen wird mit `400` abgelehnt.
- Sind beide Listen leer, ist der Ordner nur für Admins sichtbar. Siehe [Zugriffssteuerung für Ordner](roles-and-access-control.md#folder-access-control).
- `display_name` (optional): ein Titel, der in Verbindungen und in Suchergebnissen über dem Ordnernamen angezeigt wird, zum Beispiel der vollständige Name eines Kunden über einem kurzen Ordnerschlüssel. Der Ordnername bleibt der Schlüssel, der in Pfaden und in der API verwendet wird. Wird in der gespeicherten Konfiguration weggelassen, wenn er leer ist.
- Nur Anlegen: Existiert bereits ein Ordner dieses Namens, lautet die Antwort `409`, und nichts wird geändert, gleich wer fragt. Ändern Sie einen vorhandenen Ordner mit `PUT`.
- Ohne `folders.manage_access` müssen die Zugriffslisten leer sein, und ein Unterordner erbt den Zugriff seines übergeordneten Ordners. Ein Pfad, der bereits Einträge enthält, aber nie als Ordner angelegt wurde, ist für niemanden offen; ihn als Unterordner anzulegen (was diese Einträge für die Benutzer des übergeordneten Ordners öffnen würde), wird daher mit `403` abgelehnt, sofern der Aufrufer nicht `folders.manage_access` hat.

### `PUT /api/addressbook/folders/:scope/:folder` (admin)

Aktualisiert die Ordnerkonfiguration (`allowed_groups`, `allowed_users`, `description`, `display_name`, `inherit_from_parent`). Fehlt `allowed_users` oder `display_name`, bleibt der gespeicherte Wert unverändert; senden Sie `[]` bzw. `""`, um ihn zu leeren.

### `GET /api/addressbook/folders/:scope/:folder/config` (admin)

Die Zugriffseinstellungen des Ordners, einschließlich `allowed_users`. Die Ordnerlisten, die operators lesen können, enthalten `allowed_groups`, aber nie `allowed_users`.

### `DELETE /api/addressbook/folders/:scope/:folder` (admin)

Löscht einen Ordner und alle seine Einträge.

### `POST /api/addressbook/folders/:scope/:folder/move` (admin)

Verschiebt einen Ordner mit allem darunter in einen anderen übergeordneten Ordner, auf die oberste Ebene oder unter einen neuen Namen. Erfordert neben `connections.edit` auch `folders.manage_access`, da ein erbender Ordner das Publikum seines neuen übergeordneten Ordners übernimmt.

```json
{ "target_parent": "DevOps", "new_name": "Software", "target_scope": "shared", "dry_run": true }
```

- `target_parent`: der Pfad des neuen übergeordneten Ordners oder `""` (der Standard) für die oberste Ebene. Er muss existieren.
- `new_name` (optional): der Name des Ordners am neuen Ort. Standard ist sein aktueller Name, sodass `{"target_parent": "DevOps"}` `Engineering/Software` nach `DevOps/Software` verschiebt und `{"target_parent": "Engineering", "new_name": "Platform"}` ihn an Ort und Stelle umbenennt.
- `target_scope` (optional): Standard ist der eigene Bereich des Ordners.
- `dry_run` (optional): antworten, was sich ändern würde, und nichts schreiben.

Jeder Eintrag wird mit seinen gespeicherten Geheimnissen verschoben, die Zugriffsregeln (`.config`) und Standard-Anmeldedaten (`.defaults`) jedes Ordners gehen mit, und die Favoriten der Benutzer folgen. Die eigenen Regeln des Ordners wandern mit ihm; was er erbt, kommt vom neuen übergeordneten Ordner. Ein Probelauf zeigt, was sich dadurch ändert:

```json
{
  "ok": true, "dry_run": true,
  "to": { "scope": "shared", "folder": "DevOps/Software" },
  "preview": {
    "subfolders": 1, "entries": 12,
    "access_before": { "groups": ["engineers", "software"], "users": [], "from": ["Engineering/Software", "Engineering"] },
    "access_after":  { "groups": ["devops", "software"], "users": [], "from": ["DevOps/Software", "DevOps"] },
    "access_changes": true,
    "defaults_before": [ { "session_type": "ssh", "from": "Engineering" } ],
    "defaults_after": [],
    "defaults_change": true
  }
}
```

`access_*` gibt an, wer den Ordner selbst öffnen kann (Unterordner, die über ihn erben, ändern sich auf dieselbe Weise), und `defaults_*` die Sitzungstypen, deren [Standard-Anmeldedaten des Ordners](credential-variables.md#folder-default-credentials) seine Einträge ausleihen können, und aus welchem Ordner. Die Antwort auf eine Verschiebung ist `{"ok": true, "to": {...}, "subfolders": 1, "entries": 12, "favourites_moved": 3}`, und sie wird im Audit-Protokoll des Adressbuchs als `move_folder` erfasst.

Vault kann einen Pfad nicht umbenennen, daher kopiert die Verschiebung jeden Schlüssel und entfernt dann die Originale. Schlägt eine Kopie fehl, wird das bereits Kopierte wieder entfernt, und der Ordner bleibt, wo er war (`502`, „nothing was changed“). Gelingt die Kopie, können aber einige Originale nicht entfernt werden, lautet die Antwort `502` mit `"copied": true`: Der Ordner liegt dann an beiden Orten, vollständig am neuen. Weitere Antworten: `400` für eine Verschiebung in den Ordner selbst oder dorthin, wo er bereits liegt, `404`, wenn der Ordner oder `target_parent` nicht existiert, `409`, wenn am neuen Pfad bereits etwas existiert (es wird nie etwas überschrieben) oder gerade eine andere Ordnerverschiebung läuft.

Gut zu wissen:

- Der Vault-Versionsverlauf jedes Eintrags bleibt zurück: Die Kopien beginnen bei Version 1.
- Ein Eintrag, der während der Verschiebung bearbeitet wird, kann diese Änderung verlieren. Verschiebungen gehen schnell, aber wählen Sie für einen großen Ordner einen ruhigen Moment.
- Ein [NetBox-Webhook](netbox.md), der den Ordner berechnet (einen pro Mandant), verschiebt seine Geräte bei deren Aktualisierung zurück in den berechneten Ordner. Passen Sie die Ordnervorlage des Webhooks entsprechend an.

### `POST /api/addressbook/folders/:scope/:folder/entries` (admin)

Legt einen Verbindungseintrag an. Der Body enthält ein Feld `name` sowie alle Eintragsfelder:

```json
{
  "name": "prod-db",
  "type": "ssh",
  "hostname": "db.internal.example.com",
  "port": 22,
  "username": "admin",
  "password": "secret",
  "jump_hosts": [
    {
      "hostname": "bastion.example.com",
      "port": 22,
      "username": "jump-user",
      "password": "jump-pass"
    }
  ]
}
```

**Felder eines Verbindungseintrags:**

| Feld | Typ | Verwendet von | Beschreibung |
|-------|------|---------|-------------|
| `type` | string | Alle | `ssh`, `rdp`, `vnc`, `spice`, `proxmox`, `web` oder `vdi` |
| `hostname` | string | SSH, RDP, VNC | Hostname oder IP-Adresse des Ziels |
| `port` | integer | SSH, RDP, VNC | Zielport |
| `username` | string | SSH, RDP, VNC | Benutzername |
| `password` | string | SSH, RDP, VNC | Passwort |
| `private_key` | string | SSH | Privater OpenSSH-Schlüssel im PEM-Format |
| `url` | string | Web | Ziel-URL |
| `domain` | string | RDP | Windows-Domain |
| `gateway_hostname` | string | RDP | Host des RD-Gateways |
| `gateway_port` | integer | RDP | Port des RD-Gateways (Standard 443) |
| `gateway_username` | string | RDP | Benutzername für das RD-Gateway |
| `gateway_password` | string | RDP | Passwort für das RD-Gateway |
| `gateway_domain` | string | RDP | Domain für das RD-Gateway |
| `load_balance_info` | string | RDP | Lastverteilungs-Cookie des RDS-Verbindungsbrokers |
| `security` | string | RDP | Sicherheitsmodus |
| `server_layout` | string | RDP | Tastaturlayout, ein guacd-Keymap-Name wie `de-ch-qwertz`. Leer verwendet das eigene Layout des verbindenden Benutzers, falls er eines gesetzt hat, sonst den Standard von guacd (US-Englisch) |
| `ignore_cert` | boolean | RDP | Zertifikatsfehler ignorieren |
| `rdp_console` | boolean | RDP | Mit der Konsolensitzung (Admin) verbinden, wie `mstsc /admin`. Umgeht außerdem die Lastverteilung des RD-Verbindungsbrokers |
| `rdp_resize_method` | string | RDP | Was eine Größenänderung des Browsers bewirkt: `display-update` (Standard) ändert die Größe direkt, `reconnect` verbindet sich in der neuen Größe neu, `none` behält die entfernte Größe bei (für Server wie GNOME Remote Desktop, die die Sitzung bei einer Größenänderung beenden) |
| `auth_pkg` | string | RDP | NLA-Authentifizierungspaket |
| `kdc_url` | string | RDP | URL des Kerberos-KDC |
| `color_depth` | integer | RDP | Farbtiefe |
| `vnc_resize` | boolean | VNC | Den Bildschirm des Servers an das Browserfenster anpassen (Standard `false`). Siehe [`POST /api/sessions`](#post-apisessions). |
| `vnc_network` | string | VNC | Netzwerkvorgabe: `auto` (Standard), `lan`, `wan` oder `slow`. |
| `enable_drive` | boolean | RDP, SSH | Dateiübertragung aktivieren |
| `disable_copy` | boolean | Alle | Kopieren in die Zwischenablage deaktivieren (Server → Client) |
| `disable_paste` | boolean | Alle | Einfügen aus der Zwischenablage deaktivieren (Client → Server) |
| `autofill` | string | Web | JSON-Array mit Anmeldedaten zum automatischen Ausfüllen |
| `allowed_domains` | array | Web | Allowlist für Domains der Browsersitzung: Hostnamen (optional `*.name`) oder IPv4-Adressen (siehe [Domain-Allowlist](web-sessions.md#configuring-allowed-domains)) |
| `login_script` | string | Web | Dateiname des Anmeldeskripts |
| `display_name` | string | Alle | Anzeigename (wird als Banner angezeigt) |
| `prompt_credentials` | boolean | Alle | Den Benutzer beim Verbinden nach Anmeldedaten fragen |
| `no_password` | boolean | RDP, VNC | Ohne Passwort und ohne Nachfrage verbinden, für ein Konto oder einen Server ohne Passwort, etwa eine gemeinsame Kiosk- oder Gastanmeldung. Ein gespeichertes Passwort wird trotzdem verwendet; `prompt_credentials` hat Vorrang. Standard-Anmeldedaten des Ordners werden einem solchen Eintrag nicht geliehen |
| `ssh_command` | string | SSH | Ein Befehl, der statt der Login-Shell ausgeführt wird; die Sitzung endet, wenn er sich beendet. Wird allen angezeigt, die den Eintrag sehen können, tragen Sie daher nie ein Passwort darin ein (ein Datenbank-Client kann danach fragen oder es vom Host lesen, zum Beispiel aus `~/.pgpass`) |
| `pre_connect_script` | string | Alle außer VDI | Dateiname eines [Pre-Connect-Skripts](integrations.md#pre-connect-scripts), das vor dem Verbinden ausgeführt wird, zum Beispiel um eine VM einzuschalten. Nur Skripte in `pre_connect_scripts_dir` können ausgeführt werden; ein Pfad wird mit `400` abgelehnt. `GET /api/pre-connect-scripts` (mit `connections.edit`) listet sie auf |
| `jump_hosts` | array | Alle | Mehrstufige SSH-Tunnelkette (gleiches Format wie beim Anlegen einer Sitzung) |
| `external_id` | string | Alle | Stabile ID des Datensatzes, aus dem der Eintrag synchronisiert wird (der [NetBox-Webhook](netbox.md#create-webhook-device-createdupdated) sendet `netbox:device:<id>`). Darauf gleicht `PUT ...?move=true` ab; wird nie zum Verbinden verwendet. Bleibt bei einer Aktualisierung erhalten, wenn es fehlt. |
| `protocols` | array | Alle | Die Wege, sich mit dem Host zu verbinden, das primäre zuerst, anstelle von `type` (siehe [Einträge mit mehreren Protokollen](#multi-protocol-entries)) |
| `allowed_groups`, `allowed_users` | array | Alle | Schränken ein, wer den Eintrag innerhalb des Ordners sehen und verwenden kann (siehe [Zugriff auf Einträge und Protokolle](roles-and-access-control.md#entry-and-protocol-access)). Das Setzen erfordert `folders.manage_access`; ohne diese Berechtigung wird ein Body mit einer Regel mit `403` abgelehnt |

Für Einträge vom Typ `vdi`: `container_image`, `container_env` (ein Objekt mit Umgebungsvariablen), `container_cpu_limit`, `container_memory_limit`, `container_idle_timeout_mins`, `container_username` und `container_password` (siehe [VDI: Einstellungen pro Eintrag](vdi.md#per-entry-settings)). Das Setzen oder Ändern von `container_image` oder `container_env` erfordert einen Voll-Admin (jede Berechtigung); alle anderen erhalten `403`, und es wird nichts geschrieben, wobei das erneute Speichern eines Eintrags, bei dem beide unverändert bleiben, funktioniert (siehe [Eigene Rollen](roles-and-access-control.md#custom-roles)).

Für Einträge vom Typ `spice` und `proxmox` gelten auch hier die unter [`POST /api/sessions`](#post-apisessions) aufgeführten Felder `spice_*` und `proxmox_*`. `proxmox_token_secret` ist nur schreibbar: Es wird von den Lese-Endpunkten nie zurückgegeben (ein boolescher Wert `has_proxmox_token_secret` zeigt an, ob eines gespeichert ist), und es bleibt bei einer Aktualisierung erhalten, wenn es fehlt. Siehe [SPICE- und Proxmox-VE-Sitzungen](spice-and-proxmox.md) für die Editorfelder und wie das Token gespeichert wird.

#### Einträge mit mehreren Protokollen

Ein Eintrag kann statt eines einzelnen `type` mehrere Protokolle für einen Host auflisten. Die Felder der obersten Ebene sind die Standardwerte des Hosts; jedes Protokoll hat einen `type`, einen optionalen `name` und beliebige Eintragsfelder, die die des Hosts überschreiben. Ein leerer Wert (`""` oder `[]`) leert den geerbten. Das erste Protokoll ist das primäre.

```json
{
  "name": "server01",
  "hostname": "10.0.0.10",
  "display_name": "server01.example.com",
  "username": "Administrator",
  "protocols": [
    { "type": "rdp", "port": 3389 },
    { "type": "ssh", "port": 22, "username": "admin", "allowed_groups": ["netops"] },
    { "type": "ssh", "name": "ssh-2222", "port": 2222 },
    { "type": "web", "url": "https://10.0.0.10/", "hostname": "" }
  ]
}
```

- `name` ist standardmäßig der Typ und muss innerhalb des Eintrags eindeutig sein (Buchstaben, Ziffern, `-`, `_`, `.`). Die Connect-Endpunkte, Zugriffsregeln, Aktualisierungen und Sitzungen beziehen sich über ihn auf ein Protokoll.
- Eine Aktualisierung behält die gespeicherten Geheimnisse jedes Protokolls, indem sie die Namen abgleicht; ein umbenanntes Protokoll stünde daher ohne sie da. Um eines umzubenennen, senden Sie seinen alten Namen als `renamed_from` zusammen mit dem neuen `name` (`{"type": "ssh", "name": "ssh-mgmt", "renamed_from": "ssh-2222"}`), dann wandern seine Geheimnisse mit. `renamed_from` gilt nur für diese Aktualisierung und wird nie gespeichert. Auch seine [Zugriffsregel](roles-and-access-control.md#entry-and-protocol-access) wandert mit; das Umbenennen eines Protokolls mit eigener Regel ohne `renamed_from` wird mit `400` abgelehnt.
- `port` wird pro Protokoll gesetzt und nie geerbt: Ein Protokoll ohne Port verbindet sich auf dem Standardport seines Typs (SSH 22, RDP 3389, VNC 5900). Ein `port` auf oberster Ebene neben `protocols` wird abgelehnt.
- Anmeldedaten werden in dieser Reihenfolge aufgelöst: die des Protokolls, die des Hosts, die [Standard-Anmeldedaten](credential-variables.md#folder-default-credentials) des Ordners für den Typ des Protokolls, danach werden `$variable`-Verweise eingesetzt.
- Die Form mit einem Protokoll (ein `type` auf oberster Ebene) wird weiterhin überall akzeptiert und entspricht einer `protocols`-Liste mit einem Element. Ein Body mit sowohl `type` als auch `protocols` wird mit `400` abgelehnt, ebenso ein unbekannter Protokolltyp oder zwei Protokolle mit demselben Namen.
- Ein Eintrag, der dadurch nichts verliert, wird in der Form mit einem Protokoll gespeichert, sodass ältere Instanzen ihn weiter lesen können. Ein Eintrag mit mehr als einem Protokoll, einem Protokollnamen, einer Zugriffsregel oder einem Host-Standardwert, den die Einzelform auf das Protokoll legen würde (zum Beispiel ein `username` des Hosts), wird mit `protocols` gespeichert; lesen Sie [Migration](migration.md#multi-protocol-entries), bevor Sie einen solchen anlegen.

### `PUT /api/addressbook/folders/:scope/:folder/entries/:entry` (admin)

Aktualisiert einen Verbindungseintrag oder legt ihn an, wenn es im Ordner keinen dieses Namens gibt. Arbeitet nach dem Read-Modify-Write-Prinzip: liest den vorhandenen Eintrag aus Vault und führt die eingehenden Felder darüber zusammen. Anmeldedaten (`password`, `private_key`, `container_password`, `proxmox_token_secret`), die in der Anfrage fehlen, bleiben aus dem vorhandenen Eintrag erhalten, ebenso `external_id`. Die Anmeldedaten der Jump-Hosts werden pro Sprung nach Index zusammengeführt. Gespeicherte Geheimnisse gehören zu dem Ziel, für das sie eingegeben wurden: Ändert die Aktualisierung, wohin ein Protokoll sie sendet oder wofür es sie verwendet, werden die fehlenden Geheimnisse verworfen statt behalten, und ein Jump-Hop behält seine Anmeldedaten und seinen Host-Schlüssel nur, wenn der Hop an dieser Position seine Adresse behält (und seinen festgelegten Host-Schlüssel, falls die Aktualisierung einen mitschickt). Was zählt, je Typ:

| Typ | Felder |
|------|--------|
| jeder Typ | `type`, Jump-Hops (Adresse, festgelegter Host-Schlüssel) |
| `ssh`, `vnc` | `hostname`, `port` |
| `rdp` | `hostname`, `port`, `domain`, `auth_pkg`, `kdc_url`, `gateway_hostname`, `gateway_port`, `gateway_domain`, `security`, `ignore_cert` |
| `spice` | `hostname`, `port`, `spice_tls`, `spice_tls_port`, `ignore_cert`, `spice_ca_cert`, `spice_cert_subject`, `spice_proxy` |
| `proxmox` | `proxmox_url`, `proxmox_node`, `proxmox_vmid`, `proxmox_verify_tls` |
| `web` | `url`, die `autofill`-URLs, `allowed_domains`, `web_policy` `extra_json` und `ca_certs`, `login_script`, `web_proxy`, `web_proxy_filter`, `web_mode` |
| `vdi` | `container_image` |

Werte werden so verglichen, wie sie verwendet werden, sodass ein unverändert erneut gespeicherter Eintrag seine Geheimnisse behält: Ein fehlender Port ist der Standardport des Typs, Hostnamen und Domains werden ohne Beachtung der Groß- und Kleinschreibung verglichen, leerer Text gilt als nicht gesetzt, und ein fehlendes Flag hat seinen Standardwert. Das Entfernen von `login_script`, `autofill` oder `web_policy` `extra_json` / `ca_certs` eines Web-Eintrags schickt die Geheimnisse nirgendwohin neu und behält sie; das Hinzufügen oder Ändern eines davon nicht. Lassen sich die gespeicherten Geheimnisse nicht vom Eintrag trennen, lautet die Antwort `500`, und es wird nichts geschrieben. So kann jemand, der Einträge bearbeiten, aber ihre Geheimnisse nicht sehen darf, einen Eintrag nicht auf einen eigenen Host umlenken, um sie abzugreifen. Ein Voll-Admin (jede Berechtigung, etwa der Admin-Schlüssel des NetBox-Webhooks) behält sie, um einen Server neu zu adressieren. Zugriffsregeln (`allowed_groups`, `allowed_users`) werden auf dieselbe Weise behalten: Eine Liste, die die Anfrage weglässt, bleibt erhalten, `[]` leert die des Hosts, und auf einem Protokoll entfernt `null` dessen eigene Regel, sodass es dem Host folgt (siehe [Regeln für Einträge und Protokolle ändern](roles-and-access-control.md#changing-entry-and-protocol-rules)). Ein Aufrufer ohne `folders.manage_access` erhält für einen Body, der sie ändern würde, `403`, und es wird nichts geschrieben. Kann der vorhandene Eintrag aus einem anderen Grund als seinem Fehlen nicht gelesen werden, lautet die Antwort `502`, und es wird nichts geschrieben, sodass eine Anfrage ohne Geheimnisse nie einen Eintrag ersetzt, der welche hat.

Mit [Protokollen](#multi-protocol-entries) ist die Liste der Anfrage die Protokollliste des Eintrags, und Geheimnisse werden pro Protokoll behalten: Jedes Protokoll behält die, die es weglässt, aus dem gespeicherten Protokoll gleichen Namens, und der Host behält seine eigenen. Haben die Anfrage und der gespeicherte Eintrag jeweils ein Protokoll, werden die beiden unabhängig von ihren Namen einander zugeordnet, sodass ein alter Body mit einem Protokoll, der den `type` eines Eintrags ändert, seine Geheimnisse wie bisher behält. Ein Body mit einem Protokoll (etwa vom ursprünglichen NetBox-Webhook), der für einen Eintrag mit mehreren Protokollen gesendet wird, ersetzt diese durch das eine.

**`?move=true`** ist für Synchronisationsquellen wie den [NetBox-Webhook](netbox.md#create-webhook-device-createdupdated) gedacht, bei denen der Ordner oder der Name aus dem Gerät berechnet wird und sich ändern kann. Es erfordert `external_id` im Body und gleicht das Gerät darüber ab, nie über seinen Namen:

1. Existiert `:folder/:entry` mit derselben `external_id` oder ohne eine (ein Eintrag, der vor Beginn der Synchronisation von Hand angelegt wurde), wird er an Ort und Stelle aktualisiert.
2. Andernfalls wird jeder Eintrag im Bereich gelesen, und derjenige mit dieser `external_id` wird durch die unten beschriebene serverseitige Verschiebung nach `:folder/:entry` verschoben, einschließlich Anmeldedaten und Anmeldedaten-Variablen, und die Aktualisierung wird dann darauf angewendet. Die Antwort sagt, woher er kam:

   ```json
   { "ok": true, "moved_from": { "folder": "customer-a", "name": "fw01" } }
   ```

3. Trägt kein Eintrag sie, wird der Eintrag angelegt.

Einträge in anderen Ordnern, die lediglich denselben Namen haben, werden nie angerührt. Die Verschiebung in Schritt 2 folgt der Regel zum Personenkreis [der Eintragsverschiebung](#post-apiaddressbookfoldersscopefolderentriesentrymove-admin): Ein Aufrufer ohne `folders.manage_access` erhält `403`, und nichts wird geändert, wenn der Eintrag Anmeldedaten speichert und der neue Ordner für jemanden offen ist, für den der alte es nicht ist (der Admin-Schlüssel des NetBox-Webhooks hat sie). Antworten: `400` ohne `external_id`; `409`, wenn `:folder/:entry` zu einer anderen `external_id` gehört, wenn er keine `external_id` hat, während ein anderer Eintrag im Bereich diese bereits trägt (eine Übernahme würde die ID auf zwei Einträge setzen), oder wenn die `external_id` auf mehr als einem Eintrag im Bereich gespeichert ist (in all diesen Fällen wird nichts geändert); `502` mit `"copied": true`, wenn die Verschiebung den Eintrag kopiert hat, das Original aber nicht entfernen konnte (er existiert dann in beiden Ordnern, und die Aktualisierung wird nicht angewendet). Der Durchlauf in Schritt 2 liest jeden Eintrag im Bereich, findet aber nur statt, wenn der Eintrag nicht bereits dort liegt, wo die Anfrage es angibt, also beim ersten Auftauchen eines Geräts und wenn es verschoben wird.

### `GET /api/addressbook/folders/:scope/:folder/defaults` (admin)

Die Standard-Anmeldedaten des Ordners, ohne Geheimnisse. Sie werden an Einträge im Ordner verliehen (und in Unterordnern ohne eigene, pro Sitzungstyp, aber nur in Unterordnern, die den Zugriff erben und keine eigenen Gruppen oder Benutzer zulassen), die kein eigenes Passwort und keinen eigenen privaten Schlüssel haben, sodass ein Eintrag, der von einem Webhook oder einem Import ohne Geheimnisse angelegt wurde, verbindbar ist, sobald er existiert. Die eigenen Anmeldedaten eines Eintrags haben immer Vorrang, und ein Eintrag mit `prompt_credentials` fragt weiterhin nach. Siehe [Standard-Anmeldedaten des Ordners](credential-variables.md#folder-default-credentials) für die Speicherstruktur, die Vererbungsregel und den Hinweis zu Web-Einträgen.

```json
{
  "defaults": {
    "ssh": { "username": "root", "domain": null, "has_password": false, "has_private_key": true, "cover_variables": false },
    "web": { "username": null, "domain": null, "has_password": true, "has_private_key": false, "cover_variables": false }
  }
}
```

Einträge, die durch Standardwerte des Ordners abgedeckt sind, werden mit `has_credentials: true` und `inherited_credentials: true` aufgelistet.

### `PUT /api/addressbook/folders/:scope/:folder/defaults` (admin)

Setzt Standard-Anmeldedaten pro Sitzungstyp. Nicht genannte Typen behalten das Gespeicherte; `null` entfernt einen Typ. Innerhalb eines Typs behält ein fehlendes Feld den gespeicherten Wert, und `""` leert ihn, dieselbe Regel, die PUTs auf Einträge für Geheimnisse verwenden.

```json
{
  "ssh": { "username": "root", "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n..." },
  "web": { "password": "router-password" },
  "rdp": null
}
```

`"cover_variables": true` auf einem Typ verleiht ihn auch an Einträge, die Anmeldedaten-Variablen verwenden, wenn der verbindende Benutzer keine davon gesetzt hat; siehe [Einträge abdecken, die Anmeldedaten-Variablen verwenden](credential-variables.md#covering-entries-that-use-credential-variables).

Gibt dieselbe Zusammenfassung zurück wie `GET`. Ein Typ, in dem nichts übrig bleibt, wird entfernt; ein Ordner ohne verbleibende Typen verliert seine Standardwerte vollständig. Im Audit-Protokoll erfasst als `update_folder_defaults`.

### `DELETE /api/addressbook/folders/:scope/:folder/defaults` (admin)

Entfernt die Standard-Anmeldedaten des Ordners. Gibt `204` zurück.


### `DELETE /api/addressbook/folders/:scope/:folder/entries/:entry` (admin)

Löscht einen Verbindungseintrag. Gibt `404` zurück, wenn es keinen solchen Eintrag gibt.

### `POST /api/addressbook/folders/:scope/:folder/entries/:entry/move` (admin)

Verschiebt einen Eintrag mit allem, was in ihm gespeichert ist, einschließlich der Anmeldedaten, in einen anderen Ordner. Der Eintrag wird zuerst in das Ziel geschrieben, und das Original wird erst entfernt, nachdem das gelungen ist.

```json
{ "target_scope": "shared", "target_folder": "servers/linux" }
```

Gibt `409` zurück, wenn im Ziel bereits ein Eintrag mit demselben Namen existiert (er wird nie überschrieben), und `400` für einen ungültigen Bereich, Ordner oder Namen. Gelingt die Kopie, kann das Original aber nicht entfernt werden, lautet die Antwort `502` mit `"copied": true`: Der Eintrag existiert dann in beiden Ordnern.

Ein Eintrag, der Anmeldedaten speichert (ein beliebiges Geheimnisfeld oder das Passwort oder den Schlüssel eines Jump-Hosts; eine `$variable`-Referenz zählt nicht dazu), wird nur für einen Aufrufer mit `folders.manage_access` in einen anderen Bereich oder in einen Ordner verschoben, der für jemanden offen ist, für den sein aktueller Ordner es nicht ist. Ohne diese Berechtigung lautet die Antwort `403`, und nichts wird geschrieben. Dieselbe Regel gilt für Kopieren, Massenverschieben und -kopieren sowie `PUT ...?move=true`. Siehe [Vererbung](roles-and-access-control.md#inheritance).

Verschieben Sie einen Eintrag nicht, indem Sie ihn im neuen Ordner anlegen und den alten löschen: Die Lese-Endpunkte geben nie Anmeldedaten zurück, eine so erstellte Kopie hat also keine.

### `POST /api/addressbook/folders/:scope/:folder/entries/:entry/copy` (admin)

Kopiert einen Eintrag einschließlich der Anmeldedaten nach `target_scope`/`target_folder` unter `new_name` (Standard: derselbe Name). Gibt `409` zurück, wenn das Ziel existiert, und `403` nach der Regel zum Personenkreis der obigen Verschiebung. Weitere Änderungen an der Kopie nehmen Sie mit dem obigen `PUT` vor, das gespeicherte Anmeldedaten behält, die es nicht erhält.

```json
{ "target_scope": "shared", "target_folder": "servers/linux", "new_name": "web01-copy" }
```

### `POST /api/addressbook/bulk` (admin)

Verschiebt, kopiert oder löscht bis zu 1000 Einträge in einer Anfrage. Jeder Eintrag wird für sich behandelt, nach denselben Regeln wie bei den obigen Endpunkten für einzelne Einträge: Anmeldedaten gehen mit verschobenen und kopierten Einträgen mit, ein vorhandener Eintrag wird nie überschrieben, und eine Verschiebung entfernt das Original erst, nachdem die Kopie geschrieben ist.

```json
{
  "action": "move",
  "items": [
    { "scope": "shared", "folder": "imported", "name": "web01" },
    { "scope": "shared", "folder": "imported", "name": "web02" }
  ],
  "target": { "scope": "shared", "folder": "servers/linux" },
  "on_conflict": "skip"
}
```

- `action` ist `move`, `copy` oder `delete`. `target` ist für `move` und `copy` erforderlich.
- `on_conflict` legt fest, was geschieht, wenn das Ziel bereits einen Eintrag mit demselben Namen hat: `skip` (Standard) lässt diesen Eintrag, wo er ist, `rename` verwendet den ersten freien Namen `name-2`, `name-3` und so weiter. Eine Option zum Überschreiben gibt es nicht.

Die Antwort listet auf, was mit jedem Eintrag geschehen ist, dazu eine Anzahl pro Ergebnis:

```json
{
  "results": [
    { "scope": "shared", "folder": "imported", "name": "web01", "status": "moved" },
    { "scope": "shared", "folder": "imported", "name": "web02", "status": "skipped",
      "error": "an entry with that name already exists in the target folder" }
  ],
  "summary": { "moved": 1, "skipped": 1 }
}
```

`status` ist einer der Werte `moved`, `copied`, `deleted`, `skipped`, `failed` oder `copied_not_removed` (eine Verschiebung, deren Kopie geschrieben wurde, deren Original aber nicht entfernt werden konnte, sodass der Eintrag in beiden Ordnern liegt). Eine umbenannte Kopie trägt außerdem `new_name`. Jeder bearbeitete Eintrag wird im Audit-Protokoll des Adressbuchs erfasst.

### `GET /api/addressbook/version?since=N`

Das Änderungsprotokoll des Adressbuchs, beantwortet aus dem Speicher: kein Lesen aus Vault oder von der Festplatte, sodass Clients es häufig abfragen dürfen. Erfordert **operator**. `version` zählt jede erfolgreiche Änderung, die über diese API an Einträgen, Ordnern und Ordnerkonfiguration vorgenommen wurde (einschließlich Verschiebungen, Kopien und Massenoperationen); `changed_at` sind Unix-Millisekunden, `0` vor der ersten Änderung seit dem Start. Mit `since` listet `changes` auf, was sich nach dieser Version geändert hat, eine Zeile pro Ordner: `kind` ist `entries` (Einträge im Ordner wurden geschrieben), `tree` (der Ordner selbst wurde angelegt oder gelöscht, oder seine Konfiguration wurde geändert) oder `all` (nicht zuzuordnen; alles aktualisieren). Es ist `null`, wenn `since` fehlt oder wenn das Protokoll nicht mehr so weit zurückreicht (es behält die letzten paar hundert Änderungen), und der Client sollte das Angezeigte einmal aktualisieren.

`epoch` kennzeichnet den Serverprozess, zu dem das Protokoll gehört. Der Versionszähler beginnt bei einem Neustart von rustguac wieder bei 0; ein Client sollte sich daher die `epoch` merken, die mit seiner Version kam, und bei einer Änderung das Angezeigte einmal aktualisieren und `changes` ignorieren: Nach einem Neustart stammen sie aus einem anderen Protokoll, auch wenn die Zahlen zusammenpassen.

Für Aufrufer unterhalb von **admin** nennen Zeilen immer nur Ordner, die der Aufrufer öffnen kann. Eine `entries`-Zeile für jeden anderen Ordner wird weggelassen, und jede `tree`-Zeile wird durch eine ohne Pfad ersetzt (`"scope": "*", "folder": ""`), da ein Ordner, der angelegt oder gelöscht wurde oder dessen Zugriff geändert wurde, einer sein kann, den der Aufrufer nicht sehen kann; ein Client sollte sie wie `all` behandeln. Admins erhalten jede Zeile so, wie sie protokolliert wurde. Das Filtern liest die Ordnerkonfiguration nur, wenn es Änderungen zu beantworten gibt, sodass eine Abfrage ohne Neues weiterhin kein Lesen aus Vault kostet.

Die eigenen Anmeldedaten-Variablen eines Benutzers (`/api/me/credentials`) sind keine Adressbuchänderungen und erscheinen hier nie. Das Protokoll gilt pro Prozess: Bei mehreren rustguac-Instanzen an einem Vault sieht jede nur ihre eigenen Änderungen.

Die Seite Verbindungen fragt dies alle 3 Sekunden ab, solange sie sichtbar ist, und liest nur den angezeigten Ordner neu ein, bzw. die Ordnerliste, wenn ein Ordner hinzukam oder wegfiel; ihr Suchindex wird erst bei der nächsten Verwendung der Suche neu aufgebaut.

```json
{
  "version": 17,
  "changed_at": 1760155200000,
  "epoch": 3418867302915441,
  "changes": [
    { "scope": "shared", "folder": "customers/acme", "kind": "entries" },
    { "scope": "instance", "folder": "lab", "kind": "tree" }
  ]
}
```

### `GET /api/addressbook/folder-paths` (admin)

Jeder Ordner in beiden Bereichen, als `{ "folders": [{ "scope": "shared", "path": "servers/linux" }, ...] }`. Wird verwendet, um ein Ziel für Massenverschiebungen und -kopien auszuwählen.

## Benutzer-API-Tokens (Selbstbedienung)

Benutzer-API-Tokens erlauben OIDC-Benutzern, sich für Automatisierung und Skripte per API-Schlüssel zu authentifizieren. Tokens übernehmen die Identität des Benutzers und unterliegen den Einschränkungen seiner Rolle.

### `POST /api/me/tokens`

Legt ein persönliches API-Token an. Erfordert die Rolle **poweruser** oder höher. Nur für einen angemeldeten (OIDC-)Benutzer verfügbar: Ein Admin-API-Schlüssel erhält `400`, und eine mit einem Benutzer-API-Token gestellte Anfrage erhält `403`, da ein Token kein weiteres Token anlegen kann.

```json
{
  "name": "my-ci-token",
  "max_role": "operator",
  "expires_at": "2026-12-31T23:59:59Z"
}
```

- `name`: erforderlich, 1-100 Zeichen, muss pro Benutzer eindeutig sein
- `max_role`: optional, begrenzt die wirksame Rolle des Tokens (kann die aktuelle Rolle des Benutzers nicht übersteigen)
- `expires_at`: optional, Zeitstempel nach ISO 8601

**Antwort:**

```json
{
  "id": 1,
  "name": "my-ci-token",
  "token": "rgu_a1b2c3d4e5f6...",
  "max_role": "operator",
  "expires_at": "2026-12-31T23:59:59Z"
}
```

Das Feld `token` ist das Token im Klartext: Es wird nur einmal beim Anlegen zurückgegeben und kann nicht erneut abgerufen werden.

### Favoriten

Die Lieblingseinträge des Aufrufers (#335), für einen angemeldeten Benutzer mit `connections.connect`. Admin-API-Schlüssel haben keine. Jeder Favorit ist `{"scope": "shared", "folder": "ops/linux", "entry": "web01"}`.

| Endpunkt | |
|---|---|
| `GET /api/me/favourites` | Die Favoriten des Aufrufers, die ältesten zuerst, in der Reihenfolge, in der er sie markiert hat. Einträge, die inzwischen verschoben, umbenannt oder nicht mehr freigegeben wurden, werden weiterhin aufgelistet; die Seite Verbindungen zeigt nur die an, die sie unter den Einträgen findet, die der Aufrufer öffnen kann. |
| `PUT /api/me/favourites` | Einen hinzufügen (Body wie oben). Einen bereits vorhandenen hinzuzufügen ist unproblematisch; höchstens 500, danach `409`. |
| `DELETE /api/me/favourites` | Einen entfernen (Body wie oben). |

### `GET /api/me/tokens`

Listet Ihre eigenen Tokens auf. Für jeden OIDC-Benutzer verfügbar (operator und höher). Gibt nur Metadaten der Tokens zurück (nie das Token im Klartext).

### `DELETE /api/me/tokens/:id`

Widerruft eines Ihrer eigenen Tokens. Erfordert die Rolle **poweruser** oder höher. Das Token wird sofort ungültig.

## Benutzer-API-Tokens (Admin)

Admins können Tokens für jeden Benutzer verwalten, einschließlich des Anlegens von Tokens für operators, die keine eigenen anlegen können.

### `POST /api/admin/user-tokens`

Legt ein Token für einen beliebigen OIDC-Benutzer an. Erfordert `admin.users`, aus einer Anmeldung oder einem Admin-API-Schlüssel: Eine mit einem Benutzer-API-Token gestellte Anfrage erhält `403`. Hat der Benutzer eine Berechtigung, die dem Aufrufer fehlt, lautet die Antwort `403` (`that user holds permissions you don't`), unabhängig davon, was `max_role` angibt: Das Token handelt als dieser Benutzer. Das Token trägt die Berechtigungen des Benutzers, beschnitten auf `max_role`, falls angegeben. Es erfasst, wer es erstellt hat, und wird abgelehnt (`401`), solange sein Eigentümer eine Berechtigung hat, die seinem Ersteller fehlt, oder solange sein Ersteller deaktiviert oder gelöscht ist (ein Admin-API-Schlüssel: deaktiviert, abgelaufen oder gelöscht).

```json
{
  "email": "operator@example.com",
  "name": "operator-automation",
  "max_role": "operator",
  "expires_at": "2026-06-30T23:59:59Z"
}
```

Die Antwort ist dieselbe wie bei `POST /api/me/tokens`.

### `GET /api/admin/user-tokens`

Listet die Benutzer-Tokens aller Benutzer auf. Erfordert `admin.users`. Tokens von Benutzern, die eine Berechtigung haben, die dem Aufrufer fehlt, werden weggelassen. `minted_by` ist die E-Mail oder der Name des Admin-API-Schlüssels desjenigen, der ein Token für jemand anderen erstellt hat, `(unknown)` für eines, das ab v1.14.0 erstellt wurde und dessen Ersteller beim Upgrade auf diese Version nicht gefunden werden konnte (es wird abgelehnt; erstellen Sie es neu), oder `null`, wenn sein Eigentümer es erstellt hat. `minted_by_kind` gibt an, welcher Fall vorliegt: `user`, `key`, `unknown` oder `null`. `maker_ok` ist `false`, wenn das Token wegen seines Erstellers abgelehnt wird (der Ersteller hat nicht mehr alles, was der Eigentümer hat, oder ist deaktiviert, abgelaufen oder gelöscht), dieselbe Prüfung, die jede Anfrage vornimmt; für ein Token, das sein Eigentümer erstellt hat, ist es `true`.

### `DELETE /api/admin/user-tokens/:id`

Widerruft ein Benutzer-Token. Erfordert `admin.users`; ein Token eines Benutzers, der eine Berechtigung hat, die dem Aufrufer fehlt, ergibt `403`.

### `GET /api/admin/token-audit`

Zeigt das Token-Audit-Protokoll an. Erfordert die Rolle **admin**.

**Abfrageparameter:**

- `limit`: maximale Anzahl zurückgegebener Einträge (Standard: 200, Maximum: 1000)
- `email`: nach Benutzer-E-Mail filtern

Gibt ein Array von Audit-Ereignissen mit den Feldern `created_at`, `user_email`, `token_name`, `action`, `ip_addr`, `details` zurück.

## Authentifizierung

### `GET /api/auth/status`

Keine Authentifizierung erforderlich. Gibt zurück, ob OIDC aktiviert ist, den Seitentitel, die Theme-Konfiguration (`theme.admin_preset`, `theme.admin_colors`, `theme.presets`, `theme.preset_order` sowie optional `theme.logo_url`, `theme.preset_meta` und `theme.hide_title`) und die verfügbaren `i18n`-Metadaten zu den Sprachen (`default_locale`, `detect_browser` und `locales`-Einträge).

```json
{
  "oidc_enabled": true,
  "site_title": "rustguac",
  "i18n": {
    "default_locale": "en",
    "detect_browser": true,
    "locales": [
      { "code": "en", "name": "English", "english_name": "English", "dir": "ltr", "hash": "" }
    ]
  }
}
```

### `GET /api/locales/{code}`

Keine Authentifizierung erforderlich. Liefert den vorab geladenen JSON-Katalog für einen registrierten Sprachcode aus (`Content-Type: application/json`, `X-Content-Type-Options: nosniff`). Sendet `Cache-Control: public, max-age=31536000, immutable`, wenn `?v=` dem beim Start berechneten Hash der Sprache entspricht, sonst `Cache-Control: no-cache`, und `404` für unbekannte oder ungültige Codes. Siehe [i18n.md](i18n.md).

### `GET /api/docs`

Erfordert `docs.view`. Akzeptiert optional `?lang=<code>` und gibt die Dokumentationsabschnitte in kanonischer Reihenfolge als JSON-Objekte mit `slug`, `title`, `html`, `lang` und `outdated` zurück. Fehlende Artikel sowie unbekannte oder ungültige `lang`-Werte fallen pro Artikel auf das eingebettete Englisch zurück (`lang: "en"`, `outdated: false`). Siehe [i18n.md](i18n.md#localized-built-in-documentation).

### `GET /theme-assets/{theme_id}/{*path}`

Keine Authentifizierung erforderlich. Liefert zugelassene deklarative Assets (`.css`, `.svg`, `.png`, `.webp`, `.ico`, `.woff2`, `.woff`) aus registrierten Theme-Plugins in Verzeichnisform. Setzt `X-Content-Type-Options: nosniff`, für `.svg` `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'`, `Cache-Control: public, max-age=31536000, immutable`, wenn `?v=` dem beim Start berechneten Hash entspricht, und sonst `Cache-Control: no-cache`. Gibt `404` zurück bei nicht zugelassenen Dateiendungen, unbekannten Themes, Path Traversal oder Symlinks, die aus dem Verzeichnis hinausführen. Siehe [themes.md](themes.md).

### `GET /api/me`

Gibt Informationen zum aktuellen Benutzer zurück. Erfordert Authentifizierung. `permissions` listet auf, was der Aufrufer tun darf (siehe [Rollen und Berechtigungen](roles-and-access-control.md#roles-and-permissions)); ein Admin-API-Schlüssel hat jede Berechtigung bzw. die seiner Rolle, wenn er mit `--role` angelegt wurde. `roles` sind die wirksamen Rollen. `role` ist eine Rolle zur Anzeige: die eigene Rolle des Benutzers oder, solange Gruppenzuordnungen gelten, die höchste zugeordnete eingebaute Rolle (oder die nach Name erste zugeordnete eigene Rolle); bei einem Benutzer-API-Token die niedrigere von dieser und der Obergrenze des Tokens.

```json
{
  "name": "User Name",
  "email": "user@example.com",
  "role": "operator",
  "roles": ["operator"],
  "permissions": ["connections.connect", "credentials.self", "docs.view"],
  "groups": ["engineering"],
  "auth_type": "oidc",
  "vault_enabled": true,
  "vault_configured": true
}
```

### Rollen und Berechtigungen

Alle erfordern einen Admin-API-Schlüssel oder einen Benutzer mit der genannten Berechtigung. Änderungen werden im Admin-Audit-Protokoll erfasst. Siehe [Rollen und Berechtigungen](roles-and-access-control.md#roles-and-permissions) für die Regeln (niemand gewährt, was er nicht selbst hat, die letzte Möglichkeit, Rollen zu verwalten, bleibt erhalten, und so weiter).

| Endpunkt | Erfordert | |
|---|---|---|
| `GET /api/admin/permissions` | `admin.roles` oder `admin.users` | Jede Berechtigung: `name`, `description`, `sensitive` |
| `GET /api/admin/roles` | `admin.roles` oder `admin.users` | Eingebaute und eigene Rollen mit ihren Berechtigungen |
| `POST /api/admin/roles` | `admin.roles` | Eine eigene Rolle anlegen: `{"name", "display_name", "description", "permissions": [...]}` |
| `PUT /api/admin/roles/{name}` | `admin.roles` | Anzeigename, Beschreibung und Berechtigungen einer eigenen Rolle ändern |
| `DELETE /api/admin/roles/{name}?reassign_to=ROLE` | `admin.roles` | Eine eigene Rolle löschen. Ist sie in Gebrauch, ist `reassign_to` erforderlich; ohne diese Angabe lautet die Antwort `409` mit `usage`, das die Benutzer, Zuordnungen und Token-Obergrenzen auflistet |
| `GET /api/users/{email}/access` | `admin.users` | Die eigene Rolle eines Benutzers, die zutreffenden Gruppenzuordnungen (`group_roles`), die wirksamen Rollen und jede Berechtigung mit den Rollen, die sie gewähren |
| `GET /api/admin/admin-audit?limit=N` | `admin.audit` | Änderungen an Rollen, Benutzern und Zuordnungen, die neuesten zuerst |
| `GET /api/me/token-roles` | angemeldet | Rollen, auf die der Aufrufer seine eigenen Tokens begrenzen kann |

Das Ändern oder Löschen einer eigenen Rolle ergibt `403` (`that role grants permissions you don't hold`), wenn die Rolle in ihrer aktuellen Form eine Berechtigung gewährt, die Sie nicht haben, und `403` mit `count` (und `users`, das sie auflistet, für einen Aufrufer mit `admin.users`), wenn es die Berechtigungen eines Benutzers ändern würde, der eine Berechtigung hat oder danach hätte, die Ihnen fehlt. Ein Benutzer zählt, wenn er die Rolle direkt oder über eine Gruppenzuordnung innehat oder ein API-Token besitzt, das auf sie begrenzt ist. Wer jede Berechtigung hat, ist dadurch nicht eingeschränkt. Das Löschen einer Rolle, die eine Gruppenzuordnung verwendet, mit `reassign_to` schreibt auch diese Zuordnung um und erfordert daher wie jede andere Änderung an Zuordnungen jede Berechtigung.

### `GET /auth/login`

Leitet zur Authentifizierung an den OIDC-Anbieter weiter.

### `GET /auth/callback`

OIDC-Callback-Endpunkt. Übernimmt den Token-Austausch, das Anlegen bzw. Aktualisieren des Benutzers und das Anlegen der Sitzung.

### `GET /auth/logout`

Löscht das Sitzungscookie und entfernt die Anmeldesitzung.
