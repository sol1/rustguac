---
source_sha256: 6a8b4fd19f0a48368fb23afb7ccc3c356af233b012d6b11f84011080a1d2d415
---

# Konfigurationsreferenz

rustguac liest eine TOML-Konfigurationsdatei. Alle Einstellungen haben sinnvolle Standardwerte und sind optional.

```bash
rustguac --config /opt/rustguac/config.toml serve
```

Eine vollständig kommentierte Referenz finden Sie in `config.example.toml`.

## Servereinstellungen

| Schlüssel | Standard | Beschreibung |
|-----|---------|-------------|
| `listen_addr` | `127.0.0.1:8089` | Adresse und Port, auf denen gelauscht wird |
| `guacd_addr` | `127.0.0.1:4822` | TCP-Adresse von guacd |
| `recording_path` | `./recordings` | Verzeichnis für Sitzungsaufzeichnungen |
| `static_path` | `./static` | Verzeichnis der statischen Webdateien |
| `db_path` | `./rustguac.db` | Pfad der SQLite-Datenbank |
| `site_title` | `rustguac` | Titel im Browser-Tab und in der Kopfzeile der Seite |
| `http_header_timeout_secs` | `30` | Sekunden, die eine Verbindung brauchen darf, um einen vollständigen Request-Kopf zu senden (den ersten und jeden weiteren auf einer per Keep-Alive offen gehaltenen Verbindung), bevor rustguac sie schließt; außerdem, wie lange eine HTTP/2-Verbindung ohne laufende Anfrage bestehen darf. WebSocket-Sitzungen sind nicht betroffen. Siehe [Verbindungslimits](security.md#connection-limits) |
| `http_body_timeout_secs` | `60` | Sekunden, die ein Request-Body ab seinem Request-Kopf brauchen darf, um vollständig anzukommen, bevor rustguac die Anfrage ablehnt und die Verbindung schließt. Downloads und WebSocket-Sitzungen sind nicht betroffen. Siehe [Verbindungslimits](security.md#connection-limits) |

## Sitzungs-Timeouts

| Schlüssel | Standard | Beschreibung |
|-----|---------|-------------|
| `session_pending_timeout_secs` | `60` | Sekunden, bevor ausstehende Sitzungen verfallen |
| `session_max_duration_secs` | `28800` (8h) | Maximale Dauer einer aktiven Sitzung |
| `auth_session_ttl_secs` | `86400` (24h) | TTL des OIDC-Authentifizierungs-Cookies |

## Einstellungen für Websitzungen im Host-Modus

Diese Schlüssel auf oberster Ebene gelten nur für Websitzungen im Host-Modus (Xvnc und Chromium auf dem rustguac-Rechner). Seit 1.16 laufen Websitzungen standardmäßig in Containern; siehe [Abschnitt `[web]`](#web-section).

| Schlüssel | Standard | Beschreibung |
|-----|---------|-------------|
| `xvnc_path` | `Xvnc` | Pfad zur Xvnc-Binärdatei |
| `chromium_path` | `chromium` | Pfad zur Chromium-Binärdatei |
| `display_range_start` | `100` | Erste X-Displaynummer |
| `display_range_end` | `199` | Letzte X-Displaynummer |
| `cdp_port_range_start` | `9200` | Erster Port für das Chrome DevTools Protocol (für Login-Skripte) |
| `cdp_port_range_end` | `9299` | Letzter CDP-Port |
| `login_scripts_dir` | `/opt/rustguac/scripts` | Verzeichnis mit den Login-Skripten |
| `login_script_timeout_secs` | `120` | Maximale Laufzeit von Login-Skripten, bevor sie beendet werden |
| `pre_connect_scripts_dir` | `/opt/rustguac/pre-connect` | Verzeichnis der [Pre-Connect-Skripte](integrations.md#pre-connect-scripts), die ein Eintrag nennen kann; nur ausführbare Dateien hier können laufen |
| `pre_connect_timeout_secs` | `120` | Wie lange ein Pre-Connect-Skript laufen darf, bevor es beendet wird und die Verbindung fehlschlägt |

## Verbindungs-Allowlists

CIDR-Bereiche, die steuern, mit welchen Hosts sich Sitzungen verbinden dürfen. Standardmäßig ist jeweils nur localhost erlaubt.

**Wichtig:** Dies sind TOML-Schlüssel auf oberster Ebene und müssen *vor* jeder `[section]`-Überschrift stehen. Schlüssel nach einer Abschnittsüberschrift (z. B. `[tls]`) gehören zu diesem Abschnitt und werden stillschweigend ignoriert.

| Schlüssel | Standard | Beschreibung |
|-----|---------|-------------|
| `ssh_allowed_networks` | `["127.0.0.0/8", "::1/128"]` | Erlaubte SSH-Ziele (dazu erste Jump-Hosts und Host-Key-Abfragen bei Ad-hoc-Nutzung durch Nicht-Administratoren) |
| `rdp_allowed_networks` | `["127.0.0.0/8", "::1/128"]` | Erlaubte RDP-Ziele |
| `vnc_allowed_networks` | `["127.0.0.0/8", "::1/128"]` | Erlaubte VNC- und SPICE-Ziele (dazu Proxmox-VE-API- und SPICE-Proxy-Hosts bei Ad-hoc-Nutzung durch Nicht-Administratoren; siehe [SPICE und Proxmox VE](spice-and-proxmox.md#network-allowlists)) |
| `web_allowed_networks` | `["127.0.0.0/8", "::1/128"]` | Erlaubte Ziele für Websitzungen. Container-Modus: vom Proxy von rustguac für jede Adresse geprüft, mit der sich eine Seite verbindet. Host-Modus: der Host der URL, geprüft beim Start der Sitzung. |

Ein Sammeleintrag (`0.0.0.0/0`, `::/0`) oder ein Eintrag, der breiter als ein `/8` (IPv4) oder `/10` (IPv6) ist, deckt weder Loopback- noch Link-Local-Adressen (einschließlich des Cloud-Metadatendienstes unter `169.254.169.254`) noch unspezifizierte oder andere Cloud-Metadaten-Adressen ab; führen Sie diese ausdrücklich in einem Eintrag auf, der mindestens so schmal ist, wenn eine Sitzung sie braucht. IPv4-gemappte IPv6-Adressen werden als IPv4 geprüft, daher lässt `::/0` kein IPv4 zu. `127.0.0.2` ist nie erlaubt. Siehe [Netzwerk-Allowlists](security.md#network-allowlists-ssrf-protection), einschließlich des Hinweises zum Upgrade von 1.17.3 oder älter.

## Vertrauenswürdige Proxys

| Schlüssel | Standard | Beschreibung |
|-----|---------|-------------|
| `trusted_proxies` | `[]` | CIDRs der Reverse Proxys, deren X-Forwarded-For vertraut wird (von rechts nach links gelesen, vertrauenswürdige Hops werden übersprungen) |
| `rate_limit` | `false` | Ratenbegrenzung der API aktivieren. Nicht nötig hinter einem Reverse Proxy mit eigener Ratenbegrenzung. |
| `session_history_retention_days` | `90` | Tage, die die Sitzungshistorie in der Datenbank aufbewahrt wird. 0 = unbegrenzt aufbewahren. |

## Abschnitt `[tls]`

Konfiguriert TLS für den Webserver und/oder die Verbindung zu guacd. Es gibt keinen Schalter `enabled`, das Vorhandensein der jeweiligen Felder steuert das Verhalten:

- **HTTPS des Servers**: Geben Sie sowohl `cert_path` als auch `key_path` an, um HTTPS auszuliefern. Lassen Sie beide weg, um reines HTTP auszuliefern (sinnvoll hinter einem TLS-terminierenden Reverse Proxy wie Traefik/HAProxy).
- **TLS zu guacd**: Geben Sie `guacd_cert_path` an, um sich per TLS mit guacd zu verbinden. Das ist unabhängig vom HTTPS des Servers.

Alle Felder sind optional. Der Abschnitt `[tls]` kann jede beliebige Kombination enthalten.

| Schlüssel | Beschreibung |
|-----|-------------|
| `cert_path` | Pfad zum HTTPS-Zertifikat (PEM). Für HTTPS müssen sowohl `cert_path` als auch `key_path` gesetzt sein. |
| `key_path` | Pfad zum privaten HTTPS-Schlüssel (PEM). Für HTTPS müssen sowohl `cert_path` als auch `key_path` gesetzt sein. |
| `guacd_cert_path` | Vertrauenswürdiges Zertifikat für die TLS-Verbindung zu guacd (unabhängig vom HTTPS des Servers) |

**Beispiele:**

HTTPS + TLS zu guacd (selbst gehostet):
```toml
[tls]
cert_path = "/opt/rustguac/tls/cert.pem"
key_path = "/opt/rustguac/tls/key.pem"
guacd_cert_path = "/opt/rustguac/tls/cert.pem"
```

HTTP-Server + TLS zu guacd (hinter einem Reverse Proxy):
```toml
[tls]
guacd_cert_path = "/opt/rustguac/tls/guacd-cert.pem"
```

Nur HTTPS (guacd auf localhost, kein TLS nötig):
```toml
[tls]
cert_path = "/opt/rustguac/tls/cert.pem"
key_path = "/opt/rustguac/tls/key.pem"
```

## Abschnitt `[oidc]`

Aktiviert die Authentifizierung über OpenID Connect. Wenn konfiguriert, zeigt die Weboberfläche eine Anmeldeschaltfläche. Die Authentifizierung per API-Schlüssel funktioniert neben OIDC weiterhin.

| Schlüssel | Standard | Beschreibung |
|-----|---------|-------------|
| `issuer_url` | - | Issuer-URL des OIDC-Anbieters (erforderlich) |
| `client_id` | - | OIDC-Client-ID (erforderlich) |
| `client_secret` | - | OIDC-Client-Secret (oder die Umgebungsvariable `OIDC_CLIENT_SECRET` verwenden) |
| `redirect_uri` | - | Redirect-URI: `https://your-host/auth/callback` (erforderlich) |
| `default_role` | `operator` | Direkte Rolle, die neuen Benutzern bei der ersten Anmeldung zugewiesen wird. Muss eine vorhandene eingebaute oder eigene Rolle sein; eine unbekannte Rolle verhindert den Serverstart, auch wenn die Synchronisierung deaktiviert ist. |
| `sync_role_on_login` | `false` | Setzt bei der Anmeldung die direkten Rollen von Benutzern ohne passende Gruppe auf `default_role` zurück, auch wenn das eine Herabstufung bedeutet. Passende Gruppen gewähren statt der direkten Rolle immer die Vereinigung der zugeordneten Rollen, solange sie passen; eine zugeordnete Rolle wird nie als direkte Rolle gespeichert. Die direkte Rolle des letzten Rollenadministrators ist geschützt. Siehe [Per SSO verwaltete Rollen](roles-and-access-control.md#sso-managed-roles) |
| `auto_create_users` | `true` | Bei der ersten OIDC-Anmeldung ein Konto anlegen. Bei `false` können sich nur Benutzer anmelden, die bereits in der Datenbank stehen; fügen Sie sie mit `rustguac add-user`, `POST /api/users` oder über die Admin-Seite hinzu. Siehe [Nur von Ihnen hinzugefügte Benutzer](roles-and-access-control.md#only-users-you-have-added) |
| `auto_login` | `false` | Leitet die Anmeldeseite direkt zum Identitätsanbieter weiter. `/login` zeigt weiterhin die manuelle Seite, um das Konto zu wechseln oder sich mit einem API-Schlüssel anzumelden; ein SSO-Fehler stoppt die Weiterleitung, damit keine Schleife entsteht. |
| `groups_claim` | `groups` | Name des JWT-Claims mit den Gruppenmitgliedschaften. Ein Gruppenname darf Kommas enthalten (ein LDAP-DN); er bleibt unverändert erhalten. |
| `extra_scopes` | `[]` | Zusätzlich anzufordernde OIDC-Scopes |
| `ca_cert` | - | Pfad zum CA-Zertifikat (PEM) zur Überprüfung des OIDC-Anbieters |
| `tls_skip_verify` | `false` | TLS-Überprüfung überspringen (nur zur Fehlersuche, legt Geheimnisse für MITM offen) |

**Hinweis:** `issuer_url` muss **exakt** mit der ermittelten Issuer-URI übereinstimmen, einschließlich Standardports und abschließender Schrägstriche. So können zum Beispiel `https://idp.example.com/` und `https://idp.example.com` als unterschiedliche Issuer behandelt werden. Den maßgeblichen Wert finden Sie in `.well-known/openid-configuration` Ihres Anbieters.

## Abschnitt `[vault]`

Aktiviert die Vault-gestützten Verbindungen. Verwendet standardmäßig AppRole und benötigt dafür die
Umgebungsvariable `VAULT_SECRET_ID`. Konfigurieren Sie `[vault.jwt_auth]`, um stattdessen ein
Workload-JWT zu verwenden; der JWT-Modus benötigt weder eine AppRole-Role-ID noch eine SecretID.

| Schlüssel | Standard | Beschreibung |
|-----|---------|-------------|
| `addr` | - | Adresse des Vault-Servers (erforderlich) |
| `role_id` | - | AppRole-Role-ID (erforderlich, sofern `jwt_auth` nicht konfiguriert ist) |
| `mount` | `secret` | Mount-Pfad von KV v2 |
| `base_path` | `rustguac` | Basispfad unterhalb des Mounts |
| `namespace` | - | Namespace von Vault Enterprise / OpenBao |
| `instance_name` | - | Instanzname für instanzbezogene Einträge |
| `tls_skip_verify` | `false` | Überprüfung des TLS-Zertifikats überspringen (nur für die Entwicklung) |
| `ca_cert` | - | Pfad zu einem eigenen CA-Zertifikat (PEM) zur Überprüfung des Vault-Servers |
| `client_cert` | - | Pfad zum Client-Zertifikat (PEM) für mTLS |
| `client_key` | - | Pfad zum privaten Client-Schlüssel (PEM) für mTLS (erforderlich, wenn `client_cert` gesetzt ist) |

### Authentifizierung per Workload-JWT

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

| Schlüssel | Standard | Beschreibung |
|-----|---------|-------------|
| `mount` | (erforderlich) | Der Mount der JWT-Authentifizierungsmethode, nicht der KV-Mount, z. B. `jwt` oder `auth-k8s/jwt` |
| `role` | (erforderlich) | Die Rolle auf diesem Mount |
| `path` | | Eine Datei, die das JWT enthält |
| `token_command` | | Ein Programm mit seinen Argumenten, das das JWT und sonst nichts auf stdout ausgibt. Wird direkt ausgeführt, nie über eine Shell; seine Ausgabe wird nie protokolliert |
| `token_command_timeout_secs` | `10` | Wie lange `token_command` laufen darf, bevor es beendet wird |

Geben Sie genau eines von `path` und `token_command` an. Das Token wird bei
jeder Anmeldung und erneuten Authentifizierung neu abgerufen, sodass immer das rotierte Token verwendet wird.
Der JWT-Modus hat Vorrang vor AppRole und fällt nie darauf zurück, wenn das Token
fehlt, leer ist oder abgelehnt wird. Die Befehle `import-guacamole` und `vault-migrate`
melden sich auf dieselbe Weise an.
Verwenden Sie dies mit einer JWT-Authentifizierung in Vault/OpenBao, die so konfiguriert ist, dass sie Issuer,
Audience und die genaue Workload-Identität des Tokens prüft. Das ist unabhängig von der OIDC-Anmeldung der Benutzer.

Derselbe verschachtelte Block funktioniert als `[vault_shared.jwt_auth]` und
`[vault_local.jwt_auth]`; nur Backends im AppRole-Modus benötigen ihre SecretID-Umgebungsvariable.
Einrichtungen für Kubernetes, Nomad, SPIRE und Cloud-VMs finden Sie unter
[Integrationen](integrations.md#workload-jwt-authentication).

### Mehrere Vault-Backends (Notfallwiederherstellung)

Standardmäßig bedient das einzelne `[vault]` sowohl den gemeinsamen als auch den Instanz-Bereich (lokal)
des Adressbuchs. Für eine Notfallwiederherstellung über eine Flotte hinweg können Sie jedem Bereich ein eigenes Vault geben,
damit die Nichterreichbarkeit des einen nicht auch das andere lahmlegt. Fügen Sie einen oder
beide der folgenden optionalen Blöcke hinzu; jeder akzeptiert dieselben Schlüssel wie `[vault]`.

| Block | Bedient | Umgebungsvariable für die Secret ID |
|-------|--------|-------------------|
| `[vault]` | Standard/Rückfall für jeden Bereich ohne eigenes Backend; außerdem Speicherort des LUKS-Schlüssels | `VAULT_SECRET_ID` |
| `[vault_shared]` | Den Bereich `shared` | `VAULT_SHARED_SECRET_ID` |
| `[vault_local]` | Den Bereich `instance` (lokal) | `VAULT_LOCAL_SECRET_ID` |

Ein einfaches `[vault]` ohne weitere Blöcke verhält sich genau wie eine Installation mit einem einzigen Vault,
für bestehende Installationen ändert sich also nichts. Jedes Backend verbindet sich, versucht es erneut und
erneuert sein Token unabhängig. Ist ein eigenes Backend nicht erreichbar, wird dieser
Bereich im Verbindungsbaum als vorübergehend nicht verfügbar angezeigt, während die
anderen Bereiche weiter funktionieren.

Wenn `[vault_local]` verwendet wird, setzen Sie dessen `instance_name` auf den Wert, unter dem die Daten
ursprünglich gespeichert wurden, damit die Pfade `instance/<name>/` übereinstimmen. Das Aufteilen
einer bestehenden Installation mit einem einzigen Vault ist ein einmaliges Kopieren mit dem Unterbefehl `vault-migrate`
(siehe
[Aufteilen auf mehrere Vaults](migration.md#splitting-to-multiple-vaults-disaster-recovery)).

```toml
# Primäres/lokales Vault (auf dieser Instanz immer erreichbar)
[vault]
addr = "https://127.0.0.1:8200"
role_id = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
instance_name = "dc1"

# Optionales zentrales Vault, gemeinsam für die ganze Flotte
[vault_shared]
addr = "https://vault-central.example.com:8200"
role_id = "yyyyyyyy-yyyy-yyyy-yyyy-yyyyyyyyyyyy"
```

Zugehörige Einstellung auf oberster Ebene:

| Schlüssel | Standard | Beschreibung |
|-----|---------|-------------|
| `user_credentials_default_scope` | `local` | Wo eine neue benutzerbezogene Anmeldedaten-Variable gespeichert wird, wenn mehr als ein Backend konfiguriert ist: `local` (bleibt auf dieser Instanz, übersteht einen Ausfall der Zentrale) oder `shared` (wird in der ganzen Flotte verteilt). Wird bei einem einzigen Vault ignoriert. |

## Abschnitt `[drive]`

Aktiviert die Dateiübertragung für RDP (Laufwerksumleitung) und SSH (SFTP).

| Schlüssel | Standard | Beschreibung |
|-----|---------|-------------|
| `enabled` | `false` | Laufwerk/Dateiübertragung aktivieren |
| `drive_path` | `./drives` | Basisverzeichnis für den Speicher pro Sitzung |
| `drive_name` | `Shared Drive` | In der entfernten RDP-Sitzung angezeigter Name |
| `allow_download` | `true` | Herunterladen von Dateien vom entfernten System erlauben |
| `allow_upload` | `true` | Hochladen von Dateien auf das entfernte System erlauben |
| `cleanup_on_close` | `true` | Laufwerksverzeichnis der Sitzung bei der Trennung löschen |
| `retention_secs` | `0` | Verzögerung vor dem Aufräumen (0 = sofort) |
| `luks_device` | - | Pfad der LUKS-Containerdatei |
| `luks_name` | `rustguac-drives` | Device-Mapper-Name |
| `luks_key_path` | - | Vault-KV-Pfad des LUKS-Verschlüsselungsschlüssels |

## Abschnitt `[rdp]`

RDP-spezifische Standardwerte und administrative Richtlinien.

| Schlüssel | Standard | Beschreibung |
|-----|---------|-------------|
| `default_auth_pkg` | `ntlm` | NLA/CredSSP-Authentifizierungspaket (`ntlm`, `kerberos` oder `negotiate`) |
| `allow_printing` | `false` | RDP-Druckerumleitung erlauben. Druckaufträge liefern entfernte Daten an den Browser, daher gilt diese vom Administrator gesteuerte Richtlinie auch dann, wenn Datei-Downloads deaktiviert sind. |
| `printing_method` | `download` | Wie der Browser Druck-PDFs behandelt: `download` speichert das PDF als Datei; `trigger_print` öffnet den lokalen Druckdialog des Browsers. Letzteres erlaubt zusätzlich `blob:`-Frames, und zwar nur auf Client-Seiten mit aktiviertem Drucken. |

## Abschnitt `[proxmox]`

Wie rustguac dem Zertifikat einer Proxmox-VE-API vertraut. Proxmox-Sitzungen prüfen es, sofern der Eintrag oder die Anfrage nicht `proxmox_verify_tls = false` setzt. Proxmox liefert eine selbstsignierte Cluster-CA aus, daher braucht ein Cluster, dessen API-Zertifikat nicht von einer CA stammt, der der rustguac-Rechner bereits vertraut, eine dieser Zeilen. Siehe [TLS-Prüfung für Proxmox](spice-and-proxmox.md#tls-verification-for-proxmox).

| Schlüssel | Standard | Beschreibung |
|-----|---------|-------------|
| `ca_file` | keiner | PEM-Datei mit CA-Zertifikaten, denen zusätzlich zu denen des Systems vertraut wird, z. B. eine Kopie von `/etc/pve/pve-root-ca.pem` eines Knotens. Das API-Zertifikat muss weiterhin den Hostnamen (oder die Adresse) tragen, der in `proxmox_url` verwendet wird. |
| `tls_fingerprints` | `[]` | SHA-256-Fingerabdrücke von API-Zertifikaten, die so akzeptiert werden, wie sie sind, unabhängig von Aussteller oder Namen, z. B. `["AB:CD:...:EF"]` (Doppelpunkte optional). Einer pro Knoten, wenn `proxmox_url` auf verschiedene Knoten zeigt. |

```toml
[proxmox]
ca_file = "/etc/rustguac/pve-root-ca.pem"
# oder
tls_fingerprints = ["AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89"]
```

## Abschnitt `[theme]`

Passt das Erscheinungsbild der Oberfläche an: Basisvorlage, einzelne Farben und Logo. Alle Felder sind optional. Ein minimales Beispiel:

```toml
[theme]
preset = "light"
logo_url = "/acme-logo.png"
themes_dir = "/etc/rustguac/themes"
allowed_presets = ["light", "dark"]
hide_title = false
primary_color = "#003366"
accent_color = "#FF6600"
```

Weitere Schlüssel in `[theme]`: `themes_dir` lädt flache `.toml`-Dateien und Plugins in Verzeichnisform außerhalb von `static_path`, `allowed_presets` beschränkt die Auswahl unter Einstellungen auf die aufgeführten IDs (`preset` bleibt dabei gültig), und `hide_title` blendet den Titel in der Kopfzeile aus, wenn ein Wortmarken-Logo verwendet wird.

**Die vollständige Referenz finden Sie in [themes.md](themes.md)**: Liste der eingebauten Vorlagen, jedes überschreibbare Feld, die Auswahl pro Benutzer, Plugins in Verzeichnisform und die Sicherheitsregeln für Assets.

Legen Sie die Logodatei im Verzeichnis `static_path` ab (z. B. `/opt/rustguac/static/acme-logo.png`). Unter Docker binden Sie sie als Volume ein:
```
-v /path/to/acme-logo.png:/opt/rustguac/static/acme-logo.png:ro
```

## Abschnitt `[i18n]`

Konfiguriert von der Festplatte geladene Übersetzungen der Oberfläche. Alle Felder sind optional; wenn sie fehlen und keine zusätzlichen Sprachdateien vorhanden sind, bleibt rustguac beim eingebetteten Englisch, ohne zusätzliche Anfragen.

| Schlüssel | Typ | Standard | Beschreibung |
|-----|------|---------|-------------|
| `default_locale` | string | `"en"` | Standard-Sprachcode, wenn keine Auswahl des Benutzers oder Browsers passt. |
| `locales_dir` | string | (nicht gesetzt) | Externes Verzeichnis mit Sprachpaketen `<lang>.json` oder `<lang>/locale.json`. Überschreibt `<static_path>/locales/`. |
| `detect_browser` | bool | `true` | `navigator.languages` abgleichen, bevor auf `default_locale` zurückgegriffen wird. rustguac liefert Deutsch, Spanisch, Polnisch und Russisch mit, daher zeigt ein Browser, der eine dieser Sprachen bevorzugt, bei `true` diese an; setzen Sie `false`, um bei `default_locale` zu bleiben, sofern ein Benutzer in den Einstellungen keine andere Sprache wählt. |

Das Paketformat, die Vorrangregeln und ein Beispiel für das Einbinden unter Docker finden Sie in [i18n.md](i18n.md).

## Abschnitt `[recording]`

Steuert das Verhalten der Sitzungsaufzeichnung und die Verwaltung des Speicherplatzes.

| Schlüssel | Typ | Standard | Beschreibung |
|-----|------|---------|-------------|
| `path` | string | `recording_path` | Pfad für Aufzeichnungsdateien. Überschreibt das `recording_path` auf oberster Ebene. |
| `enabled` | bool | `true` | Ob die Aufzeichnung global aktiviert ist. |
| `max_disk_percent` | integer | `80` | Älteste Aufzeichnungen löschen, wenn die Festplattenbelegung diesen Prozentwert überschreitet. 0 = deaktiviert. |
| `max_recordings` | integer | `0` | Global höchstens so viele Aufzeichnungen behalten. 0 = unbegrenzt. |
| `rotation_interval_secs` | integer | `300` | Wie oft (in Sekunden) die Rotationsprüfung läuft. |
| `typescript_path` | string | (nicht gesetzt) | Verzeichnis für SSH-Terminalprotokolle (roher Terminaltext). Nicht gesetzt = deaktiviert. Siehe unten. |
| `typescript_name` | string | `{connection}-{user}-{date}-{time}` | Dateinamensvorlage für Terminalprotokolle. Platzhalter siehe unten. |
| `create_typescript_path` | bool | `false` | guacd anweisen, `typescript_path` anzulegen, falls es nicht existiert. |
| `mp4_enabled` | bool | `true` | Aufzeichnungen als MP4-Download anbieten (siehe unten). Von selbst aus, wenn guacenc nicht installiert ist. |
| `guacenc_path` | string | `/opt/rustguac/bin/guacenc` | Die guacenc-Binärdatei, die Aufzeichnungen konvertiert. |
| `mp4_cache_path` | string | `<path>/mp4-cache` | Wo konvertierte MP4s aufbewahrt werden. |
| `mp4_cache_hours` | integer | `24` | Ein konvertiertes MP4 so viele Stunden nach seiner Erstellung entfernen. |
| `mp4_max_jobs` | integer | `1` | Gleichzeitig laufende Konvertierungen; weitere warten, bis sie an der Reihe sind. |
| `mp4_timeout_secs` | integer | `1800` | Eine Konvertierung nach so vielen Sekunden abbrechen. |
| `mp4_bitrate` | integer | `2000000` | Video-Bitrate in Bit pro Sekunde. |
| `mp4_max_width`, `mp4_max_height` | integer | `1920`, `1080` | Maximale Videogröße. Größere Aufzeichnungen werden passend verkleinert, wobei das Seitenverhältnis erhalten bleibt. |

```toml
[recording]
enabled = true
max_disk_percent = 80
max_recordings = 1000
rotation_interval_secs = 300
```

### SSH-Terminalprotokolle

Die oben beschriebene grafische Aufzeichnung erfasst die Sitzung als abspielbaren
Guacamole-Stream. Für SSH-Sitzungen können Sie zusätzlich ein
**Terminalprotokoll** (typescript) schreiben: ein Klartextprotokoll der vollständigen Terminalausgabe, kompatibel
mit den Standardwerkzeugen `script` / `scriptreplay` und problemlos
mit grep durchsuchbar. Das zielt auf Audit und Compliance ab (ein für Menschen lesbarer Nachweis
dessen, was auf einem Switch oder Server eingegeben und angezeigt wurde).

Terminalprotokolle sind **pro Verbindung aktivierbar und standardmäßig aus**. Zwei
Dinge sind erforderlich: `typescript_path` muss hier gesetzt sein (das globale „Wo“),
und beim einzelnen Verbindungseintrag muss **Terminalprotokoll für diese Sitzung
aktivieren** in seinen Aufzeichnungseinstellungen angehakt sein (Seite Verbindungen, nur
SSH-Einträge). Eine Verbindung ohne Haken sowie jede Sitzung, die nicht
SSH ist, schreibt kein Terminalprotokoll. Ad-hoc-SSH-Verbindungen (Mit Host verbinden) haben keinen
Eintrag; für Nicht-Administratoren zeichnen sie nie ein Terminalprotokoll auf.

Das Terminalprotokoll wird von guacd erzeugt, daher muss `typescript_path` für
den guacd-Prozess beschreibbar sein. Bei einer Standardinstallation läuft guacd als derselbe Benutzer `rustguac`
wie der Hauptdienst, ein Pfad, der diesem gehört, funktioniert also einfach; `create_typescript_path
= true` lässt guacd das Verzeichnis anlegen. guacd schreibt pro Sitzung zwei Dateien,
`NAME` und `NAME.timing`.

Wenn Terminalprotokolle vorhanden sind, zeigt die Seite Aufzeichnungen einen Bereich **SSH-Terminalprotokolle**
(poweruser und höher), der jedes mit Name, Größe und Zeit auflistet. Das
ist **bewusst nur eine Liste**: Der Textinhalt kann nie über
die Weboberfläche heruntergeladen werden (ein Terminalprotokoll kann an Eingabeaufforderungen getippte Passwörter oder auf dem Bildschirm
ausgegebene Geheimnisse enthalten). Ein poweruser kann also bestätigen, dass eine Sitzung aufgezeichnet wurde,
während der Abruf des eigentlichen Protokolls weiterhin direkten Zugriff auf den
rustguac-Host oder den Speicher erfordert.

```toml
[recording]
typescript_path = "/opt/rustguac/data/typescripts"
typescript_name = "{connection}-{user}-{date}-{time}"
create_typescript_path = true
```

**Platzhalter im Dateinamen.** guacd bildet die Namen von Terminalprotokollen nicht selbst aus einer Vorlage (es
verwendet den Namen unverändert und hängt nur ein numerisches Suffix an, um das
Überschreiben einer vorhandenen Datei zu vermeiden). rustguac ersetzt daher seine eigenen Platzhalter
in `typescript_name`, bevor es den Namen übergibt, sodass jede Datei identifizierbar ist:

| Platzhalter | Wird ersetzt durch |
|-------|-----------|
| `{user}` | Benutzername der Sitzung |
| `{connection}` | Name des Adressbucheintrags (bei Ad-hoc-Sitzungen ersatzweise der Hostname) |
| `{host}` | Hostname des Ziels |
| `{date}` | Datum der Verbindung, UTC `YYYYMMDD` |
| `{time}` | Uhrzeit der Verbindung, UTC `HHMMSS` |
| `{session}` | Erste 8 Zeichen der Sitzungs-ID |

Eingesetzte Werte werden auf `[A-Za-z0-9_-]` bereinigt (alles andere
wird zu `-`), sodass Benutzernamen wie `alice@example.com` und frei gewählte Eintragsnamen
immer auf einen sicheren Basisnamen ohne Pfadtrenner reduziert werden.
Unbekannte `{tokens}` bleiben unverändert.

> **Hinweis:** Dies sind die eigenen Platzhalter von rustguac, nicht die von guacd, und sie haben
> nichts mit [Anmeldedaten-Variablen](credential-variables.md) zu tun (die die
> Syntax `$name` verwenden und nur für Anmeldedatenfelder von Verbindungseinträgen gelten).
> Die eigenen `${GUAC_*}`-Platzhalter von guacd werden für Terminalprotokolle **nicht** ausgewertet.

Die Protokollierung von Tastenanschlägen in der *grafischen* Aufzeichnung (`recording-include-keys`
von guacd, auswertbar mit `guaclog`) ist ein separater Mechanismus,
der eine von guacd gesteuerte grafische Aufzeichnung voraussetzt, die rustguac nicht
verwendet (es zeichnet den weitergeleiteten Stream selbst auf). Sie ist daher nicht angebunden;
das Terminalprotokoll ist der unterstützte Weg für ein Text-Audit.

### MP4-Downloads

Eine `.guac`-Aufzeichnung lässt sich nur im eigenen Player von rustguac abspielen. Die Seite Aufzeichnungen
kann Ihnen auch ein MP4 liefern, das überall abspielbar ist (VLC, ein Browser, ein
Videoschnittprogramm): Klicken Sie neben einer Aufzeichnung auf **mp4**. rustguac konvertiert sie im
Hintergrund mit `guacenc`, das zu guacamole-server gehört, und die Datei
wird heruntergeladen, sobald sie fertig ist. Das Konvertieren einer langen Sitzung dauert eine Weile, daher
zeigt die Schaltfläche bis dahin **wird konvertiert...** an.

- Das MP4 erhalten dieselben Personen, die auch die Aufzeichnung herunterladen dürfen: der Benutzer,
  der die Sitzung geöffnet hat, und Admins (siehe
  [Aufzeichnungen](roles-and-access-control.md#recordings)).
- Eine Aufzeichnung, deren Sitzung noch läuft, wird nicht konvertiert, da die
  Datei noch nicht fertig ist.
- Konvertierte Dateien werden für `mp4_cache_hours` in `mp4_cache_path` aufbewahrt, sodass ein
  zweiter Download sofort erfolgt, und entfernt, wenn ihre Aufzeichnung entfernt wird. Wenn die
  Rotation Speicherplatz benötigt, entfernt sie zuerst alle davon, bevor sie eine
  Aufzeichnung anrührt.
- Das Video hat die Größe der Aufzeichnung selbst, verkleinert auf maximal
  `mp4_max_width` x `mp4_max_height`.
- Die Schaltfläche erscheint nur, wenn guacenc installiert ist. Es ist ab 1.11.1 Teil des
  `.deb`, des Docker-Images und von `install.sh`; bei einem Build ohne
  guacenc wird die Schaltfläche nicht angezeigt.

Um Aufzeichnungen selbst zu konvertieren, zum Beispiel einen Stapel für ein Audit, führen Sie
guacenc auf dem rustguac-Host aus. Es schreibt `<recording>.m4v` (eine MP4-Datei)
neben die Eingabedatei, kopieren Sie Aufzeichnungen daher zuerst an einen beschreibbaren Ort:

```bash
cp /opt/rustguac/recordings/<id>.guac /tmp/
/opt/rustguac/bin/guacenc -s 1920x1080 -r 2000000 /tmp/<id>.guac
# -> /tmp/<id>.guac.m4v
```

guacenc meldet Fehler in seiner Ausgabe, beendet sich aber in jedem Fall mit 0, prüfen Sie daher,
ob die Datei `.m4v` existiert.

#### Verschlüsselung ruhender Daten (LUKS)

Terminalprotokolle werden im Klartext geschrieben. Für eine Verschlüsselung ruhender Daten ohne zusätzliche
Infrastruktur richten Sie `typescript_path` auf ein Unterverzeichnis des
LUKS-verschlüsselten Laufwerk-Volumes, das rustguac bereits verwaltet (siehe den
[Abschnitt `[drive]`](#drive-section)). rustguac öffnet und mountet dieses Volume beim
Start (Schlüssel aus Vault abgerufen) und hängt es beim Herunterfahren aus, sodass das Verzeichnis
immer verfügbar ist, wenn rustguac läuft, und die Dateien im Ruhezustand auf dem
Blockgerät verschlüsselt sind (ausgeschaltet, Diebstahl der Festplatte, Backups des Blockgeräts).

```toml
[drive]
drive_path = "/mnt/rustguac-drives"
luks_device = "/dev/disk/by-uuid/..."   # Ihr LUKS-Volume
luks_key_path = "secret/rustguac/luks"  # Vault-KV-Pfad mit dem Schlüssel

[recording]
typescript_path = "/mnt/rustguac-drives/typescripts"
create_typescript_path = true
```

Das ist derzeit der empfohlene Weg, Terminalprotokolle im Ruhezustand zu schützen. Beachten Sie die
Grenzen: Solange rustguac läuft, ist das Volume eingehängt, die Dateien sind also für
jeden mit Zugriff auf den Host Klartext (dasselbe Bedrohungsmodell wie bei der
Laufwerksfunktion), und es gibt einen Schlüssel für das ganze Volume statt einen pro Verbindung.
Eine Verschlüsselung pro Datei mit Schlüssel pro Verbindung wird als separater Feature-Request
verfolgt und hängt von der Nachfrage ab.

## Abschnitt `[web]`

Wie Websitzungen laufen. **Jeder Schlüssel ist optional, ebenso der Abschnitt selbst:** Ganz ohne Abschnitt `[web]` laufen Websitzungen in Containern mit den unten genannten Standardwerten. Wie die beiden Modi funktionieren, steht unter [Browser-Websitzungen](web-sessions.md).

**Der Container-Modus benötigt** Docker auf dem rustguac-Rechner und einen Benutzer `rustguac`, der dessen Socket verwenden darf (`sudo usermod -aG docker rustguac`, danach rustguac neu starten), oder den Docker-kompatiblen Socket von Podman (siehe [Podman](web-sessions.md#podman)). Upgrade von 1.15 oder früher: Lesen Sie zuerst [Upgrade](web-sessions.md#upgrading-from-115-or-earlier), um zu erfahren, was sich anders verhalten kann. Um Chromium wie vor 1.16 weiter auf dem rustguac-Rechner auszuführen, setzen Sie `default_mode = "host"`.

| Schlüssel | Typ | Standard | Beschreibung |
|-----|------|---------|-------------|
| `default_mode` | string | `"container"` | Wo der Browser einer Websitzung läuft, wenn ihr Eintrag nichts festlegt: `"container"` oder `"host"`. Ad-hoc-Sitzungen verwenden immer diesen Wert. |
| `allow_host_mode` | bool | `true` | Ob Einträge den Host-Modus wählen dürfen. `false` = nur Container. |
| `default_browser` | string | `"chromium"` | Browser, wenn ein Eintrag nichts festlegt: `"chromium"` oder `"firefox"`. Der Host-Modus führt nur Chromium aus. |
| `docker_socket` | string | `"/var/run/docker.sock"` | API-Socket der Container-Laufzeitumgebung: der von Docker oder der von Podman (siehe [Podman](web-sessions.md#podman)). Rootless Docker wird nicht unterstützt. |
| `pull_images` | bool | `true` | Ein fehlendes Browser-Image ziehen: das des Standardbrowsers beim Start im Hintergrund (wenn der Container-Modus der Standard ist), jedes andere beim ersten Bedarf. `false` = ein Administrator zieht die Images vorab. |
| `image_refresh_hours` | integer | `24` | Wie oft nach einer neueren Version jedes bereits auf diesem Host vorhandenen Browser-Images gesucht wird, beginnend beim Start. Die veröffentlichten Images werden unter demselben Tag neu gebaut, wenn Debian Browser-Korrekturen ausliefert; so erreichen diese Korrekturen neue Sitzungen. Bereits laufende Sitzungen behalten ihre Version; eine ersetzte Version wird entfernt, sobald kein Container sie mehr verwendet, ebenso Browser-Images, die `[web.images]` nicht mehr nennt, etwa die einer früheren rustguac-Version. Benötigt `pull_images`. `0` = nie. |
| `socket_dir` | path | `"/run/rustguac/web"` | Verzeichnis für die Sockets jeder Sitzung. Höchstens 60 Bytes (Unix-Socket-Pfade sind auf 108 begrenzt). Die systemd-Unit legt `/run/rustguac` an. |
| `memory_limit_mb` | integer | `2048` | Speicherlimit pro Browser-Container in MB. Eine Obergrenze, keine Reservierung. Eine aufwendige Website wie yahoo.com liegt im Leerlauf bei fast 1 GB; über dem Limit beendet der Kernel einen Seitenprozess, und Chromium zeigt „Aw, Snap“ mit Fehlercode 9. |
| `cpu_limit` | float | `2.0` | CPU-Limit pro Browser-Container in Kernen. `0` = kein Limit. Browser zeichnen Seiten in Software, und aufwendige Websites (Werbung, Video) verbrauchen selbst im Leerlauf mehr als einen Kern. |
| `pids_limit` | integer | `4096` | Prozesse und Threads pro Browser-Container, ein Schutz gegen eine außer Kontrolle geratene Seite. Chromium zählt jeden Thread, und eine aufwendige Website wie yahoo.com erreicht beim Laden Spitzen von fast 700; wird das Limit erreicht, stürzen Seitenprozesse ab und die Seite wird leer. |
| `shm_size_mb` | integer | `256` | Größe von `/dev/shm` pro Browser-Container in MB. |
| `ready_timeout_secs` | integer | `20` | Sekunden, die auf die Anzeige eines neuen Containers gewartet wird, bevor die Sitzung fehlschlägt. |
| `proxy` | string | `"direct"` | Wohin der Browser-Verkehr nach dem Proxy von rustguac geht: `"direct"` (rustguac verbindet sich mit der Website) oder ein Name aus `[web.upstreams]`. Einträge können ihren eigenen wählen. |
| `proxy_filter` | bool | `true` | `true`: rustguac wendet zuerst die erlaubten Domains des Eintrags und `web_allowed_networks` an. `false`: Der Verkehr wird unverändert an den Upstream-Proxy weitergeleitet, der alles entscheidet; erfordert, dass `proxy` auf einen Upstream gesetzt ist. |
| `idle_timeout_mins` | integer | `3` | Minuten, die der Browser einer Websitzung nach der Trennung des Betrachters erhalten bleibt, sodass eine erneute Verbindung mit demselben Eintrag ihn im vorherigen Zustand zurückbringt. `0` behält ihn nie. Siehe [Websitzungen: Erneut verbinden](web-sessions.md#reconnecting-after-a-disconnect). |
| `ca_certs` | list of paths | `[]` | PEM-Dateien mit CA-Zertifikaten, denen jede Websitzung im Container zusätzlich zu den eigenen Stammzertifikaten des Browsers vertraut. Wird bei jedem Sitzungsstart gelesen. Einträge können eigene hinzufügen. |
| `apparmor_profile` | string | *(nicht gesetzt)* | AppArmor-Profil für Browser-Container. Nicht gesetzt: der Standard der Laufzeitumgebung, es sei denn, er blockiert die Sandboxes der Browser; in diesem Fall laufen Container ohne AppArmor, und das Log weist darauf hin (siehe [AppArmor](web-sessions.md#apparmor)). |

`[web.images]`:

| Schlüssel | Standard | Beschreibung |
|-----|---------|-------------|
| `chromium` | `"sol1/rustguac-web-chromium:<version>"` | Chromium-Image. Der Standard ist das Image, das mit der laufenden rustguac-Version veröffentlicht wurde. |
| `firefox` | `"sol1/rustguac-web-firefox:<version>"` | Firefox-Image, entsprechend. |

`[web.upstreams]`: benannte Upstream-HTTP-Proxys, `name = "host:port"`. Standard: keine. Einträge wählen einen im Editor über seinen Namen aus.

Beispiel: Container mit einem lokalen Squid, dem rustguac filternd vorgeschaltet ist:

```toml
[web]
proxy = "squid"

[web.upstreams]
squid = "127.0.0.1:3128"
```

Beispiel: Host-Modus als Standard beibehalten, aber Einträgen Container erlauben:

```toml
[web]
default_mode = "host"
```

## Abschnitt `[vdi]`

Aktiviert VDI-Sitzungen (Virtual Desktop Infrastructure) mit Docker-Containern. Jeder Benutzer erhält einen kurzlebigen Linux-Desktop in einem Docker-Container, auf den über xrdp und guacd zugegriffen wird.

**Voraussetzungen:** Docker muss auf dem Host installiert und der Benutzer `rustguac` Mitglied der Gruppe `docker` sein. Die vollständige Einrichtung beschreibt [VDI-Desktop-Container](vdi.md).

| Schlüssel | Typ | Standard | Beschreibung |
|-----|------|---------|-------------|
| `enabled` | bool | `false` | VDI-Sitzungen aktivieren. |
| `docker_socket` | string | `/var/run/docker.sock` | Pfad zum Socket des Docker-Daemons. |
| `default_cpu_limit` | float | `0` | Standard-CPU-Limit für Container (Bruchteile von Kernen, z. B. 2.0). 0 = kein Limit. |
| `default_memory_limit` | integer | `0` | Standard-Speicherlimit in MB. 0 = kein Limit. |
| `ready_timeout_secs` | integer | `30` | Sekunden, die gewartet wird, bis xrdp in einem neuen Container bereit ist. |
| `port_range_start` | integer | *(keiner)* | Erster localhost-Port, an den Docker VDI-RDP binden darf. Muss zusammen mit `port_range_end` gesetzt werden. |
| `port_range_end` | integer | *(keiner)* | Letzter localhost-Port, an den Docker VDI-RDP binden darf. Muss zusammen mit `port_range_start` gesetzt werden. |
| `container_hook_script` | string | *(keiner)* | Optionales Hook-Skript für VDI-Container. Wird als `<script> up <port> <container_id> <container_name>` vor den Bereitschaftsprüfungen und als `<script> down <port> <container_id> <container_name>` vor dem Entfernen aufgerufen. |
| `container_hook_timeout_secs` | integer | `10` | Sekunden, die auf das Hook-Skript des VDI-Containers gewartet wird. |
| `idle_timeout_mins` | integer | `60` | Minuten, die ein Container nach der Trennung der letzten Sitzung bestehen bleibt. 0 = sofort entfernen. |
| `allowed_images` | list | `[]` | Erlaubte Docker-Images (exakte Übereinstimmung). Leer = alle erlaubt für Einträge und Admins; eine Ad-hoc-Sitzung eines Nicht-Admins darf nur ein aufgeführtes Image wählen oder erhält `default_image`. |
| `default_image` | string | *(keiner)* | Image für eine Ad-hoc-VDI-Sitzung, die kein Image aus `allowed_images` nennt, und für einen Eintrag ohne `container_image`. Ist keines von beiden gesetzt, können Nicht-Admins kein Ad-hoc-VDI starten. Siehe [Ad-hoc-VDI-Sitzungen](vdi.md#ad-hoc-vdi-sessions). |
| `pids_limit` | integer | `4096` | Maximale Anzahl von Prozessen und Threads pro VDI-Container. 0 = kein Limit. |
| `no_new_privileges` | bool | `true` | VDI-Container mit `no-new-privileges` starten (Set-User-ID-Programme wie `sudo` gewinnen nichts). Setzen Sie `false` für Images, deren Benutzer `sudo` brauchen. |
| `cap_add` | list | `[]` | Zusätzliche Linux-Capabilities für VDI-Container, über den reduzierten Satz hinaus, der unter [Härtung der Container](vdi.md#container-hardening) beschrieben ist. |
| `home_base` | string | *(keiner)* | Basisverzeichnis für persistente Home-Verzeichnisse der Benutzer. Jeder Benutzer erhält `{home_base}/{username}` in den Container eingehängt, benannt nach seinem [VDI-Kontonamen](vdi.md#account-names). |

```toml
[vdi]
enabled = true
idle_timeout_mins = 60
# port_range_start = 39000
# port_range_end = 39999
# container_hook_script = "/opt/rustguac/vdi-container-hook.sh"
# container_hook_timeout_secs = 10
home_base = "/vdi-homes"
# allowed_images = ["myregistry/desktop:latest"]
# default_image = "myregistry/desktop:latest"
```

## Umgebungsvariablen

| Variable | Beschreibung |
|----------|-------------|
| `OIDC_CLIENT_SECRET` | Überschreibt das OIDC-Client-Secret aus der Konfigurationsdatei |
| `VAULT_SECRET_ID` | Vault-AppRole-Secret-ID für `[vault]` |
| `VAULT_SHARED_SECRET_ID` | Vault-AppRole-Secret-ID für `[vault_shared]` (nur falls konfiguriert) |
| `VAULT_LOCAL_SECRET_ID` | Vault-AppRole-Secret-ID für `[vault_local]` (nur falls konfiguriert) |
| `RUST_LOG` | Log-Level (z. B. `info`, `debug`, `rustguac=debug`) |

### Umgebungsvariablen für systemd setzen

Die mitgelieferte systemd-Unit (`rustguac.service`) enthält standardmäßig keine Direktive `EnvironmentFile`. Um Geheimnisse wie `VAULT_SECRET_ID` und `OIDC_CLIENT_SECRET` bereitzustellen, legen Sie ein systemd-Drop-in-Override an:

**1. Legen Sie die Umgebungsdatei** mit Ihren Geheimnissen an:

```bash
cat > /opt/rustguac/env <<'EOF'
VAULT_SECRET_ID=your-vault-secret-id
OIDC_CLIENT_SECRET=your-oidc-client-secret
EOF
chmod 600 /opt/rustguac/env
chown rustguac:rustguac /opt/rustguac/env
```

**2. Legen Sie ein systemd-Override an**, das die Umgebungsdatei lädt:

```bash
sudo systemctl edit rustguac
```

Dadurch öffnet sich ein Editor. Fügen Sie Folgendes hinzu:

```ini
[Service]
EnvironmentFile=/opt/rustguac/env
```

Speichern und schließen Sie. Dadurch wird eine Drop-in-Datei unter `/etc/systemd/system/rustguac.service.d/override.conf` angelegt.

**3. Neu laden und neu starten:**

```bash
sudo systemctl daemon-reload
sudo systemctl restart rustguac
```

Das Override bleibt über Paket-Upgrades hinweg erhalten: `dpkg` überschreibt keine Dateien im Verzeichnis `.d/`.

### Umgebung überprüfen

So bestätigen Sie, dass die Umgebungsdatei geladen wird:

```bash
sudo systemctl show rustguac | grep EnvironmentFile
```

Sie sollten Folgendes sehen:

```
EnvironmentFile=/opt/rustguac/env
```
