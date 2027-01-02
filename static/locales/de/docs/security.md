---
source_sha256: 4f90fc7335b08519d93c576d9e4428665ece0523cdaf1f2369c0f5042a318a05
---

# Sicherheit

rustguac ist von Grund auf auf Sicherheit ausgelegt. Dieses Dokument beschreibt alle Sicherheitsfunktionen und ihre Umsetzung.

## TLS-Verschlüsselung

### HTTPS für Clients

Wenn `cert_path` und `key_path` im Abschnitt `[tls]` gesetzt sind, liefert rustguac HTTPS über rustls aus (eine moderne, speichersichere TLS-Implementierung). Das Installationsskript erzeugt standardmäßig ein selbstsigniertes Zertifikat.

```toml
[tls]
cert_path = "/opt/rustguac/tls/cert.pem"
key_path = "/opt/rustguac/tls/key.pem"
```

Wenn rustguac hinter einem Reverse-Proxy läuft, der TLS terminiert (z. B. Traefik, HAProxy, nginx), können Sie `cert_path`/`key_path` weglassen, und rustguac liefert reines HTTP aus.

Ein Zertifikat erzeugen:

```bash
rustguac generate-cert --hostname your-hostname.example.com --out-dir /opt/rustguac/tls
```

### guacd-TLS

Auch die Verbindung zwischen rustguac und guacd kann mit TLS verschlüsselt werden. Wenn `guacd_cert_path` gesetzt ist, verbindet sich rustguac über TLS mit guacd und vertraut dabei dem angegebenen Zertifikat. Das ist unabhängig vom HTTPS des Servers: Sie können guacd-TLS nutzen, ohne selbst HTTPS auszuliefern.

**Vollständiges HTTPS + guacd-TLS:**
```toml
[tls]
cert_path = "/opt/rustguac/tls/cert.pem"
key_path = "/opt/rustguac/tls/key.pem"
guacd_cert_path = "/opt/rustguac/tls/cert.pem"
```

**HTTP-Server + guacd-TLS** (hinter einem Reverse-Proxy):
```toml
[tls]
guacd_cert_path = "/opt/rustguac/tls/guacd-cert.pem"
```

guacd muss mit passenden TLS-Optionen gestartet werden:

```bash
guacd -b 127.0.0.1 -l 4822 -L info -f -C /opt/rustguac/tls/cert.pem -K /opt/rustguac/tls/key.pem
```

Das Installationsskript konfiguriert beide Seiten automatisch.

## Post-Quanten-Schlüsselaustausch

Ein hybrider Post-Quanten-Schlüsselaustausch kombiniert einen klassischen Austausch (X25519) mit einem Post-Quanten-Verfahren (ML-KEM oder sntrup761). So kann heute aufgezeichneter Verkehr später nicht mit einem Quantencomputer entschlüsselt werden, und die Verbindung ist mindestens so stark wie der klassische Austausch allein. rustguac bevorzugt ihn auf jeder Strecke, die es selbst verschlüsselt, und fällt auf einen klassischen Austausch zurück, wenn die Gegenseite ihn nicht unterstützt. Es gibt nichts zu konfigurieren.

| Strecke | Post-Quanten | Hinweise |
|---|---|---|
| Browser zu rustguac (HTTPS) | Ja | `X25519MLKEM768` bevorzugt. Aktuelle Versionen von Chrome, Edge, Firefox und Safari unterstützen es. |
| Reverse Proxy vor rustguac | Hängt vom Proxy ab | HAProxy und nginx auf OpenSSL 3.5 oder neuer (Debian 13) bieten `X25519MLKEM768` standardmäßig an. |
| rustguac zu guacd (`guacd_cert_path`) | Ja | Beide Seiten unterstützen `X25519MLKEM768` (guacd nutzt unter Debian 13 OpenSSL 3.5). |
| rustguac zu Vault/OpenBao und zum OIDC-Anbieter | Wenn der Server es unterstützt | `X25519MLKEM768` wird bei jeder ausgehenden HTTPS-Verbindung angeboten. |
| SSH-Jump-Hosts (Tunnel) | Wenn der Jump-Host es unterstützt | `mlkem768x25519-sha256` (OpenSSH 9.9 und neuer) und `sntrup761x25519-sha512` (OpenSSH 9.0 und neuer) werden zuerst angeboten. |
| Web-Sitzungen | Wenn die Website es unterstützt | Der Browser in der Sitzung handelt TLS selbst mit der Website aus. Der Proxy von rustguac reicht es unverändert durch. |
| guacd zu RDP-Servern | Hängt vom Server ab | Der RDP-Client von guacd (FreeRDP auf OpenSSL 3.5) bietet `X25519MLKEM768` über TLS 1.3 an. Ob es genutzt wird, hängt vom TLS-Stack des Servers ab. |
| guacd zu SSH-Servern | Nein | Der SSH-Client von guacd (libssh2 1.11) hat keinen Post-Quanten-Schlüsselaustausch. Das stärkste Verfahren ist `curve25519-sha256`. |
| guacd zu VNC-Servern (VeNCrypt-TLS) | Nicht geprüft | Als klassisch betrachten. Einfaches VNC hat keine eigene Verschlüsselung; erreichen Sie es über einen Jump-Host oder ein VPN. |

Die Lücke sind SSH-Sitzungen von guacd zu ihren Zielen. Sie zu schließen erfordert einen Post-Quanten-Schlüsselaustausch in libssh2 oder dass rustguac diese Verbindungen selbst aufbaut, und beides ist nicht geplant. Wenn Sie das brauchen, [eröffnen Sie bitte ein Issue](https://github.com/sol1/rustguac/issues). Bis dahin fügt das Routen von SSH-Sitzungen über einen Jump-Host eine Post-Quanten-Schicht zwischen rustguac und dem Jump-Host hinzu. Vom Jump-Host zum Ziel schützt die Sitzung nur der klassische Austausch von guacd.

## Netzwerk-Allowlists (SSRF-Schutz)

Alle Sitzungsziele werden gegen CIDR-Allowlists geprüft, bevor Verbindungen aufgebaut werden. Ein Hostname besteht die Prüfung, wenn er auf mindestens eine Adresse innerhalb eines zugelassenen Bereichs auflöst; Adressen außerhalb der Allowlist werden ignoriert, sodass ein Dual-Stack-Host, dessen IPv6-Adresse nicht eingetragen ist, weiterhin über IPv4 funktioniert.

Eingebaute Regeln gelten für jede Liste, für jeden Sitzungstyp und für den Web-Proxy von rustguac:

- **Ein Sammeleintrag deckt keine Loopback-, Link-Local-, unspezifizierten oder Cloud-Metadaten-Adressen ab.** `0.0.0.0/0` und `::/0` bedeuten „jeder Host da draußen“, nicht die Dienste auf dem rustguac-Rechner oder die Anmeldedaten der Cloud-Instanz: Sie lassen `127.0.0.0/8`, `::1`, `169.254.0.0/16` (darin liegt der Cloud-Metadatendienst unter `169.254.169.254`), `fe80::/10`, die anderen Metadatenadressen (AWS `fd00:ec2::254`, GCP `fd20:ce::254`, Alibaba Cloud `100.100.100.200`, Azure `168.63.129.16`), `0.0.0.0/8` und `::` nicht zu. Dasselbe gilt für jeden Eintrag, der breiter als ein `/8` (IPv4) oder ein `/10` (IPv6) ist, sodass auch ein in Hälften geteilter Sammeleintrag (`0.0.0.0/1` und `128.0.0.0/1`) oder `fc00::/7` sie nicht zulässt. Um eine dieser Adressen zu erreichen, führen Sie sie in einem Eintrag auf, der mindestens so schmal ist, zum Beispiel `127.0.0.0/8` (die Standardlisten tun das) oder `169.254.169.254/32`.
- **IPv4-gemappte IPv6-Adressen werden als IPv4 geprüft.** `::ffff:10.0.0.5` wird gegen die IPv4-Einträge abgeglichen, weil eine Verbindung dorthin zu `10.0.0.5` geht. `::/0` lässt daher nur IPv6 zu, nicht jede IPv4-Adresse in gemappter Form.
- **`127.0.0.2` ist nie ein Ziel**, unabhängig von den Listen (siehe unten).

**Upgrade von 1.17.3 oder älter:** Eine Liste, die sich auf `0.0.0.0/0` oder `::/0` verlassen hat, um Loopback- oder Link-Local-Adressen zu erreichen (etwa eine Websitzung zu einem Dienst auf dem rustguac-Host), lehnt diese nun ab. Fügen Sie den Bereich ausdrücklich hinzu, z. B. `web_allowed_networks = ["0.0.0.0/0", "::/0", "127.0.0.0/8", "::1/128"]`. Eine Liste, die nur `::ffff:`-gemappte Formen von IPv4-Adressen nannte, braucht stattdessen die IPv4-Bereiche. Ab 1.17.4 gilt dasselbe für Einträge, die breiter als ein `/8` oder `/10` sind, und für die Metadatenadressen von Alibaba, Azure und GCP. Listen, die bestimmte Bereiche nennen, einschließlich der Standardlisten, verhalten sich wie bisher.

```toml
ssh_allowed_networks = ["127.0.0.0/8", "::1/128", "10.0.0.0/8"]
rdp_allowed_networks = ["127.0.0.0/8", "::1/128", "10.0.0.0/8"]
vnc_allowed_networks = ["127.0.0.0/8", "::1/128", "10.0.0.0/8"]
web_allowed_networks = ["127.0.0.0/8", "::1/128"]
```

**Standard: nur localhost**: Alle vier stehen standardmäßig auf `["127.0.0.0/8", "::1/128"]` und verhindern so SSRF-Angriffe schon ab Werk.

Was jede Liste abdeckt:

| Liste | Geprüft |
|------|---------|
| `ssh_allowed_networks` | SSH-Ziele. Bei Ad-hoc-Sitzungen von Nicht-Admins außerdem der erste Jump-Host (rustguac verbindet sich direkt mit ihm) und die Abfrage des SSH-Hostschlüssels |
| `rdp_allowed_networks` | RDP-Ziele |
| `vnc_allowed_networks` | VNC- und SPICE-Ziele. Bei Ad-hoc-Sitzungen von Nicht-Admins außerdem die Proxmox-VE-API-URL und der SPICE-Proxy, den Proxmox zurückgibt |
| `web_allowed_networks` | Websitzungen. Container-Modus: jede Adresse, mit der sich eine Seite verbindet, geprüft vom Proxy von rustguac. Host-Modus: der Host in der Start-URL |

rustguacs eigene Loopback-Adresse, `127.0.0.2`, ist nie ein Ziel, unabhängig von den Listen. Die VNC-Server der Browser von Web-Sitzungen, die DevTools-Relays für Anmeldeskripte im Container-Modus und Jump-Host-Tunnel lauschen dort statt auf `127.0.0.1`, sodass keine Sitzung auf den Browser oder Tunnel eines anderen Benutzers zeigen kann. Betreiben Sie auf einem rustguac-Rechner nichts anderes auf `127.0.0.2`.

Der Host-Modus ist die Ausnahme, die besondere Sorgfalt braucht: Chromium bindet seinen DevTools-Port (für Anmeldeskripte, `cdp_port_range_start`..`cdp_port_range_end`, Standard 9200-9299) nur an `127.0.0.1` und hält ihn während der gesamten Lebensdauer des Browsers offen, und ein Browser im Host-Modus teilt sich die Loopback-Schnittstelle des Rechners. Daher wird jeder Browser im Host-Modus mit `--host-rules` gestartet, die ihn vom DevTools-Bereich auf `127.0.0.1`, `localhost` (und `*.localhost`) und `::1` fernhalten, von `127.0.0.2` außer seinem eigenen Jump-Host-Tunnel sowie von `0.0.0.0`, `::` und IPv4-gemappten Adressen, für die Start-URL und für alles, was eine Seite oder der Benutzer später öffnet. Der Proxy der Browser im Container-Modus lehnt denselben DevTools-Bereich ab. Vor 1.17.4 konnte ein Browser im Host-Modus die DevTools-Seite einer anderen Sitzung öffnen und den Browser dieses Benutzers übernehmen sowie die Tunnel anderer Sitzungen auf `127.0.0.2` erreichen.

Diese Regeln prüfen den Host so, wie er in der URL steht, nicht die Adresse, zu der er aufgelöst wird; im Host-Modus halten sie daher keinen DNS-Namen auf, der zu `127.0.0.2` aufgelöst wird (ein öffentlicher Wildcard-DNS-Dienst wie `127.0.0.2.nip.io` tut genau das): Ein Browser im Host-Modus kann auf diesem Weg weiterhin die Jump-Host-Tunnel anderer Sitzungen erreichen. Die DevTools-Ports sind so nicht erreichbar, weil der DevTools-Server von Chromium Anfragen ablehnt, deren `Host` keine IP-Adresse und nicht `localhost` ist. Die `allowed_domains` eines Eintrags beschränken den Host-Modus auf die dort aufgeführten Namen. Der Container-Modus, der Standard, ist nicht betroffen: Sein Proxy prüft jede Adresse, zu der ein Name aufgelöst wird, und verbindet sich nie mit `127.0.0.2`. Öffnen Benutzer, denen Sie die Tunnel der jeweils anderen nicht anvertrauen, Websitzungen im Host-Modus, stellen Sie diese Einträge auf den Container-Modus um oder geben Sie ihnen `allowed_domains`.

Jump-Hosts und Proxmox-Cluster in Verbindungseinträgen und in von Admins erstellten Sitzungen werden nicht gegen die Listen geprüft (sie dürfen trotzdem nicht `127.0.0.2` sein): Admins konfigurieren sie, und Bastion-Hosts und Cluster liegen häufig außerhalb der Zielnetze. Die zusätzlichen Prüfungen verhindern, dass ein poweruser über eine Ad-hoc-Sitzung oder die Hostschlüssel-Abfrage beliebige Adressen erreicht.

SSH-, VNC-, RDP- und SPICE-Verbindungen sowie der SPICE-Proxy, den Proxmox VE zurückgibt, werden zur geprüften Adresse statt zum Hostnamen aufgebaut, sodass ein Name nicht für die Prüfung auf eine zugelassene Adresse und für die Verbindung auf eine andere Adresse auflösen kann. Ein Name mit mehreren Adressen oder einer, dessen DNS-Antwort sich zwischen zwei Abfragen ändert, genügt, um das zu versuchen; es spielt also auch bei Namen eine Rolle, die niemand manipuliert hat.

RDP- und SPICE-Server prüfen ihr TLS-Zertifikat gegen den Namen, den sie erhalten, und Kerberos bildet bei RDP den Prinzipalnamen des Servers daraus; bei diesen beiden wird der Name daher beibehalten, wo es möglich ist. Ein RD-Gateway wird genauso behandelt wie der RDP-Server (ab 1.17.4; davor wurde der Gateway-Name eines Eintrags immer weitergereicht):

- **Verbindungseinträge und Admin-Sitzungen** behalten den Hostnamen, wenn jede Adresse, zu der er auflöst, innerhalb der Allowlist liegt. Liegt eine Adresse außerhalb, verbindet sich rustguac stattdessen mit der geprüften Adresse und protokolliert eine Warnung; führen Sie alle Adressen des Hosts auf oder verwenden Sie im Eintrag eine Adresse, wenn das Zertifikat oder Kerberos dann fehlschlägt.
- **Ad-hoc-Sitzungen von Nicht-Admins** verbinden sich immer mit der geprüften Adresse. Ein auf einen Namen ausgestelltes Zertifikat eines RDP- oder SPICE-Servers passt dann nicht: Aktivieren Sie **Zertifikat ignorieren** (oder geben Sie für SPICE den Zertifikatsinhaber an), oder verwenden Sie einen Verbindungseintrag. Kerberos (`auth_pkg = "kerberos"`) funktioniert nicht mit einer Adresse, daher wird eine solche Sitzung mit einer entsprechenden Meldung abgelehnt; verwenden Sie NTLM oder Negotiate oder einen Verbindungseintrag.

Websitzungen im Container-Modus werden vom Proxy von rustguac für jede Verbindung geprüft, festgelegt auf die geprüfte Adresse. Im Host-Modus wird nur die Start-URL geprüft, und der Browser löst Namen selbst auf. Ziele, die über Jump-Hosts erreicht werden, löst der Bastion-Host auf, daher wird lokal nur der erste Jump-Host geprüft.

### Ad-hoc-Sitzungen von Nicht-Admins

Eine Sitzung, die ein poweruser auf eigene Anfrage erstellt (**Mit Host verbinden** (neben dem Suchfeld auf jeder Seite), `POST /api/addressbook/adhoc/connect`, `POST /api/sessions` oder `GET /api/connect` ohne Eintrag), ist kein Verbindungseintrag und erhält daher nichts vom Vertrauen eines Eintrags. Zusätzlich zu den obigen Prüfungen der Allowlists, die jedes Ziel abdecken, das der Eintragseditor benennen kann, einschließlich SPICE, Proxmox VE und Jump-Hosts, gilt:

- Einstellungen, die ein Admin an einem Eintrag vornimmt, werden ignoriert, wenn ein poweruser sie sendet: Zuordnung und Rotation von Aufzeichnungen (`address_book_entry`, `max_recordings`), Terminalprotokoll-Aufzeichnung, Freigabe, Wake-on-LAN, ein Pfad zu einem Kerberos-Credential-Cache auf dem rustguac-Host, eine Kerberos-KDC-URL (`kdc_url`), ein SPICE-Proxy (`spice_proxy`) und ein festes VDI-Konto (`container_username` / `container_password`). guacd verbindet sich selbst mit einem KDC oder SPICE-Proxy, und keine Allowlist deckt diese ab, daher darf nur ein Eintrag oder ein Admin einen nennen, und selbst dann nicht `127.0.0.2`. Eine VDI-Sitzung läuft immer im eigenen Container des Aufrufers, mit dessen eigenem Home-Verzeichnis.
- Eine VDI-Sitzung übernimmt keine Umgebungsvariablen vom Aufrufer, und ihr Image ist eines aus `[vdi] allowed_images` oder sonst `[vdi] default_image`, nie ein beliebiges Image, das der Aufrufer nennt (siehe [Ad-hoc-VDI-Sitzungen](vdi.md#ad-hoc-vdi-sessions)).
- Die seitenweite Aufzeichnung kann für die Sitzung nicht abgeschaltet werden, und ein in `[drive]` deaktiviertes Laufwerk kann nicht eingeschaltet werden.
- CPU, Arbeitsspeicher und Leerlauf-Timeout von VDI sind auf die Standardwerte aus `[vdi]` begrenzt.

Admins (einschließlich eines Admin-API-Schlüssels) und Verbindungseinträgen wird vertraut, all dies zu setzen.

Eine Ad-hoc-Verbindung darf [Anmeldedaten-Variablen](credential-variables.md) verwenden, aber nur die eigenen des Aufrufers: Sie werden serverseitig aus den eigenen Anmeldedaten des Aufrufers (Meine Anmeldedaten) aufgelöst, und die Werte werden nie an den Browser gesendet. [Standard-Anmeldedaten von Ordnern](credential-variables.md#folder-default-credentials) gelten für sie nie, da sie zu einem Ordner gehören und eine Ad-hoc-Verbindung keinen hat.

## Authentifizierung

rustguac unterstützt zwei parallele Authentifizierungswege. Das vollständige Rollensystem beschreibt [Rollen und Zugriffssteuerung](roles-and-access-control.md).

### Authentifizierung mit API-Schlüssel

- Schlüssel sind 256-Bit-Zufallswerte (64 Hexadezimalzeichen)
- Gespeichert als SHA-256-Hashes in SQLite: Der Klartextschlüssel wird nur einmal bei der Erstellung angezeigt
- Unterstützt in den Headern `Authorization: Bearer <key>` und `X-API-Key: <key>` sowie als Query-Parameter `?key=<key>` auf Seiten und beim WebSocket. Bevorzugen Sie die Header: Ein Schlüssel in einer URL kann im Browserverlauf und in Proxy-Logs landen. Die Weboberfläche legt dort nie einen ab
- Optionale IP-Allowlist (kommagetrennte CIDR-Bereiche)
- Optionaler Ablaufzeitpunkt (ISO 8601)
- Ein Schlüssel ohne Rolle hat jede Berechtigung; ein Schlüssel mit Rolle (`add-admin --role`) hat nur die Berechtigungen dieser Rolle

### OIDC-Sitzungsauthentifizierung

- Sitzungstokens sind 256-Bit-Zufallswerte, die mit einer TTL in SQLite gespeichert werden
- Cookie: `rustguac_session` mit `HttpOnly`, `Secure` (wenn TLS aktiviert ist), `SameSite=Lax`
- Konfigurierbare TTL (Standard: 24 Stunden)
- PKCE- und Nonce-Prüfung bei jedem Anmeldevorgang
- Funktioniert mit jedem OIDC-Anbieter (Authentik, Keycloak, Okta, Azure AD, Google usw.)

### Authentifizierung mit Benutzer-API-Token

Benutzer-API-Tokens geben OIDC-Benutzern langlebige API-Anmeldedaten für Automatisierung und Skripte, ohne dass sie ihre OIDC-Sitzung oder Admin-API-Schlüssel weitergeben müssen.

**Token-Format und Speicherung:**

- Tokens bestehen aus 60 Hexadezimalzeichen mit dem Präfix `rgu_` (z. B. `rgu_a1b2c3...`)
- Gespeichert als SHA-256-Hashes in SQLite: Der Klartext-Token wird einmal bei der Erstellung angezeigt und kann nicht wieder abgerufen werden
- Das Präfix `rgu_` ermöglicht es Secret-Scannern und Werkzeugen zur Log-Überwachung, geleakte Tokens zu erkennen
- Die Token-Prüfung verwendet einen Hash-Vergleich in konstanter Zeit (SHA-256-Abgleich per SQLite-Abfrage), um Timing-Angriffe zu verhindern

**Berechnung der effektiven Rolle:**

Wenn sich ein Benutzer-API-Token authentifiziert, wird die effektive Rolle als `min(user_current_role, token_max_role)` berechnet. Das bedeutet:
- Wenn ein Admin einen Benutzer von poweruser auf operator herabstuft, sind alle bestehenden Tokens dieses Benutzers sofort auf operator-Zugriff beschränkt
- Die Obergrenze `max_role` eines Tokens kann nicht mehr Zugriff gewähren, als der Benutzer aktuell hat
- Die Rolle wird zum Zeitpunkt der Authentifizierung ausgewertet, nicht bei der Erstellung des Tokens
- Ein für einen anderen Benutzer erstellter Token speichert, wer ihn erstellt hat, und wird abgelehnt, solange sein Inhaber eine Berechtigung hat, die sein Ersteller nicht hat, oder solange sein Ersteller deaktiviert oder gelöscht ist. Ein Token handelt als sein Inhaber, daher wird das bei jeder Anfrage geprüft, nicht nur bei der Erstellung des Tokens

**Sicherheit im Token-Lebenszyklus:**

| Kontrolle | Umsetzung |
|---------|---------------|
| Erstellung | Selbstbedienung ab poweruser; ein Admin kann Tokens für jeden Benutzer erstellen |
| Widerruf | sofort; der Hash wird aus der Datenbank gelöscht |
| Ablauf | optionaler ISO-8601-Zeitpunkt, geprüft zum Zeitpunkt der Authentifizierung |
| Deaktivierte Benutzer | Tokens deaktivierter Benutzer werden automatisch abgelehnt |
| Löschen von Benutzern | alle Tokens werden kaskadierend gelöscht, wenn der Benutzer entfernt wird |
| Bereinigung | abgelaufene Tokens werden stündlich von einem Hintergrundprozess entfernt |

**Angriffsfläche und Gegenmaßnahmen:**

| Bedrohung | Gegenmaßnahme |
|--------|-----------|
| Diebstahl / Abfluss von Tokens | das Präfix `rgu_` ermöglicht automatisiertes Secret-Scanning; kurze Token-Laufzeiten werden empfohlen; Tokens können sofort widerrufen werden |
| Rechteausweitung über Tokens | die effektive Rolle ist immer `min(user_role, max_role)`; eine Herabstufung des Benutzers beschränkt alle seine Tokens. Ein Token kann keinen weiteren Token erstellen, und ein für jemand anderen erstellter Token funktioniert nur, solange sein Ersteller alles hat, was sein Inhaber hat |
| Erraten von Tokens per Brute Force | 240 Bit Entropie (60 Hexadezimalzeichen), was das Erraten unabhängig von einer Ratenbegrenzung praktisch unmöglich macht |
| Token-Missbrauch nach dem Ausscheiden eines Benutzers | das Löschen eines Benutzers löscht kaskadierend alle Tokens; das Deaktivieren eines Benutzers sperrt alle seine Tokens. Das Entfernen eines Benutzers beim Identitätsanbieter tut das nicht: Tokens behalten die Gruppen aus der letzten Anmeldung, deaktivieren oder löschen Sie ausgeschiedene Mitarbeiter daher auch in rustguac |
| Seitwärtsbewegung mit gestohlenem Token | Tokens erben die Identität des Benutzers: Alle Aktionen werden mit der E-Mail-Adresse des Benutzers und der Client-IP protokolliert |
| Umgehen des Audits | Erstellung und Widerruf von Tokens werden mit IP-Adressen in `token_audit_log` protokolliert; jeder Token speichert, wann er zuletzt verwendet wurde |

**Audit-Protokollierung:**

Alle Token-Vorgänge werden in einer eigenen Tabelle `token_audit_log` erfasst:
- **created**: Erstellung eines Tokens (per Selbstbedienung oder durch einen Admin), mit Angaben zu max_role und Ablauf
- **revoked**: Widerruf eines Tokens (durch den Inhaber oder einen Admin), protokolliert mit der Identität des Widerrufenden
- **admin_revoked**: Widerruf des Tokens eines anderen Benutzers durch einen Admin

Audit-Protokolle werden 90 Tage aufbewahrt und stündlich bereinigt. Admins können das Protokoll in der Administrationsoberfläche oder über `GET /api/admin/token-audit` einsehen.

## Ratenbegrenzung

Die OIDC-Routen für Anmeldung und Callback sind immer ratenbegrenzt, auf 1 Anfrage pro Sekunde und Client-IP mit einem Burst von 20.

Die Einstellung `rate_limit = true` fügt Begrenzungen pro IP für den Rest der Anwendung hinzu. Sie ist standardmäßig aus, da Installationen hinter einem Reverse-Proxy die Begrenzung meist dort vornehmen:

| Endpunktgruppe | Rate | Burst |
|---------------|------|-------|
| API-Routen (einschließlich Anfragen, deren Authentifizierung fehlschlägt) | 20/s | 100 |
| Erstellen von Sitzungen | 2/s | 10 |
| WebSocket-Verbindungen | 5/s | 50 |

Jede Begrenzung richtet sich nach der ermittelten Client-IP. Weitergeleitete Header werden nur von `trusted_proxies` berücksichtigt, sodass ein Client kein neues Kontingent erhält, indem er bei jeder Anfrage einen anderen `X-Forwarded-For` sendet. Setzen Sie hinter einem Proxy `trusted_proxies`, sonst teilen sich alle Benutzer das Kontingent des Proxys.

## Sicherheits-Header

Alle Antworten enthalten die folgenden Header:

| Header | Wert |
|--------|-------|
| Content-Security-Policy | `default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self' wss: ws:; img-src 'self' data: blob:; frame-ancestors 'none'` |
| X-Frame-Options | `DENY` |
| X-Content-Type-Options | `nosniff` |
| Strict-Transport-Security | `max-age=31536000; includeSubDomains` (wenn TLS aktiviert ist) |
| Referrer-Policy | `strict-origin-when-cross-origin` |
| Permissions-Policy | `camera=(), microphone=(), geolocation=()` |

Die einzige Ausnahme bei den Framing-Headern ist unten beschrieben.

### Framing und Clickjacking

Beim Clickjacking lädt eine andere Website eine Seite in einem unsichtbaren Frame und legt sie unter etwas Harmloses, sodass die Klicks und Tastatureingaben eines Besuchers auf der eingebetteten Seite landen, während er angemeldet ist. Bei den meisten Anwendungen bedeutet das einen versehentlichen Klick auf eine Schaltfläche. Bei rustguac wäre es schlimmer: Eine eingebettete **laufende Sitzung** würde die Tastatureingaben und Klicks des Besuchers an einen entfernten Server weitergeben. Deshalb kann standardmäßig keine rustguac-Seite von irgendjemandem eingebettet werden, auch nicht von rustguac selbst (`frame-ancestors 'none'`, `X-Frame-Options: DENY`).

**Die Ausnahme: Vollbild beim Verbinden.** Ein Browser lässt nur den Tab in den Vollbildmodus wechseln, der den Klick erhalten hat. Um eine Sitzung beim Klick auf Verbinden im Vollbild zu öffnen, statt in einem neuen Tab, der einen zweiten Klick braucht, schaltet die Seite Verbindungen ihren eigenen Tab in den Vollbildmodus und lädt die Sitzung in einem Frame darin. Für diesen einen Fall, und nur für ihn, wird die Client-Seite der Sitzung mit `frame-ancestors 'self'` und `X-Frame-Options: SAMEORIGIN` ausgeliefert:

- Nur die Client-Seite einer Sitzung, die aus einem gespeicherten Eintrag mit aktiviertem **Beim Verbinden im Vollbild öffnen** geöffnet wurde. Das ist eine Admin-Einstellung am Eintrag, daher ist Framing pro Eintrag ein Opt-in: Ohne solche Einträge kann in rustguac nichts eingebettet werden.
- Nur durch Seiten auf dem rustguac-Origin. Jede andere Website wird weiterhin abgewiesen, genau wie bei jeder anderen Seite.
- Niemals eine Ad-hoc-Sitzung (egal, was in ihrer Anfrage steht), die Sitzung eines normalen Eintrags, eine unbekannte oder beendete Sitzung oder irgendeine andere Seite (Verbindungen, Admin, Tokens, Aufzeichnungen und die übrigen).
- Wer einer solchen Sitzung über einen Freigabelink beitritt, lädt dieselbe Client-Seite, die daher ebenfalls vom rustguac-Origin eingebettet werden kann.

Die Schaltfläche **⧉** (neues Fenster) verwendet nie einen Frame.

Wir haben vier Ansätze abgewogen, bevor wir uns für diesen entschieden haben:

| Ansatz | Dafür | Dagegen |
|---|---|---|
| Jedes Framing verbieten | Nichts, worüber man nachdenken muss | Vollbild beim Verbinden braucht einen neuen Tab und einen zweiten Klick, und die Sitzung ändert nach dem Start ihre Größe |
| Framing vom selben Origin für jede Seite erlauben | Eine einfache Regel | Jede Seite, auch Admin und Tokens, kann von jeder Seite auf dem Origin eingebettet werden, obwohl nur der Client es braucht |
| Es nur für die Client-Seite erlauben | Verwaltungsseiten bleiben nicht einbettbar | Der Client jeder Sitzung ist einbettbar, obwohl nur Vollbild-Einträge es brauchen |
| Es pro Sitzung erlauben, nur für Einträge mit Vollbild beim Verbinden (gewählt) | Kleinste Angriffsfläche; aus, solange ein Admin es nicht für einen Eintrag einschaltet | Eine Regel mehr im Server |

**Was bleibt.** Framing vom selben Origin ist nur dann ein Risiko, wenn etwas anderes als rustguac eine Seite auf dem rustguac-Origin ablegen kann. Derzeit tut das nichts: Aus einer Sitzung heruntergeladene Dateien werden auf der Festplatte gespeichert und nie als Seiten geöffnet; Aufzeichnungen werden von rustguacs eigenem Skript abgespielt; Websitzungen werden als Pixel übertragen, nicht gerendert. Eine XSS-Lücke würde ohnehin alles ermöglichen, was Framing könnte. Zu vermeiden ist ein **gemeinsamer Origin**: Wenn rustguac unter `/` auf demselben Host und Port wie eine andere Anwendung ausgeliefert wird (zum Beispiel eine andere App unter `/grafana/` hinter demselben Reverse-Proxy), zählen die Seiten dieser Anwendung als derselbe Origin. Geben Sie rustguac einen eigenen Hostnamen. Um Framing ganz auszuschließen, lassen Sie **Beim Verbinden im Vollbild öffnen** bei jedem Eintrag ausgeschaltet.

## Audit-Protokollierung

rustguac protokolliert sicherheitsrelevante Ereignisse über das Framework `tracing`:

- Fehlgeschlagene Authentifizierungen (API-Schlüssel, Benutzer-Token und OIDC)
- Erstellen, Verbinden und Beenden von Sitzungen
- Verbindungsauf- und -abbau von WebSockets
- Admin-Vorgänge (Benutzerverwaltung, Schlüsselrotation)
- Client-IP-Adressen (über vertrauenswürdige Proxys ermittelt)

Zusätzlich werden Vorgänge mit Benutzer-API-Tokens in einer dauerhaften Datenbanktabelle `token_audit_log` protokolliert (siehe [Authentifizierung mit Benutzer-API-Token](#user-api-token-authentication) oben). Sie bietet eine abfragbare Audit-Spur für Erstellung und Widerruf von Tokens, die 90 Tage aufbewahrt wird. Jeder Token speichert außerdem, wann er zuletzt verwendet wurde.

## Sitzungssicherheit

- **Timeout für ausstehende Sitzungen**: Sitzungen, die innerhalb von 60 Sekunden (konfigurierbar) keine WebSocket-Verbindung erhalten, werden automatisch bereinigt
- **Maximale Dauer**: Aktive Sitzungen werden nach 8 Stunden (konfigurierbar) beendet, um verwaiste Sitzungen zu verhindern
- **Sitzungseigentum**: Benutzer ohne Admin-Rechte können nur ihre eigenen Sitzungen beenden. Nur der Benutzer, der eine Sitzung erstellt hat, kann ihre erste Verbindung (die des Eigentümers) herstellen; Admins können die ausstehende Sitzung eines anderen Benutzers nicht übernehmen und sehen laufende Sitzungen stattdessen über Shadow-Tokens an
- **Freigabe-Tokens**: Jede freigebbare Sitzung hat zwei Freigabe-URLs, eine nur zum Ansehen und eine mit Tastatur- und Maussteuerung, gültig bis zum Ende der Sitzung. Das reine Ansehen setzt guacd durch, indem es Eingaben eines Teilnehmers mit reiner Ansichtsberechtigung ignoriert

### Geteilte Sitzungen

Eine Sitzung läuft weiter, solange noch jemand mit ihr verbunden ist. Verlässt der Eigentümer sie, kann ein Teilnehmer, der über einen Freigabelink oder ein Shadow-Token beigetreten ist, weitermachen; daher wird auch alles aufgezeichnet, was ein Teilnehmer tut:

- Die Verbindung des Eigentümers wird wie bisher in `<session id>.guac` aufgezeichnet.
- Ein Teilnehmer mit Tastatur- und Maussteuerung (der Freigabelink zum gemeinsamen Steuern oder ein Shadow-Token) erhält eine eigene Aufzeichnung, `<session id>.<n>.guac`, die geschrieben wird, solange er verbunden ist, und in der Reihenfolge des Beitritts nummeriert ist. Sie beginnt mit dem ganzen Bildschirm, wie er beim Beitritt war, und lässt sich daher für sich allein abspielen. Ihre `.meta` nennt den Teilnehmer (`share link from <address>` oder `shadow by <admin> from <address>`), und die Liste der Aufzeichnungen gibt das als `joiner` zurück. Der Eigentümer bleibt der `user` der Aufzeichnung.
- Ein Teilnehmer nur zum Ansehen wird nicht separat aufgezeichnet: guacd ignoriert seine Eingaben, daher kann er die Sitzung nicht verändern.
- Die Zeile im Sitzungsverlauf bleibt offen, bis der letzte Teilnehmer gegangen ist, und zählt die Teilnehmer (siehe [Berichte](reports.md#session-history)).

Aufzeichnungen von Teilnehmern folgen denselben Einstellungen unter `[recording]` und derselben Rotation wie die des Eigentümers und werden nie wegrotiert, während sie geschrieben werden. **Max. aufzubewahrende Aufzeichnungen** eines Eintrags zählt Sitzungen, nicht Dateien: Die Teilnehmer-Aufzeichnungen einer Sitzung gehören zu der des Eigentümers, werden zusammen mit ihr gelöscht und verdrängen nie die Aufzeichnung des Eigentümers oder die anderer Sitzungen aus der Zählung (vor 1.17.4 zählte jede Teilnehmer-Datei, sodass bei einem Limit von 1 die Aufzeichnung des Eigentümers gelöscht wurde und ein Inhaber eines Freigabelinks, der sich wiederholt neu verband, die Aufzeichnungen anderer Sitzungen verdrängen konnte). Die Rotation pro Eintrag überspringt außerdem jede Sitzung, die noch geschrieben wird. Damit eine Sitzung ihren Eigentümer nicht überdauert, beenden Sie sie unter **Aktive Sitzungen** (oder mit `DELETE /api/sessions/:id`), was jeden Teilnehmer trennt.

## Steuerung der Zwischenablage

Kopieren aus der Zwischenablage (Server → Client) und Einfügen (Client → Server) können pro Verbindungseintrag unabhängig voneinander deaktiviert werden. Dafür werden die nativen guacd-Parameter `disable-copy` und `disable-paste` verwendet, die für alle Sitzungstypen funktionieren (SSH, RDP, VNC und Websitzungen im Browser).

Anwendungsfälle:
- **Kopieren deaktivieren**: verhindert, dass Benutzer Daten aus sensiblen Sitzungen herauskopieren (Schutz vor Datenabfluss)
- **Einfügen deaktivieren**: verhindert, dass Benutzer potenziell schädliche Inhalte in entfernte Sitzungen einfügen
- **Beides deaktivieren**: trennt die Zwischenablage vollständig zwischen lokalem Browser und entfernter Sitzung

## Härtung von Websitzungen

Seit 1.16 laufen Websitzungen standardmäßig in Containern. Jeder Browser-Container hat kein Netzwerk (sein einziger Weg nach außen ist rustguacs filternder Proxy, der die `allowed_domains` des Eintrags und `web_allowed_networks` auf jede Verbindung anwendet), läuft mit der UID des Benutzers `rustguac` ohne jegliche Capabilities, mit `no-new-privileges`, schreibgeschütztem Root-Dateisystem, Ressourcenlimits und einem seccomp-Profil, und wird mit seinem gesamten Inhalt entfernt, wenn die Sitzung endet (nach einer Trennung, sobald `[web] idle_timeout_mins` verstrichen ist, ohne dass sich derselbe Benutzer erneut mit demselben, unveränderten Eintrag verbunden hat). Siehe [Websitzungen: So funktioniert der Container-Modus](web-sessions.md#how-container-mode-works) und [Härtung der Container](web-sessions.md#container-hardening).

Das Starten von Containern erfordert Docker-Zugriff (die Gruppe `docker`), was auf dem rustguac-Rechner so gut wie root ist; rootless Podman als Benutzer `rustguac` vermeidet das. Siehe [Docker-Zugriff und Sicherheit](web-sessions.md#docker-access-and-security).

Der Rest dieses Abschnitts beschreibt den Host-Modus (`[web] default_mode = "host"` oder ein Eintrag, der auf diesem Host laufen soll), in dem Chromium auf Xvnc auf dem rustguac-Rechner läuft, mit diesen Schutzebenen:

### Verwaltete Chromium-Richtlinie

Unter `/etc/chromium/policies/managed/rustguac.json` wird eine verwaltete Richtlinie installiert, die die Fähigkeiten von Chromium einschränkt. **Diese Richtlinie gilt global**: Sie betrifft alle Chromium-Instanzen auf dem Rechner, nicht nur rustguac-Sitzungen. Installieren Sie rustguac nicht auf einem Rechner, auf dem Sie Chromium zum normalen Surfen verwenden möchten.

Angewendete Richtlinien:

| Richtlinie | Wert | Wirkung |
|--------|-------|--------|
| `AllowFileSelectionDialogs` | `false` | Sperrt Dialoge zum Öffnen/Speichern von Dateien (verhindert das Durchsuchen des Dateisystems) |
| `PasswordManagerEnabled` | `false` | Kein Angebot, Passwörter zu speichern (das Profil jeder Sitzung wird verworfen); Passwörter aus dem automatischen Ausfüllen werden weiterhin eingesetzt |
| `ImportSavedPasswords` | `false` | Sperrt die Oberfläche zum Passwortimport (die einen Dateibrowser öffnet) |
| `DeveloperToolsAvailability` | `0` | DevTools/CDP erlaubt (für Login-Skripte nötig). Benutzer können die DevTools-Oberfläche nicht öffnen: `chrome://*` steht in der URLBlocklist, und `--host-rules` halten jeden Browser im Host-Modus von den DevTools-Ports fern (siehe [Netzwerk-Allowlists](#network-allowlists-ssrf-protection)). |
| `CommandLineFlagSecurityWarningsEnabled` | `false` | Blendet die Chromium-Leiste „unsupported command-line flag“ aus, die `--host-rules` sonst in jeder Sitzung im Host-Modus anzeigen würde |
| `DownloadRestrictions` | `3` | Sperrt alle Downloads |
| `PrintingEnabled` | `false` | Deaktiviert das Drucken |
| `EditBookmarksEnabled` | `false` | Verhindert das Bearbeiten von Lesezeichen |
| `BrowserSignin` | `0` | Deaktiviert die Anmeldung im Browser |
| `SyncDisabled` | `true` | Deaktiviert Chrome Sync |
| `ExtensionInstallBlocklist` | `["*"]` | Sperrt jede Installation von Erweiterungen |
| `URLBlocklist` | `file://*`, `chrome://*` usw. | Sperrt gefährliche URL-Schemata |

### Domain-Allowlist pro Eintrag

Verbindungseinträge können eine Liste `allowed_domains` angeben. Ist sie gesetzt, kann Chromium nur diese Domains erreichen (plus localhost, abgesehen von den DevTools-Ports). Alle anderen Domains werden über das Chromium-Flag `--host-rules` gesperrt, das die DNS-Auflösung nicht zugelassener Hosts verhindert.

Subdomains sind automatisch eingeschlossen: Wenn Sie `example.com` hinzufügen, ist auch `*.example.com` erlaubt.

**Wichtig:** Das Feld `allowed_domains` schränkt ein, welche Domains der Browser erreichen kann. Das ist unabhängig von der serverseitigen CIDR-Allowlist `web_allowed_networks`, die steuert, zu welchen Zielhosts rustguac beim Erstellen von Sitzungen eine Verbindung aufbaut. Beide können gleichzeitig aktiv sein:

- `web_allowed_networks`: serverseitiger CIDR-Filter, der beim Erstellen der Sitzung angewendet wird (steuert, womit sich der rustguac-Server verbinden darf)
- `allowed_domains`: clientseitige DNS-Einschränkung, die zur Laufzeit in Chromium angewendet wird (steuert, welche Websites der Benutzer innerhalb der Browsersitzung aufrufen kann)

### Profilisolierung

Jede Websitzung erhält ein eigenes Chromium-Profilverzeichnis (UUID-basierter Pfad unter `/tmp/`). Das Profil wird vor dem Start neu angelegt und gelöscht, wenn die Sitzung endet, oder `[web] idle_timeout_mins` nach einer Trennung, wenn sich der Benutzer nicht erneut verbindet. In der Autofill-Datenbank gespeicherte Anmeldedaten existieren nur so lange.

### Sandbox

Chromium läuft mit seiner normalen, aktivierten Sandbox. Das Flag `--no-sandbox` wird nicht verwendet. Chromium isoliert seine Renderer in eigenen User-, PID- und Netzwerk-Namespaces und greift nur dort auf den SUID-Helfer `chrome-sandbox` zurück, wo es diese nicht anlegen kann. Wenn keins von beiden starten kann, verweigert Chromium den Start, und die Websitzung schlägt mit einer Fehlermeldung fehl, die die Ursache nennt; es läuft nie ohne Sandbox.

Unter Docker blockiert das Standard-seccomp-Profil diese Namespaces. Starten Sie den Container mit dem eng gefassten Profil aus `contrib/docker/seccomp-chromium.json` statt mit `seccomp=unconfined`; siehe [Websitzungen: Betrieb unter Docker](web-sessions.md#running-under-docker).

## Dateiberechtigungen

| Pfad | Modus | Eigentümer |
|------|------|-------|
| Laufwerksverzeichnisse | 0750 (rwxr-x---) | rustguac:rustguac |
| LUKS-Gerätedatei | 0600 (rw-------) | rustguac:rustguac |
| Aufzeichnungsdateien | 0640 (rw-r-----) | rustguac:rustguac |
| Aufzeichnungsverzeichnis | 0750 (rwxr-x---) | rustguac:rustguac |
| Privater TLS-Schlüssel | 0600 (rw-------) | rustguac:rustguac |

## Schutz vor SQL-Injection

Alle Datenbankabfragen verwenden parametrisierte Anweisungen über das Makro `params!` von rusqlite. In SQL-Abfragen wird keine Zeichenkettenverkettung verwendet.

## Schutz vor Path Traversal

Der Zugriff auf Aufzeichnungsdateien prüft Dateinamen, um Path Traversal zu verhindern (`/`, `\`, `..`). Die Vault-Verbindungen prüfen außerdem Eintrags- und Ordnernamen (nur alphanumerische Zeichen, Bindestriche, Unterstriche, Punkte; Länge 1-64).

## XSS-Schutz

Die Weboberfläche verwendet für vom Benutzer gelieferte Inhalte DOM-API-Methoden (`createElement`, `textContent`, `appendChild`) statt `innerHTML`. Zusammen mit dem CSP-Header verhindert das Cross-Site-Scripting.

## Begrenzung der Body-Größe

HTTP-Request-Bodys sind auf 64 KB begrenzt, um Angriffe durch Speichererschöpfung zu verhindern.

## Verbindungslimits

Eine Verbindung, die geöffnet wird und dann nichts sendet oder ihren Request-Kopf Byte für Byte sendet, wird nach `http_header_timeout_secs` (Standard 30) geschlossen. Dasselbe Limit gilt zwischen Anfragen auf einer per Keep-Alive offen gehaltenen HTTP/1.1-Verbindung, sodass auch eine untätige Verbindung nach dieser Zeit geschlossen wird; Browser und Proxys öffnen eine neue, wenn sie eine brauchen. Eine HTTP/2-Verbindung (über HTTPS oder h2c von einem Proxy) ohne laufende Anfrage wird nach derselben Zeit geschlossen; eine Anfrage gilt als laufend, bis ihre gesamte Antwort gesendet ist, sodass Long Polls und Downloads nicht abgebrochen werden, und eine Verbindung, die eine WebSocket-Sitzung trägt, bleibt offen. Ein Request-Body muss innerhalb von `http_body_timeout_secs` (Standard 60) nach seinem Request-Kopf vollständig ankommen; Bodys sind höchstens 256 KB groß, das reicht also für Leitungen bis hinunter zu etwa 4 KB/s. Downloads (Antwort-Bodys) haben kein Zeitlimit. Ist eine Verbindung einmal eine WebSocket-Sitzung, hat sie ihren Request-Kopf und -Body hinter sich, und keines dieser Limits gilt mehr. Über HTTPS hat der TLS-Handshake ein eigenes Limit von 10 Sekunden. Vor 1.17.4 hatte keiner der beiden Listener diese Limits, sodass jeder, der den Port erreichen konnte, Verbindungen offen halten konnte, indem er einen Request-Kopf nie abschloss, einen Request-Body tröpfchenweise sendete oder eine HTTP/2-Verbindung untätig ließ, bis rustguac keine Dateideskriptoren mehr hatte und keine neuen mehr annahm.

Jede Verbindung und der guacd-Stream jeder Sitzung ist ein Dateideskriptor. Beim Start hebt rustguac sein weiches Limit für offene Dateien auf das harte Limit an und protokolliert das Ergebnis (`Open file limit`). Die mitgelieferte systemd-Unit und `install.sh` setzen `LimitNOFILE=65536`. Unter Docker ist das harte Limit das, was der Daemon Containern gibt; setzen Sie es ausdrücklich mit `--ulimit nofile=65536:65536` (Compose: `ulimits: { nofile: 65536 }`).

Hinter einem Reverse-Proxy, der Upstream-Verbindungen wiederverwendet (nginx `keepalive` in einem `upstream`-Block, Verbindungswiederverwendung bei HAProxy), halten Sie die Leerlaufzeit des Proxys für Upstream-Verbindungen unter `http_header_timeout_secs`, sonst schickt der Proxy womöglich eine Anfrage über eine Verbindung, die rustguac gerade geschlossen hat.

## Unterstützung vertrauenswürdiger Proxys

Wenn `trusted_proxies` konfiguriert ist, ermittelt rustguac bei Verbindungen aus den CIDR-Bereichen vertrauenswürdiger Proxys die echte Client-IP aus dem Header `X-Forwarded-For`. Das stellt korrekte IP-Allowlists, Ratenbegrenzung und Audit-Protokollierung hinter Reverse-Proxys sicher.

Der Header wird von rechts gelesen, wobei Adressen übersprungen werden, die selbst vertrauenswürdige Proxys sind. Dem Eintrag ganz links wird nie allein vertraut, weil ein Proxy, der an einen eingehenden Header anhängt, alles weiterreicht, was der Client dort hineingeschrieben hat.

```toml
trusted_proxies = ["127.0.0.1/32"]
```

## Umgang mit Anmeldedaten

- **Vault-Anmeldedaten**: Verbindungseinträge werden serverseitig aus Vault gelesen. Verbindungspasswörter und private Schlüssel werden nie an den Browser gesendet.
- **Anmeldedaten für SSH-Tunnel**: Passwörter und private Schlüssel für Jump-Hosts werden zusammen mit dem Verbindungseintrag in Vault gespeichert. Sie werden beim Aufbau der Tunnelkette serverseitig gelesen und nie an den Browser gesendet. Bei Ad-hoc-Verbindungen werden die Anmeldedaten für Jump-Hosts in der Anfrage übergeben und existieren nur während des Tunnelaufbaus im Arbeitsspeicher.
- **API-Schlüssel**: Nur der SHA-256-Hash wird gespeichert. Der Klartextschlüssel wird einmal bei der Erstellung angezeigt und kann nicht wieder abgerufen werden.
- **Benutzer-API-Tokens**: dieselbe Speicherung als SHA-256-Hash wie bei Admin-API-Schlüsseln. Das Präfix `rgu_` ermöglicht Secret-Scanning. Der Klartext wird nur einmal bei der Erstellung angezeigt.
- **OIDC-Client-Secret**: kann über die Umgebungsvariable `OIDC_CLIENT_SECRET` statt über die Konfigurationsdatei übergeben werden.
- **LUKS-Verschlüsselungsschlüssel**: in Vault gespeichert und per stdin an cryptsetup übergeben (nie auf der Befehlszeile oder auf der Festplatte).
- **Kurzlebige SSH-Schlüssel**: Der private Schlüssel existiert nur während des guacd-Handshakes im Arbeitsspeicher. Er wird nie auf der Festplatte gespeichert oder von der API zurückgegeben.
