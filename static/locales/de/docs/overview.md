---
source_sha256: 907772b515909c08547f08e629c80c94ce0f1583816711e4fdbc0ce1185bf019
---

# Überblick

## Was ist rustguac?

rustguac ist ein schlanker Ersatz in Rust für die Java-Webanwendung von Apache Guacamole. Es bietet browserbasierten Fernzugriff auf SSH, RDP, VNC, Webbrowser-Sitzungen und VDI-Desktop-Container über [guacd](https://github.com/apache/guacamole-server), den Daemon für das Guacamole-Protokoll.

rustguac sitzt zwischen Webbrowsern und guacd und leitet das Guacamole-Protokoll über WebSockets weiter. Es verwaltet den Lebenszyklus von Sitzungen, die Authentifizierung, die Sitzungsaufzeichnung, die Orchestrierung von VDI-Containern und die Speicherung von Verbindungen in Vault.

Die Funktion Verbindungen (die zentrale Benutzeroberfläche) benötigt HashiCorp Vault oder OpenBao zur Speicherung der Anmeldedaten. Ohne eines davon bietet rustguac nur Ad-hoc-Verbindungen (**Mit Host verbinden** neben dem Suchfeld oder die API). Die Einrichtung, einschließlich des Hilfsskripts `contrib/vault-quickstart.sh`, beschreibt [Vault-/OpenBao-Verbindungen](integrations.md#vault--openbao-connections).

## Warum nicht Apache Guacamole?

Apache Guacamole ist eine ausgereifte, funktionsreiche Plattform. rustguac ist eine gezielt entwickelte Alternative für Organisationen, die Folgendes wollen:

- **Kein Java-Stack**: rustguac ist eine einzelne Rust-Binärdatei. Kein Tomcat, keine WAR-Dateien, kein JVM-Tuning.
- **Sicherheit von Anfang an**: CIDR-Allowlists, TLS überall, LUKS-verschlüsselte Dateiübertragung, Vault-Integration, Ratenbegrenzung, Audit-Protokollierung.
- **Einfachere Bereitstellung**: eine Binärdatei plus guacd. Installation mit einem einzigen Skript oder Docker-Image.
- **VDI-Desktops**: kurzlebige Docker-Container geben jedem Benutzer bei Bedarf einen isolierten Linux-Desktop. Keine VM-Infrastruktur erforderlich.
- **Verbindungen in Vault**: Verbindungs-Anmeldedaten werden in HashiCorp Vault / OpenBao KV v2 gespeichert. Anmeldedaten erreichen nie den Browser.
- **Zero-Trust-Integration**: funktioniert mit [Knocknoc](https://knocknoc.io) für identitätsbasierte Netzwerkzugriffskontrolle auf HAProxy-Ebene.

## Gemeinsamkeiten mit Apache Guacamole

rustguac und Apache Guacamole haben dieselbe Grundlage:

- **guacd**: Beide verwenden guacd aus [guacamole-server](https://github.com/apache/guacamole-server) für die Protokollübersetzung. Es ist derselbe praxiserprobte C-Daemon.
- **Guacamole-Protokoll**: Das Übertragungsprotokoll zwischen Webanwendung und guacd ist identisch. rustguac verwendet dasselbe Instruktionsformat, dieselbe JavaScript-Clientbibliothek (`guac-common-js`) und dieselbe WebSocket-Rahmung.
- **Sitzungsaufzeichnung**: Aufzeichnungen liegen im Standardformat von Guacamole vor und können mit dem mitgelieferten Player abgespielt werden.
- **Unterstützung für SSH/RDP/VNC**: dieselben Protokoll-Backends, die guacd bereitstellt. rustguac ergänzt Sitzungstypen für Webbrowser und VDI-Container.

## Wichtige Unterschiede zu Apache Guacamole

| Funktion | Apache Guacamole | rustguac |
|---------|-----------------|----------|
| **Laufzeitumgebung** | Java (Tomcat + Guice + Jersey) | Rust (einzelne Binärdatei) |
| **Datenbank** | MySQL/PostgreSQL | SQLite (eingebettet) |
| **Speicherung der Anmeldedaten** | Datenbanktabellen | Vault KV v2 (nur serverseitig) |
| **Authentifizierung** | LDAP, RADIUS, TOTP, SAML, Datenbank | OIDC SSO + API-Schlüssel |
| **Websitzungen** | Nicht unterstützt | Chromium oder Firefox in einem Container pro Sitzung oder auf dem Host |
| **Kurzlebige SSH-Schlüssel** | Nicht unterstützt | Ed25519-Schlüsselpaar pro Sitzung |
| **Verschlüsselung der Dateiübertragung** | Nicht unterstützt | LUKS + Schlüsselverwaltung in Vault |
| **Mehrstufige SSH-Tunnel** | Nicht unterstützt | Mehrere SSH-Bastion-Hops verketten, um isolierte Ziele zu erreichen |
| **Netzwerk-Allowlists** | Nicht unterstützt | CIDR-Allowlists pro Protokoll |
| **Ratenbegrenzung** | Nicht eingebaut | Pro IP, pro Endpunkt (tower_governor) |
| **Reverse-Proxy-Integration** | Generisch | Beispiele für HAProxy + Knocknoc |
| **Sitzungsfreigabe** | Verbindungsfreigabe | Freigabelinks (nur ansehen oder gemeinsam steuern) |
| **Steuerung der Zwischenablage** | Nicht pro Verbindung | Kopieren/Einfügen pro Eintrag abschaltbar |
| **Automatisches Ausfüllen in Websitzungen** | Nicht unterstützt | Natives automatisches Ausfüllen in Chromium aus Anmeldedaten in Vault |
| **Domain-Allowlist für Websitzungen** | Nicht unterstützt | Domain-Beschränkung pro Eintrag über --host-rules |
| **VDI-Container** | Nicht unterstützt | Kurzlebige Docker-Desktop-Container pro Benutzer |

## Architektur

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

Für SSH-, RDP-, VNC- und Webbrowser-Sitzungen kann eine optionale mehrstufige SSH-Tunnelkette die Verbindung über einen oder mehrere Bastion-Hosts leiten. VDI-Sitzungen verbinden sich mit lokalen Docker-Containern und verwenden keine Tunnel.

```
Browser -> rustguac -> SSH tunnel (hop 1) -> SSH tunnel (hop 2) -> ... -> guacd -> target
```

Beide Verbindungen sind standardmäßig verschlüsselt: HTTPS zwischen Browsern und rustguac, TLS zwischen rustguac und guacd.

## Sitzungstypen

### SSH

Verbindet guacd direkt mit einem SSH-Zielserver. Unterstützt Authentifizierung per Passwort, privatem Schlüssel und kurzlebigem Schlüsselpaar. Die Terminaldarstellung übernimmt das SSH-Plugin von guacd mit dem Terminaltyp `xterm-256color`.

Dateiübertragung per SFTP ist direkt zwischen dem Browser und dem SSH-Zielserver verfügbar (es werden keine Dateien auf dem rustguac-Server gespeichert).

Unterstützt optionale [mehrstufige SSH-Tunnelketten](#ssh-tunnel--jump-hosts), um Ziele über Bastion-Hosts zu erreichen.

Der **Befehl** (`ssh_command`) eines Eintrags führt ein Programm statt der Login-Shell aus, und die Sitzung endet, wenn es sich beendet. Zum Beispiel Datenbankzugriff ohne Datenbankprotokoll: ein SSH-Eintrag zu einem Bastion-Host, auf dem die Clients installiert sind, mit dem Befehl `psql -h db.internal -U alice appdb` (oder `mysql`, `sqlcmd`, `mongosh`, `sqlplus`). Die SSH-Anmeldung kommt wie üblich aus Vault; das Datenbankpasswort wird an der Eingabeaufforderung des Clients eingegeben oder vom Bastion-Host gelesen (`~/.pgpass`, `~/.my.cnf`), nie in den Befehl geschrieben, den jeder sehen kann, der den Eintrag sieht. Bei eingeschalteter Aufzeichnung des Terminalprotokolls wird die gesamte Sitzung aufgezeichnet. Der eigene Shell-Escape eines Clients (`\!` in `psql`) erreicht weiterhin die Shell des Bastion-Hosts; wenn das wichtig ist, schränken Sie das Konto auf dem Bastion-Host ein (zum Beispiel mit `ForceCommand` in `sshd_config`).

### RDP

Verbindet guacd mit einem RDP-Zielserver. Unterstützt Benutzername/Passwort, Domäne und verschiedene RDP-Einstellungen (Sicherheitsmodus, Ignorieren von Zertifikaten, Größenanpassung der Anzeige). Die Laufwerksumleitung ermöglicht Dateiübertragung über ein Verzeichnis pro Sitzung auf dem rustguac-Server. Die optionale Druckerumleitung sendet entfernte Druckaufträge standardmäßig als PDF-Download an den Browser. Setzen Sie `rdp.printing_method = "trigger_print"`, um den lokalen Druckdialog des Browsers zu öffnen, ohne das PDF anzuzeigen. Sie verwendet ein eigenes RDP-Gerät, benötigt keine Dateiübertragung über das Laufwerk und erfordert Ghostscript auf dem guacd-Host. Ein Administrator muss `rdp.allow_printing` aktivieren.

Unterstützt optionale [mehrstufige SSH-Tunnelketten](#ssh-tunnel--jump-hosts) und [Kerberos-NLA-Authentifizierung](integrations.md#rdp-kerberos-nla-authentication).

**Mit der Konsolensitzung verbinden** bei einem RDP-Eintrag verbindet mit der Konsolensitzung (Admin-Sitzung) des Servers, wie `mstsc /admin`, wodurch auch der Lastausgleich des RD Connection Broker umgangen wird.

#### Tastaturlayout

RDP sendet Tastenpositionen, keine Zeichen, daher übersetzt guacd Ihre Eingaben in die Tastenpositionen des Tastaturlayouts des entfernten Desktops und muss dieses Layout kennen. Bleibt es bei der US-Voreinstellung, vertauscht ein für Schweizerdeutsch eingerichteter Desktop Y und Z und verliert seine Umlaute. Es gibt zwei Stellen, an denen es eingestellt werden kann:

- **An der Verbindung:** **Tastaturlayout** in den RDP-Einstellungen des Eintrags, für eine Verbindung, die alle mit derselben Tastatur nutzen.
- **Für sich selbst:** **Einstellungen > Mein Tastaturlayout** auf der Seite Verbindungen, wenn die Desktops, die Sie nutzen, auf dasselbe Layout wie Ihre Tastatur eingestellt sind. Es wird in diesem Browser gespeichert und für jede RDP-Verbindung verwendet, die auf „Serverstandard“ steht, sowie für VDI-Desktops.

Ein an der Verbindung eingestelltes Layout hat Vorrang. Ist keines eingestellt, verwendet guacd US-Englisch.

### VNC

Verbindet guacd mit einem VNC-Zielserver. Unterstützt passwortbasierte Authentifizierung sowie Benutzername + Passwort für Server, die das verlangen (VeNCrypt, RealVNC, macOS-Bildschirmfreigabe). Nützlich für den Zugriff auf vorhandene VNC-Server im Netzwerk (z. B. KVM-/IPMI-Konsolen, entfernte Desktops, Anzeigen virtueller Maschinen).

Unterstützt optionale [mehrstufige SSH-Tunnelketten](#ssh-tunnel--jump-hosts), um VNC-Ziele über Bastion-Hosts zu erreichen.

**Bildschirmgröße.** Standardmäßig behält der entfernte Bildschirm seine eigene Größe und wird an das Browserfenster angepasst skaliert. Aktivieren Sie **Remote-Desktop an die Fenstergröße anpassen** nur für Server mit eigenem virtuellem Bildschirm (TigerVNC, Xvnc). Eine physische Konsole (UltraVNC, RealVNC, x11vnc) kann ihre Größe nicht ändern, und eine entsprechende Anforderung bringt die Sitzung zum Stillstand.

Ein entfernter Bildschirm, der viel größer als das Fenster ist, etwa zwei Monitore, die von einem Laptop aus betrachtet werden, ist skaliert schwer zu lesen. Im Bereich **Steuerung** der Sitzung wechselt **Ansicht** zwischen **An Fenster anpassen** und **Originalgröße, mit Bildlaufleisten**, was ihn in 100 % anzeigt und scrollt. Die Auswahl wird in diesem Browser gespeichert und gilt für jeden Sitzungstyp.

**Zwischenablage.** UTF-8-Text (auch Kyrillisch und andere nicht-lateinische Schriften) wird automatisch in beide Richtungen übertragen, wenn der VNC-Server die RFB-Erweiterung Extended Clipboard (`0xC0A1E5CE`) unterstützt, etwa UltraVNC, TigerVNC, ein lokaler `Xvnc` und QEMU mit `qemu-vdagent`. Server ohne Extended Clipboard verwenden weiterhin die klassische Zwischenablage mit `ISO8859-1`.

#### VNC-Netzwerkvoreinstellungen

**Netzwerk** bei einer VNC-Verbindung legt fest, wie der Server den Bildschirm für rustguac kodiert, ähnlich den Schnelloptionen von UltraVNC Viewer:

| Voreinstellung | Kodierungen (in Reihenfolge) | Kompression | JPEG-Qualität | Farbe |
|---|---|---|---|---|
| Automatisch (Standard) | ausgehandelt | Standard | Standard | wie eingestellt |
| LAN | Ultra, ZRLE, Hextile, CopyRect, Raw | 1 | 9 | wie eingestellt |
| WAN | Tight, ZRLE, CopyRect | 6 | 6 | wie eingestellt |
| Langsame Verbindung | Tight, CopyRect | 9 | 3 | 16 Bit, sofern nicht eingestellt |

Das betrifft die Verbindung zwischen dem VNC-Server und rustguac. Das Bild, das rustguac an den Browser weitersendet, wird separat komprimiert, daher hilft eine Voreinstellung am meisten, wenn der VNC-Server weit von rustguac entfernt ist.

**Authentifizierung.** Folgendes funktioniert: VNC-Passwort, VeNCrypt (einschließlich Benutzername und Passwort über TLS, z. B. TigerVNC mit PAM), macOS-Bildschirmfreigabe und die Windows-Anmeldung von UltraVNC (MS-Logon II, „New MS-Logon“), die Active-Directory-Konten erlaubt. Folgendes funktioniert nicht: die RSA-AES-Verschlüsselung von RealVNC oder UltraVNC (Sicherheitstypen 5, 6, 129, 130), die Verschlüsselungs-Plugins von UltraVNC und MS-Logon III. Ein Server, der nur diese anbietet, scheitert mit „Unknown authentication scheme“. MS-Logon II schützt das Passwort nur schwach und verschlüsselt die Sitzung nicht, verwenden Sie es daher in einem vertrauenswürdigen Netzwerk oder über einen Jump-Host.

### SPICE und Proxmox VE

SPICE-Sitzungen verbinden das SPICE-Plugin von guacd mit einem SPICE-Server, etwa der Konsole einer libvirt-/QEMU-VM, mit optionalem TLS, CA-Prüfung, Festlegung des Zertifikatsinhabers (Subject) und einem SPICE-Proxy. Proxmox-VE-Konsolensitzungen öffnen die Konsole einer Proxmox-VE-VM: Beim Verbinden holt rustguac ein einmaliges SPICE-Ticket von der Proxmox-API, sodass nur das API-Token gespeichert wird.

Beide unterstützen optionale [mehrstufige SSH-Tunnelketten](#ssh-tunnel--jump-hosts). Felder des Eintrags, das API-Token, TLS und Fehlersuche beschreibt [SPICE- und Proxmox-VE-Sitzungen](spice-and-proxmox.md).

### Webbrowser

Startet eine Headless-Xvnc-Anzeige und Chromium im Kioskmodus und verbindet guacd dann per VNC mit der lokalen Anzeige. Der Benutzer sieht eine vollständige Browsersitzung in seinem eigenen Browser. Jede Sitzung erhält ein isoliertes Chromium-Profilverzeichnis.

Websitzungen unterstützen natives automatisches Ausfüllen, Domain-Allowlists pro Eintrag, Anmeldeskripte (CDP-basierte Automatisierung), Steuerung der Zwischenablage und Sicherheitshärtung von Chromium. Die vollständige Anleitung mit Beispielen finden Sie unter [Webbrowser-Sitzungen](web-sessions.md).

Unterstützt optionale [mehrstufige SSH-Tunnelketten](#ssh-tunnel--jump-hosts), um Webziele über Bastion-Hosts zu erreichen.

### VDI (Docker-Container)

Startet einen kurzlebigen Docker-Container mit xrdp und einem Linux-Desktop und verbindet guacd dann per RDP mit dem Container. Jeder Benutzer erhält pro Eintrag einen eigenen Container namens `rustguac-vdi-{username}-{entry}_{hash}`, wobei `{username}` ein für ihn eindeutiger VDI-Kontoname ist. Container bleiben nach dem Trennen für eine erneute Verbindung bestehen und werden nach einer Leerlaufzeit automatisch aufgeräumt.

VDI-Sitzungen unterstützen persistente Home-Verzeichnisse, Ressourcenlimits und Leerlaufzeiten pro Eintrag, Vorschaubilder von Sitzungen und Vorschauen aktiver Sitzungen in Verbindungen. Konfiguration und Anforderungen an Images beschreibt [VDI-Desktop-Container](vdi.md).

## Auf der Seite Verbindungen

- **Favoriten:** Der Stern neben einem Eintrag fügt ihn zu **Favoriten** oben auf der Seite hinzu, aus jedem Ordner, sodass die Verbindungen, die Sie am häufigsten nutzen, einen Klick entfernt sind. Favoriten gehören Ihnen und begleiten Sie zwischen Browsern. Einer, den Sie nicht mehr öffnen können (verschoben, umbenannt, gelöscht oder nicht mehr für Sie freigegeben), wird nicht angezeigt.
- **Aktive Sitzungen:** eine Schaltfläche mit der Anzahl Ihrer laufenden Sitzungen. Sie öffnet einen Bereich über der Seite, um ihnen erneut beizutreten, sie freizugeben oder zu beenden. **Alle beenden** beendet jede von ihnen nach einer einzigen Bestätigung; ruhende VDI-Desktops laufen weiter.

## SSH-Tunnel / Jump-Hosts

SSH-, RDP-, VNC-, SPICE-, Proxmox-VE- und Webbrowser-Sitzungen können über mehrstufige SSH-Tunnelketten durch einen oder mehrere SSH-Bastion-Hosts geleitet werden. Das ist nützlich, wenn Zielmaschinen vom rustguac-Server aus nicht direkt erreichbar sind. VDI-Sitzungen unterstützen keine Tunnel (Container laufen lokal).

Jeder Hop in der Kette baut eine SSH-Verbindung auf und richtet eine lokale TCP-Portweiterleitung (`direct-tcpip`) ein. Die Hops werden nacheinander verkettet: Jeder Hop verbindet sich über den lokalen Listener des vorherigen Hops. Der letzte Hop leitet zum eigentlichen Ziel weiter (z. B. einem RDP-Server auf Port 3389).

```
You -> bastion-1:22 -> bastion-2:22 -> target:3389 RDP
```

Jump-Hosts können konfiguriert werden:
- **Pro Eintrag in Verbindungen**: Admins konfigurieren die Tunnelkette im Eintragseditor
- **Pro Ad-hoc-Verbindung**: Poweruser fügen Jump-Hosts in **Mit Host verbinden** hinzu (neben dem Suchfeld auf jeder Seite)

Jeder Hop unterstützt eigene Anmeldedaten (Benutzername + Passwort oder privater Schlüssel). Anmeldedaten von Jump-Hosts werden in Vault zusammen mit dem Eintrag in Verbindungen gespeichert und nie an den Browser gesendet.

## Ports

| Port | Dienst |
|------|---------|
| 443 | rustguac HTTPS (Standard mit TLS) |
| 8089 | rustguac HTTP (wenn TLS deaktiviert ist) |
| 4822 | guacd (TLS, nur Loopback) |
| 6000-6099 | Xvnc-Anzeigen (`:100`-`:199`, intern, auf `127.0.0.2`) |

## Projektstruktur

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

## Dokumentation

### Erste Schritte
- [Bereitstellungsanleitung](deployment-guide.md) -- Schritt-für-Schritt-Einrichtung für den Produktivbetrieb (hier beginnen)
- [Installation](installation.md) -- alle Installationsoptionen (Debian, Docker, Bare-Metal, Entwicklung, RPM aus dem Quellcode)
- [Konfiguration](configuration.md) -- vollständige Referenz zu config.toml

### Funktionen
- [Rollen und Zugriffssteuerung](roles-and-access-control.md) -- vierstufige Rollenhierarchie, OIDC-Gruppen, API-Tokens für Benutzer
- [Webbrowser-Sitzungen](web-sessions.md) -- automatisches Ausfüllen, Domain-Allowlists, Anmeldeskripte
- [SPICE- und Proxmox-VE-Sitzungen](spice-and-proxmox.md) -- SPICE-Anzeigen, Proxmox-VE-Konsolen, API-Tokens, TLS, Fehlersuche
- [Anmeldedaten-Variablen](credential-variables.md) -- gemeinsame Anmeldedaten für mehrere Einträge
- [Berichte](reports.md) -- Sitzungsauswertungen, Verlauf, CSV-Export
- [RDP-Videoleistung](rdp-video-performance.md) -- H.264-Durchreichung, GFX-Pipeline, Optimierung von xrdp/Windows
- [VDI-Desktop-Container](vdi.md) -- kurzlebige Docker-Desktops, Anforderungen an Images, persistente Home-Verzeichnisse

### Integrationen
- [Integrationen](integrations.md) -- OIDC, Vault, SSH-Tunnel, Kerberos, HAProxy, Knocknoc, Laufwerk/LUKS
- [NetBox](netbox.md) -- Synchronisierung von Verbindungen über benutzerdefinierte Felder und Webhooks
- [Migration von Apache Guacamole](migration.md) -- von MySQL/MariaDB zu Vault

### Referenz
- [Sicherheit](security.md) -- TLS, Netzwerk-Allowlists, Header, Audit-Protokollierung, Härtung
- [API-Referenz](api.md) -- vollständige Dokumentation der REST-API
