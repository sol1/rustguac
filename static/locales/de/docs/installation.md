---
source_sha256: 71d16e20a5a8b602a2bbbaee280832656765e761d1cece5b003ec12da3fcd491
---

# Installation

> **Zielplattform**: rustguac wird für **Debian 13
> (Trixie)** gebaut und darauf getestet. Das vorgefertigte `.deb`-Paket und das Skript `install.sh`
> setzen beide FreeRDP 3.15+ voraus (`freerdp3-dev` von Debian 13). Auf anderen Linux-Distributionen
> ist das Docker-Image (Option C) der empfohlene Weg,
> da es das FreeRDP-ABI-Problem vollständig umgeht. Siehe
> [Andere Linux-Distributionen](#other-linux-distributions) weiter unten.

## Option A: Debian-Paket (empfohlen)

Vorgefertigte `.deb`-Pakete für Debian 13 (Trixie) und kompatible Distributionen stehen auf der [Release-Seite](https://github.com/sol1/rustguac/releases) zur Verfügung.

```bash
sudo apt install ./rustguac_*.deb
```

Mit `apt install` (nicht `dpkg -i`) werden alle Laufzeitabhängigkeiten automatisch aufgelöst.

Das Paket installiert nach `/opt/rustguac` und legt systemd-Dienste für guacd und rustguac an.

### Nach der Installation

1. **Einen Admin-API-Schlüssel erstellen:**

```bash
/opt/rustguac/bin/rustguac --config /opt/rustguac/config.toml add-admin --name admin
```

Speichern Sie den ausgegebenen API-Schlüssel: Er wird nur einmal angezeigt.

2. **Konfigurieren**: Bearbeiten Sie `/opt/rustguac/config.toml` nach Bedarf (siehe [Konfiguration](configuration.md)).

3. **Die Dienste starten:**

```bash
sudo systemctl enable --now rustguac
```

Damit werden sowohl `rustguac-guacd` (der Protokoll-Daemon) als auch `rustguac` (der Web-Proxy) gestartet.

4. **(Für die Verbindungen erforderlich) Vault oder OpenBao einrichten:**

Die Verbindungsseite ist die zentrale Funktion von rustguac für Benutzer. Sie speichert SSH-, RDP-, VNC-, Websitzungs- und VDI-Einträge in [HashiCorp Vault](https://www.vaultproject.io/) oder [OpenBao](https://openbao.org/) KV v2, Anmeldedaten erreichen nie den Browser. **Ohne eines dieser Systeme ist die Verbindungsoberfläche nicht verfügbar**, und Benutzer können nur Ad-hoc-Verbindungen öffnen (**Mit Host verbinden**, neben dem Suchfeld auf jeder Seite) oder die API verwenden.

Für eine Installation auf einem einzelnen Host ist das mitgelieferte Quickstart-Hilfsskript der schnellste Weg. Es erkennt vault oder bao automatisch und richtet alles ein:

```bash
# Gegen ein vorhandenes Vault oder OpenBao:
export VAULT_ADDR=https://vault.example.com:8200
export VAULT_TOKEN=hvs.xxxxxxxx
./contrib/vault-quickstart.sh

# Oder Vault lokal auf diesem Rechner mit Auto-Unseal von der Festplatte installieren:
sudo ./contrib/vault-quickstart.sh --local
```

Siehe [Vault-/OpenBao-Verbindungen](integrations.md#vault--openbao-connections) für die manuelle Anleitung, mTLS, Einrichtung mit mehreren Instanzen und den Sicherheitshinweis zum Modus `--local`.

5. **(Optional) Verschlüsselten Laufwerksspeicher einrichten:**

```bash
sudo /opt/rustguac/bin/drive-setup.sh
```

Einzelheiten unter [Laufwerk / Dateiübertragung](integrations.md#drive--file-transfer--luks-encryption).

6. **(Optional) VDI-Desktop-Container aktivieren:**

Wenn Sie VDI-Sitzungen (kurzlebige Docker-Desktop-Container) verwenden möchten, installieren Sie Docker und gewähren Sie rustguac Zugriff:

```bash
# Docker installieren (falls noch nicht installiert)
curl -fsSL https://get.docker.com | sh

# rustguac die Verwaltung von Containern erlauben
sudo usermod -aG docker rustguac
sudo systemctl restart rustguac
```

Fügen Sie dann Ihrer Konfiguration einen Abschnitt `[vdi]` hinzu, die vollständige Einrichtung beschreibt [VDI-Desktop-Container](vdi.md).

## Option B: Installationsskript für Bare Metal

Auf frischen Debian-13-Systemen baut das Installationsskript alles aus dem Quellcode:

```bash
sudo ./install.sh
```

Es führt die folgenden Schritte aus:

1. Installiert Systempakete (Build-Werkzeuge, Xvnc, Chromium, cryptsetup usw.)
2. Installiert die Rust-Toolchain (falls nicht vorhanden)
3. Klont guacd aus dem Quellcode von [guacamole-server](https://github.com/apache/guacamole-server), wendet die Patches automatisch an und baut es
4. Baut rustguac mit `cargo build --release`
5. Legt den Systembenutzer `rustguac` an (Home: `/home/rustguac`)
6. Erzeugt ein selbstsigniertes TLS-Zertifikat
7. Installiert Binärdateien, statische Dateien und Konfiguration nach `/opt/rustguac`
8. Richtet die systemd-Dienste ein

### Installationsoptionen

| Option | Beschreibung |
|------|-------------|
| `--no-tls` | Erzeugung des TLS-Zertifikats überspringen, auf HTTP-Port 8089 lauschen |
| `--hostname=FQDN` | Hostname für das TLS-Zertifikat (Standard: Hostname des Systems) |
| `--deps-only` | Nur Systempakete installieren, dann beenden |
| `--no-deps` | Installation der apt-Pakete überspringen |

### Installierte Verzeichnisstruktur

```
/opt/rustguac/
  bin/rustguac           # Haupt-Binärdatei
  bin/drive-setup.sh     # Einrichtungsskript für das LUKS-Laufwerk
  sbin/guacd             # Guacamole-Protokoll-Daemon
  lib/                   # Shared Libraries von guacd
  static/                # Dateien der Weboberfläche
  tls/                   # TLS-Zertifikate
  data/                  # SQLite-Datenbank
  recordings/            # Sitzungsaufzeichnungen
  config.toml            # Konfigurationsdatei
  env                    # Umgebungsvariablen (VAULT_SECRET_ID usw.)
```

### Systemd-Dienste

| Dienst | Beschreibung |
|---------|-------------|
| `rustguac-guacd` | guacd-Protokoll-Daemon (TLS, nur Loopback) |
| `rustguac` | rustguac-Web-Proxy (hängt von guacd ab) |

Beide Dienste laufen als Benutzer `rustguac` und werden bei einem Fehler neu gestartet.

Der Dienst `rustguac` lädt Umgebungsvariablen aus `/opt/rustguac/env` über die systemd-Direktive `EnvironmentFile`. Verwenden Sie sie für Geheimnisse wie `VAULT_SECRET_ID` und `OIDC_CLIENT_SECRET`.

## Option C: Docker

Vorgefertigte Images stehen auf [Docker Hub](https://hub.docker.com/r/sol1/rustguac) zur Verfügung:

```bash
docker pull sol1/rustguac:latest
# Websitzungen starten pro Sitzung einen Browser-Container über das Docker des Hosts.
# Das Sitzungsverzeichnis muss auf dem Host existieren und dem rustguac-Benutzer des Images gehören:
sudo install -d -m 0700 -o $(docker run --rm --entrypoint id sol1/rustguac:latest -u rustguac) /run/rustguac/web
docker run -d --name rustguac -p 8089:8089 \
  -v /var/run/docker.sock:/var/run/docker.sock \
  --group-add $(getent group docker | cut -d: -f3) \
  -v /run/rustguac/web:/run/rustguac/web \
  --ulimit nofile=65536:65536 \
  sol1/rustguac:latest
```

`--ulimit` gibt rustguac Spielraum für viele Verbindungen; siehe [Verbindungslimits](security.md#connection-limits).

Dasselbe Image liegt (ab 1.14.5) auch in der GitHub Container Registry als `ghcr.io/sol1/rustguac`, falls Sie lieber von dort ziehen.

**Websitzungen** führen seit 1.16 jeden Browser in einem eigenen Container aus, der über das Docker des Hosts gestartet wird: Daher der Socket, `--group-add` (damit der Benutzer `rustguac` des Images ihn verwenden kann) und das Sitzungsverzeichnis, das innen und außen unter demselben Pfad liegen muss, weil der Docker-Daemon ihn auf dem Host auflöst. `/run` wird beim Booten geleert, legen Sie das Verzeichnis daher dann neu an, zum Beispiel mit einer `tmpfiles.d`-Zeile (`d /run/rustguac/web 0700 <uid> <uid> -`, die uid aus `docker run --rm --entrypoint id sol1/rustguac:latest -u rustguac`). Der Socket gibt rustguac die Kontrolle über das Docker des Hosts, was dort so gut wie root ist; VDI benötigt dasselbe. SSH, RDP, VNC und SPICE brauchen nichts davon: Lassen Sie die drei Zeilen weg, wenn Sie weder Websitzungen noch VDI verwenden.

Um Chromium stattdessen im rustguac-Container auszuführen (Host-Modus, wie vor 1.16): Setzen Sie `[web] default_mode = "host"` in Ihrer `config.toml` (siehe [Konfiguration anpassen](#customizing-the-configuration)) und starten Sie anstelle der Socket-Zeilen mit dem im Image mitgelieferten seccomp-Profil:

```bash
docker run --rm --entrypoint cat sol1/rustguac:latest /opt/rustguac/seccomp-chromium.json > seccomp-chromium.json
docker run -d --name rustguac -p 8089:8089 --security-opt seccomp=seccomp-chromium.json \
  -v ./config.toml:/opt/rustguac/config.toml sol1/rustguac:latest
```

Das Profil ermöglicht den Start der Sandbox von Chromium; das Standardprofil von Docker blockiert die Namespaces, die sie verwendet. Was es erlaubt und welche Alternativen es gibt, steht unter [Websitzungen: Betrieb unter Docker](web-sessions.md#running-under-docker).

Um stattdessen aus dem Quellcode zu bauen, führen Sie `docker build -t rustguac .` aus und verwenden oben `rustguac` als Image-Namen.

Das Docker-Image:
- Verwendet einen mehrstufigen Build (Laufzeitumgebung Debian 13 trixie-slim)
- Baut guacd aus dem Quellcode mit angewendeten Patches
- Erzeugt beim ersten Start für jeden Container ein selbstsigniertes TLS-Zertifikat (siehe [TLS-Zertifikat](#tls-certificate))
- Aktiviert standardmäßig TLS zwischen rustguac und guacd
- Liefert HTTPS auf Port 8089 mit diesem Zertifikat aus (oder Sie stellen einen Reverse Proxy davor)
- Läuft als unprivilegierter Benutzer `rustguac`
- Startet Browser-Container für Websitzungen über den Docker-Socket des Hosts, wenn dieser eingebunden ist (Container-Modus, der Standard)
- Enthält Chromium und das seccomp-Profil für Websitzungen im Host-Modus unter `/opt/rustguac/seccomp-chromium.json`

### TLS-Zertifikat

Das Image enthält keinen TLS-Schlüssel. Beim ersten Start erzeugt ein Container, der unter `/opt/rustguac/tls` kein Schlüsselpaar hat, dort sein eigenes selbstsigniertes `cert.pem` und `key.pem`, die für HTTPS der Weboberfläche und die Verbindung zu guacd verwendet werden.

Dieses Paar liegt im Container, übersteht also Neustarts, aber kein `docker rm`: Ein neu erstellter Container erhält ein neues Zertifikat, und Browser warnen erneut davor. Um es zu behalten, legen Sie ein Volume auf `/opt/rustguac/tls` (wie im Compose-Beispiel unten). Um Ihr eigenes Zertifikat zu verwenden, binden Sie stattdessen dort ein Verzeichnis mit `cert.pem` und `key.pem` ein (schreibgeschützt ist in Ordnung). Ist das Verzeichnis leer und nicht beschreibbar, beendet sich der Container mit einem Fehler, statt ohne TLS zu laufen.

**Images vor 1.14.4** enthielten einen beim Build erzeugten Schlüssel, der in jedem Container eines Images gleich und für jeden lesbar war, der das Image ziehen kann ([GHSA-j4r4-h9h8-fj4v](https://github.com/sol1/rustguac/security/advisories/GHSA-j4r4-h9h8-fj4v)). Wenn Sie damit HTTPS ausgeliefert haben, ersetzen Sie ihn und vertrauen Sie dem alten Zertifikat nicht mehr. Ein ab 1.14.4 neu erstellter Container erzeugt selbst ein neues Paar, aber ein Volume auf `/opt/rustguac/tls` behält den alten Schlüssel (der Container warnt beim Start, dass `key.pem` für andere Benutzer lesbar ist): Löschen Sie `cert.pem` und `key.pem` darin und starten Sie neu.

### Einrichtung des API-Schlüssels

Beim ersten Start (wenn noch keine Datenbank existiert) erzeugt der Container automatisch einen Admin-API-Schlüssel und gibt ihn im Log aus:

```bash
docker logs rustguac
```

Speichern Sie den ausgegebenen Schlüssel: Er wird nur einmal angezeigt. Um später weitere Schlüssel zu erzeugen:

```bash
docker exec rustguac /opt/rustguac/bin/rustguac \
    --config /opt/rustguac/config.toml add-admin --name my-admin
```

### Konfiguration anpassen

Damit Konfigurationsänderungen Neustarts des Containers überdauern, binden Sie eine lokale `config.toml` per Bind-Mount in den Container ein:

1. **Kopieren Sie die Standardkonfiguration** aus dem Image:

```bash
docker run --rm --entrypoint cat sol1/rustguac:latest /opt/rustguac/config.toml.default > config.toml
```

2. **Bearbeiten** Sie `config.toml` nach Bedarf (siehe [Konfiguration](configuration.md)):

```toml
# Beispiel: SSH in private Netze erlauben
ssh_allowed_networks = ["127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
```

3. **Binden Sie sie ein**, in Ihrer Docker-Compose-Datei oder im Befehl `docker run` (siehe unten).

Wenn keine Konfigurationsdatei eingebunden ist, verwendet der Container beim ersten Start eine eingebaute Standardkonfiguration.

### Docker-Compose-Beispiel

```yaml
services:
  rustguac:
    image: sol1/rustguac:latest
    ports:
      - "8089:8089"
    # Websitzungen und VDI starten Container über das Docker des Hosts (siehe
    # Option C oben). Die Gruppe ist die ID der docker-Gruppe des Hosts:
    #   getent group docker | cut -d: -f3
    group_add:
      - "999"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /run/rustguac/web:/run/rustguac/web
      - ./config.toml:/opt/rustguac/config.toml
      - rustguac-data:/opt/rustguac/data
      - rustguac-recordings:/opt/rustguac/recordings
      # Behält das TLS-Paar des Containers bei Neuerstellung; oder eigenes einbinden
      - rustguac-tls:/opt/rustguac/tls
    environment:
      - RUST_LOG=info

volumes:
  rustguac-data:
  rustguac-recordings:
  rustguac-tls:
```

## Option D: RPM-Paket (aus dem Quellcode bauen)

Vorgefertigte RPM-Pakete werden derzeit nicht angeboten. Eine RPM-Spec-Datei (`rustguac.spec`) und ein Build-Skript (`build-rpm.sh`) liegen für Systeme auf Basis von Red Hat / Fedora / Rocky Linux bei. Sie benötigen installierte Entwicklungs-Header für FreeRDP 3.x.

```bash
# Build-Abhängigkeiten installieren (Beispiel für Rocky/RHEL 9)
sudo dnf install -y epel-release
sudo dnf config-manager --set-enabled crb
sudo dnf install -y gcc gcc-c++ make git autoconf automake libtool \
    freerdp-devel cairo-devel libjpeg-turbo-devel libpng-devel libwebp-devel \
    libssh2-devel openssl-devel libvncserver-devel pango-devel \
    pulseaudio-libs-devel rpm-build

# RPM bauen
bash build-rpm.sh
sudo rpm -i rustguac-*.rpm
```

RPM-Builds sind ungetestet, Beiträge und Rückmeldungen sind willkommen.

## Option E: Entwicklung

```bash
# guacamole-server neben rustguac klonen
git clone https://github.com/apache/guacamole-server.git ../guacamole-server

# Build-Abhängigkeiten installieren, guacd bauen, rustguac bauen und starten
./dev.sh deps
./dev.sh build-guacd
./dev.sh start
```

Für die Entwicklung mit TLS:

```bash
./dev.sh generate-cert

cat > config.local.toml <<EOF
[tls]
cert_path = "cert.pem"
key_path = "key.pem"
guacd_cert_path = "cert.pem"
EOF

./dev.sh start
```

## Andere Linux-Distributionen

rustguac wird für Debian 13 (Trixie) gebaut und darauf getestet. Auf anderen Linux-Distributionen
ist das FreeRDP-ABI in der Regel ein anderes, und das vorgefertigte
`.deb` schlägt zur Laufzeit fehl, selbst wenn es sich sauber installieren lässt. Das häufigste
Symptom: RDP-Sitzungen funktionieren optisch, aber Laufwerksumleitung und Audio
schlagen fehl, mit Meldungen im guacd-Log wie:

```
Cannot create static channel "rdpdr": failed to load "guac-common-svc" plugin for FreeRDP.
Cannot create static channel "rdpsnd": failed to load "guac-common-svc" plugin for FreeRDP.
```

Das ist der Plugin-Loader von FreeRDP, der bei der Symbolauflösung stillschweigend scheitert,
weil eine andere FreeRDP-Version vorliegt als die, gegen die guacd kompiliert wurde.

### Empfohlen: Docker (Option C oben)

Das Docker-Image bündelt guacd, FreeRDP und alle Abhängigkeiten in einem einzigen
Artefakt und läuft problemlos auf jedem Host, der einen aktuellen Docker-Daemon
ausführen kann. Das ist der unterstützte Weg für Ubuntu, RHEL/Rocky/Alma, Arch
und jede andere Distribution außer Debian 13.

```bash
docker pull sol1/rustguac:latest
```

Die vollständige Einrichtung finden Sie oben unter [Option C: Docker](#option-c-docker).

### Ungetestet: Bauen aus dem Quellcode unter Ubuntu 24.04 LTS

Wenn Sie wirklich eine Bare-Metal-Installation unter Ubuntu 24.04 benötigen, können Sie
lokal bauen. Beachten Sie aber, dass **Ubuntu 24.04 FreeRDP 3.5.1 ausliefert**, was
älter ist als das, worauf unser Verzeichnis `patches/` abzielt (FreeRDP 3.15+, wie es
Debian 13 ausliefert). Die Patches lassen sich dann nicht anwenden oder greifen auf
die falschen Zeilen.

Zwei Möglichkeiten:

**Möglichkeit 1: Die Patches überspringen und gegen das FreeRDP 3.5 des Systems bauen.**

```bash
# Build-Abhängigkeiten
sudo apt-get install -y \
    git build-essential autoconf automake libtool pkg-config cmake \
    libcairo2-dev libjpeg-dev libpng-dev libwebp-dev libssh2-1-dev \
    libssl-dev libvncserver-dev libpango1.0-dev libpulse-dev \
    libavcodec-dev libavformat-dev libavutil-dev libswscale-dev \
    libtelnet-dev libwebsockets-dev freerdp3-dev uuid-dev \
    chromium-browser tigervnc-standalone-server cryptsetup \
    curl ca-certificates

# Rust-Toolchain (1.96+ für den Build von rusqlite 0.40 erforderlich)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y

# guacd gegen das FreeRDP 3.5 des Systems bauen (unsere 3.15+-Patches überspringen)
git clone https://github.com/sol1/rustguac.git
git clone https://github.com/apache/guacamole-server.git
cd guacamole-server
git checkout 6719b20d   # derselbe Stand, den rustguac verwendet
autoreconf -fi
./configure --prefix=/opt/rustguac --with-rdp
make -j"$(nproc)"
sudo make install

# rustguac bauen
cd ../rustguac
cargo build --release
bash build-deb.sh
sudo dpkg -i ../rustguac_*_amd64.deb
```

Laufwerksumleitung, Audio und Zwischenablage sollten funktionieren. Die 3.15-spezifischen
Fehler, die unsere Patches beheben, gibt es in 3.5.x nicht, daher ist der ungepatchte
Build für diese FreeRDP-Generation in Ordnung.

**Möglichkeit 2: FreeRDP 3.15+ aus einer Drittquelle installieren** (z. B. aus einem
PPA oder aus dem Quellcode gebaut) und dann `install.sh` normal ausführen. Das geht über
den Rahmen dieser Anleitung hinaus.

Beide Wege sind **von uns ungetestet**: Wir betreiben keine CI für Ubuntu 24.04
und liefern keine `.deb`s dafür aus. Probleme unter Ubuntu werden
nach bestem Bemühen geprüft und in der Regel mit einem Verweis auf
das Docker-Image geschlossen. Wenn Sie rustguac erfolgreich (oder
erfolglos) unter Ubuntu betreiben, sind Berichte über GitHub-Issues willkommen und helfen bei der Entscheidung,
ob wir irgendwann ein CI-Ziel dafür hinzufügen.

### Andere Distributionen

Für RPM-basierte Distributionen siehe [Option D: RPM-Paket (aus dem Quellcode bauen)](#option-d-rpm-package-build-from-source).
Für alles andere ist das Docker-Image der Weg des geringsten Widerstands.

## Systemabhängigkeiten

Für Bare-Metal-Installationen benötigt rustguac:

- **Rust-Toolchain** (1.75+)
- **guacd** (aus dem Quellcode von guacamole-server gebaut)
- **Docker** (oder Podman, siehe [Podman](web-sessions.md#podman)): für Browser-Websitzungen im Container-Modus, dem Standard seit 1.16; der Benutzer `rustguac` benötigt Zugriff auf dessen Socket
- **Xvnc** (tigervnc-standalone-server) und **Chromium**: nur für Browser-Websitzungen im Host-Modus
- **cryptsetup**: für verschlüsselten LUKS-Laufwerksspeicher
- **Ghostscript**: für die optionale RDP-Druckerumleitung
- **Build-Bibliotheken** für guacd: libcairo2, libjpeg, libpng, libwebp, libssh2, libssl, libvncserver, libpango, libpulse, ffmpeg, freerdp3

Die vollständige Paketliste finden Sie in `install.sh`.

## Patches für guacamole-server

guacd benötigt Patches, um mit FreeRDP 3.15+, wie es Debian 13 ausliefert, korrekt zu bauen und zu laufen. Diese Patches liegen im Verzeichnis `patches/` und werden von allen Build-Skripten automatisch angewendet.

Die Patches beheben:
1. **Autoconf `-Werror` gegen veraltete FreeRDP-Header**: FreeRDP 3.15 markiert `codecs_free()` als veraltet, wodurch Kompiliertests fehlschlagen
2. **Veraltete Funktionszeiger-API**: ersetzt `->input->MouseEvent()` usw. durch sichere FreeRDP-3.x-Funktionen
3. **NULL-Zeiger-Dereferenzierung**: FreeRDP 3.x löst PubSub-Ereignisse aus, bevor `guac_rdp_disp` alloziert ist
4. **Abweichendes Struct-Layout**: Kanal-Quelldateien ohne `config.h` sehen falsche Feld-Offsets, wenn die SSH-Unterstützung aktiviert ist
