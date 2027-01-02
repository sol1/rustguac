---
source_sha256: a5bcbd10faa05d56ff1151eb667c8bfe23f100904dad582afb816cddeafa10f1
---

# VDI-Desktop-Container

rustguac kann bei Bedarf kurzlebige Docker-Desktop-Container starten. Jeder Benutzer erhält seinen eigenen, isolierten Linux-Desktop, der über den Browser erreichbar ist, ohne dass Client-Software nötig ist.

## Funktionsweise

1. Ein Administrator legt in den Verbindungen einen VDI-Eintrag an und gibt dabei ein Docker-Image an
2. Wenn ein Benutzer auf Verbinden klickt, erstellt rustguac aus diesem Image einen Docker-Container
3. Im Container läuft xrdp auf Port 3389, und guacd verbindet sich per RDP damit
4. Der Benutzer sieht einen vollständigen Linux-Desktop in seinem Browser
5. Bei einer Trennung (Tab geschlossen, Netzwerkausfall) läuft der Container weiter, damit eine erneute Verbindung möglich ist
6. Bei einer Abmeldung vom Desktop wird der Container gestoppt und entfernt
7. Inaktive Container (ohne aktive Sitzung) werden nach einem einstellbaren Timeout automatisch aufgeräumt

## Voraussetzungen

VDI erfordert Docker auf demselben Rechner wie rustguac. Installieren Sie Docker und gewähren Sie den Zugriff:

```bash
# Docker installieren (falls noch nicht installiert)
curl -fsSL https://get.docker.com | sh

# Dem Benutzer rustguac die Verwaltung von Containern erlauben
sudo usermod -aG docker rustguac
sudo systemctl restart rustguac
```

Außerdem benötigen Sie mindestens ein Docker-Image mit xrdp, das vorab auf den Host gezogen wurde (siehe [Anforderungen an das Docker-Image](#docker-image-requirements) weiter unten).

## Konfiguration

Fügen Sie Ihrer Konfigurationsdatei einen Abschnitt `[vdi]` hinzu:

```toml
[vdi]
enabled = true
# docker_socket = "/var/run/docker.sock"   # Standard
# default_cpu_limit = 2.0                   # Kerne, 0 = kein Limit
# default_memory_limit = 2048               # MB, 0 = kein Limit
# ready_timeout_secs = 30                   # Wartezeit auf den Start von xrdp
# port_range_start = 39000                  # optionaler RDP-Portbereich auf localhost
# port_range_end = 39999
# container_hook_script = "/opt/rustguac/vdi-container-hook.sh"
# container_hook_timeout_secs = 10
# idle_timeout_mins = 60                    # Lebensdauer des Containers nach der Trennung
# home_base = "/vdi-homes"                  # persistente Home-Verzeichnisse
# allowed_images = ["myregistry/desktop:latest"]  # Whitelist, leer = alle erlaubt (Einträge, Admins)
# default_image = "myregistry/desktop:latest"      # Ad-hoc-Sitzungen, Einträge ohne Image
# pids_limit = 4096                         # Prozesse und Threads pro Container, 0 = kein Limit
# no_new_privileges = true                  # false, wenn Desktop-Benutzer sudo brauchen
# cap_add = []                              # zusätzliche Capabilities, siehe Härtung der Container
```

Der Systembenutzer `rustguac` muss Mitglied der Gruppe `docker` sein:

```bash
sudo usermod -aG docker rustguac
sudo systemctl restart rustguac
```

## Anforderungen an das Docker-Image

rustguac unterstützt zwei Muster für die Authentifizierung im Image:

### Muster A: über Umgebungsvariablen gesteuert (empfohlen für gemeinsam genutzte Installationen)

Das Image liest `VDI_USERNAME` und `VDI_PASSWORD` in seinem Entrypoint, ruft `useradd` / `chpasswd` auf, um das Konto anzulegen, und startet xrdp. Das ist der Standardablauf:

- `VDI_USERNAME` ist der VDI-Kontoname des Operators (siehe [Kontonamen](#account-names)), in der Regel alles vor dem `@` in seiner E-Mail-Adresse, in Kleinbuchstaben, wobei alles außer Buchstaben und Ziffern durch `_` ersetzt wird.
- `VDI_PASSWORD` wird bei jeder Verbindung neu erzeugt (32 zufällige Hex-Zeichen).
- Der Containername ist pro Operator und Eintrag deterministisch (`rustguac-vdi-<username>-<entry>_<hash>`, wobei der Hash die genauen Konto- und Eintragsnamen abdeckt, sodass keine zwei davon denselben Namen erhalten), daher wird bei erneuten Verbindungen derselbe Container wiederverwendet. Der Container wird mit seinem Besitzer gelabelt und nur für diesen Besitzer wiederverwendet.
- xrdp lauscht auf Port 3389 mit konfigurierten TLS-Zertifikaten.

Ein minimales Beispiel-Image liegt unter `contrib/vdi-test-image/` (Debian + xfce4).

### Muster B: fest eingebautes Konto (für Images mit festen Anmeldedaten)

Wenn Ihr Image ein fest codiertes Benutzerkonto hat, das `VDI_USERNAME` / `VDI_PASSWORD` nicht berücksichtigt, setzen Sie `container_username` und `container_password` im Eintrag. rustguac verwendet diese Werte für die RDP-Anmeldung am Container.

**`VDI_USERNAME` / `VDI_PASSWORD` werden trotzdem übergeben**, und zwar mit den überschreibenden Werten, sodass ein Image, das sie *ebenfalls* liest, einen konsistenten Zustand erhält. Images, die die Umgebungsvariablen ignorieren, verwenden einfach weiter ihr eingebautes Konto; rustguac stellt lediglich sicher, dass die RDP-Anmeldung dazu passt.

Der Containername wird weiterhin deterministisch aus dem aufgelösten Benutzernamen gebildet. Mehrere Operatoren, die sich über einen Eintrag mit festem `container_username` verbinden, teilen sich daher dieselbe Container-Instanz und dasselbe Home-Verzeichnis unter `home_base`. Prüfen Sie, ob Sie das wirklich wollen, bevor Sie Muster B in größerem Umfang einsetzen.

Ein fester `container_username` wird beim Verbinden abgelehnt, wenn er:

- der eigene VDI-Kontoname eines Benutzers ist oder war (siehe [Kontonamen](#account-names)), da alle, die den Eintrag verwenden, das Home-Verzeichnis und den Desktop dieses Benutzers bekämen;
- ein System-Konto- oder Gruppenname ist, etwa `root`, `daemon`, `xrdp`, `sudo`, `admin` oder `systemd-*`, dessen Passwort der Entrypoint des Images setzen würde, oder nur aus Ziffern besteht (Werkzeuge halten ihn für eine numerische ID, und `0` ist root);
- eine [Anmeldedaten-Variable](credential-variables.md) ist. Weder `container_username` noch `container_password` kann eine sein: Ein Operator könnte sonst ein beliebiges Konto angeben, das eines anderen Benutzers oder `root`.

**Upgrade von 1.17.3 oder älter:** Ein Eintrag, dessen `container_username` oder `container_password` eine `$variable` ist oder das Konto eines Benutzers oder ein System-Konto nennt, verbindet sich nicht mehr. Geben Sie ihm einen festen Kontonamen, den kein Benutzer hat.

### Beispiel-Entrypoint

```bash
#!/bin/bash
set -e
USERNAME="${VDI_USERNAME:-user}"
PASSWORD="${VDI_PASSWORD:-password}"

if ! id "$USERNAME" &>/dev/null; then
    useradd -m -s /bin/bash "$USERNAME"
fi
echo "$USERNAME:$PASSWORD" | chpasswd
echo "xfce4-session" > /home/"$USERNAME"/.xsession
chown "$USERNAME":"$USERNAME" /home/"$USERNAME"/.xsession

# TLS für xrdp konfigurieren
sed -i \
    -e 's|^certificate=.*|certificate=/etc/ssl/certs/ssl-cert-snakeoil.pem|' \
    -e 's|^key_file=.*|key_file=/etc/ssl/private/ssl-cert-snakeoil.key|' \
    /etc/xrdp/xrdp.ini

mkdir -p /run/dbus
dbus-daemon --system --fork 2>/dev/null || true
xrdp-sesman --nodaemon &
exec xrdp --nodaemon
```

## Einrichtung in den Verbindungen

1. Legen Sie in den Verbindungen einen Ordner an (oder verwenden Sie einen vorhandenen)
2. Fügen Sie einen neuen Eintrag vom Typ **VDI (Docker)** hinzu
3. Setzen Sie das **Container-Image** (z. B. `rustguac-vdi-test:latest`)
4. Setzen Sie optional CPU-Limit, Speicherlimit, Umgebungsvariablen und Leerlauf-Timeout
5. Wenn das Image ein fest eingebautes Benutzerkonto hat (Muster B oben), setzen Sie **Container-Benutzername** und **Container-Passwort** passend dazu; andernfalls lassen Sie die Felder leer, und der Entrypoint des Images legt das Konto aus `VDI_USERNAME` / `VDI_PASSWORD` an
6. Klicken Sie auf Speichern

Benutzer in den zulässigen Gruppen des Ordners können jetzt auf Verbinden klicken, um einen Desktop zu erhalten.

## Lebenszyklus des Containers

| Ereignis | Was passiert |
|-------|-------------|
| Benutzer klickt auf Verbinden | Container wird erstellt (oder wiederverwendet, falls er bereits läuft) |
| Benutzer schließt den Browser-Tab | Container läuft weiter |
| Netzwerkausfall | Container läuft weiter (erneute Verbindung, sobald wieder online) |
| Benutzer meldet sich vom Desktop ab | Container wird gestoppt und entfernt |
| Leerlauf-Timeout läuft ab | Container wird vom Hintergrund-Reaper gestoppt und entfernt |
| Administrator beendet die Sitzung | Sitzung endet, Container läuft weiter |

## Persistente Home-Verzeichnisse

Setzen Sie `home_base` in der VDI-Konfiguration, um persistente Benutzerdaten zu aktivieren:

```toml
[vdi]
home_base = "/vdi-homes"
```

Jeder Benutzer erhält `{home_base}/{username}`, eingehängt als `/home/{username}` im Container, wobei `{username}` sein VDI-Kontoname ist (siehe [Kontonamen](#account-names)). Dateien bleiben über Neustarts des Containers hinweg erhalten. Das Verzeichnis wird bei der ersten Verwendung automatisch angelegt.

### `home_base` mit nosuid,nodev einhängen

Wer im VDI-Container root ist, kann ein Set-User-ID-Programm oder eine Gerätedatei in einem Home-Verzeichnis ablegen, und diese Datei liegt auf dem Host. Auf einem Dateisystem, das mit `nosuid,nodev` eingehängt ist, sind solche Dateien wirkungslos, daher sollte `home_base` auf einem solchen liegen.

- **Podman** (`docker_socket` zeigt auf den Socket von Podman): rustguac setzt `nosuid,nodev` selbst auf dem Bind-Mount.
- **Docker** kann diese Optionen auf einem Bind-Mount nicht setzen, hängen Sie `home_base` daher auf dem Host mit diesen Optionen ein. rustguac prüft das und protokolliert eine Warnung, wenn ein VDI mit persistentem Home-Verzeichnis startet und `home_base` nicht mit `nosuid,nodev` eingehängt ist.

Wenn `home_base` nicht bereits auf einem eigenen Dateisystem liegt, binden Sie es mit den Optionen auf sich selbst, in `/etc/fstab`:

```
/vdi-homes  /vdi-homes  none  bind,nosuid,nodev  0  0
```

führen Sie dann `sudo mount /vdi-homes` aus (oder starten Sie neu) und prüfen Sie mit `findmnt -T /vdi-homes`: Die Optionen sollten `nosuid` und `nodev` enthalten.

Die Versionen 1.5.4 bis 1.15.0 haben für den Bind-Mount immer `nosuid,nodev` angefordert, was Docker ablehnt (`invalid mode: nosuid,nodev`). Ein VDI mit gesetztem `home_base` startete daher nur unter Podman ([#366](https://github.com/sol1/rustguac/issues/366)).

## Kontonamen

Jede Identität (Anmelde-E-Mail-Adresse ohne Beachtung der Groß-/Kleinschreibung und ähnlich aussehender Zeichen, wie unter [Wie eine Anmeldung einem Benutzer zugeordnet wird](roles-and-access-control.md#how-a-login-is-matched-to-a-user) beschrieben, oder Name eines Admin-API-Schlüssels) erhält einen eigenen VDI-Kontonamen, der beim ersten Bedarf in der Datenbank gespeichert und von da an beibehalten wird. Der Name ist das Konto im Container, das Suffix des Containernamens und der Name des Home-Verzeichnisses unter `home_base`.

- Der übliche Name ist der Teil der E-Mail-Adresse vor dem `@`, in Kleinbuchstaben, wobei alles außer Buchstaben und Ziffern durch `_` ersetzt wird (`j.doe@example.com` ergibt `j_doe`).
- Wenn die E-Mail-Adresse eines anderen bekannten Benutzers denselben Namen ergibt (`j.doe@example.com` und `j_doe@example.com` oder `alice@corp.com` und `alice@gmail.com`), wenn der Name bereits für jemand anderen gespeichert ist oder wenn unter `home_base` bereits ein Home-Verzeichnis dieses Namens existiert, ohne für jemanden gespeichert zu sein, erhält der Benutzer stattdessen den üblichen Namen, gefolgt von `_` und 8 Hex-Zeichen aus seiner E-Mail-Adresse (`alice_3f2a9c1e`).
- Ein System-Konto- oder Gruppenname (`root`, `daemon`, `sshd`, `admin` und dergleichen) oder ein Name nur aus Ziffern wird nie verwendet: `root@example.com` erhält `root_` und 8 Hex-Zeichen, `1000@example.com` erhält `1000_` und 8 Hex-Zeichen. Ein Benutzer, dem eine frühere Version einen solchen Namen gegeben hat, erhält beim nächsten Start eines VDI einen neuen, mit einer Warnung im Log, die den alten nennt.
- Ein gespeicherter Name wird nie an jemand anderen vergeben, auch nicht nachdem sein Benutzer gelöscht wurde, sodass ein später angelegter Benutzer nicht das Home-Verzeichnis eines bestehenden Benutzers übernehmen kann. Die E-Mail-Adresse eines gelöschten Benutzers kann nur als neue Identität neu angelegt werden (siehe [Benutzer löschen](roles-and-access-control.md#deleting-users)), die einen neuen Namen und ein leeres Home-Verzeichnis erhält.

Frühere Versionen haben den Namen allein aus der E-Mail-Adresse abgeleitet, sodass sich zwei solche Benutzer einen Container und ein Home-Verzeichnis teilten.

### Upgrade von einer früheren Version

Beim ersten Start nach dem Upgrade speichert rustguac den alten Namen für jeden Benutzer in der Datenbank und für jeden in der Sitzungshistorie, der eine VDI-Sitzung gestartet hat, sofern kein anderer von ihnen denselben Namen hat. Diese Benutzer behalten ihre Home-Verzeichnisse, und ihre laufenden Container werden wiederverwendet.

Wenn sich mehrere von ihnen einen Namen teilen, behält ihn keiner: Jeder erhält einen neuen Namen mit Hash und ein leeres Home-Verzeichnis. rustguac protokolliert beim Start eine Warnung, die das gemeinsame Konto nennt, und erneut eine, die das Verzeichnis nennt, wenn einer dieser Benutzer zum ersten Mal ein VDI startet. Das alte Verzeichnis kann Dateien mehrerer Benutzer enthalten. Ein Administrator sollte das, was diesem Benutzer gehört, in dessen neues Verzeichnis kopieren (die Warnung beim Start listet die Benutzer auf; die Tabelle `vdi_accounts` in der Datenbank listet den Kontonamen jedes Benutzers, zum Beispiel `sqlite3 /opt/rustguac/data/rustguac.db 'SELECT * FROM vdi_accounts'`) und die Dateibesitzrechte korrigieren, falls das Image dem neuen Konto eine andere Benutzer-ID gibt, zum Beispiel:

```bash
sudo mkdir -p /vdi-homes/j_doe_<hash>
sudo cp -a /vdi-homes/j_doe/. /vdi-homes/j_doe_<hash>/
```

Von früheren Versionen erstellte Container sind ohne den Hash benannt und tragen kein Besitzer-Label. Solange ein für das Konto eines Benutzers erstellter Container noch existiert, wird er verwendet, statt daneben einen neuen Container auf demselben Home-Verzeichnis zu starten. Ein solcher Container wird nur von dem Benutzer wiederverwendet, dessen alter Name beim Upgrade gespeichert wurde und für dessen Konto er erstellt wurde, oder für den festen `container_username` eines Eintrags, dem kein Benutzername entspricht. Alle anderen erhalten eine Fehlermeldung, dass der Container existiert, bis der Leerlauf-Reaper oder ein Administrator ihn entfernt (`docker rm -f <name>`).

## Aktive Sitzungen

Die Schaltfläche **Aktive Sitzungen** unter Verbindungen öffnet einen Bereich mit Vorschaubildern laufender Sitzungen. Die Vorschaubilder werden alle 10 Sekunden aus der Browser-Anzeige aufgenommen. Klicken Sie auf ein Vorschaubild, um sich erneut zu verbinden.

Ruhende VDI-Container (laufend, aber ohne aktive Browser-Sitzung) erscheinen ebenfalls, mit ihrem zuletzt aufgenommenen Vorschaubild.

## Container-Hook

Setzen Sie `container_hook_script`, wenn Rustguac einen externen Befehl benötigt, um
den Zugriff auf den zugeordneten RDP-Port eines Containers einzurichten oder abzubauen. Das kann für
installationsspezifische Einrichtung genutzt werden, die erfolgen muss, nachdem Docker den Port
zugewiesen hat und bevor Rustguac mit der Prüfung von xrdp beginnt.

Rustguac ruft das Skript so auf:

```bash
/opt/rustguac/vdi-container-hook.sh up   <port> <container_id> <container_name>
/opt/rustguac/vdi-container-hook.sh down <port> <container_id> <container_name>
```

`up` läuft, nachdem Docker inspect den zugeordneten RDP-Port gefunden hat und bevor Rustguac
prüft, ob xrdp auf `127.0.0.1:<port>` bereit ist. Das Skript sollte erst
zurückkehren, wenn der lokale Listener verfügbar ist. `down` läuft, bevor Rustguac den Container stoppt
und entfernt. Die Ausführung des Hooks ist durch
`container_hook_timeout_secs` begrenzt (Standard: 10 Sekunden).

## Einstellungen pro Eintrag

Jeder VDI-Eintrag in den Verbindungen kann Folgendes überschreiben:

- **CPU-Limit** (Kerne): überschreibt `default_cpu_limit`
- **Speicherlimit** (MB): überschreibt `default_memory_limit`
- **Leerlauf-Timeout** (Minuten): überschreibt `idle_timeout_mins`
- **Umgebungsvariablen**: eigene `KEY=VALUE`-Paare, die an den Container übergeben werden
- **Banner**: Meldung, die vor dem Start der Sitzung angezeigt wird

Das Image (`container_image`) und die Umgebungsvariablen (`container_env`) kann nur ein Voll-Admin (jede Berechtigung) setzen oder ändern: Der Entrypoint des Containers läuft mit ihnen als root, und das Home-Verzeichnis des Benutzers ist eingehängt, sodass jedes der beiden root-Rechte im Desktop aller bedeutet, die den Eintrag verwenden. Ein Verbindungseditor (`connections.edit`) ohne jede Berechtigung kann die übrigen Einstellungen ändern und den Eintrag unverändert erneut speichern, aber eine Änderung von Image oder Umgebung wird mit `403` abgelehnt. Siehe [Rollen und Zugriffskontrolle](roles-and-access-control.md#custom-roles).

**Upgrade von 1.17.3 oder älter:** Verbindungseditoren, die keine Voll-Admins sind, können keine VDI-Einträge mit Image oder Umgebung mehr anlegen oder diese ändern; das erledigt ein Voll-Admin, und Editoren verwalten weiterhin den Rest.

## Ad-hoc-VDI-Sitzungen

Ein poweruser (jeder mit `connections.adhoc`, aber ohne `connections.unrestricted`) kann einen VDI-Desktop ohne Eintrag starten. Eine solche Sitzung übernimmt nie ein Image oder Umgebungsvariablen vom Aufrufer: Das angeforderte Image wird nur verwendet, wenn `allowed_images` es aufführt, sonst `default_image`. Ist keines von beiden gesetzt, wird Ad-hoc-VDI für Nicht-Admins abgelehnt. Ein leeres `allowed_images` bedeutet für Einträge und Admins weiterhin „jedes Image“, für einen Ad-hoc-Aufrufer aber nie. Umgebungsvariablen kommen nur aus Einträgen.

**Upgrade von 1.17.3 oder älter:** Eine Ad-hoc-VDI-Anfrage eines Nicht-Admins konnte bisher jedes lokale Image mit beliebiger Umgebung ausführen, als root im Container. Setzen Sie `default_image` (oder führen Sie die Images in `allowed_images` auf), wenn Ihre poweruser Desktops ohne Eintrag starten.

## Härtung der Container

Jeder VDI-Container startet mit:

- allen Linux-Capabilities entzogen, danach nur `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETUID`, `SETGID`, `KILL`, `AUDIT_WRITE` und `NET_BIND_SERVICE` zurückgegeben: was der Entrypoint braucht, um das Konto anzulegen und sein Passwort zu setzen, und was `xrdp-sesman` braucht, um den Benutzer anzumelden. `NET_RAW` (womit ein Desktop den Verkehr eines Nachbarn auf der Docker-Bridge umleiten könnte), `MKNOD`, `SYS_CHROOT`, `SETFCAP`, `SETPCAP` und `FSETID` werden nicht vergeben;
- `no-new-privileges`, sodass ein Set-User-ID-Programm wie `sudo` im Desktop nichts gewinnt;
- einem Limit von `pids_limit` Prozessen und Threads (Standard 4096), sodass eine Fork-Bombe den Host nicht erschöpfen kann.

Ein xrdp-Image braucht nicht mehr: `contrib/vdi-test-image` meldet sich mit diesen Einstellungen an. Braucht Ihr Image mehr (zum Beispiel Desktop-Benutzer, die `sudo` ausführen), setzen Sie `no_new_privileges = false` und fügen Sie die nötigen Capabilities mit `cap_add` hinzu, etwa `cap_add = ["SYS_CHROOT"]`. CPU- und Speicherlimits sind `default_cpu_limit` / `default_memory_limit` und die Überschreibungen pro Eintrag.

## Sicherheitshinweise

- Container-Images müssen vorab auf den Docker-Host gezogen werden (kein automatisches Pull)
- Verwenden Sie `allowed_images`, um einzuschränken, welche Images verwendet werden dürfen
- Container laufen ohne `--privileged`, mit einem reduzierten Satz an Capabilities, `no-new-privileges` und einem Prozesslimit (siehe [Härtung der Container](#container-hardening))
- Anmeldedaten werden pro Sitzung automatisch erzeugt (Benutzer sehen das RDP-Passwort nie)
- Der Benutzer `rustguac` benötigt Zugriff auf den Docker-Socket, aber keine weiteren erhöhten Berechtigungen
