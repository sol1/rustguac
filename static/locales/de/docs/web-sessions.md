---
source_sha256: 6368b07f140b0c1c6ba0915b4c25b2d0b3f6472a6e69812e78706aeec95751df
---

# Webbrowser-Sitzungen

Websitzungen stellen Benutzern einen vollständigen Browser bereit, der auf dem Server läuft und über das Guacamole-Protokoll in ihren eigenen Browser übertragen wird. Der Benutzer sieht einen echten Browser und arbeitet damit, ohne lokal etwas zu installieren.

Das ist nützlich für:

- **Kontrollierten Webzugriff**: Operatoren Zugriff auf bestimmte interne Webanwendungen geben, ohne Anmeldedaten preiszugeben oder direkten Netzwerkzugang zu gewähren
- **Isolierung von Anmeldedaten**: Passwörter und Sitzungs-Cookies bleiben auf dem Server und erreichen nie den Rechner des Benutzers
- **Portale im Kiosk-Stil**: den Browser mit einer Domain-Allowlist auf eine bestimmte Website festlegen
- **Automatische Anmeldung**: Anmeldedaten über natives automatisches Ausfüllen vorbelegen oder ein Anmeldeskript ausführen, sodass der Benutzer auf einer bereits angemeldeten Seite landet

## Zwei Modi

| | Container-Modus (Standard) | Host-Modus |
|---|---|---|
| Wo der Browser läuft | Ein Container pro Sitzung, der beim Ende der Sitzung entfernt wird | Xvnc und Chromium als Benutzer `rustguac` auf dem rustguac-Rechner |
| Browser | Chromium oder Firefox | Chromium |
| Netzwerk | Kein eigenes. Alles läuft über den filternden Proxy von rustguac | Das Netzwerk des rustguac-Rechners |
| `allowed_domains` | Vom Proxy von rustguac durchgesetzt | Innerhalb von Chromium durchgesetzt (`--host-rules`) |
| `web_allowed_networks` | Für jede Adresse geprüft, mit der sich eine Seite verbindet | Beim Start der Sitzung für den Host der URL geprüft |
| Benötigt | Docker oder Podman ([siehe Podman](#podman)) und die Browser-Images | `tigervnc-standalone-server`, `chromium`, `x11-utils` |

**Der Container-Modus ist seit 1.16 der Standard**, mit oder ohne Abschnitt `[web]` in `config.toml`. Der Host-Modus wird weiterhin unterstützt: Setzen Sie `[web] default_mode = "host"`, um ihn zum Standard zu machen, oder wählen Sie ihn pro Eintrag. Die Einstellungen **Ausführung**, **Browser**, **Proxy-Route** und **Filterung** eines Eintrags folgen jeweils standardmäßig der Systemeinstellung. Jede Einstellung und ihren Standardwert finden Sie im [Abschnitt `[web]`](configuration.md#web-section).

### Upgrade von 1.15 oder älter

**Web-Einträge wechseln beim Upgrade in den Container-Modus**, sofern `config.toml` nichts anderes festlegt, auch auf Servern ohne Abschnitt `[web]`. Es gibt keinen automatischen Rückfall: Wenn Container nicht laufen können, schlagen Websitzungen fehl (SSH, RDP, VNC und VDI sind nicht betroffen). Bevor Sie einen Server mit Websitzungen aktualisieren, tun Sie eines der folgenden Dinge.

**Container betreiben:**

1. Installieren Sie Docker und erlauben Sie rustguac die Nutzung: `sudo usermod -aG docker rustguac`. (Oder Podman; siehe [Podman](#podman).)
2. Laden Sie unter Ubuntu 23.10 oder neuer das AppArmor-Profil; siehe [AppArmor](#apparmor).
3. Aktualisieren Sie rustguac und starten Sie es neu. Beim Start lädt es im Hintergrund das Image des Standardbrowsers herunter (etwa 900 MB); im Log steht `Pulled web session image`. Wie Sie es stattdessen vorab herunterladen, steht unter [Images](#images).
4. Prüfen Sie die Karte **Websitzungen** auf der Admin-Seite, öffnen Sie dann einen oder zwei Web-Einträge und gehen Sie die Liste unten durch.

**Oder behalten Sie das alte Verhalten bei**, Chromium auf dem rustguac-Rechner, und zwar vor dem Upgrade:

```toml
[web]
default_mode = "host"
```

Anschließend können Sie Einträge einzeln über die Einstellung **Ausführung** des jeweiligen Eintrags umstellen, oder umgekehrt: Behalten Sie Container als Standard bei und setzen Sie **Ausführung: Auf diesem Host** bei einem Eintrag, der den Host-Modus braucht.

**Das rustguac-Docker-Image** hat in seiner Standardkonfiguration keinen Abschnitt `[web]` und verwendet daher ebenfalls den Container-Modus. Es benötigt den eingebundenen Docker-Socket des Hosts und das Socket-Verzeichnis, siehe [rustguac selbst in Docker](#rustguac-itself-in-docker), oder `default_mode = "host"` in Ihrer Konfiguration.

Das .deb gibt einen Hinweis aus, wenn `config.toml` keinen Abschnitt `[web]` hat, und die Karte **Websitzungen** auf der Admin-Seite warnt, bis einer hinzugefügt wird oder Container funktionieren. In 1.16 installiert das .deb Chromium und TigerVNC nicht mehr selbst (sie sind nur noch Recommends); bei einem Upgrade bleiben sie erhalten.

#### Was sich im Container-Modus anders verhalten kann

Prüfen Sie diese Punkte für Ihre Einträge. Für jeden gibt es eine Lösung, die den Container-Modus beibehält.

- **Seiten, die aus anderen Netzwerken laden.** `web_allowed_networks` wurde früher einmal geprüft, für den Host der URL. Der Proxy von rustguac prüft es jetzt für jede Verbindung, die die Seite aufbaut. Enthält es nur interne Bereiche, verliert eine interne Anwendung, die Skripte oder Schriften von einem öffentlichen CDN lädt oder sich über einen Cloud-Identitätsanbieter anmeldet (Entra ID, Okta, Google), jetzt diese Anfragen: Seiten sehen kaputt aus oder die Anmeldung bleibt stehen. Fügen Sie die Netzwerke hinzu, die die Anwendung braucht, oder erlauben Sie weitere Netzwerke und schränken Sie jeden Eintrag mit `allowed_domains` ein, das der Proxy ebenfalls durchsetzt. Das Log nennt jeden abgelehnten Host und jede abgelehnte Adresse mit der Sitzungs-ID.
- **`allowed_domains` und localhost.** Der Host-Modus hat `127.0.0.1` immer erlaubt. Im Container-Modus ist eine `localhost`-URL der rustguac-Rechner und muss wie jeder andere Host in den erlaubten Domains des Eintrags stehen. Die eigene Lauschadresse von rustguac und guacd werden immer abgelehnt.
- **Ein ausgehender Proxy.** Wenn der rustguac-Rechner das Web nur über einen Proxy erreicht und Chromium im Host-Modus diesen aus `http_proxy`/`https_proxy` in der Umgebung von rustguac übernommen hat: Der Proxy von rustguac verwendet diese Variablen nicht. Tragen Sie den Proxy in `[web.upstreams]` ein und setzen Sie `[web] proxy`; siehe [Squid verwenden](#using-squid).
- **Interne CAs.** Einer CA, der Chromium im Host-Modus auf dem rustguac-Rechner vertraut hat, wird in den Containern nicht vertraut. Fügen Sie sie zu `[web] ca_certs` hinzu oder zu den **Vertrauenswürdigen CA-Zertifikaten** eines Eintrags; siehe [Einer internen CA vertrauen](#trusting-an-internal-ca).
- **Ihre eigene Chromium-Richtlinie.** Änderungen an `/etc/chromium/policies/managed/rustguac.json` erreichen die Container nicht, die eine pro Sitzung geschriebene Richtlinie erhalten. Verwenden Sie die **Browsereinstellungen** des Eintrags, einschließlich **Zusätzliche Browserrichtlinie**.
- **Anmeldeskripte.** CDP-Skripte (Playwright, Puppeteer, curl auf DevTools) funktionieren unverändert. Skripte, die die X-Anzeige direkt steuern, zum Beispiel mit `xdotool`, funktionieren nur im Host-Modus. Firefox-Einträge können weder Anmeldeskripte noch automatisches Ausfüllen verwenden.
- **Schriften.** Die Images enthalten DejaVu, Liberation, Noto Color Emoji und WenQuanYi (CJK). Auf dem rustguac-Rechner installierte Schriften sind nicht in den Containern; bauen Sie Ihr eigenes Image, wenn Sie andere brauchen (siehe [Images](#images)).

Die Zeitzone des Browsers ist die des rustguac-Rechners, wie im Host-Modus.

#### Was sich auch im Host-Modus ändert

- **Ein getrennter Browser wird 3 Minuten lang aufbewahrt**, sodass ein erneutes Verbinden mit demselben Eintrag dieselbe Seite zurückbringt. Setzen Sie `[web] idle_timeout_mins = 0` für das alte Verhalten. Siehe [Neu verbinden nach einer Trennung](#reconnecting-after-a-disconnect).
- **Das Stoppen von rustguac** beendet Sitzungen sauber und markiert sie im Verlauf als „unterbrochen“, statt sie sofort abzubrechen.

#### Docker-Zugriff und Sicherheit

Die Mitgliedschaft in der Gruppe `docker` erlaubt dem Benutzer `rustguac`, Docker zu steuern, was auf diesem Rechner so gut wie root ist. rustguac startet immer nur die unter [Härtung der Container](#container-hardening) beschriebenen Container, aber eine Kompromittierung von rustguac wäre eine Kompromittierung des Rechners. VDI hat schon immer denselben Zugriff benötigt. Wo das eine Rolle spielt, betreiben Sie die Browser-Container mit rootless Podman als Benutzer `rustguac` ([Podman](#podman)), was keinen root-gleichen Zugriff braucht, oder bleiben Sie beim Host-Modus.

## So funktioniert der Container-Modus

```
User's browser
    │ WebSocket (Guacamole protocol)
    ▼
rustguac ──────────── guacd ── VNC ── loopback relay ──┐
    ▲                                                  │
    │ proxy.sock (filtering proxy)          vnc.sock   │
    │                                                  ▼
    └──────────────── browser container (no network) ──┘
                      Xvnc + Chromium or Firefox, kiosk mode
```

1. rustguac legt für die Sitzung ein privates Verzeichnis an (`/run/rustguac/web/<session id>`, Modus 0700), das die Browserrichtlinie, die URL und beim automatischen Ausfüllen die Vorlage für das Profil enthält.
2. Es startet seinen filternden Proxy auf `proxy.sock` in diesem Verzeichnis.
3. Es startet einen Container aus dem Image des Browsers mit `network_mode: none`, mit dem Verzeichnis unter `/run/rg` eingebunden und unter der UID des Benutzers `rustguac`.
4. Im Container lauscht Xvnc auf `vnc.sock`, und die Proxy-Einstellung des Browsers zeigt auf einen Loopback-Port, der an `proxy.sock` weitergeleitet wird. Der Container kann nichts anderes erreichen.
5. rustguac leitet einen Loopback-Port für guacd an `vnc.sock` weiter, und die Sitzung wird wie gewohnt übertragen.
6. Wenn die Sitzung endet, werden Container und Verzeichnis entfernt. Nichts aus der Sitzung wird aufbewahrt. (Nach einer Trennung wartet es zuerst `idle_timeout_mins`, falls der Benutzer sich neu verbindet; siehe [Neu verbinden nach einer Trennung](#reconnecting-after-a-disconnect).)

Ein Container ist in deutlich unter einer Sekunde bereit, sobald sein Image auf dem Rechner liegt.

### Der Proxy

Jede Anfrage des Browsers, HTTP oder HTTPS (`CONNECT`), läuft über den Proxy von rustguac, der:

1. Hosts außerhalb der `allowed_domains` des Eintrags ablehnt (sofern gesetzt);
2. Host und Port der Eintrags-URL durch den SSH-Tunnel des Eintrags schickt, wenn er Jump-Hosts hat;
3. andernfalls den Host auflöst und sich nur mit einer Adresse innerhalb von `web_allowed_networks` verbindet, festgelegt auf die geprüfte Adresse. guacd und die eigene Lauschadresse von rustguac werden immer abgelehnt;
4. oder bei einer Upstream-Proxy-Route die Anfrage an diesen Proxy übergibt (siehe [Squid](#using-squid)).

Eine `localhost`-URL bedeutet den rustguac-Rechner, wie im Host-Modus. Abgelehnte HTTPS-Anfragen zeigen die eigene Seite des Browsers „This site can't be reached“ (in einem deutschen Browser „Die Website ist nicht erreichbar“) (`ERR_TUNNEL_CONNECTION_FAILED` in Chromium); abgelehnte HTTP-Anfragen ohne TLS zeigen eine kurze Seite „Blocked by rustguac“. Ablehnungen werden mit Sitzungs-ID und Ziel protokolliert.

### Squid verwenden

Tragen Sie Ihren Proxy in `[web.upstreams]` ein und wählen Sie ihn dann als Systemstandard (`[web] proxy`) oder pro Eintrag (**Proxy-Route**):

```toml
[web]
proxy = "squid"

[web.upstreams]
squid = "127.0.0.1:3128"
```

- **Filterung an** (Standard, empfohlen): rustguac wendet zuerst die erlaubten Domains des Eintrags an und übergibt die Anfrage dann an Squid. Squid löst auf und verbindet sich, daher entscheiden seine eigenen Regeln über die Ziele; rustguac lehnt weiterhin wörtliche Adressen außerhalb von `web_allowed_networks` ab.
- **Filterung aus** (`proxy_filter = false` oder **Filterung: aus** bei einem Eintrag): rustguac leitet den Datenverkehr des Browsers unverändert an Squid weiter. Die erlaubten Domains des Eintrags und `web_allowed_networks` werden von rustguac nicht angewendet. Squid entscheidet alles.

### Images

rustguac lädt `sol1/rustguac-web-chromium:<version>` und `sol1/rustguac-web-firefox:<version>` herunter (auch auf ghcr.io), passend zu seiner eigenen Version. Das Image des Standardbrowsers wird beim Start von rustguac im Hintergrund heruntergeladen (wenn der Container-Modus der Standard ist); jedes andere wird beim ersten Bedarf heruntergeladen. Um sie vorab herunterzuladen:

```bash
docker pull sol1/rustguac-web-chromium:<version>
docker pull sol1/rustguac-web-firefox:<version>
```

Die veröffentlichten Images werden neu gebaut, sobald Debian ein Update für Chromium oder Firefox ESR ausliefert (täglich geprüft), und unter demselben Tag erneut gepusht, daneben ein datiertes Tag (`<version>-<yyyymmdd>`), um zurückgehen zu können. rustguac prüft beim Start und danach alle `image_refresh_hours` (Standard 24), ob es von jedem bereits vorhandenen Image eine neuere Kopie gibt, sodass Sicherheitskorrekturen des Browsers neue Sitzungen ohne ein Upgrade von rustguac erreichen. Bereits laufende Sitzungen behalten die Kopie, mit der sie gestartet sind, und eine ersetzte Kopie wird entfernt, sobald kein Container sie mehr verwendet. Browser-Images, die `[web.images]` nicht mehr nennt, etwa die der rustguac-Version vor einem Upgrade, werden auf dieselbe Weise entfernt: Jedes aus `contrib/web-images` gebaute Image zählt dazu (es trägt das Label `org.rustguac.web.browser`). Teilen sich zwei rustguac-Instanzen verschiedener Versionen eine Container-Laufzeit, setzen Sie bei einer von beiden `pull_images = false`. Zur manuellen Prüfung: `docker pull sol1/rustguac-web-chromium:<version>`.

Setzen Sie `pull_images = false`, wenn der Rechner keine Registry erreichen kann, und `[web.images]`, um Images aus Ihrer eigenen Registry zu verwenden. Die Dockerfiles liegen in [`contrib/web-images`](../contrib/web-images). Ein Image muss nur den Vertrag in [`contrib/web-images/entrypoint.sh`](../contrib/web-images/entrypoint.sh) einhalten.

### Härtung der Container

Jeder Browser-Container läuft mit:

- keinem Netzwerk (`network_mode: none`);
- der UID und GID des Benutzers `rustguac`, nie als root;
- allen entzogenen Capabilities und `no-new-privileges`;
- einem schreibgeschützten Root-Dateisystem, mit `/tmp` und dem Home-Verzeichnis des Browsers auf tmpfs;
- Limits für Arbeitsspeicher, CPU, Prozesse und `/dev/shm` (Einstellungen in `[web]`);
- dem Standard-seccomp-Profil von Docker plus `clone`, `unshare`, `setns` und `chroot`, die die eigenen Sandboxes von Chromium und Firefox brauchen. Die Sandboxes der Browser bleiben aktiv; rustguac verwendet nie `--no-sandbox`.

Container, die nach einem Absturz übrig geblieben sind, werden beim Start von rustguac entfernt.

### AppArmor

Auf Hosts mit AppArmor 4 wendet Docker vor 29.10 ein Standardprofil an, das die Sandboxes der Browser daran hindert, ihren User-Namespace anzulegen. Beim ersten Start eines Containers prüft rustguac dies. Blockiert das Standardprofil es, laufen Browser-Container ohne AppArmor (die übrigen oben genannten Schutzmaßnahmen gelten weiterhin), und im Log steht:

```
The container runtime's default AppArmor profile blocks the user namespaces Chromium's and Firefox's sandboxes need ...
```

Unter Ubuntu 23.10 und neuer sind unprivilegierte User-Namespaces für jedes Programm ohne ein AppArmor-Profil, das sie erlaubt, eingeschränkt, daher hilft der Betrieb ohne AppArmor dort nicht, und rustguac protokolliert, dass Container-Websitzungen fehlschlagen werden. Laden Sie das Profil unten.

Um AppArmor beizubehalten (oder unter Ubuntu, damit der Container-Modus überhaupt funktioniert), laden Sie das mit rustguac ausgelieferte Profil (das Standardprofil von Docker plus `userns`) und geben Sie es an. Das .deb und `install.sh` installieren es als `/opt/rustguac/share/apparmor-rustguac-web`; in einem Quellcode-Checkout liegt es unter `contrib/web-images/apparmor-rustguac-web`.

```bash
sudo cp /opt/rustguac/share/apparmor-rustguac-web /etc/apparmor.d/rustguac-web
sudo apparmor_parser -r /etc/apparmor.d/rustguac-web
```

```toml
[web]
apparmor_profile = "rustguac-web"
```

### rustguac selbst in Docker

Innerhalb des rustguac-Images benötigt der Container-Modus den Docker-Socket und das Socket-Verzeichnis, vom Host unter demselben Pfad eingebunden, weil der Docker-Daemon das Sitzungsverzeichnis auf dem Host auflöst:

```bash
sudo install -d -m 0700 -o $(docker run --rm --entrypoint id sol1/rustguac:<version> -u rustguac) /run/rustguac/web
docker run ... \
  --group-add $(getent group docker | cut -d: -f3) \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v /run/rustguac/web:/run/rustguac/web \
  sol1/rustguac:<version>
```

`--group-add` erlaubt dem Benutzer `rustguac` des Images, den Docker-Socket des Hosts zu verwenden; das Verzeichnis muss der UID gehören, unter der rustguac in seinem Image läuft (die Zeile mit `install` erledigt beides). `/run` wird beim Neustart geleert, legen Sie das Verzeichnis also beim Booten neu an, zum Beispiel mit einem Eintrag in `tmpfiles.d`. Oder setzen Sie `default_mode = "host"`, um Chromium innerhalb des rustguac-Containers auszuführen (siehe [Betrieb unter Docker](#running-under-docker)).

### Podman

Podman funktioniert über seinen Docker-kompatiblen Socket: Lassen Sie `[web] docker_socket` darauf zeigen. rustguac fragt die Laufzeitumgebung, was sie ist, und passt sich an: Podman erhält das seccomp-Profil als Datei (`socket_dir/seccomp.json`), und rootless Podman startet Browser-Container mit `--userns=keep-id`, sodass sie unter der eigenen UID des Benutzers `rustguac` laufen und dessen Sitzungsverzeichnis nutzen können. Getestet mit Podman 5.4 (Debian 13), rootful und rootless, Chromium und Firefox. Die erste Websitzung nach dem Start von rustguac dauert unter Podman ein bis zwei Sekunden länger, da es die Fragen von rustguac nach sich selbst langsam beantwortet; spätere Sitzungen starten so schnell wie unter Docker.

Rootful, mit dem systemweiten Podman-Dienst: Erlauben Sie der Gruppe `rustguac`, seinen Socket zu verwenden.

```bash
sudo apt install podman
sudo systemctl edit podman.socket      # die beiden Zeilen unten hinzufügen
#   [Socket]
#   SocketGroup=rustguac
sudo systemctl enable --now podman.socket
sudo systemctl restart podman.socket
```

```toml
[web]
docker_socket = "/run/podman/podman.sock"
```

Rootless, als Benutzer `rustguac`:

```bash
sudo apt install podman
sudo usermod --add-subuids 200000-265535 --add-subgids 200000-265535 rustguac   # falls /etc/subuid keine Zeile für rustguac hat
sudo loginctl enable-linger rustguac
sudo -u rustguac XDG_RUNTIME_DIR=/run/user/$(id -u rustguac) systemctl --user enable --now podman.socket
```

```toml
[web]
docker_socket = "/run/user/<rustguac's uid>/podman/podman.sock"
```

Laden Sie dann die Images als Benutzer `rustguac` herunter, oder lassen Sie rustguac sie bei der ersten Sitzung herunterladen.

Rootless Docker wird nicht unterstützt: Es bildet den Benutzer `rustguac` im Container auf root ab, die Browser verweigern den Betrieb als root, und es hat keine Entsprechung zu `keep-id`. rustguac meldet dies beim Start einer Sitzung. Verwenden Sie Docker, Podman oder den Host-Modus.

## So funktioniert der Host-Modus

```
User's browser
    │
    │ WebSocket (Guacamole protocol)
    ▼
rustguac
    │
    │ Guacamole protocol (TCP/TLS)
    ▼
guacd
    │
    │ VNC to localhost
    ▼
Xvnc (virtual display :100–:199)
    │
    └── Chromium (kiosk mode, isolated profile)
            │
            └── https://target-app.example.com
```

1. rustguac weist eine X-Anzeigenummer zu und startet Xvnc
2. Ein eindeutiges Chromium-Profilverzeichnis wird angelegt (`/tmp/rustguac-chromium-{uuid}`)
3. Optional wird die Datenbank für das automatische Ausfüllen mit Anmeldedaten vorbelegt
4. Chromium startet auf der Xvnc-Anzeige und navigiert zur konfigurierten URL
5. guacd verbindet sich per VNC mit der Xvnc-Anzeige und überträgt sie zum Benutzer
6. Optional läuft ein Anmeldeskript, um komplexe Anmeldeabläufe zu automatisieren
7. Wenn die Sitzung endet, werden Chromium und Xvnc beendet und das Profilverzeichnis gelöscht (nach `idle_timeout_mins`, wenn der Betrachter die Verbindung getrennt hat; siehe [Neu verbinden nach einer Trennung](#reconnecting-after-a-disconnect))

## Schnellstart

### Eintrag in Verbindungen

Legen Sie in den Verbindungen einen Web-Eintrag mit mindestens folgenden Angaben an:

| Feld | Wert |
|-------|-------|
| Typ | `web` |
| URL | `https://your-app.example.com` |

Fügen Sie optional Anmeldedaten für automatisches Ausfüllen oder Anmeldeskripte hinzu:

| Feld | Wert |
|-------|-------|
| Benutzername | `operator@example.com` |
| Passwort | `secret` |

### API

```bash
curl -X POST https://rustguac.example.com/api/sessions \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "session_type": "web",
    "url": "https://your-app.example.com",
    "width": 1920,
    "height": 1080
  }'
```

### Netzwerk-Allowlist

Standardmäßig können sich Websitzungen nur mit localhost verbinden. Um externe URLs zu erlauben, fügen Sie die Zielnetzwerke in Ihrer Konfiguration zu `web_allowed_networks` hinzu:

```toml
web_allowed_networks = ["10.0.0.0/8", "172.16.0.0/12"]
```

Im Container-Modus wendet der Proxy von rustguac dies auf jede Adresse an, mit der sich eine Seite verbindet, nicht nur auf den Host der URL. Im Host-Modus wird es einmal geprüft, für den Host der URL, wenn die Sitzung startet. Die Einschränkung pro Eintrag finden Sie unter [Domain-Allowlist](#domain-allowlisting).

Um beliebige öffentliche Websites aufzurufen, genügt `web_allowed_networks = ["0.0.0.0/0", "::/0"]`: Ein Sammeleintrag deckt weder Loopback- noch Link-Local-Adressen (einschließlich des Cloud-Metadatendienstes unter `169.254.169.254`) noch unspezifizierte Adressen ab, sodass Seiten weder Dienste auf dem rustguac-Rechner noch die Cloud-Anmeldedaten der Instanz erreichen. Führen Sie diese Bereiche ausdrücklich auf, wenn eine Sitzung sie braucht. Siehe [Netzwerk-Allowlists](security.md#network-allowlists-ssrf-protection).

### Neu verbinden nach einer Trennung

Wenn der Betrachter die Verbindung trennt (ein geschlossener Tab, ein abgebrochenes Netzwerk, ein Laptop, der in den Ruhezustand geht), wird der Browser der Sitzung `[web] idle_timeout_mins` Minuten lang aufbewahrt, 3, sofern nicht anders gesetzt. Wer sich in dieser Zeit erneut mit demselben Eintrag verbindet, erhält denselben Browser zurück: dieselbe Seite, weiterhin angemeldet, nichts neu geladen. Danach wird er wie bisher beendet und verworfen. Das funktioniert in beiden Modi.

Ein aufbewahrter Browser wird nur zurückgegeben, wenn alle diese Bedingungen erfüllt sind:

- derselbe Benutzer verbindet sich mit demselben Eintrag (und demselben Protokoll eines Eintrags mit mehreren Protokollen);
- die Einstellungen und Anmeldedaten des Eintrags sind seit dem Start des Browsers unverändert (eine Bearbeitung oder ein anderes, an einer Abfrage eingegebenes Passwort startet einen neuen Browser und beendet den aufbewahrten);
- der Browser läuft noch.

Um ihn stattdessen zu verwerfen, verwenden Sie **Sitzung beenden**: im Bereich Steuerung des Clients während der Verbindung oder auf dem Bildschirm Sitzung beendet nach einer Trennung (der auch Neu verbinden anbietet). Das schließt den Browser und alles, was darin geöffnet ist, sofort. Nur der Eigentümer der Sitzung sieht diese Schaltfläche, nicht die Personen, mit denen die Sitzung geteilt ist.

Er wird nicht aufbewahrt, wenn die Sitzung auf andere Weise geendet hat: beendet mit Sitzung beenden, über die Seite Sitzungen oder die API, gestoppt wegen Überschreitung von `session_max_duration_secs` (das ab dem ersten Start des Browsers zählt, sodass ein erneutes Verbinden die Dauer nicht verlängert), durch Beenden des Browsers oder durch Stoppen von rustguac. Ad-hoc-Sitzungen werden nie aufbewahrt. Ein Anmeldeskript läuft beim erneuten Verbinden nicht noch einmal, da der Browser bereits dort ist, wo er aufgehört hat. Der Bildschirm behält die Größe, mit der er gestartet ist; der Client skaliert ihn auf ein in der Größe geändertes Fenster.

Setzen Sie `idle_timeout_mins = 0`, um jeden Browser in dem Moment zu verwerfen, in dem sein Betrachter geht. Die Karte Websitzungen auf der Admin-Seite zeigt die Einstellung und wie viele Browser gerade aufbewahrt werden.

```toml
[web]
idle_timeout_mins = 30
```

### Browsereinstellungen pro Eintrag

Nur im Container-Modus. Klappen Sie im Editor **Browsereinstellungen** unter Ausführung / Browser auf. Bleiben die Felder leer, gelten die Standardwerte von rustguac.

| Einstellung | Standard | Wirkung |
|---------|---------|--------------|
| **Kioskmodus** | An | Keine Adressleiste, Tabs oder Fenstersteuerung. Aus öffnet ein normales maximiertes Fenster, in dem der Benutzer URLs eingeben kann (weiterhin eingeschränkt durch erlaubte Domains und Netzwerke). |
| **Blockierte URLs** | keine | URL-Muster, die der Browser ablehnt, zusätzlich zu den eigenen von rustguac (`file://`, `chrome://`, `about:config` und ähnliche). Syntax von Chromium [URLBlocklist](https://chromeenterprise.google/policies/#URLBlocklist) / Firefox WebsiteFilter, z. B. `example.com/admin`. |
| **Erlaubte URLs** | keine | Ausnahmen von der Liste der blockierten URLs. |
| **Vertrauenswürdige CA-Zertifikate** | keine | PEM-Zertifikate, denen der Browser für diesen Eintrag vertraut, für Websites, die von einer internen CA signiert sind. Serverweite CAs gehören in `[web] ca_certs`. |
| **Zusätzliche Browserrichtlinie** | keine | Ein JSON-Objekt mit Enterprise-Richtlinien für Chromium oder Firefox, für alles, was die anderen Einstellungen nicht abdecken. Schlüssel, die rustguac selbst setzt (Proxy, DevTools, Downloads, Drucken, Anmeldung im Browser usw.), werden ignoriert, und das Log nennt sie. |

Blockierte und erlaubte URLs sind eine zweite Ebene im Browser. Welche Hosts überhaupt erreichbar sind, entscheidet der Proxy von rustguac anhand der erlaubten Domains und von `web_allowed_networks`.

Im JSON des Eintrags sind dies ein Objekt, jeder Schlüssel ist optional:

```json
"web_policy": {
  "kiosk": false,
  "url_blocklist": ["example.com/admin"],
  "url_allowlist": ["example.com/admin/help"],
  "ca_certs": "-----BEGIN CERTIFICATE-----\n...",
  "extra_json": "{\"HomepageLocation\": \"https://intranet.example.com\"}"
}
```

### Einer internen CA vertrauen

Websites, die von einer privaten CA signiert sind, öffnen sich ohne Zertifikatsfehler, sobald der CA vertraut wird, und niemand muss Zertifikatsprüfungen abschalten:

```toml
[web]
ca_certs = ["/opt/rustguac/certs/internal-root.pem"]
```

oder pro Eintrag unter **Browsereinstellungen, Vertrauenswürdige CA-Zertifikate**. Chromium erhält sie über seine Richtlinie `CACertificates`, Firefox über `Certificates.Install`. Nur im Container-Modus.

### Modus, Browser und Proxy pro Eintrag wählen

Die Einstellungen **Ausführung**, **Browser**, **Proxy-Route** und **Filterung** im Eintragseditor stehen anfangs jeweils auf **Systemstandard**, der `[web]` in `config.toml` folgt (die Beschriftung zeigt, was das aktuell ist). Der Editor warnt, wenn eine Auswahl auf diesem Server nicht laufen kann, zum Beispiel Container bei nicht erreichbarem Docker oder Firefox im Host-Modus.

## Natives automatisches Ausfüllen

Für einfache Anmeldeabläufe (ein Formular mit Feldern für Benutzername und Passwort) ist das native automatische Ausfüllen der einfachste Weg. rustguac belegt vor dem Start die Datenbank des eingebauten Passwortmanagers von Chromium vor, ohne Skripte, ohne externe Laufzeitumgebungen, ohne CDP.

Wenn der Benutzer in ein Anmeldeformular klickt, zeigt Chromium seine gewohnte Auswahlliste zum automatischen Ausfüllen mit den vorbelegten Anmeldedaten.

Der Browser bietet nie an, ein Passwort zu speichern: Das Profil jeder Sitzung wird am Ende der Sitzung verworfen, ein gespeichertes Passwort würde also nie wieder verwendet. Das automatische Ausfüllen ist davon nicht betroffen.

### Automatisches Ausfüllen konfigurieren

Das Feld `autofill` eines Eintrags in den Verbindungen ist eine JSON-Zeichenkette mit einem Array von Anmeldedaten-Objekten:

```json
[
  {
    "url": "https://your-app.example.com",
    "username": "$USERNAME",
    "password": "$PASSWORD"
  }
]
```

| Feld | Beschreibung |
|-------|-------------|
| `url` | Ursprungs-URL, die Chromium mit dem Anmeldeformular abgleicht. Muss das Schema enthalten (`https://`). |
| `username` | Benutzername zum automatischen Ausfüllen. Verwenden Sie `$USERNAME`, um das Benutzernamenfeld des Eintrags einzusetzen. |
| `password` | Passwort zum automatischen Ausfüllen. Verwenden Sie `$PASSWORD`, um das Passwortfeld des Eintrags einzusetzen. |

Die Platzhalter `$USERNAME` und `$PASSWORD` werden serverseitig aus den Anmeldedaten des Eintrags aufgelöst, bevor Chromium startet. Sie können auch wörtliche Werte verwenden, wenn sich die Anmeldedaten vom Haupt-Benutzernamen/-Passwort des Eintrags unterscheiden.

### Mehrere Einträge zum automatischen Ausfüllen

Für SSO-Weiterleitungsketten, bei denen der Benutzer von einer Website zu einem Identitätsanbieter und zurück weitergeleitet wird, fügen Sie mehrere Einträge hinzu:

```json
[
  {
    "url": "https://app.example.com",
    "username": "$USERNAME",
    "password": "$PASSWORD"
  },
  {
    "url": "https://idp.example.com",
    "username": "$USERNAME",
    "password": "$PASSWORD"
  }
]
```

Chromium bietet das automatische Ausfüllen auf beiden Domains an.

### Interne Funktionsweise

rustguac legt vor dem Start ein Chromium-Profilverzeichnis an und schreibt in `Default/Login Data` (eine SQLite-Datenbank, die Chromium für seinen Passwortmanager verwendet). Passwörter werden mit dem Linux-Backend `os_crypt` von Chromium verschlüsselt:

1. Einen 16-Byte-AES-Schlüssel per PBKDF2 ableiten (Passwort `"peanuts"`, Salt `"saltysalt"`, 1 Iteration, SHA-1)
2. Mit AES-128-CBC verschlüsseln, IV = 16 × `0x20` (Leerzeichen)
3. Als Präfix `v10` + Chiffretext-Blob speichern

Das ist die eigene Verschleierungsschicht von Chromium für den Fall eines Linux-Systems ohne Schlüsselbund (headless). Sie ist keine Sicherheitsgrenze: Die Sicherheitsgrenze besteht darin, dass das Profilverzeichnis kurzlebig ist (beim Ende der Sitzung gelöscht) und nur serverseitig zugänglich ist.

### Oberfläche

Im Eintragseditor der Verbindungen bietet der Abschnitt **Automatisch ausfüllen** einen visuellen Editor. Klicken Sie auf **„+ Website hinzufügen“**, um Zeilen mit Anmeldedaten hinzuzufügen. Das URL-Feld wird automatisch mit der Ziel-URL des Eintrags vorbelegt. Speichern Sie den Eintrag, und die Oberfläche serialisiert die Zeilen zu JSON.

## Domain-Allowlist

Jeder Eintrag in den Verbindungen kann eine Liste `allowed_domains` angeben, um einzuschränken, welche Websites der Browser erreichen kann. Im Container-Modus lehnt der Proxy von rustguac jeden anderen Host ab, unabhängig davon, was die Seite oder der Benutzer tut. Im Host-Modus wird dies innerhalb von Chromium über das Flag `--host-rules` durchgesetzt, das die DNS-Auflösung für nicht erlaubte Domains blockiert.

### Erlaubte Domains konfigurieren

Klappen Sie im Eintragseditor der Verbindungen den Abschnitt **Erlaubte Domains** auf und fügen Sie Domainnamen hinzu:

```
example.com
cdn.example.com
```

Subdomains sind automatisch eingeschlossen: Wenn Sie `example.com` hinzufügen, ist auch `*.example.com` erlaubt. `*.example.com` erlaubt nur Subdomains. Im Host-Modus ist localhost (`127.0.0.1`) immer erlaubt, abgesehen vom Portbereich für DevTools; im Container-Modus ist eine localhost-URL der rustguac-Rechner und muss wie jeder andere Host erlaubt werden.

Jeder Wert muss ein Hostname oder eine IPv4-Adresse sein:

- Ein Hostname besteht aus Labels aus ASCII-Buchstaben, Ziffern, `-` und `_`, getrennt durch Punkte (`wiki.example.com`, `intranet`), optional beginnend mit `*.`, um nur Subdomains zu erlauben. Geben Sie einen internationalisierten Namen in seiner `xn--`-Form ein.
- Eine IPv4-Adresse wird als vier einfache Zahlen geschrieben (`10.0.0.5`), ohne `*.`.

Nichts anderes wird akzeptiert: kein weiteres `*` oder `?`, keine Kommas oder Leerzeichen, keine Ports, Pfade oder `https://`, keine IPv6-Adressen und keine anderen Schreibweisen einer Adresse (`127.1`, `0x7f.0.0.1`). Das Speichern eines Eintrags oder das Starten einer Sitzung über die API mit einem solchen Wert wird mit einer Meldung abgelehnt, die ihn nennt. Im Host-Modus wird jeder Wert zu einer Ausnahme in `--host-rules`, die Chromium als Muster in einer kommagetrennten Liste liest, sodass ein Wert wie `*` oder `a.com, EXCLUDE *` die Regeln aufhob, die den Browser von den DevTools-Ports anderer Sitzungen und von rustguacs eigener Loopback-Adresse fernhalten.

**Upgrade von 1.17.3 oder älter:** Ein Eintrag, der mit einem nicht akzeptierten Wert gespeichert wurde, lässt sich weiterhin im Editor laden, aber das Speichern wird abgelehnt, bis der Wert korrigiert ist, und eine Verbindung damit wird mit derselben Meldung abgelehnt. Ein solcher Wert wird nie an Chromium übergeben.

### Einschränkung auf zwei Ebenen

Es gibt zwei getrennte Mechanismen, die steuern, worauf eine Websitzung zugreifen kann:

| Ebene | Konfiguration | Angewendet | Geltungsbereich |
|-------|--------|---------|-------|
| **`web_allowed_networks`** | `config.toml` (global) | Container-Modus: jede Verbindung, durch den Proxy von rustguac. Host-Modus: der Host der URL, beim Anlegen der Sitzung | CIDR-Bereiche: steuert, welche Adressen erreichbar sind |
| **`allowed_domains`** | Eintrag in Verbindungen | Container-Modus: Proxy von rustguac. Host-Modus: innerhalb von Chromium | Domainnamen: steuert, welche Websites der Browser erreichen kann |

Sie widersprechen sich nicht, beide können gleichzeitig aktiv sein und sich im Sinne einer gestaffelten Verteidigung ergänzen:

- `web_allowed_networks` verhindert, dass rustguac Verbindungen zu nicht erlaubten Netzwerken aufbaut (SSRF-Schutz)
- `allowed_domains` verhindert, dass der Benutzer innerhalb einer bereits laufenden Sitzung zu Websites außerhalb der Allowlist navigiert

**Beispiel:** Ihre Konfiguration erlaubt `10.0.0.0/8` für Websitzungen (serverseitig). Ein Eintrag in den Verbindungen für das interne Wiki setzt `allowed_domains: ["wiki.internal.example.com"]`. Die Sitzung kann nur das Wiki erreichen, obwohl die serverseitige Allowlist den gesamten Bereich `10.0.0.0/8` zulässt.

### API

```bash
curl -X POST https://rustguac.example.com/api/sessions \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "session_type": "web",
    "url": "https://wiki.internal.example.com",
    "allowed_domains": ["wiki.internal.example.com"]
  }'
```

## Anmeldeskripte

Für komplexe Anmeldeabläufe, die das native automatische Ausfüllen nicht bewältigt (mehrstufige Formulare, CAPTCHAs, JavaScript-lastige SPAs, MFA-Abfragen), bieten Anmeldeskripte eine vollständige Browserautomatisierung über das Chrome DevTools Protocol (CDP).

Ein Anmeldeskript ist ein serverseitiges ausführbares Programm, das sich mit der bereits laufenden Chromium-Instanz verbindet, die Anmeldung automatisiert und sich dann wieder trennt, sodass der Benutzer auf einer angemeldeten Seite bleibt.

### Funktionsweise

1. Der Eintrag in den Verbindungen gibt einen Dateinamen für `login_script` an (z. B. `portal-login.js`)
2. Wenn die Sitzung startet, wird Chromium mit `--remote-debugging-port={cdp_port}` gestartet. Das Skript erfährt, wo es erreichbar ist: im Host-Modus ist das Chromium selbst, auf `127.0.0.1`; im Container-Modus ein Relay auf rustguacs eigener Loopback-Adresse, `127.0.0.2`. Im Host-Modus bleibt der Port während der gesamten Lebensdauer des Browsers offen (Chromium kann ihn nicht schließen), aber der Browser keiner Sitzung kann ihn erreichen: siehe [Sicherheitshärtung von Chromium](#chromium-security-hardening)
3. Sobald Chromium bereit ist, startet rustguac das Skript als Kindprozess
4. Das Skript verbindet sich per CDP mit Chromium, führt die Automatisierung aus und beendet sich
5. Der Benutzer sieht der Automatisierung live zu (alles geschieht auf der VNC-Anzeige) und übernimmt die angemeldete Sitzung

### Skriptschnittstelle

**Umgebungsvariablen:**

| Variable | Beschreibung |
|----------|-------------|
| `DISPLAY` | X-Anzeigenummer (z. B. `:100`) |
| `RUSTGUAC_CDP_HOST` | Adresse des Chrome DevTools Protocol-Endpunkts: `127.0.0.1` im Host-Modus, `127.0.0.2` im Container-Modus |
| `RUSTGUAC_CDP_PORT` | Port des Chrome DevTools Protocol (z. B. `9200`) |
| `RUSTGUAC_URL` | Ziel-URL |
| `RUSTGUAC_USERNAME` | Benutzername (leere Zeichenkette, wenn nicht gesetzt) |
| `RUSTGUAC_PASSWORD` | Passwort (leere Zeichenkette, wenn nicht gesetzt) |
| `RUSTGUAC_SESSION_ID` | UUID der Sitzung |

**Stdin (für Anmeldedaten bevorzugt):**

Anmeldedaten werden außerdem als JSON über stdin übergeben, was sicherer ist als Umgebungsvariablen (Umgebungsvariablen sind unter Linux über `/proc/<pid>/environ` lesbar):

```json
{
  "username": "operator@example.com",
  "password": "secret",
  "url": "https://app.example.com",
  "cdp_host": "127.0.0.1",
  "cdp_port": 9200,
  "session_id": "550e8400-e29b-41d4-a716-446655440000"
}
```

**Anforderungen:**

- Das Skript muss im Verzeichnis `login_scripts_dir` liegen (Standard: `/opt/rustguac/scripts`)
- Das Skript muss ausführbar sein (`chmod +x`)
- Path Traversal wird verhindert: Der Dateiname wird gegen das Skriptverzeichnis geprüft
- Skripte haben ein Zeitlimit (Standard: 120 Sekunden, einstellbar über `login_script_timeout_secs`)
- Ein Fehlschlag des Skripts ist nicht fatal: Die Sitzung läuft weiter, und der Benutzer kann sich manuell anmelden

### Beispiel: Playwright-Anmeldeskript

Dieses Beispiel verwendet [Playwright](https://playwright.dev/), um einen Anmeldeablauf zu automatisieren. Es liest die Anmeldedaten von stdin, verbindet sich mit dem CDP-Endpunkt von Chromium, füllt ein Anmeldeformular aus und trennt sich.

Ein vollständiges, lauffähiges Beispiel liegt in [`contrib/login-scripts`](https://github.com/sol1/rustguac/tree/main/contrib/login-scripts): `demo-shopping-cart.js` meldet sich bei [saucedemo.com](https://www.saucedemo.com) an (ein öffentlicher Demo-Shop für Automatisierungstests, Benutzer `standard_user`, Passwort `secret_sauce`), legt drei Artikel in den Warenkorb und öffnet ihn, und `setup-playwright.sh` installiert Node.js und `playwright-core` im Skriptverzeichnis. Legen Sie zum Ausprobieren einen Web-Eintrag mit der URL `https://www.saucedemo.com`, diesen Anmeldedaten und `login_script = demo-shopping-cart.js` an.

```javascript
#!/usr/bin/env node
// login-example.js: Playwright-Anmeldeskript für rustguac
//
// Installation: npm install playwright-core  (in /opt/rustguac/scripts oder global)
// Das Skript verwendet playwright-core (ohne mitgelieferte Browser), da Chromium
// bereits läuft: Es verbindet sich per CDP, statt einen neuen Browser zu starten.

'use strict';

const { chromium } = require('playwright-core');

// ── Anmeldedaten von stdin (sicher) oder aus Umgebungsvariablen (Rückfall) lesen ─────

async function getCredentials() {
    const stdinData = await readStdin();
    if (stdinData) {
        try {
            const creds = JSON.parse(stdinData);
            return {
                cdpHost:  creds.cdp_host || '127.0.0.1',
                cdpPort:  creds.cdp_port,
                url:      creds.url,
                username: creds.username,
                password: creds.password,
            };
        } catch (e) {
            console.warn('[login] Failed to parse stdin, falling back to env vars');
        }
    }
    return {
        cdpHost:  process.env.RUSTGUAC_CDP_HOST || '127.0.0.1',
        cdpPort:  parseInt(process.env.RUSTGUAC_CDP_PORT, 10),
        url:      process.env.RUSTGUAC_URL || '',
        username: process.env.RUSTGUAC_USERNAME || '',
        password: process.env.RUSTGUAC_PASSWORD || '',
    };
}

function readStdin() {
    return new Promise((resolve) => {
        const chunks = [];
        const timer = setTimeout(() => {
            process.stdin.destroy();
            resolve(chunks.join(''));
        }, 1000);
        process.stdin.setEncoding('utf8');
        process.stdin.on('data', (chunk) => chunks.push(chunk));
        process.stdin.on('end', () => { clearTimeout(timer); resolve(chunks.join('')); });
        process.stdin.on('error', () => { clearTimeout(timer); resolve(''); });
        process.stdin.resume();
    });
}

// ── Mit Wiederholung per CDP mit Chromium verbinden ──────────────────────────────

async function connectCDP(host, port, timeoutMs = 15000) {
    const url = `http://${host}:${port}`;
    const deadline = Date.now() + timeoutMs;
    let lastErr;
    while (Date.now() < deadline) {
        try {
            return await chromium.connectOverCDP(url);
        } catch (e) {
            lastErr = e;
            await new Promise(r => setTimeout(r, 500));
        }
    }
    throw new Error(`CDP not ready on port ${port}: ${lastErr?.message}`);
}

// ── Hauptprogramm ────────────────────────────────────────────────────────────

async function main() {
    const creds = await getCredentials();
    if (!creds.cdpPort) {
        console.error('[login] No CDP port — exiting');
        process.exit(1);
    }

    console.log(`[login] Connecting to CDP on ${creds.cdpHost}:${creds.cdpPort}...`);
    const browser = await connectCDP(creds.cdpHost, creds.cdpPort);
    // Der Tab der Sitzung. Chromium kann auch interne chrome://-Seiten auflisten,
    // die der Benutzer nie sieht, daher werden diese übersprungen.
    const pages = browser.contexts()[0]?.pages() || [];
    const page = pages.find(p => /^https?:/.test(p.url()))
        || pages.find(p => !p.url().startsWith('chrome'));
    if (!page) {
        console.error('[login] No page found');
        await browser.close();
        process.exit(1);
    }

    // Warten, bis die Seite geladen ist (Chromium navigiert möglicherweise noch)
    await page.waitForLoadState('domcontentloaded', { timeout: 15000 }).catch(() => {});

    // ── Hier den eigenen Anmeldeablauf automatisieren ───────────────────────────────
    //
    // Dieses Beispiel füllt ein einfaches Formular mit Benutzername/Passwort aus.
    // Passen Sie Selektoren und Schritte an Ihre Zielanwendung an.

    // Anmeldeformular ausfüllen
    await page.fill('#username', creds.username);
    await page.fill('#password', creds.password);

    // Absenden
    await page.click('button[type="submit"]');

    // Auf die Navigation warten, um die erfolgreiche Anmeldung zu bestätigen
    try {
        await page.waitForURL('**/dashboard**', { timeout: 10000 });
        console.log('[login] Login successful');
    } catch {
        console.error('[login] Login may have failed — user can retry manually');
    }

    // CDP trennen: Der Browser läuft für den Benutzer weiter
    await browser.close();
}

main().catch((err) => {
    console.error(`[login] Error: ${err.message}`);
    process.exit(1);
});
```

**So verwenden Sie dieses Skript:**

1. Speichern Sie es unter `/opt/rustguac/scripts/login-example.js`
2. Machen Sie es ausführbar: `chmod +x /opt/rustguac/scripts/login-example.js`
3. Installieren Sie Playwright: `cd /opt/rustguac/scripts && npm install playwright-core`
4. Setzen Sie das Feld `login_script` eines Eintrags in den Verbindungen auf `login-example.js`

### Beispiel: Shell-Skript mit curl

Nicht jede Anmeldung braucht ein Framework zur Browserautomatisierung. Wenn die Zielanwendung Formular-POSTs akzeptiert, kann ein Shell-Skript Cookies direkt setzen:

```bash
#!/bin/bash
# login-cookie.sh: Authentifizierungs-Cookies per CDP in Chromium setzen
#
# Für Anwendungen, bei denen die Anmeldung ein einfacher POST ist, der ein Sitzungs-Cookie zurückgibt.
# Dieser Ansatz ist schneller als Playwright, funktioniert aber nur bei einfachen Formularanmeldungen.

set -euo pipefail

# Anmeldedaten aus dem JSON auf stdin lesen
CREDS=$(cat)
CDP_PORT=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['cdp_port'])")
USERNAME=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['username'])")
PASSWORD=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['password'])")
URL=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['url'])")

# Anmeldeformular per POST senden und Cookies erfassen
COOKIES=$(curl -s -c - -X POST "$URL/api/login" \
  -d "username=$USERNAME&password=$PASSWORD" \
  2>/dev/null | grep -v '^#')

# Jedes Cookie per CDP in Chromium setzen
# (Dies verwendet den CDP-Befehl Network.setCookie über den Endpunkt /json/protocol)
echo "[login] Cookies captured, injecting into browser..."

# Chromium navigieren lassen, um ein Neuladen mit den neuen Cookies auszulösen
# Der Benutzer landet auf der angemeldeten Seite
echo "[login] Done — user should see authenticated page"
```

### Automatisches Ausfüllen und Anmeldeskripte kombinieren

Automatisches Ausfüllen und Anmeldeskripte können gemeinsam im selben Eintrag verwendet werden:

- **Automatisches Ausfüllen** belegt den Passwortmanager vor: nützlich, wenn das Skript fehlschlägt, oder für spätere Anmeldungen während der Sitzung
- **Anmeldeskript** automatisiert den ersten Anmeldeablauf: bewältigt komplexe Fälle wie MFA, JavaScript-lastige Formulare oder mehrstufige Assistenten

Die Datenbank für das automatische Ausfüllen wird geschrieben, bevor Chromium startet, und das Anmeldeskript läuft danach. Sie stören sich nicht gegenseitig.

### Konfiguration

| Konfigurationsschlüssel | Standard | Beschreibung |
|------------|---------|-------------|
| `login_scripts_dir` | `/opt/rustguac/scripts` | Verzeichnis mit den Anmeldeskripten |
| `login_script_timeout_secs` | `120` | Maximale Laufzeit des Skripts, bevor es beendet wird |
| `cdp_port_range_start` | `9200` | Erster CDP-Port im Zuteilungspool (Host-Modus) |
| `cdp_port_range_end` | `9299` | Letzter CDP-Port (Host-Modus) |

Anmeldeskripte steuern nur Chromium. Im Container-Modus erhält das Skript einen Loopback-CDP-Port, der in den Container weitergeleitet wird; Skripte, die die X-Anzeige direkt verwenden (zum Beispiel `xdotool`), funktionieren nur im Host-Modus.

## Steuerung der Zwischenablage

Kopieren und Einfügen über die Zwischenablage lassen sich pro Eintrag in den Verbindungen unabhängig voneinander deaktivieren. Dafür werden die nativen guacd-Parameter `disable-copy` und `disable-paste` verwendet.

| Feld | Wirkung |
|-------|--------|
| `disable_copy` | Verhindert die Übertragung der Zwischenablage vom Server zum Client (Schutz vor Datenabfluss) |
| `disable_paste` | Verhindert die Übertragung der Zwischenablage vom Client zum Server (verhindert das Einfügen schädlicher Inhalte) |

Dies funktioniert für alle Sitzungstypen (SSH, RDP, VNC, Web), nicht nur für Websitzungen. Einzelheiten finden Sie unter [Sicherheit: Steuerung der Zwischenablage](security.md#clipboard-control).

## Tastenkürzel in der Sitzung

Die Sitzungsseite unterstützt einige wenige browserseitige Tastenkürzel:

| Tastenkürzel | Aktion | Hinweise |
|----------|--------|-------|
| `Ctrl+Alt+Shift` | Seitenbereich der Zwischenablage ein-/ausblenden | Funktioniert global auf der Sitzungsseite (Capture-Phase), auch wenn die entfernte Anzeige den Fokus hat. |
| `Ctrl+V` (Windows/Linux) oder `Cmd+V` (macOS) | Text der Browser-Zwischenablage in die entfernte Sitzung übernehmen und dann Einfügen senden | Wenn Zugriff auf die Clipboard-API verfügbar ist, liest rustguac den Text der lokalen Zwischenablage und sendet ihn an die Gegenseite, bevor es das Tastenereignis zum Einfügen weiterleitet. |
| `Esc` (Vollbild des Browsers) | Vollbild verlassen | Browsereigene Vollbildtaste. rustguac kann im Vollbild eine Tastatursperre anfordern; ist die Sperre nicht verfügbar, erinnert ein Hinweis auf dem Bildschirm die Benutzer daran, Esc zu drücken. |

Weiteres Verhalten:

- Derzeit ist keine eigene Tastenkombination zum Aufrufen des Vollbilds belegt. Benutzer können das Vollbild beim Verbinden auf Eintragsebene verwenden oder den Bereich der Zwischenablage mit `Ctrl+Alt+Shift` öffnen und dort auf die Schaltfläche **Vollbild** klicken (neben **Start**).
- Alle anderen Tastendrücke werden von der Tastaturverarbeitung von Guacamole an den entfernten Host weitergereicht.
- Die Richtlinien-Flags für die Zwischenablage gelten weiterhin: `disable_copy` und `disable_paste` können die entsprechenden Übertragungen der Zwischenablage unabhängig von lokalen Tastenkürzeln blockieren.

## URL-Platzhalter

Die URL des Eintrags unterstützt Platzhalter für Anmeldedaten, die URL-kodiert und eingesetzt werden, bevor Chromium navigiert:

```
https://app.example.com/login?user=$RUSTGUAC_USERNAME&pass=$RUSTGUAC_PASSWORD
```

| Platzhalter | Ersetzt durch |
|-------------|-----------------|
| `$RUSTGUAC_USERNAME` | Benutzername des Eintrags (URL-kodiert) |
| `$RUSTGUAC_PASSWORD` | Passwort des Eintrags (URL-kodiert) |

Das ist nützlich für Anwendungen, die Anmeldedaten als URL-Parameter akzeptieren (z. B. manche IPMI/KVM-Webkonsolen).

Nur der Browser erhält die ausgefüllte URL. Sitzungsliste, Antwort auf den Verbindungsaufruf und Log zeigen die URL so, wie sie geschrieben ist, samt Platzhaltern. Im Host-Modus steht die ausgefüllte URL weiterhin in der Befehlszeile von Chromium, die andere lokale Konten auf dem rustguac-Rechner lesen können, und der Benutzer kann ein Passwort in der Query sehen, wenn er die Adressleiste erreicht; nutzen Sie für Passwörter, wo das wichtig ist, lieber Autofill oder ein Anmeldeskript.

## SSH-Tunnel für Websitzungen

Websitzungen unterstützen [mehrstufige SSH-Tunnelketten](overview.md#ssh-tunnel--jump-hosts), um Ziele in isolierten Netzwerken zu erreichen. Wenn Jump-Hosts konfiguriert sind, wird eine SSH-Tunnelkette über die Bastion-Hosts aufgebaut, und der letzte Hop leitet an Host und Port der URL weiter. Dann gilt:

- **Container-Modus:** Der Browser behält die ursprüngliche URL, und der Proxy von rustguac schickt Anfragen für diesen Host und Port in den Tunnel. Das Zertifikat passt, daher funktioniert HTTPS ohne Warnungen. Andere Hosts, die die Seite verwendet, werden nicht getunnelt; sie gehen direkt hinaus, unter den üblichen Regeln.
- **Host-Modus:** Die URL wird zu `{scheme}://127.0.0.2:{tunnel_port}{path}` umgeschrieben, bevor sie an Chromium übergeben wird. HTTPS-Ziele zeigen Zertifikatswarnungen, weil sich der Hostname in `127.0.0.2` ändert. Der Browser darf diesen einen Port auf `127.0.0.2` erreichen und keinen anderen. In der Sitzungsliste wird weiterhin die ursprüngliche URL angezeigt.

## Sicherheitshärtung von Chromium

Im Container-Modus wird die Browserrichtlinie pro Sitzung geschrieben, und der Container selbst ist die Grenze; siehe [Härtung der Container](#container-hardening). Im Host-Modus läuft Chromium in jeder Websitzung mit einer umfassenden verwalteten Richtlinie und einem isolierten Profil. Die vollständige Tabelle der Richtlinien finden Sie unter [Sicherheit: Härtung von Websitzungen](security.md#web-session-hardening).

**Warnung:** Die verwaltete Chromium-Richtlinie wird global unter `/etc/chromium/policies/managed/rustguac.json` installiert. Das betrifft **alle** Chromium-Instanzen auf dem Rechner, nicht nur rustguac-Sitzungen. Installieren Sie rustguac nicht auf einem Desktop-Rechner, auf dem Sie Chromium zum normalen Surfen verwenden möchten. rustguac ist für den Betrieb auf einem dedizierten Server oder einer VM ausgelegt.

Wichtige Einschränkungen:

- Die DevTools-Oberfläche ist per URL-Filter blockiert (`chrome://*` steht in URLBlocklist), Downloads, Drucken und Dateidialoge sind deaktiviert
- `--host-rules` halten jeden Browser im Host-Modus vom DevTools-Portbereich auf dem Loopback-Host fern (sodass keine Sitzung die DevTools eines anderen Browsers öffnen kann, die der Browser eines Anmeldeskripts während seiner gesamten Lebensdauer offen hält) und von rustguacs eigener Loopback-Adresse `127.0.0.2`, abgesehen vom eigenen Jump-Host-Tunnel der Sitzung. Die Regeln prüfen Hostnamen so, wie sie geschrieben sind, daher kommt ein DNS-Name, der zu `127.0.0.2` aufgelöst wird, an ihnen vorbei; unter [Netzwerk-Allowlists](security.md#network-allowlists-ssrf-protection) steht, was er damit erreicht und was dagegen zu tun ist
- Erweiterungen können nicht installiert werden
- Gefährliche URL-Schemata (`file://`, `chrome://`, `javascript:`) sind blockiert
- Anmeldung im Browser und Synchronisierung sind deaktiviert
- Jede Sitzung erhält ein frisches, UUID-basiertes Profilverzeichnis, das beim Ende der Sitzung gelöscht wird
- Chromium läuft mit aktivierter Sandbox (kein `--no-sandbox`); siehe [Chromium-Sandbox](#chromium-sandbox)

## Chromium-Sandbox

Dieser Abschnitt betrifft den Host-Modus. Im Container-Modus gibt rustguac jedem Browser-Container das seccomp-Profil, das seine Sandbox braucht; siehe [Härtung der Container](#container-hardening).

Chromium läuft mit aktivierter Sandbox. rustguac fügt `--no-sandbox` nur hinzu, wenn es als root läuft, was weder die Pakete noch das Docker-Image tun.

Chromium isoliert seine Renderer mit Linux-Namespaces: Jeder läuft in seinem eigenen User-, PID- und Netzwerk-Namespace. Wenn der Kernel oder die Container-Laufzeitumgebung das Anlegen dieser Namespaces verweigert, greift Chromium auf das SUID-Hilfsprogramm `chrome-sandbox` aus dem Paket `chromium-sandbox` zurück, das root gehören und den Modus 4755 haben muss. Funktioniert keines von beiden, bricht Chromium beim Start ab, statt ohne Sandbox zu laufen, und das Anlegen der Websitzung schlägt fehl. rustguac protokolliert dann eine Meldung, die mit `Chromium's sandbox could not start:` beginnt und die Ursache nennt, gefolgt von der eigenen Ausgabe von Chromium, und gibt sie im API-Fehler zurück.

### Betrieb unter Docker

Das Standard-seccomp-Profil von Docker erlaubt einem Container das Anlegen von Namespaces nur, wenn er `CAP_SYS_ADMIN` hat. Das rustguac-Image läuft als unprivilegierter Benutzer ohne diese Capability, daher kann weder die Namespace-Sandbox noch das SUID-Hilfsprogramm starten, und jede Websitzung schlägt fehl mit:

```
Chromium exited immediately (signal: 6 (SIGABRT)). Chromium's sandbox could not start: creating user, PID or network namespaces was refused. ...
```

SSH-, RDP- und VNC-Sitzungen sind nicht betroffen.

Starten Sie den Container mit dem seccomp-Profil, das mit rustguac ausgeliefert wird, [`contrib/docker/seccomp-chromium.json`](../contrib/docker/seccomp-chromium.json). Es ist das Standardprofil von Docker mit einer Änderung: `clone` und `unshare` dürfen User-, PID- und Netzwerk-Namespaces ohne `CAP_SYS_ADMIN` anlegen. Mount-, UTS-, IPC- und cgroup-Namespaces werden weiterhin verweigert, jede andere Regel ist unverändert, und das Profil gewährt keine Capabilities. Die Lockerung gilt für jeden Prozess im Container, nicht nur für Chromium, und User-Namespaces sind ein häufiger Einstiegspunkt für Kernel-Fehler, halten Sie den Kernel des Docker-Hosts also aktuell. Das Image enthält eine Kopie, die zu seiner Version passt:

```bash
docker run --rm --entrypoint cat sol1/rustguac:latest /opt/rustguac/seccomp-chromium.json > seccomp-chromium.json
docker run -d -p 8089:8089 --security-opt seccomp=seccomp-chromium.json sol1/rustguac:latest
```

In Docker Compose:

```yaml
services:
  rustguac:
    image: sol1/rustguac:latest
    security_opt:
      - seccomp=./seccomp-chromium.json
```

Docker liest die Datei beim Anlegen des Containers, extrahieren Sie das Profil nach einem Upgrade also erneut aus dem neuen Image.

Der Host-Kernel muss außerdem unprivilegierte User-Namespaces erlauben. Schränkt der Host sie ein, zum Beispiel mit einem sysctl oder einer AppArmor-Richtlinie, reicht das Profil allein nicht aus, und Websitzungen schlagen weiterhin mit demselben Fehler fehl.

Andere Optionen, und warum das Profil vorzuziehen ist:

| Option | Wirkung |
|--------|--------|
| `--security-opt seccomp=seccomp-chromium.json` | Empfohlen. Erlaubt nur die drei Namespace-Typen, die Chromium braucht. |
| `--security-opt seccomp=unconfined` | Funktioniert auch, schaltet aber die Syscall-Filterung für jeden Prozess im Container ab: rustguac, guacd, Xvnc und Chromium. Verwenden Sie es nur, wo kein eigenes Profil verwendet werden kann. |
| `--cap-add SYS_ADMIN` | Funktioniert auch, gewährt aber Mount- und viele andere administrative Operationen. Nicht empfohlen. |
| Betrieb als root (`--no-sandbox`) | Deaktiviert die Sandbox von Chromium vollständig. Nicht unterstützt. |

Das Profil funktioniert auch mit `--security-opt no-new-privileges`, weil die Namespace-Sandbox das SUID-Hilfsprogramm nicht braucht.

## API-Referenz

### Websitzung anlegen

```
POST /api/sessions
```

```json
{
  "session_type": "web",
  "url": "https://app.example.com",
  "username": "operator",
  "password": "secret",
  "width": 1920,
  "height": 1080,
  "autofill": "[{\"url\":\"https://app.example.com\",\"username\":\"$USERNAME\",\"password\":\"$PASSWORD\"}]",
  "allowed_domains": ["app.example.com"],
  "login_script": "my-login.js",
  "disable_copy": false,
  "disable_paste": false
}
```

| Feld | Typ | Erforderlich | Beschreibung |
|-------|------|----------|-------------|
| `session_type` | string | Ja | Muss `"web"` sein |
| `url` | string | Ja | Ziel-URL (`http://` oder `https://`) |
| `username` | string | Nein | Benutzername für automatisches Ausfüllen/Ersetzung im Skript |
| `password` | string | Nein | Passwort für automatisches Ausfüllen/Ersetzung im Skript |
| `width` | integer | Nein | Browserbreite in Pixeln (Standard: 1920, Bereich: 640-8192) |
| `height` | integer | Nein | Browserhöhe in Pixeln (Standard: 1080, Bereich: 480-8192) |
| `dpi` | integer | Nein | DPI der Anzeige (Standard: 96) |
| `autofill` | string | Nein | JSON-Array mit Anmeldedaten zum automatischen Ausfüllen (siehe [Natives automatisches Ausfüllen](#native-autofill)) |
| `allowed_domains` | array | Nein | Domain-Allowlist (siehe [Domain-Allowlist](#domain-allowlisting)) |
| `login_script` | string | Nein | Dateiname des Skripts in `login_scripts_dir` |
| `disable_copy` | boolean | Nein | Kopieren in die Zwischenablage deaktivieren (Standard: false) |
| `disable_paste` | boolean | Nein | Einfügen aus der Zwischenablage deaktivieren (Standard: false) |
| `jump_hosts` | array | Nein | SSH-Tunnel-Hops (siehe [SSH-Tunnel](#ssh-tunnels-for-web-sessions)) |
| `browser` | string | Nein | `"chromium"` oder `"firefox"`. Standard: `[web] default_browser`. Ad-hoc-Sitzungen verwenden immer die Modus- und Proxy-Einstellungen des Systems. |

### Felder von Einträgen in Verbindungen

Beim Anlegen von Einträgen über die Vault-Verbindungen (Oberfläche oder API) stehen dieselben Felder zur Verfügung:

```json
{
  "type": "web",
  "url": "https://app.example.com",
  "username": "operator",
  "password": "secret",
  "display_name": "Internal App",
  "autofill": "[{\"url\":\"https://app.example.com\",\"username\":\"$USERNAME\",\"password\":\"$PASSWORD\"}]",
  "allowed_domains": ["app.example.com"],
  "login_script": "my-login.js",
  "disable_copy": false,
  "disable_paste": false,
  "enable_recording": true,
  "browser": "firefox",
  "web_mode": "container",
  "web_proxy": "squid",
  "web_proxy_filter": true
}
```

| Feld | Werte | Standard (Feld weggelassen) |
|-------|--------|--------------------------|
| `web_mode` | `"container"`, `"host"` | `[web] default_mode` (`"container"`, sofern nicht gesetzt) |
| `browser` | `"chromium"`, `"firefox"` | `[web] default_browser` (`"chromium"`, sofern nicht gesetzt) |
| `web_proxy` | `"direct"` oder ein Name aus `[web.upstreams]` | `[web] proxy` (`"direct"`, sofern nicht gesetzt) |
| `web_proxy_filter` | `true`, `false` | `[web] proxy_filter` (`true`, sofern nicht gesetzt) |
| `web_policy` | Objekt, siehe [Browsereinstellungen pro Eintrag](#browser-settings-per-entry) | Standardwerte von rustguac (Kioskmodus an, keine zusätzlichen Regeln) |

## Fehlerbehebung

**Websitzungen schlagen mit „cannot reach the container runtime“ fehl:**
- Der Container-Modus ist der Standard. Installieren Sie Docker und erlauben Sie rustguac die Nutzung (`sudo usermod -aG docker rustguac`, dann rustguac neu starten), oder setzen Sie `[web] default_mode = "host"`. Die Karte **Websitzungen** auf der Admin-Seite zeigt, was fehlt.

**„the browser container did not become ready“:**
- Die Fehlermeldung enthält die letzte Ausgabe des Containers. Ein fehlendes Image bei `pull_images = false` oder eine Registry, die der Rechner nicht erreichen kann, schlägt ebenfalls hier fehl.

**Eine aufwendige Seite wird in einem Container leer (weiß), stürzt ab („Aw, Snap“, Fehlercode 9) oder ist langsam:**
- „Aw, Snap“ mit Fehlercode 9 bedeutet, dass ein Seitenprozess beendet wurde, fast immer vom Kernel, weil er `[web] memory_limit_mb` überschritten hat (im Kernel-Log des Hosts steht `Memory cgroup out of memory`). Erhöhen Sie das Limit.
- Eine leere Seite, nachdem sie zu laden begonnen hat, bedeutet meist, dass der Seitenprozess von Chromium abgestürzt ist, weil der Container `pids_limit` erreicht hat (Prozesse und Threads; im Kernel-Log des Hosts steht `fork rejected by pids controller`). Erhöhen Sie `[web] pids_limit`.
- Langsamer Bildaufbau: Der Browser rendert in Software, und eine Website voller Werbung oder Videos kann mehr als einen Kern auslasten. Erhöhen Sie `[web] cpu_limit`; `docker stats` zeigt einen Container, der an seinem CPU-Limit hängt.

**Eine Seite lädt im Host-Modus, aber nicht in einem Container:**
- Ihr Host oder einer der Hosts, von denen sie lädt, liegt außerhalb von `web_allowed_networks` oder `allowed_domains`. rustguac protokolliert `Web proxy refused a request` mit dem Ziel.

**Die Auswahlliste zum automatischen Ausfüllen erscheint nicht:**
- Prüfen Sie, ob die `url` im JSON für das automatische Ausfüllen mit dem Ursprung des Anmeldeformulars übereinstimmt (Schema + Host + Port). Zum Beispiel passt `https://app.example.com` nicht zu einem Formular unter `https://app.example.com:8443`.
- Prüfen Sie, ob das JSON für das automatische Ausfüllen gültig ist: Der Server protokolliert eine Warnung, wenn das Parsen fehlschlägt.
- Stellen Sie sicher, dass für den Eintrag ein Benutzername und ein Passwort gesetzt sind (die Platzhalter `$USERNAME`/`$PASSWORD` brauchen Werte zum Einsetzen).

**Die Domain-Sperre ist zu streng:**
- Denken Sie daran, dass Subdomains automatisch eingeschlossen sind: `example.com` hinzuzufügen erlaubt `*.example.com`.
- CDN-Domains müssen eventuell separat hinzugefügt werden (z. B. `cdn.example.com`, `fonts.googleapis.com`).
- Sehen Sie in die Adressleiste des Browsers: Zeigt sie „This site can't be reached“, wird die Domain blockiert.

**Das Anmeldeskript läuft nicht:**
- Das Skript muss ausführbar sein: `chmod +x /opt/rustguac/scripts/my-script.js`
- Prüfen Sie, ob die Konfiguration `login_scripts_dir` auf das richtige Verzeichnis zeigt.
- Suchen Sie in den Logs von rustguac nach Meldungen mit `[login-script]`: stdout/stderr des Skripts werden erfasst.
- Das Skript hat ein Zeitlimit (Standard 120 s). Erhöhen Sie bei Bedarf `login_script_timeout_secs`.

**Websitzung schlägt mit „Chromium's sandbox could not start“ fehl:**
- Chromium konnte seine Sandbox nicht anlegen und hat sich geweigert, ohne sie zu laufen. Die Meldung nennt die Ursache. Unter Docker starten Sie den Container mit dem seccomp-Profil, das unter [Betrieb unter Docker](#running-under-docker) beschrieben ist.
- Stellen Sie bei einer Installation auf dem Host sicher, dass unprivilegierte User-Namespaces erlaubt sind oder dass `/usr/lib/chromium/chrome-sandbox` (aus dem Paket `chromium-sandbox`) root gehört und den Modus 4755 hat.

**Der Browser zeigt einen leeren weißen Bildschirm (Host-Modus):**
- Die Xvnc-Anzeige ist möglicherweise noch nicht bereit. Suchen Sie in den Logs nach Startfehlern von Xvnc.
- Prüfen Sie, ob `chromium_path` und `xvnc_path` in der Konfiguration auf gültige Programme zeigen.
- Stellen Sie sicher, dass der Systembenutzer `rustguac` ein echtes Home-Verzeichnis hat (`/home/rustguac`): Der crashpad-Handler von Chromium stürzt ohne eines ab.

**Banner „Controlled by automated test software“ oder „unsupported command-line flag“ (Host-Modus):**
- Jeder Browser im Host-Modus wird mit `--host-rules` gestartet (siehe [Sicherheitshärtung von Chromium](#chromium-security-hardening)), wozu Chromium eine Leiste „unsupported command-line flag“ anzeigt; ist `allowed_domains` gesetzt, ersetzt `--enable-automation` sie durch die Leiste „automated test software“. `CommandLineFlagSecurityWarningsEnabled: false` in der verwalteten Richtlinie blendet beide aus. Es steht ab 1.17.4 in der Richtlinie, die das Paket, `install.sh` und das Docker-Image installieren; ergänzen Sie es in `/etc/chromium/policies/managed/rustguac.json` bei einer auf anderem Weg erstellten Installation. Die Leisten sind rein kosmetisch.

**Zertifikatsfehler bei Verwendung von SSH-Tunneln (Host-Modus):**
- Im Host-Modus erwartetes Verhalten; der Container-Modus behält die ursprüngliche URL. Beim Tunneln wird die URL zu `127.0.0.2:{port}` umgeschrieben, was nicht zum TLS-Zertifikat des Ziels passt. Der Benutzer kann die Warnung wegklicken oder HTTP verwenden, wenn der Tunnel vertrauenswürdig ist.
