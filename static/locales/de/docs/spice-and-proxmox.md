---
source_sha256: dee2de9a10343a54eea49ce1cc8eb99d26b99006408440471cc6a628f6900fe1
---

# SPICE- und Proxmox-VE-Sitzungen

rustguac bietet zwei Sitzungstypen, die auf dem Fernanzeigeprotokoll SPICE aufbauen:

- **SPICE** (`spice`) verbindet sich direkt mit einem SPICE-Server, etwa der Konsole einer libvirt/QEMU-VM. Sie geben einen Host, einen Port und optional ein Passwort an, dazu Einstellungen für TLS, CA, Zertifikatsinhaber und SPICE-Proxy.
- **Proxmox-VE-Konsole** (`proxmox`) öffnet die Konsole einer Proxmox-VE-VM. Sie geben die PVE-API-URL, eine VM-ID und einen API-Token an. Beim Verbinden fordert rustguac von der Proxmox-API ein einmaliges SPICE-Ticket an und verbindet sich damit. Der API-Token ist das einzige Geheimnis, das gespeichert wird.

Beide Typen laufen über das SPICE-Plugin von guacd, daher braucht der Browser weder SPICE-Client noch Plugin.

Verwenden Sie für Proxmox-VE-VMs den Typ Proxmox-VE-Konsole statt reinem SPICE. Proxmox-SPICE-Tickets sind nur einmal verwendbar und laufen nach etwa 30 Sekunden ab, daher kann ein in einem SPICE-Eintrag gespeichertes Passwort nicht funktionieren. Der Proxmox-Typ holt bei jedem Verbinden ein neues Ticket.

## Voraussetzungen

### guacd mit SPICE-Unterstützung

SPICE benötigt das SPICE-Plugin von guacd, `libguac-client-spice`. Das Upstream-Projekt guacamole-server enthält es noch nicht. rustguac fügt es mit dem eigenen Patch `008-spice-protocol.patch` hinzu, der den Upstream-Pull-Request [apache/guacamole-server#688](https://github.com/apache/guacamole-server/pull/688) (GUACAMOLE-261) enthält. Zum Bauen wird `libspice-client-glib-2.0-dev` benötigt, und guacd muss mit `--with-spice` konfiguriert werden. Zur Laufzeit wird `libspice-client-glib-2.0-8` benötigt. Siehe [guacamole-server-Patches](installation.md#guacamole-server-patches).

| Installationsart | SPICE im mitgelieferten guacd |
|----------------|----------------------------|
| Debian-Paket (`.deb`) | Ja ab **v1.12.0**. Die Pakete von v1.9.0 bis v1.11.0 wurden ohne SPICE gebaut. |
| Docker-Image | Ja ab **v1.9.8**. Die Images von v1.9.0 bis v1.9.7 haben das Plugin kompiliert, aber die Laufzeitbibliothek, gegen die es gelinkt ist, nicht mitgeliefert ([#195](https://github.com/sol1/rustguac/issues/195)). |
| `install.sh` (Bare Metal, Debian 13) | Ja. Es installiert `libspice-client-glib-2.0-dev` und baut guacd mit `--with-spice`. |
| RPM (`build-rpm.sh`) | Nicht garantiert. Der RPM-Build übergibt `--with-spice` nicht und führt die Plugin-Prüfung nicht aus. |

Das `configure` von guacd lässt ein Protokoll, dessen Bibliothek fehlt, stillschweigend weg, selbst wenn Sie es mit `--with-spice` anfordern. So ist das SPICE-Plugin in den oben genannten `.deb`-Builds verloren gegangen. Die Builds für Docker, `.deb` und `install.sh` führen jetzt nach `make install` das Skript `scripts/check-guacd-plugins.sh` aus, und der Build schlägt fehl, wenn das Plugin rdp, ssh, vnc oder spice oder `guacenc` fehlt.

So prüfen Sie eine bestehende Installation:

```bash
ls /opt/rustguac/lib/libguac-client-spice.so*
ldd /opt/rustguac/lib/libguac-client-spice.so.0 | grep "not found"
```

Der erste Befehl sollte das Plugin auflisten, der zweite sollte nichts ausgeben. Wenn eine SPICE- oder Proxmox-Verbindung fehlschlägt und guacd `Support for protocol "spice" is not installed` protokolliert, hat guacd kein funktionierendes SPICE-Plugin. Aktualisieren Sie auf eine Version, die es enthält (siehe Tabelle oben).

### Netzwerkzugriff

| Von | Nach | Verwendet von |
|------|----|---------|
| guacd | SPICE-Server `hostname` und Port (oder TLS-Port) | SPICE |
| rustguac | PVE-API, meist `https://<node>:8006` | Proxmox VE |
| guacd | Der SPICE-Proxy, den Proxmox zurückgibt, meist `http://<node>:3128` | Proxmox VE |

rustguac und guacd laufen auf demselben Host oder im selben Container. rustguac löst den SPICE-`hostname` außerdem selbst auf, für die Prüfung der [Allowlist](#network-allowlists). Dass Port 8006 funktioniert, reicht für Proxmox nicht: Die Konsole selbst läuft über den SPICE-Proxy auf Port 3128 ([#218](https://github.com/sol1/rustguac/issues/218)).

### Vault (für Einträge unter Verbindungen)

Einträge unter Verbindungen, einschließlich des Proxmox-API-Tokens, werden in Vault oder OpenBao gespeichert (siehe [Vault-/OpenBao-Verbindungen](integrations.md#vault--openbao-connections)). Ohne Vault können Sie beide Sitzungstypen weiterhin ad hoc über die [API](#ad-hoc-sessions-via-the-api) erstellen.

## SPICE-Einträge

Admins legen Einträge im Editor unter Verbindungen an: Wählen Sie **Neuer Eintrag** und setzen Sie dann **Typ** auf **SPICE**.

| Feld | Eintragsfeld | Beschreibung |
|-------|-------------|-------------|
| Hostname | `hostname` | Hostname oder IP des SPICE-Servers (Pflichtfeld) |
| Port | `port` | SPICE-Port (Standard 5900) |
| Passwort | `password` | SPICE-Passwort / -Ticket. Wird in Vault gespeichert und nie an den Browser zurückgesendet. |
| Farbtiefe | `color_depth` | 8, 16, 24 oder 32 Bit. Standard 24 Bit. |
| Über TLS verbinden | `spice_tls` | Verbindung über TLS. Siehe [SPICE-TLS](#spice-tls). |
| TLS-Port | `spice_tls_port` | Der TLS-Port des Servers, wenn er sich von Port unterscheidet |
| Zertifikat ignorieren | `ignore_cert` | Jedes TLS-Zertifikat akzeptieren (unsicher) |
| CA-Zertifikat | `spice_ca_cert` | PEM-CA-Zertifikat zur Prüfung des TLS-Zertifikats des Servers (optional) |
| Zertifikatsinhaber | `spice_cert_subject` | Erwarteter Inhaber (Subject) des TLS-Zertifikats, z. B. `OU=..., CN=...` (optional) |
| Proxy | `spice_proxy` | URL des SPICE-Proxys, z. B. `http://proxy.example.com:3128` (optional). Nur für Einträge und Admins: in Ad-hoc-Sitzungen von Nicht-Admins ignoriert. Ein `http://`-Proxy wird guacd als die Adresse übergeben, zu der er auflöst. |
| Beim Verbinden nach Anmeldedaten fragen | `prompt_credentials` | Beim Verbinden nach Anmeldedaten fragen, statt die gespeicherten zu verwenden |

Ein SPICE-Eintrag ohne gespeichertes Passwort fragt ebenfalls beim Verbinden nach: Seine Schaltfläche heißt dann **Anmelden...** statt **Verbinden**. Abgefragte Anmeldedaten werden nur für diese Sitzung verwendet und nie gespeichert (siehe [Abfrage von Anmeldedaten](integrations.md#credential-prompting)).

Der Editor hat für SPICE-Einträge kein Feld Monitore. Um einem SPICE-Eintrag mehr als einen Monitor zu geben, setzen Sie `max_monitors` über die [Eintrags-API](api.md#post-apiaddressbookfoldersscopefolderentries-admin) (siehe [Mehrere Monitore](#multi-monitor)). Wird der Eintrag danach im Editor gespeichert, entfernt das `max_monitors` wieder, setzen Sie es daher zuletzt.

## Einträge vom Typ Proxmox-VE-Konsole

Setzen Sie **Typ** auf **Proxmox-VE-Konsole**.

| Feld | Eintragsfeld | Beschreibung |
|-------|-------------|-------------|
| PVE-API-URL | `proxmox_url` | Basis-URL der PVE-API, einschließlich Schema und Port, z. B. `https://pve.example.internal:8006` (Pflichtfeld). Nur Schema, Host und Port: Eine URL mit Pfad, Query oder Benutzername wird abgelehnt. |
| Knoten | `proxmox_node` | Clusterknoten, auf dem die VM läuft. Optional: Leer lassen, um ihn [automatisch zu ermitteln](#node-auto-detection). |
| VM-ID | `proxmox_vmid` | ID der QEMU-VM, deren Konsole geöffnet werden soll (Pflichtfeld) |
| Token-ID | `proxmox_token_id` | ID des API-Tokens, `user@realm!tokenid`, z. B. `rustguac@pve!rustguac` |
| Token-Secret | `proxmox_token_secret` | Secret des API-Tokens (der UUID-Teil), z. B. `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`. Nur schreibbar: siehe [So wird der Token gespeichert](#how-the-token-is-stored). |
| Farbtiefe | `color_depth` | 8, 16, 24 oder 32 Bit. Standard 24 Bit. |
| Monitore | `max_monitors` | 1 bis 4 im Editor. Der Gast muss mehr als eine SPICE-Anzeige (Head) unterstützen. Siehe [Mehrere Monitore](#multi-monitor). |
| TLS-Zertifikat des PVE-Clusters prüfen | `proxmox_verify_tls` | Standardmäßig an (ein Eintrag ohne das Feld prüft). Siehe [TLS-Prüfung für Proxmox](#tls-verification-for-proxmox). |

In der Eintragsliste zeigt die Spalte Host die API-URL und die VM-ID (`https://pve.example.internal:8006 · VM 100`). Die Spalte Benutzer zeigt die Token-ID. Proxmox-Einträge fragen nie nach Anmeldedaten: Der Token ist alles, was sie brauchen.

## Gemeinsame Eintragseinstellungen

Diese Abschnitte des Editors gelten für beide Typen:

- **Zwischenablage**: *Kopieren aus der Zwischenablage deaktivieren* und *Einfügen in die Zwischenablage deaktivieren* werden als `disable-copy` / `disable-paste` an das SPICE-Plugin von guacd übergeben (siehe [Steuerung der Zwischenablage](security.md#clipboard-control)).
- **Aufzeichnungseinstellungen**: rustguac zeichnet SPICE- und Proxmox-Sitzungen genauso auf wie jede andere Sitzung, im Guacamole-Format, und Überschreibungen pro Eintrag funktionieren genauso. Terminalprotokolle gibt es nur für SSH.
- **SSH-Tunnel / Jump-Hosts**: siehe [SSH-Tunnel und Jump-Hosts](#ssh-tunnels-and-jump-hosts).

Der Editor zeigt für diese Typen keine Einstellungen für Dateiübertragung, Wake-on-LAN, RemoteApp oder Videoleistung. Audio ist für SPICE-Sitzungen nicht aktiviert: rustguac sendet guacd immer `enable-audio=false`.

## Der Proxmox-API-Token

### Format und Berechtigungen

Ein Proxmox-API-Token besteht aus zwei Teilen:

- **Token-ID**: `user@realm!tokenid`, zum Beispiel `rustguac@pve!rustguac`. Dieser Teil ist nicht geheim, und rustguac zeigt ihn in der Liste unter Verbindungen an.
- **Token-Secret**: eine UUID wie `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`.

rustguac fügt beide zu `user@realm!tokenid=secret` zusammen und sendet sie bei jeder Anfrage an die PVE-API als Header `Authorization: PVEAPIToken=...`.

Auf der Ziel-VM braucht der Token:

| Berechtigung | Benötigt für |
|-----------|------------|
| `VM.Console` | Öffnen der Konsole (der Aufruf `spiceproxy`) |
| `VM.Audit` | [Automatische Ermittlung des Knotens](#node-auto-detection), wenn Knoten leer bleibt |

Ist das Secret leer, behandelt rustguac die Token-ID als vollständige Zeichenkette `id=secret`. Die API akzeptiert diese Form, verwenden Sie sie aber nicht in einem Eintrag unter Verbindungen: Die Token-ID wird in der Liste unter Verbindungen angezeigt und an den Browser zurückgegeben, ein dort eingetragenes Secret wäre also offengelegt. Verwenden Sie die beiden Felder.

### So wird der Token gespeichert

- Der Token wird mit dem Rest des Eintrags in Vault gespeichert, zum Beispiel unter `rustguac/shared/<folder>/<entry>` (siehe [Pfadstruktur von KV v2](integrations.md#kv-v2-path-structure)).
- Das Secret ist **nur schreibbar**. Kein Lese-Endpunkt gibt es zurück. Stattdessen tragen Einträge einen booleschen Wert `has_proxmox_token_secret`, und der Editor zeigt im Feld Token-Secret *(leer lassen, um den vorhandenen Wert zu behalten)* an.
- Wird der Editor mit leerem Secret-Feld gespeichert, bleibt das gespeicherte Secret erhalten. API-Updates, die `proxmox_token_secret` weglassen, behalten es ebenfalls (siehe [`PUT .../entries/:entry`](api.md#put-apiaddressbookfoldersscopefolderentriesentry-admin)).
- Das Verschieben oder Klonen eines Eintrags erfolgt auf dem Server anhand des gespeicherten Eintrags, sodass das Token-Secret erhalten bleibt (seit v1.10.3).
- Das SPICE-Ticket wird nie gespeichert. rustguac holt bei jedem Verbinden ein neues.

### Automatische Ermittlung des Knotens

Die Konsolen-API ist knotenbezogen (`/nodes/{node}/qemu/{vmid}/spiceproxy`). Ist **Knoten** leer, ruft rustguac zuerst `GET /api2/json/cluster/resources?type=vm` auf und übernimmt den `node` der VM mit dieser ID. Das ist dieselbe Abfrage, die auch die Proxmox-Weboberfläche durchführt. Sie können dann **PVE-API-URL** auf einen beliebigen Knoten im Cluster zeigen lassen und nur die VM-ID angeben, und die Konsole öffnet sich auch dann noch, wenn die VM auf einen anderen Knoten migriert wurde.

Findet die Abfrage die VM nicht, schlägt die Verbindung mit `VM <id> not found in the cluster (check the VM id, or that the token can see it)` fehl. Das bedeutet, dass die VM-ID falsch ist oder der Token kein `VM.Audit` auf der VM hat.

### Das einmalige SPICE-Ticket und der Ablauf über den Proxy

Jedes Verbinden durchläuft diese Abfolge:

```text
Browser
    |
    | 1. Connect (Connections entry, or POST /api/sessions)
    v
rustguac ---- 2. GET /api2/json/cluster/resources?type=vm ----------> PVE API (:8006)
    |            (only when Node is blank: VM ID -> node)
    |
    |    ---- 3. POST /api2/json/nodes/{node}/qemu/{vmid}/spiceproxy --> PVE API
    |    <--- host, proxy, tls-port, password (one-time ticket),
    |         ca, host-subject
    |
    | 4. Guacamole protocol: SPICE connect args,
    |    ticket as the SPICE password
    v
guacd (SPICE plugin)
    |
    | 5. Through the SPICE proxy (HTTP CONNECT), then SPICE over TLS
    v
SPICE proxy (http://<node>:3128) ---> VM console (tls-port)
```

1. rustguac liest den Eintrag und seinen Token aus Vault (oder übernimmt sie aus einer Ad-hoc-Anfrage).
2. Ist Knoten leer, ermittelt rustguac ihn anhand der VM-ID.
3. rustguac ruft den Endpunkt `spiceproxy` auf. Die Antwort enthält:
   - `host`: ein undurchsichtiges Routing-Token (`pvespiceproxy:...`), mit dem der SPICE-Proxy die VM findet
   - `proxy`: die URL des Proxys, über den verbunden wird
   - `tls-port`: der zu verwendende TLS-Port
   - `password`: das einmalige Ticket
   - `ca`: die CA des Clusters
   - `host-subject`: der erwartete Zertifikatsinhaber
4. rustguac übergibt diese sofort, in derselben Anfrage, an guacd. Das Ticket ist etwa 30 Sekunden gültig und kann einmal verwendet werden. rustguac protokolliert weder den Token noch das Ticket. Schlägt ein Proxmox-Aufruf fehl, nennt die Fehlermeldung den HTTP-Status und einen Hinweis, und die eigene Meldung von Proxmox landet nur im Protokoll von rustguac; nur eine erfolgreiche Antwort enthält ein Ticket, und dieses landet nie in einer Fehlermeldung oder im Protokoll.
5. guacd verbindet sich mit dem SPICE-Proxy, der die Verbindung an die Konsole der VM weiterleitet. Proxmox-SPICE funktioniert nur mit TLS, daher sendet rustguac guacd nur den TLS-Port.

Die Proxy-URL ist das, was Proxmox zurückgibt, und Proxmox liefert den **Namen** des Knotens, nicht die Adresse, die Sie in `proxmox_url` verwendet haben (zum Beispiel `http://pve.example.internal:3128`). rustguac sendet keine `proxy`-Überschreibung, daher wählt Proxmox den Proxy selbst, standardmäßig den Knoten, der die API-Anfrage bearbeitet hat. Sofern Sie keine Jump-Hosts verwenden, muss der Rechner, auf dem rustguac und guacd laufen, diesen Namen auflösen und auf Port 3128 erreichen können.

Die Liste Aktive Sitzungen zeigt als Hostname einer Proxmox-Sitzung das Routing-Token von Proxmox (`pvespiceproxy:...`), nicht den Knotennamen.

## SPICE-TLS

### Direkte SPICE-Einträge

| Einstellung | Wirkung |
|---------|--------|
| **Über TLS verbinden** aus | Reines SPICE zu `hostname:port`. |
| **Über TLS verbinden** an | rustguac sendet guacd nur den TLS-Port und keinen unverschlüsselten Port, die Verbindung läuft also ausschließlich über TLS. **TLS-Port** ist der TLS-Port des Servers. Ist er leer, verwendet die TLS-Verbindung **Port**. |
| **CA-Zertifikat** | PEM-CA zur Prüfung des Serverzertifikats, für Server, deren Zertifikat nicht von einer öffentlichen CA signiert ist (z. B. eine libvirt- oder Proxmox-Cluster-CA). |
| **Zertifikatsinhaber** | Legt den erwarteten Zertifikatsinhaber fest, z. B. `OU=PVE Cluster Node,CN=pve.example.internal`. Ist er gesetzt, prüft guacd den Zertifikatsinhaber statt des Hostnamens. |
| **Zertifikat ignorieren** | Schaltet die Zertifikatsprüfung ab. Nur für Tests oder für selbstsignierte Anzeigen, die Sie anders nicht prüfen können. |
| **Proxy** | guacd verbindet sich über diesen SPICE-Proxy, z. B. `http://proxy.example.com:3128`. |

### TLS-Prüfung für Proxmox

Für Proxmox-Einträge steuert eine einzige Einstellung, **TLS-Zertifikat des PVE-Clusters prüfen** (`proxmox_verify_tls`), beide TLS-Verbindungen. Sie ist eingeschaltet, sofern der Eintrag (oder eine API-Anfrage) sie nicht auf `false` setzt:

| | An (Standard) | Aus |
|-|--------------|-----|
| PVE-API (`proxmox_url`) | Geprüft gegen den System-Truststore des Rechners (oder Containers), auf dem rustguac läuft, plus `[proxmox] ca_file`, oder akzeptiert über einen festgelegten Fingerabdruck in `[proxmox] tls_fingerprints` | Zertifikat wird nicht geprüft |
| SPICE-Konsole | Geprüft gegen die Cluster-CA (`ca`) und festgelegt auf den Zertifikatsinhaber (`host-subject`), beide aus der Antwort von `spiceproxy` | Zertifikat wird nicht geprüft |

Bei ausgeschalteter Prüfung gehen das API-Token und das Konsolenticket an jeden, der unter der API-Adresse antwortet, sodass jeder auf dem Netzwerkpfad zwischen rustguac und dem Cluster das Token abgreifen kann. rustguac protokolliert für jede Sitzung, die ohne Prüfung läuft, eine Warnung.

Proxmox liefert eine selbstsignierte Cluster-CA aus. Hat die PVE-API kein Zertifikat einer CA, der der rustguac-Host bereits vertraut, fügen Sie eine Zeile zu `config.toml` hinzu (siehe [Abschnitt `[proxmox]`](configuration.md#proxmox-section)) und starten Sie rustguac neu:

```toml
[proxmox]
# Entweder der Cluster-CA vertrauen (/etc/pve/pve-root-ca.pem von einem beliebigen Knoten kopieren):
ca_file = "/etc/rustguac/pve-root-ca.pem"
# oder das API-Zertifikat selbst festlegen (ein Fingerabdruck pro Knoten-URL):
tls_fingerprints = ["AB:CD:...:EF"]
```

Mit `ca_file` muss das API-Zertifikat den Namen oder die Adresse tragen, die in `proxmox_url` verwendet wird. Die eigenen Knotenzertifikate von Proxmox tragen den Knotennamen, seinen FQDN und seine Adressen. Ein festgelegter Fingerabdruck wird unabhängig von den Namen oder dem Aussteller des Zertifikats akzeptiert; Sie finden ihn auf dem Knoten unter **System > Certificates** oder mit `openssl x509 -in /etc/pve/local/pve-ssl.pem -noout -fingerprint -sha256` auf dem Knoten (verwenden Sie `pveproxy-ssl.pem`, wenn ein eigenes Zertifikat installiert ist). Lehnt rustguac ein Zertifikat ab, nennt die Fehlermeldung den Fingerabdruck dieses Zertifikats und diese Einstellungen; vergleichen Sie den Fingerabdruck mit dem des Knotens, bevor Sie ihn festlegen.

#### Upgrade von 1.17.3 oder älter

Die Prüfung war früher standardmäßig ausgeschaltet. Jetzt ist sie für jede Proxmox-Sitzung eingeschaltet, deren Eintrag oder Anfrage nichts anderes angibt:

- Einträge, die im Verbindungseditor mit deaktiviertem Kontrollkästchen gespeichert wurden, speichern `proxmox_verify_tls: false` und verbinden sich daher weiterhin ohne Prüfung, mit einer Warnung im Log. Setzen Sie das Häkchen, sobald dem Cluster vertraut wird.
- Über die API ohne das Feld angelegte Einträge und Ad-hoc-API-Sitzungen ohne das Feld prüfen nun. Gegen einen selbstsignierten Cluster schlagen sie mit `Proxmox node lookup failed: PVE API TLS: the certificate could not be verified ...` (oder `Proxmox SPICE broker failed: ...`) fehl, bis `[proxmox] ca_file` oder `tls_fingerprints` gesetzt ist.

## SSH-Tunnel und Jump-Hosts

Beide Sitzungstypen können über eine Kette von SSH-Jump-Hosts laufen. Konfigurieren Sie die Kette im Eintragseditor unter **SSH-Tunnel / Jump-Hosts** oder mit `jump_hosts` in einer API-Anfrage. Wie die Kette funktioniert und wie Anmeldedaten pro Hop funktionieren, beschreibt [SSH-Tunnel / Jump-Hosts über mehrere Hops](integrations.md#ssh-tunnel--multi-hop-jump-hosts).

**SPICE.** Der Tunnel leitet an den SPICE-Server weiter. Mit TLS leitet er an den TLS-Port weiter (oder an Port, wenn TLS-Port leer ist), sonst an den unverschlüsselten Port. guacd verbindet sich dann mit dem lokalen Ende des Tunnels auf `127.0.0.2`. Der Server präsentiert in beiden Fällen dasselbe Zertifikat, sodass eine Prüfung über **Zertifikatsinhaber** auch durch den Tunnel besteht. Ohne Zertifikatsinhaber prüft guacd das Zertifikat gegen den Hostnamen, den es anwählt, `127.0.0.2`, zu dem das Zertifikat nicht passt. Setzen Sie bei getunnelten TLS-Einträgen **Zertifikatsinhaber**.

**Proxmox VE.** rustguac baut die Tunnel selbst auf, zwei über dieselbe Kette:

1. **Die PVE-API.** rustguac ruft `cluster/resources` und `spiceproxy` über einen Tunnel zu Host und Port der API auf (8006, wenn die URL keinen Port enthält). Die Aufrufe nennen weiterhin den API-Host, daher wird das Zertifikat wie bei einer direkten Verbindung geprüft (mit eingeschaltetem **Prüfen**, dem Standard).
2. **Der SPICE-Proxy.** rustguac tunnelt zu Host und Port des Proxys, die Proxmox zurückgibt (3128, wenn kein Port angegeben ist), und lässt guacd auf das lokale Ende zeigen. Die SPICE-TLS-Verbindung läuft innerhalb des CONNECT-Tunnels des Proxys. Mit eingeschaltetem **Prüfen** wird das Zertifikat der Konsole daher weiterhin gegen Cluster-CA und Zertifikatsinhaber geprüft.

Über Jump-Hosts löst der letzte Bastion-Host den Knotennamen des Proxys auf, daher muss nur der Bastion-Host ihn auflösen können, nicht der rustguac-Host. Tunnelfehler werden als `Proxmox API tunnel failed: ...` oder `Proxmox SPICE proxy tunnel failed: ...` gemeldet.

## Netzwerk-Allowlists

SPICE- und Proxmox-Ziele werden gegen `vnc_allowed_networks` geprüft (siehe [Netzwerk-Allowlists](security.md#network-allowlists-ssrf-protection) und [Allowlists für Verbindungen](configuration.md#connection-allowlists)). Wie die anderen Allowlists erlaubt sie standardmäßig nur localhost:

```toml
# Schlüssel auf oberster Ebene: vor jede [section]-Überschrift setzen
vnc_allowed_networks = ["127.0.0.0/8", "::1/128", "192.0.2.0/24"]
```

Was geprüft wird, hängt davon ab, wer die Sitzung erstellt:

| Ziel | Eintrag unter Verbindungen oder Admin | Ad-hoc-Sitzung eines Nicht-Admins |
|--------|-----------------------------|---------------------------------|
| SPICE-`hostname` (keine Jump-Hosts) | `vnc_allowed_networks` | `vnc_allowed_networks` |
| Host aus Proxmox-`proxmox_url` | Nicht geprüft | `vnc_allowed_networks` |
| Von Proxmox zurückgegebener SPICE-Proxy | Nicht geprüft | `vnc_allowed_networks` |
| Erster Jump-Host | Nicht geprüft | `ssh_allowed_networks` |
| Alles hinter einem Jump-Host | Nicht geprüft (der Bastion-Host löst es auf) | Nicht geprüft (der Bastion-Host löst es auf) |

Proxmox-Cluster in Einträgen und in von Admins erstellten Sitzungen werden nicht gegen die Allowlist geprüft, weil Cluster oft außerhalb der Zielnetze liegen; sie dürfen trotzdem nicht rustguacs eigene Adresse `127.0.0.2` sein. Bei Nicht-Admins prüft rustguac die Proxmox-API-URL und den SPICE-Proxy, weil es die API selbst aufruft und guacd sich dann mit dem Proxy verbindet, den die API nennt. Jede Adresse, zu der der API-Host auflöst, muss innerhalb von `vnc_allowed_networks` liegen. Ein abgewiesenes Proxmox-Ziel schlägt mit einer Fehlermeldung fehl, die mit `Proxmox API: host ...` oder `Proxmox SPICE proxy: host ...` beginnt und mit `not in the allowed network list` endet (siehe [Ad-hoc-Sitzungen von Nicht-Admins](security.md#ad-hoc-sessions-from-non-admins)).

rustguac löst den API-Host einmal auf und richtet seine API-Aufrufe an diese Adresse, wobei es den Namen für TLS beibehält. Es folgt keinen Weiterleitungen der API und verwendet für diese Aufrufe kein `HTTP_PROXY` / `HTTPS_PROXY` aus seiner Umgebung. Lehnt die API einen Aufruf ab, nennt die Fehlermeldung den HTTP-Status und einen Hinweis (bei 401 und 403); die eigene Begründung von PVE geht ins rustguac-Log, nicht an den, der die Sitzung angefordert hat.

guacd erhält die Adresse, die die Prüfung bestanden hat, nie einen Namen, den es erneut auflösen würde: immer für den SPICE-Proxy und für einen SPICE-`hostname` wie unter [Netzwerk-Allowlists](security.md#network-allowlists-ssrf-protection) beschrieben. Für eine Ad-hoc-Sitzung eines Nicht-Admins bedeutet das, dass ein auf einen Namen ausgestelltes Zertifikat eines SPICE-Servers **Zertifikatsinhaber** (oder **Zertifikat ignorieren**) braucht.

## Ad-hoc-Sitzungen über die API

Ad-hoc-Sitzungen für SPICE und Proxmox werden mit [`POST /api/sessions`](api.md#post-apisessions) erstellt, was die Rolle **poweruser** oder höher erfordert. Das Formular auf der Seite **Sitzungen** und Schnellverbindungslinks (`GET /api/connect`) bieten nur SSH, RDP, VNC und Web an (plus VDI auf der Seite Sitzungen). Keins von beiden kann eine SPICE- oder Proxmox-Sitzung starten.

### SPICE

```bash
curl -X POST https://rustguac.example.com/api/sessions \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "session_type": "spice",
    "hostname": "192.0.2.20",
    "port": 5900,
    "password": "xxxxxxxx"
  }'
```

Mit TLS, festgelegtem Zertifikatsinhaber und SPICE-Proxy:

```json
{
  "session_type": "spice",
  "hostname": "192.0.2.20",
  "password": "xxxxxxxx",
  "spice_tls": true,
  "spice_tls_port": 5901,
  "spice_cert_subject": "CN=spice.example.com",
  "spice_proxy": "http://192.0.2.5:3128"
}
```

### Proxmox VE

```bash
curl -X POST https://rustguac.example.com/api/sessions \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "session_type": "proxmox",
    "proxmox_url": "https://pve.example.internal:8006",
    "proxmox_vmid": 100,
    "proxmox_token_id": "rustguac@pve!rustguac",
    "proxmox_token_secret": "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
  }'
```

`proxmox_node` ist weggelassen, daher ermittelt rustguac den Knoten automatisch. Das API-Zertifikat wird geprüft (siehe [TLS-Prüfung für Proxmox](#tls-verification-for-proxmox)). Dieselbe Anfrage über einen Bastion-Host:

```json
{
  "session_type": "proxmox",
  "proxmox_url": "https://pve.example.internal:8006",
  "proxmox_vmid": 100,
  "proxmox_token_id": "rustguac@pve!rustguac",
  "proxmox_token_secret": "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
  "jump_hosts": [
    {
      "hostname": "bastion.example.com",
      "port": 22,
      "username": "jump-user",
      "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n...\n-----END OPENSSH PRIVATE KEY-----\n"
    }
  ]
}
```

Die vollständigen Feldlisten stehen unter [`POST /api/sessions`](api.md#post-apisessions). Die Antwort enthält `client_url` und `ws_url`, wie bei jeder anderen Sitzung. rustguac holt das Proxmox-Ticket beim Erstellen der Sitzung, öffnen Sie die Sitzung daher zügig. Wie Sie eine Sitzung ohne OIDC-Anmeldung an einen Browser übergeben, beschreibt [Headless-API-Integration](api.md#headless-api-integration).

Um Einträge über die API zu verwalten, verwenden Sie [`POST /api/addressbook/folders/:scope/:folder/entries`](api.md#post-apiaddressbookfoldersscopefolderentries-admin) mit `"type": "spice"` oder `"type": "proxmox"` und denselben Feldern `spice_*` / `proxmox_*`.

## Mehrere Monitore

SPICE- und Proxmox-Sitzungen können sich über mehr als einen Monitor erstrecken. `max_monitors` ist die Gesamtzahl der Monitore (Standard 1). guacd erhält `secondary-monitors = max_monitors - 1`. Setzen Sie den Wert über das Feld **Monitore** bei Proxmox-Einträgen (1 bis 4) oder mit `max_monitors` in einer Eintrags- oder Sitzungsanfrage.

Der Gast muss mehr als einen Anzeige-Head bereitstellen. Ein Windows-Gast stellt jeden Head als eigenes QXL-Gerät bereit; ein Linux-Gast verwendet ein einzelnes QXL-Gerät mit mehreren Heads. Im Client listet das Panel Steuerung die Monitore auf. Jeder zusätzliche Monitor öffnet sich in einem eigenen Browserfenster, erlauben Sie daher Pop-ups für die rustguac-Website. Ziehen Sie jedes Fenster auf einen physischen Bildschirm und drücken Sie F11, um es in den Vollbildmodus zu schalten.

## Fehlerbehebung

Die API meldet Fehler als `400` mit `{"error": "validation error: ..."}`. Das rustguac-Log enthält dieselbe Meldung unter `Session creation failed`.

**guacd protokolliert `Support for protocol "spice" is not installed`:**
- guacd hat kein funktionierendes SPICE-Plugin. Das betraf die Docker-Images von v1.9.0 bis v1.9.7 ([#195](https://github.com/sol1/rustguac/issues/195)) und die `.deb`-Pakete von v1.9.0 bis v1.11.0. Aktualisieren Sie und prüfen Sie dann mit den Befehlen unter [Voraussetzungen](#guacd-with-spice-support).
- Installieren Sie für einen eigenen guacd-Build `libspice-client-glib-2.0-dev` und konfigurieren Sie mit `--with-spice`. Ohne die Bibliothek lässt `configure` SPICE ohne Fehlermeldung weg.

**Eine Proxmox-Verbindung hängt, obwohl der Knotenname automatisch ermittelt wurde:**
- Dass die automatische Ermittlung funktioniert, beweist nur, dass Port 8006 (die API) erreichbar ist. Die Konsole braucht außerdem den SPICE-Proxy auf Port 3128 des Knotens, den Proxmox zurückgibt ([#218](https://github.com/sol1/rustguac/issues/218)). Prüfen Sie, ob der Rechner, auf dem guacd läuft, ihn erreichen kann.
- Prüfen Sie den Wert `proxy=` in der rustguac-Logzeile `Creating Proxmox VE SPICE console session`. Er ist ein Knoten**name** (z. B. `http://pve.example.internal:3128`), auch wenn `proxmox_url` eine IP-Adresse verwendet, weil die Proxmox-API genau das zurückgibt. Stellen Sie sicher, dass dieser Name vom rustguac-Host aus aufgelöst wird (bzw. bei Docker innerhalb des Containers). DNS ist die verlässliche Lösung. Sie können die Verbindung auch über einen [Jump-Host](#ssh-tunnels-and-jump-hosts) leiten, der den Namen auflösen kann.

**`Proxmox node lookup failed: ...`:**
- `VM <id> not found in the cluster (check the VM id, or that the token can see it)`: Die VM-ID ist falsch, oder der Token hat kein `VM.Audit` auf der VM.
- `PVE spiceproxy returned HTTP 401` (oder ein anderer Status) während der Abfrage: Die Meldung stammt vom selben Fehlertyp wie der Konsolenaufruf und kann daher `spiceproxy` erwähnen, obwohl der fehlgeschlagene Aufruf `cluster/resources` war. Prüfen Sie Token-ID und Secret.

**`Proxmox SPICE broker failed: PVE spiceproxy returned HTTP <code>: <hint>`:**
- Der Aufruf von `spiceproxy` ist fehlgeschlagen. Die Fehlermeldung nennt den Status, mit einem Hinweis bei 401 (Token) und 403 (Berechtigungen). Die eigene Erklärung von Proxmox (ein falscher Knoten, eine VM, die nicht läuft, eine Anzeige, die nicht auf SPICE eingestellt ist, eine fehlende Berechtigung `VM.Console`) steht im rustguac-Log als `Proxmox VE API call refused`; sie wird nicht an den Aufrufer zurückgegeben, da die Antwort von jedem beliebigen Dienst unter dieser Adresse stammen könnte.
- Wenn Sie **Knoten** von Hand setzen, muss er mit dem Knoten übereinstimmen, auf dem die VM läuft. Lassen Sie ihn leer, um ihn automatisch zu ermitteln.

**`PVE API TLS: the certificate could not be verified ...`:**
- **TLS-Zertifikat des PVE-Clusters prüfen** ist eingeschaltet (der Standard), und rustguac vertraut dem API-Zertifikat nicht. Setzen Sie `[proxmox] ca_file` oder `tls_fingerprints` in `config.toml` und starten Sie rustguac neu; die Fehlermeldung nennt den SHA-256-Fingerabdruck des Zertifikats. Siehe [TLS-Prüfung für Proxmox](#tls-verification-for-proxmox).

**`PVE API transport error: ...`:**
- rustguac konnte keine Verbindung zur PVE-API herstellen. Mögliche Ursachen sind ein falscher Host oder Port, eine Firewall oder ein Timeout (10 Sekunden für den Verbindungsaufbau, 15 Sekunden insgesamt).

**`PVE spiceproxy response parse error: ...`:**
- Die API hat geantwortet, aber ohne die erwarteten Felder `host`, `proxy`, `tls-port` oder `password`.

**`Proxmox sessions require proxmox_url` / `Proxmox sessions require proxmox_vmid` / `hostname is required for SPICE sessions`:**
- Im Eintrag oder in der Anfrage fehlt ein Pflichtfeld.

**`Proxmox API: ...` / `Proxmox SPICE proxy: ...` / `jump host: ...` mit `not in the allowed network list`:**
- Die Ad-hoc-Sitzung eines Nicht-Admins wurde von einer Allowlist abgewiesen. Siehe [Netzwerk-Allowlists](#network-allowlists).

**`host ...` mit `not in the allowed network list` am Ende bei einem SPICE-Eintrag:**
- Fügen Sie das Netz des SPICE-Servers zu `vnc_allowed_networks` hinzu. Es ist ein Schlüssel auf oberster Ebene, setzen Sie ihn daher vor jede `[section]`-Überschrift, sonst wird er ignoriert.

**Schnellverbindungslink für einen SPICE- oder Proxmox-Eintrag schlägt mit `Unknown session type: ...` fehl:**
- `GET /api/connect` unterstützt nur SSH-, RDP-, VNC- und Web-Einträge. Ein Proxmox-Eintrag hat kein Passwort, daher kann der Link zuerst ein Formular für Anmeldedaten anzeigen. Öffnen Sie diese Einträge von der Seite Verbindungen aus oder mit [`POST .../entries/:entry/connect`](api.md#post-apiaddressbookfoldersscopefolderentriesentryconnect).
