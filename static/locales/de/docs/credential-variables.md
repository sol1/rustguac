---
source_sha256: 758355f63d6928cb590feda753114345fb72530036f20f519425ef3b8637d929
---

# Anmeldedaten-Variablen

Mit Anmeldedaten-Variablen können Einträge in Verbindungen gemeinsam genutzte Anmeldedaten über ihren Namen referenzieren, statt Passwörter direkt zu speichern. Benutzer pflegen ihre eigenen Werte in Vault über den Dialog **Meine Anmeldedaten** (der Link **Anmeldedaten** in der oberen Navigation oder das Zahnradmenü). Beim Start einer Sitzung ersetzt rustguac die Variablen durch die gespeicherten Werte des Benutzers.

Das ergibt eine ähnliche Erfahrung wie die LDAP-Durchreichung von Anmeldedaten in Apache Guacamole (Benutzer melden sich einmal an, und Sitzungen funktionieren einfach), ohne dass rustguac sich an LDAP binden muss. Die Anmeldedaten bleiben in Vault, niemals auf der Festplatte oder im Browser.

## Funktionsweise

1. **Admin** legt Einträge in Verbindungen mit Variablenreferenzen wie `$corp_username` und `$corp_password` in den Anmeldedatenfeldern an
2. **Benutzer** öffnen **Meine Anmeldedaten** über das Zahnradmenü und tragen ihre Werte ein (pro Benutzer in Vault gespeichert)
3. **Beim Verbinden** ersetzt rustguac die Variablen. Sind alle gesetzt, startet die Sitzung ohne Rückfrage. Fehlt eine, wird der Benutzer danach gefragt.

## Benennung der Variablen

Variablen beginnen mit `$` und folgen dem Muster `$<domain>_<suffix>`:

| Muster | Zweck | Eingabetyp |
|---------|---------|------------|
| `$<domain>_username` | Benutzername | Text |
| `$<domain>_password` | Passwort | Passwort (maskiert) |
| `$<domain>_domain` | AD-/Windows-Domäne | Text |
| `$<domain>_key` | Privater SSH-Schlüssel | Mehrzeiliges Textfeld |

`<domain>` ist ein logischer Name, den der Admin wählt, um zusammengehörige Anmeldedaten zu gruppieren, zum Beispiel `corp`, `jumpcloud`, `lab` oder `cloud-prod`. Mehrere Einträge können dieselbe Domäne referenzieren, sodass Benutzer ihre Anmeldedaten nur einmal einrichten.

**Erlaubte Zeichen:** Kleinbuchstaben, Ziffern, Unterstriche und Bindestriche. Zum Beispiel: `$corp_username`, `$jump-host_password`, `$cloud-prod_key`.

## Beispiel

Ein Admin legt zwei Einträge in Verbindungen an:

- **Production SSH**: Benutzername: `$corp_username`, Passwort: `$corp_password`
- **Staging SSH**: Benutzername: `$corp_username`, Passwort: `$corp_password`

Beide referenzieren dieselbe Domäne `corp`. Ein Benutzer öffnet **Meine Anmeldedaten**, trägt einmal seinen Benutzernamen und sein Passwort für `corp` ein, und beide Einträge funktionieren ohne weitere Rückfrage.

Ein Eintrag kann Variablen auch mit festen Werten kombinieren. Ein RDP-Eintrag kann zum Beispiel einen festen Hostnamen und Port haben, für die Anmeldedaten aber `$ad_username`, `$ad_password` und `$ad_domain` verwenden.

## Import aus Guacamole

Bei der Migration von Apache Guacamole kann der Befehl `import-guacamole` mit seinem Flag `--map` die Durchreichungs-Token `${GUAC_USERNAME}` / `${GUAC_PASSWORD}` von Guacamole direkt in Anmeldedaten-Variablen umwandeln, sodass importierte Verbindungen bereits mit Meine Anmeldedaten verknüpft ankommen. Siehe [Anmeldedaten-Token zuordnen](migration.md#mapping-credential-tokens).

## Wo Variablen verwendet werden können

Anmeldedaten-Variablen werden beim Verbinden in den folgenden Feldern eines Eintrags aufgelöst:

| Feld | Gilt für | Hinweise |
|-------|------------|-------|
| `username` | SSH, RDP, VNC, Web | Benutzername für die Authentifizierung am Ziel |
| `password` | SSH, RDP, VNC, Web | Passwort für die Authentifizierung am Ziel |
| `domain` | RDP | AD-/Windows-Domäne |
| `private_key` | SSH | Inhalt des privaten SSH-Schlüssels |

VDI-Einträge können keine Anmeldedaten-Variablen verwenden: `container_username` und `container_password` sind im Eintrag fest gesetzt oder werden pro Benutzer abgeleitet, und ein Eintrag mit einer `$variable` in einem der beiden Felder wird beim Verbinden abgewiesen. Der Kontoname bestimmt den Container und das Home-Verzeichnis, daher könnte jeder Operator mit einer Variablen das Konto eines anderen Benutzers angeben, oder `root` (siehe [VDI Muster B](vdi.md#pattern-b-baked-in-account-for-images-with-fixed-credentials)).

Ihre Werte werden beim Verbinden an den Host gesendet, den der Eintrag nennt, daher sind sie nur so sicher wie die Personen, die diesen Eintrag bearbeiten können: Wer `connections.edit` hat (oder Schreibzugriff auf den Vault-Pfad), bestimmt, wohin sich ein Eintrag verbindet. Verwenden Sie Variablen nur für Anmeldedaten, die Sie ohnehin an diesem Host eingeben würden, und geben Sie `connections.edit` nur Personen, denen Sie diese anvertrauen (siehe [Rollen und Zugriffssteuerung](roles-and-access-control.md)).

### Ad-hoc-Verbindungen

**Mit Host verbinden** (neben dem Suchfeld auf jeder Seite) (ab poweruser) akzeptiert Ihre eigenen Variablen in den Anmeldedatenfeldern, sodass ein SSH-Schlüssel, den Sie überall verwenden, eine Auswahl statt eines Einfügens ist: Wählen Sie `$my_ssh_key` aus der Liste unter dem Feld für den privaten Schlüssel, oder tippen Sie einen Namen, den das Feld für den Benutzernamen vorschlägt. Nur die Variablennamen erreichen den Browser; der Server löst sie beim Verbinden aus Ihren Meine Anmeldedaten auf, genau wie bei einem gespeicherten Eintrag, und ein Name, den Sie nicht gesetzt haben, wird gemeldet, bevor eine Verbindung aufgebaut wird.

Es werden nur Ihre eigenen Variablen verwendet, und Standard-Anmeldedaten von Ordnern gelten nie (eine Ad-hoc-Verbindung hat keinen Ordner). Variablen in den Anmeldedaten von Jump-Hosts werden nicht aufgelöst. Ein Admin, der eine Ad-hoc-Verbindung als Eintrag speichert (**Als Eintrag speichern**), speichert die Referenzen `$name`, nicht die Werte. `POST /api/sessions` löst keine Variablen auf; siehe [`POST /api/addressbook/adhoc/connect`](api.md#post-apiaddressbookadhocconnect).

## Dialog Meine Anmeldedaten

Öffnen Sie ihn über den Link **Anmeldedaten** in der oberen Navigationsleiste oder über das
Zahnradmenü. Der Dialog:

- Zeigt alle Anmeldedaten-Variablen, die in Einträgen verwendet werden, auf die der Benutzer Zugriff hat, einschließlich derer in [Standard-Anmeldedaten von Ordnern](#folder-default-credentials), die die Einträge übernehmen
- Gruppiert Variablen nach Domänenpräfix, jede Gruppe ist einklappbar
- Bietet ein Filterfeld (sobald die Liste lang ist), um eine Variable nach Name oder Domäne zu finden
- Zeigt an, wie viele Einträge jede Variable verwenden
- Maskiert Passwort- und Schlüsselfelder (gespeicherte Werte werden nicht angezeigt, aber ein Platzhalter bestätigt, dass sie vorhanden sind)
- Scrollt seinen Inhalt, während Titel und die Schaltflächen Speichern/Schließen fixiert bleiben, sodass er auch mit vielen Variablen benutzbar bleibt
- Unterstützt teilweises Speichern: Tragen Sie ein, was Sie jetzt haben, und ergänzen Sie den Rest später

### Herausfinden, was noch eingerichtet werden muss

Die Seite Verbindungen zeigt fehlende Anmeldedaten an, bevor eine Verbindung fehlschlägt:

- Eine Markierung **„Anmeldedaten erforderlich“** kennzeichnet Einträge, die eine Variable benötigen, die Sie noch nicht gesetzt haben, ob der Eintrag selbst oder seine [Standard-Anmeldedaten des Ordners](#folder-default-credentials) sie nennen.
- Ein ausblendbares Banner meldet, wie viele Anmeldedaten noch einzurichten sind. Das Ausblenden bleibt über Neuladen hinweg erhalten, und das Banner erscheint nur wieder, wenn tatsächlich eine neue, nicht gesetzte Anmeldedaten-Variable hinzukommt.

## Verhalten bei fehlenden Werten

- **Alle Variablen gesetzt:** Die Sitzung startet sofort, ohne Rückfrage.
- **Einige fehlen:** Das Verbinden öffnet Meine Anmeldedaten mit nur den fehlenden Variablen, und die Verbindung wird automatisch fortgesetzt, sobald Sie sie speichern.
- **Keine gesetzt:** Vollständige Abfrage der Anmeldedaten (wie bei Einträgen ohne Variablen).

## Gemeinsame und lokale Anmeldedaten (mehrere Vaults)

Wenn mehr als ein Vault-Backend konfiguriert ist (siehe
[Mehrere Vault-Backends](configuration.md)), kann jede Anmeldedaten-Variable im
**gemeinsamen** Vault gespeichert werden (wird an jeden Standort verteilt) oder **lokal** auf dieser
Instanz bleiben. Meine Anmeldedaten zeigt pro Variable ein Kontrollkästchen **„Gemeinsam für alle Standorte“**;
die Voreinstellung für eine neue Variable kommt aus
`user_credentials_default_scope`. Beim Lesen werden beide Backends zusammengeführt (ein lokaler Wert hat Vorrang
vor einem gemeinsamen mit demselben Namen), und das Umschalten verschiebt die Variable zwischen
den beiden.

Mit einem einzigen Vault gibt es nur einen Speicher, daher ist das Kontrollkästchen ausgeblendet, und jede
Anmeldedaten-Variable wird einfach dort gespeichert.

Abwägung, die Sie kennen sollten: Eine im gemeinsamen Vault gespeicherte Variable lässt sich nicht auflösen,
solange dieser Vault nicht erreichbar ist, sodass eine Verbindung, die sie referenziert, fehlschlägt, selbst wenn
das Ziel und der lokale Vault erreichbar sind. Halten Sie Anmeldedaten, die ein Standort nie verlieren darf
(zum Beispiel Notfallzugänge), **lokal**.

## Speicherung in Vault

Benutzer-Anmeldedaten werden in Vault KV v2 gespeichert unter:

```
<base_path>/users/<key>
```

Jeder Benutzer erhält ein einziges Vault-Secret (pro Backend) mit seinen Schlüssel-Wert-Paaren. Die Variablennamen sind die Schlüssel, die Klartextwerte die Werte. Die Vault-Policy muss authentifizierten Benutzern Lese- und Schreibzugriff auf diesen Pfad erlauben.

Sind mehrere Vault-Backends konfiguriert, werden die Anmeldedaten eines Benutzers nach Geltungsbereich aufgeteilt: Lokale Anmeldedaten liegen unter diesem Pfad im lokalen Backend, gemeinsame unter demselben Pfad im gemeinsamen Backend. Die Policy für `users/*` wird auf jedem Backend benötigt, das Anmeldedaten enthält.

### Der Benutzerschlüssel

Der Schlüssel wird aus der E-Mail-Adresse gebildet, die rustguac für den Benutzer speichert, einschließlich Groß- und Kleinschreibung, sodass ein Benutzer immer denselben Schlüssel hat. Er hat eine von zwei Formen:

| E-Mail | Schlüssel | Beispiel |
|-------|-----|---------|
| `local@domain`, beide Teile nur aus Buchstaben, Ziffern, `.` und `-` | `local_at_domain` | `alice@example.com` wird zu `alice_at_example.com` |
| Alles andere (`+`, `_`, Nicht-ASCII-Buchstaben usw.) | `~` und die E-Mail-Adresse, wobei jedes Byte außer Buchstaben, Ziffern, `.` und `-` als `_` plus zwei hexadezimale Ziffern in Kleinbuchstaben geschrieben wird | `bob+x@example.com` wird zu `~bob_2bx_40example.com` |

Für die erste Form gibt es eine Ausnahme, die unten beschrieben ist: Ein neueres Konto, dessen `local_at_domain` der alte Schlüssel eines bestehenden Benutzers war, erhält stattdessen die Form mit `~`. Keine zwei E-Mail-Adressen teilen sich einen Schlüssel. Setzen Sie Schlüssel, die mit `~` beginnen, in der Shell in Anführungszeichen, zum Beispiel `vault kv get 'secret/rustguac/users/~bob_2bx_40example.com'`.

### Upgrade von den alten Schlüsseln

Ältere Versionen verwendeten `local_at_domain` für jede E-Mail-Adresse, nachdem jedes Zeichen außer Buchstaben, Ziffern, `.`, `_` und `-` entfernt worden war. Dadurch konnten sich verschiedene E-Mail-Adressen einen Schlüssel teilen (`bob+x@example.com` und `bobx@example.com` wurden beide zu `bobx_at_example.com`), sodass ein Benutzer die Anmeldedaten eines anderen lesen oder überschreiben konnte. E-Mail-Adressen der ersten Form behalten diesen Schlüssel, und für sie ändert sich nichts.

Wenn diese Version ihre Datenbank zum ersten Mal öffnet, erfasst sie jeden bestehenden Benutzer und seinen alten Schlüssel. Diese alten Schlüssel sind dann reserviert: Ein später angelegtes Konto, dessen `local_at_domain` einer davon ist, erhält die Form mit `~`, sodass es nicht lesen oder überschreiben kann, was dort gespeichert ist.

Ein erfasster Benutzer, dessen Schlüssel sich geändert hat, übernimmt seine Anmeldedaten bei der ersten Verwendung: Wenn unter dem neuen Schlüssel noch nichts gespeichert ist und unter dem alten etwas liegt, kopiert rustguac es auf den neuen Schlüssel und löscht anschließend das alte Secret. Das geschieht nur, wenn kein anderer erfasster Benutzer denselben alten Schlüssel hatte, und nur, wenn diese Instanz jeden Benutzer dieses Vaults sehen kann, also bei einem einzigen `[vault]`-Block ohne `instance_name` und ohne `[vault_shared]` oder `[vault_local]`. Andernfalls wird nichts kopiert, der Benutzer beginnt ohne gespeicherte Anmeldedaten, und rustguac protokolliert eine Warnung mit beiden Schlüsseln. Ein Admin, der weiß, dass das alte Secret diesem Benutzer gehört, kann es von Hand kopieren (den alten Schlüssel lesen, unter dem neuen schreiben) und dann den alten Schlüssel löschen.

Fälle, die Sie kennen sollten:

- Zwei Benutzer, die sich beim Upgrade bereits einen alten Schlüssel geteilt haben: Hat einer eine einfache E-Mail-Adresse, gehört dieser Schlüssel weiterhin ihm, und er liest weiterhin das gemeinsame Secret, einschließlich allem, was der andere Benutzer hineingeschrieben hat. Der andere Benutzer, und beide Benutzer, wenn keine der E-Mail-Adressen einfach ist, bekommen nichts kopiert.
- Daten, die ein vor dem Upgrade gelöschter Benutzer unter einem alten Schlüssel hinterlassen hat, werden weder erfasst noch reserviert. Ein späteres Konto, dessen `local_at_domain` dieser Schlüssel ist, sieht sie als seine eigenen. Löschen Sie solche Reste von Hand (listen Sie `users/` in Vault auf und vergleichen Sie mit Ihren Benutzern).
- Bei mehreren Instanzen an einem Vault kennt jede nur ihre eigenen Benutzer, daher wird nichts automatisch kopiert. Kopieren Sie die alten Secrets von Hand und löschen Sie sie anschließend.

### Einen Benutzer löschen

Anmeldedaten-Variablen liegen in Vault, das sich andere rustguac-Instanzen teilen können, daher werden sie beim Löschen eines Benutzers (über die Admin-Seite, die API oder `rustguac delete-user`) nicht gelöscht. Ein Admin entfernt `users/<key>` (und den alten Schlüssel des Benutzers, sofern kein anderer Benutzer ihn noch verwendet) von Hand, sobald der Benutzer von jeder Instanz entfernt ist. `rustguac delete-user` gibt den Schlüssel aus.

Ein Benutzer, der mit der E-Mail-Adresse eines gelöschten Benutzers neu angelegt wird (dafür ist ein vollständiger Admin nötig, siehe [Benutzer löschen](roles-and-access-control.md#deleting-users)), erhält einen neuen Schlüssel, `users/<key>~r<id>`, sodass die Anmeldedaten-Variablen des gelöschten Benutzers nie die seinen werden.

### Erforderliche Vault-Policy

Ergänzen Sie zusätzlich zur bestehenden Policy für Verbindungen:

```hcl
# Anmeldedaten-Variablen der Benutzer (eigene Anmeldedaten lesen/schreiben)
path "secret/data/rustguac/users/*" {
  capabilities = ["create", "read", "update", "delete"]
}
path "secret/metadata/rustguac/users/*" {
  capabilities = ["list", "read", "delete"]
}
```

## API-Endpunkte

| Methode | Pfad | Rolle | Beschreibung |
|--------|------|------|-------------|
| `GET` | `/api/me/credentials` | operator+ | Eigene gespeicherte Variablen auflisten (Passwörter maskiert) |
| `PUT` | `/api/me/credentials` | operator+ | Eigene Variablen speichern/aktualisieren |
| `GET` | `/api/credential-variables` | operator+ | Alle Variablen auflisten, die in zugänglichen Einträgen verwendet werden, einschließlich derer in den übernommenen Standard-Anmeldedaten der Ordner, jeweils mit `entry_count`, der Anzahl der Einträge, die sie benötigen |

## Standard-Anmeldedaten von Ordnern

Ein Ordner kann Einträgen, die keine eigenen Anmeldedaten haben, pro Sitzungstyp Anmeldedaten leihen. Ein Eintrag, der ohne Secrets angelegt wird (ein NetBox-Webhook, ein Massenimport), ist dann verbindbar, sobald er existiert, ohne zweiten Durchgang zum Ausfüllen. Admins legen sie im Ordnerdialog in Verbindungen fest („Standard-Anmeldedaten“) oder mit den Endpunkten `/api/addressbook/folders/:scope/:folder/defaults` (siehe [API-Referenz](api.md)).

### Wo sie liegen

Die Standardwerte werden in Vault unter `<folder>/.defaults` gespeichert, neben der `.config` des Ordners:

```
<base_path>/shared/<folder>/.config      access settings
<base_path>/shared/<folder>/.defaults    default credentials, keyed by session type
```

```json
{
  "ssh": { "username": "root", "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n..." },
  "web": { "password": "router-password" }
}
```

Jeder Typ kann `username`, `password`, `private_key` und `domain` enthalten. Ein Typ ohne Passwort oder privaten Schlüssel leiht nichts (ein Benutzername allein kann sich nicht authentifizieren). Die bestehende Vault-Policy für Verbindungen deckt diesen Pfad ab; eine Änderung der Policy ist nicht nötig. `.defaults` ist ein reservierter Name wie `.config`: Er wird nie als Eintrag aufgelistet, und ein Eintrag kann nicht so heißen.

### Wie sie angewendet werden

Beim Verbinden übernimmt ein Eintrag ohne eigenes Passwort oder eigenen privaten Schlüssel, der weder auf `prompt_credentials` noch auf `no_password` gesetzt ist, die Standardwerte für seinen Sitzungstyp. `username` und `domain` des Eintrags haben Vorrang, wenn sie gesetzt sind; andernfalls füllen die Werte der Standard-Anmeldedaten sie. Ein Eintrag mit eigenem Secret wird nie verändert, und ein Eintrag, der zur Abfrage eingestellt ist, fragt weiterhin. Das geschieht auf beiden Verbindungswegen, der Seite Verbindungen (`POST .../entries/:entry/connect`) und Schnellverbindungslinks (`GET /api/connect?scope=...&folder=...&entry=...`), über denselben Resolver, sodass ein Eintrag, der von der Seite aus funktioniert, auch über einen Link funktioniert.

Einträge, die durch Standardwerte abgedeckt sind, werden mit `has_credentials: true` und `inherited_credentials: true` aufgelistet und zeigen in Verbindungen eine Markierung `[folder]`.

Ein Standardpasswort oder -benutzername kann eine Anmeldedaten-Variable wie `$tenant_password` sein. Die Standardwerte werden angewendet, bevor Variablen aufgelöst werden, sodass jeder Benutzer sich mit seinem eigenen Wert aus Meine Anmeldedaten verbindet. Meine Anmeldedaten listet diese Variablen auf, und die Markierung „Anmeldedaten erforderlich“ in Verbindungen kennzeichnet sie, bis sie gesetzt sind, wie bei Variablen im Eintrag selbst.

### Einträge abdecken, die Anmeldedaten-Variablen verwenden

Ein Eintrag, dessen Anmeldedaten Variablen sind (`$acme_username`, `$acme_password`), gilt als Eintrag mit eigenen Anmeldedaten, daher erreichen ihn einfache Standardwerte nie: Ein Benutzer, der die Variablen nicht gesetzt hat, wird nach ihnen gefragt. Ein Ordner kann sich pro Sitzungstyp dafür entscheiden, auch solche Einträge abzudecken: Aktivieren Sie **für $variables** bei diesem Typ in den Standard-Anmeldedaten des Ordners (`"cover_variables": true` in der API). Dann gilt beim Verbinden:

1. Ein Benutzer, der jede vom Eintrag verwendete Variable gesetzt hat, verbindet sich wie bisher als er selbst.
2. Ein Benutzer, der **keine** davon gesetzt hat, verbindet sich mit den Standard-Anmeldedaten des Ordners für den Typ des Eintrags.
3. Ein Benutzer, der einige, aber nicht alle gesetzt hat, wird wie bisher nach dem Rest gefragt. Sein Benutzername wird nie mit dem Passwort des Ordners kombiniert, und umgekehrt auch nicht.

Die Standardwerte sind dieselben, die ein Eintrag ohne Anmeldedaten in diesem Ordner erhalten würde, über dieselbe Vererbung und dieselbe Grenze `inherit_from_parent`, sodass der Rückgriff niemanden erreichen kann, den die Standardwerte nicht ohnehin schon erreichen. Er gilt nicht, wenn:

- der Eintrag auf Abfrage der Anmeldedaten eingestellt ist;
- der Eintrag eine Variable in einem Feld verwendet, das Standardwerte nicht füllen können (Anmeldedaten für RD Gateway oder Container);
- der Eintrag neben seinen Variablen ein festes eigenes Passwort oder einen eigenen Schlüssel hat;
- die Standardwerte für seinen Typ selbst Variablen sind oder kein Passwort und keinen Schlüssel haben.

Ein fester Benutzername im Eintrag bleibt dessen eigener, wie bei einem Eintrag ohne Anmeldedaten. Abgedeckte Einträge werden mit `variables_fallback: true` aufgelistet und zeigen in Verbindungen `[folder]` statt „Anmeldedaten erforderlich“. Ein Verbindungsaufbau, der den Rückgriff verwendet, wird mit `credential_source="folder_defaults"` protokolliert, sodass Sie sehen können, wann das gemeinsame Konto verwendet wurde.

Das passt zu einem Ordner pro Kunde mit einem gemeinsamen Dienstkonto: Techniker, die ein eigenes benanntes Konto für diesen Kunden haben, setzen die Variablen und verbinden sich als sie selbst, und alle anderen verbinden sich mit dem Dienstkonto, mit einem Eintrag pro Host.

### Vererbung und die Grenze `inherit_from_parent`

Ein Unterordner ohne eigene `.defaults` verwendet pro Sitzungstyp die seines nächstgelegenen übergeordneten Ordners: Für jeden Typ gewinnt der nächstgelegene Ordner auf dem Pfad, und ein Typ, der ihm fehlt, kommt vom nächsthöheren Ordner.

Die Standardwerte eines übergeordneten Ordners erreichen einen Unterordner nur, wenn genau der Personenkreis des übergeordneten Ordners ihn öffnen kann: Die `.config` des Unterordners hat `inherit_from_parent: true` und gewährt keine eigenen `allowed_groups` oder `allowed_users`. Der Weg nach oben im Baum endet an jedem anderen Ordner:

- Ein Ordner mit `inherit_from_parent: false` ist für den Zugriff isoliert (siehe [Rollen und Zugriffssteuerung](roles-and-access-control.md#inheritance)), daher fließen die Standardwerte seines übergeordneten Ordners nicht in ihn.
- Ein Ordner, der erbt, aber auch eigene Gruppen oder Benutzer zulässt, lässt Personen ein, die der übergeordnete Ordner nicht zulässt (der Zugriff ist die Vereinigung von beidem), daher fließen die Standardwerte des übergeordneten Ordners auch nicht in ihn. Andernfalls könnte sich ein Auftragnehmer, der über `allowed_users` zu `corp/partner` hinzugefügt wurde, mit dem Schlüssel von `corp` verbinden.

Der Ordner, an dem der Weg endet, wendet weiterhin seine eigenen `.defaults` auf seine Einträge und auf Unterordner mit demselben Personenkreis an. Ein Ordner ohne `.config` oder mit einer, die vor Einführung des Flags geschrieben wurde, gilt als nicht erbend, genau wie die Zugriffsprüfung ihn behandelt.

### Migration zwischen Vaults

`rustguac vault-migrate` kopiert die `.defaults` jedes Ordners zusammen mit seiner `.config`, sodass eine DR-Aufteilung die Standardwerte behält; der Probelauf listet sie als `[defaults] <folder>` auf. Beim Löschen eines Ordners werden seine `.defaults` mit entfernt.

### Web-Einträge: Das Passwort ist für den Benutzer sichtbar

Bei einem **Web**-Eintrag mit Standardpasswort wird dieses Passwort vom automatischen Ausfüllen der Anmeldung in die Seite eingetragen, genauso wie bei einem Web-Eintrag mit eigenem gespeichertem Passwort. Der Benutzer kann es aus der Seite auslesen (über einen Schalter zum Anzeigen des Passworts, die Entwicklerwerkzeuge des Browsers, ein Formular, das es wiedergibt). Betrachten Sie ein Web-Standardpasswort als mit allen geteilt, die sich über diesen Ordner verbinden können, und verwenden Sie lieber Anmeldedaten pro Eintrag oder pro Benutzer (`$variables`), wo das Passwort geheim bleiben muss. Standardwerte für SSH, RDP und VNC werden an guacd übergeben und erreichen nie den Browser.
