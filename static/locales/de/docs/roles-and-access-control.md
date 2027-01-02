---
source_sha256: 4fdf86be51b49d6d7f98e7d82f79922104f0973e638af0e5295bca8a836ad613
---

# Rollen und Zugriffssteuerung

## Rollen und Berechtigungen

Jede Prüfung auf dem Server fragt nach einer **Berechtigung**, und eine Rolle ist eine benannte Menge von Berechtigungen. Es gibt vier integrierte Rollen, von denen jede alles gewährt, was die darunterliegende gewährt:

| Rolle | Fügt hinzu | Beschreibung |
|------|------|-------------|
| **viewer** | `docs.view` | Dokumentation lesen. Kann sich anmelden, aber Verbindungen nicht öffnen. |
| **operator** | `connections.connect`, `credentials.self` | Verbindungen öffnen, sich mit Einträgen in Ordnern verbinden, auf die der Benutzer Zugriff hat, und eigene Anmeldedaten-Variablen speichern. |
| **poweruser** | `connections.adhoc`, `recordings.view`, `reports.view`, `tokens.self` | Ad-hoc-Verbindungen (**Mit Host verbinden**), Aufzeichnungen der eigenen Sitzungen, Berichte und eigene API-Token. |
| **admin** | jede Berechtigung | Alles, einschließlich jeder Berechtigung, die in einer späteren Version hinzukommt. |

Die Berechtigungen und was sie erlauben:

| Berechtigung | Erlaubt |
|---|---|
| `connections.connect` | Ordner und Einträge unter Verbindungen sehen, sich mit ihnen verbinden sowie eigene Sitzungen und VDI-Container auflisten und beenden |
| `credentials.self` | Eigene Anmeldedaten-Variablen speichern |
| `connections.adhoc` | Ad-hoc-Sitzungen zu beliebigen Hosts, Ad-hoc-Links über `/api/connect` und die dafür genutzte Abfrage des SSH-Hostschlüssels |
| `recordings.view` | Aufzeichnungen der eigenen Sitzungen auflisten und abspielen (zusammen mit `sessions.view_all` die aller Benutzer) und Terminalprotokolle auflisten |
| `reports.view` | Berichte |
| `tokens.self` | Eigene API-Token erstellen und widerrufen |
| `connections.edit` | Einträge und Ordner sowie Standard-Anmeldedaten von Ordnern erstellen, bearbeiten, verschieben, kopieren und löschen. Sieht jeden Ordner und kann sich mit allem darin verbinden |
| `folders.manage_access` | Ändern, wer einen Ordner öffnen darf (wer diese Berechtigung hat, kann sich selbst jeden Ordner freigeben) |
| `connections.unrestricted` | Ad-hoc- und Link-Sitzungen umgehen die [Ad-hoc-Richtlinie](api.md#post-apisessions) |
| `sessions.view_all` | Sitzungen beliebiger Benutzer sehen, deren Vorschaubilder abrufen und sie beenden. Zusammen mit `recordings.view` auch die Aufzeichnungen beliebiger Benutzer auflisten und abspielen |
| `sessions.shadow` | Die Sitzung eines anderen Benutzers mitsteuern und ihre Freigabe-Links sehen |
| `recordings.delete` | Aufzeichnungen löschen |
| `admin.users` | Benutzer und die für sie ausgestellten API-Token verwalten. Wer für jemanden ein Token erstellt, kann als diese Person handeln (siehe unten); vergeben Sie diese Berechtigung also nur an Personen, denen Sie zutrauen würden, sich als jeder Benutzer anzumelden, der nicht mehr Rechte hat als sie selbst |
| `admin.roles` | Rollen von Benutzern festlegen und Gruppe-zu-Rolle-Zuordnungen ansehen (zum Ändern ist jede Berechtigung nötig) |
| `admin.audit` | Audit-Protokolle |
| `admin.system` | Detaillierter Systemstatus |
| `docs.view` | Dokumentation |

`GET /api/me` liefert die `roles` und `permissions` des Aufrufers.

### Eigene Rollen

Admins können aus diesen Berechtigungen eigene Rollen zusammenstellen: unter **Admin > Rollen**, über die API oder per CLI. Eine eigene Rolle kann wie eine integrierte Rolle Benutzern zugewiesen, aus OIDC-Gruppen zugeordnet und zur Begrenzung von API-Token verwendet werden. Der Bereich Rollen bietet zwei Ausgangspunkte, die sich beide vor dem Speichern anpassen lassen:

| Vorlage | Berechtigungen | Für |
|---|---|---|
| Verbindungseditor | `connections.connect`, `connections.edit`, `credentials.self`, `docs.view` | Verbindungen standortweit verwalten, ohne Einstellungen für Ordnerzugriff, Berichte, Aufzeichnungen oder Administration. Siehe den Hinweis unten dazu, was ein Editor erreichen kann |
| Nur verbinden | `connections.connect` | Externe Dienstleister, die nur die ihnen freigegebenen Ordner sehen und sich verbinden. Einträge, die sie nutzen, brauchen gespeicherte oder abgefragte Anmeldedaten, da sie keine eigenen speichern können. |

`connections.edit` ist eine heikle Berechtigung: Ein Editor kann gespeicherte Passwörter und Schlüssel nicht lesen, bestimmt aber, wohin sich Einträge verbinden. Standard-Anmeldedaten eines Ordners werden jedem Eintrag im Ordner ohne eigene Anmeldedaten geliehen, auch einem, den ein Editor anlegt, und ein Eintrag, der [Anmeldedaten-Variablen](credential-variables.md) verwendet, sendet die Werte jedes sich verbindenden Benutzers an den Host, den er nennt. Ein Editor, der einen Eintrag auf einen eigenen Host richtet, erhält diese. Gespeicherte Geheimnisse eines Eintrags werden nicht auf ein neues Ziel übertragen: Eine Aktualisierung durch jemand anderen als einen Voll-Admin, die ändert, wohin sich ein Eintrag verbindet, verwirft die Geheimnisse, die sie weglässt (siehe [`PUT .../entries/:entry`](api.md#put-apiaddressbookfoldersscopefolderentriesentry-admin)). Netzwerk-Allowlists gelten weiterhin für die Ziele von Einträgen, und rustguacs eigene Adresse wird überall abgelehnt. Geben Sie `connections.edit` nur Personen, denen Sie die Anmeldedaten anvertrauen würden, die die Ordner verwenden.

Regeln, die dies sicher halten:

- **Niemand kann vergeben, was er selbst nicht hat.** Eine Rolle, eine Rollenzuweisung, eine Gruppenzuordnung oder eine Token-Begrenzung wird abgelehnt, wenn sie eine Berechtigung gewähren würde, die die Person, die die Änderung vornimmt, nicht besitzt.
- **Niemand ändert seine eigene Rolle** oder bearbeitet oder löscht eine Rolle, die er selbst verwendet.
- **Niemand deaktiviert, aktiviert, löscht, meldet zwangsweise ab oder ändert die Rolle eines Benutzers, der mehr Rechte hat als er selbst**, und niemand erstellt, listet oder widerruft die API-Token eines solchen Benutzers. Bei einer Rollenänderung zählt auch die eigene Rolle des Benutzers, selbst während eine Gruppenzuordnung sie ersetzt: Sie gilt wieder, sobald die Zuordnung nicht mehr greift.
- **Image und Umgebung eines VDI-Eintrags sind Sache eines Voll-Admins.** Das Image ist das, was im Desktop läuft, und `container_env` gelangt in einen Container, dessen Entrypoint als root läuft (`BASH_ENV` allein führt dort einen Befehl aus), mit dem eingehängten Home-Verzeichnis jedes Benutzers. Daher erfordert das Setzen oder Ändern von `container_image` oder `container_env` eines Eintrags (beim Anlegen oder Aktualisieren, auf dem Host oder auf einem beliebigen VDI-Protokoll) jede Berechtigung; alle anderen, auch ein Verbindungseditor, erhalten `403`, und es wird nichts geschrieben. Einen Eintrag erneut zu speichern, bei dem beide unverändert bleiben, oder sie zu entfernen, funktioniert für jeden Editor. Bei `PUT ...?move=true` erfordert ein Body, der eines davon überhaupt setzt, einen Voll-Admin, da der gespeicherte Eintrag erst durch das Verschieben gefunden wird.
- **Gruppenzuordnungen sind Standortrichtlinie: Nur ein Voll-Admin ändert sie.** Das Erstellen, Ändern oder Löschen einer Gruppe-zu-Rolle-Zuordnung erfordert jede Berechtigung (ein Admin-Benutzer oder ein Admin-API-Schlüssel ohne Rolle). Eine Zuordnung ersetzt die eigene Rolle aller Mitglieder ihrer Gruppe, auch von Personen, die der Gruppe später beitreten, und von Benutzern, deren Gruppen noch nicht erfasst sind (jemand, der vor seiner ersten Anmeldung hinzugefügt wurde); wen sie betrifft, lässt sich beim Anlegen also nicht wissen. Wer `admin.roles` hat, kann Zuordnungen weiterhin ansehen: Die Admin-Seite zeigt sie allen anderen schreibgeschützt an, und eine Rolle, die eine Zuordnung verwendet, muss von einem Voll-Admin verschoben und gelöscht werden.
- **Niemand ändert eine eigene Rolle so, dass sich die Berechtigungen eines Benutzers ändern, der mehr Rechte hat als er selbst oder danach mehr hätte.** Eine Rollenänderung erreicht jeden, der die Rolle hat; daher wird das Ändern oder Löschen einer eigenen Rolle (einschließlich des Verschiebens ihrer Inhaber in eine andere Rolle) abgelehnt, wenn ein betroffener Benutzer eine Berechtigung besitzt oder am Ende besitzen würde, die der Person fehlt, die die Änderung vornimmt. Ein Benutzer hat eine Rolle direkt oder über eine Gruppenzuordnung (Stand seiner letzten Anmeldung), und der Besitzer eines auf eine Rolle begrenzten API-Tokens gilt als Inhaber dieser Rolle. Das Ändern oder Löschen einer eigenen Rolle wird außerdem abgelehnt, wenn sie derzeit eine Berechtigung gewährt, die der Person fehlt. Die Ablehnung nennt die Anzahl der betroffenen Benutzer und nennt sie nur jemandem namentlich, der Benutzer verwalten darf (`admin.users`). Admins, die jede Berechtigung haben, sind dadurch nicht eingeschränkt.
- **Ein für jemand anderen erstelltes Token funktioniert nur, solange sein Ersteller jede Berechtigung hat, die dieser Benutzer hat.** Ein Token handelt als sein Besitzer: Dessen Anmeldedaten, Sitzungen und Ordnerzugriff gehen mit ihm einher, und eine Begrenzung seiner Berechtigungen schränkt das nicht ein. Wer es erstellt, muss daher alles haben, was der Besitzer hat; das wird beim Erstellen des Tokens geprüft und bei jeder Verwendung erneut. Erhält der Besitzer später eine Berechtigung, die der Ersteller nicht hat (eine neue Rolle oder eine OIDC-Gruppe, die einer Rolle zugeordnet ist), oder wird der Ersteller deaktiviert oder gelöscht (bei einem Admin-API-Schlüssel: deaktiviert, abgelaufen oder gelöscht), funktioniert das Token nicht mehr. Ein Ersteller, der gelöscht und mit derselben E-Mail-Adresse neu angelegt wird, ist ein neues Konto und zählt nicht. Die Token-Liste der Benutzer auf der Admin-Seite zeigt unter **Erstellt von**, wer jedes Token erstellt hat, und kennzeichnet eines, das auf diese Weise nicht mehr funktioniert, als **abgelehnt** (`minted_by` und `maker_ok` in `GET /api/admin/user-tokens`).
- **`admin.users` kann als jeder handeln, der nicht mehr Rechte hat als der Inhaber.** Ein für einen Benutzer erstelltes Token trägt dessen Identität: seine gespeicherten Anmeldedaten, seine Sitzungen und die Ordner, die für seine E-Mail-Adresse oder seine Gruppen freigegeben sind, auch solche, die der Ersteller nicht sehen kann. Genau dafür sind Token für andere Benutzer da (Automatisierung und Dienstkonten, die als ein bestimmter Benutzer handeln); betrachten Sie `admin.users` daher als die Befugnis, sich als jeder dieser Benutzer anzumelden. Das Token-Audit-Protokoll hält fest, wer welches Token für wen erstellt hat.
- **Die Begrenzung eines Tokens folgt seiner Rolle.** Wird eine eigene Rolle bearbeitet, die als `max_role` eines Tokens dient, oder wird sie gelöscht und werden ihre Token in eine andere Rolle verschoben, ändert sich sofort, was diese Token dürfen.
- **Das Entfernen einer Person beim Identitätsanbieter erreicht rustguac nicht von selbst.** Ihre Gruppenmitgliedschaften werden bei der Anmeldung gelesen, daher behalten ihre API-Token die Gruppen der letzten Anmeldung. Wenn jemand ausscheidet, deaktivieren oder löschen Sie ihn in rustguac; das stoppt seine Anmeldungen und Token sofort.
- **Ein Token kann kein weiteres Token erstellen**, weder für seinen Besitzer noch für sonst jemanden. Token werden aus einer Anmeldung heraus erstellt (oder, für andere Benutzer, mit einem Admin-API-Schlüssel); eine Anfrage an `POST /api/me/tokens` oder `POST /api/admin/user-tokens`, die mit einem Benutzer-API-Token gestellt wird, wird abgelehnt, sodass ein abgeflossenes Token beim Widerruf keine Token zurücklassen kann.
- **Die letzte Möglichkeit zur Rollenverwaltung bleibt erhalten.** Eine Änderung, nach der kein aktivierter Admin-API-Schlüssel mit `admin.roles` (ein Schlüssel ohne Rolle hat sie) und kein aktivierter Benutzer mit `admin.roles` mehr übrig wäre, wird abgelehnt.
- **Integrierte Rollen können nicht geändert werden**, und ihre Namen (in beliebiger Groß-/Kleinschreibung) können nicht für eigene Rollen verwendet werden.
- **Eine verwendete Rolle kann nicht einfach gelöscht werden.** Ihre Benutzer, Gruppenzuordnungen, Token-Begrenzungen und Admin-API-Schlüssel müssen zuerst in eine andere Rolle verschoben werden (die Admin-Seite bietet das an; die CLI hat `--reassign-to`). Die als `[oidc] default_role` festgelegte Rolle kann nicht gelöscht werden.
- **Neue Berechtigungen sind für eigene Rollen ausgeschaltet.** Eine in einer späteren Version hinzugekommene Berechtigung wird keiner eigenen Rolle gewährt, bis ein Admin sie hinzufügt. `admin` erhält automatisch jede Berechtigung.

Rollennamen bestehen aus Kleinbuchstaben, Ziffern, `-` und `_` und können nach dem Anlegen nicht geändert werden; der Anzeigename schon.

### Sehen, was jemand darf

**Admin > Benutzer > Zugriff** zeigt die eigene Rolle eines Benutzers, welche Gruppenzuordnungen für ihn gelten (mit seinen Gruppen zum Stand der letzten Anmeldung), die wirksamen Rollen und welche Rolle jede Berechtigung gewährt. Dasselbe ist über `GET /api/users/{email}/access` und `rustguac show-user --email ...` verfügbar.


## Authentifizierungswege

rustguac unterstützt drei Authentifizierungsmethoden, die in dieser Reihenfolge versucht werden: Admin-API-Schlüssel, Benutzer-API-Token, OIDC-Sitzungscookie.

### API-Schlüssel-Admins

Ein API-Schlüssel hat jede Berechtigung, es sei denn, er erhält mit `--role` eine Rolle; dann hat er nur die Berechtigungen dieser Rolle (einer integrierten oder eigenen Rolle). Schlüssel, die vor 1.14.3 erstellt wurden, haben keine Rolle und behalten vollen Admin-Zugriff. API-Schlüssel sind für Automatisierung, CI/CD und Systemadministration gedacht.

```bash
# API-Schlüssel-Admin erstellen
rustguac add-admin --name automation

# Ein Schlüssel für ein Berichtsskript, das nur Berichte lesen darf
rustguac add-role --name report-reader --perm reports.view
rustguac add-admin --name reports --role report-reader

# Mit IP-Beschränkungen und Ablaufdatum
rustguac add-admin --name ci-bot \
  --allowed-ips "10.0.0.0/8,192.168.1.0/24" \
  --expires "2026-12-31T00:00:00Z"
```

`--if-none` erstellt den Admin nur, wenn noch kein Admin-Konto existiert, und beendet sich andernfalls erfolgreich, ohne etwas anzulegen. Das ist für die Erstbereitstellung gedacht, etwa in einem Container-Entrypoint, und funktioniert überall, wohin `db_path` zeigt:

```bash
rustguac add-admin --name docker-admin --if-none
```

`--key-file` verwendet einen bereits vorhandenen Schlüssel, statt einen zu erzeugen, sodass sich ein Backend und rustguac einen Schlüssel aus einem Secret-Speicher teilen können, etwa aus einem eingehängten Docker- oder Kubernetes-Secret. Der Schlüssel muss mindestens 32 sichtbare ASCII-Zeichen ohne Leerzeichen haben und wird nicht ausgegeben. Verwenden Sie einen zufälligen:

```bash
openssl rand -hex 32 > rustguac-api-key
rustguac add-admin --name backend --role poweruser --key-file rustguac-api-key
```

### Benutzer-API-Token

Benutzer-API-Token authentifizieren als der OIDC-Benutzer, dem das Token gehört, mit einer wirksamen Rolle, die durch die `max_role` des Tokens begrenzt ist. Token verwenden denselben Header `Authorization: Bearer <token>` wie Admin-API-Schlüssel; rustguac versucht zuerst Admin-Schlüssel, dann Benutzer-Token. Details finden Sie unten unter [Benutzer-API-Token](#user-api-tokens).

### OIDC-Benutzer

OIDC-Benutzern wird über drei Mechanismen eine Rolle zugewiesen (in der Reihenfolge ihres Vorrangs):

1. **Gruppe-zu-Rolle-Zuordnungen**: Passende Gruppen gewähren die Vereinigung der Berechtigungen aller zugeordneten Rollen und ersetzen die direkte Rolle des Benutzers, solange sie passen. Die Gruppenmitgliedschaft wird bei der Anmeldung erfasst; die aktuellen Zuordnungen werden bei jeder Anfrage ausgewertet. Eine zugeordnete Rolle wird nie als eigene Rolle des Benutzers gespeichert und endet daher, sobald die Zuordnung nicht mehr passt.
2. **Manuelle Rollenzuweisung**: Admins können die eigene Rolle eines Benutzers per CLI, API oder auf der Admin-Seite festlegen. Sie gilt, wann immer keine Zuordnung passt, und Anmeldungen ändern sie nicht (es sei denn, `sync_role_on_login` ist eingeschaltet, siehe unten).
3. **Standardrolle**: Neue Benutzer erhalten bei der ersten Anmeldung die `default_role` aus der OIDC-Konfiguration als eigene Rolle (Standard: `operator`).

#### Per SSO verwaltete Rollen

Gruppenzuordnungen gewähren immer die Vereinigung der Berechtigungen aller passenden
Rollen und ersetzen die eigene direkte Rolle des Benutzers. Passt keine Zuordnung, gilt
die direkte Rolle. Standardmäßig behält ein Benutzer ohne passende Zuordnung diese Rolle,
und `default_role` wird nur beim Anlegen eines Kontos angewendet.

Um die direkten Rollen von Benutzern ohne passende Zuordnung bei der Anmeldung auf den konfigurierten Standard zurückzusetzen:

```toml
[oidc]
# Weitere Anbietereinstellungen ausgelassen.
default_role = "operator"
sync_role_on_login = true
```

Die Synchronisierung fügt nur dieses Zurücksetzen hinzu, wenn keine Gruppenzuordnung passt,
auch für bestehende Benutzer mit manuell zugewiesenen Rollen. Passende Gruppen gewähren
weiterhin alle ihnen zugeordneten Rollen, unabhängig von der Synchronisierungseinstellung. Ein Benutzer etwa,
der sowohl einer Support-Rolle als auch einer Audit-Rolle zugeordnet ist, erhält beide Berechtigungssätze.
Die direkte Rolle, einschließlich `default_role`, ist weder ein Minimum noch eine zusätzliche Berechtigung,
solange irgendeine Zuordnung passt. Das gilt auch für vorab angelegte Benutzer mit
`auto_create_users = false`; deaktivierte Konten und Identitätsprüfungen verhindern die Anmeldung weiterhin.

Die Synchronisierung setzt voraus, dass der konfigurierte Gruppen-Claim im validierten
ID-Token vorhanden ist. Ein fehlender oder unbrauchbarer Claim lässt die gespeicherte Rolle unverändert und protokolliert eine Warnung;
ein ausdrücklich leeres Array synchronisiert auf den Standard. Prüfen Sie die Claim-Zuordnung
und die Einstellungen zum Gruppen-Overage beim Anbieter, wenn diese Warnung erscheint.

Wird zum Beispiel `remote-admins` auf `admin` abgebildet, werden Mitglieder bei der Anmeldung hochgestuft. Wird
diese Mitgliedschaft entfernt, kehren sie bei der nächsten Anmeldung zu `operator` zurück, sofern keine andere Zuordnung
passt. Eine Änderung des Standards wirkt sich auch auf bestehende Benutzer ohne passende Zuordnung bei ihrer nächsten
Anmeldung aus. Würde das Zurücksetzen der eigenen Rolle eines Benutzers dem letzten Benutzer den Zugriff über `admin.roles`
nehmen und bleibt kein nutzbarer Admin-API-Schlüssel übrig, behält rustguac die eigene Rolle dieses Benutzers
bei und protokolliert eine Warnung. Eigene Rollen mit `admin.roles` zählen ebenfalls als Rollenadministratoren.
Diese Schutzmaßnahme deckt nur das Zurücksetzen der eigenen Rolle ab: Eine Rolle, die aus
einer Gruppenzuordnung stammt, endet, wenn der Benutzer die Gruppe verlässt, unabhängig von der Einstellung; halten Sie daher
einen Admin-API-Schlüssel oder einen direkt zugewiesenen Admin für die Wiederherstellung bereit. Dasselbe gilt für
das Umbenennen der Gruppe oder des Gruppen-Claims beim Identitätsanbieter: Erhalten alle Inhaber
von `admin.roles` diese über eine Zuordnung, behält sie niemand.

Ohne Synchronisierung kehrt derselbe Benutzer bei seiner nächsten Anmeldung zu seiner eigenen
Rolle zurück: `default_role` bei einem Konto, das bei der Anmeldung angelegt wurde, oder was ein Admin festgelegt hat.

`default_role` muss eine vorhandene integrierte oder eigene Rolle benennen. Ein unbekannter Name
verhindert den Serverstart, auch wenn `sync_role_on_login` auf false steht.

Fehler beim Nachschlagen oder Speichern der Rolle führen zur Ablehnung der Anmeldung, statt eine Sitzung
mit veralteten Rechten auszustellen. Die Synchronisierung läuft bei einer neuen OIDC-Anmeldung, nicht bei jeder
Anfrage oder Token-Aktualisierung. Sie fragt den Identitätsanbieter nicht ab und beendet keine
bestehenden Remotedesktop-Sitzungen; Änderungen der Mitgliedschaft sind kein sofortiger Entzug.
Lokale API-Schlüssel-Admins sind nicht betroffen.

#### Nur von Ihnen hinzugefügte Benutzer

Mit `auto_create_users = false` in `[oidc]` legt rustguac bei der Anmeldung keine Konten an: Ein Benutzer muss zuerst mit `rustguac add-user --email <email> --role <role>`, `POST /api/users` oder **Benutzer hinzufügen** auf der Admin-Seite hinzugefügt werden. Alle anderen, die sich beim Identitätsanbieter authentifizieren, werden mit „Sie haben hier kein Konto“ zur Anmeldeseite zurückgeschickt. Standardmäßig bleibt die vom Admin gewählte Rolle erhalten, Gruppe-zu-Rolle-Zuordnungen gelten aber weiterhin. Bei eingeschalteter Rollensynchronisierung erhalten auch vorab angelegte Benutzer ohne passende Zuordnung `default_role`, vorbehaltlich der Schutzmaßnahme für den letzten Administrator.

```bash
rustguac add-user --email jsmith@example.com --role operator --name "J Smith"
```

E-Mail-Adressen werden ohne Beachtung der Groß-/Kleinschreibung abgeglichen; es spielt also keine Rolle, ob der Anbieter `JSmith@Example.com` oder `jsmith@example.com` sendet, und zwei Benutzer können sich nicht nur in der Schreibweise unterscheiden. Der Vergleich ignoriert auch ähnlich aussehende Unicode-Zeichen: E-Mail-Adressen werden nach NFKC-Normalisierung und vollständiger Unicode-Kleinschreibung verglichen, sodass `ZOË@example.com` und `zoë@example.com` oder eine E-Mail-Adresse, die statt `k` das Kelvin-Zeichen (U+212A) enthält, eine Identität sind; umgebende Leerzeichen werden ignoriert. Derselbe Vergleich entscheidet über VDI-Desktops, `allowed_users` von Ordnern, Sitzungseigentum und Favoriten.

Die erste Anmeldung eines Benutzers bindet ihn an das Anbieterkonto (OIDC-Subject), das sie vorgenommen hat. Diese erste Anmeldung muss die E-Mail-Adresse des Benutzers genau oder in anderer ASCII-Groß-/Kleinschreibung tragen: Eine ähnlich aussehende Adresse (die sich nur in Unicode-Groß-/Kleinschreibung oder ähnlich aussehenden Zeichen unterscheidet) meldet sich nicht als ein Benutzer an, als den sich noch niemand angemeldet hat, und kann daher kein vorab angelegtes Konto übernehmen. Die Person sieht „Diese Anmeldung passt nicht zu dem Konto, das hier zuvor verwendet wurde“, und das Log nennt die E-Mail-Adresse. Ist es wirklich diese Person, wurde der Benutzer mit einer anderen Schreibweise hinzugefügt: Löschen Sie ihn und legen Sie ihn als Voll-Admin mit `--reuse-deleted-identity` (oder `reuse_deleted_identity` in der API) neu an, so geschrieben, wie der Anbieter die Adresse sendet. Sobald ein Benutzer gebunden ist, gehören Anmeldungen mit seinem Subject ihm, unabhängig von der Schreibweise.

Benutzer, die vor 1.17.4 angelegt wurden und nun dieselbe Identität sind (nur möglich bei E-Mail-Adressen, die sich in der Schreibweise von Nicht-ASCII-Zeichen oder in ähnlich aussehenden Zeichen unterscheiden), werden beim Start als Warnung protokolliert; löschen oder deaktivieren Sie den, den es nicht geben sollte.

#### Wie eine Anmeldung einem Benutzer zugeordnet wird

Benutzer werden anhand der E-Mail-Adresse gefunden, aber eine E-Mail-Adresse allein beweist nicht, wer jemand ist: Bei manchen Identitätsanbietern können Personen ihre eigene Adresse festlegen oder ändern. Daher erfasst rustguac bei der ersten Anmeldung eines Benutzers das **Subject** seines Anbieterkontos (den OIDC-Claim `sub`, eine dauerhafte ID, die der Anbieter nie wiederverwendet), und von da an kann sich nur dasselbe Anbieterkonto als dieser Benutzer anmelden. Eine Anmeldung mit derselben E-Mail-Adresse, aber einem anderen Subject wird mit „Diese Anmeldung passt nicht zu dem Konto, das hier zuvor verwendet wurde“ abgelehnt und als Warnung protokolliert. Das gilt unabhängig davon, ob `auto_create_users` eingeschaltet ist.

Ein von einem Admin hinzugefügter Benutzer, der sich noch nicht angemeldet hat, hat kein Subject; seine erste Anmeldung erfasst es also.

rustguac lehnt eine Anmeldung außerdem ab, wenn der Anbieter die E-Mail-Adresse ausdrücklich als nicht verifiziert kennzeichnet (`email_verified: false`), mit „Laut Ihrem Identitätsanbieter ist Ihre E-Mail-Adresse nicht verifiziert“ auf der Anmeldeseite und einer Warnung im Protokoll. Anbietern, die den Claim nicht senden, wird wie bisher vertraut.

Manche Anbieter senden `false` für alle. Die Standard-Zuordnung `email` von authentik tut das, sodass jede Anmeldung abgelehnt wird, bis die Zuordnung geändert ist; die [Authentik-Einrichtungsanleitung](integrations.md#authentik-setup-guide) enthält eine Zuordnung, die die Adresse als verifiziert kennzeichnet. Wo sich der Anbieter nicht ändern lässt, akzeptiert `allow_unverified_email = true` unter `[oidc]` diese Anmeldungen. Tun Sie das nur, wenn Benutzer ihre eigene E-Mail-Adresse beim Anbieter nicht festlegen können: Ein von einem Admin hinzugefügter Benutzer, der sich nie angemeldet hat, hat noch kein Subject, also erhält das Konto, wem der Anbieter diese E-Mail-Adresse zuerst gibt. rustguac protokolliert beim Start eine Warnung, solange die Einstellung eingeschaltet ist.

#### Wechsel zu einem anderen Identitätsanbieter

Das Subject jedes Benutzers ändert sich, wenn Sie den Anbieter wechseln (zum Beispiel von JumpCloud zu Entra ID); nach dem Wechsel würde also jeder abgelehnt. Löschen Sie das erfasste Subject jedes Benutzers, dann erfasst seine nächste Anmeldung das neue:

```bash
rustguac reset-oidc-subject --email jsmith@example.com
```

Rolle, Gruppenzuordnungen, Token und Anmeldedaten bleiben erhalten. Das geht absichtlich nur per CLI: Es erfordert Shell-Zugriff auf den rustguac-Host, und jede Verwendung wird ins CLI-Audit-Protokoll geschrieben. Derselbe Befehl behebt auch den Fall eines einzelnen Benutzers, dessen Anbieterkonto gelöscht und neu angelegt wurde.

#### Benutzer löschen

Das Löschen eines Benutzers (Admin-Seite, `DELETE /api/users/:email` oder `rustguac delete-user`) vermerkt seine E-Mail-Adresse als gelöscht. Sein VDI-Home-Verzeichnis und seine Anmeldedaten-Variablen bleiben, wo sie sind, bis ein Admin sich darum kümmert, und manche Ordner nennen die E-Mail-Adresse vielleicht noch in `allowed_users`; daher wird die E-Mail-Adresse nicht einfach dem Nächsten übergeben, der mit ihr angelegt wird:

- Einen Benutzer mit dieser E-Mail-Adresse (oder einer ähnlich aussehenden, siehe oben) anzulegen wird abgelehnt, über die Admin-Seite, die API und `rustguac add-user`.
- Eine OIDC-Anmeldung mit dieser E-Mail-Adresse legt kein Konto an, auch nicht mit `auto_create_users = true`; die Person sieht „Sie haben hier kein Konto“, und das Log vermerkt, dass die E-Mail-Adresse gelöscht wurde. Das deckt den Fall ab, dass eine Organisation die Adresse eines früheren Mitarbeiters an jemand anderen vergibt.
- `POST /api/sessions` mit dieser E-Mail-Adresse als `owner` wird abgelehnt (`403`), da die Sitzung den VDI-Desktop und das Home-Verzeichnis des gelöschten Benutzers öffnen würde.
- Ein Voll-Admin kann den Benutzer absichtlich neu anlegen: `rustguac add-user ... --reuse-deleted-identity` oder `"reuse_deleted_identity": true` in `POST /api/users`. Der neue Benutzer ist eine neue Identität: ein neuer VDI-Kontoname (also ein neues, leeres Home-Verzeichnis; das alte bleibt unter seinem alten Namen und wird nie wieder vergeben), keine Anmeldedaten-Variablen (sie werden unter einem neuen Schlüssel gespeichert; die alten bleiben zur manuellen Bereinigung in Vault), keine der Aufzeichnungen des gelöschten Benutzers (die `.meta` jeder Aufzeichnung nennt die Identität ihres Eigentümers, und Aufzeichnungen von vor 1.17.4, die nur die E-Mail-Adresse nennen, werden einem so angelegten Benutzer nicht angezeigt), und die VDI-Container des gelöschten Benutzers werden entfernt. Die Listen `allowed_users` von Ordnern und Einträgen sind Standortkonfiguration und werden nicht geändert: Ein Ordner, der die E-Mail-Adresse nannte, lässt auch den neuen Benutzer zu, prüfen Sie sie also. Die Wiederverwendung wird ins Audit-Protokoll geschrieben.

Beim Upgrade auf 1.17.4 werden früher gelöschte Benutzer als gelöscht vermerkt, wenn das Audit-Protokoll ihre Löschung enthält: das Admin-Audit-Protokoll (Löschungen über die Admin-Seite oder die API, protokolliert seit 1.14.0) oder das CLI-Audit-Protokoll (`rustguac delete-user`, protokolliert seit 1.10.0), die beide 90 Tage aufbewahrt werden. Eine E-Mail-Adresse, die nur ein VDI-Konto oder Sitzungen hat, etwa jemand, für den ein Backend Sitzungen mit `owner` öffnet und der sich nie angemeldet hat, wird nicht als gelöscht vermerkt. Eine Löschung, die die Protokolle nicht mehr enthalten, ebenfalls nicht: Bevor Sie einen Benutzer anlegen, dessen E-Mail-Adresse jemandem gehört haben könnte, der vor langer Zeit gelöscht wurde, prüfen Sie, ob unter dieser E-Mail-Adresse ein VDI-Home-Verzeichnis und Anmeldedaten-Variablen existieren, und räumen Sie diese zuerst beiseite.

Wenn Sie jemanden vielleicht zurückhaben möchten, deaktivieren Sie ihn, statt ihn zu löschen: Ein deaktivierter Benutzer behält seine E-Mail-Adresse, niemand sonst kann sie übernehmen, und eine erneute Aktivierung stellt alles wieder her.

## Zugriffssteuerung der Endpunkte

### Sitzungsverwaltung

| Endpunkt | Erforderliche Rolle | Hinweise |
|----------|--------------|-------|
| `POST /api/sessions` | poweruser | Ad-hoc-Sitzungen erstellen. Für Nicht-Admins gilt die [Ad-hoc-Richtlinie](security.md#ad-hoc-sessions-from-non-admins) |
| `GET /api/sessions` | operator | Alle Sitzungen auflisten |
| `GET /api/sessions/:id` | operator | Sitzungsdetails ansehen |
| `DELETE /api/sessions/:id` | operator | Nicht-Admins können nur ihre eigenen Sitzungen löschen |

### Verbindungen

| Endpunkt | Erforderliche Rolle | Hinweise |
|----------|--------------|-------|
| `GET /api/addressbook/folders` | operator | Nach OIDC-Gruppenmitgliedschaft gefiltert |
| `GET /api/addressbook/folders/:scope/:folder/entries` | operator | Erfordert Gruppenzugriff auf den Ordner |
| `POST .../entries/:entry/connect` | operator | Erstellt eine Sitzung aus einem Verbindungseintrag |
| `POST /api/addressbook/adhoc/connect` | poweruser | Ad-hoc-Verbindung, beschrieben als Eintrag (Mit Host verbinden); nur die eigenen Anmeldedaten-Variablen des Aufrufers, keine Ordner-Standards. Funktioniert ohne Vault |
| `POST /api/addressbook/folders` | admin | Ordner erstellen. `409`, wenn der Ordner existiert; ein vorhandener Ordner wird mit `PUT` geändert |
| `PUT /api/addressbook/folders/:scope/:folder` | admin | Ordnerkonfiguration aktualisieren |
| `DELETE /api/addressbook/folders/:scope/:folder` | admin | Ordner löschen |
| `POST /api/addressbook/folders/:scope/:folder/move` | admin | Einen Ordner mit allem darunter verschieben oder umbenennen. Erfordert zusätzlich `folders.manage_access` |
| `POST .../entries` | admin | Einträge erstellen. Das Setzen von `allowed_groups` / `allowed_users` erfordert `folders.manage_access`; ein VDI-`container_image` / -`container_env` erfordert einen Voll-Admin |
| `PUT .../entries/:entry` | admin | Einträge aktualisieren. Das Ändern von `allowed_groups` / `allowed_users` erfordert `folders.manage_access`; das Setzen oder Ändern eines VDI-`container_image` / -`container_env` erfordert einen Voll-Admin |
| `DELETE .../entries/:entry` | admin | Einträge löschen |
| `POST .../entries/:entry/move`, `.../copy`, `POST /api/addressbook/bulk`, `PUT .../entries/:entry?move=true` | admin | Einträge mit ihren Anmeldedaten verschieben oder kopieren. Gespeicherte Anmeldedaten in einen Ordner mit einem größeren Personenkreis oder in einen anderen Bereich zu bringen erfordert `folders.manage_access` (siehe [Vererbung](#inheritance)) |

### Aufzeichnungen

| Endpunkt | Erforderliche Rolle | Hinweise |
|----------|--------------|-------|
| `GET /api/recordings` | `recordings.view` | Listet die Aufzeichnungen der eigenen Sitzungen des Aufrufers auf; die aller Benutzer mit `sessions.view_all` |
| `GET /api/recordings/:name`, `.../mp4` | `recordings.view` | Eine Aufzeichnung herunterladen oder konvertieren, die der Aufrufer auflisten darf; jede andere ergibt `404` |
| `DELETE /api/recordings/:name` | `recordings.delete` | Aufzeichnung löschen |

Eine Aufzeichnung gehört dem Benutzer, der ihre Sitzung geöffnet hat, wie es ihre `.meta`-Begleitdatei festhält. Vor 1.17.4 hat `recordings.view` jede Aufzeichnung aufgelistet und abgespielt, auch von Sitzungen in Ordnern, die der Betrachter nicht öffnen kann. Eine eigene Rolle, die die Aufzeichnungen aller prüfen soll (etwa für einen Auditor), braucht nun zusätzlich `sessions.view_all`; Aufzeichnungen ohne `.meta`-Datei oder ohne einen darin genannten Benutzer werden nur mit `sessions.view_all` angezeigt. [Berichte](reports.md) listen weiterhin jede Sitzung auf, mit einem Link zu ihrer Aufzeichnung, der nur für diejenigen abspielt, die sie sehen dürfen.

### Benutzerverwaltung

| Endpunkt | Erforderliche Rolle |
|----------|--------------|
| `GET /api/users` | admin |
| `POST /api/users` | admin |
| `PUT /api/users/:email/role` | admin |
| `DELETE /api/users/:email` | admin |
| `POST /api/users/:email/disable` | admin |
| `POST /api/users/:email/enable` | admin |
| `DELETE /api/users/:email/sessions` | admin |

### Gruppe-zu-Rolle-Zuordnungen

| Endpunkt | Erforderliche Rolle |
|----------|--------------|
| `GET /api/admin/group-mappings` | `admin.roles` |
| `POST /api/admin/group-mappings` | jede Berechtigung (Voll-Admin) |
| `PUT /api/admin/group-mappings/:id` | jede Berechtigung (Voll-Admin) |
| `DELETE /api/admin/group-mappings/:id` | jede Berechtigung (Voll-Admin) |

### Benutzer-API-Token (Selbstbedienung)

| Endpunkt | Erforderliche Rolle | Hinweise |
|----------|--------------|-------|
| `POST /api/me/tokens` | poweruser | Ein persönliches API-Token erstellen |
| `GET /api/me/tokens` | operator | Eigene Token auflisten (nur Metadaten) |
| `DELETE /api/me/tokens/:id` | poweruser | Eigenes Token widerrufen |

Operatoren können ihre Token (von einem Admin in ihrem Auftrag erstellt) ansehen, aber nicht erstellen oder widerrufen.

### Benutzer-API-Token (Admin)

| Endpunkt | Erforderliche Rolle | Hinweise |
|----------|--------------|-------|
| `POST /api/admin/user-tokens` | admin | Token für einen beliebigen Benutzer erstellen |
| `GET /api/admin/user-tokens` | admin | Alle Benutzer-Token auflisten |
| `DELETE /api/admin/user-tokens/:id` | admin | Ein beliebiges Benutzer-Token widerrufen |
| `GET /api/admin/token-audit` | admin | Token-Audit-Protokoll ansehen |

### Öffentliche Endpunkte

| Endpunkt | Authentifizierung erforderlich | Hinweise |
|----------|--------------|-------|
| `GET /api/health` | Keine | Liefert immer 200 |
| `GET /api/auth/status` | Keine | Liefert, ob OIDC aktiviert ist |
| `GET /api/me` | Jeder authentifizierte Benutzer | Liefert Informationen zum aktuellen Benutzer |
| `GET /api/docs` | `docs.view` | Die auf der Dokumentationsseite angezeigte Dokumentation. Erforderte vor 1.14 keine Anmeldung |

## Zugriffssteuerung für Ordner

Jeder Ordner unter Verbindungen legt in seinem Eintrag `.config` in Vault fest, wer ihn sehen kann:

- `allowed_groups`: OIDC-Gruppen, die den Ordner sehen können.
- `allowed_users`: einzelne Benutzer, die den Ordner sehen können, anhand ihrer Anmelde-E-Mail (ohne Beachtung der Groß-/Kleinschreibung verglichen). Ein Benutzer muss sich nicht angemeldet haben, bevor er aufgeführt wird: Der Zugriff wird anhand seiner Identität geprüft, wenn er rustguac verwendet.

Ein Benutzer kann einen Ordner sehen, wenn eine seiner Gruppen in `allowed_groups` steht **oder** seine E-Mail-Adresse in `allowed_users`.

- **Admins** und alle mit `connections.edit` umgehen diese Prüfungen und sehen alle Ordner.
- **Alle anderen** sehen nur Ordner, die ihnen Zugriff gewähren.
- Sind beide Listen leer, ist der Ordner nur für Admins und Verbindungseditoren sichtbar.
- Das Ändern von `allowed_groups`, `allowed_users` oder `inherit_from_parent` erfordert `folders.manage_access`. Ohne diese Berechtigung beginnt ein neuer Ordner der obersten Ebene mit zwei leeren Listen, und ein neuer Unterordner erbt den Zugriff seines übergeordneten Ordners.
- Ordner, auf die der Benutzer keinen Zugriff hat, werden im Baum **ausgeblendet**, nicht erst angezeigt und dann verweigert. Das gilt auf jeder Ebene, auch für Unterordner.
- Ein Ordner, auf den der Benutzer keinen Zugriff hat, wird trotzdem angezeigt, wenn er zu einem Unterordner führt, auf den er Zugriff hat, sodass eine tiefer liegende Freigabe nie aus dem Baum herausfällt. Seine eigenen Einträge bleiben ausgeblendet; der Benutzer öffnet den Unterordner. Beispielsweise zeigt ein Ordner `users/jsmith`, der für `jsmith@example.com` freigegeben ist, `users` im Baum von jsmith an, auch wenn `users` selbst nur für Admins zugänglich ist.
- Die Liste der zugelassenen Benutzer wird nur Admins angezeigt. Ein Benutzer, der einen Ordner öffnen kann, sieht nicht, wer sonst noch Zugriff hat.

Da die Ordnereinstellungen in Vault liegen, gelten sie auf jeder rustguac-Instanz, die diesen Vault gemeinsam nutzt.

### Vererbung

Ein Unterordner, der mit `inherit_from_parent: true` angelegt wurde (der Standard für neue Unterordner), gewährt jedem Zugriff, der auf seinen übergeordneten Ordner zugreifen kann. Ein Unterordner mit `inherit_from_parent: false` wird ausschließlich durch seine eigenen `allowed_groups` und `allowed_users` gesteuert, unabhängig vom übergeordneten Ordner.

Das Verschieben eines Ordners (**Ordner verschieben** unter Verbindungen oder [`POST .../move`](api.md#post-apiaddressbookfoldersscopefoldermove-admin)) behält seine eigenen Regeln bei, aber ein erbender Ordner übernimmt den Personenkreis seines neuen übergeordneten Ordners; daher erfordert das `folders.manage_access`, und es wird angezeigt, wer den Ordner vor und nach dem Verschieben öffnen kann.

Das Verschieben oder Kopieren eines Eintrags, der Anmeldedaten speichert (ein Passwort, einen Schlüssel, ein Gateway-, Container- oder Proxmox-Geheimnis oder das Passwort oder den Schlüssel eines Jump-Hosts), folgt demselben Gedanken: Ohne `folders.manage_access` darf er nur in einen Ordner im selben Bereich, dessen Personenkreis nicht größer ist als der seines aktuellen Ordners, das heißt, jede Gruppe und jeder Benutzer, die der Zielordner zulässt (auch über Vererbung), wird auch vom Quellordner zugelassen. Alles andere wird mit `403` abgelehnt, und nichts wird geschrieben. Das gilt für Verschieben, Klonen, Massenverschieben und -kopieren sowie `PUT ...?move=true`. Einträge ohne gespeicherte Anmeldedaten und `$variable`-Referenzen (die jeweils dem sich verbindenden Benutzer gehören) lassen sich frei verschieben. Das Anlegen eines Ordners ändert nie einen vorhandenen (`409`).

Dieselben Regeln begrenzen die [Standard-Anmeldedaten von Ordnern](credential-variables.md#folder-default-credentials): Auf einem übergeordneten Ordner festgelegte Standards fließen nur in einen Unterordner, der erbt und selbst keine Gruppen oder Benutzer freigibt. Wird ein Ordner isoliert oder mit jemandem geteilt, den der übergeordnete Ordner nicht einschließt, bleiben die Geheimnisse des übergeordneten Ordners draußen.

### Beispiele

Ein Ordner mit `allowed_groups: ["engineering", "devops"]`:
- Ein Benutzer mit den OIDC-Gruppen `["engineering", "marketing"]` **kann** darauf zugreifen (engineering passt)
- Ein Benutzer mit den OIDC-Gruppen `["marketing", "sales"]` **kann nicht** darauf zugreifen (keine Übereinstimmung)
- Ein Admin **kann** unabhängig von Gruppen immer darauf zugreifen

Ein Ordner pro Benutzer, zum Beispiel für eine persönliche VM:
```json
{ "allowed_groups": [], "allowed_users": ["jsmith@example.com"] }
```
Nur jsmith (und Admins) können ihn sehen. Legen Sie ihn mit `POST /api/addressbook/folders` an, fügen Sie die VM als Eintrag hinzu, und jsmith findet sie bei der ersten Anmeldung unter Verbindungen.

## Zugriff auf Einträge und Protokolle

Innerhalb eines Ordners kann ein Eintrag einschränken, wer ihn sieht und nutzt, und jedes seiner [Protokolle](api.md#multi-protocol-entries) ebenso, mit denselben Listen `allowed_groups` / `allowed_users` wie die `.config` eines Ordners und auf dieselbe Weise abgeglichen. Der Ordner bleibt die Grenze: Diese Regeln schränken ihn nur ein und lassen nie jemanden hinein, der den Ordner nicht öffnen kann. Admins und alle mit `connections.edit` umgehen sie, so wie sie auch den Ordnerzugriff umgehen.

- Ein Protokoll mit einer eigenen Regel (eine der beiden Listen gesetzt, auch leer) verwendet diese. Eine leere Regel öffnet dieses Protokoll für alle, die den Ordner öffnen können.
- Ein Protokoll ohne eigene Regel folgt der Regel des Hosts.
- Hat auch der Host keine Regel, darf es wie bisher jeder nutzen, der den Ordner öffnen kann.

Beachten Sie, dass eine leere Regel hier das Gegenteil einer leeren Ordner-`.config` bedeutet. Ein Ordner mit leeren Listen lässt niemanden hinein (außer Admins), während eine leere Regel auf einem Eintrag oder Protokoll nichts einschränkt: Jeder, der den Ordner öffnen kann, darf ihn nutzen. Wird also die letzte Gruppe aus einer Host-Regel entfernt, öffnet das den Eintrag für den ganzen Ordner.
- Ein Eintrag wird angezeigt, wenn mindestens eines seiner Protokolle angezeigt wird, und listet nur diese Protokolle auf.

Mit einer Host-Regel und einer Protokoll-Regel, die einen Benutzer jeweils zulassen oder ablehnen, wobei die übrigen Protokolle des Eintrags dem Host folgen:

| Host | Protokoll | Host sichtbar | Protokoll sichtbar |
|------|----------|--------------|------------------|
| Zulassen | Zulassen | ja | ja |
| Zulassen | Ablehnen | ja | nein |
| Ablehnen | Zulassen | ja | ja |
| Ablehnen | Ablehnen | nein | nein |

(Ein Eintrag, dessen einziges Protokoll abgelehnt ist, hat nichts mehr anzuzeigen und wird ausgeblendet.)

```json
{
  "hostname": "10.0.0.10",
  "allowed_groups": ["sysadmins"],
  "protocols": [
    { "type": "rdp" },
    { "type": "ssh", "allowed_groups": ["netops"] },
    { "type": "web", "allowed_groups": [], "allowed_users": [] }
  ]
}
```

`sysadmins` sehen RDP und die Weboberfläche, `netops` sehen SSH und die Weboberfläche, und alle anderen, die den Ordner öffnen können, sehen nur die Weboberfläche.

Die Regeln werden auf dem Server überall dort geprüft, wo ein Eintrag ihn verlässt: in den Ordnerlisten, `GET /api/addressbook`, dem Suchindex, der Liste der Anmeldedaten-Variablen, dem Verbindungsendpunkt und `/api/connect`. Ein Protokoll, das ein Benutzer nicht nutzen darf, wird so beantwortet, als gäbe es es nicht. Der Änderungs-Feed des Adressbuchs nennt nur Ordner, und aktive Sitzungen, Vorschaubilder und Aufzeichnungen sind nur für den Benutzer sichtbar, der sie geöffnet hat (und für `sessions.view_all`, das Admins haben); keines davon zeigt also ein Protokoll jemandem, der es nicht öffnen könnte. Die Regeln eines Eintrags oder Protokolls werden nur denjenigen mit `connections.edit` angezeigt, also denselben Personen, die die zugelassenen Benutzer eines Ordners sehen.

### Regeln für Einträge und Protokolle ändern

Wie bei einem Ordner erfordert das Ändern, wer einen Eintrag nutzen darf, `folders.manage_access`:

- Ohne diese Berechtigung kann ein Eintrag trotzdem erstellt und bearbeitet werden. Ein Body, der die Regeln weglässt oder sie so sendet, wie sie gespeichert sind (in beliebiger Reihenfolge, Benutzer in beliebiger Schreibweise), wird gespeichert, und die Regeln bleiben, wie sie sind. Einer, der sie ändern würde, wird mit `403` abgelehnt, und nichts wird geschrieben: eine Regel auf einem neuen Eintrag setzen, die Regel des Hosts ändern oder leeren oder die eigene Regel eines Protokolls setzen, ändern oder entfernen. Das Entfernen eines Protokolls ist erlaubt, da es niemandem Zugriff nimmt, der ihn behält. Eine Regel in einem Body für `PUT ...?move=true` wird abgelehnt, bevor irgendetwas verschoben wird.
- Im Editor werden die Regeln angezeigt, können aber nicht geändert werden, und beim Speichern bleiben sie, wie sie sind.
- Eine Regel schützt den Eintrag und das Protokoll, auf dem sie liegt, nicht den Host dahinter: Wer `connections.edit` hat, kann trotzdem einen weiteren Eintrag oder ein weiteres Protokoll für denselben Host hinzufügen. Beschränken Sie entsprechend, wer `connections.edit` hat.

Eine Aktualisierung, die ein Protokoll mit eigener Regel umbenennt, muss `renamed_from` senden (siehe [Einträge mit mehreren Protokollen](api.md#multi-protocol-entries)), damit die Regel mitgeht. Ohne das sieht die Aktualisierung so aus, als sei das Protokoll entfernt und ein neues hinzugefügt worden, und das neue würde der Regel des Hosts folgen, die weiter gefasst sein kann. Eine solche Aktualisierung wird mit `400` abgelehnt, egal wer sie sendet, es sei denn, das neue Protokoll setzt eine eigene Regel.

Eine Aktualisierung (`PUT .../entries/:entry`) behält die Regeln bei, die sie weglässt, so wie sie Geheimnisse und `external_id` beibehält; ein Synchronisierungs-Body ohne sie (wie der des NetBox-Webhooks) löscht sie also nie:

| Im Body | Auf dem Host | Auf einem Protokoll |
|-------------|-------------|---------------|
| Feld weggelassen | wie gespeichert beibehalten | wie gespeichert beibehalten (vom Protokoll gleichen Namens oder seinem `renamed_from`) |
| eine Liste | ersetzt diese Liste | ersetzt diese Liste |
| `[]` (beide Listen) | leert die Regel: jeder, der den Ordner öffnen kann | eine eigene leere Regel: Das Protokoll ist für jeden offen, der den Ordner öffnen kann |
| `null` | wie gespeichert beibehalten | entfernt die eigene Regel des Protokolls, sodass es wieder der Regel des Hosts folgt |

`POST .../entries` ersetzt den Eintrag als Ganzes, seine Regeln sind also das, was im Body steht.

Ältere rustguac-Versionen kennen diese Regeln nicht. Ein Eintrag, der welche hat, wird in einer Form gespeichert, die sie nicht lesen können; sie lassen ihn daher weg, statt ihn allen anzuzeigen (siehe [Migration](migration.md#multi-protocol-entries)).

## Gruppe-zu-Rolle-Zuordnungen

Admins können eine automatische Rollenzuweisung anhand der OIDC-Gruppenmitgliedschaft konfigurieren. Das wird auf der Admin-Seite, über die API oder mit dem CLI-Befehl `map-group` verwaltet.

### Funktionsweise

1. Wenn sich ein Benutzer per OIDC anmeldet, werden seine Gruppenmitgliedschaften aus dem JWT ausgelesen und erfasst.
2. Seine Gruppen werden mit der Tabelle `group_role_mappings` abgeglichen.
3. Passen Gruppen, erhält der Benutzer **jede Rolle**, der seine Gruppen zugeordnet sind (die Vereinigung der Berechtigungen dieser Rollen), und diese ersetzen die am Benutzer festgelegte Rolle.
4. Passt keine Gruppe, gilt die eigene Rolle des Benutzers.

Bei den integrierten Rollen entspricht die Vereinigung der höchsten passenden Rolle, so wie Zuordnungen schon immer aufgelöst wurden. Berechtigungen werden bei jeder Anfrage aus den bei der letzten Anmeldung des Benutzers erfassten Gruppen und den aktuellen Zuordnungen ermittelt; eine Änderung an einer Zuordnung gilt also sofort, auch für bereits verwendete Sitzungen und API-Token. Eine Änderung an den Gruppen einer Person beim Identitätsanbieter gilt ab ihrer nächsten Anmeldung.

Eine zugeordnete Rolle wird nie in die eigene Rolle des Benutzers geschrieben. Passt keine Zuordnung mehr (der Benutzer hat die Gruppe verlassen, oder die Zuordnung wurde gelöscht oder zeigt jetzt woandershin), gilt wieder seine eigene Rolle. Wo für einen zugeordneten Benutzer eine einzelne Rolle angezeigt werden muss (`GET /api/me`, Seitenkopf), ist das die höchste passende integrierte Rolle oder die nach Namen erste passende eigene Rolle.

Versionen vor dieser schrieben die zugeordnete Rolle bei jeder Anmeldung in die eigene Rolle des Benutzers, sodass sie erhalten blieb, nachdem die Zuordnung nicht mehr galt. Beim ersten Start nach dem Upgrade mit konfiguriertem `[oidc]` sucht rustguac nach Benutzern, deren erfasste Gruppen noch zu Zuordnungen passen und deren eigene Rolle die ist, die eine Anmeldung geschrieben hätte. Dabei gibt es keinem von ihnen mehr, als seine eigene Rolle gewesen wäre:

- Zeigt das Admin- oder CLI-Audit-Protokoll, dass zuletzt direkt eine Rolle für ihn gesetzt wurde (verfolgt über Rollenlöschungen, die sie neu zugewiesen haben), und gewährt diese nichts, was die erfasste Rolle nicht gewährt, wird diese Rolle wieder seine eigene Rolle.
- Andernfalls, wenn `default_role` nichts gewährt, was die erfasste Rolle nicht gewährt, wird seine eigene Rolle zu `default_role`.
- Andernfalls bleibt seine eigene Rolle erhalten, und er wird zur Überprüfung aufgeführt (zum Beispiel eine Gruppe `contractors`, die `viewer` zugeordnet ist, mit `default_role = "operator"`, oder ein Dienstleister, der einmal direkt auf `admin` gesetzt wurde).

Solange die Zuordnung gilt, ändert sich für sie nichts. Jede Änderung und jeder zu überprüfende Benutzer wird auf stderr und im Admin-Audit-Protokoll aufgeführt (Akteur `upgrade`, Aktionen `user.role` und `user.role.review`). Eine aus einer Zuordnung erfasste Rolle, die beim Upgrade nicht mehr passte, lässt sich nicht von einer direkt gesetzten unterscheiden und wird beibehalten: Prüfen Sie unter **Admin > Benutzer**, ob eigene Rollen höher sind als beabsichtigt.

Nur ein Voll-Admin (jede Berechtigung: ein Admin-Benutzer oder ein Admin-API-Schlüssel ohne Rolle) kann eine Zuordnung über die Admin-Seite oder die API erstellen, ändern oder löschen, und eine Änderung, nach der niemand mehr Rollen verwalten könnte, wird abgelehnt. Die CLI (`map-group`) läuft als root und ist nicht eingeschränkt.

### Beispiel

| OIDC-Gruppe | Zugeordnete Rolle |
|-----------|-------------|
| `sysadmin` | admin |
| `engineering` | poweruser |
| `support` | operator |

Ein Benutzer mit den Gruppen `["engineering", "support"]` erhält alles, was `poweruser` und `operator` gewähren, also `poweruser`. Bei eigenen Rollen summiert sich die Vereinigung: Ein Benutzer, der sowohl in einer Gruppe `reporter` als auch in einer Gruppe `recordings` ist, erhält die Berechtigungen beider Rollen.

### Zuordnungen per CLI verwalten

```bash
# Eine Gruppe einer Rolle zuordnen
rustguac map-group --group sysadmin --role admin

# Die Rolle ändern, der eine bestehende Gruppe zugeordnet ist
rustguac map-group --group sysadmin --role poweruser --force

# Rollen müssen eine der folgenden sein: admin, poweruser, operator, viewer
```

Jede OIDC-Gruppe kann nur eine Zuordnung haben. Wird `map-group` für eine Gruppe ausgeführt, die bereits einer *anderen* Rolle zugeordnet ist, bleibt die bestehende Zuordnung unverändert, und der Befehl endet mit einem Exit-Code ungleich null, sodass ein unbeaufsichtigter Bereitstellungslauf nicht stillschweigend ändern kann, wer Zugriff hat:

```
$ rustguac map-group --group sysadmin --role admin
Group 'sysadmin' is already mapped to role 'poweruser'. Re-run with --force to change it to 'admin'.
```

Fügen Sie `--force` hinzu, um sie zu ändern. Eine Gruppe der Rolle zuzuordnen, die sie bereits hat, bewirkt nichts und endet mit Exit-Code null; wiederholte Läufe desselben Bereitstellungsskripts sind also unbedenklich.

Änderungen an Zuordnungen wirken sich bei nachfolgenden Anfragen auf die Berechtigungen aus, anhand der bei der letzten Anmeldung des Benutzers erfassten Gruppen; Mitglieder einer Gruppe, deren Zuordnung entfernt wird, fallen sofort auf ihre eigene Rolle zurück. Änderungen der Gruppenmitgliedschaft beim Identitätsanbieter erfordern eine erneute Anmeldung. Bestehende Remotesitzungen werden durch das Ändern einer Zuordnung nicht beendet; beenden Sie diese Sitzungen separat, wenn Sie Zugriff entziehen.

Auf diese Weise erstellte Zuordnungen sind identisch mit denen, die auf der Admin-Seite oder über die API angelegt werden, und werden zusammen mit ihnen aufgelistet.

## Benutzer-API-Token

Benutzer-API-Token ermöglichen es OIDC-Benutzern, sich für Automatisierung und Skripte per Bearer-Token zu authentifizieren (z. B. um Ad-hoc-Sitzungen über CI/CD zu erstellen oder um Monitoring-Werkzeuge anzubinden).

### Wer Token erstellen kann

| Benutzerrolle | Selbstbedienung | Admin erstellt für sie |
|-----------|-------------|----------------------|
| admin | Ja | Ja |
| poweruser | Ja | Ja |
| operator | Nein | Ja |
| viewer | Nein | Nein |

Der Hauptanwendungsfall sind Poweruser, die Token für die Automatisierung mit Dienstkonten erstellen, und Admins, die Token für ausgewählte Operatoren erstellen, die API-Zugriff brauchen.

### Wirksame Rolle

Jedes Token hat eine optionale Begrenzung `max_role`, eine integrierte oder eigene Rolle. Ein Token erhält nur die Berechtigungen, die sowohl sein Besitzer als auch seine Begrenzung zulassen:

```
token permissions = user's current permissions ∩ permissions of max_role
```

Das bedeutet:
- Ein Poweruser, der ein Token mit `max_role: operator` erstellt, erhält bei Verwendung dieses Tokens Zugriff auf operator-Ebene
- Stuft ein Admin den Benutzer später auf operator herab, sinkt der wirksame Zugriff des Tokens entsprechend
- Die `max_role` kann nie mehr Zugriff gewähren, als der Benutzer derzeit hat, und eine Begrenzung kann nur eine Rolle sein, die nichts über das hinaus gewährt, was ihr Besitzer hat

### Oberfläche zur Token-Verwaltung

- **Tokens-Seite** (`/tokens.html`): Selbstbedienung für Poweruser und Admins, um eigene Token zu erstellen, anzusehen und zu widerrufen. Operatoren können für sie erstellte Token ansehen.
- **Admin-Seite** (`/admin.html`): Admins können Token für beliebige Benutzer erstellen, alle Token aller Benutzer ansehen, beliebige Token widerrufen und das Audit-Protokoll ansehen.

## CLI für die Benutzerverwaltung

```bash
# Alle OIDC-Benutzer auflisten
rustguac list-users

# Einen Benutzer vor seiner ersten Anmeldung hinzufügen (nötig bei auto_create_users = false)
rustguac add-user --email user@example.com --role operator --name "A User"

# Das Konto beim Identitätsanbieter vergessen, an das ein Benutzer gebunden ist, nach einer
# Anbietermigration oder einem neu angelegten Anbieterkonto (siehe „Wechsel zu einem
# anderen Identitätsanbieter“ oben)
rustguac reset-oidc-subject --email user@example.com

# Die Rolle eines Benutzers festlegen
rustguac set-role --email user@example.com --role poweruser

# Einen Benutzer deaktivieren (sperrt die Anmeldung)
rustguac disable-user --email user@example.com

# Einen Benutzer löschen
rustguac delete-user --email user@example.com
```

Das Löschen eines Benutzers, hier oder auf der Admin-Seite, lässt seine gespeicherten [Anmeldedaten-Variablen](credential-variables.md#deleting-a-user) in Vault zurück; `delete-user` gibt den Schlüssel aus, der von Hand entfernt werden muss.

Ein deaktivierter Benutzer wird auf der Admin-Seite oder über die API (`POST /api/users/{email}/enable`) wieder aktiviert; einen Unterbefehl `enable-user` gibt es nicht. Denken Sie daran, bevor Sie Ihr eigenes Konto aus der Shell heraus deaktivieren.

## CLI für die Rollenverwaltung

```bash
# Integrierte und eigene Rollen mit ihren Berechtigungen auflisten
rustguac list-roles

# Eine eigene Rolle erstellen (--perm für jede Berechtigung wiederholen)
rustguac add-role --name connection-editor --display-name "Connection editor" \
    --perm connections.connect --perm connections.edit --perm credentials.self --perm docs.view

# Anzeigen, was ein Benutzer darf und warum
rustguac show-user --email jsmith@example.com

# Eine Rolle löschen und vorher ihre Benutzer, Gruppenzuordnungen und Token-Begrenzungen verschieben
rustguac delete-role --name connection-editor --reassign-to operator
```

`add-user`, `set-role` und `map-group` akzeptieren auch Namen eigener Rollen. Die CLI ist der Wiederherstellungsweg, daher gelten für sie die Regeln, nur zu vergeben, was man selbst hat, nicht; sie wird im CLI-Audit-Protokoll erfasst.

## CLI für die Admin-Verwaltung (API-Schlüssel)

```bash
# Einen Admin erstellen
rustguac add-admin --name myadmin

# Mit IP-Beschränkungen
rustguac add-admin --name myadmin --allowed-ips "10.0.0.0/8,192.168.1.0/24"

# Mit Ablaufdatum
rustguac add-admin --name myadmin --expires "2026-12-31T00:00:00Z"

# Auf die Berechtigungen einer Rolle beschränkt
rustguac add-admin --name reports --role report-reader

# Mit einem bereits vorhandenen Schlüssel statt eines erzeugten
rustguac add-admin --name backend --key-file /run/secrets/rustguac-api-key

# Admins auflisten
rustguac list-admins

# Deaktivieren/aktivieren
rustguac disable-admin --name myadmin
rustguac enable-admin --name myadmin

# Schlüssel rotieren (erzeugt einen neuen Schlüssel, der alte wird sofort ungültig)
rustguac rotate-key --name myadmin

# Löschen
rustguac delete-admin --name myadmin
```

## CLI-Audit-Protokoll

CLI-Befehle wirken direkt auf die Datenbank und laufen daher nie durch die authentifizierte API und deren Audit-Trail. Ohne eigene Aufzeichnung würde eine Rollenvergabe oder eine Kontolöschung aus einer Shell überhaupt keine Spur hinterlassen. Die oben genannten Befehle für Admins, Benutzerrollen und Gruppenzuordnungen schreiben daher in die Tabelle `cli_audit_log`.

| Erfasst | Nie erfasst |
|----------|----------------|
| Die Aktion, ihr Ziel und ein Zeitstempel | API-Schlüssel |
| Nicht sensible Details, etwa die vergebene Rolle oder ob eine IP-Allowlist und ein Ablaufdatum gesetzt wurden | Passwörter |
| Der Betriebssystembenutzer, der den Befehl ausgeführt hat | Vollständige Feldwerte |

Der Akteur wird aus `SUDO_USER` übernommen, sofern vorhanden, sodass eine über `sudo` ausgeführte Aktion der Person zugeschrieben wird, die sie ausgeführt hat, und nicht `root`; ersatzweise werden `USER` und dann `LOGNAME` verwendet. Nur erfolgreiche Aktionen werden erfasst; ein Befehl, der an der Validierung scheitert oder nichts zu ändern findet, schreibt keinen Eintrag.

Für dieses Protokoll gibt es noch keine Oberfläche. Lesen Sie es mit `sqlite3`:

```bash
sqlite3 -header -column /opt/rustguac/data/rustguac.db \
  "SELECT created_at, os_user, action, target, details
     FROM cli_audit_log ORDER BY id DESC LIMIT 20;"
```

```
created_at           os_user  action       target  details
-------------------  -------  -----------  ------  ------------------------------
2026-09-19 04:11:02  alice    map_group    staff   role=viewer
2026-09-19 04:11:05  alice    remap_group  staff   from=viewer to=admin
2026-09-19 04:11:07  alice    add_admin    ops     ip_allowlist=true expiry=false
2026-09-19 04:11:09  alice    rotate_key   ops
```

Einträge unterliegen derselben Aufbewahrungsbereinigung wie die API-Audit-Protokolle und werden nach 90 Tagen entfernt.
