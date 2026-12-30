---
source_sha256: acc5faebd8065e414c2c3d2268cef902b32ee455b14ded8c56e6d307a22675e8
---

# Migration von Apache Guacamole

rustguac kann Verbindungen aus einer MySQL/MariaDB-Datenbank von Apache Guacamole in seine Vault-gestützten Verbindungen importieren.

## Voraussetzungen

- Eine laufende Vault/OpenBao-Instanz mit konfiguriertem `[vault]` in `config.toml`
- Gesetzte Umgebungsvariable `VAULT_SECRET_ID`
- Ein MySQL/MariaDB-Dump Ihrer Guacamole-Datenbank

## Schritt 1: Guacamole-Datenbank exportieren

Erstellen Sie auf dem Guacamole-Datenbankserver einen SQL-Dump:

```bash
mysqldump -u guacamole_user -p guacamole_db \
  guacamole_connection \
  guacamole_connection_parameter \
  guacamole_connection_group \
  > guacamole-dump.sql
```

Nur diese drei Tabellen werden benötigt. Unterstützt werden sowohl das standardmäßige mehrzeilige Dump-Format als auch einzeilige Dumps mit `--skip-extended-insert`; der Dump braucht lediglich `INSERT INTO`-Anweisungen für diese Tabellen.

## Schritt 2: Import in der Vorschau prüfen

Mit `--dry-run` sehen Sie, was importiert würde, ohne dass etwas geschrieben wird:

```bash
rustguac --config /opt/rustguac/config.toml \
  import-guacamole \
  --file guacamole-dump.sql \
  --dry-run
```

Beispielausgabe:

```
Found 42 connections (3 skipped, 39 to import)

[DRY RUN] Would import to folder "imported" (scope: shared):

  Web-Server (ssh) → 10.0.0.1:22
  Database-Primary (ssh) → 10.0.0.5:22
  Windows-DC (rdp) → 10.0.1.10:3389
  Production-DMZ-Firewall (ssh) → 10.0.2.1:22
  ...

Re-run without --dry-run to import.
```

Verbindungen mit nicht unterstützten Protokollen (z. B. telnet, kubernetes) werden automatisch übersprungen.

## Schritt 3: Importieren

```bash
VAULT_SECRET_ID=your-secret-id \
rustguac --config /opt/rustguac/config.toml \
  import-guacamole \
  --file guacamole-dump.sql \
  --folder my-servers \
  --scope shared
```

### Optionen

| Flag | Standard | Beschreibung |
|------|---------|-------------|
| `--file` | (erforderlich) | Pfad zur SQL-Datei von mysqldump |
| `--folder` | `imported` | Zielordner in den Verbindungen |
| `--scope` | `shared` | `shared` (für alle Instanzen sichtbar) oder `instance` (nur diese Instanz) |
| `--dry-run` | aus | Vorschau, ohne in Vault zu schreiben |
| `--map` | (keine) | Ersetzt eine Teilzeichenkette in den Anmeldedaten-Feldern, mehrfach angebbar; Format `FROM=TO`. Siehe [Anmeldedaten-Tokens zuordnen](#mapping-credential-tokens). |

## Was importiert wird

Der Importer ordnet Guacamole-Verbindungsparameter den Feldern der rustguac-Verbindungen zu:

| Guacamole-Parameter | Feld in Verbindungen |
|--------------------|--------------------|
| `hostname` | `hostname` |
| `port` | `port` |
| `username` | `username` |
| `password` | `password` |
| `private-key` | `private_key` |
| `domain` | `domain` |
| `security` | `security` |
| `server-layout` | `server_layout` |
| `ignore-cert` | `ignore_cert` |
| `color-depth` | `color_depth` |
| `enable-drive` | `enable_drive` |
| `remote-app` | `remote_app` |
| `remote-app-dir` | `remote_app_dir` |
| `remote-app-args` | `remote_app_args` |

### Unterstützte Protokolle

- **SSH**-Verbindungen
- **RDP**-Verbindungen (einschließlich RemoteApp)
- **VNC**-Verbindungen

Nicht unterstützte Protokolle (telnet, kubernetes usw.) werden mit einer Warnung übersprungen.

### Verbindungsgruppen

Die Hierarchie der Verbindungsgruppen von Guacamole wird zu Präfixen der Eintragsnamen abgeflacht. Eine Verbindung namens „Firewall“ in der Gruppe „Production > DMZ“ wird zum Beispiel zu `Production-DMZ-Firewall`.

### Behandlung von Namen

- Leerzeichen werden durch Bindestriche ersetzt
- Sonderzeichen werden entfernt
- Doppelte Namen erhalten ein Suffix `-2`, `-3`
- Namen werden auf 64 Zeichen gekürzt
- Der ursprüngliche Verbindungsname bleibt im Feld `display_name` erhalten

## Anmeldedaten-Tokens zuordnen

Apache Guacamole verwendet in Verbindungsparametern Durchreich-Tokens wie `${GUAC_USERNAME}` und `${GUAC_PASSWORD}`, die durch die Guacamole-Anmeldedaten des angemeldeten Benutzers ersetzt werden (typischerweise über LDAP). rustguac kennt solche Tokens nicht; es verwendet stattdessen benannte [Anmeldedaten-Variablen](credential-variables.md). Unverändert importiert ist ein Wert `${GUAC_USERNAME}` nur eine wörtliche Zeichenkette, die rustguac nicht auflösen kann.

Das Flag `--map FROM=TO` ersetzt beim Import Teilzeichenketten in den Anmeldedaten-Feldern (`username`, `password`, `domain`, `private_key`), sodass Sie die Tokens von Guacamole in einem Durchgang in Anmeldedaten-Variablen von rustguac umwandeln können. Das Flag ist mehrfach angebbar, und die Ersetzungen werden der Reihe nach angewendet.

Um zum Beispiel jede importierte Verbindung über eine Anmeldedaten-Domain `jumpcloud` zu führen:

```bash
rustguac --config /opt/rustguac/config.toml \
  import-guacamole \
  --file guacamole-dump.sql \
  --map '${GUAC_USERNAME}=$jumpcloud_username' \
  --map '${GUAC_PASSWORD}=$jumpcloud_password' \
  --dry-run
```

Setzen Sie jede Zuordnung in einfache Anführungszeichen, damit Ihre Shell `$` nicht expandiert. Der Lauf gibt die Zuordnungen aus, meldet, wie viele Einträge betroffen waren, und zeigt (bei `--dry-run`) den resultierenden Benutzernamen jedes Eintrags an, damit Sie die Ersetzung prüfen können:

```
Credential field maps:
  ${GUAC_USERNAME} -> $jumpcloud_username
  ${GUAC_PASSWORD} -> $jumpcloud_password
Found 42 connections (3 skipped, 39 to import)
Applied credential maps to 39 of 39 imported entries.
...
  imported/web-server (ssh) → 192.0.2.10:22
    username: $jumpcloud_username
```

Nach dem Import legt jeder Benutzer seinen `jumpcloud`-Benutzernamen und sein Passwort einmal unter **Meine Anmeldedaten** fest, und jede importierte Verbindung wird aufgelöst. Unter [Anmeldedaten-Variablen](credential-variables.md) finden Sie die Namenskonvention (`$<domain>_<suffix>`) und wie Benutzer sie ausfüllen.

`--map` ist eine einfache Ersetzung von Teilzeichenketten, die nur auf diese vier Anmeldedaten-Felder angewendet wird (diejenigen, die rustguac beim Verbinden expandiert). Passwörter und Schlüssel werden nie in der Ausgabe angezeigt.

## Nach dem Import

Nach dem Import erscheinen die Verbindungen in der Verbindungsoberfläche. Sie können:

- Einträge bearbeiten, um Funktionen hinzuzufügen, die es in Guacamole nicht gibt (Anmeldeskripte, automatisches Ausfüllen, Domain-Allowlists)
- Einträge zwischen Ordnern verschieben
- Zugriffskontrollen auf Ordnerebene über `allowed_groups` festlegen
- Zwischenablage-Einschränkungen pro Eintrag aktivieren (`disable_copy`/`disable_paste`)

## Hinweise

- Der Import ist additiv: Vorhandene Einträge im Zielordner werden weder gelöscht noch überschrieben. Wenn Sie den Import erneut ausführen, werden Einträge mit demselben Namen aktualisiert.
- Benutzer- und Gruppenberechtigungen von Guacamole werden nicht importiert. Verwenden Sie stattdessen die OIDC-Gruppenzuordnungen von rustguac und `allowed_groups` auf Ordnern.
- Anmeldedaten (Passwörter, private Schlüssel) werden in Vault importiert, wo sie verschlüsselt gespeichert werden und nie auf die Festplatte gelangen.

## Einträge mit mehreren Protokollen

Verbindungseinträge können mehrere [Protokolle](api.md#multi-protocol-entries) für einen Host auflisten (RDP, SSH und eine Weboberfläche auf demselben Server), mit Standardwerten auf Host-Ebene und [Zugriff pro Protokoll](roles-and-access-control.md#entry-and-protocol-access).

Beim Upgrade ist nichts zu tun:

- Vorhandene Einträge werden so gelesen, wie sie sind, als Einträge mit einem Protokoll, und verbinden genau wie zuvor. In Vault wird nichts neu geschrieben.
- Vorhandene Links (`/api/connect?scope=…&folder=…&entry=…`), API-Clients, Skripte, Importe und der ursprüngliche NetBox-Webhook für ein Protokoll funktionieren weiter, da die Form mit einem Protokoll (ein `type` auf oberster Ebene) überall weiterhin akzeptiert wird.
- Ein Eintrag, der ohne Verlust in der alten Form gespeichert werden kann, wird weiterhin so gespeichert, ob er aus dem Editor, über die API oder einen Webhook gespeichert wurde, damit ältere Instanzen ihn weiterhin lesen können.

Ein Eintrag wird nur dann in der neuen Form gespeichert, wenn er sie braucht: mehr als ein Protokoll, ein Protokoll mit eigenem Namen, eine Zugriffsregel auf dem Eintrag oder einem Protokoll oder ein Standardwert auf Host-Ebene wie ein gemeinsamer Benutzername. **Ältere rustguac-Versionen können einen Eintrag in der neuen Form nicht lesen**: Sie lassen ihn in ihren Listen weg und können sich nicht mit ihm verbinden. Sie zeigen ihn nie jemandem, vor dem seine Zugriffsregeln ihn verbergen würden, aber er fehlt auf dieser Instanz für alle. Eine Aktualisierung von dort (eine Bearbeitung oder das `PUT` des NetBox-Webhooks) wird abgelehnt, statt ihn zu überschreiben, aber das Anlegen eines neuen Eintrags mit demselben Namen dort ersetzt ihn. Die Synchronisierung `?move=true` des NetBox-Webhooks einer älteren Instanz findet außerdem keine Geräte mehr über `external_id` in einem Scope, der irgendeinen Eintrag in der neuen Form enthält, weil ihr Durchlauf beim ersten Eintrag abbricht, den sie nicht lesen kann.

Wenn sich also mehrere rustguac-Instanzen ein Vault teilen (einschließlich eines `[vault_shared]`-Scopes), aktualisieren Sie jede von ihnen, bevor jemand einem Eintrag ein zweites Protokoll, einen Protokollnamen oder eine Zugriffsregel hinzufügt oder den NetBox-Webhook auf die [Vorlage für mehrere Protokolle](netbox.md#multi-protocol-entries) umstellt.

Es gibt keinen Befehl zur Massenkonvertierung, und es wird auch keiner benötigt: Alte Einträge funktionieren in der alten Form weiter, und jeder Eintrag wechselt erst dann in die neue, wenn er so bearbeitet wird, dass er etwas verwendet, das sie braucht.

## Aufteilen auf mehrere Vaults (Notfallwiederherstellung)

Wenn Sie bereits ein einzelnes Vault betreiben, das sowohl den Scope `shared`
als auch `instance` bedient, und einen Scope auf ein eigenes Vault verschieben
möchten (siehe
[Mehrere Vault-Backends](configuration.md#multiple-vault-backends-disaster-recovery)),
kopiert der Unterbefehl `vault-migrate` den gesamten Teilbaum eines Scopes
zwischen zwei konfigurierten Backends. Da die Zuordnung von Scope zu Pfad in
jedem Backend identisch ist, ist dies eine Kopie mit gleicher Identität, keine
Umschreibung: Sie verschiebt die Einträge **und** die Zugriffskonfiguration
(`.config`) und die Standard-Anmeldedaten (`.defaults`) jedes Ordners, sodass
`allowed_groups`, die Vererbung und die Anmeldedaten, die Einträge sich leihen,
alle mitwandern.

### Schritt 1: Vorschau

Konfigurieren Sie den neuen Backend-Block (z. B. `[vault_shared]`) und dessen
`VAULT_SHARED_SECRET_ID`, und führen Sie die Kopie dann als Probelauf aus:

```bash
VAULT_SECRET_ID=... VAULT_SHARED_SECRET_ID=... \
rustguac --config /opt/rustguac/config.toml \
  vault-migrate --scope shared --from vault --to vault_shared --dry-run
```

### Schritt 2: Kopieren

```bash
VAULT_SECRET_ID=... VAULT_SHARED_SECRET_ID=... \
rustguac --config /opt/rustguac/config.toml \
  vault-migrate --scope shared --from vault --to vault_shared
```

#### Optionen

| Flag | Standard | Beschreibung |
|------|---------|-------------|
| `--scope` | (erforderlich) | `shared` oder `instance` |
| `--from` / `--to` | (erforderlich) | Backend-Namen: `vault`, `vault_shared` oder `vault_local` |
| `--dry-run` | aus | Vorschau, ohne in das Ziel zu schreiben |
| `--overwrite` | aus | Einträge überschreiben, die im Ziel bereits existieren (Standard: vorhandene überspringen) |
| `--users` | aus | Zusätzlich jedes Anmeldedaten-Secret pro Benutzer kopieren (`users/*`). Dadurch werden diese Anmeldedaten gemeinsam; normalerweise schalten Sie stattdessen pro Anmeldedatum unter Meine Anmeldedaten um. |

### Schritt 3: Umstellen

Das Routing ist deterministisch und hat genau eine Quelle: Sobald `[vault_shared]` konfiguriert ist,
liest der Scope `shared` nur noch daraus, ohne Rückgriff auf `[vault]`. Die
Reihenfolge ist also wichtig:

1. Kopieren Sie zuerst den Teilbaum (Schritt 2).
2. Fügen Sie dann den Block `[vault_shared]` hinzu und starten Sie rustguac neu.

Andersherum verschwinden gemeinsame Verbindungen kurzzeitig (die
Daten sind im alten Vault sicher, werden nur nicht gelesen). Einträge und Ordner haben
genau eine Quelle; nur Anmeldedaten pro Benutzer werden über Backends hinweg zusammengeführt, daher gibt es bei ihnen
nie eine Lücke.
