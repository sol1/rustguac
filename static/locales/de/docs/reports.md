---
source_sha256: f17dfd610ac98f2c831c4e43c4875a5880ce1d40e14150086b4b0e4dc890bcd0
---

# Berichte

Die Berichtsseite bietet Nutzungsauswertungen und den Sitzungsverlauf Ihrer rustguac-Installation. Sie steht Benutzern mit der Rolle **poweruser** oder höher zur Verfügung.

## Übersichtskarten

Oben auf der Berichtsseite stehen vier zusammenfassende Kennzahlen:

- **Sitzungen gesamt**: Gesamtzahl aller Sitzungen (innerhalb des Aufbewahrungszeitraums)
- **Stunden gesamt**: kumulierte Sitzungsdauer in Stunden
- **Eindeutige Benutzer**: Anzahl der verschiedenen Benutzer, die Sitzungen erstellt haben
- **Jetzt aktiv**: derzeit laufende Sitzungen

## Sitzungsverlauf

Eine durchsuchbare, sortierbare Tabelle aller vergangenen und aktuellen Sitzungen. Jede Zeile enthält den Benutzer, der die Sitzung erstellt hat, den Verbindungseintrag und Ordner (falls zutreffend), den Sitzungstyp (SSH, RDP, VNC, Web), den Hostnamen, die Startzeit, die Dauer, den Status und einen Link zur Aufzeichnung, sofern eine existiert.

Eine Sitzung bleibt im Verlauf offen, bis ihr letzter Teilnehmer sie verlässt, einschließlich Teilnehmern über Freigabelinks und Shadow-Tokens, die nach dem Eigentümer noch bleiben, und ihre Dauer reicht von der ersten Verbindung des Eigentümers bis dahin. `joiners` in `/api/reports/sessions` (und die CSV-Spalte **Joiners**) zählt, wie oft jemand der Sitzung über einen Freigabelink oder ein Shadow-Token beigetreten ist, Beitritte nur zum Ansehen eingeschlossen. Die Aufzeichnungen für diese Teilnehmer sind unter [Sicherheit: geteilte Sitzungen](security.md#shared-sessions) beschrieben.

Die Tabelle unterstützt:

- **Textfilter**: Tippen Sie in das Filterfeld, um die Ergebnisse über alle sichtbaren Spalten einzugrenzen
- **Spaltensortierung**: Klicken Sie auf eine Spaltenüberschrift, um auf- oder absteigend zu sortieren
- **Seitenweise Anzeige**: Blättern Sie jeweils 100 Ergebnisse weiter

### CSV-Export

Klicken Sie auf die Schaltfläche **CSV exportieren** neben dem Filterfeld, um den vollständigen Sitzungsverlauf als CSV-Datei herunterzuladen. Der Export berücksichtigt dieselben Filter, die über die API verfügbar sind (Benutzer, Eintrag, Typ, Zeitraum), und liefert alle passenden Zeilen (bis zu 100.000).

Die CSV-Spalten sind: Session ID, Type, Hostname, Username, User, Entry, Folder, Started, Ended, Duration (secs), Status, Recording, Joiners.

## Bestenlisten

Zwei nebeneinanderliegende Bereiche unten auf der Seite:

- **Häufigste Verbindungen**: die am häufigsten genutzten Verbindungen, nach Anzahl der Sitzungen geordnet, mit Gesamtstunden
- **Aktivste Benutzer**: die aktivsten Benutzer, nach Anzahl der Sitzungen geordnet, mit Gesamtstunden und Zeitpunkt der letzten Sitzung

## Zugriffssteuerung

Alle Berichtsendpunkte erfordern die Rolle **poweruser** (Stufe 3) oder höher. Benutzer mit der Rolle **operator** oder **viewer** erhalten eine Antwort 403 Forbidden.

## Aufbewahrung des Sitzungsverlaufs

Der Sitzungsverlauf wird für eine konfigurierbare Anzahl von Tagen aufbewahrt. Alte Einträge werden einmal pro Stunde automatisch bereinigt. Konfigurieren Sie das in Ihrer `config.toml`:

```toml
session_history_retention_days = 90   # Standard: 90, 0 bedeutet unbegrenzt aufbewahren
```

## API-Endpunkte

Alle Endpunkte erfordern eine Authentifizierung (API-Schlüssel, Benutzer-Token oder OIDC-Sitzungscookie) mit der Rolle poweruser oder höher.

| Methode | Pfad | Beschreibung |
|--------|------|-------------|
| `GET` | `/api/reports/summary` | Übersichtsstatistik (Sitzungen gesamt, Stunden, eindeutige Benutzer, jetzt aktiv) |
| `GET` | `/api/reports/sessions` | Sitzungsverlauf seitenweise, mit Filtern |
| `GET` | `/api/reports/sessions/csv` | Sitzungsverlauf als CSV-Download exportieren |
| `GET` | `/api/reports/top-connections` | Bestenliste der meistgenutzten Verbindungen |
| `GET` | `/api/reports/top-users` | Bestenliste der aktivsten Benutzer |

### Abfrageparameter für Sitzungsendpunkte

| Parameter | Beschreibung |
|-----------|-------------|
| `user` | Nach Benutzername filtern (Teilübereinstimmung) |
| `entry` | Nach Name des Verbindungseintrags filtern (Teilübereinstimmung) |
| `type` | Nach Sitzungstyp filtern: `ssh`, `rdp`, `vnc`, `web` |
| `from` | Filter für das Startdatum: ein ganzer Tag (`2025-01-01`) oder ein Zeitpunkt (`2025-01-01T00:00:00Z`) |
| `to` | Filter für das Enddatum, dieselben Formate. Ein reines Datum schließt den ganzen Tag ein |
| `tz_offset` | Minuten, die zur Ortszeit addiert werden, um UTC zu erhalten (`Date.getTimezoneOffset()` in JavaScript). Lässt ein `from`/`to` ohne Zeitzone einen lokalen Tag bedeuten; fehlt der Parameter, gilt UTC |
| `limit` | Seitengröße (Standard 100, maximal 1000; beim CSV-Export ignoriert) |
| `offset` | Seitenversatz (Standard 0; beim CSV-Export ignoriert) |

### Beispiel: SSH-Sitzungen des letzten Monats exportieren

```bash
curl -H "Authorization: Bearer YOUR_API_KEY" \
  "https://console.example.com/api/reports/sessions/csv?type=ssh&from=2025-02-01&to=2025-02-28" \
  -o ssh-sessions.csv
```

Beide Grenzen sind inklusive, `to=2025-02-28` umfasst also den ganzen 28.

### Zeitzonen

Der Sitzungsverlauf wird in UTC gespeichert. Die Berichtsseite zeigt ihn in der
Ortszeit des Browsers an, und der CSV-Export schreibt RFC 3339 mit einem ausdrücklichen `Z`, damit
eine Tabellenkalkulation die Werte nicht für Ortszeit halten kann.

Datumsfilter werden standardmäßig als UTC gelesen, was ein Skript erwartet. Übergeben Sie
`tz_offset`, damit Werte ohne Zeitzone stattdessen als *lokale* Tage gelesen werden, passend zu den
auf der Seite angezeigten Zeiten. Ein Aufrufer in UTC+10, der den 4. abfragt, sendet
`from=2026-09-04&to=2026-09-04&tz_offset=-600`, was
`2026-09-03 14:00:00` bis `2026-09-04 13:59:59` UTC auswählt. Werte mit
eigener Zeitzone (`...Z` oder `...+10:00`) werden von dieser umgerechnet und ignorieren `tz_offset`.

Ein nicht lesbares `from`/`to` führt jetzt zu einem `400` statt zu einem Filter, der stillschweigend
die falschen Zeilen getroffen hat.
