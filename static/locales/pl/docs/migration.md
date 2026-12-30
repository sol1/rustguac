---
source_sha256: acc5faebd8065e414c2c3d2268cef902b32ee455b14ded8c56e6d307a22675e8
---

# Migracja z Apache Guacamole

rustguac może importować połączenia z bazy danych MySQL/MariaDB Apache Guacamole do swoich Połączeń przechowywanych w Vault.

## Wymagania wstępne

- Działająca instancja Vault/OpenBao ze skonfigurowanym `[vault]` w `config.toml`
- Ustawiona zmienna środowiskowa `VAULT_SECRET_ID`
- Zrzut MySQL/MariaDB bazy danych Guacamole

## Krok 1: Eksport bazy danych Guacamole

Na serwerze bazy danych Guacamole należy utworzyć zrzut SQL:

```bash
mysqldump -u guacamole_user -p guacamole_db \
  guacamole_connection \
  guacamole_connection_parameter \
  guacamole_connection_group \
  > guacamole-dump.sql
```

Potrzebne są tylko te trzy tabele. Obsługiwany jest zarówno domyślny format zrzutu z wieloma wierszami na instrukcję, jak i zrzuty jednowierszowe z `--skip-extended-insert`; zrzut musi jedynie zawierać instrukcje `INSERT INTO` dla tych tabel.

## Krok 2: Podgląd importu

Opcja `--dry-run` pozwala zobaczyć, co zostałoby zaimportowane, bez zapisywania czegokolwiek:

```bash
rustguac --config /opt/rustguac/config.toml \
  import-guacamole \
  --file guacamole-dump.sql \
  --dry-run
```

Przykładowy wynik:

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

Połączenia z nieobsługiwanymi protokołami (np. telnet, kubernetes) są automatycznie pomijane.

## Krok 3: Import

```bash
VAULT_SECRET_ID=your-secret-id \
rustguac --config /opt/rustguac/config.toml \
  import-guacamole \
  --file guacamole-dump.sql \
  --folder my-servers \
  --scope shared
```

### Opcje

| Flaga | Domyślnie | Opis |
|------|---------|-------------|
| `--file` | (wymagana) | Ścieżka do pliku SQL z mysqldump |
| `--folder` | `imported` | Folder docelowy w Połączeniach |
| `--scope` | `shared` | `shared` (widoczne dla wszystkich instancji) lub `instance` (tylko ta instancja) |
| `--dry-run` | wyłączona | Podgląd bez zapisu do Vault |
| `--map` | (brak) | Zastępuje podciąg w polach danych logowania, można powtarzać; format `FROM=TO`. Zob. [Mapowanie tokenów danych logowania](#mapping-credential-tokens). |

## Co jest importowane

Importer mapuje parametry połączeń Guacamole na pola Połączeń rustguac:

| Parametr Guacamole | Pole w Połączeniach |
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

### Obsługiwane protokoły

- Połączenia **SSH**
- Połączenia **RDP** (w tym RemoteApp)
- Połączenia **VNC**

Nieobsługiwane protokoły (telnet, kubernetes itp.) są pomijane z ostrzeżeniem.

### Grupy połączeń

Hierarchia grup połączeń Guacamole jest spłaszczana do prefiksów nazw wpisów. Na przykład połączenie o nazwie „Firewall” w grupie „Production > DMZ” staje się `Production-DMZ-Firewall`.

### Obsługa nazw

- Spacje są zastępowane łącznikami
- Znaki specjalne są usuwane
- Powtarzające się nazwy dostają przyrostek `-2`, `-3`
- Nazwy są obcinane do 64 znaków
- Oryginalna nazwa połączenia jest zachowywana w polu `display_name`

## Mapowanie tokenów danych logowania

Apache Guacamole używa w parametrach połączeń tokenów przekazywania, takich jak `${GUAC_USERNAME}` i `${GUAC_PASSWORD}`, za które podstawiane są dane logowania Guacamole zalogowanego użytkownika (zwykle z LDAP). rustguac nie ma takich tokenów; zamiast nich używa nazwanych [zmiennych danych logowania](credential-variables.md). Zaimportowana dosłownie wartość `${GUAC_USERNAME}` jest po prostu ciągiem znaków, którego rustguac nie potrafi rozwiązać.

Flaga `--map FROM=TO` zastępuje podciągi w polach danych logowania (`username`, `password`, `domain`, `private_key`) podczas importu, więc tokeny Guacamole można w jednym przebiegu zamienić na zmienne danych logowania rustguac. Flagę można powtarzać, a zamiany są stosowane w podanej kolejności.

Na przykład, aby każde importowane połączenie korzystało z domeny danych logowania `jumpcloud`:

```bash
rustguac --config /opt/rustguac/config.toml \
  import-guacamole \
  --file guacamole-dump.sql \
  --map '${GUAC_USERNAME}=$jumpcloud_username' \
  --map '${GUAC_PASSWORD}=$jumpcloud_password' \
  --dry-run
```

Każde mapowanie należy ująć w pojedyncze cudzysłowy, aby powłoka nie rozwijała `$`. Przebieg wypisuje mapowania, podaje, ilu wpisów dotyczyły, a (w trybie `--dry-run`) pokazuje wynikową nazwę użytkownika każdego wpisu, aby można było potwierdzić zamianę:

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

Po imporcie każdy użytkownik raz ustawia w **Moich danych logowania** swoją nazwę użytkownika i hasło dla `jumpcloud`, a wszystkie zaimportowane połączenia zostają rozwiązane. Konwencję nazewnictwa (`$<domain>_<suffix>`) i sposób, w jaki użytkownicy je uzupełniają, opisuje [Zmienne danych logowania](credential-variables.md).

`--map` to zwykłe zastępowanie podciągu, stosowane tylko do tych czterech pól danych logowania (tych, które rustguac rozwija w chwili łączenia). Hasła i klucze nigdy nie są wypisywane w wyniku.

## Po imporcie

Po zaimportowaniu połączenia pojawiają się w interfejsie Połączeń. Można:

- Edytować wpisy, aby dodać funkcje niedostępne w Guacamole (skrypty logowania, autouzupełnianie, listy dozwolonych domen)
- Przenosić wpisy między folderami
- Ustawić kontrolę dostępu na poziomie folderu przez `allowed_groups`
- Włączyć ograniczenia schowka dla poszczególnych wpisów (`disable_copy`/`disable_paste`)

## Uwagi

- Import jest addytywny: istniejące wpisy w folderze docelowym nie są usuwane ani nadpisywane. Po ponownym uruchomieniu importu wpisy o tej samej nazwie zostaną zaktualizowane.
- Uprawnienia użytkowników i grup Guacamole nie są importowane. Zamiast nich należy użyć mapowań grup OIDC w rustguac i `allowed_groups` folderów.
- Dane logowania (hasła, klucze prywatne) są importowane do Vault, gdzie są przechowywane w postaci zaszyfrowanej i nigdy nie trafiają na dysk.

## Wpisy z wieloma protokołami

Wpisy połączeń mogą zawierać kilka [protokołów](api.md#multi-protocol-entries) dla jednego hosta (RDP, SSH i interfejs webowy na tym samym serwerze), z wartościami domyślnymi na poziomie hosta i [dostępem na poziomie protokołu](roles-and-access-control.md#entry-and-protocol-access).

Przy aktualizacji nie trzeba nic robić:

- Istniejące wpisy są odczytywane w obecnej postaci, jako wpisy z jednym protokołem, i łączą się dokładnie tak jak wcześniej. Nic w Vault nie jest przepisywane.
- Istniejące linki (`/api/connect?scope=…&folder=…&entry=…`), klienty API, skrypty, importy i pierwotny jednoprotokołowy webhook NetBox nadal działają, ponieważ postać jednoprotokołowa (`type` na najwyższym poziomie) jest nadal wszędzie akceptowana.
- Wpis, który można zapisać w starej postaci bez utraty czegokolwiek, nadal jest tak zapisywany, niezależnie od tego, czy zapisano go z edytora, przez API, czy przez webhook, więc starsze instancje nadal mogą go odczytać.

Wpis jest zapisywany w nowej postaci tylko wtedy, gdy jest to potrzebne: więcej niż jeden protokół, protokół z własną nazwą, reguła dostępu na wpisie lub protokole albo wartość domyślna na poziomie hosta, taka jak wspólna nazwa użytkownika. **Starsze wersje rustguac nie potrafią odczytać wpisu w nowej postaci**: pomijają go na swoich listach i nie mogą się z nim połączyć. Nigdy nie pokazują go komuś, przed kim ukryłyby go reguły dostępu, ale w tej instancji brakuje go dla wszystkich. Aktualizacja z ich strony (edycja albo `PUT` webhooka NetBox) jest odrzucana, zamiast go nadpisać, ale utworzenie tam nowego wpisu o tej samej nazwie go zastępuje. Synchronizacja `?move=true` webhooka NetBox starszej instancji przestaje też odnajdywać urządzenia po `external_id` w zakresie, który zawiera jakikolwiek wpis w nowej postaci, ponieważ jej przeszukiwanie poddaje się na pierwszym wpisie, którego nie potrafi odczytać.

Dlatego, gdy kilka instancji rustguac współdzieli Vault (w tym zakres `[vault_shared]`), należy zaktualizować każdą z nich, zanim ktokolwiek doda do wpisu drugi protokół, nazwę protokołu lub regułę dostępu albo przełączy webhook NetBox na [szablon z wieloma protokołami](netbox.md#multi-protocol-entries).

Nie ma polecenia do zbiorczej konwersji i nie jest ono potrzebne: stare wpisy nadal działają w starej postaci, a każdy wpis przechodzi na nową dopiero wtedy, gdy zostanie zmieniony tak, by korzystał z czegoś, co jej wymaga.

## Podział na wiele instancji Vault (odtwarzanie po awarii)

Jeśli działa już jeden Vault obsługujący zarówno zakres `shared`, jak i `instance`,
a jeden z zakresów ma zostać przeniesiony do osobnego Vault (zob.
[Wiele backendów Vault](configuration.md#multiple-vault-backends-disaster-recovery)),
podpolecenie `vault-migrate` kopiuje całe poddrzewo zakresu między dwoma
skonfigurowanymi backendami. Ponieważ układ zakres-ścieżka jest identyczny w każdym
backendzie, jest to kopia z zachowaniem tożsamości, a nie przepisanie: przenosi wpisy
**oraz** konfigurację dostępu każdego folderu (`.config`) i domyślne dane logowania
(`.defaults`), więc `allowed_groups`, dziedziczenie i dane logowania pożyczane przez wpisy
przenoszą się razem z nimi.

### Krok 1: Podgląd

Należy skonfigurować nowy blok backendu (np. `[vault_shared]`) i jego
`VAULT_SHARED_SECRET_ID`, a następnie wykonać przebieg próbny kopiowania:

```bash
VAULT_SECRET_ID=... VAULT_SHARED_SECRET_ID=... \
rustguac --config /opt/rustguac/config.toml \
  vault-migrate --scope shared --from vault --to vault_shared --dry-run
```

### Krok 2: Kopiowanie

```bash
VAULT_SECRET_ID=... VAULT_SHARED_SECRET_ID=... \
rustguac --config /opt/rustguac/config.toml \
  vault-migrate --scope shared --from vault --to vault_shared
```

#### Opcje

| Flaga | Domyślnie | Opis |
|------|---------|-------------|
| `--scope` | (wymagana) | `shared` lub `instance` |
| `--from` / `--to` | (wymagana) | Nazwy backendów: `vault`, `vault_shared` lub `vault_local` |
| `--dry-run` | wyłączona | Podgląd bez zapisu w miejscu docelowym |
| `--overwrite` | wyłączona | Nadpisuje wpisy, które już istnieją w miejscu docelowym (domyślnie istniejące są pomijane) |
| `--users` | wyłączona | Kopiuje także wszystkie sekrety danych logowania poszczególnych użytkowników (`users/*`). Te dane logowania stają się przez to współdzielone; zwykle zamiast tego przełącza się je pojedynczo w Moich danych logowania. |

### Krok 3: Przełączenie

Routing jest deterministyczny i jednoźródłowy: gdy tylko skonfigurowano `[vault_shared]`,
zakres `shared` odczytuje dane wyłącznie z niego, bez powrotu do `[vault]`. Dlatego
kolejność ma znaczenie:

1. Najpierw skopiować poddrzewo (Krok 2).
2. Następnie dodać blok `[vault_shared]` i uruchomić ponownie rustguac.

Wykonanie tego w odwrotnej kolejności powoduje chwilowe zniknięcie współdzielonych połączeń (dane
są bezpieczne w starym Vault, po prostu nie są odczytywane). Wpisy i foldery są
jednoźródłowe; tylko dane logowania poszczególnych użytkowników są łączone z wielu backendów, więc w ich przypadku
nigdy nie ma luki.
