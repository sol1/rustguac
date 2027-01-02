---
source_sha256: 6a8b4fd19f0a48368fb23afb7ccc3c356af233b012d6b11f84011080a1d2d415
---

# Dokumentacja konfiguracji

rustguac odczytuje plik konfiguracyjny TOML. Wszystkie ustawienia mają rozsądne wartości domyślne i są opcjonalne.

```bash
rustguac --config /opt/rustguac/config.toml serve
```

W pliku `config.example.toml` znajduje się w pełni skomentowany wzorzec.

## Ustawienia serwera

| Klucz | Domyślnie | Opis |
|-----|---------|-------------|
| `listen_addr` | `127.0.0.1:8089` | Adres i port nasłuchu |
| `guacd_addr` | `127.0.0.1:4822` | Adres TCP guacd |
| `recording_path` | `./recordings` | Katalog nagrań sesji |
| `static_path` | `./static` | Katalog statycznych plików webowych |
| `db_path` | `./rustguac.db` | Ścieżka bazy danych SQLite |
| `site_title` | `rustguac` | Tytuł karty przeglądarki i nagłówka strony |
| `http_header_timeout_secs` | `30` | Liczba sekund, w ciągu których połączenie musi przesłać kompletny nagłówek żądania (pierwszego, a na połączeniu utrzymywanym także każdego kolejnego), zanim rustguac je zamknie; także jak długo połączenie HTTP/2 może pozostawać bez żadnego trwającego żądania. Nie dotyczy sesji WebSocket. Zob. [Limity połączeń](security.md#connection-limits) |
| `http_body_timeout_secs` | `60` | Liczba sekund, w ciągu których treść żądania musi dotrzeć w całości, licząc od nagłówka żądania, zanim rustguac odrzuci żądanie i zamknie połączenie. Nie dotyczy pobierania ani sesji WebSocket. Zob. [Limity połączeń](security.md#connection-limits) |

## Limity czasu sesji

| Klucz | Domyślnie | Opis |
|-----|---------|-------------|
| `session_pending_timeout_secs` | `60` | Liczba sekund, po której oczekujące sesje wygasają |
| `session_max_duration_secs` | `28800` (8h) | Maksymalny czas trwania aktywnej sesji |
| `auth_session_ttl_secs` | `86400` (24h) | Czas życia (TTL) pliku cookie sesji uwierzytelniania OIDC |

## Ustawienia sesji webowych w trybie hosta

Te klucze najwyższego poziomu dotyczą wyłącznie sesji webowych w trybie hosta (Xvnc i Chromium na maszynie rustguac). Od wersji 1.16 sesje webowe domyślnie działają w kontenerach; zob. [sekcja `[web]`](#web-section).

| Klucz | Domyślnie | Opis |
|-----|---------|-------------|
| `xvnc_path` | `Xvnc` | Ścieżka do pliku binarnego Xvnc |
| `chromium_path` | `chromium` | Ścieżka do pliku binarnego Chromium |
| `display_range_start` | `100` | Pierwszy numer ekranu X |
| `display_range_end` | `199` | Ostatni numer ekranu X |
| `cdp_port_range_start` | `9200` | Pierwszy port Chrome DevTools Protocol (dla skryptów logowania) |
| `cdp_port_range_end` | `9299` | Ostatni port CDP |
| `login_scripts_dir` | `/opt/rustguac/scripts` | Katalog ze skryptami logowania |
| `login_script_timeout_secs` | `120` | Maksymalny czas działania skryptów logowania, po którym są zabijane |
| `pre_connect_scripts_dir` | `/opt/rustguac/pre-connect` | Katalog [skryptów przed połączeniem](integrations.md#pre-connect-scripts), które może wskazać wpis; uruchamiać można tylko pliki wykonywalne z tego katalogu |
| `pre_connect_timeout_secs` | `120` | Jak długo może działać skrypt przed połączeniem, zanim zostanie zabity, a połączenie się nie powiedzie |

## Listy dozwolonych połączeń

Zakresy CIDR określające, z którymi hostami sesje mogą się łączyć. Wszystkie domyślnie dopuszczają tylko localhost.

**Ważne:** są to klucze TOML najwyższego poziomu i muszą występować *przed* jakimkolwiek nagłówkiem `[section]`. Klucze umieszczone po nagłówku sekcji (np. `[tls]`) należą do tej sekcji i są po cichu ignorowane.

| Klucz | Domyślnie | Opis |
|-----|---------|-------------|
| `ssh_allowed_networks` | `["127.0.0.0/8", "::1/128"]` | Dozwolone cele SSH (a także pierwsze hosty pośrednie i sondy kluczy hosta przy użyciu ad hoc przez osoby niebędące administratorami) |
| `rdp_allowed_networks` | `["127.0.0.0/8", "::1/128"]` | Dozwolone cele RDP |
| `vnc_allowed_networks` | `["127.0.0.0/8", "::1/128"]` | Dozwolone cele VNC i SPICE (a także API Proxmox VE i hosty proxy SPICE przy użyciu ad hoc przez osoby niebędące administratorami; zob. [SPICE i Proxmox VE](spice-and-proxmox.md#network-allowlists)) |
| `web_allowed_networks` | `["127.0.0.0/8", "::1/128"]` | Dozwolone cele sesji webowych. Tryb kontenerowy: proxy rustguac sprawdza każdy adres, z którym łączy się strona. Tryb hosta: sprawdzany jest host z adresu URL przy starcie sesji. |

Pozycja obejmująca wszystko (`0.0.0.0/0`, `::/0`) ani żadna pozycja szersza niż `/8` (IPv4) lub `/10` (IPv6) nie obejmuje adresów loopback, link-local (w tym usługi metadanych chmury pod `169.254.169.254`), adresów nieokreślonych ani innych adresów metadanych chmury; jeśli sesja ich potrzebuje, trzeba je wymienić jawnie, w pozycji co najmniej tak wąskiej. Adresy IPv6 mapowane na IPv4 są sprawdzane jako IPv4, więc `::/0` nie dopuszcza IPv4. `127.0.0.2` nigdy nie jest dozwolony. Zob. [Listy dozwolonych sieci](security.md#network-allowlists-ssrf-protection), w tym uwagę o aktualizacji z wersji 1.17.3 lub wcześniejszej.

## Zaufane proxy

| Klucz | Domyślnie | Opis |
|-----|---------|-------------|
| `trusted_proxies` | `[]` | Zakresy CIDR reverse proxy, których nagłówkowi X-Forwarded-For należy ufać (odczytywany od prawej do lewej, z pominięciem zaufanych skoków) |
| `rate_limit` | `false` | Włącza ograniczanie liczby żądań API. Niepotrzebne za reverse proxy, które samo ogranicza liczbę żądań. |
| `session_history_retention_days` | `90` | Liczba dni przechowywania historii sesji w bazie danych. 0 = przechowywanie bezterminowe. |

## Sekcja `[tls]`

Konfiguruje TLS dla serwera WWW i/lub połączenia z guacd. Nie ma przełącznika `enabled`: o działaniu decyduje obecność odpowiednich pól:

- **HTTPS serwera**: należy podać zarówno `cert_path`, jak i `key_path`, aby serwować HTTPS. Pominięcie ich powoduje serwowanie zwykłego HTTP (przydatne za reverse proxy kończącym TLS, takim jak Traefik/HAProxy).
- **TLS guacd**: należy podać `guacd_cert_path`, aby łączyć się z guacd przez TLS. Jest to niezależne od HTTPS serwera.

Wszystkie pola są opcjonalne. Sekcja `[tls]` może zawierać dowolną ich kombinację.

| Klucz | Opis |
|-----|-------------|
| `cert_path` | Ścieżka certyfikatu HTTPS (PEM). Dla HTTPS muszą być ustawione zarówno `cert_path`, jak i `key_path`. |
| `key_path` | Ścieżka klucza prywatnego HTTPS (PEM). Dla HTTPS muszą być ustawione zarówno `cert_path`, jak i `key_path`. |
| `guacd_cert_path` | Zaufany certyfikat dla połączenia TLS z guacd (niezależny od HTTPS serwera) |

**Przykłady:**

HTTPS + TLS guacd (własny hosting):
```toml
[tls]
cert_path = "/opt/rustguac/tls/cert.pem"
key_path = "/opt/rustguac/tls/key.pem"
guacd_cert_path = "/opt/rustguac/tls/cert.pem"
```

Serwer HTTP + TLS guacd (za reverse proxy):
```toml
[tls]
guacd_cert_path = "/opt/rustguac/tls/guacd-cert.pem"
```

Tylko HTTPS (guacd na localhost, TLS niepotrzebny):
```toml
[tls]
cert_path = "/opt/rustguac/tls/cert.pem"
key_path = "/opt/rustguac/tls/key.pem"
```

## Sekcja `[oidc]`

Włącza uwierzytelnianie OpenID Connect. Po skonfigurowaniu interfejs webowy pokazuje przycisk logowania. Uwierzytelnianie kluczem API nadal działa równolegle z OIDC.

| Klucz | Domyślnie | Opis |
|-----|---------|-------------|
| `issuer_url` | - | URL wystawcy (issuer) dostawcy OIDC (wymagany) |
| `client_id` | - | Identyfikator klienta OIDC (wymagany) |
| `client_secret` | - | Sekret klienta OIDC (albo zmienna środowiskowa `OIDC_CLIENT_SECRET`) |
| `redirect_uri` | - | URI przekierowania: `https://your-host/auth/callback` (wymagany) |
| `default_role` | `operator` | Rola bezpośrednia przypisywana nowym użytkownikom przy pierwszym logowaniu. Musi to być istniejąca rola wbudowana lub niestandardowa; nieznana rola uniemożliwia uruchomienie serwera nawet przy wyłączonej synchronizacji. |
| `sync_role_on_login` | `false` | Przy logowaniu przywraca role bezpośrednie niedopasowanych użytkowników do `default_role`, łącznie z obniżeniem uprawnień. Dopasowane grupy zawsze nadają sumę zmapowanych ról zamiast roli bezpośredniej, dopóki pasują; zmapowana rola nigdy nie jest zapisywana jako rola bezpośrednia. Rola bezpośrednia ostatniego administratora ról jest chroniona. Zob. [Role zarządzane przez SSO](roles-and-access-control.md#sso-managed-roles) |
| `auto_create_users` | `true` | Tworzy konto przy pierwszym logowaniu OIDC. Przy `false` zalogować się mogą tylko użytkownicy, którzy już są w bazie danych; dodaje się ich za pomocą `rustguac add-user`, `POST /api/users` lub na stronie Administracja. Zob. [Tylko dodani użytkownicy](roles-and-access-control.md#only-users-you-have-added) |
| `auto_login` | `false` | Przekierowuje stronę logowania od razu do dostawcy tożsamości. `/login` nadal pokazuje stronę ręcznego logowania, aby można było zmienić konto lub zalogować się kluczem API; błąd SSO zatrzymuje przekierowanie, aby nie powstała pętla. |
| `groups_claim` | `groups` | Nazwa oświadczenia (claim) JWT zawierającego przynależność do grup. Nazwa grupy może zawierać przecinki (DN LDAP); jest zachowywana w całości. |
| `extra_scopes` | `[]` | Dodatkowe zakresy (scopes) OIDC, o które należy prosić |
| `ca_cert` | - | Ścieżka do certyfikatu CA (PEM) do weryfikacji dostawcy OIDC |
| `tls_skip_verify` | `false` | Pomija weryfikację TLS (wyłącznie do debugowania, naraża sekrety na atak MITM) |

**Uwaga:** `issuer_url` musi **dokładnie** odpowiadać wykrytemu URI wystawcy, łącznie z portami domyślnymi i końcowymi ukośnikami. Na przykład `https://idp.example.com/` i `https://idp.example.com` mogą być traktowane jako różni wystawcy. Kanoniczną wartość można sprawdzić w `.well-known/openid-configuration` dostawcy.

## Sekcja `[vault]`

Włącza połączenia przechowywane w Vault. Domyślnie używa AppRole, co wymaga
zmiennej środowiskowej `VAULT_SECRET_ID`. Aby zamiast tego użyć JWT obciążenia (workload JWT), należy
skonfigurować `[vault.jwt_auth]`; tryb JWT nie wymaga identyfikatora roli AppRole ani SecretID.

| Klucz | Domyślnie | Opis |
|-----|---------|-------------|
| `addr` | - | Adres serwera Vault (wymagany) |
| `role_id` | - | Identyfikator roli AppRole (wymagany, chyba że skonfigurowano `jwt_auth`) |
| `mount` | `secret` | Ścieżka montowania KV v2 |
| `base_path` | `rustguac` | Ścieżka bazowa w ramach montowania |
| `namespace` | - | Przestrzeń nazw Vault Enterprise / OpenBao |
| `instance_name` | - | Nazwa instancji dla wpisów o zakresie instancji |
| `tls_skip_verify` | `false` | Pomija weryfikację certyfikatu TLS (tylko w środowisku deweloperskim) |
| `ca_cert` | - | Ścieżka do własnego certyfikatu CA (PEM) do weryfikacji serwera Vault |
| `client_cert` | - | Ścieżka do certyfikatu klienta (PEM) dla mTLS |
| `client_key` | - | Ścieżka do klucza prywatnego klienta (PEM) dla mTLS (wymagana, jeśli ustawiono `client_cert`) |

### Uwierzytelnianie JWT obciążenia

```toml
[vault]
addr = "https://vault.example.com:8200"
mount = "secret"
base_path = "rustguac"

[vault.jwt_auth]
mount = "workload-jwt"
role = "rustguac"
path = "/var/run/secrets/vault/token"
```

| Klucz | Domyślnie | Opis |
|-----|---------|-------------|
| `mount` | (wymagany) | Montowanie metody uwierzytelniania JWT, a nie montowanie KV, np. `jwt` lub `auth-k8s/jwt` |
| `role` | (wymagany) | Rola w tym montowaniu |
| `path` | | Plik zawierający JWT |
| `token_command` | | Program z argumentami, który wypisuje JWT, i nic poza nim, na standardowe wyjście. Uruchamiany bezpośrednio, nigdy przez powłokę; jego wyjście nigdy nie jest zapisywane w logu |
| `token_command_timeout_secs` | `10` | Jak długo może działać `token_command`, zanim zostanie zabity |

Należy podać dokładnie jedno z `path` i `token_command`. Token jest pobierany ponownie przy
każdym logowaniu i ponownym uwierzytelnieniu, więc zawsze używany jest token po rotacji.
Tryb JWT ma pierwszeństwo przed AppRole i nigdy nie wraca do niego, gdy token
jest brakujący, pusty lub odrzucony. Polecenia `import-guacamole` i `vault-migrate`
logują się w ten sam sposób.
Należy tego używać z uwierzytelnianiem JWT w Vault/OpenBao skonfigurowanym tak, aby weryfikowało wystawcę tokenu,
odbiorcę (audience) i dokładną tożsamość obciążenia. Jest to niezależne od logowania OIDC użytkowników.

Ten sam zagnieżdżony blok działa jako `[vault_shared.jwt_auth]` i
`[vault_local.jwt_auth]`; zmiennej środowiskowej z SecretID potrzebują tylko backendy w trybie AppRole.
Konfiguracje dla Kubernetes, Nomad, SPIRE i maszyn wirtualnych w chmurze opisano w dokumencie
[Integracje](integrations.md#workload-jwt-authentication).

### Wiele backendów Vault (odtwarzanie po awarii)

Domyślnie pojedynczy `[vault]` obsługuje oba zakresy książki adresowej: współdzielony i instancji (lokalny).
Na potrzeby odtwarzania po awarii (DR) w całej flocie można dać każdemu zakresowi własny Vault,
tak aby niedostępność jednego nie mogła pociągnąć za sobą drugiego. Należy dodać jeden lub
oba opcjonalne bloki poniżej; każdy przyjmuje te same klucze co `[vault]`.

| Blok | Obsługuje | Zmienna środowiskowa Secret ID |
|-------|--------|-------------------|
| `[vault]` | Domyślny/zapasowy dla każdego zakresu bez dedykowanego backendu; także miejsce przechowywania klucza LUKS | `VAULT_SECRET_ID` |
| `[vault_shared]` | Zakres `shared` | `VAULT_SHARED_SECRET_ID` |
| `[vault_local]` | Zakres `instance` (lokalny) | `VAULT_LOCAL_SECRET_ID` |

Sam `[vault]` bez nadpisań zachowuje się dokładnie jak wdrożenie z jednym Vault,
więc w istniejących instalacjach nic się nie zmienia. Każdy backend łączy się, ponawia próby i
odnawia swój token niezależnie. Jeśli dedykowany backend jest nieosiągalny, ten
zakres jest pokazywany w drzewie Połączenia jako chwilowo niedostępny, podczas gdy
pozostałe zakresy działają dalej.

Przy użyciu `[vault_local]` należy ustawić jego `instance_name` na wartość, pod którą dane
były pierwotnie przechowywane, aby ścieżki `instance/<name>/` się zgadzały. Podział
istniejącego wdrożenia z jednym Vault to jednorazowe kopiowanie podpoleceniem `vault-migrate`
(zob.
[Podział na wiele Vaultów](migration.md#splitting-to-multiple-vaults-disaster-recovery)).

```toml
# Główny/lokalny Vault (zawsze osiągalny z tej instancji)
[vault]
addr = "https://127.0.0.1:8200"
role_id = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
instance_name = "dc1"

# Opcjonalny centralny Vault współdzielony w całej flocie
[vault_shared]
addr = "https://vault-central.example.com:8200"
role_id = "yyyyyyyy-yyyy-yyyy-yyyy-yyyyyyyyyyyy"
```

Powiązane ustawienie najwyższego poziomu:

| Klucz | Domyślnie | Opis |
|-----|---------|-------------|
| `user_credentials_default_scope` | `local` | Gdzie przechowywana jest nowa zmienna danych logowania użytkownika, gdy skonfigurowano więcej niż jeden backend: `local` (pozostaje na tej instancji, przetrwa awarię centralnego Vault) lub `shared` (rozchodzi się po całej flocie). Ignorowane przy jednym Vault. |

## Sekcja `[drive]`

Włącza przesyłanie plików dla RDP (przekierowanie dysku) i SSH (SFTP).

| Klucz | Domyślnie | Opis |
|-----|---------|-------------|
| `enabled` | `false` | Włącza dysk/przesyłanie plików |
| `drive_path` | `./drives` | Katalog bazowy na pamięć poszczególnych sesji |
| `drive_name` | `Shared Drive` | Nazwa wyświetlana w zdalnej sesji RDP |
| `allow_download` | `true` | Zezwala na pobieranie plików ze zdalnego systemu |
| `allow_upload` | `true` | Zezwala na wysyłanie plików do zdalnego systemu |
| `cleanup_on_close` | `true` | Usuwa katalog dysku sesji po rozłączeniu |
| `retention_secs` | `0` | Opóźnienie przed usunięciem (0 = natychmiast) |
| `luks_device` | - | Ścieżka pliku kontenera LUKS |
| `luks_name` | `rustguac-drives` | Nazwa w device-mapper |
| `luks_key_path` | - | Ścieżka KV w Vault do klucza szyfrowania LUKS |

## Sekcja `[rdp]`

Wartości domyślne specyficzne dla RDP i zasady administracyjne.

| Klucz | Domyślnie | Opis |
|-----|---------|-------------|
| `default_auth_pkg` | `ntlm` | Pakiet uwierzytelniania NLA/CredSSP (`ntlm`, `kerberos` lub `negotiate`) |
| `allow_printing` | `false` | Zezwala na przekierowanie drukarki RDP. Zadania drukowania dostarczają zdalne dane do przeglądarki, dlatego ta kontrolowana przez administratora zasada obowiązuje nawet wtedy, gdy pobieranie plików jest wyłączone. |
| `printing_method` | `download` | Jak przeglądarka obsługuje pliki PDF do wydruku: `download` zapisuje PDF jako plik; `trigger_print` otwiera lokalne okno drukowania przeglądarki. To drugie dodaje zezwolenie na ramkę `blob:` wyłącznie na stronach klienta z włączonym drukowaniem. |

## Sekcja `[proxmox]`

Jak rustguac ufa certyfikatowi API Proxmox VE. Sesje Proxmox weryfikują go, chyba że wpis lub żądanie ustawia `proxmox_verify_tls = false`. Proxmox dostarcza samopodpisane CA klastra, więc klaster, którego certyfikat API nie pochodzi od CA już zaufanego na maszynie z rustguac, potrzebuje jednego z tych wierszy. Zob. [Weryfikacja TLS dla Proxmox](spice-and-proxmox.md#tls-verification-for-proxmox).

| Klucz | Domyślnie | Opis |
|-----|---------|-------------|
| `ca_file` | brak | Plik PEM z certyfikatami CA zaufanymi obok systemowych, np. kopia `/etc/pve/pve-root-ca.pem` z węzła. Certyfikat API nadal musi zawierać nazwę hosta (lub adres) użytą w `proxmox_url`. |
| `tls_fingerprints` | `[]` | Odciski SHA-256 certyfikatów API akceptowanych takimi, jakie są, niezależnie od wystawcy i nazw, np. `["AB:CD:...:EF"]` (dwukropki opcjonalne). Po jednym na węzeł, gdy `proxmox_url` wskazuje różne węzły. |

```toml
[proxmox]
ca_file = "/etc/rustguac/pve-root-ca.pem"
# lub
tls_fingerprints = ["AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89"]
```

## Sekcja `[theme]`

Dostosowuje wygląd interfejsu: bazowy motyw, poszczególne kolory i logo. Wszystkie pola są opcjonalne. Minimalny przykład:

```toml
[theme]
preset = "light"
logo_url = "/acme-logo.png"
themes_dir = "/etc/rustguac/themes"
allowed_presets = ["light", "dark"]
hide_title = false
primary_color = "#003366"
accent_color = "#FF6600"
```

Dodatkowe klucze `[theme]`: `themes_dir` wczytuje płaskie pliki `.toml` i wtyczki katalogowe spoza `static_path`, `allowed_presets` ogranicza wybór motywu w Preferencjach do wymienionych identyfikatorów (przy czym `preset` musi pozostać prawidłowy), a `hide_title` wizualnie ukrywa tytuł w nagłówku przy użyciu logo z nazwą (wordmark).

**Pełną dokumentację zawiera [themes.md](themes.md)**: lista wbudowanych motywów, wszystkie pola, które można nadpisać, wybór motywu przez użytkownika, wtyczki katalogowe i zasady bezpieczeństwa zasobów.

Plik logo należy umieścić w katalogu `static_path` (np. `/opt/rustguac/static/acme-logo.png`). W Dockerze należy zamontować go jako wolumen:
```
-v /path/to/acme-logo.png:/opt/rustguac/static/acme-logo.png:ro
```

## Sekcja `[i18n]`

Konfiguruje tłumaczenia interfejsu wczytywane z dysku. Wszystkie pola są opcjonalne; gdy są pominięte i nie ma dodatkowych plików językowych, rustguac pozostaje przy wbudowanym angielskim bez dodatkowych żądań.

| Klucz | Typ | Domyślnie | Opis |
|-----|------|---------|-------------|
| `default_locale` | string | `"en"` | Domyślny kod języka, gdy nie pasuje żaden wybór użytkownika ani przeglądarki. |
| `locales_dir` | string | (nieustawione) | Zewnętrzny katalog pakietów `<lang>.json` lub `<lang>/locale.json`. Zastępuje `<static_path>/locales/`. |
| `detect_browser` | bool | `true` | Dopasowuje `navigator.languages`, zanim użyje `default_locale`. rustguac zawiera niemiecki, hiszpański, polski i rosyjski, więc przy `true` przeglądarka preferująca jeden z nich go wyświetli; ustawienie `false` zachowuje `default_locale`, chyba że użytkownik wybierze inny język w Preferencjach. |

Format pakietów, zasady pierwszeństwa i przykład montowania w Dockerze opisano w [i18n.md](i18n.md).

## Sekcja `[recording]`

Steruje nagrywaniem sesji i zarządzaniem miejscem na dysku.

| Klucz | Typ | Domyślnie | Opis |
|-----|------|---------|-------------|
| `path` | string | `recording_path` | Ścieżka plików nagrań. Zastępuje `recording_path` najwyższego poziomu. |
| `enabled` | bool | `true` | Czy nagrywanie jest włączone globalnie. |
| `max_disk_percent` | integer | `80` | Usuwa najstarsze nagrania, gdy zajętość dysku przekroczy ten procent. 0 = wyłączone. |
| `max_recordings` | integer | `0` | Przechowuje globalnie co najwyżej tyle nagrań. 0 = bez limitu. |
| `rotation_interval_secs` | integer | `300` | Jak często (w sekundach) uruchamiać sprawdzanie rotacji. |
| `typescript_path` | string | (nieustawione) | Katalog plików zapisu terminala SSH (surowy tekst terminala). Nieustawione = wyłączone. Zob. niżej. |
| `typescript_name` | string | `{connection}-{user}-{date}-{time}` | Szablon nazwy plików zapisu terminala. Tokeny wymieniono niżej. |
| `create_typescript_path` | bool | `false` | Prosi guacd o utworzenie `typescript_path`, jeśli nie istnieje. |
| `mp4_enabled` | bool | `true` | Udostępnia nagrania do pobrania jako MP4 (zob. niżej). Wyłącza się samoczynnie, gdy guacenc nie jest zainstalowany. |
| `guacenc_path` | string | `/opt/rustguac/bin/guacenc` | Plik binarny guacenc, który konwertuje nagrania. |
| `mp4_cache_path` | string | `<path>/mp4-cache` | Gdzie przechowywane są przekonwertowane pliki MP4. |
| `mp4_cache_hours` | integer | `24` | Usuwa przekonwertowany plik MP4 po tylu godzinach od jego utworzenia. |
| `mp4_max_jobs` | integer | `1` | Liczba konwersji wykonywanych jednocześnie; pozostałe czekają na swoją kolej. |
| `mp4_timeout_secs` | integer | `1800` | Przerywa konwersję po tylu sekundach. |
| `mp4_bitrate` | integer | `2000000` | Przepływność wideo w bitach na sekundę. |
| `mp4_max_width`, `mp4_max_height` | integer | `1920`, `1080` | Największy rozmiar wideo. Większe nagrania są zmniejszane, aby się zmieściły, z zachowaniem proporcji. |

```toml
[recording]
enabled = true
max_disk_percent = 80
max_recordings = 1000
rotation_interval_secs = 300
```

### Zapis terminala SSH

Opisane wyżej nagranie graficzne rejestruje sesję jako strumień Guacamole
do odtworzenia. Dla sesji SSH można dodatkowo zapisywać
**zapis terminala** (typescript): tekstowy log pełnego wyjścia terminala, zgodny
ze standardowymi narzędziami `script` / `scriptreplay` i łatwy do przeszukania
grepem. Jest on przeznaczony do audytu i zgodności z przepisami (czytelny dla człowieka zapis
tego, co wpisano i wyświetlono na przełączniku lub serwerze).

Zapis terminala jest **włączany osobno dla każdego połączenia i domyślnie wyłączony**. Potrzebne są
dwie rzeczy: `typescript_path` musi być ustawione tutaj (globalne „gdzie”),
a w danym wpisie połączenia musi być zaznaczone pole **Włącz zapis terminala
dla tej sesji** w jego sekcji Ustawienia nagrywania (strona Połączenia, tylko wpisy
SSH). Połączenie z niezaznaczonym polem, a także każda sesja inna niż
SSH, nie tworzy zapisu terminala. Połączenia SSH ad hoc (Połącz z hostem) nie mają
wpisu; dla osoby niebędącej administratorem nigdy nie tworzą zapisu terminala.

Zapis terminala tworzy guacd, więc proces guacd musi mieć prawo zapisu do
`typescript_path`. W standardowej instalacji guacd działa jako ten sam użytkownik `rustguac`
co główna usługa, więc ścieżka należąca do tego użytkownika po prostu działa; `create_typescript_path
= true` pozwala guacd utworzyć katalog. guacd zapisuje dwa pliki na sesję,
`NAME` i `NAME.timing`.

Gdy istnieją zapisy terminala, strona Nagrania pokazuje sekcję **Zapisy terminala SSH**
(poweruser i wyżej), w której każdy z nich jest wymieniony z nazwą, rozmiarem i czasem. Jest to
**celowo tylko lista**: treści tekstowej nigdy nie można pobrać przez
interfejs webowy (zapis terminala może zawierać hasła wpisane w monitach lub sekrety
wyświetlone na ekranie), więc poweruser może potwierdzić, że sesja została nagrana,
a pobranie samego logu nadal wymaga bezpośredniego dostępu do
hosta rustguac lub pamięci masowej.

```toml
[recording]
typescript_path = "/opt/rustguac/data/typescripts"
typescript_name = "{connection}-{user}-{date}-{time}"
create_typescript_path = true
```

**Tokeny w nazwie pliku.** guacd sam nie stosuje szablonów do nazw zapisów terminala (używa
nazwy dosłownie i jedynie dodaje sufiks liczbowy, aby nie
nadpisać istniejącego pliku). Dlatego rustguac rozwija własne tokeny
w `typescript_name`, zanim przekaże nazwę dalej, dzięki czemu każdy plik da się zidentyfikować:

| Token | Rozwijany do |
|-------|-----------|
| `{user}` | Nazwa użytkownika sesji |
| `{connection}` | Nazwa wpisu w książce adresowej (dla sesji ad hoc nazwa hosta) |
| `{host}` | Nazwa hosta docelowego |
| `{date}` | Data połączenia, UTC `YYYYMMDD` |
| `{time}` | Godzina połączenia, UTC `HHMMSS` |
| `{session}` | Pierwsze 8 znaków identyfikatora sesji |

Podstawiane wartości są oczyszczane do `[A-Za-z0-9_-]` (wszystko inne
zamienia się na `-`), więc nazwy użytkowników takie jak `alice@example.com` i dowolne nazwy
wpisów zawsze sprowadzają się do bezpiecznej nazwy pliku bez separatorów ścieżki.
Nieznane `{tokens}` pozostają bez zmian.

> **Uwaga:** są to własne tokeny rustguac, a nie guacd, i nie mają
> związku ze [zmiennymi danych logowania](credential-variables.md) (które używają
> składni `$name` i dotyczą wyłącznie pól danych logowania we wpisach połączeń).
> Własne tokeny guacd `${GUAC_*}` **nie** są interpretowane w zapisach terminala.

Rejestrowanie naciśnięć klawiszy w nagraniu *graficznym* (`recording-include-keys`
w guacd, przetwarzalne przez `guaclog`) to osobny mechanizm,
który zależy od nagrywania graficznego realizowanego przez guacd, a rustguac go nie
używa (sam nagrywa przekazywany strumień). Dlatego nie jest on podłączony;
obsługiwaną ścieżką audytu tekstowego jest zapis terminala.

### Pobieranie MP4

Nagranie `.guac` można odtworzyć tylko we własnym odtwarzaczu rustguac. Strona Nagrania
może też dostarczyć plik MP4, który odtworzy się wszędzie (VLC, przeglądarka, edytor
wideo): wystarczy kliknąć **mp4** obok nagrania. rustguac konwertuje je w
tle za pomocą `guacenc`, dostarczanego razem z guacamole-server, a plik
zostaje pobrany, gdy będzie gotowy. Konwersja długiej sesji trwa chwilę, więc do tego czasu
przycisk pokazuje **konwertowanie…**.

- Plik MP4 mogą pobrać te same osoby, które mogą pobrać nagranie: użytkownik,
  który otworzył sesję, oraz administratorzy (zob.
  [Nagrania](roles-and-access-control.md#recordings)).
- Nagranie, którego sesja nadal trwa, nie jest konwertowane, ponieważ
  plik nie jest jeszcze ukończony.
- Przekonwertowane pliki są przechowywane w `mp4_cache_path` przez `mp4_cache_hours`, więc
  ponowne pobranie jest natychmiastowe, i usuwane razem z ich nagraniem. Gdy
  rotacja potrzebuje miejsca na dysku, usuwa je wszystkie, zanim tknie jakiekolwiek
  nagranie.
- Wideo ma rozmiar samego nagrania, zmniejszony tak, aby zmieścił się w
  `mp4_max_width` x `mp4_max_height`.
- Przycisk pojawia się tylko wtedy, gdy guacenc jest zainstalowany. Jest on częścią
  pakietu `.deb`, obrazu Docker i `install.sh` od wersji 1.11.1; w kompilacji bez
  niego przycisk nie jest wyświetlany.

Aby samodzielnie konwertować nagrania, na przykład całą partię na potrzeby audytu, należy uruchomić
guacenc na hoście rustguac. Zapisuje on `<recording>.m4v` (plik MP4)
obok pliku wejściowego, więc najpierw należy skopiować nagrania w miejsce z prawem zapisu:

```bash
cp /opt/rustguac/recordings/<id>.guac /tmp/
/opt/rustguac/bin/guacenc -s 1920x1080 -r 2000000 /tmp/<id>.guac
# -> /tmp/<id>.guac.m4v
```

guacenc zgłasza błędy na wyjściu, ale w każdym przypadku kończy się kodem 0, więc należy sprawdzić,
czy plik `.m4v` istnieje.

#### Szyfrowanie danych w spoczynku (LUKS)

Zapisy terminala są zapisywane jako zwykły tekst. Aby uzyskać szyfrowanie w spoczynku bez dodatkowej
infrastruktury, należy wskazać w `typescript_path` podkatalog
zaszyfrowanego LUKS wolumenu dysku, którym rustguac już zarządza (zob.
[sekcja `[drive]`](#drive-section)). rustguac otwiera i montuje ten wolumen przy
starcie (klucz pobierany z Vault) i odmontowuje go przy zamykaniu, więc katalog
jest dostępny zawsze, gdy rustguac działa, a pliki są zaszyfrowane na
urządzeniu blokowym w spoczynku (po wyłączeniu, przy kradzieży dysku, w kopiach zapasowych urządzenia blokowego).

```toml
[drive]
drive_path = "/mnt/rustguac-drives"
luks_device = "/dev/disk/by-uuid/..."   # wolumen LUKS
luks_key_path = "secret/rustguac/luks"  # ścieżka KV w Vault z kluczem

[recording]
typescript_path = "/mnt/rustguac-drives/typescripts"
create_typescript_path = true
```

To obecnie zalecany sposób ochrony zapisów terminala w spoczynku. Należy pamiętać o jego
ograniczeniach: gdy rustguac działa, wolumen jest zamontowany, więc pliki są
zwykłym tekstem dla każdego, kto ma dostęp do hosta (ten sam model zagrożeń co funkcja
dysku), a cały wolumen ma jeden klucz zamiast osobnego dla każdego połączenia.
Szyfrowanie poszczególnych plików kluczem danego połączenia jest śledzone jako osobna prośba
o funkcję, w oczekiwaniu na zapotrzebowanie.

## Sekcja `[web]`

Sposób działania sesji webowych. **Każdy klucz jest opcjonalny, podobnie jak cała sekcja:** bez sekcji `[web]` sesje webowe działają w kontenerach z wartościami domyślnymi podanymi niżej. Działanie obu trybów opisano w dokumencie [Sesje przeglądarki internetowej](web-sessions.md).

**Tryb kontenerowy wymaga** Dockera na maszynie rustguac oraz zezwolenia użytkownikowi `rustguac` na korzystanie z jego gniazda (`sudo usermod -aG docker rustguac`, a następnie restart rustguac) albo gniazda Podmana zgodnego z Dockerem (zob. [Podman](web-sessions.md#podman)). Przy aktualizacji z wersji 1.15 lub wcześniejszej należy najpierw przeczytać [Aktualizacja](web-sessions.md#upgrading-from-115-or-earlier), aby wiedzieć, co może działać inaczej. Aby nadal uruchamiać Chromium na maszynie rustguac tak jak przed wersją 1.16, należy ustawić `default_mode = "host"`.

| Klucz | Typ | Domyślnie | Opis |
|-----|------|---------|-------------|
| `default_mode` | string | `"container"` | Gdzie działa przeglądarka sesji webowej, gdy wpis tego nie określa: `"container"` lub `"host"`. Sesje ad hoc zawsze używają tego ustawienia. |
| `allow_host_mode` | bool | `true` | Czy wpisy mogą wybrać tryb hosta. `false` = tylko kontenery. |
| `default_browser` | string | `"chromium"` | Przeglądarka, gdy wpis jej nie określa: `"chromium"` lub `"firefox"`. Tryb hosta uruchamia tylko Chromium. |
| `docker_socket` | string | `"/var/run/docker.sock"` | Gniazdo API środowiska kontenerowego: Dockera lub Podmana (zob. [Podman](web-sessions.md#podman)). Rootless Docker nie jest obsługiwany. |
| `pull_images` | bool | `true` | Pobiera brakujący obraz przeglądarki: obraz domyślnej przeglądarki w tle przy starcie (gdy tryb kontenerowy jest domyślny), każdy inny przy pierwszej potrzebie. `false` = administrator pobiera obrazy z wyprzedzeniem. |
| `image_refresh_hours` | integer | `24` | Jak często sprawdzać, czy jest nowsza wersja każdego obrazu przeglądarki już obecnego na tym hoście, począwszy od startu. Publikowane obrazy są przebudowywane pod tym samym tagiem, gdy Debian wydaje poprawki przeglądarek, i w ten sposób poprawki te trafiają do nowych sesji. Już działające sesje zachowują swoją kopię; zastąpiona kopia jest usuwana, gdy nie używa jej już żaden kontener, podobnie jak obrazy przeglądarek, których `[web.images]` już nie wymienia, np. obrazy wcześniejszej wersji rustguac. Wymaga `pull_images`. `0` = nigdy. |
| `socket_dir` | path | `"/run/rustguac/web"` | Katalog na gniazda poszczególnych sesji. Co najwyżej 60 bajtów (ścieżki gniazd Unix są ograniczone do 108). Jednostka systemd tworzy `/run/rustguac`. |
| `memory_limit_mb` | integer | `2048` | Limit pamięci na kontener przeglądarki, w MB. Jest to górna granica, a nie rezerwacja. Rozbudowana witryna, taka jak yahoo.com, zajmuje w spoczynku blisko 1 GB; po przekroczeniu limitu jądro zabija proces strony, a Chromium pokazuje „Aw, Snap” z kodem błędu 9. |
| `cpu_limit` | float | `2.0` | Limit CPU na kontener przeglądarki, w rdzeniach. `0` = bez limitu. Przeglądarki rysują strony programowo, a rozbudowane witryny (reklamy, wideo) zużywają więcej niż jeden rdzeń nawet w spoczynku. |
| `pids_limit` | integer | `4096` | Procesy i wątki na kontener przeglądarki, jako zabezpieczenie przed wymykającą się spod kontroli stroną. Chromium liczy każdy wątek, a rozbudowana witryna, taka jak yahoo.com, osiąga podczas ładowania szczyt blisko 700; po osiągnięciu limitu procesy stron ulegają awarii, a strona robi się pusta. |
| `shm_size_mb` | integer | `256` | Rozmiar `/dev/shm` na kontener przeglądarki, w MB. |
| `ready_timeout_secs` | integer | `20` | Liczba sekund oczekiwania na ekran nowego kontenera, zanim sesja się nie powiedzie. |
| `proxy` | string | `"direct"` | Dokąd trafia ruch przeglądarki za proxy rustguac: `"direct"` (rustguac łączy się z witryną) lub nazwa z `[web.upstreams]`. Wpisy mogą wybrać własne. |
| `proxy_filter` | bool | `true` | `true`: rustguac najpierw stosuje dozwolone domeny wpisu i `web_allowed_networks`. `false`: ruch jest przekazywany bez zmian do nadrzędnego proxy, które decyduje o wszystkim; wymaga ustawienia `proxy` na nadrzędne proxy. |
| `idle_timeout_mins` | integer | `3` | Przez ile minut przeglądarka sesji webowej jest zachowywana po rozłączeniu oglądającego, aby ponowne połączenie z tym samym wpisem przywróciło ją w niezmienionym stanie. `0` nigdy jej nie zachowuje. Zob. [Sesje webowe: ponowne łączenie](web-sessions.md#reconnecting-after-a-disconnect). |
| `ca_certs` | list of paths | `[]` | Pliki PEM z certyfikatami CA, którym ufa każda kontenerowa sesja webowa, oprócz własnych certyfikatów głównych przeglądarki. Odczytywane przy starcie każdej sesji. Wpisy mogą dodawać własne. |
| `apparmor_profile` | string | *(nieustawione)* | Profil AppArmor dla kontenerów przeglądarek. Nieustawione: domyślny profil środowiska, chyba że blokuje on piaskownice przeglądarek; wtedy kontenery działają bez AppArmor, a log to odnotowuje (zob. [AppArmor](web-sessions.md#apparmor)). |

`[web.images]`:

| Klucz | Domyślnie | Opis |
|-----|---------|-------------|
| `chromium` | `"sol1/rustguac-web-chromium:<version>"` | Obraz Chromium. Domyślnie jest to obraz opublikowany z uruchomioną wersją rustguac. |
| `firefox` | `"sol1/rustguac-web-firefox:<version>"` | Obraz Firefox, analogicznie. |

`[web.upstreams]`: nazwane nadrzędne proxy HTTP, `name = "host:port"`. Domyślnie: brak. Wpisy wybierają jedno z nich po nazwie w edytorze.

Przykład: kontenery z lokalnym Squidem, przed którym filtruje rustguac:

```toml
[web]
proxy = "squid"

[web.upstreams]
squid = "127.0.0.1:3128"
```

Przykład: tryb hosta pozostaje domyślny, ale wpisy mogą używać kontenerów:

```toml
[web]
default_mode = "host"
```

## Sekcja `[vdi]`

Włącza sesje VDI (Virtual Desktop Infrastructure) z użyciem kontenerów Docker. Każdy użytkownik otrzymuje efemeryczny pulpit Linux w kontenerze Docker, dostępny przez xrdp za pośrednictwem guacd.

**Wymagania wstępne:** na hoście musi być zainstalowany Docker, a użytkownik `rustguac` musi należeć do grupy `docker`. Pełną konfigurację opisano w dokumencie [Kontenery pulpitów VDI](vdi.md).

| Klucz | Typ | Domyślnie | Opis |
|-----|------|---------|-------------|
| `enabled` | bool | `false` | Włącza sesje VDI. |
| `docker_socket` | string | `/var/run/docker.sock` | Ścieżka gniazda demona Docker. |
| `default_cpu_limit` | float | `0` | Domyślny limit CPU dla kontenerów (ułamkowa liczba rdzeni, np. 2.0). 0 = bez limitu. |
| `default_memory_limit` | integer | `0` | Domyślny limit pamięci w MB. 0 = bez limitu. |
| `ready_timeout_secs` | integer | `30` | Liczba sekund oczekiwania, aż xrdp w nowym kontenerze będzie gotowy. |
| `port_range_start` | integer | *(brak)* | Pierwszy port localhost, do którego Docker może przypiąć RDP VDI. Musi być ustawiony razem z `port_range_end`. |
| `port_range_end` | integer | *(brak)* | Ostatni port localhost, do którego Docker może przypiąć RDP VDI. Musi być ustawiony razem z `port_range_start`. |
| `container_hook_script` | string | *(brak)* | Opcjonalny skrypt zaczepu (hook) kontenera VDI. Wywoływany jako `<script> up <port> <container_id> <container_name>` przed sprawdzeniem gotowości i `<script> down <port> <container_id> <container_name>` przed usunięciem. |
| `container_hook_timeout_secs` | integer | `10` | Liczba sekund oczekiwania na skrypt zaczepu kontenera VDI. |
| `idle_timeout_mins` | integer | `60` | Przez ile minut kontener pozostaje po rozłączeniu ostatniej sesji. 0 = usuwany natychmiast. |
| `allowed_images` | list | `[]` | Dozwolone obrazy Docker (dokładne dopasowanie). Pusta lista = wszystkie dozwolone dla wpisów i administratorów; sesja ad hoc użytkownika niebędącego administratorem może wybrać tylko obraz z listy, w przeciwnym razie dostaje `default_image`. |
| `default_image` | string | *(brak)* | Obraz dla sesji VDI ad hoc, która nie wskazuje obrazu z `allowed_images`, oraz dla wpisu bez `container_image`. Gdy żadne z nich nie jest ustawione, użytkownicy niebędący administratorami nie mogą uruchamiać VDI ad hoc. Zob. [Sesje VDI ad hoc](vdi.md#ad-hoc-vdi-sessions). |
| `pids_limit` | integer | `4096` | Maksymalna liczba procesów i wątków na kontener VDI. 0 = bez limitu. |
| `no_new_privileges` | bool | `true` | Uruchamia kontenery VDI z `no-new-privileges` (programy z bitem set-user-ID, takie jak `sudo`, nic nie zyskują). Dla obrazów, których użytkownicy potrzebują `sudo`, należy ustawić `false`. |
| `cap_add` | list | `[]` | Dodatkowe uprawnienia (capabilities) Linuksa dla kontenerów VDI, ponad ograniczony zestaw opisany w [Utwardzaniu kontenerów](vdi.md#container-hardening). |
| `home_base` | string | *(brak)* | Katalog bazowy na trwałe katalogi domowe użytkowników. Każdy użytkownik otrzymuje zamontowany w kontenerze katalog `{home_base}/{username}`, nazwany według jego [nazwy konta VDI](vdi.md#account-names). |

```toml
[vdi]
enabled = true
idle_timeout_mins = 60
# port_range_start = 39000
# port_range_end = 39999
# container_hook_script = "/opt/rustguac/vdi-container-hook.sh"
# container_hook_timeout_secs = 10
home_base = "/vdi-homes"
# allowed_images = ["myregistry/desktop:latest"]
# default_image = "myregistry/desktop:latest"
```

## Zmienne środowiskowe

| Zmienna | Opis |
|----------|-------------|
| `OIDC_CLIENT_SECRET` | Nadpisuje sekret klienta OIDC z pliku konfiguracyjnego |
| `VAULT_SECRET_ID` | Secret ID AppRole w Vault dla `[vault]` |
| `VAULT_SHARED_SECRET_ID` | Secret ID AppRole w Vault dla `[vault_shared]` (tylko jeśli skonfigurowano) |
| `VAULT_LOCAL_SECRET_ID` | Secret ID AppRole w Vault dla `[vault_local]` (tylko jeśli skonfigurowano) |
| `RUST_LOG` | Poziom logowania (np. `info`, `debug`, `rustguac=debug`) |

### Ustawianie zmiennych środowiskowych dla systemd

Dostarczana jednostka systemd (`rustguac.service`) domyślnie nie zawiera dyrektywy `EnvironmentFile`. Aby przekazać sekrety, takie jak `VAULT_SECRET_ID` i `OIDC_CLIENT_SECRET`, należy utworzyć plik nadpisania systemd (drop-in):

**1. Utworzyć plik env** z sekretami:

```bash
cat > /opt/rustguac/env <<'EOF'
VAULT_SECRET_ID=your-vault-secret-id
OIDC_CLIENT_SECRET=your-oidc-client-secret
EOF
chmod 600 /opt/rustguac/env
chown rustguac:rustguac /opt/rustguac/env
```

**2. Utworzyć nadpisanie systemd**, które wczyta plik env:

```bash
sudo systemctl edit rustguac
```

Otworzy się edytor. Należy dodać:

```ini
[Service]
EnvironmentFile=/opt/rustguac/env
```

Zapisać i zamknąć. Powstanie plik drop-in `/etc/systemd/system/rustguac.service.d/override.conf`.

**3. Przeładować i zrestartować:**

```bash
sudo systemctl daemon-reload
sudo systemctl restart rustguac
```

Nadpisanie przetrwa aktualizacje pakietu: `dpkg` nie nadpisuje plików w katalogu `.d/`.

### Sprawdzanie środowiska

Aby potwierdzić, że plik env jest wczytywany:

```bash
sudo systemctl show rustguac | grep EnvironmentFile
```

Powinno się pojawić:

```
EnvironmentFile=/opt/rustguac/env
```
