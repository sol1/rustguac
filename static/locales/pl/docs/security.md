---
source_sha256: 4f90fc7335b08519d93c576d9e4428665ece0523cdaf1f2369c0f5042a318a05
---

# Bezpieczeństwo

rustguac jest projektowany z myślą o bezpieczeństwie od samego początku. Ten dokument opisuje wszystkie funkcje bezpieczeństwa i ich implementację.

## Szyfrowanie TLS

### HTTPS po stronie klientów

Gdy w sekcji `[tls]` ustawione są `cert_path` i `key_path`, rustguac serwuje HTTPS przy użyciu rustls (nowoczesnej, bezpiecznej pamięciowo implementacji TLS). Skrypt instalacyjny domyślnie generuje certyfikat samopodpisany.

```toml
[tls]
cert_path = "/opt/rustguac/tls/cert.pem"
key_path = "/opt/rustguac/tls/key.pem"
```

Jeśli rustguac działa za reverse proxy terminującym TLS (np. Traefik, HAProxy, nginx), można pominąć `cert_path`/`key_path`, a rustguac będzie serwował zwykłe HTTP.

Wygenerowanie certyfikatu:

```bash
rustguac generate-cert --hostname your-hostname.example.com --out-dir /opt/rustguac/tls
```

### TLS dla guacd

Połączenie między rustguac a guacd również może być szyfrowane za pomocą TLS. Gdy ustawiono `guacd_cert_path`, rustguac łączy się z guacd przez TLS, ufając wskazanemu certyfikatowi. Jest to niezależne od HTTPS serwera: można używać TLS dla guacd bez samodzielnego serwowania HTTPS.

**Pełne HTTPS + TLS dla guacd:**
```toml
[tls]
cert_path = "/opt/rustguac/tls/cert.pem"
key_path = "/opt/rustguac/tls/key.pem"
guacd_cert_path = "/opt/rustguac/tls/cert.pem"
```

**Serwer HTTP + TLS dla guacd** (za reverse proxy):
```toml
[tls]
guacd_cert_path = "/opt/rustguac/tls/guacd-cert.pem"
```

guacd należy uruchomić z odpowiadającymi flagami TLS:

```bash
guacd -b 127.0.0.1 -l 4822 -L info -f -C /opt/rustguac/tls/cert.pem -K /opt/rustguac/tls/key.pem
```

Skrypt instalacyjny konfiguruje obie strony automatycznie.

## Postkwantowa wymiana kluczy

Hybrydowa postkwantowa wymiana kluczy łączy klasyczną wymianę (X25519) z postkwantową (ML-KEM lub sntrup761), dzięki czemu ruchu nagranego dziś nie da się później odszyfrować komputerem kwantowym, a połączenie jest co najmniej tak silne jak sama klasyczna wymiana. rustguac wybiera ją na każdym odcinku, który szyfruje sam, i wraca do klasycznej wymiany, gdy druga strona jej nie obsługuje. Nie trzeba niczego konfigurować.

| Odcinek | Postkwantowa | Uwagi |
|---|---|---|
| Przeglądarka do rustguac (HTTPS) | Tak | Preferowany `X25519MLKEM768`. Obsługują go aktualne wersje Chrome, Edge, Firefox i Safari. |
| Reverse proxy przed rustguac | Zależy od proxy | HAProxy i nginx zbudowane na OpenSSL 3.5 lub nowszym (Debian 13) domyślnie oferują `X25519MLKEM768`. |
| rustguac do guacd (`guacd_cert_path`) | Tak | Obie strony obsługują `X25519MLKEM768` (guacd w Debianie 13 używa OpenSSL 3.5). |
| rustguac do Vault/OpenBao i dostawcy OIDC | Jeśli serwer ją obsługuje | `X25519MLKEM768` jest oferowany przy każdym wychodzącym połączeniu HTTPS. |
| Hosty pośredniczące SSH (tunele) | Jeśli host pośredniczący ją obsługuje | Najpierw oferowane są `mlkem768x25519-sha256` (OpenSSH 9.9 i nowszy) oraz `sntrup761x25519-sha512` (OpenSSH 9.0 i nowszy). |
| Sesje webowe | Jeśli strona ją obsługuje | Przeglądarka w sesji sama negocjuje TLS ze stroną. Proxy rustguac przekazuje go bez zmian. |
| guacd do serwerów RDP | Zależy od serwera | Klient RDP guacd (FreeRDP na OpenSSL 3.5) oferuje `X25519MLKEM768` w TLS 1.3. Czy zostanie użyty, zależy od stosu TLS serwera. |
| guacd do serwerów SSH | Nie | Klient SSH guacd (libssh2 1.11) nie ma postkwantowej wymiany kluczy. Najsilniejsza oferowana to `curve25519-sha256`. |
| guacd do serwerów VNC (TLS VeNCrypt) | Nie sprawdzono | Traktuj jako klasyczną. Zwykły VNC nie ma własnego szyfrowania; łącz się z nim przez host pośredniczący lub VPN. |

Luką są sesje SSH z guacd do ich celów. Jej zamknięcie wymaga postkwantowej wymiany kluczy w libssh2 albo nawiązywania tych połączeń przez sam rustguac, a żadne z nich nie jest planowane. Jeśli tego potrzebujesz, [zgłoś issue](https://github.com/sol1/rustguac/issues). Do tego czasu kierowanie sesji SSH przez host pośredniczący dodaje warstwę postkwantową między rustguac a hostem pośredniczącym. Od hosta pośredniczącego do celu sesję chroni tylko klasyczna wymiana guacd.

## Listy dozwolonych sieci (ochrona przed SSRF)

Wszystkie cele sesji są sprawdzane względem list dozwolonych zakresów CIDR, zanim zostaną nawiązane połączenia. Nazwa hosta przechodzi kontrolę, gdy rozwiązuje się na co najmniej jeden adres w dozwolonym zakresie; adresy spoza listy są ignorowane, więc host dual-stack, którego adres IPv6 nie jest na liście, nadal działa przez IPv4.

Do każdej listy, dla każdego typu sesji i dla proxy webowego rustguac, stosowane są wbudowane reguły:

- **Pozycja obejmująca wszystko nie obejmuje adresów loopback, link-local, nieokreślonych ani adresów metadanych chmury.** `0.0.0.0/0` i `::/0` oznaczają „dowolny host na zewnątrz”, a nie usługi na maszynie z rustguac czy dane uwierzytelniające instancji w chmurze: nie dopuszczają `127.0.0.0/8`, `::1`, `169.254.0.0/16` (gdzie znajduje się usługa metadanych chmury pod `169.254.169.254`), `fe80::/10`, pozostałych adresów metadanych (AWS `fd00:ec2::254`, GCP `fd20:ce::254`, Alibaba Cloud `100.100.100.200`, Azure `168.63.129.16`), `0.0.0.0/8` ani `::`. To samo dotyczy każdej pozycji szerszej niż `/8` (IPv4) lub `/10` (IPv6), więc nie dopuszcza ich również pozycja obejmująca wszystko podzielona na połowy (`0.0.0.0/1` i `128.0.0.0/1`) ani `fc00::/7`. Aby dotrzeć do któregoś z nich, należy wymienić go w pozycji co najmniej tak wąskiej, na przykład `127.0.0.0/8` (listy domyślne to robią) albo `169.254.169.254/32`.
- **Adresy IPv6 mapowane na IPv4 są sprawdzane jako IPv4.** `::ffff:10.0.0.5` jest porównywany z pozycjami IPv4, ponieważ połączenie z nim trafia do `10.0.0.5`. Dlatego `::/0` dopuszcza tylko IPv6, a nie każdy adres IPv4 w postaci mapowanej.
- **`127.0.0.2` nigdy nie jest celem**, niezależnie od list (zob. niżej).

**Aktualizacja z wersji 1.17.3 lub wcześniejszej:** lista, która polegała na `0.0.0.0/0` lub `::/0`, aby docierać do adresów loopback lub link-local (na przykład sesja webowa do usługi na hoście rustguac), teraz je odrzuca. Należy dodać zakres jawnie, np. `web_allowed_networks = ["0.0.0.0/0", "::/0", "127.0.0.0/8", "::1/128"]`. Lista, która wymieniała adresy IPv4 tylko w postaci mapowanej `::ffff:`, potrzebuje zamiast tego zakresów IPv4. Od wersji 1.17.4 to samo dotyczy pozycji szerszych niż `/8` lub `/10` oraz adresów metadanych Alibaba, Azure i GCP. Listy wymieniające konkretne zakresy, w tym domyślne, działają jak dotychczas.

```toml
ssh_allowed_networks = ["127.0.0.0/8", "::1/128", "10.0.0.0/8"]
rdp_allowed_networks = ["127.0.0.0/8", "::1/128", "10.0.0.0/8"]
vnc_allowed_networks = ["127.0.0.0/8", "::1/128", "10.0.0.0/8"]
web_allowed_networks = ["127.0.0.0/8", "::1/128"]
```

**Domyślnie: tylko localhost**. Wszystkie cztery listy mają domyślnie wartość `["127.0.0.0/8", "::1/128"]`, co od razu po instalacji zapobiega atakom SSRF.

Co obejmuje każda lista:

| Lista | Co jest sprawdzane |
|------|---------|
| `ssh_allowed_networks` | Cele SSH. W przypadku sesji ad hoc tworzonych przez użytkowników niebędących administratorami także pierwszy host pośredni (rustguac łączy się z nim bezpośrednio) oraz sondowanie klucza hosta SSH |
| `rdp_allowed_networks` | Cele RDP |
| `vnc_allowed_networks` | Cele VNC i SPICE. W przypadku sesji ad hoc tworzonych przez użytkowników niebędących administratorami także adres URL API Proxmox VE oraz proxy SPICE zwracane przez Proxmox |
| `web_allowed_networks` | Sesje webowe. Tryb kontenerowy: każdy adres, z którym łączy się strona, sprawdzany przez proxy rustguac. Tryb hosta: host w początkowym adresie URL |

Własny adres pętli zwrotnej rustguac, `127.0.0.2`, nigdy nie jest celem, niezależnie od list. Serwery VNC przeglądarek sesji webowych, przekaźniki DevTools dla skryptów logowania w trybie kontenerowym i tunele hostów pośrednich nasłuchują tam zamiast na `127.0.0.1`, więc żadnej sesji nie można skierować na przeglądarkę ani tunel innego użytkownika. Nie uruchamiaj niczego innego na `127.0.0.2` na maszynie z rustguac.

Tryb hosta jest wyjątkiem wymagającym szczególnej ostrożności: Chromium przypina swój port DevTools (dla skryptów logowania, `cdp_port_range_start`..`cdp_port_range_end`, domyślnie 9200-9299) tylko do `127.0.0.1` i utrzymuje go otwartym przez cały czas życia przeglądarki, a przeglądarka w trybie hosta współdzieli interfejs loopback maszyny. Dlatego każda przeglądarka w trybie hosta jest uruchamiana z `--host-rules`, które trzymają ją z dala od zakresu DevTools na `127.0.0.1`, `localhost` (oraz `*.localhost`) i `::1`, od `127.0.0.2` poza jej własnym tunelem hosta pośredniego oraz od `0.0.0.0`, `::` i adresów mapowanych na IPv4, zarówno dla początkowego adresu URL, jak i dla wszystkiego, co strona lub użytkownik otworzy później. Proxy przeglądarek w trybie kontenerowym odrzuca ten sam zakres DevTools. Przed 1.17.4 przeglądarka w trybie hosta mogła otworzyć stronę DevTools innej sesji i przejąć przeglądarkę tamtego użytkownika, a także dotrzeć do tuneli innych sesji na `127.0.0.2`.

Te reguły dopasowują host w postaci zapisanej w adresie URL, a nie adres, na który się rozwiązuje, więc w trybie hosta nie zatrzymują nazwy DNS rozwiązującej się na `127.0.0.2` (robi to na przykład publiczna usługa wildcard DNS, taka jak `127.0.0.2.nip.io`): przeglądarka w trybie hosta nadal może w ten sposób dotrzeć do tuneli hostów pośrednich innych sesji. Portów DevTools nie da się tak osiągnąć, ponieważ serwer DevTools Chromium odrzuca żądania, których `Host` nie jest adresem IP ani `localhost`. `allowed_domains` wpisu ogranicza tryb hosta do wymienionych w nim nazw. Nie dotyczy to trybu kontenerowego (domyślnego): jego proxy sprawdza każdy adres, na który rozwiązuje się nazwa, i nigdy nie łączy się z `127.0.0.2`. Jeśli sesje webowe w trybie hosta otwierają użytkownicy, którym nie można powierzyć wzajemnie swoich tuneli, należy przełączyć te wpisy na tryb kontenerowy albo nadać im `allowed_domains`.

Hosty pośrednie i klastry Proxmox we wpisach połączeń oraz w sesjach tworzonych przez administratorów nie są sprawdzane względem list (nadal nie mogą być `127.0.0.2`): konfigurują je administratorzy, a bastiony i klastry często znajdują się poza sieciami docelowymi. Dodatkowe kontrole uniemożliwiają użytkownikowi z rolą poweruser wykorzystanie sesji ad hoc lub sondowania klucza hosta do łączenia się z dowolnymi adresami.

Połączenia SSH, VNC, RDP i SPICE, a także z proxy SPICE zwracanym przez Proxmox VE, są nawiązywane z adresem, który został sprawdzony, a nie z nazwą hosta, więc nazwa nie może rozwiązać się na dozwolony adres podczas kontroli, a na inny adres podczas połączenia. Do takiej próby wystarczy nazwa z kilkoma adresami albo taka, której odpowiedź DNS zmienia się między zapytaniami, więc ma to znaczenie nawet dla nazw, przy których nikt nie majstrował.

Serwery RDP i SPICE sprawdzają swój certyfikat TLS względem podanej im nazwy, a Kerberos w RDP buduje z niej nazwę principala serwera, więc w tych dwóch przypadkach nazwa jest zachowywana tam, gdzie to możliwe. RD Gateway jest traktowany tak samo jak serwer RDP (od wersji 1.17.4; wcześniej nazwa bramy z wpisu była zawsze przekazywana dalej):

- **Wpisy połączeń i sesje administratorów** zachowują nazwę hosta, gdy każdy adres, na który się ona rozwiązuje, mieści się na liście dozwolonych. Jeśli którykolwiek adres jest poza nią, rustguac łączy się zamiast tego ze sprawdzonym adresem i zapisuje ostrzeżenie w logu; jeśli wtedy zawodzi certyfikat lub Kerberos, należy wymienić wszystkie adresy hosta albo użyć adresu we wpisie.
- **Sesje ad hoc tworzone przez użytkowników niebędących administratorami** zawsze łączą się ze sprawdzonym adresem. Certyfikat serwera RDP lub SPICE wystawiony na nazwę nie pasuje wtedy: należy włączyć **Ignoruj certyfikat** (lub podać podmiot certyfikatu SPICE) albo użyć wpisu połączenia. Kerberos (`auth_pkg = "kerberos"`) nie może działać po adresie, więc taka sesja jest odrzucana z komunikatem, który to wyjaśnia; należy użyć NTLM lub negocjacji albo wpisu połączenia.

Sesje webowe w trybie kontenerowym są sprawdzane przez proxy rustguac przy każdym połączeniu, przypiętym do sprawdzonego adresu. W trybie hosta sprawdzany jest tylko początkowy adres URL, a przeglądarka sama rozwiązuje nazwy. Cele osiągane przez hosty pośrednie są rozwiązywane przez bastion, więc lokalnie sprawdzany jest tylko pierwszy host pośredni.

### Sesje ad hoc tworzone przez użytkowników niebędących administratorami

Sesja, którą użytkownik z rolą poweruser tworzy na własne żądanie (**Połącz z hostem** (obok pola wyszukiwania na każdej stronie), `POST /api/addressbook/adhoc/connect`, `POST /api/sessions` lub `GET /api/connect` bez wpisu), nie jest wpisem połączenia, więc nie otrzymuje żadnego z zaufania, jakim cieszy się wpis. Oprócz opisanych wyżej kontroli list dozwolonych, które obejmują każdy cel możliwy do wskazania w edytorze wpisów, w tym SPICE, Proxmox VE i hosty pośrednie:

- Ustawienia, które administrator określa we wpisie, są ignorowane, gdy wysyła je poweruser: przypisanie i rotacja nagrań (`address_book_entry`, `max_recordings`), zapis terminala, udostępnianie, Wake-on-LAN, ścieżka pamięci podręcznej poświadczeń Kerberos na hoście rustguac, URL Kerberos KDC (`kdc_url`), proxy SPICE (`spice_proxy`) oraz stałe konto VDI (`container_username` / `container_password`). guacd sam łączy się z KDC lub proxy SPICE i żadna lista dozwolonych ich nie obejmuje, więc wskazać je może tylko wpis lub administrator, a nawet wtedy nie może to być `127.0.0.2`. Sesja VDI zawsze działa we własnym kontenerze wywołującego, z jego własnym katalogiem domowym.
- Sesja VDI nie przyjmuje od wywołującego żadnych zmiennych środowiskowych, a jej obraz pochodzi z `[vdi] allowed_images` lub, w przeciwnym razie, z `[vdi] default_image`, nigdy nie jest to dowolny obraz wskazany przez wywołującego (zob. [Sesje VDI ad hoc](vdi.md#ad-hoc-vdi-sessions)).
- Nagrywania obowiązującego w całej instalacji nie można wyłączyć dla sesji, a dysku wyłączonego w `[drive]` nie można włączyć.
- CPU, pamięć i limit czasu bezczynności VDI są ograniczone do wartości domyślnych z `[vdi]`.

Administratorzy (w tym klucz API administratora) i wpisy połączeń są uznawane za zaufane i mogą ustawiać wszystkie te opcje.

Połączenie ad hoc może używać [zmiennych danych logowania](credential-variables.md), ale tylko własnych zmiennych wywołującego: są one rozwiązywane po stronie serwera z jego sekcji Moje dane logowania, a wartości nigdy nie są wysyłane do przeglądarki. [Domyślne dane logowania folderu](credential-variables.md#folder-default-credentials) nigdy nie mają zastosowania do takiego połączenia, ponieważ należą do folderu, a połączenie ad hoc nie ma folderu.

## Uwierzytelnianie

rustguac obsługuje dwie równoległe ścieżki uwierzytelniania. Pełny opis systemu ról zawiera [Role i kontrola dostępu](roles-and-access-control.md).

### Uwierzytelnianie kluczem API

- Klucze są 256-bitowymi wartościami losowymi (64 znaki szesnastkowe)
- Przechowywane jako skróty SHA-256 w SQLite: klucz w postaci jawnej jest pokazywany tylko raz, przy tworzeniu
- Obsługiwane w nagłówkach `Authorization: Bearer <key>`, `X-API-Key: <key>` oraz w parametrze zapytania `?key=<key>` na stronach i w WebSocket. Zalecane są nagłówki: klucz w adresie URL może trafić do historii przeglądarki i logów proxy. Interfejs webowy nigdy go tam nie umieszcza
- Opcjonalna lista dozwolonych adresów IP (zakresy CIDR rozdzielone przecinkami)
- Opcjonalny znacznik czasu wygaśnięcia (ISO 8601)
- Klucz bez roli ma wszystkie uprawnienia; klucz z przypisaną rolą (`add-admin --role`) ma tylko uprawnienia tej roli

### Uwierzytelnianie sesją OIDC

- Tokeny sesji są 256-bitowymi wartościami losowymi, przechowywanymi w SQLite z TTL
- Plik cookie: `rustguac_session` z atrybutami `HttpOnly`, `Secure` (gdy TLS jest włączony), `SameSite=Lax`
- Konfigurowalny TTL (domyślnie: 24 godziny)
- Walidacja PKCE i nonce przy każdym logowaniu
- Działa z dowolnym dostawcą OIDC (Authentik, Keycloak, Okta, Azure AD, Google itd.)

### Uwierzytelnianie tokenem API użytkownika

Tokeny API użytkowników dają użytkownikom OIDC długoterminowe poświadczenia API do automatyzacji i skryptów, bez udostępniania ich sesji OIDC ani kluczy API administratora.

**Format i przechowywanie tokenów:**

- Tokeny mają 60 znaków szesnastkowych z prefiksem `rgu_` (np. `rgu_a1b2c3...`)
- Przechowywane jako skróty SHA-256 w SQLite: token w postaci jawnej jest pokazywany raz, przy tworzeniu, i nie można go później odczytać
- Prefiks `rgu_` pozwala skanerom sekretów i narzędziom monitorującym logi rozpoznawać wycieki tokenów
- Walidacja tokenów używa porównania skrótów w stałym czasie (dopasowanie SHA-256 zapytaniem SQLite), aby zapobiec atakom czasowym

**Obliczanie efektywnej roli:**

Gdy token API użytkownika jest uwierzytelniany, efektywna rola jest obliczana jako `min(user_current_role, token_max_role)`. Oznacza to, że:
- Jeśli administrator zdegraduje użytkownika z poweruser do operator, wszystkie jego istniejące tokeny zostają natychmiast ograniczone do dostępu na poziomie operator
- Limit `max_role` tokenu nie może dać większego dostępu, niż użytkownik ma obecnie
- Ocena roli następuje w chwili uwierzytelniania, a nie w chwili tworzenia tokenu
- Token utworzony dla innego użytkownika zapisuje, kto go utworzył, i jest odrzucany, dopóki jego właściciel ma jakiekolwiek uprawnienie, którego nie ma twórca, albo dopóki twórca jest wyłączony lub usunięty. Token działa jako jego właściciel, więc jest to sprawdzane przy każdym żądaniu, a nie tylko przy tworzeniu tokenu

**Bezpieczeństwo cyklu życia tokenów:**

| Mechanizm | Implementacja |
|---------|---------------|
| Tworzenie | samoobsługowo dla poweruser i wyżej; administrator może tworzyć dla dowolnego użytkownika |
| Unieważnienie | natychmiastowe; skrót jest usuwany z bazy danych |
| Wygaśnięcie | opcjonalny znacznik czasu ISO 8601, sprawdzany w chwili uwierzytelniania |
| Wyłączeni użytkownicy | tokeny wyłączonych użytkowników są automatycznie odrzucane |
| Usunięcie użytkownika | wszystkie tokeny są kaskadowo usuwane wraz z użytkownikiem |
| Czyszczenie | wygasłe tokeny są usuwane co godzinę przez zadanie w tle |

**Powierzchnia ataku i środki zaradcze:**

| Zagrożenie | Środek zaradczy |
|--------|-----------|
| Kradzież / wyciek tokenu | prefiks `rgu_` umożliwia automatyczne skanowanie sekretów; zalecany jest krótki czas życia tokenów; tokeny można natychmiast unieważnić |
| Eskalacja uprawnień przez token | efektywna rola to zawsze `min(user_role, max_role)`; zdegradowanie użytkownika ogranicza wszystkie jego tokeny. Token nie może utworzyć innego tokenu, a token utworzony dla kogoś innego działa tylko wtedy, gdy jego twórca ma wszystko, co ma jego właściciel |
| Odgadywanie tokenu metodą brute force | 240 bitów entropii (60 znaków szesnastkowych), co czyni odgadnięcie niewykonalnym niezależnie od ograniczania liczby żądań |
| Nadużycie tokenu po odejściu użytkownika | usunięcie użytkownika kaskadowo usuwa wszystkie tokeny; wyłączenie użytkownika blokuje wszystkie jego tokeny. Usunięcie użytkownika u dostawcy tożsamości tego nie robi: tokeny zachowują grupy z ostatniego logowania, dlatego odchodzące osoby należy wyłączyć lub usunąć także w rustguac |
| Ruch lateralny ze skradzionego tokenu | tokeny dziedziczą tożsamość użytkownika: wszystkie działania są logowane z adresem e-mail użytkownika i adresem IP klienta |
| Unikanie audytu | tworzenie i unieważnianie tokenów jest logowane w `token_audit_log` z adresami IP; każdy token zapisuje, kiedy był ostatnio użyty |

**Dziennik audytu:**

Wszystkie operacje na tokenach są zapisywane w dedykowanej tabeli `token_audit_log`:
- **created**: utworzenie tokenu (samoobsługowo lub przez administratora), ze szczegółami max_role i wygaśnięcia
- **revoked**: unieważnienie tokenu (przez właściciela lub administratora), logowane z tożsamością unieważniającego
- **admin_revoked**: unieważnienie przez administratora tokenu innego użytkownika

Dzienniki audytu są przechowywane przez 90 dni i czyszczone co godzinę. Administratorzy mogą przeglądać dziennik w interfejsie Administracja lub przez `GET /api/admin/token-audit`.

## Ograniczanie liczby żądań

Trasy logowania OIDC i wywołania zwrotnego (callback) są zawsze objęte limitem: 1 żądanie na sekundę na adres IP klienta, z możliwym chwilowym nadmiarem (burst) 20 żądań.

Ustawienie `rate_limit = true` dodaje limity na adres IP dla reszty aplikacji. Domyślnie jest wyłączone, ponieważ wdrożenia za reverse proxy zwykle ograniczają ruch właśnie tam:

| Grupa endpointów | Limit | Burst |
|---------------|------|-------|
| Trasy API (w tym żądania, które nie przeszły uwierzytelniania) | 20/s | 100 |
| Tworzenie sesji | 2/s | 10 |
| Połączenia WebSocket | 5/s | 50 |

Każdy limiter jest kluczowany rozpoznanym adresem IP klienta. Nagłówki przekazywania są honorowane tylko od `trusted_proxies`, więc klient nie może uzyskać nowej puli żądań, wysyłając inny `X-Forwarded-For` w każdym żądaniu. Za proxy należy ustawić `trusted_proxies`, w przeciwnym razie wszyscy użytkownicy dzielą pulę przypisaną do proxy.

## Nagłówki bezpieczeństwa

Wszystkie odpowiedzi zawierają następujące nagłówki:

| Nagłówek | Wartość |
|--------|-------|
| Content-Security-Policy | `default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self' wss: ws:; img-src 'self' data: blob:; frame-ancestors 'none'` |
| X-Frame-Options | `DENY` |
| X-Content-Type-Options | `nosniff` |
| Strict-Transport-Security | `max-age=31536000; includeSubDomains` (gdy TLS jest włączony) |
| Referrer-Policy | `strict-origin-when-cross-origin` |
| Permissions-Policy | `camera=(), microphone=(), geolocation=()` |

Jedyny wyjątek od nagłówków dotyczących osadzania w ramkach opisano poniżej.

### Osadzanie w ramkach i clickjacking

Clickjacking polega na tym, że inna witryna ładuje stronę w niewidocznej ramce i umieszcza ją pod czymś niewinnym, tak że kliknięcia i naciśnięcia klawiszy odwiedzającego trafiają do osadzonej strony, gdy jest on zalogowany. W przypadku większości aplikacji oznacza to przypadkowe kliknięcie przycisku. W przypadku rustguac byłoby gorzej: osadzona **aktywna sesja** przekazywałaby naciśnięcia klawiszy i kliknięcia odwiedzającego do zdalnego serwera. Dlatego domyślnie żadnej strony rustguac nie może osadzić w ramce nikt, łącznie z samym rustguac (`frame-ancestors 'none'`, `X-Frame-Options: DENY`).

**Wyjątek: pełny ekran po połączeniu.** Przeglądarka pozwala przejść na pełny ekran tylko tej karcie, która otrzymała kliknięcie. Aby otworzyć sesję na pełnym ekranie po kliknięciu Połącz, zamiast w nowej karcie wymagającej drugiego kliknięcia, strona Połączenia przełącza własną kartę na pełny ekran i ładuje sesję w ramce wewnątrz niej. Dla tego jednego przypadku i tylko dla niego strona klienta sesji jest serwowana z `frame-ancestors 'self'` i `X-Frame-Options: SAMEORIGIN`:

- Dotyczy to tylko strony klienta sesji otwartej z zapisanego wpisu z włączoną opcją **Otwieraj na pełnym ekranie po połączeniu**. Jest to ustawienie administratora we wpisie, więc osadzanie w ramkach jest włączane świadomie dla każdego wpisu osobno: jeśli takich wpisów nie ma, nic w rustguac nie może zostać osadzone w ramce.
- Osadzać mogą tylko strony z originu rustguac. Każda inna witryna jest nadal odrzucana, dokładnie tak jak w przypadku każdej innej strony.
- Nigdy nie dotyczy to sesji ad hoc (niezależnie od treści żądania), sesji zwykłego wpisu, nieznanej lub zakończonej sesji ani żadnej innej strony (Połączenia, Administracja, Tokeny, Nagrania i pozostałe).
- Osoba dołączająca do takiej sesji przez link udostępniania ładuje tę samą stronę klienta, więc ona również może być osadzona przez origin rustguac.

Przycisk **⧉** (nowe okno) nigdy nie używa ramki.

Zanim zdecydowaliśmy się na to rozwiązanie, rozważyliśmy cztery podejścia:

| Podejście | Za | Przeciw |
|---|---|---|
| Zabronić osadzania w ogóle | Nie ma nad czym się zastanawiać | Pełny ekran po połączeniu wymaga nowej karty i drugiego kliknięcia, a sesja zmienia rozmiar po uruchomieniu |
| Zezwolić na osadzanie z tego samego originu dla każdej strony | Jedna prosta reguła | Każda strona, w tym Administracja i Tokeny, staje się możliwa do osadzenia przez dowolną stronę z originu, choć potrzebuje tego tylko klient |
| Zezwolić tylko dla strony klienta | Strony zarządzania pozostają nieosadzalne | Klient każdej sesji jest osadzalny, choć potrzebują tego tylko wpisy pełnoekranowe |
| Zezwolić dla poszczególnych sesji, tylko dla wpisów z pełnym ekranem po połączeniu (wybrane) | Najmniejsza ekspozycja; wyłączone, dopóki administrator nie włączy tego dla wpisu | Jedna reguła więcej w serwerze |

**Co pozostaje.** Osadzanie z tego samego originu stanowi ryzyko tylko wtedy, gdy coś innego niż rustguac może umieścić stronę w originie rustguac. Obecnie nic tego nie robi: pliki pobrane z sesji są zapisywane na dysku, nigdy nie są otwierane jako strony; nagrania są odtwarzane przez własny skrypt rustguac; sesje webowe są strumieniowane jako piksele, a nie renderowane. Luka XSS i tak pozwalałaby na wszystko, na co pozwala osadzanie. Sytuacją, której należy unikać, jest **współdzielony origin**: jeśli rustguac jest serwowany pod `/` na tym samym hoście i porcie co inna aplikacja (na przykład inna aplikacja pod `/grafana/` za tym samym reverse proxy), strony tej aplikacji liczą się jako ten sam origin. Należy przydzielić rustguac własną nazwę hosta. Aby całkowicie wykluczyć osadzanie, należy pozostawić opcję **Otwieraj na pełnym ekranie po połączeniu** wyłączoną we wszystkich wpisach.

## Dziennik audytu

rustguac loguje zdarzenia istotne dla bezpieczeństwa za pomocą frameworka `tracing`:

- Nieudane uwierzytelnienia (klucz API, token użytkownika i OIDC)
- Tworzenie, łączenie i kończenie sesji
- Zdarzenia połączenia/rozłączenia WebSocket
- Operacje administracyjne (zarządzanie użytkownikami, rotacja kluczy)
- Adresy IP klientów (rozpoznawane przez zaufane proxy)

Ponadto operacje na tokenach API użytkowników są logowane w trwałej tabeli bazy danych `token_audit_log` (zob. [Uwierzytelnianie tokenem API użytkownika](#user-api-token-authentication) powyżej). Zapewnia to możliwy do przeszukiwania ślad audytu tworzenia i unieważniania tokenów, przechowywany przez 90 dni. Każdy token zapisuje też, kiedy był ostatnio użyty.

## Bezpieczeństwo sesji

- **Limit czasu oczekiwania**: sesje, które nie otrzymają połączenia WebSocket w ciągu 60 sekund (konfigurowalne), są automatycznie usuwane
- **Maksymalny czas trwania**: aktywne sesje są kończone po 8 godzinach (konfigurowalne), aby zapobiec porzuconym sesjom
- **Własność sesji**: użytkownicy niebędący administratorami mogą kończyć tylko własne sesje. Tylko użytkownik, który utworzył sesję, może nawiązać jej pierwsze połączenie (właściciela); administratorzy nie mogą przejąć oczekującej sesji innego użytkownika, a aktywne sesje oglądają za pomocą tokenów shadow
- **Tokeny udostępniania**: każda sesja, którą można udostępnić, ma dwa adresy URL udostępniania, jeden tylko do podglądu i jeden ze sterowaniem klawiaturą i myszą, ważne do zakończenia sesji. Tryb tylko do podglądu jest egzekwowany przez guacd, który ignoruje wejście od uczestnika z dostępem tylko do podglądu

### Sesje współdzielone

Sesja działa, dopóki ktokolwiek jest z nią połączony. Gdy właściciel wyjdzie, uczestnik, który dołączył przez link udostępniania lub token shadow, może kontynuować, dlatego wszystko, co robi osoba dołączająca, również jest nagrywane:

- Połączenie właściciela jest nagrywane w `<session id>.guac`, jak dotychczas.
- Osoba dołączająca ze sterowaniem klawiaturą i myszą (link udostępniania do współpracy lub token shadow) otrzymuje własne nagranie, `<session id>.<n>.guac`, zapisywane przez cały czas jej połączenia i numerowane w kolejności dołączania. Zaczyna się ono od całego ekranu w stanie z chwili dołączenia, więc można je odtworzyć samodzielnie. Jego plik `.meta` wskazuje osobę dołączającą (`share link from <address>` lub `shadow by <admin> from <address>`), a lista nagrań zwraca tę informację jako `joiner`. Właściciel nadal jest `user` nagrania.
- Osoba dołączająca tylko do podglądu nie jest nagrywana osobno: guacd ignoruje jej wejście, więc nie może ona zmienić sesji.
- Wiersz historii sesji pozostaje otwarty, dopóki nie wyjdzie ostatni uczestnik, i zlicza osoby dołączające (zob. [Raporty](reports.md#session-history)).

Nagrania osób dołączających podlegają tym samym ustawieniom `[recording]` i tej samej rotacji co nagrania właściciela i nigdy nie są usuwane przez rotację w trakcie zapisu. **Maks. liczba przechowywanych nagrań** we wpisie liczy sesje, a nie pliki: nagrania osób dołączających do sesji idą razem z nagraniem jej właściciela, są usuwane razem z nim i nigdy nie wypychają z limitu nagrania właściciela ani nagrań innych sesji (przed 1.17.4 liczył się każdy plik osoby dołączającej, więc przy limicie 1 nagranie właściciela było usuwane, a posiadacz linku udostępniania, który wielokrotnie łączył się ponownie, mógł wypchnąć nagrania innych sesji). Rotacja dla poszczególnych wpisów pomija też każdą sesję, której nagranie jest nadal zapisywane. Aby sesja nie trwała dłużej niż obecność właściciela, należy ją zakończyć z poziomu **Aktywne sesje** (lub przez `DELETE /api/sessions/:id`), co rozłącza wszystkich uczestników.

## Kontrola schowka

Kopiowanie ze schowka (serwer → klient) i wklejanie (klient → serwer) można wyłączyć niezależnie dla każdego wpisu połączeń. Używa to natywnych parametrów guacd `disable-copy` i `disable-paste`, które działają dla wszystkich typów sesji (SSH, RDP, VNC i sesji przeglądarki webowej).

Zastosowania:
- **Wyłączenie kopiowania**: uniemożliwia użytkownikom kopiowanie danych z wrażliwych sesji (zapobieganie utracie danych)
- **Wyłączenie wklejania**: uniemożliwia użytkownikom wklejanie potencjalnie złośliwej zawartości do zdalnych sesji
- **Wyłączenie obu**: całkowicie izoluje schowek między lokalną przeglądarką a zdalną sesją

## Utwardzanie sesji webowych

Od wersji 1.16 sesje webowe domyślnie działają w kontenerach. Każdy kontener przeglądarki nie ma sieci (jedyną drogą na zewnątrz jest filtrujące proxy rustguac, które do każdego połączenia stosuje `allowed_domains` wpisu oraz `web_allowed_networks`), działa z uid użytkownika `rustguac` z odebranymi wszystkimi capabilities, z `no-new-privileges`, głównym systemem plików tylko do odczytu, limitami zasobów i profilem seccomp, a po zakończeniu sesji jest usuwany wraz z całą zawartością (po rozłączeniu, gdy upłynie `[web] idle_timeout_mins` bez ponownego połączenia tego samego użytkownika z tym samym, niezmienionym wpisem). Zob. [Sesje webowe: jak działa tryb kontenerowy](web-sessions.md#how-container-mode-works) oraz [Utwardzanie kontenerów](web-sessions.md#container-hardening).

Uruchamianie kontenerów wymaga dostępu do Dockera (grupa `docker`), co jest praktycznie równoważne uprawnieniom root na maszynie rustguac; bezrootowy Podman uruchamiany jako użytkownik `rustguac` pozwala tego uniknąć. Zob. [Dostęp do Dockera i bezpieczeństwo](web-sessions.md#docker-access-and-security).

Pozostała część tej sekcji opisuje tryb hosta (`[web] default_mode = "host"` lub wpis ustawiony na uruchamianie na tym hoście), w którym Chromium działa na Xvnc na maszynie rustguac z następującymi warstwami zabezpieczeń:

### Zarządzana polityka Chromium

W `/etc/chromium/policies/managed/rustguac.json` instalowana jest zarządzana polityka, która ogranicza możliwości Chromium. **Ta polityka jest globalna**: dotyczy wszystkich instancji Chromium na maszynie, a nie tylko sesji rustguac. Nie należy instalować rustguac na maszynie, na której Chromium ma służyć do zwykłego przeglądania stron.

Stosowane polityki:

| Polityka | Wartość | Skutek |
|--------|-------|--------|
| `AllowFileSelectionDialogs` | `false` | Blokuje okna dialogowe otwierania/zapisywania plików (uniemożliwia przeglądanie systemu plików) |
| `PasswordManagerEnabled` | `false` | Brak propozycji zapisania haseł (profil każdej sesji jest usuwany); hasła z autouzupełniania są nadal wpisywane |
| `ImportSavedPasswords` | `false` | Blokuje interfejs importu haseł (który udostępnia przeglądarkę plików) |
| `DeveloperToolsAvailability` | `0` | DevTools/CDP dozwolone (potrzebne dla skryptów logowania). Użytkownicy nie mogą otworzyć interfejsu DevTools: `chrome://*` jest na liście URLBlocklist, a `--host-rules` trzymają każdą przeglądarkę w trybie hosta z dala od portów DevTools (zob. [Listy dozwolonych sieci](#network-allowlists-ssrf-protection)). |
| `CommandLineFlagSecurityWarningsEnabled` | `false` | Ukrywa pasek Chromium „nieobsługiwana flaga wiersza poleceń”, który `--host-rules` wyświetlałyby w przeciwnym razie w każdej sesji w trybie hosta |
| `DownloadRestrictions` | `3` | Blokuje wszystkie pobierania |
| `PrintingEnabled` | `false` | Wyłącza drukowanie |
| `EditBookmarksEnabled` | `false` | Uniemożliwia edycję zakładek |
| `BrowserSignin` | `0` | Wyłącza logowanie do przeglądarki |
| `SyncDisabled` | `true` | Wyłącza Chrome Sync |
| `ExtensionInstallBlocklist` | `["*"]` | Blokuje instalację wszystkich rozszerzeń |
| `URLBlocklist` | `file://*`, `chrome://*` itd. | Blokuje niebezpieczne schematy URL |

### Lista dozwolonych domen dla wpisu

Wpisy połączeń mogą określać listę `allowed_domains`. Gdy jest ustawiona, Chromium może łączyć się tylko z tymi domenami (oraz z localhost, z wyjątkiem portów DevTools). Wszystkie inne domeny są blokowane za pomocą flagi Chromium `--host-rules`, która uniemożliwia rozwiązywanie DNS dla niedozwolonych hostów.

Subdomeny są uwzględniane automatycznie: dodanie `example.com` dopuszcza również `*.example.com`.

**Ważne:** Pole `allowed_domains` ogranicza, z którymi domenami może łączyć się przeglądarka. Jest to coś innego niż lista dozwolonych zakresów CIDR `web_allowed_networks` po stronie serwera, która określa, z którymi hostami docelowymi rustguac połączy się przy tworzeniu sesji. Oba mechanizmy mogą działać jednocześnie:

- `web_allowed_networks`: filtr CIDR po stronie serwera stosowany w chwili tworzenia sesji (określa, z czym serwer rustguac może się łączyć)
- `allowed_domains`: ograniczenie DNS po stronie klienta stosowane w Chromium w czasie działania (określa, na jakie witryny użytkownik może przechodzić w sesji przeglądarki)

### Izolacja profili

Każda sesja webowa otrzymuje unikalny katalog profilu Chromium (ścieżka oparta na UUID w `/tmp/`). Profil jest tworzony od nowa przed uruchomieniem i usuwany po zakończeniu sesji albo po upływie `[web] idle_timeout_mins` od rozłączenia, jeśli użytkownik nie połączy się ponownie. Poświadczenia zapisane w bazie autouzupełniania istnieją tylko przez ten czas.

### Piaskownica

Chromium działa z włączoną zwykłą piaskownicą. Flaga `--no-sandbox` nie jest używana. Chromium izoluje swoje procesy renderujące we własnych przestrzeniach nazw użytkowników, PID i sieci, a do pomocnika SUID `chrome-sandbox` sięga tylko tam, gdzie nie może ich utworzyć. Jeśli nie da się uruchomić żadnego z tych mechanizmów, Chromium odmawia działania, a sesja webowa kończy się błędem wskazującym przyczynę; nigdy nie działa bez piaskownicy.

W Dockerze domyślny profil seccomp blokuje te przestrzenie nazw. Kontener należy uruchamiać z wąskim profilem dostarczanym w `contrib/docker/seccomp-chromium.json` zamiast `seccomp=unconfined`; zob. [Sesje webowe: uruchamianie w Dockerze](web-sessions.md#running-under-docker).

## Uprawnienia plików

| Ścieżka | Tryb | Właściciel |
|------|------|-------|
| Katalogi dysków | 0750 (rwxr-x---) | rustguac:rustguac |
| Plik urządzenia LUKS | 0600 (rw-------) | rustguac:rustguac |
| Pliki nagrań | 0640 (rw-r-----) | rustguac:rustguac |
| Katalog nagrań | 0750 (rwxr-x---) | rustguac:rustguac |
| Klucz prywatny TLS | 0600 (rw-------) | rustguac:rustguac |

## Ochrona przed SQL injection

Wszystkie zapytania do bazy danych używają sparametryzowanych instrukcji za pośrednictwem makra `params!` z rusqlite. W zapytaniach SQL nie stosuje się łączenia ciągów znaków.

## Ochrona przed path traversal

Dostęp do plików nagrań weryfikuje nazwy plików, aby blokować path traversal (`/`, `\`, `..`). Połączenia w Vault również weryfikują nazwy wpisów i folderów (tylko znaki alfanumeryczne, myślniki, podkreślenia i kropki; długość 1-64).

## Ochrona przed XSS

Interfejs webowy używa metod DOM API (`createElement`, `textContent`, `appendChild`) zamiast `innerHTML` dla treści dostarczanych przez użytkowników. W połączeniu z nagłówkiem CSP zapobiega to atakom cross-site scripting.

## Limity rozmiaru treści żądań

Treść żądań HTTP jest ograniczona do 64KB, aby zapobiec atakom wyczerpującym pamięć.

## Limity połączeń

Połączenie, które zostaje otwarte, a potem nic nie wysyła lub wysyła nagłówek żądania po jednym bajcie, jest zamykane po `http_header_timeout_secs` (domyślnie 30). Ten sam limit obowiązuje między żądaniami na utrzymywanym połączeniu HTTP/1.1 (keep-alive), więc bezczynne połączenie też jest zamykane po tym czasie; przeglądarki i proxy otwierają nowe, gdy go potrzebują. Połączenie HTTP/2 (przez HTTPS albo h2c z proxy) bez żadnego trwającego żądania jest zamykane po tym samym czasie; żądanie liczy się jako trwające, dopóki cała odpowiedź nie zostanie wysłana, więc długie odpytywanie (long polling) i pobieranie nie są przerywane, a połączenie niosące sesję WebSocket pozostaje otwarte. Treść żądania musi dotrzeć w całości w ciągu `http_body_timeout_secs` (domyślnie 60) od nagłówka żądania; treści mają najwyżej 256 KB, co pozwala na łącza o przepustowości do około 4 KB/s. Pobieranie (treści odpowiedzi) nie ma limitu czasu. Gdy połączenie staje się sesją WebSocket, ma już za sobą nagłówek i treść żądania i żaden z tych limitów nie obowiązuje. Przez HTTPS uzgadnianie TLS ma własny limit 10 sekund. Przed 1.17.4 żaden z nasłuchujących portów nie miał tych limitów, więc każdy, kto mógł dotrzeć do portu, mógł utrzymywać otwarte połączenia, nigdy nie kończąc nagłówka żądania, sącząc treść żądania albo zostawiając bezczynne połączenie HTTP/2, aż rustguac wyczerpał deskryptory plików i przestał przyjmować nowe.

Każde połączenie i strumień guacd każdej sesji to deskryptor pliku. Przy starcie rustguac podnosi swój miękki limit otwartych plików do limitu twardego i zapisuje wynik w logu (`Open file limit`). Pakietowa jednostka systemd i `install.sh` ustawiają `LimitNOFILE=65536`. W Dockerze limit twardy jest taki, jaki demon daje kontenerom; należy ustawić go jawnie przez `--ulimit nofile=65536:65536` (Compose: `ulimits: { nofile: 65536 }`).

Za odwrotnym proxy, które ponownie używa połączeń do serwera nadrzędnego (nginx `keepalive` w bloku `upstream`, ponowne użycie połączeń w HAProxy), czas bezczynności połączeń proxy do serwera nadrzędnego należy utrzymywać poniżej `http_header_timeout_secs`, w przeciwnym razie proxy może wysłać żądanie połączeniem, które rustguac właśnie zamknął.

## Obsługa zaufanych proxy

Gdy skonfigurowano `trusted_proxies`, rustguac odczytuje rzeczywisty adres IP klienta z nagłówka `X-Forwarded-For` dla połączeń pochodzących z zakresów CIDR zaufanych proxy. Zapewnia to poprawne działanie list dozwolonych adresów IP, ograniczania liczby żądań i dziennika audytu za reverse proxy.

Nagłówek jest odczytywany od prawej, z pominięciem adresów, które same są zaufanymi proxy. Skrajnemu lewemu wpisowi nigdy nie ufa się samemu w sobie, ponieważ proxy dopisujące do przychodzącego nagłówka przekazuje dalej wszystko, co umieścił tam klient.

```toml
trusted_proxies = ["127.0.0.1/32"]
```

## Obsługa poświadczeń

- **Poświadczenia w Vault**: wpisy połączeń są odczytywane z Vault po stronie serwera. Hasła połączeń i klucze prywatne nigdy nie są wysyłane do przeglądarki.
- **Poświadczenia tuneli SSH**: hasła i klucze prywatne hostów pośrednich są przechowywane w Vault razem z wpisem połączeń. Są odczytywane po stronie serwera podczas zestawiania łańcucha tuneli i nigdy nie są wysyłane do przeglądarki. W przypadku połączeń ad hoc poświadczenia hostów pośrednich są podawane w żądaniu i istnieją tylko w pamięci podczas zestawiania tunelu.
- **Klucze API**: przechowywany jest tylko skrót SHA-256. Klucz w postaci jawnej jest pokazywany raz, przy tworzeniu, i nie można go później odczytać.
- **Tokeny API użytkowników**: przechowywane jako skróty SHA-256, tak samo jak klucze API administratora. Prefiks `rgu_` umożliwia skanowanie sekretów. Postać jawna jest pokazywana tylko raz, przy tworzeniu.
- **Sekret klienta OIDC**: można go podać w zmiennej środowiskowej `OIDC_CLIENT_SECRET` zamiast w pliku konfiguracyjnym.
- **Klucz szyfrowania LUKS**: przechowywany w Vault, przekazywany do cryptsetup przez stdin (nigdy w wierszu poleceń ani na dysku).
- **Efemeryczne klucze SSH**: klucz prywatny istnieje tylko w pamięci podczas handshake z guacd. Nigdy nie jest zapisywany na dysku ani zwracany przez API.
