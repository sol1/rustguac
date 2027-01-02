---
source_sha256: 751b48f5948c9e6e5eae9193e700701d91a40c893271c7497c79d45b2bc80c02
---

# Dokumentacja API

Wszystkie endpointy API znajdują się pod `/api/`. Uwierzytelnianie odbywa się przez nagłówek `Authorization: Bearer <api-key>`, nagłówek `X-API-Key: <key>` lub ciasteczko sesji OIDC.

## Stan serwera

### `GET /api/health`

Nie wymaga uwierzytelnienia. Zwraca 200 OK, gdy serwer działa.

## Szybkie połączenie

### `GET /api/connect`

Endpoint szybkiego połączenia dla zewnętrznych integracji (np. NetBox Custom Links). Tworzy sesję i przekierowuje na stronę klienta. Jeśli użytkownik nie jest uwierzytelniony, a OIDC jest skonfigurowane, następuje przekierowanie do logowania SSO i powrót po uwierzytelnieniu.

**Tryb ad hoc** (poweruser i wyżej):

    /api/connect?hostname=10.0.1.50&protocol=ssh

**Tryb połączeń** (operator i wyżej):

    /api/connect?scope=shared&folder=production&entry=web-server-01

| Parametr | Typ | Opis |
|-----------|------|-------------|
| `protocol` | string | Tryb ad hoc: `ssh`, `rdp`, `vnc` lub `web` (domyślnie: ssh). Tryb połączeń: który z [protokołów](#multi-protocol-entries) wpisu otworzyć, według nazwy (a w razie jej braku według typu); domyślnie protokół podstawowy |
| `hostname` | string | Nazwa hosta lub adres IP celu |
| `port` | integer | Port docelowy (bez podania używany jest domyślny port protokołu) |
| `username` | string | Nazwa użytkownika (opcjonalnie) |
| `url` | string | Docelowy URL (sesje webowe) |
| `scope` | string | Zakres połączeń: `shared` lub `instance` |
| `folder` | string | Nazwa folderu połączeń |
| `entry` | string | Nazwa wpisu połączeń |
| `width` | integer | Szerokość ekranu w pikselach |
| `height` | integer | Wysokość ekranu w pikselach |
| `dpi` | integer | DPI ekranu |
| `timezone` | string | Strefa czasowa IANA przeglądarki, np. `Europe/Berlin` (opcjonalnie, zob. [strefa czasowa](#time-zone)) |

Gdy podano wszystkie trzy parametry `scope`, `folder` i `entry`, endpoint łączy się przez połączenia (dane logowania z Vault). W przeciwnym razie tworzy sesję ad hoc. W trybie ad hoc w URL-u nie są przekazywane żadne dane logowania: jeśli cel wymaga uwierzytelnienia, użytkownik zobaczy okno logowania guacd.

W trybie połączeń `&protocol=ssh` otwiera protokół SSH wpisu; linki bez tego parametru otwierają protokół podstawowy, więc linki utworzone przed wprowadzeniem wpisów wieloprotokołowych nadal działają. Na protokół, którego użytkownik nie może używać, odpowiedź jest taka sama jak na protokół nieistniejący (`404`).

Jeśli wpis połączeń ma `prompt_credentials: true` albo nie ma zapisanego hasła ani klucza i nie jest ustawiony na `no_password`, endpoint zwraca formularz danych logowania osadzony w stronie, zamiast od razu tworzyć sesję. Użytkownik wpisuje dane logowania, które są wysyłane metodą POST do endpointu połączenia i używane tylko dla tej sesji (nigdy nie są zapisywane). Wpis bez własnego sekretu, objęty [domyślnymi danymi logowania folderu](credential-variables.md#folder-default-credentials), łączy się z ich użyciem, dokładnie tak samo jak ze strony Połączenia.

Zob. [Integracja z NetBox](netbox.md), aby dowiedzieć się, jak używać tego z NetBox Custom Links.

## Sesje

### `POST /api/sessions`

Tworzy nową sesję. Wymaga roli **poweruser** lub wyższej.

**Sesja SSH (hasło):**

```json
{
  "session_type": "ssh",
  "hostname": "10.0.0.1",
  "port": 22,
  "username": "root",
  "password": "secret"
}
```

**Sesja SSH (tymczasowa para kluczy):**

```json
{
  "session_type": "ssh",
  "hostname": "10.0.0.1",
  "username": "root",
  "generate_keypair": true
}
```

Odpowiedź zawiera klucz publiczny w polu `banner_text`. Połączenie SSH jest odraczane do chwili, gdy użytkownik kliknie „Kontynuuj” na stronie z banerem.

**Sesja SSH (klucz prywatny):**

```json
{
  "session_type": "ssh",
  "hostname": "10.0.0.1",
  "username": "root",
  "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n..."
}
```

**Sesja RDP:**

```json
{
  "session_type": "rdp",
  "hostname": "10.0.0.1",
  "port": 3389,
  "username": "Administrator",
  "password": "secret",
  "ignore_cert": true,
  "domain": "EXAMPLE"
}
```

**Sesja RDP przez RD Gateway:**

```json
{
  "session_type": "rdp",
  "hostname": "workstation.internal",
  "port": 3389,
  "gateway_hostname": "gateway.example.com",
  "gateway_port": 443,
  "gateway_username": "alice",
  "gateway_password": "gateway-secret",
  "gateway_domain": "EXAMPLE",
  "load_balance_info": "tsv://MS Terminal Services Plugin.1.Terminal"
}
```

`gateway_port` ma domyślnie wartość 443. Gdy skonfigurowano bramę, cel RDP jest rozwiązywany po stronie bramy, więc rustguac nie rozwiązuje wewnętrznego celu ani nie sprawdza go względem swojej lokalnej listy dozwolonych adresów RDP. Sama brama musi przy każdej sesji rozwiązywać się na adres mieszczący się w `rdp_allowed_networks`. Sesje ad hoc objęte ograniczeniami przypinają połączenie z bramą do adresu IP, który przeszedł kontrolę; FreeRDP sprawdza wtedy certyfikat bramy względem tego adresu IP, więc weryfikacja nazwy w certyfikacie może się nie powieść, o ile nie włączono `ignore_cert`. Zapisane wpisy i sesje administratorów zachowują nazwę hosta bramy na potrzeby weryfikacji certyfikatu. RD Gateway nie można obecnie łączyć z hostami pośredniczącymi SSH (jump hosts).

Bez bramy i hostów pośredniczących to samo dotyczy samego celu RDP i SPICE: sesje ad hoc od użytkowników niebędących administratorami łączą się z adresem IP, który przeszedł kontrolę listy dozwolonych adresów, więc certyfikat wystawiony na nazwę wymaga `ignore_cert` (lub, dla SPICE, `spice_cert_subject`), a `auth_pkg` `kerberos` jest odrzucane dla celu podanego nazwą. Zapisane wpisy i sesje administratorów zachowują nazwę, gdy każdy adres, na który się ona rozwiązuje, jest dozwolony. Zob. [Listy dozwolonych sieci](security.md#network-allowlists-ssrf-protection).

**Sesja RDP z Kerberos NLA:**

```json
{
  "session_type": "rdp",
  "hostname": "fileserver.corp.example.com",
  "port": 3389,
  "username": "jdoe@CORP.EXAMPLE.COM",
  "password": "secret",
  "domain": "CORP.EXAMPLE.COM",
  "security": "nla",
  "auth_pkg": "kerberos",
  "kdc_url": "https://dc.corp.example.com/KdcProxy"
}
```

**Sesja VNC:**

```json
{
  "session_type": "vnc",
  "hostname": "10.0.0.1",
  "port": 5900,
  "password": "vnc-secret"
}
```

**Sesja przeglądarki internetowej:**

```json
{
  "session_type": "web",
  "url": "https://example.com"
}
```

**Sesja webowa z autouzupełnianiem i ograniczeniem domen:**

```json
{
  "session_type": "web",
  "url": "https://app.example.com",
  "username": "demo-user",
  "password": "demo-pass",
  "autofill": "[{\"url\":\"https://app.example.com\",\"username\":\"$USERNAME\",\"password\":\"$PASSWORD\"}]",
  "allowed_domains": ["app.example.com"],
  "disable_copy": true
}
```

Pole `autofill` to ciąg JSON zawierający tablicę obiektów z polami `url`, `username` i `password`. W miejsce symboli zastępczych `$USERNAME` i `$PASSWORD` podstawiane są dane logowania sesji. Wiele pozycji obsługuje łańcuchy przekierowań SSO, w których dane logowania są potrzebne w różnych domenach.

**Sesja z wieloetapowym tunelem SSH (dowolny typ):**

```json
{
  "session_type": "rdp",
  "hostname": "10.10.10.1",
  "port": 3389,
  "username": "Administrator",
  "password": "secret",
  "jump_hosts": [
    {
      "hostname": "bastion.example.com",
      "port": 22,
      "username": "jump-user",
      "password": "jump-pass"
    },
    {
      "hostname": "internal-gw.example.internal",
      "port": 22,
      "username": "gw-user",
      "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n..."
    }
  ]
}
```

**Sesja webowa z tunelem SSH:**

```json
{
  "session_type": "web",
  "url": "https://internal-app.example.internal:8443/dashboard",
  "jump_hosts": [
    {
      "hostname": "bastion.example.com",
      "port": 22,
      "username": "jump-user",
      "password": "jump-pass"
    }
  ]
}
```

W sesjach webowych tunel przekierowuje ruch na host i port z URL-a (wyznaczany ze schematu: 80 dla HTTP, 443 dla HTTPS albo port podany jawnie w URL-u). Dla Chromium URL jest przepisywany na `{scheme}://127.0.0.2:{tunnel_port}{path}`. Cele HTTPS będą wyświetlać ostrzeżenia o certyfikacie, ponieważ zmienia się nazwa hosta.

Tablica `jump_hosts` definiuje uporządkowany łańcuch przeskoków przez bastiony SSH. Każdy przeskok łączy się przez tunel poprzedniego. Ostatni przeskok przekierowuje ruch do celu sesji. Hosty pośredniczące są obsługiwane dla wszystkich typów sesji.

**Starsze pola pojedynczego hosta pośredniczącego** (`jump_host`, `jump_port`, `jump_username`, `jump_password`, `jump_private_key`) są nadal akceptowane dla zgodności wstecznej, ale gdy podano oba warianty, pierwszeństwo ma `jump_hosts`.

**Wszystkie pola sesji:**

| Pole | Typ | Używane przez | Opis |
|-------|------|---------|-------------|
| `session_type` | string | Wszystkie | `ssh`, `rdp`, `vnc`, `spice`, `proxmox`, `web` lub `vdi` (wymagane) |
| `hostname` | string | SSH, RDP, VNC | Nazwa hosta lub adres IP celu |
| `port` | integer | SSH, RDP, VNC | Port docelowy (domyślnie: SSH=22, RDP=3389, VNC=5900) |
| `username` | string | SSH, RDP, VNC | Nazwa użytkownika do uwierzytelnienia (VNC: tylko dla serwerów z uwierzytelnianiem nazwą użytkownika, np. VeNCrypt, RealVNC, macOS) |
| `password` | string | SSH, RDP, VNC | Hasło (VNC używa go jako hasła VNC) |
| `private_key` | string | SSH | Klucz prywatny OpenSSH w formacie PEM |
| `generate_keypair` | boolean | SSH | Generuje tymczasową parę kluczy Ed25519 |
| `url` | string | Web | Docelowy URL sesji przeglądarki |
| `domain` | string | RDP | Domena Windows |
| `gateway_hostname` | string | RDP | Host RD Gateway |
| `gateway_port` | integer | RDP | Port RD Gateway (domyślnie 443) |
| `gateway_username` | string | RDP | Nazwa użytkownika RD Gateway |
| `gateway_password` | string | RDP | Hasło RD Gateway |
| `gateway_domain` | string | RDP | Domena RD Gateway |
| `load_balance_info` | string | RDP | Ciasteczko równoważenia obciążenia RDS Connection Broker |
| `security` | string | RDP | `tls`, `nla` lub `rdp` |
| `server_layout` | string | RDP | Układ klawiatury, nazwa mapy klawiszy guacd, np. `de-ch-qwertz` (zob. [układ klawiatury](overview.md#keyboard-layout)). Domyślnie: układ guacd, angielski (USA) |
| `ignore_cert` | boolean | RDP | Ignoruje błędy certyfikatu TLS |
| `rdp_console` | boolean | RDP | Łączy z sesją konsoli (administracyjną), jak `mstsc /admin`. Pomija też równoważenie obciążenia RD Connection Broker |
| `rdp_resize_method` | string | RDP | Co robi zmiana rozmiaru okna przeglądarki: `display-update` (domyślnie) zmienia rozmiar w miejscu, `reconnect` łączy ponownie w nowym rozmiarze, `none` zachowuje rozmiar zdalny (dla serwerów takich jak GNOME Remote Desktop, które kończą sesję przy zmianie rozmiaru) |
| `auth_pkg` | string | RDP | Pakiet uwierzytelniania NLA: `kerberos`, `ntlm` lub pusty (negocjacja) |
| `kdc_url` | string | RDP | URL Kerberos KDC lub KDC Proxy. Ignorowane w sesjach ad hoc od użytkowników niebędących administratorami |
| `kerberos_cache` | string | RDP | Ścieżka do pamięci podręcznej poświadczeń Kerberos (zaawansowane) |
| `color_depth` | integer | RDP | Głębia kolorów w bitach (8, 16, 24, 32) |
| `vnc_resize` | boolean | VNC | Prosi serwer VNC o dopasowanie rozmiaru ekranu do okna przeglądarki (domyślnie `false`: ekran jest skalowany do okna). Tylko dla serwerów z własnym ekranem wirtualnym (TigerVNC, Xvnc); fizyczna konsola, jak UltraVNC, RealVNC czy x11vnc, nie może zmienić rozmiaru, a sesja po takiej prośbie się zawiesza. |
| `vnc_network` | string | VNC | Ustawienie wstępne sieci dla łącza między serwerem VNC a rustguac: `auto` (domyślnie), `lan`, `wan` lub `slow`. Zob. [Ustawienia wstępne sieci VNC](overview.md#vnc-network-presets). |
| `enable_drive` | boolean | RDP, SSH | Włącza przesyłanie plików / przekierowanie dysku |
| `enable_printing` | boolean | RDP | Żąda przekierowania drukarki. Administrator musi włączyć `rdp.allow_printing`; w przeciwnym razie żądanie jest ignorowane. Wydruki PDF są domyślnie pobierane; ustawienie `rdp.printing_method = "trigger_print"` otwiera lokalne okno drukowania przeglądarki bez wyświetlania pliku PDF. Korzysta to z osobnego urządzenia RDP i nie wymaga przesyłania plików przez dysk. |
| `printer_name` | string | RDP | Nazwa wyświetlana dla przekierowanej drukarki (używana tylko, gdy `enable_printing` ma wartość true) |
| `disable_copy` | boolean | Wszystkie | Wyłącza kopiowanie ze schowka (serwer → klient) |
| `disable_paste` | boolean | Wszystkie | Wyłącza wklejanie do schowka (klient → serwer) |
| `autofill` | string | Web | Tablica JSON z danymi logowania do autouzupełniania (zob. niżej) |
| `allowed_domains` | array | Web | Lista dozwolonych domen: przeglądarka może łączyć się tylko z tymi domenami. Wyłącznie nazwy hostów (opcjonalnie `*.name`) lub adresy IPv4; cokolwiek innego jest odrzucane (zob. [Lista dozwolonych domen](web-sessions.md#configuring-allowed-domains)) |
| `login_script` | string | Web | Nazwa pliku skryptu logowania (względem `login_scripts_dir`) |
| `jump_hosts` | array | Wszystkie | Łańcuch wieloetapowego tunelu SSH (zob. niżej) |
| `width` | integer | Wszystkie | Szerokość ekranu w pikselach |
| `height` | integer | Wszystkie | Wysokość ekranu w pikselach |
| `dpi` | integer | Wszystkie | DPI ekranu |
| `timezone` | string | RDP, SSH | Strefa czasowa IANA przeglądarki, np. `Europe/Berlin` (zob. [strefa czasowa](#time-zone)) |
| `banner` | string | Wszystkie | Komunikat banera wyświetlany przed rozpoczęciem sesji |
| `ssh_font_size` | integer | SSH | Rozmiar czcionki terminala w punktach (domyślnie 12, od 6 do 72) |
| `ssh_color_scheme` | string | SSH | Kolory terminala: `gray-black` (domyślnie), `white-black`, `green-black` lub `black-white` (tekst na tle) |
| `ssh_command` | string | SSH | Polecenie uruchamiane zamiast powłoki logowania, na przykład klient bazy danych (`psql -h db.internal -U alice appdb`). Sesja kończy się, gdy polecenie się zakończy. Jedna linia, najwyżej 4096 bajtów |
| `wol_send_packet` | boolean | SSH, RDP, VNC | Wysyła pakiet Wake-on-LAN (magic packet) przed połączeniem |
| `wol_mac_addr` | string | SSH, RDP, VNC | Adres MAC do wybudzenia (wymagany z `wol_send_packet`) |
| `wol_broadcast_addr` | string | SSH, RDP, VNC | Adres rozgłoszeniowy pakietu (domyślnie w guacd `255.255.255.255`) |
| `wol_udp_port` | integer | SSH, RDP, VNC | Port UDP pakietu (domyślnie w guacd 9) |
| `wol_wait_time` | integer | SSH, RDP, VNC | Liczba sekund oczekiwania na uruchomienie hosta przed połączeniem (najwyżej 600) |
| `owner` | string | Wszystkie | Tworzy sesję w imieniu tego użytkownika (jego adres e-mail logowania). Tylko dla wywołujących z uprawnieniami administratora, zob. [Tworzenie sesji dla innej osoby](#creating-a-session-for-someone-else) |

`POST /api/sessions` przyjmuje wyłącznie dosłowne wartości: nie rozwiązuje [zmiennych danych logowania](credential-variables.md). Aby połączyć się z ich użyciem, należy skorzystać z [`POST /api/addressbook/adhoc/connect`](#post-apiaddressbookadhocconnect).

**Sesje tworzone przez użytkowników niebędących administratorami.** Żądanie od użytkownika z rolą poweruser podlega surowszym zasadom niż wpis połączenia czy administrator; te same zasady dotyczą trybu ad hoc `GET /api/connect` oraz `POST /api/addressbook/adhoc/connect`:

- Każdy cel jest sprawdzany względem list dozwolonych sieci, w tym pierwszy host pośredniczący oraz API Proxmox VE i proxy SPICE (zob. [Listy dozwolonych sieci](security.md#network-allowlists-ssrf-protection)).
- Pola, które może ustawiać tylko wpis połączenia, są ignorowane: `address_book_entry`, `address_book_folder`, `entry_display_name`, `max_recordings`, `record_typescript`, `container_username`, `container_password`, `kerberos_cache`, `allow_sharing` oraz pola Wake-on-LAN (`wol_*`). Sesja VDI zawsze używa własnego kontenera wywołującego.
- `enable_recording` może włączyć nagrywanie, ale nie może go wyłączyć, gdy nagrywanie jest włączone dla całej witryny.
- `enable_drive` może wyłączyć dysk, ale nie może go włączyć, gdy `[drive]` pozostawia go wyłączonym.
- `container_cpu_limit`, `container_memory_limit` i `container_idle_timeout_mins` powyżej wartości domyślnych z `[vdi]` (`default_cpu_limit`, `default_memory_limit`, `idle_timeout_mins`) są zastępowane tymi wartościami domyślnymi. Wartość domyślna 0 oznacza brak limitu i niczego nie ogranicza.

Żądania od administratorów, w tym z administracyjnym kluczem API, są używane tak, jak zostały wysłane.

**Pola SPICE** (`session_type: spice`, bezpośrednie połączenie z serwerem SPICE):

| Pole | Typ | Opis |
|-------|------|-------------|
| `hostname` | string | Nazwa hosta lub adres IP serwera SPICE (wymagane) |
| `port` | integer | Port SPICE (domyślnie 5900) |
| `password` | string | Hasło / bilet SPICE |
| `spice_tls` | boolean | Łączy przez TLS |
| `spice_tls_port` | integer | Port TLS, gdy różni się od `port` (domyślnie `port`) |
| `spice_ca_cert` | string | Certyfikat CA w formacie PEM do weryfikacji TLS |
| `spice_cert_subject` | string | Oczekiwany podmiot (subject) certyfikatu TLS |
| `spice_proxy` | string | URL proxy SPICE, np. `http://host:3128`. Ignorowane w sesjach ad hoc od użytkowników niebędących administratorami |
| `ignore_cert` | boolean | Akceptuje dowolny certyfikat TLS (niebezpieczne) |
| `color_depth` | integer | Głębia kolorów w bitach |

**Pola konsoli Proxmox VE** (`session_type: proxmox`, SPICE pośredniczone przez API PVE):

| Pole | Typ | Opis |
|-------|------|-------------|
| `proxmox_url` | string | Bazowy URL API PVE ze schematem i portem, np. `https://pve.example.com:8006` (wymagane). Tylko schemat, host i port; ścieżka, zapytanie lub nazwa użytkownika są odrzucane |
| `proxmox_vmid` | integer | Identyfikator maszyny wirtualnej, której konsolę należy otworzyć (wymagane) |
| `proxmox_node` | string | Węzeł klastra, na którym działa maszyna wirtualna. Opcjonalne: pozostawione puste jest ustalane automatycznie na podstawie identyfikatora VM (przez `/cluster/resources`) |
| `proxmox_token_id` | string | Identyfikator tokenu API w formacie `user@realm!tokenname` |
| `proxmox_token_secret` | string | Sekret tokenu API (część będąca UUID) |
| `proxmox_verify_tls` | boolean | Weryfikuje certyfikat TLS PVE / proxy SPICE (domyślnie true). Samopodpisanemu klastrowi należy zaufać przez `[proxmox] ca_file` lub `tls_fingerprints` w `config.toml`, zamiast ustawiać tu false; zob. [Weryfikacja TLS dla Proxmox](spice-and-proxmox.md#tls-verification-for-proxmox) |

Token potrzebuje uprawnienia `VM.Console` (oraz `VM.Audit` do automatycznego wykrywania węzła) na docelowej maszynie wirtualnej. Przy połączeniu rustguac wywołuje API PVE `spiceproxy`, aby pobrać jednorazowy bilet SPICE, więc poza tokenem nie jest przechowywane nic wrażliwego. Przebieg połączenia, opcje TLS i rozwiązywanie problemów opisano w [Sesje SPICE i Proxmox VE](spice-and-proxmox.md).

**Pola obiektu hosta pośredniczącego:**

| Pole | Typ | Wymagane | Opis |
|-------|------|----------|-------------|
| `hostname` | string | Tak | Nazwa hosta bastionu SSH |
| `port` | integer | Nie | Port SSH (domyślnie: 22) |
| `username` | string | Tak | Nazwa użytkownika SSH |
| `password` | string | Nie | Hasło SSH |
| `private_key` | string | Nie | Klucz prywatny OpenSSH w formacie PEM |

**Odpowiedź:**

```json
{
  "session_id": "550e8400-e29b-41d4-a716-446655440000",
  "status": "pending",
  "client_url": "/client/550e8400-e29b-41d4-a716-446655440000",
  "ws_url": "/ws/550e8400-e29b-41d4-a716-446655440000",
  "share_url": "/client/550e8400-e29b-41d4-a716-446655440000?token=abc123",
  "share_url_readonly": "/client/550e8400-e29b-41d4-a716-446655440000?token=def456"
}
```

- `client_url` otwiera sesję we wbudowanym kliencie (zob. [Łączenie z sesją](#connecting-to-a-session)).
- `ws_url` to surowy endpoint WebSocket dla własnego klienta.
- `share_url` występuje tylko wtedy, gdy udostępnianie jest dozwolone; jego `token` pozwala drugiemu widzowi **dołączyć** do aktywnej sesji ze sterowaniem klawiaturą, myszą i schowkiem (nie jest to dostęp właściciela).
- `share_url_readonly` występuje zawsze wtedy, gdy występuje `share_url`. Dołącza do tej samej sesji tylko do oglądania: guacd ignoruje wejście z klawiatury, myszy i schowka tego uczestnika. Jest to osobny token, więc odbiorca nie może zamienić go w link ze sterowaniem.
- Oba adresy udostępniania są pokazywane tylko twórcy sesji i użytkownikom, którzy mogą sterować sesjami innych (`sessions.shadow`, które mają administratorzy). Samo `sessions.view_all` wyświetla sesję bez nich.

### Tworzenie sesji dla innej osoby

Backend, który tworzy sesje za pomocą klucza API, a następnie otwiera je w przeglądarce użytkownika (w której użytkownik jest zalogowany przez OIDC), musi wskazać tego użytkownika jako `owner` sesji:

```json
{
  "session_type": "ssh",
  "hostname": "10.0.0.5",
  "owner": "engineer@example.com"
}
```

- Sesja jest zapisywana jako utworzona przez `owner`, więc historia sesji i raporty wskazują osobę, a nie klucz API.
- Tylko `owner` może nawiązać pierwsze połączenie z sesją (zob. [Właściciel a dołączanie](#owner-vs-join)). Dopasowanie odbywa się według adresu e-mail logowania, bez rozróżniania wielkości liter.
- `owner` wymaga uprawnienia `admin.users` (ma je administracyjny klucz API bez roli). Każdy inny otrzymuje `403`.
- Gdy `owner` wskazuje istniejącego użytkownika (dopasowanego bez rozróżniania wielkości liter; sesja zapisuje jego adres e-mail w postaci przechowywanej), ten użytkownik musi być włączony i nie może mieć uprawnienia, którego nie ma wywołujący, w przeciwnym razie odpowiedzią jest `403` (`owner is disabled`, `that user holds permissions you don't`): sesja należy do niego, łącznie z jego pulpitem VDI i katalogiem domowym. Administracyjny klucz API bez roli ma wszystkie uprawnienia. Użytkownik, który jeszcze się nie zalogował, nie ma żadnych uprawnień, więc dla niego akceptowany jest dowolny adres e-mail. Nazwa pasująca do administracyjnego klucza API daje `403` (`owner names an admin API key`). Tak samo adres e-mail [usuniętego użytkownika](roles-and-access-control.md#deleting-users), z którym nikt nie został ponownie utworzony (`owner is a deleted user`): jego katalog domowy VDI jest nadal powiązany z tym adresem. `owner` nie może kończyć się na `#r` i cyfry (`400`), bo tak oznaczany jest pulpit ponownie utworzonego użytkownika.
- Bez `owner` sesja należy do wywołującego, tak jak dotychczas.

### `GET /api/sessions`

Wyświetla listę wszystkich sesji. Wymaga roli **operator** lub wyższej.

### `GET /api/sessions/:id`

Zwraca szczegóły sesji. Wymaga roli **operator** lub wyższej.

### `DELETE /api/sessions/:id`

Kończy sesję. Wymaga roli **operator** lub wyższej. Użytkownicy niebędący administratorami mogą usuwać tylko własne sesje.

### `POST /api/sessions/:id/shadow`

Wystawia krótkotrwały token, który pozwala administratorowi dołączyć do **aktywnej** sesji innego użytkownika. Wymaga roli **admin**. Treść żądania jest opcjonalna:

```json
{ "read_only": true }
```

`read_only` ma domyślnie wartość `false` (sterowanie klawiaturą i myszą). Przy `true` administrator ogląda sesję bez możliwości pisania i klikania.

```json
{
  "url": "/client/550e8400-e29b-41d4-a716-446655440000?token=...",
  "expires_at": "2026-10-01T04:10:00+00:00",
  "ttl_seconds": 600,
  "read_only": true
}
```

Token jest ważny przez 10 minut, a każde jego użycie jest zapisywane w dzienniku audytu. Dla sesji, z którą właściciel jeszcze się nie połączył, zwracany jest kod `409`: właściciel musi połączyć się pierwszy.

### `GET /api/sessions/:id/banner`

Zwraca tekst banera sesji. Uwierzytelnia za pomocą tokenu udostępniania (nie danych logowania). Używane do wyświetlania banera z tymczasową parą kluczy.

## Łączenie z sesją

Utworzenie sesji (`POST /api/sessions`) jedynie otwiera połączenie z celem; **niczego** nie wyświetla. Następnie przeglądarka podłącza się przez WebSocket, aby strumieniować sesję. Zrozumienie dwóch ról połączenia pozwala uniknąć najczęstszego błędu przy integracji.

### Właściciel a dołączanie

- **Pierwsze** połączenie z nowo utworzoną sesją to połączenie **właściciela**. Wymaga uwierzytelnionej tożsamości z rolą **operator** lub wyższą, będącej twórcą sesji: wywołującego, który ją utworzył, albo użytkownika `owner`, dla którego została utworzona. Żaden inny użytkownik nie może go nawiązać, łącznie z administratorami.
- **Token udostępniania** (`share_url` lub `share_url_readonly`) albo administracyjny **token shadow** pozwala innemu widzowi jedynie **dołączyć** do sesji, która jest już aktywna. Nie jest tożsamością i nie może otworzyć połączenia właściciela.

Jeśli połączenie właściciela nie jest uwierzytelnione albo jest uwierzytelnione jako ktoś inny niż twórca, rustguac odrzuca WebSocket z kodem `403`, żadna przeglądarka się nie podłącza, a guacd w końcu zgłasza `User is not responding` (jego limit czasu dla sesji, do której klient nigdy nie dotarł, około 15 sekund od utworzenia). Komunikat `User is not responding` oznacza, że przeglądarka nie połączyła się jako uwierzytelniony właściciel sesji. Backend, który tworzy sesje za pomocą klucza API dla użytkownika łączącego się potem własnym loginem, musi ustawić `owner` (zob. [Tworzenie sesji dla innej osoby](#creating-a-session-for-someone-else)).

### Uwierzytelnianie połączenia właściciela

Wbudowany klient (`client_url`) uwierzytelnia WebSocket właściciela na jeden z trzech sposobów:

1. **Ciasteczko sesji OIDC**: użytkownik jest zalogowany do rustguac w tej przeglądarce. Wystarczy otworzyć `client_url`, a ciasteczko uwierzytelni połączenie.
2. **`sessionStorage.rustguac_api_key`**: klient przed połączeniem wymienia klucz na jednorazowy bilet.
3. **Bilet ws-ticket w URL-u**: `client_url?ticket=<ticket>`. Używany w integracjach bez interfejsu (poniżej).

### `POST /api/ws-ticket`

Wymienia klucz API lub sesję OIDC na **jednorazowy, krótkotrwały** bilet WebSocket. Wymaga uwierzytelnionej tożsamości z rolą **operator** lub wyższą.

```
POST /api/ws-ticket
Authorization: Bearer <api-key>
```

```json
{ "ticket": "wst_1a2b3c..." }
```

Bilet jest ważny przez 30 sekund, można go użyć raz i dziedziczy rolę wywołującego. Należy go podać w WebSocket jako `/ws/{id}?ticket=<ticket>` albo we wbudowanym kliencie jako `/client/{id}?ticket=<ticket>` (żądanie GET strony go nie zużywa; zużywa go WebSocket).

### Integracja API bez interfejsu

Gdy przeglądarka nie ma własnego logowania do rustguac (brak ciasteczka OIDC), backend dysponujący kluczem API może mimo to przekazać gotową do otwarcia sesję, nie ujawniając tego klucza przeglądarce:

1. `POST /api/sessions` (klucz API jako Bearer), aby utworzyć sesję.
2. `POST /api/ws-ticket` (klucz API jako Bearer), aby wystawić bilet. Bilet niesie tożsamość klucza API, który jest twórcą sesji, więc połączenie właściciela zostaje przyjęte. W tym przebiegu nie należy ustawiać `owner`: bilet należałby wtedy do kogoś innego niż właściciel i zostałby odrzucony.
3. Skierować przeglądarkę na `client_url?ticket=<ticket>` (tj. `/client/{id}?ticket=wst_...`).

Jednorazowy, 30-sekundowy bilet można bezpiecznie umieścić w URL-u; trwały klucz API nigdy nie opuszcza backendu. Ponieważ guacd porzuca sesję, do której klient nie podłączył się w ciągu ok. 15 sekund, bilet należy wystawić, a przeglądarkę otworzyć niezwłocznie po utworzeniu sesji (przy przeładowaniu trzeba wystawić nowy bilet).

### Własne klienty

Aby zbudować własnego klienta, należy otworzyć WebSocket pod `ws_url` z podprotokołem `guacamole` i parametrem zapytania `?ticket=<ticket>`, a następnie komunikować się za pomocą [protokołu Guacamole](https://guacamole.apache.org/doc/gug/guacamole-protocol.html). Jest to ten sam endpoint, którego używa wbudowany klient.

## Nagrania

### `GET /api/recordings`

Wyświetla listę nagrań, które wywołujący może zobaczyć. Wymaga `recordings.view` (poweruser i wyżej). Nagranie jest widoczne dla użytkownika, który otworzył jego sesję (tożsamość `owner` w pliku towarzyszącym `.meta`; nagranie sprzed wersji 1.17.4 ma tylko `user` i nie jest widoczne dla użytkownika utworzonego ponownie z adresem e-mail usuniętego użytkownika), oraz dla wywołujących z `sessions.view_all` (administratorzy), którzy widzą wszystkie nagrania. Nagranie utworzone dla osoby dołączającej przez link udostępniania lub token shadow (`<session id>.<n>.guac`) należy, tak jak nagranie główne, do właściciela sesji i ma pole `joiner` wskazujące, kto dołączył; zob. [Bezpieczeństwo: sesje współdzielone](security.md#shared-sessions). Gdy na serwerze dostępna jest konwersja do MP4, każde nagranie ma pole `mp4` ze stanem swojego pliku MP4 (zob. niżej); bez niej pole jest pomijane.

### `GET /api/recordings/:name`

Udostępnia plik nagrania do odtworzenia. Dostęp taki sam jak dla listy: nagranie, którego wywołujący nie może zobaczyć, daje `404`, tak samo jak nagranie, które nie istnieje. Nazwa pliku jest sprawdzana pod kątem przechodzenia po ścieżkach (path traversal).

### `POST /api/recordings/:name/mp4`

Uruchamia konwersję nagrania do MP4 za pomocą guacenc (zob. [Pobieranie MP4](configuration.md#mp4-downloads)). Ten sam dostęp co przy pobieraniu nagrania. Odpowiedzi: `202` `{"state":"running"}` w trakcie konwersji (ponowne żądanie w tym czasie niczego nie zmienia); `200` `{"state":"ready","size_bytes":...}`, gdy przekonwertowana kopia już istnieje; `409`, dopóki sesja nagrania nadal trwa; `404` dla nieznanego nagrania; `503`, gdy konwersja nie jest dostępna na tym serwerze.

### `GET /api/recordings/:name/mp4/status`

Stan pliku MP4 nagrania: `{"state": "none" | "running" | "ready" | "failed" | "unavailable"}`, z `size_bytes`, gdy jest gotowy, i `error`, gdy konwersja się nie powiodła. Nieudana konwersja jest ponawiana przy następnym `POST`.

### `GET /api/recordings/:name/mp4`

Pobiera przekonwertowany plik MP4 (`video/mp4`, zapisywany jako `<recording>.mp4`). Do czasu, aż będzie gotowy, zwraca `404`.

### `DELETE /api/recordings/:name`

Usuwa plik nagrania. Wymaga roli **admin**.

## Użytkownicy (tylko administrator)

### `GET /api/users`

Wyświetla listę wszystkich użytkowników OIDC. Pole `groups` każdego użytkownika to lista grup OIDC z jego ostatniego logowania, dokładnie w takiej postaci, w jakiej przesłał je dostawca; `oidc_groups` to ta sama lista połączona przecinkami, zachowana dla starszych skryptów (niejednoznaczna, gdy nazwa grupy zawiera przecinek, jak w przypadku DN z LDAP). `role` to własna rola użytkownika, obowiązująca tylko wtedy, gdy żadna z jego grup nie ma mapowania; rola z mapowania nigdy nie jest tam zapisywana. `GET /api/users/{email}/access` pokazuje obowiązujące role.

### `POST /api/users`

Dodaje użytkownika przed jego pierwszym logowaniem przez OIDC; tylko w ten sposób można uzyskać dostęp przy `[oidc] auto_create_users = false`.

```json
{ "email": "jsmith@example.com", "role": "operator", "name": "J Smith" }
```

`role` to nazwa dowolnej istniejącej roli, wbudowanej (`admin`, `poweruser`, `operator`, `viewer`) lub [niestandardowej](roles-and-access-control.md#custom-roles); `name` jest opcjonalne i przy logowaniu zastępowane nazwą od dostawcy. Adres e-mail musi zawierać `@`, mieć najwyżej 254 znaki, nie zawierać spacji ani znaków sterujących i nie kończyć się na `#r` i cyfry; nazwa najwyżej 200 znaków. Odpowiedzi: `201` z danymi użytkownika; `400` dla nieprawidłowego adresu e-mail, nazwy lub roli (`unknown role`, jeśli żadna rola nie ma takiej nazwy); `403`, jeśli rola nadaje uprawnienia, których wywołujący nie ma; `409`, jeśli użytkownik z tym adresem e-mail już istnieje, bez rozróżniania wielkości liter i znaków łudząco podobnych. Zob. [Jak logowanie jest dopasowywane do użytkownika](roles-and-access-control.md#how-a-login-is-matched-to-a-user).

Adres e-mail, którego użytkownik został usunięty, daje `409` z `"deleted": true` (zob. [Usuwanie użytkowników](roles-and-access-control.md#deleting-users)). Pełny administrator (ze wszystkimi uprawnieniami) może go utworzyć ponownie, dodając `"reuse_deleted_identity": true`; każdy inny otrzymuje za tę flagę `403`. Nowy użytkownik jest nową tożsamością, a odpowiedź `201` zawiera `warning` z przypomnieniem, by przejrzeć foldery i wpisy, których `allowed_users` wymienia ten adres e-mail.

### `PUT /api/users/:email/role`

Ustawia rolę użytkownika.

```json
{
  "role": "poweruser"
}
```

`role` to nazwa dowolnej istniejącej roli, wbudowanej (`admin`, `poweruser`, `operator`, `viewer`) lub [niestandardowej](roles-and-access-control.md#custom-roles). Nieznana rola daje `400 unknown role`; rola nadająca uprawnienia, których wywołujący nie ma, daje `403`, podobnie jak zmiana roli użytkownika, który ma uprawnienie niedostępne dla wywołującego (`that user holds permissions you don't`), albo którego własna rola takie uprawnienie nadaje, nawet gdy zastępuje ją mapowanie grupy (`that user's own role grants permissions you don't hold`).

### `DELETE /api/users/:email`

Usuwa użytkownika. Jego [zmienne danych logowania](credential-variables.md#deleting-a-user) pozostają w Vault, które mogą współdzielić inne instancje; administrator usuwa je ręcznie. Adres e-mail zostaje zapisany jako usunięty, więc nie można go utworzyć ponownie (przez administratora, CLI ani logowanie OIDC) bez `reuse_deleted_identity` (zob. [Usuwanie użytkowników](roles-and-access-control.md#deleting-users)).

### `POST /api/users/:email/disable`

Wyłącza użytkownika (blokuje logowanie).

### `POST /api/users/:email/enable`

Ponownie włącza wyłączonego użytkownika.

### `DELETE /api/users/:email/sessions`

Wymusza wylogowanie użytkownika przez usunięcie wszystkich jego sesji uwierzytelniania.

## Mapowania grup na role (tylko administrator)

### `GET /api/admin/group-mappings`

Wyświetla listę wszystkich mapowań grup na role.

```json
[
  {
    "id": 1,
    "oidc_group": "engineering",
    "role": "poweruser",
    "created_at": "2026-01-01 00:00:00"
  }
]
```

Wyświetlanie listy wymaga `admin.roles`. Tworzenie, zmiana lub usuwanie mapowania wymaga wszystkich uprawnień (użytkownik z rolą admin albo administracyjny klucz API bez roli); każdy inny otrzymuje `403` (`only a full admin can change group mappings`). Mapowanie zastępuje własną rolę każdego członka grupy, w tym osób, które dołączą do niej później lub których grupy nie zostały jeszcze zarejestrowane, więc jest to zasada obowiązująca w całej witrynie.

Żądania przesyłają grupę jako `group`; odpowiedzi zwracają ją jako `oidc_group`.

### `POST /api/admin/group-mappings`

Tworzy mapowanie.

```json
{
  "group": "engineering",
  "role": "poweruser"
}
```

`role` może być rolą wbudowaną lub niestandardową. Zwraca `201` z mapowaniem, `400 unknown role`, jeśli żadna rola nie ma takiej nazwy, `403`, jeśli rola nadaje uprawnienia, których wywołujący nie ma, oraz `409 Conflict`, jeśli mapowanie dla tej grupy już istnieje. `PUT` sprawdza rolę w ten sam sposób.

Zmiana, po której nikt nie mógłby zarządzać rolami, daje `409`.

Mapowanie nadaje swoją rolę tylko wtedy, gdy pasuje: jego zmiana lub usunięcie działa od następnego żądania, także dla sesji i tokenów API już w użyciu, a członkowie wracają do swojej własnej roli. Zmiany grup danej osoby u dostawcy tożsamości obowiązują od jej następnego logowania.

### `PUT /api/admin/group-mappings/:id`

Aktualizuje mapowanie.

```json
{
  "group": "engineering",
  "role": "admin"
}
```

### `DELETE /api/admin/group-mappings/:id`

Usuwa mapowanie.

## Połączenia (wymaga Vault)

### `GET /api/addressbook/folders`

Wyświetla listę widocznych folderów. Filtrowane według członkostwa w grupach OIDC (administratorzy widzą wszystkie).

### `GET /api/addressbook/folders/:scope/:folder/entries`

Wyświetla listę wpisów w folderze. Zakres to `shared` lub `instance`. Wymaga dostępu grupowego do folderu.

Każdy wpis wymienia tylko protokoły, których wywołujący może używać (zob. [Dostęp do wpisów i protokołów](roles-and-access-control.md#entry-and-protocol-access)), a wpis bez żadnego takiego protokołu jest pomijany; `GET /api/addressbook` i `GET /api/addressbook/search-index` działają tak samo. Pola najwyższego poziomu (`session_type`, `hostname`, `port`, `username`, `has_credentials`, ...) opisują pierwszy z nich, czyli protokół podstawowy, o ile nie jest on zamknięty dla wywołującego, więc klienty, które nic nie wiedzą o protokołach, widzą to samo co zawsze. Ponadto:

| Pole | Opis |
|-------|-------------|
| `protocol` | Nazwa protokołu opisywanego przez pola najwyższego poziomu |
| `protocols` | Wszystkie protokoły, których wywołujący może używać, w kolejności, każdy z tymi samymi polami co wpis (jego wartości efektywne: pola hosta nadpisane polami protokołu) i nazwą `protocol` |
| `allowed_groups`, `allowed_users` | Tylko z `connections.edit`: reguła dostępu na hoście (najwyższy poziom) lub na protokole (w `protocols`) |
| `settings` | Tylko z `connections.edit`: pola ustawione na danym poziomie w postaci przechowywanej, na potrzeby edytora (własne pola hosta na najwyższym poziomie, nadpisania protokołu w `protocols`). Sekrety pojawiają się tylko jako flagi `has_password`, `has_private_key`, ... |

### `POST /api/addressbook/folders/:scope/:folder/entries/:entry/connect`

Tworzy sesję z wpisu połączeń. Odczytuje dane logowania (w tym dane logowania hostów pośredniczących) z Vault po stronie serwera i tworzy sesję. Wymaga roli **operator** i dostępu grupowego do folderu.

Opcjonalna treść żądania, aby nadpisać lub podać dane logowania w chwili połączenia:

```json
{
  "protocol": "ssh",
  "username": "jdoe@CORP.EXAMPLE.COM",
  "password": "user-password",
  "domain": "CORP.EXAMPLE.COM",
  "banner": "Custom banner message",
  "width": 1920,
  "height": 1080,
  "dpi": 96,
  "timezone": "Europe/Berlin",
  "keyboard_layout": "de-ch-qwertz"
}
```

`keyboard_layout` to własna klawiatura łączącego się użytkownika (**Preferencje > Mój układ klawiatury** w interfejsie). Dotyczy wpisów RDP bez własnego `server_layout` oraz pulpitów VDI. Nazwa nieznana guacd jest ignorowana.

<a id="time-zone"></a>`timezone` to strefa czasowa IANA przeglądarki (`Intl.DateTimeFormat().resolvedOptions().timeZone`), którą interfejs webowy wysyła przy każdym połączeniu. guacd przekazuje ją do RDP, gdzie Windows jej używa, gdy na serwerze dozwolone jest przekierowanie strefy czasowej, oraz do SSH, gdzie prosi serwer o ustawienie `TZ` (robią to tylko serwery z `AcceptEnv TZ`). Bez niej, albo z wartością niebędącą nazwą strefy, sesja otrzymuje strefę czasową maszyny z rustguac.

`protocol` wybiera jeden z protokołów wpisu według nazwy (lub według typu, gdy żaden protokół nie ma takiej nazwy); bez niego używany jest protokół podstawowy albo pierwszy protokół, którego wywołujący może używać. Na protokół, którego wywołujący nie może używać, odpowiedzią jest `404`, jak na nieistniejący. Sesja zapisuje nazwę protokołu jako `address_book_protocol`, podobnie jak jej nagranie (`protocol`).

Dane logowania podane w oknie zapytania są używane tylko dla bieżącej sesji i nigdy nie są zapisywane. Dane logowania hostów pośredniczących zawsze pochodzą z wpisu w Vault i nie można ich nadpisać w chwili połączenia.

### `POST /api/addressbook/adhoc/connect`

Łączy z hostem, który nie jest zapisanym wpisem (połączenie ad hoc), opisanym wszystkimi opcjami, jakie ma wpis. To właśnie wysyła **Połącz z hostem** (obok pola wyszukiwania na każdej stronie). Wymaga roli **poweruser** lub wyższej. Działa bez Vault i dzieli limit częstości tworzenia sesji z `POST /api/sessions`.

```json
{
  "entry": {
    "type": "ssh",
    "hostname": "10.0.0.5",
    "username": "deploy",
    "private_key": "$my_ssh_key",
    "ssh_font_size": 14,
    "jump_hosts": [{ "hostname": "bastion.example.com", "port": 22, "username": "jump" }]
  },
  "generate_keypair": false,
  "width": 1920,
  "height": 1080,
  "screen_width": 2560,
  "screen_height": 1440,
  "dpi": 96
}
```

- `entry` przyjmuje te same pola co [tworzenie wpisu](#post-apiaddressbookfoldersscopefolderentries-admin), w tej samej postaci, z pojedynczym `type`: lista `protocols` jest odrzucana z kodem `400`. Nazwa, nazwa wyświetlana i folder nie są używane. Starsze pola pojedynczego hosta pośredniczącego są akceptowane, tak jak we wpisach.
- `generate_keypair` (SSH): generuje tymczasową parę kluczy Ed25519, tak jak w `POST /api/sessions`.
- `width`, `height`, `screen_width`, `screen_height`, `dpi`, `timezone`, `keyboard_layout`: jak w endpoincie połączenia z wpisem powyżej.
- [Zmienne danych logowania](credential-variables.md) (`$name` w `username`, `password`, `domain`, `private_key`) są rozwiązywane po stronie serwera z **własnych** Moich danych logowania wywołującego; wartości nigdy nie są zwracane. Zmienna, której wywołujący nie ustawił, daje `412` z `{"error": "missing credential variables", "missing_variables": ["name"]}`. Klucz API nie ma zmiennych danych logowania, więc żądanie z takiego klucza, które ich używa, zwraca `400`. Bez Vault odwołania nie są rozwiązywane.
- [Domyślne dane logowania folderu](credential-variables.md#folder-default-credentials) nigdy nie mają zastosowania: połączenie ad hoc nie należy do żadnego folderu.
- Żądania od użytkowników niebędących administratorami podlegają [zasadom ad hoc](#post-apisessions) (listy dozwolonych sieci dla każdego celu, w tym SPICE, Proxmox i hostów pośredniczących; opcje zarezerwowane dla wpisów ignorowane; limity nagrywania, dysku i VDI obowiązujące w witrynie).

Odpowiedź jest taka sama jak w `POST /api/sessions` (`201`).

### `POST /api/addressbook/folders` (admin)

Tworzy folder.

```json
{
  "scope": "shared",
  "name": "production",
  "allowed_groups": ["engineering", "devops"],
  "allowed_users": ["oncall@example.com"],
  "description": "Production servers",
  "display_name": "Production",
  "inherit_from_parent": false
}
```

- `allowed_groups`: grupy OIDC, które widzą folder.
- `allowed_users` (opcjonalne): adresy e-mail logowania pojedynczych użytkowników, którzy widzą folder. Nie muszą się jeszcze logować. Do 500 na folder; puste pozycje i powtórzenia (bez rozróżniania wielkości liter) są pomijane, a pozycja zawierająca spacje lub znaki sterujące jest odrzucana z kodem `400`.
- Gdy obie listy są puste, folder jest dostępny tylko dla administratorów. Zob. [Kontrola dostępu do folderów](roles-and-access-control.md#folder-access-control).
- `display_name` (opcjonalne): tytuł wyświetlany nad nazwą folderu w Połączeniach i w wynikach wyszukiwania, na przykład pełna nazwa klienta nad krótkim kluczem folderu. Nazwa folderu pozostaje kluczem używanym w ścieżkach i w API. Gdy jest pusty, nie trafia do zapisanej konfiguracji.
- Tylko tworzenie: jeśli folder o tej nazwie już istnieje, odpowiedzią jest `409` i nic nie jest zmieniane, niezależnie od tego, kto pyta. Istniejący folder zmienia się przez `PUT`.
- Bez `folders.manage_access` listy dostępu muszą być puste, a podfolder dziedziczy dostęp folderu nadrzędnego. Ścieżka, która zawiera już wpisy, ale nigdy nie została utworzona jako folder, nie jest dostępna dla nikogo, więc utworzenie jej jako podfolderu (co otworzyłoby te wpisy dla użytkowników folderu nadrzędnego) jest odrzucane z kodem `403`, chyba że wywołujący ma `folders.manage_access`.

### `PUT /api/addressbook/folders/:scope/:folder` (admin)

Aktualizuje konfigurację folderu (`allowed_groups`, `allowed_users`, `description`, `display_name`, `inherit_from_parent`). Jeśli pominięto `allowed_users` lub `display_name`, zapisana wartość pozostaje bez zmian; aby ją wyczyścić, należy wysłać `[]` lub `""`.

### `GET /api/addressbook/folders/:scope/:folder/config` (admin)

Ustawienia dostępu folderu, w tym `allowed_users`. Listy folderów, które mogą odczytywać operatorzy, zawierają `allowed_groups`, ale nigdy `allowed_users`.

### `DELETE /api/addressbook/folders/:scope/:folder` (admin)

Usuwa folder i wszystkie jego wpisy.

### `POST /api/addressbook/folders/:scope/:folder/move` (admin)

Przenosi folder wraz z całą zawartością do innego folderu nadrzędnego, na najwyższy poziom albo pod nową nazwę. Wymaga `folders.manage_access` oraz `connections.edit`, ponieważ folder dziedziczący przejmuje odbiorców nowego folderu nadrzędnego.

```json
{ "target_parent": "DevOps", "new_name": "Software", "target_scope": "shared", "dry_run": true }
```

- `target_parent`: ścieżka nowego folderu nadrzędnego albo `""` (domyślnie) dla najwyższego poziomu. Musi istnieć.
- `new_name` (opcjonalne): nazwa folderu w nowym miejscu. Domyślnie jego obecna nazwa, więc `{"target_parent": "DevOps"}` przenosi `Engineering/Software` do `DevOps/Software`, a `{"target_parent": "Engineering", "new_name": "Platform"}` zmienia jego nazwę w miejscu.
- `target_scope` (opcjonalne): domyślnie zakres samego folderu.
- `dry_run` (opcjonalne): zwraca, co by się zmieniło, i niczego nie zapisuje.

Każdy wpis jest przenoszony wraz z zapisanymi sekretami, reguły dostępu każdego folderu (`.config`) i domyślne dane logowania (`.defaults`) przenoszą się razem z nim, a ulubione użytkowników podążają za nimi. Własne reguły folderu przenoszą się razem z nim; to, co dziedziczy, pochodzi od nowego folderu nadrzędnego. Próbne uruchomienie (dry run) pokazuje, co to zmienia:

```json
{
  "ok": true, "dry_run": true,
  "to": { "scope": "shared", "folder": "DevOps/Software" },
  "preview": {
    "subfolders": 1, "entries": 12,
    "access_before": { "groups": ["engineers", "software"], "users": [], "from": ["Engineering/Software", "Engineering"] },
    "access_after":  { "groups": ["devops", "software"], "users": [], "from": ["DevOps/Software", "DevOps"] },
    "access_changes": true,
    "defaults_before": [ { "session_type": "ssh", "from": "Engineering" } ],
    "defaults_after": [],
    "defaults_change": true
  }
}
```

`access_*` określa, kto może otworzyć sam folder (podfoldery dziedziczące przez niego zmieniają się tak samo), a `defaults_*` typy sesji, dla których jego wpisy mogą pożyczać [domyślne dane logowania folderu](credential-variables.md#folder-default-credentials), i z którego folderu. Odpowiedź na przeniesienie to `{"ok": true, "to": {...}, "subfolders": 1, "entries": 12, "favourites_moved": 3}`, a samo przeniesienie jest zapisywane w dzienniku audytu książki adresowej jako `move_folder`.

Vault nie potrafi zmienić nazwy ścieżki, więc przeniesienie kopiuje każdy klucz, a następnie usuwa oryginały. Jeśli którakolwiek kopia się nie powiedzie, to, co zostało skopiowane, jest ponownie usuwane, a folder pozostaje na miejscu (`502`, „nothing was changed”). Jeśli kopiowanie się powiedzie, ale części oryginałów nie da się usunąć, odpowiedzią jest `502` z `"copied": true`: folder jest wtedy w obu miejscach, kompletny w nowym. Inne odpowiedzi: `400` przy przenoszeniu folderu do niego samego lub tam, gdzie już się znajduje, `404`, jeśli folder lub `target_parent` nie istnieje, `409`, jeśli pod nową ścieżką coś już istnieje (nic nigdy nie jest nadpisywane) albo trwa inne przenoszenie folderu.

Warto wiedzieć:

- Historia wersji każdego wpisu w Vault zostaje w starym miejscu: kopie zaczynają od wersji 1.
- Wpis edytowany w trakcie przenoszenia może utracić tę zmianę. Przenoszenie jest szybkie, ale dla dużego folderu warto wybrać spokojny moment.
- [Webhook NetBox](netbox.md), który wylicza folder (jeden na dzierżawcę), przenosi swoje urządzenia z powrotem do wyliczonego folderu, gdy się aktualizują. Należy odpowiednio zmienić szablon folderu w webhooku.

### `POST /api/addressbook/folders/:scope/:folder/entries` (admin)

Tworzy wpis połączenia. Treść żądania zawiera pole `name` oraz wszystkie pola wpisu:

```json
{
  "name": "prod-db",
  "type": "ssh",
  "hostname": "db.internal.example.com",
  "port": 22,
  "username": "admin",
  "password": "secret",
  "jump_hosts": [
    {
      "hostname": "bastion.example.com",
      "port": 22,
      "username": "jump-user",
      "password": "jump-pass"
    }
  ]
}
```

**Pola wpisu połączeń:**

| Pole | Typ | Używane przez | Opis |
|-------|------|---------|-------------|
| `type` | string | Wszystkie | `ssh`, `rdp`, `vnc`, `spice`, `proxmox`, `web` lub `vdi` |
| `hostname` | string | SSH, RDP, VNC | Nazwa hosta lub adres IP celu |
| `port` | integer | SSH, RDP, VNC | Port docelowy |
| `username` | string | SSH, RDP, VNC | Nazwa użytkownika |
| `password` | string | SSH, RDP, VNC | Hasło |
| `private_key` | string | SSH | Klucz prywatny OpenSSH w formacie PEM |
| `url` | string | Web | Docelowy URL |
| `domain` | string | RDP | Domena Windows |
| `gateway_hostname` | string | RDP | Host RD Gateway |
| `gateway_port` | integer | RDP | Port RD Gateway (domyślnie 443) |
| `gateway_username` | string | RDP | Nazwa użytkownika RD Gateway |
| `gateway_password` | string | RDP | Hasło RD Gateway |
| `gateway_domain` | string | RDP | Domena RD Gateway |
| `load_balance_info` | string | RDP | Ciasteczko równoważenia obciążenia RDS Connection Broker |
| `security` | string | RDP | Tryb zabezpieczeń |
| `server_layout` | string | RDP | Układ klawiatury, nazwa mapy klawiszy guacd, np. `de-ch-qwertz`. Pusty oznacza własny układ łączącego się użytkownika, jeśli go ustawił, a w przeciwnym razie domyślny układ guacd (angielski, USA) |
| `ignore_cert` | boolean | RDP | Ignoruje błędy certyfikatu |
| `rdp_console` | boolean | RDP | Łączy z sesją konsoli (administracyjną), jak `mstsc /admin`. Pomija też równoważenie obciążenia RD Connection Broker |
| `rdp_resize_method` | string | RDP | Co robi zmiana rozmiaru okna przeglądarki: `display-update` (domyślnie) zmienia rozmiar w miejscu, `reconnect` łączy ponownie w nowym rozmiarze, `none` zachowuje rozmiar zdalny (dla serwerów takich jak GNOME Remote Desktop, które kończą sesję przy zmianie rozmiaru) |
| `auth_pkg` | string | RDP | Pakiet uwierzytelniania NLA |
| `kdc_url` | string | RDP | URL Kerberos KDC |
| `color_depth` | integer | RDP | Głębia kolorów |
| `vnc_resize` | boolean | VNC | Dopasowuje rozmiar ekranu serwera do okna przeglądarki (domyślnie `false`). Zob. [`POST /api/sessions`](#post-apisessions). |
| `vnc_network` | string | VNC | Ustawienie wstępne sieci: `auto` (domyślnie), `lan`, `wan` lub `slow`. |
| `enable_drive` | boolean | RDP, SSH | Włącza przesyłanie plików |
| `disable_copy` | boolean | Wszystkie | Wyłącza kopiowanie ze schowka (serwer → klient) |
| `disable_paste` | boolean | Wszystkie | Wyłącza wklejanie do schowka (klient → serwer) |
| `autofill` | string | Web | Tablica JSON z danymi logowania do autouzupełniania |
| `allowed_domains` | array | Web | Lista dozwolonych domen dla sesji przeglądarki: nazwy hostów (opcjonalnie `*.name`) lub adresy IPv4 (zob. [Lista dozwolonych domen](web-sessions.md#configuring-allowed-domains)) |
| `login_script` | string | Web | Nazwa pliku skryptu logowania |
| `display_name` | string | Wszystkie | Przyjazna nazwa wyświetlana (pokazywana jako baner) |
| `prompt_credentials` | boolean | Wszystkie | Pyta użytkownika o dane logowania w chwili połączenia |
| `no_password` | boolean | RDP, VNC | Łączy bez hasła i bez pytania, dla konta lub serwera, które go nie wymagają, np. współdzielonego kiosku lub logowania gościa. Zapisane hasło jest nadal używane; `prompt_credentials` ma pierwszeństwo. Domyślne dane logowania folderu nie są pożyczane takiemu wpisowi |
| `ssh_command` | string | SSH | Polecenie uruchamiane zamiast powłoki logowania; sesja kończy się, gdy polecenie się zakończy. Widoczne dla każdego, kto widzi wpis, więc nigdy nie należy umieszczać w nim hasła (klient bazy danych może o nie zapytać albo odczytać je z hosta, na przykład z `~/.pgpass`) |
| `pre_connect_script` | string | Wszystkie poza VDI | Nazwa pliku [skryptu przed połączeniem](integrations.md#pre-connect-scripts) uruchamianego przed połączeniem, na przykład w celu włączenia VM. Uruchamiać można tylko skrypty z `pre_connect_scripts_dir`; ścieżka jest odrzucana z kodem `400`. `GET /api/pre-connect-scripts` (z `connections.edit`) wyświetla ich listę |
| `jump_hosts` | array | Wszystkie | Łańcuch wieloetapowego tunelu SSH (ten sam format co przy tworzeniu sesji) |
| `external_id` | string | Wszystkie | Stały identyfikator rekordu, z którego wpis jest synchronizowany ([webhook NetBox](netbox.md#create-webhook-device-createdupdated) wysyła `netbox:device:<id>`). Według niego dopasowuje `PUT ...?move=true`; nigdy nie służy do łączenia. Zachowywany przy aktualizacji, gdy zostanie pominięty. |
| `protocols` | array | Wszystkie | Sposoby łączenia z hostem, zaczynając od podstawowego, zamiast `type` (zob. [Wpisy wieloprotokołowe](#multi-protocol-entries)) |
| `allowed_groups`, `allowed_users` | array | Wszystkie | Zawężają, kto w obrębie folderu widzi wpis i może go używać (zob. [Dostęp do wpisów i protokołów](roles-and-access-control.md#entry-and-protocol-access)). Ich ustawienie wymaga `folders.manage_access`; bez tego uprawnienia treść żądania z regułą jest odrzucana z kodem `403` |

Dla wpisów `vdi`: `container_image`, `container_env` (obiekt ze zmiennymi środowiskowymi), `container_cpu_limit`, `container_memory_limit`, `container_idle_timeout_mins`, `container_username` i `container_password` (zob. [VDI: Ustawienia na poziomie wpisu](vdi.md#per-entry-settings)). Ustawienie lub zmiana `container_image` albo `container_env` wymaga pełnego administratora (ze wszystkimi uprawnieniami); każdy inny otrzymuje `403` i nic nie jest zapisywane, choć ponowne zapisanie wpisu z obiema wartościami bez zmian działa (zob. [Role niestandardowe](roles-and-access-control.md#custom-roles)).

Dla wpisów `spice` i `proxmox` obowiązują tu również pola `spice_*` i `proxmox_*` wymienione przy [`POST /api/sessions`](#post-apisessions). `proxmox_token_secret` jest tylko do zapisu: endpointy odczytu nigdy go nie zwracają (wartość logiczna `has_proxmox_token_secret` wskazuje, czy jest zapisany), a pominięty przy aktualizacji jest zachowywany. Pola edytora i sposób przechowywania tokenu opisano w [Sesje SPICE i Proxmox VE](spice-and-proxmox.md).

#### Wpisy wieloprotokołowe

Wpis może zamiast pojedynczego `type` wymieniać kilka protokołów dla jednego hosta. Pola najwyższego poziomu to wartości domyślne hosta; każdy protokół ma `type`, opcjonalne `name` i dowolne pola wpisu, które nadpisują pola hosta. Pusta wartość (`""` lub `[]`) czyści wartość odziedziczoną. Pierwszy protokół jest podstawowy.

```json
{
  "name": "server01",
  "hostname": "10.0.0.10",
  "display_name": "server01.example.com",
  "username": "Administrator",
  "protocols": [
    { "type": "rdp", "port": 3389 },
    { "type": "ssh", "port": 22, "username": "admin", "allowed_groups": ["netops"] },
    { "type": "ssh", "name": "ssh-2222", "port": 2222 },
    { "type": "web", "url": "https://10.0.0.10/", "hostname": "" }
  ]
}
```

- `name` domyślnie odpowiada typowi i musi być unikalne w obrębie wpisu (litery, cyfry, `-`, `_`, `.`). Endpointy połączenia, reguły dostępu, aktualizacje i sesje odwołują się do protokołu właśnie przez nie.
- Aktualizacja zachowuje zapisane sekrety każdego protokołu, dopasowując nazwy, więc zmiana nazwy protokołu pozostawiłaby go bez nich. Aby zmienić nazwę, należy wysłać starą nazwę jako `renamed_from` obok nowego `name` (`{"type": "ssh", "name": "ssh-mgmt", "renamed_from": "ssh-2222"}`), a sekrety przeniosą się razem z nim. `renamed_from` jest używane tylko dla tej aktualizacji i nigdy nie jest zapisywane. Jego [reguła dostępu](roles-and-access-control.md#entry-and-protocol-access) również się przenosi; zmiana nazwy protokołu mającego własną regułę bez `renamed_from` jest odrzucana z kodem `400`.
- `port` ustawia się dla każdego protokołu i nigdy nie jest dziedziczony: protokół bez portu łączy się na standardowym porcie swojego typu (SSH 22, RDP 3389, VNC 5900). `port` najwyższego poziomu obok `protocols` jest odrzucany.
- Dane logowania są rozwiązywane w następującej kolejności: własne dane protokołu, dane hosta, [domyślne dane logowania](credential-variables.md#folder-default-credentials) folderu dla typu protokołu, a następnie wypełniane są odwołania `$variable`.
- Forma jednoprotokołowa (`type` na najwyższym poziomie) jest nadal wszędzie akceptowana i odpowiada jednoelementowej liście `protocols`. Treść żądania zawierająca jednocześnie `type` i `protocols` jest odrzucana z kodem `400`, podobnie jak nieznany typ protokołu lub dwa protokoły o tej samej nazwie.
- Wpis, który nic na tym nie traci, jest zapisywany w formie jednoprotokołowej, więc instancje sprzed tej zmiany nadal go odczytują. Wpis z więcej niż jednym protokołem, z nazwą protokołu, z regułą dostępu albo z wartością domyślną hosta, którą forma pojedyncza przeniosłaby na protokół (na przykład `username` hosta), jest zapisywany z `protocols`; przed utworzeniem takiego wpisu należy zapoznać się z [Migracja](migration.md#multi-protocol-entries).

### `PUT /api/addressbook/folders/:scope/:folder/entries/:entry` (admin)

Aktualizuje wpis połączenia albo tworzy go, jeśli w folderze nie ma wpisu o tej nazwie. Działa w trybie odczyt-modyfikacja-zapis: odczytuje istniejący wpis z Vault i nakłada na niego przychodzące pola. Dane logowania (`password`, `private_key`, `container_password`, `proxmox_token_secret`) pominięte w żądaniu są zachowywane z istniejącego wpisu, podobnie jak `external_id`. Dane logowania hostów pośredniczących są scalane dla każdego przeskoku według indeksu. Zapisane sekrety należą do celu, dla którego je wprowadzono: gdy aktualizacja zmienia miejsce, do którego protokół je wysyła lub w którym ich używa, pominięte sekrety są usuwane zamiast zachowywane, a przeskok zachowuje swoje dane logowania i klucz hosta tylko wtedy, gdy przeskok na tej pozycji zachowuje swój adres (i swój przypięty klucz hosta, jeśli aktualizacja go wysyła). Co się liczy, dla poszczególnych typów:

| Typ | Pola |
|------|--------|
| każdy typ | `type`, przeskoki pośrednie (adres, przypięty klucz hosta) |
| `ssh`, `vnc` | `hostname`, `port` |
| `rdp` | `hostname`, `port`, `domain`, `auth_pkg`, `kdc_url`, `gateway_hostname`, `gateway_port`, `gateway_domain`, `security`, `ignore_cert` |
| `spice` | `hostname`, `port`, `spice_tls`, `spice_tls_port`, `ignore_cert`, `spice_ca_cert`, `spice_cert_subject`, `spice_proxy` |
| `proxmox` | `proxmox_url`, `proxmox_node`, `proxmox_vmid`, `proxmox_verify_tls` |
| `web` | `url`, adresy URL z `autofill`, `allowed_domains`, `web_policy` `extra_json` i `ca_certs`, `login_script`, `web_proxy`, `web_proxy_filter`, `web_mode` |
| `vdi` | `container_image` |

Wartości są porównywane w postaci, w jakiej są używane, więc ponowne zapisanie wpisu bez zmian zachowuje jego sekrety: pominięty port to standardowy port danego typu, nazwy hostów i domeny są porównywane bez rozróżniania wielkości liter, pusty tekst jest tym samym co brak wartości, a pominięta flaga ma wartość domyślną. Usunięcie z wpisu web `login_script`, `autofill` albo `web_policy` `extra_json` / `ca_certs` nie wysyła sekretów w żadne nowe miejsce, więc są zachowywane; dodanie lub zmiana któregoś z nich już nie. Jeśli zapisanych sekretów nie da się oddzielić od wpisu, odpowiedzią jest `500` i nic nie jest zapisywane. Dzięki temu ktoś, kto może edytować wpisy, ale nie widzi ich sekretów, nie może skierować wpisu na swój własny host, aby je przechwycić. Pełny administrator (ze wszystkimi uprawnieniami, jak klucz administracyjny webhooka NetBox) je zachowuje, na potrzeby zmiany adresu serwera. Reguły dostępu (`allowed_groups`, `allowed_users`) są zachowywane w ten sam sposób: lista pominięta w żądaniu jest zachowywana, `[]` czyści regułę hosta, a na protokole `null` usuwa jego własną regułę, tak że stosuje się regułę hosta (zob. [Zmiana reguł wpisów i protokołów](roles-and-access-control.md#changing-entry-and-protocol-rules)). Wywołujący bez `folders.manage_access` otrzymuje `403`, bez zapisania czegokolwiek, dla treści żądania, która by je zmieniła. Jeśli istniejącego wpisu nie można odczytać z jakiegokolwiek innego powodu niż jego brak, odpowiedzią jest `502` i nic nie jest zapisywane, więc żądanie bez sekretów nigdy nie zastąpi wpisu, który je ma.

W przypadku [protokołów](#multi-protocol-entries) lista z żądania staje się listą protokołów wpisu, a sekrety są zachowywane dla każdego protokołu osobno: każdy protokół zachowuje pominięte sekrety z zapisanego protokołu o tej samej nazwie, a host zachowuje swoje. Gdy żądanie i zapisany wpis mają po jednym protokole, są one dopasowywane niezależnie od nazw, więc stara treść jednoprotokołowa, która zmienia `type` wpisu, zachowuje sekrety tak jak wcześniej. Treść jednoprotokołowa (taka jak z pierwotnego webhooka NetBox) wysłana dla wpisu z kilkoma protokołami zastępuje je tym jednym.

**`?move=true`** jest przeznaczone dla źródeł synchronizacji, takich jak [webhook NetBox](netbox.md#create-webhook-device-createdupdated), w których folder lub nazwa są wyliczane z urządzenia i mogą się zmieniać. Wymaga `external_id` w treści żądania i dopasowuje urządzenie według niego, nigdy według nazwy:

1. Jeśli `:folder/:entry` istnieje z tym samym `external_id` albo bez żadnego (wpis utworzony ręcznie przed rozpoczęciem synchronizacji), jest aktualizowany w miejscu.
2. W przeciwnym razie odczytywane są wszystkie wpisy w zakresie, a ten, który ma to `external_id`, jest przenoszony do `:folder/:entry` opisanym niżej przeniesieniem po stronie serwera, łącznie z danymi logowania i zmiennymi danych logowania, po czym nakładana jest aktualizacja. Odpowiedź podaje, skąd pochodził:

   ```json
   { "ok": true, "moved_from": { "folder": "customer-a", "name": "fw01" } }
   ```

3. Jeśli żaden wpis go nie ma, wpis jest tworzony.

Wpisy w innych folderach, które jedynie mają tę samą nazwę, nigdy nie są ruszane. Przeniesienie w kroku 2 podlega regule grona odbiorców [przenoszenia wpisu](#post-apiaddressbookfoldersscopefolderentriesentrymove-admin): wywołujący bez `folders.manage_access` otrzymuje `403`, bez żadnych zmian, gdy wpis przechowuje dane logowania, a nowy folder jest dostępny dla kogoś, dla kogo stary nie był (klucz administracyjny webhooka NetBox ma to uprawnienie). Odpowiedzi: `400` bez `external_id`; `409`, jeśli `:folder/:entry` należy do innego `external_id`, jeśli nie ma `external_id`, a inny wpis w zakresie już ma ten identyfikator (przejęcie go umieściłoby identyfikator na dwóch wpisach), albo jeśli `external_id` jest zapisany na więcej niż jednym wpisie w zakresie (w żadnym z tych przypadków nic nie jest zmieniane); `502` z `"copied": true`, jeśli przeniesienie skopiowało wpis, ale nie mogło usunąć oryginału (istnieje on wtedy w obu folderach, a aktualizacja nie jest nakładana). Skanowanie w kroku 2 odczytuje wszystkie wpisy w zakresie, ale następuje tylko wtedy, gdy wpis nie znajduje się już tam, gdzie wskazuje żądanie, czyli przy pierwszym zobaczeniu urządzenia i przy jego przeniesieniu.

### `GET /api/addressbook/folders/:scope/:folder/defaults` (admin)

Domyślne dane logowania folderu, bez sekretów. Są pożyczane wpisom w folderze (oraz w podfolderach bez własnych, dla każdego typu sesji, ale tylko w podfolderach, które dziedziczą dostęp i nie nadają dostępu żadnym własnym grupom ani użytkownikom), które nie mają własnego hasła ani klucza prywatnego, więc wpis utworzony bez sekretów przez webhook lub import nadaje się do połączenia od chwili, gdy powstanie. Własne dane logowania wpisu zawsze mają pierwszeństwo, a wpis ustawiony na `prompt_credentials` nadal pyta o dane. Układ przechowywania, regułę dziedziczenia i uwagę dotyczącą wpisów webowych opisano w [Domyślne dane logowania folderu](credential-variables.md#folder-default-credentials).

```json
{
  "defaults": {
    "ssh": { "username": "root", "domain": null, "has_password": false, "has_private_key": true, "cover_variables": false },
    "web": { "username": null, "domain": null, "has_password": true, "has_private_key": false, "cover_variables": false }
  }
}
```

Wpisy objęte wartościami domyślnymi folderu są wyświetlane z `has_credentials: true` i `inherited_credentials: true`.

### `PUT /api/addressbook/folders/:scope/:folder/defaults` (admin)

Ustawia domyślne dane logowania dla każdego typu sesji. Typy niewymienione zachowują to, co jest zapisane; `null` usuwa typ. W obrębie typu pominięte pole zachowuje zapisaną wartość, a `""` ją czyści, zgodnie z tą samą regułą, której używają żądania PUT wpisów w odniesieniu do sekretów.

```json
{
  "ssh": { "username": "root", "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n..." },
  "web": { "password": "router-password" },
  "rdp": null
}
```

`"cover_variables": true` dla typu sprawia, że jest on pożyczany także wpisom używającym zmiennych danych logowania, gdy łączący się użytkownik nie ustawił żadnej z nich; zob. [Obejmowanie wpisów używających zmiennych danych logowania](credential-variables.md#covering-entries-that-use-credential-variables).

Zwraca to samo podsumowanie co `GET`. Typ, w którym nic nie zostało, jest usuwany; folder bez żadnych typów całkowicie traci wartości domyślne. Rejestrowane w audycie jako `update_folder_defaults`.

### `DELETE /api/addressbook/folders/:scope/:folder/defaults` (admin)

Usuwa domyślne dane logowania folderu. Zwraca `204`.


### `DELETE /api/addressbook/folders/:scope/:folder/entries/:entry` (admin)

Usuwa wpis połączenia. Zwraca `404`, jeśli taki wpis nie istnieje.

### `POST /api/addressbook/folders/:scope/:folder/entries/:entry/move` (admin)

Przenosi wpis do innego folderu ze wszystkim, co jest w nim zapisane, łącznie z danymi logowania. Wpis jest najpierw zapisywany w miejscu docelowym, a oryginał jest usuwany dopiero wtedy, gdy to się powiedzie.

```json
{ "target_scope": "shared", "target_folder": "servers/linux" }
```

Zwraca `409`, jeśli w miejscu docelowym istnieje już wpis o tej samej nazwie (nigdy nie jest nadpisywany), oraz `400` dla nieprawidłowego zakresu, folderu lub nazwy. Jeśli kopiowanie się powiedzie, ale oryginału nie da się usunąć, odpowiedzią jest `502` z `"copied": true`: wpis istnieje wtedy w obu folderach.

Wpis przechowujący dane logowania (dowolne pole sekretu albo hasło lub klucz hosta pośredniczącego; odwołanie `$variable` się nie liczy) można przenieść do innego zakresu lub do folderu dostępnego dla kogoś, dla kogo obecny folder nie jest dostępny, tylko jako wywołujący z `folders.manage_access`. Bez tego uprawnienia odpowiedzią jest `403` i nic nie jest zapisywane. Ta sama reguła dotyczy kopiowania, zbiorczego przenoszenia i kopiowania oraz `PUT ...?move=true`. Zob. [Dziedziczenie](roles-and-access-control.md#inheritance).

Nie należy przenosić wpisu przez utworzenie go w nowym folderze i usunięcie starego: endpointy odczytu nigdy nie zwracają danych logowania, więc tak wykonana kopia nie ma żadnych.

### `POST /api/addressbook/folders/:scope/:folder/entries/:entry/copy` (admin)

Kopiuje wpis, łącznie z danymi logowania, do `target_scope`/`target_folder` pod nazwą `new_name` (domyślnie: tą samą nazwą). Zwraca `409`, jeśli cel istnieje, oraz `403` zgodnie z regułą grona odbiorców opisaną przy przenoszeniu powyżej. Dalsze zmiany kopii należy wprowadzać za pomocą `PUT` opisanego wyżej, który zachowuje zapisane dane logowania, jeśli ich nie otrzyma.

```json
{ "target_scope": "shared", "target_folder": "servers/linux", "new_name": "web01-copy" }
```

### `POST /api/addressbook/bulk` (admin)

Przenosi, kopiuje lub usuwa do 1000 wpisów w jednym żądaniu. Każdy wpis jest obsługiwany osobno, według tych samych reguł co w endpointach dla pojedynczych wpisów powyżej: dane logowania przenoszą się razem z przenoszonymi i kopiowanymi wpisami, istniejący wpis nigdy nie jest nadpisywany, a przeniesienie usuwa oryginał dopiero po zapisaniu kopii.

```json
{
  "action": "move",
  "items": [
    { "scope": "shared", "folder": "imported", "name": "web01" },
    { "scope": "shared", "folder": "imported", "name": "web02" }
  ],
  "target": { "scope": "shared", "folder": "servers/linux" },
  "on_conflict": "skip"
}
```

- `action` to `move`, `copy` lub `delete`. `target` jest wymagane dla `move` i `copy`.
- `on_conflict` określa, co się dzieje, gdy w miejscu docelowym istnieje już wpis o tej samej nazwie: `skip` (domyślnie) pozostawia ten wpis tam, gdzie jest, `rename` używa pierwszej wolnej nazwy `name-2`, `name-3` i tak dalej. Nie ma opcji nadpisania.

Odpowiedź podaje, co stało się z każdym wpisem, oraz liczbę dla każdego wyniku:

```json
{
  "results": [
    { "scope": "shared", "folder": "imported", "name": "web01", "status": "moved" },
    { "scope": "shared", "folder": "imported", "name": "web02", "status": "skipped",
      "error": "an entry with that name already exists in the target folder" }
  ],
  "summary": { "moved": 1, "skipped": 1 }
}
```

`status` to jedno z: `moved`, `copied`, `deleted`, `skipped`, `failed` lub `copied_not_removed` (przeniesienie, którego kopia została zapisana, ale oryginału nie dało się usunąć, więc wpis jest w obu folderach). Kopia ze zmienioną nazwą zawiera też `new_name`. Każdy wpis, na którym wykonano działanie, jest zapisywany w dzienniku audytu książki adresowej.

### `GET /api/addressbook/version?since=N`

Dziennik zmian książki adresowej, udostępniany z pamięci: bez odczytu z Vault ani z dysku, więc klienty mogą go często odpytywać. Wymaga roli **operator**. `version` zlicza każdą udaną zmianę wpisów, folderów i konfiguracji folderów wykonaną przez to API (w tym przeniesienia, kopie i operacje zbiorcze); `changed_at` to milisekundy uniksowe, `0` przed pierwszą zmianą od uruchomienia. Z `since` pole `changes` wymienia to, co zmieniło się po tej wersji, po jednym wierszu na folder: `kind` to `entries` (zapisano wpisy w folderze), `tree` (sam folder został utworzony, usunięty lub zmieniono jego konfigurację) albo `all` (nie da się przypisać; należy odświeżyć wszystko). Ma wartość `null`, gdy pominięto `since` albo gdy dziennik nie sięga już tak daleko wstecz (przechowuje kilkaset ostatnich zmian), i wtedy klient powinien jednokrotnie odświeżyć to, co wyświetla.

`epoch` identyfikuje proces serwera, do którego należy dziennik. Licznik wersji zaczyna od 0 po ponownym uruchomieniu rustguac, więc klient powinien zapamiętać `epoch` otrzymane razem ze swoją wersją, a gdy się zmieni, jednokrotnie odświeżyć to, co wyświetla, i zignorować `changes`: po ponownym uruchomieniu pochodzą one z innego dziennika, nawet jeśli numery się zgadzają.

Dla wywołujących poniżej roli **admin** wiersze wskazują wyłącznie foldery, które wywołujący może otworzyć. Wiersz `entries` dla każdego innego folderu jest pomijany, a każdy wiersz `tree` jest zastępowany wierszem bez ścieżki (`"scope": "*", "folder": ""`), ponieważ folder, który utworzono, usunięto lub któremu zmieniono dostęp, może być takim, którego wywołujący nie widzi; klient powinien traktować go jak `all`. Administratorzy otrzymują wszystkie wiersze w postaci zarejestrowanej. Filtrowanie odczytuje konfigurację folderów tylko wtedy, gdy są zmiany do zwrócenia, więc odpytanie bez niczego nowego nadal nie kosztuje odczytu z Vault.

Własne zmienne danych logowania użytkownika (`/api/me/credentials`) nie są zmianami książki adresowej i nigdy się tu nie pojawiają. Dziennik jest prowadzony dla każdego procesu osobno: przy kilku instancjach rustguac korzystających z jednego Vault każda widzi tylko własne zmiany.

Strona Połączenia odpytuje ten endpoint co 3 sekundy, gdy jest widoczna, i ponownie odczytuje tylko wyświetlany folder albo listę folderów, gdy jakiś folder się pojawił lub zniknął; jej indeks wyszukiwania jest przebudowywany dopiero przy następnym użyciu wyszukiwania.

```json
{
  "version": 17,
  "changed_at": 1760155200000,
  "epoch": 3418867302915441,
  "changes": [
    { "scope": "shared", "folder": "customers/acme", "kind": "entries" },
    { "scope": "instance", "folder": "lab", "kind": "tree" }
  ]
}
```

### `GET /api/addressbook/folder-paths` (admin)

Wszystkie foldery w obu zakresach, jako `{ "folders": [{ "scope": "shared", "path": "servers/linux" }, ...] }`. Używane do wyboru miejsca docelowego przy zbiorczym przenoszeniu i kopiowaniu.

## Tokeny API użytkowników (samoobsługa)

Tokeny API użytkowników pozwalają użytkownikom OIDC uwierzytelniać się kluczem API na potrzeby automatyzacji i skryptów. Tokeny dziedziczą tożsamość użytkownika i podlegają ograniczeniom ról.

### `POST /api/me/tokens`

Tworzy osobisty token API. Wymaga roli **poweruser** lub wyższej. Dostępne tylko dla zalogowanego użytkownika (OIDC): administracyjny klucz API otrzymuje `400`, a żądanie wykonane z tokenem API użytkownika otrzymuje `403`, ponieważ token nie może tworzyć innego tokenu.

```json
{
  "name": "my-ci-token",
  "max_role": "operator",
  "expires_at": "2026-12-31T23:59:59Z"
}
```

- `name`: wymagane, 1-100 znaków, musi być unikalne dla danego użytkownika
- `max_role`: opcjonalne, ogranicza efektywną rolę tokenu (nie może przekraczać bieżącej roli użytkownika)
- `expires_at`: opcjonalne, znacznik czasu ISO 8601

**Odpowiedź:**

```json
{
  "id": 1,
  "name": "my-ci-token",
  "token": "rgu_a1b2c3d4e5f6...",
  "max_role": "operator",
  "expires_at": "2026-12-31T23:59:59Z"
}
```

Pole `token` zawiera token jawnym tekstem: jest zwracane tylko raz, przy tworzeniu, i nie można go później ponownie pobrać.

### Ulubione

Ulubione wpisy wywołującego (#335), dla zalogowanego użytkownika z uprawnieniem `connections.connect`. Administracyjne klucze API nie mają ulubionych. Każdy ulubiony wpis to `{"scope": "shared", "folder": "ops/linux", "entry": "web01"}`.

| Endpoint | |
|---|---|
| `GET /api/me/favourites` | Ulubione wywołującego, od najstarszych, w kolejności oznaczania gwiazdką. Wpisy, które od tego czasu przeniesiono, którym zmieniono nazwę lub które przestały być udostępniane, nadal są wymieniane; strona Połączenia pokazuje tylko te, które znajdzie wśród wpisów dostępnych dla wywołującego. |
| `PUT /api/me/favourites` | Dodaje jeden (treść jak wyżej). Dodanie już istniejącego jest dozwolone; najwyżej 500, potem `409`. |
| `DELETE /api/me/favourites` | Usuwa jeden (treść jak wyżej). |

### `GET /api/me/tokens`

Wyświetla listę własnych tokenów. Dostępne dla każdego użytkownika OIDC (operator i wyżej). Zwraca tylko metadane tokenów (nigdy tokenu jawnym tekstem).

### `DELETE /api/me/tokens/:id`

Unieważnia jeden z własnych tokenów. Wymaga roli **poweruser** lub wyższej. Token przestaje działać natychmiast.

## Tokeny API użytkowników (administrator)

Administratorzy mogą zarządzać tokenami dowolnego użytkownika, w tym tworzyć tokeny dla operatorów, którzy nie mogą tworzyć własnych.

### `POST /api/admin/user-tokens`

Tworzy token dla dowolnego użytkownika OIDC. Wymaga `admin.users`, z logowania lub z administracyjnego klucza API: żądanie wykonane z tokenem API użytkownika otrzymuje `403`. Jeśli użytkownik ma uprawnienie, którego nie ma wywołujący, odpowiedzią jest `403` (`that user holds permissions you don't`), niezależnie od wartości `max_role`: token działa jako ten użytkownik. Token niesie uprawnienia użytkownika, ograniczone do `max_role`, jeśli podano. Zapisuje, kto go utworzył, i jest odrzucany (`401`), dopóki jego właściciel ma uprawnienie, którego nie ma twórca, albo dopóki twórca jest wyłączony lub usunięty (administracyjny klucz API: wyłączony, wygasły lub usunięty).

```json
{
  "email": "operator@example.com",
  "name": "operator-automation",
  "max_role": "operator",
  "expires_at": "2026-06-30T23:59:59Z"
}
```

Odpowiedź jest taka sama jak w `POST /api/me/tokens`.

### `GET /api/admin/user-tokens`

Wyświetla listę tokenów wszystkich użytkowników. Wymaga `admin.users`. Tokeny użytkowników mających uprawnienie, którego nie ma wywołujący, są pomijane. `minted_by` to adres e-mail lub nazwa administracyjnego klucza API osoby, która utworzyła token dla kogoś innego, `(unknown)` dla tokenu utworzonego od v1.14.0, którego twórcy nie udało się ustalić przy aktualizacji do tej wersji (jest odrzucany; należy utworzyć go ponownie), albo `null`, gdy utworzył go sam właściciel. `minted_by_kind` mówi, który to przypadek: `user`, `key`, `unknown` lub `null`. `maker_ok` ma wartość `false`, gdy token jest odrzucany z powodu twórcy (twórca nie ma już wszystkiego, co ma właściciel, albo jest wyłączony, wygasły lub usunięty), czyli według tej samej kontroli, którą wykonuje każde żądanie; dla tokenu utworzonego przez właściciela ma wartość `true`.

### `DELETE /api/admin/user-tokens/:id`

Unieważnia token użytkownika. Wymaga `admin.users`; token użytkownika mającego uprawnienie, którego nie ma wywołujący, daje `403`.

### `GET /api/admin/token-audit`

Wyświetla dziennik audytu tokenów. Wymaga roli **admin**.

**Parametry zapytania:**

- `limit`: maksymalna liczba zwracanych pozycji (domyślnie: 200, maksymalnie: 1000)
- `email`: filtr według adresu e-mail użytkownika

Zwraca tablicę zdarzeń audytu z polami: `created_at`, `user_email`, `token_name`, `action`, `ip_addr`, `details`.

## Uwierzytelnianie

### `GET /api/auth/status`

Nie wymaga uwierzytelnienia. Zwraca informację, czy OIDC jest włączone, tytuł witryny, konfigurację motywu (`theme.admin_preset`, `theme.admin_colors`, `theme.presets`, `theme.preset_order` oraz opcjonalnie `theme.logo_url`, `theme.preset_meta` i `theme.hide_title`) oraz metadane dostępnych lokalizacji `i18n` (`default_locale`, `detect_browser` i pozycje `locales`).

```json
{
  "oidc_enabled": true,
  "site_title": "rustguac",
  "i18n": {
    "default_locale": "en",
    "detect_browser": true,
    "locales": [
      { "code": "en", "name": "English", "english_name": "English", "dir": "ltr", "hash": "" }
    ]
  }
}
```

### `GET /api/locales/{code}`

Nie wymaga uwierzytelnienia. Udostępnia wstępnie wczytany katalog JSON dla zarejestrowanego kodu lokalizacji (`Content-Type: application/json`, `X-Content-Type-Options: nosniff`). Wysyła `Cache-Control: public, max-age=31536000, immutable`, gdy `?v=` odpowiada skrótowi lokalizacji obliczonemu przy uruchomieniu, w przeciwnym razie `Cache-Control: no-cache`, a dla nieznanych lub nieprawidłowych kodów `404`. Zob. [i18n.md](i18n.md).

### `GET /api/docs`

Wymaga `docs.view`. Przyjmuje opcjonalny parametr `?lang=<code>` i zwraca sekcje dokumentacji w kanonicznej kolejności jako obiekty JSON z polami `slug`, `title`, `html`, `lang` i `outdated`. Brakujące artykuły oraz nieznane lub nieprawidłowe wartości `lang` dla każdego artykułu osobno wracają do osadzonej wersji angielskiej (`lang: "en"`, `outdated: false`). Zob. [i18n.md](i18n.md#localized-built-in-documentation).

### `GET /theme-assets/{theme_id}/{*path}`

Nie wymaga uwierzytelnienia. Udostępnia deklaratywne zasoby z listy dozwolonych (`.css`, `.svg`, `.png`, `.webp`, `.ico`, `.woff2`, `.woff`) z zarejestrowanych katalogowych wtyczek motywów. Ustawia `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'` dla `.svg`, `Cache-Control: public, max-age=31536000, immutable`, gdy `?v=` odpowiada skrótowi obliczonemu przy uruchomieniu, a w przeciwnym razie `Cache-Control: no-cache`. Zwraca `404` dla niedozwolonych rozszerzeń, nieznanych motywów, przechodzenia po ścieżkach lub ucieczek przez dowiązania symboliczne. Zob. [themes.md](themes.md).

### `GET /api/me`

Zwraca informacje o bieżącym użytkowniku. Wymaga uwierzytelnienia. `permissions` wymienia, co wywołujący może robić (zob. [Role i uprawnienia](roles-and-access-control.md#roles-and-permissions)); administracyjny klucz API ma wszystkie uprawnienia albo uprawnienia swojej roli, jeśli utworzono go z `--role`. `roles` to obowiązujące role. `role` to jedna rola do wyświetlenia: własna rola użytkownika albo, gdy obowiązują mapowania grup, najwyższa zmapowana rola wbudowana (lub pierwsza według nazwy zmapowana rola niestandardowa); dla tokenu API użytkownika niższa z tej roli i ograniczenia tokenu.

```json
{
  "name": "User Name",
  "email": "user@example.com",
  "role": "operator",
  "roles": ["operator"],
  "permissions": ["connections.connect", "credentials.self", "docs.view"],
  "groups": ["engineering"],
  "auth_type": "oidc",
  "vault_enabled": true,
  "vault_configured": true
}
```

### Role i uprawnienia

Wszystkie wymagają administracyjnego klucza API lub użytkownika z podanym uprawnieniem. Zmiany są zapisywane w administracyjnym dzienniku audytu. Reguły (nikt nie nadaje tego, czego sam nie ma, ostatni sposób zarządzania rolami jest zachowywany itd.) opisano w [Role i uprawnienia](roles-and-access-control.md#roles-and-permissions).

| Endpoint | Wymaga | |
|---|---|---|
| `GET /api/admin/permissions` | `admin.roles` lub `admin.users` | Wszystkie uprawnienia: `name`, `description`, `sensitive` |
| `GET /api/admin/roles` | `admin.roles` lub `admin.users` | Role wbudowane i niestandardowe wraz z ich uprawnieniami |
| `POST /api/admin/roles` | `admin.roles` | Tworzy rolę niestandardową: `{"name", "display_name", "description", "permissions": [...]}` |
| `PUT /api/admin/roles/{name}` | `admin.roles` | Zmienia nazwę wyświetlaną, opis i uprawnienia roli niestandardowej |
| `DELETE /api/admin/roles/{name}?reassign_to=ROLE` | `admin.roles` | Usuwa rolę niestandardową. Jeśli jest w użyciu, wymagane jest `reassign_to`; bez niego odpowiedzią jest `409` z `usage` wymieniającym użytkowników, mapowania i ograniczenia tokenów |
| `GET /api/users/{email}/access` | `admin.users` | Własna rola użytkownika, mające zastosowanie mapowania grup (`group_roles`), obowiązujące role oraz każde uprawnienie wraz z nadającymi je rolami |
| `GET /api/admin/admin-audit?limit=N` | `admin.audit` | Zmiany ról, użytkowników i mapowań, od najnowszych |
| `GET /api/me/token-roles` | zalogowany | Role, do których wywołujący może ograniczyć własne tokeny |

Zmiana lub usunięcie roli niestandardowej daje `403` (`that role grants permissions you don't hold`), gdy rola w obecnej postaci nadaje uprawnienie, którego wywołujący nie ma, oraz `403` z `count` (i `users` z ich listą, dla wywołującego z `admin.users`), gdy zmieniłoby to uprawnienia użytkownika, który ma lub miałby wówczas uprawnienie niedostępne dla wywołującego. Użytkownik jest liczony, gdy ma tę rolę bezpośrednio lub przez mapowanie grupy albo jest właścicielem tokenu API ograniczonego do niej. Ktoś, kto ma wszystkie uprawnienia, nie podlega temu ograniczeniu. Usunięcie z `reassign_to` roli używanej przez mapowanie grupy przepisuje też to mapowanie, więc wymaga wszystkich uprawnień, jak każda inna zmiana mapowania.

### `GET /auth/login`

Przekierowuje do dostawcy OIDC w celu uwierzytelnienia.

### `GET /auth/callback`

Endpoint wywołania zwrotnego OIDC. Obsługuje wymianę tokenów, tworzenie/aktualizację użytkownika i tworzenie sesji.

### `GET /auth/logout`

Czyści ciasteczko sesji i usuwa sesję uwierzytelniania.
