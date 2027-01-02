---
source_sha256: dee2de9a10343a54eea49ce1cc8eb99d26b99006408440471cc6a628f6900fe1
---

# Sesje SPICE i Proxmox VE

rustguac ma dwa typy sesji oparte na protokole zdalnego ekranu SPICE:

- **SPICE** (`spice`) łączy się bezpośrednio z serwerem SPICE, na przykład z konsolą maszyny wirtualnej libvirt/QEMU. Podaje się host, port i opcjonalnie hasło oraz ustawienia TLS, CA, podmiotu certyfikatu i proxy SPICE.
- **Konsola Proxmox VE** (`proxmox`) otwiera konsolę maszyny wirtualnej Proxmox VE. Podaje się adres URL API PVE, ID maszyny wirtualnej i token API. W chwili łączenia rustguac prosi API Proxmox o jednorazowy bilet SPICE i łączy się za jego pomocą. Token API jest jedynym przechowywanym sekretem.

Oba typy przechodzą przez wtyczkę SPICE guacd, więc przeglądarka nie potrzebuje klienta ani wtyczki SPICE.

Dla maszyn wirtualnych Proxmox VE należy używać typu Konsola Proxmox VE, a nie zwykłego SPICE. Bilety SPICE w Proxmox są jednorazowe i wygasają po około 30 sekundach, więc hasło zapisane we wpisie SPICE nie może zadziałać. Typ Proxmox pobiera nowy bilet przy każdym połączeniu.

## Wymagania

### guacd z obsługą SPICE

SPICE wymaga wtyczki SPICE guacd, `libguac-client-spice`. Upstreamowy guacamole-server jeszcze jej nie zawiera. rustguac dodaje ją własną łatką `008-spice-protocol.patch`, która zawiera upstreamowy pull request [apache/guacamole-server#688](https://github.com/apache/guacamole-server/pull/688) (GUACAMOLE-261). Do zbudowania potrzebny jest `libspice-client-glib-2.0-dev`, a guacd musi być skonfigurowany z `--with-spice`. Do działania potrzebny jest `libspice-client-glib-2.0-8`. Zob. [Łatki guacamole-server](installation.md#guacamole-server-patches).

| Metoda instalacji | SPICE w dołączonym guacd |
|----------------|----------------------------|
| Pakiet Debiana (`.deb`) | Tak, od **v1.12.0**. Pakiety od v1.9.0 do v1.11.0 były budowane bez SPICE. |
| Obraz Dockera | Tak, od **v1.9.8**. Obrazy od v1.9.0 do v1.9.7 kompilowały wtyczkę, ale nie zawierały biblioteki uruchomieniowej, z którą jest ona linkowana ([#195](https://github.com/sol1/rustguac/issues/195)). |
| `install.sh` (bare metal, Debian 13) | Tak. Instaluje `libspice-client-glib-2.0-dev` i buduje guacd z `--with-spice`. |
| RPM (`build-rpm.sh`) | Bez gwarancji. Budowanie RPM nie przekazuje `--with-spice` i nie uruchamia sprawdzenia wtyczek. |

`configure` guacd po cichu pomija protokół, którego biblioteki brakuje, nawet jeśli zażąda się go przez `--with-spice`. Właśnie w ten sposób wtyczka SPICE zniknęła z wymienionych wyżej buildów `.deb`. Buildy Dockera, `.deb` i `install.sh` uruchamiają teraz `scripts/check-guacd-plugins.sh` po `make install`, a budowanie kończy się błędem, jeśli brakuje wtyczki rdp, ssh, vnc lub spice albo `guacenc`.

Aby sprawdzić istniejącą instalację:

```bash
ls /opt/rustguac/lib/libguac-client-spice.so*
ldd /opt/rustguac/lib/libguac-client-spice.so.0 | grep "not found"
```

Pierwsze polecenie powinno wypisać wtyczkę, a drugie nie powinno wypisać niczego. Jeśli połączenie SPICE lub Proxmox nie działa, a guacd loguje `Support for protocol "spice" is not installed`, guacd nie ma działającej wtyczki SPICE. Należy zaktualizować do wydania, które ją zawiera (zob. tabelę powyżej).

### Dostęp sieciowy

| Skąd | Dokąd | Używane przez |
|------|----|---------|
| guacd | `hostname` i port serwera SPICE (lub port TLS) | SPICE |
| rustguac | API PVE, zwykle `https://<node>:8006` | Proxmox VE |
| guacd | Proxy SPICE zwracane przez Proxmox, zwykle `http://<node>:3128` | Proxmox VE |

rustguac i guacd działają na tym samym hoście lub w tym samym kontenerze. rustguac sam również rozwiązuje `hostname` SPICE na potrzeby sprawdzenia [listy dozwolonych sieci](#network-allowlists). Dla Proxmox nie wystarczy, że działa port 8006: sama konsola przechodzi przez proxy SPICE na porcie 3128 ([#218](https://github.com/sol1/rustguac/issues/218)).

### Vault (dla wpisów Połączeń)

Wpisy Połączeń, w tym token API Proxmox, są przechowywane w Vault lub OpenBao (zob. [Połączenia w Vault / OpenBao](integrations.md#vault--openbao-connections)). Bez Vault nadal można tworzyć oba typy sesji ad hoc przez [API](#ad-hoc-sessions-via-the-api).

## Wpisy SPICE

Administratorzy tworzą wpisy w edytorze Połączeń: należy wybrać **Nowy wpis**, a następnie ustawić **Typ** na **SPICE**.

| Pole | Pole wpisu | Opis |
|-------|-------------|-------------|
| Nazwa hosta | `hostname` | Nazwa hosta lub adres IP serwera SPICE (wymagane) |
| Port | `port` | Port SPICE (domyślnie 5900) |
| Hasło | `password` | Hasło / bilet SPICE. Przechowywane w Vault i nigdy nie odsyłane do przeglądarki. |
| Głębia kolorów | `color_depth` | 8, 16, 24 lub 32 bity. Domyślnie 24 bity. |
| Połącz przez TLS | `spice_tls` | Łączenie przez TLS. Zob. [SPICE TLS](#spice-tls). |
| Port TLS | `spice_tls_port` | Port TLS serwera, jeśli różni się od pola Port |
| Ignoruj certyfikat | `ignore_cert` | Akceptowanie dowolnego certyfikatu TLS (niebezpieczne) |
| Certyfikat CA | `spice_ca_cert` | Certyfikat CA w formacie PEM do weryfikacji certyfikatu TLS serwera (opcjonalne) |
| Podmiot certyfikatu | `spice_cert_subject` | Oczekiwany podmiot certyfikatu TLS, np. `OU=..., CN=...` (opcjonalne) |
| Proxy | `spice_proxy` | Adres URL proxy SPICE, np. `http://proxy.example.com:3128` (opcjonalne). Tylko wpisy i administratorzy: ignorowane w sesjach ad hoc od użytkowników niebędących administratorami. Proxy `http://` jest przekazywane do guacd jako adres, na który się rozwiązuje. |
| Pytaj o dane logowania przy łączeniu | `prompt_credentials` | Pytanie o dane logowania w chwili łączenia zamiast używania zapisanych |

Wpis SPICE bez zapisanego hasła również pyta o dane logowania w chwili łączenia: jego przycisk ma etykietę **Zaloguj...** zamiast **Połącz**. Podane w ten sposób dane logowania są używane tylko w tej sesji i nigdy nie są zapisywane (zob. [Pytanie o dane logowania](integrations.md#credential-prompting)).

Edytor nie ma pola Monitory dla wpisów SPICE. Aby wpis SPICE obsługiwał więcej niż jeden monitor, należy ustawić `max_monitors` przez [API wpisów](api.md#post-apiaddressbookfoldersscopefolderentries-admin) (zob. [Wiele monitorów](#multi-monitor)). Późniejsze zapisanie wpisu w edytorze ponownie usuwa `max_monitors`, więc należy ustawić je na końcu.

## Wpisy konsoli Proxmox VE

Należy ustawić **Typ** na **Konsola Proxmox VE**.

| Pole | Pole wpisu | Opis |
|-------|-------------|-------------|
| Adres URL API PVE | `proxmox_url` | Bazowy adres URL API PVE ze schematem i portem, np. `https://pve.example.internal:8006` (wymagane). Tylko schemat, host i port: adres URL ze ścieżką, zapytaniem lub nazwą użytkownika jest odrzucany. |
| Węzeł | `proxmox_node` | Węzeł klastra, na którym działa maszyna wirtualna. Opcjonalne: pozostawienie pustego pola powoduje [automatyczne wykrycie węzła](#node-auto-detection). |
| ID maszyny wirtualnej | `proxmox_vmid` | ID maszyny wirtualnej QEMU, której konsolę należy otworzyć (wymagane) |
| ID tokenu | `proxmox_token_id` | ID tokenu API, `user@realm!tokenid`, np. `rustguac@pve!rustguac` |
| Sekret tokenu | `proxmox_token_secret` | Sekret tokenu API (część UUID), np. `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`. Tylko do zapisu: zob. [Jak przechowywany jest token](#how-the-token-is-stored). |
| Głębia kolorów | `color_depth` | 8, 16, 24 lub 32 bity. Domyślnie 24 bity. |
| Monitory | `max_monitors` | Od 1 do 4 w edytorze. System gościa musi obsługiwać więcej niż jeden ekran SPICE (head). Zob. [Wiele monitorów](#multi-monitor). |
| Weryfikuj certyfikat TLS klastra PVE | `proxmox_verify_tls` | Domyślnie włączone (wpis bez tego pola weryfikuje). Zob. [Weryfikacja TLS dla Proxmox](#tls-verification-for-proxmox). |

Na liście wpisów kolumna Host pokazuje adres URL API i ID maszyny wirtualnej (`https://pve.example.internal:8006 · VM 100`). Kolumna Użytkownik pokazuje ID tokenu. Wpisy Proxmox nigdy nie pytają o dane logowania: wystarcza im token.

## Wspólne ustawienia wpisów

Te sekcje edytora dotyczą obu typów:

- **Schowek**: *Wyłącz kopiowanie ze schowka* i *Wyłącz wklejanie do schowka* są przekazywane do wtyczki SPICE guacd jako `disable-copy` / `disable-paste` (zob. [Kontrola schowka](security.md#clipboard-control)).
- **Ustawienia nagrywania**: rustguac nagrywa sesje SPICE i Proxmox tak samo jak każdą inną sesję, w formacie Guacamole, a nadpisania dla poszczególnych wpisów działają tak samo. Zapis terminala dotyczy tylko SSH.
- **Tunel SSH / hosty pośrednie**: zob. [Tunele SSH i hosty pośrednie](#ssh-tunnels-and-jump-hosts).

Edytor nie pokazuje dla tych typów ustawień przesyłania plików, Wake-on-LAN, RemoteApp ani Wydajności wideo. Dźwięk nie jest włączany w sesjach SPICE: rustguac zawsze wysyła do guacd `enable-audio=false`.

## Token API Proxmox

### Format i uprawnienia

Token API Proxmox składa się z dwóch części:

- **ID tokenu**: `user@realm!tokenid`, na przykład `rustguac@pve!rustguac`. Ta część nie jest tajna, a rustguac pokazuje ją na liście Połączeń.
- **Sekret tokenu**: UUID, na przykład `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`.

rustguac łączy je w `user@realm!tokenid=secret` i wysyła w każdym żądaniu do API PVE jako nagłówek `Authorization: PVEAPIToken=...`.

Na docelowej maszynie wirtualnej token potrzebuje:

| Uprawnienie | Potrzebne do |
|-----------|------------|
| `VM.Console` | Otwarcia konsoli (wywołanie `spiceproxy`) |
| `VM.Audit` | [Automatycznego wykrywania węzła](#node-auto-detection), gdy pole Węzeł jest puste |

Jeśli sekret jest pusty, rustguac traktuje ID tokenu jako kompletny ciąg `id=secret`. API akceptuje tę postać, ale nie należy jej używać we wpisie Połączeń: ID tokenu jest pokazywane na liście Połączeń i zwracane do przeglądarki, więc umieszczony tam sekret zostałby ujawniony. Należy używać obu pól.

### Jak przechowywany jest token

- Token jest zapisywany wraz z resztą wpisu w Vault, na przykład pod `rustguac/shared/<folder>/<entry>` (zob. [Struktura ścieżek KV v2](integrations.md#kv-v2-path-structure)).
- Sekret jest **tylko do zapisu**. Żaden endpoint odczytu go nie zwraca. Zamiast tego wpisy zawierają wartość logiczną `has_proxmox_token_secret`, a edytor pokazuje w polu Sekret tokenu tekst *(pozostaw puste, aby zachować obecne)*.
- Zapisanie edytora z pustym polem sekretu zachowuje zapisany sekret. Aktualizacje przez API, które pomijają `proxmox_token_secret`, również go zachowują (zob. [`PUT .../entries/:entry`](api.md#put-apiaddressbookfoldersscopefolderentriesentry-admin)).
- Przenoszenie lub klonowanie wpisu odbywa się na serwerze na podstawie zapisanego wpisu, więc sekret tokenu pozostaje przy nim (od v1.10.3).
- Bilet SPICE nigdy nie jest zapisywany. rustguac pobiera nowy przy każdym połączeniu.

### Automatyczne wykrywanie węzła

API konsoli działa per węzeł (`/nodes/{node}/qemu/{vmid}/spiceproxy`). Jeśli pole **Węzeł** jest puste, rustguac najpierw wywołuje `GET /api2/json/cluster/resources?type=vm` i bierze `node` maszyny wirtualnej o danym ID. To samo wyszukiwanie wykonuje interfejs webowy Proxmox. Można wtedy wskazać w polu **Adres URL API PVE** dowolny węzeł klastra i podać tylko ID maszyny wirtualnej, a konsola nadal się otworzy po migracji maszyny wirtualnej na inny węzeł.

Jeśli wyszukiwanie nie znajdzie maszyny wirtualnej, połączenie kończy się błędem `VM <id> not found in the cluster (check the VM id, or that the token can see it)`. Oznacza to, że ID maszyny wirtualnej jest błędne albo token nie ma uprawnienia `VM.Audit` na tej maszynie wirtualnej.

### Jednorazowy bilet SPICE i przepływ przez proxy

Każde połączenie przebiega według następującej sekwencji:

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

1. rustguac odczytuje wpis i jego token z Vault (albo pobiera je z żądania ad hoc).
2. Jeśli pole Węzeł jest puste, rustguac wyszukuje węzeł na podstawie ID maszyny wirtualnej.
3. rustguac wywołuje endpoint `spiceproxy`. Odpowiedź zawiera:
   - `host`: nieprzezroczysty token routingu (`pvespiceproxy:...`), za pomocą którego proxy SPICE odnajduje maszynę wirtualną
   - `proxy`: adres URL proxy, przez które należy się połączyć
   - `tls-port`: port TLS do użycia
   - `password`: jednorazowy bilet
   - `ca`: CA klastra
   - `host-subject`: oczekiwany podmiot certyfikatu
4. rustguac od razu przekazuje te dane do guacd, w tym samym żądaniu. Bilet jest ważny przez około 30 sekund i można go użyć raz. rustguac nigdy nie loguje tokenu ani biletu. Gdy wywołanie Proxmox się nie powiedzie, błąd podaje status HTTP i wskazówkę, a własny komunikat Proxmox trafia tylko do logu rustguac; tylko udana odpowiedź zawiera bilet, a ten nigdy nie trafia do komunikatu błędu ani do logu.
5. guacd łączy się z proxy SPICE, które przekazuje połączenie do konsoli maszyny wirtualnej. SPICE w Proxmox działa tylko przez TLS, więc rustguac wysyła do guacd wyłącznie port TLS.

Adres URL proxy jest taki, jaki zwróci Proxmox, a Proxmox podaje **nazwę** węzła, a nie adres użyty w `proxmox_url` (na przykład `http://pve.example.internal:3128`). rustguac nie wysyła nadpisania `proxy`, więc Proxmox sam wybiera proxy, domyślnie węzeł, który obsłużył żądanie API. Jeśli nie używa się hostów pośrednich, maszyna, na której działają rustguac i guacd, musi umieć rozwiązać tę nazwę i połączyć się z nią na porcie 3128.

Lista Aktywne sesje pokazuje nazwę hosta sesji Proxmox jako token routingu Proxmox (`pvespiceproxy:...`), a nie jako nazwę węzła.

## SPICE TLS

### Bezpośrednie wpisy SPICE

| Ustawienie | Skutek |
|---------|--------|
| **Połącz przez TLS** wyłączone | Zwykłe SPICE do `hostname:port`. |
| **Połącz przez TLS** włączone | rustguac wysyła do guacd tylko port TLS, bez zwykłego portu, więc połączenie odbywa się wyłącznie przez TLS. **Port TLS** to port TLS serwera. Jeśli jest pusty, połączenie TLS używa pola **Port**. |
| **Certyfikat CA** | CA w formacie PEM używane do weryfikacji certyfikatu serwera, dla serwerów, których certyfikat nie jest podpisany przez publiczne CA (np. CA libvirt lub CA klastra Proxmox). |
| **Podmiot certyfikatu** | Przypina oczekiwany podmiot certyfikatu, np. `OU=PVE Cluster Node,CN=pve.example.internal`. Gdy jest ustawiony, guacd sprawdza podmiot certyfikatu zamiast nazwy hosta. |
| **Ignoruj certyfikat** | Wyłącza weryfikację certyfikatu. Tylko do testów lub dla ekranów z certyfikatem samopodpisanym, których nie da się zweryfikować w inny sposób. |
| **Proxy** | guacd łączy się przez to proxy SPICE, np. `http://proxy.example.com:3128`. |

### Weryfikacja TLS dla Proxmox

W przypadku wpisów Proxmox jedno ustawienie, **Weryfikuj certyfikat TLS klastra PVE** (`proxmox_verify_tls`), steruje oboma połączeniami TLS. Jest włączone, chyba że wpis (lub żądanie API) ustawia je na `false`:

| | Włączone (domyślnie) | Wyłączone |
|-|--------------|-----|
| API PVE (`proxmox_url`) | Weryfikowany względem systemowego magazynu zaufanych certyfikatów maszyny (lub kontenera), na której działa rustguac, oraz `[proxmox] ca_file`, albo akceptowany na podstawie przypiętego odcisku z `[proxmox] tls_fingerprints` | Certyfikat nie jest weryfikowany |
| Konsola SPICE | Weryfikowany względem CA klastra (`ca`) i przypięty do podmiotu certyfikatu (`host-subject`), obu pochodzących z odpowiedzi `spiceproxy` | Certyfikat nie jest weryfikowany |

Przy wyłączonej weryfikacji token API i bilet konsoli trafiają do każdego, kto odpowie pod adresem API, więc każdy na ścieżce sieciowej między rustguac a klastrem może przechwycić token. rustguac zapisuje ostrzeżenie w logu dla każdej sesji działającej z wyłączoną weryfikacją.

Proxmox dostarcza samopodpisane CA klastra. Jeśli API PVE nie ma certyfikatu od CA, któremu host rustguac już ufa, należy dodać jeden wiersz do `config.toml` (zob. [Sekcja `[proxmox]`](configuration.md#proxmox-section)) i zrestartować rustguac:

```toml
[proxmox]
# Albo zaufaj CA klastra (skopiuj /etc/pve/pve-root-ca.pem z dowolnego węzła):
ca_file = "/etc/rustguac/pve-root-ca.pem"
# albo przypnij sam certyfikat API (jeden odcisk na adres URL węzła):
tls_fingerprints = ["AB:CD:...:EF"]
```

Przy `ca_file` certyfikat API musi zawierać nazwę lub adres użyty w `proxmox_url`. Własne certyfikaty węzłów Proxmox zawierają nazwę węzła, jego FQDN i jego adresy. Przypięty odcisk jest akceptowany niezależnie od nazw i wystawcy certyfikatu; można go znaleźć na węźle w **System > Certificates** albo poleceniem `openssl x509 -in /etc/pve/local/pve-ssl.pem -noout -fingerprint -sha256` na węźle (jeśli zainstalowano własny certyfikat, należy użyć `pveproxy-ssl.pem`). Gdy rustguac odrzuca certyfikat, błąd podaje odcisk tego certyfikatu i te ustawienia; przed przypięciem odcisku należy porównać go z odciskiem węzła.

#### Aktualizacja z wersji 1.17.3 lub wcześniejszej

Weryfikacja była wcześniej domyślnie wyłączona. Teraz jest włączona dla każdej sesji Proxmox, której wpis lub żądanie nie stanowi inaczej:

- Wpisy zapisane w edytorze Połączeń z odznaczonym polem wyboru przechowują `proxmox_verify_tls: false`, więc nadal łączą się bez weryfikacji, z ostrzeżeniem w logu. Pole wyboru należy zaznaczyć, gdy klaster stanie się zaufany.
- Wpisy utworzone przez API bez tego pola oraz sesje ad hoc przez API bez niego teraz weryfikują certyfikat. Wobec samopodpisanego klastra kończą się błędem `Proxmox node lookup failed: PVE API TLS: the certificate could not be verified ...` (lub `Proxmox SPICE broker failed: ...`), dopóki nie zostanie ustawione `[proxmox] ca_file` lub `tls_fingerprints`.

## Tunele SSH i hosty pośrednie

Oba typy sesji mogą przechodzić przez łańcuch hostów pośrednich SSH. Łańcuch konfiguruje się w sekcji **Tunel SSH / hosty pośrednie** w edytorze wpisu lub za pomocą `jump_hosts` w żądaniu API. Działanie łańcucha i poświadczenia dla poszczególnych przeskoków opisano w [Tunel SSH / wieloetapowe hosty pośrednie](integrations.md#ssh-tunnel--multi-hop-jump-hosts).

**SPICE.** Tunel przekierowuje do serwera SPICE. Przy włączonym TLS przekierowuje do portu TLS (lub do pola Port, gdy Port TLS jest pusty), w przeciwnym razie do zwykłego portu. guacd łączy się następnie z lokalnym końcem tunelu na `127.0.0.2`. Serwer przedstawia ten sam certyfikat w obu przypadkach, więc sprawdzenie **Podmiotu certyfikatu** przechodzi również przy tunelowaniu. Bez podmiotu guacd sprawdza certyfikat względem nazwy hosta, z którą się łączy, czyli `127.0.0.2`, a z nią certyfikat nie będzie zgodny. Dla tunelowanych wpisów TLS należy ustawić **Podmiot certyfikatu**.

**Proxmox VE.** rustguac sam buduje tunele, dwa przez ten sam łańcuch:

1. **API PVE.** rustguac wywołuje `cluster/resources` i `spiceproxy` przez tunel do hosta i portu API (8006, gdy adres URL nie zawiera portu). Wywołania nadal podają nazwę hosta API, więc certyfikat jest weryfikowany tak samo jak przy połączeniu bezpośrednim (przy włączonej opcji **Weryfikuj**, domyślnie).
2. **Proxy SPICE.** rustguac tuneluje do hosta i portu proxy zwróconych przez Proxmox (3128, gdy port nie jest podany) i kieruje guacd do lokalnego końca tunelu. Połączenie SPICE TLS przebiega wewnątrz tunelu CONNECT proxy. Przy włączonej opcji **Weryfikuj** certyfikat konsoli jest więc nadal sprawdzany względem CA klastra i podmiotu.

Przy hostach pośrednich nazwę węzła proxy rozwiązuje ostatni bastion, więc tylko bastion musi ją rozwiązywać, a nie host rustguac. Awarie tuneli są zgłaszane jako `Proxmox API tunnel failed: ...` lub `Proxmox SPICE proxy tunnel failed: ...`.

## Listy dozwolonych sieci

Cele SPICE i Proxmox są sprawdzane względem `vnc_allowed_networks` (zob. [Listy dozwolonych sieci](security.md#network-allowlists-ssrf-protection) oraz [Listy dozwolonych połączeń](configuration.md#connection-allowlists)). Podobnie jak pozostałe listy dozwolonych sieci, domyślnie obejmuje tylko localhost:

```toml
# Klucz najwyższego poziomu: umieścić przed nagłówkiem jakiejkolwiek [sekcji]
vnc_allowed_networks = ["127.0.0.0/8", "::1/128", "192.0.2.0/24"]
```

To, co jest sprawdzane, zależy od tego, kto tworzy sesję:

| Cel | Wpis Połączeń lub administrator | Sesja ad hoc użytkownika niebędącego administratorem |
|--------|-----------------------------|---------------------------------|
| `hostname` SPICE (bez hostów pośrednich) | `vnc_allowed_networks` | `vnc_allowed_networks` |
| Host z `proxmox_url` Proxmox | Nie jest sprawdzany | `vnc_allowed_networks` |
| Proxy SPICE zwrócone przez Proxmox | Nie jest sprawdzane | `vnc_allowed_networks` |
| Pierwszy host pośredni | Nie jest sprawdzany | `ssh_allowed_networks` |
| Wszystko za hostem pośrednim | Nie jest sprawdzane (rozwiązuje to bastion) | Nie jest sprawdzane (rozwiązuje to bastion) |

Klastry Proxmox we wpisach oraz w sesjach tworzonych przez administratorów nie są sprawdzane względem listy dozwolonych, ponieważ klastry często znajdują się poza sieciami docelowymi; nadal nie mogą być własnym adresem rustguac, `127.0.0.2`. W przypadku użytkowników niebędących administratorami rustguac sprawdza adres URL API Proxmox i proxy SPICE, ponieważ sam wywołuje API, a guacd łączy się potem z dowolnym proxy wskazanym przez API. Każdy adres, na który rozwiązuje się host API, musi mieścić się w `vnc_allowed_networks`. Odrzucony cel Proxmox kończy się błędem, który zaczyna się od `Proxmox API: host ...` lub `Proxmox SPICE proxy: host ...` i kończy na `not in the allowed network list` (zob. [Sesje ad hoc tworzone przez użytkowników niebędących administratorami](security.md#ad-hoc-sessions-from-non-admins)).

rustguac rozwiązuje host API raz i wykonuje wywołania API na ten adres, zachowując nazwę na potrzeby TLS. Nie podąża za przekierowaniami z API i nie używa do tych wywołań `HTTP_PROXY` / `HTTPS_PROXY` ze swojego środowiska. Gdy API odrzuca wywołanie, błąd podaje status HTTP i wskazówkę (dla 401 i 403); własne uzasadnienie PVE trafia do logu rustguac, a nie do osoby, która zażądała sesji.

guacd otrzymuje adres, który przeszedł kontrolę, nigdy nazwę, którą rozwiązywałby ponownie: zawsze dla proxy SPICE, a dla `hostname` SPICE zgodnie z opisem w [Listach dozwolonych sieci](security.md#network-allowlists-ssrf-protection). W sesji ad hoc użytkownika niebędącego administratorem oznacza to, że certyfikat serwera SPICE wystawiony na nazwę wymaga ustawienia **Podmiot certyfikatu** (lub **Ignoruj certyfikat**).

## Sesje ad hoc przez API

Sesje ad hoc SPICE i Proxmox tworzy się za pomocą [`POST /api/sessions`](api.md#post-apisessions), co wymaga roli **poweruser** lub wyższej. Formularz na stronie **Sesje** i linki szybkiego połączenia (`GET /api/connect`) oferują tylko SSH, RDP, VNC i sesje webowe (oraz VDI na stronie Sesje). Żaden z nich nie może uruchomić sesji SPICE ani Proxmox.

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

Z TLS, przypiętym podmiotem i proxy SPICE:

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

`proxmox_node` zostało pominięte, więc rustguac automatycznie wykrywa węzeł. Certyfikat API jest weryfikowany (zob. [Weryfikacja TLS dla Proxmox](#tls-verification-for-proxmox)). To samo żądanie przez bastion:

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

Pełne listy pól znajdują się pod [`POST /api/sessions`](api.md#post-apisessions). Odpowiedź zawiera `client_url` i `ws_url`, tak jak w przypadku każdej innej sesji. rustguac pobiera bilet Proxmox podczas tworzenia sesji, więc sesję należy otworzyć niezwłocznie. Przekazywanie sesji do przeglądarki bez logowania OIDC opisuje [Integracja headless przez API](api.md#headless-api-integration).

Do zarządzania wpisami przez API służy [`POST /api/addressbook/folders/:scope/:folder/entries`](api.md#post-apiaddressbookfoldersscopefolderentries-admin) z `"type": "spice"` lub `"type": "proxmox"` oraz tymi samymi polami `spice_*` / `proxmox_*`.

## Wiele monitorów

Sesje SPICE i Proxmox mogą obejmować więcej niż jeden monitor. `max_monitors` to łączna liczba monitorów (domyślnie 1). guacd otrzymuje `secondary-monitors = max_monitors - 1`. Ustawia się to polem **Monitory** we wpisach Proxmox (od 1 do 4) albo za pomocą `max_monitors` w żądaniu wpisu lub sesji.

System gościa musi udostępniać więcej niż jeden ekran (head). Gość Windows udostępnia każdy ekran jako osobne urządzenie QXL; gość Linux używa jednego urządzenia QXL z kilkoma ekranami. W kliencie panel Sterowanie wyświetla listę monitorów. Każdy dodatkowy monitor otwiera się we własnym oknie przeglądarki, dlatego należy zezwolić na wyskakujące okna dla witryny rustguac. Każde okno należy przeciągnąć na fizyczny wyświetlacz i nacisnąć F11, aby przełączyć je na pełny ekran.

## Rozwiązywanie problemów

API zwraca błędy jako `400` z `{"error": "validation error: ..."}`. Log rustguac zawiera ten sam komunikat pod `Session creation failed`.

**guacd loguje `Support for protocol "spice" is not installed`:**
- guacd nie ma działającej wtyczki SPICE. Dotyczyło to obrazów Dockera od v1.9.0 do v1.9.7 ([#195](https://github.com/sol1/rustguac/issues/195)) oraz pakietów `.deb` od v1.9.0 do v1.11.0. Należy zaktualizować, a następnie sprawdzić poleceniami z sekcji [Wymagania](#guacd-with-spice-support).
- W przypadku własnego buildu guacd należy zainstalować `libspice-client-glib-2.0-dev` i skonfigurować z `--with-spice`. Bez tej biblioteki `configure` pomija SPICE bez żadnego błędu.

**Połączenie Proxmox się zawiesza, choć nazwa węzła została wykryta automatycznie:**
- Działające automatyczne wykrywanie dowodzi tylko, że port 8006 (API) jest osiągalny. Konsola potrzebuje też proxy SPICE na porcie 3128 węzła zwróconego przez Proxmox ([#218](https://github.com/sol1/rustguac/issues/218)). Należy sprawdzić, czy maszyna, na której działa guacd, może się z nim połączyć.
- Należy sprawdzić wartość `proxy=` w linii logu rustguac `Creating Proxmox VE SPICE console session`. Jest to **nazwa** węzła (np. `http://pve.example.internal:3128`), nawet gdy `proxmox_url` używa adresu IP, ponieważ właśnie to zwraca API Proxmox. Należy upewnić się, że ta nazwa rozwiązuje się z hosta rustguac (lub z wnętrza kontenera w przypadku Dockera). Niezawodnym rozwiązaniem jest DNS. Można też kierować ruch przez [host pośredni](#ssh-tunnels-and-jump-hosts), który potrafi rozwiązać tę nazwę.

**`Proxmox node lookup failed: ...`:**
- `VM <id> not found in the cluster (check the VM id, or that the token can see it)`: ID maszyny wirtualnej jest błędne albo token nie ma uprawnienia `VM.Audit` na tej maszynie wirtualnej.
- `PVE spiceproxy returned HTTP 401` (lub inny status) podczas wyszukiwania: komunikat pochodzi z tego samego typu błędu co wywołanie konsoli, więc może wspominać `spiceproxy`, choć nieudanym wywołaniem było `cluster/resources`. Należy sprawdzić ID tokenu i sekret.

**`Proxmox SPICE broker failed: PVE spiceproxy returned HTTP <code>: <hint>`:**
- Wywołanie `spiceproxy` się nie powiodło. Błąd podaje status, ze wskazówką dla 401 (token) i 403 (uprawnienia). Własne wyjaśnienie Proxmox (błędny węzeł, maszyna wirtualna, która nie działa, ekran nieustawiony na SPICE, brak uprawnienia `VM.Console`) znajduje się w logu rustguac jako `Proxmox VE API call refused`; nie jest przekazywane wywołującemu, ponieważ odpowiedź mogłaby pochodzić od dowolnej usługi pod tym adresem.
- Jeśli pole **Węzeł** ustawiono ręcznie, musi ono odpowiadać węzłowi, na którym działa maszyna wirtualna. Pozostawienie go pustego powoduje automatyczne wykrycie węzła.

**`PVE API TLS: the certificate could not be verified ...`:**
- Opcja **Weryfikuj certyfikat TLS klastra PVE** jest włączona (domyślnie), a rustguac nie ufa certyfikatowi API. Należy ustawić `[proxmox] ca_file` lub `tls_fingerprints` w `config.toml` i zrestartować rustguac; błąd podaje odcisk SHA-256 certyfikatu. Zob. [Weryfikacja TLS dla Proxmox](#tls-verification-for-proxmox).

**`PVE API transport error: ...`:**
- rustguac nie mógł połączyć się z API PVE. Możliwe przyczyny to błędny host lub port, zapora sieciowa lub przekroczenie limitu czasu (10 sekund na połączenie, 15 sekund łącznie).

**`PVE spiceproxy response parse error: ...`:**
- API odpowiedziało, ale bez oczekiwanych pól `host`, `proxy`, `tls-port` lub `password`.

**`Proxmox sessions require proxmox_url` / `Proxmox sessions require proxmox_vmid` / `hostname is required for SPICE sessions`:**
- We wpisie lub żądaniu brakuje wymaganego pola.

**`Proxmox API: ...` / `Proxmox SPICE proxy: ...` / `jump host: ...` z `not in the allowed network list`:**
- Sesja ad hoc użytkownika niebędącego administratorem została odrzucona przez listę dozwolonych sieci. Zob. [Listy dozwolonych sieci](#network-allowlists).

**`host ...` kończące się na `not in the allowed network list` dla wpisu SPICE:**
- Należy dodać sieć serwera SPICE do `vnc_allowed_networks`. Jest to klucz najwyższego poziomu, więc należy umieścić go przed nagłówkiem jakiejkolwiek `[section]`, w przeciwnym razie zostanie zignorowany.

**Link szybkiego połączenia dla wpisu SPICE lub Proxmox kończy się błędem `Unknown session type: ...`:**
- `GET /api/connect` obsługuje tylko wpisy SSH, RDP, VNC i webowe. Wpis Proxmox nie ma hasła, więc link może najpierw pokazać formularz danych logowania. Takie wpisy należy otwierać ze strony Połączenia lub za pomocą [`POST .../entries/:entry/connect`](api.md#post-apiaddressbookfoldersscopefolderentriesentryconnect).
