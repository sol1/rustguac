---
source_sha256: 907772b515909c08547f08e629c80c94ce0f1583816711e4fdbc0ce1185bf019
---

# Przegląd

## Czym jest rustguac?

rustguac to lekki zamiennik aplikacji webowej Apache Guacamole w Javie, napisany w Rust. Zapewnia dostęp zdalny z poziomu przeglądarki do SSH, RDP, VNC, sesji przeglądarki internetowej oraz kontenerów pulpitów VDI za pośrednictwem [guacd](https://github.com/apache/guacamole-server), demona protokołu Guacamole.

rustguac znajduje się między przeglądarkami internetowymi a guacd i przekazuje protokół Guacamole przez WebSockety. Zarządza cyklem życia sesji, uwierzytelnianiem, nagrywaniem sesji, orkiestracją kontenerów VDI oraz przechowywaniem połączeń w Vault.

Funkcja połączeń (główny interfejs dla użytkowników) wymaga HashiCorp Vault lub OpenBao do przechowywania danych logowania. Bez nich rustguac oferuje wyłącznie połączenia ad hoc (**Połącz z hostem** obok pola wyszukiwania lub przez API). Konfigurację, w tym skrypt pomocniczy `contrib/vault-quickstart.sh`, opisano w sekcji [Połączenia w Vault / OpenBao](integrations.md#vault--openbao-connections).

## Dlaczego nie Apache Guacamole?

Apache Guacamole to dojrzała platforma o bogatych możliwościach. rustguac jest wyspecjalizowaną alternatywą dla organizacji, które chcą:

- **Bez stosu Javy**: rustguac to pojedynczy plik binarny w Rust. Bez Tomcata, bez plików WAR, bez strojenia JVM.
- **Projekt nastawiony na bezpieczeństwo**: listy dozwolonych CIDR, TLS wszędzie, przesyłanie plików szyfrowane LUKS, integracja z Vault, ograniczanie liczby żądań, dziennik audytu.
- **Prostsze wdrożenie**: jeden plik binarny + guacd. Instalacja jednym skryptem lub z obrazu Docker.
- **Pulpity VDI**: efemeryczne kontenery Docker dają każdemu użytkownikowi na żądanie odizolowany pulpit Linux. Infrastruktura maszyn wirtualnych nie jest potrzebna.
- **Połączenia w Vault**: dane logowania połączeń są przechowywane w HashiCorp Vault / OpenBao KV v2. Dane logowania nigdy nie trafiają do przeglądarki.
- **Integracja zero-trust**: współpracuje z [Knocknoc](https://knocknoc.io), zapewniając kontrolę dostępu sieciowego opartą na tożsamości na warstwie HAProxy.

## Podobieństwa do Apache Guacamole

rustguac i Apache Guacamole mają wspólne fundamenty:

- **guacd**: oba używają guacd z [guacamole-server](https://github.com/apache/guacamole-server) do translacji protokołów. To ten sam sprawdzony w boju demon napisany w C.
- **Protokół Guacamole**: protokół przesyłowy między aplikacją webową a guacd jest identyczny. rustguac używa tego samego formatu instrukcji, tej samej biblioteki klienckiej JavaScript (`guac-common-js`) i tego samego ramkowania WebSocket.
- **Nagrywanie sesji**: nagrania mają standardowy format Guacamole i można je odtwarzać w dołączonym odtwarzaczu.
- **Obsługa SSH/RDP/VNC**: te same backendy protokołów dostarczane przez guacd. rustguac dodaje do tego typy sesji przeglądarki internetowej i kontenerów VDI.

## Główne różnice w stosunku do Apache Guacamole

| Funkcja | Apache Guacamole | rustguac |
|---------|-----------------|----------|
| **Środowisko uruchomieniowe** | Java (Tomcat + Guice + Jersey) | Rust (pojedynczy plik binarny) |
| **Baza danych** | MySQL/PostgreSQL | SQLite (wbudowana) |
| **Przechowywanie danych logowania** | Tabele bazy danych | Vault KV v2 (wyłącznie po stronie serwera) |
| **Uwierzytelnianie** | LDAP, RADIUS, TOTP, SAML, baza danych | OIDC SSO + klucze API |
| **Sesje webowe** | Nieobsługiwane | Chromium lub Firefox w kontenerze dla każdej sesji albo na hoście |
| **Efemeryczne klucze SSH** | Nieobsługiwane | Para kluczy Ed25519 dla każdej sesji |
| **Szyfrowanie przesyłanych plików** | Nieobsługiwane | LUKS + zarządzanie kluczami w Vault |
| **Wieloskokowe tunele SSH** | Nieobsługiwane | Łańcuch wielu bastionów SSH do osiągania odizolowanych celów |
| **Listy dozwolonych sieci** | Nieobsługiwane | Listy dozwolonych CIDR dla każdego protokołu |
| **Ograniczanie liczby żądań** | Brak wbudowanego | Na adres IP, na endpoint (tower_governor) |
| **Integracja z reverse proxy** | Ogólna | Przykłady dla HAProxy + Knocknoc |
| **Udostępnianie sesji** | Udostępnianie połączeń | Linki udostępniania (tylko podgląd lub współpraca) |
| **Kontrola schowka** | Nie dla pojedynczego połączenia | Wyłączanie kopiowania/wklejania dla każdego wpisu |
| **Autouzupełnianie w sesjach webowych** | Nieobsługiwane | Natywne autouzupełnianie Chromium z danych logowania w Vault |
| **Lista dozwolonych domen** | Nieobsługiwane | Ograniczenie domen dla każdego wpisu przez --host-rules |
| **Kontenery VDI** | Nieobsługiwane | Efemeryczne kontenery pulpitów Docker dla każdego użytkownika |

## Architektura

```
Browser (HTML/JS)
    |
    | WebSocket over HTTPS
    v
rustguac (Rust, axum)
    |
    | TLS (Guacamole protocol)
    v
guacd (C, from guacamole-server)
    |
    +---> SSH server (for SSH sessions)
    +---> RDP server (for RDP sessions)
    +---> VNC server (for VNC sessions)
    +---> Xvnc display (for web browser sessions)
    |         |
    |         +---> Chromium (kiosk mode)
    +---> Docker container :3389 (for VDI sessions)
              |
              +---> xrdp + desktop (xfce4, etc.)
```

W przypadku sesji SSH, RDP, VNC i przeglądarki internetowej opcjonalny wieloskokowy łańcuch tuneli SSH może kierować połączenie przez jeden lub więcej hostów bastionowych. Sesje VDI łączą się z lokalnymi kontenerami Docker i nie korzystają z tuneli.

```
Browser -> rustguac -> SSH tunnel (hop 1) -> SSH tunnel (hop 2) -> ... -> guacd -> target
```

Oba odcinki są domyślnie szyfrowane: HTTPS między przeglądarkami a rustguac, TLS między rustguac a guacd.

## Typy sesji

### SSH

Łączy guacd bezpośrednio z docelowym serwerem SSH. Obsługuje uwierzytelnianie hasłem, kluczem prywatnym i efemeryczną parą kluczy. Renderowaniem terminala zajmuje się wtyczka SSH guacd z typem terminala `xterm-256color`.

Przesyłanie plików SFTP odbywa się bezpośrednio między przeglądarką a docelowym serwerem SSH (żadne pliki nie są przechowywane na serwerze rustguac).

Obsługuje opcjonalne [wieloskokowe łańcuchy tuneli SSH](#ssh-tunnel--jump-hosts), aby docierać do celów przez hosty bastionowe.

**Polecenie** wpisu (`ssh_command`) uruchamia program zamiast powłoki logowania, a sesja kończy się, gdy program się zakończy. Przykładem jest dostęp do bazy danych bez protokołu bazodanowego: wpis SSH do bastionu z zainstalowanymi klientami, z poleceniem `psql -h db.internal -U alice appdb` (albo `mysql`, `sqlcmd`, `mongosh`, `sqlplus`). Login SSH pochodzi jak zwykle z Vault; hasło do bazy danych wpisuje się w monicie klienta lub jest odczytywane z bastionu (`~/.pgpass`, `~/.my.cnf`), nigdy nie umieszcza się go w poleceniu, które widzi każdy, kto widzi wpis. Przy włączonym zapisie terminala nagrywana jest cała sesja. Wyjście do powłoki z samego klienta (`\!` w `psql`) nadal prowadzi do powłoki bastionu, więc jeśli ma to znaczenie, należy ograniczyć konto na bastionie (na przykład za pomocą `ForceCommand` w `sshd_config`).

### RDP

Łączy guacd z docelowym serwerem RDP. Obsługuje nazwę użytkownika/hasło, domenę oraz różne ustawienia RDP (tryb zabezpieczeń, ignorowanie certyfikatu, zmiana rozmiaru ekranu). Przekierowanie dysku zapewnia przesyłanie plików przez katalog tworzony dla każdej sesji na serwerze rustguac. Opcjonalne przekierowanie drukarki domyślnie wysyła zdalne zadania drukowania do przeglądarki jako pliki PDF do pobrania. Ustawienie `rdp.printing_method = "trigger_print"` otwiera lokalne okno drukowania przeglądarki bez wyświetlania pliku PDF. Korzysta ono z osobnego urządzenia RDP, nie wymaga przesyłania plików przez dysk i wymaga Ghostscript na hoście guacd. Administrator musi włączyć `rdp.allow_printing`.

Obsługuje opcjonalne [wieloskokowe łańcuchy tuneli SSH](#ssh-tunnel--jump-hosts) oraz [uwierzytelnianie Kerberos NLA](integrations.md#rdp-kerberos-nla-authentication).

**Połącz z sesją konsoli** we wpisie RDP łączy z sesją konsoli (administracyjną) serwera, tak jak `mstsc /admin`, co pomija także równoważenie obciążenia RD Connection Broker.

#### Układ klawiatury

RDP przesyła pozycje klawiszy, a nie znaki, więc guacd zamienia wpisywany tekst na pozycje klawiszy w układzie klawiatury zdalnego pulpitu i musi ten układ znać. Przy domyślnym układzie US pulpit skonfigurowany dla szwajcarskiego niemieckiego zamienia Y i Z oraz traci umlauty. Układ można ustawić w dwóch miejscach:

- **W połączeniu:** **Układ klawiatury** w ustawieniach RDP wpisu, dla połączenia, z którego wszyscy korzystają z tą samą klawiaturą.
- **Dla siebie:** **Preferencje > Mój układ klawiatury** na stronie Połączenia, gdy używane pulpity mają ten sam układ co własna klawiatura. Ustawienie jest zapamiętywane w tej przeglądarce i stosowane do każdego połączenia RDP pozostawionego na „Domyślny serwera” oraz do pulpitów VDI.

Układ ustawiony w połączeniu ma pierwszeństwo. Gdy żaden nie jest ustawiony, guacd używa angielskiego (US).

### VNC

Łączy guacd z docelowym serwerem VNC. Obsługuje uwierzytelnianie hasłem, a także nazwą użytkownika + hasłem dla serwerów, które tego wymagają (VeNCrypt, RealVNC, Udostępnianie ekranu w macOS). Przydaje się do dostępu do istniejących serwerów VNC w sieci (np. konsol KVM/IPMI, zdalnych pulpitów, ekranów maszyn wirtualnych).

Obsługuje opcjonalne [wieloskokowe łańcuchy tuneli SSH](#ssh-tunnel--jump-hosts), aby docierać do celów VNC przez hosty bastionowe.

**Rozmiar ekranu.** Domyślnie zdalny ekran zachowuje własny rozmiar i jest skalowany do okna przeglądarki. Opcję **Dopasuj rozmiar zdalnego pulpitu do okna** należy zaznaczać tylko dla serwerów z własnym ekranem wirtualnym (TigerVNC, Xvnc). Fizyczna konsola (UltraVNC, RealVNC, x11vnc) nie może zmienić rozmiaru, a żądanie tego zawiesza sesję.

Zdalny ekran znacznie większy od okna, na przykład dwa monitory oglądane z laptopa, jest po przeskalowaniu trudny do odczytania. W panelu **Sterowanie** sesji przełącznik **Widok** pozwala wybrać między **Dopasuj do okna** a **Rzeczywisty rozmiar, z paskami przewijania**, który pokazuje ekran w skali 100% z przewijaniem. Wybór jest zapamiętywany w tej przeglądarce i dotyczy wszystkich typów sesji.

**Schowek.** Tekst UTF-8 (także cyrylica i inne pisma niełacińskie) jest przesyłany automatycznie w obu kierunkach, gdy serwer VNC obsługuje rozszerzenie RFB Extended Clipboard (`0xC0A1E5CE`), jak UltraVNC, TigerVNC, lokalny `Xvnc` i QEMU z `qemu-vdagent`. Serwery bez Extended Clipboard nadal korzystają z klasycznego schowka w `ISO8859-1`.

#### Ustawienia sieci VNC

**Sieć** w połączeniu VNC określa, jak serwer koduje obraz dla rustguac, podobnie jak szybkie opcje UltraVNC Viewer:

| Ustawienie | Kodowania (w kolejności) | Kompresja | Jakość JPEG | Kolor |
|---|---|---|---|---|
| Automatycznie (domyślnie) | negocjowane | domyślna | domyślna | jak ustawiono |
| LAN | Ultra, ZRLE, Hextile, CopyRect, Raw | 1 | 9 | jak ustawiono |
| WAN | Tight, ZRLE, CopyRect | 6 | 6 | jak ustawiono |
| Wolne łącze | Tight, CopyRect | 9 | 3 | 16-bitowy, jeśli nie ustawiono |

Dotyczy to łącza między serwerem VNC a rustguac. Obraz, który rustguac przesyła dalej do przeglądarki, jest kompresowany osobno, więc ustawienie pomaga najbardziej, gdy serwer VNC znajduje się daleko od rustguac.

**Uwierzytelnianie.** Działają: hasło VNC, VeNCrypt (w tym nazwa użytkownika i hasło przez TLS, np. TigerVNC z PAM), Udostępnianie ekranu w macOS oraz logowanie Windows w UltraVNC (MS-Logon II, „New MS-Logon”), które pozwala na konta Active Directory. Nie działają: szyfrowanie RSA-AES w RealVNC lub UltraVNC (typy zabezpieczeń 5, 6, 129, 130), wtyczki szyfrujące UltraVNC oraz MS-Logon III. Serwer oferujący tylko te metody kończy się błędem „Unknown authentication scheme”. MS-Logon II słabo chroni hasło i nie szyfruje sesji, dlatego należy go używać w zaufanej sieci lub przez host pośredni.

### SPICE i Proxmox VE

Sesje SPICE łączą wtyczkę SPICE guacd z serwerem SPICE, takim jak konsola maszyny wirtualnej libvirt/QEMU, z opcjonalnym TLS, weryfikacją CA, przypięciem podmiotu certyfikatu i proxy SPICE. Sesje konsoli Proxmox VE otwierają konsolę maszyny wirtualnej Proxmox VE: w chwili połączenia rustguac pobiera z API Proxmox jednorazowy bilet SPICE, więc przechowywany jest tylko token API.

Oba typy obsługują opcjonalne [wieloskokowe łańcuchy tuneli SSH](#ssh-tunnel--jump-hosts). Pola wpisu, token API, TLS i rozwiązywanie problemów opisano w dokumencie [Sesje SPICE i Proxmox VE](spice-and-proxmox.md).

### Przeglądarka internetowa

Uruchamia bezgłowy ekran Xvnc i Chromium w trybie kiosku, a następnie łączy guacd przez VNC z lokalnym ekranem. Użytkownik widzi pełną sesję przeglądarki we własnej przeglądarce. Każda sesja otrzymuje odizolowany katalog profilu Chromium.

Sesje webowe obsługują natywne autouzupełnianie, listy dozwolonych domen dla każdego wpisu, skrypty logowania (automatyzacja oparta na CDP), kontrolę schowka oraz utwardzenie zabezpieczeń Chromium. Pełny przewodnik z przykładami zawiera dokument [Sesje przeglądarki internetowej](web-sessions.md).

Obsługuje opcjonalne [wieloskokowe łańcuchy tuneli SSH](#ssh-tunnel--jump-hosts), aby docierać do celów webowych przez hosty bastionowe.

### VDI (kontenery Docker)

Uruchamia efemeryczny kontener Docker z xrdp i pulpitem Linux, a następnie łączy guacd przez RDP z kontenerem. Każdy użytkownik otrzymuje dedykowany kontener dla każdego wpisu, o nazwie `rustguac-vdi-{username}-{entry}_{hash}`, gdzie `{username}` to unikalna dla niego nazwa konta VDI. Kontenery pozostają po rozłączeniu, aby można było połączyć się ponownie, i są automatycznie usuwane po upływie limitu bezczynności.

Sesje VDI obsługują trwałe katalogi domowe, limity zasobów i limity bezczynności dla każdego wpisu, miniatury sesji oraz podgląd aktywnych sesji w połączeniach. Konfigurację i wymagania dotyczące obrazów opisano w dokumencie [Kontenery pulpitów VDI](vdi.md).

## Na stronie Połączenia

- **Ulubione:** gwiazdka obok wpisu dodaje go do sekcji **Ulubione** u góry strony, z dowolnego folderu, dzięki czemu najczęściej używane połączenia są o jedno kliknięcie. Ulubione są osobiste i podążają za użytkownikiem między przeglądarkami. Ulubiony wpis, którego nie można już otworzyć (przeniesiony, przemianowany, usunięty lub już nieudostępniony), nie jest wyświetlany.
- **Aktywne sesje:** przycisk z liczbą trwających sesji użytkownika. Otwiera panel nad stroną, w którym można do nich dołączyć ponownie, udostępnić je lub zakończyć. **Zakończ wszystkie** kończy każdą z nich po jednym potwierdzeniu; uśpione pulpity VDI pozostają uruchomione.

## Tunel SSH / hosty pośrednie

Sesje SSH, RDP, VNC, SPICE, Proxmox VE i przeglądarki internetowej mogą być kierowane przez jeden lub więcej hostów bastionowych SSH za pomocą wieloskokowych łańcuchów tuneli SSH. Przydaje się to, gdy maszyny docelowe nie są bezpośrednio osiągalne z serwera rustguac. Sesje VDI nie obsługują tuneli (kontenery działają lokalnie).

Każdy skok w łańcuchu nawiązuje połączenie SSH i tworzy lokalne przekierowanie portu TCP (`direct-tcpip`). Skoki są łączone sekwencyjnie: każdy skok łączy się przez lokalny nasłuch poprzedniego skoku. Ostatni skok przekierowuje do właściwego celu (np. serwera RDP na porcie 3389).

```
You -> bastion-1:22 -> bastion-2:22 -> target:3389 RDP
```

Hosty pośrednie można skonfigurować:
- **Dla wpisu połączenia**: administratorzy konfigurują łańcuch tuneli w edytorze wpisu
- **Dla połączenia ad hoc**: użytkownicy poweruser dodają hosty pośrednie w oknie **Połącz z hostem** (obok pola wyszukiwania na każdej stronie)

Każdy skok obsługuje niezależne dane logowania (nazwa użytkownika + hasło lub klucz prywatny). Dane logowania hostów pośrednich są przechowywane w Vault razem z wpisem połączenia i nigdy nie są wysyłane do przeglądarki.

## Porty

| Port | Usługa |
|------|---------|
| 443 | rustguac HTTPS (domyślnie z TLS) |
| 8089 | rustguac HTTP (gdy TLS jest wyłączony) |
| 4822 | guacd (TLS, tylko loopback) |
| 6000-6099 | Ekrany Xvnc (`:100`-`:199`, wewnętrzne, na `127.0.0.2`) |

## Struktura projektu

```
src/
  main.rs          Entry point, CLI, server setup
  api.rs           REST API endpoints
  auth.rs          API key + OIDC session authentication middleware
  browser.rs       Xvnc + Chromium process manager
  config.rs        TOML config loading
  db.rs            SQLite database (admins, OIDC users, sessions)
  drive.rs         Drive / file transfer + LUKS lifecycle
  guacd.rs         guacd TLS/TCP connection & protocol handshake
  oidc.rs          OpenID Connect login flow
  protocol.rs      Guacamole wire format parser
  session.rs       Session state machine
  tunnel.rs        Multi-hop SSH tunnel chain
  vault.rs         Vault/OpenBao KV v2 client (AppRole auth)
  vdi/mod.rs       VDI driver trait and container types
  vdi/docker.rs    Docker-based VDI driver (bollard)
  websocket.rs     WebSocket <-> guacd proxy
static/
  *.html           Web UI pages
  guac/            Guacamole JS client library
docs/              This documentation
patches/           guacd patches for FreeRDP 3.x
contrib/           Target server setup scripts (xrdp, audio, Windows, VDI test image)
scripts/           Utility scripts (drive-setup.sh)
```

## Dokumentacja

### Pierwsze kroki
- [Przewodnik wdrożenia](deployment-guide.md) -- konfiguracja produkcyjna krok po kroku (zacznij tutaj)
- [Instalacja](installation.md) -- wszystkie sposoby instalacji (Debian, Docker, bare-metal, środowisko deweloperskie, RPM ze źródeł)
- [Konfiguracja](configuration.md) -- pełna dokumentacja config.toml

### Funkcje
- [Role i kontrola dostępu](roles-and-access-control.md) -- czteropoziomowa hierarchia ról, grupy OIDC, tokeny API użytkowników
- [Sesje przeglądarki internetowej](web-sessions.md) -- autouzupełnianie, listy dozwolonych domen, skrypty logowania
- [Sesje SPICE i Proxmox VE](spice-and-proxmox.md) -- ekrany SPICE, konsole Proxmox VE, tokeny API, TLS, rozwiązywanie problemów
- [Zmienne danych logowania](credential-variables.md) -- wspólne dane logowania dla wielu wpisów
- [Raporty](reports.md) -- analityka sesji, historia, eksport CSV
- [Wydajność wideo RDP](rdp-video-performance.md) -- przekazywanie H.264, potok GFX, strojenie xrdp/Windows
- [Kontenery pulpitów VDI](vdi.md) -- efemeryczne pulpity Docker, wymagania dotyczące obrazów, trwałe katalogi domowe

### Integracje
- [Integracje](integrations.md) -- OIDC, Vault, tunele SSH, Kerberos, HAProxy, Knocknoc, dysk/LUKS
- [NetBox](netbox.md) -- synchronizacja połączeń przez pola niestandardowe i webhooki
- [Migracja z Apache Guacamole](migration.md) -- z MySQL/MariaDB do Vault

### Dokumentacja techniczna
- [Bezpieczeństwo](security.md) -- TLS, listy dozwolonych sieci, nagłówki, dziennik audytu, utwardzanie
- [Dokumentacja API](api.md) -- pełna dokumentacja REST API
