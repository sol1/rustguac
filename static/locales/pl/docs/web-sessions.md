---
source_sha256: 6368b07f140b0c1c6ba0915b4c25b2d0b3f6472a6e69812e78706aeec95751df
---

# Sesje przeglądarki internetowej

Sesje webowe dają użytkownikom pełną przeglądarkę działającą na serwerze, przesyłaną strumieniowo do ich własnej przeglądarki przez protokół Guacamole. Użytkownik widzi prawdziwą przeglądarkę i z niej korzysta, nie instalując niczego lokalnie.

Przydaje się to do:

- **Kontrolowanego dostępu do stron WWW**: udostępniania operatorom określonych wewnętrznych aplikacji webowych bez ujawniania danych logowania i bez przyznawania bezpośredniego dostępu do sieci
- **Izolacji danych logowania**: hasła i ciasteczka sesji zostają po stronie serwera i nigdy nie trafiają na komputer użytkownika
- **Portali w stylu kiosku**: zablokowania przeglądarki na określonej witrynie za pomocą listy dozwolonych domen
- **Automatycznego logowania**: wstępnego wypełnienia danych logowania przez natywne autouzupełnianie lub uruchomienia skryptu logowania, tak aby użytkownik trafił od razu na stronę po zalogowaniu

## Dwa tryby

| | Tryb kontenera (domyślny) | Tryb hosta |
|---|---|---|
| Gdzie działa przeglądarka | Kontener na sesję, usuwany po zakończeniu sesji | Xvnc i Chromium jako użytkownik `rustguac` na maszynie rustguac |
| Przeglądarki | Chromium lub Firefox | Chromium |
| Sieć | Brak własnej. Cały ruch przechodzi przez filtrujące proxy rustguac | Sieć maszyny rustguac |
| `allowed_domains` | Egzekwowane przez proxy rustguac | Egzekwowane wewnątrz Chromium (`--host-rules`) |
| `web_allowed_networks` | Sprawdzane dla każdego adresu, z którym łączy się strona | Sprawdzane dla hosta z adresu URL przy starcie sesji |
| Wymagania | Docker lub Podman ([zob. Podman](#podman)) oraz obrazy przeglądarek | `tigervnc-standalone-server`, `chromium`, `x11-utils` |

**Tryb kontenera jest domyślny od wersji 1.16**, z sekcją `[web]` w `config.toml` lub bez niej. Tryb hosta jest nadal obsługiwany: można ustawić `[web] default_mode = "host"`, aby stał się domyślny, albo wybrać go dla poszczególnych wpisów. Ustawienia wpisu **Miejsce uruchomienia**, **Przeglądarka**, **Trasa proxy** i **Filtrowanie** domyślnie przyjmują ustawienie witryny. Wszystkie ustawienia i ich wartości domyślne opisuje [sekcja `[web]`](configuration.md#web-section).

### Aktualizacja z wersji 1.15 lub starszej

**Wpisy webowe przechodzą po aktualizacji na tryb kontenera**, chyba że `config.toml` stanowi inaczej, również na serwerach bez sekcji `[web]`. Nie ma automatycznego powrotu do poprzedniego trybu: jeśli kontenery nie mogą działać, sesje webowe kończą się błędem (nie dotyczy to SSH, RDP, VNC ani VDI). Przed aktualizacją serwera obsługującego sesje webowe należy wykonać jedną z poniższych czynności.

**Uruchamianie kontenerów:**

1. Zainstalować Dockera i pozwolić rustguac z niego korzystać: `sudo usermod -aG docker rustguac`. (Albo Podmana; zob. [Podman](#podman).)
2. W Ubuntu 23.10 lub nowszym załadować profil AppArmor; zob. [AppArmor](#apparmor).
3. Zaktualizować i zrestartować rustguac. Przy starcie pobiera on w tle obraz domyślnej przeglądarki (około 900 MB); w logu pojawia się `Pulled web session image`. Aby zamiast tego pobrać obrazy z wyprzedzeniem, zob. [Obrazy](#images).
4. Sprawdzić kartę **Sesje webowe** na stronie administracyjnej, a następnie otworzyć jeden lub dwa wpisy webowe i przejść przez poniższą listę.

**Albo zachować dotychczasowe działanie**, czyli Chromium na maszynie rustguac, przed aktualizacją:

```toml
[web]
default_mode = "host"
```

Następnie można przenosić wpisy pojedynczo za pomocą ustawienia **Miejsce uruchomienia** każdego wpisu, albo odwrotnie: pozostawić kontenery jako domyślne i ustawić **Miejsce uruchomienia: Ten host** we wpisie, który wymaga trybu hosta.

**Obraz Docker rustguac** nie ma sekcji `[web]` w domyślnej konfiguracji, więc również używa trybu kontenera. Wymaga zamontowania gniazda Dockera z hosta oraz katalogu gniazd, zob. [rustguac w Dockerze](#rustguac-itself-in-docker), albo `default_mode = "host"` w konfiguracji.

Pakiet .deb wyświetla przypomnienie, gdy `config.toml` nie ma sekcji `[web]`, a karta **Sesje webowe** na stronie administracyjnej ostrzega, dopóki sekcja nie zostanie dodana lub kontenery nie zaczną działać. W wersji 1.16 pakiet .deb nie instaluje już sam Chromium i TigerVNC (są w Recommends); aktualizacja je zachowuje.

#### Co może działać inaczej w trybie kontenera

Należy sprawdzić te punkty dla swoich wpisów. Dla każdego istnieje rozwiązanie, które pozwala zachować tryb kontenera.

- **Strony ładujące zasoby z innych sieci.** `web_allowed_networks` było wcześniej sprawdzane raz, dla hosta z adresu URL. Proxy rustguac sprawdza je teraz dla każdego połączenia nawiązywanego przez stronę. Jeśli lista zawiera tylko zakresy wewnętrzne, wewnętrzna aplikacja, która ładuje skrypty lub czcionki z publicznego CDN albo loguje przez chmurowego dostawcę tożsamości (Entra ID, Okta, Google), traci teraz te żądania: strony wyglądają na uszkodzone albo logowanie się zatrzymuje. Należy dodać sieci potrzebne aplikacji albo dopuścić szersze sieci i zawęzić każdy wpis za pomocą `allowed_domains`, które proxy również egzekwuje. Log podaje każdy odrzucony host i adres wraz z identyfikatorem sesji.
- **`allowed_domains` i localhost.** Tryb hosta zawsze dopuszczał `127.0.0.1`. W trybie kontenera adres URL `localhost` oznacza maszynę rustguac i musi znaleźć się w dozwolonych domenach wpisu jak każdy inny host. Własny adres nasłuchu rustguac i guacd są zawsze odrzucane.
- **Wychodzące proxy.** Jeśli maszyna rustguac łączy się z internetem tylko przez proxy, a Chromium w trybie hosta przejmowało je z `http_proxy`/`https_proxy` w środowisku rustguac, to proxy rustguac nie korzysta z tych zmiennych. Należy podać to proxy w `[web.upstreams]` i ustawić `[web] proxy`; zob. [Korzystanie ze Squida](#using-squid).
- **Wewnętrzne urzędy certyfikacji.** CA, któremu Chromium w trybie hosta ufało na maszynie rustguac, nie jest zaufane wewnątrz kontenerów. Należy dodać je do `[web] ca_certs` albo do pola **Zaufane certyfikaty CA** wpisu; zob. [Zaufanie wewnętrznemu CA](#trusting-an-internal-ca).
- **Własne zasady Chromium.** Zmiany w `/etc/chromium/policies/managed/rustguac.json` nie docierają do kontenerów, które dostają zasady zapisywane dla każdej sesji osobno. Należy użyć **Ustawień przeglądarki** wpisu, w tym **Dodatkowych zasad przeglądarki**.
- **Skrypty logowania.** Skrypty CDP (Playwright, Puppeteer, curl do DevTools) działają bez zmian. Skrypty sterujące bezpośrednio ekranem X, na przykład za pomocą `xdotool`, działają tylko w trybie hosta. Wpisy z Firefoksem nie mogą używać skryptów logowania ani autouzupełniania.
- **Czcionki.** Obrazy zawierają DejaVu, Liberation, Noto Color Emoji i WenQuanYi (CJK). Czcionek zainstalowanych na maszynie rustguac nie ma w kontenerach; jeśli potrzebne są inne, należy zbudować własny obraz (zob. [Obrazy](#images)).

Strefa czasowa przeglądarki jest taka jak na maszynie rustguac, tak samo jak w trybie hosta.

#### Co zmienia się nawet przy pozostaniu w trybie hosta

- **Rozłączona przeglądarka jest zachowywana przez 3 minuty**, więc ponowne połączenie z tym samym wpisem przywraca tę samą stronę. Aby przywrócić dawne działanie, należy ustawić `[web] idle_timeout_mins = 0`. Zob. [Ponowne połączenie po rozłączeniu](#reconnecting-after-a-disconnect).
- **Zatrzymanie rustguac** kończy sesje w sposób uporządkowany i oznacza je w historii jako „przerwane”, zamiast natychmiast je zabijać.

#### Dostęp do Dockera a bezpieczeństwo

Członkostwo w grupie `docker` pozwala użytkownikowi `rustguac` sterować Dockerem, co na tej maszynie jest równoznaczne z uprawnieniami roota. rustguac uruchamia wyłącznie kontenery opisane w [Utwardzaniu kontenerów](#container-hardening), ale przejęcie rustguac oznaczałoby przejęcie maszyny. VDI zawsze wymagało takiego samego dostępu. Tam, gdzie ma to znaczenie, należy uruchamiać kontenery przeglądarek w bezrootowym Podmanie jako użytkownik `rustguac` ([Podman](#podman)), co nie wymaga dostępu na poziomie roota, albo pozostać przy trybie hosta.

## Jak działa tryb kontenera

```
User's browser
    │ WebSocket (Guacamole protocol)
    ▼
rustguac ──────────── guacd ── VNC ── loopback relay ──┐
    ▲                                                  │
    │ proxy.sock (filtering proxy)          vnc.sock   │
    │                                                  ▼
    └──────────────── browser container (no network) ──┘
                      Xvnc + Chromium or Firefox, kiosk mode
```

1. rustguac tworzy prywatny katalog dla sesji (`/run/rustguac/web/<session id>`, tryb 0700) zawierający zasady przeglądarki, adres URL oraz, przy autouzupełnianiu, zalążek profilu.
2. Uruchamia swoje filtrujące proxy na `proxy.sock` w tym katalogu.
3. Uruchamia kontener z obrazu przeglądarki z `network_mode: none`, z katalogiem zamontowanym w `/run/rg`, działający z uid użytkownika `rustguac`.
4. Wewnątrz Xvnc nasłuchuje na `vnc.sock`, a ustawienie proxy przeglądarki wskazuje port pętli zwrotnej przekazywany do `proxy.sock`. Kontener nie ma dostępu do niczego innego.
5. rustguac przekazuje port pętli zwrotnej do `vnc.sock` dla guacd i sesja jest przesyłana jak zwykle.
6. Po zakończeniu sesji kontener i katalog są usuwane. Nic z sesji nie zostaje zachowane. (Po rozłączeniu najpierw odczekuje `idle_timeout_mins` na wypadek ponownego połączenia użytkownika; zob. [Ponowne połączenie po rozłączeniu](#reconnecting-after-a-disconnect).)

Kontener jest gotowy w znacznie krótszym czasie niż sekunda, gdy jego obraz jest już na maszynie.

### Proxy

Każde żądanie przeglądarki, HTTP lub HTTPS (`CONNECT`), przechodzi przez proxy rustguac, które:

1. odrzuca hosty spoza `allowed_domains` wpisu (jeśli ustawiono);
2. kieruje host i port z adresu URL wpisu przez tunel SSH wpisu, jeśli ma on hosty pośredniczące;
3. w przeciwnym razie rozwiązuje nazwę hosta i łączy się tylko z adresem z zakresu `web_allowed_networks`, przypiętym do sprawdzonego adresu. guacd i własny adres nasłuchu rustguac są zawsze odrzucane;
4. albo, przy trasie przez nadrzędne proxy, przekazuje żądanie temu proxy (zob. [Squid](#using-squid)).

Adres URL `localhost` oznacza maszynę rustguac, tak jak w trybie hosta. Odrzucone żądania HTTPS pokazują własną stronę przeglądarki „Nie można uzyskać dostępu do tej witryny” (`ERR_TUNNEL_CONNECTION_FAILED` w Chromium); odrzucone zwykłe żądania HTTP pokazują krótką stronę „Blocked by rustguac”. Odmowy są logowane z identyfikatorem sesji i celem.

### Korzystanie ze Squida

Należy podać swoje proxy w `[web.upstreams]`, a następnie wybrać je jako domyślne dla witryny (`[web] proxy`) lub dla wpisu (**Trasa proxy**):

```toml
[web]
proxy = "squid"

[web.upstreams]
squid = "127.0.0.1:3128"
```

- **Filtrowanie włączone** (domyślnie, zalecane): rustguac najpierw stosuje dozwolone domeny wpisu, a potem przekazuje żądanie Squidowi. Squid rozwiązuje nazwy i nawiązuje połączenia, więc o celach decydują jego własne reguły; rustguac nadal odrzuca dosłowne adresy spoza `web_allowed_networks`.
- **Filtrowanie wyłączone** (`proxy_filter = false` albo **Filtrowanie: Wyłączone** we wpisie): rustguac przekazuje ruch przeglądarki do Squida bez zmian. rustguac nie stosuje dozwolonych domen wpisu ani `web_allowed_networks`. O wszystkim decyduje Squid.

### Obrazy

rustguac pobiera `sol1/rustguac-web-chromium:<version>` i `sol1/rustguac-web-firefox:<version>` (dostępne też w ghcr.io), zgodne z jego własną wersją. Obraz domyślnej przeglądarki jest pobierany w tle przy starcie rustguac (jeśli tryb kontenera jest domyślny); każdy inny jest pobierany przy pierwszej potrzebie. Aby pobrać je z wyprzedzeniem:

```bash
docker pull sol1/rustguac-web-chromium:<version>
docker pull sol1/rustguac-web-firefox:<version>
```

Publikowane obrazy są przebudowywane za każdym razem, gdy Debian wyda aktualizację Chromium lub Firefox ESR (sprawdzane codziennie), i wypychane ponownie pod tym samym tagiem, a obok pojawia się tag z datą (`<version>-<yyyymmdd>`), do którego można wrócić. rustguac sprawdza, czy istnieje nowsza kopia każdego posiadanego obrazu, przy starcie, a potem co `image_refresh_hours` (domyślnie 24), dzięki czemu poprawki bezpieczeństwa przeglądarek docierają do nowych sesji bez aktualizacji rustguac. Sesje już działające zachowują kopię, z którą wystartowały, a zastąpiona kopia jest usuwana, gdy żaden kontener już jej nie używa. W ten sam sposób są usuwane obrazy przeglądarek, których `[web.images]` już nie wymienia, na przykład obrazy wersji rustguac sprzed aktualizacji: liczy się każdy obraz zbudowany z `contrib/web-images` (ma etykietę `org.rustguac.web.browser`). Jeśli dwie instancje rustguac w różnych wersjach współdzielą jedno środowisko uruchomieniowe kontenerów, należy w jednej z nich ustawić `pull_images = false`. Aby sprawdzić ręcznie: `docker pull sol1/rustguac-web-chromium:<version>`.

Należy ustawić `pull_images = false`, jeśli maszyna nie ma dostępu do rejestru, oraz `[web.images]`, aby używać obrazów z własnego rejestru. Pliki Dockerfile znajdują się w [`contrib/web-images`](../contrib/web-images). Obraz musi jedynie spełniać kontrakt opisany w [`contrib/web-images/entrypoint.sh`](../contrib/web-images/entrypoint.sh).

### Utwardzanie kontenerów

Każdy kontener przeglądarki działa:

- bez sieci (`network_mode: none`);
- z uid i gid użytkownika `rustguac`, nigdy jako root;
- z odebranymi wszystkimi uprawnieniami (capabilities) i z `no-new-privileges`;
- z głównym systemem plików tylko do odczytu, z `/tmp` i katalogiem domowym przeglądarki na tmpfs;
- z limitami pamięci, CPU, procesów i `/dev/shm` (ustawienia `[web]`);
- z domyślnym profilem seccomp Dockera rozszerzonym o `clone`, `unshare`, `setns` i `chroot`, których potrzebują własne piaskownice Chromium i Firefoksa. Piaskownice przeglądarek pozostają włączone; rustguac nigdy nie używa `--no-sandbox`.

Kontenery pozostawione po awarii są usuwane przy starcie rustguac.

### AppArmor

Na hostach z AppArmor 4 Docker w wersji starszej niż 29.10 stosuje domyślny profil, który uniemożliwia piaskownicom przeglądarek utworzenie przestrzeni nazw użytkownika. Przy pierwszym uruchomieniu kontenera rustguac to sprawdza. Jeśli domyślny profil to blokuje, kontenery przeglądarek działają bez AppArmor (pozostałe zabezpieczenia opisane wyżej nadal obowiązują), a w logu pojawia się:

```
The container runtime's default AppArmor profile blocks the user namespaces Chromium's and Firefox's sandboxes need ...
```

W Ubuntu 23.10 i nowszym nieuprzywilejowane przestrzenie nazw użytkownika są ograniczone dla każdego programu bez profilu AppArmor, który na nie zezwala, więc działanie bez AppArmor nic tam nie daje i rustguac loguje, że sesje webowe w kontenerach się nie powiodą. Należy załadować poniższy profil.

Aby zachować AppArmor (albo, w Ubuntu, aby tryb kontenera w ogóle działał), należy załadować profil dostarczany z rustguac (domyślny profil Dockera plus `userns`) i wskazać go w konfiguracji. Pakiet .deb i `install.sh` instalują go jako `/opt/rustguac/share/apparmor-rustguac-web`; w kopii źródeł jest to `contrib/web-images/apparmor-rustguac-web`.

```bash
sudo cp /opt/rustguac/share/apparmor-rustguac-web /etc/apparmor.d/rustguac-web
sudo apparmor_parser -r /etc/apparmor.d/rustguac-web
```

```toml
[web]
apparmor_profile = "rustguac-web"
```

### rustguac w Dockerze

Z wnętrza obrazu rustguac tryb kontenera wymaga gniazda Dockera i katalogu gniazd zamontowanych z hosta pod tą samą ścieżką, ponieważ demon Dockera rozwiązuje ścieżkę katalogu sesji na hoście:

```bash
sudo install -d -m 0700 -o $(docker run --rm --entrypoint id sol1/rustguac:<version> -u rustguac) /run/rustguac/web
docker run ... \
  --group-add $(getent group docker | cut -d: -f3) \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v /run/rustguac/web:/run/rustguac/web \
  sol1/rustguac:<version>
```

`--group-add` pozwala użytkownikowi `rustguac` z obrazu korzystać z gniazda Dockera na hoście; właścicielem katalogu musi być uid, z którym rustguac działa wewnątrz swojego obrazu (linia `install` załatwia obie sprawy). `/run` jest czyszczony przy restarcie, więc katalog należy tworzyć ponownie przy starcie systemu, na przykład wpisem `tmpfiles.d`. Można też ustawić `default_mode = "host"`, aby uruchamiać Chromium wewnątrz kontenera rustguac (zob. [Uruchamianie w Dockerze](#running-under-docker)).

### Podman

Podman działa przez swoje gniazdo zgodne z Dockerem: wystarczy wskazać je w `[web] docker_socket`. rustguac pyta środowisko uruchomieniowe, czym jest, i dostosowuje się: Podman dostaje profil seccomp jako plik (`socket_dir/seccomp.json`), a bezrootowy Podman uruchamia kontenery przeglądarek z `--userns=keep-id`, więc działają one z własnym uid użytkownika `rustguac` i mogą korzystać z jego katalogu sesji. Przetestowano z Podmanem 5.4 (Debian 13), w trybie z rootem i bezrootowym, z Chromium i Firefoksem. Pierwsza sesja webowa po starcie rustguac trwa w Podmanie sekundę lub dwie dłużej, bo odpowiada on wolno na pytania rustguac o siebie; kolejne sesje startują tak samo szybko jak w Dockerze.

Z rootem, z systemową usługą Podmana: pozwolić grupie `rustguac` korzystać z jej gniazda.

```bash
sudo apt install podman
sudo systemctl edit podman.socket      # dodać dwie poniższe linie
#   [Socket]
#   SocketGroup=rustguac
sudo systemctl enable --now podman.socket
sudo systemctl restart podman.socket
```

```toml
[web]
docker_socket = "/run/podman/podman.sock"
```

Bezrootowo, jako użytkownik `rustguac`:

```bash
sudo apt install podman
sudo usermod --add-subuids 200000-265535 --add-subgids 200000-265535 rustguac   # jeśli /etc/subuid nie ma linii rustguac
sudo loginctl enable-linger rustguac
sudo -u rustguac XDG_RUNTIME_DIR=/run/user/$(id -u rustguac) systemctl --user enable --now podman.socket
```

```toml
[web]
docker_socket = "/run/user/<rustguac's uid>/podman/podman.sock"
```

Następnie pobrać obrazy jako użytkownik `rustguac` albo pozwolić rustguac pobrać je przy pierwszej sesji.

Bezrootowy Docker nie jest obsługiwany: mapuje użytkownika `rustguac` na roota wewnątrz kontenera, przeglądarki odmawiają działania jako root, a sam Docker nie ma odpowiednika `keep-id`. rustguac informuje o tym przy starcie sesji. Należy użyć Dockera, Podmana albo trybu hosta.

## Jak działa tryb hosta

```
User's browser
    │
    │ WebSocket (Guacamole protocol)
    ▼
rustguac
    │
    │ Guacamole protocol (TCP/TLS)
    ▼
guacd
    │
    │ VNC to localhost
    ▼
Xvnc (virtual display :100–:199)
    │
    └── Chromium (kiosk mode, isolated profile)
            │
            └── https://target-app.example.com
```

1. rustguac przydziela numer ekranu X i uruchamia Xvnc
2. Tworzony jest unikalny katalog profilu Chromium (`/tmp/rustguac-chromium-{uuid}`)
3. Opcjonalnie baza autouzupełniania jest wstępnie wypełniana danymi logowania
4. Chromium startuje na ekranie Xvnc i przechodzi do skonfigurowanego adresu URL
5. guacd łączy się z ekranem Xvnc przez VNC i przesyła go strumieniowo do użytkownika
6. Opcjonalnie uruchamiany jest skrypt logowania automatyzujący złożone procesy logowania
7. Po zakończeniu sesji Chromium i Xvnc są zabijane, a katalog profilu usuwany (po upływie `idle_timeout_mins`, gdy widz się rozłączył; zob. [Ponowne połączenie po rozłączeniu](#reconnecting-after-a-disconnect))

## Szybki start

### Wpis w Połączeniach

Utworzyć wpis webowy w Połączeniach zawierający co najmniej:

| Pole | Wartość |
|-------|-------|
| Typ | `web` |
| URL | `https://your-app.example.com` |

Opcjonalnie dodać dane logowania dla autouzupełniania lub skryptów logowania:

| Pole | Wartość |
|-------|-------|
| Nazwa użytkownika | `operator@example.com` |
| Hasło | `secret` |

### API

```bash
curl -X POST https://rustguac.example.com/api/sessions \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "session_type": "web",
    "url": "https://your-app.example.com",
    "width": 1920,
    "height": 1080
  }'
```

### Lista dozwolonych sieci

Domyślnie sesje webowe mogą łączyć się tylko z localhost. Aby dopuścić zewnętrzne adresy URL, należy dodać sieci docelowe do `web_allowed_networks` w konfiguracji:

```toml
web_allowed_networks = ["10.0.0.0/8", "172.16.0.0/12"]
```

W trybie kontenera proxy rustguac stosuje to do każdego adresu, z którym łączy się strona, nie tylko do hosta z adresu URL. W trybie hosta jest to sprawdzane raz, dla hosta z adresu URL, przy starcie sesji. Ograniczenie dla poszczególnych wpisów opisuje [Lista dozwolonych domen](#domain-allowlisting).

Do przeglądania dowolnych publicznych stron wystarczy `web_allowed_networks = ["0.0.0.0/0", "::/0"]`: pozycja obejmująca wszystko nie obejmuje adresów loopback, link-local (w tym usługi metadanych chmury pod `169.254.169.254`) ani adresów nieokreślonych, więc strony nie mogą dotrzeć do usług na maszynie rustguac ani do danych uwierzytelniających instancji w chmurze. Jeśli sesja potrzebuje tych zakresów, należy je wymienić jawnie. Zob. [Listy dozwolonych sieci](security.md#network-allowlists-ssrf-protection).

### Ponowne połączenie po rozłączeniu

Gdy widz się rozłączy (zamknięta karta, zerwana sieć, laptop przechodzący w uśpienie), przeglądarka sesji jest zachowywana przez `[web] idle_timeout_mins` minut, domyślnie 3. Ponowne połączenie z tym samym wpisem w tym czasie przywraca tę samą przeglądarkę: tę samą stronę, nadal zalogowaną, bez ponownego ładowania. Po tym czasie przeglądarka jest zamykana i porzucana jak dotychczas. Działa to w obu trybach.

Zachowana przeglądarka jest zwracana tylko wtedy, gdy spełnione są wszystkie poniższe warunki:

- ten sam użytkownik łączy się z tym samym wpisem (i z tym samym protokołem wpisu wieloprotokołowego);
- ustawienia i dane logowania wpisu nie zmieniły się od startu przeglądarki (edycja albo inne hasło wpisane w monicie uruchamia nową przeglądarkę i zamyka zachowaną);
- przeglądarka nadal działa.

Aby zamiast tego ją porzucić, należy użyć **Zakończ sesję**: w panelu Sterowanie klienta w trakcie połączenia albo na ekranie Sesja zakończona po rozłączeniu (który oferuje też Połącz ponownie). Zamyka to od razu przeglądarkę i wszystko, co jest w niej otwarte. Widzi to tylko właściciel sesji, nie osoby, którym sesja jest udostępniona.

Przeglądarka nie jest zachowywana, gdy sesja zakończyła się w inny sposób: przez Zakończ sesję, ze strony Sesje lub przez API, zatrzymana po przekroczeniu `session_max_duration_secs` (liczonego od pierwszego startu przeglądarki, więc ponowne połączenie go nie przedłuża), przez zakończenie pracy przeglądarki lub zatrzymanie rustguac. Sesje ad hoc nigdy nie są zachowywane. Skrypt logowania nie uruchamia się ponownie przy ponownym połączeniu, ponieważ przeglądarka jest już tam, gdzie ją zostawiono. Ekran zachowuje rozmiar, z jakim wystartował; klient skaluje go do okna o zmienionym rozmiarze.

Ustawienie `idle_timeout_mins = 0` powoduje porzucenie każdej przeglądarki w chwili, gdy jej widz odejdzie. Karta Sesje webowe na stronie administracyjnej pokazuje to ustawienie i liczbę obecnie zachowanych przeglądarek.

```toml
[web]
idle_timeout_mins = 30
```

### Ustawienia przeglądarki dla wpisu

Tylko w trybie kontenera. W edytorze należy rozwinąć **Ustawienia przeglądarki** pod polami Miejsce uruchomienia / Przeglądarka. Gdy pozostają puste, obowiązują ustawienia domyślne rustguac.

| Ustawienie | Domyślnie | Działanie |
|---------|---------|--------------|
| **Tryb kiosku** | Włączony | Bez paska adresu, kart i przycisków okna. Po wyłączeniu otwiera się zwykłe zmaksymalizowane okno, w którym użytkownik może wpisywać adresy URL (nadal ograniczone przez dozwolone domeny i sieci). |
| **Zablokowane adresy URL** | brak | Wzorce adresów URL odrzucane przez przeglądarkę, oprócz własnych wzorców rustguac (`file://`, `chrome://`, `about:config` i podobne). Składnia Chromium [URLBlocklist](https://chromeenterprise.google/policies/#URLBlocklist) / Firefox WebsiteFilter, np. `example.com/admin`. |
| **Dozwolone adresy URL** | brak | Wyjątki od listy zablokowanych. |
| **Zaufane certyfikaty CA** | brak | Certyfikaty PEM, którym przeglądarka ufa dla tego wpisu, dla witryn podpisanych przez wewnętrzne CA. CA dla całego serwera należy podać w `[web] ca_certs`. |
| **Dodatkowe zasady przeglądarki** | brak | Obiekt JSON z zasadami korporacyjnymi Chromium lub Firefoksa dla wszystkiego, czego nie obejmują pozostałe ustawienia. Klucze ustawiane przez samo rustguac (proxy, DevTools, pobieranie plików, drukowanie, logowanie w przeglądarce itd.) są ignorowane, a log je wymienia. |

Zablokowane i dozwolone adresy URL to druga warstwa na poziomie przeglądarki. O tym, które hosty są w ogóle osiągalne, decyduje proxy rustguac na podstawie dozwolonych domen i `web_allowed_networks`.

W JSON wpisu stanowią one jeden obiekt, w którym każdy klucz jest opcjonalny:

```json
"web_policy": {
  "kiosk": false,
  "url_blocklist": ["example.com/admin"],
  "url_allowlist": ["example.com/admin/help"],
  "ca_certs": "-----BEGIN CERTIFICATE-----\n...",
  "extra_json": "{\"HomepageLocation\": \"https://intranet.example.com\"}"
}
```

### Zaufanie wewnętrznemu CA

Witryny podpisane przez prywatne CA otwierają się bez błędów certyfikatu, gdy tylko to CA jest zaufane, i nikt nie musi wyłączać sprawdzania certyfikatów:

```toml
[web]
ca_certs = ["/opt/rustguac/certs/internal-root.pem"]
```

albo dla wpisu, w **Ustawieniach przeglądarki, Zaufane certyfikaty CA**. Chromium otrzymuje je przez zasadę `CACertificates`, Firefox przez `Certificates.Install`. Tylko w trybie kontenera.

### Wybór trybu, przeglądarki i proxy dla wpisu

Ustawienia edytora wpisu **Miejsce uruchomienia**, **Przeglądarka**, **Trasa proxy** i **Filtrowanie** zaczynają od wartości **Domyślne witryny**, która odpowiada sekcji `[web]` w `config.toml` (etykieta pokazuje aktualną wartość). Edytor ostrzega, gdy wybranej opcji nie da się uruchomić na tym serwerze, na przykład gdy wybrano kontenery, a Docker jest nieosiągalny, albo Firefoksa w trybie hosta.

## Natywne autouzupełnianie

Dla prostych procesów logowania (formularz z polami nazwy użytkownika i hasła) natywne autouzupełnianie jest najłatwiejszym rozwiązaniem. rustguac przed startem wstępnie wypełnia bazę wbudowanego menedżera haseł Chromium: bez skryptów, bez zewnętrznych środowisk uruchomieniowych, bez CDP.

Gdy użytkownik kliknie formularz logowania, Chromium pokazuje znaną listę rozwijaną autouzupełniania z wstępnie wypełnionymi danymi logowania.

Przeglądarka nigdy nie proponuje zapisania hasła: profil każdej sesji jest usuwany po jej zakończeniu, więc zapisane hasło nigdy nie zostałoby ponownie użyte. Nie wpływa to na autouzupełnianie.

### Konfiguracja autouzupełniania

Pole `autofill` wpisu w Połączeniach jest ciągiem JSON zawierającym tablicę obiektów z danymi logowania:

```json
[
  {
    "url": "https://your-app.example.com",
    "username": "$USERNAME",
    "password": "$PASSWORD"
  }
]
```

| Pole | Opis |
|-------|-------------|
| `url` | Adres URL źródła (origin), który Chromium dopasowuje do formularza logowania. Musi zawierać schemat (`https://`). |
| `username` | Nazwa użytkownika do autouzupełnienia. `$USERNAME` podstawia pole nazwy użytkownika wpisu. |
| `password` | Hasło do autouzupełnienia. `$PASSWORD` podstawia pole hasła wpisu. |

Symbole zastępcze `$USERNAME` i `$PASSWORD` są rozwiązywane po stronie serwera z danych logowania wpisu przed startem Chromium. Można też użyć dosłownych wartości, jeśli dane logowania różnią się od głównej nazwy użytkownika i hasła wpisu.

### Wiele pozycji autouzupełniania

Dla łańcuchów przekierowań SSO, w których użytkownik jest przekierowywany z jednej witryny do dostawcy tożsamości i z powrotem, należy dodać kilka pozycji:

```json
[
  {
    "url": "https://app.example.com",
    "username": "$USERNAME",
    "password": "$PASSWORD"
  },
  {
    "url": "https://idp.example.com",
    "username": "$USERNAME",
    "password": "$PASSWORD"
  }
]
```

Chromium zaproponuje autouzupełnianie w obu domenach.

### Jak to działa wewnętrznie

rustguac przed startem tworzy katalog profilu Chromium i zapisuje dane do `Default/Login Data` (bazy SQLite, której Chromium używa dla menedżera haseł). Hasła są szyfrowane za pomocą linuksowego backendu `os_crypt` Chromium:

1. Wyprowadzenie 16-bajtowego klucza AES przez PBKDF2 (hasło `"peanuts"`, sól `"saltysalt"`, 1 iteracja, SHA-1)
2. Szyfrowanie AES-128-CBC, IV = 16 × `0x20` (znaki spacji)
3. Zapis jako prefiks `v10` + blob szyfrogramu

Jest to własna warstwa zaciemniania Chromium dla przypadku Linuksa bez interfejsu graficznego (bez pęku kluczy). Nie stanowi ona granicy bezpieczeństwa: granicą bezpieczeństwa jest to, że katalog profilu jest tymczasowy (usuwany po zakończeniu sesji) i dostępny tylko po stronie serwera.

### Interfejs

W edytorze wpisu w Połączeniach sekcja **Autouzupełnianie** udostępnia wizualny kreator. Kliknij **„Dodaj witrynę”**, aby dodać wiersze z danymi logowania. Pole URL wypełnia się automatycznie docelowym adresem URL wpisu. Po zapisaniu wpisu interfejs serializuje wiersze do JSON.

## Lista dozwolonych domen

Każdy wpis w Połączeniach może określać listę `allowed_domains`, która ogranicza witryny osiągalne dla przeglądarki. W trybie kontenera proxy rustguac odrzuca każdy inny host, niezależnie od tego, co robi strona lub użytkownik. W trybie hosta jest ona egzekwowana wewnątrz Chromium za pomocą flagi `--host-rules`, która blokuje rozwiązywanie DNS dla niedozwolonych domen.

### Konfiguracja dozwolonych domen

W edytorze wpisu w Połączeniach należy rozwinąć sekcję **Dozwolone domeny** i dodać nazwy domen:

```
example.com
cdn.example.com
```

Subdomeny są uwzględniane automatycznie: dodanie `example.com` dopuszcza również `*.example.com`. `*.example.com` dopuszcza tylko subdomeny. W trybie hosta localhost (`127.0.0.1`) jest zawsze dozwolony, z wyjątkiem zakresu portów DevTools; w trybie kontenera adres URL localhost oznacza maszynę rustguac i musi zostać dopuszczony jak każdy inny host.

Każda wartość musi być nazwą hosta albo adresem IPv4:

- nazwa hosta to etykiety z liter ASCII, cyfr, `-` i `_` rozdzielone kropkami (`wiki.example.com`, `intranet`), opcjonalnie zaczynająca się od `*.`, aby dopuścić tylko subdomeny. Nazwę umiędzynarodowioną należy wpisać w postaci `xn--`.
- adres IPv4 zapisuje się jako cztery zwykłe liczby (`10.0.0.5`), bez `*.`.

Nic innego nie jest akceptowane: żadne inne `*` ani `?`, żadne przecinki ani spacje, żadne porty, ścieżki ani `https://`, żadne adresy IPv6 ani inne zapisy adresu (`127.1`, `0x7f.0.0.1`). Zapisanie wpisu albo uruchomienie sesji przez API z taką wartością jest odrzucane z komunikatem, który ją wskazuje. W trybie hosta każda wartość staje się wyjątkiem w `--host-rules`, który Chromium odczytuje jako wzorzec na liście rozdzielanej przecinkami, więc wartość taka jak `*` albo `a.com, EXCLUDE *` znosiła reguły trzymające przeglądarkę z dala od portów DevTools innych sesji i od własnego adresu pętli zwrotnej rustguac.

**Aktualizacja z wersji 1.17.3 lub wcześniejszej:** wpis zapisany z wartością, która nie jest akceptowana, nadal wczytuje się w edytorze, ale jego zapisanie jest odrzucane, dopóki wartość nie zostanie poprawiona, a łączenie z nim jest odrzucane z tym samym komunikatem. Żadna taka wartość nigdy nie jest przekazywana do Chromium.

### Ograniczenie dwuwarstwowe

Istnieją dwa niezależne mechanizmy kontrolujące, do czego sesja webowa ma dostęp:

| Warstwa | Konfiguracja | Stosowanie | Zakres |
|-------|--------|---------|-------|
| **`web_allowed_networks`** | `config.toml` (globalnie) | Tryb kontenera: każde połączenie, przez proxy rustguac. Tryb hosta: host z adresu URL, przy tworzeniu sesji | Zakresy CIDR: określają, które adresy są osiągalne |
| **`allowed_domains`** | Wpis w Połączeniach | Tryb kontenera: proxy rustguac. Tryb hosta: wewnątrz Chromium | Nazwy domen: określają, które witryny są osiągalne dla przeglądarki |

Nie kolidują ze sobą: oba mogą być aktywne jednocześnie jako obrona wielowarstwowa:

- `web_allowed_networks` uniemożliwia rustguac nawiązywanie połączeń z niedozwolonymi sieciami (ochrona przed SSRF)
- `allowed_domains` uniemożliwia użytkownikowi przechodzenie do witryn spoza listy dozwolonych w już działającej sesji

**Przykład:** Konfiguracja dopuszcza `10.0.0.0/8` dla sesji webowych (po stronie serwera). Wpis w Połączeniach dla wewnętrznej wiki ustawia `allowed_domains: ["wiki.internal.example.com"]`. Sesja ma dostęp tylko do wiki, mimo że lista dozwolonych po stronie serwera dopuszcza cały zakres `10.0.0.0/8`.

### API

```bash
curl -X POST https://rustguac.example.com/api/sessions \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "session_type": "web",
    "url": "https://wiki.internal.example.com",
    "allowed_domains": ["wiki.internal.example.com"]
  }'
```

## Skrypty logowania

Dla złożonych procesów logowania, z którymi natywne autouzupełnianie sobie nie radzi (formularze wieloetapowe, CAPTCHA, aplikacje SPA oparte na JavaScripcie, monity MFA), skrypty logowania zapewniają pełną automatyzację przeglądarki przez Chrome DevTools Protocol (CDP).

Skrypt logowania to plik wykonywalny po stronie serwera, który łączy się z już działającą instancją Chromium, automatyzuje logowanie, a następnie się rozłącza, pozostawiając użytkownika na stronie po zalogowaniu.

### Jak to działa

1. Wpis w Połączeniach określa nazwę pliku `login_script` (np. `portal-login.js`)
2. Przy starcie sesji Chromium jest uruchamiane z `--remote-debugging-port={cdp_port}`. Skrypt dostaje informację, gdzie go znaleźć: w trybie hosta to samo Chromium, na `127.0.0.1`; w trybie kontenerowym przekaźnik na własnym adresie pętli zwrotnej rustguac, `127.0.0.2`. W trybie hosta port pozostaje otwarty przez cały czas życia przeglądarki (Chromium nie może go zamknąć), ale przeglądarka żadnej sesji nie może do niego dotrzeć: zob. [Utwardzanie bezpieczeństwa Chromium](#chromium-security-hardening)
3. Gdy Chromium jest gotowe, rustguac uruchamia skrypt jako proces potomny
4. Skrypt łączy się z Chromium przez CDP, wykonuje automatyzację i kończy działanie
5. Użytkownik ogląda automatyzację na żywo (wszystko dzieje się na ekranie VNC) i przejmuje zalogowaną sesję

### Interfejs skryptu

**Zmienne środowiskowe:**

| Zmienna | Opis |
|----------|-------------|
| `DISPLAY` | Numer ekranu X (np. `:100`) |
| `RUSTGUAC_CDP_HOST` | Adres punktu końcowego Chrome DevTools Protocol: `127.0.0.1` w trybie hosta, `127.0.0.2` w trybie kontenerowym |
| `RUSTGUAC_CDP_PORT` | Port Chrome DevTools Protocol (np. `9200`) |
| `RUSTGUAC_URL` | Docelowy adres URL |
| `RUSTGUAC_USERNAME` | Nazwa użytkownika (pusty ciąg, jeśli nie ustawiono) |
| `RUSTGUAC_PASSWORD` | Hasło (pusty ciąg, jeśli nie ustawiono) |
| `RUSTGUAC_SESSION_ID` | UUID sesji |

**Stdin (zalecane dla danych logowania):**

Dane logowania są również przekazywane jako JSON na stdin, co jest bezpieczniejsze niż zmienne środowiskowe (zmienne środowiskowe można w Linuksie odczytać przez `/proc/<pid>/environ`):

```json
{
  "username": "operator@example.com",
  "password": "secret",
  "url": "https://app.example.com",
  "cdp_host": "127.0.0.1",
  "cdp_port": 9200,
  "session_id": "550e8400-e29b-41d4-a716-446655440000"
}
```

**Wymagania:**

- Skrypt musi znajdować się w katalogu `login_scripts_dir` (domyślnie: `/opt/rustguac/scripts`)
- Skrypt musi być wykonywalny (`chmod +x`)
- Wychodzenie poza katalog (path traversal) jest blokowane: nazwa pliku jest weryfikowana względem katalogu skryptów
- Skrypty mają limit czasu (domyślnie: 120 sekund, konfigurowalny przez `login_script_timeout_secs`)
- Niepowodzenie skryptu nie jest krytyczne: sesja trwa dalej, a użytkownik może zalogować się ręcznie

### Przykład: skrypt logowania w Playwright

Ten przykład używa [Playwright](https://playwright.dev/) do automatyzacji procesu logowania. Odczytuje dane logowania ze stdin, łączy się z punktem końcowym CDP Chromium, wypełnia formularz logowania i się rozłącza.

Kompletny, gotowy do uruchomienia przykład jest w [`contrib/login-scripts`](https://github.com/sol1/rustguac/tree/main/contrib/login-scripts): `demo-shopping-cart.js` loguje się do [saucedemo.com](https://www.saucedemo.com) (publiczny sklep demonstracyjny do testów automatyzacji, użytkownik `standard_user`, hasło `secret_sauce`), dodaje trzy produkty do koszyka i go otwiera, a `setup-playwright.sh` instaluje Node.js i `playwright-core` w katalogu skryptów. Aby go wypróbować, utwórz wpis webowy z adresem `https://www.saucedemo.com`, tymi danymi logowania i `login_script = demo-shopping-cart.js`.

```javascript
#!/usr/bin/env node
// login-example.js: skrypt logowania Playwright dla rustguac
//
// Instalacja: npm install playwright-core  (w /opt/rustguac/scripts lub globalnie)
// Skrypt używa playwright-core (bez dołączonych przeglądarek), ponieważ Chromium
// już działa: łączy się przez CDP zamiast uruchamiać nową przeglądarkę.

'use strict';

const { chromium } = require('playwright-core');

// ── Odczyt danych logowania ze stdin (bezpiecznie) lub ze zmiennych środowiskowych (awaryjnie) ─────

async function getCredentials() {
    const stdinData = await readStdin();
    if (stdinData) {
        try {
            const creds = JSON.parse(stdinData);
            return {
                cdpHost:  creds.cdp_host || '127.0.0.1',
                cdpPort:  creds.cdp_port,
                url:      creds.url,
                username: creds.username,
                password: creds.password,
            };
        } catch (e) {
            console.warn('[login] Failed to parse stdin, falling back to env vars');
        }
    }
    return {
        cdpHost:  process.env.RUSTGUAC_CDP_HOST || '127.0.0.1',
        cdpPort:  parseInt(process.env.RUSTGUAC_CDP_PORT, 10),
        url:      process.env.RUSTGUAC_URL || '',
        username: process.env.RUSTGUAC_USERNAME || '',
        password: process.env.RUSTGUAC_PASSWORD || '',
    };
}

function readStdin() {
    return new Promise((resolve) => {
        const chunks = [];
        const timer = setTimeout(() => {
            process.stdin.destroy();
            resolve(chunks.join(''));
        }, 1000);
        process.stdin.setEncoding('utf8');
        process.stdin.on('data', (chunk) => chunks.push(chunk));
        process.stdin.on('end', () => { clearTimeout(timer); resolve(chunks.join('')); });
        process.stdin.on('error', () => { clearTimeout(timer); resolve(''); });
        process.stdin.resume();
    });
}

// ── Połączenie z CDP Chromium z ponawianiem ──────────────────────────────

async function connectCDP(host, port, timeoutMs = 15000) {
    const url = `http://${host}:${port}`;
    const deadline = Date.now() + timeoutMs;
    let lastErr;
    while (Date.now() < deadline) {
        try {
            return await chromium.connectOverCDP(url);
        } catch (e) {
            lastErr = e;
            await new Promise(r => setTimeout(r, 500));
        }
    }
    throw new Error(`CDP not ready on port ${port}: ${lastErr?.message}`);
}

// ── Główna część ────────────────────────────────────────────────────────────

async function main() {
    const creds = await getCredentials();
    if (!creds.cdpPort) {
        console.error('[login] No CDP port — exiting');
        process.exit(1);
    }

    console.log(`[login] Connecting to CDP on ${creds.cdpHost}:${creds.cdpPort}...`);
    const browser = await connectCDP(creds.cdpHost, creds.cdpPort);
    // Karta sesji. Chromium może wymieniać także wewnętrzne strony chrome://,
    // których użytkownik nigdy nie widzi, więc należy je pominąć.
    const pages = browser.contexts()[0]?.pages() || [];
    const page = pages.find(p => /^https?:/.test(p.url()))
        || pages.find(p => !p.url().startsWith('chrome'));
    if (!page) {
        console.error('[login] No page found');
        await browser.close();
        process.exit(1);
    }

    // Czekanie na załadowanie strony (Chromium może jeszcze nawigować)
    await page.waitForLoadState('domcontentloaded', { timeout: 15000 }).catch(() => {});

    // ── Tutaj należy zautomatyzować własny proces logowania ───────────────────────────────
    //
    // Ten przykład wypełnia prosty formularz z nazwą użytkownika i hasłem.
    // Selektory i kroki należy dostosować do aplikacji docelowej.

    // Wypełnienie formularza logowania
    await page.fill('#username', creds.username);
    await page.fill('#password', creds.password);

    // Wysłanie
    await page.click('button[type="submit"]');

    // Czekanie na nawigację potwierdzającą udane logowanie
    try {
        await page.waitForURL('**/dashboard**', { timeout: 10000 });
        console.log('[login] Login successful');
    } catch {
        console.error('[login] Login may have failed — user can retry manually');
    }

    // Rozłączenie CDP: przeglądarka działa dalej dla użytkownika
    await browser.close();
}

main().catch((err) => {
    console.error(`[login] Error: ${err.message}`);
    process.exit(1);
});
```

**Aby użyć tego skryptu:**

1. Zapisać go jako `/opt/rustguac/scripts/login-example.js`
2. Nadać mu prawo wykonywania: `chmod +x /opt/rustguac/scripts/login-example.js`
3. Zainstalować Playwright: `cd /opt/rustguac/scripts && npm install playwright-core`
4. Ustawić pole `login_script` wpisu w Połączeniach na `login-example.js`

### Przykład: skrypt powłoki z curl

Nie każde logowanie wymaga frameworka do automatyzacji przeglądarki. Jeśli aplikacja docelowa przyjmuje formularze wysyłane metodą POST, skrypt powłoki może ustawić ciasteczka bezpośrednio:

```bash
#!/bin/bash
# login-cookie.sh: ustawia ciasteczka uwierzytelniające w Chromium przez CDP
#
# Dla aplikacji, w których logowanie to prosty POST zwracający ciasteczko sesji.
# To podejście jest szybsze niż Playwright, ale działa tylko dla prostych formularzy logowania.

set -euo pipefail

# Odczyt danych logowania z JSON na stdin
CREDS=$(cat)
CDP_PORT=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['cdp_port'])")
USERNAME=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['username'])")
PASSWORD=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['password'])")
URL=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['url'])")

# Wysłanie formularza logowania metodą POST i przechwycenie ciasteczek
COOKIES=$(curl -s -c - -X POST "$URL/api/login" \
  -d "username=$USERNAME&password=$PASSWORD" \
  2>/dev/null | grep -v '^#')

# Ustawienie każdego ciasteczka w Chromium przez CDP
# (Używa polecenia CDP Network.setCookie przez punkt końcowy /json/protocol)
echo "[login] Cookies captured, injecting into browser..."

# Nawigacja Chromium w celu przeładowania z nowymi ciasteczkami
# Użytkownik trafia na stronę po zalogowaniu
echo "[login] Done — user should see authenticated page"
```

### Łączenie autouzupełniania i skryptów logowania

Autouzupełniania i skryptów logowania można używać razem w tym samym wpisie:

- **Autouzupełnianie** wstępnie wypełnia menedżer haseł: przydaje się, gdy skrypt zawiedzie, oraz przy kolejnych logowaniach w trakcie sesji
- **Skrypt logowania** automatyzuje początkowy proces logowania: obsługuje złożone przypadki, takie jak MFA, formularze oparte na JavaScripcie czy kreatory wieloetapowe

Baza autouzupełniania jest zapisywana przed startem Chromium, a skrypt logowania uruchamia się po nim. Nie przeszkadzają sobie nawzajem.

### Konfiguracja

| Klucz konfiguracji | Domyślnie | Opis |
|------------|---------|-------------|
| `login_scripts_dir` | `/opt/rustguac/scripts` | Katalog ze skryptami logowania |
| `login_script_timeout_secs` | `120` | Maksymalny czas działania skryptu, po którym jest zabijany |
| `cdp_port_range_start` | `9200` | Pierwszy port CDP w puli przydziału (tryb hosta) |
| `cdp_port_range_end` | `9299` | Ostatni port CDP (tryb hosta) |

Skrypty logowania sterują tylko Chromium. W trybie kontenera skrypt dostaje port CDP na pętli zwrotnej przekazywany do kontenera; skrypty bezpośrednio korzystające z ekranu X (na przykład `xdotool`) działają tylko w trybie hosta.

## Kontrola schowka

Kopiowanie i wklejanie przez schowek można wyłączyć niezależnie dla każdego wpisu w Połączeniach. Wykorzystuje to natywne parametry guacd `disable-copy` i `disable-paste`.

| Pole | Efekt |
|-------|--------|
| `disable_copy` | Blokuje przesyłanie schowka z serwera do klienta (ochrona przed wyciekiem danych) |
| `disable_paste` | Blokuje przesyłanie schowka z klienta do serwera (zapobiega wklejaniu złośliwej treści) |

Działa to dla wszystkich typów sesji (SSH, RDP, VNC, Web), nie tylko dla sesji webowych. Szczegóły w [Bezpieczeństwo: Kontrola schowka](security.md#clipboard-control).

## Skróty klawiszowe w sesji

Strona sesji obsługuje niewielki zestaw skrótów po stronie przeglądarki:

| Skrót | Działanie | Uwagi |
|----------|--------|-------|
| `Ctrl+Alt+Shift` | Przełącza boczny panel schowka | Działa globalnie na stronie sesji (faza przechwytywania), także gdy fokus ma zdalny ekran. |
| `Ctrl+V` (Windows/Linux) lub `Cmd+V` (macOS) | Synchronizuje tekst ze schowka przeglądarki ze zdalną sesją, a następnie wysyła wklejenie | Jeśli dostępne jest API schowka, rustguac odczytuje tekst z lokalnego schowka i wysyła go do zdalnej sesji przed przekazaniem zdarzenia klawisza wklejania. |
| `Esc` (pełny ekran przeglądarki) | Wyjście z pełnego ekranu | Natywny klawisz pełnego ekranu przeglądarki. rustguac może w trybie pełnoekranowym zażądać blokady klawiatury; jeśli blokada jest niedostępna, komunikat na ekranie przypomina o naciśnięciu Esc. |

Dodatkowe zachowanie:

- Obecnie nie ma przypisanej osobnej kombinacji klawiszy do przejścia na pełny ekran. Użytkownicy mogą skorzystać z ustawienia wpisu „pełny ekran po połączeniu” albo otworzyć panel schowka `Ctrl+Alt+Shift` i kliknąć w nim przycisk **Pełny ekran** (obok **Start**).
- Wszystkie inne naciśnięcia klawiszy są przekazywane do zdalnego hosta przez obsługę klawiatury Guacamole.
- Flagi zasad schowka nadal obowiązują: `disable_copy` i `disable_paste` mogą blokować odpowiednie przepływy schowka niezależnie od lokalnych skrótów.

## Symbole zastępcze w adresie URL

Adres URL wpisu obsługuje symbole zastępcze danych logowania, które są kodowane jak w adresach URL i podstawiane, zanim Chromium przejdzie pod ten adres:

```
https://app.example.com/login?user=$RUSTGUAC_USERNAME&pass=$RUSTGUAC_PASSWORD
```

| Symbol zastępczy | Podstawiana wartość |
|-------------|-----------------|
| `$RUSTGUAC_USERNAME` | Nazwa użytkownika wpisu (zakodowana jak w URL) |
| `$RUSTGUAC_PASSWORD` | Hasło wpisu (zakodowane jak w URL) |

Przydaje się to dla aplikacji przyjmujących dane logowania jako parametry adresu URL (np. niektóre webowe konsole IPMI/KVM).

Tylko przeglądarka dostaje wypełniony adres URL. Lista sesji, odpowiedź na połączenie i log pokazują adres URL w zapisanej postaci, razem z symbolami zastępczymi. W trybie hosta wypełniony adres URL nadal jest w wierszu poleceń Chromium, który mogą odczytać inne lokalne konta na maszynie z rustguac, a użytkownik może zobaczyć hasło w zapytaniu, jeśli dotrze do paska adresu; tam, gdzie to ważne, do haseł lepiej użyć autouzupełniania lub skryptu logowania.

## Tunele SSH dla sesji webowych

Sesje webowe obsługują [wieloskokowe łańcuchy tuneli SSH](overview.md#ssh-tunnel--jump-hosts), aby docierać do celów w odizolowanych sieciach. Gdy skonfigurowano hosty pośredniczące, łańcuch tuneli SSH jest zestawiany przez hosty bastionowe, a ostatni skok przekierowuje do hosta i portu z adresu URL. Następnie:

- **Tryb kontenera:** przeglądarka zachowuje oryginalny adres URL, a proxy rustguac kieruje żądania do tego hosta i portu do tunelu. Certyfikat się zgadza, więc HTTPS działa bez ostrzeżeń. Inne hosty używane przez stronę nie są tunelowane; ruch do nich wychodzi bezpośrednio, z zastosowaniem zwykłych reguł.
- **Tryb hosta:** adres URL jest przepisywany na `{scheme}://127.0.0.2:{tunnel_port}{path}` przed przekazaniem do Chromium. Cele HTTPS pokazują ostrzeżenia o certyfikacie, ponieważ nazwa hosta zmienia się na `127.0.0.2`. Przeglądarka może dotrzeć do tego jednego portu na `127.0.0.2` i do żadnego innego. Na liście sesji nadal wyświetlany jest oryginalny adres URL.

## Utwardzanie bezpieczeństwa Chromium

W trybie kontenera zasady przeglądarki są zapisywane dla każdej sesji, a granicą jest sam kontener; zob. [Utwardzanie kontenerów](#container-hardening). W trybie hosta każda sesja webowa uruchamia Chromium z obszernymi zasadami zarządzanymi i odizolowanym profilem. Pełną tabelę zasad zawiera [Bezpieczeństwo: Utwardzanie sesji webowych](security.md#web-session-hardening).

**Ostrzeżenie:** Zasady zarządzane Chromium są instalowane globalnie w `/etc/chromium/policies/managed/rustguac.json`. Dotyczy to **wszystkich** instancji Chromium na maszynie, nie tylko sesji rustguac. Nie należy instalować rustguac na komputerze biurkowym, na którym Chromium ma służyć do zwykłego przeglądania. rustguac jest przeznaczony do działania na dedykowanym serwerze lub maszynie wirtualnej.

Najważniejsze ograniczenia:

- Interfejs DevTools jest blokowany przez filtr adresów URL (`chrome://*` jest na URLBlocklist), pobieranie plików, drukowanie i okna dialogowe plików są wyłączone
- `--host-rules` trzymają każdą przeglądarkę w trybie hosta z dala od zakresu portów DevTools na hoście pętli zwrotnej (więc żadna sesja nie może otworzyć DevTools innej przeglądarki, które przeglądarka ze skryptem logowania utrzymuje otwarte przez cały czas życia) oraz od własnego adresu pętli zwrotnej rustguac `127.0.0.2`, z wyjątkiem tunelu hosta pośredniczącego danej sesji. Reguły dopasowują nazwy hostów w postaci zapisanej, więc nazwa DNS rozwiązująca się na `127.0.0.2` je omija; do czego w ten sposób można dotrzeć i co z tym zrobić, opisano w [Listy dozwolonych sieci](security.md#network-allowlists-ssrf-protection)
- Nie można instalować rozszerzeń
- Niebezpieczne schematy adresów URL (`file://`, `chrome://`, `javascript:`) są blokowane
- Logowanie w przeglądarce i synchronizacja są wyłączone
- Każda sesja dostaje nowy katalog profilu oparty na UUID, usuwany po zakończeniu sesji
- Chromium działa z włączoną piaskownicą (bez `--no-sandbox`); zob. [Piaskownica Chromium](#chromium-sandbox)

## Piaskownica Chromium

Ta sekcja dotyczy trybu hosta. W trybie kontenera rustguac daje każdemu kontenerowi przeglądarki profil seccomp potrzebny jej piaskownicy; zob. [Utwardzanie kontenerów](#container-hardening).

Chromium działa z włączoną piaskownicą. rustguac dodaje `--no-sandbox` tylko wtedy, gdy działa jako root, czego nie robią ani pakiety, ani obraz Docker.

Chromium izoluje swoje procesy renderujące za pomocą linuksowych przestrzeni nazw: każdy działa we własnej przestrzeni nazw użytkownika, PID i sieci. Jeśli jądro lub środowisko uruchomieniowe kontenerów odmówi utworzenia tych przestrzeni nazw, Chromium przechodzi na pomocniczy program SUID `chrome-sandbox` z pakietu `chromium-sandbox`, którego właścicielem musi być root, z trybem 4755. Jeśli nie działa ani jedno, ani drugie, Chromium przerywa działanie przy starcie, zamiast działać bez piaskownicy, i utworzenie sesji webowej kończy się błędem. rustguac loguje wtedy (i zwraca w błędzie API) komunikat zaczynający się od `Chromium's sandbox could not start:`, podający przyczynę, a po nim własne wyjście Chromium.

### Uruchamianie w Dockerze

Domyślny profil seccomp Dockera pozwala kontenerowi tworzyć przestrzenie nazw tylko wtedy, gdy ma on `CAP_SYS_ADMIN`. Obraz rustguac działa jako nieuprzywilejowany użytkownik bez tego uprawnienia, więc nie może wystartować ani piaskownica oparta na przestrzeniach nazw, ani pomocniczy program SUID, i każda sesja webowa kończy się błędem:

```
Chromium exited immediately (signal: 6 (SIGABRT)). Chromium's sandbox could not start: creating user, PID or network namespaces was refused. ...
```

Nie dotyczy to sesji SSH, RDP i VNC.

Należy uruchomić kontener z profilem seccomp dostarczanym z rustguac, [`contrib/docker/seccomp-chromium.json`](../contrib/docker/seccomp-chromium.json). Jest to domyślny profil Dockera z jedną zmianą: `clone` i `unshare` mogą tworzyć przestrzenie nazw użytkownika, PID i sieci bez `CAP_SYS_ADMIN`. Przestrzenie nazw montowania, UTS, IPC i cgroup są nadal odrzucane, każda inna reguła pozostaje bez zmian, a profil nie przyznaje żadnych uprawnień (capabilities). Złagodzenie dotyczy każdego procesu w kontenerze, nie tylko Chromium, a przestrzenie nazw użytkownika są częstą drogą do wykorzystania błędów jądra, więc jądro hosta Dockera należy utrzymywać w aktualnej wersji. Obraz zawiera kopię zgodną ze swoją wersją:

```bash
docker run --rm --entrypoint cat sol1/rustguac:latest /opt/rustguac/seccomp-chromium.json > seccomp-chromium.json
docker run -d -p 8089:8089 --security-opt seccomp=seccomp-chromium.json sol1/rustguac:latest
```

W Docker Compose:

```yaml
services:
  rustguac:
    image: sol1/rustguac:latest
    security_opt:
      - seccomp=./seccomp-chromium.json
```

Docker odczytuje plik przy tworzeniu kontenera, więc po aktualizacji należy ponownie wyodrębnić profil z nowego obrazu.

Jądro hosta musi również zezwalać na nieuprzywilejowane przestrzenie nazw użytkownika. Jeśli host je ogranicza, na przykład przez sysctl lub zasady AppArmor, sam profil nie wystarczy i sesje webowe nadal będą kończyć się tym samym błędem.

Inne opcje i powody, dla których profil jest zalecany:

| Opcja | Efekt |
|--------|--------|
| `--security-opt seccomp=seccomp-chromium.json` | Zalecane. Dopuszcza tylko trzy typy przestrzeni nazw, których potrzebuje Chromium. |
| `--security-opt seccomp=unconfined` | Również działa, ale wyłącza filtrowanie wywołań systemowych dla każdego procesu w kontenerze: rustguac, guacd, Xvnc i Chromium. Należy tego używać tylko tam, gdzie nie można użyć własnego profilu. |
| `--cap-add SYS_ADMIN` | Również działa, ale przyznaje montowanie i wiele innych operacji administracyjnych. Niezalecane. |
| Uruchamianie jako root (`--no-sandbox`) | Całkowicie wyłącza piaskownicę Chromium. Nieobsługiwane. |

Profil działa również z `--security-opt no-new-privileges`, ponieważ piaskownica oparta na przestrzeniach nazw nie potrzebuje pomocniczego programu SUID.

## Dokumentacja API

### Tworzenie sesji webowej

```
POST /api/sessions
```

```json
{
  "session_type": "web",
  "url": "https://app.example.com",
  "username": "operator",
  "password": "secret",
  "width": 1920,
  "height": 1080,
  "autofill": "[{\"url\":\"https://app.example.com\",\"username\":\"$USERNAME\",\"password\":\"$PASSWORD\"}]",
  "allowed_domains": ["app.example.com"],
  "login_script": "my-login.js",
  "disable_copy": false,
  "disable_paste": false
}
```

| Pole | Typ | Wymagane | Opis |
|-------|------|----------|-------------|
| `session_type` | string | Tak | Musi mieć wartość `"web"` |
| `url` | string | Tak | Docelowy adres URL (`http://` lub `https://`) |
| `username` | string | Nie | Nazwa użytkownika do podstawienia w autouzupełnianiu/skrypcie |
| `password` | string | Nie | Hasło do podstawienia w autouzupełnianiu/skrypcie |
| `width` | integer | Nie | Szerokość przeglądarki w pikselach (domyślnie: 1920, zakres: 640-8192) |
| `height` | integer | Nie | Wysokość przeglądarki w pikselach (domyślnie: 1080, zakres: 480-8192) |
| `dpi` | integer | Nie | DPI ekranu (domyślnie: 96) |
| `autofill` | string | Nie | Tablica JSON z danymi logowania do autouzupełniania (zob. [Natywne autouzupełnianie](#native-autofill)) |
| `allowed_domains` | array | Nie | Lista dozwolonych domen (zob. [Lista dozwolonych domen](#domain-allowlisting)) |
| `login_script` | string | Nie | Nazwa pliku skryptu w `login_scripts_dir` |
| `disable_copy` | boolean | Nie | Wyłącza kopiowanie przez schowek (domyślnie: false) |
| `disable_paste` | boolean | Nie | Wyłącza wklejanie przez schowek (domyślnie: false) |
| `jump_hosts` | array | Nie | Skoki tunelu SSH (zob. [Tunele SSH](#ssh-tunnels-for-web-sessions)) |
| `browser` | string | Nie | `"chromium"` lub `"firefox"`. Domyślnie: `[web] default_browser`. Sesje ad hoc zawsze używają ustawień trybu i proxy witryny. |

### Pola wpisu w Połączeniach

Przy tworzeniu wpisów w Połączeniach opartych na Vault (przez interfejs lub API) dostępne są te same pola:

```json
{
  "type": "web",
  "url": "https://app.example.com",
  "username": "operator",
  "password": "secret",
  "display_name": "Internal App",
  "autofill": "[{\"url\":\"https://app.example.com\",\"username\":\"$USERNAME\",\"password\":\"$PASSWORD\"}]",
  "allowed_domains": ["app.example.com"],
  "login_script": "my-login.js",
  "disable_copy": false,
  "disable_paste": false,
  "enable_recording": true,
  "browser": "firefox",
  "web_mode": "container",
  "web_proxy": "squid",
  "web_proxy_filter": true
}
```

| Pole | Wartości | Domyślnie (gdy pole pominięto) |
|-------|--------|--------------------------|
| `web_mode` | `"container"`, `"host"` | `[web] default_mode` (`"container"`, jeśli nie ustawiono) |
| `browser` | `"chromium"`, `"firefox"` | `[web] default_browser` (`"chromium"`, jeśli nie ustawiono) |
| `web_proxy` | `"direct"` lub nazwa z `[web.upstreams]` | `[web] proxy` (`"direct"`, jeśli nie ustawiono) |
| `web_proxy_filter` | `true`, `false` | `[web] proxy_filter` (`true`, jeśli nie ustawiono) |
| `web_policy` | obiekt, zob. [Ustawienia przeglądarki dla wpisu](#browser-settings-per-entry) | ustawienia domyślne rustguac (tryb kiosku włączony, bez dodatkowych reguł) |

## Rozwiązywanie problemów

**Sesje webowe kończą się błędem „cannot reach the container runtime”:**
- Tryb kontenera jest domyślny. Należy zainstalować Dockera i pozwolić rustguac z niego korzystać (`sudo usermod -aG docker rustguac`, a potem restart rustguac) albo ustawić `[web] default_mode = "host"`. Karta **Sesje webowe** na stronie administracyjnej pokazuje, czego brakuje.

**„the browser container did not become ready”:**
- Błąd zawiera ostatnie wyjście kontenera. Brakujący obraz przy `pull_images = false` albo rejestr nieosiągalny z maszyny również kończą się tym błędem.

**Obciążona strona robi się pusta (biała) w kontenerze, ulega awarii („Aw, Snap”, kod błędu 9) lub działa wolno:**
- „Aw, Snap” z kodem błędu 9 oznacza, że proces strony został zabity, niemal zawsze przez jądro za przekroczenie `[web] memory_limit_mb` (log jądra hosta podaje `Memory cgroup out of memory`). Należy podnieść limit.
- Pusta strona po rozpoczęciu ładowania zwykle oznacza, że proces strony Chromium uległ awarii, bo kontener osiągnął `pids_limit` (procesy i wątki; log jądra hosta podaje `fork rejected by pids controller`). Należy podnieść `[web] pids_limit`.
- Wolne rysowanie: przeglądarka renderuje programowo, a witryna pełna reklam lub wideo może zużywać więcej niż jeden rdzeń. Należy podnieść `[web] cpu_limit`; `docker stats` pokazuje kontener stale na limicie CPU.

**Strona ładuje się w trybie hosta, ale nie w kontenerze:**
- Jej host lub jeden z hostów, z których ładuje zasoby, jest poza `web_allowed_networks` lub `allowed_domains`. rustguac loguje `Web proxy refused a request` wraz z celem.

**Lista rozwijana autouzupełniania się nie pojawia:**
- Należy sprawdzić, czy `url` w JSON autouzupełniania odpowiada źródłu (origin) formularza logowania (schemat + host + port). Na przykład `https://app.example.com` nie pasuje do formularza pod `https://app.example.com:8443`.
- Należy sprawdzić, czy JSON autouzupełniania jest poprawny: serwer loguje ostrzeżenie, jeśli parsowanie się nie powiedzie.
- Należy upewnić się, że wpis ma ustawioną nazwę użytkownika i hasło (symbole zastępcze `$USERNAME`/`$PASSWORD` potrzebują wartości do podstawienia).

**Blokowanie domen jest zbyt restrykcyjne:**
- Należy pamiętać, że subdomeny są uwzględniane automatycznie: dodanie `example.com` dopuszcza `*.example.com`.
- Domeny CDN mogą wymagać osobnego dodania (np. `cdn.example.com`, `fonts.googleapis.com`).
- Należy sprawdzić pasek adresu przeglądarki: jeśli pokazuje „Nie można uzyskać dostępu do tej witryny”, domena jest blokowana.

**Skrypt logowania się nie uruchamia:**
- Skrypt musi być wykonywalny: `chmod +x /opt/rustguac/scripts/my-script.js`
- Należy sprawdzić, czy `login_scripts_dir` w konfiguracji wskazuje właściwy katalog.
- Należy sprawdzić logi rustguac pod kątem komunikatów `[login-script]`: stdout/stderr skryptu jest przechwytywane.
- Skrypt ma limit czasu (domyślnie 120 s). W razie potrzeby należy zwiększyć `login_script_timeout_secs`.

**Sesja webowa kończy się błędem „Chromium's sandbox could not start”:**
- Chromium nie mogło utworzyć piaskownicy i odmówiło działania bez niej. Komunikat podaje przyczynę. W Dockerze należy uruchomić kontener z profilem seccomp opisanym w [Uruchamianie w Dockerze](#running-under-docker).
- W instalacji na hoście należy upewnić się, że nieuprzywilejowane przestrzenie nazw użytkownika są dozwolone albo że właścicielem `/usr/lib/chromium/chrome-sandbox` (z pakietu `chromium-sandbox`) jest root, z trybem 4755.

**Przeglądarka pokazuje pusty biały ekran (tryb hosta):**
- Ekran Xvnc może nie być gotowy. Należy sprawdzić logi pod kątem błędów startu Xvnc.
- Należy sprawdzić, czy `chromium_path` i `xvnc_path` w konfiguracji wskazują poprawne pliki binarne.
- Należy upewnić się, że użytkownik systemowy `rustguac` ma prawdziwy katalog domowy (`/home/rustguac`): bez niego program obsługi crashpad w Chromium ulega awarii.

**Pasek „Chrome jest kontrolowany przez oprogramowanie do testów automatycznych” lub „nieobsługiwana flaga wiersza poleceń” (tryb hosta):**
- Każda przeglądarka w trybie hosta jest uruchamiana z `--host-rules` (zob. [Utwardzanie bezpieczeństwa Chromium](#chromium-security-hardening)), o czym Chromium informuje paskiem „nieobsługiwana flaga wiersza poleceń”; przy ustawionym `allowed_domains` `--enable-automation` zastępuje go paskiem „oprogramowanie do testów automatycznych”. Ustawienie `CommandLineFlagSecurityWarningsEnabled: false` w zarządzanej polityce ukrywa oba. Znajduje się ono w polityce instalowanej od 1.17.4 przez pakiet, `install.sh` i obraz Docker; w instalacji wykonanej w inny sposób należy je dodać do `/etc/chromium/policies/managed/rustguac.json`. Paski mają charakter wyłącznie wizualny.

**Błędy certyfikatów przy korzystaniu z tuneli SSH (tryb hosta):**
- Jest to oczekiwane zachowanie w trybie hosta; tryb kontenera zachowuje oryginalny adres URL. Przy tunelowaniu adres URL jest przepisywany na `127.0.0.2:{port}`, co nie pasuje do certyfikatu TLS celu. Użytkownik może zaakceptować ostrzeżenie albo użyć HTTP, jeśli tunel jest zaufany.
