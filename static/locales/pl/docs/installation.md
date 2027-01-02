---
source_sha256: 71d16e20a5a8b602a2bbbaee280832656765e761d1cece5b003ec12da3fcd491
---

# Instalacja

> **Platforma docelowa**: rustguac jest budowany i testowany na **Debianie 13
> (Trixie)**. Gotowy pakiet `.deb` i skrypt `install.sh`
> zakładają FreeRDP 3.15+ (`freerdp3-dev` z Debiana 13). W innych dystrybucjach
> Linuksa zalecaną drogą jest obraz Docker (Opcja C),
> który całkowicie omija problem z ABI FreeRDP. Patrz
> [Inne dystrybucje Linuksa](#other-linux-distributions) poniżej.

## Opcja A: pakiet Debiana (zalecana)

Gotowe pakiety `.deb` są dostępne na [stronie wydań](https://github.com/sol1/rustguac/releases) dla Debiana 13 (Trixie) i zgodnych dystrybucji.

```bash
sudo apt install ./rustguac_*.deb
```

Użycie `apt install` (a nie `dpkg -i`) zapewnia automatyczne rozwiązanie wszystkich zależności uruchomieniowych.

Pakiet instaluje się w `/opt/rustguac` i tworzy usługi systemd zarówno dla guacd, jak i dla rustguac.

### Po instalacji

1. **Utworzyć klucz API administratora:**

```bash
/opt/rustguac/bin/rustguac --config /opt/rustguac/config.toml add-admin --name admin
```

Należy zapisać wypisany klucz API: jest pokazywany tylko raz.

2. **Skonfigurować**: w razie potrzeby edytować `/opt/rustguac/config.toml` (patrz [Konfiguracja](configuration.md)).

3. **Uruchomić usługi:**

```bash
sudo systemctl enable --now rustguac
```

To uruchamia zarówno `rustguac-guacd` (demon protokołów), jak i `rustguac` (proxy webowe).

4. **(Wymagane dla połączeń) Skonfigurować Vault lub OpenBao:**

Strona Połączenia jest główną funkcją rustguac przeznaczoną dla użytkowników. Przechowuje wpisy SSH, RDP, VNC, sesji webowych i VDI w KV v2 [HashiCorp Vault](https://www.vaultproject.io/) lub [OpenBao](https://openbao.org/): dane logowania nigdy nie trafiają do przeglądarki. **Bez jednego z nich interfejs Połączenia jest niedostępny**, a użytkownicy mogą jedynie otwierać połączenia ad hoc (**Połącz z hostem**, obok pola wyszukiwania na każdej stronie) lub korzystać z API.

Przy instalacji na jednym hoście najszybszą drogą jest dołączony pomocniczy skrypt quickstart, który sam wykrywa vault lub bao i konfiguruje wszystko:

```bash
# Dla istniejącego Vault lub OpenBao:
export VAULT_ADDR=https://vault.example.com:8200
export VAULT_TOKEN=hvs.xxxxxxxx
./contrib/vault-quickstart.sh

# Albo instalacja Vault lokalnie na tej maszynie z automatycznym odpieczętowaniem z dysku:
sudo ./contrib/vault-quickstart.sh --local
```

Ręczna konfiguracja krok po kroku, mTLS, konfiguracja wieloinstancyjna i zastrzeżenie dotyczące bezpieczeństwa trybu `--local` są opisane w [Połączenia z Vault / OpenBao](integrations.md#vault--openbao-connections).

5. **(Opcjonalnie) Skonfigurować szyfrowany magazyn dysku:**

```bash
sudo /opt/rustguac/bin/drive-setup.sh
```

Szczegóły w [Dysk / przesyłanie plików](integrations.md#drive--file-transfer--luks-encryption).

6. **(Opcjonalnie) Włączyć kontenery pulpitów VDI:**

Aby korzystać z sesji VDI (efemerycznych kontenerów Docker z pulpitem), należy zainstalować Dockera i nadać rustguac dostęp:

```bash
# Instalacja Dockera (jeśli nie jest jeszcze zainstalowany)
curl -fsSL https://get.docker.com | sh

# Zezwolenie rustguac na zarządzanie kontenerami
sudo usermod -aG docker rustguac
sudo systemctl restart rustguac
```

Następnie dodać sekcję `[vdi]` do konfiguracji: pełna konfiguracja w [Kontenery pulpitów VDI](vdi.md).

## Opcja B: skrypt instalacji bare-metal

Na świeżych systemach Debian 13 skrypt instalacyjny buduje wszystko ze źródeł:

```bash
sudo ./install.sh
```

Wykonuje on następujące kroki:

1. Instaluje pakiety systemowe (narzędzia do budowania, Xvnc, Chromium, cryptsetup itd.)
2. Instaluje toolchain Rusta (jeśli go nie ma)
3. Klonuje i buduje guacd ze źródeł [guacamole-server](https://github.com/apache/guacamole-server), automatycznie nakładając poprawki
4. Buduje rustguac poleceniem `cargo build --release`
5. Tworzy użytkownika systemowego `rustguac` (katalog domowy: `/home/rustguac`)
6. Generuje samopodpisany certyfikat TLS
7. Instaluje pliki binarne, pliki statyczne i konfigurację w `/opt/rustguac`
8. Konfiguruje usługi systemd

### Flagi instalacji

| Flaga | Opis |
|------|-------------|
| `--no-tls` | Pomija generowanie certyfikatu TLS, nasłuchuje przez HTTP na porcie 8089 |
| `--hostname=FQDN` | Nazwa hosta dla certyfikatu TLS (domyślnie: nazwa hosta systemu) |
| `--deps-only` | Instaluje tylko pakiety systemowe, po czym kończy działanie |
| `--no-deps` | Pomija instalację pakietów apt |

### Układ instalacji

```
/opt/rustguac/
  bin/rustguac           # Główny plik binarny
  bin/drive-setup.sh     # Skrypt konfiguracji dysku LUKS
  sbin/guacd             # Demon protokołu Guacamole
  lib/                   # Biblioteki współdzielone guacd
  static/                # Pliki interfejsu webowego
  tls/                   # Certyfikaty TLS
  data/                  # Baza danych SQLite
  recordings/            # Nagrania sesji
  config.toml            # Plik konfiguracyjny
  env                    # Zmienne środowiskowe (VAULT_SECRET_ID itd.)
```

### Usługi systemd

| Usługa | Opis |
|---------|-------------|
| `rustguac-guacd` | demon protokołów guacd (TLS, tylko loopback) |
| `rustguac` | proxy webowe rustguac (zależy od guacd) |

Obie usługi działają jako użytkownik `rustguac` i są restartowane po awarii.

Usługa `rustguac` wczytuje zmienne środowiskowe z `/opt/rustguac/env` za pomocą dyrektywy systemd `EnvironmentFile`. Należy jej używać dla sekretów takich jak `VAULT_SECRET_ID` i `OIDC_CLIENT_SECRET`.

## Opcja C: Docker

Gotowe obrazy są dostępne w [Docker Hub](https://hub.docker.com/r/sol1/rustguac):

```bash
docker pull sol1/rustguac:latest
# Sesje webowe uruchamiają kontener przeglądarki dla każdej sesji przez Dockera hosta.
# Katalog sesji musi istnieć na hoście i należeć do użytkownika rustguac z obrazu:
sudo install -d -m 0700 -o $(docker run --rm --entrypoint id sol1/rustguac:latest -u rustguac) /run/rustguac/web
docker run -d --name rustguac -p 8089:8089 \
  -v /var/run/docker.sock:/var/run/docker.sock \
  --group-add $(getent group docker | cut -d: -f3) \
  -v /run/rustguac/web:/run/rustguac/web \
  --ulimit nofile=65536:65536 \
  sol1/rustguac:latest
```

`--ulimit` daje rustguac zapas na wiele połączeń; patrz [Limity połączeń](security.md#connection-limits).

Ten sam obraz jest też dostępny w GitHub Container Registry jako `ghcr.io/sol1/rustguac` (od 1.14.5), jeśli ktoś woli pobierać go stamtąd.

**Sesje webowe** od wersji 1.16 uruchamiają każdą przeglądarkę we własnym kontenerze, startowanym przez Dockera hosta: stąd socket, `--group-add` (aby użytkownik `rustguac` z obrazu mógł z niego korzystać) i katalog sesji, który musi mieć tę samą ścieżkę wewnątrz i na zewnątrz, ponieważ demon Dockera rozwiązuje ją na hoście. `/run` jest czyszczony przy starcie systemu, więc trzeba wtedy odtworzyć katalog, na przykład wierszem `tmpfiles.d` (`d /run/rustguac/web 0700 <uid> <uid> -`, gdzie uid pochodzi z `docker run --rm --entrypoint id sol1/rustguac:latest -u rustguac`). Socket daje rustguac kontrolę nad Dockerem hosta, co jest równoznaczne z uprawnieniami roota na tym hoście; VDI potrzebuje tego samego. SSH, RDP, VNC i SPICE nie potrzebują niczego z tego: jeśli nie używa się sesji webowych ani VDI, można pominąć te trzy wiersze.

Aby zamiast tego uruchamiać Chromium wewnątrz kontenera rustguac (tryb host, jak przed 1.16): ustawić `[web] default_mode = "host"` w `config.toml` (patrz [Dostosowanie konfiguracji](#customizing-the-configuration)) i uruchomić kontener z profilem seccomp dostarczanym w obrazie zamiast wierszy z socketem:

```bash
docker run --rm --entrypoint cat sol1/rustguac:latest /opt/rustguac/seccomp-chromium.json > seccomp-chromium.json
docker run -d --name rustguac -p 8089:8089 --security-opt seccomp=seccomp-chromium.json \
  -v ./config.toml:/opt/rustguac/config.toml sol1/rustguac:latest
```

Profil pozwala uruchomić się piaskownicy Chromium; domyślny profil Dockera blokuje przestrzenie nazw, których ona używa. Co profil dopuszcza i jakie są alternatywy, opisuje [Sesje webowe: uruchamianie w Dockerze](web-sessions.md#running-under-docker).

Aby zamiast tego zbudować obraz ze źródeł, należy wykonać `docker build -t rustguac .` i użyć `rustguac` jako nazwy obrazu powyżej.

Obraz Docker:
- Używa budowania wieloetapowego (środowisko uruchomieniowe Debian 13 trixie-slim)
- Buduje guacd ze źródeł z nałożonymi poprawkami
- Generuje samopodpisany certyfikat TLS dla każdego kontenera przy pierwszym uruchomieniu (patrz [Certyfikat TLS](#tls-certificate))
- Domyślnie włącza TLS między rustguac a guacd
- Serwuje HTTPS na porcie 8089 z tym certyfikatem (albo można postawić przed nim reverse proxy)
- Działa jako nieuprzywilejowany użytkownik `rustguac`
- Uruchamia kontenery przeglądarek dla sesji webowych przez socket Dockera hosta, gdy jest on zamontowany (tryb kontenerowy, domyślny)
- Zawiera Chromium i profil seccomp dla sesji webowych w trybie host w `/opt/rustguac/seccomp-chromium.json`

### Certyfikat TLS

Obraz nie zawiera klucza TLS. Przy pierwszym uruchomieniu kontener bez pary w `/opt/rustguac/tls` generuje tam własne samopodpisane `cert.pem` i `key.pem`, używane dla HTTPS interfejsu webowego i połączenia z guacd.

Ta para znajduje się w kontenerze, więc przetrwa restarty, ale nie `docker rm`: odtworzony kontener dostaje nowy certyfikat i przeglądarki znów ostrzegają. Aby go zachować, należy podpiąć wolumen pod `/opt/rustguac/tls` (jak w przykładzie Compose poniżej). Aby użyć własnego certyfikatu, należy zamiast tego zamontować tam katalog zawierający `cert.pem` i `key.pem` (może być tylko do odczytu). Jeśli katalog jest pusty i niezapisywalny, kontener zatrzymuje się z błędem, zamiast działać bez TLS.

**Obrazy sprzed 1.14.4** zawierały klucz wygenerowany w czasie budowania, taki sam w każdym kontenerze danego obrazu i możliwy do odczytania przez każdego, kto może obraz pobrać ([GHSA-j4r4-h9h8-fj4v](https://github.com/sol1/rustguac/security/advisories/GHSA-j4r4-h9h8-fj4v)). Jeśli serwowano z nim HTTPS, należy go wymienić i przestać ufać staremu certyfikatowi. Kontener odtworzony z wersji 1.14.4 lub nowszej sam tworzy nową parę, ale wolumen na `/opt/rustguac/tls` zachowuje stary klucz (kontener ostrzega przy starcie, że `key.pem` mogą czytać inni użytkownicy): należy usunąć w nim `cert.pem` i `key.pem` i zrestartować kontener.

### Konfiguracja klucza API

Przy pierwszym uruchomieniu (gdy baza danych nie istnieje) kontener automatycznie generuje klucz API administratora i wypisuje go w logach:

```bash
docker logs rustguac
```

Należy zapisać wypisany klucz: jest pokazywany tylko raz. Aby później wygenerować dodatkowe klucze:

```bash
docker exec rustguac /opt/rustguac/bin/rustguac \
    --config /opt/rustguac/config.toml add-admin --name my-admin
```

### Dostosowanie konfiguracji

Aby zmiany konfiguracji przetrwały restarty kontenera, należy zamontować (bind mount) lokalny `config.toml` w kontenerze:

1. **Skopiować domyślną konfigurację** z obrazu:

```bash
docker run --rm --entrypoint cat sol1/rustguac:latest /opt/rustguac/config.toml.default > config.toml
```

2. **Edytować** `config.toml` według potrzeb (patrz [Konfiguracja](configuration.md)):

```toml
# Przykład: zezwolenie na SSH do sieci prywatnych
ssh_allowed_networks = ["127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
```

3. **Zamontować go** w pliku Docker Compose lub w poleceniu `docker run` (patrz niżej).

Jeśli żaden plik konfiguracyjny nie jest zamontowany, kontener przy pierwszym uruchomieniu używa wbudowanej konfiguracji domyślnej.

### Przykład Docker Compose

```yaml
services:
  rustguac:
    image: sol1/rustguac:latest
    ports:
      - "8089:8089"
    # Sesje webowe i VDI uruchamiają kontenery przez Dockera hosta (patrz
    # Opcja C powyżej). Grupa to id grupy docker na hoście:
    #   getent group docker | cut -d: -f3
    group_add:
      - "999"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /run/rustguac/web:/run/rustguac/web
      - ./config.toml:/opt/rustguac/config.toml
      - rustguac-data:/opt/rustguac/data
      - rustguac-recordings:/opt/rustguac/recordings
      # Zachowuje parę TLS kontenera przy jego odtworzeniu; można też zamontować własną
      - rustguac-tls:/opt/rustguac/tls
    environment:
      - RUST_LOG=info

volumes:
  rustguac-data:
  rustguac-recordings:
  rustguac-tls:
```

## Opcja D: pakiet RPM (budowanie ze źródeł)

Gotowe pakiety RPM nie są obecnie udostępniane. Dla systemów opartych na Red Hat / Fedora / Rocky Linux dołączono plik spec RPM (`rustguac.spec`) i skrypt budujący (`build-rpm.sh`). Potrzebne są zainstalowane nagłówki deweloperskie FreeRDP 3.x.

```bash
# Instalacja zależności do budowania (przykład dla Rocky/RHEL 9)
sudo dnf install -y epel-release
sudo dnf config-manager --set-enabled crb
sudo dnf install -y gcc gcc-c++ make git autoconf automake libtool \
    freerdp-devel cairo-devel libjpeg-turbo-devel libpng-devel libwebp-devel \
    libssh2-devel openssl-devel libvncserver-devel pango-devel \
    pulseaudio-libs-devel rpm-build

# Zbudowanie RPM
bash build-rpm.sh
sudo rpm -i rustguac-*.rpm
```

Budowanie RPM nie jest testowane: wkład i opinie są mile widziane.

## Opcja E: środowisko deweloperskie

```bash
# Sklonowanie guacamole-server obok rustguac
git clone https://github.com/apache/guacamole-server.git ../guacamole-server

# Instalacja zależności, zbudowanie guacd, zbudowanie i uruchomienie rustguac
./dev.sh deps
./dev.sh build-guacd
./dev.sh start
```

Do pracy deweloperskiej z TLS:

```bash
./dev.sh generate-cert

cat > config.local.toml <<EOF
[tls]
cert_path = "cert.pem"
key_path = "key.pem"
guacd_cert_path = "cert.pem"
EOF

./dev.sh start
```

## Inne dystrybucje Linuksa

rustguac jest budowany i testowany na Debianie 13 (Trixie). W innych
dystrybucjach Linuksa ABI FreeRDP jest zwykle inne, a gotowy
`.deb` zawiedzie w czasie działania, nawet jeśli zainstaluje się bez błędów. Najczęstszym
objawem są sesje RDP działające wizualnie, ale z niedziałającym przekierowaniem dysku i dźwiękiem
oraz komunikatami w logu guacd takimi jak:

```
Cannot create static channel "rdpdr": failed to load "guac-common-svc" plugin for FreeRDP.
Cannot create static channel "rdpsnd": failed to load "guac-common-svc" plugin for FreeRDP.
```

To mechanizm ładowania wtyczek FreeRDP po cichu nie rozwiązuje symboli
względem innej wersji FreeRDP niż ta, z którą skompilowano guacd.

### Zalecane: Docker (Opcja C powyżej)

Obraz Docker zawiera guacd, FreeRDP i wszystkie zależności jako jeden
artefakt i działa bez problemów na każdym hoście, na którym można uruchomić aktualny demon
Dockera. To wspierana droga dla Ubuntu, RHEL/Rocky/Alma, Arch
i każdej innej dystrybucji niebędącej Debianem 13.

```bash
docker pull sol1/rustguac:latest
```

Pełna konfiguracja opisana jest w [Opcja C: Docker](#option-c-docker) powyżej.

### Nietestowane: budowanie ze źródeł na Ubuntu 24.04 LTS

Jeśli instalacja bare-metal na Ubuntu 24.04 jest naprawdę konieczna, można zbudować
wszystko lokalnie, ale należy pamiętać, że **Ubuntu 24.04 dostarcza FreeRDP 3.5.1**, czyli
wersję starszą niż ta, do której przygotowany jest nasz katalog `patches/` (FreeRDP 3.15+ w wersji
dostarczanej przez Debiana 13). Poprawki nie dadzą się nałożyć albo zostaną nałożone na
niewłaściwe wiersze.

Dwie możliwości:

**Możliwość 1: pominąć poprawki i budować z systemowym FreeRDP 3.5.**

```bash
# Zależności do budowania
sudo apt-get install -y \
    git build-essential autoconf automake libtool pkg-config cmake \
    libcairo2-dev libjpeg-dev libpng-dev libwebp-dev libssh2-1-dev \
    libssl-dev libvncserver-dev libpango1.0-dev libpulse-dev \
    libavcodec-dev libavformat-dev libavutil-dev libswscale-dev \
    libtelnet-dev libwebsockets-dev freerdp3-dev uuid-dev \
    chromium-browser tigervnc-standalone-server cryptsetup \
    curl ca-certificates

# Toolchain Rusta (do zbudowania rusqlite 0.40 wymagana wersja 1.96+)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y

# Zbudowanie guacd z systemowym FreeRDP 3.5 (bez naszych poprawek dla 3.15+)
git clone https://github.com/sol1/rustguac.git
git clone https://github.com/apache/guacamole-server.git
cd guacamole-server
git checkout 6719b20d   # ta sama wersja, której używa rustguac
autoreconf -fi
./configure --prefix=/opt/rustguac --with-rdp
make -j"$(nproc)"
sudo make install

# Zbudowanie rustguac
cd ../rustguac
cargo build --release
bash build-deb.sh
sudo dpkg -i ../rustguac_*_amd64.deb
```

Przekierowanie dysku, dźwięk i schowek powinny działać. Błędy specyficzne dla 3.15,
które naprawiają nasze poprawki, nie występują w 3.5.x, więc build bez poprawek
jest w porządku dla tej generacji FreeRDP.

**Możliwość 2: zainstalować FreeRDP 3.15+ z zewnętrznego źródła** (np. z
PPA albo zbudować ze źródeł), a następnie uruchomić `install.sh` w zwykły sposób. Wykracza to
poza zakres tego przewodnika.

Obie drogi **nie są przez nas testowane**: nie uruchamiamy CI na Ubuntu 24.04
i nie dostarczamy dla niego pakietów `.deb`. Problemy występujące na Ubuntu będą
rozpatrywane w miarę możliwości i zazwyczaj zostaną zamknięte z odesłaniem do
obrazu Docker. Jeśli uda się (lub nie uda) uruchomić rustguac na Ubuntu,
zgłoszenia przez GitHub issues są mile widziane i pomagają zdecydować,
czy ostatecznie dodamy cel CI.

### Inne dystrybucje

Dla dystrybucji opartych na RPM patrz [Opcja D: pakiet RPM (budowanie ze źródeł)](#option-d-rpm-package-build-from-source).
Dla wszystkich pozostałych obraz Docker jest najprostszą drogą.

## Zależności systemowe

Przy instalacjach bare-metal rustguac wymaga:

- **Toolchain Rusta** (1.75+)
- **guacd** (zbudowany ze źródeł guacamole-server)
- **Docker** (lub Podman, patrz [Podman](web-sessions.md#podman)): dla sesji przeglądarki webowej w trybie kontenerowym, domyślnym od 1.16; użytkownik `rustguac` potrzebuje dostępu do jego socketu
- **Xvnc** (tigervnc-standalone-server) i **Chromium**: tylko dla sesji przeglądarki webowej w trybie host
- **cryptsetup**: dla szyfrowanego magazynu dysku LUKS
- **Ghostscript**: dla opcjonalnego przekierowania drukarki RDP
- **Biblioteki do budowania** guacd: libcairo2, libjpeg, libpng, libwebp, libssh2, libssl, libvncserver, libpango, libpulse, ffmpeg, freerdp3

Pełna lista pakietów znajduje się w `install.sh`.

## Poprawki guacamole-server

guacd wymaga poprawek, aby poprawnie budować się i działać z FreeRDP 3.15+ dostarczanym w Debianie 13. Poprawki znajdują się w katalogu `patches/` i są nakładane automatycznie przez wszystkie skrypty budujące.

Poprawki naprawiają:
1. **Autoconf `-Werror` a przestarzałe nagłówki FreeRDP**: FreeRDP 3.15 oznacza `codecs_free()` jako przestarzałe, co psuje testy kompilacji
2. **Przestarzałe API wskaźników do funkcji**: zastępuje `->input->MouseEvent()` itd. bezpiecznymi funkcjami FreeRDP 3.x
3. **Dereferencja wskaźnika NULL**: FreeRDP 3.x wysyła zdarzenia PubSub, zanim zostanie zaalokowane `guac_rdp_disp`
4. **Niezgodność układu struktur**: pliki źródłowe kanałów bez `config.h` widzą błędne przesunięcia pól, gdy włączona jest obsługa SSH
