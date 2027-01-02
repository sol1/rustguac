---
source_sha256: a5bcbd10faa05d56ff1151eb667c8bfe23f100904dad582afb816cddeafa10f1
---

# Kontenery z pulpitem VDI

rustguac może na żądanie uruchamiać efemeryczne kontenery Docker z pulpitem. Każdy użytkownik dostaje własny, odizolowany pulpit Linux dostępny przez przeglądarkę, bez potrzeby instalowania oprogramowania klienckiego.

## Jak to działa

1. Administrator tworzy w Połączeniach wpis VDI, wskazując obraz Docker
2. Gdy użytkownik kliknie Połącz, rustguac tworzy kontener Docker z tego obrazu
3. W kontenerze działa xrdp na porcie 3389, a guacd łączy się z nim przez RDP
4. Użytkownik widzi w przeglądarce pełny pulpit Linux
5. Po rozłączeniu (zamknięcie karty, utrata sieci) kontener nadal działa, aby można było połączyć się ponownie
6. Po wylogowaniu się z pulpitu kontener jest zatrzymywany i usuwany
7. Bezczynne kontenery (bez aktywnej sesji) są automatycznie sprzątane po konfigurowalnym czasie

## Wymagania wstępne

VDI wymaga Dockera na tej samej maszynie co rustguac. Należy zainstalować Dockera i nadać dostęp:

```bash
# Instalacja Dockera (jeśli nie jest jeszcze zainstalowany)
curl -fsSL https://get.docker.com | sh

# Zezwolenie użytkownikowi rustguac na zarządzanie kontenerami
sudo usermod -aG docker rustguac
sudo systemctl restart rustguac
```

Potrzebny jest też co najmniej jeden obraz Docker z xrdp, wcześniej pobrany na host (zob. [Wymagania dotyczące obrazu Docker](#docker-image-requirements) poniżej).

## Konfiguracja

Do pliku konfiguracyjnego należy dodać sekcję `[vdi]`:

```toml
[vdi]
enabled = true
# docker_socket = "/var/run/docker.sock"   # domyślnie
# default_cpu_limit = 2.0                   # rdzenie, 0 = bez limitu
# default_memory_limit = 2048               # MB, 0 = bez limitu
# ready_timeout_secs = 30                   # czas oczekiwania na start xrdp
# port_range_start = 39000                  # opcjonalny zakres lokalnych portów RDP
# port_range_end = 39999
# container_hook_script = "/opt/rustguac/vdi-container-hook.sh"
# container_hook_timeout_secs = 10
# idle_timeout_mins = 60                    # czas życia kontenera po rozłączeniu
# home_base = "/vdi-homes"                  # trwałe katalogi domowe
# allowed_images = ["myregistry/desktop:latest"]  # lista dozwolonych, pusta = wszystkie dozwolone (wpisy, administratorzy)
# default_image = "myregistry/desktop:latest"      # sesje ad hoc, wpisy bez obrazu
# pids_limit = 4096                         # procesy i wątki na kontener, 0 = bez limitu
# no_new_privileges = true                  # false, jeśli użytkownicy pulpitu potrzebują sudo
# cap_add = []                              # dodatkowe capabilities, zob. Utwardzanie kontenerów
```

Użytkownik systemowy `rustguac` musi należeć do grupy `docker`:

```bash
sudo usermod -aG docker rustguac
sudo systemctl restart rustguac
```

## Wymagania dotyczące obrazu Docker

rustguac obsługuje dwa wzorce uwierzytelniania w obrazie:

### Wzorzec A: sterowany zmiennymi środowiskowymi (zalecany dla wdrożeń współdzielonych)

Obraz odczytuje `VDI_USERNAME` i `VDI_PASSWORD` w swoim entrypoincie, wywołuje `useradd` / `chpasswd`, aby założyć konto, i uruchamia xrdp. To jest domyślny przebieg:

- `VDI_USERNAME` to nazwa konta VDI operatora (zob. [Nazwy kont](#account-names)), zwykle wszystko przed `@` w jego adresie e-mail, małymi literami, z każdym znakiem innym niż litera i cyfra zastąpionym przez `_`.
- `VDI_PASSWORD` jest generowane na nowo przy każdym połączeniu (32 losowe znaki szesnastkowe).
- Nazwa kontenera jest deterministyczna dla danego operatora i wpisu (`rustguac-vdi-<username>-<entry>_<hash>`, gdzie skrót obejmuje dokładne nazwy konta i wpisu, więc żadne dwa nie mają wspólnej nazwy), dzięki czemu ponowne połączenia wykorzystują ten sam kontener. Kontener ma etykietę z właścicielem i jest ponownie używany wyłącznie dla tego właściciela.
- xrdp nasłuchuje na porcie 3389 ze skonfigurowanymi certyfikatami TLS.

Minimalny przykładowy obraz znajduje się w `contrib/vdi-test-image/` (Debian + xfce4).

### Wzorzec B: wbudowane konto (dla obrazów ze stałymi danymi logowania)

Jeśli obraz ma zakodowane na stałe konto użytkownika, które nie respektuje `VDI_USERNAME` / `VDI_PASSWORD`, należy ustawić we wpisie `container_username` i `container_password`. rustguac używa tych wartości do logowania RDP w kontenerze.

**`VDI_USERNAME` / `VDI_PASSWORD` są nadal wstrzykiwane** z wartościami nadpisań, więc obraz, który *również* je odczytuje, otrzymuje spójny stan. Obrazy ignorujące te zmienne środowiskowe po prostu nadal używają wbudowanego konta; rustguac dba jedynie o to, by logowanie RDP się zgadzało.

Nazwa kontenera jest nadal deterministyczna na podstawie rozwiązanej nazwy użytkownika, więc wielu operatorów łączących się przez wpis ze stałym `container_username` będzie współdzielić tę samą instancję kontenera i ten sam katalog domowy pod `home_base`. Przed użyciem wzorca B na dużą skalę należy upewnić się, że o to właśnie chodzi.

Stałe `container_username` jest odrzucane przy łączeniu, jeśli:

- jest lub było własną nazwą konta VDI któregoś użytkownika (zob. [Nazwy kont](#account-names)), ponieważ każdy korzystający z wpisu dostałby katalog domowy i pulpit tego użytkownika;
- jest nazwą konta lub grupy systemowej, taką jak `root`, `daemon`, `xrdp`, `sudo`, `admin` lub `systemd-*`, której hasło ustawiłby entrypoint obrazu, albo składa się z samych cyfr (narzędzia biorą ją za identyfikator liczbowy, a `0` to root);
- jest [zmienną danych logowania](credential-variables.md). Ani `container_username`, ani `container_password` nie może nią być: w przeciwnym razie operator mógłby wskazać dowolne konto, innego użytkownika albo `root`.

**Aktualizacja z wersji 1.17.3 lub wcześniejszej:** wpis, którego `container_username` lub `container_password` jest zmienną `$variable` albo wskazuje konto użytkownika lub konto systemowe, nie łączy się już. Należy nadać mu stałą nazwę konta, której nie ma żaden użytkownik.

### Przykładowy entrypoint

```bash
#!/bin/bash
set -e
USERNAME="${VDI_USERNAME:-user}"
PASSWORD="${VDI_PASSWORD:-password}"

if ! id "$USERNAME" &>/dev/null; then
    useradd -m -s /bin/bash "$USERNAME"
fi
echo "$USERNAME:$PASSWORD" | chpasswd
echo "xfce4-session" > /home/"$USERNAME"/.xsession
chown "$USERNAME":"$USERNAME" /home/"$USERNAME"/.xsession

# Konfiguracja TLS dla xrdp
sed -i \
    -e 's|^certificate=.*|certificate=/etc/ssl/certs/ssl-cert-snakeoil.pem|' \
    -e 's|^key_file=.*|key_file=/etc/ssl/private/ssl-cert-snakeoil.key|' \
    /etc/xrdp/xrdp.ini

mkdir -p /run/dbus
dbus-daemon --system --fork 2>/dev/null || true
xrdp-sesman --nodaemon &
exec xrdp --nodaemon
```

## Konfiguracja w Połączeniach

1. Utworzyć folder w Połączeniach (lub użyć istniejącego)
2. Dodać nowy wpis typu **VDI (Docker)**
3. Ustawić **Obraz kontenera** (np. `rustguac-vdi-test:latest`)
4. Opcjonalnie ustawić limit CPU, limit pamięci, zmienne środowiskowe, limit bezczynności
5. Jeśli obraz ma wbudowane konto użytkownika (wzorzec B powyżej), ustawić odpowiednio **Nazwa użytkownika kontenera** i **Hasło kontenera**; w przeciwnym razie pozostawić je puste, a entrypoint obrazu założy konto na podstawie `VDI_USERNAME` / `VDI_PASSWORD`
6. Kliknąć Zapisz

Użytkownicy z dozwolonych grup folderu mogą teraz kliknąć Połącz, aby dostać pulpit.

## Cykl życia kontenera

| Zdarzenie | Co się dzieje |
|-------|-------------|
| Użytkownik klika Połącz | Kontener jest tworzony (lub ponownie używany, jeśli już działa) |
| Użytkownik zamyka kartę przeglądarki | Kontener nadal działa |
| Utrata sieci | Kontener nadal działa (ponowne połączenie po powrocie sieci) |
| Użytkownik wylogowuje się z pulpitu | Kontener jest zatrzymywany i usuwany |
| Upływa limit bezczynności | Kontener jest zatrzymywany i usuwany przez proces sprzątający w tle |
| Administrator kończy sesję | Sesja się kończy, kontener nadal działa |

## Trwałe katalogi domowe

Aby włączyć trwałe dane użytkowników, należy ustawić `home_base` w konfiguracji VDI:

```toml
[vdi]
home_base = "/vdi-homes"
```

Każdy użytkownik dostaje `{home_base}/{username}` zamontowany jako `/home/{username}` wewnątrz kontenera, gdzie `{username}` to nazwa jego konta VDI (zob. [Nazwy kont](#account-names)). Pliki przetrwają ponowne uruchomienia kontenera. Katalog jest tworzony automatycznie przy pierwszym użyciu.

### Montowanie `home_base` z nosuid,nodev

Ktokolwiek ma uprawnienia roota wewnątrz kontenera VDI, może zostawić w katalogu domowym program z bitem set-user-ID albo węzeł urządzenia, a ten plik znajduje się na hoście. Na systemie plików zamontowanym z `nosuid,nodev` takie pliki nic nie robią, dlatego `home_base` powinien znajdować się na takim systemie plików.

- **Podman** (`docker_socket` wskazuje na gniazdo Podmana): rustguac sam ustawia `nosuid,nodev` na montowaniu bind.
- **Docker** nie potrafi ustawić tych opcji na montowaniu bind, więc `home_base` należy zamontować z nimi na hoście. rustguac to sprawdza i zapisuje w logu ostrzeżenie, gdy startuje VDI z trwałym katalogiem domowym, a `home_base` nie jest zamontowany z `nosuid,nodev`.

Jeśli `home_base` nie znajduje się jeszcze na osobnym systemie plików, należy zamontować go przez bind na samym sobie z tymi opcjami, w `/etc/fstab`:

```
/vdi-homes  /vdi-homes  none  bind,nosuid,nodev  0  0
```

a następnie wykonać `sudo mount /vdi-homes` (lub uruchomić system ponownie) i sprawdzić wynik poleceniem `findmnt -T /vdi-homes`: opcje powinny zawierać `nosuid` i `nodev`.

Wydania od 1.5.4 do 1.15.0 zawsze żądały `nosuid,nodev` na montowaniu bind, czego Docker odmawia (`invalid mode: nosuid,nodev`), więc VDI z ustawionym `home_base` uruchamiało się tylko w Podmanie ([#366](https://github.com/sol1/rustguac/issues/366)).

## Nazwy kont

Każda tożsamość (e-mail logowania, bez rozróżniania wielkości liter i znaków łudząco podobnych, jak opisano w [Jak logowanie jest dopasowywane do użytkownika](roles-and-access-control.md#how-a-login-is-matched-to-a-user), lub nazwa administracyjnego klucza API) dostaje własną nazwę konta VDI, zapisywaną w bazie danych, gdy jest potrzebna po raz pierwszy, i zachowywaną od tej chwili. Nazwa jest kontem wewnątrz kontenera, przyrostkiem nazwy kontenera i nazwą katalogu domowego pod `home_base`.

- Zwykle nazwą jest część adresu e-mail przed `@`, małymi literami, z każdym znakiem innym niż litera i cyfra zastąpionym przez `_` (`j.doe@example.com` daje `j_doe`).
- Gdy adres e-mail innego znanego użytkownika daje tę samą nazwę (`j.doe@example.com` i `j_doe@example.com` albo `alice@corp.com` i `alice@gmail.com`), gdy nazwa jest już zapisana dla kogoś innego albo gdy katalog domowy o tej nazwie już istnieje pod `home_base`, nie będąc przypisanym do nikogo, użytkownik dostaje zamiast tego zwykłą nazwę z dopisanym `_` i 8 znakami szesnastkowymi wyliczonymi z jego adresu e-mail (`alice_3f2a9c1e`).
- Nazwa konta lub grupy systemowej (`root`, `daemon`, `sshd`, `admin` i podobne) ani nazwa złożona z samych cyfr nigdy nie jest używana: `root@example.com` dostaje `root_` i 8 znaków szesnastkowych, `1000@example.com` dostaje `1000_` i 8 znaków szesnastkowych. Użytkownik, któremu wcześniejsza wersja nadała taką nazwę, dostaje nową przy następnym uruchomieniu VDI, z ostrzeżeniem w logu podającym starą.
- Zapisana nazwa nigdy nie jest przydzielana nikomu innemu, nawet po usunięciu jej użytkownika, więc użytkownik utworzony później nie może przejąć katalogu domowego istniejącego użytkownika. Adres e-mail usuniętego użytkownika można utworzyć ponownie tylko jako nową tożsamość (zob. [Usuwanie użytkowników](roles-and-access-control.md#deleting-users)), która dostaje nową nazwę i pusty katalog domowy.

Wcześniejsze wersje wyprowadzały nazwę wyłącznie z adresu e-mail, więc dwóch takich użytkowników współdzieliło jeden kontener i jeden katalog domowy.

### Aktualizacja z wcześniejszej wersji

Przy pierwszym uruchomieniu po aktualizacji rustguac zapisuje w bazie danych dotychczasową nazwę każdego użytkownika, a także każdej osoby z historii sesji, która uruchomiła sesję VDI, o ile tej nazwy nie ma nikt inny z nich. Ci użytkownicy zachowują swoje katalogi domowe, a ich działające kontenery są ponownie wykorzystywane.

Gdy kilku z nich ma wspólną nazwę, nikt jej nie zachowuje: każdy dostaje nową nazwę ze skrótem i pusty katalog domowy. rustguac zapisuje w logu przy starcie ostrzeżenie z nazwą wspólnego konta, a ponownie z nazwą katalogu, gdy któryś z tych użytkowników po raz pierwszy uruchomi VDI. Stary katalog może zawierać pliki więcej niż jednego użytkownika. Administrator powinien skopiować to, co należy do danego użytkownika, do jego nowego katalogu (ostrzeżenie przy starcie wymienia użytkowników; tabela `vdi_accounts` w bazie danych zawiera nazwę konta każdego użytkownika, na przykład `sqlite3 /opt/rustguac/data/rustguac.db 'SELECT * FROM vdi_accounts'`) i poprawić właściciela plików, jeśli obraz nadaje nowemu kontu inny identyfikator użytkownika, na przykład:

```bash
sudo mkdir -p /vdi-homes/j_doe_<hash>
sudo cp -a /vdi-homes/j_doe/. /vdi-homes/j_doe_<hash>/
```

Kontenery utworzone przez wcześniejsze wersje mają nazwy bez skrótu i nie mają etykiety właściciela. Dopóki istnieje kontener utworzony dla konta użytkownika, jest on używany zamiast uruchamiania obok niego nowego kontenera na tym samym katalogu domowym. Taki kontener jest ponownie używany tylko przez użytkownika, którego stara nazwa została zapisana przy aktualizacji i dla którego konta go utworzono, albo dla stałego `container_username` wpisu, do którego nie pasuje nazwa żadnego użytkownika. Każdy inny dostaje błąd informujący, że kontener istnieje, dopóki nie usunie go proces sprzątający bezczynne kontenery albo administrator (`docker rm -f <name>`).

## Aktywne sesje

Przycisk **Aktywne sesje** na stronie Połączenia otwiera panel z miniaturami działających sesji. Miniatury są przechwytywane co 10 sekund z ekranu w przeglądarce. Kliknięcie miniatury powoduje ponowne połączenie.

Uśpione kontenery VDI (działające, ale bez aktywnej sesji w przeglądarce) również się tam pojawiają, z ostatnio przechwyconą miniaturą.

## Hook kontenera

`container_hook_script` należy ustawić, gdy Rustguac potrzebuje zewnętrznego polecenia, aby przygotować
lub zlikwidować dostęp do zmapowanego portu RDP kontenera. Można go użyć do
konfiguracji specyficznej dla wdrożenia, która musi nastąpić po przydzieleniu portu przez Dockera
i zanim Rustguac zacznie sprawdzać xrdp.

Rustguac wywołuje skrypt tak:

```bash
/opt/rustguac/vdi-container-hook.sh up   <port> <container_id> <container_name>
/opt/rustguac/vdi-container-hook.sh down <port> <container_id> <container_name>
```

`up` jest uruchamiane, gdy Docker inspect znajdzie zmapowany port RDP, a zanim Rustguac
sprawdzi, czy xrdp jest gotowy na `127.0.0.1:<port>`. Skrypt powinien zakończyć się
dopiero wtedy, gdy lokalny nasłuch jest dostępny. `down` jest uruchamiane, zanim Rustguac zatrzyma
i usunie kontener. Czas wykonania hooka jest ograniczony przez
`container_hook_timeout_secs` (domyślnie: 10 sekund).

## Ustawienia na poziomie wpisu

Każdy wpis VDI w Połączeniach może nadpisać:

- **Limit CPU** (rdzenie): nadpisuje `default_cpu_limit`
- **Limit pamięci** (MB): nadpisuje `default_memory_limit`
- **Limit bezczynności** (minuty): nadpisuje `idle_timeout_mins`
- **Zmienne środowiskowe**: własne pary `KEY=VALUE` przekazywane do kontenera
- **Baner**: komunikat wyświetlany przed rozpoczęciem sesji

Obraz (`container_image`) i zmienne środowiskowe (`container_env`) może ustawić lub zmienić tylko pełny administrator (ze wszystkimi uprawnieniami): entrypoint kontenera działa z nimi jako root, a katalog domowy użytkownika jest zamontowany, więc każde z nich daje uprawnienia roota na pulpicie każdego, kto korzysta z wpisu. Edytor połączeń (`connections.edit`) bez wszystkich uprawnień może zmieniać pozostałe ustawienia i zapisać wpis ponownie bez zmian, ale zmiana obrazu lub środowiska jest odrzucana z kodem `403`. Zob. [Role i kontrola dostępu](roles-and-access-control.md#custom-roles).

**Aktualizacja z wersji 1.17.3 lub wcześniejszej:** edytorzy połączeń, którzy nie są pełnymi administratorami, nie mogą już tworzyć wpisów VDI z obrazem lub środowiskiem ani ich zmieniać; robi to pełny administrator, a edytorzy nadal zarządzają resztą.

## Sesje VDI ad hoc

Użytkownik z rolą poweruser (każdy z `connections.adhoc`, ale bez `connections.unrestricted`) może uruchomić pulpit VDI bez wpisu. Taka sesja nigdy nie przyjmuje od wywołującego obrazu ani zmiennych środowiskowych: obrazem jest ten żądany tylko wtedy, gdy wymienia go `allowed_images`, a w przeciwnym razie `default_image`. Gdy żadne z nich nie jest ustawione, VDI ad hoc jest odrzucane dla użytkowników niebędących administratorami. Pusta lista `allowed_images` nadal oznacza „dowolny obraz” dla wpisów i administratorów, ale nigdy dla wywołującego ad hoc. Zmienne środowiskowe pochodzą wyłącznie z wpisów.

**Aktualizacja z wersji 1.17.3 lub wcześniejszej:** żądanie VDI ad hoc od użytkownika niebędącego administratorem mogło wcześniej uruchomić dowolny lokalny obraz z dowolnym środowiskiem, jako root wewnątrz kontenera. Jeśli użytkownicy z rolą poweruser uruchamiają pulpity bez wpisu, należy ustawić `default_image` (lub wymienić obrazy w `allowed_images`).

## Utwardzanie kontenerów

Każdy kontener VDI startuje z:

- odebranymi wszystkimi capabilities Linuksa, po czym przywracane są tylko `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETUID`, `SETGID`, `KILL`, `AUDIT_WRITE` i `NET_BIND_SERVICE`: to, czego entrypoint potrzebuje, aby utworzyć konto i ustawić jego hasło, oraz to, czego `xrdp-sesman` potrzebuje, aby zalogować użytkownika. `NET_RAW` (które pozwoliłoby jednemu pulpitowi przekierować ruch sąsiada na mostku Dockera), `MKNOD`, `SYS_CHROOT`, `SETFCAP`, `SETPCAP` i `FSETID` nie są nadawane;
- `no-new-privileges`, więc program z bitem set-user-ID, taki jak `sudo`, nic nie zyskuje wewnątrz pulpitu;
- limitem `pids_limit` procesów i wątków (domyślnie 4096), więc fork bomb nie może wyczerpać zasobów hosta.

Obraz z xrdp nie potrzebuje więcej: `contrib/vdi-test-image` loguje się przy tych ustawieniach. Jeśli dany obraz potrzebuje więcej (na przykład użytkownicy pulpitu uruchamiają `sudo`), należy ustawić `no_new_privileges = false` i dodać potrzebne capabilities przez `cap_add`, np. `cap_add = ["SYS_CHROOT"]`. Limity CPU i pamięci to `default_cpu_limit` / `default_memory_limit` oraz nadpisania na poziomie wpisu.

## Uwagi dotyczące bezpieczeństwa

- Obrazy kontenerów muszą być wcześniej pobrane na host Dockera (brak automatycznego pobierania)
- `allowed_images` pozwala ograniczyć, których obrazów można używać
- Kontenery działają bez `--privileged`, z ograniczonym zestawem capabilities, `no-new-privileges` i limitem procesów (zob. [Utwardzanie kontenerów](#container-hardening))
- Dane logowania są generowane automatycznie dla każdej sesji (użytkownicy nigdy nie widzą hasła RDP)
- Użytkownik `rustguac` potrzebuje dostępu do gniazda Dockera, ale żadnych innych podwyższonych uprawnień
