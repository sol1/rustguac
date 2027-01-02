---
source_sha256: 4fdf86be51b49d6d7f98e7d82f79922104f0973e638af0e5295bca8a836ad613
---

# Role i kontrola dostępu

## Role i uprawnienia

Każde sprawdzenie na serwerze wymaga określonego **uprawnienia**, a rola to nazwany zestaw uprawnień. Istnieją cztery wbudowane role, z których każda daje wszystko to, co rola poniżej niej:

| Rola | Dodaje | Opis |
|------|------|-------------|
| **viewer** | `docs.view` | Czytanie dokumentacji. Może się zalogować, ale nie może otworzyć strony Połączenia. |
| **operator** | `connections.connect`, `credentials.self` | Otwieranie strony Połączenia i łączenie się z wpisami w folderach, do których ma dostęp, oraz zapisywanie własnych zmiennych danych logowania. |
| **poweruser** | `connections.adhoc`, `recordings.view`, `reports.view`, `tokens.self` | Połączenia ad hoc (**Połącz z hostem**), nagrania własnych sesji, raporty i własne tokeny API. |
| **admin** | każde uprawnienie | Wszystko, łącznie z każdym uprawnieniem dodanym w późniejszym wydaniu. |

Uprawnienia i to, na co pozwalają:

| Uprawnienie | Pozwala na |
|---|---|
| `connections.connect` | Wyświetlanie folderów i wpisów na stronie Połączenia, łączenie się z nimi oraz wyświetlanie i kończenie własnych sesji i kontenerów VDI |
| `credentials.self` | Zapisywanie własnych zmiennych danych logowania |
| `connections.adhoc` | Sesje ad hoc do dowolnego hosta, linki ad hoc `/api/connect` oraz używane przez nie sprawdzanie klucza hosta SSH |
| `recordings.view` | Wyświetlanie listy i odtwarzanie nagrań własnych sesji (z `sessions.view_all` także nagrań wszystkich osób) oraz wyświetlanie listy zapisów terminala |
| `reports.view` | Raporty |
| `tokens.self` | Tworzenie i unieważnianie własnych tokenów API |
| `connections.edit` | Tworzenie, edycja, przenoszenie, kopiowanie i usuwanie wpisów i folderów oraz domyślnych danych logowania folderów. Widzi każdy folder i może się z nim łączyć |
| `folders.manage_access` | Zmiana tego, kto może otworzyć folder (każdy z tym uprawnieniem może sam sobie dać dostęp do dowolnego folderu) |
| `connections.unrestricted` | Sesje ad hoc i z linków omijają [zasady sesji ad hoc](api.md#post-apisessions) |
| `sessions.view_all` | Wyświetlanie, miniatury i kończenie sesji dowolnej osoby. Razem z `recordings.view` także wyświetlanie listy i odtwarzanie nagrań dowolnej osoby |
| `sessions.shadow` | Sterowanie sesją innej osoby (shadow) i wgląd w jej linki udostępniania |
| `recordings.delete` | Usuwanie nagrań |
| `admin.users` | Zarządzanie użytkownikami i wydanymi dla nich tokenami API. Utworzenie tokenu dla kogoś pozwala działać jako ta osoba (patrz niżej), więc należy je nadawać tylko osobom, którym można by powierzyć logowanie się jako dowolny użytkownik mający nie więcej uprawnień niż one |
| `admin.roles` | Ustawianie ról użytkowników i podgląd mapowań grup na role (ich zmiana wymaga wszystkich uprawnień) |
| `admin.audit` | Dzienniki audytu |
| `admin.system` | Szczegółowy stan systemu |
| `docs.view` | Dokumentacja |

`GET /api/me` zwraca `roles` i `permissions` wywołującego.

### Role niestandardowe

Administratorzy mogą tworzyć własne role z tych uprawnień: **Administracja > Role**, przez API lub CLI. Rolę niestandardową można przypisać użytkownikom, mapować z grup OIDC i używać jako limitu tokenów API, tak samo jak rolę wbudowaną. Sekcja Role oferuje dwa punkty wyjścia, oba edytowalne przed zapisaniem:

| Szablon | Uprawnienia | Dla kogo |
|---|---|---|
| Edytor połączeń | `connections.connect`, `connections.edit`, `credentials.self`, `docs.view` | Zarządzanie połączeniami w całym systemie, bez ustawień dostępu do folderów, raportów, nagrań i administracji. Zob. uwagę poniżej o tym, do czego edytor ma dostęp |
| Tylko łączenie | `connections.connect` | Wykonawcy zewnętrzni, którzy widzą tylko przydzielone im foldery i się łączą. Używane przez nich wpisy potrzebują zapisanych lub wpisywanych na żądanie danych logowania, ponieważ nie mogą zapisywać własnych. |

`connections.edit` to uprawnienie wrażliwe: edytor nie może odczytać zapisanych haseł ani kluczy, ale decyduje, dokąd wpisy się łączą. Domyślne dane logowania folderu są użyczane każdemu wpisowi w folderze, który nie ma własnych danych logowania, także wpisowi utworzonemu przez edytora, a wpis korzystający ze [zmiennych danych logowania](credential-variables.md) wysyła wartości każdego łączącego się użytkownika do wskazanego hosta. Edytor, który skieruje wpis na własny host, otrzyma te dane. Zapisane sekrety wpisu nie są przenoszone na nowy cel: aktualizacja wykonana przez kogokolwiek poza pełnym administratorem, która zmienia miejsce, z którym wpis się łączy, usuwa pominięte w niej sekrety (patrz [`PUT .../entries/:entry`](api.md#put-apiaddressbookfoldersscopefolderentriesentry-admin)). Listy dozwolonych sieci nadal obowiązują dla celów wpisów, a własny adres rustguac jest wszędzie odrzucany. `connections.edit` należy nadawać tylko osobom, którym można powierzyć dane logowania używane przez foldery.

Zasady, które zapewniają bezpieczeństwo:

- **Nikt nie może nadać tego, czego sam nie ma.** Rola, przypisanie roli, mapowanie grupy lub limit tokenu są odrzucane, jeśli nadawałyby uprawnienie, którego nie ma osoba wprowadzająca zmianę.
- **Nikt nie zmienia własnej roli** ani nie edytuje i nie usuwa roli, której sam używa.
- **Nikt nie wyłącza, nie włącza, nie usuwa, nie wymusza wylogowania ani nie zmienia roli użytkownika, który ma więcej uprawnień niż on**, ani nie tworzy, nie wyświetla i nie unieważnia tokenów API tego użytkownika. Przy zmianie roli liczy się także własna rola użytkownika, nawet gdy zastępuje ją mapowanie grupy: zacznie znowu obowiązywać, gdy mapowanie przestanie mieć zastosowanie.
- **Obraz i środowisko wpisu VDI należą do pełnego administratora.** Obraz to to, co działa na pulpicie, a `container_env` trafia do kontenera, którego entrypoint działa jako root (samo `BASH_ENV` uruchamia tam polecenie), z zamontowanym katalogiem domowym każdego użytkownika. Dlatego ustawienie lub zmiana `container_image` albo `container_env` wpisu (przy jego tworzeniu lub aktualizacji, na hoście albo na dowolnym protokole VDI) wymaga wszystkich uprawnień; każdy inny, również edytor połączeń, otrzymuje `403` i nic nie jest zapisywane. Ponowne zapisanie wpisu z obiema wartościami bez zmian albo ich usunięcie działa dla każdego edytora. Przy `PUT ...?move=true` treść żądania, która w ogóle ustawia którąkolwiek z nich, wymaga pełnego administratora, ponieważ zapisany wpis zostaje odnaleziony dopiero przez przeniesienie.
- **Mapowania grup to polityka całego systemu: zmienia je tylko pełny administrator.** Utworzenie, zmiana lub usunięcie mapowania grupy na rolę wymaga wszystkich uprawnień (użytkownik admin albo klucz API administratora bez roli). Mapowanie zastępuje własną rolę każdego w danej grupie, również osób, które dołączą do niej później, i użytkowników, których grupy nie są jeszcze zapisane (ktoś dodany przed pierwszym logowaniem), więc w chwili jego tworzenia nie da się ustalić, kogo dotyczy. Każdy z `admin.roles` nadal może przeglądać mapowania: strona Administracja pokazuje je pozostałym tylko do odczytu, a rolę używaną przez mapowanie musi przenieść i usunąć pełny administrator.
- **Nikt nie zmienia roli niestandardowej w sposób, który zmienia uprawnienia użytkownika mającego więcej uprawnień niż on albo który dałby mu ich więcej.** Edycja roli dotyczy wszystkich, którzy ją mają, więc zmiana lub usunięcie roli niestandardowej (łącznie z przeniesieniem jej posiadaczy do innej roli) jest odrzucana, gdy którykolwiek z dotkniętych użytkowników ma lub miałby uprawnienie, którego brakuje osobie wprowadzającej zmianę. Użytkownik ma rolę bezpośrednio lub przez mapowanie grupy (według stanu z ostatniego logowania), a właściciel tokenu API ograniczonego do danej roli liczy się jako jej posiadacz. Zmiana lub usunięcie roli niestandardowej jest odrzucane również wtedy, gdy rola ta obecnie nadaje uprawnienie, którego ta osoba nie ma. Komunikat o odrzuceniu podaje, ilu użytkowników to dotyczy, a ich nazwy pokazuje tylko komuś, kto może zarządzać użytkownikami (`admin.users`). Administratorów, którzy mają wszystkie uprawnienia, to nie ogranicza.
- **Token utworzony dla innej osoby działa tylko dopóty, dopóki jego twórca ma wszystkie uprawnienia tego użytkownika.** Token działa jako jego właściciel: idą z nim jego dane logowania, sesje i dostęp do folderów, czego limit uprawnień tokenu nie ogranicza. Dlatego twórca musi mieć wszystko, co ma właściciel, co jest sprawdzane przy tworzeniu tokenu i ponownie przy każdym jego użyciu. Jeśli właściciel później zyska uprawnienie, którego twórca nie ma (nowa rola albo grupa OIDC zmapowana na rolę), albo twórca zostanie wyłączony lub usunięty (w przypadku klucza API administratora: wyłączony, wygasły lub usunięty), token przestaje działać. Twórca usunięty i utworzony ponownie z tym samym adresem e-mail jest nowym kontem i się nie liczy. Lista tokenów użytkowników w Administracji pokazuje twórcę każdego tokenu w kolumnie **Twórca** i oznacza token, który przestał w ten sposób działać, jako **odrzucony** (`minted_by` i `maker_ok` w `GET /api/admin/user-tokens`).
- **`admin.users` może działać jako każdy, kto nie ma więcej uprawnień niż posiadacz tego uprawnienia.** Token utworzony dla użytkownika niesie jego tożsamość: jego zapisane dane logowania, jego sesje i foldery dostępne dla jego adresu e-mail lub grup, nawet te, których twórca nie widzi. Do tego właśnie służą tokeny dla innych użytkowników (automatyzacja i konta usługowe działające jako określony użytkownik), więc `admin.users` należy traktować jako możliwość zalogowania się jako dowolny z tych użytkowników. Dziennik audytu tokenów zapisuje, kto utworzył każdy token i dla kogo.
- **Limit tokenu podąża za jego rolą.** Edycja roli niestandardowej używanej jako `max_role` tokenu albo jej usunięcie z przeniesieniem tokenów do innej roli od razu zmienia to, co te tokeny mogą robić.
- **Usunięcie kogoś u dostawcy tożsamości samo nie dociera do rustguac.** Członkostwo w grupach jest odczytywane przy logowaniu, więc tokeny API danej osoby zachowują grupy z jej ostatniego logowania. Gdy ktoś odchodzi, należy go wyłączyć lub usunąć w rustguac, co od razu zatrzymuje jego logowania i tokeny.
- **Token nie może utworzyć innego tokenu**, ani dla swojego właściciela, ani dla nikogo innego. Tokeny tworzy się po zalogowaniu (albo, dla innych użytkowników, kluczem API administratora); żądanie wykonane z użyciem tokenu API użytkownika do `POST /api/me/tokens` lub `POST /api/admin/user-tokens` jest odrzucane, więc wyciekły token nie może po swoim unieważnieniu zostawić po sobie innych tokenów.
- **Ostatni sposób zarządzania rolami zostaje zachowany.** Zmiana, po której nie zostałby żaden włączony klucz API administratora z `admin.roles` (klucz bez roli je ma) ani żaden włączony użytkownik z `admin.roles`, jest odrzucana.
- **Ról wbudowanych nie można zmieniać**, a ich nazw (pisanych dowolną wielkością liter) nie można używać dla ról niestandardowych.
- **Używanej roli nie można po prostu usunąć.** Jej użytkownicy, mapowania grup, limity tokenów i klucze API administratorów muszą najpierw zostać przeniesieni do innej roli (strona Administracja to oferuje; CLI ma `--reassign-to`). Roli ustawionej jako `[oidc] default_role` nie można usunąć.
- **Nowe uprawnienia są dla ról niestandardowych wyłączone.** Uprawnienie dodane w późniejszym wydaniu nie jest nadawane żadnej roli niestandardowej, dopóki administrator go nie doda. `admin` dostaje każde uprawnienie automatycznie.

Nazwy ról składają się z małych liter, cyfr, `-` i `_` i nie można ich zmienić po utworzeniu; nazwę wyświetlaną można.

### Sprawdzanie, co ktoś może zrobić

**Administracja > Użytkownicy > dostęp** pokazuje własną rolę użytkownika, mapowania grup, które go dotyczą (z jego grupami według stanu z ostatniego logowania), obowiązujące role oraz to, która rola nadaje każde uprawnienie. To samo jest dostępne jako `GET /api/users/{email}/access` i `rustguac show-user --email ...`.


## Ścieżki uwierzytelniania

rustguac obsługuje trzy metody uwierzytelniania, sprawdzane w tej kolejności: klucz API administratora, token API użytkownika, ciasteczko sesji OIDC.

### Administratorzy z kluczem API

Klucz API ma wszystkie uprawnienia, chyba że nadano mu rolę przez `--role`; wtedy ma tylko uprawnienia tej roli (wbudowanej lub niestandardowej). Klucze utworzone przed 1.14.3 nie mają roli i zachowują pełny dostęp administratora. Klucze API są przeznaczone do automatyzacji, CI/CD i administracji systemem.

```bash
# Utworzenie administratora z kluczem API
rustguac add-admin --name automation

# Klucz dla skryptu raportowego, który może tylko czytać raporty
rustguac add-role --name report-reader --perm reports.view
rustguac add-admin --name reports --role report-reader

# Z ograniczeniami IP i datą wygaśnięcia
rustguac add-admin --name ci-bot \
  --allowed-ips "10.0.0.0/8,192.168.1.0/24" \
  --expires "2026-12-31T00:00:00Z"
```

`--if-none` tworzy administratora tylko wtedy, gdy nie istnieje jeszcze żadne konto administratora, a w przeciwnym razie kończy się powodzeniem, niczego nie tworząc. Opcja jest przeznaczona do provisioningu przy pierwszym uruchomieniu, na przykład w entrypoincie kontenera, i działa wszędzie tam, gdzie wskazuje `db_path`:

```bash
rustguac add-admin --name docker-admin --if-none
```

`--key-file` używa już posiadanego klucza zamiast generować nowy, dzięki czemu backend i rustguac mogą współdzielić klucz z magazynu sekretów, na przykład z zamontowanego sekretu Docker lub Kubernetes. Klucz musi mieć co najmniej 32 widoczne znaki ASCII bez spacji i nie jest wypisywany. Należy użyć losowego:

```bash
openssl rand -hex 32 > rustguac-api-key
rustguac add-admin --name backend --role poweruser --key-file rustguac-api-key
```

### Tokeny API użytkowników

Tokeny API użytkowników uwierzytelniają jako użytkownik OIDC będący właścicielem tokenu, z efektywną rolą ograniczoną przez `max_role` tokenu. Tokeny używają tego samego nagłówka `Authorization: Bearer <token>` co klucze API administratorów: rustguac najpierw sprawdza klucze administratorów, potem tokeny użytkowników. Szczegóły w sekcji [Tokeny API użytkowników](#user-api-tokens) poniżej.

### Użytkownicy OIDC

Użytkownicy OIDC otrzymują rolę przez trzy mechanizmy (w kolejności pierwszeństwa):

1. **Mapowania grup na role**: pasujące grupy dają sumę uprawnień wszystkich zmapowanych ról, zastępując bezpośrednią rolę użytkownika na tak długo, jak pasują. Członkostwo w grupach jest zapisywane przy logowaniu; bieżące mapowania są sprawdzane przy każdym żądaniu. Zmapowana rola nigdy nie jest zapisywana jako własna rola użytkownika, więc przestaje obowiązywać, gdy mapowanie przestaje pasować.
2. **Ręczne przypisanie roli**: administratorzy mogą ustawić własną rolę użytkownika przez CLI, API lub stronę Administracja. Obowiązuje ona zawsze, gdy żadne mapowanie nie pasuje, a logowania jej nie zmieniają (chyba że włączono `sync_role_on_login`, patrz niżej).
3. **Rola domyślna**: nowi użytkownicy przy pierwszym logowaniu dostają jako własną rolę `default_role` z konfiguracji OIDC (domyślnie: `operator`).

#### Role zarządzane przez SSO

Mapowania grup zawsze dają sumę uprawnień wszystkich pasujących ról,
zastępując własną, bezpośrednią rolę użytkownika. Gdy żadne mapowanie nie pasuje,
obowiązuje rola bezpośrednia. Domyślnie użytkownik bez dopasowania zachowuje tę rolę, a `default_role`
jest stosowana tylko przy tworzeniu konta.

Aby przy logowaniu przywracać bezpośrednie role użytkowników bez dopasowania do skonfigurowanej wartości domyślnej:

```toml
[oidc]
# Pozostałe ustawienia dostawcy pominięto.
default_role = "operator"
sync_role_on_login = true
```

Synchronizacja dodaje tylko to przywrócenie, gdy żadne mapowanie grupy nie pasuje, również dla
istniejących użytkowników z ręcznie przypisanymi rolami. Pasujące grupy nadal dają
wszystkie zmapowane role niezależnie od ustawienia synchronizacji. Na przykład użytkownik zmapowany
zarówno na rolę wsparcia, jak i na rolę audytu dostaje oba zestawy uprawnień.
Rola bezpośrednia, łącznie z `default_role`, nie jest minimum ani dodatkowym nadaniem,
dopóki pasuje jakiekolwiek mapowanie. Dotyczy to również wcześniej dodanych użytkowników przy
`auto_create_users = false`; wyłączone konta i kontrole tożsamości nadal blokują logowanie.

Synchronizacja wymaga, aby skonfigurowane oświadczenie grup (claim) było obecne w zweryfikowanym
tokenie ID. Brakujące lub nieużyteczne oświadczenie zachowuje zapisaną rolę i zapisuje ostrzeżenie w logu;
jawnie pusta tablica synchronizuje do wartości domyślnej. Jeśli pojawi się to ostrzeżenie, należy sprawdzić mapowanie
oświadczeń u dostawcy oraz ustawienia nadmiaru grup (group overage).

Na przykład zmapowanie `remote-admins` na `admin` podnosi uprawnienia członków przy logowaniu. Usunięcie
tego członkostwa przywraca im `operator` przy następnym logowaniu, jeśli żadne inne mapowanie
nie pasuje. Zmiana wartości domyślnej aktualizuje też istniejących użytkowników bez dopasowania przy ich następnym
logowaniu. Jeśli przywrócenie własnej roli użytkownika odebrałoby ostatniemu użytkownikowi dostęp `admin.roles`,
a nie pozostał żaden użyteczny klucz API administratora, rustguac zachowuje własną rolę tego użytkownika
i zapisuje ostrzeżenie w logu. Role niestandardowe z `admin.roles` również liczą się jako administratorzy ról.
To zabezpieczenie obejmuje tylko przywrócenie własnej roli: rola pochodząca
z mapowania grupy przestaje obowiązywać, gdy użytkownik opuści grupę, niezależnie od ustawienia, więc należy zachować
klucz API administratora lub bezpośrednio przypisanego administratora na potrzeby odzyskiwania dostępu. To samo dotyczy
zmiany nazwy grupy lub oświadczenia grup u dostawcy tożsamości: jeśli każdy posiadacz
`admin.roles` ma je przez mapowanie, nikt go nie zachowa.

Bez synchronizacji ten sam użytkownik przy następnym logowaniu wraca do swojej własnej
roli: `default_role` w przypadku konta utworzonego przy logowaniu albo tej, którą ustawił administrator.

`default_role` musi wskazywać istniejącą rolę wbudowaną lub niestandardową. Nieznana nazwa
uniemożliwia uruchomienie serwera, również gdy `sync_role_on_login` ma wartość false.

Błędy wyszukiwania lub zapisu roli powodują odrzucenie logowania zamiast wydania sesji
z nieaktualnymi uprawnieniami. Synchronizacja działa przy nowym logowaniu OIDC, a nie przy każdym
żądaniu czy odświeżeniu tokenu. Nie odpytuje dostawcy tożsamości i nie kończy
istniejących sesji zdalnego pulpitu; zmiany członkostwa nie są natychmiastowym odebraniem dostępu.
Nie dotyczy to lokalnych administratorów z kluczem API.

#### Tylko dodani użytkownicy

Przy `auto_create_users = false` w `[oidc]` rustguac nie tworzy kont przy logowaniu: użytkownika trzeba najpierw dodać przez `rustguac add-user --email <email> --role <role>`, `POST /api/users` lub **Dodaj użytkownika** na stronie Administracja. Każdy inny, kto uwierzytelni się u dostawcy tożsamości, zostaje odesłany na stronę logowania z komunikatem „Brak konta w tym systemie”. Domyślnie zachowywana jest rola wybrana przez administratora, ale mapowania grup na role nadal obowiązują. Przy włączonej synchronizacji ról wcześniej dodani użytkownicy bez dopasowania również dostają `default_role`, z zastrzeżeniem zabezpieczenia ostatniego administratora.

```bash
rustguac add-user --email jsmith@example.com --role operator --name "J Smith"
```

Adresy e-mail są porównywane bez uwzględniania wielkości liter, więc nie ma znaczenia, czy dostawca wysyła `JSmith@Example.com`, czy `jsmith@example.com`, a dwóch użytkowników nie może różnić się tylko wielkością liter. Porównanie pomija też znaki Unicode łudząco do siebie podobne: adresy e-mail są porównywane po normalizacji NFKC i pełnej zamianie na małe litery Unicode, więc `ZOË@example.com` i `zoë@example.com`, albo adres zapisany ze znakiem kelwina (U+212A) zamiast `k`, to jedna tożsamość, a otaczające spacje są pomijane. To samo porównanie rozstrzyga o pulpitach VDI, `allowed_users` folderów, własności sesji i ulubionych.

Pierwsze logowanie użytkownika wiąże go z kontem u dostawcy (identyfikatorem podmiotu OIDC), z którego się zalogował. To pierwsze logowanie musi nieść adres e-mail użytkownika dokładnie albo w innej wielkości liter ASCII: adres łudząco podobny (różniący się tylko wielkością liter Unicode lub znakami łudząco podobnymi) nie loguje jako użytkownik, jako który nikt się jeszcze nie zalogował, więc nie może przejąć wcześniej dodanego konta. Osoba widzi komunikat „To logowanie nie pasuje do konta używanego tu wcześniej”, a log podaje adres e-mail. Jeśli to naprawdę ta osoba, użytkownik został dodany z inną pisownią: należy go usunąć i, jako pełny administrator, dodać ponownie z `--reuse-deleted-identity` (albo `reuse_deleted_identity` w API), w pisowni, którą wysyła dostawca. Gdy użytkownik jest już powiązany, logowania niosące jego identyfikator podmiotu należą do niego niezależnie od pisowni.

Użytkownicy utworzeni przed 1.17.4, którzy teraz są tą samą tożsamością (możliwe tylko dla adresów różniących się wielkością liter spoza ASCII lub znakami łudząco podobnymi), są zgłaszani w logu jako ostrzeżenie przy starcie; należy usunąć lub wyłączyć tego, który nie powinien istnieć.

#### Jak logowanie jest dopasowywane do użytkownika

Użytkownicy są wyszukiwani po adresie e-mail, ale sam adres e-mail nie dowodzi tożsamości: niektórzy dostawcy tożsamości pozwalają ludziom ustawiać lub zmieniać własny adres. Dlatego przy pierwszym logowaniu użytkownika rustguac zapisuje **identyfikator podmiotu** (subject) jego konta u dostawcy (oświadczenie OIDC `sub`, stały identyfikator, którego dostawca nigdy nie używa ponownie), i od tej pory zalogować się jako ten użytkownik można tylko z tego samego konta u dostawcy. Logowanie z tym samym adresem e-mail, ale innym identyfikatorem podmiotu, jest odrzucane z komunikatem „To logowanie nie pasuje do konta używanego tu wcześniej” i zapisywane jako ostrzeżenie. Dotyczy to zarówno włączonego, jak i wyłączonego `auto_create_users`.

Użytkownik dodany przez administratora, który jeszcze się nie zalogował, nie ma identyfikatora podmiotu, więc jego pierwsze logowanie go zapisuje.

rustguac odrzuca też logowanie, gdy dostawca jawnie oznacza adres e-mail jako niezweryfikowany (`email_verified: false`), z komunikatem „Dostawca tożsamości zgłasza, że adres e-mail nie jest zweryfikowany” na stronie logowania i ostrzeżeniem w logu. Dostawcom, którzy nie wysyłają tego oświadczenia, ufa się jak dotychczas.

Niektórzy dostawcy wysyłają `false` dla wszystkich. Tak robi domyślne mapowanie `email` w authentik, więc każde logowanie jest odrzucane, dopóki mapowanie nie zostanie zmienione; [przewodnik konfiguracji Authentik](integrations.md#authentik-setup-guide) zawiera mapowanie, które oznacza adres jako zweryfikowany. Tam, gdzie dostawcy nie da się zmienić, `allow_unverified_email = true` w `[oidc]` akceptuje takie logowania. Należy to robić tylko wtedy, gdy użytkownicy nie mogą ustawiać własnego adresu e-mail u dostawcy: użytkownik dodany przez administratora, który nigdy się nie zalogował, nie ma jeszcze identyfikatora podmiotu, więc konto dostaje ten, komu dostawca pierwszy przypisze ten adres. Dopóki ta opcja jest włączona, rustguac zapisuje ostrzeżenie w logu przy starcie.

#### Przejście na innego dostawcę tożsamości

Identyfikator podmiotu każdego użytkownika zmienia się po zmianie dostawcy (na przykład z JumpCloud na Entra ID), więc po zmianie wszyscy byliby odrzucani. Należy wyczyścić zapisany identyfikator podmiotu każdego użytkownika, a jego następne logowanie zapisze nowy:

```bash
rustguac reset-oidc-subject --email jsmith@example.com
```

Rola, mapowania grup, tokeny i dane logowania użytkownika zostają zachowane. Polecenie jest celowo dostępne tylko w CLI: wymaga dostępu do powłoki na hoście rustguac, a każde użycie jest zapisywane w dzienniku audytu CLI. To samo polecenie naprawia sytuację pojedynczego użytkownika, którego konto u dostawcy zostało usunięte i utworzone ponownie.

#### Usuwanie użytkowników

Usunięcie użytkownika (strona Administracja, `DELETE /api/users/:email` lub `rustguac delete-user`) zapisuje jego adres e-mail jako usunięty. Jego katalog domowy VDI i zmienne danych logowania pozostają na miejscu, aby zajął się nimi administrator, a niektóre foldery mogą nadal wymieniać ten adres w `allowed_users`, więc adres nie jest po prostu przekazywany temu, kto zostanie z nim utworzony jako następny:

- Utworzenie użytkownika z tym adresem e-mail (lub adresem łudząco do niego podobnym, patrz wyżej) jest odrzucane, ze strony Administracja, przez API i przez `rustguac add-user`.
- Logowanie OIDC z tym adresem e-mail nie tworzy konta, nawet przy `auto_create_users = true`; osoba widzi komunikat „Brak konta w tym systemie”, a log podaje, że adres został usunięty. Obejmuje to sytuację, w której organizacja przydziela adres byłego pracownika komuś innemu.
- `POST /api/sessions` z tym adresem e-mail jako `owner` jest odrzucane (`403`), ponieważ sesja otworzyłaby pulpit VDI i katalog domowy usuniętego użytkownika.
- Pełny administrator może celowo utworzyć użytkownika ponownie: `rustguac add-user ... --reuse-deleted-identity` albo `"reuse_deleted_identity": true` w `POST /api/users`. Nowy użytkownik jest nową tożsamością: ma nową nazwę konta VDI (a więc nowy, pusty katalog domowy; stary pozostaje pod starą nazwą i nigdy nie jest ponownie przydzielany), nie ma zmiennych danych logowania (są przechowywane pod nowym kluczem; stare pozostają w Vault do ręcznego usunięcia), nie ma żadnego z nagrań usuniętego użytkownika (plik `.meta` każdego nagrania wskazuje tożsamość jego właściciela, a nagrania sprzed wersji 1.17.4, które wskazują tylko adres e-mail, nie są pokazywane użytkownikowi utworzonemu w ten sposób), a kontenery VDI usuniętego użytkownika są usuwane. Listy `allowed_users` folderów i wpisów są konfiguracją witryny i nie są zmieniane: folder, który wymieniał ten adres, wpuszcza także nowego użytkownika, więc należy je przejrzeć. Ponowne użycie jest zapisywane w dzienniku audytu.

Przy aktualizacji do 1.17.4 wcześniej usunięci użytkownicy są zapisywani jako usunięci, jeśli dziennik audytu zawiera ich usunięcie: dziennik audytu administracji (usunięcia ze strony Administracja lub przez API, zapisywane od wersji 1.14.0) albo dziennik audytu CLI (`rustguac delete-user`, zapisywane od wersji 1.10.0), oba przechowywane przez 90 dni. Adres e-mail, który ma tylko konto VDI lub sesje, na przykład ktoś, dla kogo backend otwiera sesje z `owner` i kto nigdy się nie zalogował, nie jest zapisywany jako usunięty. Nie jest też zapisywane usunięcie, którego dzienniki już nie zawierają: przed utworzeniem użytkownika, którego adres e-mail mógł należeć do kogoś usuniętego dawno temu, należy sprawdzić, czy pod tym adresem nie ma katalogu domowego VDI i zmiennych danych logowania, i najpierw je przenieść.

Jeśli ktoś może jeszcze wrócić, lepiej go wyłączyć niż usuwać: wyłączony użytkownik zachowuje swój adres e-mail, nikt inny nie może go przejąć, a ponowne włączenie przywraca wszystko.

## Kontrola dostępu do endpointów

### Zarządzanie sesjami

| Endpoint | Wymagana rola | Uwagi |
|----------|--------------|-------|
| `POST /api/sessions` | poweruser | Tworzenie sesji ad hoc. Użytkowników niebędących administratorami obowiązują [zasady sesji ad hoc](security.md#ad-hoc-sessions-from-non-admins) |
| `GET /api/sessions` | operator | Lista wszystkich sesji |
| `GET /api/sessions/:id` | operator | Szczegóły sesji |
| `DELETE /api/sessions/:id` | operator | Użytkownicy niebędący administratorami mogą usuwać tylko własne sesje |

### Połączenia

| Endpoint | Wymagana rola | Uwagi |
|----------|--------------|-------|
| `GET /api/addressbook/folders` | operator | Filtrowane według członkostwa w grupach OIDC |
| `GET /api/addressbook/folders/:scope/:folder/entries` | operator | Wymaga dostępu grupowego do folderu |
| `POST .../entries/:entry/connect` | operator | Tworzy sesję z wpisu połączenia |
| `POST /api/addressbook/adhoc/connect` | poweruser | Połączenie ad hoc opisane jako wpis (Połącz z hostem); tylko własne zmienne danych logowania wywołującego, bez domyślnych danych folderów. Działa bez Vault |
| `POST /api/addressbook/folders` | admin | Tworzenie folderów. `409`, jeśli folder istnieje; istniejący folder zmienia się przez `PUT` |
| `PUT /api/addressbook/folders/:scope/:folder` | admin | Aktualizacja konfiguracji folderu |
| `DELETE /api/addressbook/folders/:scope/:folder` | admin | Usuwanie folderów |
| `POST /api/addressbook/folders/:scope/:folder/move` | admin | Przeniesienie lub zmiana nazwy folderu wraz z całą zawartością. Wymaga także `folders.manage_access` |
| `POST .../entries` | admin | Tworzenie wpisów. Ustawienie `allowed_groups` / `allowed_users` wymaga `folders.manage_access`; `container_image` / `container_env` VDI wymaga pełnego administratora |
| `PUT .../entries/:entry` | admin | Aktualizacja wpisów. Zmiana `allowed_groups` / `allowed_users` wymaga `folders.manage_access`; ustawienie lub zmiana `container_image` / `container_env` VDI wymaga pełnego administratora |
| `DELETE .../entries/:entry` | admin | Usuwanie wpisów |
| `POST .../entries/:entry/move`, `.../copy`, `POST /api/addressbook/bulk`, `PUT .../entries/:entry?move=true` | admin | Przenoszenie lub kopiowanie wpisów wraz z ich danymi logowania. Przeniesienie zapisanych danych logowania do folderu o szerszym gronie odbiorców albo do innego zakresu wymaga `folders.manage_access` (patrz [Dziedziczenie](#inheritance)) |

### Nagrania

| Endpoint | Wymagana rola | Uwagi |
|----------|--------------|-------|
| `GET /api/recordings` | `recordings.view` | Lista nagrań własnych sesji wywołującego; z `sessions.view_all` nagrania wszystkich osób |
| `GET /api/recordings/:name`, `.../mp4` | `recordings.view` | Pobranie lub konwersja nagrania, które wywołujący może zobaczyć na liście; każde inne daje `404` |
| `DELETE /api/recordings/:name` | `recordings.delete` | Usunięcie nagrania |

Nagranie należy do użytkownika, który otworzył jego sesję, co zapisuje towarzyszący mu plik `.meta`. Przed 1.17.4 `recordings.view` pozwalało wyświetlać i odtwarzać wszystkie nagrania, łącznie z sesjami w folderach, których oglądający nie może otworzyć. Rola niestandardowa przeznaczona do przeglądania nagrań wszystkich osób (na przykład dla audytora) potrzebuje teraz także `sessions.view_all`; nagrania bez pliku `.meta` lub z plikiem, który nie wskazuje użytkownika, są widoczne tylko z `sessions.view_all`. [Raporty](reports.md) nadal wymieniają wszystkie sesje, z linkiem do nagrania, który odtwarza je tylko osobom uprawnionym do jego zobaczenia.

### Zarządzanie użytkownikami

| Endpoint | Wymagana rola |
|----------|--------------|
| `GET /api/users` | admin |
| `POST /api/users` | admin |
| `PUT /api/users/:email/role` | admin |
| `DELETE /api/users/:email` | admin |
| `POST /api/users/:email/disable` | admin |
| `POST /api/users/:email/enable` | admin |
| `DELETE /api/users/:email/sessions` | admin |

### Mapowania grup na role

| Endpoint | Wymagana rola |
|----------|--------------|
| `GET /api/admin/group-mappings` | `admin.roles` |
| `POST /api/admin/group-mappings` | wszystkie uprawnienia (pełny administrator) |
| `PUT /api/admin/group-mappings/:id` | wszystkie uprawnienia (pełny administrator) |
| `DELETE /api/admin/group-mappings/:id` | wszystkie uprawnienia (pełny administrator) |

### Tokeny API użytkowników (samoobsługa)

| Endpoint | Wymagana rola | Uwagi |
|----------|--------------|-------|
| `POST /api/me/tokens` | poweruser | Utworzenie osobistego tokenu API |
| `GET /api/me/tokens` | operator | Lista własnych tokenów (tylko metadane) |
| `DELETE /api/me/tokens/:id` | poweruser | Unieważnienie własnego tokenu |

Operatorzy mogą wyświetlać swoje tokeny (utworzone w ich imieniu przez administratora), ale nie mogą ich tworzyć ani unieważniać.

### Tokeny API użytkowników (administracja)

| Endpoint | Wymagana rola | Uwagi |
|----------|--------------|-------|
| `POST /api/admin/user-tokens` | admin | Utworzenie tokenu dla dowolnego użytkownika |
| `GET /api/admin/user-tokens` | admin | Lista wszystkich tokenów użytkowników |
| `DELETE /api/admin/user-tokens/:id` | admin | Unieważnienie dowolnego tokenu użytkownika |
| `GET /api/admin/token-audit` | admin | Podgląd dziennika audytu tokenów |

### Publiczne endpointy

| Endpoint | Wymagane uwierzytelnienie | Uwagi |
|----------|--------------|-------|
| `GET /api/health` | Brak | Zawsze zwraca 200 |
| `GET /api/auth/status` | Brak | Zwraca informację, czy OIDC jest włączone |
| `GET /api/me` | Dowolny uwierzytelniony | Zwraca informacje o bieżącym użytkowniku |
| `GET /api/docs` | `docs.view` | Dokumentacja wyświetlana na stronie Dokumentacja. Przed 1.14 nie wymagała logowania |

## Kontrola dostępu do folderów

Każdy folder na stronie Połączenia sam decyduje, kto go widzi, we wpisie `.config` w Vault:

- `allowed_groups`: grupy OIDC, które widzą folder.
- `allowed_users`: poszczególni użytkownicy, którzy widzą folder, według adresu e-mail logowania (porównywanego bez uwzględniania wielkości liter). Użytkownik nie musi się wcześniej logować, aby znaleźć się na liście: dostęp jest sprawdzany na podstawie jego tożsamości, gdy korzysta z rustguac.

Użytkownik widzi folder, jeśli którakolwiek z jego grup jest w `allowed_groups` **lub** jego adres e-mail jest w `allowed_users`.

- **Administratorzy** oraz każdy z `connections.edit` omijają te sprawdzenia i widzą wszystkie foldery.
- **Wszyscy pozostali** widzą tylko foldery, które dają im dostęp.
- Jeśli obie listy są puste, folder widzą tylko administratorzy i edytorzy połączeń.
- Zmiana `allowed_groups`, `allowed_users` lub `inherit_from_parent` wymaga `folders.manage_access`. Bez tego uprawnienia nowy folder najwyższego poziomu zaczyna z obiema listami pustymi, a nowy podfolder dziedziczy dostęp po folderze nadrzędnym.
- Foldery, do których użytkownik nie ma dostępu, są w drzewie **ukryte**, a nie pokazywane z odmową dostępu. Dotyczy to każdego poziomu, łącznie z podfolderami.
- Folder, do którego użytkownik nie ma dostępu, jest jednak pokazywany, jeśli prowadzi do podfolderu, do którego dostęp ma, więc głębiej nadany dostęp nigdy nie zostaje odcięty od drzewa. Własne wpisy takiego folderu pozostają ukryte; użytkownik otwiera podfolder. Na przykład folder `users/jsmith` udostępniony `jsmith@example.com` pokazuje `users` w drzewie jsmith, nawet jeśli sam `users` jest dostępny tylko dla administratorów.
- Lista dozwolonych użytkowników jest pokazywana tylko administratorom. Użytkownik, który może otworzyć folder, nie widzi, kto jeszcze może to zrobić.

Ponieważ ustawienia folderów są przechowywane w Vault, obowiązują na każdej instancji rustguac współdzielącej ten Vault.

### Dziedziczenie

Podfolder utworzony z `inherit_from_parent: true` (domyślnie dla nowych podfolderów) daje dostęp każdemu, kto ma dostęp do folderu nadrzędnego. Podfolder z `inherit_from_parent: false` jest chroniony wyłącznie przez własne `allowed_groups` i `allowed_users`, niezależnie od folderu nadrzędnego.

Przeniesienie folderu (**przenieś folder** na stronie Połączenia lub [`POST .../move`](api.md#post-apiaddressbookfoldersscopefoldermove-admin)) zachowuje jego własne reguły, ale folder dziedziczący przejmuje odbiorców nowego folderu nadrzędnego, więc wymaga `folders.manage_access` i pokazuje, kto może otworzyć folder przed przeniesieniem i po nim.

Przenoszenie lub kopiowanie wpisu, który przechowuje dane logowania (hasło, klucz, sekret bramy, kontenera lub Proxmox albo hasło lub klucz hosta pośredniczącego), działa na tej samej zasadzie: bez `folders.manage_access` wpis może trafić tylko do folderu w tym samym zakresie, którego grono odbiorców nie jest szersze niż obecnego folderu, czyli każdą grupę i każdego użytkownika, których wpuszcza folder docelowy (także przez dziedziczenie), wpuszcza również folder źródłowy. Wszystko inne jest odrzucane z kodem `403` i nic nie jest zapisywane. Dotyczy to opcji Przenieś i Klonuj, zbiorczego przenoszenia i kopiowania oraz `PUT ...?move=true`. Wpisy bez zapisanych danych logowania oraz odwołania `$variable` (które są własnymi wartościami każdego łączącego się użytkownika) można przenosić swobodnie. Utworzenie folderu nigdy nie zmienia istniejącego (`409`).

Te same reguły ograniczają [domyślne dane logowania folderów](credential-variables.md#folder-default-credentials): wartości domyślne ustawione w folderze nadrzędnym przechodzą tylko do podfolderu, który dziedziczy i nie nadaje dostępu własnym grupom ani użytkownikom. Odizolowanie folderu albo udostępnienie go komukolwiek spoza odbiorców folderu nadrzędnego chroni go przed sekretami folderu nadrzędnego.

### Przykłady

Folder z `allowed_groups: ["engineering", "devops"]`:
- Użytkownik z grupami OIDC `["engineering", "marketing"]` **ma** do niego dostęp (pasuje engineering)
- Użytkownik z grupami OIDC `["marketing", "sales"]` **nie ma** do niego dostępu (brak dopasowania)
- Administrator zawsze **ma** do niego dostęp, niezależnie od grup

Folder dla każdego użytkownika, na przykład z osobistą maszyną wirtualną:
```json
{ "allowed_groups": [], "allowed_users": ["jsmith@example.com"] }
```
Widzi go tylko jsmith (i administratorzy). Należy go utworzyć przez `POST /api/addressbook/folders`, dodać maszynę wirtualną jako wpis, a jsmith znajdzie ją na stronie Połączenia przy pierwszym logowaniu.

## Dostęp do wpisów i protokołów

W obrębie folderu wpis może zawęzić, kto go widzi i używa, a każdy z jego [protokołów](api.md#multi-protocol-entries) również, za pomocą tych samych list `allowed_groups` / `allowed_users` co `.config` folderu, dopasowywanych w ten sam sposób. Granicą pozostaje folder: te reguły tylko go zawężają i nigdy nie wpuszczają nikogo, kto nie może otworzyć folderu. Administratorzy oraz każdy z `connections.edit` omijają je, tak jak omijają dostęp do folderów.

- Protokół z własną regułą (ustawioną dowolną z list, nawet pustą) używa jej. Pusta reguła otwiera ten protokół dla wszystkich, którzy mogą otworzyć folder.
- Protokół bez własnej reguły podąża za regułą hosta.
- Jeśli host też nie ma reguły, może go używać każdy, kto może otworzyć folder, tak jak dotychczas.

Należy zauważyć, że pusta reguła oznacza tu coś odwrotnego niż pusty `.config` folderu. Folder z pustymi listami nie wpuszcza nikogo (poza administratorami), natomiast pusta reguła na wpisie lub protokole niczego nie zawęża: może go używać każdy, kto może otworzyć folder. Usunięcie ostatniej grupy z reguły hosta otwiera więc wpis dla całego folderu.
- Wpis jest pokazywany, gdy pokazywany jest co najmniej jeden z jego protokołów, i wymienia tylko te protokoły.

Przy regule hosta i regule protokołu, z których każda zezwala użytkownikowi lub mu odmawia, oraz pozostałych protokołach wpisu podążających za hostem:

| Host | Protokół | Host widoczny | Protokół widoczny |
|------|----------|--------------|------------------|
| Zezwala | Zezwala | tak | tak |
| Zezwala | Odmawia | tak | nie |
| Odmawia | Zezwala | tak | tak |
| Odmawia | Odmawia | nie | nie |

(Wpis, którego jedyny protokół jest niedozwolony, nie ma nic do pokazania i jest ukryty.)

```json
{
  "hostname": "10.0.0.10",
  "allowed_groups": ["sysadmins"],
  "protocols": [
    { "type": "rdp" },
    { "type": "ssh", "allowed_groups": ["netops"] },
    { "type": "web", "allowed_groups": [], "allowed_users": [] }
  ]
}
```

`sysadmins` widzą RDP i interfejs webowy, `netops` widzą SSH i interfejs webowy, a wszyscy pozostali, którzy mogą otworzyć folder, widzą tylko interfejs webowy.

Reguły są sprawdzane na serwerze wszędzie tam, gdzie wpis go opuszcza: w listach folderów, `GET /api/addressbook`, indeksie wyszukiwania, liście zmiennych danych logowania, endpoincie łączenia i `/api/connect`. Na zapytanie o protokół, którego użytkownik nie może używać, odpowiedź jest taka, jakby protokół nie istniał. Strumień zmian książki adresowej podaje tylko foldery, a aktywne sesje, miniatury i nagrania widzi tylko użytkownik, który je otworzył (oraz osoby z `sessions.view_all`, które mają administratorzy), więc żadne z nich nie pokazuje protokołu komuś, kto nie mógłby go otworzyć. Reguły wpisu lub protokołu są pokazywane tylko osobom z `connections.edit`, tym samym, które widzą dozwolonych użytkowników folderu.

### Zmiana reguł wpisów i protokołów

Tak jak w przypadku folderu, zmiana tego, kto może używać wpisu, wymaga `folders.manage_access`:

- Bez tego uprawnienia nadal można tworzyć i edytować wpisy. Treść żądania, która pomija reguły albo wysyła je w zapisanej postaci (w dowolnej kolejności, z użytkownikami pisanymi dowolną wielkością liter), jest zapisywana, a reguły pozostają bez zmian. Treść, która by je zmieniła, jest odrzucana z `403` i nic nie zostaje zapisane: ustawienie reguły na nowym wpisie, zmiana lub wyczyszczenie reguły hosta albo ustawienie, zmiana lub usunięcie własnej reguły protokołu. Usunięcie protokołu jest dozwolone, ponieważ nie odbiera dostępu nikomu, kto go zachowuje. Reguła w treści `PUT ...?move=true` jest odrzucana, zanim cokolwiek zostanie przeniesione.
- W edytorze reguły są widoczne, ale nie można ich zmienić, a zapisanie pozostawia je bez zmian.
- Reguła chroni wpis i protokół, na którym jest ustawiona, a nie host za nimi: każdy z `connections.edit` nadal może dodać inny wpis lub inny protokół dla tego samego hosta. Należy odpowiednio ograniczyć krąg osób z `connections.edit`.

Aktualizacja zmieniająca nazwę protokołu z własną regułą musi wysłać `renamed_from` (patrz [Wpisy wieloprotokołowe](api.md#multi-protocol-entries)), aby reguła poszła razem z nim. Bez tego aktualizacja wygląda tak, jakby protokół został usunięty, a dodany nowy, i nowy podążałby za regułą hosta, która może być szersza. Taka aktualizacja jest odrzucana z `400`, niezależnie od tego, kto ją wysyła, chyba że nowy protokół ustawia własną regułę.

Aktualizacja (`PUT .../entries/:entry`) zachowuje pominięte reguły, tak jak zachowuje sekrety i `external_id`, więc treść synchronizacji bez nich (taka jak z webhooka NetBox) nigdy ich nie czyści:

| W treści żądania | Na hoście | Na protokole |
|-------------|-------------|---------------|
| pole pominięte | zachowane jak zapisane | zachowane jak zapisane (z protokołu o tej samej nazwie albo z jego `renamed_from`) |
| lista | zastępuje tę listę | zastępuje tę listę |
| `[]` (obie listy) | czyści regułę: każdy, kto może otworzyć folder | własna pusta reguła: protokół jest otwarty dla każdego, kto może otworzyć folder |
| `null` | zachowane jak zapisane | usuwa własną regułę protokołu, więc znów podąża on za regułą hosta |

`POST .../entries` zastępuje wpis w całości, więc jego reguły są takie, jak podaje treść żądania.

Starsze wersje rustguac nie znają tych reguł. Wpis, który ma jakąkolwiek regułę, jest zapisywany w postaci, której nie potrafią odczytać, więc pomijają go, zamiast pokazywać go wszystkim (patrz [Migracja](migration.md#multi-protocol-entries)).

## Mapowania grup na role

Administratorzy mogą skonfigurować automatyczne przypisywanie ról na podstawie członkostwa w grupach OIDC. Zarządza się tym na stronie Administracja, przez API lub poleceniem CLI `map-group`.

### Jak to działa

1. Gdy użytkownik loguje się przez OIDC, jego członkostwo w grupach jest odczytywane z JWT i zapisywane.
2. Jego grupy są porównywane z tabelą `group_role_mappings`.
3. Jeśli pasują jakiekolwiek grupy, użytkownik dostaje **każdą rolę**, na którą mapują jego grupy (sumę uprawnień tych ról), i zastępują one rolę ustawioną użytkownikowi.
4. Jeśli żadna grupa nie pasuje, obowiązuje własna rola użytkownika.

Dla ról wbudowanych suma jest tym samym co najwyższa pasująca rola, czyli tak, jak mapowania były rozstrzygane zawsze. Uprawnienia są wyliczane przy każdym żądaniu z grup zapisanych przy ostatnim logowaniu użytkownika i bieżących mapowań, więc zmiana mapowania obowiązuje od razu, także dla sesji i tokenów API już w użyciu; zmiana czyichś grup u dostawcy tożsamości obowiązuje od jego następnego logowania.

Zmapowana rola nigdy nie jest zapisywana jako własna rola użytkownika. Gdy żadne mapowanie już nie pasuje (użytkownik opuścił grupę albo mapowanie zostało usunięte lub wskazuje teraz gdzie indziej), znów obowiązuje jego własna rola. Tam, gdzie dla zmapowanego użytkownika trzeba pokazać jedną rolę (`GET /api/me`, nagłówek strony), jest to najwyższa pasująca rola wbudowana albo pierwsza alfabetycznie pasująca rola niestandardowa.

Wydania wcześniejsze niż to zapisywały zmapowaną rolę jako własną rolę użytkownika przy każdym logowaniu, więc pozostawała ona po tym, jak mapowanie przestało obowiązywać. Przy pierwszym uruchomieniu po aktualizacji ze skonfigurowanym `[oidc]` rustguac wyszukuje użytkowników, których zapisane grupy nadal pasują do mapowań i których własna rola jest tą, którą zapisałoby logowanie. Żadnemu z nich nigdy nie daje więcej, niż wynosiłaby jego własna rola:

- Jeśli dziennik audytu administracji lub CLI pokazuje, że ostatnio rola została ustawiona tej osobie bezpośrednio (śledząc usunięcia ról, które ją przypisały ponownie), i nie daje ona niczego, czego nie daje rola zapisana, ta rola znów staje się jej własną rolą.
- W przeciwnym razie, jeśli `default_role` nie daje niczego, czego nie daje rola zapisana, jej własną rolą staje się `default_role`.
- W przeciwnym razie jej własna rola zostaje zachowana, a osoba trafia na listę do przeglądu (na przykład grupa `contractors` zmapowana na `viewer` przy `default_role = "operator"` albo wykonawca, któremu kiedyś bezpośrednio ustawiono `admin`).

Dopóki mapowanie obowiązuje, nic się dla nich nie zmienia. Każda zmiana i każdy użytkownik do przeglądu są wypisywane na stderr i w dzienniku audytu administracji (aktor `upgrade`, akcje `user.role` i `user.role.review`). Roli zapisanej z mapowania, które w chwili aktualizacji już nie pasowało, nie da się odróżnić od roli ustawionej bezpośrednio i zostaje ona zachowana: należy sprawdzić w **Administracja > Użytkownicy**, czy własne role nie są wyższe niż zamierzone.

Tylko pełny administrator (wszystkie uprawnienia: użytkownik admin albo klucz API administratora bez roli) może tworzyć, zmieniać lub usuwać mapowanie przez stronę Administracja lub API, a zmiana, po której nikt nie mógłby zarządzać rolami, jest odrzucana. CLI (`map-group`) działa jako root i nie jest ograniczone.

### Przykład

| Grupa OIDC | Zmapowana rola |
|-----------|-------------|
| `sysadmin` | admin |
| `engineering` | poweruser |
| `support` | operator |

Użytkownik z grupami `["engineering", "support"]` dostaje wszystko, co dają `poweruser` i `operator`, czyli `poweruser`. Przy rolach niestandardowych uprawnienia się sumują: użytkownik w grupie `reporter` i w grupie `recordings` dostaje uprawnienia obu ról.

### Zarządzanie mapowaniami z CLI

```bash
# Zmapowanie grupy na rolę
rustguac map-group --group sysadmin --role admin

# Zmiana roli, na którą mapuje istniejąca grupa
rustguac map-group --group sysadmin --role poweruser --force

# Rola musi być jedną z: admin, poweruser, operator, viewer
```

Każda grupa OIDC może mieć tylko jedno mapowanie. Uruchomienie `map-group` dla grupy, która jest już zmapowana na *inną* rolę, pozostawia istniejące mapowanie bez zmian i kończy się kodem niezerowym, więc nienadzorowany provisioning nie może po cichu zmienić tego, kto ma dostęp:

```
$ rustguac map-group --group sysadmin --role admin
Group 'sysadmin' is already mapped to role 'poweruser'. Re-run with --force to change it to 'admin'.
```

Aby to zmienić, należy dodać `--force`. Zmapowanie grupy na rolę, którą już ma, niczego nie robi i kończy się kodem zero, więc wielokrotne uruchamianie tego samego skryptu provisioningu jest bezpieczne.

Zmiany mapowań wpływają na uprawnienia przy kolejnych żądaniach, na podstawie grup zapisanych przy ostatnim logowaniu użytkownika; członkowie grupy, której mapowanie usunięto, od razu wracają do swojej własnej roli. Zmiany członkostwa w grupach u dostawcy tożsamości wymagają ponownego logowania. Zmiana mapowania nie kończy istniejących sesji zdalnych; przy odbieraniu dostępu należy zakończyć te sesje osobno.

Mapowania utworzone w ten sposób są identyczne z tymi utworzonymi na stronie Administracja lub przez API i są wyświetlane razem z nimi.

## Tokeny API użytkowników

Tokeny API użytkowników pozwalają użytkownikom OIDC uwierzytelniać się tokenem typu bearer na potrzeby automatyzacji i skryptów (np. tworzenia sesji ad hoc z CI/CD albo integracji z narzędziami monitoringu).

### Kto może tworzyć tokeny

| Rola użytkownika | Samoobsługa | Administrator tworzy dla niego |
|-----------|-------------|----------------------|
| admin | Tak | Tak |
| poweruser | Tak | Tak |
| operator | Nie | Tak |
| viewer | Nie | Nie |

Główne zastosowanie to tworzenie przez użytkowników poweruser tokenów do automatyzacji kont usługowych oraz tworzenie przez administratorów tokenów dla wybranych operatorów, którzy potrzebują dostępu do API.

### Efektywna rola

Każdy token ma opcjonalny limit `max_role`, czyli rolę wbudowaną lub niestandardową. Token dostaje tylko te uprawnienia, na które pozwalają zarówno jego właściciel, jak i jego limit:

```
token permissions = user's current permissions ∩ permissions of max_role
```

Oznacza to, że:
- Użytkownik poweruser, który tworzy token z `max_role: operator`, ma przy użyciu tego tokenu dostęp na poziomie operatora
- Jeśli administrator później obniży użytkownikowi rolę do operatora, efektywny dostęp tokenu odpowiednio spadnie
- `max_role` nigdy nie może dać więcej dostępu, niż użytkownik ma obecnie, a limitem może być tylko rola, która nie daje niczego ponad to, co ma właściciel

### Interfejs zarządzania tokenami

- **Strona Tokeny** (`/tokens.html`): samoobsługa dla użytkowników poweruser i administratorów, pozwalająca tworzyć, wyświetlać i unieważniać własne tokeny. Operatorzy mogą wyświetlać tokeny utworzone dla nich.
- **Strona Administracja** (`/admin.html`): administratorzy mogą tworzyć tokeny dla dowolnego użytkownika, wyświetlać wszystkie tokeny wszystkich użytkowników, unieważniać dowolny token i przeglądać dziennik audytu.

## CLI do zarządzania użytkownikami

```bash
# Lista wszystkich użytkowników OIDC
rustguac list-users

# Dodanie użytkownika przed jego pierwszym logowaniem (potrzebne przy auto_create_users = false)
rustguac add-user --email user@example.com --role operator --name "A User"

# Zapomnienie konta u dostawcy tożsamości, z którym powiązany jest użytkownik, po migracji
# dostawcy lub ponownym utworzeniu konta u dostawcy (patrz „Przejście na innego
# dostawcę tożsamości” powyżej)
rustguac reset-oidc-subject --email user@example.com

# Ustawienie roli użytkownika
rustguac set-role --email user@example.com --role poweruser

# Wyłączenie użytkownika (blokuje logowanie)
rustguac disable-user --email user@example.com

# Usunięcie użytkownika
rustguac delete-user --email user@example.com
```

Usunięcie użytkownika, tutaj lub ze strony Administracja, pozostawia jego zapisane [zmienne danych logowania](credential-variables.md#deleting-a-user) w Vault; `delete-user` wypisuje klucz do ręcznego usunięcia.

Ponowne włączenie wyłączonego użytkownika odbywa się na stronie Administracja lub przez API (`POST /api/users/{email}/enable`); nie ma podpolecenia `enable-user`. Należy o tym pamiętać, zanim wyłączy się własne konto z powłoki.

## CLI do zarządzania rolami

```bash
# Lista ról wbudowanych i niestandardowych z ich uprawnieniami
rustguac list-roles

# Utworzenie roli niestandardowej (--perm powtarzane dla każdego uprawnienia)
rustguac add-role --name connection-editor --display-name "Connection editor" \
    --perm connections.connect --perm connections.edit --perm credentials.self --perm docs.view

# Pokazanie, co użytkownik może zrobić i dlaczego
rustguac show-user --email jsmith@example.com

# Usunięcie roli, z wcześniejszym przeniesieniem jej użytkowników, mapowań grup i limitów tokenów
rustguac delete-role --name connection-editor --reassign-to operator
```

`add-user`, `set-role` i `map-group` przyjmują również nazwy ról niestandardowych. CLI jest ścieżką odzyskiwania dostępu, więc zasady nadawania tylko tego, co się samemu ma, go nie dotyczą; jest ono audytowane w dzienniku audytu CLI.

## CLI do zarządzania administratorami (klucze API)

```bash
# Utworzenie administratora
rustguac add-admin --name myadmin

# Z ograniczeniami IP
rustguac add-admin --name myadmin --allowed-ips "10.0.0.0/8,192.168.1.0/24"

# Z datą wygaśnięcia
rustguac add-admin --name myadmin --expires "2026-12-31T00:00:00Z"

# Ograniczony do uprawnień jednej roli
rustguac add-admin --name reports --role report-reader

# Z już posiadanym kluczem zamiast wygenerowanego
rustguac add-admin --name backend --key-file /run/secrets/rustguac-api-key

# Lista administratorów
rustguac list-admins

# Wyłączenie/włączenie
rustguac disable-admin --name myadmin
rustguac enable-admin --name myadmin

# Rotacja klucza (generuje nowy klucz, stary natychmiast traci ważność)
rustguac rotate-key --name myadmin

# Usunięcie
rustguac delete-admin --name myadmin
```

## Dziennik audytu CLI

Polecenia CLI działają bezpośrednio na bazie danych, więc nigdy nie przechodzą przez uwierzytelnione API i jego ścieżkę audytu. Bez własnego zapisu nadanie roli lub usunięcie konta wykonane z powłoki nie zostawiłoby żadnego śladu. Dlatego opisane wyżej polecenia dotyczące administratorów, ról użytkowników i mapowań grup zapisują do tabeli `cli_audit_log`.

| Zapisywane | Nigdy niezapisywane |
|----------|----------------|
| Akcja, jej cel i znacznik czasu | Klucze API |
| Niewrażliwe szczegóły, takie jak nadana rola albo to, czy ustawiono listę dozwolonych adresów IP i datę wygaśnięcia | Hasła |
| Użytkownik systemu operacyjnego, który uruchomił polecenie | Pełne wartości pól |

Aktor jest pobierany z `SUDO_USER`, jeśli ta zmienna istnieje, więc akcja uruchomiona przez `sudo` jest przypisywana osobie, która ją uruchomiła, a nie `root`; w przeciwnym razie używane są `USER`, a potem `LOGNAME`. Zapisywane są tylko udane akcje; polecenie, które nie przejdzie walidacji lub nie znajdzie nic do zmiany, nie tworzy wpisu.

Ten dziennik nie ma jeszcze interfejsu. Można go odczytać za pomocą `sqlite3`:

```bash
sqlite3 -header -column /opt/rustguac/data/rustguac.db \
  "SELECT created_at, os_user, action, target, details
     FROM cli_audit_log ORDER BY id DESC LIMIT 20;"
```

```
created_at           os_user  action       target  details
-------------------  -------  -----------  ------  ------------------------------
2026-09-19 04:11:02  alice    map_group    staff   role=viewer
2026-09-19 04:11:05  alice    remap_group  staff   from=viewer to=admin
2026-09-19 04:11:07  alice    add_admin    ops     ip_allowlist=true expiry=false
2026-09-19 04:11:09  alice    rotate_key   ops
```

Wpisy podlegają temu samemu czyszczeniu z okresem przechowywania co dzienniki audytu API i są usuwane po 90 dniach.
