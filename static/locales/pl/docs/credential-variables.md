---
source_sha256: 758355f63d6928cb590feda753114345fb72530036f20f519425ef3b8637d929
---

# Zmienne danych logowania

Zmienne danych logowania pozwalają wpisom w Połączeniach odwoływać się do wspólnych danych logowania po nazwie, zamiast przechowywać hasła bezpośrednio. Użytkownicy sami utrzymują swoje wartości danych logowania w Vault za pomocą okna **Moje dane logowania** (link **Dane logowania** w górnym pasku nawigacji lub menu z ikoną koła zębatego). Przy uruchamianiu sesji rustguac podstawia za zmienne wartości zapisane przez użytkownika.

Daje to wrażenie podobne do przekazywania danych logowania LDAP w Apache Guacamole (użytkownik loguje się raz, a sesje po prostu działają), przy czym rustguac nie musi łączyć się z LDAP. Dane logowania pozostają w Vault, nigdy na dysku ani w przeglądarce.

## Jak to działa

1. **Admin** tworzy wpisy w Połączeniach z odwołaniami do zmiennych, takimi jak `$corp_username` i `$corp_password`, w polach danych logowania
2. **Użytkownicy** otwierają **Moje dane logowania** z menu z ikoną koła zębatego i uzupełniają swoje wartości (przechowywane w Vault osobno dla każdego użytkownika)
3. **W chwili łączenia** rustguac podstawia zmienne. Jeśli wszystkie są ustawione, sesja uruchamia się bez pytań. Jeśli którejś brakuje, użytkownik zostaje o nią poproszony.

## Nazewnictwo zmiennych

Zmienne zaczynają się od `$` i mają postać `$<domain>_<suffix>`:

| Wzorzec | Przeznaczenie | Typ pola |
|---------|---------|------------|
| `$<domain>_username` | Nazwa użytkownika | Tekst |
| `$<domain>_password` | Hasło | Hasło (maskowane) |
| `$<domain>_domain` | Domena AD/Windows | Tekst |
| `$<domain>_key` | Klucz prywatny SSH | Pole wielowierszowe |

`<domain>` to logiczna nazwa wybrana przez administratora do grupowania powiązanych danych logowania, na przykład `corp`, `jumpcloud`, `lab` albo `cloud-prod`. Wiele wpisów może odwoływać się do tej samej domeny, więc użytkownicy konfigurują swoje dane logowania tylko raz.

**Dozwolone znaki:** małe litery, cyfry, podkreślenia i łączniki. Na przykład: `$corp_username`, `$jump-host_password`, `$cloud-prod_key`.

## Przykład

Administrator tworzy dwa wpisy w Połączeniach:

- **Production SSH**: nazwa użytkownika `$corp_username`, hasło `$corp_password`
- **Staging SSH**: nazwa użytkownika `$corp_username`, hasło `$corp_password`

Oba odwołują się do tej samej domeny `corp`. Użytkownik otwiera **Moje dane logowania**, raz wpisuje swoją nazwę użytkownika i hasło dla `corp` i oba wpisy działają bez dalszych pytań.

Wpis może też łączyć zmienne z wartościami stałymi. Na przykład wpis RDP może mieć stałą nazwę hosta i port, ale jako dane logowania używać `$ad_username`, `$ad_password` i `$ad_domain`.

## Import z Guacamole

Przy migracji z Apache Guacamole polecenie `import-guacamole` może za pomocą flagi `--map` zamienić tokeny przekazywania `${GUAC_USERNAME}` / `${GUAC_PASSWORD}` z Guacamole bezpośrednio na zmienne danych logowania, dzięki czemu zaimportowane połączenia od razu korzystają z Moich danych logowania. Zob. [Mapowanie tokenów danych logowania](migration.md#mapping-credential-tokens).

## Gdzie można używać zmiennych

Zmienne danych logowania są rozwijane w chwili łączenia w następujących polach wpisu:

| Pole | Dotyczy | Uwagi |
|-------|------------|-------|
| `username` | SSH, RDP, VNC, Web | Nazwa użytkownika do uwierzytelnienia na celu |
| `password` | SSH, RDP, VNC, Web | Hasło do uwierzytelnienia na celu |
| `domain` | RDP | Domena AD/Windows |
| `private_key` | SSH | Treść klucza prywatnego SSH |

Wpisy VDI nie mogą korzystać ze zmiennych danych logowania: `container_username` i `container_password` są ustalone we wpisie lub wyprowadzane dla każdego użytkownika, a wpis ze zmienną `$variable` w którymkolwiek z tych pól jest odrzucany przy łączeniu. Nazwa konta wybiera kontener i katalog domowy, więc zmienna pozwoliłaby dowolnemu operatorowi podać konto innego użytkownika albo `root` (zob. [Wzorzec B w VDI](vdi.md#pattern-b-baked-in-account-for-images-with-fixed-credentials)).

Wartości użytkownika są wysyłane przy łączeniu do hosta wskazanego we wpisie, więc są bezpieczne tylko w takim stopniu, w jakim godne zaufania są osoby mogące ten wpis edytować: każdy z uprawnieniem `connections.edit` (lub prawem zapisu do ścieżki w Vault) decyduje, dokąd wpis się łączy. Zmiennych należy używać do danych logowania, które i tak wpisuje się na tym hoście, a `connections.edit` nadawać tylko osobom, którym można te dane powierzyć (zob. [Role i kontrola dostępu](roles-and-access-control.md)).

### Połączenia ad hoc

**Połącz z hostem** (obok pola wyszukiwania na każdej stronie) (poweruser i wyżej) przyjmuje w polach danych logowania własne zmienne użytkownika, więc klucz SSH używany wszędzie wystarczy wybrać, zamiast go wklejać: należy wybrać `$my_ssh_key` z listy pod polem klucza prywatnego albo wpisać nazwę podpowiadaną przez pole nazwy użytkownika. Do przeglądarki trafiają tylko nazwy zmiennych; serwer rozwiązuje je przy łączeniu z Moich danych logowania, dokładnie tak jak dla zapisanego wpisu, a nazwa, która nie została ustawiona, jest zgłaszana, zanim cokolwiek się połączy.

Używane są tylko własne zmienne użytkownika, a domyślne dane logowania folderu nigdy nie mają zastosowania (połączenie ad hoc nie ma folderu). Zmienne w danych logowania hosta pośredniczącego (jump host) nie są rozwiązywane. Administrator, który zapisuje połączenie ad hoc jako wpis (**Zapisz jako wpis**), zapisuje odwołania `$name`, a nie wartości. `POST /api/sessions` nie rozwiązuje zmiennych; zob. [`POST /api/addressbook/adhoc/connect`](api.md#post-apiaddressbookadhocconnect).

## Okno Moje dane logowania

Otwiera się je linkiem **Dane logowania** w górnym pasku nawigacji albo z
menu z ikoną koła zębatego. Okno:

- Pokazuje wszystkie zmienne danych logowania używane we wpisach, do których użytkownik ma dostęp, w tym te z [domyślnych danych logowania folderu](#folder-default-credentials), które wpisy od niego pożyczają
- Grupuje zmienne według prefiksu domeny, a każdą grupę można zwinąć
- Udostępnia pole filtra (widoczne, gdy lista jest długa), aby znaleźć zmienną po nazwie lub domenie
- Wskazuje, ile wpisów używa każdej zmiennej
- Maskuje pola haseł i kluczy (zapisane wartości nie są pokazywane, ale symbol zastępczy potwierdza, że istnieją)
- Przewija swoją treść, podczas gdy tytuł oraz przyciski Zapisz/Zamknij pozostają przypięte, więc nadaje się do użycia także przy wielu zmiennych
- Obsługuje zapisy częściowe: można wpisać to, co jest dostępne teraz, a resztę uzupełnić później

### Co jeszcze trzeba skonfigurować

Strona Połączenia pokazuje brakujące dane logowania, zanim połączenie się nie powiedzie:

- Plakietka **„wymagane dane logowania”** oznacza wpisy, które potrzebują zmiennej, jeszcze nieustawionej przez użytkownika, niezależnie od tego, czy wskazuje ją sam wpis, czy jego [domyślne dane logowania folderu](#folder-default-credentials).
- Baner, który można zamknąć, informuje, ile danych logowania pozostało do skonfigurowania. Zamknięcie jest zapamiętywane po odświeżeniu, a baner pojawia się ponownie tylko wtedy, gdy dojdą naprawdę nowe nieustawione dane logowania.

## Łagodna degradacja

- **Wszystkie zmienne ustawione:** sesja uruchamia się od razu, bez pytań.
- **Części brakuje:** łączenie otwiera Moje dane logowania z samymi brakującymi zmiennymi, a połączenie wznawia się automatycznie po ich zapisaniu.
- **Żadna nie jest ustawiona:** pełne pytanie o dane logowania (tak samo jak dla wpisów bez zmiennych).

## Dane logowania współdzielone i lokalne (wiele instancji Vault)

Gdy skonfigurowano więcej niż jeden backend Vault (zob.
[Wiele backendów Vault](configuration.md)), każde dane logowania mogą być przechowywane we
**współdzielonym** Vault (propagowane do każdej witryny) albo pozostać **lokalne** dla tej
instancji. Moje dane logowania pokazują przy każdych danych logowania pole wyboru **„Współdzielone między witrynami”**;
wartość domyślną dla nowych danych logowania określa
`user_credentials_default_scope`. Odczyt łączy oba backendy (wartość lokalna ma pierwszeństwo
przed współdzieloną o tej samej nazwie), a przełączenie pola przenosi dane logowania między
nimi.

Przy jednym Vault istnieje tylko jeden magazyn, więc pole wyboru jest ukryte, a wszystkie
dane logowania są po prostu przechowywane w nim.

Kompromis, o którym warto wiedzieć: dane logowania przechowywane we współdzielonym Vault nie zostaną rozwiązane,
dopóki ten Vault jest nieosiągalny, więc połączenie, które się do nich odwołuje, nie powiedzie się, nawet jeśli
cel i lokalny Vault działają. Dane logowania, których witryna nie może nigdy stracić
(na przykład loginy awaryjne typu break-glass), należy trzymać jako **lokalne**.

## Przechowywanie w Vault

Dane logowania użytkowników są przechowywane w Vault KV v2 pod ścieżką:

```
<base_path>/users/<key>
```

Każdy użytkownik dostaje jeden sekret Vault (na backend) zawierający jego pary klucz-wartość danych logowania. Nazwy zmiennych są kluczami, a wartości w postaci jawnej są wartościami. Polityka Vault musi zezwalać uwierzytelnionym użytkownikom na odczyt i zapis tej ścieżki.

Przy skonfigurowanych wielu backendach Vault dane logowania użytkownika są dzielone według zakresu: lokalne dane logowania znajdują się pod tą ścieżką w backendzie lokalnym, a współdzielone pod tą samą ścieżką w backendzie współdzielonym. Polityka `users/*` jest potrzebna na każdym backendzie, który przechowuje dane logowania.

### Klucz użytkownika

Klucz powstaje z adresu e-mail, który rustguac przechowuje dla użytkownika, z zachowaniem wielkości liter, więc użytkownik ma zawsze ten sam klucz. Przyjmuje jedną z dwóch postaci:

| E-mail | Klucz | Przykład |
|-------|-----|---------|
| `local@domain`, obie części zawierają wyłącznie litery, cyfry, `.` i `-` | `local_at_domain` | `alice@example.com` daje `alice_at_example.com` |
| Wszystko inne (`+`, `_`, litery spoza ASCII i tak dalej) | `~` i adres e-mail, w którym każdy bajt poza literami, cyframi, `.` i `-` zapisano jako `_` i dwie małe cyfry szesnastkowe | `bob+x@example.com` daje `~bob_2bx_40example.com` |

Od pierwszej postaci jest jeden wyjątek, opisany niżej: nowsze konto, którego `local_at_domain` było starym kluczem istniejącego użytkownika, dostaje zamiast tego postać `~`. Żadne dwa adresy e-mail nie mają wspólnego klucza. Klucze zaczynające się od `~` należy w powłoce ujmować w cudzysłów, na przykład `vault kv get 'secret/rustguac/users/~bob_2bx_40example.com'`.

### Aktualizacja ze starych kluczy

Starsze wersje używały `local_at_domain` dla każdego adresu e-mail, po usunięciu wszystkich znaków spoza liter, cyfr, `.`, `_` i `-`. Przez to różne adresy mogły mieć wspólny klucz (`bob+x@example.com` i `bobx@example.com` dawały oba `bobx_at_example.com`), więc jeden użytkownik mógł odczytać lub nadpisać dane logowania innego. Adresy e-mail pierwszej postaci zachowują ten klucz i nic się dla nich nie zmienia.

Przy pierwszym otwarciu bazy danych ta wersja zapisuje każdego istniejącego użytkownika i jego stary klucz. Te stare klucze są następnie zarezerwowane: konto utworzone później, którego `local_at_domain` jest jednym z nich, dostaje postać `~`, więc nie może odczytać ani nadpisać tego, co jest tam przechowywane.

Zapisany użytkownik, którego klucz się zmienił, przejmuje swoje dane logowania przy pierwszym użyciu: gdy pod nowym kluczem nic jeszcze nie jest zapisane, a pod starym coś jest, rustguac kopiuje to pod nowy klucz, a następnie usuwa stary sekret. Dzieje się tak tylko wtedy, gdy żaden inny zapisany użytkownik nie miał tego samego starego klucza, i tylko wtedy, gdy ta instancja widzi wszystkich użytkowników tego Vault, czyli przy jednym bloku `[vault]` bez `instance_name` i bez `[vault_shared]` ani `[vault_local]`. W przeciwnym razie nic nie jest kopiowane, użytkownik zaczyna bez zapisanych danych logowania, a rustguac zapisuje w logu ostrzeżenie z obydwoma kluczami. Administrator, który wie, że stary sekret należy do tego użytkownika, może skopiować go ręcznie (odczytać stary klucz, zapisać go pod nowym), a następnie usunąć stary klucz.

Przypadki, o których warto wiedzieć:

- Dwóch użytkowników, którzy w chwili aktualizacji już mieli wspólny stary klucz: jeśli jeden z nich ma zwykły adres e-mail, ten klucz nadal należy do niego i nadal odczytuje on wspólny sekret, łącznie ze wszystkim, co zapisał w nim drugi użytkownik. Drugiemu użytkownikowi, a gdy żaden adres nie jest zwykły, obu użytkownikom, nic nie jest kopiowane.
- Dane pozostawione pod starym kluczem przez użytkownika usuniętego przed aktualizacją nie są zapisywane ani rezerwowane. Późniejsze konto, którego `local_at_domain` jest tym kluczem, widzi je jako własne. Takie pozostałości należy usunąć ręcznie (wylistować `users/` w Vault i porównać z listą użytkowników).
- Przy kilku instancjach korzystających z jednego Vault każda zna tylko swoich użytkowników, więc nic nie jest kopiowane automatycznie. Stare sekrety należy skopiować ręcznie, a potem je usunąć.

### Usuwanie użytkownika

Zmienne danych logowania znajdują się w Vault, który mogą współdzielić inne instancje rustguac, więc usunięcie użytkownika (ze strony Administracja, przez API lub `rustguac delete-user`) ich nie usuwa. Administrator usuwa `users/<key>` (oraz stary klucz użytkownika, jeśli nie używa go już żaden inny użytkownik) ręcznie, gdy użytkownika nie ma już w żadnej instancji. `rustguac delete-user` wypisuje ten klucz.

Użytkownik utworzony ponownie z adresem e-mail usuniętego użytkownika (co wymaga pełnego administratora, zob. [Usuwanie użytkowników](roles-and-access-control.md#deleting-users)) otrzymuje nowy klucz, `users/<key>~r<id>`, więc zmienne danych logowania usuniętego użytkownika nigdy nie stają się jego.

### Wymagana polityka Vault

Oprócz istniejącej polityki dla połączeń należy dodać:

```hcl
# Zmienne danych logowania użytkowników (odczyt/zapis własnych danych logowania)
path "secret/data/rustguac/users/*" {
  capabilities = ["create", "read", "update", "delete"]
}
path "secret/metadata/rustguac/users/*" {
  capabilities = ["list", "read", "delete"]
}
```

## Punkty końcowe API

| Metoda | Ścieżka | Rola | Opis |
|--------|------|------|-------------|
| `GET` | `/api/me/credentials` | operator+ | Lista własnych zapisanych zmiennych (hasła maskowane) |
| `PUT` | `/api/me/credentials` | operator+ | Zapis/aktualizacja własnych zmiennych |
| `GET` | `/api/credential-variables` | operator+ | Lista wszystkich zmiennych używanych w dostępnych wpisach, w tym tych z pożyczanych przez nie domyślnych danych logowania folderu, każda z `entry_count`, czyli liczbą wpisów, które jej potrzebują |

## Domyślne dane logowania folderu

Folder może pożyczać dane logowania wpisom, które nie mają własnych, osobno dla każdego typu sesji. Wpis utworzony bez sekretów (przez webhook NetBox, import zbiorczy) można wtedy połączyć od chwili, gdy powstanie, bez drugiego przebiegu, by go uzupełnić. Administratorzy ustawiają je w oknie folderu w Połączeniach („Domyślne dane logowania”) albo przez punkty końcowe `/api/addressbook/folders/:scope/:folder/defaults` (zob. [dokumentacja API](api.md)).

### Gdzie są przechowywane

Wartości domyślne są przechowywane w Vault pod `<folder>/.defaults`, obok `.config` folderu:

```
<base_path>/shared/<folder>/.config      access settings
<base_path>/shared/<folder>/.defaults    default credentials, keyed by session type
```

```json
{
  "ssh": { "username": "root", "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n..." },
  "web": { "password": "router-password" }
}
```

Każdy typ może zawierać `username`, `password`, `private_key` i `domain`. Typ bez hasła ani klucza prywatnego niczego nie pożycza (sama nazwa użytkownika nie wystarczy do uwierzytelnienia). Istniejąca polityka Vault dla połączeń obejmuje tę ścieżkę; zmiana polityki nie jest potrzebna. `.defaults` jest nazwą zarezerwowaną, podobnie jak `.config`: nigdy nie jest wyświetlana jako wpis i żaden wpis nie może się tak nazywać.

### Jak są stosowane

W chwili łączenia wpis bez własnego hasła lub klucza prywatnego, nieustawiony na `prompt_credentials` ani `no_password`, przyjmuje wartości domyślne dla swojego typu sesji. Własne `username` i `domain` wpisu mają pierwszeństwo, gdy są ustawione; w przeciwnym razie uzupełniają je wartości domyślne. Wpis z własnym sekretem nigdy nie jest zmieniany, a wpis ustawiony na pytanie nadal pyta. Dzieje się tak na obu ścieżkach łączenia, na stronie Połączenia (`POST .../entries/:entry/connect`) i w linkach szybkiego łączenia (`GET /api/connect?scope=...&folder=...&entry=...`), przez ten sam mechanizm rozwiązywania, więc wpis działający ze strony działa też z linku.

Wpisy objęte wartościami domyślnymi są wyświetlane z `has_credentials: true` i `inherited_credentials: true` oraz mają w Połączeniach znacznik `[folder]`.

Domyślne hasło lub nazwa użytkownika może być zmienną danych logowania, taką jak `$tenant_password`. Wartości domyślne są stosowane przed rozwiązaniem zmiennych, więc każdy użytkownik łączy się z własną wartością z Moich danych logowania. Moje dane logowania wyświetlają te zmienne, a znacznik „wymagane dane logowania” w Połączeniach oznacza je do czasu ustawienia, tak samo jak zmienne w samym wpisie.

### Obejmowanie wpisów korzystających ze zmiennych danych logowania

Wpis, którego dane logowania są zmiennymi (`$acme_username`, `$acme_password`), liczy się jako mający własne, więc zwykłe wartości domyślne nigdy do niego nie docierają: użytkownik, który nie ustawił zmiennych, zostaje o nie poproszony. Folder może, osobno dla każdego typu sesji, zdecydować się na obejmowanie także takich wpisów: należy zaznaczyć **dla $variables** przy tym typie w domyślnych danych logowania folderu (`"cover_variables": true` w API). Wtedy przy łączeniu:

1. Użytkownik, który ustawił wszystkie zmienne używane przez wpis, łączy się jako on sam, tak jak dotąd.
2. Użytkownik, który nie ustawił **żadnej** z nich, łączy się z domyślnymi danymi logowania folderu dla typu wpisu.
3. Użytkownik, który ustawił część, ale nie wszystkie, zostaje poproszony o resztę, tak jak dotąd. Jego nazwa użytkownika nigdy nie jest łączona w parę z hasłem folderu ani odwrotnie.

Wartości domyślne są tymi samymi, które dostałby wpis bez danych logowania w tym folderze, przez to samo dziedziczenie i tę samą granicę `inherit_from_parent`, więc ten mechanizm zastępczy nie może dotrzeć do nikogo, do kogo nie docierały już wartości domyślne. Nie ma zastosowania, gdy:

- wpis jest ustawiony na pytanie o dane logowania;
- wpis używa zmiennej w polu, którego wartości domyślne nie mogą wypełnić (dane logowania RD Gateway lub kontenera);
- wpis ma obok zmiennych własne dosłowne hasło lub klucz;
- wartości domyślne dla jego typu same są zmiennymi albo nie mają hasła ani klucza.

Dosłowna nazwa użytkownika we wpisie pozostaje jego własną, tak jak dla wpisu bez danych logowania. Objęte wpisy są wyświetlane z `variables_fallback: true` i mają w Połączeniach znacznik `[folder]` zamiast „wymagane dane logowania”. Połączenie korzystające z mechanizmu zastępczego jest zapisywane w logu z `credential_source="folder_defaults"`, więc widać, kiedy użyto wspólnego konta.

Pasuje to do układu z folderem dla każdego klienta i wspólnym kontem serwisowym: inżynierowie, którzy mają u danego klienta własne imienne konto, ustawiają zmienne i łączą się jako oni sami, a wszyscy pozostali łączą się kontem serwisowym, z jednego wpisu na host.

### Dziedziczenie i granica `inherit_from_parent`

Podfolder bez własnego `.defaults` używa wartości najbliższego przodka, osobno dla każdego typu sesji: dla każdego typu wygrywa najbliższy folder na ścieżce, a typ, którego mu brakuje, pochodzi z kolejnego folderu wyżej.

Wartości domyślne rodzica docierają do podfolderu tylko wtedy, gdy może go otworzyć dokładnie to samo grono odbiorców co rodzica: `.config` podfolderu ma `inherit_from_parent: true` i nie nadaje własnych `allowed_groups` ani `allowed_users`. Przechodzenie w górę drzewa zatrzymuje się na każdym innym folderze:

- Folder z `inherit_from_parent: false` jest odizolowany pod względem dostępu (zob. [Role i kontrola dostępu](roles-and-access-control.md#inheritance)), więc wartości domyślne rodzica do niego nie spływają.
- Folder, który dziedziczy, ale także nadaje własne grupy lub użytkowników, wpuszcza osoby, których rodzic nie wpuszcza (dostęp jest sumą obu), więc wartości domyślne rodzica również do niego nie spływają. W przeciwnym razie wykonawca zewnętrzny dodany do `corp/partner` przez `allowed_users` mógłby połączyć się kluczem `corp`.

Folder, na którym przechodzenie się zatrzymuje, nadal stosuje własne `.defaults` do swoich wpisów i do podfolderów, które mają to samo grono odbiorców. Folder bez `.config` albo z plikiem zapisanym, zanim flaga istniała, liczy się jako niedziedziczący, dokładnie tak samo jak traktuje go sprawdzanie dostępu.

### Migracja między instancjami Vault

`rustguac vault-migrate` kopiuje `.defaults` każdego folderu razem z jego `.config`, więc podział na potrzeby DR zachowuje wartości domyślne; przebieg próbny wyświetla je jako `[defaults] <folder>`. Usunięcie folderu usuwa razem z nim jego `.defaults`.

### Wpisy webowe: hasło jest widoczne dla użytkownika

We wpisie typu **web** z domyślnym hasłem to hasło jest wpisywane na stronie przez autouzupełnianie logowania, tak samo jak we wpisie webowym z własnym zapisanym hasłem. Użytkownik może je odczytać ze strony (przełącznik pokazywania hasła, narzędzia deweloperskie przeglądarki, formularz, który je powtarza). Domyślne hasło webowe należy traktować jako udostępnione każdemu, kto może łączyć się przez ten folder, i tam, gdzie hasło musi pozostać tajne, preferować dane logowania na poziomie wpisu lub użytkownika (`$variables`). Wartości domyślne SSH, RDP i VNC są przekazywane do guacd i nigdy nie docierają do przeglądarki.
