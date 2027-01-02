---
source_sha256: f17dfd610ac98f2c831c4e43c4875a5880ce1d40e14150086b4b0e4dc890bcd0
---

# Raporty

Strona raportów zawiera analitykę użycia i historię sesji wdrożenia rustguac. Jest dostępna dla użytkowników z rolą **poweruser** lub wyższą.

## Karty podsumowania

U góry strony raportów wyświetlane są cztery wskaźniki zbiorcze:

- **Łącznie sesji** -- łączna liczba wszystkich sesji (w okresie przechowywania)
- **Łącznie godzin** -- skumulowany czas trwania sesji w godzinach
- **Unikalni użytkownicy** -- liczba różnych użytkowników, którzy utworzyli sesje
- **Aktywne teraz** -- sesje, które obecnie trwają

## Historia sesji

Przeszukiwalna, sortowalna tabela wszystkich minionych i bieżących sesji. Każdy wiersz zawiera użytkownika, który utworzył sesję, wpis połączenia i folder (jeśli dotyczy), typ sesji (SSH, RDP, VNC, Web), nazwę hosta, czas rozpoczęcia, czas trwania, stan oraz link do nagrania, jeśli istnieje.

Sesja pozostaje otwarta w historii, dopóki nie wyjdzie jej ostatni uczestnik, łącznie z osobami dołączającymi przez link udostępniania i token shadow, które zostają po wyjściu właściciela, a czas jej trwania liczy się od pierwszego połączenia właściciela do tej chwili. `joiners` w `/api/reports/sessions` (oraz kolumna CSV **Joiners**) podaje, ile razy ktoś dołączył do sesji przez link udostępniania lub token shadow, łącznie z dołączeniami tylko do podglądu. Nagrania tworzone dla tych osób opisuje [Bezpieczeństwo: sesje współdzielone](security.md#shared-sessions).

Tabela obsługuje:

- **Filtr tekstowy** -- wpisanie tekstu w polu filtra zawęża wyniki we wszystkich widocznych kolumnach
- **Sortowanie kolumn** -- kliknięcie nagłówka dowolnej kolumny sortuje rosnąco/malejąco
- **Stronicowanie** -- przeglądanie wyników po 100 naraz

### Eksport CSV

Kliknij przycisk **Eksportuj CSV** obok pola filtra, aby pobrać pełną historię sesji jako plik CSV. Eksport uwzględnia te same filtry, które są dostępne przez API (użytkownik, wpis, typ, zakres dat), i zwraca wszystkie pasujące wiersze (do 100 000).

Kolumny CSV to: Session ID, Type, Hostname, Username, User, Entry, Folder, Started, Ended, Duration (secs), Status, Recording, Joiners.

## Rankingi

Dwa panele obok siebie u dołu strony:

- **Najczęstsze połączenia** -- najczęściej używane połączenia, uszeregowane według liczby sesji, z łączną liczbą godzin
- **Najaktywniejsi użytkownicy** -- najbardziej aktywni użytkownicy, uszeregowani według liczby sesji, z łączną liczbą godzin i czasem ostatniej sesji

## Kontrola dostępu

Wszystkie endpointy raportów wymagają roli **poweruser** (poziom 3) lub wyższej. Użytkownicy z rolą **operator** lub **viewer** otrzymają odpowiedź 403 Forbidden.

## Przechowywanie historii sesji

Historia sesji jest przechowywana przez konfigurowalną liczbę dni. Stare wpisy są automatycznie usuwane raz na godzinę. Ustawia się to w pliku `config.toml`:

```toml
session_history_retention_days = 90   # domyślnie: 90, 0 oznacza przechowywanie bezterminowe
```

## Endpointy API

Wszystkie endpointy wymagają uwierzytelnienia (klucz API, token użytkownika lub plik cookie sesji OIDC) z rolą poweruser lub wyższą.

| Metoda | Ścieżka | Opis |
|--------|------|-------------|
| `GET` | `/api/reports/summary` | Statystyki zbiorcze (łącznie sesji, godzin, unikalni użytkownicy, aktywne teraz) |
| `GET` | `/api/reports/sessions` | Stronicowana historia sesji z filtrami |
| `GET` | `/api/reports/sessions/csv` | Eksport historii sesji jako plik CSV do pobrania |
| `GET` | `/api/reports/top-connections` | Ranking najczęściej używanych połączeń |
| `GET` | `/api/reports/top-users` | Ranking najaktywniejszych użytkowników |

### Parametry zapytania dla endpointów sesji

| Parametr | Opis |
|-----------|-------------|
| `user` | Filtr według nazwy użytkownika (dopasowanie częściowe) |
| `entry` | Filtr według nazwy wpisu połączenia (dopasowanie częściowe) |
| `type` | Filtr według typu sesji: `ssh`, `rdp`, `vnc`, `web` |
| `from` | Filtr daty początkowej: cały dzień (`2025-01-01`) lub chwila (`2025-01-01T00:00:00Z`) |
| `to` | Filtr daty końcowej, te same formaty. Sama data obejmuje cały ten dzień |
| `tz_offset` | Liczba minut, które należy dodać do czasu lokalnego, aby otrzymać UTC (`Date.getTimezoneOffset()` w JavaScript). Sprawia, że `from`/`to` bez strefy oznacza dzień lokalny; brak parametru oznacza UTC |
| `limit` | Rozmiar strony (domyślnie 100, maks. 1000; ignorowany przy eksporcie CSV) |
| `offset` | Przesunięcie strony (domyślnie 0; ignorowane przy eksporcie CSV) |

### Przykład: eksport sesji SSH z ostatniego miesiąca

```bash
curl -H "Authorization: Bearer YOUR_API_KEY" \
  "https://console.example.com/api/reports/sessions/csv?type=ssh&from=2025-02-01&to=2025-02-28" \
  -o ssh-sessions.csv
```

Obie granice są włączne, więc `to=2025-02-28` obejmuje cały 28. dzień miesiąca.

### Strefy czasowe

Historia sesji jest przechowywana w UTC. Strona raportów wyświetla ją w czasie
lokalnym przeglądarki, a eksport CSV zapisuje czas w formacie RFC 3339 z jawnym `Z`, aby
arkusz kalkulacyjny nie pomylił go z czasem lokalnym.

Filtry dat są domyślnie odczytywane jako UTC, czego oczekuje skrypt. Przekazanie
`tz_offset` sprawia, że wartości bez strefy są odczytywane jako dni *lokalne*, zgodnie z
czasami pokazywanymi na stronie. Wywołujący w strefie UTC+10, który chce danych z 4. dnia, wysyła
`from=2026-09-04&to=2026-09-04&tz_offset=-600`, co wybiera zakres od
`2026-09-03 14:00:00` do `2026-09-04 13:59:59` UTC. Wartości z własną
strefą (`...Z` lub `...+10:00`) są przeliczane z niej i ignorują `tz_offset`.

Nieczytelna wartość `from`/`to` daje teraz błąd `400` zamiast filtra, który po cichu
dopasowywał niewłaściwe wiersze.
