---
source_sha256: 971f54749f0b45307a7ebd5e07282c0600072408ca1a0bb1820b4fc9103ca396
---

# Integracje

## OIDC Single Sign-On

rustguac obsługuje OpenID Connect do uwierzytelniania użytkowników. Działa z każdym dostawcą OIDC: Authentik, Keycloak, Okta, Azure AD, Google itd.

### Konfiguracja

1. **Zarejestrować aplikację** u swojego dostawcy OIDC
2. Ustawić adres przekierowania (redirect URI) na `https://your-host/auth/callback`
3. Zanotować identyfikator klienta (client ID) i sekret klienta (client secret)
4. Dodać sekcję `[oidc]` do konfiguracji:

```toml
[oidc]
issuer_url = "https://authentik.example.com/application/o/rustguac/"
client_id = "your-client-id"
client_secret = "your-client-secret"
redirect_uri = "https://your-host/auth/callback"
default_role = "operator"
groups_claim = "groups"
extra_scopes = ["groups"]
```

### Sekret klienta

`client_secret` można podać w zmiennej środowiskowej `OIDC_CLIENT_SECRET`, która ma pierwszeństwo przed plikiem konfiguracyjnym. Jest to zalecane w środowisku produkcyjnym:

```bash
# Dla systemd
echo 'OIDC_CLIENT_SECRET=your-secret' >> /opt/rustguac/env
chmod 600 /opt/rustguac/env
```

### Grupy OIDC

rustguac odczytuje przynależność do grup z tokena ID OIDC. Nazwę oświadczenia (claim) można skonfigurować (domyślnie: `groups`). Grupy są używane do:

- **Automatycznego przypisywania ról** przez mapowania grup na role (zob. [Role i kontrola dostępu](roles-and-access-control.md))
- **Dostępu do folderów połączeń**: foldery można ograniczyć do określonych grup OIDC

Jeśli dostawca wymaga dodatkowych zakresów (scopes), aby grupy znalazły się w tokenie, należy dodać je do `extra_scopes`:

```toml
extra_scopes = ["groups"]
```

### Przebieg logowania

1. Użytkownik klika „Zaloguj się przez SSO” w interfejsie webowym albo jest przekierowywany automatycznie,
   gdy ustawiono `[oidc] auto_login = true`
2. Następuje przekierowanie do dostawcy OIDC z wyzwaniem PKCE
3. Po uwierzytelnieniu dostawca przekierowuje do `/auth/callback`
4. rustguac weryfikuje token (PKCE + nonce), odczytuje dane użytkownika i grupy
5. Użytkownik jest tworzony lub aktualizowany w bazie danych
6. Oceniane są mapowania grup na role (wygrywa najwyższa pasująca rola)
7. Ustawiane jest ciasteczko sesji, a użytkownik zostaje przekierowany do aplikacji

Ustawienie `auto_login = true` w sekcji `[oidc]` uruchamia ten przebieg, gdy tylko
nieuwierzytelniony odwiedzający otworzy stronę logowania. Przekierowanie czeka, aż
dostawca będzie dostępny, zachowuje ręczny przycisk SSO jako rozwiązanie awaryjne i
nie ponawia się automatycznie po błędzie w wywołaniu zwrotnym. Aby pominąć automatyczne SSO
i użyć klucza API, należy otworzyć `/login` i rozwinąć **Zaloguj się kluczem API**.

### Wylogowanie

`GET /auth/logout` usuwa ciasteczko sesji, usuwa sesję uwierzytelniania z bazy danych i przekierowuje do `/login`. Ta strona nie uruchamia automatycznego logowania OIDC, więc po wylogowaniu użytkownicy mogą wybrać uwierzytelnianie kluczem API.

### Konfiguracja Authentik

[Authentik](https://goauthentik.io/) to zalecany dostawca tożsamości open source, który dobrze współpracuje z rustguac.

**1. Utworzyć mapowanie zakresu `groups`** w Authentik (pominąć, jeśli instancja już je ma):

Authentik domyślnie nie zawiera mapowania zakresu `groups`, więc zakresu `groups` nie można wybrać w dostawcy, dopóki takie mapowanie nie istnieje.

- Przejść do **Customisation > Property Mappings > Create**
- Type: **Scope Mapping** (w grupie OAuth2/OpenID)
- Name: `rustguac groups`
- Scope name: `groups`
- Description (opcjonalnie): `Group memberships for rustguac`
- Expression:

  ```python
  return {
      "groups": [group.name for group in request.user.ak_groups.all()],
  }
  ```

Tworzy to w tokenie ID oświadczenie `groups` zawierające nazwy grup użytkownika w Authentik. rustguac używa go do mapowania grup na role (krok 7).

**2. Utworzyć mapowanie zakresu `email`, które oznacza adres e-mail jako zweryfikowany:**

Domyślne mapowanie `email` w Authentik wysyła `"email_verified": False` dla każdego użytkownika, a rustguac odrzuca logowanie, którego adres e-mail dostawca uznaje za niezweryfikowany (zob. [Jak logowanie jest dopasowywane do użytkownika](roles-and-access-control.md#how-a-login-is-matched-to-a-user)). Bez tego kroku każde logowanie kończy się błędem „Your identity provider says your email address is not verified”.

- Przejść do **Customisation > Property Mappings > Create**
- Type: **Scope Mapping** (w grupie OAuth2/OpenID)
- Name: `rustguac email (verified)`
- Scope name: `email`
- Expression:

  ```python
  return {
      "email": request.user.email,
      "email_verified": True,
  }
  ```

Informuje to rustguac, że adresowi można ufać, więc należy go używać tylko wtedy, gdy użytkownicy nie mogą sami zmieniać swojego adresu e-mail w Authentik. Należy sprawdzić, czy opcja **System > Settings > Allow users to change email** jest wyłączona albo czy adres e-mail każdego konta ustawia administrator lub zaufane źródło, takie jak katalog użytkowników.

Jeśli nie można zmienić mapowania, ustawienie `allow_unverified_email = true` w sekcji `[oidc]` konfiguracji rustguac sprawia, że takie logowania są akceptowane, z tym samym zastrzeżeniem.

**3. Utworzyć dostawcę** w Authentik:

- Przejść do **Applications > Providers > Create**
- Wybrać **OAuth2/OpenID Connect**
- Name: `rustguac`
- Authorization flow: wybrać domyślny przepływ autoryzacji (np. `default-provider-authorization-implicit-consent`)
- Client type: **Confidential**
- Redirect URIs: `https://your-rustguac-host/auth/callback`
- W sekcji **Advanced protocol settings**:
  - Scopes: wybrać `openid` i `profile`, **mapowanie `rustguac email (verified)` z kroku 2 zamiast domyślnego `email`** oraz mapowanie `rustguac groups` z kroku 1

**4. Utworzyć aplikację:**

- Przejść do **Applications > Applications > Create**
- Name: `rustguac`
- Slug: `rustguac`
- Provider: wybrać właśnie utworzonego dostawcę
- Launch URL: `https://your-rustguac-host/`

**5. Zanotować dane dostawcy:**

- Wrócić do dostawcy i zanotować **Client ID** oraz **Client Secret**
- **OpenID Configuration Issuer** będzie miał postać: `https://authentik.example.com/application/o/rustguac/`

**6. Skonfigurować rustguac:**

```toml
[oidc]
issuer_url = "https://authentik.example.com/application/o/rustguac/"
client_id = "your-client-id"
redirect_uri = "https://your-rustguac-host/auth/callback"
default_role = "operator"
groups_claim = "groups"
extra_scopes = ["groups"]
```

```bash
echo 'OIDC_CLIENT_SECRET=your-client-secret' >> /opt/rustguac/env
chmod 600 /opt/rustguac/env
sudo systemctl restart rustguac
```

**7. (Opcjonalnie) Skonfigurować mapowania grup na role:**

Utworzyć grupy w Authentik (np. `rustguac-admins`, `rustguac-operators`) i przypisać do nich użytkowników. Następnie skonfigurować mapowania grup na role na stronie Administracja w rustguac, aby przynależność do grupy automatycznie przypisywała role przy logowaniu. Szczegóły w [Role i kontrola dostępu](roles-and-access-control.md).

### Konfiguracja Microsoft Entra ID (Azure AD)

Entra ID współpracuje z rustguac przez OIDC, ale sposób, w jaki udostępnia
przynależność do grup, różni się od Authentik / Keycloak / JumpCloud i często
sprawia problemy.

**Kluczowa różnica:** Entra ID **nie** ma zakresu OAuth `groups`.
Grupy są zwracane jako **oświadczenie** (claim) w tokenie ID, konfigurowane dla każdej
rejestracji aplikacji osobno. Jeśli skopiuje się `extra_scopes = ["groups"]` z powyższej konfiguracji
Authentik do konfiguracji Entra, logowanie zakończy się błędem:

```
AADSTS650053: The application asked for scope 'groups' that doesn't exist on the resource '00000003-0000-0000-c000-000000000000'
```

**1. Zarejestrować aplikację** w portalu Entra:

- Przejść do **Microsoft Entra ID > App registrations > New registration**
- Name: `rustguac` (lub dowolna inna nazwa)
- Supported account types: **Single tenant** (lub to, co pasuje do danego
  wdrożenia)
- Redirect URI: typ **Web**, wartość `https://your-rustguac-host/auth/callback`
- Zanotować **Application (client) ID** oraz **Directory (tenant) ID**

**2. Utworzyć sekret klienta:**

- W nowej rejestracji aplikacji przejść do **Certificates & secrets > Client
  secrets > New client secret**
- Zanotować **Value** (jest wyświetlana tylko raz)

**3. Dodać oświadczenie groups do tokena ID:**

Ten krok zastępuje zakres `groups` z Authentik.

- W rejestracji aplikacji przejść do **Token configuration > Add groups claim**
- Zaznaczyć **ID token**
- Wybrać zestaw grup do wysyłania:
  - **Security groups** tylko dla grup zabezpieczeń (najczęstszy wybór)
  - **All groups (includes distribution lists and directory roles)**, jeśli
    potrzebne są także listy dystrybucyjne
- W podsekcji **Group ID**: pozostawić ustawienie domyślne, aby wysyłać
  **identyfikatory obiektów** grup (zalecane; nie zmieniają się przy zmianie nazwy), albo rozwinąć
  ustawienia opcjonalne i wybrać **sAMAccountName**, jeśli preferowane są nazwy
  grup. W przypadku nazw mapowania grup na role konfigurowane na
  stronie Administracja w rustguac muszą odwoływać się do tych nazw.
- Zapisać

**4. Skonfigurować rustguac:**

```toml
[oidc]
issuer_url = "https://login.microsoftonline.com/{tenant-id}/v2.0"
client_id = "{application-client-id}"
redirect_uri = "https://your-rustguac-host/auth/callback"
default_role = "operator"
groups_claim = "groups"
# NIE ustawiać extra_scopes = ["groups"] dla Entra. Grupy pochodzą z
# oświadczenia skonfigurowanego w kroku 3, a nie z żądania zakresu. extra_scopes
# pozostawić nieustawione (lub puste []), chyba że potrzebne są inne zakresy Entra.
```

```bash
echo 'OIDC_CLIENT_SECRET={your-client-secret}' >> /opt/rustguac/env
chmod 600 /opt/rustguac/env
sudo systemctl restart rustguac
```

`{tenant-id}` należy zastąpić identyfikatorem Directory (tenant) ID z kroku 1. Wymagany
jest adres wystawcy `{tenant-id}/v2.0` (punkt końcowy v1 nie zwraca
oświadczeń, których oczekuje rustguac).

**5. (Opcjonalnie) Mapowania grup na role:**

Po pierwszym udanym logowaniu grupy, do których należy użytkownik, pojawiają się na
liście **widzianych grup** na stronie Administracja w rustguac. Stamtąd można mapować
identyfikatory obiektów grup (lub nazwy, jeśli w kroku 3 wybrano sAMAccountName) na
role rustguac. Zob. [Role i kontrola dostępu](roles-and-access-control.md).

### Rozwiązywanie problemów

- **`AADSTS650053: scope 'groups' doesn't exist`**: konfiguracja zawiera
  `extra_scopes = ["groups"]`. Należy to usunąć. Grupy Entra
  przychodzą przez oświadczenie skonfigurowane w kroku 3 powyżej, a nie przez zakres.
- **Brak grup w tokenie po zalogowaniu**: należy sprawdzić, czy krok 3 został zapisany
  we właściwej rejestracji aplikacji i czy używany jest
  adres wystawcy `v2.0`.
- **Grupy pojawiają się jako identyfikatory obiektów, a nie nazwy**: tak jest domyślnie. Można
  używać identyfikatorów obiektów w mapowaniach grup na role (stabilne, zalecane)
  albo przełączyć oświadczenie na wysyłanie `sAMAccountName` w kroku 3 i używać nazw.
- **`ID token verification failed` z `Signature verification failed`
  w logu**: wiersz logu podaje, czy identyfikator klucza tokena
  (`token_kid`) znajduje się wśród kluczy opublikowanych przez dostawcę. Jeśli nie,
  zwykłą przyczyną jest aplikacja utworzona w **Enterprise applications**
  zamiast w **App registrations**: Entra podpisuje wtedy tokeny kluczem
  specyficznym dla aplikacji, którego nie zawiera standardowy zestaw kluczy. Należy utworzyć
  aplikację jak w kroku 1. Ponowne uruchomienie wyklucza też rotację kluczy od czasu
  startu rustguac.
- **Logowanie się udaje, ale `default_role` nie jest stosowana**: domyślnie
  jest stosowana tylko przy tworzeniu konta; istniejący użytkownicy zachowują zapisaną rolę,
  chyba że pasuje mapowanie grupy. Ustawienie `sync_role_on_login = true` uzgadnia
  także istniejących użytkowników. Zob. [Role zarządzane przez SSO](roles-and-access-control.md#sso-managed-roles).

### Wychodzący serwer proxy HTTP (egress)

Jeśli rustguac musi łączyć się z dostawcą tożsamości przez wychodzący serwer proxy HTTP (na przykład Squid), nie jest potrzebna żadna zmiana kodu ani opcja konfiguracyjna. Klient OIDC respektuje standardowe zmienne środowiskowe proxy, więc wystarczy ustawić je w środowisku usługi i ją ponownie uruchomić.

```bash
# Dla systemd (ten sam plik env co dla sekretu klienta powyżej)
cat >> /opt/rustguac/env <<'EOF'
HTTPS_PROXY=http://squid.example.internal:3128
HTTP_PROXY=http://squid.example.internal:3128
NO_PROXY=127.0.0.1,localhost,.internal
EOF
systemctl restart rustguac
```

Schemat adresu proxy to `http://` (to jest połączenie ze Squidem), mimo że wystawca OIDC używa `https`. rustguac łączy się z wystawcą `https` przez proxy za pomocą tunelu HTTP `CONNECT`, na który Squid domyślnie zezwala. Zmienne są odczytywane jednorazowo, gdy rustguac tworzy swojego klienta HTTP przy starcie, więc po ich zmianie wymagane jest ponowne uruchomienie.

Na dwie rzeczy należy uważać:

- **Ruch wychodzący do Vault/OpenBao używa tych samych zmiennych.** Klient Vault w rustguac współdzieli konfigurację proxy, więc ustawiona dla całej usługi zmienna `HTTPS_PROXY` kieruje przez Squid również ruch do Vault. Jeśli Vault jest wewnętrzny, należy dodać jego host do `NO_PROXY` (jak `.internal` powyżej). Połączenia z guacd to lokalny TCP i nigdy nie przechodzą przez proxy.
- **Przechwytywanie TLS (SSL bump).** Jeśli Squid ponownie podpisuje TLS, rustguac musi ufać CA Squida. Należy dodać je do systemowego magazynu zaufanych certyfikatów (`update-ca-certificates`) albo wskazać je bezpośrednio w rustguac:

  ```toml
  [oidc]
  ca_cert = "/etc/rustguac/squid-ca.pem"
  ```

  Nie należy używać `tls_skip_verify = true` do obejścia bumpa: całkowicie wyłącza to weryfikację certyfikatów i naraża `client_secret` oraz tokeny na atak man-in-the-middle. Jeśli Squid jest zwykłym tunelem `CONNECT` bez bumpa, certyfikat dostawcy przechodzi bez zmian od końca do końca i nic więcej nie jest potrzebne.

---

## Połączenia w Vault / OpenBao

Funkcja połączeń przechowuje wpisy połączeń w KV v2 w [HashiCorp Vault](https://www.vaultproject.io/) lub [OpenBao](https://openbao.org/). Dane logowania są odczytywane po stronie serwera i nigdy nie trafiają do przeglądarki. **Funkcja połączeń wymaga Vault albo OpenBao** (wpisy, foldery, strona Połączenia); bez nich rustguac oferuje wyłącznie połączenia ad hoc, przez **Połącz z hostem** (obok pola wyszukiwania na każdej stronie).

### Skrypt szybkiego startu

Przy świeżej instalacji na jednym hoście `contrib/vault-quickstart.sh` automatyzuje opisane niżej kroki ręczne. Sam wykrywa CLI `vault` lub `bao` i obsługuje trzy tryby:

| Tryb | Co robi | Zastosowanie |
|------|-------------|------------|
| (domyślny) | Konfiguruje istniejący Vault przy użyciu `$VAULT_ADDR` i `$VAULT_TOKEN` | Już wdrożony Vault |
| `--dev`   | Uruchamia serwer w trybie deweloperskim w pamięci i go konfiguruje | Prezentacje, jednorazowe środowiska deweloperskie |
| `--local` | Instaluje Vault lub OpenBao jako usługę systemd z magazynem plikowym i automatycznym odpieczętowaniem z klucza na dysku | Wdrożenia rustguac na jednym hoście |

```bash
# Inicjalizacja istniejącego Vault:
export VAULT_ADDR=https://vault.example.com:8200
export VAULT_TOKEN=hvs.xxxxxxxx
./contrib/vault-quickstart.sh

# Lokalna instalacja Vault z automatycznym odpieczętowaniem (po `apt install vault`):
sudo ./contrib/vault-quickstart.sh --local

# To samo z OpenBao:
sudo ./contrib/vault-quickstart.sh --cli bao --local
```

Skrypt **nie** instaluje samego pliku binarnego Vault ani OpenBao: najpierw należy zainstalować jeden z nich z pakietów dystrybucji lub pakietów producenta. Po zakończeniu skrypt wypisuje blok `[vault]` do wklejenia w `config.toml` oraz wiersz `VAULT_SECRET_ID` do pliku env usługi systemd.

> **Zastrzeżenie bezpieczeństwa dla `--local`:** klucz odpieczętowania jest przechowywany na dysku w `/etc/vault.d/unseal-key` (lub `/etc/openbao/unseal-key`) z trybem 0400 root:root, a obok zapisywany jest plik `SECURITY.txt`. Każdy, kto ma uprawnienia roota lub prawo odczytu tego pliku, przejmuje magazyn sekretów. Taki kompromis jest akceptowalny na jednohostowych maszynach rustguac (gdzie przejęcie roota i tak oznacza całkowite przejęcie), ale nie do przyjęcia we wdrożeniach o wyższej stawce. W prawdziwym środowisku produkcyjnym należy użyć automatycznego odpieczętowania przez chmurowy KMS: [Vault](https://developer.hashicorp.com/vault/docs/configuration/seal) | [OpenBao](https://openbao.org/docs/configuration/seal/).

### Konfiguracja Vault

Poniższe kroki ręczne odpowiadają temu, co automatyzuje `vault-quickstart.sh`. Warto z nich skorzystać, aby zrozumieć poszczególne elementy lub gdy trzeba odejść od ustawień domyślnych (ścieżka montowania, nazwa polityki, TTL AppRole).

**1. Włączyć KV v2** (pominąć, jeśli już włączone):

```bash
vault secrets enable -path=secret kv-v2
```

**2. Utworzyć politykę** dla rustguac:

```bash
vault policy write rustguac - <<'EOF'
# Connections entries: create, read, update, soft-delete
path "secret/data/rustguac/*" {
  capabilities = ["create", "read", "update", "delete"]
}

# Folder/entry listing and permanent deletion
# - "list" + "read": browse the connections
# - "delete": permanently remove entries and folders
#   (KV v2 permanent deletes go through the metadata/ path, not data/)
path "secret/metadata/rustguac/*" {
  capabilities = ["list", "read", "delete"]
}
EOF
```

> **Uwaga:** Wymagane są obie ścieżki polityki. Częstym błędem jest pominięcie `delete` w ścieżce metadata, co powoduje błędy „vault access denied” przy usuwaniu wpisów lub folderów. Szczegóły podziału na ścieżki `data/` i `metadata/` w [dokumentacji API Vault KV v2](https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2).

**3. Włączyć uwierzytelnianie AppRole** i utworzyć rolę:

```bash
vault auth enable approle

vault write auth/approle/role/rustguac \
    token_policies="rustguac" \
    token_ttl=1h \
    token_max_ttl=4h \
    secret_id_ttl=0

# Pobrać role_id (do wpisania w config.toml)
vault read auth/approle/role/rustguac/role-id

# Wygenerować secret_id (do ustawienia jako zmienna środowiskowa VAULT_SECRET_ID)
vault write -f auth/approle/role/rustguac/secret-id
```

**4. Skonfigurować rustguac:**

```toml
[vault]
addr = "https://vault.example.com:8200"
role_id = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
# mount = "secret"          # KV v2 mount (default)
# base_path = "rustguac"    # base path (default)
# namespace = "my-ns"       # Vault Enterprise / OpenBao
# instance_name = "prod-1"  # instance-scoped entries
```

Ustawić identyfikator sekretu:

```bash
echo 'VAULT_SECRET_ID=<secret_id>' > /opt/rustguac/env
chmod 600 /opt/rustguac/env
```

### mTLS (uwierzytelnianie certyfikatem klienta)

Jeśli serwer Vault lub OpenBao wymaga wzajemnego TLS (certyfikatów klienta), należy dodać ścieżki certyfikatów do sekcji `[vault]`:

```toml
[vault]
addr = "https://openbao.example.com:8200"
role_id = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
ca_cert = "/opt/rustguac/certs/vault-ca.pem"
client_cert = "/opt/rustguac/certs/vault-client.pem"
client_key = "/opt/rustguac/certs/vault-client-key.pem"
```

| Pole | Opis |
|-------|-------------|
| `ca_cert` | Własny certyfikat CA (PEM) do weryfikacji serwera Vault. Używać, gdy Vault korzysta z prywatnego lub samopodpisanego CA. |
| `client_cert` | Certyfikat klienta (PEM) przedstawiany serwerowi Vault w ramach mTLS. |
| `client_key` | Klucz prywatny klienta (PEM). Wymagany, gdy ustawiono `client_cert`. |

Należy zadbać, aby pliki certyfikatów były czytelne dla użytkownika systemowego `rustguac` i miały restrykcyjne uprawnienia:

```bash
mkdir -p /opt/rustguac/certs
cp ca.pem client.pem client-key.pem /opt/rustguac/certs/
chown rustguac:rustguac /opt/rustguac/certs/*
chmod 600 /opt/rustguac/certs/client-key.pem
chmod 644 /opt/rustguac/certs/ca.pem /opt/rustguac/certs/client.pem
```

### Struktura ścieżek KV v2

| Ścieżka | Opis |
|------|-------------|
| `rustguac/shared/<folder>/.config` | Metadane folderu: `{"allowed_groups":[...], "description":"..."}` |
| `rustguac/shared/<folder>/<entry>` | Wpis połączenia (współdzielony przez wszystkie instancje) |
| `rustguac/instance/<name>/<folder>/<entry>` | Wpis specyficzny dla instancji (wymaga `instance_name`) |

### Uwierzytelnianie JWT obciążenia (workload)

Vault i OpenBao potrafią weryfikować tokeny JWT obciążeń, w tym rzutowane (projected)
tokeny kont usług Kubernetes. Uwierzytelnia to serwer rustguac wobec magazynu
sekretów; nie zastępuje uwierzytelniania OIDC użytkowników przeglądarki.

Należy skonfigurować montowanie uwierzytelniania JWT z wystawcą obciążenia oraz rolę powiązaną z
konkretnym kontem usługi i dedykowanym odbiorcą (audience). Na przykład z istniejącą
polityką KV `rustguac`:

```sh
vault auth enable -path=workload-jwt jwt
vault write auth/workload-jwt/config \
  oidc_discovery_url="https://issuer.example.com" \
  bound_issuer="https://issuer.example.com"
vault write auth/workload-jwt/role/rustguac \
  role_type=jwt user_claim=sub \
  bound_subject="system:serviceaccount:remote-access:rustguac" \
  bound_audiences=vault token_policies=rustguac \
  token_ttl=5m token_max_ttl=5m token_explicit_max_ttl=5m
```

Należy użyć rzeczywistego adresu wystawcy klastra. Jego punkty końcowe OIDC discovery i kluczy podpisujących
muszą być osiągalne z magazynu sekretów. Nie wymaga to poświadczenia
TokenReview. Weryfikacja JWT nie sprawdza jednak unieważnień w Kubernetes:
tokeny JWT usuniętych podów lub kont usług pozostają ważne do wygaśnięcia, a
już wydane sesje Vault/OpenBao mają własny czas życia. Oba czasy należy utrzymywać krótkie.

Zamontować rzutowany token w kontenerze rustguac (odpowiedni fragment specyfikacji poda):

```yaml
spec:
  serviceAccountName: rustguac
  automountServiceAccountToken: false
  containers:
    - name: rustguac
      # obraz i pozostałe ustawienia pominięto
      volumeMounts:
        - name: vault-identity
          mountPath: /var/run/secrets/vault
          readOnly: true
  volumes:
    - name: vault-identity
      projected:
        sources:
          - serviceAccountToken:
              path: token
              audience: vault
              expirationSeconds: 600
```

Skonfigurować rustguac bez `role_id` i `VAULT_SECRET_ID`:

```toml
[vault]
addr = "https://vault.example.com:8200"
mount = "secret"
base_path = "rustguac"

[vault.jwt_auth]
mount = "workload-jwt"
role = "rustguac"
path = "/var/run/secrets/vault/token"
```

W trybie JWT plik jest odczytywany ponownie przy logowaniu i ponownym uwierzytelnianiu, także po odpowiedzi 403.
Brakujący, pusty lub odrzucony JWT nie powoduje przejścia na AppRole. Dla dodatkowych backendów
należy użyć tego samego zagnieżdżonego bloku w `vault_shared` lub `vault_local`.

#### Inne źródła tożsamości

Ten sam blok `[vault.jwt_auth]` działa z każdym wystawcą, którego Vault lub OpenBao potrafi zweryfikować.
Montowanie uwierzytelniania należy skierować na adres discovery lub klucze tego wystawcy, powiązać rolę z
tożsamością obciążenia i przekazać rustguac token przez `path` lub `token_command`.

**Nomad.** Uruchomić rustguac jako zadanie Nomad z tożsamością obciążenia zapisywaną do pliku
i zaufać JWKS Nomada (`https://<nomad>/.well-known/jwks.json`) w montowaniu uwierzytelniania.
Nomad odnawia token mniej więcej w połowie jego TTL.

```hcl
identity {
  name     = "vault_default"
  aud      = ["vault"]
  ttl      = "1h"
  file     = true
  filepath = "secrets/vault.jwt"
}
```

`filepath` jest względna wobec katalogu roboczego zadania; rustguac należy podać ścieżkę
widzianą przez zadanie (przy sterownikach `docker` i `exec` katalog secrets
to `/secrets`):

```toml
[vault.jwt_auth]
mount = "nomad-jwt"
role = "rustguac"
path = "/secrets/vault.jwt"
```

**SPIRE.** Na maszynie z agentem SPIRE `spiffe-helper` przechowuje JWT-SVID
dla danego odbiorcy w pliku i odświeża go przed wygaśnięciem. W montowaniu uwierzytelniania należy zaufać
dostawcy OIDC discovery serwera SPIRE i powiązać rolę z
identyfikatorem SPIFFE ID rustguac.

```
# spiffe-helper helper.conf
agent_address = "/run/spire/agent/public/api.sock"
daemon_mode = true
jwt_svids = [{ jwt_audience = "vault", jwt_svid_file_name = "/run/rustguac/vault.jwt" }]
jwt_svid_file_mode = 0600
```

```toml
[vault.jwt_auth]
mount = "spire-jwt"
role = "rustguac"
path = "/run/rustguac/vault.jwt"
```

SPIRE potrafi zidentyfikować maszynę bez żadnego przechowywanego sekretu, na przykład za pomocą TPM
(atestacja węzła `tpm_devid`), co obejmuje również maszyny wirtualne Proxmox z wirtualnym TPM.
Pracujemy nad udokumentowaną konfiguracją z vTPM w Proxmox.

**Maszyny wirtualne w chmurze.** Tam, gdzie platforma na żądanie przekazuje maszynie wirtualnej podpisany token tożsamości
(Azure managed identity, serwer metadanych GCP), może go pobrać prosty skrypt.
Musi wypisać token i nic poza nim:

```toml
[vault.jwt_auth]
mount = "azure-jwt"
role = "rustguac"
token_command = ["/opt/rustguac/bin/fetch-vault-jwt"]
```

**Co logowanie JWT eliminuje, a czego nie.** Usuwa długotrwały identyfikator sekretu AppRole
z hosta rustguac tylko wtedy, gdy za obciążenie poręcza sama platforma
(Kubernetes, Nomad, atestacja SPIRE, dostawca chmury). Pobieranie JWT
od dostawcy tożsamości przy użyciu sekretu klienta jedynie przenosi sekret w inne miejsce.

### Tokeny zarządzane zewnętrznie (Vault/OpenBao Agent)

`token_file` należy użyć, gdy inny proces już uwierzytelnia się w Vault lub OpenBao
i utrzymuje plik z tokenem. Wtyczki uwierzytelniania i poświadczenia startowe
pozostają wtedy poza rustguac. Plik zawiera **już wydany token Vault/OpenBao**,
a nie JWT do wymiany przez `jwt_auth`.

```toml
[vault]
addr = "https://vault.example.com:8200"
mount = "secret"
base_path = "rustguac"
ca_cert = "/run/pki/ca.pem"
token_file = "/run/vault-agent/token"
```

Należy pominąć `role_id` i `jwt_auth`; połączenie któregokolwiek z nich z `token_file` jest odrzucane.
Przy połączeniu rustguac weryfikuje bieżący token przez `GET /v1/auth/token/lookup-self`.
Polityka tokena musi zezwalać na to wywołanie (zwykle zawiera je polityka domyślna).
Nieprawidłowy token pozostawia backend rozłączony, a istniejąca pętla ponownego łączenia
próbuje dalej, dzięki czemu token zastępczy od agenta przywraca dostęp. W systemach Unix przy starcie
pojawia się też ostrzeżenie, jeśli plik docelowy (sink) jest czytelny dla grupy lub wszystkich.
`VAULT_SECRET_ID` nie jest potrzebny. Ta sama opcja działa niezależnie w
`[vault_shared]` i `[vault_local]`, na przykład gdy każdy backend ma własnego
agenta, token i politykę najmniejszych uprawnień:

```toml
[vault_shared]
addr = "https://shared-vault.example.com:8200"
token_file = "/run/shared-agent/token"

[vault_local]
addr = "https://local-vault.example.com:8200"
token_file = "/run/local-agent/token"
```

**Przykład: maszyna wirtualna z automatycznym uwierzytelnianiem certyfikatem.** Uruchomić Vault Agent lub OpenBao
Agent jako nadzorowaną usługę hosta. Rolę uwierzytelniania certyfikatem dla serwera
i odpowiednią politykę KV należy przygotować osobno. Minimalna konfiguracja agenta:

```hcl
vault {
  address = "https://vault.example.com:8200"
  ca_cert = "/run/pki/ca.pem"
}

auto_auth {
  method "cert" {
    mount_path = "auth/cert"
    config = {
      name        = "rustguac"
      ca_cert     = "/run/pki/ca.pem"
      client_cert = "/run/agent-pki/client.pem"
      client_key  = "/run/agent-pki/client-key.pem"
      reload      = true
    }
  }
  sink "file" {
    config = {
      path = "/run/vault-agent/token"
      mode = 0600
    }
  }
}
```

Agent odpowiada za logowanie, odnawianie i ponowne uwierzytelnianie; rustguac potrzebuje pliku docelowego (sink), a nie
klucza prywatnego agenta. `reload` ponownie wczytuje parę certyfikatów przy próbach
uwierzytelnienia; wystawianie i odnawianie certyfikatów pozostaje zadaniem zewnętrznym. Opcje zależne od wersji
opisuje dokumentacja automatycznego uwierzytelniania certyfikatem dla [Vault](https://developer.hashicorp.com/vault/docs/agent-and-proxy/autoauth/methods/cert)
i [OpenBao](https://openbao.org/docs/agent-and-proxy/autoauth/methods/cert/).
Inne metody auto-auth agenta działają równie dobrze: rustguac korzysta jedynie z ich pliku docelowego.

**Przykład: Docker Compose lub inne środowisko kontenerowe.** Uruchomić agenta obok
rustguac i współdzielić chroniony katalog z tokenem: do odczytu i zapisu dla agenta,
tylko do odczytu dla rustguac. Montować **katalog**, a nie pojedynczy plik tokena,
aby atomowa podmiana pozostała widoczna. Uzgodnić UID/GID i uprawnienia plików tak,
aby rustguac mógł czytać plik docelowy bez udostępniania go wszystkim. Poświadczenia startowe agenta
trzymać w osobnym montowaniu, niedostępnym dla rustguac. Powyższy TOML
pozostaje bez zmian; rustguac nie zawiera żadnego procesu agenta.

**Przykład: istniejący menedżer poświadczeń.** Każdy zaufany proces może utrzymywać
ten sam plik tekstowy z tokenem. Należy zapisać plik tymczasowy z ograniczonymi uprawnieniami w tym samym
katalogu, a następnie zmienić jego nazwę na nazwę pliku docelowego, aby uniknąć częściowych odczytów. Należy dostarczyć
token rozpakowany, a nie kopertę response-wrapping ani obiekt JSON.

Zachowanie w czasie działania i granice bezpieczeństwa:

- Plik jest otwierany ponownie przy każdym żądaniu do Vault, więc podmiana nie wymaga ponownego uruchomienia.
  Białe znaki na początku i końcu są usuwane; pliki puste, niepoprawne, nieczytelne lub zbyt duże
  (ponad 64 KiB) powodują bezpieczną odmowę, bez przejścia na inną tożsamość.
- Przy odpowiedzi 403 rustguac ponownie odczytuje plik i ponawia żądanie raz, tylko jeśli token się zmienił.
  Niezmienione odrzucone tokeny nie są ponawiane. Zawartość pliku nigdy nie trafia do logu.
- rustguac nie odnawia ani nie unieważnia tokenów zarządzanych zewnętrznie i nie wywołuje punktu końcowego
  logowania. Menedżer musi utrzymywać ich ważność i w razie potrzeby je podmieniać.
  Sam czytelny plik nie dowodzi ważności: wygaśnięcie i politykę egzekwuje serwer.
  Jeśli agent się zatrzyma, istniejący ważny token może działać aż do wygaśnięcia.
- Należy używać tokena aplikacji z najmniejszymi uprawnieniami, nigdy tokena roota. Token jest
  poświadczeniem typu bearer dostępnym dla rustguac; montowanie tylko do odczytu zapobiega zapisom,
  a nie kradzieży przez przejęty proces. Zalecany jest magazyn w pamięci; należy też wziąć pod uwagę
  ryzyko związane ze swapem i zrzutami pamięci (core dump). Katalog nadrzędny należy chronić przed zapisem przez niezaufane procesy.
- Zmienia to wyłącznie uwierzytelnianie backendu, a nie SSO użytkowników, autoryzację folderów,
  ścieżki KV ani dane logowania do systemów docelowych. Istniejące opcje TLS i przestrzeni nazw nadal obowiązują.

### Zarządzanie tokenami

Przy uwierzytelnianiu AppRole i JWT obciążenia rustguac zarządza tokenami Vault automatycznie:

- Przy starcie uwierzytelnia się przez AppRole (`role_id` + `secret_id`) lub skonfigurowany JWT obciążenia
- Odnawia tokeny po upływie 50% ich TTL
- Przy odpowiedziach 403 Forbidden przechodzi na pełne ponowne uwierzytelnienie
- Jeśli Vault jest niedostępny przy starcie, ponawia próby co 30 sekund (nie jest to błąd krytyczny)

Przy `token_file` cyklem życia tokena zarządza natomiast zewnętrzny menedżer, jak opisano
powyżej. Brak pliku docelowego przy starcie skutkuje tym samym zachowaniem ponownego łączenia backendu.

### Obsługa wielu instancji

Gdy ustawiono `instance_name`, rustguac widzi zarówno wpisy współdzielone, jak i wpisy przypisane do jego instancji:

- wpisy `shared/` są widoczne dla wszystkich instancji rustguac
- wpisy `instance/<name>/` są widoczne tylko dla wskazanej instancji

Dzięki temu flota instancji rustguac może współdzielić wspólne wpisy, zachowując jednocześnie wpisy specyficzne dla instancji.

### Typy wpisów

Wpisy połączeń mogą być połączeniami SSH, RDP, VNC, SPICE, konsoli Proxmox VE, Web lub VDI (zob. [Sesje SPICE i Proxmox VE](spice-and-proxmox.md) oraz [Kontenery pulpitów VDI](vdi.md)). Każdy wpis przechowuje:

- Typ połączenia i cel (nazwa hosta, port, URL)
- Dane logowania (nazwa użytkownika, hasło, klucz prywatny)
- Ustawienia specyficzne dla protokołu (domena, tryb zabezpieczeń, ignorowanie certyfikatu, nadpisanie dysku)
- **Wieloskokowy łańcuch tuneli SSH**: opcjonalna, uporządkowana lista hostów pośrednich SSH (bastionów), przez które prowadzi trasa (wszystkie typy sesji oprócz VDI)
- **Pytaj o dane logowania**: po włączeniu użytkownicy są pytani o nazwę użytkownika i hasło przy łączeniu, nawet jeśli istnieją zapisane dane logowania
- **Połącz bez hasła** (RDP i VNC): połączenie bez hasła i bez pytania, dla konta lub serwera, które go nie wymaga, np. wspólnego kiosku lub logowania gościa
- **Pakiet uwierzytelniania NLA** (tylko RDP): wymusza Kerberos lub NTLM przy uwierzytelnianiu NLA
- **Adres URL KDC** (tylko RDP): adres URL serwera proxy Kerberos Key Distribution Center
- **Wyłącz kopiowanie / Wyłącz wklejanie**: niezależne wyłączenie kopiowania ze schowka (serwer → klient) i wklejania (klient → serwer) dla każdego wpisu (wszystkie typy sesji)
- **Autouzupełnianie** (tylko Web): wstępne wypełnienie natywnej bazy autouzupełniania Chromium danymi logowania. Obsługuje symbole zastępcze `$USERNAME` i `$PASSWORD`. Można skonfigurować wiele wpisów URL dla łańcuchów przekierowań SSO.
- **Dozwolone domeny** (tylko Web): ograniczenie domen, z którymi przeglądarka może się łączyć. Wszystkie pozostałe domeny są blokowane przez ograniczenie DNS. Przydatne do zawężenia dostępu operatorów do określonych aplikacji webowych.
- **Skrypt logowania** (tylko Web): skrypt po stronie serwera uruchamiany po starcie Chromium, do złożonej automatyzacji logowania przez CDP

### Walidacja nazw

Nazwy folderów i wpisów są walidowane: dozwolone są tylko znaki alfanumeryczne, myślniki, podkreślenia i kropki. Długość 1-64. Znaki takie jak `/`, `\` i `..` są blokowane, aby zapobiec przechodzeniu po ścieżkach (path traversal) w Vault.

### Pytanie o dane logowania

Wpisy połączeń można skonfigurować tak, aby przy łączeniu pytały użytkowników o dane logowania. Jest to przydatne w przypadku:

- **Wpisów bez zapisanych danych logowania**: np. serwerów RDP, na których każdy użytkownik ma własne konto AD. Administrator tworzy wpis zawierający tylko nazwę hosta i port, a użytkownicy podają własne dane logowania przy łączeniu.
- **Wpisów z zapisanymi danymi logowania, ale z włączonym pytaniem**: np. hosta pośredniego, na którym zapisane dane logowania są rozwiązaniem awaryjnym, a użytkownicy zwykle powinni używać własnych.

Pytanie o dane logowania pojawia się automatycznie, gdy:
1. Wpis ma włączoną opcję **Pytaj o dane logowania**, LUB
2. Wpis nie ma zapisanego hasła ani klucza prywatnego i nie ma ustawionej opcji **Połącz bez hasła**

Podane w ten sposób dane logowania **nigdy nie są zapisywane**: są używane tylko w bieżącej sesji, a następnie odrzucane.

W sesjach webowych podane dane logowania służą do podstawiania w autouzupełnianiu (symbole zastępcze `$USERNAME`/`$PASSWORD`) oraz do przekazywania danych logowania do skryptu logowania. Szczegóły w [Sesje przeglądarki webowej](web-sessions.md).

---

## Tunel SSH / wieloskokowe hosty pośrednie

rustguac obsługuje kierowanie sesji SSH, RDP, VNC, SPICE, Proxmox VE i przeglądarki webowej przez jeden lub więcej hostów pośrednich SSH (bastionów). Jest to przydatne, gdy maszyna docelowa nie jest bezpośrednio osiągalna z serwera rustguac, na przykład przy dostępie do serwera RDP w odizolowanym segmencie sieci przez łańcuch bastionów.

### Jak to działa

Każdy host pośredni w łańcuchu nawiązuje połączenie SSH i tworzy lokalne przekierowanie portu TCP za pomocą kanału SSH `direct-tcpip`. Skoki są łączone kolejno:

1. **Skok 1**: rustguac łączy się przez SSH z `bastion-1:22`, otwiera kanał `direct-tcpip` do `bastion-2:22` i nasłuchuje na lokalnym porcie TCP
2. **Skok 2**: rustguac łączy się przez SSH z `bastion-2:22` (przez lokalny port skoku 1), otwiera kanał `direct-tcpip` do `target:3389` i nasłuchuje na kolejnym lokalnym porcie TCP
3. **guacd**: łączy się z ostatnim lokalnym portem, który prowadzi tunelem przez cały łańcuch do celu

```
rustguac -> [SSH] bastion-1:22 -> [SSH] bastion-2:22 -> [TCP] target:3389
```

Łańcuch jest zestawiany kolejno (każdy skok musi się połączyć, zanim zacznie się następny) i rozbierany w odwrotnej kolejności po zakończeniu sesji.

### Konfiguracja

#### Wpisy połączeń

Administratorzy konfigurują hosty pośrednie dla każdego wpisu w edytorze połączeń. Kliknięcie „Dodaj host pośredni” dodaje skoki do łańcucha. Każdy skok ma własne dane logowania (nazwa użytkownika + hasło lub klucz prywatny). Diagram przepływu pokazuje trasę tunelu.

Dane logowania hostów pośrednich są przechowywane w Vault razem z pozostałymi danymi logowania wpisu i nigdy nie trafiają do przeglądarki. Podczas edycji wpisu istniejące hasła i klucze skoków są zachowywane, jeśli formularz edycji ich nie zawiera (scalanie danych logowania dla każdego skoku według indeksu).

#### Połączenia ad hoc

Użytkownicy z rolą poweruser mogą dodawać hosty pośrednie do połączenia ad hoc (**Połącz z hostem** (obok pola wyszukiwania na każdej stronie)), które korzysta z tego samego edytora wpisów: należy kliknąć „Dodaj host pośredni” w sekcji tunelu SSH. W przypadku użytkowników niebędących administratorami pierwszy host pośredni musi należeć do `ssh_allowed_networks`.

### Dane logowania dla każdego skoku

Każdy skok w łańcuchu obsługuje niezależne uwierzytelnianie:

| Pole | Opis |
|-------|-------------|
| `hostname` | Nazwa hosta bastionu SSH (wymagana) |
| `port` | Port SSH (domyślnie: 22) |
| `username` | Nazwa użytkownika SSH (wymagana) |
| `password` | Hasło SSH |
| `private_key` | Klucz prywatny OpenSSH PEM |

Dla każdego skoku należy podać co najmniej jedno z pól `password` lub `private_key`.

### Obsługiwane typy sesji

| Typ sesji | Obsługa hostów pośrednich | Uwagi |
|-------------|---------------------|-------|
| SSH | Tak | Tunel przekierowuje do celu SSH |
| RDP | Tak | Tunel przekierowuje do celu RDP |
| VNC | Tak | Tunel przekierowuje do celu VNC |
| Web | Tak | Tunel przekierowuje do host:port z adresu URL; URL jest przepisywany na `127.0.0.2:{tunnel_port}` |
| SPICE | Tak | Tunel przekierowuje do hosta SPICE; przy włączonym TLS do `tls_port` (lub `port`, jeśli nie ustawiono portu TLS), w przeciwnym razie do `port`. Zob. [SPICE i Proxmox VE](spice-and-proxmox.md#ssh-tunnels-and-jump-hosts) |
| Proxmox VE | Tak | Dwa tunele: jeden do API PVE, drugi do serwera proxy SPICE zwróconego przez Proxmox, każdy przez łańcuch. Zob. [SPICE i Proxmox VE](spice-and-proxmox.md#ssh-tunnels-and-jump-hosts) |
| VDI | Nie dotyczy | Kontener działa na hoście rustguac, więc edytor połączeń i strona Sesje ukrywają sekcję hostów pośrednich dla VDI |

**Przepisywanie adresów URL w sesjach webowych:** Gdy dla sesji przeglądarki webowej skonfigurowano hosty pośrednie, tunel SSH przekierowuje do hosta i portu z adresu URL (wywnioskowanego ze schematu: 80 dla HTTP, 443 dla HTTPS, lub podanego jawnie). Adres URL przekazywany do Chromium jest przepisywany na `{scheme}://127.0.0.2:{tunnel_port}{path}`. Oznacza to, że cele HTTPS będą wyświetlać ostrzeżenia o certyfikacie, ponieważ nazwa hosta nie zgadza się już z certyfikatem. Na liście sesji nadal wyświetlany jest oryginalny URL.

**Proxmox VE przez hosty pośrednie:** rustguac otwiera jeden łańcuch tuneli do API PVE (`proxmox_url`, port 8006, jeśli URL go nie podaje) na potrzeby żądania konsoli, a następnie drugi łańcuch do serwera proxy SPICE wskazanego w odpowiedzi konsoli (port 3128, jeśli go nie podaje), i kieruje guacd na to lokalne przekierowanie. Wywołanie API nadal podaje nazwę hosta API, więc jego certyfikat jest weryfikowany tak samo jak przy połączeniu bezpośrednim (zob. [Weryfikacja TLS dla Proxmox](spice-and-proxmox.md#tls-verification-for-proxmox)). Połączenie TLS SPICE jest przenoszone wewnątrz `CONNECT` serwera proxy, więc gdy `proxmox_verify_tls` jest włączone, certyfikat serwera SPICE nadal jest weryfikowany względem CA klastra.

**Listy dozwolonych:** przy skonfigurowanych hostach pośrednich cel jest rozwiązywany przez bastion, a nie przez rustguac, więc cel nie jest sprawdzany względem lokalnych list dozwolonych sieci. W przypadku sesji ad hoc tworzonych przez użytkowników niebędących administratorami względem `ssh_allowed_networks` sprawdzany jest natomiast pierwszy host pośredni; hosty pośrednie we wpisach połączeń i w sesjach tworzonych przez administratorów nie są sprawdzane. Zob. [Listy dozwolonych sieci](security.md#network-allowlists-ssrf-protection).

### Zgodność wsteczna

Starsze płaskie pola hosta pośredniego (`jump_host`, `jump_port`, `jump_username`, `jump_password`, `jump_private_key`) są nadal akceptowane w API i w istniejących wpisach Vault. Jeśli występują, są automatycznie normalizowane do jednoelementowej tablicy `jump_hosts`. Gdy podano oba warianty, pierwszeństwo ma tablica `jump_hosts`.

### Obsługa błędów

Błędy tunelu zawierają indeks skoku, co ułatwia diagnostykę. Na przykład jeśli w łańcuchu z 3 skoków nie uda się połączyć skok 2, komunikat błędu wskaże konkretnie „hop 2”. Gdy dowolny skok zawiedzie, wszystkie wcześniej zestawione skoki są poprawnie rozbierane.

---

## Skrypty przed połączeniem

Zapisany wpis może uruchomić skrypt, zanim rustguac się z nim połączy, na przykład aby przez API dostawcy włączyć maszynę wirtualną, która przez większość czasu jest wyłączona ([#329](https://github.com/sol1/rustguac/issues/329)). Wake-on-LAN obsługuje hosty, których karta sieciowa budzi się na magiczny pakiet; skrypt obsługuje wszystko pozostałe.

Wpis jedynie wskazuje nazwę skryptu. Skrypty znajdują się w `pre_connect_scripts_dir` (domyślnie `/opt/rustguac/pre-connect`) i uruchamiane mogą być tylko pliki wykonywalne z tego katalogu, więc edycja połączeń nigdy nie pozwala nikomu uruchomić dowolnie wybranego programu. Katalog powinien należeć do roota i nie być zapisywalny dla użytkownika `rustguac`:

```bash
sudo install -d -m 0755 /opt/rustguac/pre-connect
sudo install -m 0755 power-on.sh /opt/rustguac/pre-connect/
```

W edytorze wpisu skrypt wybiera się w polu **Przed połączeniem uruchom** (`pre_connect_script` w API). Uruchamia się, gdy ktoś łączy się z wpisem, ze strony Połączenia lub z linku szybkiego połączenia, przed utworzeniem sesji, i nie uruchamia się ponownie przy kolejnym kliknięciu, które korzysta z tej samej oczekującej sesji. Nigdy nie uruchamia się dla połączenia ad hoc ani dla pulpitu VDI.

### Co otrzymuje skrypt

- **stdin:** JSON z polami `scope`, `folder`, `entry`, `protocol`, `session_type`, `hostname`, `port` (port wpisu lub standardowy port protokołu, jeśli wpis go nie ustawia: 22, 3389, 5900) i `user` (kto się łączy). Nigdy dane logowania wpisu.
- **Środowisko:** to samo jako `RUSTGUAC_SCOPE`, `RUSTGUAC_FOLDER`, `RUSTGUAC_ENTRY`, `RUSTGUAC_PROTOCOL`, `RUSTGUAC_SESSION_TYPE`, `RUSTGUAC_HOSTNAME`, `RUSTGUAC_PORT` i `RUSTGUAC_USER`, a także `PATH`, `LANG` i `HOME`. Nic więcej ze środowiska rustguac nie jest przekazywane (zawiera ono sekrety, takie jak `VAULT_SECRET_ID`), więc skrypt, który potrzebuje tokena API, odczytuje go z własnego pliku.
- Działa jako użytkownik `rustguac`, we własnej grupie procesów, w katalogu skryptów.

### O czym decyduje

- **Kod wyjścia 0:** połączenie jest kontynuowane.
- **Każdy inny:** połączenie kończy się błędem `pre-connect script "power-on.sh" failed (exit N): <last line of stderr>`, więc należy zapisać na stderr powód dla użytkownika. Całe stderr trafia do logu rustguac.
- **Nadal działa po `pre_connect_timeout_secs`** (domyślnie 120): skrypt i wszystko, co uruchomił, zostają zabite, a połączenie kończy się błędem.

Połączenie czeka na skrypt, więc skrypt uruchamiający maszynę wirtualną powinien także poczekać, aż ta zacznie odpowiadać (zob. niżej), zamiast czekać stały czas.

### Przykład: uruchomienie maszyny wirtualnej Proxmox

```bash
#!/bin/bash
# /opt/rustguac/pre-connect/power-on.sh
# Starts the VM named after the entry and waits until its RDP or SSH port answers.
set -euo pipefail
PVE=https://pve.example.com:8006
TOKEN=$(cat /etc/rustguac-pre-connect/pve-token)   # PVEAPIToken=user@pve!rustguac=...
VMID=$(case "$RUSTGUAC_ENTRY" in win11) echo 101 ;; build01) echo 102 ;; *) echo "no VM for $RUSTGUAC_ENTRY" >&2; exit 2 ;; esac)
NODE=pve1

status=$(curl -fsS -H "Authorization: $TOKEN" "$PVE/api2/json/nodes/$NODE/qemu/$VMID/status/current" | jq -r .data.status)
if [ "$status" != running ]; then
    curl -fsS -X POST -H "Authorization: $TOKEN" "$PVE/api2/json/nodes/$NODE/qemu/$VMID/status/start" >/dev/null
fi
for _ in $(seq 1 90); do
    if timeout 1 bash -c "</dev/tcp/$RUSTGUAC_HOSTNAME/$RUSTGUAC_PORT" 2>/dev/null; then exit 0; fi
    sleep 1
done
echo "VM $VMID started but $RUSTGUAC_HOSTNAME:$RUSTGUAC_PORT is not answering yet, try again in a minute" >&2
exit 1
```

## Uwierzytelnianie RDP Kerberos NLA

rustguac zawiera poprawiony guacd z obsługą Kerberos NLA (Network Level Authentication). Pozwala to połączeniom RDP uwierzytelniać się przez Kerberos zamiast NTLM, co jest ważne, ponieważ Microsoft wycofuje NTLM.

### Tło

Windows NLA (Network Level Authentication) zwykle negocjuje protokół uwierzytelniania. Domyślnie jest to zazwyczaj NTLM. Microsoft ogłosił wieloetapowe wycofywanie NTLM:

- **Etap 1** (obecny): audyt i informowanie
- **Etap 2** (druga połowa 2026): nowe funkcje Kerberos, NTLMv1 domyślnie blokowany
- **Etap 3** (w przyszłości): NTLM domyślnie wyłączony

Konta AD w grupie zabezpieczeń **Protected Users** już teraz w ogóle nie mogą używać NTLM. Ustawienie `auth_pkg` wymusza Kerberos dla NLA, zapewniając zgodność w miarę wycofywania NTLM i umożliwiając połączenia z kontami Protected Users.

### Jak to działa

FreeRDP nie implementuje własnego stosu Kerberos. Łańcuch wygląda tak:

```
guacd -> libfreerdp3 -> libwinpr3 (SSPI/Negotiate) -> libgssapi_krb5 -> libkrb5 (MIT Kerberos)
```

Warstwa WinPR w FreeRDP implementuje Windows SSPI na bazie systemowych bibliotek MIT Kerberos. Oznacza to, że odczytuje `/etc/krb5.conf`, korzysta z systemowej pamięci podręcznej poświadczeń i respektuje zmienne środowiskowe `KRB5_CONFIG` i `KRB5_TRACE`. Nazwa użytkownika i hasło są nadal wymagane: Kerberos zastępuje protokół uwierzytelniania na łączu (NTLM -> Kerberos), a nie sposób podawania danych logowania.

### Konfiguracja dla wpisu

Te ustawienia konfiguruje się dla każdego wpisu połączenia w interfejsie administracyjnym:

| Ustawienie | Wartości | Opis |
|---------|--------|-------------|
| **Pakiet uwierzytelniania NLA** | `(default)`, `ntlm`, `kerberos` | Wymusza określoną metodę uwierzytelniania NLA. Domyślnie klient i serwer negocjują metodę. |
| **Adres URL KDC** | URL | Adres URL KDC lub KDC Proxy. Ma pierwszeństwo przed DNS SRV i krb5.conf przy wykrywaniu KDC. |
| **Pytaj o dane logowania** | pole wyboru | Pyta użytkowników o nazwę użytkownika, hasło i domenę przy łączeniu. |
| **Połącz bez hasła** | pole wyboru | Łączy z nazwą użytkownika z wpisu i bez hasła, bez pytania, dla konta, które nie ma hasła, np. wspólnego kiosku lub logowania gościa. Windows odrzuca logowania sieciowe na konta z pustym hasłem, chyba że wyłączono zasadę „Accounts: Limit local account use of blank passwords to console logon only”. |

### Wymagania systemowe

#### Pakiety

W Debianie 13 biblioteki uruchomieniowe Kerberos (`libkrb5-3`, `libgssapi-krb5-2`) są już zainstalowane jako zależności FreeRDP 3 (`libwinpr3-3`). Do działania Kerberos nie są potrzebne żadne dodatkowe pakiety.

Do **testowania i diagnostyki** należy zainstalować narzędzia użytkownika Kerberos:

```bash
apt install krb5-user
```

Dostarcza to `kinit`, `klist` i `kdestroy` oraz tworzy `/etc/krb5.conf` podczas instalacji.

#### Wymagania sieciowe

| Port | Kierunek | Przeznaczenie |
|------|-----------|---------|
| TCP 88 | guacd -> kontroler domeny | Kerberos AS-REQ/TGS-REQ |
| TCP 443 | guacd -> KDC Proxy | Tunel HTTPS KDC Proxy (tylko przy użyciu `kdc-url`) |
| TCP 3389 | guacd -> cel RDP | Połączenie RDP |

Przy użyciu **adresu URL KDC Proxy** (`kdc-url`) bezpośredni dostęp do portu 88 nie jest potrzebny. Protokół KDC Proxy tuneluje komunikaty Kerberos przez HTTPS, co jest idealne w środowiskach, w których serwer guacd znajduje się w innej sieci niż kontroler domeny.

#### Synchronizacja czasu

Kerberos domyślnie toleruje rozbieżność zegarów do **5 minut**. Na serwerze rustguac należy skonfigurować NTP:

```bash
timedatectl status   # verify time is synced
```

#### Wymagania DNS

**Nazwa hosta celu RDP MUSI być w pełni kwalifikowaną nazwą domenową (FQDN).** Kerberos buduje nazwę główną usługi (`TERMSRV/server.example.com@REALM`) na podstawie nazwy hosta. Użycie adresów IP lub krótkich nazw NetBIOS spowoduje niepowodzenie pozyskania biletu Kerberos.

Do automatycznego wykrywania KDC (bez `kdc-url` lub `krb5.conf`) domena potrzebuje rekordów DNS SRV:

```
_kerberos._tcp.EXAMPLE.COM.  SRV  0 0 88  dc1.example.com.
```

Sam serwer guacd nie musi być przyłączony do domeny: potrzebuje jedynie dostępu sieciowego do KDC.

### Wykrywanie KDC: trzy możliwości

FreeRDP/libkrb5 wyszukuje KDC w następującej kolejności:

**Możliwość 1: adres URL KDC Proxy (najprostsza dla sieci zdalnych)**

W polu **Adres URL KDC** wpisu połączenia należy ustawić punkt końcowy KDC Proxy (np. `https://dc.example.com/KdcProxy`). Całkowicie pomija to DNS SRV i krb5.conf. Tę rolę może pełnić usługa KDC Proxy Service w Windows Server.

**Możliwość 2: rekordy DNS SRV (najprostsza w sieci firmowej)**

Jeśli serwer guacd korzysta z serwerów DNS domeny i istnieją rekordy SRV `_kerberos._tcp.REALM`, Kerberos wykryje KDC automatycznie. Na hoście guacd nie jest potrzebna żadna konfiguracja.

**Możliwość 3: /etc/krb5.conf (jawna konfiguracja)**

Jeśli rekordy DNS SRV nie są dostępne, a KDC proxy nie jest używane, należy utworzyć `/etc/krb5.conf`:

```ini
[libdefaults]
    default_realm = EXAMPLE.COM
    dns_lookup_kdc = false
    dns_lookup_realm = false
    udp_preference_limit = 1

[realms]
    EXAMPLE.COM = {
        kdc = tcp/dc1.example.com
        admin_server = dc1.example.com
    }
    example.com = {
        kdc = tcp/dc1.example.com
        admin_server = dc1.example.com
    }

[domain_realm]
    .example.com = EXAMPLE.COM
    example.com = EXAMPLE.COM
```

Ważne uwagi dotyczące krb5.conf:

- **Należy zdefiniować obszary (realms) zarówno wielkimi, JAK I małymi literami**: GSSAPI w Linuksie rozróżnia wielkość liter (w przeciwieństwie do Windows)
- **Należy użyć prefiksu `tcp/`** we wpisach KDC, aby wymusić transport TCP (pozwala uniknąć problemów z rozmiarem odpowiedzi UDP)
- **Uszkodzony krb5.conf jest gorszy niż jego brak**: jeśli krb5.conf wskazuje nieosiągalne KDC, FreeRDP 3 może **zawiesić się na czas nieokreślony** podczas uwierzytelniania (zakleszczenie w warstwie SSPI/Negotiate). Każdy nieaktualny krb5.conf należy usunąć lub poprawić.

### Format nazwy użytkownika

Dla nazw użytkowników należy używać **formatu UPN**: `user@EXAMPLE.COM` (np. `jdoe@CORP.EXAMPLE.COM`). Z GSSAPI w Linuksie jest to bardziej niezawodne niż format `DOMAIN\user`.

Pole **Domena** powinno zawierać nazwę domeny AD (np. `EXAMPLE.COM`).

### Przykład: wpis RDP z Kerberos

Utworzyć wpis połączenia z ustawieniami:

- **Typ**: RDP
- **Nazwa hosta**: `fileserver.corp.example.com` (musi być FQDN)
- **Port**: 3389
- **Zabezpieczenia**: NLA
- **Pakiet uwierzytelniania NLA**: Kerberos
- **Adres URL KDC**: `https://dc.corp.example.com/KdcProxy` (jeśli KDC nie jest bezpośrednio osiągalne)
- **Pytaj o dane logowania**: zaznaczone (użytkownicy podają własne dane logowania AD)
- **Domena**: `CORP.EXAMPLE.COM`

Gdy użytkownik się łączy, jest pytany o nazwę użytkownika, hasło i domenę. Połączenie uwierzytelni się w celu przez Kerberos NLA.

### Szczegóły poprawki guacd

Obsługę Kerberos NLA zapewnia poprawka `002-kerberos-nla.patch`, która dodaje trzy parametry połączenia do obsługi RDP w guacd:

| Parametr | Ustawienie FreeRDP 3 | Opis |
|-----------|-------------------|-------------|
| `auth-pkg` | `AuthenticationPackageList` | `kerberos` ustawia `!ntlm,kerberos`; `ntlm` ustawia `ntlm,!kerberos`; pusty oznacza negocjację |
| `kdc-url` | `KerberosKdcUrl` | Adres URL KDC lub KDC Proxy, ma pierwszeństwo przed DNS SRV i krb5.conf |
| `kerberos-cache` | `KerberosCache` | Ścieżka do pliku pamięci podręcznej poświadczeń (ccache), zastosowanie zaawansowane |

Poprawka bazuje na pracach upstream [GUACAMOLE-2057](https://issues.apache.org/jira/browse/GUACAMOLE-2057) (guacamole-server PR #581), dostosowanych do FreeRDP 3.x w Debianie 13. Różnice względem upstream: usunięto ścieżkę kodu FreeRDP 2, naprawiono wyciek pamięci w `guac_strdup()` i poprawiono literówki.

### Rozwiązywanie problemów

**Włączyć śledzenie Kerberos**, dodając do pliku środowiskowego rustguac:

```bash
echo 'KRB5_TRACE=/dev/stderr' >> /opt/rustguac/env
sudo systemctl restart rustguac
# Podgląd wyniku śledzenia:
journalctl -u rustguac -f
```

**Przetestować Kerberos ręcznie** z serwera guacd:

```bash
# Sprawdzenie rekordów DNS SRV
dig SRV _kerberos._tcp.EXAMPLE.COM

# Test pozyskania biletu
kinit user@EXAMPLE.COM
klist

# Bezpośredni test RDP za pomocą xfreerdp3
xfreerdp3 /v:server.example.com /u:user@EXAMPLE.COM /d:EXAMPLE.COM \
  /auth-pkg-list:'!ntlm,kerberos' /cert:ignore
```

**Typowe problemy:**

| Problem | Przyczyna | Rozwiązanie |
|---------|-------|-----|
| Połączenie zawiesza się na czas nieokreślony | Uszkodzony `/etc/krb5.conf` z nieosiągalnymi wpisami KDC | Usunąć lub poprawić krb5.conf albo zamiast tego użyć `kdc-url` |
| „Authentication failed” | Zły format nazwy użytkownika, nieosiągalne KDC lub zła domena | Użyć formatu UPN (`user@REALM`), sprawdzić łączność z KDC |
| „Clock skew too great” | Rozbieżność czasu przekracza 5 minut | Skonfigurować NTP: `timedatectl set-ntp true` |
| Kerberos zawodzi, brak przejścia na NTLM | `auth-pkg` ustawione na `kerberos` wyłącza NTLM | Naprawić konfigurację Kerberos albo użyć ustawienia domyślnego (negocjacja), aby umożliwić przejście na NTLM |
| „Cannot resolve host” / błąd SPN | Nazwa hosta RDP to adres IP lub krótka nazwa | Użyć FQDN (np. `server.example.com` zamiast `server` lub `10.0.1.5`) |
| TGT się udaje, ale TGS zawodzi | Niezgodność SPN: nazwa hosta nie pasuje do obiektu komputera w AD | Sprawdzić, czy nazwa hosta odpowiada nazwie DNS konta komputera w AD |

---

## Dysk / przesyłanie plików / szyfrowanie LUKS

rustguac obsługuje przesyłanie plików w sesjach RDP i SSH.

### Przekierowanie dysku RDP

Gdy dysk jest włączony, każda sesja RDP otrzymuje własny katalog w `drive_path`. guacd montuje go jako dysk wirtualny widoczny w zdalnej sesji Windows (np. „Shared Drive” w Eksploratorze).

- Pliki są **tymczasowe**: katalog sesji jest usuwany po zakończeniu sesji (konfigurowalne)
- Dysk jest widoczny jako dysk sieciowy w sesji Windows
- Wysyłanie i pobieranie można włączać i wyłączać niezależnie

```toml
[drive]
enabled = true
drive_path = "/mnt/rustguac-drives"
drive_name = "Shared Drive"
allow_download = true
allow_upload = true
cleanup_on_close = true
retention_secs = 0

[rdp]
allow_printing = false
printing_method = "download" # lub "trigger_print", aby otworzyć lokalne okno drukowania przeglądarki
```

#### Zachowanie przy sprzątaniu

| Ustawienie | Domyślnie | Co robi |
|---------|---------|-------------|
| `cleanup_on_close` | `true` | Czy usuwać katalog dysku sesji po zakończeniu sesji. Ustawienie `false` pozostawia pliki na dysku (nadal w podkatalogu UUID danej sesji w `drive_path`). |
| `retention_secs` | `0` | Przy `cleanup_on_close = true` określa, jak długo czekać po zakończeniu sesji przed usunięciem katalogu. `0` usuwa natychmiast. **Nie ma żadnego efektu przy `cleanup_on_close = false`**: bez sprzątania licznik czasu przechowywania nigdy nie startuje. |

Każda sesja otrzymuje własny podkatalog w `drive_path` nazwany UUID sesji, więc pliki nie są zachowywane *między* sesjami nawet przy `cleanup_on_close = false`. Trwałość między sesjami (model „dysku osobistego”) nie jest obecnie obsługiwana; flaga określa jedynie, czy pliki zakończonej sesji pozostają na dysku.

### SSH SFTP

W sesjach SSH przesyłanie plików przez SFTP odbywa się bezpośrednio między przeglądarką a docelowym serwerem SSH za pośrednictwem guacd. Na serwerze rustguac nie są przechowywane żadne pliki.

### Szyfrowanie LUKS

Na potrzeby magazynu dysków RDP `drive_path` może być oparty na woluminie zaszyfrowanym LUKS. Klucz szyfrowania jest przechowywany w Vault, a wolumin jest odblokowany tylko wtedy, gdy rustguac działa.

```toml
[drive]
enabled = true
drive_path = "/mnt/rustguac-drives"
luks_device = "/opt/rustguac/drives.luks"
luks_name = "rustguac-drives"
luks_key_path = "rustguac/luks-key"
```

#### Cykl życia LUKS

Przy starcie:
1. Odczytanie klucza szyfrowania z Vault KV
2. Otwarcie kontenera LUKS przez `sudo cryptsetup open --type luks --key-file=-`
3. Zamontowanie zmapowanego urządzenia w `drive_path`
4. Ustawienie właściciela na użytkownika rustguac

Przy zamykaniu:
1. Odmontowanie woluminu
2. Zamknięcie kontenera LUKS przez `sudo cryptsetup close`

Klucz jest przekazywany do cryptsetup przez stdin: nigdy w wierszu poleceń ani nie jest zapisywany na dysku.

#### Konfiguracja

Uruchomić interaktywny skrypt konfiguracyjny:

```bash
sudo /opt/rustguac/bin/drive-setup.sh
```

Tworzy on plik kontenera LUKS, generuje losowy klucz szyfrowania, zapisuje klucz w Vault i konfiguruje niezbędne reguły sudoers.

#### Reguły sudoers

Użytkownik rustguac potrzebuje określonych uprawnień sudo do operacji LUKS. Są one instalowane automatycznie w `/etc/sudoers.d/rustguac-drive`:

```
rustguac ALL=(root) NOPASSWD: /usr/sbin/cryptsetup open --type luks --key-file=- <device> <name>
rustguac ALL=(root) NOPASSWD: /usr/sbin/cryptsetup close <name>
rustguac ALL=(root) NOPASSWD: /usr/bin/mount -o nosuid\,nodev\,noexec /dev/mapper/<name> <mount_point>
rustguac ALL=(root) NOPASSWD: /usr/bin/umount <mount_point>
rustguac ALL=(root) NOPASSWD: /usr/bin/chown -h <uid>\:<gid> <mount_point>
```

`<uid>` i `<gid>` to numeryczne identyfikatory użytkownika rustguac (`id -u rustguac`, `id -g rustguac`). Każda reguła to dokładne polecenie. Nigdy nie używaj w nich symbolu wieloznacznego (`*`): w sudoers pasuje on także do spacji, więc reguła taka jak `chown *:* <mount_point>` pozwala użytkownikowi rustguac dopisać do polecenia dowolny plik i przejąć go na własność, co daje mu uprawnienia root. drive-setup.sh sprzed wersji 1.17.4 instalował taką regułę; aktualizacja pakietu ją przepisuje. Plik kontenera LUKS należy do root, ponieważ otwiera go tylko `sudo cryptsetup`. `mount` i `chown` podążają za dowiązaniami symbolicznymi, więc punkt montowania musi leżeć w katalogach należących do root, do których inni użytkownicy nie mogą pisać (tak jest w przypadku domyślnego `/mnt/rustguac-drives`); w innym miejscu rustguac odmawia montowania. Jeśli te reguły zostały zapisane ręcznie w pliku innym niż `/etc/sudoers.d/rustguac-drive`, przy aktualizacji do 1.17.4 należy zastąpić je powyższymi: polecenie mount przekazuje teraz `-o nosuid,nodev,noexec`, na co starsze reguły nie pozwalają.

---

## Odwrotny serwer proxy HAProxy

Przykładowa konfiguracja HAProxy znajduje się w `haproxy.example.cfg`. Jest to zalecany wzorzec wdrożenia produkcyjnego.

Konfiguracje dla nginx, Caddy, Apache i Traefik opisuje [reverse-proxies.md](reverse-proxies.md); warto też zwrócić uwagę na opisany tam problem z `%2F`, jeśli w zagnieżdżonych podfolderach pojawiają się błędy 404.

### Funkcje

- **Terminacja TLS** w HAProxy z nowoczesnymi zestawami szyfrów (TLS 1.2+, ECDHE)
- **Przekierowanie z HTTP na HTTPS**
- **Obsługa X-Forwarded-For**: usuwa przychodzące nagłówki i dodaje rzeczywisty adres IP klienta
- **Obsługa WebSocket**: `timeout tunnel 8h` dla długotrwałych sesji oraz `h2-workaround-bogus-websocket-clients`, aby WebSockety pozostały na HTTP/1.1 (bez tego sesje w Firefoksie zrywają się, gdy włączone jest HTTP/2; zob. [reverse-proxies.md](reverse-proxies.md#websockets-over-http2))
- **Kontrole stanu** na `/api/health`
- **Ochrona przed Slowloris**: `timeout http-request 10s`
- **Nagłówek HSTS**: `max-age=31536000; includeSubDomains`

### Minimalny przykład

```
frontend https
    bind *:443 ssl crt /etc/ssl/private/rustguac.pem alpn h2,http/1.1
    bind *:80
    http-request redirect scheme https unless { ssl_fc }
    http-request del-header X-Forwarded-For
    option forwardfor
    default_backend rustguac

backend rustguac
    option httpchk GET /api/health
    server rustguac 127.0.0.1:8089 ssl verify none check inter 30s
```

rustguac musi ufać adresowi IP HAProxy:

```toml
trusted_proxies = ["127.0.0.1/32"]
```

### Podwójny TLS

W konfiguracji domyślnej ruch na interfejsie loopback jest szyfrowany dwukrotnie:
1. HAProxy kończy połączenie TLS klienta
2. HAProxy łączy się z rustguac przez TLS (własny samopodpisany certyfikat rustguac)

To dodatkowe zabezpieczenie dla środowisk, w których szyfrowany powinien być nawet ruch na loopbacku.

---

## Dostęp zero-trust z Knocknoc

[Knocknoc](https://knocknoc.io) zapewnia kontrolę dostępu sieciowego opartą na tożsamości. Integracja działa na poziomie HAProxy: knocknoc-agent dynamicznie dodaje i usuwa adresy IP klientów w listach ACL HAProxy przez gniazdo administracyjne.

### Jak to działa

1. Użytkownik uwierzytelnia się przez Knocknoc (SSO, MFA itd.)
2. knocknoc-agent dodaje adres IP użytkownika do ACL HAProxy #600 przez gniazdo administracyjne
3. HAProxy zezwala na dostęp do strony logowania (tylko ścieżka `/`)
4. Użytkownik loguje się przez OIDC (własna warstwa uwierzytelniania rustguac)
5. Gdy sesja Knocknoc wygaśnie, adres IP jest usuwany z ACL

### Co jest chronione

Za Knocknoc chroniona jest tylko strona główna (`/`). Wszystkie pozostałe ścieżki przechodzą do własnego uwierzytelniania rustguac:

- `/api/*`: uwierzytelnianie kluczem API lub sesją OIDC
- `/auth/*`: przepływ logowania/wywołania zwrotnego OIDC
- `/ws/*`: połączenia WebSocket (uwierzytelnianie sesją)
- `/share/*`: linki udostępniania (uwierzytelnianie tokenem udostępniania)

Dzięki temu wywołania zwrotne OIDC i linki udostępniania działają nawet wtedy, gdy użytkownik nie uwierzytelnił się przez Knocknoc, a interfejs logowania pozostaje ukryty przed skanerami i botami.

### Konfiguracja HAProxy

```
# Admin socket for knocknoc-agent
stats socket /run/haproxy/admin.sock mode 0660 level admin

# Dynamic ACL (ACL ID 600 must match Knocknoc config)
acl knoc_rustguac src -u 600
acl is_root path /

# Gate only the front page
use_backend rustguac if is_rustguac is_root knoc_rustguac
use_backend denied   if is_rustguac is_root
use_backend rustguac if is_rustguac
```

### Sprawdzanie stanu ACL

```bash
echo "show acl #600" | socat stdio /run/haproxy/admin.sock
```
