---
source_sha256: 971f54749f0b45307a7ebd5e07282c0600072408ca1a0bb1820b4fc9103ca396
---

# Интеграции

## Единый вход OIDC (Single Sign-On)

rustguac поддерживает OpenID Connect для аутентификации пользователей. Работает любой OIDC-провайдер: Authentik, Keycloak, Okta, Azure AD, Google и др.

### Настройка

1. **Зарегистрируйте приложение** у вашего OIDC-провайдера
2. Установите redirect URI в `https://your-host/auth/callback`
3. Сохраните client ID и client secret
4. Добавьте секцию `[oidc]` в конфигурацию:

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

### Секрет клиента (Client secret)

`client_secret` можно передать через переменную окружения `OIDC_CLIENT_SECRET`, которая имеет приоритет над конфигурационным файлом. Это рекомендуется для промышленной эксплуатации:

```bash
# Для systemd
echo 'OIDC_CLIENT_SECRET=your-secret' >> /opt/rustguac/env
chmod 600 /opt/rustguac/env
```

### Группы OIDC

rustguac извлекает членство в группах из ID-токена OIDC. Имя claim настраивается (по умолчанию: `groups`). Группы используются для:

- **Автоматического назначения ролей** через сопоставление групп и ролей (см. [Роли и управление доступом](roles-and-access-control.md))
- **Доступа к папкам Подключений** - видимость папок можно ограничить конкретными группами OIDC

Если ваш провайдер требует дополнительные scopes для включения групп в токен, добавьте их в `extra_scopes`:

```toml
extra_scopes = ["groups"]
```

### Процесс входа

1. Пользователь нажимает «Войти через SSO» в веб-интерфейсе либо перенаправляется автоматически при `[oidc] auto_login = true`
2. Происходит перенаправление к провайдеру OIDC с проверкой PKCE
3. После аутентификации провайдер перенаправляет на `/auth/callback`
4. rustguac проверяет токен (PKCE + nonce), извлекает данные пользователя и группы
5. Пользователь создаётся или обновляется в базе данных
6. Вычисляются сопоставления групп с ролями (действует наивысшая/объединённая роль)
7. Устанавливается сессионная cookie и пользователь перенаправляется в приложение

Задайте `auto_login = true` в секции `[oidc]`, чтобы запускать этот поток сразу при открытии страницы входа неаутентифицированным пользователем. Редирект ждёт доступности провайдера, сохраняет ручную кнопку SSO как резерв и не повторяется автоматически после ошибки callback. Чтобы обойти автоматический вход и использовать API-ключ, откройте `/login` и раскройте блок **Вход по API-ключу**.

### Выход

`GET /auth/logout` очищает сессионную cookie, удаляет сессию аутентификации из базы данных и перенаправляет на `/login`. Эта страница не запускает автоматический вход OIDC, поэтому после выхода можно выбрать аутентификацию по API-ключу.

### Руководство по настройке Authentik

[Authentik](https://goauthentik.io/) - рекомендуемый open-source провайдер идентификации, отлично работающий с rustguac.

**1. Создайте scope mapping `groups`** в Authentik (пропустите, если уже есть):

Authentik не поставляет scope mapping для `groups` по умолчанию, поэтому выбрать scope `groups` в настройках провайдера не получится, пока он не создан.

- Перейдите в **Customisation > Property Mappings > Create**
- Type: **Scope Mapping** (в разделе OAuth2/OpenID)
- Name: `rustguac groups`
- Scope name: `groups`
- Description (опционально): `Group memberships for rustguac`
- Expression:

  ```python
  return {
      "groups": [group.name for group in request.user.ak_groups.all()],
  }
  ```

Это добавляет в ID-токен claim `groups` со списком имён групп пользователя в Authentik (используется для сопоставления ролей на шаге 7).

**2. Создайте scope mapping `email`, помечающий адрес подтверждённым:**

Стандартный маппинг `email` в Authentik отправляет `"email_verified": False` для всех пользователей, а rustguac отклоняет вход, если провайдер явно сообщает, что email не подтверждён (см. [Как вход сопоставляется с пользователем](roles-and-access-control.md#how-a-login-is-matched-to-a-user)). Без этого шага любой вход завершится ошибкой «Your identity provider says your email address is not verified».

- Перейдите в **Customisation > Property Mappings > Create**
- Type: **Scope Mapping** (в разделе OAuth2/OpenID)
- Name: `rustguac email (verified)`
- Scope name: `email`
- Expression:

  ```python
  return {
      "email": request.user.email,
      "email_verified": True,
  }
  ```

Это говорит rustguac, что адресу можно доверять, поэтому используйте этот маппинг только если пользователи не могут сами менять email в Authentik. Убедитесь, что **System > Settings > Allow users to change email** отключено или что email задаётся только администратором/доверенным каталогом.

Если изменить маппинг невозможно, включите `allow_unverified_email = true` в `[oidc]` конфигурации rustguac (с теми же оговорками).

**3. Создайте провайдера** в Authentik:

- Перейдите в **Applications > Providers > Create**
- Выберите **OAuth2/OpenID Connect**
- Name: `rustguac`
- Authorization flow: выберите ваш поток по умолчанию (например, `default-provider-authorization-implicit-consent`)
- Client type: **Confidential**
- Redirect URIs: `https://your-rustguac-host/auth/callback`
- В разделе **Advanced protocol settings**:
  - Scopes: выберите `openid`, `profile`, **маппинг `rustguac email (verified)` из шага 2 вместо стандартного `email`**, а также маппинг `rustguac groups` из шага 1

**4. Создайте приложение:**

- Перейдите в **Applications > Applications > Create**
- Name: `rustguac`
- Slug: `rustguac`
- Provider: выберите только что созданный провайдер
- Launch URL: `https://your-rustguac-host/`

**5. Запишите параметры провайдера:**

- Вернитесь в провайдер и скопируйте **Client ID** и **Client Secret**
- Значение **OpenID Configuration Issuer** будет иметь вид: `https://authentik.example.com/application/o/rustguac/`

**6. Настройте rustguac:**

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

**7. (Опционально) Настройте сопоставления групп с ролями:**

Создайте группы в Authentik (например, `rustguac-admins`, `rustguac-operators`) и добавьте туда пользователей. Затем настройте сопоставления групп с ролями на странице Администрирования в rustguac, чтобы роли назначались автоматически при входе. Подробности см. в [Роли и управление доступом](roles-and-access-control.md).

### Руководство по настройке Microsoft Entra ID (Azure AD)

Entra ID работает с rustguac по OIDC, однако передаёт членство в группах иначе, чем Authentik / Keycloak / JumpCloud, что часто вызывает путаницу.

**Ключевое отличие:** в Entra ID **нет** OAuth scope `groups`. Группы возвращаются как **claim** внутри ID-токена и настраиваются для каждой регистрации приложения. Если скопировать `extra_scopes = ["groups"]` из конфигурации Authentik в настройку Entra, вход завершится ошибкой:

```
AADSTS650053: The application asked for scope 'groups' that doesn't exist on the resource '00000003-0000-0000-c000-000000000000'
```

**1. Зарегистрируйте приложение** на портале Entra:

- Перейдите в **Microsoft Entra ID > App registrations > New registration**
- Name: `rustguac` (или любое удобное)
- Supported account types: **Single tenant** (или подходящий вариант)
- Redirect URI: тип **Web**, значение `https://your-rustguac-host/auth/callback`
- Запишите **Application (client) ID** и **Directory (tenant) ID**

**2. Создайте client secret:**

- В созданной регистрации откройте **Certificates & secrets > Client secrets > New client secret**
- Сохраните **Value** (показывается только один раз)

**3. Добавьте groups claim в ID-токен:**

Этот шаг заменяет scope `groups` в Authentik.

- В регистрации приложения откройте **Token configuration > Add groups claim**
- Отметьте **ID token**
- Выберите набор групп:
  - **Security groups** - только группы безопасности (наиболее частый вариант)
  - **All groups (includes distribution lists and directory roles)** - если нужны ещё и списки рассылки
- В подразделе **Group ID**: оставьте вариант по умолчанию для передачи **object ID** групп (рекомендуется; стабильны при переименовании), либо раскройте дополнительные настройки и выберите **sAMAccountName**, если предпочитаете имена групп. При выборе имён сопоставления на странице Администрирования rustguac должны указывать именно их.
- Нажмите Save

**4. Настройте rustguac:**

```toml
[oidc]
issuer_url = "https://login.microsoftonline.com/{tenant-id}/v2.0"
client_id = "{application-client-id}"
redirect_uri = "https://your-rustguac-host/auth/callback"
default_role = "operator"
groups_claim = "groups"
# НЕ указывайте extra_scopes = ["groups"] для Entra. Группы приходят из claim,
# настроенного на шаге 3, а не из запроса scope. Оставьте extra_scopes
# незаданным (или []), если не нужны другие scopes Entra.
```

```bash
echo 'OIDC_CLIENT_SECRET={your-client-secret}' >> /opt/rustguac/env
chmod 600 /opt/rustguac/env
sudo systemctl restart rustguac
```

Замените `{tenant-id}` на ваш Directory (tenant) ID из шага 1. Обязательно используйте `{tenant-id}/v2.0` в `issuer_url` (эндпоинт v1 не возвращает ожидаемые rustguac claims).

**5. (Опционально) Сопоставления групп с ролями:**

После первого успешного входа ваши группы появятся в списке **обнаруженных групп** на странице Администрирования rustguac. Оттуда можно сопоставить object ID (или имена при выборе `sAMAccountName` на шаге 3) с ролями rustguac. См. [Роли и управление доступом](roles-and-access-control.md).

### Устранение неполадок

- **`AADSTS650053: scope 'groups' doesn't exist`**: в конфигурации указано `extra_scopes = ["groups"]`. Удалите его - в Entra группы передаются через claim из шага 3, а не через scope.
- **Нет групп в токене после входа**: убедитесь, что шаг 3 сохранён для нужной регистрации приложения и используется `v2.0` issuer URL.
- **Группы отображаются как object ID вместо имён**: это поведение по умолчанию. Используйте object ID в сопоставлениях (стабильно, рекомендуется) или переключите claim на `sAMAccountName` на шаге 3 и используйте имена.
- **`ID token verification failed` с `Signature verification failed` в логе**: строка лога показывает, есть ли идентификатор ключа токена (`token_kid`) среди опубликованных ключей провайдера. Если нет - частая причина в том, что приложение создано в **Enterprise applications**, а не в **App registrations**: тогда Entra подписывает токены ключом конкретного приложения, отсутствующим в стандартном наборе ключей. Создайте приложение по шагу 1. Перезапуск также исключает устаревание кеша после ротации ключей провайдера.
- **Вход проходит успешно, но `default_role` не применяется**: по умолчанию она применяется только при создании учётной записи; существующие пользователи сохраняют текущую роль, пока не совпадёт правило группы. Включите `sync_role_on_login = true`, чтобы синхронизировать и существующих пользователей. См. [Роли под управлением SSO](roles-and-access-control.md#sso-managed-roles).

### Исходящий HTTP-прокси (egress)

Если rustguac должен обращаться к провайдеру идентификации через исходящий HTTP-прокси (например, Squid), изменения кода или опций конфигурации не требуются. Клиент OIDC учитывает стандартные переменные окружения прокси - задайте их в окружении службы и перезапустите её.

```bash
# Для systemd (тот же файл env, что и для client secret выше)
cat >> /opt/rustguac/env <<'EOF'
HTTPS_PROXY=http://squid.example.internal:3128
HTTP_PROXY=http://squid.example.internal:3128
NO_PROXY=127.0.0.1,localhost,.internal
EOF
systemctl restart rustguac
```

Схема URL прокси - `http://` (это подключение к самому Squid), даже несмотря на то что OIDC issuer работает по `https`. rustguac выходит к `https`-издателю через прокси методом HTTP `CONNECT`, который Squid разрешает по умолчанию. Переменные считываются один раз при создании HTTP-клиента на старте rustguac, поэтому после изменения нужен перезапуск.

Два момента, на которые стоит обратить внимание:

- **Трафик до Vault/OpenBao использует те же переменные.** Клиент Vault в rustguac разделяет настройки прокси, поэтому общесистемная `HTTPS_PROXY` направит через Squid и запросы к Vault. Если ваш Vault внутренний, добавьте его хост в `NO_PROXY` (как `.internal` выше). Подключения к `guacd` идут по локальному TCP и никогда не проксируются.
- **Инспекция TLS (SSL bump).** Если Squid переподписывает TLS-трафик, rustguac должен доверять CA Squid. Добавьте его в системное хранилище (`update-ca-certificates`) или укажите прямо в конфигурации:

  ```toml
  [oidc]
  ca_cert = "/etc/rustguac/squid-ca.pem"
  ```

  Не используйте `tls_skip_verify = true` для обхода SSL bump: это полностью отключает проверку сертификатов и подвергает `client_secret` и токены атаке «человек посередине». Если Squid работает как обычный туннель `CONNECT` без подмены TLS, сертификат провайдера проходит насквозь, и дополнительных настроек не требуется.

---

## Подключения через Vault / OpenBao

Механизм Подключений хранит записи в [HashiCorp Vault](https://www.vaultproject.io/) или [OpenBao](https://openbao.org/) KV v2. Учётные данные читаются на стороне сервера и никогда не отправляются в браузер. **Для работы Подключений (записи, папки, страница «Подключения») необходим Vault или OpenBao**; без него rustguac работает только с ad-hoc подключениями через **Подключиться к хосту** (рядом с полем поиска на каждой странице).

### Скрипт быстрого старта

Для новой установки на одном хосте скрипт `contrib/vault-quickstart.sh` автоматизирует описанные ниже ручные шаги. Он сам определяет CLI `vault` или `bao` и поддерживает три режима:

| Режим | Что делает | Когда использовать |
|-------|------------|--------------------|
| (по умолчанию) | Настраивает существующий Vault по `$VAULT_ADDR` и `$VAULT_TOKEN` | Уже развёрнутый Vault |
| `--dev` | Запускает in-memory dev-сервер и настраивает его | Демо, временная разработка |
| `--local` | Устанавливает Vault или OpenBao как службу systemd с файловым хранилищем и авторазблокировкой на диске | Развёртывание rustguac на одном хосте |

```bash
# Настройка существующего Vault:
export VAULT_ADDR=https://vault.example.com:8200
export VAULT_TOKEN=hvs.xxxxxxxx
./contrib/vault-quickstart.sh

# Локальная установка Vault с авторазблокировкой (после `apt install vault`):
sudo ./contrib/vault-quickstart.sh --local

# То же для OpenBao:
sudo ./contrib/vault-quickstart.sh --cli bao --local
```

Скрипт **не** устанавливает сам бинарный файл Vault или OpenBao - предварительно установите пакет из репозитория дистрибутива или апстрима. После запуска скрипт выведет готовый блок `[vault]` для `config.toml` и строку `VAULT_SECRET_ID` для файла env systemd.

> **Предупреждение о безопасности `--local`:** ключ разблокировки (unseal key) хранится на диске в `/etc/vault.d/unseal-key` (или `/etc/openbao/unseal-key`) с правами `0400 root:root`, а рядом создаётся файл `SECURITY.txt`. Любой, кто имеет права root или чтение этого файла, контролирует хранилище секретов. Такой компромисс допустим для односерверного rustguac (где компрометация root и так означает полную компрометацию), но неприемлем для систем повышенной критичности. В промышленных инсталляциях используйте облачный KMS auto-unseal: [Vault](https://developer.hashicorp.com/vault/docs/configuration/seal) | [OpenBao](https://openbao.org/docs/configuration/seal/).

### Ручная настройка Vault

Приведённые ниже шаги эквивалентны тому, что делает `vault-quickstart.sh`. Используйте их, если хотите понимать все детали или изменить настройки по умолчанию (путь монтирования, имя политики, TTL AppRole).

**1. Включите KV v2** (пропустите, если уже включён):

```bash
vault secrets enable -path=secret kv-v2
```

**2. Создайте политику** для rustguac:

```bash
vault policy write rustguac - <<'EOF'
# Записи Подключений: создание, чтение, обновление, мягкое удаление
path "secret/data/rustguac/*" {
  capabilities = ["create", "read", "update", "delete"]
}

# Получение списков папок/записей и безвозвратное удаление
# - "list" + "read": просмотр дерева Подключений
# - "delete": безвозвратное удаление записей и папок
#   (в KV v2 безвозвратное удаление идёт через metadata/, а не data/)
path "secret/metadata/rustguac/*" {
  capabilities = ["list", "read", "delete"]
}
EOF
```

> **Примечание:** необходимы оба пути в политике. Частая ошибка - пропуск `delete` для пути `metadata/`: это вызывает ошибку «vault access denied» при удалении записей или папок. Подробнее о разделении `data/` и `metadata/` см. в [документации Vault KV v2 API](https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2).

**3. Включите аутентификацию AppRole** и создайте роль:

```bash
vault auth enable approle

vault write auth/approle/role/rustguac \
    token_policies="rustguac" \
    token_ttl=1h \
    token_max_ttl=4h \
    secret_id_ttl=0

# Получить role_id (поместите в config.toml)
vault read auth/approle/role/rustguac/role-id

# Сгенерировать secret_id (передайте в переменной VAULT_SECRET_ID)
vault write -f auth/approle/role/rustguac/secret-id
```

**4. Настройте rustguac:**

```toml
[vault]
addr = "https://vault.example.com:8200"
role_id = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
# mount = "secret"          # Точка монтирования KV v2 (по умолчанию)
# base_path = "rustguac"    # Базовый путь (по умолчанию)
# namespace = "my-ns"       # Vault Enterprise / OpenBao
# instance_name = "prod-1"  # Записи уровня экземпляра
```

Задайте secret ID:

```bash
echo 'VAULT_SECRET_ID=<secret_id>' > /opt/rustguac/env
chmod 600 /opt/rustguac/env
```

### mTLS (аутентификация по клиентскому сертификату)

Если ваш сервер Vault или OpenBao требует взаимный TLS (клиентские сертификаты), добавьте пути к сертификатам в секцию `[vault]`:

```toml
[vault]
addr = "https://openbao.example.com:8200"
role_id = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
ca_cert = "/opt/rustguac/certs/vault-ca.pem"
client_cert = "/opt/rustguac/certs/vault-client.pem"
client_key = "/opt/rustguac/certs/vault-client-key.pem"
```

| Поле | Описание |
|------|----------|
| `ca_cert` | Пользовательский сертификат CA (PEM) для проверки сервера Vault. Нужен при использовании приватного или самоподписанного УЦ. |
| `client_cert` | Клиентский сертификат (PEM), предъявляемый Vault при mTLS. |
| `client_key` | Приватный ключ клиента (PEM). Обязателен при указании `client_cert`. |

Убедитесь, что файлы сертификатов доступны для чтения системному пользователю `rustguac` и имеют ограниченные права доступа:

```bash
mkdir -p /opt/rustguac/certs
cp ca.pem client.pem client-key.pem /opt/rustguac/certs/
chown rustguac:rustguac /opt/rustguac/certs/*
chmod 600 /opt/rustguac/certs/client-key.pem
chmod 644 /opt/rustguac/certs/ca.pem /opt/rustguac/certs/client.pem
```

### Структура путей KV v2

| Путь | Описание |
|------|----------|
| `rustguac/shared/<folder>/.config` | Метаданные папки: `{"allowed_groups":[...], "description":"..."}` |
| `rustguac/shared/<folder>/<entry>` | Запись Подключений (общая для всех экземпляров) |
| `rustguac/instance/<name>/<folder>/<entry>` | Запись конкретного экземпляра (требует `instance_name`) |

### Аутентификация по JWT рабочей нагрузки (Workload JWT)

Vault и OpenBao умеют проверять JWT рабочих нагрузок, включая projected service-account токены Kubernetes. Это аутентифицирует сам сервер rustguac перед хранилищем секретов и не заменяет OIDC-аутентификацию пользователей в браузере.

Настройте точку монтирования JWT auth с издателем рабочей нагрузки и ролью, привязанной к конкретному ServiceAccount и выделенной аудитории (`audience`). Например, используя уже созданную политику `rustguac`:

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

Подставьте реальный issuer URL вашего кластера. Его эндпоинты OIDC discovery и ключей подписи должны быть доступны из хранилища секретов - право на `TokenReview` при этом не требуется. Учтите, что проверка JWT не опрашивает Kubernetes об отзыве: JWT удалённых подов или ServiceAccount остаются действительными до истечения их TTL, а уже выданные сессии Vault/OpenBao живут согласно своему TTL. Делайте оба срока короткими.

Смонтируйте projected-токен в контейнер rustguac (фрагмент манифеста пода):

```yaml
spec:
  serviceAccountName: rustguac
  automountServiceAccountToken: false
  containers:
    - name: rustguac
      # образ и остальные настройки опущены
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

Настройте rustguac без `role_id` и `VAULT_SECRET_ID`:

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

Режим JWT перечитывает файл при каждом входе и переаутентификации, включая ответ `403`. Отсутствующий, пустой или отклонённый JWT не вызывает откат к AppRole. Тот же вложенный блок работает под `vault_shared` и `vault_local` для дополнительных бэкендов.

#### Другие источники идентичности

Тот же блок `[vault.jwt_auth]` работает с любым издателем, который способен проверить Vault или OpenBao. Направьте auth mount на discovery URL или ключи этого издателя, привяжите роль к идентичности нагрузки и передайте токен в rustguac через `path` или `token_command`.

**Nomad.** Запускайте rustguac как задачу Nomad с workload identity, записываемым в файл, и настройте доверие к JWKS Nomad (`https://<nomad>/.well-known/jwks.json`) в auth mount. Nomad обновляет токен примерно на половине его TTL.

```hcl
identity {
  name     = "vault_default"
  aud      = ["vault"]
  ttl      = "1h"
  file     = true
  filepath = "secrets/vault.jwt"
}
```

`filepath` задаётся относительно рабочего каталога задачи; укажите rustguac путь так, как его видит задача (для драйверов `docker` и `exec` каталог секретов - `/secrets`):

```toml
[vault.jwt_auth]
mount = "nomad-jwt"
role = "rustguac"
path = "/secrets/vault.jwt"
```

**SPIRE.** На хосте с агентом SPIRE утилита `spiffe-helper` поддерживает JWT-SVID для нужного `audience` в файле и обновляет его до истечения срока действия. Настройте в auth mount доверие к OIDC discovery серверу SPIRE и привяжите роль к SPIFFE ID rustguac.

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

SPIRE позволяет идентифицировать машину вообще без хранимых секретов, например с помощью TPM (аттестация узла `tpm_devid`), в том числе ВМ Proxmox с виртуальным TPM.

**Облачные ВМ.** Там, где платформа по запросу выдаёт ВМ подписанный токен идентичности (Azure Managed Identity, сервер метаданных GCP), его может получать небольшой скрипт, выводящий токен и ничего больше:

```toml
[vault.jwt_auth]
mount = "azure-jwt"
role = "rustguac"
token_command = ["/opt/rustguac/bin/fetch-vault-jwt"]
```

**Что убирает и что не убирает вход по JWT.** Он устраняет долгоживущий AppRole secret ID с хоста rustguac только тогда, когда за рабочую нагрузку поручается сама платформа (Kubernetes, Nomad, аттестация SPIRE, облачный провайдер). Получение же JWT по клиентскому секрету от провайдера идентификации лишь переносит секрет в другое место.

### Внешне управляемые токены (Vault/OpenBao Agent)

Используйте `token_file`, если другой процесс уже проходит аутентификацию в Vault или OpenBao и поддерживает актуальный файл токена. Это выносит плагины аутентификации и первичные секреты за пределы rustguac. Файл содержит **уже выданный токен Vault/OpenBao**, а не JWT для обмена через `jwt_auth`.

```toml
[vault]
addr = "https://vault.example.com:8200"
mount = "secret"
base_path = "rustguac"
ca_cert = "/run/pki/ca.pem"
token_file = "/run/vault-agent/token"
```

Не указывайте `role_id` и `jwt_auth` - их сочетание с `token_file` запрещено. При подключении rustguac проверяет текущий токен через `GET /v1/auth/token/lookup-self`. Политика токена должна разрешать этот вызов (обычно входит в политику `default`). Недействительный токен оставляет бэкенд отключённым, пока цикл переподключения повторяет попытки, что позволяет восстановить работу после подмены токена агентом. В Unix при запуске также выводится предупреждение, если файл токена доступен на чтение группе или всем пользователям. Переменная `VAULT_SECRET_ID` не нужна. Опция независимо работает в `[vault_shared]` и `[vault_local]`, например когда у каждого бэкенда свой агент, токен и политика минимальных привилегий:

```toml
[vault_shared]
addr = "https://shared-vault.example.com:8200"
token_file = "/run/shared-agent/token"

[vault_local]
addr = "https://local-vault.example.com:8200"
token_file = "/run/local-agent/token"
```

**Пример: ВМ с автоаутентификацией по сертификату.** Запустите Vault Agent или OpenBao Agent как службу на хосте и отдельно настройте роль сертификатной аутентификации и политику KV. Минимальная конфигурация агента:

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

Агент отвечает за вход, продление и переаутентификацию; rustguac нужен только выходной файл (sink), а не приватный ключ агента. Параметр `reload` перечитывает пару сертификат/ключ при попытках аутентификации; выпуск и обновление самого сертификата остаются внешней задачей. Опции для конкретных версий описаны в документации по certificate auto-auth [Vault](https://developer.hashicorp.com/vault/docs/agent-and-proxy/autoauth/methods/cert) и [OpenBao](https://openbao.org/docs/agent-and-proxy/autoauth/methods/cert/). Другие методы auto-auth агента работают так же хорошо: rustguac лишь читает итоговый файл sink.

**Пример: Docker Compose или другой контейнерный рантайм.** Запустите агент рядом с rustguac с общим защищённым каталогом для токена: запись и чтение для агента, только чтение для rustguac. Монтируйте именно **каталог**, а не отдельный файл токена, чтобы атомарная замена файла переименованием была видна внутри контейнера. Согласуйте UID/GID и права так, чтобы rustguac мог читать файл, не делая его доступным всем (`world-readable`). Первичные учётные данные агента держите на отдельном томе, недоступном rustguac. Конфигурация TOML остаётся той же; сам процесс агента в образ rustguac не встроен.

**Пример: существующий менеджер секретов.** Любой доверенный процесс может поддерживать такой же текстовый файл токена. Запишите файл с ограниченными правами во временный файл в том же каталоге и переименуйте поверх целевого sink, чтобы избежать частичного чтения. Записывайте чистый токен, а не response-wrapping обёртку и не JSON-объект.

Поведение во время работы и границы безопасности:

- Файл открывается заново при каждом запросе к Vault, поэтому обновление токена не требует перезапуска. Крайние пробелы и переводы строк обрезаются; пустые, повреждённые, нечитаемые или слишком большие файлы (более 64 КиБ) завершаются отказом без переключения на другой способ аутентификации.
- При ответе `403` rustguac перечитывает файл и повторяет запрос один раз, только если токен в файле изменился. Повтор без изменения содержимого не выполняется. Содержимое файла никогда не пишется в лог.
- rustguac не продлевает и не отзывает внешне управляемые токены и не обращается к эндпоинтам входа. Внешний менеджер должен поддерживать их валидность и вовремя заменять. Наличие читаемого файла само по себе не гарантирует валидности: срок жизни и политики проверяет сервер. Если агент остановится, валидный токен продолжит работать до истечения своего срока.
- Выдавайте токен с минимально необходимыми привилегиями и никогда не используйте root-токен. Токен является предъявительским (bearer) секретом, доступным rustguac; монтирование `ro` защищает от записи, но не от чтения скомпрометированным процессом. Предпочитайте хранилище в памяти (tmpfs) и учитывайте риски свопа и core-дампов. Защищайте родительский каталог от записи недоверенными пользователями.
- Эта опция затрагивает только аутентификацию бэкенда Vault, не меняя SSO пользователей, права доступа папок, пути KV или целевые учётные данные. Прежние опции TLS и `namespace` продолжают действовать.

### Управление токенами

При использовании AppRole или workload JWT rustguac управляет токенами Vault автоматически:

- Аутентифицируется через AppRole (`role_id` + `secret_id`) или настроенный workload JWT при запуске
- Продлевает токены на 50% их TTL
- Переходит к полной переаутентификации при ответах `403 Forbidden`
- Повторяет попытку каждые 30 секунд, если Vault недоступен при старте (не фатально)

При `token_file` жизненным циклом токена управляет внешний процесс, как описано выше. Отсутствующий файл при старте запускает то же периодическое переподключение.

### Поддержка нескольких экземпляров

Когда задан параметр `instance_name`, rustguac видит как общие записи, так и записи, привязанные к своему экземпляру:

- Записи `shared/` видны всем экземплярам rustguac
- Записи `instance/<name>/` видны только названному экземпляру

Это позволяет парку серверов rustguac совместно использовать общую базу и одновременно иметь локальные подключения.

### Типы записей

Записи Подключений могут иметь тип SSH, RDP, VNC, SPICE, консоль Proxmox VE, Web или VDI (см. [Сессии SPICE и Proxmox VE](spice-and-proxmox.md) и [VDI-контейнеры рабочих столов](vdi.md)). Каждая запись хранит:

- Тип подключения и цель (`hostname`, `port`, `url`)
- Учётные данные (`username`, `password`, `private_key`)
- Настройки конкретного протокола (`domain`, `security`, игнорирование сертификата, переопределение дисков)
- **Многошаговую цепочку SSH-туннелей** - опциональный упорядоченный список SSH бастионов для маршрутизации (все типы сессий кроме VDI)
- **Запрашивать учётные данные** - при включении спрашивает логин/пароль при подключении, даже если они сохранены в записи
- **Подключаться без пароля** (RDP и VNC) - подключение без пароля и без запроса, для учётной записи или сервера без пароля, например общего входа киоска или гостя
- **Пакет NLA-аутентификации** (только RDP) - принудительно выбирает Kerberos или NTLM для NLA
- **KDC URL** (только RDP) - URL прокси центра распределения ключей Kerberos
- **Запретить копирование / Запретить вставку** - раздельное отключение буфера обмена (сервер → клиент и клиент → сервер) для записи (все типы сессий)
- **Автозаполнение** (только Web) - предзаполнение встроенной базы автозаполнения Chromium учётными данными с поддержкой `$USERNAME` и `$PASSWORD` и несколькими URL для SSO-цепочек
- **Разрешённые домены** (только Web) - ограничение доменов, доступных в браузере, через блокировку DNS
- **Скрипт входа** (только Web) - серверный скрипт автоматизации сложного входа через CDP после запуска Chromium

### Валидация имён

Имена папок и записей проверяются: допустимы только латинские буквы, цифры, дефисы, подчёркивания и точки, длиной от 1 до 64 символов. Символы `/`, `\`, `..` блокируются для защиты от path traversal в Vault.

### Запрос учётных данных при подключении

Записи Подключений можно настроить на запрос учётных данных в момент подключения. Это удобно для:

- **Записей без сохранённых паролей** - например, RDP-серверов, где каждый пользователь входит под своей учётной записью AD. Администратор задаёт только hostname и порт, а пользователи вводят свои данные при подключении.
- **Записей с сохранёнными учётными данными и включённым запросом** - например, jump-хост, где сохранённый секрет служит резервным, но обычно каждый использует свои данные.

Запрос учётных данных появляется автоматически, когда:
1. В записи включён флажок **Prompt for credentials**, ИЛИ
2. В записи нет сохранённого пароля или приватного ключа и не включён флажок **Подключаться без пароля**

Введённые данные **никогда не сохраняются** - они используются только в текущей сессии и затем уничтожаются.

Для веб-сессий введённые учётные данные подставляются в плейсхолдеры автозаполнения (`$USERNAME`/`$PASSWORD`) и передаются скрипту входа. Подробности см. в [Веб-сессиях](web-sessions.md).

---

## SSH-туннель / Многошаговые jump-хосты

rustguac умеет направлять сессии SSH, RDP, VNC, SPICE, Proxmox VE и веб-браузера через один или несколько SSH бастион-хостов. Это необходимо, когда целевая машина недоступна с сервера rustguac напрямую - например, при доступе к RDP-серверу в изолированном сегменте сети через цепочку бастионов.

### Принцип работы

Каждый jump-хост в цепочке устанавливает SSH-соединение и открывает локальный проброс TCP-порта через SSH-канал `direct-tcpip`. Переходы выстраиваются последовательно:

1. **Шаг 1**: rustguac подключается по SSH к `bastion-1:22`, открывает канал `direct-tcpip` до `bastion-2:22` и слушает локальный TCP-порт
2. **Шаг 2**: rustguac подключается по SSH к `bastion-2:22` (через локальный порт шага 1), открывает канал `direct-tcpip` до `target:3389` и слушает следующий локальный TCP-порт
3. **guacd**: подключается к конечному локальному порту, туннелируемому через всю цепочку к цели

```
rustguac -> [SSH] bastion-1:22 -> [SSH] bastion-2:22 -> [TCP] target:3389
```

Цепочка поднимается последовательно (каждый шаг должен подключиться до старта следующего) и разбирается в обратном порядке по завершении сессии.

### Настройка

#### Записи Подключений

Администраторы настраивают jump-хосты в редакторе записи Подключений. Нажмите «Add Jump Host», чтобы добавить узел в цепочку. У каждого шага задаются собственные учётные данные (`username` + `password` или `private_key`). Схема маршрута наглядно отображает путь туннеля.

Учётные данные jump-хостов хранятся в Vault рядом с остальными данными записи и никогда не отправляются в браузер. При редактировании записи существующие пароли и ключи шагов сохраняются, если форма оставляет их пустыми (слияние учётных данных по индексу шага).

#### Ad-hoc подключения

Пользователи `poweruser` могут добавлять jump-хосты и в ad-hoc подключениях (**Подключиться к хосту** рядом с полем поиска на каждой странице), использующих тот же редактор: нажмите «Add Jump Host» в разделе SSH Tunnel. Для не-администраторов первый jump-хост должен входить в `ssh_allowed_networks`.

### Учётные данные на каждом шаге

Каждый шаг цепочки поддерживает независимую аутентификацию:

| Поле | Описание |
|------|----------|
| `hostname` | Hostname SSH-бастиона (обязательно) |
| `port` | SSH-порт (по умолчанию: 22) |
| `username` | Имя пользователя SSH (обязательно) |
| `password` | Пароль SSH |
| `private_key` | Приватный ключ OpenSSH PEM |

На каждом шаге должен быть указан хотя бы один из параметров: `password` или `private_key`.

### Поддерживаемые типы сессий

| Тип сессии | Поддержка jump-хостов | Примечания |
|------------|-----------------------|------------|
| SSH | Да | Туннель пробрасывается к цели SSH |
| RDP | Да | Туннель пробрасывается к цели RDP |
| VNC | Да | Туннель пробрасывается к цели VNC |
| SPICE | Да | Туннель идёт к TLS-порту SPICE (`tls_port`, или `port`, если TLS-порт не задан) при включённом TLS, иначе к `port`. См. [SPICE и Proxmox VE](spice-and-proxmox.md#ssh-tunnels-and-jump-hosts) |
| Proxmox VE | Да | Два туннеля: к API PVE и к SPICE-прокси, возвращённому Proxmox. См. [SPICE и Proxmox VE](spice-and-proxmox.md#ssh-tunnels-and-jump-hosts) |
| Web | Да | Туннель идёт к хосту и порту URL; URL переписывается на `127.0.0.2:{tunnel_port}` |
| VDI | Не применимо | Контейнер запускается на самом хосте rustguac, поэтому раздел jump-хостов для VDI скрыт |

**Переписывание URL веб-сессий:** при наличии jump-хостов для веб-сессии SSH-туннель пробрасывается к хосту и порту из URL (по схеме: 80 для HTTP, 443 для HTTPS или явный порт). Передаваемый в Chromium URL заменяется на `{scheme}://127.0.0.2:{tunnel_port}{path}`, поэтому для HTTPS-целей появятся предупреждения о несовпадении сертификата. В списке сессий при этом показывается исходный URL.

**Proxmox VE через jump-хосты:** rustguac открывает первую цепочку туннелей к API PVE (`proxmox_url`, порт 8006, если не задан в URL) для запроса консоли, затем вторую цепочку к SPICE-прокси из ответа консоли (порт 3128, если не задан) и направляет guacd на этот локальный проброс. В запросе к API по-прежнему указывается хост API, поэтому его сертификат проверяется так же, как при прямом подключении (см. [Проверка TLS для Proxmox](spice-and-proxmox.md#tls-verification-for-proxmox)). Соединение SPICE TLS проходит внутри `CONNECT`-туннеля прокси, поэтому при включённом `proxmox_verify_tls` сертификат SPICE-сервера всё так же проверяется по CA кластера.

**Белые списки:** при настроенных jump-хостах целевой адрес разрешает бастион, а не rustguac, поэтому сама цель не проверяется по локальным белым спискам сетей. Для ad-hoc сессий от не-администраторов вместо этого проверяется первый jump-хост по `ssh_allowed_networks`; jump-хосты в записях Подключений и в сессиях администраторов не проверяются. См. [Сетевые белые списки](security.md#network-allowlists-ssrf-protection).

### Обратная совместимость

Устаревшие плоские поля jump-хоста (`jump_host`, `jump_port`, `jump_username`, `jump_password`, `jump_private_key`) всё ещё принимаются в API и в существующих записях Vault. При наличии они автоматически преобразуются в массив `jump_hosts` из одного элемента. Если заданы оба варианта, приоритет имеет `jump_hosts`.

### Обработка ошибок

Сообщения об ошибках туннеля включают номер шага для упрощения отладки (например, при сбое 2-го узла в цепочке из 3 будет указан именно «hop 2»). При отказе любого шага все уже установленные предыдущие соединения корректно закрываются.

---

## Скрипты перед подключением (Pre-connect scripts)

Сохранённая запись может запускать скрипт до того, как rustguac установит соединение - например, чтобы включить ВМ через API гипервизора, когда большую часть времени она выключена ([#329](https://github.com/sol1/rustguac/issues/329)). Wake-on-LAN подходит для физических хостов с поддержкой magic-пакета на сетевой карте; скрипт решает все остальные задачи.

В самой записи указывается только имя скрипта. Скрипты хранятся в `pre_connect_scripts_dir` (по умолчанию `/opt/rustguac/pre-connect`), и запускать можно только исполняемые файлы из этого каталога, поэтому редактирование Подключений не позволяет выполнить произвольную программу. Каталог должен принадлежать `root` без прав записи для пользователя `rustguac`:

```bash
sudo install -d -m 0755 /opt/rustguac/pre-connect
sudo install -m 0755 power-on.sh /opt/rustguac/pre-connect/
```

В редакторе записи выберите скрипт в поле **Перед подключением выполнить** (`pre_connect_script` в API). Он запускается при подключении пользователя к записи (из Подключений или по ссылке быстрого подключения) до создания сессии и не запускается повторно при клике, переиспользующем ту же ожидающую сессию. Никогда не выполняется для ad-hoc подключений или рабочих столов VDI.

### Что получает скрипт

- **stdin:** JSON с полями `scope`, `folder`, `entry`, `protocol`, `session_type`, `hostname`, `port` (порт записи или стандартный порт протокола: 22, 3389, 5900) и `user` (кто подключается). Учётные данные записи не передаются никогда.
- **Переменные окружения:** те же данные в виде `RUSTGUAC_SCOPE`, `RUSTGUAC_FOLDER`, `RUSTGUAC_ENTRY`, `RUSTGUAC_PROTOCOL`, `RUSTGUAC_SESSION_TYPE`, `RUSTGUAC_HOSTNAME`, `RUSTGUAC_PORT` и `RUSTGUAC_USER`, а также `PATH`, `LANG` и `HOME`. Остальное окружение rustguac не наследуется (так как оно содержит секреты вроде `VAULT_SECRET_ID`), поэтому при необходимости API-токена скрипт читает его из собственного файла.
- Запускается от имени пользователя `rustguac` в собственной группе процессов с рабочим каталогом `pre_connect_scripts_dir`.

### Что решает скрипт

- **Код возврата 0:** подключение продолжается.
- **Любой другой код:** подключение прерывается с ошибкой `pre-connect script "power-on.sh" failed (exit N): <последняя строка stderr>`, поэтому выводите причину для пользователя в stderr. Весь stderr целиком попадает в лог rustguac.
- **Выполняется дольше `pre_connect_timeout_secs`** (по умолчанию 120): скрипт и все порождённые им процессы принудительно завершаются, а подключение завершается ошибкой.

Подключение ожидает завершения скрипта, поэтому скрипт запуска ВМ должен также дождаться готовности её порта (см. ниже), а не спать фиксированное число секунд.

### Пример: запуск ВМ в Proxmox

```bash
#!/bin/bash
# /opt/rustguac/pre-connect/power-on.sh
# Запускает ВМ с именем, совпадающим с записью, и ждёт ответа её порта RDP или SSH.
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

## Аутентификация RDP Kerberos NLA

rustguac поставляется с пропатченным `guacd`, поддерживающим Kerberos NLA (Network Level Authentication). Это позволяет RDP-сессиям проходить аутентификацию через Kerberos вместо NTLM, что особенно важно по мере отказа Microsoft от NTLM.

### Контекст

Windows NLA обычно согласует протокол аутентификации сам и по умолчанию часто выбирает NTLM. Microsoft объявила поэтапный отказ от NTLM:

- **Этап 1** (текущий): аудит и оповещения
- **Этап 2** (2-е полугодие 2026): новые возможности Kerberos, блокировка NTLMv1 по умолчанию
- **Этап 3** (будущее): отключение NTLM по умолчанию

Учётные записи AD из группы безопасности **Protected Users** уже не могут использовать NTLM вообще. Настройка `auth_pkg` принудительно выбирает Kerberos для NLA, обеспечивая совместимость и работу с учётными записями Protected Users.

### Принцип работы

FreeRDP не реализует собственный стек Kerberos. Цепочка вызовов:

```
guacd -> libfreerdp3 -> libwinpr3 (SSPI/Negotiate) -> libgssapi_krb5 -> libkrb5 (MIT Kerberos)
```

Слой WinPR в FreeRDP реализует Windows SSPI поверх системных библиотек MIT Kerberos. Это означает, что он читает `/etc/krb5.conf`, использует системный кеш учётных данных и учитывает переменные окружения `KRB5_CONFIG` и `KRB5_TRACE`. Имя пользователя и пароль по-прежнему требуются - Kerberos заменяет сетевой протокол аутентификации (NTLM → Kerberos), а не ввод учётных данных.

### Настройка на уровне записи

Эти параметры задаются в веб-интерфейсе администратора на конкретной записи Подключений:

| Настройка | Значения | Описание |
|-----------|----------|----------|
| **NLA Auth Package** | `(default)`, `ntlm`, `kerberos` | Принудительный выбор метода NLA-аутентификации. По умолчанию клиент и сервер согласуют метод автоматически. |
| **KDC URL** | URL | URL KDC или KDC Proxy. Переопределяет DNS SRV и `krb5.conf` при поиске KDC. |
| **Prompt for credentials** | флажок | Запрашивать логин/пароль/домен у пользователя при подключении. |
| **Подключаться без пароля** | флажок | Подключение с именем пользователя из записи, без пароля и без запроса, для учётной записи без пароля, например общего входа киоска или гостя. Windows отклоняет сетевой вход в учётные записи с пустым паролем, если не отключена политика «Учетные записи: разрешить использование пустых паролей только при консольном входе». |

### Системные требования

#### Пакеты

В Debian 13 рантайм-библиотеки Kerberos (`libkrb5-3`, `libgssapi-krb5-2`) уже установлены как зависимости FreeRDP 3 (`libwinpr3-3`). Дополнительные пакеты для работы Kerberos не требуются.

Для **тестирования и отладки** установите пользовательские утилиты Kerberos:

```bash
apt install krb5-user
```

Пакет устанавливает `kinit`, `klist`, `kdestroy` и создаёт `/etc/krb5.conf`.

#### Сетевые требования

| Порт | Направление | Назначение |
|------|-------------|------------|
| TCP 88 | guacd -> Domain Controller | Запросы Kerberos AS-REQ/TGS-REQ |
| TCP 443 | guacd -> KDC Proxy | HTTPS-туннель KDC Proxy (только при использовании `kdc-url`) |
| TCP 3389 | guacd -> цель RDP | Подключение RDP |

При использовании **KDC Proxy URL** (`kdc-url`) прямой доступ к порту 88 не требуется. Протокол KDC Proxy туннелирует сообщения Kerberos поверх HTTPS, что идеально, когда сервер guacd находится в другой сети относительно контроллера домена.

#### Синхронизация времени

Допустимое расхождение часов (clock skew) в Kerberos по умолчанию составляет **5 минут**. Убедитесь, что на сервере rustguac настроен NTP:

```bash
timedatectl status   # проверить синхронизацию времени
```

#### Требования к DNS

**Hostname целевого RDP-сервера ОБЯЗАТЕЛЬНО должен быть полным доменным именем (FQDN).** Kerberos строит Service Principal Name (`TERMSRV/server.example.com@REALM`) из имени хоста. Указание IP-адресов или коротких NetBIOS-имён приведёт к ошибке получения билета Kerberos.

Для автоматического обнаружения KDC (без `kdc-url` и `krb5.conf`) в домене должны быть DNS-записи SRV:

```
_kerberos._tcp.EXAMPLE.COM.  SRV  0 0 88  dc1.example.com.
```

Сам сервер guacd не обязан быть введён в домен - ему нужен только сетевой доступ к KDC.

### Поиск KDC: три варианта

FreeRDP/libkrb5 ищет KDC в следующем порядке приоритета:

**Вариант 1: KDC Proxy URL (проще всего для удалённых сетей)**

Укажите в поле **KDC URL** на записи Подключений адрес вашего KDC Proxy (например, `https://dc.example.com/KdcProxy`). Это полностью обходит DNS SRV и `krb5.conf`. Эту роль может выполнять служба KDC Proxy Service на Windows Server.

**Вариант 2: записи DNS SRV (проще всего внутри доменной сети)**

Если сервер guacd использует DNS-серверы домена и существуют записи `_kerberos._tcp.REALM`, Kerberos обнаружит KDC автоматически без настройки на хосте guacd.

**Вариант 3: `/etc/krb5.conf` (явная конфигурация)**

Если DNS SRV недоступны и KDC Proxy не используется, создайте `/etc/krb5.conf`:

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

Важные замечания по `krb5.conf`:

- **Задавайте области (realms) как в верхнем, так и в нижнем регистре** - GSSAPI в Linux чувствителен к регистру (в отличие от Windows)
- **Используйте префикс `tcp/`** в записях KDC для принудительного TCP-транспорта (избегает проблем с размером UDP-ответов)
- **Сломанный `krb5.conf` хуже его отсутствия** - если `krb5.conf` указывает на недоступный KDC, FreeRDP 3 может **бесконечно зависать** при аутентификации (взаимная блокировка в слое SSPI/Negotiate). Удалите или исправьте устаревший `krb5.conf`.

### Формат имени пользователя

Используйте **формат UPN**: `user@EXAMPLE.COM` (например, `jdoe@CORP.EXAMPLE.COM`). В GSSAPI на Linux он работает надёжнее формата `DOMAIN\user`.

В поле **Домен** укажите имя домена AD (например, `EXAMPLE.COM`).

### Пример: RDP-запись с Kerberos

Создайте запись Подключений с параметрами:

- **Type**: RDP
- **Hostname**: `fileserver.corp.example.com` (обязательно FQDN)
- **Port**: 3389
- **Security**: NLA
- **NLA Auth Package**: Kerberos
- **KDC URL**: `https://dc.corp.example.com/KdcProxy` (если KDC недоступен напрямую)
- **Prompt for credentials**: включено (пользователи вводят свои учётные данные AD)
- **Domain**: `CORP.EXAMPLE.COM`

При подключении пользователю будет предложено ввести логин, пароль и домен, а аутентификация на целевой машине пройдёт через Kerberos NLA.

### Детали патча guacd

Поддержка Kerberos NLA добавляется патчем `002-kerberos-nla.patch`, вводящим три параметра подключения в RDP-обработчик guacd:

| Параметр | Настройка FreeRDP 3 | Описание |
|----------|---------------------|----------|
| `auth-pkg` | `AuthenticationPackageList` | `kerberos` задаёт `!ntlm,kerberos`; `ntlm` задаёт `ntlm,!kerberos`; пустое значение включает согласование |
| `kdc-url` | `KerberosKdcUrl` | URL KDC или KDC Proxy - переопределяет DNS SRV и `krb5.conf` |
| `kerberos-cache` | `KerberosCache` | Путь к файлу кеша учётных данных (`ccache`) - расширенное применение |

Патч основан на апстримной работе [GUACAMOLE-2057](https://issues.apache.org/jira/browse/GUACAMOLE-2057) (PR `guacamole-server` #581) и адаптирован под FreeRDP 3.x на Debian 13 (удалён код для FreeRDP 2, исправлена утечка памяти `guac_strdup()` и опечатки).

### Устранение неполадок

**Включение трассировки Kerberos** через файл окружения rustguac:

```bash
echo 'KRB5_TRACE=/dev/stderr' >> /opt/rustguac/env
sudo systemctl restart rustguac
# Просмотр трассировки:
journalctl -u rustguac -f
```

**Ручная проверка Kerberos** с сервера guacd:

```bash
# Проверка записей DNS SRV
dig SRV _kerberos._tcp.EXAMPLE.COM

# Проверка получения билета
kinit user@EXAMPLE.COM
klist

# Прямая проверка RDP через xfreerdp3
xfreerdp3 /v:server.example.com /u:user@EXAMPLE.COM /d:EXAMPLE.COM \
  /auth-pkg-list:'!ntlm,kerberos' /cert:ignore
```

**Частые проблемы:**

| Проблема | Причина | Решение |
|----------|---------|---------|
| Подключение зависает намертво | Некорректный `/etc/krb5.conf` с недоступными KDC | Удалите или исправьте `krb5.conf`, либо используйте `kdc-url` |
| «Authentication failed» | Неверный формат логина, недоступен KDC или неверный домен | Используйте UPN (`user@REALM`), проверьте связность с KDC |
| «Clock skew too great» | Расхождение времени более чем на 5 минут | Настройте NTP: `timedatectl set-ntp true` |
| Ошибка Kerberos без отката к NTLM | `auth-pkg = kerberos` отключает NTLM | Почините настройку Kerberos или оставьте значение по умолчанию (negotiate) |
| «Cannot resolve host» / сбой SPN | В `hostname` RDP указан IP или короткое имя | Используйте FQDN (`server.example.com`, а не `server` или `10.0.1.5`) |
| TGT получен, но TGS не выдаётся | Несовпадение SPN - hostname не соответствует объекту компьютера в AD | Проверьте, что hostname совпадает с DNS-именем компьютера в AD |

---

## Диски / Передача файлов / Шифрование LUKS

rustguac поддерживает передачу файлов для сессий RDP и SSH.

### Перенаправление дисков RDP

Когда передача дисков включена, каждая RDP-сессия получает собственный каталог внутри `drive_path`. guacd подключает его как виртуальный диск в удалённой сессии Windows (например, «Shared Drive» в Проводнике).

- Файлы являются **временными** - каталог сессии удаляется после её завершения (настраивается)
- В Windows диск отображается как сетевой диск
- Загрузку и скачивание можно включать/отключать независимо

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
printing_method = "download" # или "trigger_print" для локального диалога печати браузера
```

#### Поведение при очистке

| Настройка | По умолчанию | Действие |
|-----------|--------------|----------|
| `cleanup_on_close` | `true` | Удалять ли каталог диска сессии после её завершения. Значение `false` оставляет файлы на диске (в подкаталоге с UUID сессии внутри `drive_path`). |
| `retention_secs` | `0` | При `cleanup_on_close = true` - сколько секунд ждать после окончания сессии перед удалением каталога. `0` удаляет сразу. **Не действует при `cleanup_on_close = false`** - без очистки таймер хранения не запускается. |

Каждая сессия получает собственный подкаталог с UUID в `drive_path`, поэтому файлы не сохраняются *между* сессиями даже при `cleanup_on_close = false`. Межсессионное хранение (модель «личного диска») сейчас не поддерживается; флаг управляет лишь тем, остаются ли на диске артефакты завершившейся сессии.

### SSH SFTP

Для SSH-сессий передача файлов по SFTP идёт напрямую между браузером и целевым SSH-сервером через guacd. Файлы на сервере rustguac не сохраняются.

### Шифрование LUKS

Хранилище дисков RDP (`drive_path`) можно разместить на зашифрованном томе LUKS. Ключ шифрования хранится в Vault, а том открывается только на время работы rustguac.

```toml
[drive]
enabled = true
drive_path = "/mnt/rustguac-drives"
luks_device = "/opt/rustguac/drives.luks"
luks_name = "rustguac-drives"
luks_key_path = "rustguac/luks-key"
```

#### Жизненный цикл LUKS

При запуске:
1. Ключ шифрования считывается из Vault KV
2. Контейнер LUKS открывается через `sudo cryptsetup open --type luks --key-file=-`
3. Сопоставленное блочное устройство монтируется в `drive_path`
4. Назначается владелец `rustguac`

При остановке:
1. Том размонтируется
2. Контейнер LUKS закрывается через `sudo cryptsetup close`

Ключ передаётся `cryptsetup` через stdin - никогда в командной строке и не на диск.

#### Настройка

Запустите интерактивный скрипт настройки:

```bash
sudo /opt/rustguac/bin/drive-setup.sh
```

Он создаст файл-контейнер LUKS, сгенерирует случайный ключ шифрования, сохранит его в Vault и настроит нужные правила `sudoers`.

#### Правила sudoers

Пользователю `rustguac` требуются конкретные разрешения `sudo` для операций LUKS (настраиваются автоматически в `/etc/sudoers.d/rustguac-drive`):

```
rustguac ALL=(root) NOPASSWD: /usr/sbin/cryptsetup open --type luks --key-file=- <device> <name>
rustguac ALL=(root) NOPASSWD: /usr/sbin/cryptsetup close <name>
rustguac ALL=(root) NOPASSWD: /usr/bin/mount -o nosuid\,nodev\,noexec /dev/mapper/<name> <mount_point>
rustguac ALL=(root) NOPASSWD: /usr/bin/umount <mount_point>
rustguac ALL=(root) NOPASSWD: /usr/bin/chown -h <uid>\:<gid> <mount_point>
```

Здесь `<uid>` и `<gid>` обозначают числовые идентификаторы пользователя rustguac (`id -u rustguac`, `id -g rustguac`). Каждое правило задает точную команду. Никогда не используйте в них шаблон (`*`): в sudoers шаблон совпадает и с пробелами, поэтому правило вида `chown *:* <mount_point>` позволяет пользователю rustguac добавить к команде любой файл и стать его владельцем, то есть получить root. drive-setup.sh до версии 1.17.4 устанавливал такое правило; обновление пакета переписывает его. Файл LUKS-контейнера принадлежит root, так как его открывает только `sudo cryptsetup`. `mount` и `chown` следуют по символическим ссылкам, поэтому точка монтирования должна находиться в каталогах, которые принадлежат root и недоступны другим пользователям на запись (как стандартная `/mnt/rustguac-drives`); в другом месте rustguac монтировать откажется. Если вы написали эти правила вручную в файле, отличном от `/etc/sudoers.d/rustguac-drive`, замените их приведёнными выше при обновлении до 1.17.4: команда mount теперь передаёт `-o nosuid,nodev,noexec`, что старые правила не разрешают.

---

## Обратный прокси HAProxy

Пример конфигурации HAProxy приведён в файле `haproxy.example.cfg`. Это рекомендуемый шаблон развёртывания в продакшене.

Примеры для nginx, Caddy, Apache и Traefik см. в [reverse-proxies.md](reverse-proxies.md) - там же описана особенность с `%2F`, если возникают ошибки 404 для вложенных подпапок.

### Возможности

- **Терминация TLS** на HAProxy с современными шифрами (TLS 1.2+, ECDHE)
- **Перенаправление HTTP → HTTPS**
- **Обработка `X-Forwarded-For`** - очищает входящие заголовки и добавляет реальный IP клиента
- **Поддержка WebSocket** - `timeout tunnel 8h` для долгих сессий и `h2-workaround-bogus-websocket-clients`, чтобы WebSocket работал поверх HTTP/1.1 (без этого сессии в Firefox обрываются при включённом HTTP/2; см. [reverse-proxies.md](reverse-proxies.md#websockets-over-http2))
- **Проверки работоспособности** через `/api/health`
- **Защита от Slowloris** - `timeout http-request 10s`
- **Заголовок HSTS** - `max-age=31536000; includeSubDomains`

### Минимальный пример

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

rustguac должен доверять IP-адресу HAProxy:

```toml
trusted_proxies = ["127.0.0.1/32"]
```

### Двойное шифрование TLS

В конфигурации по умолчанию трафик на loopback шифруется дважды:
1. HAProxy терминирует TLS-соединение клиента
2. HAProxy подключается к rustguac по TLS (используя собственный самоподписанный сертификат rustguac)

Это дополнительная эшелонированная защита для сред, где требуется шифрование даже локального трафика.

---

## Доступ Zero-Trust через Knocknoc

[Knocknoc](https://knocknoc.io) обеспечивает сетевой контроль доступа на основе идентификации. Интеграция работает на уровне HAProxy: `knocknoc-agent` динамически добавляет и удаляет IP-адреса клиентов в ACL HAProxy через сокет администрирования.

### Принцип работы

1. Пользователь проходит аутентификацию через Knocknoc (SSO, MFA и т. д.)
2. `knocknoc-agent` добавляет IP пользователя в ACL #600 HAProxy через админский сокет
3. HAProxy разрешает доступ к странице входа (только путь `/`)
4. Пользователь входит через OIDC (собственный уровень аутентификации rustguac)
5. Когда сессия Knocknoc истекает, IP удаляется из ACL

### Что защищается Knocknoc

Через Knocknoc закрывается только главная страница (`/`). Все остальные маршруты проходят напрямую к собственной аутентификации rustguac:

- `/api/*` - аутентификация по API-ключу или сессии OIDC
- `/auth/*` - процесс входа / callback OIDC
- `/ws/*` - WebSocket-подключения (аутентификация сессии)
- `/share/*` - ссылки совместного доступа (аутентификация по share-токену)

Благодаря этому OIDC callback и ссылки совместного доступа работают, даже если пользователь не проходил через Knocknoc, в то время как интерфейс входа скрыт от сканеров и ботов.

### Конфигурация HAProxy

```
# Админский сокет для knocknoc-agent
stats socket /run/haproxy/admin.sock mode 0660 level admin

# Динамический ACL (ID 600 должен совпадать с настройкой Knocknoc)
acl knoc_rustguac src -u 600
acl is_root path /

# Закрыть только главную страницу
use_backend rustguac if is_rustguac is_root knoc_rustguac
use_backend denied   if is_rustguac is_root
use_backend rustguac if is_rustguac
```

### Проверка состояния ACL

```bash
echo "show acl #600" | socat stdio /run/haproxy/admin.sock
```
