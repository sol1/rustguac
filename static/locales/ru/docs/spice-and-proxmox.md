---
source_sha256: dee2de9a10343a54eea49ce1cc8eb99d26b99006408440471cc6a628f6900fe1
---

# Сессии SPICE и Proxmox VE

rustguac поддерживает два типа сессий на базе протокола удалённого рабочего стола SPICE:

- **SPICE** (`spice`) подключается напрямую к серверу SPICE, например к консоли ВМ libvirt/QEMU. Вы задаёте хост, порт и при необходимости пароль, а также настройки TLS, CA, subject сертификата и SPICE-прокси.
- **Консоль Proxmox VE** (`proxmox`) открывает консоль ВМ в Proxmox VE. Вы задаёте URL API PVE, ID виртуальной машины и API-токен. При подключении rustguac запрашивает у API Proxmox одноразовый SPICE-тикет и подключается по нему. API-токен - единственный секрет, который сохраняется.

Оба типа работают через SPICE-плагин guacd, поэтому браузеру не нужен отдельный SPICE-клиент или плагин.

Для ВМ Proxmox VE используйте тип «Proxmox VE console», а не обычный SPICE. SPICE-тикеты Proxmox одноразовые и истекают примерно через 30 секунд, поэтому пароль, сохранённый в обычной записи SPICE, работать не сможет. Тип Proxmox получает новый тикет при каждом подключении.

## Требования

### guacd с поддержкой SPICE

Для работы SPICE требуется плагин guacd `libguac-client-spice`. В апстримном guacamole-server его ещё нет. rustguac добавляет его собственным патчем `008-spice-protocol.patch`, содержащим апстримный PR [apache/guacamole-server#688](https://github.com/apache/guacamole-server/pull/688) (GUACAMOLE-261). Для сборки требуется `libspice-client-glib-2.0-dev`, а guacd должен быть сконфигурирован с флагом `--with-spice`. Для запуска нужен пакет `libspice-client-glib-2.0-8`. См. [патчи guacamole-server](installation.md#guacamole-server-patches).

| Способ установки | Наличие SPICE во встроенном guacd |
|------------------|-----------------------------------|
| Пакет Debian (`.deb`) | Да, начиная с **v1.12.0**. Пакеты с v1.9.0 по v1.11.0 собирались без SPICE. |
| Образ Docker | Да, начиная с **v1.9.8**. Образы с v1.9.0 по v1.9.7 собирали плагин, но не включали рантайм-библиотеку, с которой он слинкован ([#195](https://github.com/sol1/rustguac/issues/195)). |
| `install.sh` (bare metal, Debian 13) | Да. Устанавливает `libspice-client-glib-2.0-dev` и собирает guacd с `--with-spice`. |
| RPM (`build-rpm.sh`) | Не гарантируется. Сборка RPM не передаёт `--with-spice` и не запускает проверку плагинов. |

Скрипт `configure` у guacd молча пропускает протокол при отсутствии нужной библиотеки, даже если передан флаг `--with-spice`. Именно так плагин SPICE отсутствовал в упомянутых выше `.deb`-сборках. Сборки Docker, `.deb` и `install.sh` теперь запускают `scripts/check-guacd-plugins.sh` после `make install`, и сборка завершается ошибкой, если отсутствует плагин rdp, ssh, vnc или spice, либо `guacenc`.

Проверка существующей установки:

```bash
ls /opt/rustguac/lib/libguac-client-spice.so*
ldd /opt/rustguac/lib/libguac-client-spice.so.0 | grep "not found"
```

Первая команда должна показать файл плагина, вторая не должна вывести ничего. Если подключение SPICE или Proxmox завершается сбоем, а guacd пишет в лог `Support for protocol "spice" is not installed`, рабочий плагин SPICE отсутствует. Обновитесь до релиза, в котором он есть (см. таблицу выше).

### Сетевой доступ

| Откуда | Куда | Кем используется |
|--------|------|------------------|
| guacd | `hostname` и порт сервера SPICE (или TLS-порт) | SPICE |
| rustguac | API PVE, обычно `https://<node>:8006` | Proxmox VE |
| guacd | SPICE-прокси, возвращённый Proxmox, обычно `http://<node>:3128` | Proxmox VE |

rustguac и guacd работают на одном хосте или в одном контейнере. rustguac также самостоятельно разрешает `hostname` для проверки [белого списка сетей](#network-allowlists). Доступности одного только порта 8006 для Proxmox недостаточно: сама консоль идёт через SPICE-прокси на порту 3128 ([#218](https://github.com/sol1/rustguac/issues/218)).

### Vault (для записей Подключений)

Записи Подключений, включая API-токен Proxmox, хранятся в Vault или OpenBao (см. [Подключения Vault / OpenBao](integrations.md#vault--openbao-connections)). Без Vault можно создавать оба типа сессий в режиме ad-hoc через [API](#ad-hoc-sessions-via-the-api).

## Записи SPICE

Администраторы создают записи в редакторе Подключений: выберите **New Entry** и укажите **Type** = **SPICE**.

| Поле | Поле записи | Описание |
|------|-------------|----------|
| Hostname | `hostname` | Имя хоста или IP-адрес сервера SPICE (обязательно) |
| Port | `port` | Порт SPICE (по умолчанию 5900) |
| Password | `password` | Пароль / тикет SPICE. Хранится в Vault и никогда не отправляется в браузер. |
| Color depth | `color_depth` | 8, 16, 24 или 32 бита. По умолчанию 24 бита. |
| Connect using TLS | `spice_tls` | Подключаться по TLS. См. [SPICE TLS](#spice-tls). |
| TLS port | `spice_tls_port` | TLS-порт сервера, если он отличается от Port |
| Ignore certificate | `ignore_cert` | Принимать любой сертификат TLS (небезопасно) |
| CA certificate | `spice_ca_cert` | PEM-сертификат УЦ (CA) для проверки TLS-сертификата сервера (опционально) |
| Certificate subject | `spice_cert_subject` | Ожидаемый subject TLS-сертификата, например `OU=..., CN=...` (опционально) |
| Proxy | `spice_proxy` | URL SPICE-прокси, например `http://proxy.example.com:3128` (опционально). Только для записей и администраторов: в ad-hoc сессиях не-администраторов игнорируется. Прокси `http://` передаётся guacd в виде адреса, в который он разрешается. |
| Prompt for credentials at connect time | `prompt_credentials` | Запрашивать учётные данные при подключении вместо использования сохранённых |

Запись SPICE без сохранённого пароля также запрашивает его при подключении: кнопка на ней называется **Login...** вместо **Connect**. Введённые данные используются только для этой сессии и нигде не сохраняются (см. [Запрос учётных данных](integrations.md#credential-prompting)).

В редакторе нет поля Monitors для записей SPICE. Чтобы выделить SPICE-записи больше одного монитора, задайте `max_monitors` через [API записей](api.md#post-apiaddressbookfoldersscopefolderentries-admin) (см. [Мультимониторность](#multi-monitor)). Последующее сохранение записи через редактор снова удалит `max_monitors`, поэтому устанавливайте его в последнюю очередь.

## Записи консоли Proxmox VE

Установите **Type** в значение **Proxmox VE console**.

| Поле | Поле записи | Описание |
|------|-------------|----------|
| PVE API URL | `proxmox_url` | Базовый URL API PVE со схемой и портом, например `https://pve.example.internal:8006` (обязательно). Только схема, хост и порт: URL с путём, query или именем пользователя отклоняется. |
| Node | `proxmox_node` | Узел кластера, на котором работает ВМ. Опционально: оставьте пустым для [автоопределения](#node-auto-detection). |
| VM ID | `proxmox_vmid` | ID QEMU ВМ, консоль которой открывается (обязательно) |
| Token ID | `proxmox_token_id` | ID API-токена, `user@realm!tokenid`, например `rustguac@pve!rustguac` |
| Token secret | `proxmox_token_secret` | Секрет API-токена (часть UUID), например `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`. Только запись: см. [Как хранится токен](#how-the-token-is-stored). |
| Color depth | `color_depth` | 8, 16, 24 или 32 бита. По умолчанию 24 бита. |
| Monitors | `max_monitors` | От 1 до 4 в редакторе. Гостевая ОС должна поддерживать несколько дисплеев SPICE (head). См. [Мультимониторность](#multi-monitor). |
| Verify the PVE cluster TLS certificate | `proxmox_verify_tls` | По умолчанию включено (запись без этого поля проверяет сертификат). См. [Проверка TLS для Proxmox](#tls-verification-for-proxmox). |

В списке записей столбец Host показывает URL API и VM ID (`https://pve.example.internal:8006 · VM 100`). Столбец User показывает Token ID. Записи Proxmox никогда не запрашивают учётные данные: токена достаточно.

## Общие настройки записей

К обоим типам применимы следующие секции редактора:

- **Clipboard**: *Disable clipboard copy* и *Disable paste* передаются SPICE-плагину guacd как `disable-copy` / `disable-paste` (см. [Управление буфером обмена](security.md#clipboard-control)).
- **Recording Settings**: rustguac записывает сессии SPICE и Proxmox так же, как любые другие, в формате Guacamole; переопределения на уровне записи работают аналогично. Запись typescript поддерживается только для SSH.
- **SSH Tunnel / Jump Hosts**: см. [SSH-туннели и jump-хосты](#ssh-tunnels-and-jump-hosts).

Для этих типов редактор не отображает настройки передачи файлов, Wake-on-LAN, RemoteApp или Video Performance. Звук для сессий SPICE отключён: rustguac всегда передаёт guacd `enable-audio=false`.

## API-токен Proxmox

### Формат и права

API-токен Proxmox состоит из двух частей:

- **Token ID**: `user@realm!tokenid`, например `rustguac@pve!rustguac`. Эта часть не является секретом, и rustguac отображает её в списке Подключений.
- **Token secret**: UUID вида `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`.

rustguac объединяет их в строку `user@realm!tokenid=secret` и отправляет в каждом запросе к API PVE в заголовке `Authorization: PVEAPIToken=...`.

На целевой ВМ токену необходимы права:

| Право | Зачем нужно |
|-------|-------------|
| `VM.Console` | Открытие консоли (вызов `spiceproxy`) |
| `VM.Audit` | [Автоопределение узла](#node-auto-detection), когда поле Node оставлено пустым |

Если секрет пуст, rustguac воспринимает Token ID как полную строку `id=secret`. API допускает такой формат, но не используйте его в записях Подключений: Token ID отображается в списке Подключений и возвращается в браузер, поэтому помещённый туда секрет будет раскрыт. Используйте два отдельных поля.

### Как хранится токен

- Токен сохраняется вместе с остальными полями записи в Vault, например по пути `rustguac/shared/<folder>/<entry>` (см. [Структура путей KV v2](integrations.md#kv-v2-path-structure)).
- Секрет работает в режиме **только запись (write-only)**. Ни один эндпоинт чтения его не возвращает. Вместо этого записи содержат булево поле `has_proxmox_token_secret`, а редактор показывает в поле Token secret подсказку *(leave blank to keep existing)*.
- Сохранение в редакторе с пустым полем секрета оставляет прежний секрет нетронутым. Обновления через API без поля `proxmox_token_secret` также сохраняют его (см. [`PUT .../entries/:entry`](api.md#put-apiaddressbookfoldersscopefolderentriesentry-admin)).
- Перемещение или клонирование записи выполняется на сервере из сохранённых данных, поэтому секрет токена переносится вместе с записью (начиная с v1.10.3).
- SPICE-тикет никогда не сохраняется - rustguac запрашивает новый при каждом подключении.

### Автоопределение узла

API консоли привязан к конкретному узлу (`/nodes/{node}/qemu/{vmid}/spiceproxy`). Если поле **Node** пустое, rustguac сначала вызывает `GET /api2/json/cluster/resources?type=vm` и берёт поле `node` у ВМ с указанным ID. Такой же поиск выполняет веб-интерфейс Proxmox. В этом случае **PVE API URL** можно направить на любой узел кластера и указать только VM ID - консоль продолжит открываться даже после миграции ВМ на другой узел.

Если поиск не находит ВМ, подключение завершается ошибкой `VM <id> not found in the cluster (check the VM id, or that the token can see it)`. Это означает, что неверен VM ID или у токена нет права `VM.Audit` на данную ВМ.

### Схема одноразового SPICE-тикета и прокси

При каждом подключении выполняется следующая последовательность:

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

1. rustguac читает запись и её токен из Vault (или берёт их из ad-hoc запроса).
2. Если поле Node пустое, rustguac определяет узел по VM ID.
3. rustguac вызывает эндпоинт `spiceproxy`. Ответ содержит:
   - `host`: непрозрачный токен маршрутизации (`pvespiceproxy:...`), по которому SPICE-прокси находит ВМ
   - `proxy`: URL прокси для подключения
   - `tls-port`: TLS-порт
   - `password`: одноразовый тикет
   - `ca`: корневой сертификат (CA) кластера
   - `host-subject`: ожидаемый subject сертификата
4. rustguac сразу передаёт эти данные в guacd в рамках того же запроса. Тикет действителен около 30 секунд и рассчитан на одно использование. rustguac никогда не пишет в лог ни токен, ни тикет. При сбое запроса к Proxmox ошибка содержит HTTP-статус и подсказку, а собственное сообщение Proxmox пишется только в лог rustguac; тикет возвращается только при успешном ответе и никогда не попадает ни в сообщения об ошибках, ни в лог.
5. guacd подключается к SPICE-прокси, который перенаправляет соединение на консоль ВМ. Proxmox SPICE работает только по TLS, поэтому rustguac передаёт guacd только TLS-порт.

URL прокси - это то, что возвращает сам Proxmox, причём Proxmox отдаёт **имя узла**, а не адрес, указанный в `proxmox_url` (например, `http://pve.example.internal:3128`). rustguac не отправляет переопределение `proxy`, поэтому Proxmox выбирает прокси сам - по умолчанию узел, обработавший API-запрос. Если вы не используете jump-хосты, машина, на которой запущены rustguac и guacd, должна уметь разрешать это имя и соединяться с ним по порту 3128.

В списке «Активные сессии» в качестве hostname для сессии Proxmox показывается токен маршрутизации Proxmox (`pvespiceproxy:...`), а не имя узла.

## SPICE TLS

### Прямые записи SPICE

| Настройка | Действие |
|-----------|----------|
| **Connect using TLS** выкл. | Обычный SPICE к `hostname:port`. |
| **Connect using TLS** вкл. | rustguac передаёт guacd только TLS-порт и не передаёт обычный порт, так что соединение идёт строго по TLS. **TLS port** - порт TLS на сервере. Если он пуст, используется **Port**. |
| **CA certificate** | PEM-сертификат УЦ (CA) для проверки сертификата сервера, если он подписан не публичным УЦ (например, УЦ libvirt или кластера Proxmox). |
| **Certificate subject** | Закрепляет ожидаемый subject сертификата, например `OU=PVE Cluster Node,CN=pve.example.internal`. Если задано, guacd проверяет subject вместо hostname. |
| **Ignore certificate** | Отключает проверку сертификата. Только для тестирования или самоподписанных дисплеев, которые невозможно проверить иначе. |
| **Proxy** | guacd подключается через этот SPICE-прокси, например `http://proxy.example.com:3128`. |

### Проверка TLS для Proxmox

Для записей Proxmox одна настройка, **Verify the PVE cluster TLS certificate** (`proxmox_verify_tls`), управляет обоими TLS-соединениями. Она включена, если запись (или API-запрос) не задаёт для неё `false`:

| | Вкл. (по умолчанию) | Выкл. |
|-|---------------------|-------|
| API PVE (`proxmox_url`) | Проверяется по системному хранилищу доверенных сертификатов машины (или контейнера), где запущен rustguac, плюс `[proxmox] ca_file`, или принимается по закреплённому отпечатку из `[proxmox] tls_fingerprints` | Сертификат не проверяется |
| Консоль SPICE | Проверяется по CA кластера (`ca`) и закрепляется за subject сертификата (`host-subject`), полученными из ответа `spiceproxy` | Сертификат не проверяется |

При выключенной проверке API-токен и тикет консоли уходят тому, кто ответит по адресу API, так что любой на сетевом пути между rustguac и кластером может перехватить токен. rustguac пишет предупреждение в журнал для каждой сессии, работающей без проверки.

Proxmox поставляется с самоподписанным CA кластера. Если на API PVE нет сертификата от УЦ, которому уже доверяет хост rustguac, добавьте одну строку в `config.toml` (см. [Секция `[proxmox]`](configuration.md#proxmox-section)) и перезапустите rustguac:

```toml
[proxmox]
# Либо доверьте CA кластера (скопируйте /etc/pve/pve-root-ca.pem с любого узла):
ca_file = "/etc/rustguac/pve-root-ca.pem"
# либо закрепите сам сертификат API (по одному отпечатку на URL узла):
tls_fingerprints = ["AB:CD:...:EF"]
```

С `ca_file` сертификат API должен содержать имя или адрес, указанный в `proxmox_url`. Собственные сертификаты узлов Proxmox содержат имя узла, его FQDN и адреса. Закреплённый отпечаток принимается независимо от имён и издателя сертификата; найти его можно на узле в разделе **System > Certificates** или командой `openssl x509 -in /etc/pve/local/pve-ssl.pem -noout -fingerprint -sha256` на узле (если установлен собственный сертификат, используйте `pveproxy-ssl.pem`). Когда rustguac отклоняет сертификат, в ошибке указаны отпечаток этого сертификата и эти настройки; перед закреплением сверьте отпечаток с отпечатком на узле.

#### Обновление с 1.17.3 и более ранних версий

Раньше проверка по умолчанию была выключена. Теперь она включена для каждой сессии Proxmox, если запись или запрос не указывает иное:

- Записи, сохранённые в редакторе Подключений со снятым флажком, хранят `proxmox_verify_tls: false`, поэтому продолжают подключаться без проверки, с предупреждением в журнале. Отметьте флажок, когда кластер станет доверенным.
- Записи, созданные через API без этого поля, и ad-hoc API-сессии без него теперь проверяют сертификат. С самоподписанным кластером они завершаются ошибкой `Proxmox node lookup failed: PVE API TLS: the certificate could not be verified ...` (или `Proxmox SPICE broker failed: ...`), пока не задан `[proxmox] ca_file` или `tls_fingerprints`.

## SSH-туннели и jump-хосты

Оба типа сессий могут проходить через цепочку SSH jump-хостов. Настройте цепочку в разделе **SSH Tunnel / Jump Hosts** редактора записи или через поле `jump_hosts` в API-запросе. Принцип работы цепочки и учётные данные для каждого шага описаны в разделе [SSH-туннели / Многошаговые jump-хосты](integrations.md#ssh-tunnel--multi-hop-jump-hosts).

**SPICE.** Туннель пробрасывается к серверу SPICE. При включённом TLS - к TLS-порту (или к Port, если TLS-порт не указан), иначе к обычному порту. Затем guacd подключается к локальному концу туннеля на `127.0.0.2`. Сервер в обоих случаях предъявляет один и тот же сертификат, поэтому проверка **Certificate subject** через туннель продолжает работать. Без указания subject guacd будет сверять сертификат с адресом подключения (`127.0.0.2`), с которым сертификат не совпадёт. Для туннелированных записей TLS обязательно задавайте **Certificate subject**.

**Proxmox VE.** rustguac строит через ту же цепочку два туннеля самостоятельно:

1. **К API PVE.** rustguac вызывает `cluster/resources` и `spiceproxy` через туннель к хосту и порту API (8006, если порт не указан в URL). В вызовах по-прежнему указывается хост API, поэтому сертификат проверяется так же, как при прямом подключении (при включённой опции **Verify**, как по умолчанию).
2. **К SPICE-прокси.** rustguac строит туннель к хосту и порту прокси, который вернул Proxmox (3128, если порт не указан), и направляет guacd на локальный конец туннеля. Соединение SPICE TLS проходит внутри HTTP CONNECT-туннеля прокси. Поэтому при включённой опции **Verify** сертификат консоли по-прежнему проверяется по CA и subject кластера.

При работе через jump-хосты имя узла прокси разрешает последний бастион, поэтому DNS-разрешение требуется только на бастионе, а не на хосте rustguac. Сбои туннелирования отображаются как `Proxmox API tunnel failed: ...` или `Proxmox SPICE proxy tunnel failed: ...`.

## Сетевые белые списки

Целевые адреса SPICE и Proxmox проверяются по `vnc_allowed_networks` (см. [Сетевые белые списки](security.md#network-allowlists-ssrf-protection) и [Белые списки подключений](configuration.md#connection-allowlists)). Как и остальные списки, по умолчанию разрешён только localhost:

```toml
# Ключ верхнего уровня: разместите его до любого заголовка [section]
vnc_allowed_networks = ["127.0.0.0/8", "::1/128", "192.0.2.0/24"]
```

Набор проверок зависит от того, кто создаёт сессию:

| Цель | Запись Подключений или администратор | Ad-hoc сессия от не-администратора |
|------|--------------------------------------|------------------------------------|
| `hostname` SPICE (без jump-хостов) | `vnc_allowed_networks` | `vnc_allowed_networks` |
| Хост `proxmox_url` в Proxmox | Не проверяется | `vnc_allowed_networks` |
| SPICE-прокси, возвращённый Proxmox | Не проверяется | `vnc_allowed_networks` |
| Первый jump-хост | Не проверяется | `ssh_allowed_networks` |
| Всё за jump-хостом | Не проверяется (разрешает бастион) | Не проверяется (разрешает бастион) |

Кластеры Proxmox в записях и в сессиях администраторов не проверяются по белому списку, поскольку кластеры нередко расположены вне целевых подсетей; но и они не могут быть собственным адресом rustguac, `127.0.0.2`. Для не-администраторов rustguac проверяет URL API Proxmox и SPICE-прокси, потому что обращается к API сам, а guacd затем соединяется с прокси, указанным в ответе API. Каждый адрес, в который разрешается хост API, должен входить в `vnc_allowed_networks`. Отклонённая цель Proxmox возвращает ошибку, начинающуюся с `Proxmox API: host ...` или `Proxmox SPICE proxy: host ...` и заканчивающуюся на `not in the allowed network list` (см. [Ad-hoc сессии не-администраторов](security.md#ad-hoc-sessions-from-non-admins)).

rustguac разрешает хост API один раз и выполняет вызовы API по этому адресу, сохраняя имя для TLS. Он не следует перенаправлениям от API и не использует для этих вызовов `HTTP_PROXY` / `HTTPS_PROXY` из своего окружения. Когда API отклоняет вызов, в ошибке указываются HTTP-статус и подсказка (для 401 и 403); собственная причина от PVE попадает в журнал rustguac, а не к тому, кто запросил сессию.

guacd получает адрес, прошедший проверку, и никогда не получает имя, которое разрешал бы заново: всегда для SPICE-прокси, а для `hostname` SPICE так, как описано в разделе [Сетевые белые списки](security.md#network-allowlists-ssrf-protection). Для ad-hoc сессии не-администратора это значит, что серверному сертификату SPICE, выданному на имя, нужен **Certificate subject** (или **Ignore certificate**).

## Ad-hoc сессии через API

Ad-hoc сессии SPICE и Proxmox создаются через [`POST /api/sessions`](api.md#post-apisessions), что требует роли **poweruser** или выше. Форма на странице **Сессии** и ссылки быстрого подключения (`GET /api/connect`) поддерживают только SSH, RDP, VNC и web (плюс VDI на странице Сессий) - ни одна из них не запускает сессии SPICE или Proxmox.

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

С TLS, закреплённым subject и SPICE-прокси:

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

Поле `proxmox_node` опущено, поэтому rustguac определяет узел автоматически. Сертификат API проверяется (см. [Проверка TLS для Proxmox](#tls-verification-for-proxmox)). Тот же запрос через бастион:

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

Полный список полей приведён в [`POST /api/sessions`](api.md#post-apisessions). Ответ содержит `client_url` и `ws_url`, как и для любой другой сессии. rustguac запрашивает тикет Proxmox прямо во время создания сессии, поэтому открывайте сессию без задержки. Чтобы передать сессию в браузер без входа по OIDC, см. [Headless API-интеграция](api.md#headless-api-integration).

Для управления записями через API используйте [`POST /api/addressbook/folders/:scope/:folder/entries`](api.md#post-apiaddressbookfoldersscopefolderentries-admin) с `"type": "spice"` или `"type": "proxmox"` и теми же полями `spice_*` / `proxmox_*`.

## Мультимониторность

Сессии SPICE и Proxmox могут использовать несколько мониторов. `max_monitors` задаёт общее количество мониторов (по умолчанию 1). В guacd передаётся `secondary-monitors = max_monitors - 1`. Указывайте это значение в поле **Monitors** у записей Proxmox (от 1 до 4) или через `max_monitors` в запросе создания записи/сессии.

Гостевая ОС должна предоставлять несколько виртуальных дисплеев. Гость Windows отображает каждый дисплей как отдельное устройство QXL; гость Linux использует одно устройство QXL с несколькими выходами (heads). В клиенте панель управления выводит список мониторов. Каждый дополнительный монитор открывается в отдельном окне браузера, поэтому разрешите всплывающие окна для сайта rustguac. Перетащите каждое окно на нужный физический монитор и нажмите F11 для полноэкранного режима.

## Устранение неполадок

API возвращает ошибки со статусом `400` и телом `{"error": "validation error: ..."}`. В журнале rustguac записывается то же сообщение с пометкой `Session creation failed`.

**guacd пишет в лог `Support for protocol "spice" is not installed`:**
- В guacd нет рабочего плагина SPICE. Эта проблема затрагивала Docker-образы v1.9.0-v1.9.7 ([#195](https://github.com/sol1/rustguac/issues/195)) и пакеты `.deb` v1.9.0-v1.11.0. Обновите версию и проверьте установку командами из раздела [Требования](#guacd-with-spice-support).
- При самостоятельной сборке guacd установите `libspice-client-glib-2.0-dev` и передайте `--with-spice` в `configure`. Без этой библиотеки `configure` исключает SPICE без сообщения об ошибке.

**Подключение к Proxmox зависает, хотя имя узла определилось автоматически:**
- Успешное автоопределение доказывает лишь доступность порта 8006 (API). Для самой консоли необходим ещё SPICE-прокси на порту 3128 того узла, который вернул Proxmox ([#218](https://github.com/sol1/rustguac/issues/218)). Убедитесь, что машина с guacd может до него достучаться.
- Проверьте значение `proxy=` в строке лога rustguac `Creating Proxmox VE SPICE console session`. Там будет **имя** узла (например, `http://pve.example.internal:3128`), даже если в `proxmox_url` указан IP-адрес - именно так отвечает API Proxmox. Убедитесь, что это имя разрешается с хоста rustguac (или изнутри контейнера при использовании Docker). Надёжнее всего настроить DNS. Также можно направить трафик через [jump-хост](#ssh-tunnels-and-jump-hosts), способный разрешать это имя.

**`Proxmox node lookup failed: ...`:**
- `VM <id> not found in the cluster (check the VM id, or that the token can see it)`: неверен VM ID или у токена нет права `VM.Audit` на эту ВМ.
- `PVE spiceproxy returned HTTP 401` (или другой статус) при поиске узла: сообщение формируется тем же типом ошибки, что и вызов консоли, поэтому может упоминать `spiceproxy`, хотя сбой произошёл на `cluster/resources`. Проверьте Token ID и секрет.

**`Proxmox SPICE broker failed: PVE spiceproxy returned HTTP <code>: <hint>`:**
- Ошибка вызова `spiceproxy`. В ошибке указан статус с подсказкой для 401 (токен) и 403 (права). Собственное объяснение Proxmox (неверный узел, выключенная ВМ, дисплей не переключён в режим SPICE, отсутствует право `VM.Console`) записывается в журнал rustguac как `Proxmox VE API call refused`; вызывающему оно не передаётся, так как ответ мог прийти от любой службы по этому адресу.
- Если поле **Node** заполнено вручную, оно должно совпадать с узлом, на котором реально находится ВМ. Оставьте его пустым для автоопределения.

**`PVE API TLS: the certificate could not be verified ...`:**
- Опция **Verify the PVE cluster TLS certificate** включена (по умолчанию), а rustguac не доверяет сертификату API. Задайте `[proxmox] ca_file` или `tls_fingerprints` в `config.toml` и перезапустите rustguac; в ошибке указан SHA-256 отпечаток сертификата. См. [Проверка TLS для Proxmox](#tls-verification-for-proxmox).

**`PVE API transport error: ...`:**
- rustguac не смог соединиться с API PVE. Возможные причины: неверный хост или порт, файрвол или таймаут (10 секунд на установку соединения, 15 секунд всего).

**`PVE spiceproxy response parse error: ...`:**
- API ответил, но в ответе отсутствуют ожидаемые поля `host`, `proxy`, `tls-port` или `password`.

**`Proxmox sessions require proxmox_url` / `Proxmox sessions require proxmox_vmid` / `hostname is required for SPICE sessions`:**
- В записи или запросе отсутствует обязательное поле.

**`Proxmox API: ...` / `Proxmox SPICE proxy: ...` / `jump host: ...` с `not in the allowed network list`:**
- Ad-hoc сессия не-администратора отклонена белым списком. См. [Сетевые белые списки](#network-allowlists).

**`host ...`, заканчивающийся на `not in the allowed network list` для записи SPICE:**
- Добавьте сеть сервера SPICE в `vnc_allowed_networks`. Это ключ верхнего уровня: разместите его до любого заголовка `[section]`, иначе он будет проигнорирован.

**Ссылка быстрого подключения для записи SPICE или Proxmox завершается ошибкой `Unknown session type: ...`:**
- `GET /api/connect` поддерживает только записи SSH, RDP, VNC и web. У записи Proxmox нет пароля, поэтому ссылка может сначала показать форму ввода учётных данных. Открывайте такие записи со страницы Подключений или через [`POST .../entries/:entry/connect`](api.md#post-apiaddressbookfoldersscopefolderentriesentryconnect).
