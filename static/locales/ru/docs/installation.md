---
source_sha256: 71d16e20a5a8b602a2bbbaee280832656765e761d1cece5b003ec12da3fcd491
---

# Установка

> **Целевая платформа**: rustguac собирается и тестируется на **Debian 13
> (Trixie)**. Готовый пакет `.deb` и скрипт `install.sh` рассчитывают на
> FreeRDP 3.15+ (`freerdp3-dev` из Debian 13). На других дистрибутивах Linux
> рекомендуется использовать образ Docker (Вариант C), который полностью
> избавляет от проблем совместимости ABI FreeRDP. См. раздел
> [Другие дистрибутивы Linux](#other-linux-distributions) ниже.

## Вариант A: пакет Debian (рекомендуется)

Готовые пакеты `.deb` доступны на [странице релизов](https://github.com/sol1/rustguac/releases) для Debian 13 (Trixie) и совместимых дистрибутивов.

```bash
sudo apt install ./rustguac_*.deb
```

Использование `apt install` (вместо `dpkg -i`) гарантирует автоматическое разрешение всех зависимостей времени выполнения.

Пакет устанавливается в `/opt/rustguac` и создаёт systemd-службы для guacd и rustguac.

### Настройка после установки

1. **Создайте API-ключ администратора:**

```bash
/opt/rustguac/bin/rustguac --config /opt/rustguac/config.toml add-admin --name admin
```

Сохраните выведенный API-ключ - он показывается только один раз.

2. **Настройте конфигурацию** - отредактируйте `/opt/rustguac/config.toml` под свои задачи (см. [Конфигурация](configuration.md)).

3. **Запустите службы:**

```bash
sudo systemctl enable --now rustguac
```

Эта команда запускает и `rustguac-guacd` (демон протоколов), и `rustguac` (веб-прокси).

4. **(Обязательно для Подключений) Настройте Vault или OpenBao:**

Страница Подключений - основной пользовательский интерфейс rustguac. Она хранит записи SSH, RDP, VNC, веб-сессий и VDI в [HashiCorp Vault](https://www.vaultproject.io/) или [OpenBao](https://openbao.org/) KV v2 - учётные данные никогда не попадают в браузер. **Без них раздел Подключений недоступен**, и пользователи могут открывать только ad-hoc подключения (**Подключиться к хосту** рядом с полем поиска на каждой странице) или работать через API.

Для развёртывания на одном хосте быстрее всего воспользоваться встроенным помощником, который автоматически определяет `vault` или `bao` и настраивает всё необходимое:

```bash
# Подключение к существующему Vault или OpenBao:
export VAULT_ADDR=https://vault.example.com:8200
export VAULT_TOKEN=hvs.xxxxxxxx
./contrib/vault-quickstart.sh

# Или локальная установка Vault на этой же машине с авторазблокировкой (auto-unseal) на диске:
sudo ./contrib/vault-quickstart.sh --local
```

Подробная ручная инструкция, настройка mTLS, кластерной работы и предупреждение о безопасности режима `--local` приведены в разделе [Подключения Vault / OpenBao](integrations.md#vault--openbao-connections).

5. **(Опционально) Настройте шифрованное хранилище для перенаправления дисков:**

```bash
sudo /opt/rustguac/bin/drive-setup.sh
```

Подробности см. в разделе [Диски / Передача файлов / Шифрование LUKS](integrations.md#drive--file-transfer--luks-encryption).

6. **(Опционально) Включите VDI-контейнеры рабочих столов:**

Если вы хотите использовать VDI-сессии (эфемерные Docker-контейнеры с рабочим столом), установите Docker и выдайте rustguac права на управление им:

```bash
# Установить Docker (если ещё не установлен)
curl -fsSL https://get.docker.com | sh

# Разрешить rustguac управлять контейнерами
sudo usermod -aG docker rustguac
sudo systemctl restart rustguac
```

Затем добавьте секцию `[vdi]` в конфигурацию - полная настройка описана в [VDI-контейнеры рабочих столов](vdi.md).

## Вариант B: скрипт установки на bare metal

Для чистых систем Debian 13 скрипт установки собирает всё из исходников:

```bash
sudo ./install.sh
```

Скрипт выполняет следующие шаги:

1. Устанавливает системные пакеты (инструменты сборки, Xvnc, Chromium, cryptsetup и др.)
2. Устанавливает инструментарий Rust (если отсутствует)
3. Клонирует и собирает guacd из исходников [guacamole-server](https://github.com/apache/guacamole-server), автоматически применяя патчи
4. Собирает rustguac командой `cargo build --release`
5. Создаёт системного пользователя `rustguac` (домашний каталог: `/home/rustguac`)
6. Генерирует самоподписанный сертификат TLS
7. Устанавливает бинарные файлы, статические файлы и конфигурацию в `/opt/rustguac`
8. Настраивает systemd-службы

### Флаги установки

| Флаг | Описание |
|------|----------|
| `--no-tls` | Пропустить генерацию TLS-сертификата, слушать HTTP на порту 8089 |
| `--hostname=FQDN` | Имя хоста для TLS-сертификата (по умолчанию: hostname системы) |
| `--deps-only` | Установить только системные пакеты и завершить работу |
| `--no-deps` | Пропустить установку apt-пакетов |

### Структура установленных файлов

```
/opt/rustguac/
  bin/rustguac           # Основной бинарный файл
  bin/drive-setup.sh     # Скрипт настройки LUKS-дисков
  sbin/guacd             # Демон протокола Guacamole
  lib/                   # Разделяемые библиотеки guacd
  static/                # Файлы веб-интерфейса
  tls/                   # TLS-сертификаты
  data/                  # База данных SQLite
  recordings/            # Записи сессий
  config.toml            # Файл конфигурации
  env                    # Переменные окружения (VAULT_SECRET_ID и др.)
```

### Службы Systemd

| Служба | Описание |
|--------|----------|
| `rustguac-guacd` | Демон протоколов guacd (TLS, только loopback) |
| `rustguac` | Веб-прокси rustguac (зависит от guacd) |

Обе службы работают от имени пользователя `rustguac` и перезапускаются при сбое.

Служба `rustguac` загружает переменные окружения из `/opt/rustguac/env` с помощью директивы `EnvironmentFile` systemd. Используйте этот файл для секретов, таких как `VAULT_SECRET_ID` и `OIDC_CLIENT_SECRET`.

## Вариант C: Docker

Готовые образы доступны на [Docker Hub](https://hub.docker.com/r/sol1/rustguac):

```bash
docker pull sol1/rustguac:latest
# Веб-сессии запускают контейнер браузера через Docker хоста.
# Каталог сессий должен существовать на хосте и принадлежать пользователю rustguac из образа:
sudo install -d -m 0700 -o $(docker run --rm --entrypoint id sol1/rustguac:latest -u rustguac) /run/rustguac/web
docker run -d --name rustguac -p 8089:8089 \
  -v /var/run/docker.sock:/var/run/docker.sock \
  --group-add $(getent group docker | cut -d: -f3) \
  -v /run/rustguac/web:/run/rustguac/web \
  --ulimit nofile=65536:65536 \
  sol1/rustguac:latest
```

`--ulimit` даёт rustguac запас на большое число соединений; см. [Ограничения соединений](security.md#connection-limits).

Тот же образ публикуется и в GitHub Container Registry как `ghcr.io/sol1/rustguac` (начиная с 1.14.5).

**Веб-сессии** начиная с 1.16 запускают каждый браузер в отдельном контейнере через Docker хоста: отсюда проброс сокета, `--group-add` (чтобы пользователь `rustguac` в образе мог работать с сокетом) и каталог сессий, путь которого обязан совпадать внутри и снаружи (демон Docker открывает его на хосте). Каталог `/run` очищается при перезагрузке, поэтому создавайте его автоматически (например, строкой `tmpfiles.d`: `d /run/rustguac/web 0700 <uid> <uid> -`, где uid берётся из `docker run --rm --entrypoint id sol1/rustguac:latest -u rustguac`). Сокет Docker даёт rustguac контроль над Docker хоста, что эквивалентно правам root; то же нужно и для VDI. Для SSH, RDP, VNC и SPICE это не требуется: просто уберите эти три строки.

Чтобы вместо этого запускать Chromium внутри контейнера rustguac (хостовый режим, как до 1.16): задайте `[web] default_mode = "host"` в `config.toml` (см. [Настройка конфигурации](#customizing-the-configuration)) и запустите контейнер с профилем seccomp из образа вместо проброса сокета:

```bash
docker run --rm --entrypoint cat sol1/rustguac:latest /opt/rustguac/seccomp-chromium.json > seccomp-chromium.json
docker run -d --name rustguac -p 8089:8089 --security-opt seccomp=seccomp-chromium.json \
  -v ./config.toml:/opt/rustguac/config.toml sol1/rustguac:latest
```

Профиль позволяет запускаться песочнице Chromium; стандартный профиль Docker блокирует используемые ею пространства имён. См. [Веб-сессии: Запуск в Docker](web-sessions.md#running-under-docker).

Чтобы собрать образ из исходников, выполните `docker build -t rustguac .` и укажите `rustguac` вместо `sol1/rustguac:latest` выше.

Особенности Docker-образа:
- Использует многоэтапную сборку (runtime Debian 13 `trixie-slim`)
- Собирает guacd из исходников с применением патчей
- Генерирует самоподписанный TLS-сертификат для каждого контейнера при первом запуске (см. [Сертификат TLS](#tls-certificate))
- По умолчанию включает TLS между rustguac и guacd
- Обслуживает HTTPS на порту 8089 с этим сертификатом (либо ставится за обратный прокси)
- Работает от непривилегированного пользователя `rustguac`
- Запускает контейнеры браузера для веб-сессий через смонтированный сокет Docker хоста (контейнерный режим по умолчанию)
- Включает Chromium и профиль seccomp для хостового режима по пути `/opt/rustguac/seccomp-chromium.json`

### Сертификат TLS

Сам образ не содержит TLS-ключа. При первом запуске контейнер без пары файлов в `/opt/rustguac/tls` самостоятельно генерирует самоподписанные `cert.pem` и `key.pem` - они используются для HTTPS веб-интерфейса и соединения с guacd.

Эта пара хранится внутри контейнера: она переживает перезапуски, но не `docker rm` - пересозданный контейнер получит новый сертификат, и браузеры снова покажут предупреждение. Чтобы сохранить его, подключите том на `/opt/rustguac/tls` (как в примере Compose ниже). Чтобы использовать собственный сертификат, смонтируйте туда каталог с `cert.pem` и `key.pem` (можно только для чтения). Если каталог пуст и недоступен для записи, контейнер остановится с ошибкой вместо запуска без TLS.

**Образы до версии 1.14.4** содержали ключ, сгенерированный на этапе сборки - одинаковый во всех контейнерах образа и доступный для чтения любому, кто мог скачать образ ([GHSA-j4r4-h9h8-fj4v](https://github.com/sol1/rustguac/security/advisories/GHSA-j4r4-h9h8-fj4v)). Если вы обслуживали HTTPS с ним, замените его и перестаньте доверять старому сертификату. Контейнер версии 1.14.4 и выше при пересоздании сгенерирует новую пару сам, однако том на `/opt/rustguac/tls` сохранит старый ключ (при старте контейнер предупредит, что `key.pem` доступен для чтения другим пользователям): удалите `cert.pem` и `key.pem` из тома и перезапустите контейнер.

### Настройка API-ключа

При первом запуске (когда базы данных ещё нет) контейнер автоматически создаёт API-ключ администратора и выводит его в лог:

```bash
docker logs rustguac
```

Сохраните выведенный ключ - он показывается только один раз. Создание дополнительных ключей позже:

```bash
docker exec rustguac /opt/rustguac/bin/rustguac \
    --config /opt/rustguac/config.toml add-admin --name my-admin
```

### Настройка конфигурации

Чтобы изменения конфигурации сохранялись при перезапуске контейнера, смонтируйте локальный файл `config.toml`:

1. **Извлеките конфигурацию по умолчанию** из образа:

```bash
docker run --rm --entrypoint cat sol1/rustguac:latest /opt/rustguac/config.toml.default > config.toml
```

2. **Отредактируйте** `config.toml` под свои задачи (см. [Конфигурация](configuration.md)):

```toml
# Пример: разрешить SSH к приватным сетям
ssh_allowed_networks = ["127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
```

3. **Подключите файл** в Docker Compose или команде `docker run` (см. ниже).

Если файл конфигурации не смонтирован, контейнер при первом запуске использует встроенную конфигурацию по умолчанию.

### Пример Docker Compose

```yaml
services:
  rustguac:
    image: sol1/rustguac:latest
    ports:
      - "8089:8089"
    # Веб-сессии и VDI запускают контейнеры через Docker хоста (см. Вариант C выше).
    # Укажите GID группы docker на хосте:
    #   getent group docker | cut -d: -f3
    group_add:
      - "999"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /run/rustguac/web:/run/rustguac/web
      - ./config.toml:/opt/rustguac/config.toml
      - rustguac-data:/opt/rustguac/data
      - rustguac-recordings:/opt/rustguac/recordings
      # Сохраняет пару TLS контейнера при пересоздании; либо смонтируйте свою
      - rustguac-tls:/opt/rustguac/tls
    environment:
      - RUST_LOG=info

volumes:
  rustguac-data:
  rustguac-recordings:
  rustguac-tls:
```

## Вариант D: пакет RPM (сборка из исходников)

Готовые пакеты RPM на данный момент не предоставляются. Для систем на базе Red Hat / Fedora / Rocky Linux в репозитории включены spec-файл (`rustguac.spec`) и скрипт сборки (`build-rpm.sh`). Потребуются заголовочные файлы разработки FreeRDP 3.x.

```bash
# Установка зависимостей сборки (пример для Rocky/RHEL 9)
sudo dnf install -y epel-release
sudo dnf config-manager --set-enabled crb
sudo dnf install -y gcc gcc-c++ make git autoconf automake libtool \
    freerdp-devel cairo-devel libjpeg-turbo-devel libpng-devel libwebp-devel \
    libssh2-devel openssl-devel libvncserver-devel pango-devel \
    pulseaudio-libs-devel rpm-build

# Сборка RPM
bash build-rpm.sh
sudo rpm -i rustguac-*.rpm
```

Сборки RPM не тестируются - приветствуются улучшения и обратная связь.

## Вариант E: Разработка

```bash
# Клонировать guacamole-server рядом с rustguac
git clone https://github.com/apache/guacamole-server.git ../guacamole-server

# Установить зависимости, собрать guacd, собрать и запустить rustguac
./dev.sh deps
./dev.sh build-guacd
./dev.sh start
```

Для разработки с TLS:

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

## Другие дистрибутивы Linux

rustguac собирается и тестируется на Debian 13 (Trixie). В других дистрибутивах Linux ABI FreeRDP обычно отличается, и готовый `.deb`-пакет будет падать во время работы, даже если установится без ошибок. Наиболее частый симптом - RDP-сессия отображается на экране, но перенаправление дисков и звука не работает, а в логах guacd появляются сообщения вида:

```
Cannot create static channel "rdpdr": failed to load "guac-common-svc" plugin for FreeRDP.
Cannot create static channel "rdpsnd": failed to load "guac-common-svc" plugin for FreeRDP.
```

Так проявляется сбой разрешения символов в загрузчике плагинов FreeRDP из-за несовпадения с версией FreeRDP, против которой был собран guacd.

### Рекомендуется: Docker (Вариант C выше)

Образ Docker включает guacd, FreeRDP и все зависимости в едином артефакте и стабильно работает на любом хосте с современным демоном Docker. Это поддерживаемый вариант для Ubuntu, RHEL/Rocky/Alma, Arch и любых других дистрибутивов кроме Debian 13.

```bash
docker pull sol1/rustguac:latest
```

Полная настройка приведена в [Вариант C: Docker](#option-c-docker) выше.

### Не тестируется: сборка из исходников на Ubuntu 24.04 LTS

Если вам действительно нужна установка на bare metal в Ubuntu 24.04, проект можно собрать локально, но учтите, что **в Ubuntu 24.04 поставляется FreeRDP 3.5.1** - это старее, чем версия, под которую рассчитан наш каталог `patches/` (FreeRDP 3.15+ в Debian 13). Патчи либо не применятся, либо наложатся не на те строки.

Есть два варианта:

**Вариант 1: пропустить патчи и собраться с системным FreeRDP 3.5.**

```bash
# Зависимости сборки
sudo apt-get install -y \
    git build-essential autoconf automake libtool pkg-config cmake \
    libcairo2-dev libjpeg-dev libpng-dev libwebp-dev libssh2-1-dev \
    libssl-dev libvncserver-dev libpango1.0-dev libpulse-dev \
    libavcodec-dev libavformat-dev libavutil-dev libswscale-dev \
    libtelnet-dev libwebsockets-dev freerdp3-dev uuid-dev \
    chromium-browser tigervnc-standalone-server cryptsetup \
    curl ca-certificates

# Инструментарий Rust (для сборки rusqlite 0.40 требуется 1.96+)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y

# Сборка guacd с системным FreeRDP 3.5 (без патчей под 3.15+)
git clone https://github.com/sol1/rustguac.git
git clone https://github.com/apache/guacamole-server.git
cd guacamole-server
git checkout 6719b20d   # та же ревизия, что использует rustguac
autoreconf -fi
./configure --prefix=/opt/rustguac --with-rdp
make -j"$(nproc)"
sudo make install

# Сборка rustguac
cd ../rustguac
cargo build --release
bash build-deb.sh
sudo dpkg -i ../rustguac_*_amd64.deb
```

Перенаправление дисков, звука и буфера обмена должно работать. Специфические для 3.15 ошибки, которые исправляют наши патчи, отсутствуют в 3.5.x, так что сборка без патчей для этой ветки FreeRDP допустима.

**Вариант 2: установить FreeRDP 3.15+ из стороннего источника** (например, PPA или сборка из исходников) и затем штатно запустить `install.sh`. Выходит за рамки этого руководства.

Оба пути **не тестируются нашей командой**: мы не гоняем CI на Ubuntu 24.04 и не выпускаем для неё `.deb`-пакеты. Сообщения о проблемах в Ubuntu разбираются по остаточному принципу и обычно закрываются с рекомендацией использовать Docker-образ. Если вы успешно (или безуспешно) запускаете rustguac на Ubuntu, отчёты через GitHub issues помогут решить, стоит ли добавлять эту цель в CI.

### Другие дистрибутивы

Для RPM-дистрибутивов см. [Вариант D: пакет RPM (сборка из исходников)](#option-d-rpm-package-build-from-source).
Для всех остальных проще всего использовать Docker-образ.

## Системные зависимости

Для установки на bare metal rustguac требует:

- **Инструментарий Rust** (1.75+)
- **guacd** (собирается из исходников `guacamole-server`)
- **Docker** (или Podman, см. [Podman](web-sessions.md#podman)) - для веб-сессий в контейнерном режиме (по умолчанию с 1.16); пользователю `rustguac` нужен доступ к его сокету
- **Xvnc** (`tigervnc-standalone-server`) и **Chromium** - только для веб-сессий в хостовом режиме
- **cryptsetup** - для хранилища дисков с шифрованием LUKS
- **Ghostscript** - для опционального перенаправления принтеров RDP
- **Библиотеки сборки** для guacd: libcairo2, libjpeg, libpng, libwebp, libssh2, libssl, libvncserver, libpango, libpulse, ffmpeg, freerdp3

Полный список пакетов приведён в `install.sh`.

## Патчи guacamole-server

Для сборки и корректной работы guacd с FreeRDP 3.15+ (из состава Debian 13) необходимы патчи. Они лежат в каталоге `patches/` и автоматически применяются всеми скриптами сборки.

Патчи исправляют:
1. **`-Werror` в Autoconf при устаревших заголовках FreeRDP** - FreeRDP 3.15 помечает `codecs_free()` как deprecated, из-за чего ломаются проверочные тесты компиляции
2. **Устаревшее API указателей на функции** - заменяет `->input->MouseEvent()` и т. п. на безопасные функции FreeRDP 3.x
3. **Разыменование NULL-указателя** - FreeRDP 3.x вызывает события PubSub до выделения памяти под `guac_rdp_disp`
4. **Несовпадение структуры памяти (struct layout)** - файлы каналов без `config.h` видят неверные смещения полей при включённой поддержке SSH
