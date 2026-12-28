---
source_sha256: 86a14dc10762f22ef6d084ebbdb5e8ac99bb0211e3a327337d90093d7cefdc44
---

# Производительность видео в RDP

Руководство по оптимизации качества видео и частоты кадров в RDP через rustguac, в частности для задач видеонаблюдения.

## Настройки в Подключениях

Поведением видео в RDP управляются три параметра на уровне записи:

- **Enable Graphics Pipeline (GFX)** - включает расширение RDP Graphics Pipeline Extension (RDPGFX), активирующее кодек RemoteFX для лучшего сжатия видео. Рекомендуется для видеонаблюдения и сессий с насыщенной графикой. Требует 32-битную глубину цвета (устанавливается автоматически).

- **Enable Desktop Composition** - включает композитинг Windows Desktop Window Manager (DWM) в удалённой сессии. Улучшает отрисовку видеооверлеев, эффектов прозрачности и плавной прокрутки. Незначительно увеличивает трафик.

- **Force Lossless** - принудительно использует только кодирование PNG (без сжатия с потерями JPEG/WebP). Подходит для задач с большим количеством текста, где критична визуальная точность. Потребляет существенно больше пропускной способности - не рекомендуется для видеопотоков.

Эти параметры доступны в редакторе записи Подключений для записей RDP в разделе «Video Performance».

## Настройка Windows RDP-сервера

Для наилучшего качества видео настройте сервер Windows RDP (2022+).

### Быстрая настройка скриптом

В каталоге `contrib/` предоставлен PowerShell-скрипт. Запустите его на **целевом сервере Windows RDP** от имени администратора:

```powershell
# Стандартная настройка (программное кодирование, AVC444, 60fps)
.\setup-rdp-performance.ps1

# С аппаратным кодированием на GPU (требуется GPU с поддержкой DirectX 11+)
.\setup-rdp-performance.ps1 -EnableGPU
```

Скрипт настраивает: AVC 4:4:4, 60 FPS, композитинг рабочего стола, RemoteFX, аудио и сетевые параметры. После выполнения рекомендуется перезагрузка.

### Ручная настройка

#### Включение AVC 4:4:4 (полноцветный H.264)

Групповая политика: `Computer Configuration > Administrative Templates > Windows Components > Remote Desktop Services > Remote Desktop Session Host > Remote Session Environment`

- **Prioritize H.264/AVC 444 Graphics mode for Remote Desktop Connections** → Enabled

Или через реестр:
```
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services
  AVC444ModePreferred = 1 (DWORD)
  AVCHardwareEncodePreferred = 1 (DWORD)
```

### Включение 60 FPS

По умолчанию Windows RDP ограничен 30 FPS. Чтобы включить 60 FPS:
```
HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations
  DWMFRAMEINTERVAL = 15 (DWORD)
```

### Включение аппаратного кодирования на GPU

Любой GPU с поддержкой DirectX 11+ (NVIDIA, Intel iGPU, AMD) может взять на себя кодирование H.264. Включите через тот же путь групповой политики:

- **Configure H.264/AVC hardware encoding for Remote Desktop connections** → Enabled
- **Use hardware graphics adapters for all Remote Desktop Services sessions** → Enabled

### Проверка настроек

Проверьте журнал событий Windows в разделе `Applications and Services Logs > Microsoft > Windows > RemoteDesktopServices-RdpCoreTS`:

- **Event ID 162** - активен режим AVC444
- **Event ID 170** - активно аппаратное кодирование

## Настройка Linux xrdp (Debian 13)

В Debian 13 (trixie) поставляется xrdp 0.10.x, однако штатный пакет **не** включает поддержку кодирования H.264 через x264. Скрипт `contrib/setup-xrdp-gfx.sh` пересобирает xrdp из пакета исходников Debian sid с флагом `--enable-x264` и настраивает конвейер GFX.

### Быстрая настройка

Единый скрипт выполняет всю настройку - окружение рабочего стола, звук, пересборку xrdp и конфигурацию. Запускайте **на целевой машине с xrdp** (не на сервере rustguac):

```bash
wget -O setup-xrdp-gfx.sh https://raw.githubusercontent.com/sol1/rustguac/main/contrib/setup-xrdp-gfx.sh
sudo bash setup-xrdp-gfx.sh --desktop mate
```

Варианты рабочего стола: `mate` (по умолчанию, рекомендуется), `xfce`, `kde`, `gnome`, `none`. MATE легковесен и стабильно работает через xrdp без GPU.

Скрипт выполняется в три этапа:
1. **Этап 1 (чистый trixie):** рабочий стол + Firefox + Chromium, инструменты сборки, аудиомодуль PulseAudio для xrdp, переключение PipeWire→PulseAudio
2. **Этап 2 (временный sid):** добавление репозитория sid, установка совместимого xorgxrdp, пересборка xrdp с `--enable-x264`, удаление sid
3. **Этап 3 (конфигурация):** бэкенд Xorg, Xwrapper, startwm.sh, `gfx.toml` с H.264 + x264

После установки используйте `bash setup-xrdp-gfx.sh --diagnose` для диагностики или `--help` для просмотра всех опций.

### Ручная настройка

#### Предварительные требования

```bash
# Добавить репозиторий sid для более новых исходников xrdp
echo "deb http://deb.debian.org/debian sid main" > /etc/apt/sources.list.d/sid.list

# Закрепить trixie по умолчанию (чтобы предотвратить случайное обновление до sid)
cat > /etc/apt/preferences.d/pin-trixie << 'EOF'
Package: *
Pin: release a=trixie
Pin-Priority: 900

Package: *
Pin: release a=unstable
Pin-Priority: 100
EOF

apt-get update

# Установить xorgxrdp из sid (версия должна совпадать с xrdp)
apt-get install -y -t unstable xorgxrdp

# Установить x264 и зависимости сборки
apt-get install -y libx264-dev build-essential devscripts
apt-get build-dep -y xrdp
```

#### Пересборка xrdp с поддержкой x264

Штатный пакет Debian xrdp собран без `--enable-x264`. Пересоберите из исходников sid:

```bash
cd /tmp
apt-get source xrdp=<sid-version>
cd xrdp-*
sed -i "s|--enable-opus|--enable-opus --enable-x264|" debian/rules
sed -i "s|^ autoconf,| libx264-dev,\n autoconf,|" debian/control
dpkg-buildpackage -b -uc -us -j$(nproc)
dpkg -i ../xrdp_*.deb
```

Убедитесь, что `libx264` прилинкована: `ldd /usr/sbin/xrdp | grep libx264`

#### Конвейер GFX (видео)

Конвейер GFX требует бэкенда Xorg, а не Xvnc. Укажите в `/etc/xrdp/xrdp.ini`:

```ini
autorun=Xorg
```

Разрешите запуск Xorg не от root в `/etc/X11/Xwrapper.config`:
```
allowed_users=anybody
```

Создайте `/etc/xrdp/gfx.toml`:

```toml
[codec]
order = ["H.264", "RFX"]
h264_encoder = "x264"

[x264.default]
preset = "ultrafast"
tune = "zerolatency"
profile = "main"
vbv_max_bitrate = 0
vbv_buffer_size = 0
fps_num = 60
fps_den = 1
threads = 1

[x264.lan]
# наследует default - неограниченный битрейт, 60fps

[x264.wan]
vbv_max_bitrate = 15000
vbv_buffer_size = 1500

[x264.broadband_high]
preset = "superfast"
vbv_max_bitrate = 8000
vbv_buffer_size = 800
```

#### Перенаправление звука

В Debian 13 нет пакета `pulseaudio-module-xrdp` - его необходимо собрать из исходников. Скрипт `contrib/setup-xrdp-audio.sh` автоматизирует этот процесс, либо выполните вручную:

```bash
# Установить зависимости сборки
apt install git build-essential dpkg-dev libpulse-dev autoconf libtool m4

# Клонировать и собрать
git clone --depth 1 https://github.com/neutrinolabs/pulseaudio-module-xrdp.git
cd pulseaudio-module-xrdp
scripts/install_pulseaudio_sources_apt.sh
./bootstrap
./configure PULSE_DIR=/root/pulseaudio.src
make
sudo make install
```

Это установит `module-xrdp-sink.so` и `module-xrdp-source.so` в каталог модулей PulseAudio, а также добавит запись XDG autostart, автоматически загружающую их при запуске RDP-сессии.

**Проверка звука в сессии:**
```bash
pactl list sinks short
# Должно вывести: xrdp-sink  module-xrdp-sink.c  s16le 2ch 44100Hz  RUNNING
```

#### Аппаратное ускорение NVIDIA GPU

Если на сервере xrdp установлен GPU NVIDIA с поддержкой NVENC, добавьте в `/etc/xrdp/sesman.ini`:

```ini
XRDP_USE_ACCEL_ASSIST=1
```

#### Перезапуск

```bash
sudo systemctl restart xrdp
```

## Требования к сети

Ориентировочная пропускная способность на одну сессию при разных уровнях качества:

| Разрешение | FPS | Кодирование | Пропускная способность |
|------------|-----|-------------|------------------------|
| 1080p | 30 | JPEG (по умолчанию) | ~10 Мбит/с |
| 1080p | 30 | WebP | ~7 Мбит/с |
| 1080p | 60 | JPEG | ~18 Мбит/с |
| 4K | 30 | WebP | ~29 Мбит/с |

Для задач видеонаблюдения рекомендуется минимум 20 Мбит/с на сессию. Для наилучшего результата используйте GFX + Desktop Composition.

## Принцип работы

### Стандартный конвейер (серверы без H.264)

1. **RDP-сервер** отправляет обновления экрана (кодек Planar/RemoteFX)
2. **FreeRDP** (внутри guacd) декодирует их в растровые изображения (bitmap)
3. **guacd** перекодирует изменившиеся области в JPEG, WebP или PNG в зависимости от типа контента и сетевых условий
4. **rustguac** передаёт данные по WebSocket в браузер
5. **Браузер** декодирует и отрисовывает на HTML Canvas

guacd автоматически адаптирует качество кодирования в зависимости от сетевой задержки:
- Низкая задержка (<20 мс): качество 90 (высокая детализация)
- Средняя задержка (50 мс): качество 70 (сбалансированное)
- Высокая задержка (80 мс): качество 30 (агрессивное сжатие)

### Конвейер прямого проброса H.264 (xrdp с x264 или Windows)

Когда RDP-сервер отправляет H.264 (AVC420/AVC444), guacd передаёт необработанные NAL-блоки H.264 напрямую в браузер, минуя декодирование и повторное кодирование на сервере:

1. **Сервер** кодирует экран в H.264 (x264 или VAAPI на xrdp, NVENC/QSV на Windows)
2. **FreeRDP** (внутри guacd) получает `SurfaceCommand` с H.264
3. **guacd** копирует сырые данные NAL из команды и **полностью пропускает GDI-декодирование** для неё
4. Во время сброса кадра (frame flush) guacd отправляет сырые данные H.264 в виде пользовательской инструкции `h264`
5. **rustguac** передаёт инструкцию по WebSocket в браузер
6. **Браузер** декодирует H.264 с помощью [WebCodecs VideoDecoder API](https://developer.mozilla.org/en-US/docs/Web/API/VideoDecoder) (с аппаратным ускорением)

Декодирование пропускается только для команд H.264; RemoteFX, planar и progressive продолжают декодироваться как обычно, поэтому сервер, смешивающий кодеки в одном кадре, работает корректно.

AVC444 поддерживается напрямую без обхода: пересылаются оба его представления (views) с пометкой поля `view`, а браузер объединяет их в полную цветовую субдискретизацию 4:4:4. Настройки на стороне хоста приведены в [`rdp-h264.md`](rdp-h264.md) - в Windows они обязательны.

Преимущества:
- **Ниже нагрузка на CPU сервера** - отсутствует цикл декодирования + повторного кодирования
- **Меньше задержка** - на один проход кодирования меньше
- **Стабильное качество** - однократное сжатие с потерями (x264) вместо H.264 → bitmap → JPEG/WebP

Прямой проброс H.264 активируется автоматически, как только RDP-сервер начинает отправлять данные кодека AVC420/AVC444. Серверы без поддержки H.264 (штатный Debian xrdp, Windows без GPU) автоматически используют стандартный конвейер.

Требования к браузеру: Chrome/Edge 94+, Firefox 130+ (поддержка WebCodecs).
