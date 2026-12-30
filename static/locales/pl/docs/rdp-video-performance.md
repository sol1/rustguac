---
source_sha256: 86a14dc10762f22ef6d084ebbdb5e8ac99bb0211e3a327337d90093d7cefdc44
---

# Wydajność wideo w RDP

Przewodnik po optymalizacji jakości obrazu i liczby klatek na sekundę w RDP przez rustguac, w szczególności przy monitorowaniu wideo.

## Ustawienia w Połączeniach

Zachowanie wideo w RDP określają trzy ustawienia na poziomie wpisu:

- **Włącz potok graficzny (GFX)**: aktywuje rozszerzenie RDP Graphics Pipeline (RDPGFX), które włącza kodek RemoteFX zapewniający lepszą kompresję wideo. Zalecane przy monitorowaniu wideo i sesjach z dużą ilością multimediów. Wymaga 32-bitowej głębi kolorów (ustawianej automatycznie).

- **Włącz kompozycję pulpitu**: włącza w sesji zdalnej kompozycję Windows Desktop Window Manager (DWM). Poprawia renderowanie nakładek wideo, efektów przezroczystości i płynnego przewijania. Nieznacznie zwiększa zużycie pasma.

- **Wymuś bezstratne**: wymusza kodowanie wyłącznie w PNG (bez stratnej kompresji JPEG/WebP). Lepsze dla obciążeń z dużą ilością tekstu, w których liczy się wierność obrazu. Zużywa znacznie więcej pasma, więc nie jest zalecane dla treści wideo.

Te ustawienia znajdują się w edytorze wpisu w Połączeniach dla wpisów RDP, w sekcji „Wydajność wideo”.

## Strojenie serwera RDP Windows

Aby uzyskać najlepszą jakość wideo, należy skonfigurować serwer RDP Windows (2022+).

### Szybka konfiguracja skryptem

W `contrib/` dostępny jest skrypt PowerShell. Należy go uruchomić na **docelowym serwerze RDP Windows** jako administrator:

```powershell
# Konfiguracja standardowa (kodowanie programowe, AVC444, 60fps)
.\setup-rdp-performance.ps1

# Ze sprzętowym kodowaniem na GPU (wymaga GPU z DirectX 11+)
.\setup-rdp-performance.ps1 -EnableGPU
```

Skrypt konfiguruje: AVC 4:4:4, 60 FPS, kompozycję pulpitu, RemoteFX, dźwięk i strojenie sieci. Następnie zalecane jest ponowne uruchomienie systemu.

### Konfiguracja ręczna

#### Włączenie AVC 4:4:4 (H.264 z pełnym kolorem)

Zasady grupy: `Computer Configuration > Administrative Templates > Windows Components > Remote Desktop Services > Remote Desktop Session Host > Remote Session Environment`

- **Prioritize H.264/AVC 444 Graphics mode for Remote Desktop Connections** → Enabled

Lub przez rejestr:
```
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services
  AVC444ModePreferred = 1 (DWORD)
  AVCHardwareEncodePreferred = 1 (DWORD)
```

### Włączenie 60 FPS

Windows RDP domyślnie używa 30 FPS. Aby włączyć 60 FPS:
```
HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations
  DWMFRAMEINTERVAL = 15 (DWORD)
```

### Włączenie sprzętowego kodowania na GPU

Każdy GPU z DirectX 11+ (NVIDIA, Intel iGPU, AMD) może przejąć kodowanie H.264. Włącza się je w tej samej ścieżce zasad grupy:

- **Configure H.264/AVC hardware encoding for Remote Desktop connections** → Enabled
- **Use hardware graphics adapters for all Remote Desktop Services sessions** → Enabled

### Weryfikacja ustawień

Należy sprawdzić Podgląd zdarzeń Windows w `Applications and Services Logs > Microsoft > Windows > RemoteDesktopServices-RdpCoreTS`:

- **Event ID 162**: tryb AVC444 jest aktywny
- **Event ID 170**: kodowanie sprzętowe jest aktywne

## Strojenie xrdp w Linuksie (Debian 13)

Debian 13 (trixie) dostarcza xrdp 0.10.x, ale standardowy pakiet **nie** zawiera obsługi kodowania H.264 przez x264. Skrypt `contrib/setup-xrdp-gfx.sh` przebudowuje xrdp z pakietu źródłowego Debiana sid z opcją `--enable-x264` i konfiguruje potok GFX.

### Szybka konfiguracja

Jeden skrypt konfiguracyjny załatwia wszystko: pulpit, dźwięk, przebudowę xrdp i konfigurację. Należy go uruchomić **na docelowej maszynie xrdp** (nie na serwerze rustguac):

```bash
wget -O setup-xrdp-gfx.sh https://raw.githubusercontent.com/sol1/rustguac/main/contrib/setup-xrdp-gfx.sh
sudo bash setup-xrdp-gfx.sh --desktop mate
```

Dostępne pulpity: `mate` (domyślny, zalecany), `xfce`, `kde`, `gnome`, `none`. MATE jest lekki i działa niezawodnie przez xrdp bez GPU.

Skrypt działa w trzech fazach:
1. **Faza 1 (czysty trixie):** pulpit + Firefox + Chromium, narzędzia do budowania, moduł dźwięku xrdp dla PulseAudio, przełączenie z PipeWire na PulseAudio
2. **Faza 2 (tymczasowo sid):** dodaje repozytorium sid, instaluje pasujący xorgxrdp, przebudowuje xrdp z `--enable-x264`, usuwa sid
3. **Faza 3 (konfiguracja):** backend Xorg, Xwrapper, startwm.sh, gfx.toml z H.264 + x264

Po konfiguracji do diagnozowania problemów służy `bash setup-xrdp-gfx.sh --diagnose`, a `--help` pokazuje wszystkie opcje.

### Konfiguracja ręczna

#### Wymagania wstępne

```bash
# Dodanie repozytorium sid dla nowszych źródeł xrdp
echo "deb http://deb.debian.org/debian sid main" > /etc/apt/sources.list.d/sid.list

# Przypięcie trixie jako domyślnego (zapobiega przypadkowym aktualizacjom z sid)
cat > /etc/apt/preferences.d/pin-trixie << 'EOF'
Package: *
Pin: release a=trixie
Pin-Priority: 900

Package: *
Pin: release a=unstable
Pin-Priority: 100
EOF

apt-get update

# Instalacja xorgxrdp z sid (musi odpowiadać wersji xrdp)
apt-get install -y -t unstable xorgxrdp

# Instalacja x264 i zależności do budowania
apt-get install -y libx264-dev build-essential devscripts
apt-get build-dep -y xrdp
```

#### Przebudowa xrdp z x264

Standardowy pakiet xrdp w Debianie jest budowany bez `--enable-x264`. Należy przebudować go ze źródeł sid:

```bash
cd /tmp
apt-get source xrdp=<sid-version>
cd xrdp-*
sed -i "s|--enable-opus|--enable-opus --enable-x264|" debian/rules
sed -i "s|^ autoconf,| libx264-dev,\n autoconf,|" debian/control
dpkg-buildpackage -b -uc -us -j$(nproc)
dpkg -i ../xrdp_*.deb
```

Sprawdzenie, czy x264 jest dołączony: `ldd /usr/sbin/xrdp | grep libx264`

#### Potok GFX (wideo)

Potok GFX wymaga backendu Xorg, a nie Xvnc. Należy ustawić w `/etc/xrdp/xrdp.ini`:

```ini
autorun=Xorg
```

Zezwolić na Xorg bez uprawnień roota w `/etc/X11/Xwrapper.config`:
```
allowed_users=anybody
```

Utworzyć `/etc/xrdp/gfx.toml`:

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
# dziedziczy po default: bitrate bez limitu, 60fps

[x264.wan]
vbv_max_bitrate = 15000
vbv_buffer_size = 1500

[x264.broadband_high]
preset = "superfast"
vbv_max_bitrate = 8000
vbv_buffer_size = 800
```

#### Przekierowanie dźwięku

Debian 13 nie zawiera pakietu `pulseaudio-module-xrdp`, trzeba go zbudować ze źródeł. Automatyzuje to skrypt `contrib/setup-xrdp-audio.sh`, można to też zrobić ręcznie:

```bash
# Instalacja zależności do budowania
apt install git build-essential dpkg-dev libpulse-dev autoconf libtool m4

# Klonowanie i budowanie
git clone --depth 1 https://github.com/neutrinolabs/pulseaudio-module-xrdp.git
cd pulseaudio-module-xrdp
scripts/install_pulseaudio_sources_apt.sh
./bootstrap
./configure PULSE_DIR=/root/pulseaudio.src
make
sudo make install
```

Instaluje to `module-xrdp-sink.so` i `module-xrdp-source.so` w katalogu modułów PulseAudio, a także wpis autostartu XDG, który ładuje je automatycznie przy starcie sesji RDP.

**Sprawdzenie dźwięku w sesji:**
```bash
pactl list sinks short
# Powinno pokazać: xrdp-sink  module-xrdp-sink.c  s16le 2ch 44100Hz  RUNNING
```

#### Akceleracja GPU NVIDIA

Jeśli serwer xrdp ma GPU NVIDIA z obsługą NVENC, należy ustawić w `/etc/xrdp/sesman.ini`:

```ini
XRDP_USE_ACCEL_ASSIST=1
```

#### Ponowne uruchomienie

```bash
sudo systemctl restart xrdp
```

## Wymagania sieciowe

Szacowane zużycie pasma na sesję przy różnych poziomach jakości:

| Rozdzielczość | FPS | Kodowanie | Pasmo |
|-----------|-----|----------|-----------|
| 1080p | 30 | JPEG (domyślnie) | ~10 Mbps |
| 1080p | 30 | WebP | ~7 Mbps |
| 1080p | 60 | JPEG | ~18 Mbps |
| 4K | 30 | WebP | ~29 Mbps |

Przy monitorowaniu wideo zalecane jest co najmniej 20 Mbps na sesję. Najlepsze wyniki daje GFX + kompozycja pulpitu.

## Jak to działa

### Standardowy potok (serwery bez H.264)

1. **Serwer RDP** wysyła aktualizacje ekranu (kodek Planar/RemoteFX)
2. **FreeRDP** (wewnątrz guacd) dekoduje je do bitmap
3. **guacd** ponownie koduje zmienione obszary jako JPEG, WebP lub PNG w zależności od rodzaju treści i warunków sieciowych
4. **rustguac** przekazuje je przez WebSocket do przeglądarki
5. **Przeglądarka** dekoduje je i renderuje na HTML Canvas

guacd automatycznie dostosowuje jakość kodowania do opóźnień w sieci:
- Małe opóźnienie (<20ms): jakość 90 (wysoka szczegółowość)
- Średnie opóźnienie (50ms): jakość 70 (wyważona)
- Duże opóźnienie (80ms): jakość 30 (agresywna kompresja)

### Potok przekazywania H.264 (xrdp z x264 lub Windows)

Gdy serwer RDP wysyła H.264 (AVC420/AVC444), guacd przekazuje surowe jednostki NAL H.264 bezpośrednio do przeglądarki, z pominięciem dekodowania i ponownego kodowania po stronie serwera:

1. **Serwer** koduje ekran jako H.264 (x264 lub VAAPI w xrdp, NVENC/QSV w Windows)
2. **FreeRDP** (wewnątrz guacd) odbiera SurfaceCommand H.264
3. **guacd** kopiuje z polecenia surowe dane NAL i całkowicie **pomija dla nich dekodowanie GDI**
4. Podczas opróżniania ramki guacd wysyła surowe dane H.264 jako niestandardową instrukcję `h264`
5. **rustguac** przekazuje je przez WebSocket do przeglądarki
6. **Przeglądarka** dekoduje H.264 za pomocą [WebCodecs VideoDecoder API](https://developer.mozilla.org/en-US/docs/Web/API/VideoDecoder) (z akceleracją sprzętową)

Dekodowanie pomijają tylko polecenia H.264; RemoteFX, planar i progressive są nadal
dekodowane normalnie, więc serwer mieszający kodeki w obrębie jednej ramki działa poprawnie.

AVC444 jest obsługiwane, a nie omijane: oba jego widoki są przekazywane, oznaczone
polem `view`, a przeglądarka łączy je w pełną chrominancję 4:4:4. Ustawienia po stronie hosta,
które w Windows nie są opcjonalne, opisuje [`rdp-h264.md`](rdp-h264.md).

Korzyści:
- **Mniejsze obciążenie CPU serwera**: brak cyklu dekodowania i ponownego kodowania na serwerze
- **Mniejsze opóźnienie**: o jeden przebieg kodowania mniej
- **Stała jakość**: jeden stratny przebieg kodowania (x264) zamiast H.264 → bitmapa → JPEG/WebP

Przekazywanie H.264 włącza się automatycznie, gdy serwer RDP wysyła dane kodeka AVC420/AVC444. Serwery bez obsługi H.264 (standardowy xrdp w Debianie, Windows bez GPU) automatycznie używają standardowego potoku.

Wymagania dotyczące przeglądarki: Chrome/Edge 94+, Firefox 130+ (obsługa WebCodecs).
