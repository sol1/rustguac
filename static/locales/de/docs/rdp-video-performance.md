---
source_sha256: 86a14dc10762f22ef6d084ebbdb5e8ac99bb0211e3a327337d90093d7cefdc44
---

# RDP-Videoleistung

Anleitung zur Optimierung von RDP-Videoqualität und Bildrate über rustguac, insbesondere für Videoüberwachung.

## Einstellungen unter Verbindungen

Drei Einstellungen pro Eintrag steuern das Videoverhalten von RDP:

- **Grafik-Pipeline (GFX) aktivieren**: Aktiviert die RDP Graphics Pipeline Extension (RDPGFX), die den RemoteFX-Codec für eine bessere Videokomprimierung ermöglicht. Empfohlen für Videoüberwachung und medienlastige Sitzungen. Erfordert 32 Bit Farbtiefe (wird automatisch gesetzt).

- **Desktopkomposition aktivieren**: Aktiviert die Komposition des Windows Desktop Window Manager (DWM) in der Remotesitzung. Verbessert die Darstellung von Video-Overlays, Transparenzeffekten und flüssigem Scrollen. Erhöht die Bandbreite geringfügig.

- **Verlustfrei erzwingen**: Erzwingt reine PNG-Kodierung (keine verlustbehaftete JPEG-/WebP-Komprimierung). Besser für textlastige Arbeit, bei der die visuelle Genauigkeit zählt. Benötigt deutlich mehr Bandbreite und ist für Videoinhalte nicht empfohlen.

Diese Einstellungen erscheinen im Editor für Verbindungseinträge bei RDP-Einträgen unter „Videoleistung“.

## Tuning des Windows-RDP-Servers

Für das beste Videoerlebnis konfigurieren Sie den Windows-RDP-Server (2022+).

### Schnelleinrichtung per Skript

In `contrib/` liegt ein PowerShell-Skript. Führen Sie es auf dem **Windows-RDP-Zielserver** als Administrator aus:

```powershell
# Standardeinrichtung (Software-Kodierung, AVC444, 60fps)
.\setup-rdp-performance.ps1

# Mit GPU-Hardwarekodierung (erfordert eine GPU mit DirectX 11+)
.\setup-rdp-performance.ps1 -EnableGPU
```

Das konfiguriert: AVC 4:4:4, 60 FPS, Desktopkomposition, RemoteFX, Audio und Netzwerk-Tuning. Ein Neustart danach wird empfohlen.

### Manuelle Einrichtung

#### AVC 4:4:4 aktivieren (H.264 mit voller Farbauflösung)

Gruppenrichtlinie: `Computer Configuration > Administrative Templates > Windows Components > Remote Desktop Services > Remote Desktop Session Host > Remote Session Environment`

- **Prioritize H.264/AVC 444 Graphics mode for Remote Desktop Connections** → Enabled

Oder über die Registry:
```
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services
  AVC444ModePreferred = 1 (DWORD)
  AVCHardwareEncodePreferred = 1 (DWORD)
```

### 60 FPS aktivieren

Windows RDP verwendet standardmäßig 30 FPS. So aktivieren Sie 60 FPS:
```
HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations
  DWMFRAMEINTERVAL = 15 (DWORD)
```

### GPU-Hardwarekodierung aktivieren

Jede GPU mit DirectX 11+ (NVIDIA, Intel iGPU, AMD) kann die H.264-Kodierung übernehmen. Aktivieren Sie sie über denselben Gruppenrichtlinienpfad:

- **Configure H.264/AVC hardware encoding for Remote Desktop connections** → Enabled
- **Use hardware graphics adapters for all Remote Desktop Services sessions** → Enabled

### Einstellungen überprüfen

Prüfen Sie die Windows-Ereignisanzeige unter `Applications and Services Logs > Microsoft > Windows > RemoteDesktopServices-RdpCoreTS`:

- **Ereignis-ID 162**: Der AVC444-Modus ist aktiv
- **Ereignis-ID 170**: Die Hardwarekodierung ist aktiv

## Tuning von Linux-xrdp (Debian 13)

Debian 13 (trixie) liefert xrdp 0.10.x aus, aber das Standardpaket enthält **keine** Unterstützung für H.264-Kodierung mit x264. Das Skript `contrib/setup-xrdp-gfx.sh` baut xrdp aus dem Debian-sid-Quellpaket mit `--enable-x264` neu und konfiguriert die GFX-Pipeline.

### Schnelleinrichtung

Ein einziges Einrichtungsskript erledigt alles: Desktop, Audio, Neubau von xrdp und Konfiguration. Führen Sie es **auf dem xrdp-Zielrechner** aus (nicht auf dem rustguac-Server):

```bash
wget -O setup-xrdp-gfx.sh https://raw.githubusercontent.com/sol1/rustguac/main/contrib/setup-xrdp-gfx.sh
sudo bash setup-xrdp-gfx.sh --desktop mate
```

Desktop-Optionen: `mate` (Standard, empfohlen), `xfce`, `kde`, `gnome`, `none`. MATE ist schlank und funktioniert über xrdp ohne GPU zuverlässig.

Das Skript läuft in drei Phasen:
1. **Phase 1 (reines trixie):** Desktop + Firefox + Chromium, Build-Werkzeuge, PulseAudio-Audiomodul für xrdp, Umstellung von PipeWire auf PulseAudio
2. **Phase 2 (vorübergehend sid):** Fügt das sid-Repository hinzu, installiert das passende xorgxrdp, baut xrdp mit `--enable-x264` neu, entfernt sid wieder
3. **Phase 3 (Konfiguration):** Xorg-Backend, Xwrapper, startwm.sh, gfx.toml mit H.264 + x264

Nach der Einrichtung verwenden Sie `bash setup-xrdp-gfx.sh --diagnose` zur Fehlersuche oder `--help` für alle Optionen.

### Manuelle Einrichtung

#### Voraussetzungen

```bash
# sid-Repository für neueren xrdp-Quellcode hinzufügen
echo "deb http://deb.debian.org/debian sid main" > /etc/apt/sources.list.d/sid.list

# trixie als Standard pinnen (verhindert versehentliche sid-Upgrades)
cat > /etc/apt/preferences.d/pin-trixie << 'EOF'
Package: *
Pin: release a=trixie
Pin-Priority: 900

Package: *
Pin: release a=unstable
Pin-Priority: 100
EOF

apt-get update

# xorgxrdp aus sid installieren (muss zur xrdp-Version passen)
apt-get install -y -t unstable xorgxrdp

# x264 und Build-Abhängigkeiten installieren
apt-get install -y libx264-dev build-essential devscripts
apt-get build-dep -y xrdp
```

#### xrdp mit x264 neu bauen

Das Debian-Standardpaket von xrdp ist ohne `--enable-x264` gebaut. Bauen Sie es aus dem sid-Quellcode neu:

```bash
cd /tmp
apt-get source xrdp=<sid-version>
cd xrdp-*
sed -i "s|--enable-opus|--enable-opus --enable-x264|" debian/rules
sed -i "s|^ autoconf,| libx264-dev,\n autoconf,|" debian/control
dpkg-buildpackage -b -uc -us -j$(nproc)
dpkg -i ../xrdp_*.deb
```

Prüfen Sie, ob x264 gelinkt ist: `ldd /usr/sbin/xrdp | grep libx264`

#### GFX-Pipeline (Video)

Die GFX-Pipeline erfordert das Xorg-Backend, nicht Xvnc. Legen Sie es in `/etc/xrdp/xrdp.ini` fest:

```ini
autorun=Xorg
```

Erlauben Sie Xorg ohne root in `/etc/X11/Xwrapper.config`:
```
allowed_users=anybody
```

Legen Sie `/etc/xrdp/gfx.toml` an:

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
# erbt von default, unbegrenzte Bitrate, 60fps

[x264.wan]
vbv_max_bitrate = 15000
vbv_buffer_size = 1500

[x264.broadband_high]
preset = "superfast"
vbv_max_bitrate = 8000
vbv_buffer_size = 800
```

#### Audioumleitung

Debian 13 paketiert `pulseaudio-module-xrdp` nicht; es muss aus dem Quellcode gebaut werden. Das Skript `contrib/setup-xrdp-audio.sh` automatisiert das, oder manuell:

```bash
# Build-Abhängigkeiten installieren
apt install git build-essential dpkg-dev libpulse-dev autoconf libtool m4

# Klonen und bauen
git clone --depth 1 https://github.com/neutrinolabs/pulseaudio-module-xrdp.git
cd pulseaudio-module-xrdp
scripts/install_pulseaudio_sources_apt.sh
./bootstrap
./configure PULSE_DIR=/root/pulseaudio.src
make
sudo make install
```

Das installiert `module-xrdp-sink.so` und `module-xrdp-source.so` in das PulseAudio-Modulverzeichnis sowie einen XDG-Autostart-Eintrag, der sie automatisch lädt, wenn eine RDP-Sitzung startet.

**Audio in einer Sitzung überprüfen:**
```bash
pactl list sinks short
# Sollte anzeigen: xrdp-sink  module-xrdp-sink.c  s16le 2ch 44100Hz  RUNNING
```

#### NVIDIA-GPU-Beschleunigung

Hat der xrdp-Server eine NVIDIA-GPU mit NVENC-Unterstützung, legen Sie in `/etc/xrdp/sesman.ini` fest:

```ini
XRDP_USE_ACCEL_ASSIST=1
```

#### Neustart

```bash
sudo systemctl restart xrdp
```

## Netzwerkanforderungen

Geschätzte Bandbreite pro Sitzung bei verschiedenen Qualitätsstufen:

| Auflösung | FPS | Kodierung | Bandbreite |
|-----------|-----|----------|-----------|
| 1080p | 30 | JPEG (Standard) | ~10 Mbps |
| 1080p | 30 | WebP | ~7 Mbps |
| 1080p | 60 | JPEG | ~18 Mbps |
| 4K | 30 | WebP | ~29 Mbps |

Für Videoüberwachung werden mindestens 20 Mbps pro Sitzung empfohlen. Verwenden Sie GFX + Desktopkomposition für die besten Ergebnisse.

## Funktionsweise

### Standard-Pipeline (Server ohne H.264)

1. **RDP-Server** sendet Bildschirmaktualisierungen (Planar-/RemoteFX-Codec)
2. **FreeRDP** (in guacd) dekodiert sie zu Bitmaps
3. **guacd** kodiert geänderte Bereiche je nach Inhaltstyp und Netzwerkbedingungen neu als JPEG, WebP oder PNG
4. **rustguac** leitet sie über WebSocket an den Browser weiter
5. **Browser** dekodiert und rendert in ein HTML-Canvas

guacd passt die Kodierungsqualität automatisch an die Netzwerkverzögerung an:
- Geringe Verzögerung (<20ms): Qualität 90 (hohe Detailtreue)
- Mittlere Verzögerung (50ms): Qualität 70 (ausgewogen)
- Hohe Verzögerung (80ms): Qualität 30 (aggressive Komprimierung)

### H.264-Passthrough-Pipeline (xrdp mit x264 oder Windows)

Wenn der RDP-Server H.264 (AVC420/AVC444) sendet, reicht guacd die rohen H.264-NAL-Units direkt an den Browser durch und umgeht das serverseitige Dekodieren und Neukodieren:

1. **Der Server** kodiert den Bildschirm als H.264 (x264 oder VAAPI bei xrdp, NVENC/QSV bei Windows)
2. **FreeRDP** (in guacd) empfängt das H.264-SurfaceCommand
3. **guacd** kopiert die rohen NAL-Daten aus dem Befehl und **überspringt dafür das GDI-Dekodieren** vollständig
4. Beim Frame-Flush sendet guacd die rohen H.264-Daten als eigene Anweisung `h264`
5. **rustguac** leitet sie über WebSocket an den Browser weiter
6. **Browser** dekodiert H.264 mit der [WebCodecs-VideoDecoder-API](https://developer.mozilla.org/en-US/docs/Web/API/VideoDecoder) (hardwarebeschleunigt)

Nur H.264-Befehle überspringen das Dekodieren; RemoteFX, Planar und Progressive
werden weiterhin normal dekodiert, sodass ein Server, der innerhalb eines Frames Codecs mischt, korrekt bleibt.

AVC444 wird verarbeitet statt vermieden: Beide Ansichten werden weitergeleitet,
mit einem Feld `view` gekennzeichnet, und der Browser setzt sie zu vollem 4:4:4-Chroma zusammen. Siehe
[`rdp-h264.md`](rdp-h264.md) für die hostseitigen Einstellungen, die unter Windows
nicht optional sind.

Vorteile:
- **Geringere Server-CPU-Last**: kein Zyklus aus Dekodieren und Neukodieren auf dem Server
- **Geringere Latenz**: ein Kodierungsdurchgang weniger
- **Gleichbleibende Qualität**: ein einziger verlustbehafteter Kodierungsdurchgang (x264) statt H.264 → Bitmap → JPEG/WebP

H.264-Passthrough wird automatisch aktiv, wenn der RDP-Server AVC420/AVC444-Codec-Daten sendet. Server, die H.264 nicht unterstützen (Debian-Standard-xrdp, Windows ohne GPU), verwenden automatisch die Standard-Pipeline.

Browser-Anforderungen: Chrome/Edge 94+, Firefox 130+ (WebCodecs-Unterstützung).
