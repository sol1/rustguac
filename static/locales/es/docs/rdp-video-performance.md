---
source_sha256: 86a14dc10762f22ef6d084ebbdb5e8ac99bb0211e3a327337d90093d7cefdc44
---

# Rendimiento de vídeo RDP

Guía para optimizar la calidad de vídeo y la tasa de fotogramas de RDP a través de rustguac, en especial para cargas de trabajo de videovigilancia.

## Ajustes en Conexiones

Tres ajustes por entrada controlan el comportamiento del vídeo RDP:

- **Activar la canalización de gráficos (GFX)**: activa la extensión RDP Graphics Pipeline (RDPGFX), que habilita el códec RemoteFX para una mejor compresión de vídeo. Recomendado para videovigilancia y sesiones con mucho contenido multimedia. Requiere una profundidad de color de 32 bits (se define automáticamente).

- **Activar la composición de escritorio**: habilita la composición del Desktop Window Manager (DWM) de Windows en la sesión remota. Mejora la representación de superposiciones de vídeo, efectos de transparencia y desplazamiento suave. Aumenta ligeramente el ancho de banda.

- **Forzar sin pérdida**: fuerza la codificación solo PNG (sin compresión con pérdida JPEG/WebP). Mejor para cargas con mucho texto en las que importa la fidelidad visual. Usa bastante más ancho de banda: no se recomienda para contenido de vídeo.

Estos ajustes aparecen en el editor de entradas de Conexiones para las entradas RDP, en "Rendimiento de vídeo".

## Ajuste del servidor RDP de Windows

Para la mejor experiencia de vídeo, configura el servidor RDP de Windows (2022 o posterior).

### Configuración rápida con script

Se incluye un script de PowerShell en `contrib/`. Ejecútalo en el **servidor RDP Windows de destino** como Administrador:

```powershell
# Configuración estándar (codificación por software, AVC444, 60fps)
.\setup-rdp-performance.ps1

# Con codificación por hardware en GPU (requiere una GPU con DirectX 11 o superior)
.\setup-rdp-performance.ps1 -EnableGPU
```

Esto configura: AVC 4:4:4, 60 FPS, composición de escritorio, RemoteFX, audio y ajuste de red. Se recomienda reiniciar después.

### Configuración manual

#### Activar AVC 4:4:4 (H.264 a todo color)

Directiva de grupo: `Computer Configuration > Administrative Templates > Windows Components > Remote Desktop Services > Remote Desktop Session Host > Remote Session Environment`

- **Prioritize H.264/AVC 444 Graphics mode for Remote Desktop Connections** → Enabled

O mediante el registro:
```
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services
  AVC444ModePreferred = 1 (DWORD)
  AVCHardwareEncodePreferred = 1 (DWORD)
```

### Activar 60 FPS

RDP de Windows usa 30 FPS de forma predeterminada. Para activar 60 FPS:
```
HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations
  DWMFRAMEINTERVAL = 15 (DWORD)
```

### Activar la codificación por hardware en GPU

Cualquier GPU con DirectX 11 o superior (NVIDIA, Intel iGPU, AMD) puede descargar la codificación H.264. Actívala en la misma ruta de directiva de grupo:

- **Configure H.264/AVC hardware encoding for Remote Desktop connections** → Enabled
- **Use hardware graphics adapters for all Remote Desktop Services sessions** → Enabled

### Comprobar los ajustes

Revisa el Visor de eventos de Windows en `Applications and Services Logs > Microsoft > Windows > RemoteDesktopServices-RdpCoreTS`:

- **Event ID 162**: el modo AVC444 está activo
- **Event ID 170**: la codificación por hardware está activa

## Ajuste de xrdp en Linux (Debian 13)

Debian 13 (trixie) incluye xrdp 0.10.x, pero el paquete estándar **no** incluye soporte de codificación H.264 con x264. El script `contrib/setup-xrdp-gfx.sh` recompila xrdp a partir del paquete fuente de Debian sid con `--enable-x264` y configura la canalización GFX.

### Configuración rápida

Un único script de configuración se encarga de todo: escritorio, audio, recompilación de xrdp y configuración. Ejecútalo **en la máquina xrdp de destino** (no en el servidor rustguac):

```bash
wget -O setup-xrdp-gfx.sh https://raw.githubusercontent.com/sol1/rustguac/main/contrib/setup-xrdp-gfx.sh
sudo bash setup-xrdp-gfx.sh --desktop mate
```

Opciones de escritorio: `mate` (predeterminado, recomendado), `xfce`, `kde`, `gnome`, `none`. MATE es ligero y funciona de forma fiable sobre xrdp sin GPU.

El script se ejecuta en tres fases:
1. **Fase 1 (trixie puro):** escritorio + Firefox + Chromium, herramientas de compilación, módulo de audio xrdp para PulseAudio, cambio de PipeWire a PulseAudio
2. **Fase 2 (sid temporal):** añade el repositorio sid, instala el xorgxrdp correspondiente, recompila xrdp con `--enable-x264` y elimina sid
3. **Fase 3 (configuración):** backend Xorg, Xwrapper, startwm.sh, gfx.toml con H.264 + x264

Después de la configuración, usa `bash setup-xrdp-gfx.sh --diagnose` para diagnosticar problemas, o `--help` para ver todas las opciones.

### Configuración manual

#### Requisitos previos

```bash
# Añadir el repositorio sid para obtener un código fuente de xrdp más reciente
echo "deb http://deb.debian.org/debian sid main" > /etc/apt/sources.list.d/sid.list

# Fijar trixie como predeterminado (evita actualizaciones accidentales a sid)
cat > /etc/apt/preferences.d/pin-trixie << 'EOF'
Package: *
Pin: release a=trixie
Pin-Priority: 900

Package: *
Pin: release a=unstable
Pin-Priority: 100
EOF

apt-get update

# Instalar xorgxrdp desde sid (debe coincidir con la versión de xrdp)
apt-get install -y -t unstable xorgxrdp

# Instalar x264 y las dependencias de compilación
apt-get install -y libx264-dev build-essential devscripts
apt-get build-dep -y xrdp
```

#### Recompilar xrdp con x264

El paquete xrdp estándar de Debian se compila sin `--enable-x264`. Recompílalo a partir del código fuente de sid:

```bash
cd /tmp
apt-get source xrdp=<sid-version>
cd xrdp-*
sed -i "s|--enable-opus|--enable-opus --enable-x264|" debian/rules
sed -i "s|^ autoconf,| libx264-dev,\n autoconf,|" debian/control
dpkg-buildpackage -b -uc -us -j$(nproc)
dpkg -i ../xrdp_*.deb
```

Comprueba que x264 está enlazado: `ldd /usr/sbin/xrdp | grep libx264`

#### Canalización GFX (vídeo)

La canalización GFX requiere el backend Xorg, no Xvnc. Defínelo en `/etc/xrdp/xrdp.ini`:

```ini
autorun=Xorg
```

Permite Xorg sin root en `/etc/X11/Xwrapper.config`:
```
allowed_users=anybody
```

Crea `/etc/xrdp/gfx.toml`:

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
# hereda de default: tasa de bits sin límite, 60fps

[x264.wan]
vbv_max_bitrate = 15000
vbv_buffer_size = 1500

[x264.broadband_high]
preset = "superfast"
vbv_max_bitrate = 8000
vbv_buffer_size = 800
```

#### Redirección de audio

Debian 13 no empaqueta `pulseaudio-module-xrdp`: hay que compilarlo desde el código fuente. El script `contrib/setup-xrdp-audio.sh` lo automatiza, o a mano:

```bash
# Instalar las dependencias de compilación
apt install git build-essential dpkg-dev libpulse-dev autoconf libtool m4

# Clonar y compilar
git clone --depth 1 https://github.com/neutrinolabs/pulseaudio-module-xrdp.git
cd pulseaudio-module-xrdp
scripts/install_pulseaudio_sources_apt.sh
./bootstrap
./configure PULSE_DIR=/root/pulseaudio.src
make
sudo make install
```

Esto instala `module-xrdp-sink.so` y `module-xrdp-source.so` en el directorio de módulos de PulseAudio, además de una entrada de inicio automático XDG que los carga automáticamente cuando se inicia una sesión RDP.

**Comprobar el audio en una sesión:**
```bash
pactl list sinks short
# Debería mostrar: xrdp-sink  module-xrdp-sink.c  s16le 2ch 44100Hz  RUNNING
```

#### Aceleración con GPU NVIDIA

Si el servidor xrdp tiene una GPU NVIDIA con soporte NVENC, define en `/etc/xrdp/sesman.ini`:

```ini
XRDP_USE_ACCEL_ASSIST=1
```

#### Reiniciar

```bash
sudo systemctl restart xrdp
```

## Requisitos de red

Ancho de banda estimado por sesión con distintos niveles de calidad:

| Resolución | FPS | Codificación | Ancho de banda |
|-----------|-----|----------|-----------|
| 1080p | 30 | JPEG (predeterminado) | ~10 Mbps |
| 1080p | 30 | WebP | ~7 Mbps |
| 1080p | 60 | JPEG | ~18 Mbps |
| 4K | 30 | WebP | ~29 Mbps |

Para cargas de videovigilancia se recomienda un mínimo de 20 Mbps por sesión. Usa GFX + composición de escritorio para obtener los mejores resultados.

## Cómo funciona

### Canalización estándar (servidores sin H.264)

1. **El servidor RDP** envía actualizaciones de pantalla (códec Planar/RemoteFX)
2. **FreeRDP** (dentro de guacd) las decodifica a mapas de bits
3. **guacd** vuelve a codificar las regiones modificadas como JPEG, WebP o PNG según el tipo de contenido y las condiciones de la red
4. **rustguac** las retransmite por WebSocket al navegador
5. **El navegador** las decodifica y las dibuja en un HTML Canvas

guacd adapta automáticamente la calidad de codificación según la latencia de la red:
- Latencia baja (<20ms): calidad 90 (mucho detalle)
- Latencia media (50ms): calidad 70 (equilibrada)
- Latencia alta (80ms): calidad 30 (compresión agresiva)

### Canalización de paso directo H.264 (xrdp con x264, o Windows)

Cuando el servidor RDP envía H.264 (AVC420/AVC444), guacd pasa las unidades NAL H.264 en bruto directamente al navegador, sin decodificar ni volver a codificar en el servidor:

1. **El servidor** codifica la pantalla como H.264 (x264 o VAAPI en xrdp, NVENC/QSV en Windows)
2. **FreeRDP** (dentro de guacd) recibe el SurfaceCommand H.264
3. **guacd** copia los datos NAL en bruto del comando y **omite por completo la decodificación GDI** para él
4. Durante el volcado del fotograma, guacd envía los datos H.264 en bruto como una instrucción personalizada `h264`
5. **rustguac** los retransmite por WebSocket al navegador
6. **El navegador** decodifica H.264 con la [API WebCodecs VideoDecoder](https://developer.mozilla.org/en-US/docs/Web/API/VideoDecoder) (con aceleración por hardware)

Solo los comandos H.264 omiten la decodificación; RemoteFX, planar y progressive se siguen
decodificando con normalidad, así que un servidor que mezcle códecs dentro de un fotograma sigue siendo correcto.

AVC444 se gestiona en lugar de evitarse: sus dos vistas se reenvían, marcadas
con un campo `view`, y el navegador las combina en crominancia 4:4:4 completa. Consulta
[`rdp-h264.md`](rdp-h264.md) para los ajustes del lado del host, que en Windows no son
opcionales.

Ventajas:
- **Menos CPU en el servidor**: no hay ciclo de decodificación y recodificación en el servidor
- **Menor latencia**: una pasada de codificación menos
- **Calidad constante**: una única pasada de codificación con pérdida (x264) en lugar de H.264 → mapa de bits → JPEG/WebP

El paso directo H.264 se activa automáticamente cuando el servidor RDP envía datos del códec AVC420/AVC444. Los servidores que no admiten H.264 (xrdp estándar de Debian, Windows sin GPU) usan automáticamente la canalización estándar.

Requisitos del navegador: Chrome/Edge 94+, Firefox 130+ (soporte de WebCodecs).
