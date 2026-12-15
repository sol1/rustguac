#!/bin/sh
# rustguac web session image, contract 1.
#
# rustguac starts this container with no network, as its own uid:gid, with a
# read-only root file system, tmpfs /tmp and $HOME, and a private directory
# mounted at /run/rg holding:
#   proxy.sock   rustguac's filtering proxy for this session (listening)
#   url          the page to open
#   policy.json  browser policy (linked into the browser's policy directory)
#   seed/        optional profile files copied in before start (autofill)
#   ca/*.pem     optional CA certificates (Chromium gets them by policy,
#                Firefox installs them from here)
# This script starts Xvnc on /run/rg/vnc.sock, relays 127.0.0.1:3128 to
# proxy.sock, and runs the browser (/usr/local/bin/rg-browser).
set -eu

RG=/run/rg
W="${RG_WIDTH:-1280}"
H="${RG_HEIGHT:-720}"
case "$W$H" in
    ''|*[!0-9]*) echo "rustguac: bad RG_WIDTH/RG_HEIGHT" >&2; exit 1 ;;
esac
[ -S "$RG/proxy.sock" ] || { echo "rustguac: $RG/proxy.sock missing" >&2; exit 1; }
[ -f "$RG/url" ] || { echo "rustguac: $RG/url missing" >&2; exit 1; }

export HOME="${HOME:-/home/browser}"
mkdir -p "$HOME" /tmp/.X11-unix

Xvnc :1 -geometry "${W}x${H}" -depth 24 -SecurityTypes None \
    -rfbport -1 -rfbunixpath "$RG/vnc.sock" -rfbunixmode 0600 \
    -AlwaysShared -nolisten tcp 2>&1 &

socat TCP-LISTEN:3128,bind=127.0.0.1,reuseaddr,fork "UNIX-CONNECT:$RG/proxy.sock" &

i=0
until [ -S /tmp/.X11-unix/X1 ]; do
    i=$((i + 1))
    if [ "$i" -gt 200 ]; then
        echo "rustguac: Xvnc did not start" >&2
        exit 1
    fi
    sleep 0.05
done

export DISPLAY=:1 RG_WIDTH="$W" RG_HEIGHT="$H"
exec /usr/local/bin/rg-browser "$(cat "$RG/url")"
