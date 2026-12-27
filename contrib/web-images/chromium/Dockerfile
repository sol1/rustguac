# rustguac web session image: Chromium. Build from contrib/web-images:
#   docker build -f chromium/Dockerfile -t sol1/rustguac-web-chromium .
FROM debian:trixie-slim
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        tigervnc-standalone-server chromium socat ca-certificates \
        fonts-dejavu-core fonts-liberation2 fonts-noto-color-emoji fonts-wqy-microhei \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /etc/chromium/policies/managed /home/browser \
    && ln -s /run/rg/policy.json /etc/chromium/policies/managed/rustguac.json
COPY entrypoint.sh /usr/local/bin/rg-entrypoint
COPY chromium/rg-browser /usr/local/bin/rg-browser
ENV HOME=/home/browser
LABEL org.rustguac.web.contract="1" org.rustguac.web.browser="chromium"
ENTRYPOINT ["/usr/local/bin/rg-entrypoint"]
