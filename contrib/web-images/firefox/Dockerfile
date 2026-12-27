# rustguac web session image: Firefox ESR. Build from contrib/web-images:
#   docker build -f firefox/Dockerfile -t sol1/rustguac-web-firefox .
FROM debian:trixie-slim
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        tigervnc-standalone-server firefox-esr socat ca-certificates \
        fonts-dejavu-core fonts-liberation2 fonts-noto-color-emoji fonts-wqy-microhei \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /usr/lib/firefox-esr/distribution /home/browser \
    && rm -f /usr/lib/firefox-esr/distribution/policies.json \
    && ln -s /run/rg/policy.json /usr/lib/firefox-esr/distribution/policies.json
COPY entrypoint.sh /usr/local/bin/rg-entrypoint
COPY firefox/rg-browser /usr/local/bin/rg-browser
ENV HOME=/home/browser
LABEL org.rustguac.web.contract="1" org.rustguac.web.browser="firefox"
ENTRYPOINT ["/usr/local/bin/rg-entrypoint"]
