FROM debian:13-slim
ARG VER=1.26.31
ENV DM_DISABLE_UDEV=1
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates curl gnupg dmsetup fuse3 e2fsprogs exfatprogs ntfs-3g python3 python3-qrcode; \
    cd /tmp; \
    DEB="veracrypt-console-${VER}-Debian-13-amd64.deb"; \
    URL="https://github.com/veracrypt/VeraCrypt/releases/download/VeraCrypt_${VER}"; \
    curl -fsSLO "$URL/$DEB"; \
    curl -fsSLO "$URL/$DEB.sig"; \
    curl -fsSL -o key.asc https://amcrypto.jp/VeraCrypt/VeraCrypt_PGP_public_key.asc; \
    gpg --import key.asc; \
    gpg --status-fd 1 --verify "$DEB.sig" "$DEB" | grep -q "VALIDSIG.*5069A233D55A0EEB174A5FC3821ACD02680D16DE"; \
    apt-get install -y --no-install-recommends "./$DEB"; \
    rm -rf /tmp/* /var/lib/apt/lists/*
COPY app.py icon.svg /
CMD ["bash", "-c", "trap 'veracrypt --text --dismount; exit 0' TERM; python3 /app.py & wait $!"]
