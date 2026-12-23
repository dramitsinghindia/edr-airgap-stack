# Lab infrastructure node (relay, content repo, tunnel endpoint): Debian 12 with edrctl.
FROM debian:12-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl iproute2 rsync openssh-client openssh-server \
      haproxy nginx-light openssl python3 python3-pip python3-yaml python3-defusedxml gnupg procps \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -s /bin/sh edr
COPY edrctl /src/edrctl
RUN pip3 install --no-cache-dir --break-system-packages --no-deps /src/edrctl && edrctl --version
COPY lab/images/base/entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
