# Lab endpoint: Ubuntu 24.04 with the Wazuh agent and Velociraptor client, as the installers set them up.
FROM ubuntu:24.04
ARG WAZUH_VERSION=4.14.12
ARG VELOCIRAPTOR_VERSION=0.77.4
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl nftables iproute2 iputils-ping python3 procps openssl \
 && curl -fsSL -o /tmp/wazuh-agent.deb \
      "https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_${WAZUH_VERSION}-1_amd64.deb" \
 && apt-get install -y /tmp/wazuh-agent.deb \
 && curl -fsSL \
      "https://github.com/Velocidex/velociraptor/releases/download/v${VELOCIRAPTOR_VERSION}/velociraptor-v${VELOCIRAPTOR_VERSION}-linux-amd64-musl.gz" \
    | gunzip > /usr/local/bin/velociraptor \
 && chmod 0755 /usr/local/bin/velociraptor \
 && rm -rf /var/lib/apt/lists/* /tmp/*.deb
COPY entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
