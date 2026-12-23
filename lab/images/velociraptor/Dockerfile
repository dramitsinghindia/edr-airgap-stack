# Lab regional Velociraptor server (one per SMS region in production).
FROM debian:12-slim
ARG VELOCIRAPTOR_VERSION=0.77.4
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
 && curl -fsSL \
      "https://github.com/Velocidex/velociraptor/releases/download/v${VELOCIRAPTOR_VERSION}/velociraptor-v${VELOCIRAPTOR_VERSION}-linux-amd64-musl.gz" \
    | gunzip > /usr/local/bin/velociraptor \
 && chmod 0755 /usr/local/bin/velociraptor && rm -rf /var/lib/apt/lists/*
COPY entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
