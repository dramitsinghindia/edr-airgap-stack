#!/bin/sh
# Generates the regional server config on first start and publishes the client and API
# configs to /velo (shared with the lab endpoints). Clients reach the server through the
# location relay, so Client.server_urls points at the relay.
set -eu
CFG=/data/server.config.yaml
mkdir -p /data /velo /var/log/edr
touch /var/log/edr/velociraptor-events.json && chmod 0644 /var/log/edr/velociraptor-events.json
if [ ! -s "$CFG" ]; then
  velociraptor config generate --merge "{\"Frontend\":{\"hostname\":\"velo-${REGION}\",\"bind_address\":\"0.0.0.0\",\"bind_port\":8000},\
\"Client\":{\"server_urls\":[\"https://${CLIENT_SERVER_HOST}:8000/\"]},\
\"API\":{\"bind_address\":\"127.0.0.1\",\"bind_port\":8001},\
\"GUI\":{\"bind_address\":\"127.0.0.1\",\"bind_port\":8889},\
\"Datastore\":{\"implementation\":\"FileBaseDataStore\",\"location\":\"/data\",\"filestore_directory\":\"/data\"},\
\"Defaults\":{\"disable_inventory_service_external_access\":true},\
\"Logging\":{\"output_directory\":\"/data/logs\",\"separate_logs_per_component\":true}}" > "$CFG"
  velociraptor --config "$CFG" config client > /velo/client.config.yaml.tmp
  mv /velo/client.config.yaml.tmp /velo/client.config.yaml
  velociraptor --config "$CFG" config api_client --name e2e --role administrator,api /velo/api.config.yaml
fi
velociraptor --config "$CFG" --definitions /artifacts frontend -v >/data/frontend.log 2>&1 &
PID=$!
# forward completed collections to the co-located Wazuh worker
( sleep 15
  while kill -0 "$PID" 2>/dev/null; do
    velociraptor --api_config /velo/api.config.yaml query \
      'SELECT * FROM Artifact.Custom.EDR.ForwardToWazuh(OutputFile="/var/log/edr/velociraptor-events.json")' \
      >>/data/forwarder.log 2>&1 || sleep 10
  done ) &
wait "$PID"
