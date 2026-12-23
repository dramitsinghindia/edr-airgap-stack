# Security hardening

* **Servers**: RHEL 9 in FIPS mode (`fips-mode-setup --enable`) where validated crypto is required (spec 2.29);
  LUKS full-disk encryption for indexer, SMS and Global data volumes (spec 8.13); SSH key-only; SELinux enforcing.
* **TLS**: tunnel and API minimum TLS 1.2, AES-256-GCM / ChaCha20 suites (HAProxy, OpenSearch, OpenSSH configs in this repo).
* **PKI**: keep `.pki/root-ca-key.pem` offline; leaf certificates are valid 825 days; re-issue with
  `deploy/pki/edr-pki.sh issue` and redeploy the role.
* **Secrets**: only in `ansible-vault`; the enrollment password is never logged (`no_log`).
* **RBAC** (spec 8.2): create Wazuh API roles per region with policies on `agent:group` resources; in OpenSearch
  security, create one role per region with document-level security `{"term": {"agent.labels.edr.region": "sms1"}}`
  and map regional administrators' AD groups to it. Global administrators get `all_access`.
* **MFA / SSO** (spec 8.3): configure OpenSearch security SAML against the on-premise IdP (ADFS / Keycloak) and enforce
  MFA there; LDAP/AD backend for groups.
* **Agent protection**: remove local administrator rights from users; GPO restricts service control of `WazuhSvc`,
  `Velociraptor`, `Sysmon64`; alerts fire when an agent stops (rule 100600) or disconnects.
* **Audit**: OpenSearch audit log (enabled in the indexer template), Wazuh API logs, edrctl hash-chained log
  (`edrctl audit verify` / `edrctl audit export` to CSV for the SIEM).
