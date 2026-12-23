Place threat-intelligence feeds here before running `staging/prepare.sh`:

* `*.json` - STIX 2.x bundles (for example CERT-In or NCIIPC advisories)
* `*.ioc` / `*.xml` - OpenIOC 1.x files
* `*.csv` - `Type,Value[,Source]` with types sha256, md5, ip, domain
* `*.yar` - YARA rules (copied into the bundle for Velociraptor sweeps)
* `allowlist.txt` - values never to block (internal IPs, own domains), one per line
