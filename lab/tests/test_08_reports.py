"""Fleet reporting through the Wazuh API with edrctl (spec 3.10, 4.12, 8.6)."""
import json

from lab import Api, run

from edrctl import wazuh


def test_edrctl_refuses_untrusted_api_certificate():
    # the lab API uses the image's self-signed certificate: edrctl must not trust it silently
    r = run("global-repo", ["sh", "-c", "WAZUH_API_PASSWORD='MyS3cr37P450r.*-' edrctl report fleet "
                                        "--api https://10.10.0.11:55000 --user wazuh-wui --target-version 4.14.12"],
            check=False)
    assert r.returncode == 2 and "failed" in r.stderr.lower(), r.stdout + r.stderr


def test_fleet_report_content():
    rep = wazuh.fleet_report(Api().agents(), "4.14.12", 7)
    print(json.dumps(rep, indent=2))
    assert rep["total"] >= 2 and not rep["outdated"]
