import json

from edrctl import cli, ioc

SHA = "a" * 64
STIX = {
    "type": "bundle", "id": "bundle--1", "objects": [
        {"type": "indicator", "id": "indicator--1", "name": "CERT-In AV-2026-01", "pattern_type": "stix",
         "pattern": f"[file:hashes.'SHA-256' = '{SHA.upper()}']"},
        {"type": "indicator", "id": "indicator--2", "pattern_type": "stix",
         "pattern": "[ipv4-addr:value = '203.0.113.7'] OR [domain-name:value = 'evil.example.org']"},
        {"type": "indicator", "id": "indicator--3", "pattern_type": "stix", "pattern": "[url:value = 'http://bad.example.net/x']"},
        {"type": "indicator", "id": "indicator--4", "pattern_type": "stix", "revoked": True,
         "pattern": "[ipv4-addr:value = '198.51.100.1']"},
        {"type": "indicator", "id": "indicator--5", "pattern_type": "sigma", "pattern": "title: x"},
        {"type": "malware", "id": "malware--1", "name": "x"},
    ]}

OPENIOC = """<?xml version="1.0"?>
<ioc xmlns="http://schemas.mandiant.com/2010/ioc" id="x">
  <short_description>APT test</short_description>
  <definition><Indicator operator="OR" id="i">
    <IndicatorItem id="a" condition="is"><Context document="FileItem" search="FileItem/Md5sum" type="mir"/>
      <Content type="md5">D41D8CD98F00B204E9800998ECF8427E</Content></IndicatorItem>
    <IndicatorItem id="b" condition="is"><Context document="PortItem" search="PortItem/remoteIP" type="mir"/>
      <Content type="IP">192.0.2.55</Content></IndicatorItem>
    <IndicatorItem id="c" condition="is"><Context document="DnsEntryItem" search="DnsEntryItem/Host" type="mir"/>
      <Content type="string">c2.example.com</Content></IndicatorItem>
  </Indicator></definition>
</ioc>"""


def test_import_all_formats(tmp_path):
    (tmp_path / "s.json").write_text(json.dumps(STIX))
    (tmp_path / "o.ioc").write_text(OPENIOC)
    (tmp_path / "c.csv").write_text("Type,Value,Source\nsha256,not-a-hash,x\nip,10.0.0.999,x\ndomain,ok.example.com,feed\n"
                                    "ip,192.0.2.1,feed\n")
    (tmp_path / "r.yar").write_text("rule t { condition: true }")
    out = tmp_path / "out"
    s = ioc.build([tmp_path / "s.json"], [tmp_path / "o.ioc"], [tmp_path / "c.csv"], [tmp_path / "r.yar"], out,
                  allowlist={"192.0.2.1"})
    assert s == {"sha256": 1, "md5": 1, "ip": 2, "domain": 4, "rejected": 3}
    sha_list = (out / "edr-ioc-sha256").read_text()
    assert f"{SHA}:CERT-In_AV-2026-01" in sha_list and f"SHA256={SHA.upper()}:" in sha_list
    assert "203.0.113.7" in (out / "edr-ioc-ip").read_text() and "198.51.100.1" not in (out / "edr-ioc-ip").read_text()
    assert "bad.example.net" in (out / "edr-ioc-domain").read_text()
    assert "sha256," + SHA in (out / "iocs.csv").read_text()
    assert "rule t" in (out / "iocs.yar").read_text()


def test_empty_lists_get_placeholder(tmp_path):
    ioc.build(out_dir=tmp_path)
    assert (tmp_path / "edr-ioc-md5").read_text().strip() == "0" * 32 + ":placeholder"


def test_xxe_is_blocked(tmp_path):
    bomb = tmp_path / "bomb.ioc"
    bomb.write_text('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><ioc>&e;</ioc>')
    import pytest
    with pytest.raises(Exception):  # noqa: B017 - defusedxml refuses entities
        ioc.build(openioc=[bomb], out_dir=tmp_path / "o")


def test_cli(tmp_path, capsys):
    (tmp_path / "c.csv").write_text("Type,Value\nsha256," + SHA + "\n")
    assert cli.main(["ioc", "import", "--csv", str(tmp_path / "c.csv"), "--out", str(tmp_path / "o")]) == 0
    assert '"sha256": 1' in capsys.readouterr().out
