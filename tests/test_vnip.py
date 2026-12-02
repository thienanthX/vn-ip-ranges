import csv
import hashlib
import ipaddress
import json
from pathlib import Path

import pytest

from vnip.asnames import parse_autnums
from vnip.build import build
from vnip.checksum import ChecksumError, verify_md5
from vnip.cli import main
from vnip.parse import parse_delegated

FIXTURES = Path(__file__).parent / "fixtures"
SAMPLE = (FIXTURES / "delegated-sample.txt").read_bytes()
AUTNUMS = (FIXTURES / "autnums-sample.html").read_text(encoding="utf-8")
GENERATED_AT = "2026-12-02T00:00:00Z"


@pytest.fixture
def parsed():
    return parse_delegated(SAMPLE.decode())


@pytest.fixture
def dist(tmp_path):
    out = tmp_path / "dist"
    stats = build(out, SAMPLE, asn_names=parse_autnums(AUTNUMS), generated_at=GENERATED_AT)
    return out, stats


def lines(path):
    return [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln]


def test_keeps_only_vn_allocated_or_assigned_ipv4(parsed):
    assert [str(n) for n in parsed.ipv4] == ["10.0.0.0/23", "10.0.4.0/23", "10.0.6.0/24"]


def test_merges_adjacent_ipv6(parsed):
    assert [str(n) for n in parsed.ipv6] == ["2001:db8::/31"]


def test_expands_asn_ranges_and_skips_reserved(parsed):
    assert parsed.asns == [(64512, "2010-01-01"), (64520, "2010-01-05"), (64521, "2010-01-05")]


def test_reads_source_date_from_header(parsed):
    assert parsed.source_date == "2026-12-01"


def test_malformed_rows_are_counted_and_ignored(parsed):
    assert parsed.skipped == 5


def test_empty_input_raises():
    with pytest.raises(ValueError):
        parse_delegated("")


def test_md5_accepts_apnic_format():
    digest = hashlib.md5(SAMPLE).hexdigest()
    verify_md5(SAMPLE, f"MD5 (delegated-apnic-extended-latest) = {digest}\n")
    verify_md5(SAMPLE, digest)


def test_md5_mismatch_fails():
    with pytest.raises(ChecksumError):
        verify_md5(SAMPLE, "MD5 (x) = " + "0" * 32)


def test_md5_unparseable_fails():
    with pytest.raises(ChecksumError):
        verify_md5(SAMPLE, "<html>not found</html>")


def test_parse_autnums():
    names = parse_autnums(AUTNUMS)
    assert names[64512] == "EXAMPLE-NET Example Network Co., Ltd"
    assert names[64520] == "SAMPLE-AS Sample & Partners"


def test_plain_lists(dist):
    out, _ = dist
    assert lines(out / "vn-ipv4.txt") == ["10.0.0.0/23", "10.0.4.0/23", "10.0.6.0/24"]
    assert lines(out / "vn-ipv6.txt") == ["2001:db8::/31"]
    assert lines(out / "vn-all.txt") == lines(out / "vn-ipv4.txt") + lines(out / "vn-ipv6.txt")
    for cidr in lines(out / "vn-all.txt"):
        ipaddress.ip_network(cidr)


def test_nginx_files(dist):
    out, _ = dist
    geo = (out / "vn-nginx-geo.conf").read_text()
    assert "geo $vn_ip {" in geo and "default 0;" in geo
    assert "10.0.0.0/23 1;" in geo and "2001:db8::/31 1;" in geo
    assert "allow 10.0.4.0/23;" in lines(out / "vn-nginx-allow.conf")
    assert "deny 10.0.6.0/24;" in lines(out / "vn-nginx-deny.conf")
    assert "deny all;" not in lines(out / "vn-nginx-allow.conf")


def test_ipset_restore(dist):
    out, _ = dist
    rows = lines(out / "vn-ipset.txt")
    assert rows[0].startswith("create vn4 hash:net family inet")
    assert "add vn4 10.0.0.0/23 -exist" in rows
    assert any(r.startswith("create vn6 hash:net family inet6") for r in rows)
    assert "add vn6 2001:db8::/31 -exist" in rows


def test_nftables(dist):
    out, _ = dist
    nft = (out / "vn-nftables.nft").read_text()
    assert "set vn4 {" in nft and "type ipv4_addr" in nft and "flags interval" in nft
    assert "10.0.0.0/23," in nft and "2001:db8::/31" in nft


def test_cloud_waf_json(dist):
    out, _ = dist
    cf = json.loads((out / "vn-cloudflare-list.json").read_text())
    assert {"ip": "10.0.0.0/23", "comment": "VN"} in cf
    assert len(cf) == 4
    aws4 = json.loads((out / "vn-aws-waf-ipv4.json").read_text())
    assert aws4["IPAddressVersion"] == "IPV4"
    assert aws4["Addresses"] == ["10.0.0.0/23", "10.0.4.0/23", "10.0.6.0/24"]
    aws6 = json.loads((out / "vn-aws-waf-ipv6.json").read_text())
    assert aws6["IPAddressVersion"] == "IPV6" and aws6["Addresses"] == ["2001:db8::/31"]


def test_windows_firewall(dist):
    out, _ = dist
    ps = (out / "vn-windows-firewall.ps1").read_text()
    assert "New-NetFirewallRule" in ps
    assert "'10.0.0.0/23'" in ps and "'2001:db8::/31'" in ps
    assert "[Parameter(Mandatory" in ps


def test_asn_csv(dist):
    out, _ = dist
    with open(out / "vn-asn.csv", newline="", encoding="utf-8") as fh:
        rows = list(csv.reader(fh))
    assert rows[0] == ["asn", "org", "date"]
    assert rows[1] == ["64512", "EXAMPLE-NET Example Network Co., Ltd", "2010-01-01"]
    assert rows[3] == ["64521", "", "2010-01-05"]
    assert len(rows) == 4


def test_stats(dist):
    out, stats = dist
    on_disk = json.loads((out / "stats.json").read_text())
    assert on_disk == stats
    assert stats["ipv4_cidrs"] == 3
    assert stats["ipv4_addresses"] == 1280
    assert stats["ipv6_cidrs"] == 1
    assert stats["asns"] == 3
    assert stats["source_date"] == "2026-12-01"
    assert stats["generated_at"] == GENERATED_AT
    assert "stats.json" not in stats["sha256"]
    for name, digest in stats["sha256"].items():
        assert hashlib.sha256((out / name).read_bytes()).hexdigest() == digest


def test_build_is_deterministic(tmp_path):
    a = build(tmp_path / "a", SAMPLE, generated_at=GENERATED_AT)
    b = build(tmp_path / "b", SAMPLE, generated_at=GENERATED_AT)
    assert a == b


def test_cli_offline(tmp_path):
    src = FIXTURES / "delegated-sample.txt"
    md5 = tmp_path / "sample.md5"
    md5.write_text(f"MD5 (x) = {hashlib.md5(SAMPLE).hexdigest()}\n")
    out = tmp_path / "dist"
    rc = main(["build", "--out", str(out), "--source", str(src), "--md5", str(md5),
               "--asn-names", str(FIXTURES / "autnums-sample.html")])
    assert rc == 0
    assert (out / "vn-ipv4.txt").exists()


def test_cli_bad_md5_fails_without_output(tmp_path):
    md5 = tmp_path / "bad.md5"
    md5.write_text("MD5 (x) = " + "f" * 32)
    out = tmp_path / "dist"
    rc = main(["build", "--out", str(out), "--source", str(FIXTURES / "delegated-sample.txt"),
               "--md5", str(md5), "--no-asn-names"])
    assert rc != 0
    assert not out.exists()


def test_build_refuses_empty_vn_result(tmp_path):
    with pytest.raises(ValueError):
        build(tmp_path / "dist", b"2|apnic|20261201|1|19830613|20261130|+1000\n"
                                 b"apnic|JP|ipv4|10.1.0.0|256|20100101|allocated|B1\n")


def test_accepts_dotted_version_header_after_comment_block():
    text = ("#####\n# CONDITIONS OF USE\n#####\n"
            "2.3|apnic|20261202|191810||20261201|+1000\n"
            "apnic|*|ipv4|*|1|summary\n"
            "apnic|VN|ipv4|1.52.0.0|262144|20100526|allocated|A9271131\n")
    data = parse_delegated(text)
    assert data.source_date == "2026-12-02"
    assert [str(n) for n in data.ipv4] == ["1.52.0.0/14"]
    assert data.skipped == 0


def _fake_fetch(data):
    import urllib.error

    def fetch(url, timeout=120):
        if url.endswith(".md5"):
            raise urllib.error.HTTPError(url, 404, "Not Found", None, None)
        return data
    return fetch


def test_missing_md5_refuses_build(tmp_path, monkeypatch):
    import vnip.cli as cli
    data = (Path(__file__).parent / "fixtures" / "delegated-sample.txt").read_bytes()
    monkeypatch.setattr(cli, "fetch", _fake_fetch(data))
    out = tmp_path / "out"
    assert main(["build", "--out", str(out), "--no-asn-names"]) == 2
    assert not out.exists()


def test_missing_md5_allowed_with_flag(tmp_path, monkeypatch):
    import vnip.cli as cli
    data = (Path(__file__).parent / "fixtures" / "delegated-sample.txt").read_bytes()
    monkeypatch.setattr(cli, "fetch", _fake_fetch(data))
    out = tmp_path / "out"
    assert main(["build", "--out", str(out), "--no-asn-names", "--allow-unverified"]) == 0


def test_asn_csv_escapes_formula():
    from vnip.render import asn_csv
    assert "'=cmd" in asn_csv([(64512, "20260101")], {64512: "=cmd"})
