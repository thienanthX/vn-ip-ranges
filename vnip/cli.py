import argparse
import csv
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, Optional

from .asnames import parse_autnums
from .build import build
from .checksum import ChecksumError, verify_md5

APNIC_URL = "https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest"
AUTNUMS_URL = "https://bgp.potaroo.net/cidr/autnums.html"
USER_AGENT = "vn-ip-ranges (+https://github.com/thienanthX/vn-ip-ranges)"


def fetch(url: str, timeout: int = 180) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _log(msg: str) -> None:
    print(msg, file=sys.stderr)


def _previous_names(out: Path) -> Dict[int, str]:
    path = out / "vn-asn.csv"
    if not path.exists():
        return {}
    with open(path, newline="", encoding="utf-8") as fh:
        return {int(r["asn"]): r["org"] for r in csv.DictReader(fh) if r.get("org")}


def _load_source(args) -> bytes:
    if args.source:
        data = Path(args.source).read_bytes()
        md5_text: Optional[str] = Path(args.md5).read_text() if args.md5 else None
    else:
        _log(f"fetching {args.url}")
        data = fetch(args.url)
        try:
            md5_text = fetch(args.url + ".md5", timeout=60).decode("ascii", errors="replace")
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise
            if not args.allow_unverified:
                raise ChecksumError("MD5 file not found (404); use --allow-unverified to build anyway")
            md5_text = None
    if md5_text is None:
        _log("warning: no MD5 file, checksum not verified")
    else:
        verify_md5(data, md5_text)
        _log("MD5 verified")
    return data


def _load_names(args, out: Path) -> Dict[int, str]:
    if args.no_asn_names:
        return {}
    try:
        if args.asn_names:
            page = Path(args.asn_names).read_text(encoding="utf-8", errors="replace")
        else:
            page = fetch(AUTNUMS_URL).decode("utf-8", errors="replace")
        names = parse_autnums(page)
        if names:
            return names
        _log("warning: ASN name list was empty")
    except (OSError, urllib.error.URLError) as exc:
        _log(f"warning: ASN names unavailable ({exc})")
    return _previous_names(out)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="vnip", description="Build Vietnam IP range lists from APNIC data.")
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build", help="download (or read) APNIC data and write outputs")
    b.add_argument("--out", default="dist", help="output directory (default: dist)")
    b.add_argument("--source", help="local delegated stats file instead of downloading")
    b.add_argument("--md5", help="local MD5 file to verify --source against")
    b.add_argument("--url", default=APNIC_URL, help="delegated stats URL")
    b.add_argument("--asn-names", help="local copy of autnums.html for ASN org names")
    b.add_argument("--no-asn-names", action="store_true", help="skip ASN org name lookup")
    b.add_argument("--allow-unverified", action="store_true", help="build even if the MD5 file is missing")
    args = parser.parse_args(argv)

    out = Path(args.out)
    try:
        source = _load_source(args)
        stats = build(out, source, asn_names=_load_names(args, out))
    except ChecksumError as exc:
        _log(f"error: {exc}")
        return 2
    except (OSError, ValueError, urllib.error.URLError) as exc:
        _log(f"error: {exc}")
        return 1
    _log(
        f"source {stats['source_date']}: {stats['ipv4_cidrs']} IPv4 CIDRs "
        f"({stats['ipv4_addresses']} addresses), {stats['ipv6_cidrs']} IPv6 CIDRs, "
        f"{stats['asns']} ASNs ({stats['asns_named']} named) -> {out}"
    )
    return 0
