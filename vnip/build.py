import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional

from . import render
from .parse import parse_delegated


def build(out_dir, source: bytes, asn_names: Optional[Dict[int, str]] = None,
          generated_at: Optional[str] = None, cc: str = "VN") -> dict:
    data = parse_delegated(source.decode("utf-8", errors="replace"), cc=cc)
    if not data.ipv4:
        raise ValueError(f"no {cc} IPv4 ranges found; refusing to write empty lists")
    v4, v6, names = data.ipv4, data.ipv6, asn_names or {}

    files = {
        "vn-ipv4.txt": render.plain(v4),
        "vn-ipv6.txt": render.plain(v6),
        "vn-all.txt": render.plain([*v4, *v6]),
        "vn-nginx-geo.conf": render.nginx_geo(v4, v6),
        "vn-nginx-allow.conf": render.nginx_rule(v4, v6, "allow"),
        "vn-nginx-deny.conf": render.nginx_rule(v4, v6, "deny"),
        "vn-ipset.txt": render.ipset(v4, v6),
        "vn-nftables.nft": render.nftables(v4, v6),
        "vn-cloudflare-list.json": render.cloudflare(v4, v6),
        "vn-aws-waf-ipv4.json": render.aws_waf(v4, "IPV4"),
        "vn-aws-waf-ipv6.json": render.aws_waf(v6, "IPV6"),
        "vn-windows-firewall.ps1": render.windows_firewall(v4, v6),
        "vn-asn.csv": render.asn_csv(data.asns, names),
    }

    stats = {
        "country": cc,
        "source": "APNIC delegated-apnic-extended-latest",
        "source_date": data.source_date,
        "generated_at": generated_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ipv4_cidrs": len(v4),
        "ipv4_addresses": sum(n.num_addresses for n in v4),
        "ipv6_cidrs": len(v6),
        "ipv6_slash48s": sum(n.num_addresses >> 80 for n in v6),
        "asns": len(data.asns),
        "asns_named": sum(1 for asn, _ in data.asns if names.get(asn)),
        "skipped_rows": data.skipped,
        "sha256": {},
    }

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        blob = text.encode("utf-8")
        (out / name).write_bytes(blob)
        stats["sha256"][name] = hashlib.sha256(blob).hexdigest()
    (out / "stats.json").write_bytes((json.dumps(stats, indent=2) + "\n").encode("utf-8"))
    return stats
