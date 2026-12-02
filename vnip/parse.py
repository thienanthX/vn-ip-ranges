import ipaddress
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

KEEP_STATUS = {"allocated", "assigned"}


@dataclass
class Delegations:
    ipv4: List[ipaddress.IPv4Network] = field(default_factory=list)
    ipv6: List[ipaddress.IPv6Network] = field(default_factory=list)
    asns: List[Tuple[int, str]] = field(default_factory=list)
    source_date: Optional[str] = None
    skipped: int = 0


def _iso(yyyymmdd: str) -> str:
    if len(yyyymmdd) == 8 and yyyymmdd.isdigit():
        return f"{yyyymmdd[:4]}-{yyyymmdd[4:6]}-{yyyymmdd[6:]}"
    return ""


def parse_delegated(text: str, cc: str = "VN") -> Delegations:
    result = Delegations()
    v4, v6, asns = [], [], {}
    seen_header = False

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("|")
        if not seen_header and parts[0].replace(".", "").isdigit():
            seen_header = True
            if len(parts) > 2:
                result.source_date = _iso(parts[2]) or None
            continue
        if len(parts) >= 6 and parts[5] == "summary":
            continue
        if len(parts) < 7:
            result.skipped += 1
            continue
        _, country, kind, start, value, date, status = parts[:7]
        try:
            count = int(value)
            if kind == "ipv4":
                first = ipaddress.IPv4Address(start)
                last = first + count - 1
            elif kind == "ipv6":
                net6 = ipaddress.IPv6Network(f"{start}/{count}")
            elif kind == "asn":
                asn = int(start)
            else:
                raise ValueError(kind)
        except ValueError:
            result.skipped += 1
            continue
        if country.upper() != cc or status not in KEEP_STATUS:
            continue
        if kind == "ipv4":
            v4.extend(ipaddress.summarize_address_range(first, last))
        elif kind == "ipv6":
            v6.append(net6)
        else:
            for n in range(asn, asn + count):
                asns.setdefault(n, _iso(date))

    if not seen_header:
        raise ValueError("not an RIR delegated stats file (no header line)")
    result.ipv4 = list(ipaddress.collapse_addresses(v4))
    result.ipv6 = list(ipaddress.collapse_addresses(v6))
    result.asns = sorted(asns.items())
    return result
