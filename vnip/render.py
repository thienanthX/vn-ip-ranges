import csv
import io
import json
from typing import Dict, List, Tuple

HEADER = "vn-ip-ranges: Vietnam IP ranges (APNIC delegated stats). https://github.com/thienanthX/vn-ip-ranges"


def _lines(items) -> str:
    return "".join(f"{x}\n" for x in items)


def plain(nets) -> str:
    return _lines(nets)


def nginx_geo(v4, v6) -> str:
    body = _lines(f"    {n} 1;" for n in [*v4, *v6])
    return (
        f"# {HEADER}\n"
        "# Use in the http {} context, then: if ($vn_ip = 0) { return 403; }\n"
        "geo $vn_ip {\n    default 0;\n" + body + "}\n"
    )


def nginx_rule(v4, v6, verb: str) -> str:
    hint = "add 'deny all;' after this include" if verb == "allow" else "add 'allow all;' after this include if needed"
    return f"# {HEADER}\n# {hint}\n" + _lines(f"{verb} {n};" for n in [*v4, *v6])


def ipset(v4, v6) -> str:
    out = []
    for name, family, nets in (("vn4", "inet", v4), ("vn6", "inet6", v6)):
        maxelem = max(65536, len(nets))
        out.append(f"create {name} hash:net family {family} hashsize 4096 maxelem {maxelem} -exist")
        out.append(f"flush {name}")
        out.extend(f"add {name} {n} -exist" for n in nets)
    return _lines(out)


def _nft_set(name: str, addr_type: str, nets) -> List[str]:
    out = [f"\tset {name} {{", f"\t\ttype {addr_type}", "\t\tflags interval"]
    if nets:
        out.append("\t\telements = {")
        items = [str(n) for n in nets]
        out.extend(f"\t\t\t{x}," for x in items[:-1])
        out.append(f"\t\t\t{items[-1]}")
        out.append("\t\t}")
    out.append("\t}")
    return out


def nftables(v4, v6) -> str:
    out = [
        f"# {HEADER}",
        "# nft -f vn-nftables.nft   then match with: ip saddr @vn4 / ip6 saddr @vn6",
        "table inet vnip",
        "delete table inet vnip",
        "table inet vnip {",
        *_nft_set("vn4", "ipv4_addr", v4),
        *_nft_set("vn6", "ipv6_addr", v6),
        "}",
    ]
    return _lines(out)


def cloudflare(v4, v6) -> str:
    return json.dumps([{"ip": str(n), "comment": "VN"} for n in [*v4, *v6]], indent=1) + "\n"


def aws_waf(nets, version: str) -> str:
    doc = {
        "Name": f"vn-{version.lower()}",
        "Scope": "REGIONAL",
        "IPAddressVersion": version,
        "Description": f"Vietnam {version} ranges from APNIC delegated stats",
        "Addresses": [str(n) for n in nets],
    }
    return json.dumps(doc, indent=1) + "\n"


def windows_firewall(v4, v6) -> str:
    ranges = ",\n".join(f"'{n}'" for n in [*v4, *v6])
    return f"""# {HEADER}
# Run as Administrator. Example: .\\vn-windows-firewall.ps1 -Action Allow -Protocol TCP -LocalPort 3389
# Re-running replaces the rules in group 'vn-ip-ranges'. Remove: Remove-NetFirewallRule -Group vn-ip-ranges
param(
    [Parameter(Mandatory = $true)][ValidateSet('Allow', 'Block')][string]$Action,
    [ValidateSet('Inbound', 'Outbound')][string]$Direction = 'Inbound',
    [string]$Protocol = 'Any',
    [string]$LocalPort = 'Any'
)
$ErrorActionPreference = 'Stop'
if ($LocalPort -ne 'Any' -and $Protocol -eq 'Any') {{ throw 'Set -Protocol TCP or UDP when using -LocalPort.' }}
$Group = 'vn-ip-ranges'
$Ranges = @(
{ranges}
)
Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue | Remove-NetFirewallRule
$Size = 1000
for ($i = 0; $i -lt $Ranges.Count; $i += $Size) {{
    $Chunk = $Ranges[$i..([Math]::Min($i + $Size, $Ranges.Count) - 1)]
    $Rule = @{{
        DisplayName   = "VN IP ranges $Action $([int]($i / $Size) + 1)"
        Group         = $Group
        Direction     = $Direction
        Action        = $Action
        Protocol      = $Protocol
        RemoteAddress = $Chunk
    }}
    if ($LocalPort -ne 'Any') {{ $Rule.LocalPort = $LocalPort }}
    New-NetFirewallRule @Rule | Out-Null
}}
Write-Host "Added $($Ranges.Count) ranges to group $Group ($Action, $Direction)."
"""


def asn_csv(asns: List[Tuple[int, str]], names: Dict[int, str]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["asn", "org", "date"])
    for asn, date in asns:
        org = names.get(asn, "")
        if org[:1] in ("=", "+", "-", "@"):
            org = "'" + org
        writer.writerow([asn, org, date])
    return buf.getvalue()
