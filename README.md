# vn-ip-ranges

IP address ranges allocated to Vietnam, rebuilt every day from APNIC data and published in formats you can drop into a firewall, web server or WAF.

Use it to allow only Vietnamese traffic to an admin panel, or to block it, without paying for a GeoIP database.

## Files

All files live in [`dist/`](dist). Raw URL pattern:

```
https://raw.githubusercontent.com/thienanthX/vn-ip-ranges/main/dist/<file>
```

| File | Contents |
|---|---|
| `vn-ipv4.txt` | IPv4 CIDRs, one per line |
| `vn-ipv6.txt` | IPv6 CIDRs, one per line |
| `vn-all.txt` | IPv4 then IPv6 |
| `vn-nginx-geo.conf` | nginx `geo $vn_ip` block (1 = Vietnam) |
| `vn-nginx-allow.conf` | nginx `allow` lines |
| `vn-nginx-deny.conf` | nginx `deny` lines |
| `vn-ipset.txt` | `ipset restore` input, sets `vn4` and `vn6` |
| `vn-nftables.nft` | nftables table `inet vnip` with sets `vn4` and `vn6` |
| `vn-cloudflare-list.json` | Items for a Cloudflare IP list |
| `vn-aws-waf-ipv4.json`, `vn-aws-waf-ipv6.json` | AWS WAFv2 IP set definitions |
| `vn-windows-firewall.ps1` | PowerShell script that creates Windows Firewall rules |
| `vn-asn.csv` | Vietnamese ASNs: `asn,org,date` |
| `stats.json` | Counts, source date, build time and SHA-256 of every file |

Adjacent ranges are merged, so the lists are as short as the data allows.

## Usage

### nginx: allow only Vietnam

```nginx
http {
    include /etc/nginx/vn-nginx-geo.conf;

    server {
        location /admin/ {
            if ($vn_ip = 0) { return 403; }
        }
    }
}
```

Or, inside a `location`:

```nginx
include /etc/nginx/vn-nginx-allow.conf;
deny all;
```

### ipset + iptables

```sh
ipset restore < vn-ipset.txt
iptables  -A INPUT -p tcp --dport 22 -m set ! --match-set vn4 src -j DROP
ip6tables -A INPUT -p tcp --dport 22 -m set ! --match-set vn6 src -j DROP
```

Re-running `ipset restore` refreshes the sets in place, so the iptables rules stay untouched.

### nftables

```sh
nft -f vn-nftables.nft
nft add chain inet vnip input '{ type filter hook input priority 0; }'
nft add rule inet vnip input tcp dport 22 ip saddr != @vn4 drop
nft add rule inet vnip input tcp dport 22 ip6 saddr != @vn6 drop
```

Loading the file again replaces the whole `inet vnip` table, including any chains you added to it. Keep your own rules in a separate table if you reload daily.

### Cloudflare

Create an IP list in the dashboard (Manage Account → Configurations → Lists), then replace its items:

```sh
curl -X PUT "https://api.cloudflare.com/client/v4/accounts/$ACCOUNT_ID/rules/lists/$LIST_ID/items" \
  -H "Authorization: Bearer $CF_API_TOKEN" -H "Content-Type: application/json" \
  --data @vn-cloudflare-list.json
```

Use it in a WAF custom rule: `ip.src in $vn_ips`. Check your plan's list item limit against `stats.json`.

### AWS WAF

```sh
aws wafv2 create-ip-set --cli-input-json file://vn-aws-waf-ipv4.json
```

Set `Scope` to `CLOUDFRONT` (and region `us-east-1`) for CloudFront. To refresh an existing set, pass the addresses to `aws wafv2 update-ip-set` with its `--id` and `--lock-token`. An IP set holds at most 10,000 addresses.

### Windows Firewall

Run PowerShell as Administrator:

```powershell
.\vn-windows-firewall.ps1 -Action Allow -Protocol TCP -LocalPort 3389
```

The script splits the ranges into rules of 1,000 ranges each in the group `vn-ip-ranges` and replaces that group on each run. Allow rules do not block anything by themselves: disable or narrow the default rule for the port. Remove everything with `Remove-NetFirewallRule -Group vn-ip-ranges`.

### Plain lists

```sh
curl -fsSL https://raw.githubusercontent.com/thienanthX/vn-ip-ranges/main/dist/vn-ipv4.txt -o vn-ipv4.txt
```

Compare the file with the `sha256` value in `stats.json` before you load it.

## Build it yourself

Python 3.9 or newer, standard library only.

```sh
python -m vnip build --out dist                         # download from APNIC and verify MD5
python -m vnip build --out dist --source delegated.txt  # offline, from a local file
python -m vnip build --out dist --no-asn-names          # skip ASN name lookup
```

Run the tests with `python -m pytest`.

A GitHub Actions workflow (`.github/workflows/update.yml`) rebuilds `dist/` every day at 03:17 UTC and commits only when the ranges or ASNs change.

## Data source and licence

- Ranges and ASNs: [APNIC delegated statistics](https://ftp.apnic.net/stats/apnic/), file `delegated-apnic-extended-latest`, rows with country `VN` and status `allocated` or `assigned`. The build checks the MD5 file APNIC publishes next to it. APNIC data is used under APNIC's terms; credit APNIC as the source when you redistribute it.
- ASN organisation names: [CIDR Report AS names list](https://bgp.potaroo.net/cidr/autnums.html). If it is unreachable, the previous names are kept.
- Code: MIT, see [LICENSE](LICENSE).

## Limits

- **Allocation country is not geolocation.** APNIC records where a block was registered, not where its users are. A Vietnamese company can announce its block abroad, and foreign networks serve users in Vietnam.
- **CDNs, anycast and cloud providers** use global address space. Visitors behind them, and traffic to sites hosted on them, will not match these lists.
- **Mobile carriers and VPNs** can route Vietnamese users through foreign addresses.
- Data is as fresh as APNIC's daily file. Changes made during the day appear in the next build.

Treat these lists as a coarse filter. Do not rely on them alone for security.

## Dải IP Việt Nam, cập nhật hằng ngày

Danh sách dải IP cấp cho Việt Nam, lấy từ dữ liệu APNIC và tự cập nhật mỗi ngày. Các file trong `dist/` dùng được ngay cho nginx, ipset/iptables, nftables, Cloudflare, AWS WAF và Windows Firewall, ví dụ để chỉ cho IP Việt Nam vào trang quản trị.

Lưu ý: APNIC ghi nơi đăng ký dải IP, không phải vị trí người dùng. Người dùng qua CDN, VPN hoặc mạng di động có thể mang IP nước ngoài, nên chỉ dùng danh sách này như một lớp lọc thô.

---

Maintained by thienanthX — need a VPS in Vietnam? https://thuevps.com · https://bizmac.com
