<!--
One Vpn Server dashboard
Statistics below are generated from the latest data-branch servers_meta.json snapshot.
Update these values whenever the data pipeline publishes a new snapshot.
-->

<div align="center">

# 🛡️ One Vpn Server

### Free OpenVPN Server Database

A simple, community-driven collection of OpenVPN server configurations from multiple public sources.

[![Data Branch](https://img.shields.io/badge/data-live-16a34a?style=for-the-badge)](https://github.com/UrRaihanX/OneVpnServer/tree/data)
[![OpenVPN](https://img.shields.io/badge/protocol-OpenVPN-7c3aed?style=for-the-badge)](https://openvpn.net/)
[![GitHub](https://img.shields.io/badge/source-GitHub-111827?style=for-the-badge&logo=github)](https://github.com/UrRaihanX/OneVpnServer)

</div>

---

<!-- AUTO-DASHBOARD:START -->

## 📊 Server Dashboard

<div align="center">

<table>
  <tr>
    <td align="center" width="25%">
      <sub><b>TOTAL SERVERS</b></sub><br/>
      <h1>583</h1>
      <sub>Available configurations</sub>
    </td>
    <td align="center" width="25%">
      <sub><b>TOTAL COUNTRIES</b></sub><br/>
      <h1>16</h1>
      <sub>Server locations</sub>
    </td>
    <td align="center" width="25%">
      <sub><b>UDP SERVERS</b></sub><br/>
      <h1>82</h1>
      <sub>14.1% of total</sub>
    </td>
    <td align="center" width="25%">
      <sub><b>TCP SERVERS</b></sub><br/>
      <h1>501</h1>
      <sub>85.9% of total</sub>
    </td>
  </tr>
</table>

</div>

## 🌐 Server Distribution by Country

The table below shows how the current server collection is distributed across countries. The bar represents each country's share relative to the country with the most servers.

| # | Country | Servers | Distribution |
|:--:|:--|--:|:--|
| 1 | 🇰🇷 South Korea | **263** | `▰▰▰▰▰▰▰▰▰▰▰▰▰▰▰▰` |
| 2 | 🇯🇵 Japan | **216** | `▰▰▰▰▰▰▰▰▰▰▰▰▰▱▱▱` |
| 3 | 🇫🇷 France | **29** | `▰▰▱▱▱▱▱▱▱▱▱▱▱▱▱▱` |
| 4 | 🇹🇭 Thailand | **16** | `▰▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱` |
| 5 | 🇺🇸 United States | **15** | `▰▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱` |
| 6 | 🇨🇦 Canada | **12** | `▰▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱` |
| 7 | 🇬🇧 United Kingdom | **8** | `▰▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱` |
| 8 | 🇩🇪 Germany | **6** | `▰▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱` |
| 9 | 🇳🇱 The Netherlands | **6** | `▰▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱` |
| 10 | 🇻🇳 Vietnam | **5** | `▰▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱` |
| 11 | 🇮🇩 Indonesia | **2** | `▰▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱` |
| 12 | 🇦🇿 Azerbaijan | **1** | `▰▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱` |
| 13 | 🇧🇩 Bangladesh | **1** | `▰▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱` |
| 14 | 🇬🇷 Greece | **1** | `▰▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱` |
| 15 | 🇱🇻 Latvia | **1** | `▰▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱` |
| 16 | 🇲🇲 Myanmar | **1** | `▰▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱` |

## 🔀 Protocol Overview

| Protocol | Servers | Share |
|:--|--:|--:|
| 🟣 **TCP** | 501 | 85.9% |
| 🔵 **UDP** | 82 | 14.1% |
| **Total** | **583** | **100%** |

<sub>Protocol percentages are calculated from the server records in the latest published metadata.</sub>

<!-- AUTO-DASHBOARD:END -->

---

## 🛡️ DNS Protection

Every published `.ovpn` profile uses Cloudflare DNS (`1.1.1.2`, `1.0.0.2`), which blocks malware and phishing domains and caches answers. It does not block ads or trackers. Provider DNS options are stripped, and `pull-filter ignore "dhcp-option DNS"` stops a server from pushing its own resolver.

- Change resolvers: set `FILTERING_DNS_SERVERS="ip1,ip2"` (IPv4) in the workflow.
- Verify: connect, then look up a malware test domain from Cloudflare's docs with `nslookup`, then compare with plain `1.1.1.1`. The filtered resolver returns no real address for it.
- Limit: filtering is done by the resolver, not by this repo. A client that ignores `dhcp-option` or a custom DNS app setting can bypass it.

---

<div align="center">
  <sub>Made for the open-source community · <a href="https://github.com/UrRaihanX/OneVpnServer">One Vpn Server</a></sub>
</div>
