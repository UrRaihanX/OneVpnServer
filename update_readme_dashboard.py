"""Regenerate the README.md server dashboard from servers_meta.json."""

from collections import Counter
import json
import re
import sys

MARKER_START = "<!-- AUTO-DASHBOARD:START -->"
MARKER_END = "<!-- AUTO-DASHBOARD:END -->"
MARKER_PATTERN = re.compile(
    re.escape(MARKER_START) + r".*?" + re.escape(MARKER_END),
    re.S,
)


def clean_cell(val, fallback: str = "Unknown") -> str:
    text = re.sub(r"[\x00-\x1f\x7f|`<>\\\[\]]+", "", str(val or "")).strip()
    return text[:60] or fallback


def render_dashboard(metadata: dict) -> str:
    servers = metadata.get("servers", [])
    total = len(servers)
    countries = Counter(clean_cell(s.get("country")) for s in servers)
    protocols = Counter((s.get("protocol") or "unknown").lower() for s in servers)
    udp = protocols.get("udp", 0)
    tcp = protocols.get("tcp", 0)

    flags = {}
    for server in servers:
        country = clean_cell(server.get("country"))
        flag = clean_cell(server.get("flag_emoji"), fallback="")
        if flag:
            flags.setdefault(country, flag)

    def share(value: int) -> str:
        return f"{(value / total * 100):.1f}%" if total else "0.0%"

    lines = [
        "## 📊 Server Dashboard",
        "",
        '<div align="center">',
        "",
        "<table>",
        "  <tr>",
        '    <td align="center" width="25%">',
        "      <sub><b>TOTAL SERVERS</b></sub><br/>",
        f"      <h1>{total}</h1>",
        "      <sub>Available configurations</sub>",
        "    </td>",
        '    <td align="center" width="25%">',
        "      <sub><b>TOTAL COUNTRIES</b></sub><br/>",
        f"      <h1>{len(countries)}</h1>",
        "      <sub>Server locations</sub>",
        "    </td>",
        '    <td align="center" width="25%">',
        "      <sub><b>UDP SERVERS</b></sub><br/>",
        f"      <h1>{udp}</h1>",
        f"      <sub>{share(udp)} of total</sub>",
        "    </td>",
        '    <td align="center" width="25%">',
        "      <sub><b>TCP SERVERS</b></sub><br/>",
        f"      <h1>{tcp}</h1>",
        f"      <sub>{share(tcp)} of total</sub>",
        "    </td>",
        "  </tr>",
        "</table>",
        "",
        "</div>",
        "",
        "## 🌐 Server Distribution by Country",
        "",
        "The table below shows how the current server collection is distributed across countries. The bar represents each country's share relative to the country with the most servers.",
        "",
        "| # | Country | Servers | Distribution |",
        "|:--:|:--|--:|:--|",
    ]

    max_count = max(countries.values(), default=1)
    for index, (country, count) in enumerate(
        sorted(countries.items(), key=lambda item: (-item[1], item[0])), 1
    ):
        filled = max(1, round(count / max_count * 16))
        bar = "▰" * filled + "▱" * (16 - filled)
        flag = flags.get(country, "🌐")
        lines.append(f"| {index} | {flag} {country} | **{count}** | `{bar}` |")

    lines.extend([
        "",
        "## 🔀 Protocol Overview",
        "",
        "| Protocol | Servers | Share |",
        "|:--|--:|--:|",
        f"| 🟣 **TCP** | {tcp} | {share(tcp)} |",
        f"| 🔵 **UDP** | {udp} | {share(udp)} |",
        f"| **Total** | **{total}** | **100%** |",
        "",
        "<sub>Protocol percentages are calculated from the server records in the latest published metadata.</sub>",
    ])

    return "\n".join(lines)


def update_readme(meta_path: str, readme_path: str = "README.md") -> bool:
    with open(meta_path, encoding="utf-8") as f:
        metadata = json.load(f)

    dashboard = render_dashboard(metadata)
    with open(readme_path, encoding="utf-8") as f:
        readme = f.read()

    replacement = f"{MARKER_START}\n\n{dashboard}\n\n{MARKER_END}"
    updated, count = MARKER_PATTERN.subn(lambda _: replacement, readme, count=1)
    if count != 1:
        raise ValueError(f"Dashboard markers not found in {readme_path}")

    if updated == readme:
        return False

    with open(readme_path, "w", encoding="utf-8") as f:
        f.write(updated)
    return True


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args:
        print("Usage: python3 update_readme_dashboard.py <servers_meta.json> [README.md]", file=sys.stderr)
        return 2
    meta_path = args[0]
    readme_path = args[1] if len(args) > 1 else "README.md"
    changed = update_readme(meta_path, readme_path)
    print("README dashboard updated." if changed else "README dashboard is already up to date.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
