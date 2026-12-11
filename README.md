# 🛡️ HelUfw 1.0

A friendly, powerful graphical manager for **UFW** — built for Helwan Linux (English + Arabic/RTL).

```
helufw            # start (asks for your password ONCE per session)
helufw --demo     # try everything with a fake firewall, no root needed
```

## What's new in 1.0 (vs 0.1)
| Area | Before | Now |
|---|---|---|
| Security | Commands were built as shell strings → port/comment input could inject commands | No shell at all. A root helper accepts only validated, structured requests |
| Password prompts | A prompt on **every** click | **One** prompt per session |
| Rules list | Parser never matched `[ 1]` lines, so the list was empty | Real table with search, filters, colors, IPv4/IPv6 twins deleted together |
| Rules | Port + allow/deny only | allow / deny / reject / limit, IP/CIDR, interface, direction, protocol, ranges, app profiles, position, logging, 20+ presets, live command preview |
| Insight | – | Security score + one-click fixes, open-ports view with firewall verdict, live log viewer with "block this source" |
| Safety | Plain Yes/No | SSH lock-out warning, typed `RESET` confirmation, activity console showing every command |
| Backup | – | Export / import rules (merge or replace) |
| UI | Basic | Sidebar app, light/dark themes, English/Arabic with RTL |

## Layout
- `helufw_core.py` – validation, rule builder, parsers, security audit, root helper (no Qt)
- `helufw_ui.py` – PyQt5 interface
- `helufw_i18n.py` – translations
- `tests/` – `python3 tests/test_core.py` (+ `test_ui_smoke.py`, runs UI logic against a fake Qt)

Dependencies: `python python-pyqt5 ufw polkit iproute2`
