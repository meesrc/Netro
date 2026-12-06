# Netro

[简体中文](README.md) | **English**

Netro is a modern, clean, cross-platform proxy client for Windows, Linux and macOS.

- **Lightweight**: built with Go and [Wails v3](https://v3.wails.io). It uses the system WebView and does not bundle Chromium; the interface is plain HTML/CSS/JS embedded in a single executable.
- **Portable**: everything is stored in the `data/` folder next to the program. Copy the folder to move the whole installation.
- **Seven interface languages**: 简体中文, English, 日本語, 한국어, Русский, Français, Deutsch.

## Features

| Feature | Description |
| --- | --- |
| Upstream protocols | SOCKS5 (username/password, UDP ASSOCIATE) and HTTP CONNECT (Basic authentication). VLESS, VMess, Trojan, Shadowsocks, Hysteria 2 and WireGuard run through the official [Xray core](https://github.com/XTLS/Xray-core) |
| Local mixed port | One port accepts both SOCKS5 and HTTP proxy clients, `127.0.0.1:7890` by default |
| Two modes | **System proxy** (set automatically and restored on exit) and **TUN mode** (a virtual network adapter that takes over all traffic) |
| Rules | Ordered rule sets, the first match wins: domain, domain suffix, domain keyword, `geosite`, IP range, `geoip` and per-process rules, each sent to proxy, direct or block. A "bypass mainland China" rule set comes built in, and rule lists can be subscribed to by URL |
| TUN mode | Automatic routing, DNS hijacking with split DNS, TLS SNI / HTTP Host / QUIC sniffing so that domain rules still apply, strict routing, optional IPv6 |
| Servers | Groups, subscriptions (share-link lists, Clash and sing-box configurations), proxy chains, share-link import, latency tests |
| More | Live traffic statistics, logs, tray icon, light and dark themes, a web interface (`netro -web`), and an optional login for the interface |

## Download

Get the archive for your system from the [latest release](https://github.com/meesrc/Netro/releases/latest). Each one already contains the rule data and the Xray core, so nothing else has to be downloaded.

| System | File | Notes |
| --- | --- | --- |
| Windows 10 / 11 | `Netro-windows-x64.zip`, `-x86.zip`, `-arm64.zip` | Extract and run `netro.exe` |
| Linux | `Netro-linux-x64.tar.gz`, `-arm64.tar.gz` | Needs GTK 4.14+ and WebKitGTK 6.0 (Ubuntu 24.04 / Debian 13 or later) |
| macOS 12+ (Intel and Apple silicon) | `Netro-macos-universal.dmg` | Drag Netro to Applications. The app is not notarized by Apple: run `xattr -cr /Applications/Netro.app` before the first start |
| Linux x86 / riscv64 / loong64 / ppc64le | `Netro-linux-*-experimental.tar.gz` | Experimental builds |

Put the program in a folder the current user can write to, because its settings are saved beside it.

TUN mode needs elevated rights: administrator on Windows (the interface can restart itself elevated), and root or `sudo setcap cap_net_admin,cap_net_bind_service+ep ./netro` on Linux, root on macOS.

## Build from source

Go 1.27+ and the Wails v3 CLI are all that is needed:

```sh
go install github.com/wailsapp/wails/v3/cmd/wails3@latest
wails3 dev      # development
wails3 build    # production build, written to bin/
```

The detailed guide (rule syntax, Xray servers, the data folder) is in the [Chinese README](README.md), and the documentation in [docs/](docs/) is in Chinese as well.

## License

TUN mode depends on [sing-tun](https://github.com/SagerNet/sing-tun), which is released under GPL-3.0, so binaries of this project are distributed under GPL-3.0 (or a compatible license).
