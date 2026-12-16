# Netro

[简体中文](README.md) | **English**

Netro is a modern, clean, cross-platform proxy client for Windows, Linux and macOS.

- **Lightweight**: built with Go and [Wails v3](https://v3.wails.io). It uses the system WebView and does not bundle Chromium; the interface is plain HTML/CSS/JS embedded in a single executable.
- **Portable**: everything is stored in the `data/` folder next to the program. Copy the folder to move the whole installation.
- **Seven interface languages**: 简体中文, English, 日本語, 한국어, Русский, Français, Deutsch.

![Netro overview page](docs/images/screenshot-en.png)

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

### WebRTC and your real IP

- **System proxy mode does not stop WebRTC leaks**: the system proxy covers TCP only, so UDP (WebRTC's STUN requests included) goes straight out of the network adapter. Use TUN mode when this matters.
- **TUN mode** routes every UDP packet by its own destination, so a socket that first talks to a direct destination cannot carry later packets for proxied hosts around the proxy. UDP that should be proxied through an upstream without UDP (HTTP proxies, node chains) is refused or dropped, never sent directly. With "Proxy IPv6" off, IPv6 is captured and refused (DNS excepted) on all three systems, whether or not strict routing is on. On Windows, strict routing (on by default) also uses the Windows Filtering Platform to stop other programs from reaching public addresses around the virtual adapter: browsers bind WebRTC sockets to the physical adapter's address, and Windows sends such packets straight out of that adapter. Netro and its Xray core are exempt; the local network, loopback, multicast / broadcast and DHCP stay open; only outgoing connections are filtered, so servers on the machine (remote desktop) keep working. The rules exist only while connected and Windows removes them if Netro crashes. Another VPN running at the same time is cut off from the internet too; turn strict routing off to use both. On macOS the same is done with pf, in the `com.apple/netro` anchor that the stock `/etc/pf.conf` already evaluates: programs running as root (Netro, its Xray core, system services) are exempt, everything else is refused new connections to public addresses around the virtual adapter. pf rules outlive the process, so Netro notes them in `data/tunguard.active` and removes them at the next start after a crash; until then only root programs reach the internet (`sudo pfctl -a com.apple/netro -F rules` removes them by hand). Destinations that the rules send direct do see your real IP: under "Bypass mainland China", a STUN server on a Chinese IP is reached directly; use the "Global" rules if that matters.
- **What no proxy can stop**: browsers put the addresses of the machine's own network adapters into WebRTC's connection offer, which the page sends over its own (proxied) signalling channel. A public IPv6 or IPv4 address on the adapter is therefore visible to the other side once a page has camera or microphone access (before that, browsers hide it behind an mDNS name). Limit this in the browser: the Chrome / Edge policy `WebRtcIPHandling` = `disable_non_proxied_udp`, or in Firefox `media.peerconnection.ice.default_address_only` = `true` (`media.peerconnection.enabled` = `false` turns WebRTC off).

## Build from source

Go 1.27+ and the Wails v3 CLI are all that is needed:

```sh
go install github.com/wailsapp/wails/v3/cmd/wails3@latest
wails3 dev      # development
wails3 build    # production build, written to bin/
```

The detailed guide (rule syntax, Xray servers, the data folder) is in the [Chinese README](README.md), and the documentation in [docs/](docs/) is in Chinese as well.

## Changelog

### v0.1.11

- Fixes TUN mode in 0.1.10: when the upstream proxy is a program on this machine (let out directly by the rules), DNS queries went round in a loop, so no name resolved and no site opened.

### v0.1.10

Fixes for stalled and dropped connections:

- After switching Wi-Fi, plugging a cable or getting a new address, old connections are closed at once and made again through the new network, instead of hanging for minutes.
- An Xray core that keeps crashing, or whose port was taken, makes the app reconnect; if that fails it disconnects and restores the system proxy / TUN, instead of showing "connected" with nothing working.
- Xray now ends idle connections after an hour (was 5 minutes), and no longer cuts a download 5 seconds after the client finished sending.
- TUN DNS: identical queries are merged; while the proxy is briefly unreachable recent cached answers are used, otherwise failure is reported at once; large answers retried over TCP now resolve.
- UDP: a way out that is slow to open no longer holds up the whole flow, and one that cannot send is replaced.
- Direct connections try every address of a name instead of hanging on one that is down.
- In TUN mode a proxy server that changes its IP is followed without reconnecting.
- The system proxy is set again after network changes, and the log says when another program replaced it. Changing the bypass list no longer drops connections.
- Subscription updates: a server whose password or address changed but whose name stayed stays selected, and the session reconnects with its new settings.
- Linux: routing rules left behind by a crash in TUN mode (which could block IPv6) are removed at the next start.

### v0.1.9

- Windows: after the window was closed, double-clicking (or quickly clicking twice) the tray icon could hang the app until it was ended in Task Manager. Fixed.

### v0.1.8

Security fixes:

- Other devices on the LAN or internet can no longer reach this machine's own services (127.0.0.1 and its adapter addresses) through the proxy.
- The size of an origin's response head and the wait for it are bounded, so a malicious server cannot exhaust memory.
- A full Xray config from a subscription or paste keeps only sections such as outbounds, routing and dns; api, metrics, reverse and log file paths are ignored.
- Proxy authentication from the internet is rate limited: a wrong password is answered after 1 second, and a source that keeps failing is blocked for a while.
- The Xray core download address must be https, and no download follows a redirect from https to http.
- Web mode sends a CSP and other security headers; sessions expire after 24 hours unused or 30 days; changing or turning off the login needs the current password.

### v0.1.6

- macOS: in TUN mode with strict routing on, pf rules stop programs not running as root from reaching public addresses around the virtual adapter, so WebRTC cannot reveal the real IP through the physical adapter. The rules are removed on disconnect, and at the next start after a crash (noted in `data/tunguard.active`).

### v0.1.5

- Windows: in TUN mode with strict routing on, Windows Filtering Platform rules stop other programs from reaching public addresses around the virtual adapter, so WebRTC cannot reveal the real IP through the physical adapter. Netro, its Xray core, the local network, loopback and DHCP are unaffected; only outgoing connections are filtered; Windows removes the rules when Netro exits or crashes.
- Note: with strict routing on, another VPN running at the same time is cut off from the internet too; turn strict routing off to use both.

### v0.1.4

- TUN mode routes every UDP packet by its own destination. A socket used to keep the route of its first packet, so WebRTC could reveal the real IP by contacting a direct destination first and a STUN server afterwards.
- With "Proxy IPv6" off, IPv6 is captured and refused (DNS excepted) instead of going around the proxy; apps fall back to IPv4, on all three systems. The setting "Capture IPv6" is now called "Proxy IPv6".
- The description of system proxy mode now says that it covers TCP only and does not stop WebRTC leaks.

## License

TUN mode depends on [sing-tun](https://github.com/SagerNet/sing-tun), which is released under GPL-3.0, so binaries of this project are distributed under GPL-3.0 (or a compatible license).
