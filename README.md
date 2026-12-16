# Netro

**简体中文** | [English](README.en.md)

现代、清爽的跨平台代理客户端（Windows / Linux / macOS）。

- **只需要 Go**：后端 Go，界面是原生 HTML/CSS/JS（约 85 KB，直接嵌入二进制）。
- **轻**：基于 [Wails v3](https://v3.wails.io)，使用系统 WebView，不捆绑 Chromium；单个可执行文件约 14 MB。
- **便携**：所有数据保存在程序旁边的 `data/` 目录，拷走整个文件夹即可迁移。

![Netro 概览页](docs/images/screenshot.png)

## 功能

| 功能 | 说明 |
| --- | --- |
| 上游协议 | SOCKS5（支持用户名/密码、UDP ASSOCIATE）、HTTP CONNECT（支持 Basic 认证）；VLESS、VMess、Trojan、Shadowsocks 等通过按需下载的官方 Xray 内核使用（见下文「Xray 服务器」） |
| 本地混合端口 | 同一端口同时接受 SOCKS5 和 HTTP 代理客户端，默认 `127.0.0.1:7890` |
| 两种模式 | **系统代理**（自动设置并在退出时还原）/ **TUN模式**（虚拟网卡接管全部流量）。本地端口始终开着，也可以手动填到应用里 |
| 规则 | 自带 **绕过中国大陆**（国内域名、中国大陆 IP 与局域网直连，其余走代理），它是一条普通规则，可以编辑、改名、删除；**全局** 是内置的，不能改。可新增、编辑、删除自定义规则。两种模式共用选中的规则 |
| TUN 模式 | 自动路由、DNS 劫持与分流（国内等直连域名用系统 DNS 解析，也可在设置里指定，其余经代理走 DNS-over-TCP，避免泄露与污染）、TLS SNI / HTTP Host / QUIC 嗅探（应用自带 DoH 或直接连 IP 时域名规则照样生效）、严格路由、可选 IPv6 |
| 其他 | 多服务器管理、链接导入（`socks5://user:pass@host:port#名称`，以及 `vless://`、`vmess://`、`trojan://`、`ss://`）、延迟测试、实时流量统计、日志、托盘、浅色/深色主题、七种界面语言（简体中文、English、日本語、한국어、Русский、Français、Deutsch）、网页端（`netro -web`）、界面账号密码登录 |

## 快速开始

需要：Go 1.27+ 和 Wails v3 CLI（它本身也是一个 Go 程序）。

```sh
go install github.com/wailsapp/wails/v3/cmd/wails3@latest
wails3 doctor        # 检查本机依赖

wails3 dev           # 开发模式：Go 文件变化自动重建；前端文件改完按 Ctrl+R 刷新即可
wails3 build         # 生产构建，输出到 bin/
wails3 package       # 生成安装包
```

没有可用的代理服务器时，可以用自带的开发用上游代理联调：

```sh
go run ./cmd/devproxy -listen 127.0.0.1:18080
# 然后在 Netro 里添加服务器 socks5://127.0.0.1:18080
```

## 规则

每个规则集是一个有序列表，自上而下第一条匹配的生效，都不匹配时按「其余流量」处理。每行一条：`类型,值,动作`。

| 类型 | 值 | 示例 |
| --- | --- | --- |
| `domain` | 完整域名 | `domain,www.example.com,direct` |
| `domain-suffix` | 域名及其所有子域名 | `domain-suffix,example.com,proxy` |
| `domain-keyword` | 域名包含的关键字 | `domain-keyword,ads,block` |
| `geosite` | 内置域名库的一个分类，见下方列表 | `geosite,cn,direct`、`geosite,category-ads-all,block` |
| `ip-cidr` | IP 或网段 | `ip-cidr,10.0.0.0/8,direct` |
| `geoip` | 内置地址库：`cn`（中国大陆）、`private`（局域网） | `geoip,cn,direct` |
| `process` | 发起连接的程序的文件名（不分大小写） | `process,chrome.exe,proxy` |
| `process-path` | 发起连接的程序的完整路径（不分大小写，正反斜杠均可） | `process-path,C:\Games\Foo\foo.exe,direct` |

动作：`proxy`（代理）、`direct`（直连）、`block`（拦截）。

### 按进程分流

`process` 和 `process-path` 规则按「是哪个程序发起的连接」来决定走向，两种模式下都生效，和其他规则一样自上而下、先匹配的生效。例如让某个游戏直连、其余照旧：把 `process,game.exe,direct` 放在最前面。

不想手写时，新增规则时把「来源」选成「根据进程」：选一个目录（或直接填路径），程序会找出里面（含子目录）的所有程序，按文件名或完整路径生成规则追加到列表里，检查后再保存。Windows 上找的是 `.exe`，Linux / macOS 上找的是带可执行权限的文件（脚本和动态库除外）。

几点注意：

- 只认得本机程序。打开了「允许局域网」后，别的设备连进来的流量匹配不到进程规则，会落到后面的规则。
- 查不到的程序（已经退出、属于别的用户而本程序没有权限查看）同样落到后面的规则。Linux 上非 root 运行时只能认出当前用户的程序。
- 脚本发起的连接属于解释器（`python.exe`、`node` 等），不是脚本文件。
- TUN模式下，进程规则只决定连接怎么走；域名用哪个 DNS 解析仍由域名规则决定，因为 DNS 查询是系统的解析服务发出的，不是应用本身。
- 路径里带逗号的程序写不成规则（逗号是字段分隔符），用文件名规则代替。

### geosite 分类

内置的 geosite 分类（编辑规则时也能在对话框里展开查看）：

`cn`、`geolocation-!cn`、`tld-cn`、`private`、`category-ads-all`、`category-ai-!cn`、`category-games`、`category-scholar-!cn`、`category-dev`、`google`、`youtube`、`github`、`telegram`、`twitter`、`facebook`、`instagram`、`whatsapp`、`netflix`、`disney`、`spotify`、`twitch`、`tiktok`、`discord`、`reddit`、`wikimedia`、`openai`、`anthropic`、`apple`、`icloud`、`microsoft`、`onedrive`、`amazon`、`cloudflare`、`steam`、`epicgames`、`paypal`、`speedtest`、`bilibili`

### 规则订阅

新增规则时把「来源」选成「订阅获取」，填一个规则列表的网址即可。保存时立即下载，之后每天自动更新一次，也可以在规则页点「立即更新」。更新后的规则直接生效，不会断开连接。

能识别的列表格式：

- 本程序的 `类型,值,动作`
- Clash / Surge / Quantumult 的规则列表（`DOMAIN-SUFFIX,example.com`、`PROCESS-NAME,app.exe` 等，包括 YAML 的 `payload:` 写法、`+.example.com` 和纯 CIDR）
- 纯域名或 IP 列表、v2ray 风格的 `full:` / `domain:` / `keyword:`
- dnsmasq（`server=/example.com/…`）、hosts 文件、简单的 adblock 规则（`||example.com^`）

列表里写了 `DIRECT` / `REJECT` 的条目按直连 / 拦截处理；没写动作、或写的是别的客户端里的策略组名字的条目，统一按你在「列表中未写动作的条目」里选的动作处理。正则、User-Agent 等无法表达的条目会被跳过，数量记在日志里。

下载的内容保存在 `data/rules/` 下。

自带的「绕过中国大陆」（删除后可以自己新建一条规则，依次写 `geosite,cn,direct`、`geoip,private,direct`、`geoip,cn,direct`，默认动作选代理）先按域名库判断，命中就直连且不再解析域名；没命中再按 IP 判断。中国大陆 IP 段来自 APNIC 官方分配表，域名库来自 [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community)，程序里内嵌了一份，不联网也能用。

### 更新规则数据

「设置 → 规则数据」里点「立即更新」，程序会从上面两个来源下载最新数据并转换，保存到 `data/geo/`；正在使用的规则直接切换到新数据，不会重连。打开「自动更新」后，数据超过一周时会在后台更新；默认关闭，关闭时程序不会自己发起下载。更新失败时继续使用原有数据。

官方地址连不上时会自动改用内置的镜像：IP 段数据依次尝试 ftp.apnic.net、ftp.ripe.net、ftp.lacnic.net，域名分类数据依次尝试 GitHub、cdn.jsdelivr.net、fastly.jsdelivr.net（jsDelivr 上的副本可能比官方晚几个小时）。也可以在同一栏里填自己的地址（公司内网的副本、别的镜像站）；填了之后只用你填的地址，失败时不会悄悄换成别的来源。地址指向的必须是原始文件：APNIC 的 `delegated-apnic-latest` 和 domain-list-community 的 `dlc.dat`。

内置的 geosite 分类清单不随更新变化（仍是上面这些）；要用别的分类，请用规则订阅。开发时刷新内嵌的那一份：`go run ./cmd/geogen` 后重新构建。

## Xray 服务器

添加服务器时「类型」选 **Xray**，默认是手动填写的表单：协议（VLESS / VMess / Trojan / Shadowsocks / Hysteria 2 / WireGuard）、地址、端口、用户 ID、密码或密钥，以及传输方式（TCP（可伪装成 HTTP）、WebSocket、gRPC、HTTPUpgrade、XHTTP、mKCP）和安全层（无 / TLS / REALITY）的相关选项：SNI、指纹、ALPN、证书指纹、流控、VMess 加密方式、gRPC / XHTTP 模式等。只显示与当前选择有关的项。

勾选左下角的「粘贴链接」后，表单换成一个文本框（已填的内容会变成链接显示在里面），可以填下面任意一种；取消勾选时，表单装得下的链接会回填到表单里，装不下的（含表单没有的选项，或是 JSON）只能以文本形式编辑：

- 分享链接：`vless://`、`vmess://`、`trojan://`、`ss://`、`hysteria2://`（`hy2://`）、`wireguard://`（`wg://`）。传输方式支持 TCP、WebSocket、gRPC、HTTPUpgrade、XHTTP、mKCP；安全层支持 TLS 和 REALITY；
- 官方内核本身没有的东西用不了，遇到时会说明原因：HTTP/2（`h2`）和 QUIC 传输（内核已移除，由 XHTTP 取代）、TUIC、带插件的 `ss://`、mKCP 的 seed 与伪装头（内核已改到 `finalmask`，需写成 JSON）、Hysteria 2 的端口跳跃链接。「跳过证书验证」（`allowInsecure` / `insecure=1`）也已被新版内核取消：请改填证书的 SHA-256 指纹（表单里的「证书 SHA-256 指纹」，链接参数 `pcs` / `pinSHA256`）；
- Xray JSON：单个出站（outbound）对象，或带 `"outbounds"` 的完整配置。完整配置里只使用 `outbounds`、`routing`、`dns`、`fakedns`、`policy`、`observatory`、`burstObservatory`、`transport` 和 `log` 的日志级别；`inbounds`（入口始终是 Netro 自己）、`api`、`metrics`、`reverse`、`stats` 和日志文件路径会被忽略，因为这些配置可能来自订阅，不能让它在本机开端口或写文件。

**跳过证书验证**：Xray 服务器用 TLS 时，表单里可以勾选「跳过证书验证」（链接里的 `allowInsecure=1` 会自动勾上），用于自签证书的服务器。现在的 Xray 内核已经不接受“不验证”这个选项，所以由 Netro 代办：每次连接前先向服务器要来它当时的证书，把证书的 SHA-256 交给内核，内核只认这一张。安全性和“不验证”一样——连接的那一刻，中间人可以冒充服务器。Hysteria 2 不支持这个选项（请填证书指纹）。

**节点链**：添加服务器时「类型」选 **节点链**，从已添加的服务器里依次选出节点（SOCKS5、HTTP、Xray 类型可以混用）。连接后本机连节点 1，节点 1 连节点 2，依次类推，由最后一个节点访问目标。每个节点后面有检测、上移、下移和删除按钮：节点 1 的检测是本机到节点 1 的延迟；后面节点的检测是“经过前面的节点再到它”比“只经过前面的节点”多出来的延迟（两次测量相减，是估算值）。限制：节点链只转发 TCP（TUN 模式下 UDP 会被拒绝）；通过 UDP 连接服务器的 Xray 协议（Hysteria 2、WireGuard、mKCP）只能放在第 1 个节点；节点链里不能再放节点链。

**分组**：添加或编辑服务器时，名称右边可以填「分组」（可从已有分组里选）。不填就归入 `Default` 分组（以前没有分组的服务器也在里面）。服务器页按分组显示，`Default` 排在最前。每个分组是一张卡片，点标题折叠或展开（折叠状态只保持到关闭窗口）。分组标题上有重命名和删除按钮；删除分组会连同其中的服务器一起删除（需再点一次确认）。订阅本身就是一个分组，订阅弹窗里填的是分组名；手动添加的服务器填同样的分组名会显示在该订阅下面，更新订阅时不受影响。

**订阅**：服务器页点「订阅」，填服务商给的订阅地址（内容可以是分享链接列表——直接列出或整体 base64，常称 V2Ray / base64 格式——也可以是 Clash 配置（YAML）或 sing-box 配置（JSON）；只读取其中的服务器，分组、规则、DNS 等不导入，Xray 内核不支持的协议如 TUIC、SSR 会跳过），其中的服务器会作为一组显示在页面上。点组标题上的更新按钮重新下载：仍在列表里的服务器保持不变（包括正在使用的那个），不在的被移除，新的加入；不会自动更新。删除订阅会同时删除它的服务器。

这类服务器由官方 [Xray 内核](https://github.com/XTLS/Xray-core) 运行：连接时 Netro 启动内核，让它在本机开一个只供自己使用的 SOCKS5 端口，再把流量交给它；规则、系统代理、TUN模式、流量统计都和其他类型的服务器一样。

发布的压缩包里已经带了内核（`data/xray/`）；自己构建的程序没有，需要先到「设置 → Xray 内核」点「获取」，下载到 `data/xray/`，完成后显示内核版本。之后点「更新」换成新版本（已是最新时不会重复下载）。下载会核对官方发布的校验值。

- 「内核更新地址」留空：获取 <https://github.com/XTLS/Xray-core> 的最新版本。
- 想固定在某个版本：填它的发布页地址，例如 `https://github.com/XTLS/Xray-core/releases/tag/v25.1.1`，再点「更新」。也可以填镜像站上同样结构的地址，或直接填发布包 `.zip` 的地址。

没有连接时下载是直连 GitHub 的；直连不通的话，先用一个 SOCKS5 / HTTP 服务器连上再获取，下载就会走代理。

## 数据目录

程序所在目录下的 `data/`：

| 路径 | 内容 |
| --- | --- |
| `data/config.json` | 服务器列表与设置（含代理密码，明文） |
| `data/sysproxy.active` | 系统代理生效期间的标记，用于崩溃后恢复 |
| `data/rules/` | 规则订阅下载下来的列表 |
| `data/geo/` | 正在使用的 geoip / geosite 数据：首次启动时写入随程序附带的那份，在线更新后换成新下载的。删掉会在下次启动时重新写入 |
| `data/tunguard.active` | 只在 macOS 的 TUN 模式（开启严格路由）连接期间存在：记着加载的 pf 规则，异常退出后下次启动据此清除 |
| `data/sysproxy.active` | 只在系统代理模式连接期间存在：记着连接前的系统代理设置，断开时据此还原；程序异常退出后下次启动也靠它还原 |
| `data/xray/` | 下载的 Xray 内核（`xray` / `xray.exe`）和记录其版本与来源的 `installed.json`。只有用到 Xray 类型的服务器时才有；删掉后需要重新获取 |
| `data/config.json.bad-*` | 配置文件损坏时被保留下来的原文件（平时没有） |
| `data/webview/` | 仅 Windows：系统 WebView2 组件自己的工作目录（界面靠它显示，没有它无法启动，所以去不掉）。里面没有 Netro 的数据，退出程序后可以随时删除，下次启动会重建；已关掉它的各种缓存，通常只有几 MB |

因此程序需要放在**当前用户可写**的目录里。不要放进 `C:\Program Files`、`/usr/bin` 这类只读位置，否则保存设置会失败并给出提示。

## TUN 模式的权限

TUN 需要创建网卡和修改路由表，所有系统都要求特权：

| 系统 | 要求 |
| --- | --- |
| Windows | 管理员。界面里可一键“以管理员身份重启”（UAC）。Wintun 驱动已内嵌，无需另外安装 |
| Linux | root，或授予能力：`sudo setcap cap_net_admin,cap_net_bind_service+ep ./netro` |
| macOS | root：`sudo ./Netro.app/Contents/MacOS/netro` |

上游是 HTTP 代理时无法转发 UDP：TUN 模式下 UDP（QUIC 等）会被拒绝，应用自动回退到 TCP。

## WebRTC 与真实 IP

浏览器的 WebRTC 用 UDP 向 STUN 服务器和通话对端报告自己的地址，网页借此可以拿到你的真实 IP。

- **系统代理模式不防 WebRTC 泄露**：系统代理只对 TCP（HTTP/HTTPS）生效，UDP 直接从本机网卡发出；本地端口也不提供 UDP 转发。需要防泄露时请用 TUN 模式。
- **TUN 模式**：
  - UDP 按每个数据包的目的地址分别走规则：同一个 socket 先发往直连地址、再发往别处时，后面的包仍按自己的目的地走代理、直连或被拦截，不会沿用第一个包的决定。
  - 要走代理而上游不支持 UDP（HTTP 代理、节点链）时，UDP 被拒绝或丢弃，绝不改为直连；此时 WebRTC 只能经 TURN over TCP 通话，或者连不上。
  - 未开启「代理 IPv6」时，IPv6 流量同样进入虚拟网卡并被拒绝（DNS 查询除外，由本程序答复），应用改用 IPv4，不会经本机 IPv6 直接发出。三个系统行为一致，和「严格路由」开关无关。只有系统根本无法给虚拟网卡配置 IPv6、并且所有网卡都没有可路由的 IPv6 地址时，才会不带 IPv6 启动（日志里有提示）。
  - Windows 上开启「严格路由」（默认开启）时，用系统防火墙（WFP）禁止其他程序绕开虚拟网卡访问公网。浏览器的 WebRTC 会把 socket 绑定在物理网卡的地址上，Windows 会让这类包直接从物理网卡发出、不经过 TUN，没有这道防火墙就会泄露真实 IP。Netro 自己和它启动的 Xray 内核不受限制；局域网、回环、组播 / 广播和 DHCP 照常放行；只限制向外发起的连接，本机对外提供的服务（如远程桌面）不受影响。规则随连接建立、断开即删除，Netro 异常退出时也由系统自动删除。副作用：同时运行的其他 VPN 发往公网的流量也会被拦，需要并用时关闭「严格路由」。
  - macOS 上同样随「严格路由」开启，用系统防火墙 pf 实现：规则放在系统自带配置会读取的 `com.apple/netro` 锚点里，不改 `/etc/pf.conf`。以 root 身份运行的程序（Netro 自己、Xray 内核和系统服务）不受限制，其余程序新建的、不经虚拟网卡发往公网的连接被拒绝；局域网和回环照常放行，外部连进本机的 TCP 连接不受影响。pf 规则不会随进程退出消失，所以 Netro 在 `data/tunguard.active` 里记下它们，异常退出后下次启动时自动清除——在那之前本机除 root 程序外都上不了网，可以重新打开 Netro，或执行 `sudo pfctl -a com.apple/netro -F rules`。
  - 规则判为直连的目标会看到真实 IP，这是分流本身的含义：例如「绕过中国大陆」下，网页指定的 STUN 服务器如果在中国大陆 IP 上，就会直连。对 IP 敏感时请用「全局」规则。
- **代理软件管不到的部分**：浏览器会把本机网卡上的地址作为 host candidate 写进 WebRTC 的连接信息，经网页自己的信令通道（走代理的 HTTPS）发给对方。局域网地址通常无害，但如果网卡上直接有**公网 IPv6 地址**（家庭宽带很常见）或公网 IPv4 地址，对方就能看到它；默认情况下浏览器用 mDNS 名字代替这些地址，网页一旦获得摄像头或麦克风权限就不再隐藏。这只能在浏览器里限制，例如 Chrome / Edge 的策略 `WebRtcIPHandling` 设为 `disable_non_proxied_udp`，Firefox 在 `about:config` 里把 `media.peerconnection.ice.default_address_only` 设为 `true`（或 `media.peerconnection.enabled` 设为 `false` 完全关闭 WebRTC）。

## 更新记录

### v0.1.11

- 修复 0.1.10 的 TUN 模式问题：上游代理是本机程序（并被规则放行直连）时，DNS 查询会绕回自己，导致所有域名都解析不了、网页打不开。

### v0.1.10

修复断流：

- 换 Wi-Fi、插拔网线、网卡地址变化后，旧连接会立即断开并经新网络重连，不再卡住几分钟。
- Xray 内核反复崩溃或端口被占时自动重连；重连失败就断开并还原系统代理 / TUN，不再显示"已连接"却上不了网。
- Xray 默认空闲 1 小时才断开连接（原为 5 分钟），客户端发完请求后的下载不再 5 秒后被切断。
- TUN 模式的 DNS：相同查询合并，代理短暂不通时用最近的缓存应答，没有就立即返回失败；超长应答改走 TCP 时也能解析。
- UDP：某个出口打开得慢不再拖住整条流；发不出去的出口会重建。
- 直连会尝试域名的所有地址，不再卡在一个不通的 IP 上。
- TUN 模式下代理服务器换 IP 后自动跟上，不用重连。
- 系统代理在网络变化后重新设置；被其他程序改掉时在日志里提醒。修改绕过列表不再断开连接。
- 订阅更新时，换了密码或地址但名字没变的服务器保持选中，会话按新设置重连。
- Linux：TUN 模式下程序崩溃后残留的路由规则（会让 IPv6 不通）在下次启动时清除。

### v0.1.9

- 修复 Windows 上关闭窗口后，双击（或快速连点）托盘图标会让程序卡死、只能在任务管理器结束进程的问题。

### v0.1.8

安全修复：

- 局域网或公网上的其他设备不能再经代理访问本机的服务（127.0.0.1 和本机各网卡地址）。
- 限制目标服务器响应头的大小和等待时间，防止恶意服务器耗尽内存。
- 订阅或粘贴的完整 Xray 配置只保留 outbounds、routing、dns 等节，忽略 api、metrics、reverse 和日志文件路径。
- 公网代理认证加入失败限速：密码错误延迟 1 秒回复，连续失败的来源会被暂时封禁。
- Xray 内核下载地址必须是 https；所有下载都不再跟随 https 到 http 的跳转。
- 网页端加入 CSP 等安全响应头；登录会话 24 小时不用或 30 天后过期；修改或关闭登录需要输入当前密码。

### v0.1.6

- macOS 的 TUN 模式开启「严格路由」时，用系统防火墙 pf 禁止非 root 程序绕开虚拟网卡访问公网，防止浏览器 WebRTC 经物理网卡泄露真实 IP（详见「WebRTC 与真实 IP」）。规则在断开时删除；Netro 异常退出后，下次启动时自动清除（记录在 `data/tunguard.active`）。

### v0.1.5

- Windows 的 TUN 模式开启「严格路由」时，用系统防火墙（WFP）禁止其他程序绕开虚拟网卡访问公网，防止浏览器 WebRTC 经物理网卡泄露真实 IP。Netro 和 Xray 内核、局域网、回环、DHCP 不受影响；只限制向外发起的连接；规则随连接存在，Netro 退出或崩溃时由系统自动删除。
- 注意：开启「严格路由」后，同时运行的其他 VPN 访问公网也会被拦，需要并用时请关闭它。

### v0.1.4

- TUN 模式下 UDP 按每个数据包的目的地址分别走规则。之前同一个 socket 会沿用第一个包的决定，WebRTC 先连直连地址、再用同一个 socket 联系 STUN 服务器时会暴露真实 IP。
- 未开启「代理 IPv6」时，IPv6 流量也进入虚拟网卡并被拒绝（DNS 除外），应用改用 IPv4，不再经本机 IPv6 绕过代理；三个系统行为一致。设置项「接管 IPv6」改名为「代理 IPv6」。
- 系统代理模式的说明里注明：该模式只接管 TCP，不防 WebRTC 泄露。

## 文档

- [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) —— 架构、**跨平台开发规范**、测试方法（写代码前必读）
- [docs/ROADMAP.md](docs/ROADMAP.md) —— 已知限制与后续计划

## 许可证

TUN 模式依赖的 [sing-tun](https://github.com/SagerNet/sing-tun) 以 GPL-3.0 发布，
因此本项目对外分发二进制时需以 GPL-3.0（或兼容许可证）开源。
