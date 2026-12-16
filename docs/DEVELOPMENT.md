# 开发文档

## 1. 技术选型

| 项 | 选择 | 原因 |
| --- | --- | --- |
| 语言 | Go 1.27 | 单文件分发、交叉编译简单、网络库成熟 |
| 界面框架 | Wails **v3**（3.1.0） | 已正式发布；相比 v2：原生托盘与多窗口、构建流程透明（Taskfile）、绑定按 AST 生成带类型的 TS、提供免 CGO 的 `purego` 后端便于交叉编译。使用系统 WebView，不捆绑浏览器 |
| 前端 | 原生 HTML / CSS / JS（ES 模块） | 没有 Node.js、npm、打包器、框架；`frontend/` 里的文件原样嵌入二进制，共约 85 KB。Wails 运行时由程序自身在 `/wails/runtime.js` 提供 |
| TUN | [sing-tun](https://github.com/SagerNet/sing-tun) | 一套 API 覆盖三个平台的网卡创建、路由表、用户态协议栈；Windows 内嵌 Wintun |
| 代理协议 | 自研（`internal/outbound`、`internal/inbound`） | 只需 SOCKS5 与 HTTP，自己实现体积小、无额外依赖 |

## 2. 架构

```
frontend (JS)   ──调用 / 事件────▶  internal/service   面向界面的 API，持有配置
                                        │
                                        ▼
                                  internal/engine     一次会话的编排：启动、停止、回滚、流量统计
            ┌───────────────┬───────────┼────────────────┬──────────────┐
            ▼               ▼           ▼                ▼              ▼
     internal/inbound  internal/route   internal/tunnel  internal/sysproxy  internal/dns
     本地混合端口       按规则分流         TUN（sing-tun）   系统代理开关        TUN 下的 DNS
                            │
                            ▼
                     internal/outbound   SOCKS5 / HTTP 出站、直连出站
```

数据路径（两种模式都经过同一个 `route.Dialer`，由它按规则决定代理 / 直连 / 拦截）：

- **系统代理**：应用 → 本地混合端口（inbound）→ route → 上游代理或直连 → 目标
- **TUN模式**：任意应用 → 系统路由 → TUN 网卡 → 用户态协议栈（tunnel）→ route → 上游代理或直连 → 目标

规则匹配（`internal/route`）：

- 规则可以在会话运行中替换（`route.Dialer.SetRouter`，经 `engine.UpdateRules`）：切换规则、编辑正在使用的规则、订阅更新都不重连，已有连接不受影响。
- 订阅动辄几万条规则，所以编译时把连续的、动作相同的域名规则（或 IP 规则）合并成一张查找表；不同段之间的先后顺序不变，「先匹配的生效」仍然成立。
- 规则订阅（`internal/service/rules.go`）：下载的原文存在 `data/rules/<id>.list`，不进 `config.json`，每次使用时由 `config.ParseRuleList` 解析。`Service.withRules` 返回的是带规则、去掉 URL 的规则集——保留 URL 会让 `RuleSet.Validate` 把它当成订阅并清空规则。下载时已连接就走当前会话（按规则决定是否经代理），未连接则先直连、失败再经选中的服务器。

- 规则集是有序列表，第一条匹配的生效。域名规则先于地址查询：只有轮到 IP 类规则时才去解析域名，「全局」规则集完全不解析。
- 系统代理模式拿到的是域名：需要 IP 时用系统 DNS 解析一次，仅用于匹配；走代理时仍把域名原样交给代理解析，直连时也按域名拨号（拨号器会依次尝试它的所有地址、IPv4 和 IPv6 并行，而不是只连匹配用的那一个）。解析失败视为不匹配，交给代理。
- TUN模式拿到的是 IP，域名靠两个办法找回来。TCP 连接先嗅探首包（`internal/sniff`：TLS ClientHello 的 SNI 或 HTTP 的 Host，`tunnel` 的 handler 在拨号前调用 `sniff.Peek`，读到的字节原样重放给上游），结果经 `route.Dialer.DialNamed` 传入。UDP 流嗅探 QUIC 握手（`sniff.QUIC`：Initial 包的密钥由 RFC 9001 里公开的常量和包里的连接 ID 导出，解开后从 CRYPTO 帧拼出 ClientHello，支持跨包和乱序）：`JudgeFlow` 先用第一个包试一次，以便立即拒绝；`NewPacketConnectionEx` 再用 `sniffPackets` 扣住开头几个包直到拿到域名，结果经 `ListenPacketTo` 传入，扣住的包随后原样发出。不是 QUIC 的 UDP 看第一个包就能判断，不会被耽搁。嗅探不到时退回 `route.Dialer.Reverse`，即 `dns.Resolver` 记录的「地址 → 域名」。嗅探到的名字只用来选路由，连接仍发往原 IP。规则里没有域名规则（`NeedsDomain()` 为假）或目标是服务器先说话的常用端口（`serverSpeaksFirst`）时不嗅探，其余连接最多等 300 毫秒。
- 直连的 socket 在 TUN模式下同样要绑定物理网卡（`outbound.Direct.Control`），否则会被重新捕获。
- `geoip,cn` 的数据是 `internal/geo/cn.txt`（APNIC 分配表）；`geosite` 的数据是 `internal/geo/sites.txt.gz`（v2fly/domain-list-community 里选出的常用分类，清单是 `geo.Categories`，只保留后缀、完整域名、关键字三类）。从上游文件到这两个文件的转换在 `internal/geo/build.go`（`BuildIP`、`BuildSites`），`cmd/geogen` 用它生成内嵌的那一份，应用用它做在线更新，所以两边格式必然一致。每个分类第一次用到时才建查找表。
- 在线更新（`internal/service/geodata.go`）：下载走规则订阅的同一个 `fetch`；地址是官方源加 `geo.IPMirrorURLs` / `geo.SiteMirrorURLs`，由 `fetchGeo` 依次尝试，下载成功但转换失败（错误页面、截断）也算失败并换下一个；设置里填了地址（`Settings.GeoIPURL` / `GeoSiteURL`）时只用那一个，不回退。转换后先写 `data/geo/` 再 `geo.Use` 切换，然后 `applyRules` 重新编译正在使用的规则——`geo.Matcher` / `geo.SiteMatcher` 返回的函数绑定在取用时的那份数据上，旧路由器不会被中途改掉。启动时 `loadGeoData` 读回 `data/geo/` 里的数据；目录是空的、数据比内嵌的旧（升级了程序）或损坏时，把内嵌的那份写进去并使用它。分类名字始终以内嵌数据为准（`geo.HasSite`），下载的数据缺某个分类时回退到内嵌的，所以更新不会让已有规则失效。测试用 `internal/geo/geotest` 生成小的上游文件。
- 新安装自带的规则集定义在 `config.DefaultRuleSets`。只有「全局」是内置的：不可编辑，每次加载配置都会刷新。「绕过中国大陆」（ID `bypass-cn`）是普通规则集，配置文件里怎么写就怎么用，文件里没有就表示被删除了，不会再加回来；因此以后改进它的默认内容不会到达已有的安装。选中的规则集不存在时用 `Config.FallbackRule`（有「绕过中国大陆」用它，否则「全局」）。它的名字还是初始的英文名时，界面按语言显示（`store.js` 的 `ruleName`）。「绕过中国大陆」先按域名库判断，命中就不再解析域名；没命中再按 IP 判断。
- 进程规则：`internal/process` 负责「这个连接是哪个程序的」。接入连接的一方（`inbound` 的本地端口、`tunnel` 的 handler）用 `process.WithSource` 把来源地址放进 context，`route.Dialer` 只在规则集里有进程规则（`Router.needsProcess`）且真的轮到进程规则时才调用 `Dialer.Process` 去查，每个连接最多查一次，结果由 `process.Finder` 缓存几秒（UDP 流在 `JudgeFlow` 和建立转发时各问一次）。各平台的查法在 `find_windows.go`（`GetExtendedTcpTable` / `GetExtendedUdpTable`）、`find_linux.go`（`/proc/net/*` 找 inode，再到 `/proc/<pid>/fd` 找持有者；解析器在不带构建标签的 `procnet.go` 里，任何系统上都能测）、`find_darwin.go`（`sysctl net.inet.*.pcblist_n` + `proc_info` 系统调用）。名字和路径一律不分大小写比较（`NormalizeName` / `NormalizePath`），共享包里因此不需要按系统分支。目录扫描是 `process.Scan`，什么算「程序」在 `scan_windows.go` / `scan_unix.go`。

前端结构（`frontend/`，无构建步骤）：`index.html`、`style.css`（设计变量 + 全部样式）、`js/main.js`（外壳与导航）、`js/store.js`（状态与动作）、`js/api.js`（调用 Go）、`js/i18n.js`（语言选择与 `t()`）、`js/lang/*.js`（每种语言一个词典）、`js/views/*.js`（五个页面）、`js/profile-dialog.js`、`js/rule-dialog.js`。每个页面导出 `mount(容器)`，返回 `{ sync }`：`mount` 用模板字符串一次性建好 DOM，`sync` 在状态变化时只更新受影响的节点。

其他目录：`internal/config`（配置与落盘）、`internal/sysdns`（读取系统 DNS，三个平台各一份实现）、`internal/relay`（双向转发）、`internal/privilege`（权限检测与提权）、
`internal/logx`（内存日志）、`cmd/devproxy`（开发用上游代理）、`build/`（各平台打包资源）。

几个容易踩坑的设计点：

- **UDP 逐包选路**：sing-tun 按「本地地址」合并 UDP（一个 socket 发往多个目的地是同一个流，只调用一次 `NewPacketConnectionEx`），而 `JudgeFlow` 按（协议, 源, 目的）对每个新组合各调用一次。所以 `route.Dialer.ListenPacketTo` 返回的 `udpFlow` 必须对每个目的地址单独按规则决定：代理一条 UDP 关联、直连按地址族各一个 socket，用到时才在后台打开（打开代理关联可能要几秒，期间这个出口的包最多排 16 个，其他出口照常发；`f.mu` 不能在打开时持有），三者收到的包合并给 `ReadFrom`；某个出口连续 8 次发送失败（网卡没了的 socket 往往只是发不出去、读却不报错）就关掉，下一个包重新打开；被拦截或没有出口（上游不支持 UDP）的包丢弃而不是改走别的出口。否则 WebRTC 这类先发往直连地址、再用同一个 socket 联系 STUN 服务器和对端的程序会把真实 IP 交出去。`WriteTo` 只在流已关闭时返回错误，单个目的地发送失败不结束整个流。
- **IPv6 不代理时也要接管**：只靠 AAAA 置空挡不住直接用 IPv6 字面量的程序（WebRTC 的对端地址就是字面量），而 sing-tun 的严格路由在 Windows（WFP）和 Linux（unreachable 规则）上会封掉 IPv6、在 macOS 上不会，关掉严格路由三个系统都会漏。因此虚拟网卡总是带 IPv6 地址和路由，`Tun.IPv6` 关闭时由 `handler.JudgeFlow` 拒绝所有 IPv6（53 端口的 DNS 除外）。给网卡配 IPv6 失败时（系统关闭了 IPv6），只有 `hasRoutableIPv6` 为假才退回不带 IPv6 的网卡。
- **Windows 的强主机模型**：源地址属于某块网卡的包只能从那块网卡发出，所以绑定到物理网卡地址的 socket（浏览器的 WebRTC 就这样做）完全绕过 TUN 的路由。`tunnel/guard_windows.go` 在「严格路由」开启时用 WFP 补上：一个动态会话（`FWPM_SESSION_FLAG_DYNAMIC`，进程退出即由系统删除）里加一个子层，只在 `ALE_AUTH_CONNECT_V4/V6`（向外发起的连接）上按权重依次放行 Netro 自身与 `tunnel.Options.Exempt`（Xray 内核）、TUN 网卡（按 LUID）、回环、局域网 / 组播 / 广播、DHCP，其余全部拦截。不碰 `ALE_AUTH_RECV_ACCEPT`，否则会掐断本机对外的服务（包括远程桌面）。结构体按 fwpmtypes.h 的 C 布局手写，32 位和 64 位各一份（`guard_windows_32.go` / `_64.go`），`TestGuardLayout` 核对偏移。macOS（`guard_darwin.go`）用 pf：规则文本由共用的 `tunnel/guard.go` 生成（`pfGuardRules`，各平台都能测），通过 `pfctl -a com.apple/netro -f -` 载入系统 pf.conf 本来就求值的锚点，`pfctl -E` 取得引用 token 开启 pf，断开时清空锚点（只清规则和表，不清全局状态表）并 `pfctl -X` 交回 token。pf 认不出程序，按 `user != 0` 放行 root。规则会在进程崩溃后残留，所以用 `tunnel.Options.GuardState`（`data/tunguard.active`）记下，`engine.RecoverTunGuard` 在启动时调用 `tunnel.RecoverGuard` 清除。Linux 的 `guard_linux.go` 不加规则，只在严格路由开启时写下 `GuardState`：sing-tun 的策略路由规则（优先级 9000–9010）在进程崩溃后会残留，其中网卡没有 IPv6 时的 unreachable 规则会让 IPv6 一直不通，`RecoverGuard` 在启动时像 sing-tun 关闭网卡时那样删掉这个优先级范围内的规则。
- **防回环**：TUN 开启后，发往上游代理的 socket 必须绑定到物理网卡（`tunnel.Monitor.Control`），否则会被路由回 TUN 形成死循环。
解析代理域名本身又要走代理。“解析代理域名”本身又要走代理。
- **DNS**：TUN 捕获的 53 端口查询被劫持（UDP 由 `NewDNSPacket` 回答；TCP 是客户端收到截断应答后的重试，由 `Resolver.ServeTCP` 回答，不能当普通连接发往 TUN 自己的地址；但规则判为直连的 TCP 53 连接照常放行（`handler.answersTCP`）：本机的代理程序被进程规则放行直连时，它替我们把查询送往远程 DNS 的连接也是这种，若也由解析器回答，查询就会绕回自己，直到占满查询名额，DNS 全部失效——0.1.10 实测出过这个问题），改用 DNS-over-TCP 经代理发往远程 DNS（默认 1.1.1.1），所以 HTTP 代理也能用。代理短暂不通时不能让所有网站一起打不开：同一问题正在查询时后来者等同一个结果（`inflight`），同时最多 64 个查询；查询失败时，过期不超过 1 小时的缓存应答以 TTL 30 秒返回（RFC 8767），没有就立刻回 SERVFAIL，而不是让客户端等到自己超时。缓存命中时 TTL 按已保存的时间递减，键不分大小写（问题部分按客户端原样写回）；地址到域名的反查表满了换代（保留上一代），不整表清空。**分流**：`route.Router.DirectByName` 判为直连的名字（第一条命中的域名规则是 direct，例如 `geosite,cn`）改由 `dns.Direct` 不经代理查询直连 DNS（按顺序逐个尝试，先 UDP，截断或无响应时改 TCP，socket 绑定物理网卡），全部失败时回退到远程 DNS。直连 DNS 默认是系统 DNS，由 `internal/sysdns` 在建网卡之前读取：Windows 用 `GetAdaptersAddresses`（有默认网关的网卡优先），Linux 读 resolv.conf（优先 systemd-resolved 和 NetworkManager 给出的真实上游），macOS 用 `scutil --dns` 加 `/etc/resolv.conf`。会话期间 `engine.dnsWatcher` 订阅 `tunnel.Monitor.OnNetworkChange`，事件平息 2 秒后重新读取；有变化就替换服务器并清空 DNS 缓存，读不到（断网中）则保留原值。此时 TUN 已经存在，系统可能把 TUN 网卡自己的 DNS 也列出来，所以要按 `tunnel.Addresses()` 过滤掉。不能直接调用系统解析器：TUN 开启后它的查询会被我们自己劫持，形成递归；出于同样的原因，回环地址上的解析器（127.0.0.53 等）会被过滤掉。未接管 IPv6 时 AAAA 返回空，防止经 IPv6 绕过。
- **系统代理要还原成原样**：`sysproxy.Snapshot` 在 `Set` 之前读出将被改动的那几项，引擎把它连同端口写进 `data/sysproxy.active`，`teardown` 和启动时的 `RecoverSystemProxy` 用 `sysproxy.Restore` 写回去。各平台的 `restore` 都是先关掉代理再逐项写回，中途失败也不会留下指向已关闭端口的代理。新增会改动的系统设置时，三个平台的 `snapshot` / `restore` 要一起加。
- **连接的收尾**：`relay.Pipe` 一侧正常结束（EOF）时另一方向继续开着，只在持续 2 分钟没有数据后才关；一侧出错则两边立即关闭；对方连接还在却 5 分钟不收数据（写不出去）也关掉。本地端口（`inbound.Server`）记着每条入站和出站连接，`Close` 时全部关掉，所以断开不会等某个不回应的源站。TUN 的 TCP 连接用 `context.AfterFunc` 绑在会话上；TUN 的 UDP 流两个方向 5 分钟都没有包才结束。连接数由每条连接自己在关闭时减掉，引擎不清零。
- **网络变化时断开旧连接**：已有连接绑定在旧网卡上，或者源地址已经不存在，不处理的话要等 TCP 自己放弃（几分钟到十几分钟），表现为「换了 Wi-Fi / 睡眠唤醒后卡住，重启软件才好」。两种模式都起一个 `tunnel.Monitor`（系统代理模式下只用来监听，创建失败只记警告），`OnInterfaceChange` 在默认网卡换成另一块、或地址变了时调用 `Engine.interrupt`，关掉 `countingDialer` 记下的所有连接和 UDP 流，程序随即经新网络重连；断网后回到同一个网络不算变化。经 Xray 内核的连接也会断：内核在客户端一侧关闭后丢弃对应的出站。
- **系统代理的看护**：系统代理模式下 `Engine.keepProxy` 在网络变化后（事件平息 2 秒）重新 `sysproxy.Set` 一次，让新出现的网络（macOS 上每个网络服务各有设置，比如新插的 USB 网卡）也有代理；每 30 秒检查一次是否还指向我们，被别的程序改掉时只记一次警告、不抢回来（可能是公司 VPN 之类有意为之）。它和 `teardown` 的还原用 `session.proxyMu` 互斥，不会在还原之后又设回去。绕过列表的修改由 `Engine.SetBypass` 原地生效，不重连。
- **会话操作串行**：`Service.session` 这把锁保证连接、断开、重连（先停再连）不会互相穿插；需要在已持锁时连接的用 `connect()`。
- **便携数据目录**：所有持久化文件都在可执行文件旁的 `data/`（`config.DataDir()`），包括配置、规则订阅、geoip / geosite 数据（`data/geo/`，启动时 `loadGeoData` 把内嵌的那份写进去，保证目录里总是正在使用的数据）、崩溃恢复标记和 Windows 的 WebView2 用户数据。不写 `%AppData%` / `~/.config`。前端同样不用 `localStorage` / IndexedDB / cookie 保存任何东西（它们落在 WebView 自己的目录里，Linux / macOS 上那个目录不在 `data/` 下），要记住的选项一律加到 `config.Settings`——界面语言就是 `Settings.Language`。WebView2 的用户数据目录无法取消，只能指定位置；`main.go` 里用 `AdditionalBrowserArgs` 关掉了着色器缓存和组件更新、限制了 HTTP 缓存，使它保持在几 MB。
- **退出必还原**：`service.ServiceShutdown` → `engine.Stop` 负责关闭系统代理、删除路由。系统代理生效期间会写标记文件 `sysproxy.active`，崩溃后下次启动据此清理，且只清理仍指向我们自己的设置。
- **设置失败回滚**：运行中修改设置若启动失败（例如无权限切 TUN），`UpdateSettings` 会恢复原设置并重新连接，不把用户留在断网状态。

## 3. 跨平台开发规范（必须遵守）

Netro 的目标平台是 **Windows、Linux、macOS**，三者同等重要。任何改动都要先想清楚在另外两个系统上怎么工作。

### 3.1 规则

1. **平台差异放进带构建约束的文件，不要在业务逻辑里判断系统。**
   用 `xxx_windows.go` / `xxx_linux.go` / `xxx_darwin.go`，并提供 `xxx_other.go`（`//go:build !(windows || linux || darwin)`）兜底，让其他系统至少能编译并返回明确的“不支持”错误。
   共享代码（`engine`、`service`、`inbound`、`outbound`、`dns`、`relay`、`config`）里**不允许**出现 `runtime.GOOS` 分支；仅用于展示的文案（如 `privilege.Hint`）除外。
2. **每个平台包对外暴露完全相同的 API。** 参考 `internal/sysproxy`：`Set` / `Clear` / `OwnedBy` 在所有系统签名一致，调用方不需要知道当前是什么系统。新增能力时三个平台一起加；暂时做不了的平台返回明确错误，并记到 `docs/ROADMAP.md`。
3. **路径**：一律 `filepath.Join`；持久化数据只放 `config.DataDir()`（程序旁的 `data/`）。不要硬编码分隔符、盘符、`/tmp`、`~`。
4. **不依赖 shell。** 调外部程序用 `exec.Command(程序, 参数...)`，不要拼 `sh -c` / `cmd /c` 字符串。外部工具可能不存在（例如 Linux 上没有 `gsettings`），要处理失败并给出可读的提示。
5. **权限模型不同**：Windows 是管理员/UAC，Unix 是 root 或 capability。需要特权的功能统一经 `internal/privilege` 判断，不要直接调用 `os.Geteuid()`（它在 Windows 上恒为 -1）。
6. **系统行为差异要写明并处理**，例如：
   - Windows 系统代理不支持 CIDR，需转换成通配符（`sysproxy_windows.go` 的 `windowsBypass`）；
   - macOS 的代理是按“网络服务”分别设置的；
   - Linux 没有统一的系统代理，也不一定有托盘（所以 Linux 上关闭窗口即退出，见 `platform_linux.go`）；
   - macOS 标题栏隐藏后红绿灯按钮会叠在界面上，前端通过 `data-os` 留出空间。
7. **前端不写死平台外观**：字体使用 `style.css` 里的跨平台字体栈；需要按系统调整布局时读取 `GetEnvironment().os`，用 `data-os` 属性配合 CSS，不要用 User-Agent 猜。三个系统的 WebView 内核不同（WebView2 / WKWebView / WebKitGTK）且没有转译步骤，只用三者都支持的 JS 和 CSS 特性（例如暂不用 CSS 嵌套、`color-mix`、`:has`）。
8. **新增依赖前确认它支持三个平台**，并优先选择不需要 CGO 的库（CGO 会让交叉编译变难）。
9. **文本文件统一 LF 换行、UTF-8 无 BOM**；文件名大小写要与引用完全一致（Linux 文件系统区分大小写）。

### 3.2 提交前检查

在任意一个系统上都能验证另外两个系统至少可以编译：

```sh
go vet ./...  &&  go test ./...                # 当前系统
GOOS=linux  go vet -tags purego ./...          # 交叉检查 Linux
GOOS=darwin go vet -tags purego ./...          # 交叉检查 macOS
GOOS=windows go vet ./...                      # 交叉检查 Windows
```

PowerShell 写法：`$env:GOOS='linux'; go vet -tags purego ./...; Remove-Item Env:GOOS`。

`-tags purego` 让 Wails 在 Linux/macOS 上走免 CGO 后端，仅用于交叉**检查**；正式发布包仍建议在目标系统上用 `wails3 build` 原生构建。
编译通过不等于行为正确：涉及平台文件的改动，要在对应系统上实际运行验证，未验证的要在 PR/提交说明里写明。

### Xray 内核（`internal/xray`）

- 类型为 `xray` 的服务器（`config.ProxyXray`）不是我们自己实现的协议：`Profile.Xray` 里是分享链接或 Xray JSON，`xray.Parse` 把它读成 `Outline`，`Outline.Config(port)` 生成最终配置（用户的出站 + 我们的一个本机 SOCKS5 入口）。完整配置只保留 `keptSections` 白名单里的部分和 `log` 的级别：Xray JSON 可能来自订阅，`api` / `metrics` 会开端口、`reverse` 能让对方进入本机网络、`log` 的路径会写文件；Xray 新增的顶层字段默认不放行，确认无害后再加进白名单。`Profile.Validate` 用它填出 `Host` / `Port` 供界面显示。界面上的表单不是另一种存储格式：`frontend/js/xray-link.js` 把表单字段拼成分享链接再保存（`buildXrayLink`），编辑时再读回来（`parseXrayLink`，读不回来的就以文本框显示）；给表单加字段时两边和后端的 `parseLink` 要一起改，并用 `xray.TestLinksFromFile` 让真实内核检查拼出的链接。内核会默默忽略不认识的字段，所以 `xray run -test` 通过不代表选项生效：`xray.TestLiveCore` 另用 `xray convert pb -debug` 取内核「读到的配置」，对每种链接断言关键值确实在里面（测试里的 `understood` 表）；加新选项时在那里补一条。内核已删除的选项（`allowInsecure`、mKCP 的 seed / header、h2 / quic 传输）不要再生成，给出说明原因的错误。
- 内存：占用的大头是界面（Windows 上窗口存在时约 355 MB，其中 WebView2 进程约 320 MB，Netro 自身约 32 MB）。所以 Windows 上关闭窗口不是隐藏而是真的销毁（`main.go` 的 `freeWindowInTray`，`window_windows.go` / `window_other.go`），WebView2 进程随之退出，托盘再建新窗口（实测约 0.3 秒出现）。因此界面不能只把状态放在自己内存里：新窗口的一切都从 `Service` 重新读取，流量图的最近一分钟由 `Service.GetTraffic` 提供（`tick` 每秒记一个样本，之后每个 `netro:status` 事件就是下一个样本）。窗口不可见（最小化、隐藏）时 `main.js` 的 `sync` 不重绘，恢复可见时补画一次。
- 跳过证书验证（`xray/pin.go`）：链接的 `allowInsecure=1` 和 JSON 的 `tlsSettings.allowInsecure` 会被当前内核拒绝（实测 26.11.9：启动失败），而自签证书配上 `pinnedPeerCertSha256`（叶证书 DER 的 SHA-256，十六进制）可以握手成功。所以 `Engine.open` 在启动内核前调用 `Outline.Pinned`：用 `xray.FetchPin` 以不验证的方式握手一次拿到证书（第一个节点从本机拨号，链里靠后的节点经前面的节点拨号），把 `allowInsecure` 换成指纹。内核自动重启时沿用同一份配置，服务器换证书后要重新连接。`xray.TestSelfSignedThroughCore` 和 `engine.TestSkipVerification`（需 `NETRO_TEST_XRAY_CORE`）用真实内核验证。
- 节点链（`config.ProxyChain`，`engine/chain.go`）：`Profile.Chain` 是按顺序排列的服务器 ID，`Service.hops` 把它们取出来放进 `engine.Options.Hops`。`Engine.open` 逐个搭建：普通代理用 `outbound.NewVia`（`Server.Via` 是上一个节点的拨号器，握手就发生在经上一个节点建立的连接里）；Xray 节点各有自己的内核，不是第一个时先用 `inbound.Listen` 在本机开一个“桥”端口（它的出口是前面那些节点），再用 `Outline.Through(端口)` 给内核的出站加上 `sockopt.dialerProxy`，让内核经这个端口去连它的服务器。多于一个节点时出口包一层 `outbound.TCPOnly`。延迟检测 `Service.TestChainHop` 对“到第 k 个节点为止”和“到第 k-1 个节点为止”各测一次相减。`engine.TestChainGoesNodeByNode` 用本机代理验证每个节点只被要求连下一个；`TestChainThroughXray`（需 `NETRO_TEST_XRAY_CORE`）用真实内核验证夹在中间的 Xray 节点。
- 订阅（`config.Subscription`，`service/subscription.go`）：下载内容由 `config.ParseServerList` 读成服务器，除了分享链接列表，也认 Clash 配置（YAML 的 `proxies`）和 sing-box 配置（JSON 的 `outbounds` / `endpoints`）：`config/subformats.go` 把其中每个节点改写成等价的分享链接再交给 `ParseLink`，所以能表达什么、内核支持什么只有链接解析这一处说了算；新增协议或字段时先让链接支持，再在这里映射。YAML 用 `gopkg.in/yaml.v3`（纯 Go）。带 `Profile.Sub` 存进同一个 `Profiles` 列表；更新时用 `config.SameServer` 认出没变的服务器并保留其 ID，这样选中状态和进行中的会话不受影响；设置变了（换了密码或地址）但名字在新旧两份列表里都唯一的，也算同一台服务器、保留 ID，正在用它（或它所在的节点链）的会话会按新设置重连，而不是跳到订阅的第一个服务器。
- 内核是外部程序，不进二进制：`xray.Install` 按 `Settings.XrayURL`（`xray.Source` 解析：空、项目页、发布页或 `.zip`）下载到 `data/xray/`，核对同名 `.dgst` 里的 SHA-256（校验值和程序来自同一个地址，所以只接受 https，下载也不跟随 https 到 http 的重定向，见 `service.noDowngrade`），先用新文件跑一次 `version` 再替换旧的；`installed.json` 记着版本和校验值，校验值没变就不再下载。
- `engine.Start` 遇到这种服务器时用 `xray.Start` 启动内核（配置经标准输入传入，不落盘，因为里面有密码），之后把 `127.0.0.1:<端口>` 当作普通 SOCKS5 上游，其余链路不变；`teardown` 负责停掉它。内核中途自己退出时 `xray.Process` 会在原端口上把它重新启动（退避重试），前面的会话不用动；判断启动成功要求端口真的回应 SOCKS5 握手（只看端口能连上，可能连到的是别的程序）。连续失败 6 次、或原端口在内核停下期间被别的程序占了，就放弃并关闭 `Process.Failed`：`Engine.watch` 转给 `Engine.OnFailure`，`Service` 随即重连（新会话用新端口重新起内核），重连失败就断开，于是系统代理 / TUN 被还原，不会一直指向没人监听的端口而界面还显示已连接。内核的输出逐行读进日志，单行超过 1 MB 时剩下的照样读掉，否则内核写日志会卡住。Linux 上用 `Pdeathsig` 把内核绑在启动它的线程上，所以启动、读输出、等待退出都在同一个锁定线程的 goroutine 里完成。生成的配置在用户没写时给 `policy.levels.0` 填上 `connIdle` 3600、`uplinkOnly` / `downlinkOnly` 120 秒（内核默认 300 / 2 / 5 秒，会掐断安静的长连接，以及客户端发完请求后还在下载的连接）。TUN模式下内核自己的连接也会被网卡捕获，`engine.xrayRules` 在用户规则前面加上「内核的服务器（按域名、IP，以及域名在连接前解析出的 IP）直连」和「内核进程直连」，否则会绕回内核自己（REALITY 或 CDN 前置时连接里嗅探到的是别的域名，只按域名匹配不上）。
- 平台差异在 `xray_*.go`：发布包的系统名、可执行文件名、隐藏控制台窗口、让内核随我们一起退出（Windows 用作业对象，Linux 用 `Pdeathsig`，macOS 没有对应机制）。

### 3.3 发布（`.github/workflows/release.yml`）

推送 `v*` 标签（`git tag v0.1.0 && git push origin v0.1.0`）时，GitHub Actions 在三个系统上各自原生构建并发布到 Releases；在 Actions 页面手动运行则只构建，产物挂在那次运行上，不发布。

- 产物是便携压缩包，不做安装包（安装到 `Program Files`、`/usr` 后写不了 `data/`）：Windows x64 / x86 / arm64 的 zip、Linux x64 / arm64 的 tar.gz（CGO，GTK 4 / WebKitGTK 6.0，各自在对应架构的 runner 上原生构建）、macOS 通用二进制（arm64 + amd64）的 `Netro.app`，装在 dmg 里（`hdiutil` 制作，带一个指向「应用程序」的链接），外加 `SHA256SUMS.txt`。
- Linux x86 / riscv64 / loong64 / ppc64le 没有对应的 runner，用 `-tags purego` 免 CGO 交叉编译，文件名带 `-experimental`。
- 每个压缩包里带一个 `data/` 目录（`build/bundle-data.sh`）：`data/geo/` 是仓库里内嵌的那份规则数据，`data/xray/` 是构建时从官方发布下载、核对过校验值的对应架构的 Xray 内核（当时的最新版，所有包用同一个版本），外加和 `xray.Install` 写的格式相同的 `installed.json`。macOS 的内核是把 arm64 和 x64 两个合成的通用二进制，放在 `Netro.app/Contents/MacOS/data/` 里。覆盖解压升级会把这两个目录换成包里的版本，`config.json` 不在包里，不受影响。
- 压缩包的文件名不带版本号（`Netro-windows-x64.zip`），所以 `https://github.com/meesrc/Netro/releases/latest/download/<文件名>` 始终指向最新版。
- 版本号取自标签，经 `-X netro/internal/service.Version=` 写入，同时写进 Windows 的版本资源和 macOS 的 `Info.plist`。为了传这个参数，工作流里直接写了 `go build`，没有走 `wails3 build`；改 `build/<系统>/Taskfile.yml` 的构建参数时要同步改这里。
- macOS 只有 ad-hoc 签名，没有 Developer ID 和公证，用户把它拖到「应用程序」后要先执行 `xattr -cr /Applications/Netro.app`。不能直接在挂载的 dmg 里运行：那里是只读的，写不了 `data/`。`Assets.car` 还是模板图标，所以没有放进应用包，图标用 `icons.icns`。

## 4. 测试

- `go test ./...`：
  - `internal/engine/chain_test.go` 在本机回环上搭出真实链路（HTTP 客户端 → 本地混合端口 → SOCKS5/HTTP 出站 → 上游 → 源站），覆盖两种协议的客户端与服务端实现，以及 SOCKS5 UDP ASSOCIATE 的封包；
  - `internal/route`：内置与自定义规则的匹配结果、直连 / 拦截 / 代理的实际拨号、TUN 下靠嗅探到的域名或 DNS 反查命中规则；`internal/process`：在运行测试的系统上反查测试进程自己发起的 TCP / UDP 连接（Windows 上实际跑过；Linux / macOS 上这个测试没有运行过，第一次在这些系统上跑 `go test ./internal/process` 就是对实现的验证），`route` 里还有一个经本地混合端口的端到端测试；`internal/sniff`：用真实的 ClientHello（跨多个 TCP 段）和 HTTP 请求验证域名提取，以及嗅探后数据流原样转发；QUIC 部分用 `internal/sniff/quictest` 启动 golang.org/x/net/quic 的客户端（只在测试里引用，不进二进制）取得真实的握手包，并核对 RFC 9001 附录 A 的密钥；
  - `internal/dns`：缓存、ID 还原、AAAA 屏蔽；`internal/config`：读写与旧配置修复；`internal/sysproxy`：Windows 绕过规则转换。
- 需要真实服务器的测试默认跳过，用环境变量打开（都会临时改动本机网络设置并在结束时还原）：`NETRO_TEST_LIVE=<config.json>` 跑 `engine.TestLiveCounters` / `service.TestLiveRates`（流量统计与速率，对照客户端自己的计数；加 `NETRO_TEST_TUN=1` 用 TUN模式，需要管理员；加 `NETRO_TEST_DIRECT=1` 全部直连；加 `NETRO_TEST_XRAY_CORE=<含内核的目录>` 把服务器当作 Xray 类型来用）；`NETRO_TEST_XRAY=socks5://主机:端口` 跑 `xray.TestLiveCore`（真实下载、校验、运行内核，并让内核检查各种分享链接转换出的配置）。
- 手动联调：`go run ./cmd/devproxy` 起一个本地上游，然后
  `curl -x socks5h://127.0.0.1:7890 https://www.gstatic.com/generate_204`、
  `curl -x http://127.0.0.1:7890 https://www.gstatic.com/generate_204`。
- **TUN 模式必须在本机桌面会话里测试，不要在远程桌面 / SSH 会话里测**：接管默认路由可能直接切断你的远程连接。

## 5. 约定

- **不引入 Node.js 工具链**：不加 `package.json`、打包器、TypeScript、前端框架。前端文件改完即生效，没有构建步骤。
- 前端调用后端：给 `internal/service.Service` 加导出方法，并在 `frontend/js/api.js` 加一行对应的包装（按方法名调用，无需生成绑定）。
- 后端推送：`service.EventStatus`（每秒一次的状态与流量）、`service.EventLog`。
- 后端错误信息与日志用英文；界面文案在 `frontend/js/lang/<语言>.js`，共七种语言（`config.Languages`：zh、en、ja、ko、ru、fr、de），新增的键必须七个文件同时添加（缺失的键启动时会在控制台告警，显示时回退到英文）；文案里没有复数形式，带数字的句子要写成对任何数字都通顺的样子。托盘菜单是原生菜单，文案在 `tray.go` 的 `trayText` 里，同样七种语言一起加（`tray_test.go` 会检查）；界面通过 `ReportLanguage` 把当前显示的语言告诉后端，托盘随之切换。
- 插入页面的动态文本一律经过 `dom.js` 的 `esc()` 转义（服务器名称等来自用户输入）。
- 颜色、圆角、阴影只用 `style.css` 里的 CSS 变量，保证浅色/深色主题一致。
- 配置结构加字段时，在 `config.Normalize` 里给旧配置补默认值。

## 网页端（`netro -web`）与界面登录

- **启动方式决定形态**：不带参数（双击）是桌面端；`netro -web` 不创建窗口和托盘，改为在 `127.0.0.1:7899` 提供同一套界面（`-listen 地址:端口` 改监听地址，`-no-browser` 不自动打开浏览器）。入口在 `web.go`，平台差异（Windows 下把输出接回启动它的终端、各系统打开浏览器的方式）在 `web_*.go`。退出走 Ctrl+C / SIGTERM 或界面左下角的退出按钮，都会执行 `ServiceShutdown` 还原网络。
- **同一套前端**：页面仍然 `import '/wails/runtime.js'`。网页端由 `internal/webui` 在这个地址提供一个替身：`Call.ByName` 变成 `POST /api/call`（用反射调用 `Service` 的同名导出方法，`Service*` 生命周期方法除外），`Events.On` 由 `GET /api/events`（Server-Sent Events）驱动。因此 `frontend/` 里没有任何「我是不是在浏览器里」的分支，唯一的区别是 `Environment.Web`（显示退出按钮）。
- **访问控制**：没有设置登录时，每个请求都要带访问令牌（`data/web-token`，首次生成后不变；启动时打印的地址里带着它，之后存在 Cookie 里）。带 `Origin` 的跨站请求一律拒绝。经由本机回环地址到达的请求，`Host` 必须是 `localhost` / 回环 IP，或 `-host` 参数给出的名字（防止别的网站把自己的域名指向 127.0.0.1 来试密码）；所以在本机反向代理后面使用时要加 `-host 对外域名`，并让反向代理把原始 `Host` 传过来。
- **哪些方法能被网页调用**：`Service` 的所有导出方法（`Service*` 生命周期方法除外）。只给 Go 侧用的东西不要做成 `Service` 的导出方法：登录校验通过 `service.LoginGate(svc)` 返回的 `Gate` 提供给 `webui`，`Service` 上对应的方法是未导出的。`RelaunchElevated` 在网页端直接返回错误。
- **界面登录**（设置 → 安全认证，`internal/service/login.go`）：`Config.Login` 保存用户名和密码的 PBKDF2-SHA256 哈希（密码本身不落盘，也不会发给界面）。它只管「能不能打开界面」，不加密任何其他数据。
  - 网页端由服务器强制：开启后页面本身可以加载（要显示登录框），但 `/api/call` 和 `/api/events` 需要登录后的会话 Cookie；改了账号密码，旧会话全部失效（`LoginStamp`）。会话 24 小时不用即失效，登录满 30 天也失效，最多保留 64 个。此时不再需要令牌，地址就是普通的 `http://主机:端口/`。
  - 桌面端由界面在启动时询问（`main.js` 的 `signIn`），登录在程序运行期间有效。这只是界面上的一道门：调用来自程序自己的窗口，后端不逐个方法校验；托盘菜单的连接 / 断开也不受它限制。
  - 输错密码每次等待 1 秒，且同一时间只处理一次尝试。
  - 已有登录时，修改或关闭它要提供当前密码（`SetLogin` 的 `current` 参数）：只靠已登录的会话不能改，以免会话被盗用或忘了退出时被人锁在外面。
  - 网页端的每个响应都带 `Content-Security-Policy`（只运行本服务器的脚本，不允许内联脚本和 style 属性，`frame-ancestors 'none'`）和 `X-Frame-Options: DENY`。所以前端不要写内联 `<script>`、`onclick=` 或模板里的 `style="..."`；要改样式用 class 或 `el.style.x = ...`（CSSOM 不受限制）。
- **谁能用代理端口**（`internal/inbound/guard.go`）：
  - 本地端口（混合端口）默认只监听 `127.0.0.1`。开启「允许局域网连接」后监听 `0.0.0.0`，但只放行本机和局域网地址（私有地址、链路本地地址），不要求认证；其他来源直接断开。系统代理用的就是这个端口，所以它永远不要密码。
  - 「广域网代理配置」是另一个监听（`Settings.WanHost:WanPort`，默认 `0.0.0.0:7891`，`engine` 里的 `sess.wan`），协议相同（SOCKS5 + HTTP），但这个端口上的每个连接（包括本机）都必须通过代理认证：SOCKS5 的用户名/密码认证或 HTTP 的 `Proxy-Authorization: Basic`，否则断开 / 返回 407。
  - 代理认证用单独的 `Settings.ProxyUser` / `ProxyPass`（明文保存，要抄到客户端里），与界面登录的账号密码无关；猜密码有限速（`inbound/limit.go`：答错延迟 1 秒、最多 256 个未完成的握手、同一来源（IPv6 按 /64）连错 5 次后封禁，之后每错一次封禁时间翻倍，最长 15 分钟）；开启时为空就由 `Config.Normalize` 随机生成。广域网端口不能与本地端口相同。开启它要求先启用界面登录，开着时也不能关闭登录（`UpdateSettings` / `SetLogin` 都会拒绝）。- 本地端口和广域网端口上，来自其他机器的客户端不能通过代理连接本机自己（回环地址、`0.0.0.0`、本机各网卡的地址、`localhost`）：否则开了「允许局域网连接」就等于把只监听 127.0.0.1 的服务（Xray 内核的本地端口、网页端、数据库）暴露给局域网，或绕过主机防火墙。字面地址在 `inbound.ownAddress` 就拒绝；域名可能解析到本机（`127.0.0.1.nip.io` 之类），所以 `outboundDial` 还用 `outbound.ForOtherMachine` 标记上下文，直连拨号器在 `net.Dialer.Control` 里按实际要连的 IP 再判断一次（`outbound.IsOwnAddr`）。走代理的连接不受这个检查：域名交给远端解析，但 Xray 配置自己的 `routing` 把私有地址送到 `freedom` 时，内核仍会在本机连出去。
- HTTP 请求头最长 64 KB（`maxRequestHead`），超过就断开，认证之前也一样。

## 单实例（`internal/singleton`）

每个数据目录只允许一个程序在运行，桌面端和网页端算同一个：两个实例会抢端口、配置文件和系统代理。

- 第一个实例对 `data/netro.lock` 加系统级文件锁（Windows `LockFileEx`，Linux / macOS `flock`），进程无论怎么结束锁都会被系统释放，不会留下「假锁」。其他系统没有文件锁，不做限制。
- 之后启动的实例拿不到锁，就通知第一个实例「显示自己」然后退出：桌面端显示并聚焦窗口，网页端重新打开浏览器（带 `-no-browser` 时只打印地址）。通知走本机回环上的一个随机端口，端口号和本次运行的随机口令写在 `data/netro.instance`。
- 「以管理员身份重新启动」时旧实例先让出锁（`Service.ReleaseInstance`），提权被取消再拿回来（`ReclaimInstance`）。
- 配置保存失败时，内存里的配置会退回到文件里的样子（`Service.save`），不会出现「界面上改了、文件里没改」。
