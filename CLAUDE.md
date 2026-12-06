# Netro

跨平台代理客户端：Go 1.27 + Wails v3，界面是原生 HTML/CSS/JS。架构、约定和测试方法见 `docs/DEVELOPMENT.md`，已知限制见 `docs/ROADMAP.md`。

## 规则一：跨平台

目标平台是 Windows、Linux、macOS，三者同等重要。写任何代码前先想清楚它在另外两个系统上怎么工作。完整规范在 `docs/DEVELOPMENT.md` 第 3 节，要点：

- 平台差异放进 `*_windows.go` / `*_linux.go` / `*_darwin.go`（外加 `*_other.go` 兜底），各平台对外 API 完全一致。共享包（engine、service、inbound、outbound、dns、relay、config）里不写 `runtime.GOOS` 分支。
- 路径用 `filepath.Join`；不依赖 shell；权限判断走 `internal/privilege`。
- 新功能三个平台一起实现；做不了的平台返回明确错误并记入 `docs/ROADMAP.md`。
- 优先选不需要 CGO、且支持三平台的依赖。

## 规则二：保持轻量，不引入 Node.js

- 前端是 `frontend/` 下的静态文件，原样嵌入二进制，**没有构建步骤**。不要添加 `package.json`、npm 依赖、打包器、TypeScript 或前端框架（Vue/React/Svelte 等）；需要的小功能直接手写。
- 构建工具链只有 Go 和 `wails3`。
- 新增 Go 依赖前先考虑标准库能否解决。

## 规则三：数据只写到程序目录的 `data/`

所有持久化文件通过 `config.DataDir()` 放在可执行文件旁的 `data/` 里（便携式）。不要写 `%AppData%`、`~/.config`、注册表或其他位置（系统代理设置本身除外，那是功能所需且会还原）。

## 常用命令

```sh
wails3 dev      # 开发；前端改动按 Ctrl+R 刷新
wails3 build    # 构建到 bin/
go test ./...
```

改完 Go 代码后，除当前系统外还要交叉检查另外两个系统：

```sh
GOOS=linux  go vet -tags purego ./...
GOOS=darwin go vet -tags purego ./...
GOOS=windows go vet ./...
```

## 注意

- 不要在远程桌面 / SSH 会话里启用 TUN 模式做测试：接管默认路由可能切断远程连接。
- 测试系统代理模式会修改本机系统代理设置，结束后确认已还原。
- 前端调用后端的入口是 `frontend/js/api.js`，给 `internal/service.Service` 增删方法时同步修改。界面文案在 `frontend/js/lang/*.js`（每种语言一个文件，共七种：zh、en、ja、ko、ru、fr、de），新增文案要七种语言同时加；托盘菜单文案在 `tray.go`。
- `netro -web` 以网页端运行（`web.go` + `internal/webui`）：`Service` 的导出方法会自动成为网页端可调用的接口，新增方法时想清楚它在浏览器里是否合适。
