<div align="center">
  <img src="./panel/public/logo.png" width="76" alt="NexusWAN" />
  <h1>NexusWAN</h1>
  <p>自建异地组网控制面板、多节点网关与跨平台客户端</p>
  <p><a href="./README.md">English</a> | <strong>简体中文</strong></p>
</div>

---

> **项目状态提示**
>
> 本项目目前仍处于早期开发与完善阶段，**尚未经过生产环境充分测试，不建议在正式生产业务中直接使用**。如果你在试用时遇到问题、有改进想法或愿意一起完善代码，非常欢迎提交 Issue 或 PR。

> **合法与合规使用声明（必读）**
>
> 本项目仅作为开源组网技术工具提供，仅限用于个人设备异地互联、家庭实验室（HomeLab）、远程开发运维及企业内部正规专网等合法场景。
>
> **严禁将本项目用于任何非正规用途或违反所在国家及地区法律法规的非法用途**（包括但不限于违规跨境代理、未经许可开展经营性网络服务、网络攻击渗透、传播违法违规信息等）。因违规使用所产生的一切后果与法律责任均由使用者自行承担，项目作者及贡献者不承担任何连带责任。

> **商标与独立项目声明**
>
> 本项目为独立开发的第三方开源项目，**与 Tailscale Inc.（Tailscale 公司）没有任何关联，亦未获得 Tailscale Inc. 的官方授权、背书、赞助或支持**。文档与代码中提及的 “Tailscale” 为 Tailscale Inc. 的商标（“WireGuard” 为 Jason A. Donenfeld 的注册商标），仅用于说明协议与客户端兼容性。

---

## 这是什么

NexusWAN 是一套支持 **WireGuard 与 Tailscale 双引擎**的自托管异地组网方案，把「管理面板 + 多地域网关/中继节点 + 各平台客户端」整合到了一个仓库里，主要解决平时自建组网时常见的几个麻烦：

- 官方工具配置繁琐、改配置需要逐台机器手动改文件，自建中继或协调服务门槛高；
- 多台设备或几个朋友合租一台云服务器组网时，缺少按人限制设备数、带宽速率和流量的地方；
- 访问家里或机房内网其他没装客户端的设备时，传统方案还要去宿主机开内核转发、写 `iptables` 规则。

整套系统分为三个部分：

1. **控制端与面板（`server` + `panel`）**：负责账号权限、专网拓扑编排、配置下发和流量统计，同时内置了兼容官方 Tailscale 客户端的 `ts2021` 协调服务（无需额外部署外部容器），本身不需要网卡特权，普通 Docker 环境就能跑。
2. **边缘网关节点（`agent`）**：部署在有公网 IP 的服务器上，主动连接控制端拉取配置，按专网协议承担 **WireGuard 隧道转发/限速** 或 **Tailscale 私有 DERP TLS 中继 + STUN 打洞辅助**（自动签发并校验自签名证书指纹，纯 IP 节点免域名开箱即用）。可以和控制端装在同一台机器，也可以分散部署在多台不同地区的机器上。
3. **客户端（NexusWAN 全平台客户端 + 官方 Tailscale 客户端）**：WireGuard 专网可通过本项目桌面端 / Android / CLI / Docker 一键接入；Tailscale 专网可直接使用各系统官方 Tailscale 客户端通过预授权密钥或浏览器交互登录入网。

---

## 快速部署与上手

### 1. 启动控制端与管理面板

准备好安装了 Docker 和 Docker Compose 的 Linux 服务器，克隆仓库并复制配置文件：

```bash
git clone https://github.com/shawngao-org/nexus-wan.git
cd nexus-wan
cp .env.example .env
```

打开 `.env`，至少修改以下几项（尤其是密钥和密码，不要直接用默认值）：

- `DB_PASS`：PostgreSQL 数据库密码
- `APP_MASTER_KEY`：服务端主加密密钥（32 位以上随机字符串）
- `JWT_SECRET`：登录会话签名密钥（32 位以上随机字符串）
- `PANEL_PORT`：面板访问端口，默认 `8090`
- `PUBLIC_SERVER_URL`：面板对外访问地址（例如 `https://wan.example.com` 或 `http://你的服务器公网IP:8090`）

启动服务：

```bash
docker compose up -d
```

启动完成后，浏览器访问 `http://服务器IP:8090`：

- 默认管理员账号：`admin`
- 默认管理员密码：`NexusWAN@2026!`（如果在 `.env` 中修改了 `BOOTSTRAP_ADMIN_PASS`，则以你设置的为准）

**首次登录建议先做两件事：**
1. 到左侧 **「个人设置」** 修改默认管理员密码（建议顺手开启两步验证）。
2. 到左侧 **「系统与审计 → 接入与节点设置」** 确认「控制端对外地址」填写的是客户端和边缘节点都能访问到的真实域名或公网 IP。

---

### 2. 部署边缘网关节点

1. 在面板左侧进入 **「边缘节点」**，点击 **「新建节点」**，填好节点名称以及这台网关服务器的公网 IP 或域名。
2. 创建后会直接弹出该节点专属的 `Docker Run` 和 `Docker Compose` 部署命令。
3. 登录你的网关服务器（如果单机使用，直接在本机执行即可），粘贴命令运行，并在服务器防火墙/安全组放行对应的 **UDP 与 TCP 端口段**（默认 `51820-51830/udp` 用于 WireGuard 隧道与 STUN 打洞，`51820-51830/tcp` 用于自建 Tailscale DERP 加密中继）。
4. 几秒钟后面板上的节点状态变成「在线」，说明网关已经连上控制端。

---

### 3. 创建虚拟专网并接入设备

1. 进入 **「虚拟专网」** 点击 **「新建专网」**，选择刚才上线的边缘节点及协议类型（**WireGuard** 或 **Tailscale**），设置虚拟网段和监听端口（例如 `51820`）。
2. 点进新建好的专网详情页，根据协议类型添加设备：
   - **WireGuard 专网 — 使用本项目客户端（推荐）**：点击 **「生成接入码」**，复制生成的 `nexuswan://...` 接入链接或 `nxwe_...` 接入码，粘贴到客户端里即可自动完成密钥生成、IP 分配和连接，后续子网路由变更也会自动同步。
   - **WireGuard 专网 — 使用标准 WireGuard 客户端**：点击 **「添加设备」**（密钥在浏览器本地生成，私钥不会上传服务端），扫码或下载 `.conf` 配置文件导入官方 WireGuard 客户端。
   - **Tailscale 专网 — 使用官方 Tailscale 客户端**：支持所有平台的官方 Tailscale 客户端实现点对点（P2P）直连与自建边缘 DERP 兜底中继：
     - **预授权密钥一键接入**：点击 **「预授权密钥」** 生成单次或可重复使用的 `nxwts_...` 密钥，直接复制完整命令执行：`tailscale up --login-server=https://你的面板地址 --authkey=nxwts_... --accept-routes`。
     - **浏览器交互式授权**：不带密钥直接执行 `tailscale up --login-server=https://你的面板地址 --accept-routes`（或在 iOS / Android / 桌面端填入自定义控制端地址），在浏览器打开终端输出的授权链接即可选择专网并批准入网。
     - **上报子网路由**：终端执行 `--advertise-routes=192.168.50.0/24` 后，对应网段会自动出现在面板 **「子网路由」** 列表中，管理员一键开启即可向全网下发。

---

## 客户端安装与常用操作

面板左侧 **「客户端下载」** 页面汇总了所有平台的安装包与操作指引（管理员也可以在后台把下载链接替换成自己的 CDN 或 GitHub Release 地址）。

### 桌面端与移动端
- **Windows（x64）**：运行安装包或解压便携版，粘贴接入链接或用面板账号登录选网即可连接。
- **macOS（Apple Silicon / Intel）**：提供 `.dmg` 与 `.pkg` 图形安装包，首次连接会按提示注册本地后台守护服务，之后无需每次输密码；后续拖拽新版 `.dmg` 覆盖 `/Applications/NexusWAN.app` 升级时，客户端会自动校验二进制哈希并在界面顶部提示一键同步热更新后台 `nexuswan-daemon` 与 `nexuswan` CLI（使用 `.pkg` 安装包则会在安装阶段自动完成覆盖升级）。
  > **关于 macOS 未签名安全拦截的说明**：由于目前未附带 Apple 付费开发者证书公证签名，首次安装或打开客户端（以及后台守护进程）时，macOS 会提示「无法验证开发者 / 未打开」。请打开 **「系统设置 → 隐私与安全性」**，滑到底部安全性区域点击 **「仍要打开」/「允许运行」**（因包含主程序与守护进程等多个可执行组件，首次安装启动过程中可能需要**多次**前往系统设置点击允许）；你也可以在终端执行 `sudo spctl --master-disable`（macOS 15+ 为 `sudo spctl --global-disable`）将允许来源切换为 **「任何来源」**，或执行 `sudo xattr -rd com.apple.quarantine /Applications/NexusWAN.app` 直接移除隔离标记。
- **Android（arm64-v8a）**：可在面板「客户端下载」页直接手机扫码下载 `.apk` 安装。

### macOS 命令行客户端（CLI `tar.gz` 归档包）

如果你在 macOS 上更习惯纯终端操作，可下载对应芯片架构的 CLI 归档包（Apple Silicon 为 `arm64`，Intel 为 `x86_64`）并按以下步骤安装：

```bash
# 1. 解压下载的 CLI 归档包（文件名版本号与架构按实际下载文件调整）
tar zxf nexuswan-cli-0.1.1-macos-arm64.tar.gz

# （可选推荐）提前清除 macOS Gatekeeper 隔离属性，避免后续多次弹窗拦截
xattr -c ./nexuswan ./nexuswan-daemon

# 2. 将 CLI 与后台守护进程安装到 /usr/local/bin
sudo mkdir -p /usr/local/bin
sudo install -m 755 ./nexuswan /usr/local/bin/nexuswan
sudo install -m 755 ./nexuswan-daemon /usr/local/bin/nexuswan-daemon

# 3. 注册并启动 macOS 系统后台守护服务（launchd）
sudo nexuswan service install

# 4. 使用面板生成的一次性接入链接加入专网（后台服务就绪后，日常命令无需加 sudo）
nexuswan join "nexuswan://enroll?server=..."

# 查看隧道状态、同网节点延迟或开关连接
nexuswan status
nexuswan peers --ping
nexuswan down
nexuswan up
```

> **macOS 安全放行提示**：由于二进制文件没有 Apple 开发者签名证书，若未提前执行 `xattr -c`，在首次执行 `nexuswan` 和 `sudo nexuswan service install` 启动 `nexuswan-daemon` 时会分别被系统拦截。此时请前往 **「系统设置 → 隐私与安全性」** 底部，依次对 `nexuswan` 与 `nexuswan-daemon` **多次点击「仍要打开 / 允许运行」**（或在系统中切换为允许 **「任何来源」**），放行后再重新运行对应命令即可。

### Linux 命令行客户端（无桌面服务器）

在面板下载安装 `nexuswan-cli` 的 `.deb` 包（或解压静态二进制包）后，常用命令如下：

```bash
# 方式一：用面板生成的接入链接直接入网（同时支持 WireGuard 接入码与 Tailscale 预授权密钥）
sudo nexuswan join 'nexuswan://enroll?server=...'

# 方式二：用面板账号密码交互式登录并选择 WireGuard 或 Tailscale 专网（支持两步验证账号）
sudo nexuswan login --server https://wan.example.com --user admin

# 查看本机已注册的所有虚拟专网及当前连接状态、P2P 直连/DERP 状态与配额信息
nexuswan list
nexuswan status

# 查看同专网其他设备在线状态并并发测试延迟
nexuswan peers --ping

# 按专网名称或 UUID 一键切换虚拟专网（若本机尚未注册该专网会自动引导认证接入）
sudo nexuswan up "P2P"

# 临时断开隧道 / 重新连接当前专网
sudo nexuswan down
sudo nexuswan up

# 彻底退出专网并清理本机保存的配置与私钥
sudo nexuswan leave
```

### Docker 容器运行客户端

适合群晖、飞牛、Unraid 等不便直接装系统包但有 Docker 的环境（详细 `docker-compose.yml` 模板可直接从面板「客户端下载 → Linux & Docker」复制）：

```bash
docker run -d \
  --name nexuswan-client \
  --restart unless-stopped \
  --network host \
  --cap-add NET_ADMIN \
  --cap-add NET_RAW \
  --device /dev/net/tun:/dev/net/tun \
  -v nexuswan_state:/var/lib/nexuswan \
  -e NEXUS_ENROLL_URI="nexuswan://enroll?server=..." \
  ghcr.io/nexuswan/nexuswan-client:latest

# 查看容器内组网状态
docker exec nexuswan-client nexuswan status
```

---

## 几个实用功能的补充说明

- **打通局域网段（子网路由）**：如果你想在外面直接访问家里局域网（比如 `192.168.50.0/24`）下的 NAS、打印机或路由器后台，只需要在家里任意一台在线的 Linux / macOS / Docker 客户端所在的专网里，进入面板 **「子网路由」** 新增一条目标网段 `192.168.50.0/24`，下一跳选家里那台设备即可。客户端内置了用户态转发栈，不需要去目标机器上手动开 `ip_forward` 或配 `iptables` NAT。
- **通行密钥（Passkey）与两步验证**：在「个人设置」中可绑定手机验证器（TOTP + 一次性恢复码）和通行密钥。注意：**两步验证**在纯 IP 访问面板时就能正常使用；**通行密钥**受浏览器 WebAuthn 标准限制不支持纯 IP 地址，需要给面板套上 HTTPS 域名（或本地 `localhost` 访问）后才能绑定和免密登录。
- **多用户合租与配额控制**：在「用户与权限」可以创建用户和用户组，按资源路径分配权限，限制每个人的最大设备数、周期流量上限、默认上下行速率与到期时间；也可以在「兑换码」批量生成兑换码分发给朋友自助核销续期。
- **接口与脚本调用**：面板左侧内置了完整的 **「API 文档」**（含多语言调用代码生成和在线调试台），在「个人设置 → API 令牌」创建一个令牌就能用脚本自动化管理网络或对接外部系统。

---

## 反向代理配置与常见问题

### 面板左上角一直显示「连接中」，但各项功能都能正常使用？

- **状态判断条件**：面板左上角的指示灯检测的是浏览器与控制端之间的 **SSE（Server-Sent Events）实时推送长连接**（`GET /api/v1/events/stream`）是否收到了服务端发出的首帧 `event: stream.ready`。面板内所有的增删改查走的是普通 HTTP 短请求且自带定时轮询兜底，因此即便一直显示「连接中」也不影响任何业务功能，只是页面上的实时上下行速率和秒级上下线状态会退化为轮询刷新。
- **原因一：外层反向代理开启了响应缓冲（最常见）**
  `nexuswan-panel` 容器内置的 Nginx 已经针对 SSE 关闭了缓冲，但如果你在宿主机外层又套了一层 Nginx / 宝塔 / 1Panel / Cloudflare 等反向代理来配置 HTTPS 域名，外层默认的 `proxy_buffering on`（通常为 4KB～8KB 缓冲区）会把服务端刚连上时发出的百余字节 `stream.ready` 首帧攒在缓冲区里不吐给浏览器，导致前端一直收不到就绪事件。请在外层 Nginx 站点配置中为 SSE 与边缘节点 WebSocket 单独关闭缓冲并开启长连接透传：

  ```nginx
  # 1. 面板 SSE 实时状态流：必须关闭代理缓冲与 Gzip，否则左上角会一直停留在「连接中」
  location /api/v1/events/stream {
      proxy_pass http://127.0.0.1:8090;
      proxy_http_version 1.1;
      proxy_set_header Connection "";
      proxy_set_header Host $host;
      proxy_set_header X-Real-IP $remote_addr;
      proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
      proxy_set_header X-Forwarded-Proto $scheme;
      proxy_buffering off;
      proxy_cache off;
      gzip off;
      chunked_transfer_encoding off;
      proxy_read_timeout 3600s;
  }

  # 2. 边缘网关 Agent WebSocket 控制通道（若边缘节点也通过该反代域名回连）
  location /api/v1/agent/stream {
      proxy_pass http://127.0.0.1:8090;
      proxy_http_version 1.1;
      proxy_set_header Upgrade $http_upgrade;
      proxy_set_header Connection "upgrade";
      proxy_set_header Host $host;
      proxy_set_header X-Real-IP $remote_addr;
      proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
      proxy_read_timeout 3600s;
      proxy_send_timeout 3600s;
  }

  # 3. Tailscale 官方客户端 ts2021 Noise 协议升级通道（使用 Tailscale 专网时必配）
  location = /ts2021 {
      proxy_pass http://127.0.0.1:8090;
      proxy_http_version 1.1;
      proxy_set_header Upgrade $http_upgrade;
      proxy_set_header Connection "upgrade";
      proxy_set_header Host $host;
      proxy_set_header X-Real-IP $remote_addr;
      proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
      proxy_set_header X-Forwarded-Proto $scheme;
      proxy_buffering off;
      proxy_read_timeout 3600s;
      proxy_send_timeout 3600s;
  }
  ```

- **原因二：网页长时间静置导致短期 Access Token 过期**
  普通 API 请求在遇到 `401` 时会自动使用 Refresh Token 续期，而浏览器原生 `EventSource` 重连时直接读取本地当前 `access_token`。如果页面长时间后台静置且未触发过普通请求续期，SSE 重连可能因旧凭证过期停留在「连接中」，此时刷新页面或点击页面内任意「刷新」按钮即可恢复「已连接」。

---

## 源码编译与自动构建

仓库已配置好 GitHub Actions 工作流（[`.github/workflows/ci-cd.yml`](./.github/workflows/ci-cd.yml)），推送代码到主分支或打 `v*` 标签时会自动同步版本号、构建多架构 Docker 镜像（`server`、`panel`、`agent`、`client`）以及 Linux（Debian / Ubuntu / OpenWrt）、Windows、macOS、Android 各平台安装包并发布到 GitHub Release。

如需在本地自行编译调试：

```bash
# 1. 编译后端与边缘节点 (Go 1.26+)
go build ./server/cmd/server
go build ./agent/cmd/agent

# 2. 编译前端管理面板与客户端界面 (Node.js 20+ & pnpm)
pnpm install
pnpm run build

# 3. 按平台打包客户端（脚本位于 deploy/ 目录）
./deploy/build-macos.sh arm64      # macOS (arm64 或 x86_64)
./deploy/build-linux.sh amd64      # Debian / Ubuntu (amd64 或 arm64)
./deploy/build-openwrt.sh x86_64   # OpenWrt 静态包与 .ipk (x86_64 或 aarch64)
./deploy/build-android.sh          # Android 签名 APK

# 统一修改全仓库版本号
pnpm run version:sync 0.2.0
```

---

## 反馈与贡献

再次提醒：本项目尚未经过严格的生产环境验证，请勿直接承载关键生产业务。使用中如果遇到任何 Bug、兼容性问题，或者有功能与代码上的优化建议，欢迎随时提 Issue 讨论或直接发起 Pull Request。
