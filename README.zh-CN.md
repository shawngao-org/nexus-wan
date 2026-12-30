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

---

## 这是什么

NexusWAN 是一套基于 WireGuard 的自托管异地组网方案，把「管理面板 + 多地域网关节点 + 各平台客户端」整合到了一个仓库里，主要解决平时自建组网时常见的几个麻烦：

- 官方工具配置繁琐、改配置需要逐台机器手动改文件；
- 多台设备或几个朋友合租一台云服务器组网时，缺少按人限制设备数、带宽速率和流量的地方；
- 访问家里或机房内网其他没装客户端的设备时，传统方案还要去宿主机开内核转发、写 `iptables` 规则。

整套系统分为三个部分：

1. **控制端与面板（`server` + `panel`）**：负责账号权限、专网拓扑编排、配置下发和流量统计，本身不需要网卡特权，普通 Docker 环境就能跑。
2. **边缘网关节点（`agent`）**：部署在有公网 IP 的服务器上，主动连接控制端拉取配置，负责实际的 WireGuard 隧道转发、限速与访问控制。可以和控制端装在同一台机器，也可以分散部署在多台不同地区的机器上。
3. **客户端（桌面端 / Android / Linux 命令行 / OpenWrt / Docker）**：通过一条一次性接入链接或面板账号就能直接入网，路由和网段变更会自动在后台热同步。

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
3. 登录你的网关服务器（如果单机使用，直接在本机执行即可），粘贴命令运行，并在服务器防火墙/安全组放行对应的 **UDP 端口段**（默认 `51820-51830/udp`）。
4. 几秒钟后面板上的节点状态变成「在线」，说明网关已经连上控制端。

---

### 3. 创建虚拟专网并接入设备

1. 进入 **「虚拟专网」** 点击 **「新建专网」**，选择刚才上线的边缘节点，设置虚拟网段（例如 `10.100.0.0/24`）和监听端口（例如 `51820`）。
2. 点进新建好的专网详情页，有两种方式添加设备：
   - **使用本项目客户端（推荐）**：点击 **「生成接入码」**，复制生成的 `nexuswan://...` 接入链接或 `nxwe_...` 接入码，粘贴到客户端里即可自动完成密钥生成、IP 分配和连接，后续子网路由变更也会自动同步。
   - **使用标准 WireGuard 客户端**：点击 **「添加设备」**（密钥在浏览器本地生成，私钥不会上传服务端），扫码或下载 `.conf` 配置文件导入官方 WireGuard 客户端（适合 iOS 等暂未提供独立客户端的平台）。

---

## 客户端安装与常用操作

面板左侧 **「客户端下载」** 页面汇总了所有平台的安装包与操作指引（管理员也可以在后台把下载链接替换成自己的 CDN 或 GitHub Release 地址）。

### 桌面端与移动端
- **Windows（x64）**：运行安装包或解压便携版，粘贴接入链接或用面板账号登录选网即可连接。
- **macOS（Apple Silicon / Intel）**：提供 `.dmg` 与 `.pkg` 安装包，首次连接会按提示注册本地后台守护服务，之后无需每次输密码。
- **Android（arm64-v8a）**：可在面板「客户端下载」页直接手机扫码下载 `.apk` 安装。

### Linux 命令行客户端（无桌面服务器）

在面板下载安装 `nexuswan-cli` 的 `.deb` 包（或解压静态二进制包）后，常用命令如下：

```bash
# 方式一：用面板生成的一次性接入链接直接入网（默认开启开机自连）
sudo nexuswan join 'nexuswan://enroll?server=...'

# 方式二：用面板账号密码交互式登录并选择专网（支持两步验证账号）
sudo nexuswan login --server https://wan.example.com --user admin

# 查看当前连接状态、分配 IP、实时速率与配额信息
nexuswan status

# 查看同专网其他设备在线状态并并发测试延迟
nexuswan peers --ping

# 临时断开隧道 / 重新连接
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
