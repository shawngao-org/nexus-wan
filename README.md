<div align="center">
  <img src="./panel/public/logo.png" width="76" alt="NexusWAN" />
  <h1>NexusWAN</h1>
  <p>Self-Hosted Mesh VPN Control Panel, Multi-Node Edge Gateways &amp; Cross-Platform Clients</p>
  <p><strong>English</strong> | <a href="./README.zh-CN.md">简体中文</a></p>
</div>

---

> **Project Status Notice**
>
> This project is currently in early development and active iteration. **It has not been sufficiently battle-tested in production environments and is not recommended for critical production workloads.** If you encounter issues, have suggestions, or would like to contribute, Issues and Pull Requests are warmly welcome.

> **Legal & Compliance Disclaimer (Required Reading)**
>
> This project is provided strictly as an open-source networking tool intended solely for lawful scenarios such as interconnecting personal devices, HomeLabs, remote development/operations, and legitimate internal corporate private networks.
>
> **Any unauthorized, improper, or unlawful use in violation of applicable local laws and regulations is strictly prohibited** (including but not limited to unlawful cross-border proxying, unlicensed commercial network services, unauthorized network intrusion, or distribution of illegal content). All consequences and legal liabilities arising from improper use rest solely with the user; the project authors and contributors assume no liability whatsoever.

---

## What Is NexusWAN?

NexusWAN is a self-hosted virtual networking suite built on WireGuard that brings together a **web control panel, distributed edge gateway nodes, and cross-platform clients** in a single monorepo. It aims to solve common pain points when running your own private mesh network:

- Official WireGuard setups require tedious manual key distribution and config edits across every machine whenever topologies change.
- When multiple devices or friends share a cloud VPS for networking, there is no built-in way to enforce per-user device limits, bandwidth caps, traffic quotas, or expiration dates.
- Reaching non-client devices on a home or lab LAN traditionally requires enabling kernel IP forwarding and configuring host `iptables` NAT rules by hand.

The platform is organized into three components:

1. **Control Plane & Web Panel (`server` + `panel`)**: Handles accounts, RBAC permissions, virtual network orchestration, config distribution, and traffic telemetry. Requires no host network privileges and runs cleanly in standard Docker environments.
2. **Edge Gateway Agent (`agent`)**: Deployed on servers with a public IP. Connects outbound to the control plane to pull configuration and handles actual WireGuard tunneling, rate limiting, and firewall/ACL enforcement. Can run co-located with the control plane or distributed across multiple regions.
3. **Cross-Platform Clients (Desktop / Android / Linux CLI / OpenWrt / Docker)**: Join a virtual network in one step using a one-time enrollment link or panel credentials, with automatic background hot-sync for routes and subnet changes.

---

## Quick Start

### 1. Start the Control Plane & Web Panel

On a Linux server with Docker and Docker Compose installed, clone the repository and prepare the environment file:

```bash
git clone https://github.com/shawngao-org/nexus-wan.git
cd nexus-wan
cp .env.example .env
```

Edit `.env` and update at least the following fields (never keep default secrets in live deployments):

- `DB_PASS`: PostgreSQL database password
- `APP_MASTER_KEY`: Server master encryption key (random string, at least 32 characters)
- `JWT_SECRET`: Session JWT signing secret (random string, at least 32 characters)
- `PANEL_PORT`: Web panel listening port (default: `8090`)
- `PUBLIC_SERVER_URL`: External URL of the panel reachable by clients and edge agents (e.g., `https://wan.example.com` or `http://<YOUR_PUBLIC_IP>:8090`)

Start the stack:

```bash
docker compose up -d
```

Once running, open `http://<SERVER_IP>:8090` in your browser:

- Default admin username: `admin`
- Default admin password: `NexusWAN@2026!` (or whatever you set in `BOOTSTRAP_ADMIN_PASS`)

**Recommended first steps after logging in:**
1. Go to **Account Settings** in the sidebar to change the default admin password (and enable two-factor authentication).
2. Go to **System & Audit → Access & Node Settings** to verify that the **Public Server URL** points to a real domain or public IP reachable by both clients and edge nodes.

---

### 2. Deploy an Edge Gateway Node

1. Open **Edge Nodes** in the sidebar, click **New Node**, and enter the node name along with the gateway server's public IP or domain.
2. After creation, the panel displays ready-to-run `Docker Run` and `Docker Compose` commands tailored for that node.
3. Log in to your gateway server (or run directly on the same host for a single-server setup), execute the command, and open the configured **UDP port range** in your firewall / security group (default: `51820-51830/udp`).
4. Within a few seconds, the node status in the panel will turn **Online**.

---

### 3. Create a Virtual Network & Enroll Devices

1. Open **Virtual Networks**, click **New Network**, select the online edge node, and configure a virtual CIDR (e.g., `10.100.0.0/24`) and listen port (e.g., `51820`).
2. Inside the network detail page, add devices in either of two ways:
   - **Using NexusWAN Clients (Recommended)**: Click **Generate Enrollment Code** and copy the `nexuswan://...` URI or `nxwe_...` token into the client. Key generation, IP allocation, connection, and future subnet route updates are handled automatically.
   - **Using Standard WireGuard Clients**: Click **Add Device** (keys are generated locally in the browser; private keys are never uploaded to the server), then scan the QR code or download the `.conf` file for official WireGuard apps (useful for platforms such as iOS).

---

## Client Installation & Usage

The **Client Downloads** page in the web panel aggregates installers and setup guides for every platform (administrators can also customize download URLs to point to their own CDN or GitHub Releases).

### Desktop & Mobile
- **Windows (x64)**: Run the installer or extract the portable archive, then paste an enrollment URI or sign in with your panel account.
- **macOS (Apple Silicon / Intel)**: Available as `.dmg` and `.pkg` packages. On first connection, the app prompts to install a local background daemon so subsequent connections require no password prompts.
- **Android (arm64-v8a)**: Scan the QR code on the panel's **Client Downloads** page to download and install the `.apk`.

### Linux CLI Client (Headless Servers)

After installing the `nexuswan-cli` `.deb` package (or extracting the static binary tarball), common commands include:

```bash
# Option 1: Join with a one-time enrollment URI (enables auto-connect on boot by default)
sudo nexuswan join 'nexuswan://enroll?server=...'

# Option 2: Interactive login with panel credentials (supports 2FA accounts)
sudo nexuswan login --server https://wan.example.com --user admin

# Show current tunnel status, assigned IP, live throughput, and quota usage
nexuswan status

# List peers in the same network and run concurrent latency pings
nexuswan peers --ping

# Temporarily disconnect / reconnect the tunnel
sudo nexuswan down
sudo nexuswan up

# Leave the network and wipe locally stored config & private keys
sudo nexuswan leave
```

### Docker Client Container

Ideal for NAS devices (Synology, fnOS, Unraid, etc.) or environments where Docker is preferred over host packages (full `docker-compose.yml` templates are available under **Client Downloads → Linux & Docker** in the panel):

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

# Check tunnel status inside the container
docker exec nexuswan-client nexuswan status
```

---

## Notable Features

- **LAN Subnet Routing (Zero Host Config)**: To access LAN devices behind a home or office network (e.g., `192.168.50.0/24` for a NAS, printer, or router UI) without installing clients on them, simply add a **Subnet Route** for `192.168.50.0/24` in the panel and pick an online Linux / macOS / Docker client in that LAN as the next hop. The client includes a built-in userspace forwarding stack, so you do not need to manually enable `ip_forward` or write `iptables` NAT rules on the host.
- **Passkeys & Two-Factor Authentication**: Bind TOTP authenticator apps (with one-time recovery codes) and WebAuthn Passkeys under **Account Settings**. Note: **TOTP 2FA** works over plain IP addresses, whereas **Passkeys** require an HTTPS domain (or `localhost`) per browser WebAuthn specifications.
- **Multi-User Sharing & Quotas**: Create users and groups under **Users & Access** with path-based RBAC permissions, per-user device limits, periodic traffic quotas, default bandwidth caps, and expiration times. You can also generate redemption codes under **Redeem Codes** for self-service top-ups or renewals.
- **API & Automation**: The panel includes an integrated **API Docs** page with multi-language code snippets and an interactive playground. Create a token under **Account Settings → API Tokens** to automate network management or integrate with external systems.

---

## Building from Source & CI/CD

The repository ships with a GitHub Actions workflow ([`.github/workflows/ci-cd.yml`](./.github/workflows/ci-cd.yml)) that automatically bumps/syncs versions on main branch pushes or `v*` tags, builds multi-arch Docker images (`server`, `panel`, `agent`, `client`), and publishes installers for Linux (Debian / Ubuntu / OpenWrt), Windows, macOS, and Android to GitHub Releases.

To build locally:

```bash
# 1. Build Control-Plane Server & Edge Agent (Go 1.26+)
go build ./server/cmd/server
go build ./agent/cmd/agent

# 2. Build Web Panel & Desktop Client Frontend (Node.js 20+ & pnpm)
pnpm install
pnpm run build

# 3. Package platform-specific clients (scripts under deploy/)
./deploy/build-macos.sh arm64      # macOS (arm64 or x86_64)
./deploy/build-linux.sh amd64      # Debian / Ubuntu (amd64 or arm64)
./deploy/build-openwrt.sh x86_64   # OpenWrt static tarball & .ipk (x86_64 or aarch64)
./deploy/build-android.sh          # Signed Android APK

# Synchronize version numbers across the entire monorepo
pnpm run version:sync 0.2.0
```

---

## Feedback & Contributing

As a reminder, NexusWAN has not yet undergone rigorous production verification—please avoid deploying it for mission-critical production traffic. If you run into bugs, compatibility issues, or have ideas for improvements, feel free to open an Issue or submit a Pull Request.
