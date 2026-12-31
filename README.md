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

> **Trademark & Non-Affiliation Notice**
>
> NexusWAN is an independent third-party open-source project and **is not affiliated with, endorsed by, sponsored by, or officially connected with Tailscale Inc. in any way**. "Tailscale" is a trademark of Tailscale Inc. (and "WireGuard" is a registered trademark of Jason A. Donenfeld); all references are strictly for describing protocol and client interoperability.

---

## What Is NexusWAN?

NexusWAN is a self-hosted **dual-engine (WireGuard + Tailscale)** virtual networking suite that brings together a **web control panel, distributed edge gateway/relay nodes, and cross-platform clients** in a single monorepo. It aims to solve common pain points when running your own private mesh network:

- Official setups require tedious manual key distribution, per-machine config edits, or complex external coordination/DERP deployments.
- When multiple devices or friends share a cloud VPS for networking, there is no built-in way to enforce per-user device limits, bandwidth caps, traffic quotas, or expiration dates.
- Reaching non-client devices on a home or lab LAN traditionally requires enabling kernel IP forwarding and configuring host `iptables` NAT rules by hand.

The platform is organized into three components:

1. **Control Plane & Web Panel (`server` + `panel`)**: Handles accounts, RBAC permissions, virtual network orchestration, config distribution, and traffic telemetry, plus an embedded `ts2021` coordination server compatible with official Tailscale clients (no external Headscale container needed). Requires no host network privileges and runs cleanly in standard Docker environments.
2. **Edge Gateway Agent (`agent`)**: Deployed on servers with a public IP. Connects outbound to the control plane to pull configuration and provides **WireGuard tunneling/rate-limiting** as well as **self-hosted Tailscale DERP TLS relaying + UDP STUN** (with automatic self-signed certificate fingerprint pinning so raw IP nodes work without domains). Can run co-located with the control plane or distributed across multiple regions.
3. **Cross-Platform Clients (NexusWAN Clients & Official Tailscale Apps)**: Join WireGuard networks via NexusWAN Desktop / Android / CLI / Docker clients, or join Tailscale networks directly from official Tailscale clients across any OS using a pre-auth key or interactive browser login.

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
3. Log in to your gateway server (or run directly on the same host for a single-server setup), execute the command, and open the configured **UDP & TCP port range** in your firewall / security group (default: `51820-51830/udp` for WireGuard & STUN, `51820-51830/tcp` for self-hosted Tailscale DERP TLS relay).
4. Within a few seconds, the node status in the panel will turn **Online**.

---

### 3. Create a Virtual Network & Enroll Devices

1. Open **Virtual Networks**, click **New Network**, select the online edge node and driver (**WireGuard** or **Tailscale**), and configure a virtual CIDR and listen port (e.g., `51820`).
2. Inside the network detail page, add devices depending on the selected protocol:
   - **WireGuard — Using NexusWAN Clients (Recommended)**: Click **Generate Enrollment Code** and copy the `nexuswan://...` URI or `nxwe_...` token into the client. Key generation, IP allocation, connection, and future subnet route updates are handled automatically.
   - **WireGuard — Using Standard WireGuard Clients**: Click **Add Device** (keys are generated locally in the browser; private keys are never uploaded to the server), then scan the QR code or download the `.conf` file for official WireGuard apps.
   - **Tailscale — Using Official Tailscale Clients**: Connect official Tailscale apps on Linux, macOS, Windows, iOS, Android, NAS, or routers with P2P NAT traversal and self-hosted Edge DERP relay:
     - **Pre-Auth Key**: Click **Pre-Auth Key** to issue a one-time or reusable `nxwts_...` key and run `tailscale up --login-server=https://your-panel-url --authkey=nxwts_... --accept-routes`.
     - **Interactive Browser Auth**: Run `tailscale up --login-server=https://your-panel-url --accept-routes` (or set the Custom Coordination Server URL in mobile/desktop GUI apps), then open the printed authorization URL in your browser to select a Tailscale network and approve the device.
     - **Subnet Route Discovery**: Advertised routes (`--advertise-routes=192.168.50.0/24`) automatically appear under **Subnet Routes** in the panel for one-click admin approval.

---

## Client Installation & Usage

The **Client Downloads** page in the web panel aggregates installers and setup guides for every platform (administrators can also customize download URLs to point to their own CDN or GitHub Releases).

### Desktop & Mobile
- **Windows (x64)**: Run the installer or extract the portable archive, then paste an enrollment URI or sign in with your panel account.
- **macOS (Apple Silicon / Intel)**: Available as `.dmg` and `.pkg` packages. On first connection, the app prompts to install a local background daemon so subsequent connections require no password prompts. When upgrading later by dragging a new `.dmg` over `/Applications/NexusWAN.app`, the app automatically verifies the daemon binary digest and prompts to hot-upgrade the background `nexuswan-daemon` and `nexuswan` CLI in one click (installing via `.pkg` upgrades both automatically during installation).
  > **Note on Unsigned macOS Gatekeeper Prompts**: Because release binaries are not currently signed/notarized with a paid Apple Developer certificate, macOS Gatekeeper will block the app or background binaries on first launch. Open **System Settings → Privacy & Security**, scroll down to the Security section, and click **Open Anyway / Allow** (since both the main client and `nexuswan-daemon` are separate executables, you may need to approve them **multiple times**). Alternatively, enable **Anywhere** via `sudo spctl --master-disable` (`sudo spctl --global-disable` on macOS 15+) or strip the quarantine attribute directly with `sudo xattr -rd com.apple.quarantine /Applications/NexusWAN.app`.
- **Android (arm64-v8a)**: Scan the QR code on the panel's **Client Downloads** page to download and install the `.apk`.

### macOS CLI Client (`tar.gz` Archive)

If you prefer running NexusWAN purely from the macOS terminal, download the CLI tarball matching your CPU architecture (`arm64` for Apple Silicon, `x86_64` for Intel) and install it as follows:

```bash
# 1. Extract the CLI archive (adjust version and architecture to match your downloaded file)
tar zxf nexuswan-cli-0.1.1-macos-arm64.tar.gz

# (Optional, recommended) Clear macOS Gatekeeper quarantine attributes upfront to avoid repeated prompts
xattr -c ./nexuswan ./nexuswan-daemon

# 2. Install the CLI and daemon binaries into /usr/local/bin
sudo mkdir -p /usr/local/bin
sudo install -m 755 ./nexuswan /usr/local/bin/nexuswan
sudo install -m 755 ./nexuswan-daemon /usr/local/bin/nexuswan-daemon

# 3. Register and start the background launchd system service
sudo nexuswan service install

# 4. Join a virtual network using an enrollment URI (no sudo needed once the daemon service is running)
nexuswan join "nexuswan://enroll?server=..."

# Common status and tunnel control commands
nexuswan status
nexuswan peers --ping
nexuswan down
nexuswan up
```

> **macOS Gatekeeper Approval Reminder**: Without an Apple Developer signature, if you skip `xattr -c` above, macOS will intercept both `nexuswan` and `nexuswan-daemon` separately on first execution. Go to **System Settings → Privacy & Security** and click **Open Anyway / Allow** for each binary (multiple approvals required), or switch allowed sources to **Anywhere**, then re-run the command.

### Linux CLI Client (Headless Servers)

After installing the `nexuswan-cli` `.deb` package (or extracting the static binary tarball), common commands include:

```bash
# Option 1: Join with an enrollment URI (supports both WireGuard tokens and Tailscale Pre-Auth Keys)
sudo nexuswan join 'nexuswan://enroll?server=...'

# Option 2: Interactive login with panel credentials to pick a WireGuard or Tailscale network (supports 2FA)
sudo nexuswan login --server https://wan.example.com --user admin

# List all saved network profiles or show current tunnel, P2P/DERP status, throughput, and quota usage
nexuswan list
nexuswan status

# List peers in the same network and run concurrent latency pings
nexuswan peers --ping

# Switch to another virtual network by name or UUID (prompts to authenticate & enroll if not yet registered locally)
sudo nexuswan up "P2P"

# Temporarily disconnect / reconnect the active tunnel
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

## Reverse Proxy Setup & Troubleshooting

### Why does the top-left indicator stay on "Connecting" while the panel works normally?

- **How the indicator works**: The status dot in the top-left corner tracks the **Server-Sent Events (SSE) live stream** (`GET /api/v1/events/stream`) and switches to **Connected** only after the browser receives the initial `event: stream.ready` frame. All CRUD actions in the panel use standard HTTP requests with periodic polling fallbacks, so everything continues to function even if SSE is blocked—only sub-second live bitrate and online/offline pushes fall back to polling.
- **Cause 1: Response buffering on an outer reverse proxy (most common)**
  While the Nginx instance inside `nexuswan-panel` disables buffering for SSE out of the box, placing an external Nginx / Caddy / Cloudflare reverse proxy in front of the container with default `proxy_buffering on` (4KB–8KB buffer) will hold back the ~100-byte `stream.ready` frame instead of flushing it to the browser immediately. Disable proxy buffering for the SSE endpoint (and pass WebSocket upgrades for edge agents) in your outer Nginx config:

  ```nginx
  # 1. Panel realtime SSE stream: disable buffering & gzip so stream.ready flushes immediately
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

  # 2. Edge Agent WebSocket control channel (if agents also connect via this domain)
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

  # 3. Official Tailscale ts2021 Noise protocol upgrade channel (required for Tailscale networks)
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

- **Cause 2: Expired short-lived Access Token after long idle periods**
  Standard API calls automatically refresh expired access tokens via the refresh token on `401`, whereas browser `EventSource` reconnects reuse the currently stored `access_token`. After a long idle tab session without API activity, reloading the page or clicking any **Refresh** button in the UI will renew the token and restore the **Connected** status.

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
