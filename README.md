# RProxy

[![Tests](https://github.com/erdemsarigh/rproxy/actions/workflows/test.yml/badge.svg)](https://github.com/erdemsarigh/rproxy/actions/workflows/test.yml)
[![MIT license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Node.js 22 or newer](https://img.shields.io/badge/node-%3E%3D22-blue)](#requirements)

RProxy is a self-hosted reverse proxy that publishes any `IP:port` on your local network as an HTTPS subdomain of your own domain. You manage it from a web panel or the command line.

```
https://demo.dev.example.com  ->  router :443  ->  Caddy (optional)  ->  RProxy  ->  http://192.168.1.20:3000
```

You set up one wildcard DNS record and one port forwarding rule. After that, publishing an app takes one command, with no further changes to DNS, the router or Caddy:

```console
$ rproxy expose 192.168.1.20:3000 --name demo
```

![Publishing one app from the command line and another from the web panel](docs/demo.gif)

**No server of your own?** Use the [hosted service](#hosted-service-rproxyapp) at [rproxy.app](https://rproxy.app): `npx rproxy-app 3000`

**Contents:** [Is it for you?](#is-it-for-you) · [Hosted service](#hosted-service-rproxyapp) · [Features](#features) · [Requirements](#requirements) · [Choose a mode](#choose-a-mode) · [Installation](#installation) · [Usage](#usage) · [CLI reference](#cli-reference) · [HTTP API](#http-api) · [Configuration](#configuration) · [Security](#security) · [Limitations](#limitations) · [Troubleshooting](#troubleshooting) · [Development](#development)

## Is it for you?

RProxy fits if you have a public IP address and a domain, and you often publish and close apps that run on different machines at home or in the office. Something else fits better if:

| Your situation | Use instead |
|---|---|
| You have no public IP address, or you cannot forward ports (CGNAT) | [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-apps/), or [frp](https://github.com/fatedier/frp) or [Pangolin](https://github.com/fosrl/pangolin) with a small VPS |
| You need raw TCP or UDP | [frp](https://github.com/fatedier/frp) |
| You have a few sites that rarely change | [Caddy](https://caddyserver.com) on its own |
| You want to share one local port for a while, with nothing to set up | The [hosted service](#hosted-service-rproxyapp) below |

## Hosted service (rproxy.app)

[rproxy.app](https://rproxy.app) gives a port on your computer a public HTTPS address, with no server, domain or account of your own. It is a separate service whose server code is not in this repository. The rest of this README is about the self-hosted version.

```bash
npx rproxy-app 3000

# Ask visitors for a password
npx rproxy-app 3000 --user guest --password secret123
```

The address is assigned to your computer and stays the same each time. The free plan allows 3 tunnels at once, 20,000 requests and 1 GB of data a month, and shows browser visitors a warning page first. To choose the name, sign up for free with GitHub or Google at [account.rproxy.app](https://account.rproxy.app). All options are on the [npm page](https://www.npmjs.com/package/rproxy-app).

**Using an AI agent?** Give it [llm.txt](llm.txt), also at [rproxy.app/llm.txt](https://rproxy.app/llm.txt). It explains how to publish a local port, with every option, limit and error.

## Features

**Publishing**

- Publish apps running on any machine the RProxy server can reach, over HTTP or HTTPS.
- Choose the subdomain, or let RProxy generate one such as `p3000-a1b2c3`.
- Protect an app with a username and password.
- Set an expiry time, after which the app closes by itself.
- Turn an app off and on again without losing its settings.

**Proxying**

- WebSocket, streaming responses and large uploads work, with no limit on request duration.
- Apps receive the visitor's address and the public hostname in `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto` and `X-Real-IP`.
- The `Host` header can be rewritten for development servers that reject unknown hosts, such as Vite.
- Redirects to the app's internal address are rewritten to the public one.
- Targets with a self-signed HTTPS certificate are supported.

**Certificates and DNS**

- Runs behind an existing Caddy server, or listens on port 443 itself.
- On its own, it gets and renews a Let's Encrypt wildcard certificate through Cloudflare DNS.
- It can create the wildcard DNS record in Cloudflare for you.

**Management**

- The web panel shows whether each target is reachable, its request count, recent requests, and DNS and certificate status.
- The CLI works from any machine on your network, and has JSON output for scripts.
- State is kept in plain JSON files. There is no database, no build step, and a single runtime dependency.

## Requirements

- Node.js 22 or newer, or Docker on Linux
- A public static IPv4 address, and a router where you can forward ports
- A domain with a wildcard DNS record. `standalone` mode needs the domain's DNS to be on Cloudflare.

## Choose a mode

| | `caddy` (default) | `standalone` |
|---|---|---|
| Listens on port 443 | Your existing Caddy | RProxy |
| Certificates | Caddy gets one per subdomain, on the first visit | RProxy gets a single wildcard certificate (Let's Encrypt, DNS-01) |
| Cloudflare API token | Optional, only to create the DNS record | Required |
| Your existing Caddy sites | Keep working | Cannot share port 443 on the same machine |

Use `caddy` mode if Caddy already serves other sites.

In `caddy` mode, every subdomain name appears in the public Certificate Transparency logs, and Let's Encrypt limits [how many new certificates](https://letsencrypt.org/docs/rate-limits/) a domain can get per week. In `standalone` mode the certificate only names `*.your-domain`.

## Installation

The examples use `dev.example.com`, so apps are published under `*.dev.example.com`.

### 1. DNS

Add an A record:

| Field | Value |
|---|---|
| Name | `*.dev` (or `*` to publish directly under `example.com`) |
| Content | Your static IP address |
| Proxy status (Cloudflare) | **DNS only** |

If you give `rproxy init` a Cloudflare API token and your static IP, RProxy creates this record. It never changes an existing, different record unless you run `rproxy dns sync --force`.

### 2. Router

Forward TCP ports 80 and 443 to the machine that listens on 443 (Caddy or RProxy).

**Do not forward ports 7080 and 8088.** 7080 is the management panel, and 8088 is the plain HTTP port that Caddy talks to.

### 3. RProxy

On Linux with systemd:

```bash
sudo git clone https://github.com/erdemsarigh/rproxy /opt/rproxy
cd /opt/rproxy
sudo npm ci --omit=dev
sudo ln -s /opt/rproxy/bin/rproxy.js /usr/local/bin/rproxy

sudo useradd --system --home /var/lib/rproxy rproxy
sudo install -d -o rproxy -g rproxy -m 700 /var/lib/rproxy
sudo -u rproxy env RPROXY_HOME=/var/lib/rproxy rproxy init

sudo cp deploy/rproxy.service /etc/systemd/system/
sudo systemctl enable --now rproxy
```

Node.js must be installed system-wide, because the service cannot read a version installed in a home directory.

With Docker on Linux:

```bash
git clone https://github.com/erdemsarigh/rproxy
cd rproxy
docker compose run --rm rproxy init
docker compose up -d
docker compose exec rproxy rproxy expose 192.168.1.20:3000 --name demo
```

The container uses the host's network, so the ports are the same as without Docker. Keep it that way: on a Docker bridge network, internet visitors can look like local ones to the panel.

On Windows or macOS, or just to try it:

```bash
git clone https://github.com/erdemsarigh/rproxy
cd rproxy
npm ci
node bin/rproxy.js init
node bin/rproxy.js serve
```

`init` asks for the domain, the mode, your static IP, a Cloudflare API token and an admin password of at least 10 characters. For an unattended setup, pass them as options:

```bash
rproxy init --domain dev.example.com --mode caddy --public-ip 203.0.113.10 --password 'a-long-password'
```

`--cf-token` and `--email` (for Let's Encrypt) are also available. `--staging` uses the Let's Encrypt test server. `--force` replaces an existing configuration and keeps your published apps.

### 4. Caddy (`caddy` mode only)

Run `rproxy caddy` with the same user and `RPROXY_HOME` as `init`. It prints two blocks for your Caddyfile:

```caddyfile
# Merge into the global options block at the top of the file
{
	on_demand_tls {
		ask http://127.0.0.1:7080/api/tls-check
	}
}

# Add at the end of the file
https:// {
	tls {
		on_demand
	}
	reverse_proxy 127.0.0.1:8088
}
```

Then reload Caddy. Sites you already defined take priority, and everything else goes to RProxy. Caddy only requests certificates for subdomains that are currently published.

- If Caddy runs on another machine or in Docker, use `rproxy caddy --host <RProxy machine's IP>`.
- If your Caddyfile already has an `https://` or `*.your-domain` block, edit that block instead of adding a second one.

## Usage

### Web panel

Open `http://<server-ip>:7080` from your local network and sign in with the admin password. You can publish, edit, turn off and delete apps, copy their addresses, and watch recent requests.

### Command line

To use the CLI from your development machine, clone the repository there, run `npm ci && npm link`, and connect once:

```bash
rproxy login http://192.168.1.10:7080
```

Then publish something:

```bash
# Port 3000 on this machine, with a random name
rproxy expose 3000

# An app on another machine: https://demo.dev.example.com
rproxy expose 192.168.1.20:3000 --name demo

# With a password, closing after 8 hours
rproxy expose 192.168.1.20:3000 -n client -u guest -p 'secret123' -e 8h

# A device with a self-signed HTTPS certificate
rproxy expose https://192.168.1.5:8443 -n nas --insecure
```

And manage it:

```bash
rproxy list
rproxy update demo --expires 2h
rproxy disable demo
rproxy enable demo
rproxy logs demo
rproxy remove demo
```

RProxy connects to your app over the network, so an app on another machine must listen on `0.0.0.0`, not only on `localhost`. For Vite, run `vite --host`.

## CLI reference

### Publishing

| Command | Description |
|---|---|
| `rproxy expose <target> [options]` | Publish an app. Alias: `add` |
| `rproxy list` | List published apps and their state. Alias: `ls` |
| `rproxy update <name> [options]` | Change a published app |
| `rproxy enable <name>` / `disable <name>` | Turn an app on or off |
| `rproxy remove <name>` | Delete a published app. Alias: `rm` |
| `rproxy logs [name]` | Show recent requests |

A target is a port on this machine (`3000`), an `IP:port` (`192.168.1.20:3000`) or a URL (`https://192.168.1.20:8443`).

| Option for `expose` and `update` | Description |
|---|---|
| `-n`, `--name <name>` | Subdomain. Random if omitted from `expose` |
| `-p`, `--password <password>` | Ask visitors for a password, at least 6 characters |
| `-u`, `--user <name>` | Username that goes with the password. Default: `dev` |
| `-e`, `--expires <time>` | Close after this time: `30m`, `2h`, `7d` |
| `-d`, `--description <text>` | A note shown in the panel |
| `--host-header target` | Send the target's own address as `Host`. `preserve` restores the default |
| `--insecure` | Do not verify the target's HTTPS certificate |

`update` also accepts `--target <target>`, `--no-password`, `--no-expires` and `--secure`, which turns certificate verification back on.

### Server and setup

| Command | Description |
|---|---|
| `rproxy init` | Configure the server for the first time |
| `rproxy serve` | Run the server |
| `rproxy caddy [--host <ip>]` | Print the Caddyfile blocks |
| `rproxy login <url>` / `logout` | Connect this machine's CLI to a server, or disconnect it |
| `rproxy status` | Show DNS and certificate status |
| `rproxy dns sync [--force]` | Create the wildcard A record in Cloudflare |
| `rproxy cert renew` | Renew the certificate now (`standalone` mode) |
| `rproxy passwd` | Change the admin password |
| `rproxy reset-password` | Set a new admin password on the server while the service is stopped |

`expose`, `list`, `logs` and `status` accept `--json`.

## HTTP API

The panel and the CLI use the same JSON API on port 7080. Get a token with the admin password, then send it as a bearer token:

```bash
curl http://192.168.1.10:7080/api/login \
  -H 'content-type: application/json' \
  -d '{"password":"<admin password>","cli":true,"label":"my-script"}'

curl http://192.168.1.10:7080/api/routes \
  -H 'authorization: Bearer <token>' \
  -H 'content-type: application/json' \
  -d '{"target":"192.168.1.20:3000","subdomain":"demo","expiresIn":"2h"}'
```

| Endpoint | Description |
|---|---|
| `GET /api/routes` | List published apps |
| `POST /api/routes` | Publish an app |
| `PATCH /api/routes/<id or name>` | Change an app |
| `DELETE /api/routes/<id or name>` | Delete an app |
| `GET /api/health` | Check whether the targets are reachable |
| `GET /api/logs` | Recent requests, `?route=<name>` to filter |
| `GET /api/status`, `GET /api/dns` | Server, certificate and DNS status |

`POST` and `PATCH` accept `target`, `subdomain`, `description`, `enabled`, `hostHeader` (`preserve` or `target`), `insecureTls`, `expiresIn` and `auth` (`{"username", "password"}`, or `null` to remove it). Requests with a body must be `application/json`.

## Configuration

RProxy keeps its files in `RPROXY_HOME`, which defaults to `~/.rproxy`:

| File | Contents |
|---|---|
| `config.json` | Server settings. Edit by hand, then restart the service |
| `state.json` | Published apps, password hashes and CLI token hashes. Written by RProxy |
| `cli.json` | The server this machine's CLI is connected to |
| `certs/` | Certificate and Let's Encrypt account (`standalone` mode) |

The main settings in `config.json`:

| Setting | Default | Description |
|---|---|---|
| `domain` | | Apps are published under `*.domain` |
| `mode` | | `caddy` or `standalone` |
| `publicIp` | `null` | Your static IP, used to create and check the DNS record |
| `proxy.bind` | `0.0.0.0` | Address the proxy listens on |
| `proxy.httpPort` | `8088` (`caddy`), `80` (`standalone`) | HTTP port |
| `proxy.httpsPort` | `443` | HTTPS port (`standalone` mode) |
| `proxy.trustedProxies` | `["loopback", "private"]` (`caddy`), `[]` (`standalone`) | Networks whose `X-Forwarded-For` is trusted: IP, CIDR, `loopback`, `private` or `cloudflare` |
| `admin.bind`, `admin.port` | `0.0.0.0`, `7080` | Address and port of the panel and API |
| `admin.allowedNetworks` | `["loopback", "private"]` | Networks that can use the panel and API |
| `admin.allowPublic` | `false` | Allow the panel to be opened through a published address |
| `cloudflare.apiToken` | `""` | Cloudflare API token |

The `RPROXY_CF_TOKEN` environment variable overrides `cloudflare.apiToken`, so the token does not have to be stored in the file.

**Using Cloudflare's proxy (orange cloud):** to see real visitor addresses, add `"cloudflare"` to `proxy.trustedProxies` in `standalone` mode, or set Caddy's own `trusted_proxies` in `caddy` mode. Cloudflare's free certificate covers `*.example.com` but not `*.dev.example.com`.

## Security

- **An app without a password is open to anyone who has its address.** Development servers often expose source code and error details, so use a password and an expiry time.
- The panel and API only answer private network addresses, and refuse requests that arrive through a published address. The `private` range includes `100.64.0.0/10`, which Tailscale uses.
- The panel uses plain HTTP on your local network.
- Passwords are stored as salted scrypt hashes. Ten wrong attempts from one address block it for up to five minutes.
- Turning off, changing or deleting an app also cuts its open connections, including WebSockets.
- Limit the Cloudflare token to the zone you use, with `Zone:Read` and `DNS:Edit` permissions.

## Limitations

- HTTP, HTTPS and WebSocket only. Raw TCP and UDP are not supported.
- One domain and one admin password per server.
- Names are a single level: `demo.dev.example.com` works, `a.demo.dev.example.com` does not.
- The last 500 requests and the request counts are kept in memory, and are cleared on restart.

## Troubleshooting

| Problem | Cause and fix |
|---|---|
| Works from outside, not from home | Your router does not support NAT loopback. In your local DNS, point `*.dev.example.com` to the server's local IP. |
| 502 or 504 error page | The app is not running, only listens on `localhost`, or is blocked by a firewall. |
| "This host is not allowed" (Vite) | Run `rproxy update <name> --host-header target`. |
| TLS error in `caddy` mode | The app is turned off or does not exist, ports 80 and 443 are not forwarded, or Caddy cannot reach the `ask` address. |
| No certificate in `standalone` mode | `rproxy status` shows the reason. Use `init --staging` while testing. |
| Forgotten admin password | Stop the service, run `rproxy reset-password` with the same user and `RPROXY_HOME` as `init`, then start it again. |

## Development

```bash
npm ci
npm test
```

| Path | Contents |
|---|---|
| `src/proxy.js` | Proxy core |
| `src/admin.js` | Panel server and API |
| `src/certs.js`, `src/cloudflare.js` | Certificates and DNS |
| `src/cli.js` | Command line |
| `public/` | Web panel |
| `site/` | Landing page for [rproxy.app](https://rproxy.app) |
| `llm.txt` | Instructions for AI agents, the same file as `site/llm.txt` |
| `test/` | Tests |
| `Dockerfile`, `compose.yaml` | Docker setup |

Report bugs and suggest features in [Issues](https://github.com/erdemsarigh/rproxy/issues). To send a change, see [CONTRIBUTING.md](CONTRIBUTING.md).

If RProxy is useful to you, a star helps other people find it.

## License

[MIT](LICENSE)
