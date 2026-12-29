# rproxy-app

Put a local port on the internet over HTTPS. No account, no router settings.

```bash
npx rproxy-app 3000
```

```
  https://k7m2x9qahd.rproxy.app  ->  http://localhost:3000
```

The address is assigned to your computer and stays the same every time you run the command. WebSockets work, and your app only needs to listen on `localhost`.

## Options

| | |
|---|---|
| `-p, --password <password>` | Ask visitors for a password (6 characters or more) |
| `-u, --user <username>` | Username to go with it (default `dev`) |
| `-n, --name <name>` | Choose the address: `https://<name>.rproxy.app` (paid members) |
| `--host-header target` | Send your app its own address as `Host`. Use it when Vite says "This host is not allowed" |

```bash
npx rproxy-app 3000 --user erdem --password secret123
npx rproxy-app https://localhost:8443

npx rproxy-app login <key>        # paid members, once per computer
npx rproxy-app 3000 --name demo
```

Set `RPROXY_PASSWORD` or `RPROXY_KEY` to keep them out of your shell history. Messages are shown in Turkish when your system language is Turkish.

Without a password, anyone who has the address can open your app. The server decrypts traffic to route it, so use your own server for sensitive data.

## Free plan

- 3 tunnels at once
- 20,000 requests and 1 GB of data (both directions) per month, reset on the 1st
- People opening the address in a browser first see a warning page, once every 7 days. API calls, webhooks and WebSockets do not. To skip it from code, send the header `rproxy-skip-browser-warning` with any value.

There is no overage: when a limit is reached, the tunnel closes until the next month. Without an account, usage is counted per computer and per IP address. Paid members choose the name and have none of these limits.

## From code

```js
import { openTunnel } from 'rproxy-app';

const tunnel = await openTunnel({ port: 3000, username: 'erdem', password: 'secret123' });
console.log(tunnel.url);
tunnel.close();
```

## Your own server

The server is open source: [github.com/erdemsarigh/rproxy](https://github.com/erdemsarigh/rproxy). Point the client at it with `RPROXY_SERVER=https://tunnel.example.com`.

Requires Node.js 22 or later.

## License

MIT
