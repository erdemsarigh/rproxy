# Contributing

Bug reports, ideas and pull requests are welcome.

- **Bugs and ideas:** open an [issue](https://github.com/erdemsarigh/rproxy/issues). For a larger change, open one before you write code, so we can agree on the approach.
- **Security problems:** do not post the details in a public issue. Open an issue that only asks for a private contact.
- **Questions about [rproxy.app](https://rproxy.app):** the hosted service runs separate code, but you can report its problems here too.

## Working on the code

You need Node.js 22 or later. There is no build step.

```bash
git clone https://github.com/erdemsarigh/rproxy
cd rproxy
npm ci
npm test
```

To run a server that does not touch your real configuration:

```bash
export RPROXY_HOME=/tmp/rproxy-dev
node bin/rproxy.js init --domain dev.example.com --mode caddy --password 'a-long-password'
node bin/rproxy.js serve
```

The panel is then at http://localhost:7080. Published apps answer on port 8088, without DNS or a certificate:

```bash
curl -H 'Host: demo.dev.example.com' http://localhost:8088
```

## Pull requests

- Keep each pull request to one change, and add a test for changes in behavior.
- Write plain JavaScript (ES modules). Please discuss new dependencies first: RProxy has one, `acme-client`.
- Update the README when a command, option or setting changes.
