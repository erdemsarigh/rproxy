/**
 * Builds the section to add to an existing Caddyfile.
 *
 * The site address is deliberately "https://" and not "*.domain": with a wildcard site defined,
 * Caddy 2.10 and later get no separate certificates for other sites on that domain, which breaks them.
 */
export function caddySnippet(config, host = '127.0.0.1') {
  return `# 1) Merge into the global options block at the top of the file (if there is none, put this block first):
{
	on_demand_tls {
		ask http://${host}:${config.admin.port}/api/tls-check
	}
}

# 2) Add at the end of the file. Sites you already defined take priority, everything else goes to RProxy.
#    Certificates are only requested for *.${config.domain} addresses that are published in RProxy.
https:// {
	tls {
		on_demand
	}
	reverse_proxy ${host}:${config.proxy.httpPort}
}
`;
}
