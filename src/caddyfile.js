/**
 * Mevcut Caddyfile'a eklenecek bölümü üretir.
 *
 * Site adresi bilerek "*.alan-adi" değil "https://": Caddy 2.10 ve sonrası, wildcard bir site
 * tanımlıysa aynı alan adındaki diğer sitelere ayrı sertifika almaz ve o siteler çalışmaz hale gelir.
 */
export function caddySnippet(config, host = '127.0.0.1', site = '/opt/rproxy-app/site') {
  if (config.tunnel.enabled) return tunnelSnippet(config, site);
  return `# 1) Dosyanın en başındaki genel ayar bloğuna ekleyin (yoksa bu bloğu en başa koyun):
{
	on_demand_tls {
		ask http://${host}:${config.admin.port}/api/tls-check
	}
}

# 2) Dosyanın sonuna ekleyin. Tanımlı siteleriniz önceliklidir, kalan her şey RProxy'ye gider.
#    Sertifika yalnızca RProxy'de açık olan *.${config.domain} adresleri için alınır.
https:// {
	tls {
		on_demand
	}
	reverse_proxy ${host}:${config.proxy.httpPort}
}
`;
}

/**
 * Tünel hizmeti: adres sayısı sınırsız olduğu için tek bir wildcard sertifika kullanılır. Onu RProxy alır,
 * Caddy aynı makineden okur; Caddy'ye eklenti gerekmez. Diğer sitelere ve genel ayar bloğuna dokunmaz.
 */
function tunnelSnippet({ domain, proxy, admin }, site) {
  return `# Dosyanın sonuna ekleyin. Caddy ile RProxy aynı makinede olmalı.
(rproxy_cert) {
	tls {
		get_certificate http http://127.0.0.1:${admin.port}/api/caddy-cert
	}
}

# Tanıtım sayfası
${domain} {
	import rproxy_cert
	root * ${site}
	encode
	file_server
}

www.${domain} {
	import rproxy_cert
	redir https://${domain}{uri} permanent
}

# RProxy'nin yönetim arayüzü; yönetim parolasıyla açılır. İnternete açmak istemezseniz bu bölümü eklemeyin.
app.${domain} {
	import rproxy_cert
	@local path /api/caddy-cert /api/tls-check
	respond @local 404
	reverse_proxy 127.0.0.1:${admin.port}
}

# Kullanıcıların yayınları ve istemcinin bağlandığı tunnel.${domain}
*.${domain} {
	import rproxy_cert
	reverse_proxy 127.0.0.1:${proxy.httpPort}
}
`;
}
