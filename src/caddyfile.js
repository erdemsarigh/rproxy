/**
 * Mevcut Caddyfile'a eklenecek bölümü üretir.
 *
 * Site adresi bilerek "*.alan-adi" değil "https://": Caddy 2.10 ve sonrası, wildcard bir site
 * tanımlıysa aynı alan adındaki diğer sitelere ayrı sertifika almaz ve o siteler çalışmaz hale gelir.
 */
export function caddySnippet(config, host = '127.0.0.1') {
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
