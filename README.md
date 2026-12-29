# RProxy

Yerel ağınızdaki `IP:port` adreslerini HTTPS subdomain olarak internete açar. Web arayüzünden veya komut satırından yönetilir.

```
https://demo.dev.example.com  ->  modem :443  ->  Caddy  ->  RProxy  ->  http://192.168.1.20:3000
```

DNS'te tek bir wildcard kayıt yeterlidir. Yeni yayın açarken DNS'e, modeme veya Caddy'ye dokunmazsınız.

## Çalışma biçimleri

| | `caddy` | `standalone` |
|---|---|---|
| 443'ü kim dinler | Mevcut Caddy | RProxy |
| Sertifika | Caddy, her subdomain için ayrı ayrı ve ilk ziyarette | RProxy, tek bir wildcard (Let's Encrypt, DNS-01) |
| Cloudflare API anahtarı | Gerekmez | Gerekir |
| Mevcut Caddy siteleri | Çalışmaya devam eder | Aynı makinede 443'ü paylaşamaz |

Caddy başka siteler yayınlıyorsa `caddy` biçimini seçin.

`caddy` biçiminde bilmeniz gereken iki şey: subdomain adları herkese açık sertifika kayıtlarında (Certificate Transparency) görünür ve Let's Encrypt bir alan adı için haftada 50 yeni sertifika sınırı uygular. `standalone` biçiminde sertifikada yalnızca `*.alan-adi` yazar.

## Kurulum

Node.js 22 veya üstü gerekir.

### 1. DNS

Cloudflare'de bir A kaydı ekleyin:

- Ad: `*.dev` (yayınlar `*.dev.example.com` altında açılır) veya `*`
- İçerik: statik IP adresiniz
- Proxy durumu: **DNS only** (gri bulut)

`rproxy init` sırasında Cloudflare API anahtarı ve statik IP verirseniz bu kaydı RProxy oluşturur. Var olan farklı bir kaydı kendiliğinden değiştirmez.

### 2. Modem

TCP 443 ve 80 portlarını, 443'ü dinleyen makineye (Caddy veya RProxy) yönlendirin. **7080 ve 8088 portlarını yönlendirmeyin.** 7080 yönetim arayüzüdür.

### 3. RProxy (Linux, systemd)

```bash
sudo useradd --system --home /var/lib/rproxy rproxy
sudo cp -r rproxy /opt/rproxy
cd /opt/rproxy && sudo npm ci --omit=dev
sudo ln -s /opt/rproxy/bin/rproxy.js /usr/local/bin/rproxy
sudo install -d -o rproxy -g rproxy -m 700 /var/lib/rproxy
sudo -u rproxy env RPROXY_HOME=/var/lib/rproxy rproxy init
sudo cp deploy/rproxy.service /etc/systemd/system/
sudo systemctl enable --now rproxy
```

Windows veya deneme için: `npm ci`, `node bin/rproxy.js init`, `node bin/rproxy.js serve`.

### 4. Caddy (`caddy` biçimi)

`rproxy caddy` komutunun yazdırdığı iki bölümü Caddyfile'a ekleyip Caddy'yi yeniden yükleyin. Caddy başka bir makinedeyse veya Docker içindeyse `rproxy caddy --host <RProxy makinesinin IP adresi>` kullanın.

Caddyfile'da zaten bir `https://` ya da `*.alan-adi` bloğu varsa yenisini eklemek yerine onu düzenleyin.

## Kullanım

Arayüz: `http://<sunucu-ip>:7080`

Geliştirme makinenizden CLI kullanmak için aynı klasörde `npm ci && npm link` çalıştırıp bir kez bağlanın:

```bash
rproxy login http://192.168.1.10:7080

rproxy expose 3000                                  # bu makinedeki 3000 portu, rastgele ad
rproxy expose 192.168.1.20:3000 --name demo         # https://demo.dev.example.com
rproxy expose 192.168.1.20:3000 -n demo2 -p parola123 -e 8h   # parolalı, 8 saat sonra kapanır
rproxy expose https://192.168.1.5:8443 -n nas --insecure

rproxy list
rproxy disable demo
rproxy remove demo
rproxy help
```

Uygulamanız yalnızca `localhost` dinliyorsa RProxy ona başka makineden ulaşamaz; `0.0.0.0` dinlemesini sağlayın (Vite için `vite --host`).

Vite "This host is not allowed" derse: `rproxy update demo --host-header target` veya arayüzde "Host başlığını hedef adresle değiştir".

## rproxy-app: ağ dışındaki bir bilgisayarın localhost'unu yayınlamak

`client/` klasöründeki npm paketi, modem veya sunucu ayarı gerektirmeden yerel bir portu açar. Uygulama yalnızca `localhost` dinlese de çalışır, WebSocket geçer.

```bash
npx rproxy-app 3000                                  # size atanan adres
npx rproxy-app 3000 --user erdem --password gizli123 # ziyaretçiden parola ister
npx rproxy-app 3000 --name demo                      # https://demo.rproxy.app, paralı üyeler
```

İstemci sunucuya dışarıya doğru tek bir HTTPS bağlantısı açar, ziyaretçi istekleri bu bağlantıdan gelir. Sunucu tarafı `rproxy init --tunnel` ile kurulur; adım adım: [deploy/rproxy-app.md](deploy/rproxy-app.md). Üyeler `rproxy member`, açık tüneller `rproxy tunnel` ile yönetilir.

Ücretsiz planda (üyeliksiz veya parasız üye) aynı anda 3 tünel, ayda 20.000 istek ve 1 GB sınırı vardır; sınır dolunca tünel kapanır. Tarayıcıyla gelen ziyaretçi önce bir uyarı sayfası görür. Kullanım `usage.json` dosyasında, cihaz ve IP'nin yalnızca özetiyle tutulur ve ayın 1'inde (UTC) sıfırlanır. Sınırlar `config.json` içindeki `tunnel` bölümündedir.

## Güvenlik

- Parolasız yayın, adresi bilen herkese açıktır. Geliştirme sunucuları çoğu zaman kaynak kodu ve hata ayrıntılarını gösterir; parola ve süre kullanın.
- Yönetim arayüzü yalnızca özel ağ adreslerinden yanıt verir ve yanlışlıkla yayınlansa bile internetten erişilemez. Yerel ağda şifresiz HTTP kullanır.
- `config.json` Cloudflare anahtarını içerir. Anahtarı yalnızca ilgili zone için `Zone:Read` ve `DNS:Edit` yetkisiyle oluşturun veya dosyada tutmak yerine `RPROXY_CF_TOKEN` ortam değişkenini kullanın.

## Sorun giderme

| Belirti | Neden |
|---|---|
| Dışarıdan açılıyor, evden açılmıyor | Modem NAT loopback desteklemiyor. Yerel DNS'te `*.dev.example.com` adını sunucunun yerel IP'sine yönlendirin. |
| 502 "Uygulamaya ulaşılamıyor" | Uygulama kapalı, yalnızca localhost dinliyor veya güvenlik duvarı engelliyor. |
| TLS hatası (`caddy` biçimi) | Yayın kapalı veya yok, 80/443 yönlendirilmemiş ya da Caddy `ask` adresine ulaşamıyor. |
| Sertifika alınamadı (`standalone`) | `rproxy status` nedeni yazar. Denemelerde `init --staging` kullanın. |
| Parola unutuldu | Servisi durdurup `RPROXY_HOME` ile `rproxy reset-password` çalıştırın. |

Cloudflare'in turuncu bulutunu açarsanız gerçek ziyaretçi IP'si için `standalone` biçiminde `proxy.trustedProxies` listesine `"cloudflare"` ekleyin; `caddy` biçiminde Caddy'nin kendi `trusted_proxies` ayarını yapın. Cloudflare'in ücretsiz sertifikası yalnızca bir seviye kapsar: `*.example.com` olur, `*.dev.example.com` olmaz.

## Ayarlar

`RPROXY_HOME` (varsayılan `~/.rproxy`) altında `config.json` elle düzenlenebilir, değişiklik için servisi yeniden başlatın. `state.json` yayınları, `members.json` tünel üyelerini tutar; ikisini de RProxy yazar. `tunnel` bölümünde IP başına (3), üye başına (10) ve toplam (500) açık tünel sınırı ile üye başına ad sayısı (5) değişir.

## Geliştirme

`npm test`. Proxy çekirdeği `src/proxy.js`, tünel sunucusu `src/tunnels.js`, tünel istemcisi `client/`, API `src/admin.js`, sertifikalar `src/certs.js`, arayüz `public/`. Tek bağımlılık `acme-client`.

## Lisans

[MIT](LICENSE)
