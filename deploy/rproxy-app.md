# rproxy.app kurulumu

Tanıtım sayfası `rproxy.app`, yönetim arayüzü `app.rproxy.app`, kullanıcı yayınları `*.rproxy.app`, istemcinin bağlandığı adres `tunnel.rproxy.app`. Mevcut RProxy ve Caddy ile aynı makinede yan yana çalışır: ayrı servis, ayrı klasör, 7081 ve 8089 portları. Node.js 22 veya üstü gerekir.

## 1. DNS (Cloudflare)

`rproxy.app` zone'unda iki A kaydı, ikisi de statik IP'ye ve **DNS only** (gri bulut): `@` ve `*`.

Yalnızca `rproxy.app` zone'u için `Zone:Read` ve `DNS:Edit` yetkili bir API anahtarı oluşturun. Rastgele adreslerin her birine ayrı sertifika alınamayacağı için tek bir `*.rproxy.app` sertifikası kullanılır ve bu anahtar onu alıp yenilemek içindir.

## 2. Servis

```bash
sudo git clone https://github.com/erdemsarigh/rproxy /opt/rproxy-app
cd /opt/rproxy-app && sudo npm ci --omit=dev
sudo useradd --system --home /var/lib/rproxy-app rproxy-app
sudo install -d -o rproxy-app -g rproxy-app -m 700 /var/lib/rproxy-app
sudo -u rproxy-app env RPROXY_HOME=/var/lib/rproxy-app node bin/rproxy.js init \
  --tunnel --mode caddy --domain rproxy.app --http-port 8089 --admin-port 7081
sudo cp deploy/rproxy-app.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now rproxy-app
journalctl -u rproxy-app -f     # "[tls] sertifika hazır" satırını bekleyin
```

7081 ve 8089 portlarını modemden yönlendirmeyin.

## 3. Caddy

```bash
sudo -u rproxy-app env RPROXY_HOME=/var/lib/rproxy-app node /opt/rproxy-app/bin/rproxy.js caddy
```

Çıktıyı Caddyfile'ın sonuna ekleyip Caddy'yi yeniden yükleyin. Mevcut siteler, genel ayar bloğu ve `https://` bloğu aynen kalır.

## 4. Yönetim

```bash
alias rpa='sudo -u rproxy-app env RPROXY_HOME=/var/lib/rproxy-app node /opt/rproxy-app/bin/rproxy.js'
rpa member add uye@example.com --paid-for 30d   # anahtarı bir kez gösterir
rpa member list
rpa tunnel list
rpa tunnel close <ad> --block                   # kapat ve IP'yi engelle
```

Paralı üyelik bitince üyenin adlı yayınları kapanır, adı 30 gün daha başkasına verilmez. Ödeme sağlayıcısı bağlı değildir; bağlandığında yönetim API'sindeki `/api/members` uçlarını kullanması yeterlidir.

## 5. npm paketi

```bash
cd client && npm ci && npm login && npm run release   # yalnızca obfuscation'dan geçmiş client/dist yayınlanır
```

## Bilmeniz gerekenler

- Yayınların bütün trafiği bu makineden ve internet hattından geçer. Üyeliksiz kullanım açık olduğu için kötüye kullanım (sahte giriş sayfası gibi) olabilir; Google bir alt adresi işaretlerse uyarı `rproxy.app` adresinin tamamına yansıyabilir.
- Kendi sunucusunu kuranlar istemciyi `RPROXY_SERVER=https://tunnel.alan-adi` ile kullanır.
