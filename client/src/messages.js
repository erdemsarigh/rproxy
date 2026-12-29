const locale = process.env.LC_ALL || process.env.LC_MESSAGES || process.env.LANG || Intl.DateTimeFormat().resolvedOptions().locale;
const turkish = /^tr\b|^tr[_-]/i.test(locale);

export const t = (en, tr) => (turkish ? tr : en);

export const HELP = t(`rproxy-app: put a local port on the internet

  npx rproxy-app <port>                     Publish localhost:<port> on the address assigned to you
      -p, --password <password>  Ask visitors for a password (6 characters or more)
      -u, --user <username>      Username to go with it (default: dev)
      -n, --name <name>          Choose the address, https://<name>.rproxy.app (paid members)
          --host-header target   Send the app its own address as Host (Vite and similar)

  npx rproxy-app login <key>                Save your membership key on this computer
  npx rproxy-app account                    Show your membership
  npx rproxy-app logout                     Forget the key

Free plan: 3 tunnels at once, 20,000 requests and 1 GB a month. Browser visitors first see a warning page;
to skip it from code, send the header rproxy-skip-browser-warning.

Instead of a port you can give host:port or https://host:port.
Environment: RPROXY_KEY, RPROXY_PASSWORD, RPROXY_SERVER (your own server).
`, `rproxy-app: yerel bir portu internete açar

  npx rproxy-app <port>                     localhost:<port> adresini size atanan adreste yayınla
      -p, --password <parola>    Ziyaretçiden parola iste (en az 6 karakter)
      -u, --user <ad>            Parolayla birlikte sorulacak kullanıcı adı (varsayılan: dev)
      -n, --name <ad>            Adresi seç, https://<ad>.rproxy.app (paralı üyeler)
          --host-header target   Uygulamaya kendi adresini Host olarak gönder (Vite vb.)

  npx rproxy-app login <anahtar>            Üyelik anahtarını bu bilgisayara kaydet
  npx rproxy-app account                    Üyelik durumunu göster
  npx rproxy-app logout                     Anahtarı sil

Ücretsiz plan: aynı anda 3 yayın, ayda 20.000 istek ve 1 GB. Tarayıcıyla gelenler önce bir uyarı sayfası görür;
koddan atlamak için rproxy-skip-browser-warning başlığını gönderin.

Port yerine host:port veya https://host:port verebilirsiniz.
Ortam değişkenleri: RPROXY_KEY, RPROXY_PASSWORD, RPROXY_SERVER (kendi sunucunuz).
`);

const ERRORS = {
  bad_key: ['The membership key is not valid. Run: npx rproxy-app login <key>', 'Üyelik anahtarı geçersiz. Yeniden girin: npx rproxy-app login <anahtar>'],
  paid_only: ['Choosing a name is for paid members. Without --name you get the address assigned to you.', 'Ad seçmek yalnızca paralı üyelere açık. --name vermezseniz size atanan adreste yayınlanır.'],
  bad_name: ['A name can only contain a-z, 0-9 and dashes, up to 63 characters.', 'Ad yalnızca a-z, 0-9 ve tire içerebilir, en fazla 63 karakter olabilir.'],
  name_reserved: ['This name cannot be used.', 'Bu ad kullanılamaz.'],
  name_taken: ['This name is taken.', 'Bu ad kullanılıyor.'],
  name_in_use: ['You already have a tunnel open with this name.', 'Bu ad ile zaten açık bir yayınınız var.'],
  too_many_names: ['You have reserved as many names as your membership allows.', 'Ayırabileceğiniz ad sayısı doldu.'],
  too_many_tunnels: ['You have too many tunnels open at once.', 'Aynı anda açık yayın sınırına ulaştınız.'],
  quota_exceeded: ['You have used up the free plan for this month. It resets on the 1st.', 'Ücretsiz planın bu ayki kullanım sınırı doldu. Ayın 1\'inde yenilenir.'],
  server_full: ['The server is full. Try again in a while.', 'Sunucu şu an dolu. Biraz sonra tekrar deneyin.'],
  blocked: ['Tunnels from this address are blocked.', 'Bu adresten yayın açılamaz.'],
  closed: ['The tunnel was closed by the server administrator.', 'Yayın sunucu yöneticisi tarafından kapatıldı.'],
  bad_version: ['This version is no longer supported. Run: npx rproxy-app@latest', 'Bu sürüm artık desteklenmiyor. Güncelleyin: npx rproxy-app@latest'],
  short_password: ['The password must be at least 6 characters.', 'Parola en az 6 karakter olmalı.'],
  bad_username: ['The username cannot be empty or contain ":".', 'Kullanıcı adı boş olamaz ve ":" içeremez.'],
};

export const describeError = (err) => (Object.hasOwn(ERRORS, err.code) ? t(...ERRORS[err.code]) : err.message);
