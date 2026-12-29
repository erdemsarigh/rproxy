const escapeHtml = (text) =>
  String(text).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

/**
 * Uyarı sayfasını geçen ziyaretçinin çerezi. "__Host-" öneki, başka bir tünelin bu çerezi onun yerine bırakmasını
 * önler; bu yüzden onay bağlantıyla değil yalnızca sayfadaki düğmeyle verilir.
 */
export const VISIT_COOKIE = '__Host-rproxy-visit';

const STYLE = `:root{color-scheme:light dark}body{font:16px/1.6 system-ui,sans-serif;max-width:32rem;margin:18vh auto 0;padding:0 1.5rem}
h1{font-size:1.4rem;line-height:1.3;margin:0 0 .5rem}p{margin:0 0 1rem;opacity:.8}b{overflow-wrap:anywhere}
button{font:inherit;padding:.5rem 1.1rem;cursor:pointer}`;

const WARNING = {
  en: ['This site is served from someone\'s computer', 'was put online by its owner with RProxy. Its content does not belong to RProxy.',
    'If you do not trust the person who sent you this link, do not continue, and do not enter passwords, card details or personal information.',
    'Visit site', 'JavaScript is needed to continue.'],
  tr: ['Bu site birinin bilgisayarından yayınlanıyor', 'adresini, sahibi RProxy ile geçici olarak internete açtı. İçeriği RProxy\'ye ait değildir.',
    'Bağlantıyı size gönderen kişiye güvenmiyorsanız devam etmeyin; parola, kart veya kişisel bilgi girmeyin.',
    'Siteye git', 'Devam etmek için JavaScript gerekli.'],
};

/** Ücretsiz planda tarayıcıyla gelen ziyaretçinin ilk gördüğü sayfa. */
export function warningPage(host, lang) {
  const [title, detail, advice, button, script] = WARNING[lang];
  return `<!doctype html>
<html lang="${lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>${title}</title><style>${STYLE}</style></head>
<body><h1>${title}</h1><p><b>${escapeHtml(host)}</b> ${detail}</p><p>${advice}</p>
<button type="button">${button}</button><noscript><p>${script}</p></noscript>
<script>document.querySelector('button').onclick=()=>{
document.cookie='${VISIT_COOKIE}=1; Path=/; Max-Age=604800; Secure; SameSite=Lax';location.reload()}</script>
</body></html>
`;
}

/** Ziyaretçiye gösterilen hata sayfası. İç ağ adreslerini bilerek içermez. */
export function errorPage(status, title, detail) {
  return `<!doctype html>
<html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(title)}</title><style>${STYLE}</style></head>
<body><h1>${escapeHtml(title)}</h1><p>${escapeHtml(detail)}</p></body></html>
`;
}
