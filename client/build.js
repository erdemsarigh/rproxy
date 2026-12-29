// npm paketini client/dist içine hazırlar. Pakete giren bütün JavaScript obfuscation'dan geçer; geçmeyen bir dosya
// kalırsa derleme hata verir. Kaynak klasörü "private" olduğu için doğrudan yayınlanamaz: npm run release
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import obfuscator from 'javascript-obfuscator';

const root = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(root, 'dist');
const OPTIONS = {
  target: 'node',
  compact: true,
  identifierNamesGenerator: 'hexadecimal',
  // Modül düzeyindeki adlar dışarıdan görünmez; dışa verilen adları obfuscator korur.
  renameGlobals: true,
  transformObjectKeys: true,
  simplify: true,
  splitStrings: true,
  splitStringsChunkLength: 8,
  stringArray: true,
  stringArrayThreshold: 1,
  stringArrayEncoding: ['base64'],
  stringArrayRotate: true,
  stringArrayShuffle: true,
  // Her ziyaretçi bağlantısının geçtiği kod yavaşlamasın diye akış düzleştirme kapalı.
  controlFlowFlattening: false,
};

fs.rmSync(dist, { recursive: true, force: true });
const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
for (const dir of pkg.files) {
  for (const name of fs.readdirSync(path.join(root, dir), { recursive: true })) {
    const file = path.join(dir, name);
    if (fs.statSync(path.join(root, file)).isDirectory()) continue;
    if (!file.endsWith('.js')) throw new Error(`Obfuscation uygulanamayan dosya pakete giremez: ${file}`);
    const [, shebang, source] = /^(#!.*\n)?([\s\S]*)$/.exec(fs.readFileSync(path.join(root, file), 'utf8'));
    const code = obfuscator.obfuscate(source, OPTIONS).getObfuscatedCode();
    check(file, source, code);
    fs.mkdirSync(path.dirname(path.join(dist, file)), { recursive: true });
    fs.writeFileSync(path.join(dist, file), `${shebang ?? ''}${code}\n`, { mode: shebang ? 0o755 : 0o644 });
  }
}
delete pkg.private;
delete pkg.scripts;
delete pkg.devDependencies;
fs.writeFileSync(path.join(dist, 'package.json'), `${JSON.stringify(pkg, null, 2)}\n`);
for (const file of ['README.md', 'LICENSE']) fs.copyFileSync(path.join(root, file), path.join(dist, file));
console.log(`Hazır: ${dist}`);

/** Kaynaktaki yorumlar, uzun metinler ve yerel adlar çıktıda kalmamalı. */
function check(file, source, output) {
  const code = output.replace(/from\s*'\.[^']*'/g, ''); // modül yolları dosya adıdır, olduğu gibi kalır
  const comments = source.match(/\/\*[\s\S]*?\*\/|^\s*\/\/.*$/gm) ?? [];
  const strings = [...source.matchAll(/'([^'\n]{12,})'/g)].map((m) => m[1]).filter((text) => !text.startsWith('node:') && !text.startsWith('.'));
  const names = [...source.matchAll(/^\s*(?:const|let|function|async function) (\w{4,})/gm)].map((m) => m[1])
    .filter((name) => !new RegExp(`export .*\\b${name}\\b`).test(source) && !new RegExp(`\\.${name}\\b|\\b${name}\\s*[:,}]`).test(source));
  const left = [...comments, ...strings].filter((text) => code.includes(text.trim()))
    .concat(names.filter((name) => new RegExp(`\\b${name}\\b`).test(code)));
  if (left.length || code.trim().split('\n').length > 1) throw new Error(`${file} obfuscation'dan geçmemiş: ${left.slice(0, 3).join(' | ')}`);
}
