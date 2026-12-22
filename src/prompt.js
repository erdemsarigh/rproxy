import readline from 'node:readline/promises';
import { Writable } from 'node:stream';

export async function ask(question, fallback = '') {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  try {
    return (await rl.question(`${question}${fallback ? ` [${fallback}]` : ''}: `)).trim() || fallback;
  } finally {
    rl.close();
  }
}

/** Yazılanı ekranda göstermeden sorar. */
export async function askSecret(question) {
  process.stdout.write(`${question}: `);
  const silent = new Writable({ write: (_chunk, _encoding, done) => done() });
  const rl = readline.createInterface({ input: process.stdin, output: silent, terminal: Boolean(process.stdin.isTTY) });
  rl.on('SIGINT', () => process.exit(130));
  try {
    return await rl.question('');
  } finally {
    rl.close();
    process.stdout.write('\n');
  }
}
