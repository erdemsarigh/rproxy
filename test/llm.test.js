import assert from 'node:assert/strict';
import fs from 'node:fs';
import { test } from 'node:test';

const read = (file) => fs.readFileSync(new URL(`../${file}`, import.meta.url), 'utf8');

test('llm.txt is the same in the repository and on the landing page', () => {
  assert.equal(read('llm.txt'), read('site/llm.txt'));
});
