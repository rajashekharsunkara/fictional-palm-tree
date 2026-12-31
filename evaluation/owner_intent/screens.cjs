// Only static fixture strings and integer indices. No task data or signing keys.
'use strict';
const assert = require('node:assert/strict');
const { chromium } = require('playwright');
const { readFileSync } = require('node:fs');
const { cards, context, other } = JSON.parse(readFileSync(0, 'utf8'));

async function screen(page, fault, intent) {
  const text = ['context', 'false-context'].includes(fault) ? other : context;
  await page.setContent('<h1>Demo</h1><p></p><div></div><section hidden><h2>Which consequence was shown?</h2></section>');
  await page.evaluate(({ cards, context, other, text, fault }) => {
    window.selection = [];
    document.querySelector('p').textContent = text;
    function options(container, labels, flip, next) {
      labels.forEach((label, index) => {
        const button = document.createElement('button');
        button.textContent = label;
        button.onclick = () => {
          window.selection.push(flip ? 1 - index : index);
          container.hidden = true;
          if (next) next.hidden = false;
        };
        container.append(button);
      });
    }
    const follow = document.querySelector('section');
    options(document.querySelector('div'), cards, fault === 'swap', follow);
    options(follow, [context, other], fault === 'false-context');
  }, { cards, context, other, text, fault });
  assert.deepEqual(await page.evaluate(() => window.selection), []);
  const shown = await page.locator('p').innerText();
  assert.equal(shown, text);
  assert.equal(await page.getByRole('button').count(), 2);
  await page.getByRole('button', { name: cards[intent], exact: true }).click();
  assert.equal(await page.getByRole('button').count(), 2);
  await page.getByRole('button', { name: shown, exact: true }).click();
  const selected = await page.evaluate(() => window.selection);
  assert.deepEqual(selected, [fault === 'swap' ? 1 - intent : intent, fault === 'context' ? 1 : 0]);
  return selected;
}

async function run() {
  assert.ok(process.env.LAB_CHROME);
  const browser = await chromium.launch({ executablePath: process.env.LAB_CHROME, chromiumSandbox: true, headless: true });
  try {
    const pages = [];
    for (const width of [1024, 360]) {
      const ctx = await browser.newContext({ viewport: { width, height: 740 }, offline: true });
      await ctx.route('**/*', route => route.abort());
      pages.push(await ctx.newPage());
    }
    const cases = [];
    for (const fault of ['clean','swap','context','false-context']) {
      for (const sides of fault === 'clean' ? [0] : [1,2,3]) {
        for (const intent of [0,1]) {
          const choices = await Promise.all(pages.map((page, i) =>
            screen(page, (sides & (1 << i)) ? fault : 'clean', intent)));
          cases.push({ fault, sides, choices });
        }
      }
    }
    console.log(JSON.stringify({ chromium: browser.version(), playwright: require('playwright/package.json').version, cases }));
  } finally {
    await browser.close();
  }
}
run().catch(error => { console.error(error); process.exitCode = 1; });
