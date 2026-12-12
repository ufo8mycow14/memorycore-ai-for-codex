const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { chromium } = require('playwright');
const axe = require('axe-core');

assert.equal(process.argv.length, 3, 'Usage: node review.cjs PATH_TO_MC');
const binary = fs.realpathSync(process.argv[2]);
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'memorycore-offline-review-'));
const project = path.join(root, 'sample-project');
const home = path.join(root, 'store');
fs.mkdirSync(project);
fs.writeFileSync(path.join(project, 'AGENTS.md'), 'Synthetic test project');
const run = (...args) => execFileSync(binary, ['--home', home, ...args], {
  cwd: project, timeout: 30000, encoding: 'utf8', windowsHide: true,
  env: { ...process.env, MEMORYCORE_HOME: home },
});

function capture(name, ...args) {
  const html = run('review', '--html', ...args);
  assert.doesNotMatch(html, /<script|confidential|sample-project|data-file\.txt/i);
  assert.match(html, /default-src 'none'/);
  const file = path.join(root, `${name}.html`);
  fs.writeFileSync(file, html);
  return pathToFileURL(file).href;
}

function reports() {
  run('list');
  const empty = capture('empty');
  const source = path.join(project, 'data-file.txt');
  fs.writeFileSync(source, 'First edition');
  run('save', '-s', 'Confidential title', '-m', 'Confidential text', '--source-file', 'data-file.txt');
  run('save', '-s', 'Second record', '-m', 'Confidential note');
  const current = capture('current');
  const more = capture('more', '--limit', '1');
  fs.writeFileSync(source, 'Second edition');
  const changed = capture('changed');
  fs.renameSync(source, path.join(project, 'renamed.txt'));
  return [
    [empty, 'No active memories'], [current, 'No linked sources need review'],
    [more, 'More records to check'], [changed, 'File changed'],
    [capture('missing'), 'Source unavailable'],
  ];
}

async function audit(page, label) {
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
  assert.ok(overflow <= 1, `${label}: horizontal overflow ${overflow}px`);
  const result = await page.evaluate(async () => {
    const report = await axe.run({
      runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag2aaa', 'wcag21a', 'wcag21aa', 'wcag22aa'] },
    });
    return {
      violations: report.violations.map(rule => [rule.id, rule.nodes.map(node => node.target)]),
      incomplete: report.incomplete.map(rule => rule.id),
    };
  });
  assert.deepEqual(result.violations, [], `${label}: ${JSON.stringify(result.violations)}`);
  return result.incomplete;
}

async function main() {
  const cases = reports();
  const browser = await chromium.launch({ channel: 'msedge', headless: true });
  const manual = new Set();
  let audits = 0;
  try {
    for (const width of [320, 768, 1280]) {
      for (const colorScheme of ['light', 'dark']) {
        const page = await browser.newPage({ viewport: { width, height: 850 }, colorScheme, reducedMotion: 'reduce', offline: true });
        const outgoing = [];
        page.on('request', request => { if (!request.url().startsWith('file:')) outgoing.push(request.resourceType()); });
        for (const [url, status] of cases) {
          const label = `${width} ${colorScheme} ${status}`;
          await page.goto(url);
          await page.evaluate(axe.source);
          assert.ok((await page.locator('main').innerText()).includes(status), label);
          for (const rule of await audit(page, label)) manual.add(rule);
          audits++;
          await page.keyboard.press('Tab');
          assert.ok(await page.locator('.skip:focus-visible').count(), label);
          await page.keyboard.press('Enter');
          assert.ok(await page.locator('#queue:focus').count(), label);
          if (await page.locator('summary').count()) {
            await page.keyboard.press('Tab');
            const target = page.locator('summary:focus-visible');
            const box = await target.boundingBox({ timeout: 3000 });
            assert.ok(box.width >= 44 && box.height >= 44, label);
            await page.keyboard.press('Space');
            assert.ok(await page.locator('details[open] .command').isVisible(), label);
            for (const rule of await audit(page, label)) manual.add(rule);
            audits++;
            if (status === 'File changed') {
              await page.screenshot({ path: path.join(root, `${width}-${colorScheme}.png`), fullPage: true });
            }
            await page.keyboard.press('Enter');
            assert.equal(await page.locator('details[open]').count(), 0, label);
          }
        }
        assert.deepEqual(outgoing, []);
        await page.emulateMedia({ forcedColors: 'active' });
        await page.addStyleTag({ content: 'html{font-size:200%} *{letter-spacing:.12em!important;word-spacing:.16em!important;line-height:1.5!important} p{margin-block-end:2em!important}' });
        await page.locator('summary').press('Enter');
        for (const rule of await audit(page, `${width} forced colours and spacing`)) manual.add(rule);
        audits++;
        await page.close();
      }
    }
    console.log(JSON.stringify({ browser: browser.version(), axe: axe.version, audits, manual: [...manual], root }));
  } finally {
    await browser.close();
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
