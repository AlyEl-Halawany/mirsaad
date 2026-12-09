/**
 * Captures the README screenshots from a running local instance.
 *
 *   dotnet run --project src/Mirsaad.Web &
 *   npm install puppeteer-core
 *   node tools/capture-screenshots.mjs http://127.0.0.1:5199
 *
 * The images in docs/screenshots are produced by this script against the seeded demo estate, so they
 * can be regenerated rather than redrawn.
 */
import { mkdir } from 'node:fs/promises';
import puppeteer from 'puppeteer-core';

const base = process.argv[2] ?? 'http://127.0.0.1:5199';
const outDir = new URL('../docs/screenshots/', import.meta.url).pathname;

const chrome = process.env.CHROME_PATH ?? '/usr/bin/google-chrome';

const shot = async (page, name) => {
  await new Promise((resolve) => setTimeout(resolve, 900));
  const body = await page.content();
  if (body.includes('unhandled exception') || body.includes('An unhandled exception') || body.includes("page can't be found")) {
    throw new Error(`refusing to save ${name}: the page did not render`);
  }
  await page.screenshot({ path: `${outDir}${name}.png`, fullPage: false });
  console.log('captured', name);
};

const browser = await puppeteer.launch({
  executablePath: chrome,
  headless: 'new',
  args: ['--no-sandbox', '--disable-dev-shm-usage', '--font-render-hinting=none']
});

try {
  await mkdir(outDir, { recursive: true });
  const page = await browser.newPage();
  await page.setViewport({ width: 1500, height: 1000, deviceScaleFactor: 2 });

  await page.goto(`${base}/login`, { waitUntil: 'domcontentloaded' });
  await page.evaluate(() => {
    document.querySelector('#email').value = 'responder@mirsaad.test';
    document.querySelector('#password').value = 'mirsaad1234';
    document.querySelector('form').submit();
  });
  await new Promise((resolve) => setTimeout(resolve, 1500));

  await page.goto(`${base}/`, { waitUntil: 'domcontentloaded' });
  await shot(page, '01-signals');

  const tokenHref = await page.$$eval('a[href^="/tokens/"]', (links) => links[0]?.getAttribute('href'));
  const incidentHref = await page.$$eval('a[href^="/incidents/"]', (links) => links[0]?.getAttribute('href'));

  await page.goto(`${base}/tokens`, { waitUntil: 'domcontentloaded' });
  await shot(page, '02-tokens');

  if (tokenHref) {
    await page.goto(`${base}${tokenHref}`, { waitUntil: 'domcontentloaded' });
    await shot(page, '03-token-detail');
  }

  await page.goto(`${base}/incidents`, { waitUntil: 'domcontentloaded' });
  await shot(page, '04-incidents');

  if (incidentHref) {
    await page.goto(`${base}${incidentHref}`, { waitUntil: 'domcontentloaded' });
    await shot(page, '05-incident-detail');
  }

  await page.goto(`${base}/playbooks`, { waitUntil: 'domcontentloaded' });
  await shot(page, '06-playbooks');

  await page.goto(`${base}/coverage`, { waitUntil: 'domcontentloaded' });
  await shot(page, '07-coverage');

  await page.goto(`${base}/rules`, { waitUntil: 'domcontentloaded' });
  await shot(page, '08-rules');

  await page.goto(`${base}/decoys`, { waitUntil: 'domcontentloaded' });
  await shot(page, '09-decoys');

  const decoyHref = await page.$eval('a[href^="/d/"]', (link) => link.getAttribute('href'));
  if (decoyHref) {
    const attacker = await browser.newPage();
    await attacker.setViewport({ width: 1100, height: 800, deviceScaleFactor: 2 });
    await attacker.goto(`${base}${decoyHref}`, { waitUntil: 'domcontentloaded' });
    await shot(attacker, '10-decoy-login');
  }

  await page.goto(`${base}/tokens/new`, { waitUntil: 'domcontentloaded' });
  await shot(page, '11-plant-token');
} finally {
  await browser.close();
}
