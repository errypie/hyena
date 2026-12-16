/**
 * Interactive Playwright SPA Route & Network Mapper for Hyena.
 * Navigates SPA routes under configured test-role cookies/headers, clicks read-only
 * navigation menus/tabs, and records in-scope XHR/Fetch API calls and loaded JS chunks.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { chromium } from 'playwright';

const SKIP_ACTION_RE =
  /(delete|remove|reset|logout|log out|sign out|exit|save|submit|create|add|confirm|pay|send|удалить|выйти|выход|сохранить|отправить|создать|сброс)/i;

function findSystemBrowserPaths() {
  const localApp = process.env.LOCALAPPDATA || '';
  const candidates = [];
  if (process.platform === 'win32') {
    candidates.push(
      'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
      'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
      path.join(localApp, 'Google', 'Chrome', 'Application', 'chrome.exe'),
      'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
      'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
      path.join(localApp, 'Yandex', 'YandexBrowser', 'Application', 'browser.exe')
    );
  } else if (process.platform === 'darwin') {
    candidates.push(
      '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
      '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
      '/Applications/Chromium.app/Contents/MacOS/Chromium',
      '/Applications/Yandex.app/Contents/MacOS/Yandex'
    );
  } else {
    candidates.push(
      '/usr/bin/sberbrowser-browser-stable',
      '/usr/bin/sberbrowser-browser',
      '/usr/bin/google-chrome',
      '/usr/bin/google-chrome-stable',
      '/usr/bin/chromium',
      '/usr/bin/chromium-browser',
      '/usr/bin/microsoft-edge',
      '/usr/bin/yandex-browser',
      '/snap/bin/chromium'
    );
  }
  return candidates.filter((p) => p && fs.existsSync(p));
}

async function launchBrowserWithFallback(customPath) {
  const baseOpts = {
    headless: true,
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  };
  const attempts = [];
  const envPath = customPath || process.env.HYENA_BROWSER_PATH || process.env.CHROME_PATH;
  if (envPath) {
    attempts.push({ label: `custom:${envPath}`, opts: { ...baseOpts, executablePath: envPath } });
  }
  // 1) Explicit system browser paths first (SberBrowser / Chrome / Chromium / Edge / Yandex)
  for (const exe of findSystemBrowserPaths()) {
    attempts.push({ label: `system:${exe}`, opts: { ...baseOpts, executablePath: exe } });
  }
  // 2) Playwright channels (Chrome / Edge)
  attempts.push({ label: 'channel:chrome', opts: { ...baseOpts, channel: 'chrome' } });
  attempts.push({ label: 'channel:msedge', opts: { ...baseOpts, channel: 'msedge' } });
  // 3) Fallback to Playwright's bundled Chromium (if downloaded)
  attempts.push({ label: 'bundled:chromium', opts: { ...baseOpts } });

  const errors = [];
  for (const a of attempts) {
    try {
      const browser = await chromium.launch(a.opts);
      process.stderr.write(`[Playwright] Launched browser via ${a.label}\n`);
      return browser;
    } catch (err) {
      errors.push(`${a.label}: ${err?.message?.split('\n')[0] || err}`);
    }
  }
  throw new Error(`No usable Chromium/Chrome/Edge found. Tried:\n${errors.join('\n')}`);
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf-8'));
}

async function main() {
  const cfg = await readStdin();
  const allowedHosts = new Set((cfg.allowedHosts || []).map((h) => h.toLowerCase()));
  const baseUrl = cfg.baseUrl;
  const parsedBase = new URL(baseUrl);
  const maxPages = cfg.maxPages || 30;
  const clickNavigation = cfg.clickNavigation !== false;
  const maxClicksPerPage = cfg.maxClicksPerPage || 18;

  const browser = await launchBrowserWithFallback(cfg.browserExecutablePath);
  const apiRequests = [];
  const jsChunkUrls = new Set();
  const seenApi = new Set();

  try {
    for (const role of cfg.roles || []) {
      const contextOpts = {
        ignoreHTTPSErrors: Boolean(cfg.ignoreHTTPSErrors),
        extraHTTPHeaders: role.headers || {},
      };
      if (role.clientCertPath) {
        contextOpts.clientCertificates = [
          {
            origin: parsedBase.origin,
            certPath: role.clientCertPath,
            ...(role.clientKeyPath ? { keyPath: role.clientKeyPath } : {}),
          },
        ];
      }

      const context = await browser.newContext(contextOpts);
      const cookieEntries = Object.entries(role.cookies || {}).map(([name, value]) => ({
        name,
        value: String(value),
        domain: parsedBase.hostname,
        path: '/',
      }));
      if (cookieEntries.length > 0) {
        await context.addCookies(cookieEntries);
      }

      const page = await context.newPage();

      page.on('request', (req) => {
        const rtype = req.resourceType();
        try {
          const u = new URL(req.url());
          if (!allowedHosts.has(u.hostname.toLowerCase())) return;

          if (rtype === 'script' || u.pathname.endsWith('.js') || u.pathname.endsWith('.mjs')) {
            jsChunkUrls.add(`${u.origin}${u.pathname}`);
            return;
          }

          if (rtype !== 'xhr' && rtype !== 'fetch') return;
          const cleanUrl = `${u.origin}${u.pathname}${u.search}`;
          const key = `${role.name}|${req.method()}|${u.origin}${u.pathname}`;
          if (!seenApi.has(key)) {
            seenApi.add(key);
            let postData = null;
            try {
              postData = req.postData();
            } catch {
              postData = null;
            }
            apiRequests.push({
              role: role.name,
              method: req.method().toUpperCase(),
              url: cleanUrl,
              postData: postData ? String(postData).slice(0, 6000) : null,
              contentType: req.headers()['content-type'] || null,
            });
          }
        } catch {
          // ignore invalid URLs
        }
      });

      const queue = (cfg.seedPaths || ['/']).map((p) => new URL(p, baseUrl).toString());
      const visited = new Set();
      const clickedLabels = new Set();

      const enqueueUrl = (raw) => {
        try {
          const abs = new URL(raw, page.url() || baseUrl);
          if (!allowedHosts.has(abs.hostname.toLowerCase())) return;
          if (abs.protocol !== 'http:' && abs.protocol !== 'https:') return;
          const normalized = `${abs.origin}${abs.pathname}${abs.search}${abs.hash}`;
          if (!visited.has(normalized) && !queue.includes(normalized)) {
            queue.push(normalized);
          }
        } catch {
          // ignore
        }
      };

      while (queue.length > 0 && visited.size < maxPages) {
        const nextUrl = queue.shift();
        if (!nextUrl || visited.has(nextUrl)) continue;
        visited.add(nextUrl);

        try {
          await page.goto(nextUrl, { waitUntil: 'networkidle', timeout: 15000 });
          await page.waitForTimeout(450);

          const hrefs = await page.$$eval('a[href]', (els) =>
            els.map((el) => el.getAttribute('href')).filter(Boolean)
          );
          for (const h of hrefs) enqueueUrl(h);

          if (clickNavigation) {
            const navSelector = [
              'nav a',
              'nav button',
              'aside a',
              'aside button',
              '[role="menuitem"]',
              '[role="tab"]',
              '[role="treeitem"]',
              '.sidebar a',
              '.sidebar button',
              '.menu a',
              '.menu-item',
              '.nav-link',
            ].join(', ');

            const handles = await page.$$(navSelector);
            let clicksDone = 0;

            for (const el of handles) {
              if (clicksDone >= maxClicksPerPage) break;
              try {
                if (!(await el.isVisible())) continue;
                const text = ((await el.innerText()) || '').trim().replace(/\s+/g, ' ').slice(0, 60);
                const aria = ((await el.getAttribute('aria-label')) || '').trim();
                const label = text || aria;
                if (!label || SKIP_ACTION_RE.test(label)) continue;

                const clickKey = `${role.name}|${label}`;
                if (clickedLabels.has(clickKey)) continue;
                clickedLabels.add(clickKey);

                const beforeUrl = page.url();
                await el.click({ timeout: 2500 });
                clicksDone++;
                await page.waitForTimeout(400);
                try {
                  await page.waitForLoadState('networkidle', { timeout: 3000 });
                } catch {
                  // ignore long-polling timeout
                }

                const afterUrl = page.url();
                if (afterUrl !== beforeUrl) {
                  enqueueUrl(afterUrl);
                  try {
                    await page.goto(nextUrl, { waitUntil: 'networkidle', timeout: 10000 });
                    await page.waitForTimeout(250);
                  } catch {
                    break;
                  }
                }
              } catch {
                // ignore detached element
              }
            }
          }
        } catch {
          // continue crawling remaining routes
        }
      }

      await context.close();
    }
  } finally {
    await browser.close();
  }

  process.stdout.write(
    JSON.stringify({
      apiRequests,
      jsChunkUrls: Array.from(jsChunkUrls),
    })
  );
}

main().catch((err) => {
  process.stderr.write(String(err));
  process.exit(1);
});
