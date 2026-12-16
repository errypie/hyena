/**
 * Interactive Playwright SPA Route & Deep API Mapper for Hyena.
 * - Uses system SberBrowser / Chrome / Edge / Chromium / Yandex (no Chromium download needed)
 * - Protects role sessions by aborting logout/signout requests & pinning exact raw Cookie headers
 * - Clicks navigation menus, tabs, accordions, and sample table rows/cards + scrolls for lazy widgets
 * - Intercepts XHR/Fetch requests AND JSON responses (extracting real entity IDs & nested API URLs)
 */
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright';

const SKIP_ACTION_RE =
  /(delete|remove|reset|logout|log out|sign out|logoff|exit|save|submit|create|add|confirm|pay|send|удалить|выйти|выход|сохранить|отправить|создать|сброс)/i;

const BLOCKED_URL_RE =
  /(logout|signout|logoff|log-out|sign-out|kill-session|revoke-session)/i;

const ID_KEYS = ['id', 'uuid', 'userId', 'user_id', 'orgId', 'org_id', 'projectId', 'project_id', 'orderId', 'order_id', 'accountId', 'account_id'];
const API_PATH_IN_JSON_RE = /^\/(?:api|rest|v\d+|admin|internal|svc|bff)\/[a-zA-Z0-9_\-\/]+$/i;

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
  for (const exe of findSystemBrowserPaths()) {
    attempts.push({ label: `system:${exe}`, opts: { ...baseOpts, executablePath: exe } });
  }
  attempts.push({ label: 'channel:chrome', opts: { ...baseOpts, channel: 'chrome' } });
  attempts.push({ label: 'channel:msedge', opts: { ...baseOpts, channel: 'msedge' } });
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
  throw new Error(`No usable Chromium/Chrome/Edge/SberBrowser found. Tried:\n${errors.join('\n')}`);
}

function extractFollowUpFromJson(data, origin, basePath, outUrls) {
  const ids = new Set();
  const walk = (node, depth) => {
    if (!node || depth > 4 || outUrls.size > 400) return;
    if (Array.isArray(node)) {
      for (const item of node.slice(0, 5)) walk(item, depth + 1);
      return;
    }
    if (typeof node === 'object') {
      for (const [k, v] of Object.entries(node)) {
        if (typeof v === 'string') {
          if (API_PATH_IN_JSON_RE.test(v.trim())) {
            outUrls.add(`${origin}${v.trim()}`);
          } else if (ID_KEYS.includes(k) && v.length >= 1 && v.length <= 64 && /^[a-zA-Z0-9_-]+$/.test(v)) {
            ids.add(v);
          }
        } else if (typeof v === 'number' && ID_KEYS.includes(k) && Number.isInteger(v) && v > 0) {
          ids.add(String(v));
        } else if (typeof v === 'object') {
          walk(v, depth + 1);
        }
      }
    }
  };
  walk(data, 0);

  // Build detail URLs from observed collection path + real IDs (e.g. /api/v1/users -> /api/v1/users/42)
  const cleanBase = basePath.replace(/\/+$/, '');
  if (cleanBase && cleanBase.startsWith('/api') && !/\/\d+$/.test(cleanBase)) {
    for (const id of Array.from(ids).slice(0, 2)) {
      outUrls.add(`${origin}${cleanBase}/${id}`);
    }
  }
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
  const maxClicksPerPage = cfg.maxClicksPerPage || 24;

  const browser = await launchBrowserWithFallback(cfg.browserExecutablePath);
  const apiRequests = [];
  const jsChunkUrls = new Set();
  const chainedApiUrls = new Set();
  const seenApi = new Set();

  try {
    for (const role of cfg.roles || []) {
      const extraHeaders = { ...(role.headers || {}) };
      const rawCookie = (role.rawCookie || '').trim();
      if (rawCookie && !Object.keys(extraHeaders).some((k) => k.toLowerCase() === 'cookie')) {
        extraHeaders.Cookie = rawCookie;
      }

      const contextOpts = {
        ignoreHTTPSErrors: Boolean(cfg.ignoreHTTPSErrors),
        extraHTTPHeaders: extraHeaders,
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

      // Abort any logout/signout requests inside the browser so the session is never revoked!
      await page.route('**/*', async (route) => {
        const reqUrl = route.request().url();
        if (BLOCKED_URL_RE.test(reqUrl)) {
          await route.abort();
          return;
        }
        await route.continue();
      });

      page.on('request', (req) => {
        const rtype = req.resourceType();
        try {
          const u = new URL(req.url());
          if (!allowedHosts.has(u.hostname.toLowerCase())) return;
          if (BLOCKED_URL_RE.test(u.pathname)) return;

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
          // ignore
        }
      });

      // Mine JSON API responses for real object IDs & nested API links
      page.on('response', async (resp) => {
        try {
          const req = resp.request();
          const rtype = req.resourceType();
          if (rtype !== 'xhr' && rtype !== 'fetch') return;
          if (resp.status() < 200 || resp.status() >= 300) return;
          const u = new URL(resp.url());
          if (!allowedHosts.has(u.hostname.toLowerCase())) return;
          const ct = (resp.headers()['content-type'] || '').toLowerCase();
          if (!ct.includes('json')) return;
          const text = await resp.text();
          if (text && text.length < 200000) {
            const parsed = JSON.parse(text);
            extractFollowUpFromJson(parsed, u.origin, u.pathname, chainedApiUrls);
          }
        } catch {
          // ignore unreadable or non-JSON responses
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
          if (BLOCKED_URL_RE.test(abs.pathname)) return;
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
          // Use domcontentloaded instead of networkidle: corporate SPAs with Dynatrace/RUM/WebSockets
          // keep connections open forever and cause networkidle to stall for the full 15s timeout!
          await page.goto(nextUrl, { waitUntil: 'domcontentloaded', timeout: 10000 });
          await page.waitForTimeout(650);

          // Scroll once to trigger lazy-loaded tables/widgets
          try {
            await page.evaluate(() => window.scrollTo(0, document.body.scrollHeight));
            await page.waitForTimeout(250);
          } catch {
            // ignore
          }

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
              '[aria-expanded="false"]',
              'details summary',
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
                await el.click({ timeout: 1800 });
                clicksDone++;
                await page.waitForTimeout(450);

                const afterUrl = page.url();
                if (afterUrl !== beforeUrl) {
                  enqueueUrl(afterUrl);
                  try {
                    await page.goto(nextUrl, { waitUntil: 'domcontentloaded', timeout: 8000 });
                    await page.waitForTimeout(350);
                  } catch {
                    break;
                  }
                }
              } catch {
                // ignore detached element
              }
            }

            // Click up to 2 sample table rows / cards to uncover detail-page APIs
            const rowHandles = await page.$$('tbody tr, [role="row"] a, .card a');
            let rowClicks = 0;
            for (const rowEl of rowHandles.slice(0, 3)) {
              if (rowClicks >= 2) break;
              try {
                if (!(await rowEl.isVisible())) continue;
                const txt = ((await rowEl.innerText()) || '').trim();
                if (SKIP_ACTION_RE.test(txt)) continue;
                const beforeUrl = page.url();
                await rowEl.click({ timeout: 1800 });
                rowClicks++;
                await page.waitForTimeout(450);
                const afterUrl = page.url();
                if (afterUrl !== beforeUrl) {
                  enqueueUrl(afterUrl);
                  try {
                    await page.goto(nextUrl, { waitUntil: 'domcontentloaded', timeout: 8000 });
                    await page.waitForTimeout(300);
                  } catch {
                    break;
                  }
                }
              } catch {
                // ignore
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
      chainedApiUrls: Array.from(chainedApiUrls),
    })
  );
}

main().catch((err) => {
  process.stderr.write(String(err));
  process.exit(1);
});
