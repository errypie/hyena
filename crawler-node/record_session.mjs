/**
 * Interactive Visible Browser Session Recorder for Hyena.
 * Opens a real visible SberBrowser / Chrome window so the analyst can log in (SSO/2FA)
 * and click through business workflows under a chosen role (admin / user / user_b).
 * Captures all XHR/Fetch calls, JSON responses, and cookies until the browser window is closed.
 */
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright';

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

async function launchVisibleBrowser(customPath) {
  const baseOpts = {
    headless: false,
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

  for (const a of attempts) {
    try {
      return await chromium.launch(a.opts);
    } catch {
      // try next
    }
  }
  throw new Error('Не найден установленный SberBrowser / Chrome / Edge для открытия окна записи.');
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
  const targetUrl = cfg.targetUrl;
  const roleName = cfg.role || 'admin';
  const maxSeconds = cfg.maxSeconds || 300;
  const parsedTarget = new URL(targetUrl);

  const browser = await launchVisibleBrowser(cfg.browserExecutablePath);
  const events = [];
  let latestAuthHeaders = {};

  try {
    const context = await browser.newContext({
      ignoreHTTPSErrors: true,
      viewport: null,
    });
    const page = await context.newPage();

    const attachPageListeners = (p) => {
      p.on('response', async (resp) => {
        try {
          const req = resp.request();
          const rtype = req.resourceType();
          if (rtype !== 'xhr' && rtype !== 'fetch' && rtype !== 'document') return;
          const u = new URL(req.url());
          if (u.hostname.toLowerCase() !== parsedTarget.hostname.toLowerCase()) return;

          const reqHeaders = req.headers();
          for (const hk of ['authorization', 'x-api-key', 'x-auth-token', 'x-csrf-token', 'x-xsrf-token']) {
            if (reqHeaders[hk]) latestAuthHeaders[hk] = reqHeaders[hk];
          }

          let postData = null;
          try {
            postData = req.postData();
          } catch {
            postData = null;
          }

          let respPreview = '';
          const ct = (resp.headers()['content-type'] || '').toLowerCase();
          if (ct.includes('json') || ct.includes('text')) {
            try {
              respPreview = (await resp.text()).slice(0, 10000);
            } catch {
              respPreview = '';
            }
          }

          events.push({
            role: roleName,
            method: req.method().toUpperCase(),
            url: `${u.origin}${u.pathname}${u.search}`,
            request_headers: reqHeaders,
            request_body: postData ? String(postData).slice(0, 8000) : null,
            request_content_type: reqHeaders['content-type'] || null,
            status_code: resp.status(),
            response_content_type: resp.headers()['content-type'] || '',
            response_preview: respPreview,
          });
        } catch {
          // ignore
        }
      });
    };

    attachPageListeners(page);
    context.on('page', attachPageListeners);

    await page.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 30000 }).catch(() => {});

    // Wait until user closes the browser page/window (or timeout expires)
    await Promise.race([
      new Promise((resolve) => page.on('close', resolve)),
      new Promise((resolve) => context.on('close', resolve)),
      new Promise((resolve) => setTimeout(resolve, maxSeconds * 1000)),
    ]);

    // Grab final cookies from browser context before closing
    let cookieHeader = '';
    try {
      const cookies = await context.cookies([parsedTarget.origin]);
      cookieHeader = cookies.map((c) => `${c.name}=${c.value}`).join('; ');
    } catch {
      cookieHeader = '';
    }

    process.stdout.write(
      JSON.stringify({
        role: roleName,
        baseUrl: parsedTarget.origin,
        cookieHeader,
        authHeaders: latestAuthHeaders,
        events,
      })
    );
  } finally {
    await browser.close().catch(() => {});
  }
}

main().catch((err) => {
  process.stderr.write(String(err));
  process.exit(1);
});
