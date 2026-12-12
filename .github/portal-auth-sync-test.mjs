// Real-browser tests for the Hetzen portal: cloud sync, sign-in and the offline device PIN.
// Supabase is replaced by a fake backend, so no real data or account is touched.
// Run from the repo root:  npm install --no-save playwright @supabase/supabase-js@2.98.0
//                          npx playwright install chromium   (first time only)
//                          node .github/portal-auth-sync-test.mjs
import { chromium } from 'playwright';
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const supabaseJs = readFileSync(require.resolve('@supabase/supabase-js/dist/umd/supabase.js'), 'utf8');
const port = 4300 + Math.floor(Math.random() * 400);
const server = spawn('python3', ['-m', 'http.server', String(port), '--bind', '127.0.0.1'], { stdio: 'ignore' });
const base = `http://127.0.0.1:${port}`;
const SUPA = 'https://ylddhoqixybescoqpuka.supabase.co';
const wait = ms => new Promise(r => setTimeout(r, ms));

/* ---------- fake Supabase ---------- */
const b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url');
const user = { id: '11111111-1111-1111-1111-111111111111', aud: 'authenticated', role: 'authenticated', email: 'owner@hetzen.test', factors: [{ id: 'f1', factor_type: 'totp', status: 'verified' }] };
const jwt = () => b64({ alg: 'HS256', typ: 'JWT' }) + '.' + b64({ sub: user.id, aud: 'authenticated', role: 'authenticated', aal: 'aal2', amr: [{ method: 'totp', timestamp: 1 }], session_id: 's1', exp: Math.floor(Date.now() / 1000) + 3600, iat: Math.floor(Date.now() / 1000) }) + '.sig';
// Like the real database trigger: the server sets updated_at itself, with microseconds and +00:00.
const pgNow = () => new Date().toISOString().replace('Z', '') + String(Math.floor(Math.random() * 900) + 100) + '+00:00';
const emptyCloud = () => ({ owner_id: user.id, data: { customers: [{ id: 'CUS-1', name: 'Cloud Client' }], leads: [], consultations: [], requirements: [], projects: [], quotes: [], invoices: [], documents: [], tasks: [], support: [], forms: [], automations: [] }, settings: null, report_history: [], updated_at: pgNow() });
let row, upserts, offline;

async function newContext(browser, { skipPinOffer }) {
  const context = await browser.newContext({ serviceWorkers: 'block', viewport: { width: 390, height: 844 } });
  // Serve the portal page without the CDN integrity hash, because the test supplies its own copy of supabase-js.
  await context.route(base + '/business-portal.html', async r => {
    const res = await r.fetch();
    r.fulfill({ response: res, body: (await res.text()).replace(/ integrity="sha384-[^"]*"/g, '') });
  });
  await context.route('https://cdn.jsdelivr.net/**', r => offline ? r.abort('internetdisconnected') : r.fulfill({ contentType: 'application/javascript', body: supabaseJs }));
  await context.route(SUPA + '/**', async r => {
    if (offline) return r.abort('internetdisconnected');
    const req = r.request(), url = new URL(req.url()), m = req.method();
    const json = (body, status = 200) => r.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
    if (url.pathname === '/auth/v1/token') return json({ access_token: jwt(), refresh_token: 'rt', expires_in: 3600, expires_at: Math.floor(Date.now() / 1000) + 3600, token_type: 'bearer', user });
    if (url.pathname === '/auth/v1/user') return json(user);
    if (url.pathname === '/auth/v1/logout') return r.fulfill({ status: 204 });
    if (url.pathname === '/rest/v1/portal_state') {
      const accept = req.headers()['accept'] || '';
      if (m === 'GET') {
        if (accept.includes('vnd.pgrst.object')) return row ? json(row) : json({ code: 'PGRST116', message: 'no rows' }, 406);
        return json(row ? [row] : []);
      }
      if (m === 'POST') {
        const body = JSON.parse(req.postData());
        upserts++;
        row = { ...(Array.isArray(body) ? body[0] : body), updated_at: pgNow() };
        if (accept.includes('vnd.pgrst.object')) return json({ updated_at: row.updated_at }, 201);
        return (req.headers()['prefer'] || '').includes('return=representation') ? json([{ updated_at: row.updated_at }], 201) : r.fulfill({ status: 201, body: '' });
      }
    }
    return json({});
  });
  // navigator.onLine follows the test's offline switch (the page itself still loads, like an installed app from its cache).
  await context.addInitScript(() => Object.defineProperty(Navigator.prototype, 'onLine', { configurable: true, get: () => document.cookie.indexOf('testoffline=1') < 0 }));
  if (skipPinOffer) await context.addInitScript(() => localStorage.setItem('hetzenDevicePinSkippedV1', '1'));
  return context;
}
async function setNet(context, off) { offline = off; await context.addCookies([{ name: 'testoffline', value: off ? '1' : '0', url: base }]); }

/* ---------- helpers ---------- */
const results = [];
const jsErrors = [];
const check = (name, ok, extra = '') => { results.push({ name, ok }); console.log((ok ? 'PASS ' : 'FAIL ') + name + (extra ? '  [' + extra + ']' : '')); };
const vis = (page, sel) => page.evaluate(s => { const e = document.querySelector(s); return !!e && e.offsetParent !== null; }, sel);
const gateVisible = page => page.evaluate(() => !document.getElementById('authGate').classList.contains('auth-hidden'));
const bannerVisible = page => page.evaluate(() => !!document.getElementById('syncConflictBanner'));
const errText = page => page.evaluate(() => document.getElementById('authError').textContent);
async function open(context) {
  const p = await context.newPage();
  p.on('pageerror', e => jsErrors.push(String(e)));
  p.on('dialog', d => d.accept());
  await p.goto(base + '/business-portal.html', { waitUntil: 'networkidle' });
  await wait(1200);
  return p;
}
async function signIn(p) { await p.fill('#authEmail', 'owner@hetzen.test'); await p.fill('#authPassword', 'test-password'); await p.click('#loginBtn'); await wait(2500); }
async function edit(p, name) { await p.evaluate(n => { db.customers.push({ id: 'CUS-' + n, name: n }); persist(); }, name); await wait(1500); }

/* ---------- suite 1: sign-in and cloud sync ---------- */
async function syncSuite(browser) {
  console.log('\n# Sign-in and cloud sync');
  row = emptyCloud(); upserts = 0; offline = false;
  const context = await newContext(browser, { skipPinOffer: true });
  const page = await open(context);
  check('sign-in screen shows on first open', await gateVisible(page));
  await signIn(page);
  check('signed in after password', !(await gateVisible(page)));
  check('badge says saved after sign-in', /Saved|SYNCED/.test(await page.textContent('#cloudBadge')), await page.textContent('#cloudBadge'));
  await edit(page, 'Edit One'); await edit(page, 'Edit Two'); await edit(page, 'Edit Three');
  check('no "changed on another device" warning after 3 edits', !(await bannerVisible(page)), 'uploads=' + upserts);
  check('edits reached the cloud', JSON.stringify(row.data).includes('Edit Three'));
  await page.reload({ waitUntil: 'networkidle' }); await wait(2000);
  check('no warning after reload', !(await bannerVisible(page)));
  await edit(page, 'Edit Four');
  check('no warning editing after reload', !(await bannerVisible(page)));
  // A real change from another device must still warn and must not be overwritten.
  await page.evaluate(() => { db.customers.push({ id: 'CUS-local', name: 'Local only' }); localStorage.setItem('hetzenBusinessDataV2', JSON.stringify(db)); const m = JSON.parse(localStorage.getItem('hetzenSyncMetaV1') || '{}'); m.pending = true; localStorage.setItem('hetzenSyncMetaV1', JSON.stringify(m)); });
  row = { ...row, data: { ...row.data, customers: [...row.data.customers, { id: 'CUS-other', name: 'Other device' }] }, updated_at: pgNow() };
  await page.evaluate(() => window.hetzenCloudSave()); await wait(1500);
  check('real change on another device still warns', await bannerVisible(page));
  check('real change on another device is not overwritten', JSON.stringify(row.data).includes('Other device') && !JSON.stringify(row.data).includes('Local only'));
  const cloudBefore = JSON.stringify(row.data);
  await page.click('#syncKeepBtn'); await wait(2000);
  check('"Keep this device\'s version" uploads this device', !(await bannerVisible(page)) && JSON.stringify(row.data).includes('Local only'));
  check('...and keeps the old cloud copy as a backup', await page.evaluate(c => JSON.stringify(JSON.parse(localStorage.getItem('hetzenCloudRecoveryBackupV1')).data) === c, cloudBefore));
  const page2 = await open(context);
  check('new app open asks for the password again', await gateVisible(page2) && await vis(page2, '#loginForm'));
  await context.close();
}

/* ---------- suite 2: device PIN for offline use ---------- */
async function pinSuite(browser) {
  console.log('\n# Device PIN (offline)');
  row = emptyCloud(); upserts = 0; offline = false;
  const context = await newContext(browser, { skipPinOffer: false });
  let p = await open(context);
  check('online open shows password sign-in, not PIN', await vis(p, '#loginForm') && !(await vis(p, '#pinStep')));
  await signIn(p);
  check('after sign-in a PIN is offered', await vis(p, '#pinSetup'));
  await p.fill('#pinNew', '123456'); await p.fill('#pinConfirm', '123456'); await p.click('#pinSaveBtn'); await wait(300);
  check('easy PIN 123456 refused', /too easy/.test(await errText(p)));
  await p.fill('#pinNew', '482913'); await p.fill('#pinConfirm', '482914'); await p.click('#pinSaveBtn'); await wait(300);
  check('mismatched PINs refused', /do not match/.test(await errText(p)));
  await p.fill('#pinNew', '482913'); await p.fill('#pinConfirm', '482913'); await p.click('#pinSaveBtn'); await wait(2500);
  const stored = await p.evaluate(() => localStorage.getItem('hetzenDevicePinV1'));
  check('PIN saved and portal opens', !(await gateVisible(p)) && !!stored);
  check('PIN stored only as a hash', !String(stored).includes('482913'));
  await p.close();

  await setNet(context, true);
  p = await open(context);
  check('offline: PIN screen shown, portal locked', await gateVisible(p) && await vis(p, '#pinStep') && !(await vis(p, '#loginForm')));
  await p.fill('#pinInput', '111111'); await p.click('#pinBtn'); await wait(2000);
  check('wrong PIN refused with tries left', await gateVisible(p) && /4 tries left/.test(await errText(p)), await errText(p));
  await p.fill('#pinInput', '482913'); await p.click('#pinBtn'); await wait(2000);
  check('right PIN unlocks offline', !(await gateVisible(p)));
  await p.evaluate(() => { db.customers.push({ id: 'CUS-off', name: 'Offline edit' }); persist(); }); await wait(800);
  await p.evaluate(() => go('settings')); await wait(200);
  await p.click('#devicePinSet'); await wait(300);
  check('PIN cannot be changed while unlocked by PIN', !(await vis(p, '#pinSetup')));

  await setNet(context, false);
  await p.evaluate(() => window.dispatchEvent(new Event('online'))); await wait(1500);
  check('back online: asks to sign in to upload', await p.evaluate(() => /Sign in with your password/.test(document.getElementById('pinSignInBanner')?.textContent || '')));
  await p.click('#pinSignInBanner .btn.gold'); await wait(2500);
  check('sign-in after reconnecting needs the password', await vis(p, '#loginForm'));
  await signIn(p); await wait(500);
  check('PIN not offered again', !(await vis(p, '#pinSetup')));
  check('offline edit uploaded after sign-in, no warning', JSON.stringify(row.data).includes('Offline edit') && !(await bannerVisible(p)));
  await p.close();

  await setNet(context, true);
  p = await open(context);
  for (let i = 0; i < 5; i++) { await p.fill('#pinInput', '000001'); await p.click('#pinBtn'); await wait(1500); }
  check('5 wrong PINs remove the PIN, portal stays locked', await gateVisible(p) && /removed/.test(await errText(p)) && !(await p.evaluate(() => localStorage.getItem('hetzenDevicePinV1'))));
  await p.close();
  p = await open(context);
  check('offline with no PIN: locked, asks to connect', await gateVisible(p) && await vis(p, '#pinOfflineNote'));
  await context.close();
}

await wait(800);
const browser = await chromium.launch();
try {
  await syncSuite(browser);
  await pinSuite(browser);
  check('no JavaScript errors', jsErrors.length === 0, jsErrors.slice(0, 3).join(' | '));
} finally {
  await browser.close();
  server.kill();
}
const failed = results.filter(r => !r.ok).length;
console.log(`\n${results.length - failed}/${results.length} passed`);
if (failed) { console.log('PORTAL AUTH/SYNC TESTS FAILED'); process.exit(1); }
console.log('PORTAL AUTH/SYNC TESTS PASSED');
