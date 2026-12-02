/**
 * hCaptcha ソルバー。プロバイダは 2captcha / capsolver / yescaptcha / nonecap。
 * キー未設定なら captchaEnabled() が false を返し、呼び出し側は貼り付けへ倒す。
 *
 * 注意: rqdata の渡し方がプロバイダで違う。
 *   CapSolver  : task.enterprisePayload = { rqdata }
 *   YesCaptcha : task.rqdata （フラット。enterprisePayload は無視される）
 *   NoneCap    : body.rqdata（type を hcaptcha_enterprise にする）
 *
 * 注意: Discord の sitekey は enterprise で、トークンの提出元 IP と
 * ソルバーの egress IP がズレると弾かれやすい。RA_PROXY / CAPTCHA_PROXY を
 * 渡して揃えること（private アドレスは NoneCap 側から見えないので不可）。
 */
import { config } from './config.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export const captchaEnabled = () => !!(config.captchaKey && config.captchaProvider);

async function twoCaptcha({ sitekey, pageurl, rqdata, userAgent, timeout }) {
  const p = new URLSearchParams({
    key: config.captchaKey,
    method: 'hcaptcha',
    sitekey,
    pageurl,
    json: '1'
  });
  if (userAgent) p.set('useragent', userAgent);
  if (rqdata) p.set('data', rqdata);

  const created = await fetch('https://2captcha.com/in.php', { method: 'POST', body: p }).then((r) =>
    r.json()
  );
  if (created.status !== 1) throw new Error(`2captcha in: ${created.request}`);

  const id = created.request;
  const until = Date.now() + timeout;
  while (Date.now() < until) {
    await sleep(5000);
    const j = await fetch(
      `https://2captcha.com/res.php?key=${encodeURIComponent(config.captchaKey)}&action=get&id=${id}&json=1`
    ).then((r) => r.json());
    if (j.status === 1) return j.request;
    if (j.request !== 'CAPCHA_NOT_READY') throw new Error(`2captcha res: ${j.request}`);
  }
  throw new Error('2captcha timeout');
}

/**
 * CapSolver / YesCaptcha は createTask / getTaskResult の同一仕様。
 * rqdataStyle: 'enterprise' = enterprisePayload オブジェクト / 'flat' = task.rqdata
 */
async function taskProvider(base, taskType, rqdataStyle, { sitekey, pageurl, rqdata, userAgent, timeout }) {
  const task = { type: taskType, websiteURL: pageurl, websiteKey: sitekey };
  if (rqdata) {
    if (rqdataStyle === 'flat') task.rqdata = rqdata;
    else task.enterprisePayload = { rqdata };
  }
  if (userAgent) task.userAgent = userAgent;

  const post = (path, body) =>
    fetch(`${base}${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ clientKey: config.captchaKey, ...body })
    }).then((r) => r.json());

  const c = await post('/createTask', { task });
  if (c.errorId) throw new Error(`${base}: ${c.errorDescription || c.errorCode}`);

  const until = Date.now() + timeout;
  while (Date.now() < until) {
    await sleep(3000);
    const j = await post('/getTaskResult', { taskId: c.taskId });
    if (j.status === 'ready') {
      const token =
        j.solution?.gRecaptchaResponse || j.solution?.token || j.solution?.captchaAnswer || null;
      if (!token) throw new Error(`${base}: empty solution`);
      return token;
    }
    if (j.errorId) throw new Error(`${base}: ${j.errorDescription || j.errorCode}`);
  }
  throw new Error(`${base}: timeout`);
}

/**
 * NoneCap（api.nonecap.com/v1/solves）。
 * ?wait= でブロックさせ、202 のときだけ GET でポーリングする。
 * 429 は Retry-After で待って再送。失敗 solve は課金されないので再試行は安全。
 */
async function noneCap({ sitekey, pageurl, rqdata, userAgent, timeout }) {
  const base = config.captchaBase.replace(/\/+$/, '');
  const headers = {
    authorization: `Bearer ${config.captchaKey}`,
    'content-type': 'application/json'
  };

  const body = {
    type: rqdata ? 'hcaptcha_enterprise' : 'hcaptcha',
    sitekey,
    url: pageurl
  };
  if (rqdata) body.rqdata = rqdata;
  if (userAgent) body.user_agent = userAgent;
  const proxy = config.captchaProxy || config.raProxy;
  if (proxy) body.proxy = proxy;

  const deadline = Date.now() + timeout;
  const left = () => Math.max(0, deadline - Date.now());
  const waitParam = () => Math.min(Math.max(Math.ceil(left() / 1000), 1), 30);

  const retryAfter = (res) => {
    const ra = Number(res.headers.get('retry-after') || 0);
    return Math.min(Math.max(ra * 1000, 1500), 20000);
  };

  const describe = async (res) => {
    const text = await res.text().catch(() => '');
    let j = null;
    try {
      j = JSON.parse(text);
    } catch {}
    const code = j?.error?.code || `http ${res.status}`;
    const msg = j?.error?.message || text.slice(0, 200) || res.statusText;
    return new Error(`nonecap ${code}: ${msg}`);
  };

  let solve = null;
  for (let i = 0; i < 4; i++) {
    let res;
    try {
      res = await fetch(`${base}/v1/solves?wait=${waitParam()}`, {
        method: 'POST',
        headers,
        body: JSON.stringify(body)
      });
    } catch (e) {
      if (i === 3) throw new Error(`nonecap submit: ${e?.message || e}`);
      await sleep(1200 * (i + 1));
      continue;
    }
    if (res.status === 200 || res.status === 202) {
      solve = await res.json().catch(() => null);
      if (solve?.id) break;
      throw new Error('nonecap submit: no solve id');
    }
    if (res.status === 429) {
      await sleep(retryAfter(res));
      continue;
    }
    throw await describe(res);
  }
  if (!solve) throw new Error('nonecap submit: failed');

  while (solve.status === 'pending' || solve.status === 'solving') {
    if (Date.now() >= deadline) {
      fetch(`${base}/v1/solves/${solve.id}`, { method: 'DELETE', headers }).catch(() => {});
      throw new Error(`nonecap timeout (${solve.status})`);
    }
    await sleep(Math.min(2000, left() || 1));

    let res;
    try {
      res = await fetch(`${base}/v1/solves/${solve.id}?wait=20`, { headers });
    } catch (e) {
      if (Date.now() >= deadline) throw new Error(`nonecap poll: ${e?.message || e}`);
      continue;
    }
    if (res.status === 200) {
      solve = await res.json().catch(() => solve);
      break;
    }
    if (res.status === 202) continue;
    if (res.status === 429) {
      await sleep(retryAfter(res));
      continue;
    }
    throw await describe(res);
  }

  if (solve.status !== 'solved' || !solve.token) {
    const code = solve.error?.code || solve.status || 'unknown';
    const msg = solve.error?.message || 'no token';
    throw new Error(`nonecap ${code}: ${msg}`);
  }
  return solve.token;
}

export async function solveHcaptcha({ sitekey, pageurl, rqdata, userAgent }) {
  if (!captchaEnabled()) throw new Error('captcha not configured');

  const opts = { sitekey, pageurl, rqdata, userAgent, timeout: config.captchaTimeoutMs };
  switch (config.captchaProvider) {
    case 'nonecap':
      return noneCap(opts);
    case 'capsolver':
      return taskProvider('https://api.capsolver.com', 'HCaptchaTaskProxyLess', 'enterprise', opts);
    case 'yescaptcha':
      return taskProvider('https://api.yescaptcha.com', 'HCaptchaTaskProxyless', 'flat', opts);
    case '2captcha':
    default:
      return twoCaptcha(opts);
  }
}