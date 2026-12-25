/**
 * hCaptcha ソルバー。プロバイダは 2captcha / capsolver / yescaptcha / nonecap。
 *
 * 変更点:
 *  - 外向きは IPv4 固定（net.js の agent4）。IPv6 張り付きで solve が
 *    1 件も作られない事象を潰す
 *  - CAPTCHA_BASE_URL に /v1 まで含まれていても二重化しない
 *  - 送信前に /v1/me でプリフライト（キー・scope・送信元IP・到達性を確定）。
 *    ここで落ちれば solve を作らずに具体的な理由を返す
 *  - エラーは code / param / request_id / 例外コードを必ず載せる
 *  - proxy は private / localhost を送らない。proxy 起因の 422 は外して再送
 *  - 戻り値は { token, respKey }
 */
import { config } from './config.js';
import { isPrivateIp } from './util.js';
import { agent4 } from './net.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const errCode = (e) => e?.cause?.code || e?.code || e?.name || String(e?.message || e);

export const captchaEnabled = () => !!(config.captchaKey && config.captchaProvider);

const baseUrl = () => {
  const raw = String(config.captchaBase || 'https://api.nonecap.com').replace(/\/+$/, '');
  return raw.endsWith('/v1') ? raw.slice(0, -3) : raw;
};

/* --- プリフライト ------------------------------------------------------ */

let pfCache = null;
let pfAt = 0;

export async function nonecapPreflight({ force = false } = {}) {
  if (!config.captchaKey) return { ok: false, error: 'CAPTCHA_API_KEY 未設定' };
  if (!force && pfCache && Date.now() - pfAt < 60_000) return pfCache;

  const out = await (async () => {
    let r;
    try {
      r = await fetch(`${baseUrl()}/v1/me`, {
        headers: { authorization: `Bearer ${config.captchaKey}` },
        signal: AbortSignal.timeout(8000),
        dispatcher: agent4
      });
    } catch (e) {
      return { ok: false, error: `到達不可 (${errCode(e)})`, status: 0 };
    }
    if (r.status === 401) {
      return { ok: false, error: '401 unauthorized（キーが無効 / 失効 / 形式違い）', status: 401 };
    }
    if (r.status === 403) {
      return { ok: false, error: '403 forbidden（scope 不足 or 送信元 IP 制限）', status: 403 };
    }
    if (!r.ok) return { ok: false, error: `http ${r.status}`, status: r.status };
    const j = await r.json().catch(() => null);
    return { ok: true, status: r.status, balance: j?.credits_balance ?? null };
  })();

  pfCache = out;
  pfAt = Date.now();
  return out;
}

/* --- プロキシ ---------------------------------------------------------- */

function usableProxy(raw) {
  const s = String(raw || '').trim();
  if (!s) return null;
  let u;
  try {
    u = new URL(s);
  } catch {
    return { value: s, ok: false, why: 'URL として解釈できません' };
  }
  const host = u.hostname;
  if (!host) return { value: s, ok: false, why: 'ホスト名がありません' };
  if (isPrivateIp(host) || /^localhost$/i.test(host) || !host.includes('.')) {
    return { value: s, ok: false, why: `private / 内部アドレス (${host})` };
  }
  return { value: s, ok: true };
}

let proxyWarned = false;
function pickProxy() {
  const explicit = usableProxy(config.captchaProxy);
  const fallback = explicit ? null : usableProxy(config.raProxy);
  const chosen = explicit || fallback;
  if (!chosen) return null;
  if (!chosen.ok) {
    if (!proxyWarned) {
      proxyWarned = true;
      console.warn(`[captcha] proxy を送らない: ${chosen.why} → ${chosen.value}`);
    }
    return null;
  }
  return chosen.value;
}

/* --- 各プロバイダ ------------------------------------------------------ */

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

  const created = await fetch('https://2captcha.com/in.php', {
    method: 'POST',
    body: p,
    dispatcher: agent4
  }).then((r) => r.json());
  if (created.status !== 1) throw new Error(`2captcha in: ${created.request}`);

  const id = created.request;
  const until = Date.now() + timeout;
  while (Date.now() < until) {
    await sleep(5000);
    const j = await fetch(
      `https://2captcha.com/res.php?key=${encodeURIComponent(config.captchaKey)}&action=get&id=${id}&json=1`,
      { dispatcher: agent4 }
    ).then((r) => r.json());
    if (j.status === 1) return { token: j.request, respKey: null };
    if (j.request !== 'CAPCHA_NOT_READY') throw new Error(`2captcha res: ${j.request}`);
  }
  throw new Error('2captcha timeout');
}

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
      body: JSON.stringify({ clientKey: config.captchaKey, ...body }),
      dispatcher: agent4
    }).then((r) => r.json());

  const c = await post('/createTask', { task });
  if (c.errorId) throw new Error(`${base}: ${c.errorDescription || c.errorCode}`);

  const until = Date.now() + timeout;
  while (Date.now() < until) {
    await sleep(3000);
    const j = await post('/getTaskResult', { taskId: c.taskId });
    if (j.status === 'ready') {
      const sol = j.solution || {};
      const token = sol.gRecaptchaResponse || sol.token || sol.captchaAnswer || null;
      if (!token) throw new Error(`${base}: empty solution`);
      return { token, respKey: sol.respKey || sol.resp_key || null };
    }
    if (j.errorId) throw new Error(`${base}: ${j.errorDescription || j.errorCode}`);
  }
  throw new Error(`${base}: timeout`);
}

/**
 * NoneCap。プリフライト → POST /v1/solves（?wait）→ 202 のときだけ GET ポーリング。
 * 失敗 solve は課金されないので再試行は安全。
 */
async function noneCap({ sitekey, pageurl, rqdata, userAgent, timeout }) {
  const pf = await nonecapPreflight();
  if (!pf.ok) throw new Error(`nonecap preflight 失敗: ${pf.error}`);
  if (!sitekey) throw new Error('nonecap: sitekey が空（Discord の 400 応答を確認）');

  const base = baseUrl();
  const headers = {
    authorization: `Bearer ${config.captchaKey}`,
    'content-type': 'application/json'
  };

  const deadline = Date.now() + timeout;
  const left = () => Math.max(0, deadline - Date.now());
  const waitParam = (cap = 90) => Math.min(Math.max(Math.ceil(left() / 1000), 1), cap);
  const retryAfter = (res) =>
    Math.min(Math.max(Number(res.headers.get('retry-after') || 0) * 1000, 1500), 20000);

  const describe = async (res) => {
    const text = await res.text().catch(() => '');
    let j = null;
    try {
      j = JSON.parse(text);
    } catch {}
    const code = j?.error?.code || `http ${res.status}`;
    const msg = j?.error?.message || text.slice(0, 300) || res.statusText;
    const param = j?.error?.param ? ` param=${j.error.param}` : '';
    const rid = j?.error?.request_id || res.headers.get('x-request-id') || '';
    const err = new Error(`nonecap ${code}${param}: ${msg}${rid ? ` [${rid}]` : ''}`);
    err.status = res.status;
    err.code = code;
    err.param = j?.error?.param || null;
    err.retryable = !!j?.error?.retryable;
    return err;
  };

  const bodyFor = (proxy) => {
    const b = { type: 'hcaptcha_enterprise', sitekey, url: pageurl };
    if (rqdata) b.rqdata = rqdata;
    if (userAgent) b.user_agent = userAgent;
    if (proxy) b.proxy = proxy;
    return b;
  };

  let proxy = pickProxy();
  let solve = null;

  for (let pass = 0; pass < 2; pass++) {
    for (let i = 0; i < 4; i++) {
      let res;
      try {
        res = await fetch(`${base}/v1/solves?wait=${waitParam()}`, {
          method: 'POST',
          headers,
          body: JSON.stringify(bodyFor(proxy)),
          signal: AbortSignal.timeout(Math.max(left(), 15000)),
          dispatcher: agent4
        });
      } catch (e) {
        if (i === 3) throw new Error(`nonecap submit 到達不可 (${errCode(e)})`);
        await sleep(1200 * (i + 1));
        continue;
      }

      if (res.status === 200 || res.status === 202) {
        solve = await res.json().catch(() => null);
        if (solve?.id) break;
        throw new Error('nonecap submit: solve id が返らない');
      }
      if (res.status === 429) {
        await sleep(retryAfter(res));
        continue;
      }

      const err = await describe(res);
      const proxyIssue = res.status === 422 && /proxy/i.test(String(err.param || err.message));
      if (proxyIssue && proxy && pass === 0) {
        console.warn(`[captcha] proxy を外して再送: ${err.message}`);
        proxy = null;
        break;
      }
      throw err;
    }
    if (solve?.id) break;
  }
  if (!solve?.id) throw new Error('nonecap submit: 失敗');

  while (solve.status === 'pending' || solve.status === 'solving') {
    if (Date.now() >= deadline) {
      fetch(`${base}/v1/solves/${solve.id}`, {
        method: 'DELETE',
        headers,
        dispatcher: agent4
      }).catch(() => {});
      throw new Error(`nonecap timeout (${solve.status})`);
    }
    await sleep(Math.min(2000, left() || 1));

    let res;
    try {
      res = await fetch(`${base}/v1/solves/${solve.id}?wait=${waitParam(20)}`, {
        headers,
        dispatcher: agent4
      });
    } catch (e) {
      if (Date.now() >= deadline) throw new Error(`nonecap poll 到達不可 (${errCode(e)})`);
      continue;
    }
    if (res.status === 200) {
      solve = (await res.json().catch(() => null)) || solve;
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
    const msg = solve.error?.message || 'token なし';
    const err = new Error(`nonecap ${code}: ${msg}`);
    err.retryable = !!solve.error?.retryable;
    throw err;
  }
  return { token: solve.token, respKey: solve.resp_key || null, solveId: solve.id };
}

export async function solveHcaptcha({
  sitekey,
  pageurl = 'https://discord.com/login',
  rqdata,
  userAgent
}) {
  if (!captchaEnabled()) throw new Error('captcha not configured');

  const opts = { sitekey, pageurl, rqdata, userAgent, timeout: config.captchaTimeoutMs };
  switch (config.captchaProvider) {
    case 'nonecap':
      return noneCap(opts);
    case 'capsolver':
      return taskProvider('https://api.capsolver.com', 'HCaptchaTaskProxyLess', 'enterprise', opts);
    case 'yescaptcha':
      return taskProvider('https://api.yescaptcha.com', 'HCaptchaTaskProxyLess', 'flat', opts);
    case '2captcha':
    default:
      return twoCaptcha(opts);
  }
}
