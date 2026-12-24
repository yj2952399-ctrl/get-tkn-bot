/**
 * hCaptcha ソルバー。プロバイダは 2captcha / capsolver / yescaptcha / nonecap。
 * キー未設定なら captchaEnabled() が false を返し、呼び出し側は貼り付けへ倒す。
 *
 * 変更点:
 *  - 戻り値を { token, respKey } に統一（Discord は rqtoken とセットで扱う）
 *  - NoneCap の type を常に hcaptcha_enterprise に固定。
 *    従来は rqdata の有無で hcaptcha に落ちていた（Discord は enterprise 固定）
 *  - proxy を正規化し、NoneCap から到達できない private / localhost を送らない。
 *    従来は RA_PROXY をそのまま流していたため solve が 1 件も作られず
 *    422 validation_error で即死していた（＝ダッシュボードに何も残らない）
 *  - proxy 起因の 422 では proxy を外して 1 回だけ自動再送
 *  - エラー本文の code / param / request_id を捨てずにメッセージへ載せる
 *  - wait は残り時間に追従（1〜90 にクランプ）
 *  - 429 は Retry-After を待って再送
 *
 * 注意: Discord の sitekey は enterprise で、トークンの提出元 IP と
 * ソルバーの egress IP がズレると弾かれる。CAPTCHA_PROXY は
 * 「インターネットから見える」プロキシを指定すること。
 */
import { config } from './config.js';
import { isPrivateIp } from './util.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export const captchaEnabled = () => !!(config.captchaKey && config.captchaProvider);

/** プロキシ URL を検証する。private / localhost は NoneCap 側から見えない。 */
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
      console.warn(
        `[captcha] proxy を送らない: ${chosen.why} → ${chosen.value}（NoneCap から到達不可）`
      );
    }
    return null;
  }
  return chosen.value;
}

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
      body: JSON.stringify({ clientKey: config.captchaKey, ...body })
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
 * NoneCap（POST /v1/solves、GET /v1/solves/{id}）。
 * ?wait= でブロックさせ、202 のときだけ GET でポーリングする。
 * 失敗 solve は課金されないので再試行は安全。
 */
async function noneCap({ sitekey, pageurl, rqdata, userAgent, timeout }) {
  const base = config.captchaBase.replace(/\/+$/, '');
  const headers = {
    authorization: `Bearer ${config.captchaKey}`,
    'content-type': 'application/json'
  };

  const deadline = Date.now() + timeout;
  const left = () => Math.max(0, deadline - Date.now());
  const waitParam = (cap = 90) => Math.min(Math.max(Math.ceil(left() / 1000), 1), cap);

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

  // 1 度だけ「proxy を外して」再送する（proxy 起因の 422 対策）
  for (let pass = 0; pass < 2; pass++) {
    for (let i = 0; i < 4; i++) {
      let res;
      try {
        res = await fetch(`${base}/v1/solves?wait=${waitParam()}`, {
          method: 'POST',
          headers,
          body: JSON.stringify(bodyFor(proxy))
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
  if (!solve?.id) throw new Error('nonecap submit: failed');

  while (solve.status === 'pending' || solve.status === 'solving') {
    if (Date.now() >= deadline) {
      fetch(`${base}/v1/solves/${solve.id}`, { method: 'DELETE', headers }).catch(() => {});
      throw new Error(`nonecap timeout (${solve.status})`);
    }
    await sleep(Math.min(2000, left() || 1));

    let res;
    try {
      res = await fetch(`${base}/v1/solves/${solve.id}?wait=${waitParam(20)}`, { headers });
    } catch (e) {
      if (Date.now() >= deadline) throw new Error(`nonecap poll: ${e?.message || e}`);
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
    const msg = solve.error?.message || 'no token';
    const err = new Error(`nonecap ${code}: ${msg}`);
    err.retryable = !!solve.error?.retryable;
    throw err;
  }
  return { token: solve.token, respKey: solve.resp_key || null, solveId: solve.id };
}

export async function solveHcaptcha({ sitekey, pageurl = 'https://discord.com/login', rqdata, userAgent }) {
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
