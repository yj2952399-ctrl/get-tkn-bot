/**
 * hCaptcha ソルバー。プロバイダは 2captcha / capsolver / yescaptcha。
 * キー未設定なら captchaEnabled() が false を返し、呼び出し側は貼り付けへ倒す。
 *
 * 注意: rqdata の渡し方がプロバイダで違う。
 *   CapSolver  : task.enterprisePayload = { rqdata }
 *   YesCaptcha : task.rqdata （フラット。enterprisePayload は無視される）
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

export async function solveHcaptcha({ sitekey, pageurl, rqdata, userAgent }) {
  if (!captchaEnabled()) throw new Error('captcha not configured');

  const opts = { sitekey, pageurl, rqdata, userAgent, timeout: config.captchaTimeoutMs };
  switch (config.captchaProvider) {
    case 'capsolver':
      return taskProvider('https://api.capsolver.com', 'HCaptchaTaskProxyLess', 'enterprise', opts);
    case 'yescaptcha':
      return taskProvider('https://api.yescaptcha.com', 'HCaptchaTaskProxyless', 'flat', opts);
    case '2captcha':
    default:
      return twoCaptcha(opts);
  }
}