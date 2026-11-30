/**
 * hCaptcha ソルバー。Discord の remote-auth/login が captcha-required を
 * 返したときに使う。プロバイダは 2captcha / capsolver。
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

async function capsolver({ sitekey, pageurl, rqdata, userAgent, timeout }) {
  const task = { type: 'HCaptchaTaskProxyLess', websiteURL: pageurl, websiteKey: sitekey };
  if (rqdata) task.enterprisePayload = { rqdata };
  if (userAgent) task.userAgent = userAgent;

  const post = (path, body) =>
    fetch(`https://api.capsolver.com${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ clientKey: config.captchaKey, ...body })
    }).then((r) => r.json());

  const c = await post('/createTask', { task });
  if (c.errorId) throw new Error(`capsolver: ${c.errorDescription}`);

  const until = Date.now() + timeout;
  while (Date.now() < until) {
    await sleep(3000);
    const j = await post('/getTaskResult', { taskId: c.taskId });
    if (j.status === 'ready') return j.solution.gRecaptchaResponse;
    if (j.errorId) throw new Error(`capsolver: ${j.errorDescription}`);
  }
  throw new Error('capsolver timeout');
}

export async function solveHcaptcha({ sitekey, pageurl, rqdata, userAgent }) {
  if (!captchaEnabled()) throw new Error('captcha not configured');
  const opts = { sitekey, pageurl, rqdata, userAgent, timeout: config.captchaTimeoutMs };
  return config.captchaProvider === 'capsolver' ? capsolver(opts) : twoCaptcha(opts);
}