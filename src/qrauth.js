/**
 * リモート認証（別デバイス承認）フロー。
 *
 *  - solveHcaptcha の戻り値は { token, respKey }
 *  - 2026-12 以降、Discord は最初の POST で ticket を消費する。
 *    そのため captcha 解決後の同一 ticket 再送は「1回だけ」試し、
 *    404 / 20042（ticket 消費済み）が返ったら即座に再承認待ちへ移る
 *    （無駄な再解決で課金と時間を消費しない）
 *  - captcha の答えはヘッダで送る（クライアントの interceptResponse と同じ）
 *      X-Captcha-Key / X-Captcha-Rqtoken / X-Captcha-Session-Id
 *  - captcha_session_id は「今回の 400 に付いてきた値」を solve 時のローカルに固定して送る
 *  - captcha_service が hcaptcha 以外（turnstile 等）ならソルバーに投げず再承認待ちへ
 *  - pageurl は既定 https://discord.com/login（CAPTCHA_PAGEURL で変更可）
 *  - 取得トークンはログイン時と同じコンテキスト（x-fingerprint / クッキー）で検証
 *  - 401 は反映待ちがあるのでバックオフして再確認、それでも駄目なら再承認待ちへ
 *  - 400 の本文をログに残す（captcha_key の中身で拒否理由が分かる）
 *  - 429 は retry-after を待って同一 ticket で粘る
 *  - RA_PROXY 設定時は WS もログイン POST もプロキシ経由
 */
import crypto from 'node:crypto';
import WebSocket from 'ws';
import { config } from './config.js';
import { normalizeToken, tokenUserId } from './util.js';
import { captchaEnabled, solveHcaptcha } from './captcha.js';
import { buildLoginHeaders } from './clientctx.js';

const WS_URL = 'wss://remote-auth-gateway.discord.gg/?v=2&encoding=json';
const LOGIN_URL = 'https://discord.com/api/v9/users/@me/remote-auth/login';
const ME_URL = 'https://discord.com/api/v9/users/@me';
const PAGEURL = process.env.CAPTCHA_PAGEURL || 'https://discord.com/login';
const TTL = 5 * 60 * 1000;
const INIT_TIMEOUT = 15 * 1000;
const SCAN_TIMEOUT = 240 * 1000;
const REAPPROVE_TIMEOUT = 180 * 1000;
const LOGIN_BUDGET = 100 * 1000;
const MAX_LOGIN_ATTEMPTS = 30;
const MAX_CAPTCHA_SOLVES = 3;
const MAX_TOKEN_RETRIES = 2;
const VERIFY_DELAYS = [0, 800, 1800, 3500, 6000];
const UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const flows = new Map();

/* --- プロキシ（任意） ------------------------------------------------- */

let proxyReady = null;
let fetchDispatcher = null;
let wsAgent = null;

async function initProxy() {
  if (!config.raProxy) return;
  try {
    const { ProxyAgent } = await import('undici');
    fetchDispatcher = new ProxyAgent(config.raProxy);
    console.log('[ra] proxy enabled (fetch)');
  } catch (e) {
    console.warn('[ra] undici 未導入のため fetch のプロキシは無効:', e?.message || e);
  }
  try {
    const { HttpsProxyAgent } = await import('https-proxy-agent');
    wsAgent = new HttpsProxyAgent(config.raProxy);
    console.log('[ra] proxy enabled (ws)');
  } catch (e) {
    console.warn('[ra] https-proxy-agent 未導入のため WS のプロキシは無効:', e?.message || e);
  }
}

const ensureProxy = () => (proxyReady ||= initProxy());

const FALLBACK_HEADERS = () => ({
  'content-type': 'application/json',
  accept: '*/*',
  origin: 'https://discord.com',
  referer: 'https://discord.com/',
  'accept-language': 'ja,en;q=0.9',
  'user-agent': UA
});

const b64url = (buf) =>
  buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

const newKeyPair = () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  return {
    privateKey,
    encodedPublicKey: publicKey.export({ type: 'spki', format: 'der' }).toString('base64')
  };
};

const openSocket = () =>
  new WebSocket(WS_URL, {
    headers: {
      Origin: 'https://discord.com',
      'User-Agent': UA,
      'Accept-Language': 'ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7',
      'Sec-WebSocket-Extensions': 'permessage-deflate; client_max_window_bits'
    },
    agent: wsAgent || undefined,
    handshakeTimeout: 20000,
    perMessageDeflate: false
  });

/**
 * ticket 交換。captcha の答えは「ヘッダ」で送る（body は ticket だけ）。
 * クライアントの interceptResponse と同じ形にして、Discord 側で
 * チケットと captcha が同一リクエストとして紐付くようにする。
 */
const loginFetch = async (ticket, c) => {
  const headers = await buildLoginHeaders(fetchDispatcher).catch(FALLBACK_HEADERS);
  if (c?.key) {
    headers['x-captcha-key'] = c.key;
    if (c.rqtoken) headers['x-captcha-rqtoken'] = c.rqtoken;
    if (c.sessionId) headers['x-captcha-session-id'] = c.sessionId;
  }
  return fetch(LOGIN_URL, {
    method: 'POST',
    headers,
    body: JSON.stringify({ ticket }),
    ...(fetchDispatcher ? { dispatcher: fetchDispatcher } : {})
  });
};

/**
 * トークン検証。ログイン POST と同じコンテキストで叩くのが重要。
 * 401 は「反映待ち」のことがあるため即断せず、間隔を空けて再確認する。
 */
export async function verifyToken(token, { budgetMs = 22000 } = {}) {
  const until = Date.now() + budgetMs;
  let last = { ok: false, status: 0, body: '' };

  for (let i = 0; i < VERIFY_DELAYS.length; i++) {
    if (VERIFY_DELAYS[i]) await sleep(VERIFY_DELAYS[i]);
    if (Date.now() > until) break;

    const headers = await buildLoginHeaders(fetchDispatcher).catch(FALLBACK_HEADERS);
    let r;
    try {
      r = await fetch(ME_URL, {
        headers: { ...headers, authorization: token, accept: 'application/json' },
        ...(fetchDispatcher ? { dispatcher: fetchDispatcher } : {})
      });
    } catch (e) {
      last = { ok: false, status: 0, body: `network: ${e?.message || e}` };
      continue;
    }

    if (r.ok) {
      const j = await r.json().catch(() => null);
      return { ok: true, status: r.status, body: '', id: j?.id || null };
    }

    const body = await r.text().catch(() => '');
    last = { ok: false, status: r.status, body: body.slice(0, 200) };

    if (r.status !== 401 && r.status !== 429 && r.status < 500) break;
  }

  return last;
}

export function getFlow(id) {
  return flows.get(id) || null;
}

export function gcFlows() {
  const now = Date.now();
  for (const [id, f] of flows) {
    if (now - f.createdAt > TTL) {
      clearInterval(f.heartbeat);
      clearTimeout(f.timer);
      try {
        f.ws?.close();
      } catch {}
      flows.delete(id);
    }
  }
}

export async function probeGateway(timeout = 12000) {
  await ensureProxy();
  const started = Date.now();
  const { encodedPublicKey } = newKeyPair();

  return new Promise((resolve) => {
    let ws;
    let done = false;
    const finish = (r) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try {
        ws?.close();
      } catch {}
      resolve({ ...r, ms: Date.now() - started, proxy: !!config.raProxy });
    };
    const timer = setTimeout(() => finish({ ok: false, step: 'timeout' }), timeout);

    try {
      ws = openSocket();
    } catch (e) {
      return finish({ ok: false, step: 'construct', error: String(e?.message || e) });
    }

    ws.on('unexpected-response', (_req, res) => {
      let body = '';
      res.on('data', (c) => (body += c));
      res.on('end', () =>
        finish({ ok: false, step: 'handshake', status: res.statusCode, body: body.slice(0, 200) })
      );
    });
    ws.on('error', (e) => finish({ ok: false, step: 'ws', error: String(e?.message || e) }));
    ws.on('open', () => finish({ ok: true, step: 'open' }));
    ws.on('message', (raw) => {
      let d;
      try {
        d = JSON.parse(raw.toString());
      } catch {
        return;
      }
      if (d.op === 'hello') {
        ws.send(JSON.stringify({ op: 'init', encoded_public_key: encodedPublicKey }));
      } else if (d.op === 'nonce_proof' || d.op === 'pending_remote_init') {
        finish({ ok: true, step: d.op });
      }
    });
  });
}

export async function startFlow({ onDone, onEvent } = {}) {
  await ensureProxy();

  const id = crypto.randomBytes(12).toString('base64url');
  const { privateKey, encodedPublicKey } = newKeyPair();

  const flow = {
    id,
    state: 'starting',
    createdAt: Date.now(),
    fingerprint: null,
    raUrl: null,
    appUrl: null,
    user: null,
    token: null,
    validated: false,
    result: null,
    error: null,
    lastLoginError: null,
    lastCaptcha: null,
    loginAttempts: 0,
    tokenChecks: 0,
    captchaRqdata: null,
    captchaSessionId: null,
    events: [],
    ws: null,
    heartbeat: null,
    timer: null,
    loginStarted: false
  };
  flows.set(id, flow);

  const emit = (kind, detail) => {
    const ev = { at: Date.now(), kind, detail: detail ?? null };
    flow.events.push(ev);
    if (flow.events.length > 60) flow.events.shift();
    try {
      onEvent?.(kind, detail, flow);
    } catch {}
  };

  const decrypt = (payload) =>
    crypto.privateDecrypt(
      { key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
      Buffer.from(String(payload), 'base64')
    );

  let ws;
  try {
    ws = openSocket();
  } catch (e) {
    flow.state = 'error';
    flow.error = 'ws-construct';
    emit('ws-construct', String(e?.message || e));
    return flow;
  }
  flow.ws = ws;

  const send = (op, data = {}) => {
    if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ op, ...data }));
  };

  const arm = (ms) => {
    clearTimeout(flow.timer);
    flow.timer = setTimeout(() => {
      fail(flow.lastLoginError ? `login-timeout(${flow.lastLoginError})` : 'login-timeout');
    }, ms);
  };

  const stop = () => {
    clearInterval(flow.heartbeat);
    clearTimeout(flow.timer);
    try {
      ws.close();
    } catch {}
  };

  const fail = (why) => {
    if (flow.state === 'done' || flow.state === 'finalizing' || flow.state === 'error') return;
    flow.state = 'error';
    flow.error = why;
    emit('fail', why);
    stop();
  };

  /**
   * ticket を叩く。
   *
   *  - captcha-required ならソルバーで解き、ヘッダに載せて 1 回だけ再送する
   *  - その再送が 404 / 20042 を返したら、ticket は消費済みなので
   *    深追いせず null を返して再承認待ちに回す（新しい pending_login を待つ）
   *  - captcha 解決自体が失敗した場合だけ、同じ ticket で解き直す
   *    （未送信の ticket はまだ生きている）
   *  - 429 / 5xx / ネットワーク断は待って同じ ticket で再試行
   */
  async function redeemTicket(ticket) {
    let until = Date.now() + LOGIN_BUDGET;
    let solves = 0;
    let captcha = null;
    let captchaSent = false;

    for (let i = 1; i <= MAX_LOGIN_ATTEMPTS && Date.now() < until; i++) {
      emit('login-attempt', `${i}/${MAX_LOGIN_ATTEMPTS}`);
      let r;
      try {
        r = await loginFetch(ticket, captcha);
      } catch (e) {
        flow.lastLoginError = 'network';
        emit('login-fail', `network: ${e?.message || e}`);
        await sleep(Math.min(1000 * i, 6000));
        continue;
      }

      if (r.ok) {
        const j = await r.json().catch(() => null);
        if (!j?.encrypted_token) {
          flow.lastLoginError = 'no-token';
          emit('login-fail', 'no encrypted_token in body');
          return null;
        }
        let raw;
        try {
          raw = decrypt(j.encrypted_token).toString('utf8');
        } catch (e) {
          flow.lastLoginError = 'decrypt';
          emit('login-fail', `decrypt: ${e?.message || e}`);
          return null;
        }
        const token = normalizeToken(raw);
        if (token.length < 30) {
          flow.lastLoginError = 'decrypt-empty';
          emit('login-fail', `decrypt empty (${token.length})`);
          return null;
        }
        flow.lastLoginError = null;
        emit('login-ok', `len=${token.length}`);
        return token;
      }

      const body = await r.text().catch(() => '');
      let j = null;
      try {
        j = JSON.parse(body);
      } catch {}

      /* --- hCaptcha --- */
      if (
        r.status === 400 &&
        Array.isArray(j?.captcha_key) &&
        j.captcha_key.includes('captcha-required')
      ) {
        flow.lastLoginError = 'captcha';
        emit('login-fail', `400 captcha-required (solve=${solves}) ${body.slice(0, 220)}`);

        const service = String(j.captcha_service || 'hcaptcha').toLowerCase();
        if (service !== 'hcaptcha') {
          emit('captcha-service', service);
          return null;
        }
        if (!captchaEnabled()) {
          emit('captcha-skip', 'CAPTCHA_PROVIDER / CAPTCHA_API_KEY 未設定');
          return null;
        }
        if (solves >= MAX_CAPTCHA_SOLVES) {
          emit('captcha-giveup', `${MAX_CAPTCHA_SOLVES}回失敗`);
          return null;
        }

        // 今回の 400 に付いてきた値だけで解く（古い session id を混ぜない）
        const rqtoken = j.captcha_rqtoken || null;
        const sessionId = j.captcha_session_id || flow.captchaSessionId || null;
        if (j.captcha_session_id) flow.captchaSessionId = j.captcha_session_id;
        if (j.captcha_rqdata) flow.captchaRqdata = j.captcha_rqdata;

        solves++;
        arm(LOGIN_BUDGET + config.captchaTimeoutMs + 15000);
        emit('captcha-start', `${config.captchaProvider} #${solves}/${MAX_CAPTCHA_SOLVES}`);

        let sol;
        try {
          sol = await solveHcaptcha({
            sitekey: j.captcha_sitekey,
            pageurl: PAGEURL,
            rqdata: j.captcha_rqdata || flow.captchaRqdata,
            userAgent: UA
          });
        } catch (e) {
          flow.lastLoginError = 'captcha-fail';
          flow.lastCaptcha = String(e?.message || e);
          emit('captcha-fail', flow.lastCaptcha);
          captcha = null;
          captchaSent = false;
          await sleep(1200);
          continue;
        }
        if (flow.state === 'error') return null;
        if (!sol?.token) {
          flow.lastLoginError = 'captcha-fail';
          emit('captcha-fail', 'empty token');
          captcha = null;
          captchaSent = false;
          continue;
        }

        emit('captcha-ok', `key=${sol.token.length}${sol.respKey ? ' +resp_key' : ''}`);
        captcha = { key: sol.token, rqtoken, sessionId };
        captchaSent = true;
        until = Math.max(until, Date.now() + 45000);
        continue;
      }

      /* --- ticket 消費済み / 無効 ticket --- */
      if (r.status === 404 || j?.code === 20042) {
        flow.lastLoginError = captchaSent ? 'ticket-spent' : 'invalid-ticket';
        emit(captchaSent ? 'ticket-spent' : 'login-fail', `${r.status} ${body.slice(0, 200)}`);
        // captcha を送った後の 404 は ticket が焼き切れている。
        // 同じ ticket を叩き続けても新しい pending_login は来ないので即抜ける。
        if (captchaSent) return null;
        if (i >= 3) return null;
        await sleep(800);
        continue;
      }

      /* 400 でも captcha-required でない場合は理由を残す */
      if (r.status === 400 && j?.captcha_key) {
        flow.lastLoginError = `400:${j.captcha_key.join(',')}`;
        emit('login-fail', `400 ${body.slice(0, 300)}`);
        return null;
      }

      flow.lastLoginError = String(r.status);
      emit('login-fail', `${r.status} ${body.slice(0, 300)}`);

      if (r.status === 429) {
        const ra = Number(r.headers.get('retry-after') || 0);
        const wait = Math.min(Math.max(ra * 1000, 1200), 20000);
        if (Date.now() + wait + 8000 > until) until = Date.now() + wait + 15000;
        await sleep(wait);
        continue;
      }
      if (r.status >= 500) {
        await sleep(Math.min(1000 * i, 6000));
        continue;
      }
      return null;
    }

    if (!flow.lastLoginError) flow.lastLoginError = 'budget';
    return null;
  }

  const waitReapprove = (reason) => {
    flow.state = 'scanned';
    flow.lastLoginError = reason;
    emit('login-retry-wait', reason);
    arm(REAPPROVE_TIMEOUT);
  };

  ws.on('open', () => emit('ws-open'));

  ws.on('message', async (raw) => {
    let d;
    try {
      d = JSON.parse(raw.toString());
    } catch {
      return;
    }

    switch (d.op) {
      case 'hello':
        clearTimeout(flow.timer);
        flow.heartbeat = setInterval(() => send('heartbeat'), d.heartbeat_interval || 41250);
        send('init', { encoded_public_key: encodedPublicKey });
        emit('init');
        break;

      case 'nonce_proof': {
        try {
          const nonce = decrypt(d.encrypted_nonce);
          const proof = b64url(crypto.createHash('sha256').update(nonce).digest());
          send('nonce_proof', { proof });
          emit('nonce-proof');
        } catch (e) {
          emit('nonce-fail', String(e?.message || e));
          fail('nonce');
        }
        break;
      }

      case 'pending_remote_init': {
        flow.fingerprint = d.fingerprint;
        flow.raUrl = `https://discord.com/ra/${d.fingerprint}`;
        flow.appUrl = `discord://-/ra/${d.fingerprint}`;
        flow.state = 'waiting';
        emit('waiting', d.fingerprint);
        arm(SCAN_TIMEOUT);
        break;
      }

      case 'pending_ticket': {
        try {
          const [uid, , avatar, ...name] = decrypt(d.encrypted_user_payload)
            .toString('utf8')
            .split(':');
          flow.user = { id: uid.trim(), avatar, username: name.join(':') };
          flow.state = 'scanned';
          emit('scanned', flow.user.id);
          arm(SCAN_TIMEOUT);
        } catch (e) {
          emit('ticket-fail', String(e?.message || e));
          fail('ticket');
        }
        break;
      }

      case 'pending_login': {
        if (flow.state === 'finalizing' || flow.state === 'done') break;
        if (flow.loginStarted) {
          emit('login-dup');
          break;
        }
        flow.loginStarted = true;
        flow.loginAttempts++;
        arm(LOGIN_BUDGET + 15000);
        emit('login-start', `#${flow.loginAttempts}`);

        const token = await redeemTicket(d.ticket);
        flow.loginStarted = false;

        if (flow.state === 'finalizing' || flow.state === 'done' || flow.state === 'error') break;

        if (!token) {
          // ticket 消費済み / captcha 失敗は「アプリでもう一度許可」が唯一の復帰路。
          // 待機中に届く新しい pending_login は上の重複ガードを通る（loginStarted=false）。
          waitReapprove(flow.lastLoginError || 'unknown');
          return;
        }

        const localId = tokenUserId(token);
        if (localId && flow.user?.id && localId !== flow.user.id) {
          emit('token-mismatch', `${localId} != ${flow.user.id}`);
          if (flow.tokenChecks < MAX_TOKEN_RETRIES) {
            flow.tokenChecks++;
            waitReapprove('mismatch');
            return;
          }
        }

        emit('token-verify', `len=${token.length}`);
        const v = await verifyToken(token);

        if (v.ok) {
          emit('token-ok', v.id ? `id=${v.id}` : 'ok');
        } else if ((v.status === 401 || v.status === 403) && flow.tokenChecks < MAX_TOKEN_RETRIES) {
          flow.tokenChecks++;
          emit('token-invalid', `${v.status} ${String(v.body || '').slice(0, 120)}`);
          waitReapprove('invalid-token');
          return;
        } else {
          emit('token-unverified', `${v.status || 'net'} ${String(v.body || '').slice(0, 120)}`);
        }

        flow.token = token;
        flow.validated = v.ok;
        flow.state = 'finalizing';
        clearInterval(flow.heartbeat);
        clearTimeout(flow.timer);
        try {
          ws.close();
        } catch {}

        try {
          flow.result = (await onDone?.(flow)) || { ok: true };
        } catch (e) {
          flow.result = { ok: false, reason: `ondone:${e?.message || e}` };
        }
        emit('done', flow.result?.ok ? 'ok' : `ng:${flow.result?.reason || '?'}`);
        flow.state = 'done';
        break;
      }

      case 'cancel':
        fail('cancelled');
        break;

      default:
        break;
    }
  });

  flow.timer = setTimeout(() => {
    if (flow.state === 'starting') fail('no-init');
  }, INIT_TIMEOUT);

  ws.on('unexpected-response', (_req, res) => {
    let body = '';
    res.on('data', (c) => (body += c));
    res.on('end', () => {
      emit('handshake-fail', `${res.statusCode} ${body.slice(0, 160)}`);
      fail(`ws:${res.statusCode}`);
    });
  });

  ws.on('error', (e) => {
    emit('ws-error', String(e?.message || e));
    fail('ws');
  });

  ws.on('close', () => {
    clearInterval(flow.heartbeat);
    clearTimeout(flow.timer);
    if (flow.state === 'done' || flow.state === 'finalizing' || flow.state === 'error') return;
    fail('closed');
  });

  return flow;
}
