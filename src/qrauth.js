/**
 * 変更点:
 *  - ゲートウェイ URL に encoding=json を付与（v2 の必須パラメータ）
 *  - 429 は「同じチケットで待つ」ではなく、待ち時間を守って再試行し、
 *    総待機時間を超えたら新しいフローに切り替えさせる
 *  - 5xx / ネットワーク断も再試行対象にした（従来は即諦めていた）
 *  - 復号結果を正規化し、空/異常なら decrypt エラーとして扱う
 *  - スキャン後の pending_login 待ちにタイムアウトを設定（従来は無期限）
 *  - pending_login の二重処理ガード
 */
import crypto from 'node:crypto';
import WebSocket from 'ws';
import { normalizeToken } from './util.js';

const WS_URL = 'wss://remote-auth-gateway.discord.gg/?v=2&encoding=json';
const LOGIN_URL = 'https://discord.com/api/v9/users/@me/remote-auth/login';
const TTL = 5 * 60 * 1000;
const LOGIN_TIMEOUT = 120 * 1000;
const LOGIN_BUDGET = 25 * 1000;
const UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const flows = new Map();

const b64url = (buf) =>
  buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

export function getFlow(id) {
  return flows.get(id) || null;
}

export function gcFlows() {
  const now = Date.now();
  for (const [id, f] of flows) {
    if (now - f.createdAt > TTL) {
      clearInterval(f.heartbeat);
      clearTimeout(f.scanTimer);
      try {
        f.ws?.close();
      } catch {}
      flows.delete(id);
    }
  }
}

export function startFlow({ onDone } = {}) {
  const id = crypto.randomBytes(12).toString('base64url');
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const encodedPublicKey = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');

  const flow = {
    id,
    state: 'starting',
    createdAt: Date.now(),
    fingerprint: null,
    raUrl: null,
    appUrl: null,
    user: null,
    token: null,
    result: null,
    error: null,
    ws: null,
    heartbeat: null,
    scanTimer: null,
    loginStarted: false
  };
  flows.set(id, flow);

  const decrypt = (payload) =>
    crypto.privateDecrypt(
      { key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
      Buffer.from(String(payload), 'base64')
    );

  let ws;
  try {
    ws = new WebSocket(WS_URL, {
      headers: { Origin: 'https://discord.com', 'User-Agent': UA },
      handshakeTimeout: 15000,
      perMessageDeflate: false
    });
  } catch {
    flow.state = 'error';
    flow.error = 'ws';
    return flow;
  }
  flow.ws = ws;

  const send = (op, data = {}) => {
    if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ op, ...data }));
  };

  const stop = () => {
    clearInterval(flow.heartbeat);
    clearTimeout(flow.scanTimer);
    try {
      ws.close();
    } catch {}
  };

  const fail = (why) => {
    if (flow.state === 'done' || flow.state === 'finalizing' || flow.state === 'error') return;
    flow.state = 'error';
    flow.error = why;
    stop();
  };

  /** ticket は 1 回の pending_login につき 1 回だけ使う。429 は待って同じ ticket で再試行。 */
  async function redeemTicket(ticket) {
    const until = Date.now() + LOGIN_BUDGET;
    let last = '?';

    for (let i = 0; i < 5; i++) {
      let r;
      try {
        r = await fetch(LOGIN_URL, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            accept: '*/*',
            origin: 'https://discord.com',
            referer: 'https://discord.com/',
            'user-agent': UA
          },
          body: JSON.stringify({ ticket })
        });
      } catch (e) {
        last = `network:${e?.message || e}`;
        if (Date.now() > until) break;
        await sleep(600 * (i + 1));
        continue;
      }

      if (r.ok) {
        const j = await r.json().catch(() => null);
        if (!j?.encrypted_token) {
          last = 'no-token';
          break;
        }
        let raw;
        try {
          raw = decrypt(j.encrypted_token).toString('utf8');
        } catch (e) {
          last = `decrypt:${e?.message || e}`;
          break;
        }
        const token = normalizeToken(raw);
        if (token.length < 30) {
          last = 'decrypt-empty';
          break;
        }
        return token;
      }

      last = String(r.status);
      const body = await r.text().catch(() => '');
      console.warn(`[flow] login ${r.status} ${body.slice(0, 160)}`);

      if (r.status === 429) {
        const ra = Number(r.headers.get('retry-after') || 0);
        const wait = Math.max(ra * 1000, 800 * (i + 1));
        if (Date.now() + wait > until) break;
        await sleep(wait);
        continue;
      }
      if (r.status >= 500) {
        if (Date.now() > until) break;
        await sleep(700 * (i + 1));
        continue;
      }
      break;
    }

    return null;
  }

  ws.on('message', async (raw) => {
    let d;
    try {
      d = JSON.parse(raw.toString());
    } catch {
      return;
    }

    switch (d.op) {
      case 'hello':
        flow.heartbeat = setInterval(() => send('heartbeat'), d.heartbeat_interval || 41250);
        send('init', { encoded_public_key: encodedPublicKey });
        break;

      case 'nonce_proof': {
        try {
          const nonce = decrypt(d.encrypted_nonce);
          send('nonce_proof', {
            proof: b64url(crypto.createHash('sha256').update(nonce).digest())
          });
        } catch {
          fail('nonce');
        }
        break;
      }

      case 'pending_remote_init': {
        flow.fingerprint = d.fingerprint;
        flow.raUrl = `https://discord.com/ra/${d.fingerprint}`;
        flow.appUrl = `discord://-/ra/${d.fingerprint}`;
        flow.state = 'waiting';
        break;
      }

      case 'pending_ticket': {
        try {
          const [uid, , avatar, ...name] = decrypt(d.encrypted_user_payload)
            .toString('utf8')
            .split(':');
          flow.user = { id: uid.trim(), avatar, username: name.join(':') };
          flow.state = 'scanned';
          clearTimeout(flow.scanTimer);
          flow.scanTimer = setTimeout(() => fail('login-timeout'), LOGIN_TIMEOUT);
        } catch {
          fail('ticket');
        }
        break;
      }

      case 'pending_login': {
        if (flow.state === 'finalizing' || flow.state === 'done' || flow.loginStarted) break;
        flow.loginStarted = true;

        const token = await redeemTicket(d.ticket);
        if (!token) {
          fail(`login:${'redeem-failed'}`);
          break;
        }

        flow.token = token;
        flow.state = 'finalizing';
        clearInterval(flow.heartbeat);
        clearTimeout(flow.scanTimer);
        try {
          ws.close();
        } catch {}

        try {
          flow.result = (await onDone?.(flow)) || { ok: true };
        } catch (e) {
          flow.result = { ok: false, reason: `ondone:${e?.message || e}` };
        }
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

  ws.on('unexpected-response', (_req, res) => {
    let body = '';
    res.on('data', (c) => (body += c));
    res.on('end', () => {
      console.warn(`[flow] ws handshake ${res.statusCode} ${body.slice(0, 160)}`);
      fail(`ws:${res.statusCode}`);
    });
  });

  ws.on('error', (e) => {
    console.warn('[flow] ws error', e?.message || e);
    fail('ws');
  });

  ws.on('close', () => {
    clearInterval(flow.heartbeat);
    clearTimeout(flow.scanTimer);
    if (flow.state === 'done' || flow.state === 'finalizing' || flow.state === 'error') return;
    fail('closed');
  });

  return flow;
}