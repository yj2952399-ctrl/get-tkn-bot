/**
 * 変更点:
 *  - フローの全イベントを onEvent で通知（ws-open / handshake / init /
 *    waiting / scanned / login-attempt / login-ok / login-fail / done）
 *  - pending_remote_init が来ない場合のタイムアウトを追加
 *  - pending_login 失敗時に loginStarted を戻し、再送で再試行できるようにする
 *  - ログイン POST は 429 / 5xx / ネットワーク断を待ち時間付きで再試行
 *  - probeGateway() を追加（起動時・/health/ra から疎通確認に使う）
 */
import crypto from 'node:crypto';
import WebSocket from 'ws';
import { normalizeToken } from './util.js';

const WS_URL = 'wss://remote-auth-gateway.discord.gg/?v=2&encoding=json';
const LOGIN_URL = 'https://discord.com/api/v9/users/@me/remote-auth/login';
const TTL = 5 * 60 * 1000;
const INIT_TIMEOUT = 15 * 1000;
const LOGIN_TIMEOUT = 120 * 1000;
const LOGIN_BUDGET = 25 * 1000;
const UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const flows = new Map();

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
      'Accept-Language': 'ja,en;q=0.9'
    },
    handshakeTimeout: 20000,
    perMessageDeflate: false
  });

export function getFlow(id) {
  return flows.get(id) || null;
}

export function gcFlows() {
  const now = Date.now();
  for (const [id, f] of flows) {
    if (now - f.createdAt > TTL) {
      clearInterval(f.heartbeat);
      clearTimeout(f.initTimer);
      clearTimeout(f.scanTimer);
      try {
        f.ws?.close();
      } catch {}
      flows.delete(id);
    }
  }
}

/** ゲートウェイへ実際に繋いで init まで通るか確かめる（診断用） */
export async function probeGateway(timeout = 12000) {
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
      resolve({ ...r, ms: Date.now() - started });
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

export function startFlow({ onDone, onEvent } = {}) {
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
    result: null,
    error: null,
    events: [],
    ws: null,
    heartbeat: null,
    initTimer: null,
    scanTimer: null,
    loginStarted: false
  };
  flows.set(id, flow);

  const emit = (kind, detail) => {
    const ev = { at: Date.now(), kind, detail: detail ?? null };
    flow.events.push(ev);
    if (flow.events.length > 40) flow.events.shift();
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

  const stop = () => {
    clearInterval(flow.heartbeat);
    clearTimeout(flow.initTimer);
    clearTimeout(flow.scanTimer);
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

  /** ticket は 1 回の pending_login につき 1 回。429/5xx は待って同じ ticket で再試行。 */
  async function redeemTicket(ticket) {
    const until = Date.now() + LOGIN_BUDGET;
    let last = '?';

    for (let i = 0; i < 5; i++) {
      emit('login-attempt', `${i + 1}/${last}`);
      let r;
      try {
        r = await fetch(LOGIN_URL, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            accept: '*/*',
            origin: 'https://discord.com',
            referer: 'https://discord.com/',
            'accept-language': 'ja,en;q=0.9',
            'user-agent': UA
          },
          body: JSON.stringify({ ticket })
        });
      } catch (e) {
        last = `network`;
        emit('login-fail', `network: ${e?.message || e}`);
        if (Date.now() > until) break;
        await sleep(600 * (i + 1));
        continue;
      }

      if (r.ok) {
        const j = await r.json().catch(() => null);
        if (!j?.encrypted_token) {
          last = 'no-token';
          emit('login-fail', 'no encrypted_token in body');
          break;
        }
        let raw;
        try {
          raw = decrypt(j.encrypted_token).toString('utf8');
        } catch (e) {
          last = 'decrypt';
          emit('login-fail', `decrypt: ${e?.message || e}`);
          break;
        }
        const token = normalizeToken(raw);
        if (token.length < 30) {
          last = 'decrypt-empty';
          emit('login-fail', `decrypt empty (${token.length})`);
          break;
        }
        emit('login-ok', `len=${token.length}`);
        return token;
      }

      const body = await r.text().catch(() => '');
      last = String(r.status);
      emit('login-fail', `${r.status} ${body.slice(0, 160)}`);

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
        clearTimeout(flow.initTimer);
        flow.heartbeat = setInterval(() => send('heartbeat'), d.heartbeat_interval || 41250);
        send('init', { encoded_public_key: encodedPublicKey });
        emit('init');
        break;

      case 'nonce_proof': {
        try {
          const nonce = decrypt(d.encrypted_nonce);
          send('nonce_proof', {
            proof: b64url(crypto.createHash('sha256').update(nonce).digest())
          });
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
          clearTimeout(flow.scanTimer);
          flow.scanTimer = setTimeout(() => fail('login-timeout'), LOGIN_TIMEOUT);
        } catch (e) {
          emit('ticket-fail', String(e?.message || e));
          fail('ticket');
        }
        break;
      }

      case 'pending_login': {
        if (flow.state === 'finalizing' || flow.state === 'done' || flow.loginStarted) break;
        flow.loginStarted = true;

        const token = await redeemTicket(d.ticket);
        flow.loginStarted = false;

        if (!token) {
          // ソケットは生かしたまま待つ（アプリ側で許可を押し直せば再送される）
          emit('login-retry-wait');
          return;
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

  flow.initTimer = setTimeout(() => {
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
    clearTimeout(flow.initTimer);
    clearTimeout(flow.scanTimer);
    if (flow.state === 'done' || flow.state === 'finalizing' || flow.state === 'error') return;
    fail('closed');
  });

  return flow;
}