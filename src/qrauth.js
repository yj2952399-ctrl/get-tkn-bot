import crypto from 'node:crypto';
import WebSocket from 'ws';

const WS_URL = 'wss://remote-auth-gateway.discord.gg/?v=2';
const LOGIN_URL = 'https://discord.com/api/v9/users/@me/remote-auth/login';
const TTL = 5 * 60 * 1000;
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
    heartbeat: null
  };
  flows.set(id, flow);

  const decrypt = (payload) =>
    crypto.privateDecrypt(
      { key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
      Buffer.from(payload, 'base64')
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
    try {
      ws.close();
    } catch {}
  };

  const fail = (why) => {
    if (flow.state === 'done' || flow.state === 'finalizing') return;
    flow.state = 'error';
    flow.error = why;
    stop();
  };

  ws.on('message', async (raw) => {
    let d;
    try {
      d = JSON.parse(raw.toString());
    } catch {
      return;
    }

    switch (d.op) {
      case 'hello':
        flow.heartbeat = setInterval(() => send('heartbeat'), d.heartbeat_interval || 40000);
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
            .toString()
            .split(':');
          flow.user = { id: uid, avatar, username: name.join(':') };
          flow.state = 'scanned';
        } catch {
          fail('ticket');
        }
        break;
      }

      case 'pending_login': {
        if (flow.state === 'finalizing' || flow.state === 'done') break;

        // ticket は単発。429 だけ同じ ticket で待って再試行し、
        // それ以外の失敗は即諦めて新しいフローに切り替えさせる。
        let last = null;
        for (let i = 0; i < 3 && !flow.token; i++) {
          try {
            const r = await fetch(LOGIN_URL, {
              method: 'POST',
              headers: {
                'content-type': 'application/json',
                accept: '*/*',
                origin: 'https://discord.com',
                referer: 'https://discord.com/',
                'user-agent': UA
              },
              body: JSON.stringify({ ticket: d.ticket })
            });

            if (r.status === 429) {
              last = '429';
              const ra = Number(r.headers.get('retry-after') || 0);
              console.warn(`[flow] login 429 retry-after=${ra}`);
              await sleep(Math.max(ra * 1000, 800 * (i + 1)));
              continue;
            }
            if (!r.ok) {
              const body = await r.text().catch(() => '');
              last = String(r.status);
              console.warn(`[flow] login ${r.status} ${body.slice(0, 160)}`);
              break;
            }

            const j = await r.json();
            if (!j?.encrypted_token) {
              last = 'no-token';
              console.warn('[flow] login no encrypted_token');
              break;
            }
            flow.token = decrypt(j.encrypted_token).toString().trim();
          } catch (e) {
            last = String(e?.message || e);
            console.warn('[flow] login exception', last);
            break;
          }
        }

        if (!flow.token) {
          fail(`login:${last || '?'}`);
          break;
        }

        flow.state = 'finalizing';
        clearInterval(flow.heartbeat);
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

  // ハンドシェイクが HTTP エラーで弾かれた場合は理由を残す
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
    if (flow.state === 'done' || flow.state === 'finalizing' || flow.state === 'error') return;
    fail('closed');
  });

  return flow;
}