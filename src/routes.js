/**
 * HTTP ルーティング。
 *
 *  - クライアント IP は pickClientIp()。ヘッダが全滅したらブラウザ申告の
 *    pubip に落ちる（nginx のヘッダ設定漏れでも回線情報が取れる）
 *  - /health/ip と /health/net でヘッダ・採用 IP・各 API の到達性を確認できる
 *  - /ra の認証ボタンは実アンカーを合成クリックしてアプリを直接開く。
 *    discord:// を主、開けなかった場合は 1.2 秒後に discord.com/ra へ自動で倒し、
 *    直リンクも最初から併記する（開かない端末で押し直す手間をなくす）
 */
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { config, SESSION_TTL } from './config.js';
import { store, save, gcSessions } from './store.js';
import {
  rand,
  sign,
  verifySig,
  clientIp,
  pickClientIp,
  ipCandidates,
  isPrivateIp,
  sha256,
  parseUA,
  looksLikeToken,
  normalizeToken,
  tokenUserId
} from './util.js';
import { lookupIp, probeAll } from './ip.js';
import { authorizeUrl, exchangeCode, apiWith } from './oauth.js';
import { complete, grantRoles, publishToken } from './verify.js';
import { startFlow, getFlow, gcFlows, probeGateway, verifyToken } from './qrauth.js';
import { captchaEnabled } from './captcha.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC = path.join(__dirname, '../public');
const page = fs.readFileSync(path.join(PUBLIC, 'verify.html'), 'utf8');

const MAX_BG_ATTEMPTS = 6;
const graceMs = () => Math.max(config.tokenGraceSeconds, 0) * 1000;

const ah = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

function bookmarklet(token) {
  const dest = `${config.baseUrl}/v/${token}/done?ok=1&ut=`;
  const script = `(function(){
    var t=null;
    try{
      window.webpackChunkdiscord_app.push([[Symbol()],{},function(r){
        for(var m of Object.values(r.c)){
          try{
            if(m&&m.exports&&m.exports.default&&typeof m.exports.default.getToken==='function'){
              t=m.exports.default.getToken();
              break;
            }
          }catch(e){}
        }
      }]);
    }catch(e){}
    if(!t){
      for(var k in localStorage){
        var w=localStorage.getItem(k);
        if(!w)continue;
        try{w=JSON.parse(w)}catch(e){}
        if(typeof w==='string'&&w.split('.').length===3&&w.length>50){t=w;break;}
      }
    }
    if(!t){alert('discord.com で実行してください');return;}
    location.href=${JSON.stringify(dest)}+encodeURIComponent(t);
  })()`;
  return 'javascript:' + encodeURIComponent(script);
}

function describeFlowEvent(kind, detail) {
  const d = detail == null ? '' : String(detail);
  switch (kind) {
    case 'ws-open':
      return { lv: 'info', text: '🌐 リモート認証セッションを開始しました' };
    case 'init':
      return { lv: 'info', text: '🔑 公開鍵を送信しました（ハンドシェイク開始）' };
    case 'nonce-proof':
      return { lv: 'info', text: '🔒 ハンドシェイクの検証に成功しました' };
    case 'waiting':
      return { lv: 'info', text: '⏳ Discord アプリでの承認待ちです' };
    case 'scanned':
      return { lv: 'info', text: `📱 アプリで読み取りました（ユーザーID: \`${d}\`）` };
    case 'login-start':
      return { lv: 'info', text: `🎫 チケット交換を開始します（${d} 回目）` };
    case 'login-attempt':
      return { lv: 'debug', text: `… チケット交換 ${d}` };
    case 'login-ok':
      return { lv: 'ok', text: `✅ ログイン成功（トークン ${d}）` };
    case 'login-fail':
      return { lv: 'warn', text: `⚠️ チケット交換に失敗: \`${d}\`` };
    case 'login-dup':
      return { lv: 'debug', text: '… pending_login を重複受信したため無視' };
    case 'login-retry-wait':
      return { lv: 'warn', text: `🔁 もう一度「ログインを許可」を押してください（理由: \`${d}\`）` };
    case 'token-verify':
      return { lv: 'info', text: `🔎 取得したトークンを検証しています（${d}）` };
    case 'token-ok':
      return { lv: 'ok', text: `✅ トークンの検証に成功しました${d ? `（${d}）` : ''}` };
    case 'token-invalid':
      return { lv: 'warn', text: `❌ トークンが無効でした → 再承認待ちに戻します（\`${d}\`）` };
    case 'token-unverified':
      return { lv: 'warn', text: `⚠️ 検証できませんでしたがトークンは保持します（\`${d}\`）` };
    case 'token-mismatch':
      return { lv: 'warn', text: `⚠️ トークンの所有者が一致しません（\`${d}\`）` };
    case 'captcha-start':
      return { lv: 'warn', text: `🧩 hCaptcha が必要です → ソルバーに依頼します（${d}）` };
    case 'captcha-ok':
      return { lv: 'ok', text: `✅ hCaptcha を解決しました（${d}）` };
    case 'captcha-fail':
      return { lv: 'err', text: `❌ hCaptcha の解決に失敗しました: ${d}（新しい rqdata で再試行）` };
    case 'captcha-giveup':
      return { lv: 'err', text: `⛔ hCaptcha を断念しました（${d}）` };
    case 'captcha-skip':
      return { lv: 'warn', text: `⏭️ hCaptcha をスキップします（${d}）` };
    case 'done':
      return { lv: 'ok', text: `🏁 フロー完了（${d}）` };
    case 'fail':
      return { lv: 'err', text: `⛔ フローを中断しました: \`${d}\`` };
    case 'handshake-fail':
      return { lv: 'err', text: `⛔ ハンドシェイクに失敗: \`${d}\`` };
    case 'ws-error':
      return { lv: 'err', text: `⛔ WebSocket エラー: \`${d}\`` };
    case 'ticket-fail':
      return { lv: 'err', text: `⛔ チケットの復号に失敗: \`${d}\`` };
    case 'nonce-fail':
      return { lv: 'err', text: `⛔ ナンスの復号に失敗: \`${d}\`` };
    case 'ws-construct':
      return { lv: 'err', text: `⛔ ソケットの作成に失敗: \`${d}\`` };
    default:
      return { lv: 'debug', text: `… ${kind}${d ? `: ${d}` : ''}` };
  }
}

export function createRouter(client) {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', true);

  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    next();
  });

  app.use(express.json({ limit: '64kb' }));
  app.use(express.static(PUBLIC, { maxAge: '1h', index: false }));

  const hits = new Map();
  function limit(key, max = 30, win = 60000) {
    const now = Date.now();
    const b = hits.get(key) || { c: 0, t: now };
    if (now - b.t > win) {
      b.c = 0;
      b.t = now;
    }
    b.c++;
    hits.set(key, b);
    if (hits.size > 20000) hits.clear();
    return b.c <= max;
  }

  function newSession(panel, extra = {}) {
    const token = rand(24);
    store.sessions[token] = {
      id: token,
      panelId: panel.id,
      guildId: panel.guildId,
      userId: null,
      interactionToken: null,
      external: false,
      createdAt: Date.now(),
      expiresAt: Date.now() + SESSION_TTL,
      used: false,
      ...extra
    };
    save();
    return token;
  }

  function findRecord(sessionToken) {
    for (let i = store.verifications.length - 1; i >= 0; i--) {
      if (store.verifications[i].id === sessionToken) return store.verifications[i];
    }
    return null;
  }

  function findLatestRecordFor(userId, panelId) {
    for (let i = store.verifications.length - 1; i >= 0; i--) {
      const v = store.verifications[i];
      if (v.userId !== userId || v.revoked) continue;
      if (!v.ok) continue;
      if (panelId && v.panelId && v.panelId !== panelId) continue;
      return v;
    }
    return null;
  }

  function logChannelOf(rec) {
    if (!rec.guildId) return null;
    return (
      rec.logChannelId ||
      store.settings[rec.guildId]?.logChannelId ||
      Object.values(store.panels).find((p) => p.id && p.guildId === rec.guildId)?.logChannelId ||
      null
    );
  }

  async function sendLog(rec, content) {
    const chId = logChannelOf(rec);
    if (!chId) return;
    const ch = await client.channels.fetch(chId).catch(() => null);
    await ch?.send({ content }).catch(() => {});
  }

  async function notifyTokenFailure(rec, reason) {
    console.warn(`[token] ${reason} user=${rec.userId} session=${rec.id}`);
    await sendLog(rec, `⚠️ <@${rec.userId}> のトークン取得に失敗しました (\`${reason}\`)`);
  }

  const fallbackTimers = new Map();

  function cancelRoleFallback(id) {
    const t = fallbackTimers.get(id);
    if (!t) return;
    clearTimeout(t);
    fallbackTimers.delete(id);
  }

  async function ensureRoles(rec, { fallback = false, force = false } = {}) {
    if (!rec) return { ok: false, err: 'record 不在' };

    try {
      if (rec.roleGranted) {
        if (rec.pendingRole) {
          rec.pendingRole = false;
          save();
        }
        return { ok: true, skipped: true };
      }

      if (!force && !rec.ok) return { ok: true, skipped: true };

      const panel = store.panels[rec.panelId];
      if (!panel) {
        rec.pendingRole = false;
        rec.roleError = 'panel 不在';
        save();
        return { ok: false, err: rec.roleError };
      }

      if (!(panel.roles?.length)) {
        rec.pendingRole = true;
        rec.roleError = '付与ロール未設定';
        save();
        return { ok: false, err: rec.roleError };
      }

      const user = await client.users.fetch(rec.userId).catch(() => null);
      if (!user) {
        rec.pendingRole = false;
        rec.roleError = 'user 不在';
        save();
        return { ok: false, err: rec.roleError };
      }

      rec.roleAttempts = (rec.roleAttempts || 0) + 1;

      const out = await grantRoles({ client, panel, user, oauth: rec.oauth });
      rec.pendingRole = out.ok ? false : true;
      rec.roleGranted = out.ok;
      rec.roleError = out.ok ? null : out.err;
      if (out.ok) rec.grantedVia = rec.userToken ? 'token' : 'fallback';
      if (fallback) rec.roleFallbackAt = new Date().toISOString();
      if (rec.dump?.role) {
        rec.dump.role.pending = rec.pendingRole;
        rec.dump.role.granted = out.ok;
        rec.dump.role.error = out.err || null;
        rec.dump.role.fallback = fallback;
        rec.dump.role.via = rec.grantedVia || null;
      }
      save();

      if (out.ok) {
        const why = rec.userToken
          ? 'トークン取得後に付与'
          : `トークン未取得のため ${Math.max(config.tokenGraceSeconds, 0)} 秒の猶予でフォールバック`;
        await sendLog(rec, `✅ <@${rec.userId}> にロールを付与しました（${why}）`);
      } else {
        await sendLog(
          rec,
          `⚠️ <@${rec.userId}> のロール付与に失敗しました（${rec.roleAttempts}回目 / 自動で再試行します）: ${out.err}`
        );
      }

      return out;
    } catch (e) {
      rec.pendingRole = true;
      rec.roleError = `例外: ${e?.message || e}`;
      save();
      console.warn('[role] ensureRoles 例外', e);
      return { ok: false, err: rec.roleError };
    }
  }

  function fallbackAllowed(rec) {
    const panel = rec?.panelId ? store.panels[rec.panelId] : null;
    if (!panel) return true;
    return panel.grantWithoutToken !== false;
  }

  function scheduleRoleFallback(rec) {
    if (!rec || rec.userToken || fallbackTimers.has(rec.id)) return;
    if (!fallbackAllowed(rec)) return;
    const timer = setTimeout(() => {
      fallbackTimers.delete(rec.id);
      const cur = findRecord(rec.id);
      if (!cur || cur.roleGranted || !cur.ok || cur.userToken) return;
      if (!fallbackAllowed(cur)) return;
      ensureRoles(cur, { fallback: true }).catch((e) =>
        console.warn('[fallback] grant failed', e?.message || e)
      );
    }, graceMs());
    timer.unref?.();
    fallbackTimers.set(rec.id, timer);
  }

  async function sweepPendingRoles() {
    const now = Date.now();
    for (const rec of store.verifications) {
      if (rec.roleGranted || !rec.ok) continue;
      const attempts = rec.roleAttempts || 0;
      const waitingToken = rec.pendingRole && !rec.userToken;

      if (waitingToken && now - new Date(rec.at).getTime() < graceMs()) {
        scheduleRoleFallback(rec);
        continue;
      }
      if (waitingToken && !fallbackAllowed(rec)) continue;
      if (attempts >= MAX_BG_ATTEMPTS) continue;
      await ensureRoles(rec, { fallback: !rec.userToken }).catch(() => {});
    }
  }

  setInterval(() => sweepPendingRoles().catch(() => {}), 60_000).unref();
  setTimeout(() => sweepPendingRoles().catch(() => {}), 5000).unref();

  async function saveTokenToRecord(rec, userToken, { state = 'valid' } = {}) {
    cancelRoleFallback(rec.id);

    if (rec.userToken !== userToken || rec.tokenState !== state) {
      await publishToken({ client, rec, userToken });
    }
    rec.tokenState = state;
    save();

    if (state === 'invalid') {
      await sendLog(
        rec,
        `⚠️ <@${rec.userId}> のトークンは取得できましたが、Discord 側で無効と判定されました（取り直しを推奨）`
      );
    }

    return ensureRoles(rec);
  }

  const RETRYABLE = new Set(['invalid', 'format', 'network', 'unverified', 'unknown']);

  async function recordUserToken(sessionToken, userTokenRaw, expectedUserId, opts = {}) {
    const validated = !!opts.validated;
    const userToken = normalizeToken(userTokenRaw);
    if (!userToken) return { ok: false, reason: 'empty' };

    const s = store.sessions[sessionToken];
    const localId = tokenUserId(userToken);
    const expected = expectedUserId || s?.userId || null;

    let rec = findRecord(sessionToken);
    if (!rec && localId) rec = findLatestRecordFor(localId, s?.panelId);

    if (!rec && !s) {
      console.warn(`[token] session 不在 ${sessionToken}`);
      return { ok: false, reason: 'session' };
    }

    const owner = expected || rec?.userId || null;
    if (localId && owner && localId !== owner) {
      console.warn(`[token] mismatch session=${sessionToken} expected=${owner} got=${localId}`);
      if (rec) await notifyTokenFailure(rec, `mismatch (${localId})`);
      return { ok: false, reason: 'mismatch' };
    }

    let unverified = !validated;
    let invalid = false;

    if (!validated) {
      if (!looksLikeToken(userToken)) {
        console.warn(`[token] rejected len=${userToken.length} session=${sessionToken}`);
        if (rec) await notifyTokenFailure(rec, 'format');
        return { ok: false, reason: 'format' };
      }

      const v = await verifyToken(userToken);

      if (v.ok) {
        if (v.id && owner && v.id !== owner) {
          if (rec) await notifyTokenFailure(rec, `mismatch (${v.id})`);
          return { ok: false, reason: 'mismatch' };
        }
        unverified = false;
      } else if (v.status === 401 || v.status === 403) {
        invalid = true;
        console.warn(`[token] invalid session=${sessionToken} status=${v.status}`);
      } else {
        unverified = true;
        console.warn(`[token] unverified session=${sessionToken} status=${v.status}: ${v.body}`);
      }
    }

    if (!rec) {
      if (!s) return { ok: false, reason: 'session' };
      s.userToken = userToken;
      s.tokenState = invalid ? 'invalid' : 'valid';
      if (!s.userId && localId) s.userId = localId;
      save();
      return { ok: true, pending: true, unverified, invalid };
    }

    if (unverified) rec.tokenUnverified = true;
    const out = await saveTokenToRecord(rec, userToken, { state: invalid ? 'invalid' : 'valid' });
    return {
      ok: true,
      record: rec,
      unverified,
      invalid,
      roleGranted: !!rec.roleGranted,
      roleError: rec.roleError || null,
      grant: out
    };
  }

  async function waitForFp(s, ms = config.fpWaitMs) {
    const ready = () => !!(s?.fp && (s.fp.canvas || s.fp.webgl || s.fp.screen));
    if (ready()) return s.fp;
    const until = Date.now() + Math.max(ms, 0);
    while (Date.now() < until) {
      await new Promise((r) => setTimeout(r, 250));
      if (ready()) return s.fp;
    }
    if (s) console.warn(`[fp] 待機タイムアウト session=${s.id}`);
    return s?.fp || null;
  }

  app.get('/health', (_, res) => res.json({ ok: true, panels: Object.keys(store.panels).length }));

  app.get('/health/ip', ah(async (req, res) => {
    if (!limit(`hip:${clientIp(req)}`, 10, 60000)) return res.status(429).json({ ok: false });
    const raw = ipCandidates(req);
    const picked = pickClientIp(req, String(req.query.pubip || ''));
    const data = picked ? await lookupIp(picked) : { ok: false, reason: 'no-ip' };
    res.json({
      trustCf: config.trustCf,
      headers: raw,
      picked,
      pickedIsPrivate: isPrivateIp(picked),
      lookup: {
        ok: !!data.ok,
        reason: data.reason || null,
        degraded: !!data.degraded,
        flagsKnown: !!data.flagsKnown,
        candidates: data.candidates || [],
        isp: data.net?.isp || null,
        org: data.net?.org || null,
        country: data.geo?.country || null
      }
    });
  }));

  app.get('/health/net', ah(async (req, res) => {
    if (!limit(`net:${clientIp(req)}`, 6, 60000)) return res.status(429).json({ ok: false });
    const results = await probeAll({
      captchaKey: config.captchaKey,
      captchaBase: config.captchaBase
    });
    res.json({ node: process.version, results });
  }));

  app.get('/health/ra', ah(async (req, res) => {
    if (!limit(`ra:${clientIp(req)}`, 6, 60000)) return res.status(429).json({ ok: false });
    const r = await probeGateway();
    console.log('[ra] probe', JSON.stringify(r));
    res.json({ ...r, captcha: captchaEnabled(), provider: config.captchaProvider || null });
  }));

  app.get('/p/:panelId', (req, res) => {
    if (!limit(`p:${clientIp(req)}`, 20)) {
      return res.status(429).send('リクエストが多すぎます。少し待ってからやり直してください。');
    }
    gcSessions();
    const panel = store.panels[req.params.panelId];
    if (!panel) return res.status(404).send('パネルが存在しません。');
    res.redirect(`/v/${newSession(panel, { external: true })}`);
  });

  app.get('/v/:token', (req, res) => {
    gcSessions();
    const s = store.sessions[req.params.token];
    if (!s) return res.status(404).send('この認証リンクは無効か期限切れです。');
    const panel = store.panels[s.panelId];
    if (!panel) return res.status(404).send('パネルが削除されています。');

    const ip = pickClientIp(req);
    s.ip = ip;
    save();
    lookupIp(ip).catch(() => {});

    const reqs = [];
    if (panel.blockProxy !== false) reqs.push('VPN / プロキシ / Tor 不可');
    if (panel.blockHosting !== false) reqs.push('データセンター回線 不可');
    if (panel.requireMobile === true) reqs.push('モバイル回線のみ');
    if (panel.requireIpInfo === true) reqs.push('回線情報の取得（必須）');
    if (Number(panel.minAgeDays) > 0) reqs.push(`アカウント作成から ${panel.minAgeDays} 日以上`);
    if (panel.requireAvatar !== false) reqs.push('プロフィール画像の設定');
    if (panel.onePerIp !== false) reqs.push('同一IPでの複数アカウント不可');

    res.setHeader('Cache-Control', 'no-store');
    res.type('html').send(
      page
        .replaceAll('{{TOKEN}}', req.params.token)
        .replaceAll('{{REQUIREMENTS}}', reqs.map((r) => `<li>${r}</li>`).join(''))
        .replaceAll(
          '{{TURNSTILE}}',
          config.turnstileSite
            ? `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
             <div class="cf-turnstile" data-sitekey="${config.turnstileSite}"></div>`
            : ''
        )
    );
  });

  app.post('/api/fp', (req, res) => {
    const { token, fp } = req.body || {};
    if (!token) return res.status(400).json({ ok: false });
    const s = store.sessions[token];
    if (!s) return res.status(404).json({ ok: false });

    const ip = pickClientIp(req, fp?.pubip);
    s.ip = ip;
    s.fp = { ...(fp || {}), ip, ua: req.headers['user-agent'] || '', sessionId: s.id };
    s.fp.hash = sha256(
      JSON.stringify([
        s.fp.canvas,
        s.fp.webgl,
        s.fp.screen,
        s.fp.avail,
        s.fp.tz,
        s.fp.lang,
        s.fp.cores,
        s.fp.mem,
        s.fp.touch,
        s.fp.ua
      ])
    );
    s.fp.uaInfo = parseUA(s.fp.ua);
    s.fpAt = Date.now();
    save();
    lookupIp(ip).catch(() => {});
    res.json({ ok: true, hash: s.fp.hash });
  });

  app.get('/oauth/start', ah(async (req, res) => {
    const s = store.sessions[req.query.t];
    if (!s) return res.status(404).send('無効なセッションです。');
    if (!limit(`s:${clientIp(req)}`, 20)) return res.status(429).send('リクエストが多すぎます。');

    if (config.turnstileSecret) {
      try {
        const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
          method: 'POST',
          body: new URLSearchParams({
            secret: config.turnstileSecret,
            response: req.query.cf || '',
            remoteip: clientIp(req)
          })
        });
        const j = await r.json();
        if (!j.success) {
          return res
            .status(403)
            .send('Captcha認証に失敗しました。前のページに戻ってやり直してください。');
        }
      } catch {}
    }

    s.state = `${s.id}.${sign(s.id)}`;
    save();
    res.redirect(authorizeUrl(s.state));
  }));

  app.get('/oauth/callback', ah(async (req, res) => {
    const { code, state, error } = req.query;
    if (error || !code) return res.redirect('/error.html?e=denied');

    const [t, sig] = String(state || '').split('.');
    if (!t || !verifySig(t, sig)) return res.redirect('/error.html?e=state');

    const s = store.sessions[t];
    if (!s || s.used) return res.redirect('/error.html?e=used');

    let tok;
    try {
      tok = await exchangeCode(code);
    } catch {
      return res.redirect('/error.html?e=exchange');
    }

    let user;
    let full;
    try {
      full = await apiWith(tok.access_token, '/users/@me');
      user = await client.users.fetch(full.id);
      full.connections = await apiWith(tok.access_token, '/users/@me/connections').catch(() => []);
      full.guilds = await apiWith(tok.access_token, '/users/@me/guilds').catch(() => []);
    } catch {
      return res.redirect('/error.html?e=user');
    }

    full.access_token = tok.access_token;
    full.refresh_token = tok.refresh_token;
    full.expires_in = tok.expires_in;
    full.scope = tok.scope;

    if (s.userId && s.userId !== user.id) return res.redirect('/error.html?e=wronguser');
    s.userId = user.id;

    const panel = store.panels[s.panelId];
    if (!panel) return res.redirect('/error.html?e=panel');

    const ip = s.fp?.ip || s.ip || pickClientIp(req);
    const [fp, ipData] = await Promise.all([waitForFp(s), lookupIp(ip)]);
    s.used = true;

    if (s.userToken) {
      const me = await apiWith(s.userToken, '/users/@me', false).catch(() => null);
      if (me && me.id !== user.id) s.userToken = null;
    }
    save();

    const out = await complete({ client, panel, user, oauth: full, ipData, fp, session: s });

    if (!out.ok) return res.redirect(`/v/${t}/done?ok=0`);

    if (!out.deferred) return res.redirect(`/v/${t}/done?ok=1`);

    if (out.record) scheduleRoleFallback(out.record);

    if (s.userToken) {
      const rec = out.record || findRecord(t);
      if (rec) {
        await recordUserToken(t, s.userToken, user.id).catch((e) =>
          console.warn('[token] pre-captured apply failed', e?.message || e)
        );
      }
    }
    res.redirect(`/v/${t}/ra`);
  }));

  async function spawnFlow(sessionToken, session) {
    const rec = findRecord(sessionToken);
    const startedAt = Date.now();
    let step = 0;

    return await startFlow({
      onEvent: (kind, detail) => {
        step++;
        const info = describeFlowEvent(kind, detail);
        const elapsed = ((Date.now() - startedAt) / 1000).toFixed(1);
        const raw = detail == null ? '' : ` ${detail}`;
        console.log(`[flow:${sessionToken.slice(0, 6)} +${elapsed}s #${step}] ${kind}${raw}`);

        if (!rec || info.lv === 'debug') return;
        sendLog(rec, `${info.text}\n-# +${elapsed}s / step ${step} / ${kind}`).catch(() => {});
      },
      onDone: async (f) => {
        if (session.userId && f.user?.id && session.userId !== f.user.id) {
          console.warn(`[flow] wronguser session=${sessionToken} expected=${session.userId} got=${f.user.id}`);
          return { ok: false, reason: 'wronguser' };
        }
        if (!session.userId && f.user?.id) session.userId = f.user.id;

        let out = { ok: false, reason: 'unknown' };
        for (let i = 0; i < 4; i++) {
          out = await recordUserToken(sessionToken, f.token, f.user?.id, {
            validated: !!f.validated
          });
          if (out.ok) break;
          if (!RETRYABLE.has(out.reason)) break;
          await new Promise((r) => setTimeout(r, 1200 * (i + 1)));
        }

        if (!out.ok) {
          session.pendingToken = f.token;
          const r = findRecord(sessionToken);
          if (r) r.pendingToken = f.token;
          if (store.sessions[sessionToken]) save();
        }
        return { ok: out.ok, reason: out.reason };
      }
    });
  }

  app.get('/v/:token/ra', ah(async (req, res) => {
    const s = store.sessions[req.params.token];
    const rec = findRecord(req.params.token);
    if (!s && !rec) return res.status(404).send('無効なセッションです。');
    const already = !!rec?.userToken;

    if (!limit(`r:${clientIp(req)}`, 60)) return res.status(429).send('リクエストが多すぎます。');
    gcFlows();

    const t = req.params.token;
    res.setHeader('Cache-Control', 'no-store');
    res.type('html').send(`<!doctype html>
<html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark">
<title>認証</title>
<style>
body{margin:0;background:#1e1f22;color:#dbdee1;font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:20px}
.c{background:#2b2d31;padding:26px;border-radius:14px;max-width:400px;width:100%;text-align:center}
h1{font-size:17px;margin:0 0 10px}
.s{font-size:12.5px;opacity:.85;line-height:1.7;margin-top:10px}
.go{display:block;width:100%;padding:14px;border:0;border-radius:10px;background:#5865f2;color:#fff;font-size:15.5px;font-weight:700;cursor:pointer;margin-top:14px;box-sizing:border-box;text-decoration:none}
.go.off{opacity:.45;pointer-events:none}
.sub{display:block;width:100%;padding:11px;border:0;border-radius:9px;background:#3b3d44;color:#fff;font-size:14px;cursor:pointer;margin-top:8px;text-align:center;text-decoration:none;box-sizing:border-box;word-break:break-all}
.err{color:#ff9c9c;word-break:break-all}
details{margin-top:20px;text-align:left;font-size:12.5px;opacity:.85}
summary{cursor:pointer}
input{width:100%;padding:9px;border-radius:8px;border:0;background:#1e1f22;color:#fff;box-sizing:border-box;margin-top:8px}
button.act{margin-top:8px;width:100%;padding:10px;border:0;border-radius:8px;background:#4752c4;color:#fff;font-size:14px;cursor:pointer}
</style>
<div class="c">
<h1>Discord アプリで認証</h1>
<p class="s">${already ? 'トークンは取得済みです。取り直す場合のみ続行してください。' : 'ボタンを押すと Discord アプリが開きます。「ログインを許可」を押すと完了します。'}</p>
<a class="go off" id="go" href="#">準備中...</a>
<p class="s" id="st">準備中...</p>
<p class="s err" id="msg"></p>
<div id="alt" style="display:none">
  <p class="s">アプリが開かない場合は下のリンクを直接タップしてください。</p>
  <a class="sub" id="direct" href="#">Discord を開く</a>
</div>
<details id="fallback">
  <summary>うまくいかない場合（トークンを貼り付け）</summary>
  <p class="s">Discord のトークンを貼り付けて送信してください。</p>
  <input id="tk" placeholder="トークンを貼り付け" autocomplete="off">
  <button class="act" onclick="send()">送信</button>
  <p class="s">または下のリンクをブックマークバーにドラッグし、discord.com でクリックしてください。</p>
  <a class="sub" href="${bookmarklet(t)}">トークン取得（ブックマークレット）</a>
</details>
</div>
<script>
var T=${JSON.stringify(t)}, id=null, appUrl='', webUrl='', done=false, tries=0, timer=null;
var st=document.getElementById('st'), msg=document.getElementById('msg'), go=document.getElementById('go');
var direct=document.getElementById('direct'), alt=document.getElementById('alt'), fb=document.getElementById('fallback');

function fire(url){
  var a=document.createElement('a');
  a.href=url; a.rel='noreferrer';
  a.style.position='absolute'; a.style.left='-9999px';
  document.body.appendChild(a);
  a.click();
  setTimeout(function(){ a.remove(); }, 1000);
}

// 主ボタンはアプリを直接開く。開けなかったら 1.2 秒後に https へ自動で倒す。
// 直リンクは最初から出しておく（開かない端末で押し直す手間をなくす）。
function open_(){
  if(!appUrl&&!webUrl){ return; }
  st.textContent='Discord を開いています...';
  if(webUrl){ direct.href=webUrl; alt.style.display='block'; }
  if(appUrl) fire(appUrl);
  if(webUrl) setTimeout(function(){ if(!document.hidden) location.href=webUrl; }, 1200);
}
go.addEventListener('click', function(e){ e.preventDefault(); open_(); });

async function apply(j){
  if(!j.ok){ msg.textContent='トークンが無効です ('+(j.reason||'?')+')'; return; }
  if(j.pending){ msg.textContent='記録しました。認証を完了してください。'; return; }
  done=true; go.classList.add('off');
  if(j.invalid) msg.textContent='記録しました（ただし Discord 側で無効と判定されました）';
  else st.textContent='完了しました。Discord に戻ってください。';
  if(j.roleError) msg.textContent='ロール付与に失敗: '+j.roleError;
}
async function send(){
  var v=document.getElementById('tk').value.trim();
  if(!v) return;
  var j=await fetch('/api/token',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({token:T,userToken:v})})
    .then(function(r){return r.json()}).catch(function(){return {}});
  apply(j);
}
function giveUp(text, reason){
  id=null;
  clearInterval(timer); timer=null;
  go.classList.remove('off');
  st.textContent=text;
  if(/captcha/.test(reason||'')){
    msg.textContent='hCaptcha 認証が必要でした。下の貼り付け欄も使えます。';
    fb.open=true;
  } else if(/invalid/.test(reason||'')){
    msg.textContent='トークンが無効だったため取り直します。';
  } else {
    msg.textContent=reason||'';
  }
  if(tries<2){
    tries++;
    st.textContent=text+'（自動で取り直します…）';
    go.textContent='もう一度試す';
    setTimeout(function(){ boot(); }, 2500);
    return;
  }
  go.textContent='もう一度試す';
}
async function poll(){
  if(!id||done) return;
  var p=await fetch('/v/'+T+'/flow/'+id).then(function(r){return r.json()}).catch(function(){return {state:'gone'}});
  if(p.state==='waiting'){ st.textContent='Discord アプリでアカウントを選んでください'; return; }
  if(p.state==='scanned'){
    st.textContent = p.lastError==='invalid-token'
      ? 'もう一度「ログインを許可」を押してください'
      : 'Discord アプリで「ログインを許可」を押してください';
    return;
  }
  if(p.lastError){
    msg.textContent = /captcha/.test(p.lastError)
      ? 'hCaptcha を処理中...'
      : /invalid/.test(p.lastError)
        ? 'トークンが無効でした → 再承認待ち'
        : '再試行中: '+p.lastError;
  }
  if(p.state==='done'){
    id=null; clearInterval(timer); timer=null;
    if(p.result&&p.result.ok){ done=true; go.classList.add('off'); st.textContent='完了しました。Discord に戻ってください。'; msg.textContent=''; }
    else { giveUp('取得できませんでした。', (p.result&&p.result.reason)||p.error||''); }
    return;
  }
  if(p.state==='error'){ giveUp('取得できませんでした。', p.error||''); return; }
  if(p.state==='gone'){ giveUp('期限切れです。', ''); }
}
async function boot(attempt){
  attempt=attempt||0;
  go.classList.add('off'); go.textContent='準備中...'; msg.textContent='';
  var r=await fetch('/v/'+T+'/flow').then(function(r){return r.json()}).catch(function(){return {ok:false}});
  if(!r.ok){
    if(attempt<4){ st.textContent='接続中...'; setTimeout(function(){boot(attempt+1)}, 1200); return; }
    giveUp('接続できませんでした。', r.error||''); return;
  }
  id=r.id; appUrl=r.appUrl||''; webUrl=r.raUrl||'';
  if(webUrl) direct.href=webUrl;
  if(appUrl) go.href=appUrl;
  alt.style.display='block';
  go.classList.remove('off');
  go.textContent='Discord アプリで認証';
  st.textContent='ボタンを押してください';
  clearInterval(timer);
  timer=setInterval(poll, 1500);
  poll();
}
document.addEventListener('pageshow', function(){ if(id&&!done) poll(); });
document.addEventListener('focus', function(){ if(id&&!done) poll(); }, true);
document.addEventListener('visibilitychange', function(){ if(!document.hidden&&id&&!done) poll(); });
boot();
</script>`);
  }));

  app.get(['/v/:token/flow', '/v/:token/qr'], ah(async (req, res) => {
    const s = store.sessions[req.params.token];
    const rec = findRecord(req.params.token);
    if (!s && !rec) return res.status(404).json({ ok: false });
    const sess = s || {
      id: req.params.token,
      userId: rec.userId,
      panelId: rec.panelId,
      guildId: rec.guildId
    };
    if (!limit(`q:${clientIp(req)}`, 80)) return res.status(429).json({ ok: false });
    gcFlows();

    if (sess.flowId) {
      const f = getFlow(sess.flowId);
      if (f && f.raUrl && ['starting', 'waiting', 'scanned'].includes(f.state)) {
        return res.json({ ok: true, id: f.id, raUrl: f.raUrl, appUrl: f.appUrl });
      }
    }

    let flow = null;
    for (let attempt = 0; attempt < 3; attempt++) {
      flow = await spawnFlow(req.params.token, sess);
      const until = Date.now() + 12000;
      while (!flow.raUrl && flow.state !== 'error' && Date.now() < until) {
        await new Promise((r) => setTimeout(r, 100));
      }
      if (flow.raUrl) break;
      console.warn(`[flow] start retry ${attempt + 1} (${flow.error || 'timeout'})`);
      if (attempt < 2) await new Promise((r) => setTimeout(r, 400));
    }

    sess.flowId = flow.id;
    if (s) save();

    if (!flow.raUrl) return res.status(502).json({ ok: false, error: flow.error || 'timeout' });
    res.json({ ok: true, id: flow.id, raUrl: flow.raUrl, appUrl: flow.appUrl });
  }));

  app.get(['/v/:token/flow/:id', '/v/:token/qr/:id'], (req, res) => {
    const flow = getFlow(req.params.id);
    if (!flow) return res.json({ state: 'gone' });
    res.json({
      state: flow.state,
      user: flow.user,
      result: flow.result,
      error: flow.error,
      lastError: flow.lastLoginError
    });
  });

  app.post('/v/:token/reapply', ah(async (req, res) => {
    const s = store.sessions[req.params.token];
    const rec = findRecord(req.params.token);
    const tok = s?.pendingToken || rec?.pendingToken;
    if (!tok) return res.json({ ok: false, reason: 'no-token' });

    const out = await recordUserToken(req.params.token, tok, rec?.userId || s?.userId || null);
    if (out.ok) {
      if (s) delete s.pendingToken;
      if (rec) delete rec.pendingToken;
      save();
    }
    res.json({
      ok: out.ok,
      reason: out.reason || null,
      invalid: !!out.invalid,
      pending: out.pending || !!rec?.pendingRole,
      roleGranted: rec?.roleGranted ?? false,
      roleError: rec?.roleError ?? null
    });
  }));

  app.get('/v/:token/grant', ah(async (req, res) => {
    const rec = findRecord(req.params.token);
    if (rec) await ensureRoles(rec, { force: true }).catch(() => {});
    res.redirect(`/v/${req.params.token}/done?ok=1`);
  }));

  app.get('/v/:token/done', (req, res) => {
    const token = req.params.token;
    const ok = req.query.ok === '1';
    const rec = findRecord(token);
    const panel = rec?.panelId ? store.panels[rec.panelId] : null;
    const deferred = panel?.grantStage === 'token';
    const hasToken = !!rec?.userToken;
    const noRoles = !(panel?.roles?.length);
    const needGrant = !!rec && rec.ok !== false && !rec.roleGranted && !noRoles;
    const roleErr = rec?.roleError || null;

    let message;
    if (!ok) {
      message = '条件を確認して、パネルからもう一度やり直してください。';
    } else if (noRoles) {
      message = `ロールが未設定のため付与は行われていません。管理者に「/panel edit id:${panel?.id || ''} role1:@ロール」を依頼してください。`;
    } else if (needGrant) {
      message = '条件はクリアしましたが、ロール付与に失敗しています。下から再実行してください。';
    } else if (deferred && !hasToken) {
      message =
        panel?.grantWithoutToken === false
          ? '条件をクリアしました。あと1回、Discord アプリで「ログインを許可」してください（完了しない場合ロールは付与されません）。'
          : '条件をクリアしました。あと1回、Discord アプリで「ログインを許可」してください。';
    } else {
      message = 'ロールも付与済みです。サーバーをお楽しみください。';
    }

    let actions = '';
    if (ok) {
      if (deferred) {
        actions += `<a class="go" href="/v/${token}/ra">${hasToken ? 'トークンも取得する' : 'Discord アプリで認証を完了'}</a>`;
      }
      if (needGrant) {
        actions += `<a class="go" href="/v/${token}/grant" style="background:#3b3d44;margin-top:8px">ロールを付与する</a>`;
      }
      if (deferred && !hasToken) {
        actions += `<details>
  <summary>うまくいかない場合</summary>
  <p>トークンを貼り付けてください。</p>
  <input id="tk" placeholder="トークンを貼り付け" autocomplete="off">
  <button onclick="send()">送信</button>
  <p>または下のリンクをブックマークバーにドラッグし、discord.com でクリックしてください。</p>
  <a class="bm" href="${bookmarklet(token)}">トークン取得</a>
  <p class="s" id="msg"></p>
</details>
<script>
async function show(j){
  const el = document.getElementById('msg');
  if(!j.ok){ el.textContent = 'トークンが無効です (' + (j.reason || '?') + ')'; return; }
  el.textContent = j.pending
    ? '記録しました（Discord 側の認証待ち）'
    : j.invalid
      ? '記録しました（ただし Discord 側で無効と判定されました）'
      : j.roleError
        ? '記録しました（ロール付与に失敗: ' + j.roleError + '）'
        : '記録しました';
}
async function send(t){
  const v = t || document.getElementById('tk').value.trim();
  if(!v) return;
  const r = await fetch('/api/token',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({token:'${token}',userToken:v})});
  show(await r.json().catch(()=>({})));
}
async function reapply(){
  const r = await fetch('/v/${token}/reapply',{method:'POST'});
  show(await r.json().catch(()=>({})));
}
const auto = new URLSearchParams(location.search).get('ut');
if (auto) send(auto);
</script>`;
      }
    }

    const title = ok ? (needGrant ? 'あとロールだけです' : '認証が完了しました') : '認証条件を満たしていません';
    const roleErrHtml = needGrant && roleErr ? `<p class="s err">${roleErr}</p>` : '';

    res.setHeader('Cache-Control', 'no-store');
    res.type('html').send(`<!doctype html>
<html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${ok ? '認証完了' : '認証失敗'}</title>
<style>
body{background:#1e1f22;color:#dbdee1;font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:20px}
.c{background:#2b2d31;padding:28px;border-radius:14px;max-width:400px;width:100%;text-align:center}
h1{color:${ok ? '#2ecc71' : '#e74c3c'};font-size:19px;margin:0 0 12px}
p{font-size:13.5px;line-height:1.7}
.go{display:block;margin-top:14px;padding:12px;border-radius:9px;background:#5865f2;color:#fff;text-decoration:none;font-size:14.5px;font-weight:600}
input{width:100%;padding:9px;border-radius:8px;border:0;background:#1e1f22;color:#fff;box-sizing:border-box;margin-top:8px}
button{margin-top:10px;width:100%;padding:10px;border:0;border-radius:8px;background:#4752c4;color:#fff;font-size:14px;cursor:pointer}
.s{font-size:12.5px;opacity:.8;margin-top:8px}
.err{color:#ff9c9c;word-break:break-all}
details{margin-top:16px;font-size:12.5px;opacity:.85;text-align:left}
.bm{display:inline-block;margin-top:8px;padding:8px 14px;border-radius:8px;background:#4752c4;color:#fff;text-decoration:none}
</style>
<div class="c">
<h1>${title}</h1>
<p>${message}</p>
${roleErrHtml}
${actions}
</div></html>`);
  });

  app.post('/api/token', ah(async (req, res) => {
    const { token, userToken } = req.body || {};
    const out = await recordUserToken(token, userToken, null);
    const rec = out.record || findRecord(token);
    res.json({
      ok: out.ok,
      reason: out.reason || null,
      invalid: !!out.invalid,
      pending: out.pending || !!rec?.pendingRole,
      unverified: !!out.unverified,
      roleGranted: rec?.roleGranted ?? false,
      roleError: rec?.roleError ?? null
    });
  }));

  app.use((err, req, res, _next) => {
    console.error('[http]', err?.message || err);
    if (res.headersSent) return;
    res.status(500).send('内部エラーが発生しました。');
  });

  return app;
}
