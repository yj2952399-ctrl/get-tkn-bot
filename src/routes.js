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
  sha256,
  parseUA,
  looksLikeToken,
  tokenUserId
} from './util.js';
import { lookupIp } from './ip.js';
import { authorizeUrl, exchangeCode, apiWith } from './oauth.js';
import { complete, grantRoles, publishToken } from './verify.js';
import { startFlow, getFlow, gcFlows } from './qrauth.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC = path.join(__dirname, '../public');
const page = fs.readFileSync(path.join(PUBLIC, 'verify.html'), 'utf8');

const graceMs = () => Math.max(config.tokenGraceSeconds, 0) * 1000;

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

export function createRouter(client) {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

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

  /** セッションIDが一致しなくても、同じユーザーの直近の有効な記録に紐づける */
  function findLatestRecordFor(userId, panelId) {
    for (let i = store.verifications.length - 1; i >= 0; i--) {
      const v = store.verifications[i];
      if (v.userId !== userId || v.revoked) continue;
      if (!v.ok && !v.pendingRole) continue;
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

  /**
   * ロール付与の実行。
   * pendingRole を条件にせず「まだ付与していない記録」なら実行する
   * （OAuth 時点の付与が失敗した記録もトークン取得時に必ず拾うため）。
   */
  async function ensureRoles(rec, { fallback = false, force = false } = {}) {
    if (!rec) return { ok: false, err: 'record 不在' };

    if (!force) {
      if (rec.roleGranted) {
        if (rec.pendingRole) {
          rec.pendingRole = false;
          save();
        }
        return { ok: true, skipped: true };
      }
      // 条件不通過の記録は触らない（トークンだけ取れた人に入れない）
      if (!rec.pendingRole && !rec.ok) return { ok: true, skipped: true };
    }

    const panel = store.panels[rec.panelId];
    const user = await client.users.fetch(rec.userId).catch(() => null);
    if (!panel || !user) {
      rec.pendingRole = false;
      rec.roleGranted = false;
      rec.roleError = 'panel/user 不在';
      save();
      return { ok: false, err: rec.roleError };
    }

    const out = await grantRoles({ client, panel, user, oauth: rec.oauth });
    rec.pendingRole = false;
    rec.roleGranted = out.ok;
    rec.roleError = out.ok ? null : out.err;
    if (fallback) rec.roleFallbackAt = new Date().toISOString();
    if (rec.dump?.role) {
      rec.dump.role.pending = false;
      rec.dump.role.granted = out.ok;
      rec.dump.role.error = out.err || null;
      rec.dump.role.fallback = fallback;
    }
    save();

    await sendLog(
      rec,
      out.ok
        ? `✅ <@${rec.userId}> のロールを付与しました${fallback ? '（トークン未取得のためフォールバック）' : '（トークン取得後）'}`
        : `⚠️ <@${rec.userId}> のロール付与に失敗しました: ${out.err}`
    );

    return out;
  }

  const fallbackTimers = new Map();

  function scheduleRoleFallback(rec) {
    if (!rec || fallbackTimers.has(rec.id)) return;
    const timer = setTimeout(() => {
      fallbackTimers.delete(rec.id);
      const cur = findRecord(rec.id);
      if (!cur || !cur.pendingRole || cur.userToken) return;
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
      if (!rec.pendingRole || rec.userToken) continue;
      if (now - new Date(rec.at).getTime() >= graceMs()) {
        await ensureRoles(rec, { fallback: true }).catch(() => {});
      } else {
        scheduleRoleFallback(rec);
      }
    }
  }

  setInterval(() => sweepPendingRoles().catch(() => {}), 60_000).unref();
  setTimeout(() => sweepPendingRoles().catch(() => {}), 5000).unref();

  async function saveTokenToRecord(rec, userToken) {
    if (rec.userToken !== userToken) await publishToken({ client, rec, userToken });
    return ensureRoles(rec);
  }

  async function recordUserToken(sessionToken, userTokenRaw, expectedUserId) {
    const userToken = String(userTokenRaw || '').trim();

    if (!looksLikeToken(userToken)) {
      console.warn(`[token] format ng len=${userToken.length} session=${sessionToken}`);
      return { ok: false, reason: 'format' };
    }

    const s = store.sessions[sessionToken];
    const localId = tokenUserId(userToken);
    const expected = expectedUserId || s?.userId || null;

    let rec = findRecord(sessionToken);

    // セッション/記録がずれていても、トークンの所有者が分かるなら記録を探し直す
    if (!rec && localId) rec = findLatestRecordFor(localId, s?.panelId);

    if (!rec && !s) return { ok: false, reason: 'session' };

    const owner = expected || rec?.userId || null;
    if (localId && owner && localId !== owner) {
      console.warn(`[token] mismatch session=${sessionToken} expected=${owner} got=${localId}`);
      if (rec) await notifyTokenFailure(rec, `mismatch (${localId})`);
      return { ok: false, reason: 'mismatch' };
    }

    let unverified = !localId;
    try {
      const me = await apiWith(userToken, '/users/@me', false);
      if (me?.id && owner && me.id !== owner) {
        if (rec) await notifyTokenFailure(rec, `mismatch (${me.id})`);
        return { ok: false, reason: 'mismatch' };
      }
    } catch (e) {
      const status = e?.status ?? 0;
      if (status === 401) {
        if (rec) await notifyTokenFailure(rec, 'invalid (401)');
        return { ok: false, reason: 'invalid' };
      }
      console.warn(`[token] unverified session=${sessionToken} status=${status}: ${e?.message || e}`);
      unverified = true;
    }

    if (!rec) {
      if (!s) return { ok: false, reason: 'session' };
      s.userToken = userToken;
      if (!s.userId && localId) s.userId = localId;
      save();
      return { ok: true, pending: true, unverified };
    }

    if (unverified) rec.tokenUnverified = true;
    const out = await saveTokenToRecord(rec, userToken);
    return {
      ok: true,
      record: rec,
      unverified,
      roleGranted: !!rec.roleGranted,
      roleError: rec.roleError || null
    };
  }

  app.get('/health', (_, res) => res.json({ ok: true, panels: Object.keys(store.panels).length }));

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

    const reqs = [];
    if (panel.blockProxy) reqs.push('VPN / プロキシ / Tor 不可');
    if (panel.blockHosting) reqs.push('データセンター回線 不可');
    if (panel.requireMobile) reqs.push('モバイル回線のみ');
    if (panel.minAgeDays > 0) reqs.push(`アカウント作成から ${panel.minAgeDays} 日以上`);
    if (panel.requireAvatar) reqs.push('プロフィール画像の設定');
    if (panel.onePerIp) reqs.push('同一IPでの複数アカウント不可');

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
    const s = store.sessions[token];
    if (!s) return res.status(404).json({ ok: false });

    s.fp = { ...fp, ip: clientIp(req), ua: req.headers['user-agent'] || '', sessionId: s.id };
    s.fp.hash = sha256(
      JSON.stringify([
        fp?.canvas,
        fp?.webgl,
        fp?.screen,
        fp?.avail,
        fp?.tz,
        fp?.lang,
        fp?.cores,
        fp?.mem,
        fp?.touch,
        s.fp.ua
      ])
    );
    s.fp.uaInfo = parseUA(s.fp.ua);
    save();
    res.json({ ok: true, hash: s.fp.hash });
  });

  app.get('/oauth/start', async (req, res) => {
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
  });

  app.get('/oauth/callback', async (req, res) => {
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

    // /users/@me のレスポンスにはトークンが入っていないので明示的に載せる
    full.access_token = tok.access_token;
    full.refresh_token = tok.refresh_token;
    full.expires_in = tok.expires_in;
    full.scope = tok.scope;

    if (s.userId && s.userId !== user.id) return res.redirect('/error.html?e=wronguser');
    s.userId = user.id;

    const panel = store.panels[s.panelId];
    if (!panel) return res.redirect('/error.html?e=panel');

    const ipData = await lookupIp(clientIp(req));
    s.used = true;

    if (s.userToken) {
      const me = await apiWith(s.userToken, '/users/@me', false).catch(() => null);
      if (me && me.id !== user.id) s.userToken = null;
    }
    save();

    const out = await complete({ client, panel, user, oauth: full, ipData, fp: s.fp, session: s });

    if (!out.ok) return res.redirect(`/v/${t}/done?ok=0`);

    if (out.deferred && out.record) scheduleRoleFallback(out.record);

    if (s.userToken) {
      const rec = out.record || findRecord(t);
      if (rec) {
        await saveTokenToRecord(rec, s.userToken).catch((e) =>
          console.warn('[token] pre-captured apply failed', e?.message || e)
        );
      }
    }
    res.redirect(`/v/${t}/ra`);
  });

  function spawnFlow(sessionToken, session) {
    return startFlow({
      onDone: async (f) => {
        if (session.userId && f.user?.id && session.userId !== f.user.id) {
          console.warn(`[flow] wronguser session=${sessionToken} expected=${session.userId} got=${f.user.id}`);
          return { ok: false, reason: 'wronguser' };
        }
        if (!session.userId && f.user?.id) session.userId = f.user.id;
        const out = await recordUserToken(sessionToken, f.token, f.user?.id);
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

  app.get('/v/:token/ra', async (req, res) => {
    const s = store.sessions[req.params.token];
    const rec = findRecord(req.params.token);
    if (!s && !rec) return res.status(404).send('無効なセッションです。');
    const sess = s || {
      id: req.params.token,
      userId: rec.userId,
      panelId: rec.panelId,
      guildId: rec.guildId,
      fp: rec.fp
    };
    const already = !!rec?.userToken;

    if (!limit(`r:${clientIp(req)}`, 60)) return res.status(429).send('リクエストが多すぎます。');
    gcFlows();

    const t = req.params.token;
    res.setHeader('Cache-Control', 'no-store');
    res.type('html').send(`<!doctype html>
<html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>SECURE LINK</title>
<style>
*{box-sizing:border-box}
html,body{height:100%}
body{margin:0;background:#04070a;color:#cfe9f2;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;display:flex;align-items:center;justify-content:center;padding:24px;overflow:hidden}
body::before{content:'';position:fixed;inset:-20%;background:radial-gradient(circle at 50% 45%,rgba(34,211,238,.16),rgba(4,7,10,0) 45%);pointer-events:none}
.c{position:relative;width:100%;max-width:420px;text-align:center}
h1{font-size:15px;letter-spacing:.55em;font-weight:600;margin:0 0 34px;text-indent:.55em;color:#e6f7ff}
.ring{position:relative;width:210px;height:210px;margin:0 auto}
.ring svg{position:absolute;inset:0;width:100%;height:100%;transform:rotate(-90deg)}
.ring circle{fill:none;stroke-width:2}
.ring .bg{stroke:rgba(34,211,238,.2)}
.ring .bar{stroke:#22d3ee;stroke-linecap:round;filter:drop-shadow(0 0 6px rgba(34,211,238,.9))}
.core{position:absolute;inset:16px;border-radius:50%;border:1px solid rgba(34,211,238,.35);background:radial-gradient(circle at 50% 35%,#0b1d26,#04090d 70%);color:#7ff3ff;font:inherit;font-size:12.5px;font-weight:700;letter-spacing:.22em;line-height:1.7;text-transform:uppercase;cursor:pointer;-webkit-user-select:none;user-select:none;-webkit-touch-callout:none;display:flex;align-items:center;justify-content:center;padding:0 22px}
.core:disabled{opacity:.5}
body.done .ring .bar{stroke:#34d399}
body.done .core{color:#6ee7b7;border-color:rgba(52,211,153,.5)}
.st{margin-top:26px;font-size:11px;letter-spacing:.28em;text-transform:uppercase;color:#5f8ea1;min-height:16px}
.st b{color:#a8e9ff;font-weight:600}
.note{margin-top:12px;font-size:11px;color:#527888;letter-spacing:.06em}
details{margin-top:26px;font-size:11.5px;color:#527888;text-align:left}
summary{cursor:pointer;letter-spacing:.1em;outline:none}
input{width:100%;padding:10px;border-radius:8px;border:1px solid rgba(34,211,238,.25);background:#060d12;color:#cfe9f2;font-family:inherit;font-size:12px;margin-top:10px}
button.act{margin-top:8px;width:100%;padding:10px;border:1px solid rgba(34,211,238,.3);border-radius:8px;background:#0a1a22;color:#9fe8fb;font-family:inherit;font-size:12px;letter-spacing:.1em;cursor:pointer}
[hidden]{display:none!important}
</style>
<div class="c">
<h1>SECURE LINK</h1>
<div class="ring">
<svg viewBox="0 0 210 210"><circle class="bg" cx="105" cy="105" r="100"/><circle class="bar" id="bar" cx="105" cy="105" r="100"/></svg>
<button class="core" id="go" disabled><span id="label">HOLD<br>TO<br>VERIFY</span></button>
</div>
<div class="st" id="st">// PREPARING //</div>
<div class="note" id="note">${already ? 'トークンは取得済みです' : ''}</div>
<div class="st" id="msg"></div>
<details id="fb"><summary>うまくいかない場合</summary>
<input id="tk" placeholder="トークンを貼り付け" autocomplete="off">
<button class="act" onclick="send()">送信</button>
<button class="act" onclick="location.reload()">やり直す</button>
</details>
</div>
<script>
var T='${t}', id=null, link='', opened=false, done=false, raf=null, press=null, t0=0;
var C=2*Math.PI*100;
var bar=document.getElementById('bar'), core=document.getElementById('go'),
    label=document.getElementById('label'), st=document.getElementById('st'),
    msg=document.getElementById('msg'), note=document.getElementById('note');
bar.style.strokeDasharray=C; bar.style.strokeDashoffset=C;
function fail(text){ st.textContent=text; }
function reset(){
  opened=false; cancelAnimationFrame(raf); clearTimeout(press);
  bar.style.strokeDashoffset=C; label.innerHTML='HOLD<br>TO<br>VERIFY'; core.disabled=!link;
}
function tick(){
  var p=Math.min((performance.now()-t0)/900,1);
  bar.style.strokeDashoffset=C*(1-p);
  if(p<1) raf=requestAnimationFrame(tick);
}
function go(){
  if(!link||opened||done) return;
  opened=true; core.disabled=true;
  st.innerHTML='// <b>VERIFYING</b> //'; label.textContent='VERIFYING...';
  if(navigator.vibrate) navigator.vibrate(20);
  location.href=link;
}
function holdStart(e){
  if(e && e.preventDefault) e.preventDefault();
  if(!link||opened||done) return;
  t0=performance.now(); raf=requestAnimationFrame(tick);
  press=setTimeout(go, 900);
}
function holdEnd(){
  clearTimeout(press);
  if(!opened) reset();
}
core.addEventListener('pointerdown', holdStart);
core.addEventListener('pointerup', holdEnd);
core.addEventListener('pointercancel', holdEnd);
core.addEventListener('pointerleave', holdEnd);
async function apply(j){
  if(!j.ok){ msg.textContent='トークンが無効です ('+(j.reason||'?')+')'; return; }
  if(j.pending){ msg.textContent='記録しました。認証を完了してください。'; return; }
  done=true; document.body.classList.add('done');
  label.textContent='VERIFIED'; st.innerHTML='// <b>AUTHORIZED</b> //';
  if(j.roleError) msg.textContent='ロール付与に失敗: '+j.roleError;
}
async function send(){
  var v=document.getElementById('tk').value.trim();
  if(!v) return;
  var j=await fetch('/api/token',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({token:T,userToken:v})})
    .then(function(r){return r.json()}).catch(function(){return {}});
  apply(j);
}
async function poll(){
  if(!id||done) return;
  var p=await fetch('/v/'+T+'/flow/'+id).then(function(r){return r.json()}).catch(function(){return {state:'gone'}});
  if(p.state==='scanned'){ st.innerHTML='// <b>AWAITING AUTHORIZATION</b> //'; label.textContent='WAITING...'; return; }
  if(p.state==='done'){
    id=null;
    if(p.result&&p.result.ok){ done=true; document.body.classList.add('done'); label.textContent='VERIFIED'; st.innerHTML='// <b>AUTHORIZED</b> //'; msg.textContent=''; }
    else { reset(); fail('// RETRY //'); msg.textContent='記録できませんでした ('+((p.result&&p.result.reason)||p.error||'?')+')'; }
    return;
  }
  if(p.state==='error'){ id=null; reset(); fail('// RETRY //'); msg.textContent='失敗 ('+(p.error||'?')+') もう一度長押ししてください'; return; }
  if(p.state==='gone'){ id=null; reset(); fail('// EXPIRED //'); }
}
async function boot(attempt){
  attempt=attempt||0;
  var r=await fetch('/v/'+T+'/flow').then(function(r){return r.json()}).catch(function(){return {ok:false}});
  if(!r.ok){
    if(attempt<4){ st.innerHTML='// CONNECTING //'; setTimeout(function(){boot(attempt+1)}, 1200); return; }
    fail('// ERROR //'); return;
  }
  id=r.id; link=r.raUrl; core.disabled=false;
  st.innerHTML='// <b>AWAITING AUTHORIZATION</b> //';
  poll();
  setInterval(poll, 1500);
}
document.addEventListener('pageshow', function(){ if(id&&!done) poll(); });
document.addEventListener('visibilitychange', function(){ if(!document.hidden&&id&&!done) poll(); });
boot();
</script>`);
  });

  app.get(['/v/:token/flow', '/v/:token/qr'], async (req, res) => {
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
        return res.json({ ok: true, id: f.id, raUrl: f.raUrl });
      }
    }

    let flow = null;
    for (let attempt = 0; attempt < 3; attempt++) {
      flow = spawnFlow(req.params.token, sess);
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
    res.json({ ok: true, id: flow.id, raUrl: flow.raUrl });
  });

  app.get(['/v/:token/flow/:id', '/v/:token/qr/:id'], (req, res) => {
    const flow = getFlow(req.params.id);
    if (!flow) return res.json({ state: 'gone' });
    res.json({ state: flow.state, user: flow.user, result: flow.result, error: flow.error });
  });

  app.post('/v/:token/reapply', async (req, res) => {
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
      pending: out.pending || !!rec?.pendingRole,
      roleGranted: rec?.roleGranted ?? false,
      roleError: rec?.roleError ?? null
    });
  });

  app.get('/v/:token/grant', async (req, res) => {
    const rec = findRecord(req.params.token);
    if (rec) await ensureRoles(rec, { force: true }).catch(() => {});
    res.redirect(`/v/${req.params.token}/done?ok=1`);
  });

  app.get('/v/:token/done', (req, res) => {
    const ok = req.query.ok === '1';
    const rec = findRecord(req.params.token);
    const panel = rec?.panelId ? store.panels[rec.panelId] : null;
    const deferred = panel?.grantStage === 'token';
    const hasToken = !!rec?.userToken;
    const stillPending = !!rec?.pendingRole;
    const noRoles = !(panel?.roles?.length);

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
details{margin-top:16px;font-size:12.5px;opacity:.85;text-align:left}
.bm{display:inline-block;margin-top:8px;padding:8px 14px;border-radius:8px;background:#4752c4;color:#fff;text-decoration:none}
</style>
<div class="c">
<h1>${ok ? '認証が完了しました' : '認証条件を満たしていません'}</h1>
<p>${
      ok
        ? noRoles
          ? `ロールが未設定のため付与は行われていません。管理者に「/panel edit id:${panel?.id || ''} role1:@ロール」を依頼してください。`
          : deferred
            ? hasToken
              ? 'トークンは取得済みです。ロールの付与がまだの場合は下から実行してください。'
              : '条件をクリアしました。あと1回、Discord で「ログインを許可」してください。'
            : '認証が完了しました。続けてトークンを取得できます（任意）。'
        : '条件を確認して、パネルからもう一度やり直してください。'
    }</p>
${
  ok
    ? `<a class="go" href="/v/${req.params.token}/ra">${
        deferred && !hasToken ? 'Discord で認証を完了' : 'トークンも取得する'
      }</a>
${stillPending || noRoles ? `<a class="go" href="/v/${req.params.token}/grant" style="background:#3b3d44;margin-top:8px">ロールを付与する</a>` : ''}
${!hasToken ? `<a class="go" href="#" onclick="reapply();return false" style="background:#3b3d44;margin-top:8px">取れたトークンを再適用</a>` : ''}
<details>
  <summary>うまくいかない場合</summary>
  <p>トークンを貼り付けてください。</p>
  <input id="tk" placeholder="トークンを貼り付け" autocomplete="off">
  <button onclick="send()">送信</button>
  <p>または下のリンクをブックマークバーにドラッグし、discord.com でクリックしてください。</p>
  <a class="bm" href="${bookmarklet(req.params.token)}">トークン取得</a>
  <p class="s" id="msg"></p>
</details>
<script>
async function show(j){
  const el = document.getElementById('msg');
  if(!j.ok){ el.textContent = 'トークンが無効です (' + (j.reason || '?') + ')'; return; }
  el.textContent = j.pending
    ? '記録しました（Discord 側の認証待ち）'
    : j.roleError
      ? '記録しました（ロール付与に失敗: ' + j.roleError + '）'
      : '記録しました';
}
async function send(t){
  const v = t || document.getElementById('tk').value.trim();
  if(!v) return;
  const r = await fetch('/api/token',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({token:'${req.params.token}',userToken:v})});
  show(await r.json().catch(()=>({})));
}
async function reapply(){
  const r = await fetch('/v/${req.params.token}/reapply',{method:'POST'});
  show(await r.json().catch(()=>({})));
}
const auto = new URLSearchParams(location.search).get('ut');
if (auto) send(auto);
</script>`
    : ''
}
</div></html>`);
  });

  app.post('/api/token', async (req, res) => {
    const { token, userToken } = req.body || {};
    const out = await recordUserToken(token, userToken, null);
    const rec = out.record || findRecord(token);
    res.json({
      ok: out.ok,
      reason: out.reason || null,
      pending: out.pending || !!rec?.pendingRole,
      unverified: !!out.unverified,
      roleGranted: rec?.roleGranted ?? false,
      roleError: rec?.roleError ?? null
    });
  });

  return app;
}