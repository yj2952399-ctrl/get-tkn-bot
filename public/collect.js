/**
 * 変更点:
 *  - 音声指紋が常に空になっていたバグを修正（startRendering は非同期なので Promise 化）
 *  - 送信を「fetch → sendBeacon → バックオフ再送」に変更（低速・不安定回線向け）
 *  - 端末情報が取れない環境でも fp 自体は必ず送る（空文字で送って session を埋める）
 */
(() => {
  const token = location.pathname.split('/')[2];
  if (!token) return;

  const mark = (state) => {
    document.documentElement.dataset.fp = state;
  };

  const canvasHash = () => {
    try {
      const c = document.createElement('canvas');
      const x = c.getContext('2d');
      x.textBaseline = 'top';
      x.font = '14px Arial';
      x.fillStyle = '#f60';
      x.fillRect(0, 0, 100, 20);
      x.fillStyle = '#069';
      x.fillText('fingerprint,1', 2, 2);
      return c.toDataURL();
    } catch {
      return '';
    }
  };

  const webglInfo = () => {
    try {
      const c = document.createElement('canvas');
      const g = c.getContext('webgl') || c.getContext('experimental-webgl');
      if (!g) return '';
      const d = g.getExtension('WEBGL_debug_renderer_info');
      const vendor = d ? g.getParameter(d.UNMASKED_VENDOR_WEBGL) : g.getParameter(g.VENDOR);
      const renderer = d ? g.getParameter(d.UNMASKED_RENDERER_WEBGL) : g.getParameter(g.RENDERER);
      return `${vendor}|${renderer}|${g.getParameter(g.MAX_TEXTURE_SIZE)}`;
    } catch {
      return '';
    }
  };

  // 非同期。必ず resolve する（旧端末で OfflineAudioContext が無くても空文字で返す）
  const audioHash = () =>
    new Promise((resolve) => {
      let done = false;
      const fin = (v) => {
        if (done) return;
        done = true;
        resolve(v);
      };
      try {
        const Ctx = window.OfflineAudioContext || window.webkitOfflineAudioContext;
        if (!Ctx) return fin('');
        const ctx = new Ctx(1, 44100, 44100);
        const osc = ctx.createOscillator();
        osc.type = 'triangle';
        osc.frequency.value = 10000;
        const comp = ctx.createDynamicsCompressor();
        osc.connect(comp);
        comp.connect(ctx.destination);
        osc.start(0);
        ctx.oncomplete = (e) => {
          try {
            const buf = e.renderedBuffer.getChannelData(0).slice(4500, 4600);
            fin(Array.from(buf).reduce((a, b) => a + Math.abs(b), 0).toFixed(6));
          } catch {
            fin('');
          }
        };
        ctx.startRendering();
        // 旧端末で oncomplete が来ないことがあるので保険
        setTimeout(() => fin(''), 1500);
      } catch {
        fin('');
      }
    });

  const conn = navigator.connection || navigator.mozConnection || navigator.webkitConnection || null;

  const buildFp = async () => ({
    canvas: canvasHash().slice(-80),
    webgl: webglInfo(),
    audio: await audioHash(),
    screen: `${screen.width}x${screen.height}x${screen.colorDepth}`,
    avail: `${screen.availWidth}x${screen.availHeight}`,
    dpr: devicePixelRatio,
    tz: Intl.DateTimeFormat().resolvedOptions().timeZone,
    offset: new Date().getTimezoneOffset(),
    lang: navigator.language,
    langs: (navigator.languages || []).join(','),
    cores: navigator.hardwareConcurrency || 0,
    mem: navigator.deviceMemory || 0,
    touch: navigator.maxTouchPoints || 0,
    platform: navigator.platform || '',
    plugins: navigator.plugins.length,
    dnt: navigator.doNotTrack || '',
    cookie: navigator.cookieEnabled,
    referrer: document.referrer,
    conn: conn ? `${conn.effectiveType || ''}/${conn.downlink ?? ''}/${conn.rtt ?? ''}` : '',
    saveData: conn?.saveData ?? null
  });

  let fp = null;
  let settled = false;
  let tries = 0;

  const body = () => JSON.stringify({ token, fp: fp || {} });

  /** Beacon は成否を返さないが、離脱直前・低速回線で fetch より通る */
  const beacon = () => {
    try {
      const b = new Blob([body()], { type: 'application/json' });
      return !!navigator.sendBeacon?.('/api/fp', b);
    } catch {
      return false;
    }
  };

  const send = () => {
    if (settled) return;
    tries++;
    fetch('/api/fp', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: body(),
      keepalive: true,
      cache: 'no-store'
    })
      .then((r) => {
        if (!r.ok) throw new Error(String(r.status));
        settled = true;
        mark('ok');
      })
      .catch(() => {
        beacon();
        // 最大 6 回 / 合計 ~8 秒で諦める（それ以上粘っても体感が悪いだけ）
        if (tries >= 6) {
          mark('ng');
          return;
        }
        setTimeout(send, Math.min(300 * 2 ** tries, 2000));
      });
  };

  // 指紋の生成が失敗しても、必ず送信だけは行う
  const start = async () => {
    try {
      fp = await buildFp();
    } catch {
      fp = {};
    }
    send();
  };

  start();

  // 画面遷移・タブ移動の直前にまだ送れていなければ最後の一撃
  const flush = () => {
    if (settled) return;
    beacon();
  };

  addEventListener('pagehide', flush);
  addEventListener('beforeunload', flush);
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) flush();
    else if (!settled) send();
  });
})();
