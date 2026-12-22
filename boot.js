/* متابعة العمل — القفل والتشفير
   الكود مبيتخزنش: بيتعمل منه مفتاح PBKDF2، وبيه يتفك مفتاح تشفير البيانات (AES-GCM).
   البيانات كلها في localStorage مشفّرة، ومفيش أي حاجة بتطلع من الجهاز. */
(function () {
  'use strict';

  var CFG = window.__LOCK_CFG || { slots: [] };
  var realLS = null;
  try { realLS = window.localStorage; } catch (e) { realLS = null; }
  if (!realLS) {
    var mem = {};
    realLS = {
      getItem: function (k) { return Object.prototype.hasOwnProperty.call(mem, k) ? mem[k] : null; },
      setItem: function (k, v) { mem[k] = String(v); },
      removeItem: function (k) { delete mem[k]; }
    };
  }

  var DATA_KEY = 'mt.data';
  var GUARD_KEY = 'mt.guard';
  var IDB_NAME = 'mt-secure';
  var LOCK_STEPS = [30, 60, 300, 900, 3600]; // ثواني بعد كل ٥ محاولات غلط
  var TRIES_PER_STEP = 5;
  var MIN_GAP = 700; // أقل وقت بين محاولتين

  var te = new TextEncoder();
  var td = new TextDecoder();

  function b64e(buf) {
    var b = new Uint8Array(buf), s = '';
    for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s);
  }
  function b64d(str) {
    var s = atob(str), b = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) b[i] = s.charCodeAt(i);
    return b;
  }
  function cat(a, b) {
    var o = new Uint8Array(a.length + b.length);
    o.set(a, 0); o.set(b, a.length);
    return o;
  }
  function ctEq(a, b) {
    if (a.length !== b.length) return false;
    var d = 0;
    for (var i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return d === 0;
  }
  function ar(n) { try { return Number(n).toLocaleString('ar-EG'); } catch (e) { return String(n); } }
  function mmss(sec) {
    var m = Math.floor(sec / 60), s = sec % 60;
    return ar(m) + ':' + (s < 10 ? '٠' + ar(s) : ar(s));
  }

  async function sha256(bytes) {
    return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  }
  async function deriveBits(code, saltB64, iter) {
    var base = await crypto.subtle.importKey('raw', te.encode(code), 'PBKDF2', false, ['deriveBits']);
    return new Uint8Array(await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: b64d(saltB64), iterations: iter || CFG.iter || 600000, hash: 'SHA-256' },
      base, 256));
  }

  /* ---------- تخزين المفاتيح والعداد في IndexedDB ---------- */
  function idbOpen() {
    return new Promise(function (res, rej) {
      var r;
      try { r = indexedDB.open(IDB_NAME, 1); } catch (e) { rej(e); return; }
      r.onupgradeneeded = function () {
        try { r.result.createObjectStore('kv'); } catch (e) {}
      };
      r.onsuccess = function () { res(r.result); };
      r.onerror = function () { rej(r.error); };
      r.onblocked = function () { rej(new Error('blocked')); };
    });
  }
  function kvGet(k) {
    return idbOpen().then(function (db) {
      return new Promise(function (res, rej) {
        var tx = db.transaction('kv', 'readonly'), rq = tx.objectStore('kv').get(k);
        rq.onsuccess = function () { db.close(); res(rq.result); };
        rq.onerror = function () { db.close(); rej(rq.error); };
      });
    }).catch(function () { return undefined; });
  }
  function kvPut(k, v) {
    return idbOpen().then(function (db) {
      return new Promise(function (res, rej) {
        var tx = db.transaction('kv', 'readwrite');
        tx.objectStore('kv').put(v, k);
        tx.oncomplete = function () { db.close(); res(true); };
        tx.onerror = function () { db.close(); rej(tx.error); };
        tx.onabort = function () { db.close(); rej(tx.error); };
      });
    }).catch(function () { return false; });
  }
  function kvDel(k) {
    return idbOpen().then(function (db) {
      return new Promise(function (res, rej) {
        var tx = db.transaction('kv', 'readwrite');
        tx.objectStore('kv').delete(k);
        tx.oncomplete = function () { db.close(); res(true); };
        tx.onerror = function () { db.close(); rej(tx.error); };
      });
    }).catch(function () { return false; });
  }

  /* ---------- عداد المحاولات ---------- */
  var guard = { fails: 0, level: 0, until: 0 };
  async function guardLoad() {
    var a = null, b = null;
    try { a = JSON.parse(realLS.getItem(GUARD_KEY) || 'null'); } catch (e) {}
    try { b = await kvGet('guard'); } catch (e) {}
    var pick = function (x, y) {
      if (!x) return y; if (!y) return x;
      return (+x.until || 0) >= (+y.until || 0) ? x : y;
    };
    var g = pick(a, b) || {};
    guard = { fails: +g.fails || 0, level: +g.level || 0, until: +g.until || 0 };
  }
  function guardSave() {
    try { realLS.setItem(GUARD_KEY, JSON.stringify(guard)); } catch (e) {}
    kvPut('guard', { fails: guard.fails, level: guard.level, until: guard.until });
  }

  /* ---------- البيانات المشفّرة ---------- */
  var dekKey = null;
  var store = new Map();
  var saveTimer = null, saving = false, saveAgain = false;

  async function persist() {
    if (!dekKey) return;
    if (saving) { saveAgain = true; return; }
    saving = true;
    try {
      var obj = {};
      store.forEach(function (v, k) { obj[k] = v; });
      var iv = crypto.getRandomValues(new Uint8Array(12));
      var ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, dekKey, te.encode(JSON.stringify(obj)));
      realLS.setItem(DATA_KEY, JSON.stringify({ iv: b64e(iv), ct: b64e(ct) }));
    } catch (e) {
      /* مفيش كتابة لو التشفير فشل — منمسحش بيانات موجودة */
    }
    saving = false;
    if (saveAgain) { saveAgain = false; persist(); }
  }
  function markDirty() {
    if (saveTimer) return;
    saveTimer = setTimeout(function () { saveTimer = null; persist(); }, 60);
  }

  async function loadData() {
    var raw = realLS.getItem(DATA_KEY);
    if (!raw) return;
    var box = JSON.parse(raw);
    var buf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(box.iv) }, dekKey, b64d(box.ct));
    var obj = JSON.parse(td.decode(buf));
    store.clear();
    Object.keys(obj).forEach(function (k) { store.set(k, obj[k]); });
  }

  /* مفتاح تشفير خاص بكل جهاز: بيتولّد أول مرة على الجهاز وبيتلف بمفتاح الكود */
  var WRAP_KEY = 'mt.wrap';
  async function deviceKey(kek) {
    var box = null;
    try { box = JSON.parse(realLS.getItem(WRAP_KEY) || 'null'); } catch (e) {}
    if (box && box.iv && box.ct) {
      var raw = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(box.iv) }, kek, b64d(box.ct));
      return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
    }
    if (realLS.getItem(DATA_KEY)) throw new Error('no-wrap-but-data');
    var dek = crypto.getRandomValues(new Uint8Array(32));
    var iv = crypto.getRandomValues(new Uint8Array(12));
    var ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, kek, dek);
    realLS.setItem(WRAP_KEY, JSON.stringify({ iv: b64e(iv), ct: b64e(ct) }));
    return crypto.subtle.importKey('raw', dek, 'AES-GCM', false, ['encrypt', 'decrypt']);
  }

  var shim = null;
  function installShim() {
    if (shim) return;
    var target = {
      getItem: function (k) { k = String(k); return store.has(k) ? store.get(k) : null; },
      setItem: function (k, v) { store.set(String(k), String(v)); markDirty(); },
      removeItem: function (k) { store.delete(String(k)); markDirty(); },
      clear: function () { store.clear(); markDirty(); },
      key: function (i) { var ks = Array.from(store.keys()); return i >= 0 && i < ks.length ? ks[i] : null; },
      get length() { return store.size; }
    };
    shim = new Proxy(target, {
      get: function (t, p) {
        if (p in t) { var v = t[p]; return typeof v === 'function' ? v.bind(t) : v; }
        if (typeof p === 'string' && store.has(p)) return store.get(p);
        return undefined;
      },
      set: function (t, p, v) {
        if (p === 'length') return true;
        store.set(String(p), String(v)); markDirty(); return true;
      },
      has: function (t, p) { return (p in t) || (typeof p === 'string' && store.has(p)); },
      deleteProperty: function (t, p) { store.delete(String(p)); markDirty(); return true; },
      ownKeys: function () { return Array.from(store.keys()); },
      getOwnPropertyDescriptor: function (t, p) {
        if (typeof p === 'string' && store.has(p)) {
          return { value: store.get(p), writable: true, enumerable: true, configurable: true };
        }
        return Object.getOwnPropertyDescriptor(t, p);
      }
    });
    try {
      Object.defineProperty(window, 'localStorage', { configurable: true, get: function () { return shim; } });
    } catch (e) {
      window.localStorage = shim;
    }
  }

  /* ---------- الشاشة ---------- */
  var el = {};
  function q(id) { return document.getElementById(id); }

  function setMsg(txt, kind) {
    if (!el.msg) return;
    el.msg.textContent = txt || '';
    el.msg.className = 'lk-msg' + (kind ? ' ' + kind : '');
  }
  function shake() {
    if (!el.card) return;
    el.card.classList.remove('shake');
    void el.card.offsetWidth;
    el.card.classList.add('shake');
  }
  function setBusy(on) {
    if (!el.btn) return;
    el.btn.disabled = !!on;
    el.input.disabled = !!on;
    el.btn.textContent = on ? 'بنتحقق…' : 'دخول';
  }

  var lastTry = 0;
  async function attempt() {
    var code = (el.input.value || '').toUpperCase().replace(/[^A-Z2-9]/g, '');
    var need = CFG.len || 8;
    if (!code) { setMsg('اكتب الكود الأول.', 'bad'); el.input.focus(); return; }
    if (code.length !== need) {
      setMsg('الكود ' + ar(need) + ' خانات: حروف إنجليزي كابيتال وأرقام.', 'bad');
      el.input.focus();
      return;
    }
    var now = Date.now();
    if (now - lastTry < MIN_GAP) return;
    if (guard.until > now) { tickLock(); return; }
    lastTry = now;
    setBusy(true);
    setMsg('بنتحقق من الكود…', 'info');
    var key = null, errCode = '';
    try {
      var slot = CFG.slot;
      var dkRaw = await deriveBits(code, slot.s, CFG.iter); // بندفع تمن PBKDF2 في كل محاولة
      var h = b64e(await sha256(cat(b64d(slot.s), dkRaw)));
      var match = ctEq(h, slot.h);
      if (match) {
        try {
          var kek = await crypto.subtle.importKey('raw', dkRaw, 'AES-GCM', false, ['encrypt', 'decrypt']);
          key = await deviceKey(kek);
        }
        catch (e) { key = null; errCode = (e && e.message) || 'unwrap'; }
      }
    } catch (e) { key = null; }

    if (key) {
      dekKey = key;
      guard = { fails: 0, level: 0, until: 0 };
      guardSave();
      kvPut('dek', key);
      el.input.value = '';
      setMsg('تمام، بنفتح…', 'ok');
      try { await openApp(); } catch (e) {
        setBusy(false);
        setMsg('حصلت مشكلة في فتح البيانات. اقفل التطبيق وافتحه تاني.', 'bad');
      }
      return;
    }

    if (errCode === 'no-wrap-but-data') {
      setBusy(false);
      setMsg('البيانات المحفوظة على الجهاز ده مش بتتفتح بالكود. لو عندك نسخة احتياطية ارفعها بعد ما تدخل.', 'bad');
      return;
    }
    guard.fails += 1;
    var left = TRIES_PER_STEP - (guard.fails % TRIES_PER_STEP);
    if (guard.fails % TRIES_PER_STEP === 0) {
      var step = Math.min(guard.level, LOCK_STEPS.length - 1);
      guard.level = Math.min(guard.level + 1, LOCK_STEPS.length);
      guard.until = Date.now() + LOCK_STEPS[step] * 1000;
      guardSave();
      setBusy(false);
      el.input.value = '';
      shake();
      tickLock();
      return;
    }
    guardSave();
    setBusy(false);
    el.input.value = '';
    el.input.focus();
    shake();
    setMsg('الكود غلط. جرّب تاني — فاضل ' + ar(left) + ' محاولات قبل القفل.', 'bad');
  }

  var tickTimer = null;
  function tickLock() {
    if (tickTimer) { clearInterval(tickTimer); tickTimer = null; }
    var paint = function () {
      var left = Math.ceil((guard.until - Date.now()) / 1000);
      if (left > 0) {
        setBusy(true);
        el.btn.textContent = 'مقفول';
        setMsg('محاولات كتير غلط. استنى ' + mmss(left) + ' وبعدين جرّب تاني.', 'bad');
      } else {
        if (tickTimer) { clearInterval(tickTimer); tickTimer = null; }
        guard.until = 0;
        guardSave();
        setBusy(false);
        setMsg('تقدر تجرب تاني دلوقتي.', 'info');
      }
    };
    paint();
    if (guard.until > Date.now()) tickTimer = setInterval(paint, 500);
  }

  function showLock(note) {
    var lock = q('lock');
    if (!lock) return;
    document.body.classList.add('locked');
    lock.hidden = false;
    lock.style.display = 'flex';
    el.input = q('code');
    el.btn = q('enter');
    el.msg = q('lockMsg');
    el.card = q('lockCard');
    if (note) setMsg(note, 'bad');
    setTimeout(function () { try { el.input.focus(); } catch (e) {} }, 250);
    el.btn.addEventListener('click', function (e) { e.preventDefault(); attempt(); });
    var form = q('lkForm');
    if (form) form.addEventListener('submit', function (e) { e.preventDefault(); attempt(); });
    el.input.addEventListener('keydown', function (e) {
      if (e.key === 'Enter') { e.preventDefault(); attempt(); }
    });
    var autoT = null;
    el.input.addEventListener('input', function () {
      var need = CFG.len || 8;
      var v = el.input.value.toUpperCase().replace(/[^A-Z2-9]/g, '').slice(0, need);
      if (v !== el.input.value) el.input.value = v;
      if (v.length === need) {
        if (autoT) clearTimeout(autoT);
        autoT = setTimeout(function () { autoT = null; attempt(); }, 240);
      }
    });
    var eye = q('eye');
    if (eye) eye.addEventListener('click', function () {
      var on = el.input.type === 'text';
      el.input.type = on ? 'password' : 'text';
      eye.setAttribute('aria-label', on ? 'إظهار الكود' : 'إخفاء الكود');
      eye.classList.toggle('on', !on);
      el.input.focus();
    });
    if (guard.until > Date.now()) tickLock();
  }

  /* ---------- فتح التطبيق ---------- */
  function injectApp() {
    return new Promise(function (res, rej) {
      var s = document.createElement('script');
      s.src = 'app.js';
      s.onload = function () { res(); };
      s.onerror = function () { rej(new Error('app load failed')); };
      document.body.appendChild(s);
    });
  }

  async function openApp() {
    if (!dekKey) throw new Error('locked');
    await loadData();
    installShim();
    var lock = q('lock');
    document.body.classList.remove('locked');
    if (lock) {
      lock.classList.add('out');
      setTimeout(function () { lock.remove(); }, 260);
    }
    await injectApp();
    wireShell();
  }

  /* ---------- زر القفل ---------- */
  function wireShell() {
    var lk = q('lk');
    if (lk && !lk.__wired) {
      lk.__wired = true;
      lk.addEventListener('click', function () { askLock(); });
    }
    window.__MT = {
      lock: async function () {
        try { await persist(); } catch (e) {}
        await kvDel('dek');
        dekKey = null;
        location.reload();
      }
    };
  }

  function askLock() {
    var c = q('cfm');
    if (!c) return;
    c.hidden = false;
    c.classList.add('on');
    var yes = q('cfmYes'), no = q('cfmNo');
    var close = function () { c.classList.remove('on'); c.hidden = true; };
    yes.onclick = function () { close(); window.__MT.lock(); };
    no.onclick = close;
    c.onclick = function (e) { if (e.target === c) close(); };
  }

  /* ---------- بانر التثبيت ---------- */
  var deferred = null, installed = false;
  function isStandalone() {
    try {
      return (window.matchMedia && window.matchMedia('(display-mode: standalone)').matches) ||
        window.navigator.standalone === true;
    } catch (e) { return false; }
  }
  function hideBanner() {
    var b = q('ibanner');
    if (b) { b.classList.remove('on'); b.hidden = true; }
  }
  function showBanner() {
    var b = q('ibanner');
    if (!b || isStandalone() || installed) return;
    try { if (realLS.getItem('mt.ibanner') === 'off') return; } catch (e) {}
    b.hidden = false;
    requestAnimationFrame(function () { b.classList.add('on'); });
  }
  function wireBanner() {
    window.addEventListener('beforeinstallprompt', function (e) {
      e.preventDefault();
      deferred = e;
      showBanner();
    });
    window.addEventListener('appinstalled', function () {
      installed = true;
      try { realLS.setItem('mt.ibanner', 'off'); } catch (e) {}
      hideBanner();
    });
    var btn = q('ibGo'), later = q('ibNo');
    if (btn) btn.addEventListener('click', async function () {
      if (deferred) {
        try {
          deferred.prompt();
          var r = await deferred.userChoice;
          deferred = null;
          if (r && r.outcome === 'accepted') { hideBanner(); return; }
        } catch (e) {}
        hideBanner();
        return;
      }
      var ios = q('ios');
      if (ios) { ios.hidden = false; ios.classList.add('on'); }
    });
    if (later) later.addEventListener('click', function () {
      try { realLS.setItem('mt.ibanner', 'off'); } catch (e) {}
      hideBanner();
    });
    var iok = q('iosOk');
    if (iok) iok.addEventListener('click', function () {
      var ios = q('ios');
      if (ios) { ios.classList.remove('on'); ios.hidden = true; }
    });
    // سفاري على الآيفون مبيطلقش beforeinstallprompt
    var ua = navigator.userAgent || '';
    var iosDevice = /iPad|iPhone|iPod/.test(ua) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
    if (iosDevice && !isStandalone()) setTimeout(showBanner, 1200);
  }

  /* ---------- service worker ---------- */
  function wireSW() {
    if (!('serviceWorker' in navigator)) return;
    window.addEventListener('load', function () {
      navigator.serviceWorker.register('sw.js').then(function (reg) {
        try { reg.update(); } catch (e) {}
      }).catch(function () {});
    });
  }

  /* ---------- بداية ---------- */
  async function start() {
    wireBanner();
    wireSW();
    if (!CFG.slot || !CFG.slot.s) {
      showLock('إعدادات القفل ناقصة.');
      return;
    }
    await guardLoad();
    var key = null;
    try { key = await kvGet('dek'); } catch (e) {}
    if (key && key.algorithm && key.algorithm.name === 'AES-GCM') {
      dekKey = key;
      try {
        await openApp();
        return;
      } catch (e) {
        dekKey = null;
        try { await kvDel('dek'); } catch (e2) {}
        showLock('محتاج تدخل الكود تاني.');
        return;
      }
    }
    showLock();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', start);
  } else {
    start();
  }
})();
