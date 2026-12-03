'use strict';
(() => {
  // ---- Settings ----
  const STORE_KEY = 'cardvault.v1';
  const ITER = 600000;              // PBKDF2-SHA256 iterations
  const IDLE_LOCK_MS = 2 * 60 * 1000;
  const HIDDEN_LOCK_MS = 30 * 1000;
  const CLIP_CLEAR_MS = 30 * 1000;
  const MIN_PASS = 10;

  const te = new TextEncoder();
  const td = new TextDecoder();
  const $app = document.getElementById('app');
  const $toast = document.getElementById('toast');

  // key = AES-GCM data key (DEK); dekRaw = its bytes, kept only while unlocked so it can be re-wrapped
  const state = { key: null, dekRaw: null, cards: [], editFrom: 'list', view: 'list', current: null, pending: null };
  let idleTimer = null, hiddenAt = 0, clipTimer = null, toastTimer = null, failures = 0, installPrompt = null;

  // ---- Encoding helpers ----
  function toB64(buf) {
    const a = new Uint8Array(buf); let s = '';
    for (let i = 0; i < a.length; i++) s += String.fromCharCode(a[i]);
    return btoa(s);
  }
  function fromB64(s) {
    const bin = atob(s); const a = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i);
    return a;
  }

  // ---- Crypto ----
  // Layout: a random 256-bit data key (DEK) encrypts the cards. The DEK is stored twice, wrapped by
  //  (a) a key derived from the passphrase (PBKDF2-SHA256), and optionally
  //  (b) a key from a fingerprint-protected passkey (WebAuthn PRF extension).
  const rnd = n => crypto.getRandomValues(new Uint8Array(n));
  const aesKey = (raw, usages = ['encrypt', 'decrypt']) => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, usages);
  async function passKek(pass, salt, iter) {
    const base = await crypto.subtle.importKey('raw', te.encode(pass), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function seal(key, bytes) {
    const iv = rnd(12);
    return { iv: toB64(iv), ct: toB64(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes)) };
  }
  async function unseal(key, box) {
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(box.iv) }, key, fromB64(box.ct)));
  }
  function loadBlob() {
    try { const raw = localStorage.getItem(STORE_KEY); return raw ? JSON.parse(raw) : null; } catch { return null; }
  }
  function saveBlob(b) { localStorage.setItem(STORE_KEY, JSON.stringify(b)); }
  function validBlob(b) {
    return !!b && b.v === 2 && b.pass && typeof b.pass.salt === 'string' && Number.isInteger(b.pass.iter) &&
      b.pass.iter >= 100000 && typeof b.pass.iv === 'string' && typeof b.data?.ct === 'string';
  }
  async function makePassWrap(pass, dekRaw) {
    const salt = rnd(16);
    return { salt: toB64(salt), iter: ITER, ...(await seal(await passKek(pass, salt, ITER), dekRaw)) };
  }
  async function createVault(pass) {
    const dekRaw = rnd(32);
    const blob = { v: 2, app: 'card-vault', cipher: 'AES-256-GCM', kdf: 'PBKDF2-SHA256',
      pass: await makePassWrap(pass, dekRaw), bio: null, data: null };
    state.dekRaw = dekRaw; state.key = await aesKey(dekRaw); state.cards = [];
    blob.data = await seal(state.key, te.encode(JSON.stringify({ cards: [] })));
    saveBlob(blob);
  }
  async function persist() {
    const blob = loadBlob();
    blob.data = await seal(state.key, te.encode(JSON.stringify({ cards: state.cards })));
    saveBlob(blob);
  }
  async function openWithDek(blob, dekRaw) {
    const key = await aesKey(dekRaw);
    const data = JSON.parse(td.decode(await unseal(key, blob.data)));
    return { key, dekRaw, cards: Array.isArray(data.cards) ? data.cards : [] };
  }
  async function openWithPass(blob, pass) {
    const kek = await passKek(pass, fromB64(blob.pass.salt), blob.pass.iter);
    let dekRaw;
    try { dekRaw = await unseal(kek, blob.pass); } catch { throw new Error('Wrong passphrase'); }
    return openWithDek(blob, dekRaw);
  }
  function applyUnlock(r) { Object.assign(state, { key: r.key, dekRaw: r.dekRaw, cards: r.cards }); failures = 0; }

  // ---- Fingerprint (passkey + WebAuthn PRF) ----
  const bioAvailable = async () =>
    !!window.PublicKeyCredential && !!PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable &&
    await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable().catch(() => false);
  async function prfKey(credId, prfSalt) {
    const cred = await navigator.credentials.get({ publicKey: {
      challenge: rnd(32), allowCredentials: [{ type: 'public-key', id: credId }],
      userVerification: 'required', timeout: 60000,
      extensions: { prf: { eval: { first: prfSalt } } } } });
    const out = cred.getClientExtensionResults()?.prf?.results?.first;
    if (!out) throw new Error('This phone/browser does not support fingerprint encryption (WebAuthn PRF).');
    return aesKey(new Uint8Array(out));
  }
  async function enableBio() {
    const created = await navigator.credentials.create({ publicKey: {
      rp: { name: 'Card Vault' }, challenge: rnd(32),
      user: { id: rnd(16), name: 'card-vault', displayName: 'Card Vault' },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'preferred' },
      timeout: 60000, extensions: { prf: {} } } });
    if (created.getClientExtensionResults()?.prf?.enabled === false)
      throw new Error('This phone/browser does not support fingerprint encryption (WebAuthn PRF).');
    const credId = new Uint8Array(created.rawId), prfSalt = rnd(32);
    const kek = await prfKey(credId, prfSalt);       // second prompt: fetch the PRF secret
    const blob = loadBlob();
    blob.bio = { credId: toB64(credId), prfSalt: toB64(prfSalt), ...(await seal(kek, state.dekRaw)) };
    saveBlob(blob);
  }
  async function openWithBio(blob) {
    const kek = await prfKey(fromB64(blob.bio.credId), fromB64(blob.bio.prfSalt));
    let dekRaw;
    try { dekRaw = await unseal(kek, blob.bio); } catch { throw new Error('Fingerprint key did not match — use passphrase'); }
    return openWithDek(blob, dekRaw);
  }

  // ---- Card helpers ----
  const digits = s => String(s || '').replace(/\D/g, '');
  function network(d) {
    const p4 = +d.slice(0, 4);
    if (/^4/.test(d)) return 'Visa';
    if (/^5[1-5]/.test(d) || (p4 >= 2221 && p4 <= 2720)) return 'Mastercard';
    if (/^3[47]/.test(d)) return 'Amex';
    if (/^(60|65|81|82|508|353|356)/.test(d)) return 'RuPay';
    if (/^(36|38|30[0-5])/.test(d)) return 'Diners';
    return 'Card';
  }
  function fmtNum(d) {
    if (/^3[47]/.test(d)) return [d.slice(0, 4), d.slice(4, 10), d.slice(10)].filter(Boolean).join(' ');
    return d.replace(/(.{4})/g, '$1 ').trim();
  }
  function maskNum(d) {
    return fmtNum(d).replace(/\d(?=.*\d{4}$)/g, '•');
  }
  function luhn(d) {
    let s = 0, alt = false;
    for (let i = d.length - 1; i >= 0; i--) {
      let n = +d[i]; if (alt) { n *= 2; if (n > 9) n -= 9; } s += n; alt = !alt;
    }
    return s % 10 === 0;
  }
  function isExpired(exp) {
    const m = /^(\d{2})\/(\d{2})$/.exec(exp || ''); if (!m) return false;
    const end = new Date(2000 + +m[2], +m[1], 1); // first day of month after expiry
    return Date.now() >= end.getTime();
  }
  const uid = () => (crypto.randomUUID ? crypto.randomUUID() : toB64(crypto.getRandomValues(new Uint8Array(12))));

  // ---- DOM helper ----
  function h(tag, props, ...kids) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (v == null || v === false) continue;
      if (k === 'class') e.className = v;
      else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
      else if (k === 'value') e.value = v;
      else e.setAttribute(k, v === true ? '' : v);
    }
    for (const c of kids.flat()) {
      if (c == null || c === false) continue;
      e.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return e;
  }
  function bar(title, left, right) {
    return h('header', { class: 'bar' }, h('div', { class: 'bar-side' }, left), h('h1', {}, title), h('div', { class: 'bar-side right' }, right));
  }
  function backBtn(to) { return h('button', { class: 'ghost', onclick: () => goBack(to) }, '‹ Back'); }
  function field(label, input) { return h('label', { class: 'field' }, h('span', {}, label), input); }
  function toast(msg) {
    $toast.textContent = msg; $toast.classList.add('show');
    clearTimeout(toastTimer); toastTimer = setTimeout(() => $toast.classList.remove('show'), 2600);
  }

  // ---- Clipboard ----
  async function copy(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      toast(`${label} copied · clipboard clears in 30s`);
      clearTimeout(clipTimer);
      clipTimer = setTimeout(() => navigator.clipboard.writeText('').catch(() => {}), CLIP_CLEAR_MS);
    } catch {
      toast('Copy failed — tap "Show" and long-press to select');
    }
  }

  // ---- Navigation & locking ----
  // Phone back button: deeper screens and the focused card push a history entry; back pops one level.
  let focus = null, pushedFocus = false, editDirty = false;
  function go(view, current) {
    if (state.key && view !== 'list' && view !== state.view) {
      if (view === 'edit') state.editFrom = state.view;
      killFocus();
      if (pushedFocus) { pushedFocus = false; history.replaceState({ cv: view }, ''); }  // focus -> edit: reuse its entry
      else history.pushState({ cv: view }, '');
    }
    if (view === 'edit') editDirty = false;
    state.view = view; if (current !== undefined) state.current = current; render();
  }
  function goBack(to) { if (history.state?.cv) history.back(); else go(to); }
  const editReturn = () => (state.editFrom === 'detail' && state.cards.some(x => x.id === state.current)) ? 'detail' : 'list';
  window.addEventListener('popstate', () => {
    if (!state.key) return;
    if (focus) { pushedFocus = false; closeFocus(true); return; }
    if (state.view === 'edit') {
      if (editDirty && !confirm('Discard your changes?')) { history.pushState({ cv: 'edit' }, ''); return; }
      editDirty = false; state.view = editReturn(); render(); return;
    }
    if (state.view !== 'list') { state.view = 'list'; render(); }
  });
  function lock(msg) {
    if (state.dekRaw) state.dekRaw.fill(0);
    if (state.reloadOnLock) { state.key = null; state.dekRaw = null; state.cards = []; location.reload(); return; }
    killFocus(); pushedFocus = false; editDirty = false;
    state.key = null; state.dekRaw = null; state.cards = []; state.current = null; state.view = 'list'; state.walletY = 0;
    clearTimeout(idleTimer); render(); if (msg) toast(msg);
  }
  function bumpIdle() {
    clearTimeout(idleTimer);
    if (state.key) idleTimer = setTimeout(() => lock('Locked after inactivity'), IDLE_LOCK_MS);
  }
  document.addEventListener('pointerdown', bumpIdle, true);
  document.addEventListener('keydown', bumpIdle, true);
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) { hiddenAt = Date.now(); if (state.key && state.view !== 'edit') { killFocus(); render(); } /* re-mask revealed values */ }
    else if (state.key && Date.now() - hiddenAt > HIDDEN_LOCK_MS) lock('Locked while in background');
  });

  function render() {
    const blob = loadBlob();
    let node;
    if (state.view === 'restore' && state.pending) node = viewRestore();
    else if (!blob) node = viewSetup();
    else if (!state.key) node = viewLock();
    else node = ({ list: viewList, detail: viewDetail, edit: viewEdit, settings: viewSettings })[state.view]?.() || viewList();
    $app.replaceChildren(node);
    window.scrollTo(0, 0);
    bumpIdle();
  }

  // ---- Views ----
  function viewSetup() {
    const p1 = h('input', { type: 'password', autocomplete: 'new-password', placeholder: `At least ${MIN_PASS} characters` });
    const p2 = h('input', { type: 'password', autocomplete: 'new-password', placeholder: 'Repeat passphrase' });
    const err = h('p', { class: 'err' });
    const btn = h('button', { class: 'primary', type: 'submit' }, 'Create vault');
    const form = h('form', { class: 'stack', onsubmit: async e => {
      e.preventDefault(); err.textContent = '';
      if (p1.value.length < MIN_PASS) { err.textContent = `Use at least ${MIN_PASS} characters.`; return; }
      if (p1.value !== p2.value) { err.textContent = 'Passphrases do not match.'; return; }
      btn.disabled = true; btn.textContent = 'Creating…';
      try {
        await createVault(p1.value); navigator.storage?.persist?.();
        go('settings'); toast('Vault created — turn on fingerprint unlock below');
      } catch (x) { err.textContent = 'Could not create vault: ' + x.message; btn.disabled = false; btn.textContent = 'Create vault'; }
    } }, field('Master passphrase', p1), field('Repeat', p2), err, btn);
    return h('section', { class: 'screen' }, bar('Card Vault'),
      h('div', { class: 'pad stack' },
        h('p', { class: 'muted' }, 'Cards are encrypted on this phone with your passphrase (AES-256-GCM). Nothing is sent anywhere.'),
        h('p', { class: 'warn' }, 'There is no recovery. If you forget the passphrase, the data cannot be opened.'),
        form, restoreButton()));
  }

  let autoBioTried = false;
  function viewLock() {
    const blob = loadBlob();
    const p = h('input', { type: 'password', autocomplete: 'current-password', placeholder: 'Master passphrase' });
    const err = h('p', { class: 'err' });
    const btn = h('button', { class: blob.bio ? '' : 'primary', type: 'submit' }, 'Unlock with passphrase');
    const bioUnlock = async () => {
      err.textContent = '';
      try { applyUnlock(await openWithBio(loadBlob())); go('list'); }
      catch (x) { if (x.name !== 'NotAllowedError') err.textContent = x.message; }
    };
    const bioBtn = blob.bio ? h('button', { class: 'primary', type: 'button', onclick: bioUnlock }, '☝ Unlock with fingerprint') : null;
    const form = h('form', { class: 'stack', onsubmit: async e => {
      e.preventDefault(); err.textContent = ''; btn.disabled = true; btn.textContent = 'Unlocking…';
      try {
        applyUnlock(await openWithPass(loadBlob(), p.value)); go('list');
      } catch (x) {
        failures++;
        const wait = Math.min(30, failures * 2);
        err.textContent = `${x.message}. Try again in ${wait}s.`;
        p.value = '';
        setTimeout(() => { btn.disabled = false; btn.textContent = 'Unlock with passphrase'; }, wait * 1000);
      }
    } }, field('Passphrase', p), btn);
    if (bioBtn && !autoBioTried && !document.hidden) { autoBioTried = true; setTimeout(bioUnlock, 300); }
    else if (!bioBtn) setTimeout(() => p.focus(), 50);
    return h('section', { class: 'screen' }, bar('Card Vault'),
      h('div', { class: 'pad stack' }, h('div', { class: 'lock-icon' }, '🔒'), bioBtn, err,
        bioBtn ? h('p', { class: 'muted center' }, 'or') : null, form, restoreButton()));
  }

  const THEMES = [['auto', 'Auto'], ['onyx', 'Onyx'], ['midnight', 'Midnight'], ['ocean', 'Ocean'], ['emerald', 'Emerald'],
    ['sunset', 'Sunset'], ['royal', 'Royal'], ['rose', 'Rose gold'], ['gold', 'Gold'], ['graphite', 'Graphite'], ['metal', 'Black metal']];
  const NETWORKS = ['Visa', 'Mastercard', 'RuPay', 'Amex', 'Diners', 'Discover', 'Maestro'];
  const cardNet = c => (c.net && c.net !== 'auto') ? c.net : network(digits(c.number));
  const hexOk = s => /^#[0-9a-f]{6}$/i.test(s || '');
  function lum(hex) {
    const n = parseInt(hex.slice(1), 16);
    const ch = [n >> 16 & 255, n >> 8 & 255, n & 255].map(v => { v /= 255; return v <= .03928 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4; });
    return .2126 * ch[0] + .7152 * ch[1] + .0722 * ch[2];
  }
  // Colours are applied via CSSOM (el.style), which the page's CSP allows.
  function applyLook(el, c) {
    if (c.theme === 'custom' && c.colors && hexOk(c.colors.c1)) {
      const { c1, c2, solid } = c.colors;
      const second = solid || !hexOk(c2) ? c1 : c2;
      el.style.background = solid ? c1 : `linear-gradient(135deg, ${c1} 0%, ${second} 100%)`;
      if ((lum(c1) + lum(second)) / 2 > 0.4) el.classList.add('light');
    } else {
      el.classList.add((c.theme && c.theme !== 'auto' && c.theme !== 'custom') ? `theme-${c.theme}` : `net-${cardNet(c).toLowerCase()}`);
    }
  }

  // Network logo: uses logos/<network>.svg from your own site if you add one, else the styled name.
  const missingLogo = new Set();
  function netMark(net) {
    const key = net.toLowerCase();
    const text = () => h('span', { class: `tile-net mark-${key}` }, net === 'Card' ? '' : net);
    if (net === 'Card' || missingLogo.has(key)) return text();
    const img = h('img', { class: `net-logo logo-${key}`, src: `logos/${key}.svg`, alt: net, draggable: 'false' });
    img.addEventListener('error', () => { missingLogo.add(key); img.replaceWith(text()); }, { once: true });
    return img;
  }
  // Title shown everywhere: "<bank> <card name>", e.g. "HDFC Millennia".
  // "Bank"/"Ltd" are dropped from the bank, and the bank isn't repeated if the card name already includes it.
  function cardTitle(c) {
    const nm = (c.nickname || '').trim();
    const bank = (c.bank || '').trim().replace(/\s+(bank|ltd\.?|limited)$/i, '').trim();
    if (!bank) return nm;
    if (!nm) return c.bank.trim();
    const low = nm.toLowerCase(), bl = bank.toLowerCase();
    const ALIASES = { 'american express': ['amex'], 'state bank of india': ['sbi'], 'bank of baroda': ['bob'],
      'punjab national': ['pnb'], 'kotak mahindra': ['kotak'], 'au small finance': ['au'] };
    const keys = [bl.split(/\s+/)[0], ...(ALIASES[bl] || [])];
    return keys.some(k => new RegExp(`\\b${k}\\b`).test(low)) ? nm : `${bank} ${nm}`;
  }
  function cardTile(c, opts = {}) {
    const d = digits(c.number), net = cardNet(c);
    const front = h('div', { class: 'face front' },
      h('div', { class: 'tile-top' },
        h('span', { class: 'tile-id' }, h('span', { class: 'tile-name' }, cardTitle(c)),
          h('span', { class: 'tile-last4' }, d ? `•• ${d.slice(-4)}` : '')),
        netMark(net)),
      h('div', { class: 'emv' }),
      h('div', { class: 'tile-num' }, d ? maskNum(d) : '•••• •••• •••• ••••'),
      h('div', { class: 'tile-bottom' },
        h('span', { class: 'tile-holder' }, c.name || 'CARD HOLDER'),
        h('span', { class: 'tile-exp' }, h('small', {}, 'VALID THRU'), c.expiry || 'MM/YY',
          isExpired(c.expiry) ? h('em', { class: 'expired' }, 'EXPIRED') : null)));
    const back = opts.flip ? h('div', { class: 'face back' },
      h('div', { class: 'stripe' }),
      h('div', { class: 'sig' }, h('div', { class: 'sig-strip' }),
        h('div', { class: 'cvv-box' }, h('small', {}, net === 'Amex' ? 'CID' : 'CVV'), h('b', {}, c.cvv || '—'))),
      h('div', { class: 'back-foot' }, h('span', {}, cardTitle(c)), h('span', {}, 'Tap to flip'))) : null;
    [front, back].forEach(f => f && applyLook(f, c));
    const interactive = opts.flip || opts.onclick;
    const tile = h('div', { class: 'tile' + (opts.flip ? ' flippable' : ''), role: interactive ? 'button' : null,
      tabindex: interactive ? '0' : null, 'aria-label': interactive ? `${cardTitle(c) || net} card` : null },
      h('div', { class: 'tile-inner' }, front, back));
    if (interactive) tile.addEventListener('click', e => {
      if (opts.onclick) opts.onclick(e, tile); else tile.classList.toggle('flipped');
    });
    return tile;
  }

  function listBar() {
    return bar('Wallet',
      h('button', { class: 'ghost', onclick: () => lock() }, 'Lock'),
      [h('button', { class: 'ghost', onclick: () => go('settings'), 'aria-label': 'Settings' }, '⚙'),
       h('button', { class: 'ghost strong', onclick: () => go('edit', null) }, '+ Add')]);
  }

  function viewList() {
    if (!state.cards.length) return h('section', { class: 'screen' }, listBar(),
      h('div', { class: 'pad empty' }, h('p', {}, 'No cards yet.'), h('p', { class: 'muted' }, 'Tap “+ Add” to save your first card.')));
    const items = state.cards.map(c => h('div', { class: 'vitem', 'data-id': c.id },
      cardTile(c, { onclick: (e, t) => openFocus(c, t) })));
    const spacer = h('div', { class: 'vspacer' });
    const stack = h('div', { class: 'vstack' }, items, spacer);
    const n = state.cards.length;
    const section = h('section', { class: 'screen' }, listBar(), h('div', { class: 'pad' },
      h('p', { class: 'muted small center list-hint' }, `${n} card${n > 1 ? 's' : ''} · swipe ↑ to stack · ↓ to spread · tap to open · v14`), stack));

    // Swipe up: the first card reaches the top first, then each card below slides up and lands on top of
    // the pile, in order, so the last card ends up on top. Cards underneath peek out above it, a little narrower.
    const PEEK = 9, DEPTH = 3;
    let cardH = 0, pileTop = 0, raf = 0, atBottom = false, userScroll = false, ready = false;
    function layout() {
      const w = stack.clientWidth; if (!w) return;
      cardH = w / 1.586;
      pileTop = section.querySelector('.bar').offsetHeight + 10 + DEPTH * PEEK;
      items.forEach(it => { it.style.top = `${pileTop}px`; });
      spacer.style.height = `${Math.max(0, window.innerHeight - pileTop - cardH - 16)}px`;
      paint();
    }
    function paint() {
      const tops = items.map(it => it.getBoundingClientRect().top);
      // how far each card has slid onto the pile: 0 = not yet, 1 = fully on it
      const prog = tops.map(t => Math.min(1, Math.max(0, 1 - (t - pileTop) / cardH)));
      let above = 0;
      for (let i = n - 1; i >= 0; i--) {
        const stuck = tops[i] <= pileTop + 0.5;
        const d = stuck ? Math.min(above, DEPTH + 1) : 0;
        const t = items[i].firstChild;
        t.style.transform = d ? `translateY(${-Math.min(d, DEPTH) * PEEK}px) scale(${1 - Math.min(d, DEPTH) * 0.045})` : '';
        t.style.opacity = d > DEPTH ? String(Math.max(0, DEPTH + 1 - d)) : '';
        items[i].classList.toggle('covered', i < n - 1 && tops[i + 1] - tops[i] < cardH * 0.7);
        above += prog[i];
      }
    }
    const maxScroll = () => document.documentElement.scrollHeight - window.innerHeight;
    function detach() {
      window.removeEventListener('scroll', onScroll); window.removeEventListener('scrollend', onEnd);
      window.removeEventListener('resize', layout); window.removeEventListener('touchstart', onTouch);
    }
    function onScroll() {
      if (!stack.isConnected) return detach();
      if (ready) state.walletY = window.scrollY;   // remember where the wallet was, so coming back keeps it stacked/spread
      cancelAnimationFrame(raf); raf = requestAnimationFrame(paint);
    }
    function onTouch() { userScroll = true; }
    function onEnd() {     // small tick when the last card settles onto the pile
      if (!stack.isConnected) return detach();
      const now = window.scrollY >= maxScroll() - 2;
      if (now && !atBottom && userScroll) navigator.vibrate?.(10);
      atBottom = now; userScroll = false;
    }
    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('scrollend', onEnd);
    window.addEventListener('resize', layout);
    window.addEventListener('touchstart', onTouch, { passive: true });
    requestAnimationFrame(() => { layout(); window.scrollTo(0, Math.min(state.walletY || 0, maxScroll())); paint(); setTimeout(() => { ready = true; }, 50); });  // spread on unlock, else where you left it
    return section;
  }

  // ---- Focused card: lifted out of the stack. Tap = flip, swipe ← = edit, swipe ↓ / back = put it back ----
  function openFocus(c, fromTile) {
    if (focus) return;
    const d = digits(c.number);
    let lastSwipe = 0;
    const tile = cardTile(c, { flip: true, onclick: (e, t) => { if (Date.now() - lastSwipe > 400) t.classList.toggle('flipped'); } });
    const reveal = h('div', { class: 'edit-reveal' }, h('span', { class: 'pen' }, '✎'), h('span', {}, 'Edit'));
    const sheet = h('div', { class: 'focus-sheet' },
      h('div', { class: 'focus-card' }, reveal, tile),
      h('div', { class: 'quick-actions' },
        h('button', { onclick: () => copy(d, 'Card number') }, 'Copy number'),
        c.expiry ? h('button', { onclick: () => copy(c.expiry, 'Expiry') }, 'Expiry') : null,
        c.cvv ? h('button', { onclick: () => copy(c.cvv, 'CVV') }, 'CVV') : null,
        h('button', { class: 'go', onclick: () => go('detail', c.id), 'aria-label': 'Details' }, '›')),
      h('p', { class: 'muted small center focus-hint' }, 'Tap to flip · swipe ← to edit · swipe ↓ to close'));
    const ov = h('div', { class: 'focus' }, sheet);
    ov.addEventListener('click', e => { if (e.target === ov || e.target === sheet) closeFocus(); });
    document.body.append(ov);
    focus = { ov, tile, fromTile };
    history.pushState({ cv: 'focus' }, ''); pushedFocus = true;

    // fly from its place in the stack
    const r0 = fromTile.getBoundingClientRect(), r1 = tile.getBoundingClientRect();
    fromTile.classList.add('lifted');
    tile.animate([{ transform: `translate(${r0.left - r1.left}px, ${r0.top - r1.top}px) scale(${r0.width / r1.width})` }, { transform: 'none' }],
      { duration: 420, easing: 'cubic-bezier(.2,.8,.2,1)' });
    requestAnimationFrame(() => ov.classList.add('show'));

    let sx = 0, sy = 0, axis = null, active = false;
    tile.addEventListener('pointerdown', e => { active = true; axis = null; sx = e.clientX; sy = e.clientY; tile.setPointerCapture?.(e.pointerId); });
    tile.addEventListener('pointermove', e => {
      if (!active) return;
      const dx = e.clientX - sx, dy = e.clientY - sy;
      if (!axis && Math.hypot(dx, dy) > 8) axis = Math.abs(dy) > Math.abs(dx) ? 'y' : 'x';
      if (!axis) return;
      tile.classList.add('dragging');
      if (axis === 'y') {
        const t = dy > 0 ? dy : dy * 0.2;
        tile.style.transform = `translateY(${t}px) scale(${1 - Math.min(Math.max(dy, 0), 300) / 1500})`;
        ov.style.setProperty('--fade', String(Math.max(0.25, 1 - Math.max(dy, 0) / 350)));
      } else {
        const t = dx < 0 ? dx : dx * 0.12;                    // right swipe only rubber-bands
        tile.style.transform = `translateX(${t}px)`;
        reveal.style.opacity = String(Math.min(1, Math.max(0, -dx) / 100));
        reveal.classList.toggle('armed', dx < -100);
      }
    });
    const end = e => {
      if (!active) return;
      active = false; tile.classList.remove('dragging');
      const dx = e.clientX - sx, dy = e.clientY - sy;
      if (axis) lastSwipe = Date.now();
      if (axis === 'y' && dy > 90) return closeFocus();
      if (axis === 'x' && dx < -100) { navigator.vibrate?.(10); return go('edit', c.id); }
      tile.style.transform = ''; reveal.style.opacity = '0'; reveal.classList.remove('armed'); ov.style.removeProperty('--fade');
    };
    tile.addEventListener('pointerup', end);
    tile.addEventListener('pointercancel', end);
  }
  function closeFocus(fromPop) {
    if (!focus) return;
    if (!fromPop && pushedFocus) { history.back(); return; }   // popstate comes back here with fromPop = true
    const { ov, tile, fromTile } = focus; focus = null;
    ov.classList.remove('show'); ov.style.removeProperty('--fade');
    if (!fromTile.isConnected) { ov.remove(); return; }
    const cur = tile.style.transform || 'none';
    tile.classList.remove('flipped'); tile.style.transform = ''; tile.classList.add('dragging');
    const r0 = fromTile.getBoundingClientRect(), r1 = tile.getBoundingClientRect();
    const a = tile.animate([{ transform: cur },
      { transform: `translate(${r0.left - r1.left}px, ${r0.top - r1.top}px) scale(${r0.width / r1.width})` }],
      { duration: 340, easing: 'cubic-bezier(.4,0,.2,1)', fill: 'forwards' });
    a.onfinish = () => { fromTile.classList.remove('lifted'); ov.remove(); };
  }
  function killFocus() {
    if (!focus) return;
    focus.fromTile.classList.remove('lifted'); focus.ov.remove(); focus = null;
  }

  // Pick colours from a photo of the card. The photo is only read here and never stored.
  async function coloursFromPhoto(file) {
    const bmp = await createImageBitmap(file);
    const W = 96, H = Math.max(1, Math.round(W * bmp.height / bmp.width));
    const cv = document.createElement('canvas'); cv.width = W; cv.height = H;
    const ctx = cv.getContext('2d', { willReadFrequently: true });
    ctx.drawImage(bmp, 0, 0, W, H); bmp.close?.();
    const px = ctx.getImageData(0, 0, W, H).data;
    const dominant = (x0, y0, x1, y1, skipGlare = true) => {
      const m = new Map(); let best = null;
      for (let y = Math.floor(y0 * H); y < Math.ceil(y1 * H); y++)
        for (let x = Math.floor(x0 * W); x < Math.ceil(x1 * W); x++) {
          const i = (y * W + x) * 4, r = px[i], g = px[i + 1], b = px[i + 2];
          const mx = Math.max(r, g, b), mn = Math.min(r, g, b);
          if (skipGlare && mx > 240 && mx - mn < 14) continue; // glare / white print
          const k = (r >> 4) << 8 | (g >> 4) << 4 | (b >> 4);
          const e = m.get(k) || { n: 0, r: 0, g: 0, b: 0 };
          e.n++; e.r += r; e.g += g; e.b += b; m.set(k, e);
          if (!best || e.n > best.n) best = e;
        }
      if (!best) return skipGlare ? dominant(x0, y0, x1, y1, false) : [40, 44, 52];
      return [best.r / best.n, best.g / best.n, best.b / best.n].map(Math.round);
    };
    // top-left and bottom-right of the middle of the photo (assumes the card fills most of the frame)
    const a = dominant(.1, .12, .5, .55), b = dominant(.5, .45, .9, .88);
    const hex = c => '#' + c.map(v => v.toString(16).padStart(2, '0')).join('');
    const dist = Math.hypot(a[0] - b[0], a[1] - b[1], a[2] - b[2]);
    return dist < 30
      ? { c1: hex(a.map((v, i) => Math.round((v + b[i]) / 2))), c2: hex(b), solid: true }
      : { c1: hex(a), c2: hex(b), solid: false };
  }

  function row(label, value, opts = {}) {
    if (!value) return null;
    const shown = h('span', { class: 'row-val' + (opts.mono ? ' mono' : '') }, opts.secret ? opts.masked : value);
    let revealed = false;
    const reveal = opts.secret ? h('button', { class: 'chip', onclick: () => {
      revealed = !revealed; shown.textContent = revealed ? value : opts.masked; reveal.textContent = revealed ? 'Hide' : 'Show';
    } }, 'Show') : null;
    return h('div', { class: 'row' },
      h('div', { class: 'row-main' }, h('span', { class: 'row-label' }, label), shown),
      h('div', { class: 'row-actions' }, reveal,
        opts.copy !== false ? h('button', { class: 'chip', onclick: () => copy(opts.copyValue || value, label) }, 'Copy') : null));
  }

  function viewDetail() {
    const c = state.cards.find(x => x.id === state.current);
    if (!c) return viewList();
    const d = digits(c.number);
    return h('section', { class: 'screen' },
      bar(cardTitle(c) || 'Card', backBtn('list'), h('button', { class: 'ghost strong', onclick: () => go('edit', c.id) }, 'Edit')),
      h('div', { class: 'pad stack' },
        cardTile(c, { flip: true }),
        h('p', { class: 'muted center small' }, 'Tap the card to see the back'),
        h('div', { class: 'rows' },
          row('Card number', fmtNum(d), { secret: true, masked: maskNum(d), mono: true, copyValue: d }),
          row('Name on card', c.name),
          row('Expiry', c.expiry, { mono: true }),
          row('CVV', c.cvv, { secret: true, masked: '•'.repeat(c.cvv?.length || 3), mono: true }),
          row('PIN', c.pin, { secret: true, masked: '•'.repeat(c.pin?.length || 4), mono: true }),
          row('Bank', c.bank, { copy: false }),
          row('Notes', c.notes, { copy: false })),
        h('button', { class: 'danger', onclick: async () => {
          if (!confirm(`Delete “${cardTitle(c) || 'this card'}”? This cannot be undone.`)) return;
          state.cards = state.cards.filter(x => x.id !== c.id); await persist(); go('list'); toast('Card deleted');
        } }, 'Delete card')));
  }

  function viewEdit() {
    const existing = state.cards.find(x => x.id === state.current) || null;
    const c = existing || {};
    const off = { autocomplete: 'off', autocorrect: 'off', autocapitalize: 'off', spellcheck: 'false' };
    const nick = h('input', { ...off, autocapitalize: 'words', value: c.nickname || '', placeholder: 'e.g. Millennia, Coral, Amazon Pay' });
    const bank = h('input', { ...off, autocapitalize: 'words', value: c.bank || '', placeholder: 'e.g. HDFC, ICICI, SBI' });
    // cc-* autocomplete hints make Chrome (Android) / Safari (iOS) offer "Scan card" above the keyboard
    const num = h('input', { ...off, autocomplete: 'cc-number', name: 'cardnumber', inputmode: 'numeric', value: c.number ? fmtNum(digits(c.number)) : '', placeholder: '1234 5678 9012 3456',
      oninput: () => { const d = digits(num.value).slice(0, 19); num.value = fmtNum(d); } });
    const name = h('input', { ...off, autocomplete: 'cc-name', name: 'ccname', autocapitalize: 'characters', value: c.name || '', placeholder: 'As printed on card' });
    const exp = h('input', { ...off, autocomplete: 'cc-exp', name: 'cc-exp', inputmode: 'numeric', value: c.expiry || '', placeholder: 'MM/YY',
      oninput: e => {
        // Autofill / card scan may give 8/2029, 08/29, 08 / 2029 or 082029
        const v = exp.value.trim(), m = /^(\d{1,2})\s*\/\s*(\d{4}|\d{2})$/.exec(v);
        if (m && +m[1] >= 1 && +m[1] <= 12) { exp.value = m[1].padStart(2, '0') + '/' + m[2].slice(-2); return; }
        if (/^\d{6}$/.test(v)) { exp.value = v.slice(0, 2) + '/' + v.slice(4); return; }
        let d = digits(v).slice(0, 4); if (d.length > 2 || (d.length === 2 && e.inputType !== 'deleteContentBackward')) d = d.slice(0, 2) + '/' + d.slice(2); exp.value = d; } });
    const cvv = h('input', { ...off, autocomplete: 'cc-csc', name: 'cvc', type: 'password', inputmode: 'numeric', value: c.cvv || '', placeholder: 'Optional', maxlength: '4' });
    const pin = h('input', { ...off, autocomplete: 'off', type: 'password', inputmode: 'numeric', value: c.pin || '', placeholder: 'Optional', maxlength: '6' });
    const notes = h('textarea', { ...off, rows: '3', placeholder: 'Optional' }, c.notes || '');
    let theme = c.theme || 'auto';
    const c1 = h('input', { type: 'color', value: c.colors?.c1 || '#2b2f3a' });
    const c2 = h('input', { type: 'color', value: c.colors?.c2 || '#0d0f14' });
    const solidChk = h('input', { type: 'checkbox' }); solidChk.checked = !!c.colors?.solid;
    const photoMsg = h('p', { class: 'muted small' }, 'Fill the frame with the card. The photo is only used to pick colours and is not saved.');
    const photoIn = h('input', { type: 'file', accept: 'image/*', class: 'hidden', onchange: async () => {
      const f = photoIn.files[0]; if (!f) return;
      photoMsg.textContent = 'Reading colours…';
      try {
        const col = await coloursFromPhoto(f);
        c1.value = col.c1; c2.value = col.c2; solidChk.checked = col.solid;
        photoMsg.textContent = col.solid ? 'Matched a solid colour from your photo. Adjust below if needed.' : 'Matched a gradient from your photo. Adjust below if needed.';
        pickTheme('custom');
      } catch { photoMsg.textContent = 'Could not read that photo — try another.'; }
      photoIn.value = '';
    } });
    const customBox = h('div', { class: 'custom-box stack' + (theme === 'custom' ? '' : ' hidden') },
      h('button', { type: 'button', onclick: () => photoIn.click() }, '📷 Match colours from card photo'), photoIn, photoMsg,
      h('div', { class: 'color-row' },
        h('label', { class: 'cpick' }, c1, 'Colour 1'), h('label', { class: 'cpick' }, c2, 'Colour 2'),
        h('label', { class: 'cpick' }, solidChk, 'Solid')));
    const customColors = () => theme === 'custom' ? { c1: c1.value, c2: c2.value, solid: solidChk.checked } : null;
    const pickTheme = k => {
      theme = k;
      swatches.querySelectorAll('.swatch').forEach(b => b.classList.toggle('on', b.dataset.k === k));
      customBox.classList.toggle('hidden', k !== 'custom');
      refresh(); markDirty();
    };
    const netSel = h('select', {}, h('option', { value: 'auto' }, 'Auto-detect from number'),
      NETWORKS.map(n => h('option', { value: n }, n)), h('option', { value: 'Card' }, 'Other'));
    netSel.value = c.net || 'auto';
    const detected = h('span', { class: 'detected' });
    const preview = h('div', { class: 'preview' });
    const swatches = h('div', { class: 'swatches' }, [...THEMES, ['custom', 'Custom / from photo']].map(([k, label]) =>
      h('button', { type: 'button', class: `swatch theme-${k}` + (k === theme ? ' on' : ''), 'data-k': k, 'aria-label': label, title: label,
        onclick: () => pickTheme(k) }, k === 'auto' ? 'A' : k === 'custom' ? '🎨' : '')));
    const refresh = () => {
      const tmp = { nickname: nick.value, bank: bank.value, number: num.value, name: name.value, expiry: exp.value, theme, colors: customColors(), net: netSel.value };
      preview.replaceChildren(cardTile(tmp));
      const d = digits(num.value);
      detected.textContent = d.length >= 2 ? `Detected: ${network(d)}` : '';
      const amex = cardNet(tmp) === 'Amex';
      cvv.maxLength = amex ? 4 : 3;
      cvv.placeholder = amex ? '4 digits (front)' : '3 digits (back)';
      if (cvv.value.length > cvv.maxLength) cvv.value = cvv.value.slice(0, cvv.maxLength);
    };
    const scanHint = existing ? null : h('p', { class: 'hint' }, '📷 Tip: tap the card number field and choose “Scan card” above the keyboard to fill it with the camera.');
    const err = h('p', { class: 'err' });

    const saveBtn = h('button', { class: 'ghost strong save-btn', disabled: true, onclick: () => form.requestSubmit() }, 'Save');
    const markDirty = () => { editDirty = true; saveBtn.disabled = false; };
    const form = h('form', { class: 'stack', oninput: () => { refresh(); markDirty(); }, onchange: () => { refresh(); markDirty(); }, onsubmit: async e => {
      e.preventDefault(); err.textContent = '';
      const d = digits(num.value);
      if (d.length < 12 || d.length > 19) { err.textContent = 'Card number should be 12–19 digits.'; return; }
      if (exp.value && !/^(0[1-9]|1[0-2])\/\d{2}$/.test(exp.value)) { err.textContent = 'Expiry should be MM/YY.'; return; }
      const isAmex = cardNet({ number: d, net: netSel.value }) === 'Amex';
      if (cvv.value && !(isAmex ? /^\d{4}$/ : /^\d{3}$/).test(cvv.value)) {
        err.textContent = isAmex ? 'Amex CVV is 4 digits (printed on the front).' : 'CVV should be 3 digits.'; return; }
      if (pin.value && !/^\d{4,6}$/.test(pin.value)) { err.textContent = 'PIN should be 4–6 digits.'; return; }
      if (!luhn(d) && !confirm('This card number fails the checksum — it may have a typo. Save anyway?')) return;
      const card = { id: existing?.id || uid(), nickname: nick.value.trim(), bank: bank.value.trim(), number: d,
        name: name.value.trim(), expiry: exp.value, cvv: cvv.value, pin: pin.value, theme, colors: customColors(), net: netSel.value, notes: notes.value.trim(), updated: new Date().toISOString() };
      if (existing) state.cards = state.cards.map(x => x.id === card.id ? card : x);
      else state.cards.push(card);
      await persist(); editDirty = false; toast('Saved (encrypted)');
      if (history.state?.cv) history.back(); else { state.view = editReturn(); render(); }
    } },
      preview, scanHint, h('div', { class: 'two' }, field('Bank', bank), field('Card name', nick)), field('Card number', num), field('Name on card', name),
      h('div', { class: 'two' }, field('Expiry', exp), field('CVV', cvv)),
      field('ATM / card PIN', pin),
      h('label', { class: 'field' }, h('span', {}, 'Network ', detected), netSel),
      h('div', { class: 'field' }, h('span', {}, 'Card look'), swatches, customBox),
      field('Notes', notes), err);
    refresh();
    return h('section', { class: 'screen' },
      bar(existing ? 'Edit card' : 'Add card',
        h('button', { class: 'ghost', onclick: () => {
          if (editDirty && !confirm('Discard your changes?')) return;
          editDirty = false; goBack(editReturn());
        } }, '‹ Back'),
        saveBtn),
      h('div', { class: 'pad' }, form));
  }

  function viewSettings() {
    const cur = h('input', { type: 'password', autocomplete: 'current-password', placeholder: 'Current passphrase' });
    const n1 = h('input', { type: 'password', autocomplete: 'new-password', placeholder: `New (≥ ${MIN_PASS} chars)` });
    const n2 = h('input', { type: 'password', autocomplete: 'new-password', placeholder: 'Repeat new' });
    const err = h('p', { class: 'err' });
    const btn = h('button', { class: 'primary', type: 'submit' }, 'Change passphrase');
    const form = h('form', { class: 'stack', onsubmit: async e => {
      e.preventDefault(); err.textContent = '';
      if (n1.value.length < MIN_PASS) { err.textContent = `Use at least ${MIN_PASS} characters.`; return; }
      if (n1.value !== n2.value) { err.textContent = 'New passphrases do not match.'; return; }
      btn.disabled = true; btn.textContent = 'Working…';
      try {
        await openWithPass(loadBlob(), cur.value);
        const blob = loadBlob(); blob.pass = await makePassWrap(n1.value, state.dekRaw); saveBlob(blob);
        cur.value = n1.value = n2.value = ''; toast('Passphrase changed — export a fresh backup');
      } catch (x) { err.textContent = x.message; }
      btn.disabled = false; btn.textContent = 'Change passphrase';
    } }, cur, n1, n2, err, btn);

    const hasBio = !!loadBlob().bio;
    const bioErr = h('p', { class: 'err' });
    const bioBox = h('div', { class: 'stack' },
      h('p', { class: 'muted' }, hasBio
        ? 'Fingerprint unlock is ON. Your passphrase still works as a fallback.'
        : 'Uses a passkey on this phone; your fingerprint releases the key that decrypts the vault. You will be asked to confirm twice.'),
      hasBio
        ? h('button', { class: 'danger', onclick: () => { const b = loadBlob(); b.bio = null; saveBlob(b); render(); toast('Fingerprint unlock turned off'); } }, 'Turn off fingerprint unlock')
        : h('button', { class: 'primary', onclick: async e => {
            bioErr.textContent = ''; e.target.disabled = true;
            try {
              if (!(await bioAvailable())) throw new Error('No fingerprint / screen lock available in this browser.');
              await enableBio(); render(); toast('Fingerprint unlock is on');
            } catch (x) { bioErr.textContent = x.name === 'NotAllowedError' ? 'Cancelled.' : x.message; e.target.disabled = false; }
          } }, '☝ Turn on fingerprint unlock'),
      bioErr);

    return h('section', { class: 'screen' },
      bar('Settings', backBtn('list'), null),
      h('div', { class: 'pad stack' },
        installPrompt ? h('button', { class: 'primary', onclick: async () => { installPrompt.prompt(); installPrompt = null; render(); } }, 'Install app') : null,
        h('h2', {}, 'Fingerprint'), bioBox,
        h('h2', {}, 'Backup'),
        h('p', { class: 'muted' }, 'Clearing site data or uninstalling deletes the vault. Keep an encrypted backup somewhere safe (Drive, email to yourself). It still needs your passphrase to open.'),
        h('button', { onclick: exportBackup }, 'Export encrypted backup'),
        restoreButton(),
        h('h2', {}, 'Passphrase'), form,
        h('h2', {}, 'Security'),
        h('p', { class: 'muted' }, 'Locks after 2 minutes idle or 30 seconds in the background. Copied values are cleared from the clipboard after 30 seconds when the app is open.'),
        h('button', { class: 'danger', onclick: () => {
          if (prompt('Type DELETE to erase all cards from this phone.') !== 'DELETE') return;
          localStorage.removeItem(STORE_KEY); lock('Vault erased');
        } }, 'Erase vault')));
  }

  // ---- Backup / restore ----
  function exportBackup() {
    const raw = localStorage.getItem(STORE_KEY); if (!raw) return;
    const url = URL.createObjectURL(new Blob([raw], { type: 'application/json' }));
    const a = h('a', { href: url, download: `card-vault-backup-${new Date().toISOString().slice(0, 10)}.json` });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
    toast('Encrypted backup downloaded');
  }
  function restoreButton() {
    const input = h('input', { type: 'file', accept: '.json,application/json', class: 'hidden', onchange: async () => {
      const f = input.files[0]; if (!f) return;
      try {
        const b = JSON.parse(await f.text());
        if (!validBlob(b)) throw new Error();
        state.pending = b; go('restore');
      } catch { toast('That file is not a Card Vault backup'); }
    } });
    return h('div', {}, input, h('button', { class: 'link', onclick: () => input.click() }, 'Restore from backup file'));
  }
  function viewRestore() {
    const p = h('input', { type: 'password', autocomplete: 'current-password', placeholder: 'Passphrase of the backup' });
    const err = h('p', { class: 'err' });
    const btn = h('button', { class: 'primary', type: 'submit' }, 'Restore');
    const form = h('form', { class: 'stack', onsubmit: async e => {
      e.preventDefault(); err.textContent = ''; btn.disabled = true; btn.textContent = 'Checking…';
      try {
        const r = await openWithPass(state.pending, p.value);
        if (loadBlob() && !confirm('This replaces the cards currently on this phone. Continue?')) { btn.disabled = false; btn.textContent = 'Restore'; return; }
        saveBlob({ ...state.pending, bio: null }); // passkeys don't travel with backups; re-enable fingerprint after restore
        applyUnlock(r); state.pending = null;
        go('list'); toast(`Restored ${r.cards.length} card(s)`);
      } catch (x) { err.textContent = x.message; btn.disabled = false; btn.textContent = 'Restore'; }
    } }, field('Backup passphrase', p), err, btn);
    return h('section', { class: 'screen' },
      bar('Restore backup', h('button', { class: 'ghost', onclick: () => { state.pending = null; go('list'); } }, 'Cancel'), null),
      h('div', { class: 'pad stack' }, h('p', { class: 'muted' }, 'The backup is only written to this phone after the passphrase checks out.'), form));
  }

  // ---- Boot ----
  window.addEventListener('beforeinstallprompt', e => { e.preventDefault(); installPrompt = e; if (state.view === 'settings') render(); });
  if (!window.isSecureContext || !crypto.subtle) {
    $app.replaceChildren(h('div', { class: 'pad' }, h('p', { class: 'err' }, 'Card Vault needs HTTPS to use encryption. Open it from an https:// address.')));
    return;
  }
  if ('scrollRestoration' in history) history.scrollRestoration = 'manual';
  if ('serviceWorker' in navigator) {
    // When a new version takes over, reload so it is used straight away (right away if locked, else at the next lock).
    const hadSW = !!navigator.serviceWorker.controller;
    navigator.serviceWorker.addEventListener('controllerchange', () => {
      if (!hadSW) return;
      if (!state.key) location.reload(); else state.reloadOnLock = true;
    });
    navigator.serviceWorker.register('./sw.js', { updateViaCache: 'none' }).then(r => r.update()).catch(() => {});
  }
  render();
})();
