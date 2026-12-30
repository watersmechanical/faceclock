/* Tells the office when something goes wrong on the employee pages (Problems tab in the time clock).
   It sends the message the person saw, the page, the form, and their name if they had signed in.
   It never sends PINs, Social Security digits, bank details or anything else typed in a box. */
(function () {
  const PAGE = (location.pathname.split('/').pop() || '').replace(/\.html$/, '');
  if (!['timeoff', 'ticket', 'mytime', 'newhire', 'forms', 'writeup', 'sign', 'submittals', 'paystubs'].includes(PAGE)) return;
  const KEY = 'wm.errlog', V = 1, realFetch = window.fetch.bind(window);
  const QUIET = ['web_ticket_status', 'web_face_notice', 'web_log_issue'];   // background checks nobody is waiting on
  let base = null, head = null, name = null, busy = false, sentCount = 0, leaving = false;
  const WHO = 'wm.errlog.who';   // the last person who signed in on this phone, for when a sign-in fails
  const lastWho = () => { try { return localStorage.getItem(WHO) || null; } catch (e) { return null; } };
  const last = {}, shown = {}, open = new Map();
  const get = () => { try { const q = JSON.parse(localStorage.getItem(KEY) || '[]'); return Array.isArray(q) ? q : []; } catch (e) { return []; } };
  const put = q => { try { localStorage.setItem(KEY, JSON.stringify(q.slice(-20))); } catch (e) { } };
  const clean = s => String(s == null ? '' : s).replace(/\s+/g, ' ').trim().slice(0, 280);
  const form = () => { const d = document.querySelector('[data-form]:not([hidden])'); return PAGE === 'forms' && d && d.offsetParent !== null ? d.dataset.form : null; };
  function log(code, message, extra) {
    try {
      message = clean(message); if (!message || sentCount >= 40) return;
      const k = code + message; if (Date.now() - (last[k] || 0) < 20000) return; last[k] = Date.now(); sentCount++;
      put(get().concat({ id: Math.random().toString(36).slice(2), page: PAGE, code, message, name: name || (PAGE === 'newhire' ? null : lastWho()), at: new Date().toISOString(), detail: { form: form(), v: V, guess: !name, ...(extra || {}) } }));
      flush();
    } catch (e) { }
  }
  async function flush(closing) {
    if (busy && !closing) return;
    const q = get(); if (!q.length) return;
    if (!base) { try { base = SUPABASE_URL; head = SUPABASE_KEY; } catch (e) { return; } }   // set by the page itself
    busy = true;
    for (const x of q) {
      try {
        const r = await realFetch(base + '/rest/v1/rpc/web_log_issue', { method: 'POST', keepalive: true, headers: { apikey: head, 'Content-Type': 'application/json' },
          body: JSON.stringify({ p_page: x.page, p_code: x.code, p_message: x.message, p_name: x.name, p_detail: x.detail, p_at: x.at }) });
        if (r.status >= 500 || r.status === 429 || r.status === 404) break;   // 404: the database update hasn't been run yet
        put(get().filter(y => y.id !== x.id));
      } catch (e) { break; }   // still no internet: kept on this phone and sent next time
    }
    busy = false;
  }
  // Watch what the page asks the database for.
  window.fetch = async function (url, opt) {
    const m = String(url && url.url || url).match(/\/rest\/v1\/rpc\/([a-z0-9_]+)/), fn = m && m[1];
    if (!fn || QUIET.includes(fn)) return realFetch(url, opt);
    if (fn === 'web_new_hire') { try { name = clean(JSON.parse(opt.body).p_name).slice(0, 80) || name; } catch (e) { } }
    const id = {}, t0 = Date.now(); open.set(id, t0);
    try {
      const r = await realFetch(url, opt), j = await r.clone().json().catch(() => null);
      if (!r.ok) { mark(); log('web_server', 'The system gave an error.', { fn, status: r.status, server: clean(j && j.message).slice(0, 160) }); }
      else if (j && j.error) { mark(j.error); log(/PIN is wrong|wrong tries/i.test(j.error) ? 'web_pin' : 'web_refused', j.error, { fn }); }
      else if (j && typeof j.name === 'string') { name = clean(j.name).slice(0, 80); try { localStorage.setItem(WHO, name); } catch (e) { } }
      return r;
    } catch (e) { mark(); if (!leaving) log('web_offline', 'Their phone lost its connection, so it was not sent.', { fn, secs: Math.round((Date.now() - t0) / 1000) }); throw e; }
    finally { open.delete(id); }
  };
  let quietUntil = 0;
  function mark() { quietUntil = Date.now() + 700; }   // the page is about to show this same problem; don't log it twice
  // Watch the red messages on the page (a missed box, a photo that won't open, the camera).
  function look(el) { const t = clean(el.textContent); if (t && t !== shown[el.id || '']) { shown[el.id || ''] = t; if (Date.now() > quietUntil) log('web_form', t); } else if (!t) shown[el.id || ''] = ''; }
  function start() {
    new MutationObserver(ms => { const s = new Set(); for (const m of ms) { const n = m.target.nodeType === 1 ? m.target : m.target.parentElement, el = n && n.closest('.err'); if (el) s.add(el); } s.forEach(look); })
      .observe(document.body, { subtree: true, childList: true, characterData: true });
    setTimeout(flush, 1200);   // anything saved from last time
  }
  if (document.body) start(); else document.addEventListener('DOMContentLoaded', start);
  // A box the phone itself says is blank or wrong. Only the name of the box is sent, not what is in it.
  let invalidAt = 0;
  document.addEventListener('invalid', e => {
    if (Date.now() - invalidAt < 500) return; invalidAt = Date.now();
    const el = e.target, l = (el.labels && el.labels[0]) || (el.closest && el.closest('label'));
    log('web_form', `${el.validity && el.validity.valueMissing ? 'Left blank' : 'Not filled in right'}: ${clean(l && l.textContent).slice(0, 80) || 'a required box'}`);
  }, true);
  window.addEventListener('error', e => { if (e.message && !/ResizeObserver|^Script error/i.test(e.message)) log('web_crash', 'The page had an error: ' + e.message, { line: e.lineno || 0 }); });
  window.addEventListener('unhandledrejection', e => { const m = e.reason && e.reason.message; if (m && Date.now() > quietUntil) log('web_crash', 'The page had an error: ' + m); });
  window.addEventListener('pageshow', () => { leaving = false; });
  window.addEventListener('online', () => flush());
  window.addEventListener('pagehide', () => { leaving = true; for (const t0 of open.values()) if (Date.now() - t0 > 4000) { log('web_left', 'They closed or left the page while it was still sending, so it may not have gone through.', { secs: Math.round((Date.now() - t0) / 1000) }); flush(true); break; } });
  setInterval(flush, 30000);
})();
