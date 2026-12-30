/* Pay stubs on the office's Employee forms page (behind the authenticator code). Uses sb, $, esc and busy from that page.
   One payroll PDF is read on this computer, split by person, checked by the office, then each person's pages are stored on their own. */
(function () {
  const BUCKET = 'pay-stubs', PDFJS = 'https://cdn.jsdelivr.net/npm/pdfjs-dist@3.11.174/build/', LINK = location.origin + '/paystubs';
  const mdy = d => { const [y, m, x] = String(d).split('-'); return `${m}/${x}/${y}`; }, size = n => n < 1048576 ? Math.max(1, Math.round(n / 1024)) + ' KB' : (n / 1048576).toFixed(1) + ' MB';
  const uid = () => crypto.randomUUID ? crypto.randomUUID() : ([1e7] + -1e3 + -4e3 + -8e3 + -1e11).replace(/[018]/g, c => (c ^ crypto.getRandomValues(new Uint8Array(1))[0] & 15 >> c / 4).toString(16));
  const isNo = e => /function|schema cache|does not exist|PGRST20|42P01/i.test((e.code || '') + ' ' + e.message);
  let emps = [], cur = null;

  document.querySelectorAll('[data-view]').forEach(b => b.onclick = () => { document.querySelectorAll('[data-view]').forEach(x => x.classList.toggle('on', x === b)); $('v-forms').hidden = b.dataset.view !== 'forms'; $('v-stubs').hidden = b.dataset.view !== 'stubs'; if (b.dataset.view === 'stubs') list(); });
  $('ps-link').textContent = LINK.replace(/^https?:\/\//, '');
  $('ps-copy').onclick = async () => { try { await navigator.clipboard.writeText(LINK); $('ps-copy').textContent = 'Copied'; } catch (e) { $('ps-copy').textContent = 'Could not copy'; } setTimeout(() => $('ps-copy').textContent = 'Copy link', 1500); };
  window.addEventListener('beforeunload', ev => { if (cur && cur.sending) { ev.preventDefault(); ev.returnValue = ''; } });

  /* ---------- who is on a page ---------- */
  const norm = s => String(s || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toUpperCase().replace(/['’`.]/g, '').replace(/[^A-Z0-9]+/g, ' ').trim();
  const rx = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  function nameRx(name) {   // "Justin R Walker" also as "WALKER, JUSTIN R" and "Justin Walker"
    const p = norm(name).split(' ').filter(x => x && !/^(JR|SR|II|III|IV)$/.test(x)); if (p.length < 2) return null;
    const f = rx(p[0]), l = rx(p.slice(p.length > 2 && p[1].length > 1 && p.length > 3 ? 2 : p.length - 1).join(' ')), mid = p.length > 2 ? p[1][0] : '';
    return { any: new RegExp(`\\b(?:${f}(?: [A-Z]+)? ${l}|${l}(?: (?:JR|SR|II|III|IV))? ${f})\\b`), mid: mid ? new RegExp(`\\b(?:${f} ${mid}[A-Z]* ${l}|${l}(?: (?:JR|SR|II|III|IV))? ${f} ${mid})`) : null };
  }
  // Looser, for people with two last names or a second first name: "Juan C Garcia Alamo" shows up as "GARCIA, JUAN". Only used when nothing better fits.
  function looseRx(name) {
    const p = norm(name).split(' ').filter(x => x && !/^(JR|SR|II|III|IV)$/.test(x)); if (p.length < 2) return null;
    const f = rx(p[0]), rest = p.slice(1).filter(x => x.length > 2); if (!rest.length || p[0].length < 2) return null;
    const l = `(?:${[...new Set([...rest, p.slice(1).filter(x => x.length > 1).join('')])].map(rx).join('|')})`;
    return new RegExp(`\\b(?:${f}(?: [A-Z]+)? ${l}|${l}(?: [A-Z]+)? ${f})\\b`);
  }
  const codeRx = c => { c = norm(c); return c ? new RegExp(`\\b(?:EMPLOYEE|EMP|EE)(?: (?:NUMBER|NO|NUM|ID|CODE))? 0*${rx(c.replace(/^0+(?=.)/, ''))}\\b`) : null; };
  // A former employee can share a name with someone here now. A different number or middle initial on the stub means a person has to look.
  const otherNo = (p, t) => { const m = t.match(/\b(?:EMPLOYEE|EMP|EE)(?: (?:NUMBER|NO|NUM|ID|CODE))? 0*([A-Z]*\d[A-Z0-9]*)\b/); return !!(p.e.emp_code && m); };
  const otherMid = (p, t) => { if (!p.n.mid || p.n.mid.test(t)) return false; const q = norm(p.e.name).split(' '), f = rx(q[0]), l = rx(q[q.length - 1]); return new RegExp(`\\b(?:${f} [A-Z] ${l}|${l} ${f} [A-Z])\\b`).test(t); };
  function match(texts, people) {
    const P = people.map(e => ({ e, n: nameRx(e.name), l: looseRx(e.name), c: codeRx(e.emp_code) })), T = texts.map(norm);
    const pages = T.map(t => ({ t, byName: P.filter(p => p.n && p.n.any.test(t)), byLoose: P.filter(p => p.l && p.l.test(t)), byCode: P.filter(p => p.c && p.c.test(t)) }));
    // Someone whose name is on most pages signs the checks. Their name alone does not mean the stub is theirs.
    const count = new Map(); pages.forEach(g => g.byName.forEach(p => count.set(p, (count.get(p) || 0) + 1))); const signer = p => pages.length >= 4 && count.get(p) > pages.length * 0.6;
    return pages.map(({ t, byName, byLoose, byCode }) => {
      let names = byName.filter(p => !signer(p)); const both = byName.filter(p => byCode.includes(p));
      if (both.length === 1 && byCode.length === 1) return { emp: both[0].e, how: 'sure' };
      if (names.length > 1) { const act = names.filter(p => p.e.active); if (act.length && new Set(names.map(p => norm(p.e.name))).size === 1) names = act; }
      if (names.length > 1) { const m = names.filter(p => p.n.mid && p.n.mid.test(t)); if (m.length === 1 && names.every(p => p === m[0] || p.n.any.source.split(' ')[0] === m[0].n.any.source.split(' ')[0])) names = m; }
      if (names.length > 1) return { emp: null, how: 'many', who: names.map(p => p.e.name) };
      if (names.length === 1) return byCode.length && !byCode.includes(names[0]) ? { emp: null, how: 'clash', who: [names[0].e.name, byCode[0].e.name] } : { emp: names[0].e, how: byCode.length === 1 ? 'sure' : otherNo(names[0], t) ? 'diff' : otherMid(names[0], t) ? 'part' : 'name' };
      let part = byLoose.filter(p => !signer(p)); if (part.length > 1 && part.some(p => p.e.active)) part = part.filter(p => p.e.active);
      if (byCode.length === 1) return part.length && !part.includes(byCode[0]) ? { emp: null, how: 'clash', who: [part[0].e.name, byCode[0].e.name] } : { emp: byCode[0].e, how: part.length ? 'sure' : 'code' };
      if (part.length === 1) return { emp: part[0].e, how: 'part' };
      if (part.length > 1) return { emp: null, how: 'many', who: part.map(p => p.e.name) };
      return { emp: null, how: 'none' };
    });
  }
  const MON = 'jan feb mar apr may jun jul aug sep oct nov dec'.split(' '), DATE = /(?<![\d\/\-.])(\d{1,2})([\/\-.])(\d{1,2})\2(\d{4}|\d{2})(?![\d\/\-]|\.\d)|\b(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.? (\d{1,2}),? (\d{4})\b|\b(20\d\d)-(\d\d)-(\d\d)\b/gi;
  function datesIn(t) {   // every real date in some text, as yyyy-mm-dd
    const out = []; for (const m of String(t).matchAll(DATE)) { const [y, a, b] = m[8] ? [m[8], m[9], m[10]] : m[5] ? [m[7], MON.indexOf(m[5].toLowerCase()) + 1, m[6]] : [m[4].length === 2 ? '20' + m[4] : m[4], m[1], m[3]], d = `${y}-${String(a).padStart(2, '0')}-${String(b).padStart(2, '0')}`, x = new Date(d + 'T12:00:00'); if (!isNaN(x) && x.getDate() === +b && +y >= 2015 && x < Date.now() + 60 * 864e5) out.push({ d, at: m.index, end: m.index + m[0].length }); } return out;
  }
  const LABEL = /\b(?:pay(?:ment|roll)?|check|chk|ck|cheque|deposit|dep|advice|voucher|issue)\.?\s*(?:date|dt)\b|\bdate\s*(?:paid|of\s*(?:check|payment|deposit))\b|\bpay\s*day\b/i;
  function payDate(texts) {
    const c = {}; for (const t of texts) { const m = LABEL.exec(t); if (!m) continue; const e = m.index + m[0].length, n = datesIn(t).find(x => x.at >= e && x.at - e <= 40 && !/\d/.test(t.slice(e, x.at)) && !/period|begin|end|from|thru|through|hire|birth/i.test(t.slice(e, x.at))); if (n) c[n.d] = (c[n.d] || 0) + 1; }
    const best = Object.entries(c).sort((a, b) => b[1] - a[1])[0]; return best ? best[0] : '';
  }
  // Boxes and columns: put the words back where they sit on the page, then look beside the label and under it.
  function dateAt(items) {
    const it = items.filter(x => x.str && x.str.trim()).map(x => ({ s: x.str.trim(), x: x.transform[4], y: x.transform[5], w: x.width || 0, h: Math.abs(x.transform[3]) || x.height || 9 })).sort((a, b) => b.y - a.y || a.x - b.x), words = [];
    for (const a of it) { const p = words.find(b => Math.abs(b.y - a.y) < 2.5 && a.x >= b.x && a.x - (b.x + b.w) < Math.max(4, a.h * .6) && a.x - (b.x + b.w) > -2); if (p) { p.s += (a.x - (p.x + p.w) > .8 ? ' ' : '') + a.s; p.w = a.x + a.w - p.x; } else words.push({ ...a }); }
    const D = words.flatMap(w => { const l = datesIn(w.s); return l.map(x => ({ ...w, d: x.d, x: w.x + w.w * x.at / w.s.length, w: w.w * (x.end - x.at) / w.s.length })); }), L = [];
    for (const w of words) { const m = LABEL.exec(w.s); if (m) L.push({ ...w, x: w.x + w.w * m.index / w.s.length, w: w.w * m[0].length / w.s.length }); else if (/^(pay|check|deposit|advice|voucher|payment)$/i.test(w.s)) { const u = words.find(v => /^date$/i.test(v.s) && Math.abs(v.x + v.w / 2 - w.x - w.w / 2) < 25 && w.y - v.y > 0 && w.y - v.y < w.h * 2); if (u) L.push({ ...u, x: Math.min(u.x, w.x), w: Math.max(u.w, w.w) }); } }
    let best = null; for (const l of L) for (const d of D) { const right = Math.abs(l.y - d.y) < 4 && d.x >= l.x + l.w - 3 && d.x - l.x - l.w < 160 && !words.some(v => v.x > l.x + l.w && v.x + v.w <= d.x + 1 && Math.abs(v.y - l.y) < 4 && /[a-z]{3}/i.test(v.s)), down = l.y - d.y, under = down > 2 && down < 42 && d.x < l.x + l.w + 12 && d.x + d.w > l.x - 12, off = Math.abs(d.x + d.w / 2 - l.x - l.w / 2), left = Math.abs(l.y - d.y) < 4 && l.x - d.x - d.w > -3 && l.x - d.x - d.w < 25, score = right ? d.x - l.x - l.w : left ? 5 : under ? down + off * .5 : 1e9; if (score < 1e9 && (!best || score < best.score)) best = { d: d.d, score }; }
    return best ? best.d : '';
  }
  function lastDate(t) { const l = datesIn(t).map(x => x.d).sort(); return l[l.length - 1] || ''; }   // a pay date normally comes after the week it pays for
  const hasSsn = t => /(^|[^\d-])\d{3}[- ]\d{2}[- ]\d{4}(?![\d-])/.test(t), hasAcct = t => /(?:account|acct)[^\dX*]{0,25}\d{6,17}\b/i.test(t);
  window.PayStubs = { match, payDate, dateAt, lastDate, datesIn, hasSsn, hasAcct };

  /* ---------- read the PDF ---------- */
  const script = src => new Promise((ok, no) => { const s = document.createElement('script'); s.src = src; s.onload = ok; s.onerror = () => no(new Error('The PDF reader could not load. Check your internet and try again.')); document.head.append(s); });
  $('ps-pick').onclick = () => { $('ps-file').value = ''; $('ps-file').click(); };
  $('ps-file').onchange = () => { const f = [...$('ps-file').files]; if (f.length) busy($('ps-pick'), $('ps-err'), () => load(f)); };
  const nameDate = n => { let m = n.match(/(20\d\d)[-_. ]?(\d\d)[-_. ]?(\d\d)(?!\d)/), y, a, b; if (m) [, y, a, b] = m; else if ((m = n.match(/(?:^|\D)(\d{1,2})[-_. ](\d{1,2})[-_. ](\d{4}|\d\d)(?!\d)/))) { [, a, b, y] = m; if (y.length === 2) y = '20' + y; } else return ''; const d = `${y}-${a.padStart(2, '0')}-${b.padStart(2, '0')}`; return +a <= 12 && +b <= 31 && !isNaN(new Date(d + 'T12:00:00')) ? d : ''; };
  async function load(files) {
    const say = t => { $('ps-review').innerHTML = `<p class="muted" role="status">${esc(t)}</p>`; };
    try {
      say('Reading…');
      const v = await sb.from('pay_stubs').select('id').limit(1); if (v.error) throw new Error(isNo(v.error) ? 'Run the database update first (the yellow bar at the top).' : v.error.message);
      const e = await sb.from('employees').select('id,name,emp_code,active,pending,has_pin,has_ssn4').order('name'); if (e.error) throw e.error; emps = e.data;
      if (!window.pdfjsLib) await script(PDFJS + 'pdf.min.js'); pdfjsLib.GlobalWorkerOptions.workerSrc = PDFJS + 'pdf.worker.min.js';
      const F = [], pages = [];   // pages: every page of every file, in order
      for (const [k, file] of files.entries()) {
        const at = files.length > 1 ? `File ${k + 1} of ${files.length}, ` : ''; let doc; const f = { file, k, ssn: [], acct: [], bad: '' }; F.push(f);
        try { doc = await pdfjsLib.getDocument({ data: await file.arrayBuffer() }).promise; } catch (x) { f.bad = /password/i.test(x.name + x.message) ? 'has a password. Save it from Foundation without one.' : 'could not be read. Make sure it is a PDF.'; if (files.length === 1) throw new Error('That file ' + f.bad); continue; }
        for (let i = 1; i <= doc.numPages; i++) { if (i === 1 || i % 10 === 0) say(`${at}page ${i} of ${doc.numPages}…`); const pg = await doc.getPage(i), c = await pg.getTextContent(), t = c.items.map(x => x.str + (x.hasEOL ? '\n' : ' ')).join(''); pg.cleanup(); if (hasSsn(t)) f.ssn.push(i - 1); if (hasAcct(t)) f.acct.push(i - 1); pages.push({ f, i: i - 1, t, date: dateAt(c.items) || payDate([t]), last: lastDate(t) }); }
        const mine = pages.filter(p => p.f === f); f.blank = mine.every(p => p.t.trim().length < 20); const ds = new Set(mine.map(p => p.date).filter(Boolean)), only = ds.size === 1 ? [...ds][0] : ds.size ? '' : nameDate(file.name); if (only) mine.forEach(p => { p.date = p.date || only; }); else mine.forEach(p => { if (!p.date && p.last) { p.date = p.last; p.guess = true; } else if (p.date && p.last > p.date) p.guess = true; });
        await doc.destroy();
      }
      const hits = match(pages.map(p => p.t), emps), groups = [];
      hits.forEach((h, n) => { const p = pages[n], g = groups[groups.length - 1], next = g && g.f === p.f && g.pages[g.pages.length - 1] === p.i - 1;
        if (next && h.emp && g.emp === h.emp.id && (!p.date || p.date === g.date)) { g.pages.push(p.i); g.t += p.t; if (h.how === 'name' && g.how === 'code') g.how = 'name'; }
        else groups.push({ f: p.f, pages: [p.i], emp: h.emp ? h.emp.id : '', how: h.how, who: h.who, date: p.date, guess: p.guess, t: p.t }); });
      for (const g of groups) { const p = emps.find(x => x.id === g.emp); if (p && (!p.active || p.pending)) { g.gone = p.name; g.emp = 'skip'; } else if (g.how === 'none') g.emp = 'skip'; }   // not here, or not on the Employee list
      const have = new Set((await all()).map(r => r.employee_id + '|' + r.pay_date)), u = await sb.rpc('po_storage_used');
      cur = { F, groups, have, open: new Set(), used: u.error || u.data == null ? null : Number(u.data) }; await guess(); draw();
    } catch (x) { cur = null; $('ps-review').innerHTML = ''; throw x; }
  }
  async function guess() { const g = cur.groups.filter(x => x.emp && x.emp !== 'skip'), pick = [g[0], g[g.length >> 1], g[g.length - 1]].filter(Boolean); let n = 0; for (const x of pick) n += (await bytes(x)).length; cur.each = pick.length ? n / pick.length : 0; }   // about how big one stub is
  const HOW = { diff: ['', 'Name matches, but the number is different. Check it'], part: ['', 'Part of the name matches. Check it'], sure: ['ok', 'Name and number match'], name: ['ok', 'Name matches'], code: ['', 'Only the number matches. Check it'], many: ['bad', 'Could be more than one person'], clash: ['bad', 'Name and number don\'t agree'], none: ['', 'Not on your Employee list'] };
  async function bytes(g) { const f = g.f; if (!f.src) { cur && cur.F.forEach(x => { if (x !== f) x.src = null; }); f.src = await PDFLib.PDFDocument.load(await f.file.arrayBuffer(), { ignoreEncryption: true }); } const d = await PDFLib.PDFDocument.create(); (await d.copyPages(f.src, g.pages)).forEach(p => d.addPage(p)); d.setTitle('Pay stub'); return d.save(); }
  const again = g => g.emp && g.emp !== 'skip' && cur.have.has(g.emp + '|' + g.date), left = g => !g.emp && !g.f.ssn.length, ready = g => g.emp && g.emp !== 'skip' && g.date && !again(g) && !g.f.ssn.length;
  function draw() {
    { const seen = new Set(); for (const g of cur.groups) { if (g.twice) { g.twice = false; g.emp = g.was; } if (!g.emp || g.emp === 'skip') continue; const k = [g.emp, g.date, g.t.replace(/\s+/g, '')].join('|'); if (seen.has(k)) { g.twice = true; g.was = g.emp; g.emp = 'skip'; } seen.add(k); } }   // the same stub picked twice, or in two files
    const act = emps.filter(e => e.active && !e.pending), G = cur.groups, many = cur.F.length > 1, going = G.filter(ready), need = G.filter(left), noDate = G.filter(g => g.emp && g.emp !== 'skip' && !g.date && !g.f.ssn.length), out = G.filter(g => g.emp === 'skip' && !g.f.ssn.length);
    const who = id => emps.find(e => e.id === id) || {}, people = new Set(going.map(g => g.emp)), noIn = [...people].map(who).filter(e => !e.has_pin || !e.has_ssn4), pg = a => a.slice(0, 8).map(i => i + 1).join(', ') + (a.length > 8 ? ` and ${a.length - 8} more` : ''), dates = [...new Set(G.filter(g => g.date).map(g => g.date))].sort().reverse(), mb = cur.each * going.length;
    const pageNo = g => (g.pages.length > 1 ? `${g.pages[0] + 1}–${g.pages[g.pages.length - 1] + 1}` : g.pages[0] + 1) + (many ? `<div class="small muted" style="max-width:150px;overflow-wrap:anywhere">${esc(g.f.file.name)}</div>` : '');
    const why = g => g.picked ? '<span class="pill ok">You picked</span>' : g.twice ? '<span class="pill">Same stub is in here twice</span>' : g.gone ? `<span class="pill">${esc(g.gone)} is not active. Mail or hand them theirs</span>` : `<span class="pill ${HOW[g.how][0]}">${HOW[g.how][1]}</span>`;
    const row = (g, sel) => { const i = G.indexOf(g); return `<tr><td>${pageNo(g)}</td><td>${sel || g.edit ? `<select data-g="${i}" aria-label="Whose stub is page ${g.pages[0] + 1}"><option value="">Pick a person…</option><option value="skip" ${g.emp === 'skip' ? 'selected' : ''}>Leave this one out</option>${act.map(e => `<option value="${e.id}" ${e.id === g.emp ? 'selected' : ''}>${esc(e.name)}${e.emp_code ? ` (${esc(e.emp_code)})` : ''}</option>`).join('')}</select>` : g.emp === 'skip' ? `<span class="muted">Left out</span> <button class="sm sec" data-edit1="${i}">Pick…</button>` : `<b>${esc(who(g.emp).name)}</b> <button class="sm sec" data-edit1="${i}">Change</button>`}</td>
      <td>${why(g)}${g.who && !g.picked ? `<div class="small muted">${g.who.slice(0, 3).map(esc).join(', ')}</div>` : ''}${again(g) ? '<div><span class="pill">Already posted, so it will be skipped</span></div>' : ''}</td><td><button class="sm sec" data-see="${i}">View</button></td></tr>`; };
    const table = (l, sel) => `<div class="scroll"><table><tr><th>Page</th><th>Whose stub</th><th></th><th></th></tr>${l.map(g => row(g, sel)).join('')}</table></div>`;
    const fold = (k, title, l) => l.length ? `<details data-fold="${k}" ${cur.open.has(k) ? 'open' : ''} style="margin-top:10px"><summary><b>${title}</b></summary>${cur.open.has(k) ? table(l) : ''}</details>` : '';
    const ssn = cur.F.filter(f => f.ssn.length), acct = cur.F.filter(f => f.acct.length && !f.ssn.length), over = cur.used != null && cur.used + mb > 950 * 1048576, weak = g => !g.picked && (g.how === 'code' || g.how === 'part' || g.how === 'diff'), soft = going.filter(weak), gs = going.filter(g => g.guess);
    $('ps-review').innerHTML = `<h2 style="margin-top:18px">${many ? cur.F.length + ' files' : esc(cur.F[0].file.name)}</h2>
      ${cur.F.filter(f => f.bad).map(f => `<div class="note bad"><b>${esc(f.file.name)}</b> ${f.bad}</div>`).join('')}
      ${ssn.map(f => `<div class="note bad"><b>${many ? esc(f.file.name) : 'This file'} shows full Social Security numbers</b> (page ${pg(f.ssn)}), so it can't be posted. In Foundation, change the stub to hide the SSN or show only the last 4, then save the PDF again.</div>`).join('')}
      ${cur.F.filter(f => f.blank && !f.bad).map(f => `<div class="note"><b>${many ? esc(f.file.name) : 'This PDF'} is a picture, so the names can't be read.</b> Save it straight from Foundation as a PDF instead of scanning it.</div>`).join('')}
      ${acct.length ? `<div class="note"><b>There may be a bank account number showing</b> on ${acct.slice(0, 4).map(f => `page ${pg(f.acct)}${many ? ' of ' + esc(f.file.name) : ''}`).join('; ')}${acct.length > 4 ? ` and ${acct.length - 4} more files` : ''}. View one. If the whole number is there, change the stub in Foundation to hide it.<label style="font-weight:400"><input type="checkbox" id="ps-okacct" style="width:auto" ${cur.okAcct ? 'checked' : ''}> I looked, and it's fine to post</label></div>` : ''}
      ${dates.length ? `<div class="scroll"><table><tr><th>Pay date</th><th>Ready</th><th>Already posted</th><th>Left out</th></tr>${dates.map(d => { const l = G.filter(g => g.date === d); return `<tr><td><input type="date" data-date="${d}" value="${d}" aria-label="Pay date ${mdy(d)}" style="max-width:180px"></td><td><b>${l.filter(ready).length}</b></td><td>${l.filter(again).length || ''}</td><td>${l.filter(g => g.emp === 'skip').length || ''}</td></tr>`; }).join('')}</table></div>` : ''}
      ${[...new Set(noDate.map(g => g.f))].map(f => `<div class="note"><b>No pay date found</b> on ${noDate.filter(g => g.f === f).length} stub${noDate.filter(g => g.f === f).length === 1 ? '' : 's'} in ${esc(f.file.name)}. <label style="max-width:220px">Pay date<input type="date" data-nodate="${f.k}"></label></div>`).join('')}
      ${gs.length ? `<div class="note"><b>Check the pay date${new Set(gs.map(g => g.date)).size === 1 ? '' : 's'}.</b> The stubs aren't clear about which date is the pay date. This is what I picked: ${[...new Set(gs.map(g => g.date))].sort().reverse().slice(0, 12).map(d => `${mdy(d)} <button class="sm sec" data-see="${G.indexOf(gs.find(g => g.date === d))}">View one</button>`).join(', ')}${new Set(gs.map(g => g.date)).size > 12 ? ' and more' : ''}. If one is wrong, change it in the table above.<label style="font-weight:400"><input type="checkbox" id="ps-okdate" style="width:auto" ${cur.okDate ? 'checked' : ''}> I looked, and the pay dates are right</label></div>` : ''}
      ${noIn.length ? `<div class="note">These people can't sign in until you add a PIN or the last 4 of their SSN on the Employee list: ${noIn.map(e => esc(e.name)).join(', ')}</div>` : ''}
      ${need.length ? `<h2 style="margin-top:18px;color:var(--bad)">${need.length} need${need.length === 1 ? 's' : ''} you to pick a person</h2><button class="sm sec" id="ps-skipall">Leave ${need.length === 1 ? 'it' : 'all of these'} out</button>${table(need.slice(0, 60), true)}${need.length > 60 ? `<p class="small muted">${need.length - 60} more after these.</p>` : ''}` : ''}
      ${soft.length ? `<div class="note"><b>${soft.length} stub${soft.length === 1 ? '' : 's'} to look over.</b> The name or number doesn't match all the way. It could be someone else with a similar name, like a person who used to work here. ${[...new Set(soft.map(g => who(g.emp).name))].slice(0, 12).map(esc).join(', ')}${fold('weak', 'Show them', soft)}<label style="font-weight:400"><input type="checkbox" id="ps-okweak" style="width:auto" ${cur.okWeak ? 'checked' : ''}> I looked, and these are right</label></div>` : ''}
      ${fold('out', `Left out: ${out.length} stub${out.length === 1 ? '' : 's'} for people who aren't on your Employee list or aren't active`, out)}
      ${dates.map(d => fold('d' + d, `${mdy(d)}: ${G.filter(g => g.date === d && g.emp && g.emp !== 'skip').length} matched`, G.filter(g => g.date === d && g.emp && g.emp !== 'skip'))).join('')}
      ${over ? `<div class="note bad"><b>That is too much for the free Supabase plan.</b> You have about ${size(cur.used)} stored now, and these add about ${size(mb)}. The free plan holds about 1 GB. Load fewer pay dates, or move to the Pro plan first.<label style="font-weight:400"><input type="checkbox" id="ps-pro" style="width:auto" ${cur.pro ? 'checked' : ''}> We are on the Pro plan</label></div>` : ''}
      <div class="err" id="ps-rerr"></div><div style="margin-top:12px"><button class="sm" id="ps-go" style="padding:10px 18px" ${going.length && !need.length && !noDate.length && (!acct.length || cur.okAcct) && (!soft.length || cur.okWeak) && (!gs.length || cur.okDate) && (!over || cur.pro) ? '' : 'disabled'}>Release ${going.length.toLocaleString()} stub${going.length === 1 ? '' : 's'} to ${people.size} ${people.size === 1 ? 'person' : 'people'}</button><button class="sm sec" id="ps-cancel" style="padding:10px 18px">Cancel</button></div>
      <p class="small muted">About ${size(mb)}. Nobody can see anything until you click Release.</p>`;
    const Q = (s, fn) => $('ps-review').querySelectorAll(s).forEach(fn);
    Q('[data-fold]', d => d.ontoggle = () => { const k = d.dataset.fold; if (d.open === cur.open.has(k)) return; d.open ? cur.open.add(k) : cur.open.delete(k); if (d.open) draw(); });
    Q('[data-edit1]', b => b.onclick = () => { G[b.dataset.edit1].edit = true; draw(); });
    Q('[data-g]', s => s.onchange = () => { const g = G[s.dataset.g], v = s.value, same = g.how === 'clash' && !g.picked ? G.filter(x => x.how === 'clash' && !x.emp && x.who.join() === g.who.join()) : [g]; for (const x of same.includes(g) ? same : [g]) { x.twice = false; x.emp = v; x.picked = !!v && v !== 'skip'; x.edit = false; } draw(); });
    Q('[data-see]', b => b.onclick = () => { const w = window.open('', '_blank'); busy(b, $('ps-rerr'), async () => { const u = URL.createObjectURL(new Blob([await bytes(G[b.dataset.see])], { type: 'application/pdf' })); if (w) w.location = u; else throw new Error('Your browser blocked the window. Allow pop-ups for this site.'); setTimeout(() => URL.revokeObjectURL(u), 120000); }); });
    Q('[data-date]', n => n.onchange = () => { if (!n.value) return; G.forEach(g => { if (g.date === n.dataset.date) { g.date = n.value; g.guess = false; } }); draw(); });
    Q('[data-nodate]', n => n.onchange = () => { if (!n.value) return; G.forEach(g => { if (g.f.k === +n.dataset.nodate && !g.date) g.date = n.value; }); draw(); });
    if ($('ps-skipall')) $('ps-skipall').onclick = () => { need.forEach(g => { g.emp = 'skip'; }); draw(); };
    if ($('ps-okdate')) $('ps-okdate').onchange = ev => { cur.okDate = ev.target.checked; draw(); };
    if ($('ps-okacct')) $('ps-okacct').onchange = ev => { cur.okAcct = ev.target.checked; draw(); };
    if ($('ps-okweak')) $('ps-okweak').onchange = ev => { cur.okWeak = ev.target.checked; draw(); };
    if ($('ps-pro')) $('ps-pro').onchange = ev => { cur.pro = ev.target.checked; draw(); };
    $('ps-cancel').onclick = () => { if (cur.sending) return; cur = null; $('ps-review').innerHTML = ''; $('ps-pick').disabled = false; };
    $('ps-go').onclick = () => release(going);
  }
  async function release(going) {
    const by = new Map(); for (const g of going) by.set(g.date, (by.get(g.date) || []).concat(g)); const ds = [...by.keys()].sort(), late = ds.find(d => (new Date(d + 'T12:00:00') - Date.now()) / 864e5 > 14);
    if (late && !confirm(`One pay date is ${mdy(late)}, which is more than two weeks away. Is that right?`)) return;
    if (!confirm(`Release ${going.length.toLocaleString()} pay stub${going.length === 1 ? '' : 's'} for ${ds.length === 1 ? mdy(ds[0]) : `${ds.length} pay dates, ${mdy(ds[0])} to ${mdy(ds[ds.length - 1])}`}? Each person will see their own right away.`)) return;
    const btn = $('ps-go'); cur.sending = true; $('ps-review').querySelectorAll('select,button,input').forEach(x => x.disabled = true); $('ps-pick').disabled = true; $('ps-rerr').textContent = ''; let done = 0, days = 0, put = [];
    try {   // one pay date at a time: store its files first, then list them together, so a payday is either all there or not there
      for (const d of ds) {
        const batch = uid(), rows = [], q = [...by.get(d)]; put = []; let stop = null;
        const save = async (g, b) => { const path = `${batch}/${uid()}.pdf`, up = await sb.storage.from(BUCKET).upload(path, new Blob([b], { type: 'application/pdf' }), { contentType: 'application/pdf', upsert: false }); if (up.error) throw up.error; put.push(path); rows.push({ employee_id: g.emp, pay_date: d, batch, path, size: b.length, pages: g.pages.length, released_at: new Date().toISOString() }); btn.textContent = `Saving ${(done + rows.length).toLocaleString()} of ${going.length.toLocaleString()}…`; };
        const live = new Set(); for (const g of q) { const b = await bytes(g); if (stop) break; const p = save(g, b).catch(e => { stop = stop || e; }).finally(() => live.delete(p)); live.add(p); if (live.size >= 4) await Promise.race(live); }
        await Promise.all(live); if (stop) throw stop;
        for (let i = 0; i < rows.length; i += 500) { const r = await sb.from('pay_stubs').insert(rows.slice(i, i + 500)); if (r.error) { if (i) await sb.from('pay_stubs').delete().eq('batch', batch); throw r.error; } }
        put = []; done += rows.length; days++; rows.forEach(r => cur.have.add(r.employee_id + '|' + d));
      }
      cur = null; $('ps-review').innerHTML = `<div class="note" style="background:#f0fdf4;border-color:#86efac"><b>Released.</b> ${done.toLocaleString()} pay stub${done === 1 ? '' : 's'} for ${ds.length === 1 ? mdy(ds[0]) : ds.length + ' pay dates'}.</div>`; $('ps-pick').disabled = false; list();
    } catch (x) { if (put.length) await sb.storage.from(BUCKET).remove(put).catch(() => { }); cur.sending = false; $('ps-pick').disabled = false; draw(); $('ps-rerr').textContent = `${done ? `${days} pay date${days === 1 ? '' : 's'} went up. The rest did not. ` : 'Nothing was released. '}${x.message || x} Click Release to ${done ? 'finish' : 'try again'}.`; if (done) list(); }
  }

  /* ---------- posted payrolls ---------- */
  async function all() { const out = []; for (let i = 0; ; i += 1000) { const r = await sb.from('pay_stubs').select('id,employee_id,pay_date,batch,path,size,released_at,opened_at,uploaded_at,employees(name)').order('pay_date', { ascending: false }).order('id').range(i, i + 999); if (r.error) throw r.error; out.push(...r.data); if (r.data.length < 1000) return out; } }
  async function list() {
    $('ps-lerr').textContent = ''; let rows; try { rows = await all(); } catch (e) { $('ps-list').innerHTML = isNo(e) ? '<p class="muted">Run the database update first (the yellow bar at the top).</p>' : ''; if (!isNo(e)) $('ps-lerr').textContent = e.message; return; }
    const by = new Map(); for (const r of rows) by.set(r.batch, (by.get(r.batch) || []).concat(r));
    $('ps-list').innerHTML = by.size ? `<div class="scroll"><table><tr><th>Pay date</th><th>Stubs</th><th>Opened</th><th></th></tr>${[...by].map(([b, l]) => { const on = l.filter(r => r.released_at).length; return `<tr><td><b>${mdy(l[0].pay_date)}</b><div class="small muted">Loaded ${new Date(l[0].uploaded_at).toLocaleDateString()}</div></td><td>${l.length}${on ? '' : ' <span class="pill bad">Taken back</span>'}</td><td>${l.filter(r => r.opened_at).length} of ${l.length}</td><td style="white-space:nowrap"><button class="sm sec" data-people="${b}">People</button><button class="sm sec" data-flip="${b}">${on ? 'Take back' : 'Release again'}</button><button class="sm bad" data-gone="${b}">Delete</button></td></tr><tr data-in="${b}" hidden><td colspan="4"></td></tr>`; }).join('')}</table></div><p class="small muted">Pay stubs are using ${size(rows.reduce((t, r) => t + (Number(r.size) || 0), 0))} of storage.</p>` : '<p class="muted">Nothing posted yet.</p>';
    const q = (s, fn) => $('ps-list').querySelectorAll(s).forEach(fn);
    q('[data-people]', b => b.onclick = () => { const tr = $('ps-list').querySelector(`[data-in="${b.dataset.people}"]`); tr.hidden = !tr.hidden; if (tr.hidden) return;
      tr.firstElementChild.innerHTML = by.get(b.dataset.people).sort((x, y) => (x.employees ? x.employees.name : '').localeCompare(y.employees ? y.employees.name : '')).map(r => `<div style="display:flex;gap:10px;align-items:center;padding:4px 0"><span style="flex:1">${esc(r.employees ? r.employees.name : '')} <span class="small muted">${r.opened_at ? 'opened ' + new Date(r.opened_at).toLocaleDateString() : 'not opened yet'}</span></span><button class="sm sec" data-view1="${r.id}">View</button><button class="sm bad" data-del1="${r.id}">Delete</button></div>`).join('');
      tr.querySelectorAll('[data-view1]').forEach(v => v.onclick = () => { const w = window.open('', '_blank'); busy(v, $('ps-lerr'), async () => { const s = await sb.storage.from(BUCKET).createSignedUrl(rows.find(r => r.id === v.dataset.view1).path, 120); if (s.error) { if (w) w.close(); throw s.error; } if (w) w.location = s.data.signedUrl; else location.href = s.data.signedUrl; }); });
      tr.querySelectorAll('[data-del1]').forEach(v => v.onclick = () => { const r = rows.find(x => x.id === v.dataset.del1); if (confirm(`Delete ${r.employees ? r.employees.name : 'this person'}'s pay stub for ${mdy(r.pay_date)}? They won't see it anymore. Foundation still has the original.`)) busy(v, $('ps-lerr'), () => drop([r])); }); });
    q('[data-flip]', b => b.onclick = () => { const l = by.get(b.dataset.flip), on = l.some(r => r.released_at); if (!confirm(on ? `Take back the ${mdy(l[0].pay_date)} pay stubs? Nobody will see them until you release them again.` : `Release the ${mdy(l[0].pay_date)} pay stubs again?`)) return; busy(b, $('ps-lerr'), async () => { const r = await sb.from('pay_stubs').update({ released_at: on ? null : new Date().toISOString() }).eq('batch', b.dataset.flip); if (r.error) throw r.error; await list(); }); });
    q('[data-gone]', b => b.onclick = () => { const l = by.get(b.dataset.gone); if (confirm(`Delete all ${l.length} pay stubs for ${mdy(l[0].pay_date)}? Employees won't see them anymore. This can't be undone, but Foundation still has the originals.`)) busy(b, $('ps-lerr'), () => drop(l)); });
  }
  async function drop(l) { for (let i = 0; i < l.length; i += 100) { const c = l.slice(i, i + 100), s = await sb.storage.from(BUCKET).remove(c.map(r => r.path)); if (s.error) throw s.error; const r = await sb.from('pay_stubs').delete().in('id', c.map(x => x.id)); if (r.error) throw r.error; } await list(); }
})();
