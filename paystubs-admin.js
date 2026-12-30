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
      if (names.length === 1) return byCode.length && !byCode.includes(names[0]) ? { emp: null, how: 'clash', who: [names[0].e.name, byCode[0].e.name] } : { emp: names[0].e, how: byCode.length === 1 ? 'sure' : 'name' };
      let part = byLoose.filter(p => !signer(p)); if (part.length > 1 && part.some(p => p.e.active)) part = part.filter(p => p.e.active);
      if (byCode.length === 1) return part.length && !part.includes(byCode[0]) ? { emp: null, how: 'clash', who: [part[0].e.name, byCode[0].e.name] } : { emp: byCode[0].e, how: part.length ? 'sure' : 'code' };
      if (part.length === 1) return { emp: part[0].e, how: 'part' };
      if (part.length > 1) return { emp: null, how: 'many', who: part.map(p => p.e.name) };
      return { emp: null, how: 'none' };
    });
  }
  function payDate(texts) {
    const c = {}; for (const t of texts) { const m = t.match(/(?:pay|check|deposit|advice|payment)\s*date\D{0,40}?(\d{1,2})[\/\-](\d{1,2})[\/\-](\d{2,4})/i); if (m) { const y = m[3].length === 2 ? '20' + m[3] : m[3], d = `${y}-${m[1].padStart(2, '0')}-${m[2].padStart(2, '0')}`; if (!isNaN(new Date(d + 'T12:00:00'))) c[d] = (c[d] || 0) + 1; } }
    const best = Object.entries(c).sort((a, b) => b[1] - a[1])[0]; return best ? best[0] : '';
  }
  const hasSsn = t => /(^|[^\d-])\d{3}[- ]\d{2}[- ]\d{4}(?![\d-])/.test(t), hasAcct = t => /(?:account|acct)[^\dX*]{0,25}\d{6,17}\b/i.test(t);
  window.PayStubs = { match, payDate, hasSsn, hasAcct };

  /* ---------- read the PDF ---------- */
  const script = src => new Promise((ok, no) => { const s = document.createElement('script'); s.src = src; s.onload = ok; s.onerror = () => no(new Error('The PDF reader could not load. Check your internet and try again.')); document.head.append(s); });
  $('ps-pick').onclick = () => { $('ps-file').value = ''; $('ps-file').click(); };
  $('ps-file').onchange = () => { const f = $('ps-file').files[0]; if (f) busy($('ps-pick'), $('ps-err'), () => load(f)); };
  async function load(file) {
    const say = t => { $('ps-review').innerHTML = `<p class="muted" role="status">${esc(t)}</p>`; };
    try {
      say('Reading the PDF…');
      const v = await sb.from('pay_stubs').select('id').limit(1); if (v.error) throw new Error(isNo(v.error) ? 'Run the database update first (the yellow bar at the top).' : v.error.message);
      const e = await sb.from('employees').select('id,name,emp_code,active,pending,has_pin,has_ssn4').order('name'); if (e.error) throw e.error; emps = e.data;
      if (!window.pdfjsLib) await script(PDFJS + 'pdf.min.js'); pdfjsLib.GlobalWorkerOptions.workerSrc = PDFJS + 'pdf.worker.min.js';
      const buf = await file.arrayBuffer(); let doc;
      try { doc = await pdfjsLib.getDocument({ data: buf.slice(0) }).promise; } catch (x) { throw new Error(/password/i.test(x.name + x.message) ? 'That PDF has a password. Save it from Foundation without one.' : 'That file could not be read. Make sure it is a PDF.'); }
      const texts = []; for (let i = 1; i <= doc.numPages; i++) { if (i % 10 === 0) say(`Reading page ${i} of ${doc.numPages}…`); const c = await (await doc.getPage(i)).getTextContent(); texts.push(c.items.map(x => x.str + (x.hasEOL ? '\n' : ' ')).join('')); }
      doc.destroy(); const hits = match(texts, emps), groups = [];
      hits.forEach((h, i) => { const g = groups[groups.length - 1]; if (g && h.emp && g.emp === h.emp.id && g.pages[g.pages.length - 1] === i - 1) { g.pages.push(i); if (h.how === 'name' && g.how === 'code') g.how = 'name'; } else groups.push({ pages: [i], emp: h.emp ? h.emp.id : '', how: h.how, who: h.who }); });
      const src = await PDFLib.PDFDocument.load(buf, { ignoreEncryption: true });
      cur = { file, src, texts, groups, date: payDate(texts), have: new Set(), ssn: texts.map((t, i) => hasSsn(t) ? i : -1).filter(i => i >= 0), acct: texts.map((t, i) => hasAcct(t) ? i : -1).filter(i => i >= 0), blank: texts.every(t => t.trim().length < 20) };
      for (const g of groups) { const p = emps.find(x => x.id === g.emp); if (p && (!p.active || p.pending)) { g.gone = p.name; g.emp = 'skip'; } }
      await already(); draw();
    } catch (x) { cur = null; $('ps-review').innerHTML = ''; throw x; }
  }
  async function already() { cur.have = new Set(); if (!cur.date) return; const r = await sb.from('pay_stubs').select('employee_id').eq('pay_date', cur.date); if (r.error) throw r.error; cur.have = new Set(r.data.map(x => x.employee_id)); }
  const HOW = { part: ['', 'Part of the name matches. Check it'], sure: ['ok', 'Name and number match'], name: ['ok', 'Name matches'], code: ['', 'Only the number matches. Check it'], many: ['bad', 'Could be more than one person'], clash: ['bad', 'Name and number don\'t agree'], none: ['bad', 'No name found'] };
  async function bytes(g) { const d = await PDFLib.PDFDocument.create(); (await d.copyPages(cur.src, g.pages)).forEach(p => d.addPage(p)); d.setTitle('Pay stub'); return d.save(); }
  function draw() {
    const act = emps.filter(e => e.active && !e.pending), G = cur.groups, dup = new Map(); G.forEach(g => { if (g.emp && g.emp !== 'skip') dup.set(g.emp, (dup.get(g.emp) || 0) + 1); });
    const again = g => g.emp && g.emp !== 'skip' && cur.have.has(g.emp), left = G.filter(g => !g.emp).length, going = G.filter(g => g.emp && g.emp !== 'skip' && !again(g)), noIn = [...new Set(going.map(g => g.emp))].map(id => emps.find(e => e.id === id)).filter(e => !e.has_pin || !e.has_ssn4), pg = a => a.slice(0, 8).map(i => i + 1).join(', ') + (a.length > 8 ? ` and ${a.length - 8} more` : '');
    const rank = g => !g.emp ? 0 : g.how === 'code' || g.how === 'part' ? 1 : g.gone ? 2 : again(g) ? 3 : 4;
    const row = g => { const i = G.indexOf(g), h = HOW[g.how]; return `<tr><td>${g.pages.length > 1 ? `${g.pages[0] + 1}–${g.pages[g.pages.length - 1] + 1}` : g.pages[0] + 1}</td><td><select data-g="${i}" aria-label="Whose stub is page ${g.pages[0] + 1}"><option value="">Pick a person…</option><option value="skip" ${g.emp === 'skip' ? 'selected' : ''}>Leave this one out</option>${act.map(e => `<option value="${e.id}" ${e.id === g.emp ? 'selected' : ''}>${esc(e.name)}${e.emp_code ? ` (${esc(e.emp_code)})` : ''}</option>`).join('')}</select></td>
      <td>${g.picked ? '<span class="pill ok">You picked</span>' : g.gone ? `<span class="pill">${esc(g.gone)} is not active, so they can't sign in. Mail or hand them theirs</span>` : `<span class="pill ${h[0]}">${h[1]}</span>`}${g.who && !g.picked ? `<div class="small muted">${g.who.slice(0, 3).map(esc).join(', ')}</div>` : ''}${again(g) ? '<div><span class="pill">Already posted for this date, so it will be skipped</span></div>' : ''}${g.emp && g.emp !== 'skip' && dup.get(g.emp) > 1 ? '<div class="small muted">Has more than one stub in this file</div>' : ''}</td><td><button class="sm sec" data-see="${i}">View</button></td></tr>`; };
    const block = cur.ssn.length ? `<div class="note bad"><b>This file shows full Social Security numbers</b> (page ${pg(cur.ssn)}), so it can't be posted. In Foundation, change the stub to hide the SSN or show only the last 4, then save the PDF again.</div>` : '';
    $('ps-review').innerHTML = `<h2 style="margin-top:18px">${esc(cur.file.name)}</h2>${block}
      ${cur.blank ? '<div class="note"><b>This PDF is a picture, so the names can\'t be read.</b> Save it straight from Foundation as a PDF instead of scanning it. Or pick each person by hand below.</div>' : ''}
      ${cur.acct.length ? `<div class="note"><b>There may be a bank account number showing</b> on page ${pg(cur.acct)}. View one. If the whole number is there, change the stub in Foundation to hide it.<label style="font-weight:400"><input type="checkbox" id="ps-okacct" style="width:auto" ${cur.okAcct ? 'checked' : ''}> I looked, and it's fine to post</label></div>` : ''}
      <label for="ps-date" style="max-width:220px">Pay date<input type="date" id="ps-date" value="${esc(cur.date)}"></label>
      <p><b>${going.length} stub${going.length === 1 ? '' : 's'} ready.</b>${left ? ` <span style="color:var(--bad);font-weight:700">${left} need${left === 1 ? 's' : ''} you to pick a person.</span>` : ''} Check the list, and use View if you aren't sure.</p>
      ${noIn.length ? `<div class="note">These people can't sign in until you add a PIN or the last 4 of their SSN on the Employee list: ${noIn.map(e => esc(e.name)).join(', ')}</div>` : ''}
      <div class="scroll"><table><tr><th>Page</th><th>Whose stub</th><th></th><th></th></tr>${[...G].sort((a, b) => rank(a) - rank(b) || a.pages[0] - b.pages[0]).map(row).join('')}</table></div>
      <div class="err" id="ps-rerr"></div><div style="margin-top:12px"><button class="sm" id="ps-go" style="padding:10px 18px" ${going.length && !left && !cur.ssn.length && cur.date && (!cur.acct.length || cur.okAcct) ? '' : 'disabled'}>Release to ${new Set(going.map(g => g.emp)).size} people</button><button class="sm sec" id="ps-cancel" style="padding:10px 18px">Cancel</button></div>
      <p class="small muted">Nobody can see anything until you click Release.</p>`;
    $('ps-review').querySelectorAll('[data-g]').forEach(s => s.onchange = () => { const g = G[s.dataset.g]; g.emp = s.value; g.picked = !!s.value && s.value !== 'skip'; draw(); });
    $('ps-review').querySelectorAll('[data-see]').forEach(b => b.onclick = () => { const w = window.open('', '_blank'); busy(b, $('ps-rerr'), async () => { const u = URL.createObjectURL(new Blob([await bytes(G[b.dataset.see])], { type: 'application/pdf' })); if (w) w.location = u; else throw new Error('Your browser blocked the window. Allow pop-ups for this site.'); setTimeout(() => URL.revokeObjectURL(u), 120000); }); });
    if ($('ps-okacct')) $('ps-okacct').onchange = ev => { cur.okAcct = ev.target.checked; draw(); };
    $('ps-date').onchange = () => { cur.date = $('ps-date').value; busy($('ps-go'), $('ps-rerr'), async () => { await already(); }).then(draw); };
    $('ps-cancel').onclick = () => { if (cur.sending) return; cur = null; $('ps-review').innerHTML = ''; $('ps-pick').disabled = false; };
    $('ps-go').onclick = () => release(going);
  }
  async function release(going) {
    const d = cur.date, off = Math.round((new Date(d + 'T12:00:00') - Date.now()) / 864e5); if (off > 14 || off < -45) { if (!confirm(`The pay date is ${mdy(d)}. Is that right?`)) return; }
    if (!confirm(`Release ${going.length} pay stub${going.length === 1 ? '' : 's'} for ${mdy(d)}? Each person will see their own right away.`)) return;
    const btn = $('ps-go'), batch = uid(), rows = []; cur.sending = true; $('ps-review').querySelectorAll('select,button,input').forEach(x => x.disabled = true); $('ps-pick').disabled = true; $('ps-rerr').textContent = '';
    try {   // store every file first, then list them all at once: either the whole payroll shows or none of it
      for (const g of going) { btn.textContent = `Saving ${rows.length + 1} of ${going.length}…`; const b = await bytes(g), path = `${batch}/${uid()}.pdf`, up = await sb.storage.from(BUCKET).upload(path, new Blob([b], { type: 'application/pdf' }), { contentType: 'application/pdf', upsert: false }); if (up.error) throw up.error; rows.push({ employee_id: g.emp, pay_date: d, batch, path, size: b.length, pages: g.pages.length, released_at: new Date().toISOString() }); }
      const r = await sb.from('pay_stubs').insert(rows); if (r.error) throw r.error;
      cur = null; $('ps-review').innerHTML = `<div class="note" style="background:#f0fdf4;border-color:#86efac"><b>Released.</b> ${rows.length} pay stub${rows.length === 1 ? '' : 's'} for ${mdy(d)}.</div>`; $('ps-pick').disabled = false; list();
    } catch (x) { if (rows.length) await sb.storage.from(BUCKET).remove(rows.map(r => r.path)).catch(() => { }); cur.sending = false; $('ps-pick').disabled = false; draw(); $('ps-rerr').textContent = 'Nothing was released. ' + (x.message || x) + ' Try again.'; }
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
