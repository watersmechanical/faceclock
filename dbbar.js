/* The yellow "Database update needed" bar on the office pages other than the time clock.
   It compares the database with faceclock-setup.sql, so there is no version number to keep up here. */
(function () {
  let sql = null, need = 0, sb = null, busy = false;
  async function check() {
    if (busy) return; busy = true;
    try {
      if (!sql) { const r = await fetch('faceclock-setup.sql', { cache: 'no-cache' }); if (!r.ok) return; const t = (await r.text()).trim(), m = t.match(/fc_schema_version\(\)[^$]*\$\$\s*select\s+(\d+)\s*\$\$/i); if (!m) return; sql = t; need = Number(m[1]); }
      const v = await sb.rpc('fc_schema_version'); if (v.error && !/function|schema cache|PGRST202/i.test((v.error.code || '') + ' ' + v.error.message)) return;   // no internet is not a missing update
      show(!v.error && Number(v.data) >= need);
    } catch (e) { } finally { busy = false; }
  }
  function show(ok) {
    let d = document.getElementById('db-bar');
    if (ok) { if (d && !d.dataset.done) { d.dataset.done = '1'; d.style.background = '#dcfce7'; d.style.color = '#166534'; d.innerHTML = 'Database updated. <button type="button" class="sm">Reload this page</button>'; style(d); d.querySelector('button').onclick = () => location.reload(); } return; }
    if (d) return;
    d = document.createElement('div'); d.id = 'db-bar'; d.setAttribute('role', 'status'); d.style.cssText = 'background:#fef3c7;color:#92400e;padding:10px 20px;font-weight:600';
    d.innerHTML = 'Database update needed: tap <button type="button" class="sm">Copy database script</button>, then <a target="_blank" rel="noopener" style="color:inherit">open the SQL Editor in Supabase</a>, paste it and press Run. Some features won\'t work until then.';
    d.querySelector('a').href = 'https://supabase.com/dashboard/project/' + new URL(sb.supabaseUrl).hostname.split('.')[0] + '/sql/new'; style(d);
    d.querySelector('button').onclick = async e => { const b = e.target; let ok = false; try { await navigator.clipboard.writeText(sql); ok = true; } catch (x) { const t = document.createElement('textarea'); t.value = sql; document.body.appendChild(t); t.select(); try { ok = document.execCommand('copy'); } catch (y) { } t.remove(); }
      b.textContent = ok ? 'Copied' : 'Could not copy'; setTimeout(() => { b.textContent = 'Copy database script'; }, 3000); };
    const h = document.querySelector('header'); if (h) h.after(d);
  }
  const style = d => { d.querySelector('button').style.cssText = 'display:inline-block;width:auto;margin:0 4px;background:' + (d.dataset.done ? '#15803d' : '#b45309') + ';color:#fff'; };
  window.addEventListener('focus', () => { const d = document.getElementById('db-bar'); if (sb && d && !d.dataset.done) check(); });   // back from Supabase
  window.dbBar = client => { sb = client; check(); };
})();
