/* Suggestions under a text input, picked with the mouse or the arrow keys and Enter.
   suggest(input, items, opts): items = [[value, note], ...], note e.g. "12 devices".
   opts.multi: the input holds a comma-separated list; suggestions complete the last entry and skip ones already in it.
   opts.onPick(value): called after a pick (e.g. to add a tag chip straight away). */
function suggest(input, items, opts) {
  opts = opts || {};
  const box = document.createElement('div');
  box.className = 'suggest'; box.hidden = true; box.setAttribute('role', 'listbox');
  input.setAttribute('autocomplete', 'off'); input.setAttribute('aria-autocomplete', 'list');
  input.parentNode.style.position = input.parentNode.style.position || 'relative';
  input.insertAdjacentElement('afterend', box);
  let shown = [], active = -1;
  const parts = () => input.value.split(',');
  const current = () => (opts.multi ? parts().pop() : input.value).trim().toLowerCase();
  function render() {
    const q = current(), used = opts.multi ? parts().slice(0, -1).map(s => s.trim().toLowerCase()) : [];
    const starts = [], has = [];
    for (const it of items) {
      const v = String(it[0]).toLowerCase();
      if (used.includes(v) || (q && v === q)) continue;
      if (!q || v.startsWith(q)) starts.push(it); else if (v.includes(q)) has.push(it);
    }
    shown = starts.concat(has).slice(0, 10); active = -1;
    box.innerHTML = '';
    for (const [i, it] of shown.entries()) {
      const d = document.createElement('div');
      d.className = 'opt'; d.setAttribute('role', 'option');
      d.textContent = it[0];
      if (it[1]) { const s = document.createElement('span'); s.className = 'muted'; s.textContent = it[1]; d.appendChild(s); }
      d.addEventListener('mousedown', (e) => { e.preventDefault(); pick(i); });
      box.appendChild(d);
    }
    box.style.top = (input.offsetTop + input.offsetHeight) + 'px';
    box.style.left = input.offsetLeft + 'px';
    box.style.minWidth = input.offsetWidth + 'px';
    box.hidden = !shown.length || document.activeElement !== input;
  }
  function pick(i) {
    const v = shown[i][0];
    if (opts.multi) { const p = parts(); p[p.length - 1] = (p.length > 1 ? ' ' : '') + v; input.value = p.join(',') + ', '; }
    else input.value = v;
    box.hidden = true;
    input.dispatchEvent(new Event('input', {bubbles: true}));
    if (opts.onPick) opts.onPick(v);
    if (opts.multi) render();
  }
  function mark() { for (const [i, el] of [...box.children].entries()) el.classList.toggle('on', i === active); }
  input.addEventListener('input', render);
  input.addEventListener('focus', render);
  input.addEventListener('blur', () => { box.hidden = true; });
  input.addEventListener('keydown', (e) => {    // capture: runs before the page's own Enter handler
    if (box.hidden) return;
    if (e.key === 'ArrowDown') { active = (active + 1) % shown.length; mark(); e.preventDefault(); }
    else if (e.key === 'ArrowUp') { active = (active - 1 + shown.length) % shown.length; mark(); e.preventDefault(); }
    else if (e.key === 'Enter' && active >= 0) { pick(active); e.preventDefault(); e.stopImmediatePropagation(); }
    else if (e.key === 'Escape') { box.hidden = true; e.stopPropagation(); }
  }, true);
}
