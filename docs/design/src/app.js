// Atelier 界面规范 v3 · 原型交互：⌘B 侧栏、⌘K 命令面板、抽屉开关、Runbook 填入草稿
(() => {
  const $ = (s, r = document) => r.querySelector(s);
  const win = $('.win');
  const pal = $('#palette');
  const setPal = (open) => { if (pal) pal.hidden = !open; };
  document.addEventListener('click', (e) => {
    if (pal && e.target === pal) return setPal(false);
    const t = e.target.closest('[data-act]');
    if (!t) return;
    const act = t.dataset.act;
    if (act === 'sidebar' && win) win.classList.toggle('nosb');
    if (act === 'palette') setPal(true);
    if (act === 'toggle') {
      const el = $(t.dataset.target);
      if (el) { el.hidden = !el.hidden; t.classList.toggle('on', !el.hidden); }
    }
    if (act === 'close') { const el = $(t.dataset.target); if (el) el.hidden = true; const b = $(`[data-act="toggle"][data-target="${t.dataset.target}"]`); if (b) b.classList.remove('on'); }
    if (act === 'fill') {
      const box = $('#compose');
      if (!box) return;
      $('#compose-txt').textContent = t.dataset.cmd;
      $('#compose-from').textContent = t.dataset.from;
      const warn = $('#compose-warn');
      if (warn) warn.hidden = !t.dataset.warn;
      box.classList.add('draft');
      box.classList.remove('flash');
      void box.offsetWidth;
      box.classList.add('flash');
    }
  });
  document.addEventListener('keydown', (e) => {
    const mod = e.metaKey || e.ctrlKey;
    if (mod && e.key.toLowerCase() === 'k') { e.preventDefault(); setPal(pal.hidden); }
    if (mod && e.key.toLowerCase() === 'b') { e.preventDefault(); if (win) win.classList.toggle('nosb'); }
    if (e.key === 'Escape') setPal(false);
  });
})();
