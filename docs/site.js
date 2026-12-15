'use strict';
const zh = document.documentElement.lang === 'zh-Hant';
for (const group of document.querySelectorAll('[data-tab-group]')) {
  group.hidden = false;
  const btns = [...group.querySelectorAll('button[data-tab]')];
  const panels = btns.map((b) => document.getElementById(b.dataset.tab)).filter(Boolean);
  const activate = (targetId) => {
    for (const b of btns) b.setAttribute('aria-pressed', String(b.dataset.tab === targetId));
    for (const p of panels) p.hidden = p.id !== targetId;
  };
  group.addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-tab]');
    if (btn) activate(btn.dataset.tab);
  });
  const def = group.dataset.defaultTab || (btns[0] && btns[0].dataset.tab);
  if (def) activate(def);
}
if (navigator.clipboard) {
  for (const box of document.querySelectorAll('.command')) {
    const code = box.querySelector('code');
    if (!code) continue;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.textContent = zh ? '複製' : 'Copy';
    btn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(code.textContent);
        btn.textContent = zh ? '已複製' : 'Copied';
        setTimeout(() => { btn.textContent = zh ? '複製' : 'Copy'; }, 1800);
      } catch {
        btn.textContent = zh ? '請選取複製' : 'Select to copy';
      }
    });
    box.append(btn);
  }
}
const navLinks = [...document.querySelectorAll('aside nav a[href^="#"]')];
if ('IntersectionObserver' in window && navLinks.length) {
  const map = new Map();
  for (const a of navLinks) {
    const sec = document.getElementById(a.getAttribute('href').slice(1));
    if (sec) map.set(sec, a);
  }
  const io = new IntersectionObserver((entries) => {
    for (const entry of entries) {
      if (!entry.isIntersecting) continue;
      for (const a of navLinks) a.removeAttribute('aria-current');
      const active = map.get(entry.target);
      if (active) active.setAttribute('aria-current', 'true');
    }
  }, { rootMargin: '-15% 0px -70% 0px' });
  for (const sec of map.keys()) io.observe(sec);
}
