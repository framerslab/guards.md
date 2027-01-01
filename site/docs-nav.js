// The documentation's list of pages and its search. Everything happens in the browser: the search reads one file of this site.
const side = document.querySelector('.docs-side');
if (side) {
  const key = side.querySelector('[data-docs-menu]');
  const form = side.querySelector('form');
  const query = side.querySelector('input');
  const said = side.querySelector('#docs-said');
  const results = side.querySelector('#docs-results');
  const nav = side.querySelector('#docs-nav');

  // On a narrow screen the list is closed until somebody asks for it.
  const open = (isOpen) => { side.toggleAttribute('data-open', isOpen); key.setAttribute('aria-expanded', String(isOpen)); };
  key.addEventListener('click', () => open(!side.hasAttribute('data-open')));
  nav.addEventListener('click', (event) => { if (event.target.closest('a[href^="#"]')) open(false); });

  let places = null;
  const load = () => (places ??= fetch(`/docs/search.json${new URL(import.meta.url).search}`).then((answer) => {
    if (!answer.ok) throw new Error(String(answer.status));
    return answer.json();
  }).then((list) => list.map((one) => ({ ...one, head: one.h.toLowerCase(), page: one.p.toLowerCase(), text: one.t.toLowerCase() }))).catch((error) => { places = null; throw error; }));

  const wordsOf = (text) => text.toLowerCase().split(/[^\p{L}\p{N}_.@/$-]+/u).filter((word) => word.length > 1 || /\d/.test(word)).slice(0, 8);
  function score(one, words, whole) {
    let sum = 0;
    for (const word of words) {
      const at = one.head.indexOf(word);
      const inText = one.text.indexOf(word);
      const inPage = one.page.includes(word);
      if (at === -1 && inText === -1 && !inPage) return 0;
      sum += at === 0 ? 9 : at > 0 ? 6 : 0;
      sum += inPage ? 3 : 0;
      if (inText !== -1) sum += 1 + Math.min(3, one.text.split(word).length - 2);
    }
    if (one.head.includes(whole)) sum += 12;
    else if (one.text.includes(whole)) sum += 5;
    return one.u.startsWith('/blog/') || one.u.startsWith('/docs/changelog/') ? sum * 0.6 : sum;
  }

  // The words around the first place that fits, with each word marked.
  function shown(text, words) {
    const low = text.toLowerCase();
    const first = Math.min(...words.map((word) => low.indexOf(word)).filter((n) => n !== -1), low.length);
    const from = first > 60 ? text.indexOf(' ', first - 50) + 1 : 0;
    const piece = text.slice(from, from + 130);
    const out = document.createElement('span');
    out.className = 'docs-piece';
    if (from > 0) out.append('… ');
    const parts = piece.split(new RegExp(`(${words.map((word) => word.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})`, 'i'));
    parts.forEach((part, i) => { if (i % 2) { const mark = document.createElement('mark'); mark.textContent = part; out.append(mark); } else if (part) out.append(part); });
    if (from + 130 < text.length) out.append(' …');
    return out;
  }

  let turn = 0;
  async function search() {
    const whole = query.value.trim().toLowerCase();
    const words = wordsOf(whole);
    const mine = (turn += 1);
    if (words.length === 0) { results.hidden = true; results.replaceChildren(); nav.hidden = false; said.textContent = ''; return; }
    let list;
    try { list = await load(); } catch { said.textContent = 'The search could not be loaded. Try again in a moment.'; return; }
    if (mine !== turn) return;
    const best = list.map((one) => [score(one, words, whole), one]).filter(([n]) => n > 0).sort((a, b) => b[0] - a[0]);
    results.replaceChildren(...best.slice(0, 12).map(([, one]) => {
      const item = document.createElement('li');
      const to = document.createElement('a');
      to.href = one.u;
      const head = document.createElement('strong');
      head.textContent = one.h;
      const page = document.createElement('span');
      page.className = 'docs-where';
      page.textContent = one.p;
      to.append(head, ...(one.h === one.p ? [] : [page]), shown(one.t, words));
      item.append(to);
      return item;
    }));
    results.hidden = best.length === 0;
    nav.hidden = best.length > 0;
    said.textContent = best.length === 0 ? `Nothing found for "${query.value.trim()}". Try one word, such as publish or sandbox.` : best.length > 12 ? `The best 12 of ${best.length} places` : best.length === 1 ? '1 place' : `${best.length} places`;
  }

  let wait;
  query.addEventListener('focus', () => { load().catch(() => {}); }, { once: true });
  query.addEventListener('input', () => { clearTimeout(wait); wait = setTimeout(search, 90); });
  form.addEventListener('submit', async (event) => { event.preventDefault(); clearTimeout(wait); await search(); results.querySelector('a')?.click(); });
  results.addEventListener('click', (event) => {
    // A result on this page: the list comes back, and the reader stands at the place.
    const to = event.target.closest('a');
    if (to && to.pathname === location.pathname) { query.value = ''; search(); open(false); }
  });
  side.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && query.value) { query.value = ''; search(); query.focus(); return; }
    if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
    const links = [...results.querySelectorAll('a')];
    if (results.hidden || links.length === 0) return;
    const at = links.indexOf(document.activeElement) + (event.key === 'ArrowDown' ? 1 : -1);
    event.preventDefault();
    (at < 0 ? query : links[Math.min(at, links.length - 1)]).focus();
  });
  document.addEventListener('keydown', (event) => {
    if (event.key !== '/' || event.ctrlKey || event.metaKey || event.altKey || event.target.closest('input, textarea, select, [contenteditable]')) return;
    event.preventDefault();
    query.focus();
  });
  const asked = new URLSearchParams(location.search).get('q');
  if (asked) { query.value = asked; search(); }

  // The part of the page that is being read is marked in the list.
  const here = new Map([...nav.querySelectorAll('.docs-here a')].map((to) => [to.hash.slice(1), to]));
  if (here.size > 0 && typeof IntersectionObserver === 'function') {
    const seen = new Set();
    const watch = new IntersectionObserver((changes) => {
      for (const one of changes) { if (one.isIntersecting) seen.add(one.target.id); else seen.delete(one.target.id); }
      const now = [...here.keys()].find((id) => seen.has(id));
      if (now) for (const [id, to] of here) { if (id === now) to.setAttribute('aria-current', 'location'); else to.removeAttribute('aria-current'); }
    }, { rootMargin: '-20% 0px -60% 0px' });
    for (const id of here.keys()) { const part = document.getElementById(id); if (part) watch.observe(part); }
  }
}
