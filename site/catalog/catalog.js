// Client-side filter pills and instant search for /catalog/ (zero external dependencies).
const searchInput = document.getElementById('cat-search');
const filterBtns = Array.from(document.querySelectorAll('[data-cat-filter]'));
const rows = Array.from(document.querySelectorAll('[data-cat-tier]'));
const countEl = document.getElementById('cat-count');
const pkgSection = document.getElementById('packages');
const compSection = document.getElementById('complementary');

let activeFilter = 'all';

function applyCatalogFilter() {
  const q = (searchInput ? searchInput.value : '').trim().toLowerCase();
  let visible = 0;
  let visiblePkgs = 0;
  let visibleComp = 0;

  for (const row of rows) {
    const tier = row.getAttribute('data-cat-tier') || '';
    const hay = (row.getAttribute('data-cat-search') || row.textContent || '').toLowerCase();
    const tierOk = activeFilter === 'all' || tier === activeFilter;
    const queryOk = !q || hay.includes(q);
    const show = tierOk && queryOk;
    row.hidden = !show;
    if (show) {
      visible += 1;
      if (tier === 'complementary') visibleComp += 1;
      else visiblePkgs += 1;
    }
  }

  if (pkgSection) pkgSection.hidden = visiblePkgs === 0 && activeFilter === 'complementary';
  if (compSection) compSection.hidden = visibleComp === 0 && (activeFilter === 'reference' || activeFilter === 'optional-plugin');
  if (countEl) {
    countEl.textContent = q || activeFilter !== 'all'
      ? `Showing ${visible} of ${rows.length} entries`
      : `${rows.length} verified open-source entries`;
  }
}

filterBtns.forEach((btn) => {
  btn.addEventListener('click', () => {
    activeFilter = btn.getAttribute('data-cat-filter') || 'all';
    filterBtns.forEach((b) => b.setAttribute('aria-pressed', String(b === btn)));
    applyCatalogFilter();
  });
});

if (searchInput) {
  searchInput.addEventListener('input', applyCatalogFilter);
  document.addEventListener('keydown', (ev) => {
    if (ev.key === '/' && document.activeElement !== searchInput && !/^(?:INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName || '')) {
      ev.preventDefault();
      searchInput.focus();
    }
  });
}
