// Client-side instant search, cross-page documentation index, scroll-spy left sidebar, and mobile arrow rail for /docs/.
const searchInput = document.getElementById('docs-search');
const clearBtn = document.getElementById('docs-search-clear');
const statusEl = document.getElementById('docs-search-status');
const crossResultsEl = document.getElementById('docs-cross-results');
const sections = Array.from(document.querySelectorAll('.docs-main > section[id]'));
const outlineLinks = Array.from(document.querySelectorAll('.docs-nav-list a[href^="#"]'));

const CROSS_PAGE_DOCS = [
  { title: 'Specification (1.0 & 1.1 actions)', url: '/spec/', keywords: 'spec yaml frontmatter schema deny_paths boundaries redaction actions guards_spec 1.0 1.1 grammar' },
  { title: 'Coding agents & YOLO mode setup', url: '/agents/', keywords: 'claude code codex opencode gemini cli copilot antigravity cursor cline hooks seatbelt bubblewrap lock yolo' },
  { title: 'Antigravity integration guide', url: '/agents/antigravity/', keywords: 'antigravity agy google gemini agent hooks setup' },
  { title: '10-language SDKs & packages', url: '/packages/', keywords: 'npm javascript typescript python pypi go rust cargo java jvm maven dotnet nuget csharp ruby gem php elixir mix c++ header homebrew docker' },
  { title: 'Open ecosystem catalog & PR submissions', url: '/catalog/', keywords: 'catalog plugins community presidio gliner gitleaks detect-secrets promptfoo nemo bubblewrap submit pull request governance' },
  { title: 'Split-chunk stream redaction', url: '/redaction/', keywords: 'streaming sse chunks lookahead holdback 256 password pii email iban credit card session vault' },
  { title: 'Self-hosting HTTP API & remote MCP', url: '/self-host/', keywords: 'self-host cloudflare worker docker api openapi mcp.guards.md remote http' },
  { title: 'Benchmarks & runtime latency tables', url: '/evals/#latency', keywords: 'evals benchmarks latency speed ms overhead 85 commands 3929 hook-calls' },
  { title: 'Browser GUARDS.md editor & validator', url: '/editor/', keywords: 'editor write validate test compiler presets stack' },
  { title: 'Frequently asked questions', url: '/faq/', keywords: 'faq questions troubleshooting node path downgrade' },
];

function filterDocs() {
  const q = (searchInput ? searchInput.value : '').trim().toLowerCase();
  if (clearBtn) clearBtn.hidden = !q;
  const terms = q.split(/\s+/).filter(Boolean);

  let matchedSections = 0;
  for (const sec of sections) {
    const text = (sec.textContent || '').toLowerCase();
    const ok = terms.length === 0 || terms.every((t) => text.includes(t));
    sec.hidden = !ok;
    if (ok) matchedSections += 1;
  }

  for (const link of outlineLinks) {
    const id = (link.getAttribute('href') || '').slice(1);
    const target = id ? document.getElementById(id) : null;
    const li = link.closest('li');
    if (li && target) li.hidden = target.hidden;
  }

  if (crossResultsEl) {
    if (!q) {
      crossResultsEl.hidden = true;
      crossResultsEl.replaceChildren();
    } else {
      const hits = CROSS_PAGE_DOCS.filter((p) => {
        const hay = `${p.title} ${p.keywords}`.toLowerCase();
        return terms.some((t) => hay.includes(t));
      }).slice(0, 5);
      crossResultsEl.replaceChildren();
      if (hits.length > 0) {
        const label = document.createElement('p');
        label.className = 'docs-cross-head';
        label.textContent = 'Matching reference pages:';
        const row = document.createElement('div');
        row.className = 'docs-cross-pills';
        for (const h of hits) {
          const a = document.createElement('a');
          a.className = 'plain-btn';
          a.href = h.url;
          a.textContent = h.title;
          row.appendChild(a);
        }
        crossResultsEl.append(label, row);
        crossResultsEl.hidden = false;
      } else {
        crossResultsEl.hidden = true;
      }
    }
  }

  if (statusEl) {
    statusEl.textContent = q
      ? `${matchedSections} of ${sections.length} setup sections match "${searchInput.value.trim()}"`
      : '';
    statusEl.hidden = !q;
  }
}

if (searchInput) {
  searchInput.addEventListener('input', filterDocs);
  if (clearBtn) {
    clearBtn.addEventListener('click', () => {
      searchInput.value = '';
      filterDocs();
      searchInput.focus();
    });
  }
  document.addEventListener('keydown', (ev) => {
    if (ev.key === '/' && document.activeElement !== searchInput && !/^(?:INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName || '')) {
      ev.preventDefault();
      searchInput.focus();
    } else if (ev.key === 'Escape' && document.activeElement === searchInput && searchInput.value) {
      searchInput.value = '';
      filterDocs();
    }
  });
}

// Highlight active section in left sidebar outline on scroll.
if ('IntersectionObserver' in window && sections.length > 0 && outlineLinks.length > 0) {
  const linkById = new Map(outlineLinks.map((a) => [(a.getAttribute('href') || '').slice(1), a]));
  const setCurrent = (id) => {
    for (const [key, a] of linkById.entries()) {
      a.classList.toggle('is-active', key === id);
    }
  };
  setCurrent(sections[0].id);
  const io = new IntersectionObserver(
    (entries) => {
      const visible = entries.filter((e) => e.isIntersecting).sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
      if (visible.length > 0) setCurrent(visible[0].target.id);
    },
    { rootMargin: '-88px 0px -62% 0px', threshold: [0, 0.15] },
  );
  sections.forEach((s) => io.observe(s));
}

// Mobile horizontal quick-jump pill rail with Left/Right arrow buttons.
const mobileRail = document.getElementById('docs-mobile-track');
const prevBtn = document.querySelector('[data-docs-prev]');
const nextBtn = document.querySelector('[data-docs-next]');
if (mobileRail && prevBtn && nextBtn) {
  const syncArrows = () => {
    const maxScroll = mobileRail.scrollWidth - mobileRail.clientWidth;
    const over = maxScroll > 4;
    prevBtn.hidden = !over;
    nextBtn.hidden = !over;
    prevBtn.disabled = mobileRail.scrollLeft <= 2;
    nextBtn.disabled = mobileRail.scrollLeft >= maxScroll - 2;
  };
  prevBtn.addEventListener('click', () => mobileRail.scrollBy({ left: -200, behavior: 'smooth' }));
  nextBtn.addEventListener('click', () => mobileRail.scrollBy({ left: 200, behavior: 'smooth' }));
  mobileRail.addEventListener('scroll', syncArrows, { passive: true });
  window.addEventListener('resize', syncArrows);
  window.requestAnimationFrame(syncArrows);
}
