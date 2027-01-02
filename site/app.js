// Shared by every page: the menu, copy buttons, wide tables, syntax highlights and the anonymous visit count.
import { initSyntaxHighlighting } from './ui.js?v=20270102a';

const PLAUSIBLE_IGNORE_KEY = 'plausible_ignore';

function hasBrowserPrivacySignal() {
  if (typeof navigator !== 'undefined') {
    if (navigator.globalPrivacyControl === true) return true;
    if (navigator.doNotTrack === '1' || navigator.doNotTrack === 'yes') return true;
  }
  if (typeof window !== 'undefined' && window.doNotTrack === '1') return true;
  return false;
}

function isPlausibleDisabled() {
  if (hasBrowserPrivacySignal()) return true;
  try {
    return localStorage.getItem(PLAUSIBLE_IGNORE_KEY) === 'true';
  } catch {
    return false;
  }
}

function cleanPlausibleUrl() {
  try {
    const u = new URL(window.location.href);
    return `${u.origin}${u.pathname}`;
  } catch {
    return 'https://www.guards.md/';
  }
}

function trackGuardsSiteEvent(eventName, props) {
  if (isPlausibleDisabled()) return;
  try {
    fetch('/api/event', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        n: eventName,
        u: cleanPlausibleUrl(),
        d: 'guards.md',
        r: null,
        p: props && Object.keys(props).length ? props : undefined,
      }),
      keepalive: true,
    }).catch(() => {});
  } catch {}
}

function initCookielessPlausible() {
  const schedule = typeof window.requestIdleCallback === 'function'
    ? window.requestIdleCallback
    : (fn) => window.setTimeout(fn, 0);
  schedule(() => trackGuardsSiteEvent('pageview'));

  const host = document.getElementById('plausible-optout-host');
  if (!host) return;
  const renderOptOut = () => {
    host.innerHTML = '';
    if (hasBrowserPrivacySignal()) {
      const p = document.createElement('p');
      p.className = 'prose-muted';
      p.textContent = 'Browser privacy signal detected (Global Privacy Control or Do Not Track): Cookieless visit counts are disabled automatically.';
      host.appendChild(p);
      return;
    }
    let ignored = false;
    try {
      ignored = localStorage.getItem(PLAUSIBLE_IGNORE_KEY) === 'true';
    } catch {}
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'plain-btn';
    btn.textContent = ignored ? 'Turn counting on' : 'Turn counting off';
    btn.addEventListener('click', () => {
      try {
        if (ignored) localStorage.removeItem(PLAUSIBLE_IGNORE_KEY);
        else localStorage.setItem(PLAUSIBLE_IGNORE_KEY, 'true');
      } catch {}
      renderOptOut();
    });
    host.appendChild(btn);
  };
  renderOptOut();
}

/** The menu on narrow screens. The browser opens and closes it; this closes it as well when the reader has moved on. */
function initSiteMenu() {
  const menu = document.getElementById('site-menu');
  const button = document.querySelector('[popovertarget="site-menu"]');
  if (!menu || !button || typeof menu.hidePopover !== 'function') return;
  const isOpen = () => menu.matches(':popover-open');
  menu.addEventListener('toggle', () => {
    button.setAttribute('aria-label', isOpen() ? 'Close the menu' : 'Menu');
    if (isOpen()) trackGuardsSiteEvent('guards_menu_opened');
  });
  menu.addEventListener('click', (ev) => {
    if (ev.target.closest('a')) menu.hidePopover();
  });
  // With the keyboard, leaving the last link goes back to the button and not to the page behind the menu.
  menu.addEventListener('focusout', (ev) => {
    if (isOpen() && ev.relatedTarget && !menu.contains(ev.relatedTarget) && ev.relatedTarget !== button) button.focus();
  });
  window.matchMedia('(min-width: 62.0625em)').addEventListener('change', (ev) => {
    if (ev.matches && isOpen()) menu.hidePopover();
  });
}

function initHorizontalCarousel(shellSel, trackSel, prevSel, nextSel) {
  const shell = document.querySelector(shellSel);
  if (!shell) return;
  const track = shell.querySelector(trackSel);
  const prev = shell.querySelector(prevSel);
  const next = shell.querySelector(nextSel);
  if (!track || !prev || !next) return;

  const update = () => {
    const maxScroll = Math.max(0, track.scrollWidth - track.clientWidth);
    // Against the whole row: the two keys take room themselves, and would keep themselves in place.
    const overflow = track.scrollWidth > shell.clientWidth + 2;
    const canPrev = overflow && track.scrollLeft > 2;
    const canNext = overflow && maxScroll - track.scrollLeft > 2;
    prev.classList.toggle('visible', canPrev);
    next.classList.toggle('visible', canNext);
    shell.classList.toggle('goes-on', canNext);
    prev.disabled = !canPrev;
    next.disabled = !canNext;
  };

  prev.addEventListener('click', () => track.scrollBy({ left: -200, behavior: 'smooth' }));
  next.addEventListener('click', () => track.scrollBy({ left: 200, behavior: 'smooth' }));
  track.addEventListener('keydown', (ev) => {
    if (ev.defaultPrevented || ev.altKey || ev.ctrlKey || ev.metaKey || ev.shiftKey) return;
    if (ev.key === 'ArrowLeft') {
      ev.preventDefault();
      track.scrollBy({ left: -160, behavior: 'smooth' });
    } else if (ev.key === 'ArrowRight') {
      ev.preventDefault();
      track.scrollBy({ left: 160, behavior: 'smooth' });
    }
  });
  track.addEventListener('scroll', update, { passive: true });
  window.addEventListener('resize', update);
  window.requestAnimationFrame(update);
  return update;
}

function copyIcon() {
  const make = (name, given) => {
    const el = document.createElementNS('http://www.w3.org/2000/svg', name);
    Object.entries(given).forEach(([key, value]) => el.setAttribute(key, value));
    return el;
  };
  const icon = make('svg', { class: 'copy-icon', viewBox: '0 0 20 20', width: '20', height: '20', 'aria-hidden': 'true', focusable: 'false' });
  icon.append(
    make('path', { class: 'sheet-behind', d: 'M12.5 6.5V5A1.5 1.5 0 0 0 11 3.5H5A1.5 1.5 0 0 0 3.5 5v6A1.5 1.5 0 0 0 5 12.5h1.5' }),
    make('rect', { class: 'sheet', x: '7.5', y: '7.5', width: '9', height: '9', rx: '1.5' }),
    make('path', { class: 'tick', d: 'M4 10.6l4 4 8.2-9' }),
  );
  return icon;
}

function initCopyButtons() {
  const said = document.createElement('div');
  said.className = 'visually-hidden';
  said.setAttribute('role', 'status');
  document.body.append(said);
  document.querySelectorAll('[data-copy-target]').forEach((btn) => {
    // Two sheets that turn into a tick, and two words in one place, so that the key keeps its width.
    const word = document.createElement('span');
    const done = document.createElement('span');
    const words = document.createElement('span');
    word.textContent = btn.textContent;
    done.textContent = 'Copied';
    done.setAttribute('aria-hidden', 'true');
    words.className = 'copy-words';
    words.append(word, done);
    btn.replaceChildren(copyIcon(), words);
    let back = 0;
    const say = (now, line) => {
      done.textContent = now;
      btn.classList.add('is-done');
      said.textContent = '';
      window.setTimeout(() => { said.textContent = line; }, 60);
      window.clearTimeout(back);
      back = window.setTimeout(() => { btn.classList.remove('is-done'); }, 1800);
    };
    btn.addEventListener('click', async () => {
      const sel = btn.getAttribute('data-copy-target');
      const el = sel ? document.querySelector(sel) : null;
      if (!el) return;
      const text = el.textContent.trim();
      try {
        await navigator.clipboard.writeText(text);
        say('Copied', `Copied: ${text.split('\n')[0].slice(0, 90)}`);
        trackGuardsSiteEvent('guards_command_copied', { target: sel || 'inline' });
      } catch {
        // Without the clipboard the text is selected, so that the keyboard can copy it.
        const range = document.createRange();
        range.selectNodeContents(el);
        const chosen = window.getSelection();
        chosen.removeAllRanges();
        chosen.addRange(range);
        say('Selected', 'The text is selected. Press Control C, or Command C on a Mac.');
      }
    });
  });
  document.querySelectorAll('[data-copy-text]').forEach((btn) => {
    const label = btn.textContent;
    let back = 0;
    btn.addEventListener('click', async () => {
      const text = btn.getAttribute('data-copy-text') || '';
      if (!text) return;
      try {
        await navigator.clipboard.writeText(text);
        btn.textContent = 'Copied';
        said.textContent = '';
        window.setTimeout(() => { said.textContent = `Copied: ${text}`; }, 60);
        window.clearTimeout(back);
        back = window.setTimeout(() => { btn.textContent = label; }, 1600);
        trackGuardsSiteEvent(btn.getAttribute('data-copy-event') || 'guards_text_copied');
      } catch {
        let fallback = btn.nextElementSibling?.classList?.contains('copy-fallback')
          ? btn.nextElementSibling
          : null;
        if (!fallback) {
          fallback = document.createElement('code');
          fallback.className = 'copy-fallback';
          btn.after(fallback);
        }
        fallback.textContent = text;
        const range = document.createRange();
        range.selectNodeContents(fallback);
        const chosen = window.getSelection();
        chosen.removeAllRanges();
        chosen.addRange(range);
        btn.textContent = 'Selected';
        said.textContent = '';
        window.setTimeout(() => { said.textContent = 'The address is selected. Press Control C, or Command C on a Mac.'; }, 60);
        window.clearTimeout(back);
        back = window.setTimeout(() => { btn.textContent = label; }, 1800);
      }
    });
  });
  document.querySelectorAll('[data-star-placement]').forEach((link) => {
    link.addEventListener('click', () => {
      trackGuardsSiteEvent('github_star_clicked', {
        placement: link.getAttribute('data-star-placement') || 'unknown',
      });
    });
  });
  // A translated page keeps commands, code and file names as they are.
  document.querySelectorAll('pre, code').forEach((el) => { el.translate = false; });
}

// A code box is a stop for the keyboard only while there is something in it to scroll. Its right edge fades while it goes on there.
function initCodeStops() {
  // Without a way to notice a change, every box stays a stop.
  if (typeof ResizeObserver !== 'function' || typeof MutationObserver !== 'function') return;
  const edge = (box) => box.toggleAttribute('data-goes-on', box.scrollWidth - box.clientWidth - box.scrollLeft > 1);
  const update = (box) => {
    const more = box.scrollWidth > box.clientWidth + 1 || box.scrollHeight > box.clientHeight + 1;
    box.setAttribute('tabindex', more ? '0' : '-1');
    edge(box);
  };
  const sizes = new ResizeObserver((list) => list.forEach((entry) => update(entry.target)));
  document.querySelectorAll('pre[tabindex="0"]').forEach((box) => {
    update(box);
    sizes.observe(box);
    box.addEventListener('scroll', () => edge(box), { passive: true });
    new MutationObserver(() => update(box)).observe(box, { childList: true, characterData: true, subtree: true });
  });
}

function initTableScrollCarousels() {
  document.querySelectorAll('.table-scroll').forEach((track, idx) => {
    if (track.dataset.carouselBound === '1') return;
    track.dataset.carouselBound = '1';
    const initialTabIndex = track.getAttribute('tabindex');

    const bar = document.createElement('div');
    bar.className = 'table-carousel-bar';

    const prev = document.createElement('button');
    prev.type = 'button';
    prev.className = 'nav-arrow visible';
    prev.textContent = '‹';
    prev.setAttribute('aria-label', `Scroll table ${idx + 1} left`);

    const next = document.createElement('button');
    next.type = 'button';
    next.className = 'nav-arrow visible';
    next.textContent = '›';
    next.setAttribute('aria-label', `Scroll table ${idx + 1} right`);

    bar.append(prev, next);
    track.parentNode.insertBefore(bar, track);

    const update = () => {
      const maxScroll = Math.max(0, track.scrollWidth - track.clientWidth);
      const overflow = maxScroll > 2;
      bar.classList.toggle('visible', overflow);
      if (initialTabIndex === null) {
        if (overflow) track.setAttribute('tabindex', '0');
        else track.removeAttribute('tabindex');
      }
      prev.disabled = !overflow || track.scrollLeft <= 2;
      next.disabled = !overflow || maxScroll - track.scrollLeft <= 2;
    };

    prev.addEventListener('click', () => track.scrollBy({ left: -240, behavior: 'smooth' }));
    next.addEventListener('click', () => track.scrollBy({ left: 240, behavior: 'smooth' }));
    track.addEventListener('keydown', (ev) => {
      if (ev.defaultPrevented || ev.altKey || ev.ctrlKey || ev.metaKey || ev.shiftKey) return;
      if (track.scrollWidth - track.clientWidth <= 2) return;
      if (ev.key === 'ArrowLeft') {
        ev.preventDefault();
        track.scrollBy({ left: -180, behavior: 'smooth' });
      } else if (ev.key === 'ArrowRight') {
        ev.preventDefault();
        track.scrollBy({ left: 180, behavior: 'smooth' });
      }
    });
    track.addEventListener('scroll', update, { passive: true });
    window.addEventListener('resize', update);
    if (typeof ResizeObserver === 'function') {
      new ResizeObserver(update).observe(track);
    }
    if (typeof MutationObserver === 'function') {
      new MutationObserver(update).observe(track, { childList: true, subtree: true });
    }
    window.requestAnimationFrame(update);
  });
}

initSiteMenu();
initCopyButtons();
initTableScrollCarousels();
initCodeStops();
initSyntaxHighlighting();
initCookielessPlausible();

export { trackGuardsSiteEvent, initHorizontalCarousel };
