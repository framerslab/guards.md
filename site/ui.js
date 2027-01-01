// Keep the buttons in place. Enter and Space already click a focused button.
export function bindTabs(buttons, attribute, onSelect) {
  const select = (value, focus = false, chosen = false) => {
    const active = buttons.find(button => button.getAttribute(attribute) === value);
    if (!active || active.hidden) return;
    for (const button of buttons) {
      button.setAttribute('aria-selected', String(button === active));
      button.setAttribute('tabindex', button === active ? '0' : '-1');
    }
    onSelect(value, active, chosen);
    if (focus) {
      active.focus({ preventScroll: true });
      active.scrollIntoView({ inline: 'nearest', block: 'nearest' });
    }
  };
  for (const button of buttons) {
    button.addEventListener('click', () => select(button.getAttribute(attribute), false, true));
    button.addEventListener('keydown', event => {
      if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
      const visible = buttons.filter(tab => !tab.hidden);
      const index = visible.indexOf(button);
      let next;
      switch (event.key) {
        case 'ArrowRight': next = (index + 1) % visible.length; break;
        case 'ArrowLeft': next = (index + visible.length - 1) % visible.length; break;
        case 'Home': next = 0; break;
        case 'End': next = visible.length - 1; break;
        default: return;
      }
      event.preventDefault();
      select(visible[next].getAttribute(attribute), true, true);
    });
  }
  return select;
}

const SYNTAX_TOKEN_RE =
  /(^(?:---|\s*(?:#|\/\/).*)$|(?<=\s)#\s.*$)|("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|\[[A-Z0-9_]+(?:_REDACTED)?\])|(^[ \t]*[a-z_$][a-z0-9_$-]*(?=\s*:)|(?:^|(?<=[\s("'=]))--?[a-zA-Z][\w-]*|\b(?:GUARDS\.md|AGENTS\.md|llms\.txt)\b|(?<![\w/])\.env(?:\.[a-z0-9_*-]+)?)|\b(npx|npm|pnpm|yarn|bun|uvx|pip|python3?|node|go|cargo|gem|dotnet|php|mix|java|javac|brew|docker|git|cat|grep|rg|find|tar|curl|bash|sh|zsh|echo|printf|xargs|sed|awk|dd|cp|mv|rm|ln|ls|cd|make|openssl|jq|perl|ruby|rsync|import|from|export|const|let|var|function|async|await|for|while|if|else|return|try|catch|new|class|def|fn|pub|use|mut|package|func|range|defer|using|namespace|public|private|static|final|void|string|bool|true|false|null|nil|None|do|end)\b/gm;

/**
 * Cohesive brand syntax highlighting for all <pre> blocks via CSS Custom Highlight API.
 * Mutates zero DOM nodes, preserving copy buttons, live previews, and layout metrics.
 */
export function initSyntaxHighlighting() {
  if (
    typeof CSS === 'undefined'
    || !CSS.highlights
    || typeof Highlight !== 'function'
    || typeof document === 'undefined'
    || typeof document.createTreeWalker !== 'function'
    || typeof document.createRange !== 'function'
  ) {
    return;
  }

  const refresh = () => {
    const buckets = { cmt: [], str: [], key: [], kw: [] };
    const pres = document.querySelectorAll('pre');
    for (const pre of pres) {
      const segs = [];
      let full = '';
      const walker = document.createTreeWalker(pre, 4);
      while (walker.nextNode()) {
        const node = walker.currentNode;
        const len = node.data ? node.data.length : 0;
        if (!len) continue;
        segs.push({ node, start: full.length, end: full.length + len });
        full += node.data;
      }
      if (!full || full.length > 32768 || !segs.length) continue;

      let cursor = 0;
      const makeRange = (from, to) => {
        while (cursor < segs.length && segs[cursor].end <= from) cursor += 1;
        if (cursor >= segs.length) return null;
        const a = segs[cursor];
        let endIdx = cursor;
        while (endIdx + 1 < segs.length && segs[endIdx].end < to) endIdx += 1;
        const b = segs[endIdx];
        if (from < a.start || to > b.end) return null;
        const r = document.createRange();
        r.setStart(a.node, from - a.start);
        r.setEnd(b.node, to - b.start);
        return r;
      };

      SYNTAX_TOKEN_RE.lastIndex = 0;
      let m;
      while ((m = SYNTAX_TOKEN_RE.exec(full)) !== null) {
        const kind = m[1] ? 'cmt' : m[2] ? 'str' : m[3] ? 'key' : 'kw';
        const from = m.index;
        const to = from + m[0].length;
        if (to > from) {
          const range = makeRange(from, to);
          if (range) buckets[kind].push(range);
        }
      }
    }

    for (const [name, ranges] of Object.entries(buckets)) {
      if (ranges.length) CSS.highlights.set(`syn-${name}`, new Highlight(...ranges));
      else CSS.highlights.delete(`syn-${name}`);
    }
  };

  refresh();

  if (typeof MutationObserver === 'function') {
    let raf = 0;
    const schedule = () => {
      if (raf) return;
      raf = window.requestAnimationFrame(() => {
        raf = 0;
        refresh();
      });
    };
    document.querySelectorAll('#wb-live-preview, #val-naive-pre, #val-guarded-pre, #live-diff-view').forEach((el) => {
      new MutationObserver(schedule).observe(el, { childList: true, characterData: true, subtree: true });
    });
  }
}
