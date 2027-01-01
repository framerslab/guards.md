import '../app.js?v=20261231v';
import { BUILTIN_ACTION_KEYS, compilePolicyFromPrompt } from '../guards-compiler.js?v=20261231v';
import { parseEditableGuardsPolicy } from '../tier0-engine.js?v=20261231v';
import { renderHighlightedPre } from '../syntax-highlight.js?v=20261231v';

const PROJECT_GUARDS_MD = `---
guards_spec: "1.0"
mode: enforce
pii_redaction:
  deny_paths:
    - "**/.env"
actions:
  send_email: ask
  delete_data: deny
---`;

const ACTION_RANK = { unset: 0, ask: 1, deny: 2 };

function formatProjectAction(dec) {
  if (dec === 'deny') return 'Always blocked';
  if (dec === 'ask') return 'Ask every time';
  return 'Use agent default';
}

function formatSessionAction(projDec, sessDec, ended, attemptedRelax) {
  if (ended) return 'Ended';
  if (sessDec === 'deny') return 'Block for this session';
  if (sessDec === 'ask') {
    return projDec === 'deny' ? 'Cannot weaken GUARDS.md' : 'Ask for this session';
  }
  if (attemptedRelax && projDec !== 'unset') return 'Ignored (cannot weaken GUARDS.md)';
  return projDec === 'deny' ? 'Cannot weaken GUARDS.md' : 'No extra rule';
}

function formatEffectiveAction(projDec, sessDec, ended) {
  const eff = ended
    ? projDec
    : ((ACTION_RANK[sessDec] ?? 0) >= (ACTION_RANK[projDec] ?? 0) ? sessDec : projDec);
  if (eff === 'deny') {
    if (!ended && projDec !== 'deny' && sessDec === 'deny') {
      return { text: 'Blocked for this session', cls: 'deny-word' };
    }
    return { text: 'Always blocked', cls: 'deny-word' };
  }
  if (eff === 'ask') {
    if (!ended && projDec === 'unset' && sessDec === 'ask') {
      return { text: 'Ask for this session', cls: 'ask-word' };
    }
    return { text: 'Ask every time', cls: 'ask-word' };
  }
  return { text: 'Use agent default', cls: 'ok-word' };
}

function makeCell(label, contentNodeOrText, cls = '') {
  const td = document.createElement('td');
  td.setAttribute('role', 'cell');
  td.setAttribute('data-label', label);
  if (cls) td.className = cls;
  if (typeof contentNodeOrText === 'string') {
    td.textContent = contentNodeOrText;
  } else {
    td.appendChild(contentNodeOrText);
  }
  return td;
}

function makeCodeList(items) {
  const frag = document.createDocumentFragment();
  items.forEach((item, idx) => {
    if (idx > 0) frag.appendChild(document.createTextNode(', '));
    const code = document.createElement('code');
    code.textContent = item;
    frag.appendChild(code);
  });
  return frag;
}

function initSessionMergeDemo() {
  const form = document.getElementById('sh-merge-form');
  const promptInput = document.getElementById('sh-session-prompt');
  const endBtn = document.getElementById('sh-end-btn');
  const tbody = document.getElementById('sh-effective-tbody');
  const sessionJsonPre = document.getElementById('sh-session-json');
  const receiptEl = document.getElementById('sh-merge-receipt');
  if (!form || !promptInput || !endBtn || !tbody || !sessionJsonPre) return;

  const projectParsed = parseEditableGuardsPolicy(PROJECT_GUARDS_MD);
  const projectPolicy = projectParsed.policy;
  let sessionEnded = false;

  const renderState = (announce = false) => {
    const rawPrompt = promptInput.value.trim();
    const compiled = rawPrompt
      ? compilePolicyFromPrompt(rawPrompt, { projectGuardsMd: PROJECT_GUARDS_MD, scope: 'session' })
      : {
        ok: true,
        sessionOverlay: { guards_session_spec: '1.0', scope: 'session', deny_paths: [], actions: {} },
        warnings: [],
      };

    if (!compiled.ok) {
      if (receiptEl) {
        receiptEl.textContent = compiled.error;
        receiptEl.hidden = false;
      }
      return;
    }

    const overlay = compiled.sessionOverlay || { guards_session_spec: '1.0', scope: 'session', deny_paths: [], actions: {} };
    const sawRelax = Array.isArray(compiled.warnings)
      && compiled.warnings.some((w) => w.code === 'RELAXATION_REQUEST_IGNORED');

    if (sessionEnded) {
      renderHighlightedPre(
        sessionJsonPre,
        JSON.stringify({ status: 'ended', activeOverlay: null }, null, 2),
        'json',
      );
    } else {
      renderHighlightedPre(sessionJsonPre, JSON.stringify(overlay, null, 2), 'json');
    }

    const rows = [];

    // Row 1: Closed paths (deny_paths)
    const pathTr = document.createElement('tr');
    pathTr.setAttribute('role', 'row');
    const pathTh = document.createElement('th');
    pathTh.setAttribute('role', 'rowheader');
    pathTh.scope = 'row';
    pathTh.textContent = 'Closed paths';
    const projPaths = projectPolicy.denyPaths;
    const addedPaths = Array.isArray(overlay.deny_paths) ? overlay.deny_paths : [];
    const sessPathText = sessionEnded
      ? 'Ended'
      : (addedPaths.length > 0 ? `+ ${addedPaths.join(', ')}` : 'No extra paths');
    const effPaths = sessionEnded ? projPaths : [...projPaths, ...addedPaths];
    pathTr.append(
      pathTh,
      makeCell('Project GUARDS.md', makeCodeList(projPaths)),
      makeCell('Session overlay', sessPathText, 'mono-cell'),
      makeCell('Effective for this session', makeCodeList(effPaths)),
    );
    rows.push(pathTr);

    // Action rows: always show send_email, deploy, delete_data, plus any other action tightened by the prompt
    const baseKeys = ['send_email', 'deploy', 'delete_data'];
    const extraKeys = BUILTIN_ACTION_KEYS.filter(
      (k) => !baseKeys.includes(k) && overlay.actions && overlay.actions[k] && overlay.actions[k] !== 'unset',
    );
    for (const actKey of [...baseKeys, ...extraKeys]) {
      const projDec = projectPolicy.actions[actKey] || 'unset';
      const sessDec = (overlay.actions && overlay.actions[actKey]) || 'unset';
      const eff = formatEffectiveAction(projDec, sessDec, sessionEnded);

      const tr = document.createElement('tr');
      tr.setAttribute('role', 'row');
      const th = document.createElement('th');
      th.setAttribute('role', 'rowheader');
      th.scope = 'row';
      const code = document.createElement('code');
      code.textContent = `actions.${actKey}`;
      th.appendChild(code);

      const strong = document.createElement('strong');
      strong.className = eff.cls;
      strong.textContent = eff.text;

      tr.append(
        th,
        makeCell('Project GUARDS.md', formatProjectAction(projDec)),
        makeCell('Session overlay', formatSessionAction(projDec, sessDec, sessionEnded, sawRelax)),
        makeCell('Effective for this session', strong),
      );
      rows.push(tr);
    }

    tbody.replaceChildren(...rows);

    if (receiptEl && announce) {
      if (sessionEnded) {
        receiptEl.textContent = 'Session ended. Temporary session rules cleared; Project GUARDS.md stays active.';
      } else if (sawRelax) {
        receiptEl.textContent = 'Relaxation request ignored: a session prompt can tighten Project GUARDS.md, never weaken or reopen what GUARDS.md blocks.';
      } else {
        receiptEl.textContent = 'Compiled locally in under 1 ms with zero external model calls. Effective rules tighten Project GUARDS.md for this session only.';
      }
      receiptEl.hidden = false;
    }
  };

  form.addEventListener('submit', (ev) => {
    ev.preventDefault();
    sessionEnded = false;
    endBtn.setAttribute('aria-pressed', 'false');
    renderState(true);
  });

  endBtn.addEventListener('click', () => {
    sessionEnded = !sessionEnded;
    endBtn.setAttribute('aria-pressed', String(sessionEnded));
    renderState(true);
  });

  renderState(false);
}

initSessionMergeDemo();
