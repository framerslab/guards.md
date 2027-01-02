import { decodeFile, matchDenyPath, parseEditableGuardsPolicy } from './policy.js?v=20270102a';
import { bindTabs, initSyntaxHighlighting } from '../ui.js?v=20270102a';
import { PAUSE, bindSettings, mark, write } from './settings.js?v=20270102a';
import {
  buildDemoPresets,
  runAgentosGuardStream,
  runRandomCutEquivalence,
  scanCustomDetectors,
  scanDeterministic,
  validateCustomDetectorsConfig,
} from '../tier0-engine.js?v=20270102a';
import {
  EARLY_AGENTS_MD_SAMPLE,
  STARTER_TEMPLATES,
  compilePolicyFromPrompt,
  withoutUsualSettings,
} from '../guards-compiler.js?v=20270102a';

function initCarousel(shellSel, trackSel, prevSel, nextSel) {
  const shell = document.querySelector(shellSel);
  if (!shell) return null;
  const track = shell.querySelector(trackSel);
  const prev = shell.querySelector(prevSel);
  const next = shell.querySelector(nextSel);
  if (!track || !prev || !next) return null;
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
  if (typeof ResizeObserver === 'function') {
    new ResizeObserver(update).observe(track);
  }
  window.requestAnimationFrame(update);
  return update;
}

const tableCarouselUpdaters = [];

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
    tableCarouselUpdaters.push(update);
    window.requestAnimationFrame(update);
  });
}

function encodeBase64Url(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function decodeBase64Url(b64) {
  const norm = String(b64 || '').replace(/-/g, '+').replace(/_/g, '/');
  const pad = norm.length % 4 === 0 ? '' : '='.repeat(4 - (norm.length % 4));
  const bin = atob(norm + pad);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
  return decodeFile(bytes);
}

const defaultTpl = STARTER_TEMPLATES[0];
let activeTemplateId = defaultTpl.id;
let guardsSource = withoutUsualSettings(defaultTpl.guardsMd);
let agentsSource = defaultTpl.agentsMd || EARLY_AGENTS_MD_SAMPLE;
let byogSource = defaultTpl.customDetectorsJson;
let claudeSource;
const allFiles = () => [guardsSource, agentsSource, byogSource, claudeSource];
let untouched = allFiles(); // as an example or a description put them there: what differs was written by a person
let seen = untouched; // as they were the last time the page was brought up to date
let kept = null; // what “Undo” brings back
const fileNames = { guards: 'GUARDS.md', agents: 'AGENTS.md', claude: 'CLAUDE.md', byog: 'custom-detectors.json' };
const fileKeys = { guards: 'g', agents: 'a', claude: 'c', byog: 'b' };
let activeTab = 'config';
let activePreviewFile = 'guards';
let activeSourceFile = 'guards';
let activeChunkMode = '16-char';

const demoPreset = buildDemoPresets()[0];
let sampleStreamText = demoPreset.sampleInput;

// Parse initial URL query (?template=...) or safe fragment (#validate, #templates, #state=..., #policy=..., #p=...)
function hydrateFromLocation() {
  try {
    const params = new URLSearchParams(window.location.search);
    const tplId = params.get('template');
    if (tplId) {
      const found = STARTER_TEMPLATES.find((t) => t.id === tplId);
      if (found) {
        activeTemplateId = found.id;
        guardsSource = withoutUsualSettings(found.guardsMd);
        agentsSource = found.agentsMd;
        byogSource = found.customDetectorsJson;
        untouched = allFiles();
      }
    }
    const rawHash = window.location.hash.replace(/^#/, '');
    if (rawHash === 'templates' || rawHash === 'config' || rawHash === 'source' || rawHash === 'validate') {
      activeTab = rawHash;
    } else if (rawHash.startsWith('state=')) {
      const encoded = rawHash.slice('state='.length);
      if (encoded.length <= 32768) {
        const decoded = decodeBase64Url(encoded);
        if (decoded.length <= 24576) {
          const parsedState = JSON.parse(decoded);
          if (parsedState && typeof parsedState === 'object' && !Array.isArray(parsedState)) {
            if (typeof parsedState.g === 'string' && parsedState.g.length <= 16384) guardsSource = parsedState.g;
            if (typeof parsedState.a === 'string' && parsedState.a.length <= 16384) agentsSource = parsedState.a;
            if (typeof parsedState.b === 'string' && parsedState.b.length <= 16384) byogSource = parsedState.b;
            if (typeof parsedState.c === 'string' && parsedState.c.length <= 16384) claudeSource = parsedState.c;
            // The first file is the one the sender was looking at. Older links start with GUARDS.md.
            const first = Object.keys(parsedState).find(key => typeof parsedState[key] === 'string' && parsedState[key].length <= 16384);
            activeSourceFile = Object.keys(fileKeys).find(file => fileKeys[file] === first) || 'guards';
            activePreviewFile = activeSourceFile;
            activeTab = 'source';
          }
        }
      }
    } else if (rawHash.startsWith('policy=') || rawHash.startsWith('p=')) {
      const encoded = rawHash.startsWith('policy=') ? rawHash.slice('policy='.length) : rawHash.slice(2);
      if (encoded.length <= 16384) {
        const decoded = decodeBase64Url(encoded);
        if (decoded.length <= 8192) {
          guardsSource = decoded;
          activeTab = 'source';
        }
      }
    }
  } catch {
    // ignore malformed fragment
  }
}

hydrateFromLocation();
const updateSourceCarousel = initCarousel('[data-source-carousel]', '#wb-source-tabs', '[data-source-prev]', '[data-source-next]');
const updateWbTabsCarousel = initCarousel('[data-wb-carousel]', '#wb-tablist', '[data-wb-prev]', '[data-wb-next]');
const updatePrevFileCarousel = initCarousel('[data-wb-prevfile-carousel]', '[data-wb-prevfile-strip]', '[data-wb-prevfile-prev]', '[data-wb-prevfile-next]');

initTableScrollCarousels();
initSyntaxHighlighting();

const tabButtons = Array.from(document.querySelectorAll('[data-wb-tab]'));
const panels = {
  templates: document.getElementById('wb-panel-templates'),
  config: document.getElementById('wb-panel-config'),
  source: document.getElementById('wb-panel-source'),
  validate: document.getElementById('wb-panel-validate'),
};

// Speaks through an element with role="status". It is emptied first, so that the same words are read again after a second press.
function speaker(el) {
  let timer = 0;
  return line => {
    el.textContent = '';
    window.clearTimeout(timer);
    timer = window.setTimeout(() => { el.textContent = line; }, 60);
  };
}

const statusBar = document.getElementById('wb-status-bar');
const adoptionBar = document.getElementById('wb-adoption-bar');
const adoptionDismissBtn = document.getElementById('wb-adoption-dismiss');
const copyBadgeBtn = document.getElementById('wb-copy-badge-btn');
const ADOPTION_DISMISSED_KEY = 'guards.editor.adoption.dismissed.v1';
const BADGE_MARKDOWN = '[![Guarded by GUARDS.md](https://www.guards.md/badge.svg)](https://github.com/framerslab/guards.md)';
let adoptionDismissedInMemory = false;

function isAdoptionDismissed() {
  if (adoptionDismissedInMemory) return true;
  try {
    return typeof sessionStorage !== 'undefined' && sessionStorage.getItem(ADOPTION_DISMISSED_KEY) === '1';
  } catch {
    return false;
  }
}

function revealAdoptionBar() {
  if (!adoptionBar || isAdoptionDismissed()) return;
  adoptionBar.hidden = false;
}

if (adoptionDismissBtn && adoptionBar) {
  adoptionDismissBtn.addEventListener('click', () => {
    adoptionDismissedInMemory = true;
    adoptionBar.hidden = true;
    try {
      if (typeof sessionStorage !== 'undefined') sessionStorage.setItem(ADOPTION_DISMISSED_KEY, '1');
    } catch {}
  });
}

const say = speaker(document.getElementById('wb-said'));
const fileState = document.getElementById('wb-file-state');
const livePreviewEl = document.getElementById('wb-live-preview');
const sourceTextarea = document.getElementById('wb-source-textarea');
const sourceErrorEl = document.getElementById('wb-source-error');

const valPolicyBadge = document.getElementById('val-policy-badge');
const valPolicyDetail = document.getElementById('val-policy-detail');
const valByogBadge = document.getElementById('val-byog-badge');
const valByogDetail = document.getElementById('val-byog-detail');
const valStreamBadge = document.getElementById('val-stream-badge');
const valStreamDetail = document.getElementById('val-stream-detail');
const valPathInput = document.getElementById('val-path-input');
const valPathResult = document.getElementById('val-path-result');
const valSampleInput = document.getElementById('val-sample-input');
const valDiffSummary = document.getElementById('val-diff-summary');
const valNaivePre = document.getElementById('val-naive-pre');
const valGuardedPre = document.getElementById('val-guarded-pre');
const valGuardedHead = document.getElementById('val-guarded-head');

if (valSampleInput) valSampleInput.value = sampleStreamText;

const syncSettings = bindSettings(parseEditableGuardsPolicy, text => {
  guardsSource = text;
  refreshAll(false);
});

function getPreviewContent(kind) {
  if (kind === 'claude') return claudeSource;
  if (kind === 'agents') return agentsSource;
  if (kind === 'byog') return byogSource;
  return guardsSource;
}

function renderValidatorTab(parsedPolicy, byogParsed) {
  if (valPolicyBadge && valPolicyDetail) {
    valPolicyBadge.textContent = parsedPolicy.ok ? 'OK' : 'Mistake';
    valPolicyBadge.className = `mono-cell ${parsedPolicy.ok ? 'ok-word' : 'deny-word'}`;
    valPolicyDetail.textContent = parsedPolicy.ok
      ? `Valid GUARDS.md ${parsedPolicy.policy.guardsSpec || '1.0'} (mode=${parsedPolicy.policy.mode}, holdback=${parsedPolicy.policy.holdbackChars} chars)`
      : parsedPolicy.error;
  }
  if (valByogBadge && valByogDetail) {
    valByogBadge.textContent = byogParsed.ok ? 'OK' : 'Mistake';
    valByogBadge.className = `mono-cell ${byogParsed.ok ? 'ok-word' : 'deny-word'}`;
    valByogDetail.textContent = byogParsed.ok
      ? (byogParsed.detectors.length ? `${byogParsed.detectors.length} of your own` : 'None yet')
      : byogParsed.error;
  }

  if (valPathInput && valPathResult) {
    const candidate = valPathInput.value.trim();
    const denied = parsedPolicy.ok && matchDenyPath(candidate, parsedPolicy.policy.denyPaths);
    write(valPathResult, !parsedPolicy.ok ? 'Check the file first' : !denied ? 'Open'
      : parsedPolicy.policy.mode === 'dry-run' ? 'Would be refused' : 'Closed');
    valPathResult.className = `mono-cell ${!parsedPolicy.ok || denied ? 'deny-word' : 'ok-word'}`;
  }

  if (!valNaivePre || !valGuardedPre) return;
  if (!parsedPolicy.ok || !byogParsed.ok) {
    valNaivePre.textContent = 'Correct the mistake first.';
    valGuardedPre.textContent = 'Nothing runs while there is a mistake in the file.';
    if (valDiffSummary) write(valDiffSummary, '');
    return;
  }

  const text = valSampleInput ? valSampleInput.value : sampleStreamText;
  const pol = parsedPolicy.policy;
  if (valGuardedHead) {
    valGuardedHead.textContent = 'With this GUARDS.md';
  }
  const res = runAgentosGuardStream(text, activeChunkMode, {
    ...pol,
    customDetectors: byogParsed.detectors,
  });
  valNaivePre.textContent = res.naiveOutput;
  valGuardedPre.textContent = res.guardedOutput;
  if (valDiffSummary) {
    write(valDiffSummary, `Checking each piece alone lets ${res.naiveLeakCount} of ${res.effectiveCheckTotal} secrets through. With this GUARDS.md it is ${res.guardedLeakCount} of ${res.effectiveCheckTotal}.`);
  }
}

// A mistake stands under the text and in the status bar. Only the bar is read out, so that nobody hears it twice.
function showState(parsed, byogParsed) {
  const guards = parsed.ok ? '' : `There is a mistake in GUARDS.md: ${parsed.error}`;
  const byog = byogParsed.ok ? '' : `There is a mistake in your own patterns: ${byogParsed.error}`;
  const here = { guards, byog }[activeSourceFile] || '';
  const mistake = here || guards || byog;
  if (sourceErrorEl) {
    sourceErrorEl.textContent = here;
    mark(sourceTextarea, sourceErrorEl, Boolean(here));
  }
  if (statusBar) {
    statusBar.classList.toggle('is-error', Boolean(mistake));
    write(fileState, mistake || `No mistakes in this file${parsed.policy.mode === 'dry-run' ? '. It only reports and refuses nothing' : ''}. Everything on this page runs in your browser.`);
  }
}

let resting = 0;

function refreshAll(syncForm = true, typing = false) {
  const files = allFiles();
  if (files.some((text, i) => text !== seen[i])) {
    // An edit. It ends the offer to undo, and what was said before it is old.
    seen = files;
    kept = null;
    say('');
  }
  if (wbResetBtn) write(wbResetBtn, kept ? 'Undo' : 'Start again');
  if (valStreamBadge && valStreamDetail) {
    valStreamBadge.textContent = 'Not tried';
    valStreamBadge.className = 'mono-cell';
    valStreamDetail.textContent = 'Press the button below';
  }
  const parsed = parseEditableGuardsPolicy(guardsSource);
  const byogParsed = validateCustomDetectorsConfig(byogSource);

  if (syncForm) syncSettings(guardsSource, parsed);

  if (livePreviewEl) {
    livePreviewEl.textContent = getPreviewContent(activePreviewFile);
  }
  if (sourceTextarea && document.activeElement !== sourceTextarea) {
    sourceTextarea.value = getPreviewContent(activeSourceFile);
  }

  const show = () => {
    showState(parsed, byogParsed);
    renderValidatorTab(parsed, byogParsed);
  };
  const { ok } = activeSourceFile === 'byog' ? byogParsed : parsed;
  window.clearTimeout(resting);
  if (typing && !ok) resting = window.setTimeout(show, PAUSE);
  else show();
  syncTemplatePressedButtons();
}

// “Use this one”, “Write it” and “Start again” put other files in the place of these. What a person wrote
// is kept until the next edit, and “Start again” reads “Undo” for that long.
function putFiles(files) {
  [guardsSource, agentsSource, byogSource, claudeSource] = files;
  seen = files; // this is no edit
  if (compilerReceipt) compilerReceipt.hidden = true; // “Written below” was about the files before these
}

function replaceFiles(files) {
  const before = allFiles();
  // On a second press in a row, the texts kept at the first one are those the person wrote.
  if (!kept && before.some((text, i) => text !== untouched[i])) {
    kept = { files: before, shown: activeSourceFile, template: activeTemplateId };
  }
  untouched = files.map((text, i) => (text === before[i] ? untouched[i] : text));
  putFiles(files);
}

function startFrom(tpl) {
  replaceFiles([withoutUsualSettings(tpl.guardsMd), tpl.agentsMd, tpl.customDetectorsJson, undefined]);
  activeTemplateId = tpl.id;
  showFile('guards');
  refreshAll(true);
}

// Says what was done, and where the way back is when a person had written something.
function sayReplaced(line) {
  const where = activeTab === 'source' ? '' : 'under “The file itself” ';
  say([line, kept && `Until your next change, “Undo” ${where}brings your file back.`].filter(Boolean).join(' '));
}

const switchTab = bindTabs(tabButtons, 'data-wb-tab', nextTab => {
  activeTab = nextTab;
  wbShareBtn.hidden = nextTab !== 'source' && nextTab !== 'config';
  Object.entries(panels).forEach(([k, el]) => {
    if (el) el.hidden = k !== nextTab;
  });
  if (sourceTextarea) {
    sourceTextarea.value = getPreviewContent(activeSourceFile);
  }
  if (
    window.location.hash !== `#${nextTab}`
    && !window.location.hash.startsWith('#state=')
    && !window.location.hash.startsWith('#policy=')
    && !window.location.hash.startsWith('#p=')
  ) {
    window.history.replaceState(null, '', `#${nextTab}`);
  }
  if (updateSourceCarousel) window.requestAnimationFrame(updateSourceCarousel);
  if (updateWbTabsCarousel) window.requestAnimationFrame(updateWbTabsCarousel);
  tableCarouselUpdaters.forEach(fn => window.requestAnimationFrame(fn));
  if (updatePrevFileCarousel) window.requestAnimationFrame(updatePrevFileCarousel);
});

// Populate Templates Grid
const templateLoadButtons = [];

function syncTemplatePressedButtons() {
  templateLoadButtons.forEach(({ tpl, btn }) => {
    const isActive = tpl.id === activeTemplateId && guardsSource === withoutUsualSettings(tpl.guardsMd);
    btn.setAttribute('aria-pressed', String(isActive));
  });
}

const templateGrid = document.getElementById('wb-template-grid');
if (templateGrid) {
  STARTER_TEMPLATES.forEach((tpl) => {
    const card = document.createElement('article');
    card.className = 'wb-tpl-card';
    const title = document.createElement('h2');
    title.className = 'wb-tpl-title';
    title.textContent = tpl.label;
    const desc = document.createElement('p');
    desc.className = 'prose-muted';
    desc.textContent = tpl.summary;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'plain-btn';
    btn.setAttribute('aria-pressed', String(tpl.id === activeTemplateId && guardsSource === withoutUsualSettings(tpl.guardsMd)));
    btn.textContent = 'Use this one';
    btn.setAttribute('aria-label', 'Use this one: ' + tpl.label);
    btn.addEventListener('click', () => {
      startFrom(tpl);
      switchTab('config', true); // this button goes away with its panel, so the place moves to the tab
      sayReplaced(`The example “${tpl.label}” is loaded.`);
    });
    templateLoadButtons.push({ tpl, btn });
    card.append(title, desc, btn);
    templateGrid.appendChild(card);
  });
}

// Add a pattern without replacing a file we cannot read.
const byogAddBtn = document.getElementById('byog-add-btn');
if (byogAddBtn) {
  const answer = speaker(document.getElementById('byog-add-status'));
  byogAddBtn.addEventListener('click', () => {
    const idRaw = (document.getElementById('byog-id')?.value || '').trim().toUpperCase();
    const pfxRaw = (document.getElementById('byog-prefix')?.value || '').trim();
    const charset = document.getElementById('byog-charset')?.value || 'base62';
    if (!validateCustomDetectorsConfig(byogSource).ok) {
      answer('Check your patterns under “The file itself” first.');
      return;
    }
    const parsedObj = JSON.parse(byogSource);
    if (parsedObj.detectors.some(rule => rule.id === idRaw)) {
      answer('That name is in use. Choose a new name or edit the pattern under “The file itself”.');
      return;
    }
    const sampleBody = charset === 'digits' ? '202604819201' : (charset === 'hex' ? '9a8b7c6d5e4f3a2b1c0d' : '9a8B7c6D5e4F3g2H1j0K');
    const candidate = {
      ...parsedObj,
      custom_detectors_spec: '1.0',
      detectors: [
        ...parsedObj.detectors,
        {
          id: idRaw,
          kind: 'prefix',
          prefix: pfxRaw,
          body_charset: charset,
          min_len: pfxRaw.length + 10,
          max_len: 96,
          is_secret: true,
          must_match: [`${pfxRaw}${sampleBody}`],
          must_not_match: [`${pfxRaw}12`],
        },
      ],
    };
    const check = validateCustomDetectorsConfig(candidate);
    if (!check.ok) {
      answer(`That does not work: ${check.error}`);
      return;
    }
    byogSource = JSON.stringify(candidate, null, 2);
    setActivePreviewFile('byog', false);
    answer(`Added ${idRaw} (${pfxRaw}*)`);
    refreshAll(false);
  });
}

const previewFileTabs = Array.from(document.querySelectorAll('[data-preview-file]'));
const sourceFileTabs = Array.from(document.querySelectorAll('[data-src-file]'));
const setActivePreviewFile = bindTabs(previewFileTabs, 'data-preview-file', (file, button) => {
  activePreviewFile = file;
  livePreviewEl.setAttribute('aria-labelledby', button.id);
  livePreviewEl.textContent = getPreviewContent(file);
  if (updatePrevFileCarousel) window.requestAnimationFrame(updatePrevFileCarousel);
});
const setActiveSourceFile = bindTabs(sourceFileTabs, 'data-src-file', (file, button) => {
  activeSourceFile = file;
  document.getElementById('wb-source-file').setAttribute('aria-labelledby', button.id);
  sourceTextarea.value = getPreviewContent(file);
  showState(parseEditableGuardsPolicy(guardsSource), validateCustomDetectorsConfig(byogSource));
  if (updateSourceCarousel) window.requestAnimationFrame(updateSourceCarousel);
});

if (sourceTextarea) {
  sourceTextarea.addEventListener('input', () => {
    const val = sourceTextarea.value;
    if (activeSourceFile === 'claude') claudeSource = val;
    else if (activeSourceFile === 'agents') agentsSource = val;
    else if (activeSourceFile === 'byog') byogSource = val;
    else guardsSource = val;
    refreshAll(activeSourceFile === 'guards', true);
  });
}

// Write a starting file from a description.
const compilerForm = document.getElementById('wb-compiler-form');
const promptInput = document.getElementById('wb-prompt-input');
const compileBtn = document.getElementById('wb-compile-btn');
const compilerReceipt = document.getElementById('wb-compiler-receipt');
const denyPathsTextarea = document.getElementById('cfg-deny-paths');

function pulseUpdated(el) {
  if (!el || !el.classList) return;
  el.classList.remove('is-updated');
  void el.offsetWidth;
  el.classList.add('is-updated');
}

if (compilerForm && promptInput) {
  const flashCompileBtn = compileBtn ? briefly(compileBtn) : () => {};
  promptInput.addEventListener('input', () => {
    if (compilerReceipt) compilerReceipt.hidden = true;
    compilerForm.classList.remove('is-attention');
  });
  document.querySelectorAll('[data-prompt-example]').forEach((chip) => {
    chip.addEventListener('click', () => {
      const example = chip.getAttribute('data-prompt-example') || '';
      promptInput.value = example;
      compilerForm.requestSubmit ? compilerForm.requestSubmit() : compilerForm.dispatchEvent(new Event('submit', { cancelable: true }));
    });
  });
  compilerForm.addEventListener('submit', (ev) => {
    ev.preventDefault();
    const text = promptInput.value.trim();
    if (!text) {
      if (compilerReceipt) {
        compilerReceipt.textContent = 'Describe your stack or action rules above (e.g. Next.js + Stripe, block deploys, ask before git push) or pick an example below.';
        compilerReceipt.hidden = false;
      }
      compilerForm.classList.remove('is-attention');
      void compilerForm.offsetWidth;
      compilerForm.classList.add('is-attention');
      promptInput.focus();
      return;
    }
    const res = compilePolicyFromPrompt(text);
    if (!compilerReceipt) return;
    if (!res.ok) {
      if (compileBtn) compileBtn.textContent = 'Write it';
      compilerReceipt.textContent = res.error;
      compilerReceipt.hidden = false;
      return;
    }
    const patterns = JSON.stringify(
      res.customDetectors || {
        $schema: 'https://www.guards.md/schemas/custom-detectors-v1.schema.json',
        custom_detectors_spec: '1.0',
        detectors: [],
      },
      null,
      2,
    );
    const nextGuards = withoutUsualSettings(res.markdown);
    const parsedNext = parseEditableGuardsPolicy(nextGuards);
    const totalPaths = parsedNext.ok ? parsedNext.policy.denyPaths.length : 7;
    const addedList = Array.isArray(res.addedDenyPaths) ? res.addedDenyPaths : [];
    const actionPairs = Object.entries(res.actions || {}).map(([k, v]) => `${k}: ${v}`);
    const toolMode = parsedNext.ok ? parsedNext.policy.boundaries.tool_call : 'block_secrets';
    replaceFiles([nextGuards, agentsSource, patterns, claudeSource]);
    if (activeTab !== 'config' && activeTab !== 'source') {
      switchTab('config');
    }
    showFile('guards');
    const parts = [];
    if (addedList.length > 0) {
      const preview = addedList.slice(0, 6).join(', ') + (addedList.length > 6 ? `, +${addedList.length - 6} more` : '');
      parts.push(`+${addedList.length} stack paths (${preview})`);
    }
    if (actionPairs.length > 0) {
      parts.push(`actions (${actionPairs.join(', ')})`);
    }
    if (toolMode === 'block') {
      parts.push('boundaries.tool_call: block');
    }
    if (Array.isArray(res.extractedPrefixes) && res.extractedPrefixes.length > 0) {
      parts.push(`custom prefixes (${res.extractedPrefixes.join(', ')})`);
    }
    if (parts.length > 0) {
      compilerReceipt.textContent = `Wrote GUARDS.md (${totalPaths} closed paths): added ${parts.join(' · ')}.`;
    } else {
      compilerReceipt.textContent = `Wrote baseline GUARDS.md (${totalPaths} closed paths: .env and private keys). Add stack names, file globs (e.g. *.secret), or actions (e.g. block npm publish, ask git push) to tighten further.`;
    }
    compilerReceipt.hidden = false;
    flashCompileBtn('Written ✓');
    revealAdoptionBar();
    refreshAll(true);
    if (denyPathsTextarea && addedList.length > 0) {
      denyPathsTextarea.scrollTop = denyPathsTextarea.scrollHeight;
    }
    pulseUpdated(denyPathsTextarea);
    pulseUpdated(livePreviewEl);
    pulseUpdated(sourceTextarea);
    pulseUpdated(compilerReceipt);
    sayReplaced('');
  });
}

// Validator controls
if (valPathInput) {
  valPathInput.addEventListener('input', () => refreshAll(false));
}
if (valSampleInput) {
  valSampleInput.addEventListener('input', () => {
    sampleStreamText = valSampleInput.value;
    refreshAll(false);
  });
}
document.querySelectorAll('[data-wb-chunk]').forEach((btn) => {
  btn.addEventListener('click', () => {
    activeChunkMode = btn.getAttribute('data-wb-chunk') || '16-char';
    document.querySelectorAll('[data-wb-chunk]').forEach((b) => {
      b.setAttribute('aria-pressed', String(b === btn));
    });
    refreshAll(false);
  });
});

const MAX_RANDOM_CUT_SAMPLE_CHARS = 16384;

const run200Btn = document.getElementById('val-run-200-btn');
if (run200Btn) {
  run200Btn.addEventListener('click', () => {
    const parsed = parseEditableGuardsPolicy(guardsSource);
    const byogParsed = validateCustomDetectorsConfig(byogSource);
    if (!parsed.ok || !byogParsed.ok) {
      say('Correct the mistake first.');
      return;
    }
    const text = valSampleInput ? valSampleInput.value : sampleStreamText;
    if (text.length > MAX_RANDOM_CUT_SAMPLE_CHARS) {
      if (valStreamBadge && valStreamDetail) {
        valStreamBadge.textContent = 'Too long';
        valStreamBadge.className = 'mono-cell deny-word';
        valStreamDetail.textContent = 'This test takes up to 16,384 characters. Shorten the text and try again.';
        say(valStreamDetail.textContent);
      }
      return;
    }
    const eq = runRandomCutEquivalence(text, 200, {
      ...parsed.policy,
      customDetectors: byogParsed.detectors,
    });
    if (valStreamBadge && valStreamDetail) {
      const ok = eq.passed === eq.total;
      valStreamBadge.textContent = ok ? 'OK' : 'Different';
      valStreamBadge.className = `mono-cell ${ok ? 'ok-word' : 'deny-word'}`;
      valStreamDetail.textContent = `${eq.passed} of ${eq.total} random ways to cut the text gave the same result (${eq.elapsedMs} ms)`;
      say(valStreamDetail.textContent + '.');
      if (ok) revealAdoptionBar();
    }
  });
}

// Top bar actions: Load, Copy, Download, Share
function triggerDownload(filename, content) {
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

const loadInput = document.getElementById('wb-load-file');
if (loadInput) {
  loadInput.addEventListener('change', async () => {
    const file = loadInput.files && loadInput.files[0];
    if (!file) return;
    let text;
    try {
      text = decodeFile(new Uint8Array(await file.arrayBuffer()));
    } catch (error) {
      loadInput.value = '';
      say(error.line ? `Line ${error.line}. Save the file as UTF-8 and try again.` : 'Could not open this file.');
      return;
    }
    const name = file.name.toLowerCase();
    let kind = 'guards';
    if (name.endsWith('.json')) {
      byogSource = text;
      kind = 'byog';
    } else if (name === 'claude.md') {
      claudeSource = text;
      kind = 'claude';
    } else if (name.includes('agents')) {
      agentsSource = text;
      kind = 'agents';
    } else {
      guardsSource = text;
    }
    showFile(kind);
    if (activeTab !== 'config' && activeTab !== 'source') switchTab('source');
    refreshAll(kind === 'guards');
    loadInput.value = '';
    say(`Opened ${file.name}.`);
  });
}

// Puts another word on a button for a moment. Its own word is read once, so that two quick presses do not leave “Copied” on it.
function briefly(btn) {
  const word = btn.textContent;
  let back = 0;
  return now => {
    btn.textContent = now;
    window.clearTimeout(back);
    back = window.setTimeout(() => { btn.textContent = word; }, 1600);
  };
}

function bindCopy(btn, file) {
  if (!btn) return;
  const show = briefly(btn);
  btn.addEventListener('click', async () => {
    const kind = file();
    try {
      await navigator.clipboard.writeText(getPreviewContent(kind));
      show('Copied');
      say(`Copied ${fileNames[kind]}.`);
      revealAdoptionBar();
    } catch {
      show('Failed');
      say('Could not copy. Allow clipboard access and try again.');
    }
  });
}

function showFile(kind) {
  document.getElementById('wb-src-tab-claude').hidden = claudeSource === undefined;
  document.getElementById('wb-prev-tab-claude').hidden = claudeSource === undefined;
  setActivePreviewFile(kind);
  setActiveSourceFile(kind);
}

function visibleFile() {
  if (activeTab === 'source') return activeSourceFile;
  if (activeTab === 'config') return activePreviewFile;
  return 'guards';
}

bindCopy(document.getElementById('wb-copy-btn'), visibleFile);
bindCopy(document.getElementById('wb-preview-copy'), () => activePreviewFile);

function isEditorAnalyticsDisabled() {
  if (typeof navigator !== 'undefined') {
    if (navigator.globalPrivacyControl === true) return true;
    if (navigator.doNotTrack === '1' || navigator.doNotTrack === 'yes') return true;
  }
  if (typeof window !== 'undefined' && window.doNotTrack === '1') return true;
  try {
    return localStorage.getItem('plausible_ignore') === 'true';
  } catch {
    return false;
  }
}

function trackEditorSiteEvent(eventName, props) {
  if (isEditorAnalyticsDisabled() || typeof fetch !== 'function') return;
  try {
    fetch('/api/event', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        n: eventName,
        u: 'https://www.guards.md/editor/',
        d: 'guards.md',
        r: null,
        p: props && Object.keys(props).length ? props : undefined,
      }),
      keepalive: true,
    }).catch(() => {});
  } catch {}
}

if (copyBadgeBtn) {
  const showBadgeCopied = briefly(copyBadgeBtn);
  copyBadgeBtn.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(BADGE_MARKDOWN);
      showBadgeCopied('Copied');
      say('Copied README badge.');
      trackEditorSiteEvent('badge_markdown_copied');
    } catch {
      showBadgeCopied('Failed');
      say('Could not copy. Allow clipboard access and try again.');
    }
  });
}

document.querySelectorAll('[data-star-placement]').forEach((link) => {
  link.addEventListener('click', () => {
    trackEditorSiteEvent('github_star_clicked', {
      placement: link.getAttribute('data-star-placement') || 'editor',
    });
  });
});

const wbDownloadBtn = document.getElementById('wb-download-btn');
if (wbDownloadBtn) {
  wbDownloadBtn.addEventListener('click', () => {
    triggerDownload(fileNames[visibleFile()], getPreviewContent(visibleFile()));
    revealAdoptionBar();
  });
}

const wbDownloadActiveBtn = document.getElementById('wb-download-active-btn');
if (wbDownloadActiveBtn) {
  wbDownloadActiveBtn.addEventListener('click', () => {
    const name = fileNames[activeSourceFile];
    triggerDownload(name, getPreviewContent(activeSourceFile));
    revealAdoptionBar();
  });
}

const wbResetBtn = document.getElementById('wb-reset-btn');
if (wbResetBtn) {
  wbResetBtn.addEventListener('click', () => {
    if (kept) {
      const { files, shown, template, address } = kept;
      kept = null;
      putFiles(files);
      activeTemplateId = template;
      if (address) window.history.replaceState(null, '', address);
      showFile(shown);
      refreshAll(true);
      say('Your file is back.');
      return;
    }
    const address = window.location.href;
    startFrom(defaultTpl);
    if (kept) kept.address = address;
    window.history.replaceState(null, '', window.location.pathname); // the link to the file before is over
    sayReplaced('Started again.');
  });
}

const wbShareBtn = document.getElementById('wb-share-btn');
const showOnShare = briefly(wbShareBtn);
const share = document.getElementById('wb-share');
const choices = document.getElementById('wb-share-choices');
const shareError = document.getElementById('wb-share-error');
const extras = new Map();
let mainFile;

wbShareBtn.addEventListener('click', () => {
  mainFile = visibleFile();
  document.getElementById('wb-share-file').textContent = fileNames[mainFile];
  shareError.hidden = true;
  choices.replaceChildren();
  extras.clear();
  for (const [file, name] of Object.entries(fileNames)) {
    if (file === mainFile || getPreviewContent(file) === undefined) continue;
    const label = document.createElement('label');
    label.className = 'wb-check-row';
    const box = document.createElement('input');
    box.type = 'checkbox';
    box.checked = false;
    label.append(box, 'Also put in: ' + name);
    choices.appendChild(label);
    extras.set(file, box);
  }
  share.showModal();
});
document.getElementById('wb-share-cancel').addEventListener('click', () => share.close());

// Check just the files going into the link, using the current policy and patterns.
function containsSecret(files) {
  const parsedPolicy = parseEditableGuardsPolicy(guardsSource);
  const byogParsed = validateCustomDetectorsConfig(byogSource);
  const policyDeclaredDenylist = new Set(parsedPolicy.ok ? parsedPolicy.policy.denylist : []);
  const byogDetectors = byogParsed.ok ? byogParsed.detectors : [];
  const byogDetectorIds = new Set(byogDetectors.map((d) => d.id));
  const byogDeclaredSamples = new Set();
  if (byogParsed.ok) {
    try {
      const rawByog = JSON.parse(byogSource);
      if (rawByog && Array.isArray(rawByog.detectors)) {
        for (const d of rawByog.detectors) {
          if (!d || typeof d !== 'object') continue;
          if (typeof d.literal === 'string' && d.literal) byogDeclaredSamples.add(d.literal);
          if (typeof d.prefix === 'string' && d.prefix) byogDeclaredSamples.add(d.prefix);
          for (const list of [d.must_match, d.must_not_match]) {
            if (!Array.isArray(list)) continue;
            for (const s of list) {
              if (typeof s === 'string' && s) {
                byogDeclaredSamples.add(s);
                for (const m of scanCustomDetectors(s, byogDetectors)) {
                  if (m.value) byogDeclaredSamples.add(m.value);
                }
              }
            }
          }
        }
      }
    } catch {
      // Only allow samples we could read.
    }
  }

  const builtinHits = Object.values(files).some(text =>
    scanDeterministic(text, { presets: ['secrets'] }).some(hit => hit.isSecret));

  const shareScanOpts = {
    presets: ['secrets'],
    denylist: parsedPolicy.ok ? parsedPolicy.policy.denylist : [],
    customDetectors: byogDetectors,
  };
  const isBuiltinHit = (h) => !byogDetectorIds.has(h.category) && h.category !== 'CUSTOM_DENYLIST';

  const guardsBlockingHits = scanDeterministic(files.g || '', shareScanOpts).filter((h) => {
    if (!h.isSecret) return false;
    if (isBuiltinHit(h)) return true;
    if (h.category === 'CUSTOM_DENYLIST' && policyDeclaredDenylist.has(h.value)) return false;
    if (byogDetectorIds.has(h.category) && byogDeclaredSamples.has(h.value)) return false;
    return true;
  });
  const instructions = [files.a, files.c].some(text =>
    text && scanDeterministic(text, shareScanOpts).some(hit => hit.isSecret));
  const byogBlockingHits = scanDeterministic(files.b || '', shareScanOpts).filter((h) => {
    if (!h.isSecret) return false;
    if (isBuiltinHit(h)) return true;
    if (byogDetectorIds.has(h.category) && byogDeclaredSamples.has(h.value)) return false;
    if (
      h.category === 'CUSTOM_DENYLIST'
      && byogDeclaredSamples.has(h.value)
      && byogDetectors.some(
        (d) => (d.kind === 'prefix' && h.value.startsWith(d.prefix)) || (d.kind === 'literal' && h.value === d.literal),
      )
    ) {
      return false;
    }
    return true;
  });

  return builtinHits || instructions || guardsBlockingHits.length > 0 || byogBlockingHits.length > 0;
}

document.getElementById('wb-share-copy').addEventListener('click', async () => {
  const files = { [fileKeys[mainFile]]: getPreviewContent(mainFile) };
  for (const [file, box] of extras) {
    if (box.checked) files[fileKeys[file]] = getPreviewContent(file);
  }
  const text = JSON.stringify(files);
  if (Object.values(files).some(value => value.length > 16384) || new TextEncoder().encode(text).length > 24576) {
    shareError.textContent = 'Too long for a link. Choose fewer files or download the file.';
  } else if (containsSecret(files)) {
    shareError.textContent = 'There is a secret in the selected text. Remove it before sharing.';
  } else {
    const hash = '#state=' + encodeBase64Url(text);
    try {
      await navigator.clipboard.writeText(window.location.origin + '/editor/' + hash);
      window.history.replaceState(null, '', hash);
      share.close();
      showOnShare('Copied');
      say('The link is copied.');
      return;
    } catch {
      shareError.textContent = 'Could not copy the link. Allow clipboard access and try again.';
    }
  }
  shareError.hidden = false;
});

showFile(activeSourceFile);
switchTab(activeTab);
refreshAll(true);
