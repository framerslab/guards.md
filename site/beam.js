// Tabs, the examples of the home page that play one after the other until the reader takes over, and the strokes of the chart.
import { bindTabs } from './ui.js?v=20261231y';
import { trackGuardsSiteEvent } from './app.js?v=20261231y';

const still = window.matchMedia('(prefers-reduced-motion: reduce)');
const wide = window.matchMedia('(min-width: 60.0625em)');
const phone = window.matchMedia('(max-width: 47.5em)');

function tabsOf(kind, onSelect) {
  const buttons = [...document.querySelectorAll(`[id^="${kind}-tab-"]`)];
  const panels = buttons.map((button) => document.getElementById(button.getAttribute('aria-controls')));
  if (!buttons.length || panels.some((panel) => !panel)) return null;
  const select = bindTabs(buttons, 'data-tab', (name, _, chosen) => {
    buttons.forEach((button, i) => panels[i].classList.toggle('is-off', button.getAttribute('data-tab') !== name));
    onSelect(name, chosen);
  });
  // The page comes with the first one open and the others hidden, for readers without scripts.
  for (const panel of panels) {
    panel.classList.toggle('is-off', panel.hidden);
    panel.hidden = false;
  }
  return { names: buttons.map((button) => button.getAttribute('data-tab')), select };
}

function initStage() {
  const gate = document.querySelector('[data-stage]');
  const stage = gate?.querySelector('.stage');
  const key = gate?.querySelector('.play');
  if (!stage || !key) return;
  const pulse = gate.querySelector('.pulse');
  const lines = [...gate.querySelectorAll('[data-line]')];
  const reader = { looks: false, points: false, focuses: false };
  let current = '';
  let run = null; // What plays now. Aborting it ends its timers as well.
  let goesOn = false; // The next example follows by itself.

  const storyOf = (name) => document.getElementById(`story-${name}`);

  // Both waits answer false when the run is over.
  const wait = (ms, signal) => new Promise((done) => {
    if (signal.aborted) return done(false);
    const end = () => { window.clearTimeout(timer); done(false); };
    const timer = window.setTimeout(() => { signal.removeEventListener('abort', end); done(true); }, ms);
    signal.addEventListener('abort', end, { once: true });
  });
  const waiting = new Set();
  const changed = () => [...waiting].forEach((look) => look());
  const until = (test, signal) => new Promise((done) => {
    const look = () => {
      if (!signal.aborted && !test()) return;
      waiting.delete(look);
      signal.removeEventListener('abort', look);
      done(!signal.aborted);
    };
    waiting.add(look);
    signal.addEventListener('abort', look);
    look();
  });
  const looks = () => reader.looks && !document.hidden;

  // Everything is there and nothing moves.
  const rest = (name) => {
    storyOf(name).removeAttribute('data-plays');
    storyOf(name).querySelectorAll('.call').forEach((call) => call.removeAttribute('data-at'));
    // The lines of the file that answered in this example stay lit.
    const met = new Set([...storyOf(name).querySelectorAll('[data-by]')].map((call) => call.dataset.by));
    lines.forEach((line) => line.toggleAttribute('data-lit', met.has(line.dataset.line)));
  };

  // A small light goes down the beam, from the line of the file to the call that it answers.
  const send = (line, call) => {
    if (!wide.matches || typeof pulse?.animate !== 'function') return;
    const top = gate.getBoundingClientRect().top;
    const middle = (el) => { const box = el.getBoundingClientRect(); return box.top + box.height / 2 - top; };
    pulse.animate([
      { transform: `translateY(${middle(line)}px)`, opacity: 0 },
      { opacity: 0.9, offset: 0.2 },
      { opacity: 0.9, offset: 0.85 },
      { transform: `translateY(${middle(call)}px)`, opacity: 0 },
    ], { duration: 420, easing: 'cubic-bezier(0.4, 0, 0.3, 1)' });
  };

  const play = async (name, signal) => {
    const story = storyOf(name);
    const calls = [...story.querySelectorAll('.call')];
    calls.forEach((call) => call.setAttribute('data-at', 'wait'));
    lines.forEach((line) => line.removeAttribute('data-lit'));
    story.getBoundingClientRect();
    story.setAttribute('data-plays', '');
    if (!(await wait(260, signal))) return false;
    for (const call of calls) {
      call.setAttribute('data-at', 'asks');
      if (!(await wait(240, signal))) return false;
      const line = lines.find((one) => one.dataset.line === call.dataset.by);
      if (line) {
        line.setAttribute('data-lit', '');
        send(line, call);
      }
      call.setAttribute('data-at', 'checks');
      if (!(await wait(line ? 400 : 260, signal))) return false;
      call.setAttribute('data-at', 'done');
      if (!(await wait(300, signal))) return false;
    }
    return true;
  };

  const show = () => {
    key.dataset.play = goesOn ? 'pause' : 'play';
    key.setAttribute('aria-label', goesOn ? 'Pause the examples' : 'Play the examples');
  };
  const stop = () => {
    run?.abort();
    run = null;
    goesOn = false;
    gate.classList.remove('is-playing');
    rest(current);
    show();
  };
  const start = async (onlyThisOne) => {
    stop();
    run = new AbortController();
    const { signal } = run;
    goesOn = !onlyThisOne;
    show();
    for (;;) {
      if (!(await until(looks, signal))) return;
      const name = current;
      if (goesOn) {
        gate.classList.remove('is-playing');
        stage.getBoundingClientRect();
        gate.classList.add('is-playing');
      }
      if (!(await play(name, signal))) return;
      if (!goesOn) break;
      // It stays for as long as somebody points at it or stands on its tab.
      if (!(await wait(4200, signal)) || !(await until(() => looks() && !reader.points && !reader.focuses, signal))) return;
      rest(name);
      tabs.select(tabs.names[(tabs.names.indexOf(name) + 1) % tabs.names.length]);
    }
    stop();
  };

  const tabs = tabsOf('story', (name, chosen) => {
    // The reader has picked one: it plays once and stays.
    if (chosen) stop();
    current = name;
    if (!chosen) return;
    rest(name);
    trackGuardsSiteEvent('guards_example_opened', { example: name });
    if (!still.matches) start(true);
  });
  if (!tabs) return;
  [current] = tabs.names;

  key.textContent = '';
  show();
  key.addEventListener('click', () => { if (goesOn) stop(); else start(false); });
  // Somebody who types a command wants nothing to move above it.
  stage.querySelector('[data-own]')?.addEventListener('focusin', stop);
  stage.addEventListener('pointerover', (ev) => { reader.points = ev.pointerType === 'mouse' && Boolean(ev.target.closest('.story')); changed(); });
  stage.addEventListener('pointerleave', () => { reader.points = false; changed(); });
  const tabRow = stage.querySelector('.tabs');
  tabRow.addEventListener('focusin', () => { reader.focuses = true; });
  tabRow.addEventListener('focusout', () => { reader.focuses = false; changed(); });
  document.addEventListener('visibilitychange', changed);
  // On paper every answer is there.
  window.addEventListener('beforeprint', stop);
  // The key that pauses has no room on a phone, so there nothing goes on by itself.
  phone.addEventListener('change', stop);
  still.addEventListener('change', () => { stop(); key.hidden = still.matches; });
  if (typeof IntersectionObserver === 'function') {
    new IntersectionObserver(([entry]) => { reader.looks = entry.isIntersecting; changed(); }, { threshold: 0.15 }).observe(stage);
  } else {
    reader.looks = true;
  }
  if (still.matches) return;
  key.hidden = false;
  start(phone.matches);
}

// The field where a visitor types a command. The check itself is loaded when somebody comes to the field, and it answers in the browser.
function initOwn() {
  const own = document.querySelector('[data-own]');
  const form = own?.querySelector('form');
  const answer = own?.querySelector('.answer');
  if (!form || !answer) return;
  const field = form.elements.namedItem('command');
  let check = null;
  const load = () => {
    check ??= import('./try-command.js?v=20261231y').catch((err) => { check = null; throw err; });
    return check;
  };
  const words = {
    refused: 'refused',
    asks: 'asks you first',
    through: 'let through',
    depends: 'depends on your repository',
    none: 'no answer',
    long: 'too long',
    call: 'not a shell command',
  };
  // The check's own words, as in the examples: without the name of the file in front, and what stands above them already.
  const ownWords = {
    refused: (said) => said.replace(/ \((?:matched|ask a person) ?[\s\S]*$/, ''),
    asks: (said) => said.replace(/ asks you first: `([\s\S]*)`\.$/, ': $1'),
  };
  const more = {
    through: 'Nothing to refuse. It does not look into scripts.',
    depends: 'The files here are made up.',
    none: 'The check did not load or finish in this browser.',
    long: 'This field takes commands of up to 2,000 letters.',
    call: 'mcp-guards and the library check calls like this.',
  };
  let turn = 0;
  // An answer belongs to the words it was given for.
  const clear = () => {
    turn += 1;
    own.classList.remove('is-refused', 'is-asks');
    own.removeAttribute('data-at');
    answer.replaceChildren();
  };
  // A file that never arrives counts as no answer after a while.
  const inTime = (work, ms) => new Promise((done, fail) => {
    const late = window.setTimeout(() => fail(new Error('too late')), ms);
    work.then(done, fail).finally(() => window.clearTimeout(late));
  });
  field.addEventListener('input', clear);

  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const command = field.value.trim();
    clear();
    if (!command) return;
    const mine = turn;
    own.dataset.at = 'checks';
    const slow = window.setTimeout(() => { if (mine === turn) answer.textContent = 'checking…'; }, 700);
    const light = new Promise((done) => window.setTimeout(done, still.matches ? 0 : 320));
    // read_file(".env") in the tabs MCP and Your app is a call of a tool, and no shell runs that line.
    const other = /^[\w.]+\((?!\s*\))/.test(command) ? 'call' : command.length > 2000 ? 'long' : '';
    const { verdict, said } = other ? { verdict: other } : await inTime(load(), 15000).then(({ askTheCheck }) => askTheCheck(command)).catch(() => ({ verdict: 'none' }));
    await light;
    window.clearTimeout(slow);
    if (mine !== turn) return;
    const word = document.createElement('strong');
    const why = document.createElement('span');
    word.textContent = words[verdict];
    why.className = 'why';
    why.textContent = ownWords[verdict]?.(said.replace(/^GUARDS\.md /, '')) ?? more[verdict];
    own.classList.toggle('is-refused', verdict === 'refused');
    own.classList.toggle('is-asks', verdict === 'asks');
    answer.replaceChildren(word, ' ', why);
    own.dataset.at = 'done';
  });
  // Enter asks. Shift and Enter make a new line.
  field.addEventListener('keydown', (ev) => {
    if (ev.key !== 'Enter' || ev.shiftKey || ev.isComposing) return;
    ev.preventDefault();
    form.requestSubmit();
  });
  field.addEventListener('focus', () => load().catch(() => {}), { once: true });
  own.hidden = false;
}

function initWays() {
  const start = (panel) => {
    if (still.matches) return;
    panel.setAttribute('data-plays', 'wait');
    panel.getBoundingClientRect();
    window.requestAnimationFrame(() => panel.setAttribute('data-plays', 'go'));
  };
  const tabs = tabsOf('ways', (name, chosen) => { if (chosen) start(document.getElementById(`ways-${name}`)); });
  if (!tabs || still.matches || typeof IntersectionObserver !== 'function') return;
  const first = document.getElementById(`ways-${tabs.names[0]}`);
  first.setAttribute('data-plays', 'wait');
  const seen = new IntersectionObserver((list) => {
    if (!list.some((entry) => entry.isIntersecting)) return;
    seen.disconnect();
    first.setAttribute('data-plays', 'go');
  }, { threshold: 0.2 });
  seen.observe(first);
}

initStage();
initOwn();
initWays();
