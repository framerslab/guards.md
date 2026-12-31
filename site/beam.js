// Tabs, the examples of the home page that play one after the other until the reader takes over, and the strokes of the chart.
import { bindTabs } from './ui.js';
import { trackGuardsSiteEvent } from './app.js?v=20261231o';

const still = window.matchMedia('(prefers-reduced-motion: reduce)');
const wide = window.matchMedia('(min-width: 60.0625em)');
const phone = window.matchMedia('(max-width: 47.5em)');

function tabsOf(kind, onSelect) {
  const buttons = [...document.querySelectorAll(`[id^="${kind}-tab-"]`)];
  if (!buttons.length) return null;
  const select = bindTabs(buttons, 'data-tab', (name, _, chosen) => {
    for (const button of buttons) {
      document.getElementById(button.getAttribute('aria-controls')).classList.toggle('is-off', button.getAttribute('data-tab') !== name);
    }
    onSelect(name, chosen);
  });
  // The page comes with the first one open and the others hidden, for readers without scripts.
  for (const button of buttons) {
    const panel = document.getElementById(button.getAttribute('aria-controls'));
    panel.classList.toggle('is-off', panel.hidden);
    panel.hidden = false;
  }
  return { names: buttons.map((button) => button.getAttribute('data-tab')), select };
}

function initStage() {
  const gate = document.querySelector('[data-stage]');
  if (!gate) return;
  const stage = gate.querySelector('.stage');
  const key = gate.querySelector('.play');
  const pulse = gate.querySelector('.pulse');
  const rules = [...gate.querySelectorAll('[data-rule-of]')];
  let current = 'files';
  let round = 0; // The run that is on. An older one stops at its next step.
  let playing = false;
  let held = false; // The pointer or the keyboard is on the examples: the next one waits.

  const pause = (ms) => new Promise((done) => { window.setTimeout(done, ms); });
  const storyOf = (name) => document.getElementById(`story-${name}`);
  const linesOf = (name) => [...rules.find((rule) => rule.dataset.ruleOf === name).querySelectorAll('[data-line]')];

  const rest = (name) => {
    const story = storyOf(name);
    story.removeAttribute('data-plays');
    story.querySelectorAll('.call').forEach((call) => call.removeAttribute('data-at'));
    linesOf(name).forEach((line) => line.removeAttribute('data-off'));
  };

  // A small light goes down the line, from the file to the call that it answers.
  const send = (line, call) => {
    if (!wide.matches || !line || typeof pulse.animate !== 'function') return;
    const top = gate.getBoundingClientRect().top;
    const middle = (el) => { const box = el.getBoundingClientRect(); return box.top + box.height / 2 - top; };
    pulse.animate([
      { transform: `translateY(${middle(line)}px)`, opacity: 0 },
      { opacity: 0.9, offset: 0.2 },
      { opacity: 0.9, offset: 0.85 },
      { transform: `translateY(${middle(call)}px)`, opacity: 0 },
    ], { duration: 420, easing: 'cubic-bezier(0.4, 0, 0.3, 1)' });
  };

  const play = async (name) => {
    const mine = ++round;
    const story = storyOf(name);
    const calls = [...story.querySelectorAll('.call')];
    const lines = linesOf(name);
    calls.forEach((call) => call.setAttribute('data-at', 'wait'));
    lines.forEach((line) => line.setAttribute('data-off', ''));
    story.getBoundingClientRect();
    story.setAttribute('data-plays', '');
    await pause(260);
    for (const call of calls) {
      if (mine !== round) return false;
      call.setAttribute('data-at', 'asks');
      await pause(240);
      if (mine !== round) return false;
      const line = lines.find((l) => l.dataset.line === call.dataset.by);
      if (line) {
        line.removeAttribute('data-off');
        send(line, call);
      }
      call.setAttribute('data-at', 'checks');
      await pause(line ? 400 : 260);
      if (mine !== round) return false;
      call.setAttribute('data-at', 'done');
      await pause(300);
    }
    return mine === round;
  };

  const shown = () => stage.getBoundingClientRect().top < window.innerHeight * 0.92 && stage.getBoundingClientRect().bottom > 0 && !document.hidden;

  const stop = () => {
    playing = false;
    round += 1;
    gate.classList.remove('is-playing');
    rest(current);
    key.dataset.play = 'play';
    key.setAttribute('aria-label', 'Play the examples');
  };

  const run = async () => {
    // On a phone there is no room for the key that pauses, so there the first example plays once and stays.
    if (phone.matches) {
      while (!shown()) await pause(400);
      const name = current;
      if (round === 0 && await play(name)) rest(name);
      return;
    }
    playing = true;
    key.dataset.play = 'pause';
    key.setAttribute('aria-label', 'Pause the examples');
    while (playing) {
      while (playing && !shown()) await pause(400);
      if (!playing) return;
      gate.classList.remove('is-playing');
      stage.getBoundingClientRect();
      gate.classList.add('is-playing');
      const name = current;
      if (!(await play(name))) return;
      const mine = round;
      await pause(4200);
      while (playing && mine === round && (held || !shown())) await pause(300);
      if (!playing || mine !== round) return;
      rest(name);
      tabs.select(tabs.names[(tabs.names.indexOf(name) + 1) % tabs.names.length]);
    }
  };

  const tabs = tabsOf('story', (name, chosen) => {
    current = name;
    rules.forEach((rule) => { rule.hidden = rule.dataset.ruleOf !== name; });
    if (!chosen) return;
    // The reader has picked one: it plays once and stays.
    trackGuardsSiteEvent('guards_example_opened', { example: name });
    stop();
    if (!still.matches) play(name).then((whole) => { if (whole) rest(name); });
  });
  if (!tabs) return;

  key.textContent = '';
  key.addEventListener('click', () => { if (playing) stop(); else run(); });
  for (const [on, off] of [['pointerenter', 'pointerleave'], ['focusin', 'focusout']]) {
    stage.addEventListener(on, () => { held = true; });
    stage.addEventListener(off, () => { held = false; });
  }
  still.addEventListener('change', () => { if (still.matches) { stop(); key.hidden = true; } else key.hidden = false; });
  if (still.matches) return;
  key.hidden = false;
  run();
}

function initWays() {
  const panels = [...document.querySelectorAll('.ways')];
  const start = (panel) => {
    if (still.matches) return;
    panel.setAttribute('data-plays', 'wait');
    panel.getBoundingClientRect();
    window.requestAnimationFrame(() => panel.setAttribute('data-plays', 'go'));
  };
  const tabs = tabsOf('ways', (name, chosen) => { if (chosen) start(document.getElementById(`ways-${name}`)); });
  if (!tabs || still.matches || typeof IntersectionObserver !== 'function') return;
  const first = panels.find((panel) => !panel.classList.contains('is-off'));
  first.setAttribute('data-plays', 'wait');
  const seen = new IntersectionObserver((list) => {
    if (!list.some((entry) => entry.isIntersecting)) return;
    seen.disconnect();
    first.setAttribute('data-plays', 'go');
  }, { threshold: 0.25 });
  seen.observe(first);
}

initStage();
initWays();
