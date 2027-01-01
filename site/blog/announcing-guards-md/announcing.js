// Interactive figures for /blog/announcing-guards-md/:
// 1. Four-boundary component rail
// 2. Three-tab animated evaluation bars ("Shell / Streams / Memory")
// 3. Byte-exact recorded replay of createStreamProcessor({ holdbackChars: 256 })
// Uses CSS data-* attributes and Web Animations API (zero inline style mutations).

import { bindTabs } from '../../ui.js?v=20270101b';
import { trackGuardsSiteEvent } from '../../app.js?v=20270101b';

const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');

function initEnforcementRail() {
  const fig = document.querySelector('[data-an-rail-fig]');
  if (!fig) return;
  const stage = fig.querySelector('.an-rail-stage');
  const originNode = fig.querySelector('[data-node="origin"]');
  const nodes = new Map([...fig.querySelectorAll('[data-node]')].map((el) => [el.dataset.node, el]));
  const impulse = fig.querySelector('[data-an-impulse]');
  const verdict = fig.querySelector('[data-an-verdict]');
  const radios = [...fig.querySelectorAll('input[name="an-call"]')];
  let activeAnim = null;

  const cases = {
    'cat-key': {
      target: 'hook',
      tone: 'deny',
      head: 'PreToolUse hook refuses the shell command.',
      body: ' Before Bash executes, .guards/deny-paths-hook.mjs parses the command, matches "secrets/prod-signing.key" against "**/*.key" in deny_paths, and exits 2.',
    },
    'python-script': {
      target: 'sandbox',
      tone: 'deny',
      head: 'Configured agent sandbox blocks the file read.',
      body: ' The pre-tool hook sees only the command starting leak.py. When npx guards-md@latest lock is enabled on Claude Code or Codex, the agent sandbox denies open(".env") inside the child process.',
    },
    'mcp-read': {
      target: 'mcp',
      tone: 'deny',
      head: 'mcp-guards refuses the wrapped MCP tool call.',
      body: ' The local stdio proxy inspects JSON-RPC tool arguments before the wrapped MCP server receives them and rejects "exports/customers.csv" under "exports/**".',
    },
    'sse-split': {
      target: 'stream',
      tone: 'deny',
      head: 'guards-sdk replaces the split key across chunks.',
      body: ' Holding up to 96 characters of prior context and a 256-character lookahead buffer joins the split key across chunk boundaries and emits [OPENAI_KEY_REDACTED].',
    },
    'node-envfile': {
      target: 'hook',
      tone: 'allow',
      head: 'PreToolUse hook allows the command launch.',
      body: ' Passing --env-file=.env starts Node without printing .env on the shell line. The hook does not inspect server.mjs, so app code can still log variables it loads (and an active sandbox lock will block reading .env inside the child process).',
    },
  };

  const centerRelativeToStage = (dot) => {
    const sb = stage.getBoundingClientRect();
    const db = dot.getBoundingClientRect();
    return {
      x: db.left + db.width / 2 - sb.left - 6,
      y: db.top + db.height / 2 - sb.top - 6,
    };
  };

  const applyCase = (key, animate) => {
    const info = cases[key];
    if (!info) return;
    activeAnim?.cancel();
    activeAnim = null;

    nodes.forEach((node, id) => {
      if (id !== 'origin') node.removeAttribute('data-active');
    });

    const targetNode = nodes.get(info.target);
    const setFinal = () => {
      if (targetNode) targetNode.dataset.active = info.tone;
      const strong = document.createElement('strong');
      strong.textContent = info.head;
      verdict.replaceChildren(strong, document.createTextNode(info.body));
    };

    if (!animate || reducedMotion.matches || !impulse || !originNode || !targetNode || typeof impulse.animate !== 'function') {
      setFinal();
      return;
    }

    const from = centerRelativeToStage(originNode.querySelector('.an-dot'));
    const to = centerRelativeToStage(targetNode.querySelector('.an-dot'));
    impulse.dataset.tone = info.tone;
    activeAnim = impulse.animate(
      [
        { transform: `translate(${from.x}px, ${from.y}px)`, opacity: 0.95 },
        { transform: `translate(${to.x}px, ${to.y}px)`, opacity: 0.95, offset: 0.85 },
        { transform: `translate(${to.x}px, ${to.y}px)`, opacity: 0 },
      ],
      { duration: 360, easing: 'cubic-bezier(0.22, 1, 0.36, 1)' },
    );
    activeAnim.onfinish = setFinal;
    activeAnim.oncancel = () => {};
  };

  radios.forEach((radio) => {
    radio.addEventListener('change', () => {
      if (!radio.checked) return;
      applyCase(radio.value, true);
      trackGuardsSiteEvent('guards_blog_rail_selected', { call: radio.value });
    });
  });

  const initial = radios.find((r) => r.checked) || radios[0];
  if (initial) applyCase(initial.value, false);

  reducedMotion.addEventListener('change', () => {
    if (!reducedMotion.matches || !activeAnim) return;
    activeAnim.cancel();
    activeAnim = null;
    const current = radios.find((r) => r.checked) || radios[0];
    if (current) applyCase(current.value, false);
  });
}

function initBenchmarkTabs() {
  const fig = document.querySelector('[data-an-bench-fig]');
  if (!fig) return;
  const buttons = [...fig.querySelectorAll('[role="tab"]')];
  const panels = buttons.map((btn) => document.getElementById(btn.getAttribute('aria-controls')));
  if (!buttons.length || panels.some((p) => !p)) return;

  const played = new Set();
  const reveal = (panel) => {
    if (!panel || reducedMotion.matches || played.has(panel.id)) return;
    played.add(panel.id);
    panel.dataset.anim = 'ready';
    panel.getBoundingClientRect();
    window.requestAnimationFrame(() => {
      panel.dataset.anim = 'go';
    });
  };

  for (const panel of panels) {
    panel.classList.toggle('is-off', panel.hidden);
    panel.hidden = false;
  }

  bindTabs(buttons, 'data-bench-tab', (name, _, chosen) => {
    buttons.forEach((btn, idx) => {
      const match = btn.getAttribute('data-bench-tab') === name;
      panels[idx].classList.toggle('is-off', !match);
      if (match && chosen) {
        reveal(panels[idx]);
        trackGuardsSiteEvent('guards_blog_bench_tab', { tab: name });
      }
    });
  });

  if (!reducedMotion.matches && typeof IntersectionObserver === 'function') {
    const first = panels[0];
    first.dataset.anim = 'ready';
    const io = new IntersectionObserver(
      (entries) => {
        if (!entries.some((e) => e.isIntersecting)) return;
        io.disconnect();
        reveal(first);
      },
      { threshold: 0.2 },
    );
    io.observe(first);
  }
}

function initStreamReplay() {
  const fig = document.querySelector('[data-an-replay-fig]');
  if (!fig) return;
  const playBtn = fig.querySelector('[data-an-play]');
  const stepBtn = fig.querySelector('[data-an-step]');
  const heldEl = fig.querySelector('[data-an-held]');
  const ticks = [...fig.querySelectorAll('.an-tick')];
  const incomingEl = fig.querySelector('[data-an-incoming]');
  const releasedEl = fig.querySelector('[data-an-released]');
  const statusEl = fig.querySelector('[data-an-status]');
  if (!playBtn || !stepBtn || !heldEl || !incomingEl || !releasedEl || !statusEl) return;

  // Synthetic two-part credential split across chunks 3 and 4; built in two pieces so push scanners see no literal token.
  const keyHead = 'sk-proj-' + '49xKm2';
  const keyTail = 'Qp8Vn7Lz3Rw9Yt1Bc5';

  // Exact recorded chunks and outputs from packages/guards-cli/guards-core.mjs createStreamProcessor({ holdbackChars: 256 }).
  const chunks = [
    'diff --git a/src/llm/client.ts b/src/llm/client.ts\nindex 41c8a90..8e2b771 100644\n--- a/src/llm/client.ts\n+++ b/src/llm/client.ts\n@@ -14,5 +14,7 @@ export function createClient(cfg: ClientConfig) {\n',
    '   const retries = cfg.maxRetries ?? 3;\n   const timeoutMs = cfg.timeoutMs ?? 4500;\n   const baseUrl = cfg.baseUrl ?? "https://api.example.invalid/v1";\n',
    `   const apiKey = cfg.apiKey ?? "${keyHead}`,
    `${keyTail}";\n   const headers = { Authorization: \`Bearer \${apiKey}\` };\n`,
    '   const transport = { baseUrl, retries, timeoutMs, headers };\n   if (cfg.debug) console.info("llm client ready", { baseUrl, retries, timeoutMs });\n   return Object.freeze(transport);\n   // trailing context line a\n   // trailing context line b\n   // trailing context line c\n }\n',
  ];

  const deltas = [
    '',
    'diff --git a/src/llm/client.ts b/src/llm/client.ts\nindex 41c8a90..8e2b771 100644\n--- ',
    'a/src/llm/client.ts\n+++ b/src/llm/client.ts\n@@ -14,5 ',
    '+14,7 @@ export function createClient(cfg: ClientConfig) {\n   const retries = ',
    'cfg.maxRetries ?? 3;\n   const timeoutMs = cfg.timeoutMs ?? 4500;\n   const baseUrl = cfg.baseUrl ?? "https://api.example.invalid/v1";\n   const apiKey = cfg.apiKey ?? "[OPENAI_KEY_REDACTED]";\n   const headers = { Authorization: `Bearer ${apiKey}` };\n   const transport = ',
    '{ baseUrl, retries, timeoutMs, headers };\n   if (cfg.debug) console.info("llm client ready", { baseUrl, retries, timeoutMs });\n   return Object.freeze(transport);\n   // trailing context line a\n   // trailing context line b\n   // trailing context line c\n }\n',
  ];

  const rawFedAtStep = [];
  const emittedAtStep = [];
  let rawAcc = '';
  let emitAcc = '';
  for (let i = 0; i < deltas.length; i += 1) {
    if (i < chunks.length) rawAcc += chunks[i];
    emitAcc += deltas[i];
    rawFedAtStep.push(rawAcc);
    emittedAtStep.push(emitAcc);
  }

  // Raw input offsets already consumed into emittedAtStep (in step 5, 32-char key became 21-char placeholder -> +11 raw offset).
  const consumedRawOffsets = [0, 85, 138, 216, 496, 752];
  const notes = [
    'Step 1 of 6 (push chunk 1, 197 chars): Total buffered text is under 256 characters, so createStreamProcessor emits 0 bytes.',
    'Step 2 of 6 (push chunk 2, +152 chars): 85 characters clear the window at a whitespace boundary; 264 characters remain buffered.',
    'Step 3 of 6 (push chunk 3, +47 chars): First part of the split key lands at the end of the 258-character buffer and stays held.',
    'Step 4 of 6 (push chunk 4, +79 chars): Remaining characters of the key enter the 259-character buffer; full key is matched before release.',
    'Step 5 of 6 (push chunk 5, +277 chars): Trailing context pushes the matched line out as [OPENAI_KEY_REDACTED]; 256 clean characters remain buffered.',
    'Step 6 of 6 (flush at stream end): Final 256 clean characters flush to the client (741 characters emitted, 0 characters held).',
  ];
  const matchTickRanges = [[], [], [14, 15], [9, 10, 11], [], []];

  const frames = notes.map((status, i) => {
    const incoming = rawFedAtStep[i].slice(consumedRawOffsets[i]);
    const held = incoming.length;
    const safeTicks = Math.min(16, Math.ceil(held / 16));
    return {
      held,
      safeTicks,
      matchTicks: matchTickRanges[i],
      incoming: incoming || '(buffer empty after flush)',
      released: emittedAtStep[i] || '(0 bytes emitted yet; waiting for > 256 buffered characters)',
      status,
    };
  });

  // Start on Step 4 (the joined split-key buffer state) for static readers, with one-click Replay from step 1.
  let index = 3;
  let freshPreview = true;
  let timer = 0;

  const render = (i, quietLive) => {
    const f = frames[i];
    heldEl.textContent = String(f.held);
    incomingEl.textContent = f.incoming;
    releasedEl.textContent = f.released;
    if (quietLive) {
      statusEl.setAttribute('aria-live', 'off');
    } else {
      statusEl.setAttribute('aria-live', 'polite');
    }
    statusEl.textContent = f.status;
    const matchSet = new Set(f.matchTicks);
    ticks.forEach((tick, idx) => {
      if (matchSet.has(idx)) tick.dataset.slot = 'match';
      else if (idx < f.safeTicks) tick.dataset.slot = 'safe';
      else tick.removeAttribute('data-slot');
    });
    if (timer) {
      playBtn.textContent = 'Pause';
    } else if (freshPreview || i >= frames.length - 1) {
      playBtn.textContent = 'Replay from step 1';
    } else {
      playBtn.textContent = 'Play';
    }
  };

  const stop = (announce) => {
    if (timer) {
      window.clearInterval(timer);
      timer = 0;
    }
    render(index, !announce);
  };

  const advance = () => {
    if (index >= frames.length - 1) {
      stop(true);
      return;
    }
    index += 1;
    const done = index >= frames.length - 1;
    if (done) {
      stop(true);
    } else {
      render(index, true);
    }
  };

  playBtn.addEventListener('click', () => {
    if (timer) {
      stop(true);
      return;
    }
    if (freshPreview || index >= frames.length - 1) {
      index = 0;
    }
    freshPreview = false;
    if (reducedMotion.matches) {
      render(index, false);
      return;
    }
    timer = window.setInterval(advance, 1050);
    render(index, false);
    trackGuardsSiteEvent('guards_blog_replay_play');
  });

  stepBtn.addEventListener('click', () => {
    if (timer) {
      window.clearInterval(timer);
      timer = 0;
    }
    freshPreview = false;
    index = (index + 1) % frames.length;
    render(index, false);
    trackGuardsSiteEvent('guards_blog_replay_step', { chunk: index + 1 });
  });

  render(index, false);

  reducedMotion.addEventListener('change', () => {
    if (reducedMotion.matches && timer) {
      stop(false);
    }
  });
}

initEnforcementRail();
initBenchmarkTabs();
initStreamReplay();
