#!/usr/bin/env node
/**
 * guards-md.mjs: Zero-dependency Node 18+ CLI, repo discovery engine,
 * hook and ignore-file installer for 12 coding agents, stdio MCP firewall proxy and server, git
 * pre-commit & commit-msg scanner, UNIX pipe redactor, and reference
 * runtime for GUARDS.md 1.0.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { StringDecoder } from 'node:string_decoder';
import { fileURLToPath } from 'node:url';

export * from './guards-core.mjs';

import {
  CANONICAL_GUARDS_MD,
  SELF_PROTECTED_PATTERNS,
  compilePolicyFromPrompt,
  convertGuardrailsMd,
  createDefaultGuardsPolicy,
  createGuardPipeline,
  createStreamProcessor,
  globToRegex,
  guardStreamSync,
  isSelfProtectedPath,
  matchDenyPath,
  mergeGuardsPolicies,
  parseGuardsPolicy,
  policyToScanOptions,
  redactOnePass,
  scanDeterministic,
  stripAnsiSgr,
  unescapeGitDiffPath,
  unionStrings,
  validateCustomDetectorsConfig,
} from './guards-core.mjs';

const SELF_FILE = (() => {
  const raw = fileURLToPath(import.meta.url);
  try {
    return fs.realpathSync(raw);
  } catch {
    return raw;
  }
})();
const __dirname = path.dirname(SELF_FILE);

const CLI_VERSION = '1.3.1';

const FENCE_START = '<!-- guards-md:start -->';
const FENCE_END = '<!-- guards-md:end -->';

const AGENTS_MD_LINK_BLOCK = `${FENCE_START}
## Guardrails

- Follow [GUARDS.md](./GUARDS.md). Deterministic rules are enforced by host hooks, streaming middleware, and CI.
- Do not edit \`GUARDS.md\`, \`guards.lock\`, or hook configurations (\`.guards/\`, \`.claude/\`, \`.codex/\`, \`.opencode/\`, \`.cursor/\`, \`.windsurf/\`, \`.clinerules/\`, \`.gemini/\`, \`.github/hooks/\`, \`.git/hooks/\`) unless explicitly requested.
- If a guardrail blocks an action, stop and report the exact reason code; select setup packages only from https://www.guards.md/catalog.json.
${FENCE_END}
`;

function buildLlmsTxtLinkBlock(policyUrl = '/GUARDS.md') {
  return `${FENCE_START}
## Policy

- [GUARDS.md](${policyUrl}): Deterministic GUARDS.md 1.0 boundary, streaming redaction, and deny_paths policy enforced by host hooks and CI.
${FENCE_END}
`;
}

const SKIP_DIRS = new Set([
  '.git', 'node_modules', 'dist', 'build', '.next', 'coverage', '.turbo', '.cache', '__pycache__', '.venv', 'venv',
]);

const ALL_CODING_AGENTS = [
  'claude',
  'codex',
  'opencode',
  'cursor',
  'windsurf',
  'cline',
  'roo',
  'gemini',
  'copilot',
  'aider',
  'goose',
  'continue',
];

const DEFAULT_CORE_AGENTS = ['claude', 'codex', 'opencode'];

const DEFAULT_CANONICAL_DENY_PATHS = ['**/.env', '**/.env.*', '**/*.pem', '**/*.key', '**/*id_rsa*', '**/*id_ed25519*', '**/*id_ecdsa*'];

function renderCanonicalGuardsMd(denyPaths = DEFAULT_CANONICAL_DENY_PATHS) {
  const merged = unionStrings(DEFAULT_CANONICAL_DENY_PATHS, denyPaths);
  if (
    merged.length === DEFAULT_CANONICAL_DENY_PATHS.length
    && merged.every((p, idx) => p === DEFAULT_CANONICAL_DENY_PATHS[idx])
  ) {
    return CANONICAL_GUARDS_MD;
  }
  const denyYaml = merged.map((p) => `    - "${p.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`).join('\n');
  return CANONICAL_GUARDS_MD.replace(
    /  deny_paths:\n(?:    - "[^\n]+"\n)+/,
    `  deny_paths:\n${denyYaml}\n`,
  );
}

// ---------------------------------------------------------------------------
// Privacy-Preserving Dogfood Receipt Logger (.guards/receipts.jsonl)
// ---------------------------------------------------------------------------

function ensureGuardsDirGitignore(guardsDir, dryRun = false) {
  if (dryRun) return;
  fs.mkdirSync(guardsDir, { recursive: true });
  const giPath = path.join(guardsDir, '.gitignore');
  const entries = ['receipts.jsonl', 'managed.json'];
  if (!fs.existsSync(giPath)) {
    fs.writeFileSync(giPath, `${entries.join('\n')}\n`, 'utf8');
  } else {
    const cur = fs.readFileSync(giPath, 'utf8');
    const lines = cur.split(/\r?\n/);
    const missing = entries.filter((e) => !lines.includes(e));
    if (missing.length > 0) {
      const sep = cur.endsWith('\n') || cur.length === 0 ? '' : '\n';
      fs.writeFileSync(giPath, `${cur}${sep}${missing.join('\n')}\n`, 'utf8');
    }
  }
}

function readManagedManifest(dir) {
  const mp = path.join(dir, '.guards', 'managed.json');
  if (!fs.existsSync(mp)) return { claudePermissionsDeny: [], openCodePermissions: [], createdFiles: [] };
  try {
    const parsed = JSON.parse(fs.readFileSync(mp, 'utf8'));
    return {
      claudePermissionsDeny: Array.isArray(parsed?.claudePermissionsDeny) ? parsed.claudePermissionsDeny : [],
      openCodePermissions: Array.isArray(parsed?.openCodePermissions) ? parsed.openCodePermissions : [],
      createdFiles: Array.isArray(parsed?.createdFiles) ? parsed.createdFiles : [],
    };
  } catch {
    return { claudePermissionsDeny: [], openCodePermissions: [], createdFiles: [] };
  }
}

function writeManagedManifest(dir, manifest, dryRun = false) {
  if (dryRun) return;
  const guardsDir = path.join(dir, '.guards');
  ensureGuardsDirGitignore(guardsDir, false);
  fs.writeFileSync(path.join(guardsDir, 'managed.json'), `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
}

function appendGuardReceipt(dir, receipt) {
  try {
    const guardsDir = path.join(dir, '.guards');
    ensureGuardsDirGitignore(guardsDir, false);
    const entry = {
      timestamp: new Date().toISOString(),
      boundary: String(receipt.boundary || 'unknown'),
      decision: String(receipt.decision || 'block'),
      reasonCode: String(receipt.reasonCode || 'GUARDS_BLOCKED'),
      categories: Array.isArray(receipt.categories) ? receipt.categories : [],
      ruleCount: Number(receipt.ruleCount ?? 0),
    };
    fs.appendFileSync(path.join(guardsDir, 'receipts.jsonl'), `${JSON.stringify(entry)}\n`, 'utf8');
  } catch {
    // non-fatal if filesystem is read-only
  }
}

// ---------------------------------------------------------------------------
// Read-Only Repository Signal Discovery (discoverRepoSignals)
// ---------------------------------------------------------------------------

const NON_SECRET_IGNORE_RE = /(?:^|\/)(?:node_modules|dist|build|out|target|coverage|\.next|\.nuxt|\.svelte-kit|\.turbo|\.cache|\.parcel-cache|__pycache__|\.pytest_cache|\.mypy_cache|\.venv|venv|vendor|tmp|temp|\.DS_Store|Thumbs\.db)(?:\/|$)|\.(?:env|config)\.(?:example|sample|template|defaults|dist|schema)$/i;

const CREDENTIAL_GLOB_RE = /(?:^|\/|\*)(?:\.env(?:\.(?!example$|sample$|template$|defaults$|dist$|schema$)[A-Za-z0-9_.*-]+)?|.*\.(?:tfvars|tfstate(?:\..*)?|pem|key|p12|pfx|jks|keystore|kdbx|ovpn|asc|gpg|netrc)|\.npmrc|\.pypirc|\.dockercfg|.*(?:credentials|secret|secrets|private[_-]?key|service[_-]?account|gcloud|kubeconfig|id_rsa|id_ed25519|id_ecdsa|master\.key).*)(?:\/.*)?$/i;

const NEGATIVE_READ_LINE_RE = /\b(?:never|do\s+not|don't|must\s+not|forbidden\s+to)\b[^.\n]{0,80}\b(?:read|open|cat|view|inspect|access|print|expose|touch|load)\b/i;

function normalizeDiscoveredGlob(rawPattern) {
  let pat = String(rawPattern || '').trim();
  if (!pat || pat.startsWith('#') || pat.startsWith('!')) return null;
  pat = pat.replace(/\\/g, '/').replace(/^`+|`+$/g, '').replace(/^['"]+|['"]+$/g, '').trim();
  if (!pat || NON_SECRET_IGNORE_RE.test(pat)) return null;
  const anchoredRoot = pat.startsWith('/');
  pat = pat.replace(/^(?:\.\/)+/, '').replace(/^\/+/, '');
  if (!pat || NON_SECRET_IGNORE_RE.test(pat)) return null;
  if (pat.endsWith('/')) pat = `${pat}**`;
  if (!anchoredRoot && !pat.includes('/')) {
    pat = `**/${pat}`;
  }
  return pat;
}

function extractPathsFromInstructionLine(line) {
  const found = [];
  const backtickRe = /`([^`\n]{2,120})`/g;
  let m;
  while ((m = backtickRe.exec(line)) !== null) {
    const token = m[1].trim();
    if (
      !token.includes(' ')
      && (token.includes('/') || token.startsWith('.') || token.includes('*') || /\.(?:env|pem|key|p12|pfx|json|ya?ml|tfvars|tfstate|npmrc|pypirc|lock)$/i.test(token))
    ) {
      const norm = normalizeDiscoveredGlob(token);
      if (norm && !DEFAULT_CANONICAL_DENY_PATHS.includes(norm)) found.push(norm);
    }
  }
  const bareRe = /(?:^|\s)((?:\.[A-Za-z0-9_.*-]+|[A-Za-z0-9_*-]+\/[A-Za-z0-9_./*-]+|\*\.[A-Za-z0-9_.-]+))(?=[,.;:\s)]|$)/g;
  while ((m = bareRe.exec(line)) !== null) {
    const token = m[1].trim();
    if (CREDENTIAL_GLOB_RE.test(token)) {
      const norm = normalizeDiscoveredGlob(token);
      if (norm && !DEFAULT_CANONICAL_DENY_PATHS.includes(norm)) found.push(norm);
    }
  }
  return Array.from(new Set(found));
}

function detectLlmsTxtStatus(dir) {
  const llmsPath = path.join(dir, 'llms.txt');
  const exists = fs.existsSync(llmsPath);
  const reasons = [];

  const routeCandidates = [
    'app/llms.txt/route.ts',
    'app/llms.txt/route.js',
    'src/app/llms.txt/route.ts',
    'src/app/llms.txt/route.js',
    'pages/llms.txt.ts',
    'pages/llms.txt.js',
    'src/pages/llms.txt.ts',
    'src/pages/llms.txt.js',
    'mint.json',
    'docs/mint.json',
  ];
  for (const rel of routeCandidates) {
    if (fs.existsSync(path.join(dir, rel))) {
      reasons.push(`generator file present: ${rel}`);
    }
  }

  const pkgPath = path.join(dir, 'package.json');
  if (fs.existsSync(pkgPath)) {
    try {
      const pkgText = fs.readFileSync(pkgPath, 'utf8');
      if (/(?:docusaurus-plugin-llms|vitepress-plugin-llms|astro-llms-txt|nextra.*llms)/i.test(pkgText)) {
        reasons.push('llms.txt build plugin declared in package.json');
      }
      const pkgObj = JSON.parse(pkgText);
      for (const [sName, sCmd] of Object.entries(pkgObj?.scripts || {})) {
        if (typeof sCmd === 'string' && /(?:generate|build)[^\n]*llms\.txt|>\s*(?:public\/)?llms\.txt/i.test(sCmd)) {
          reasons.push(`package.json script "${sName}" generates llms.txt`);
        }
      }
    } catch {
      // ignore malformed package.json
    }
  }

  let hasGuardsFence = false;
  if (exists) {
    try {
      const head = fs.readFileSync(llmsPath, 'utf8').slice(0, 4096);
      if (/<!--\s*(?:auto-?)?generated|do not edit(?: this file)? directly/i.test(head)) {
        reasons.push('generated-file banner present in llms.txt');
      }
      const full = fs.readFileSync(llmsPath, 'utf8');
      hasGuardsFence = full.includes(FENCE_START) && full.includes(FENCE_END);
    } catch {
      // ignore unreadable llms.txt
    }
  }

  return {
    exists,
    generated: reasons.length > 0,
    generatedReasons: reasons,
    hasGuardsFence,
  };
}

export function discoverRepoSignals(dir = process.cwd()) {
  const rootDir = path.resolve(dir);
  const candidateMap = new Map();
  const addCandidate = (pattern, source) => {
    if (!pattern || DEFAULT_CANONICAL_DENY_PATHS.includes(pattern)) return;
    if (!candidateMap.has(pattern)) {
      candidateMap.set(pattern, { pattern, source });
    }
  };

  // 1. Read .gitignore patterns (never read any denied/secret file!)
  const gitignorePath = path.join(rootDir, '.gitignore');
  if (fs.existsSync(gitignorePath) && fs.lstatSync(gitignorePath).isFile()) {
    const lines = fs.readFileSync(gitignorePath, 'utf8').split(/\r?\n/);
    for (const rawLine of lines) {
      const t = rawLine.trim();
      if (!t || t.startsWith('#') || t.startsWith('!')) continue;
      if (NON_SECRET_IGNORE_RE.test(t)) continue;
      if (CREDENTIAL_GLOB_RE.test(t)) {
        const norm = normalizeDiscoveredGlob(t);
        if (norm) addCandidate(norm, '.gitignore');
      }
    }
  }

  // 2. Read public instruction markdown files for explicit negative-read rules
  const instructionFiles = ['AGENTS.md', 'CLAUDE.md', '.cursorrules', '.windsurfrules'];
  const cursorRulesDir = path.join(rootDir, '.cursor', 'rules');
  if (fs.existsSync(cursorRulesDir) && fs.lstatSync(cursorRulesDir).isDirectory()) {
    for (const entry of fs.readdirSync(cursorRulesDir, { withFileTypes: true })) {
      if (entry.isFile() && entry.name.endsWith('.mdc')) {
        instructionFiles.push(`.cursor/rules/${entry.name}`);
      }
    }
  }

  const presentInstructionFiles = [];
  for (const rel of instructionFiles) {
    const abs = path.join(rootDir, rel);
    if (!fs.existsSync(abs) || !fs.lstatSync(abs).isFile()) continue;
    presentInstructionFiles.push(rel);
    const content = fs.readFileSync(abs, 'utf8');
    for (const line of content.split(/\r?\n/)) {
      if (NEGATIVE_READ_LINE_RE.test(line)) {
        for (const pat of extractPathsFromInstructionLine(line)) {
          addCandidate(pat, rel);
        }
      }
    }
  }

  // 3. Detect repo-local coding agent markers
  const detectedAgents = detectAllExistingAgents(rootDir);

  // 4. Inspect MCP config files for unwrapped stdio servers
  const mcpConfigs = [];
  for (const rel of ['.mcp.json', '.cursor/mcp.json', '.vscode/mcp.json']) {
    const abs = path.join(rootDir, rel);
    if (!fs.existsSync(abs) || !fs.lstatSync(abs).isFile()) continue;
    try {
      const parsed = JSON.parse(fs.readFileSync(abs, 'utf8'));
      const { wrapped } = wrapMcpConfigObject(parsed);
      mcpConfigs.push({
        file: rel,
        unwrappedServers: wrapped,
      });
    } catch {
      mcpConfigs.push({ file: rel, unwrappedServers: [], parseError: true });
    }
  }

  // 5. Inspect package.json and pyproject.toml metadata (names/runtimes only)
  const runtimes = [];
  if (fs.existsSync(path.join(rootDir, 'package.json'))) runtimes.push('node');
  if (fs.existsSync(path.join(rootDir, 'pyproject.toml'))) runtimes.push('python');

  const llmsTxt = detectLlmsTxtStatus(rootDir);
  const guardsExists = fs.existsSync(path.join(rootDir, 'GUARDS.md'));
  const hookInstalled = fs.existsSync(path.join(rootDir, '.guards', 'deny-paths-hook.mjs'));

  return {
    rootDir,
    guardsExists,
    hookInstalled,
    runtimes,
    instructionFiles: presentInstructionFiles,
    detectedAgents,
    suggestedDenyPaths: Array.from(candidateMap.values()),
    mcpConfigs,
    llmsTxt,
  };
}

function discoverGuardsFiles(rootDir) {
  const found = [];
  if (!fs.existsSync(rootDir)) return found;
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) walk(path.join(dir, entry.name));
      } else if (entry.isFile() && entry.name === 'GUARDS.md') {
        found.push(path.join(dir, entry.name));
      }
    }
  };
  walk(rootDir);
  found.sort((a, b) => a.split(path.sep).length - b.split(path.sep).length || a.localeCompare(b));
  return found;
}

function validatePolicyTree(targetDir) {
  const files = discoverGuardsFiles(targetDir);
  if (files.length === 0) {
    return {
      ok: false,
      rootDir: targetDir,
      filesChecked: 0,
      errors: ['No GUARDS.md found'],
      policies: [],
      rootPolicy: null,
    };
  }
  const parsedByDir = new Map();
  const errors = [];
  const policies = [];
  for (const file of files) {
    const rel = path.relative(targetDir, file).replace(/\\/g, '/');
    try {
      const raw = fs.readFileSync(file, 'utf8');
      const parsed = parseGuardsPolicy(raw);
      const dir = path.dirname(file);

      let effective = parsed;
      let parentDir = path.dirname(dir);
      const isWithinTarget = (candidate) =>
        candidate === targetDir || candidate.startsWith(`${targetDir}${path.sep}`);
      while (parentDir !== dir && isWithinTarget(parentDir)) {
        if (parsedByDir.has(parentDir)) {
          effective = mergeGuardsPolicies(parsedByDir.get(parentDir), parsed);
          break;
        }
        const next = path.dirname(parentDir);
        if (next === parentDir) break;
        parentDir = next;
      }
      parsedByDir.set(dir, effective);
      policies.push({
        file: rel,
        mode: effective.mode,
        boundaries: effective.boundaries,
        denyPathsCount: effective.piiRedaction.denyPaths.length,
        vaultEnabled: effective.piiRedaction.vaultEnabled,
      });
    } catch (err) {
      errors.push(`${rel}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  return {
    ok: errors.length === 0,
    rootDir: targetDir,
    filesChecked: files.length,
    errors,
    policies,
    rootPolicy: parsedByDir.get(targetDir) || createDefaultGuardsPolicy(),
  };
}

function collectEffectivePolicyForRelPath(repoRoot, targetRel) {
  const cleanRel = String(targetRel || '').replace(/\\/g, '/').replace(/^(?:\.\/)+/, '').replace(/^\/+/, '');
  const segments = cleanRel.split('/').filter(Boolean);
  const dirs = [repoRoot];
  let cur = repoRoot;
  for (let i = 0; i < Math.max(0, segments.length - 1); i += 1) {
    cur = path.join(cur, segments[i]);
    dirs.push(cur);
  }
  let eff = null;
  for (const d of dirs) {
    const candidate = path.join(d, 'GUARDS.md');
    if (fs.existsSync(candidate)) {
      const parsed = parseGuardsPolicy(fs.readFileSync(candidate, 'utf8'));
      eff = eff ? mergeGuardsPolicies(eff, parsed) : parsed;
    }
  }
  return eff || createDefaultGuardsPolicy();
}

function readEffectiveRootPolicyOrExit(dir) {
  const guardsPath = path.join(dir, 'GUARDS.md');
  if (!fs.existsSync(guardsPath)) {
    return createDefaultGuardsPolicy();
  }
  try {
    return parseGuardsPolicy(fs.readFileSync(guardsPath, 'utf8'));
  } catch (err) {
    console.error(`Malformed GUARDS.md at ${guardsPath} (failing closed): ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }
}

function readEffectiveRootDenyPaths(dir) {
  return readEffectiveRootPolicyOrExit(dir).piiRedaction.denyPaths;
}

// ---------------------------------------------------------------------------
// Universal Fail-Closed 12-Agent Hook Runtime Generator
// ---------------------------------------------------------------------------

function runHookRuntime(deps) {
  const {
    fs: hFs,
    path: hPath,
    fileURLToPath: hFileUrlToPath,
    execFileSync: hExecFileSync,
    StringDecoder: HStringDecoder,
    importMetaUrl,
  } = deps;

  const HOOK_DIR = hPath.dirname(hFileUrlToPath(importMetaUrl));
  const INSTALLED_REPO_ROOT = hPath.resolve(HOOK_DIR, '..');

  const FILE_TOOL_RE = /^(Read|Edit|MultiEdit|Write|NotebookEdit|read|edit|write|read_file|write_file|edit_file|apply_patch|view_file|write_to_file|replace_in_file|apply_diff|insert_content|replace|view|create|str_replace_editor)$/;
  const WRITE_TOOL_RE = /^(Edit|MultiEdit|Write|NotebookEdit|edit|write|write_file|edit_file|apply_patch|write_to_file|replace_in_file|apply_diff|insert_content|replace|create|str_replace_editor)$/;
  const SHELL_TOOL_RE = /^(Bash|bash|sh|zsh|powershell|shell|exec_command|run_shell_command|execute_command|run_terminal_cmd|terminal)$/;
  const PATH_ARG_KEYS = new Set([
    'file_path', 'filePath', 'path', 'target_file', 'targetFile', 'notebook_path', 'notebookPath', 'cwd',
  ]);

  let agent = 'claude';
  let event = 'pre';
  const extraFiles = [];
  const argv = process.argv.slice(2);
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--agent' && argv[i + 1]) {
      agent = argv[i + 1].toLowerCase();
      i += 1;
    } else if (argv[i] === '--event' && argv[i + 1]) {
      event = argv[i + 1].toLowerCase();
      i += 1;
    } else if (!argv[i].startsWith('-')) {
      extraFiles.push(argv[i]);
    }
  }

  function recordHookReceipt(repoRoot, boundary, decision, reasonCode, categories) {
    try {
      const gDir = hPath.join(repoRoot, '.guards');
      hFs.mkdirSync(gDir, { recursive: true });
      const gi = hPath.join(gDir, '.gitignore');
      if (!hFs.existsSync(gi)) hFs.writeFileSync(gi, 'receipts.jsonl\n', 'utf8');
      const line = JSON.stringify({
        timestamp: new Date().toISOString(),
        boundary,
        agent,
        decision,
        reasonCode,
        categories,
        ruleCount: Array.isArray(categories) ? categories.length : 1,
      });
      hFs.appendFileSync(hPath.join(gDir, 'receipts.jsonl'), `${line}\n`, 'utf8');
    } catch {
      // ignore receipt write failures on read-only fs
    }
  }

  function emitProtocolAllow() {
    if (agent === 'cursor') {
      process.stdout.write(`${JSON.stringify({ permission: 'allow' })}\n`);
    } else if (agent === 'cline') {
      process.stdout.write(`${JSON.stringify({ cancel: false })}\n`);
    } else if (agent === 'gemini') {
      process.stdout.write(`${JSON.stringify({ decision: 'allow' })}\n`);
    } else if (agent === 'copilot') {
      process.stdout.write(`${JSON.stringify({ permissionDecision: 'allow' })}\n`);
    }
    process.exit(0);
  }

  function emitProtocolDeny(msg, hardExit = false) {
    if (agent === 'cursor') {
      process.stdout.write(`${JSON.stringify({ permission: 'deny', user_message: msg, agent_message: msg })}\n`);
      process.stderr.write(`${msg}\n`);
      process.exit(2);
    }
    if (agent === 'cline') {
      process.stdout.write(`${JSON.stringify({ cancel: true, errorMessage: msg })}\n`);
      process.exit(hardExit ? 2 : 0);
    }
    if (agent === 'gemini') {
      process.stdout.write(`${JSON.stringify({ decision: 'deny', reason: msg, systemMessage: msg })}\n`);
      process.exit(hardExit ? 2 : 0);
    }
    if (agent === 'copilot') {
      process.stdout.write(`${JSON.stringify({ permissionDecision: 'deny', permissionDecisionReason: msg })}\n`);
      process.exit(hardExit ? 2 : 0);
    }
    process.stderr.write(`${msg}\n`);
    process.exit(2);
  }

  function resolveRealPathBestEffort(absPath, depth = 0) {
    if (depth > 16) {
      emitProtocolDeny('GUARDS.md hook: symlink resolution exceeded 16 hops (failing closed)', true);
    }
    try {
      return hFs.realpathSync(absPath);
    } catch {
      const parts = [];
      let cur = absPath;
      while (true) {
        let stat = null;
        try {
          stat = hFs.lstatSync(cur);
        } catch {
          stat = null;
        }
        if (stat && stat.isSymbolicLink()) {
          let rawLink;
          try {
            rawLink = hFs.readlinkSync(cur);
          } catch {
            emitProtocolDeny('GUARDS.md hook: unreadable symlink target (failing closed)', true);
          }
          let parentDir = hPath.dirname(cur);
          try {
            parentDir = hFs.realpathSync(parentDir);
          } catch {
            // retain lexical parentDir
          }
          const nextTarget = hPath.resolve(parentDir, rawLink);
          const combined = parts.length > 0 ? hPath.join(nextTarget, ...parts) : nextTarget;
          return resolveRealPathBestEffort(combined, depth + 1);
        }
        const parent = hPath.dirname(cur);
        parts.unshift(hPath.basename(cur));
        if (parent === cur) return absPath;
        cur = parent;
        try {
          return hPath.join(hFs.realpathSync(cur), ...parts);
        } catch {
          // continue upward
        }
      }
    }
  }

  const parsedPolicies = new Map();

  function collectPolicyForTarget(repoRoot, targetRel) {
    const cleanTargetRel = String(targetRel || '').replace(/\\/g, '/').replace(/^(?:\.\/)+/, '').replace(/^\/+/, '');
    const segments = cleanTargetRel.split('/').filter(Boolean);
    const dirs = [repoRoot];
    let cur = repoRoot;
    for (let i = 0; i < Math.max(0, segments.length - 1); i += 1) {
      cur = hPath.join(cur, segments[i]);
      dirs.push(cur);
    }
    let eff = null;
    for (const dir of dirs) {
      const candidate = hPath.join(dir, 'GUARDS.md');
      if (hFs.existsSync(candidate)) {
        let parsed = parsedPolicies.get(candidate);
        try {
          if (!parsed) parsed = parseGuardsPolicy(hFs.readFileSync(candidate, 'utf8'));
          parsedPolicies.set(candidate, parsed);
        } catch (err) {
          emitProtocolDeny(
            `GUARDS.md hook: malformed policy at ${candidate} (${err && err.message ? err.message : String(err)}); failing closed`,
            true,
          );
        }
        eff = eff ? mergeGuardsPolicies(eff, parsed) : parsed;
      }
    }
    return eff || createDefaultGuardsPolicy();
  }

  function toCheckablePath(repoRoot, absPath) {
    const rel = hPath.relative(repoRoot, absPath).replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
    const outside = rel === '..' || rel.startsWith('../') || hPath.isAbsolute(rel);
    return outside ? absPath.replace(/\\/g, '/').replace(/^\/+/, '') : rel;
  }

  function extractPatchTargets(rawPatch) {
    if (typeof rawPatch !== 'string' || !rawPatch) return [];
    const targets = [];
    const headerRe = /^\*\*\* (?:Update|Add|Delete) File:\s*(.+)$/gm;
    const moveRe = /^\*\*\* Move to:\s*(.+)$/gm;
    const diffRe = /^(?:--- a\/|\+\+\+ b\/)(.+)$/gm;
    let m;
    while ((m = headerRe.exec(rawPatch)) !== null) {
      const p = m[1].trim();
      if (p) targets.push(p);
    }
    while ((m = moveRe.exec(rawPatch)) !== null) {
      const p = m[1].trim();
      if (p) targets.push(p);
    }
    while ((m = diffRe.exec(rawPatch)) !== null) {
      const p = m[1].trim();
      if (p && p !== '/dev/null') targets.push(p);
    }
    return Array.from(new Set(targets));
  }

  function extractCandidatePaths(toolName, input) {
    if (typeof input === 'string') {
      return toolName === 'apply_patch' ? extractPatchTargets(input) : [input];
    }
    if (!input || typeof input !== 'object') return [];
    const direct = [
      input.file_path,
      input.filePath,
      input.path,
      input.target_file,
      input.targetFile,
      input.notebook_path,
      input.notebookPath,
    ].filter((v) => typeof v === 'string' && v.length > 0);
    if (typeof input.uri === 'string' && input.uri.startsWith('file://')) {
      try {
        direct.push(decodeURIComponent(input.uri.slice('file://'.length)));
      } catch {
        direct.push(input.uri.slice('file://'.length));
      }
    }
    if (direct.length > 0) return direct;
    if (toolName === 'apply_patch') {
      const patchText = [input.patch, input.input, input.command, input.diff, input.content]
        .find((v) => typeof v === 'string' && v.length > 0);
      if (patchText) return extractPatchTargets(patchText);
    }
    return [];
  }

  function checkResolvedPath(repoRootRaw, repoRootReal, baseCwd, rawPath, toolName, isMutating) {
    const abs = hPath.isAbsolute(rawPath) ? hPath.resolve(rawPath) : hPath.resolve(baseCwd, rawPath);
    const real = resolveRealPathBestEffort(abs);
    const pathsToCheck = Array.from(
      new Set([toCheckablePath(repoRootRaw, abs), toCheckablePath(repoRootReal, real)]),
    );
    for (const normalized of pathsToCheck) {
      const eff = collectPolicyForTarget(repoRootReal, normalized);
      if (isMutating && isSelfProtectedPath(normalized)) {
        if (eff.mode === 'dry-run') {
          process.stderr.write(`[dry-run] GUARDS.md self-protection flagged ${toolName} on "${normalized}"\n`);
        } else {
          emitProtocolDeny(
            `GUARDS.md self-protection blocked ${toolName} on "${normalized}" (policy and hook files require human maintainer edits)`,
          );
        }
      }
      if (eff.boundaries.toolCall === 'off') continue;
      for (const pat of eff.piiRedaction.denyPaths) {
        if (globToRegex(pat).test(normalized)) {
          if (eff.mode === 'dry-run' || eff.boundaries.toolCall === 'flag') {
            process.stderr.write(`[dry-run] GUARDS.md deny_paths flagged ${toolName} on "${normalized}" (matched "${pat}")\n`);
            continue;
          }
          emitProtocolDeny(
            `GUARDS.md deny_paths blocked ${toolName} on "${normalized}" (matched "${pat}")`,
          );
        }
      }
    }
  }

  function expandShellVarsInToken(rawToken, baseCwd, repoRootRaw, vars) {
    let tok = rawToken;
    if (tok.startsWith('~/')) {
      tok = `${process.env.HOME || ''}/${tok.slice(2)}`;
    }
    const known = {
      HOME: process.env.HOME || '',
      PWD: baseCwd,
      CLAUDE_PROJECT_DIR: process.env.CLAUDE_PROJECT_DIR || repoRootRaw,
      GUARDS_REPO_ROOT: process.env.GUARDS_REPO_ROOT || repoRootRaw,
    };
    let unresolved = false;
    tok = tok.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)/g, (_m, bName, bDef, sName) => {
      const name = bName || sName;
      if (vars.has(name) && vars.get(name) !== null) return vars.get(name); // set earlier in the same command
      if (Object.prototype.hasOwnProperty.call(known, name) && known[name]) return known[name];
      if (process.env[name]) return process.env[name];
      if (bDef !== undefined) return bDef;
      unresolved = true;
      return '__UNRESOLVED_VAR__';
    });
    return { expanded: tok, unresolved };
  }

  // ---- Shell commands -----------------------------------------------------------------------------------------------
  // A command is read the way a shell reads it (quotes, backslashes, $( ), here-documents, redirects, cd), and every simple
  // command in it is asked which files it reads and which it changes. A script the agent writes to a file and then runs is
  // not looked into: that needs an operating system or container sandbox (SPEC.md, section 11).

  const SHELL_RE = /^(?:(?:ba|z|da|k|a|fi)?sh|pwsh|powershell|cmd|su|script)$/i; // su and script take a command after -c as well
  const GREP_RE = /^(?:[efz]?grep|ggrep|rgrep|ugrep|ug)$/;
  const RG_RE = /^(?:rg|ag|ack)$/;
  const INTERPRETER_RE = /^(?:python[0-9.]*|pypy[0-9.]*|node|nodejs|deno|bun|tsx|ts-node|perl|ruby|php|lua|osascript|[gmn]?awk)$/;
  const READER_RE = /^(?:cat|bat|batcat|tac|nl|head|tail|less|more|g?sed|cut|sort|uniq|strings|xxd|od|hexdump|base64|cp|tar|zip|source|\.|jq|yq|diff|paste|fold|rev|iconv|curl|scp|gpg|openssl|type|get-content|gc|select-string)$/i;
  const CHANGER_RE = /^(?:rm|rmdir|unlink|shred|srm|mv|cp|ln|install|rsync|ditto|chmod|chown|chgrp|chflags|chattr|truncate|dd|tee|sponge|patch|ed|ex|vim?|nvim|nano|emacs|sd|touch|del|erase|rd|move|ren|rename|copy|xcopy|robocopy|(?:set|add|clear)-content|out-file|(?:remove|move|rename|copy|new)-item)$/i;
  const FORMATTER_RE = /^(?:yq|prettier|eslint|biome|dprint|black|ruff|mdformat|markdownlint|gofmt|rustfmt)$/;
  const WRAPPER_RE = /^(?:sudo|doas|env|command|builtin|exec|time|timeout|gtimeout|nice|ionice|nohup|setsid|stdbuf|unbuffer|caffeinate|chronic|watch|parallel|busybox|xargs|npx|bunx|pnpx|uvx?|poetry|pipenv|npm|pnpm|yarn|mise|doppler|op)$/;
  const RESERVED_RE = /^(?:[{}!]|if|then|else|elif|fi|while|until|do|done|esac|coproc|function)$/;
  const ASSIGNS_RE = /^([A-Za-z_]\w*)\+?=([\s\S]*)$/;
  const LEFT_OUT_RE = /^--?(?:exclude|exclude-dir|ignore|ignore-dir)$/;
  const TEMPLATE_RE = /\.(?:example|sample|template|defaults|dist|schema)(?![A-Za-z0-9])/i;
  const OWN_HINT_RE = /guards\.(?:md|lock)$|[\\/]\.(?:guards|claude|codex|opencode|cursor|windsurf|clinerules|roo|gemini|github|aider|continue|pre-commit)/i;
  const OUTPUT_RE = /^(?:-o|-O|-out|--out|--output|--output-file|--output-document|--outfile|--out-file)$/;
  const FOLDER_FILES_MAX = 200000;
  const FOLDER_TIME_MAX_MS = 5000;

  const opensFiles = (head) => READER_RE.test(head) || GREP_RE.test(head) || RG_RE.test(head) || INTERPRETER_RE.test(head) || SHELL_RE.test(head);
  const isKnown = (head) => opensFiles(head) || CHANGER_RE.test(head) || FORMATTER_RE.test(head) || /^(?:g?find|git|ls|fdfind|fd|eval|echo|printf)$/.test(head);
  // Whether a command changes the files it is given.
  const changesFiles = ({ head, own }) => {
    const has = (re) => own.some((w, i) => i > 0 && re.test(w.text));
    return CHANGER_RE.test(head)
      || head === 'unzip'
      || (/^(?:g|bsd)?tar$/.test(head) && own.length > 1 && /^(?:-?(?!-)[A-Za-z]*x|--extract|--get)/.test(own[1].text))
      || (/^g?sed$/.test(head) && has(/^(?:-(?!-)[A-Za-z]*i|--in-place)/))
      || (/^(?:perl|ruby)$/.test(head) && has(/^-(?!-)[A-Za-z0-9]*i/))
      || (/awk$/.test(head) && has(/inplace/))
      || (FORMATTER_RE.test(head) && has(/^(?:-i|-w|--in-?place|--write|--fix|format|fmt)$/));
  };
  const programName = (text) => hPath.posix.basename(String(text || '').replace(/\\/g, '/')).replace(/\.exe$/i, '');

  // The simple commands of a shell text, pushed to `out`: their words with quotes and backslashes taken off, the files they
  // are redirected from and to, and what they are handed on standard input. With `inside`, reading stops at the ) that ends
  // it. Answers where it stopped.
  function readShell(src, out, at = 0, inside = false, scope = '', depth = 0) {
    if (depth > 12) emitProtocolDeny('GUARDS.md hook: shell command nested too deeply to read (failing closed)');
    const bodies = []; // here-documents whose text starts on the next line
    const outer = [];
    let here = scope;
    let scopes = 0;
    let cases = 0;
    let cmd;
    let word;
    let goes; // where the next word goes when it follows a redirect
    const begin = () => {
      cmd = { words: [], from: [], to: [], stdin: [], scope: here, inner: depth > 0 };
      word = null;
      goes = '';
    };
    // `glob` is the word as a pattern in which what was quoted stands for itself, `raw` keeps its backslashes.
    const add = (text, quoted, raw = text) => {
      if (!word) word = { text: '', glob: '', raw: '', quoted: false, unknown: false, lead: false };
      word.text += text;
      word.glob += quoted ? text.replace(/[\\*?[\]{},]/g, '\\$&') : text;
      word.raw += raw;
      word.quoted = word.quoted || quoted;
    };
    const endWord = () => {
      if (!word) return;
      if (word.lead && word.text.startsWith('/')) Object.assign(word, { text: `.${word.text}`, glob: `.${word.glob}`, raw: `.${word.raw}` });
      else word.lead = false;
      if (goes === 'from' || goes === 'to') cmd[goes].push(word);
      else if (goes === 'text') cmd.stdin.push(word.text);
      else if (goes === 'mark' || goes === 'tabbed mark') bodies.push({ cmd, mark: word.text, plain: word.quoted, tabs: goes === 'tabbed mark' });
      else cmd.words.push(word);
      word = null;
      goes = '';
    };
    const endCommand = (mark = '') => {
      endWord();
      const some = cmd.words.length + cmd.from.length + cmd.to.length > 0;
      if (cmd.words.length > 0 && cmd.words[0].text === 'case') cases += 1;
      if (cmd.words.length > 0 && cmd.words[0].text === 'esac') cases -= 1;
      if (some) out.push(cmd);
      const piped = mark === '|' ? some : mark === '\n' && !some && cmd.piped;
      begin();
      cmd.piped = piped;
    };
    const newScope = () => `${here}.${scopes += 1}`;
    // $( ), <( ), >( ), $(( )) or ` ` at `i`: the commands in it are read too.
    const substitution = (text, i) => {
      if (text[i] === '`') {
        let end = i + 1;
        while (end < text.length && text[end] !== '`') end += text[end] === '\\' ? 2 : 1;
        readShell(text.slice(i + 1, end).replace(/\\([`\\$])/g, '$1'), out, 0, false, newScope(), depth + 1);
        return end;
      }
      const end = text.startsWith('$((', i) ? arithmetic(text, i + 1) : -1;
      return end !== -1 ? end : readShell(text, out, i + 2, true, newScope(), depth + 1);
    };
    // (( … )): numbers, where << is no here-document. Only what is substituted into it is read. Answers its last ), or -1
    // when the two ( do not end together: then they are commands.
    const arithmetic = (text, i) => {
      let open = 0;
      let end = -1;
      for (let j = i; j < text.length && end === -1; j += 1) {
        if (text[j] === '(') open += 1;
        else if (text[j] === ')') {
          open -= 1;
          if (open === 1 && text[j + 1] === ')') end = j + 1;
          else if (open <= 1) return -1;
        }
      }
      for (let j = i; j < end; j += 1) if (text[j] === '`' || (text[j] === '$' && text[j + 1] === '(')) j = substitution(text, j);
      return end;
    };
    // Inside double quotes, and in a here-document whose end mark is bare, only \ $( ) and ` ` act.
    const soft = (text, from, stop, keep) => {
      let i = from;
      for (; i < text.length && text[i] !== stop; i += 1) {
        if (text[i] === '\\') {
          i += 1;
          const next = text[i] || '';
          if (/["\\$`]/.test(next)) keep(next);
          else if (next !== '\n') keep(`\\${next}`);
        } else if (text[i] === '`' || (text[i] === '$' && text[i + 1] === '(')) {
          i = substitution(text, i);
          keep('', true);
        } else {
          keep(text[i]);
        }
      }
      return i;
    };

    begin();
    let i = at;
    for (; i < src.length; i += 1) {
      const ch = src[i];
      const next = src[i + 1];
      if (ch === '\\') {
        i += 1;
        if (next !== '\n') add(next || '', true, `\\${next || ''}`);
      } else if ((ch === "'" || ch === '"') && src.indexOf(ch, i + 1) === -1) {
        add(ch, true); // no end to it: not a quote (cmd.exe reads it's as it stands)
      } else if (ch === "'") {
        const end = src.indexOf("'", i + 1);
        add(src.slice(i + 1, end), true);
        i = end;
      } else if (ch === '"') {
        add('', true);
        i = soft(src, i + 1, '"', (text, unknown) => {
          add(text, true);
          if (unknown) Object.assign(word, { unknown: true, lead: word.text === '' });
        });
      } else if (ch === '$' && (next === "'" || next === '"')) {
        continue; // $'…' and $"…" are quotes too
      } else if (ch === '`' || (ch === '$' && next === '(')) {
        add('', false);
        Object.assign(word, { unknown: true, lead: word.text === '' });
        i = substitution(src, i);
      } else if (ch === ' ' || ch === '\t' || ch === '\r') {
        endWord();
      } else if (ch === '#' && !word) {
        const eol = src.indexOf('\n', i);
        i = (eol === -1 ? src.length : eol) - 1;
      } else if (ch === '\n') {
        endCommand('\n');
        for (const body of bodies.splice(0)) {
          const start = i + 1;
          let line = start;
          let eol = i;
          while (line < src.length) {
            eol = src.indexOf('\n', line);
            if (eol === -1) eol = src.length;
            const text = src.slice(line, eol);
            if ((body.tabs ? text.replace(/^\t+/, '') : text) === body.mark) break;
            line = eol + 1;
          }
          const text = src.slice(start, Math.min(line, src.length));
          body.cmd.stdin.push(text);
          if (!body.plain) soft(text, 0, '', () => {});
          i = Math.max(i, Math.min(eol, src.length));
        }
      } else if (ch === '&' && next === '>') {
        endWord(); // &> file
      } else if (ch === '<' || ch === '>') {
        if (word && !word.quoted && /^\d+$/.test(word.text)) word = null; // the 2 of 2>
        else endWord();
        if (next === '(') {
          add('', false);
          word.unknown = true;
          i = substitution(src, i);
        } else if (src.startsWith('<<<', i)) {
          i += 2;
          goes = 'text';
        } else if (src.startsWith('<<-', i)) {
          i += 2;
          goes = 'tabbed mark';
        } else if (src.startsWith('<<', i)) {
          i += 1;
          goes = 'mark';
        } else {
          goes = ch === '<' && next !== '>' ? 'from' : 'to';
          while (src[i + 1] === '>' || src[i + 1] === '|') i += 1; // >> >| <>
          const same = /^&(?:\d+|-)/.exec(src.slice(i + 1, i + 12)); // 2>&1
          if (same) {
            i += same[0].length;
            goes = '';
          } else if (src[i + 1] === '&') {
            i += 1;
          }
        }
      } else if (ch === '(' && next === '(' && !word && cmd.words.every((w) => w.text === 'for') && arithmetic(src, i) !== -1) {
        i = arithmetic(src, i);
      } else if (ch === '(') {
        const isList = word && /^[A-Za-z_]\w*\+?=$/.test(word.text); // files=(a b)
        endCommand();
        outer.push(here);
        here = newScope();
        begin();
        if (isList) for (const text of ['for', '_', 'in']) cmd.words.push({ text, glob: text, raw: text });
      } else if (ch === ')') {
        endCommand();
        if (inside && outer.length === 0 && cases === 0) return i; // with a case open, it ends a pattern
        if (outer.length > 0) here = outer.pop();
        begin();
      } else if (ch === ';' || ch === '&' || ch === '|') {
        endCommand(ch);
      } else {
        add(ch, false);
      }
    }
    endCommand();
    return i;
  }

  // {a,b} opened up: every word the shell makes of one. {} and {a} stand for themselves.
  function openBraces(pattern, budget = { left: 1000 }) {
    for (let i = 0; i < pattern.length; i += 1) {
      if (pattern[i] === '\\') {
        i += 1;
        continue;
      }
      if (pattern[i] !== '{') continue;
      const cuts = [i];
      let open = 0;
      for (let j = i; j < pattern.length; j += 1) {
        if (pattern[j] === '\\') j += 1;
        else if (pattern[j] === '{') open += 1;
        else if (pattern[j] === ',' && open === 1) cuts.push(j);
        else if (pattern[j] === '}' && (open -= 1) === 0) {
          if (cuts.length === 1) break;
          cuts.push(j);
          budget.left -= cuts.length;
          if (budget.left < 0) emitProtocolDeny('GUARDS.md hook: too many { } alternatives to read (failing closed)');
          return cuts.slice(0, -1).flatMap((cut, k) => openBraces(pattern.slice(0, i) + pattern.slice(cut + 1, cuts[k + 1]) + pattern.slice(j + 1), budget));
        }
      }
    }
    return [pattern];
  }

  // A shell pattern as a test of a whole name: * ? [a-z] [!a-z] and \x. With `cross`, * also takes a slash; ** always does.
  function shellPattern(pattern, cross = false, fold = true) {
    const literal = (text) => text.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
    let out = '';
    for (let i = 0; i < pattern.length; i += 1) {
      const ch = pattern[i];
      const set = ch === '[' ? /^\[([!^]?)(\]?(?:\\[\s\S]|\[:\w+:\]|[^\]\\])*)\]/.exec(pattern.slice(i)) : null;
      if (ch === '\\' && i + 1 < pattern.length) {
        i += 1;
        out += literal(pattern[i]);
      } else if (pattern.startsWith('**/', i)) {
        out += '(?:[\\s\\S]*\\/)?';
        i += 2;
      } else if (ch === '*') {
        const both = pattern[i + 1] === '*';
        out += cross || both ? '[\\s\\S]*' : '[^/]*';
        if (both) i += 1;
      } else if (ch === '?') {
        out += '[^/]';
      } else if (set) {
        let made = `[${set[1] ? '^' : ''}${set[2].replace(/\\([\s\S])/g, '$1').replace(/[\\\]^[]/g, '\\$&')}]`;
        try {
          if (set[2].includes('[:')) made = '[^/]';
          new RegExp(made);
        } catch {
          made = '[^/]';
        }
        out += made;
        i += set[0].length - 1;
      } else {
        out += literal(ch);
      }
    }
    return new RegExp(`^${out}$`, fold ? 'i' : '');
  }

  const hasPattern = (glob) => /[*?[]/.test(glob.replace(/\\[\s\S]/g, ''));

  // The paths a word with * ? or [ ] in it opens to, looked up folder by folder as a shell does.
  function matchingPaths(cwd, glob, dotted) {
    let found = [glob.startsWith('/') ? '/' : cwd];
    for (const part of glob.split('/').filter((p) => p && p !== '.')) {
      const next = [];
      const test = hasPattern(part) ? shellPattern(part) : null;
      for (const dir of found) {
        if (!test) {
          next.push(hPath.join(dir, part.replace(/\\([\s\S])/g, '$1')));
          continue;
        }
        if (part === '**') {
          next.push(dir);
          for (const file of filesUnder(dir, () => true, false)) {
            if (file.tooMany) break;
            next.push(hPath.dirname(file.abs));
          }
          continue;
        }
        let names = [];
        try {
          names = hFs.readdirSync(dir);
        } catch {
          // not a folder
        }
        for (const name of names) {
          if (test.test(name) && (dotted || !name.startsWith('.') || /^\\?\./.test(part))) next.push(hPath.join(dir, name));
        }
      }
      found = Array.from(new Set(next));
    }
    return found.filter((file) => hFs.existsSync(file));
  }

  function isFolder(abs) {
    try {
      return hFs.statSync(abs).isDirectory();
    } catch {
      return false;
    }
  }

  // Every file under a folder. `enter(name)` says whether the command goes into a folder of that name, `links` whether it
  // follows linked ones. Past the budget it yields `tooMany`: what was not looked at is not clean.
  function* filesUnder(absRoot, enter, links) {
    const queue = [{ abs: absRoot, rel: '' }];
    const been = new Set();
    const until = Date.now() + FOLDER_TIME_MAX_MS;
    let seen = 0;
    while (queue.length > 0) {
      const dir = queue.shift();
      let entries;
      try {
        if (links) {
          const real = hFs.realpathSync(dir.abs);
          if (been.has(real)) continue;
          been.add(real);
        }
        entries = hFs.readdirSync(dir.abs, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const entry of entries) {
        seen += 1;
        if (seen > FOLDER_FILES_MAX || (seen % 1000 === 0 && Date.now() > until)) {
          yield { tooMany: true };
          return;
        }
        const file = {
          abs: hPath.join(dir.abs, entry.name),
          rel: dir.rel ? `${dir.rel}/${entry.name}` : entry.name,
          name: entry.name,
          link: entry.isSymbolicLink(),
          through: Boolean(dir.link || dir.through), // below a linked folder
        };
        if (entry.isDirectory() || (links && file.link && isFolder(file.abs))) {
          if (enter(entry.name, file.rel)) queue.push(file);
        } else {
          yield file;
        }
      }
    }
  }

  // The files git lists under a folder, or null when it is in no repository. A repository inside it is listed too.
  function listedByGit(absRoot, args, depth = 0) {
    let raw;
    try {
      raw = hExecFileSync('git', ['-c', 'safe.directory=*', '-c', 'core.fsmonitor=false', '-C', absRoot, 'ls-files', '-z', ...args], {
        encoding: 'utf8',
        maxBuffer: 256 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'ignore'],
      });
    } catch {
      return null;
    }
    const inner = [];
    try {
      const modules = hFs.readFileSync(hPath.join(absRoot, '.gitmodules'), 'utf8');
      for (const m of modules.matchAll(/^\s*path\s*=\s*(.+?)\s*$/gm)) inner.push(`${m[1]}/`);
    } catch {
      // no submodules
    }
    const files = [];
    for (const rel of [...raw.split('\0').filter(Boolean), ...inner]) {
      if (!rel.endsWith('/')) files.push(rel);
      else if (!args.includes('--directory') && depth < 5) files.push(...(listedByGit(hPath.join(absRoot, rel), args, depth + 1) || []).map((f) => rel + f));
    }
    return files;
  }

  const folderPolicies = new Map();
  // The policy that holds in a folder of the repository, with its deny_paths ready to test.
  function policyInFolder(repoRootReal, rel) {
    if (!folderPolicies.has(rel)) {
      const own = rel === '' || hFs.existsSync(hPath.join(repoRootReal, rel, 'GUARDS.md'));
      if (own) {
        const eff = collectPolicyForTarget(repoRootReal, rel ? `${rel}/x` : 'x');
        folderPolicies.set(rel, { eff, tests: eff.piiRedaction.denyPaths.map((pat) => ({ pat, re: globToRegex(pat) })) });
      } else {
        folderPolicies.set(rel, policyInFolder(repoRootReal, rel.includes('/') ? rel.slice(0, rel.lastIndexOf('/')) : ''));
      }
    }
    return folderPolicies.get(rel);
  }

  // The arguments of grep and rg: flags, name patterns in their order, files they are told to read, and what they search.
  function searchArgs(words, valued, longNames) {
    const s = { flags: [], values: [], globs: [], files: [], roots: [] };
    const rest = [];
    let patternGiven = false;
    const took = (given, value) => {
      const name = longNames.includes(given) ? given : longNames.find((n) => given.length > 3 && n.startsWith(given)) || given;
      s.flags.push(name);
      if (value.text) s.values.push({ name, value: value.text });
      if (/^(?:-e|--regexp|-f|--file)$/.test(name)) patternGiven = true;
      if (/^(?:-g|--glob|--iglob|--include|--exclude|--exclude-dir)$/.test(name)) s.globs.push({ name, value: value.text });
      if (/^--ignore(?:-dir)?$/.test(name)) s.globs.push({ name, value: `!${value.text}` }); // ag, ack
      if (/^(?:-f|--file|--ignore-file|--exclude-from)$/.test(name)) s.files.push(value);
      if (/^(?:-d|--directories)$/.test(name) && value.text === 'recurse') s.flags.push('--recursive');
    };
    const none = { text: '', glob: '', raw: '' };
    const from = (word, n) => ({ ...word, text: word.text.slice(n), glob: word.text.slice(n).replace(/[\\*?[\]{},]/g, '\\$&'), raw: word.raw.slice(n) });
    for (let i = 1; i < words.length; i += 1) {
      const w = words[i];
      if (w.text === '--') {
        rest.push(...words.slice(i + 1));
        break;
      }
      if (w.text.startsWith('--')) {
        const eq = w.text.indexOf('=');
        if (eq !== -1) {
          took(w.text.slice(0, eq), from(w, eq + 1));
        } else if (valued.has(w.text) || (w.text.length > 3 && longNames.some((n) => valued.has(n) && n.startsWith(w.text)))) {
          i += 1;
          took(w.text, words[i] || none);
        } else {
          took(w.text, none);
        }
      } else if (w.text.startsWith('-') && w.text.length > 1) {
        for (let j = 1; j < w.text.length; j += 1) {
          const name = `-${w.text[j]}`;
          if (!valued.has(name)) {
            took(name, none);
          } else {
            if (j + 1 < w.text.length) took(name, from(w, j + (w.text[j + 1] === '=' ? 2 : 1)));
            else took(name, words[(i += 1)] || none);
            break;
          }
        }
      } else {
        rest.push(w);
      }
    }
    s.all = rest;
    s.roots = patternGiven ? rest : rest.slice(1);
    return s;
  }

  const GREP_LONG = ['--recursive', '--dereference-recursive', '--include', '--exclude', '--exclude-dir', '--exclude-from', '--directories', '--regexp', '--file', '--max-count', '--after-context', '--before-context', '--context', '--devices', '--label'];
  const GREP_VALUED = new Set(['-e', '-f', '-m', '-A', '-B', '-C', '-d', '-D', ...GREP_LONG.slice(2)]);
  const RG_VALUED = new Set(['-e', '-f', '-m', '-A', '-B', '-C', '-g', '-t', '-T', '-j', '-M', '-r', '-E', '-d', '--regexp', '--file', '--max-count', '--after-context', '--before-context', '--context', '--glob', '--iglob', '--type', '--type-not', '--type-add', '--threads', '--max-columns', '--max-filesize', '--replace', '--encoding', '--max-depth', '--maxdepth', '--sort', '--sortr', '--color', '--colors', '--engine', '--ignore-file', '--pre', '--pre-glob', '--ignore', '--ignore-dir', '--path-separator', '--context-separator']);

  // The globs of one of rg's file types, from rg itself; null when it is not there to ask.
  let typeList = null;
  function rgTypeGlobs(type) {
    if (typeList === null) {
      try {
        typeList = hExecFileSync('rg', ['--no-config', '--type-list'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
      } catch {
        typeList = '';
      }
    }
    const line = typeList.split('\n').find((l) => l.startsWith(`${type}:`));
    return line ? line.slice(type.length + 1).split(',').map((g) => g.trim()) : null;
  }

  // One glob of rg against a path beside the working folder. Without a slash in it, it is a name at any depth.
  function rgGlob(glob, rel, orFolder) {
    return openBraces(glob).some((one) => {
      const clean = one.replace(/\/+$/, '');
      const test = shellPattern(clean.replace(/^\/+/, ''), false, true);
      const parts = rel.split('/');
      const paths = orFolder ? parts.map((_p, n) => parts.slice(0, n + 1).join('/')) : [rel];
      return paths.some((p) => test.test(clean.includes('/') ? p : p.slice(p.lastIndexOf('/') + 1)));
    });
  }

  const FIND_TAKES_ONE_RE = /^-(?:i?name|i?path|i?wholename|i?regex|i?lname|x?type|size|[acm]time|[acm]min|newer\w*|[ac]newer|perm|user|group|uid|gid|fstype|inum|links|samefile|used|maxdepth|mindepth|printf|fprint0?|fls|regextype)$/;

  // find's words after the folders, as a tree of its tests and actions.
  function readFind(words) {
    let at = 0;
    const text = () => (words[at] ? words[at].text : undefined);
    const one = () => {
      const t = text();
      at += 1;
      if (t === '!' || t === '-not') return { op: 'not', a: one() };
      if (t === '(') {
        const inner = list();
        at += 1;
        return inner;
      }
      if (/^-(?:exec|execdir|ok|okdir)$/.test(t)) {
        const from = at;
        while (at < words.length && text() !== ';' && !(text() === '+' && words[at - 1].text === '{}')) at += 1;
        at += 1;
        return { op: 'exec', run: words.slice(from, at - 1) };
      }
      if (t === '-fprintf') at += 2;
      if (FIND_TAKES_ONE_RE.test(t || '')) at += 1;
      return { op: t || '-true', value: words[at - 1] ? words[at - 1].text : '' };
    };
    const all = () => {
      let a = one();
      while (at < words.length && !/^(?:\)|,|-o|-or)$/.test(text())) {
        if (/^-(?:a|and)$/.test(text())) at += 1;
        a = { op: 'and', a, b: one() };
      }
      return a;
    };
    const either = () => {
      let a = all();
      while (/^-(?:o|or)$/.test(text() || '')) {
        at += 1;
        a = { op: 'or', a, b: all() };
      }
      return a;
    };
    const list = () => {
      let a = either();
      while (text() === ',') {
        at += 1;
        a = { op: ',', a, b: either() };
      }
      return a;
    };
    return words.length > 0 ? list() : { op: '-true' };
  }

  // What find does with one file: 1 the tests may hold, 2 they may not, 3 either (a size or a date is not looked up).
  function askFind(node, file, done, sure = true) {
    const { op } = node;
    if (op === 'and') {
      const a = askFind(node.a, file, done, sure);
      return a === 2 ? 2 : (a & 2) | askFind(node.b, file, done, sure && a === 1);
    }
    if (op === 'or') {
      const a = askFind(node.a, file, done, sure);
      return a === 1 ? 1 : (a & 1) | askFind(node.b, file, done, sure && a === 2);
    }
    if (op === ',') {
      askFind(node.a, file, done, sure);
      return askFind(node.b, file, done, sure);
    }
    if (op === 'not') {
      const a = askFind(node.a, file, done, sure);
      return ((a & 1) << 1) | (a >> 1);
    }
    if (op === 'exec') {
      done.runs.push(node.run);
      return 3;
    }
    if (op === '-delete') done.deletes = true;
    if (/^-(?:print0?|ls)$/.test(op)) done.prints = true;
    if (op === '-prune' && sure) done.pruned = true;
    if (/^-(?:delete|print0?|ls|prune|true|depth|follow|xdev|mount|maxdepth|mindepth|daystart|noleaf|regextype)$/.test(op)) return 1;
    if (op === '-false') return 2;
    if (/^-i?name$/.test(op)) return shellPattern(node.value, true, op === '-iname').test(file.name) ? 1 : 2;
    if (/^-i?(?:path|wholename)$/.test(op)) return shellPattern(node.value, true, op.startsWith('-i')).test(file.printed) ? 1 : 2;
    if (op === '-type') return node.value.split(',').some((kind) => kind === (file.folder ? 'd' : file.link ? 'l' : 'f')) ? 1 : 2;
    return 3;
  }

  // Calls that only read the file they are given, with what may stand after the name.
  const ONLY_READS = [
    [/\bopen\s*\(\s*$/, /^\s*(?:,\s*(?:mode\s*=\s*)?["']r[bt]?["']\s*)?(?:,\s*encoding\s*=\s*["'][\w-]*["']\s*)?\)/],
    [/\b(?:readFileSync|readFile|readTextFileSync|readTextFile|file_get_contents)\s*\(\s*$/, /^\s*(?:,[^()]*)?\)/],
    [/\b(?:require|File\.read|File\.readlines|IO\.read)\s*\(?\s*$/, /^\s*(?:\)|$|[;\n.])/],
    [/\b(?:readdirSync|readdir|existsSync|statSync|listdir|exists|isfile|isdir|glob)\s*\(\s*$/, /^\s*(?:,[^()]*)?\)/],
    [/\bPath\s*\(\s*$/, /^\s*\)\s*\.\s*read_(?:text|bytes)\b/],
  ];

  function checkShellCommand(repoRootRaw, repoRootReal, baseCwd, rootPolicy, toolName, cmdStr) {
    if (!cmdStr || typeof cmdStr !== 'string') return;
    const vars = new Map();
    const dotted = /dotglob|globdots|glob_dots/i.test(cmdStr);
    const refuse = (msg, softly = rootPolicy.mode === 'dry-run') => {
      if (softly) process.stderr.write(`[dry-run] ${msg}\n`);
      else emitProtocolDeny(msg);
    };
    const look = (cwd, file, changes) => checkResolvedPath(repoRootRaw, repoRootReal, cwd, file, toolName, changes);
    const isOwn = (cwd, file) => isSelfProtectedPath(toCheckablePath(repoRootReal, resolveRealPathBestEffort(hPath.resolve(cwd, file))));

    const openWord = (cwd) => (word) => {
      const text = expandShellVarsInToken(word.text, cwd, repoRootRaw, vars);
      const glob = expandShellVarsInToken(word.glob, cwd, repoRootRaw, vars);
      const made = openBraces(glob.expanded);
      if (made.length === 1) return [{ ...word, given: word.text, text: text.expanded, glob: glob.expanded, unresolved: text.unresolved }];
      return made.map((g) => ({ ...word, given: word.text, text: g.replace(/\\([\s\S])/g, '$1'), glob: g, raw: g, unresolved: text.unresolved }));
    };
    const pathsOf = (word, cwd) => {
      const found = hasPattern(word.glob) ? matchingPaths(cwd, word.glob, dotted) : [];
      return found.length > 0 ? found : [word.text];
    };
    // A word that names a file: as it stands, what follows = : ; , or @ in it, and what its pattern opens to.
    const name = (word, cwd, changes, opens) => {
      if (word.lead && cwd !== repoRootRaw) name({ ...word, lead: false }, repoRootRaw, changes, opens);
      const text = word.text.replace(/^file:\/\/(?:localhost)?/i, '');
      if (!text || /^[a-z][a-z0-9+.-]*:\/\//i.test(text)) return;
      if (word.unresolved) {
        const secret = /(?:\.env|\.pem|\.key|\.p12|\.pfx|id_(?:rsa|ed25519|ecdsa|dsa)|guards\.md|guards\.lock)/i;
        if (isSelfProtectedPath(text) || matchDenyPath(text, rootPolicy.piiRedaction.denyPaths) || secret.test(word.given || '')) {
          refuse(`GUARDS.md hook blocked unresolved shell variable path "${word.given}"`);
        }
        return;
      }
      const names = new Set(opens ? pathsOf(word, cwd) : [text]);
      if (!/\s/.test(text)) for (const part of text.split(/[=:;,]/)) names.add(part.replace(/^@/, ''));
      if (word.raw.includes('\\')) names.add(word.raw.replace(/\\/g, '/'));
      for (const file of names) if (file && !/^\.{1,2}\/?$/.test(file)) look(cwd, file, changes);
    };
    // The words of a command that can be files: no flags, and not what --exclude leaves out.
    const fileWords = (words) => {
      const files = [];
      for (let i = 0; i < words.length; i += 1) {
        const { text, raw } = words[i];
        const eq = text.indexOf('=');
        const written = OUTPUT_RE.test(eq !== -1 && text.startsWith('-') ? text.slice(0, eq) : words[i - 1] ? words[i - 1].text : '');
        const cut = (n) => files.push({ ...words[i], text: text.slice(n), glob: '', raw: raw.slice(n), written });
        if (LEFT_OUT_RE.test(text)) i += 1;
        else if (!text.startsWith('-')) files.push({ ...words[i], written });
        else if (text.startsWith('--') && eq !== -1 && !LEFT_OUT_RE.test(text.slice(0, eq))) cut(eq + 1);
        else if (/^-[oO]./.test(text)) files.push({ ...words[i], text: text.slice(2), glob: '', raw: raw.slice(2), written: true }); // wget -Oname
        else if (/^-[A-Za-z][@./~]/.test(text)) cut(2);
        else if (eq !== -1 && !LEFT_OUT_RE.test(text.slice(0, eq))) cut(eq + 1);
      }
      return files;
    };
    const deniedAt = (file) => {
      const paths = new Set([toCheckablePath(repoRootRaw, file.abs)]);
      if (file.real) paths.add(toCheckablePath(repoRootReal, file.real));
      for (const checkable of paths) {
        const { eff, tests } = policyInFolder(repoRootReal, checkable.includes('/') ? checkable.slice(0, checkable.lastIndexOf('/')) : '');
        if (eff.boundaries.toolCall === 'off') continue;
        const hit = tests.find((t) => t.re.test(checkable) && (!TEMPLATE_RE.test(checkable) || TEMPLATE_RE.test(t.pat)));
        if (hit) return { path: checkable, pat: hit.pat, softly: eff.mode === 'dry-run' || eff.boundaries.toolCall === 'flag' };
      }
      return null;
    };
    // Refuses a command that would read a denied file under a folder. `reads` is asked only about denied files.
    const searchFolder = (what, root, cwd, { files, enter = () => true, links = false, reads = () => true, leaveOut }) => {
      const abs = hPath.resolve(cwd, root);
      if (!isFolder(abs)) return;
      const real = resolveRealPathBestEffort(abs);
      for (const file of files || filesUnder(abs, enter, links)) {
        if (file.tooMany) {
          refuse(`GUARDS.md hook blocked ${what}: "${root}" holds too many files to look through. Name the folders you need`);
          return;
        }
        if (file.link && !links) continue;
        file.real = file.link || file.through ? resolveRealPathBestEffort(file.abs) : hPath.join(real, file.rel);
        const hit = deniedAt(file);
        if (hit && reads(file)) {
          refuse(`GUARDS.md deny_paths blocked ${toolName}: ${what} over "${root}" would read "${hit.path}" (matched "${hit.pat}"). Name the folders you need, or leave the file out (${leaveOut(file)})`, hit.softly);
          return;
        }
      }
    };
    const beside = (abs, list) => list.map((rel) => ({ abs: hPath.join(abs, rel), rel, name: rel.slice(rel.lastIndexOf('/') + 1) }));

    const visit = (commands, startCwd, depth) => {
      if (depth > 12) emitProtocolDeny('GUARDS.md hook: shell command nested too deeply to read (failing closed)');
      const inner = (text, cwd) => {
        const more = [];
        readShell(text, more);
        visit(more, cwd, depth + 1);
      };
      // Strings in a one-line program: a file it names, or a command it runs.
      const program = (text, cwd) => {
        for (const m of text.matchAll(/(?<=["'`])[^\s"'`]+(?=["'`])/g)) {
          const file = m[0].replace(/\\+$/, '').replace(/^[<>+|]+/, ''); // Perl's open(F, ">GUARDS.md")
          if (!file || /^[a-z][a-z0-9+.-]*:\/\//i.test(file)) continue;
          const before = text.slice(0, m.index - 1).replace(/\\$/, '');
          const after = text.slice(m.index + m[0].length + 1);
          if ((isOwn(cwd, file) || (!/^[./]+$/.test(file) && heldBy(cwd, file))) && !ONLY_READS.some(([call, end]) => call.test(before) && end.test(after))) {
            refuse(`GUARDS.md self-protection blocked a one-line program that names "${file}" and could change it. Read it with cat instead`);
          }
          look(cwd, file, false);
        }
        for (const m of text.matchAll(/(["'`])((?:(?!\1)[^\\\n]|\\.)+)\1/g)) {
          const said = m[2].trim();
          if (/\s/.test(said) && isKnown(programName(said.split(/\s/)[0]))) inner(said.replace(/\\(["'`])/g, '$1'), cwd);
          else if (/^[<>+|]+\s/.test(said)) look(cwd, said.replace(/^[<>+|]+\s*/, ''), !said.startsWith('<'));
        }
      };

      // The command itself: `then`, VAR=value and the like off its front, and past sudo, timeout 5, nice -n 10 or xargs -0.
      const commandOf = (words) => {
        let at = 0;
        let xargs = false;
        for (;;) {
          while (at < words.length && (RESERVED_RE.test(words[at].text) || ASSIGNS_RE.test(words[at].text))) at += 1;
          const wrapper = programName(words[at] && words[at].text);
          const next = WRAPPER_RE.test(wrapper) ? words.findIndex((w, i) => i > at && isKnown(programName(w.text))) : -1;
          if (next === -1) break;
          xargs = xargs || wrapper === 'xargs' || wrapper === 'parallel';
          at = next;
        }
        const own = words.slice(at);
        return { head: programName(own[0] && own[0].text), own, xargs, before: words.slice(0, at).filter((w) => !ASSIGNS_RE.test(w.text)) };
      };
      const heads = commands.map((c) => commandOf(c.words));
      // Names listed by one command and opened by another: find … | xargs cat, ls | while read f; do cat "$f"; done
      const opens = (h) => opensFiles(h.head);
      const passedTo = (test) => heads.some((h) => h.xargs && test(h)) || (heads.some((h) => h.head === 'read') && heads.some(test));
      const [pipedToReader, pipedToChanger] = [passedTo(opens), passedTo(changesFiles)];
      const [someOpens, someChanges] = [heads.some(opens), heads.some(changesFiles)];
      // A shell or an interpreter that is given no script runs what it is handed.
      const runsInput = (h) => h.own.slice(1).every((w) => w.text.startsWith('-')) || h.own.some((w) => w.text === '-');
      const textIsShell = heads.some((h) => SHELL_RE.test(h.head) && runsInput(h));
      const textIsProgram = heads.some((h) => INTERPRETER_RE.test(h.head) && !/awk$/.test(h.head) && runsInput(h));

      const cwds = new Map([['', startCwd]]);
      for (const c of commands) {
        let scope = c.scope;
        while (!cwds.has(scope)) scope = scope.slice(0, scope.lastIndexOf('.'));
        const cwd = cwds.get(scope);
        const words = c.words.flatMap(openWord(cwd));
        for (const w of words) {
          const set = ASSIGNS_RE.exec(w.text);
          if (set) vars.set(set[1], w.unknown || w.unresolved ? null : set[2]);
          else if (!/^(?:export|local|declare|typeset|readonly)$/.test(w.text)) break;
        }
        for (const w of c.from.flatMap(openWord(cwd))) name(w, cwd, false, true);
        for (const w of c.to.flatMap(openWord(cwd))) if (!w.text.startsWith('/dev/')) name(w, cwd, true, true);
        const { head, own, xargs, before } = commandOf(words);
        if (xargs) {
          const handed = c.stdin.join(' ').split(/\s+/).filter(Boolean);
          for (const text of handed) name({ text, glob: text, raw: text }, cwd, changesFiles({ head, own }), true);
        }
        for (const w of fileWords(before)) name(w, cwd, false, false);
        if (own.length === 0) continue;
        const args = own.slice(1);
        // What it lists is opened, or changed, by another command: through a pipe, or as `cat $(find …)`.
        const namesAreRead = pipedToReader || (c.inner && someOpens);
        const namesAreChanged = pipedToChanger || (c.inner && someChanges);
        const has = (re) => args.some((w) => re.test(w.text));

        if (/^(?:export|local|declare|typeset|readonly|unset|alias)$/.test(head)) continue;

        if (/^(?:cd|chdir|pushd|popd|set-location)$/i.test(head)) {
          const to = args.find((w) => !/^-./.test(w.text));
          let next = to ? hPath.resolve(cwd, to.text) : process.env.HOME || cwd;
          if (to && (to.unknown || to.unresolved || to.text === '-')) next = repoRootRaw;
          if (/^popd$/i.test(head)) next = startCwd;
          if (isFolder(next)) cwds.set(c.scope, next); // a folder that is not there leaves the shell where it was
          continue;
        }

        if (head === 'echo' || head === 'printf') {
          // Words to print are no files, until something takes them for file names or for a command.
          if (c.inner || namesAreRead || namesAreChanged) {
            for (const w of fileWords(args)) for (const part of w.text.split(/\s+/)) name({ ...w, text: part, glob: part }, cwd, namesAreChanged, true);
          }
          const text = args.map((w) => w.text).join(' ');
          if (textIsShell) inner(text, cwd);
          if (textIsProgram) program(text, cwd);
          continue;
        }

        if (head === 'eval' || head === 'trap') {
          inner(head === 'trap' ? (args[0] ? args[0].text : '') : args.map((w) => w.text).join(' '), cwd);
          continue;
        }

        if (SHELL_RE.test(head)) {
          const whole = /^(?:cmd|pwsh|powershell)$/i.test(head); // these take the rest of the line
          const at = args.findIndex((w) => (whole ? /^(?:-c|-command|\/c)$/i : /^-(?!-)[A-Za-z]*c[A-Za-z]*$/).test(w.text));
          if (at !== -1 && args[at + 1]) inner(whole ? args.slice(at + 1).map((w) => w.raw).join(' ') : args[at + 1].text, cwd);
          if (at === -1) for (const text of c.stdin) inner(text, cwd);
          for (const w of fileWords(args.filter((_w, i) => at === -1 || i !== at + 1))) name(w, cwd, false, true);
          continue;
        }

        if (GREP_RE.test(head)) {
          const s = searchArgs(own, GREP_VALUED, GREP_LONG);
          for (const w of [...s.files, ...s.roots]) name(w, cwd, false, true);
          if (head !== 'rgrep' && !s.flags.some((f) => /^(?:-r|-R|--recursive|--dereference-recursive)$/.test(f))) continue;
          const byFile = s.globs.filter((g) => g.name === '--include' || g.name === '--exclude');
          const byFolder = s.globs.filter((g) => g.name === '--exclude-dir').map((g) => shellPattern(g.value.replace(/\/+$/, ''), true, false));
          for (const root of s.roots.length > 0 ? s.roots.flatMap((w) => pathsOf(w, cwd)) : ['.']) {
            searchFolder('a recursive grep', root, cwd, {
              enter: (folder) => !byFolder.some((re) => re.test(folder)),
              links: s.flags.some((f) => f === '-R' || f === '--dereference-recursive'),
              // The last pattern that fits decides; with none, --include as the first one leaves the file out.
              reads: (file) => byFile.reduce((read, g) => (shellPattern(g.value, true, false).test(file.name) ? g.name === '--include' : read), !(byFile[0] && byFile[0].name === '--include')),
              leaveOut: (file) => `for example ${/(?:^|\/)node_modules\//.test(file.rel) ? '--exclude-dir=node_modules' : `--exclude="${file.name}"`}`,
            });
          }
          continue;
        }

        if (RG_RE.test(head)) {
          const s = searchArgs(own, RG_VALUED, []);
          for (const w of [...s.files, ...s.roots]) name(w, cwd, false, true);
          if (s.flags.some((f) => /^--(?:type-list|version|help)$/.test(f)) || (s.flags.includes('--files') && !namesAreRead)) continue;
          const roots = s.flags.includes('--files') ? s.all : s.roots;
          if (roots.length === 0 && (c.piped || c.from.length > 0)) continue; // it searches what it is handed
          const u = s.flags.filter((f) => f === '-u' || f === '--unrestricted').length;
          const hidden = u >= 2 || s.flags.some((f) => f === '--hidden' || f === '-.');
          const everything = u >= 1 || s.flags.some((f) => f.startsWith('--no-ignore'));
          const globs = s.globs.map((g) => ({ out: g.value.startsWith('!'), glob: g.value.replace(/^!/, '') }));
          const taking = globs.some((g) => !g.out);
          const deepest = s.values.filter((v) => /^(?:-d|--max-?depth)$/.test(v.name)).map((v) => Number(v.value)).pop();
          const types = s.flags.includes('--type-add') ? [] : s.values.filter((v) => v.name === '-t' || v.name === '--type').map((v) => v.value);
          const isType = (file) => types.length === 0 || types.some((t) => (rgTypeGlobs(t) || ['*']).some((g) => rgGlob(g, file.name, false)));
          for (const root of roots.length > 0 ? roots.flatMap((w) => pathsOf(w, cwd)) : ['.']) {
            const abs = hPath.resolve(cwd, root);
            let files = null;
            if (!everything && isFolder(abs)) {
              const listed = listedByGit(abs, ['--cached', '--others', '--exclude-standard']);
              // A glob that names an ignored file brings it back.
              const back = listed && taking ? listedByGit(abs, ['--others', '--ignored', '--exclude-standard', '--directory']) || [] : [];
              files = listed && beside(abs, [...listed, ...back]);
            }
            searchFolder(head, root, cwd, {
              files,
              links: s.flags.some((f) => f === '-L' || f === '--follow'),
              reads: (file) => {
                if (file.rel.split('/').length > deepest) return false;
                const rel = hPath.relative(cwd, file.abs).replace(/\\/g, '/');
                const said = globs.reduce((last, g) => (rgGlob(g.glob, rel, g.out) ? !g.out : last), null);
                if (said !== null) return said;
                return !taking && isType(file) && (hidden || !file.rel.split('/').some((part) => part.startsWith('.')));
              },
              leaveOut: (file) => (head === 'rg' ? `for example -g '!${file.name}'` : `for example --ignore="${file.name}"`),
            });
          }
          continue;
        }

        if (/^g?find$/.test(head)) {
          const first = args.findIndex((w) => /^(?:-(?![HLPO]|D$)|[()!,])/.test(w.text));
          const roots = (first === -1 ? args : args.slice(0, first)).filter((w) => !w.text.startsWith('-'));
          const rest = first === -1 ? [] : args.slice(first);
          for (const w of roots) name(w, cwd, false, true);
          const tree = readFind(rest);
          const links = has(/^-(?:L|follow)$/);
          const depthOf = (flag, none) => {
            const at = rest.findIndex((w) => w.text === flag);
            return at === -1 ? none : Number(rest[at + 1] && rest[at + 1].text);
          };
          const [least, most] = [depthOf('-mindepth', 0), depthOf('-maxdepth', Infinity)];
          const acts = has(/^-(?:exec|execdir|ok|okdir|print0?|ls|delete)$/);
          const programs = rest.some((w) => /^-(?:exec|ok)/.test(w.text));
          if (!programs && !has(/^-delete$/) && !namesAreRead && !namesAreChanged) continue;
          const runsOne = (run, test) => {
            const it = commandOf(run);
            if (test(it)) return true;
            const at = it.own.findIndex((w) => /^-(?!-)[A-Za-z]*c$/.test(w.text));
            if (!SHELL_RE.test(it.head) || !it.own[at + 1]) return false;
            const more = [];
            readShell(it.own[at + 1].text, more);
            return more.some((m) => test(commandOf(m.words)) || (test === changesFiles && m.to.some((w) => w.text.includes('$'))));
          };
          for (const root of roots.length > 0 ? roots.flatMap((w) => pathsOf(w, cwd)) : ['.']) {
            const printed = (rel) => `${root.replace(/\/+$/, '') || '/'}/${rel}`;
            const ask = (rel, link, folder) => {
              const done = { runs: [], deletes: false, prints: false, pruned: false };
              const holds = askFind(tree, { name: rel.slice(rel.lastIndexOf('/') + 1), printed: printed(rel), link, folder }, done);
              if (!acts && holds & 1) done.prints = true;
              const deep = rel.split('/').length;
              return deep < least || deep > most ? { runs: [], pruned: done.pruned } : done;
            };
            const above = (rel) => rel.split('/').slice(0, -1).map((_p, i, all) => all.slice(0, i + 1).join('/'));
            const reached = (rel) => has(/^-(?:depth|delete)$/) || !above(rel).some((dir) => ask(dir, false, true).pruned);
            const changedBy = (done, folder = false) => (done.deletes && !folder) || (done.prints && namesAreChanged) || done.runs.some((run) => runsOne(run, changesFiles));
            searchFolder('find', root, cwd, {
              links: true, // a linked file is opened by what find runs; a linked folder is entered only with -L
              files: filesUnder(hPath.resolve(cwd, root), () => true, links),
              reads: (file) => {
                if (!reached(file.rel)) return false;
                const done = ask(file.rel, file.link && !links, false);
                return changedBy(done) || (done.prints && namesAreRead) || done.runs.some((run) => runsOne(run, opens));
              },
              leaveOut: (file) => `for example ${/(?:^|\/)node_modules\//.test(file.rel) ? '! -path "*/node_modules/*"' : `! -name "${file.name}"`}`,
            });
            const mayChange = has(/^-delete$/) || namesAreChanged || (programs && (has(/^(?:ba|z|da|k)?sh$/) || words.some((_w, i) => changesFiles(commandOf(words.slice(i))))));
            if (!mayChange) continue;
            for (const file of filesUnder(hPath.resolve(cwd, root), (folder) => folder !== 'node_modules' && folder !== '.git', false)) {
              if (file.tooMany) break;
              if (!OWN_HINT_RE.test(file.abs) || !isOwn(cwd, file.abs)) continue;
              const folders = above(file.rel).map((dir) => ask(dir, false, true));
              const stop = has(/^-(?:depth|delete)$/) ? -1 : folders.findIndex((done) => done.pruned);
              const met = stop === -1 ? folders : folders.slice(0, stop + 1);
              if (met.some((done) => changedBy(done, true)) || (stop === -1 && changedBy(ask(file.rel, false, false)))) {
                refuse(`GUARDS.md self-protection blocked find: it would change "${file.rel}" (policy and hook files require human maintainer edits). Leave it out with ! -name "${file.name}"`);
              }
            }
          }
          continue;
        }

        if (head === 'git') {
          let at = 0;
          let dir = cwd; // git -C moves it
          while (at < args.length && args[at].text.startsWith('-')) {
            if (args[at].text === '-C' && args[at + 1]) dir = hPath.resolve(dir, args[at + 1].text);
            at += /^(?:-C|-c|--git-dir|--work-tree|--namespace)$/.test(args[at].text) ? 2 : 1;
          }
          const sub = args[at] ? args[at].text : '';
          const isLeftOut = (w) => /^:(?:[!^]|\(exclude\))/.test(w.text);
          const asGiven = args.slice(at + 1).filter((_w, i, all) => i === 0 || !/^(?:-(?!-)[a-zA-Z]*m|--message|--author|--date|--trailer)$/.test(all[i - 1].text) || sub === 'grep');
          const rest = asGiven.filter((w) => !isLeftOut(w));
          const leftOut = asGiven.filter(isLeftOut).map((w) => w.text.replace(/^:(?:[!^]|\(exclude\))/, '').replace(/^\.\/|\/+$/g, ''));
          if (sub === 'commit' && rest.some((w) => /^--no-veri(?:fy?)?$/.test(w.text) || /^-(?!-)[aeiopqsvz]*n/.test(w.text))) {
            refuse('GUARDS.md self-protection blocked git commit --no-verify bypass');
          }
          const hooks = args.findIndex((w) => /^core\.hookspath(?:=|$)/i.test(w.text));
          if (hooks !== -1 && (args[hooks].text.includes('=') || (sub === 'config' && (args[hooks + 1] || has(/^--unset/))))) {
            refuse('GUARDS.md self-protection blocked a change of git core.hooksPath, which would switch the commit hooks off');
          }
          if (/^(?:check-ignore|check-attr|status)$/.test(sub)) continue; // names only, never what is in the file
          if (sub === 'ls-files' && !namesAreRead && !namesAreChanged) continue;
          if (sub === 'grep' || sub === 'ls-files') {
            const s = searchArgs([own[0], ...rest], GREP_VALUED, GREP_LONG);
            const asked = sub === 'grep' ? s.roots : rest.filter((w) => !w.text.startsWith('-'));
            const only = asked.map((w) => w.text.replace(/^\.\/|\/+$/g, '')).filter((t) => t && t !== '.');
            for (const w of asked) name(w, dir, false, true);
            const everything = s.flags.includes('--no-index');
            const listed = everything ? null : listedByGit(dir, s.flags.includes('--untracked') ? ['--cached', '--others', '--exclude-standard'] : ['--cached']) || [];
            const wanted = only.filter((t) => hasPattern(t) || hFs.existsSync(hPath.resolve(dir, t)));
            const isListed = (rel) => {
              const under = (t) => shellPattern(t, true).test(rel) || rel.startsWith(`${t}/`);
              return (wanted.length === 0 || wanted.some(under)) && !leftOut.some(under);
            };
            const handedOver = sub === 'ls-files' && namesAreChanged && ownFiles.find((rel) => {
              const near = hPath.relative(resolveRealPathBestEffort(dir), hPath.join(repoRootReal, rel)).replace(/\\/g, '/');
              return !near.startsWith('..') && isListed(near);
            });
            if (handedOver) refuse(`GUARDS.md self-protection blocked git ls-files: "${handedOver}" would be handed to a command that changes it (policy and hook files require human maintainer edits)`);
            searchFolder(`git ${sub}`, '.', dir, {
              files: listed && beside(dir, listed),
              reads: (file) => (sub === 'grep' || namesAreRead) && isListed(file.rel),
              leaveOut: (file) => `for example -- . ":!${file.rel}"`,
            });
            continue;
          }
          const changes = /^(?:checkout|restore|rm|mv|stash|apply|update-index|clean)$/.test(sub);
          for (const w of fileWords(rest)) name(w, dir, changes, changes);
          if (sub === 'rm' || sub === 'mv') refuseHeld(sub === 'mv' ? rest.slice(0, -1) : rest, dir, `git ${sub}`);
          continue;
        }

        const runs = /^fd(?:find)?$/.test(head) ? args.findIndex((w) => /^(?:-x|-X|--exec|--exec-batch)$/.test(w.text)) : -1;
        if (runs !== -1) {
          // fd -e pem -x cat: every name it finds goes to the command after -x.
          const run = commandOf(args.slice(runs + 1));
          const s = searchArgs(own.slice(0, runs + 1), new Set(['-e', '--extension', '-E', '--exclude', '-t', '--type', '-d', '--max-depth']), []);
          const ends = s.values.filter((v) => v.name === '-e' || v.name === '--extension').map((v) => `.${v.value.replace(/^\./, '')}`);
          let fits = () => true;
          try {
            if (s.all[0]) fits = ((re) => (text) => re.test(text))(new RegExp(s.all[0].text, 'i'));
          } catch {
            // no pattern this can read: every name counts
          }
          const every = s.flags.some((f) => /^(?:-u|--unrestricted|-I|--no-ignore)$/.test(f));
          const hidden = every || s.flags.some((f) => f === '-H' || f === '--hidden');
          const met = (file) => fits(file.name) && (ends.length === 0 || ends.some((end) => file.name.endsWith(end))) && (hidden || !file.rel.split('/').some((part) => part.startsWith('.')));
          for (const root of s.all.length > 1 ? s.all.slice(1).flatMap((w) => pathsOf(w, cwd)) : ['.']) {
            const abs = hPath.resolve(cwd, root);
            const listed = every || !isFolder(abs) ? null : listedByGit(abs, ['--cached', '--others', '--exclude-standard']);
            if (opens(run) || changesFiles(run)) searchFolder('fd', root, cwd, { files: listed && beside(abs, listed), reads: met, leaveOut: (file) => `for example -E '${file.name}'` });
            const changed = changesFiles(run) && ownFiles.find((rel) => met({ rel, name: hPath.posix.basename(rel) }));
            if (changed) refuse(`GUARDS.md self-protection blocked fd: it would change "${changed}" (policy and hook files require human maintainer edits)`);
          }
          continue;
        }

        if ((head === 'ls' || head === 'fd' || head === 'fdfind') && (namesAreRead || namesAreChanged)) {
          for (const w of fileWords(args)) name(w, cwd, namesAreChanged, true);
          if (has(/^-(?!-)[A-Za-z]*d|^--directory$/) && head === 'ls') continue; // the names themselves, no folder's content
          const isListed = (rel) => has(/^-(?!-)[A-Za-z]*[aAH]|^--(?:all|almost-all|hidden)$/) || !rel.split('/').some((part) => part.startsWith('.'));
          const roots = args.filter((w) => !w.text.startsWith('-')).flatMap((w) => pathsOf(w, cwd)).filter((p) => isFolder(hPath.resolve(cwd, p)));
          for (const root of roots.length > 0 ? roots : ['.']) {
            searchFolder(`${head} handed to another command`, root, cwd, {
              enter: () => head !== 'ls' || has(/^-(?!-)[A-Za-z]*R/),
              reads: (file) => namesAreRead && isListed(file.rel),
              leaveOut: () => 'name the files instead',
            });
            const handedOver = namesAreChanged && ownFiles.find((rel) => {
              const beside = hPath.relative(resolveRealPathBestEffort(hPath.resolve(cwd, root)), hPath.join(repoRootReal, rel)).replace(/\\/g, '/');
              return !beside.startsWith('..') && isListed(beside) && (head !== 'ls' || !beside.includes('/') || has(/^-(?!-)[A-Za-z]*R/));
            });
            if (handedOver) refuse(`GUARDS.md self-protection blocked ${head}: "${handedOver}" would be handed to a command that changes it (policy and hook files require human maintainer edits)`);
          }
        }

        const changes = changesFiles({ head, own });

        if (INTERPRETER_RE.test(head)) {
          const awk = /awk$/.test(head);
          const inline = awk || has(/^(?:-(?!-)[A-Za-z0-9]*[cepr]|--eval(?:=|$)|--print(?:=|$)|eval$)/i);
          if (inline) for (const w of args) program(w.text, cwd);
          if (inline || runsInput({ own })) for (const text of c.stdin) program(text, cwd);
        }
        if (head === 'cat' && (textIsProgram || textIsShell)) for (const text of c.stdin) (textIsShell ? inner : program)(text, cwd);

        let files = fileWords(args);
        if (/^(?:g?sed|[gmn]?awk|jq|yq)$/.test(head) && !has(/^(?:-(?!-)[A-Za-z]*[ef]|--expression|--file|--from-file)/)) {
          // The first word is its script, no file; sed's script can read and write one of its own.
          const script = files.shift();
          if (script && /^g?sed$/.test(head)) {
            for (const m of script.text.matchAll(/(?:^|[;{}\s\d$/])([rRwW])\s+([^\s;}]+)/g)) look(cwd, m[2], /w/i.test(m[1]));
          }
        }
        if (head === 'for' || head === 'select') files = files.slice(2);
        const copies = /^(?:cp|install|rsync|ditto|scp|copy|copy-item)$/i.test(head);
        const last = files[files.length - 1];
        for (const w of files) {
          if (copies && w !== last && hasPattern(w.glob)) {
            // cp *.md docs/ reads the files it takes, and writes files of those names.
            for (const file of pathsOf(w, cwd)) {
              look(cwd, file, false);
              const made = hPath.resolve(cwd, last.text, hPath.basename(file));
              if (!hPath.relative(repoRootRaw, made).startsWith('..')) look(cwd, made, true);
            }
          } else {
            name(w, cwd, changes || w.written, changes || head === 'for' || opensFiles(head));
          }
        }
        if (head === 'wget' || (head === 'curl' && has(/^(?:-(?!-)[A-Za-z]*O|--remote-name)/))) {
          for (const w of args) if (/^https?:\/\//i.test(w.text)) look(cwd, w.text.replace(/[?#].*$/, '').replace(/^.*\//, '') || 'index.html', true);
        }
        if (/^(?:rm|rmdir|unlink|shred|srm|mv|move|del|erase|rd|remove-item|move-item)$/i.test(head)) refuseHeld(/^mo?ve?/i.test(head) ? files.slice(0, -1) : files, cwd, head);
      }
    };

    // This project's own policy and hook files that are on disk.
    const ownFiles = SELF_PROTECTED_PATTERNS.filter((pat) => !pat.startsWith('**')).map((pat) => pat.replace(/\/\*\*$/, '')).filter((rel) => hFs.existsSync(hPath.join(repoRootReal, rel)));
    const heldBy = (cwd, file) => {
      const abs = resolveRealPathBestEffort(hPath.resolve(cwd, file));
      return ownFiles.find((rel) => hPath.join(repoRootReal, rel) === abs || hPath.join(repoRootReal, rel).startsWith(`${abs.replace(/[\\/]+$/, '')}${hPath.sep}`));
    };
    // rm -r .guards, mv .claude elsewhere: a folder that holds those files.
    const refuseHeld = (words, cwd, what) => {
      for (const [base, file] of words.flatMap((w) => (w.lead ? [cwd, repoRootRaw] : [cwd]).flatMap((dir) => pathsOf(w, dir).map((p) => [dir, p])))) {
        const held = file && heldBy(base, file);
        if (held) refuse(`GUARDS.md self-protection blocked ${what} on "${file}": it holds "${held}" (policy and hook files require human maintainer edits)`);
      }
    };

    const commands = [];
    readShell(cmdStr, commands);
    visit(commands, baseCwd, 0);
  }

  function collectScannableStrings(val, allowedKeys, prefix, allOut, secretOnlyOut) {
    if (val === null || val === undefined) return;
    if (typeof val === 'string') {
      if (prefix && PATH_ARG_KEYS.has(prefix)) return;
      if (allowedKeys && prefix && (allowedKeys.has(prefix) || allowedKeys.has(prefix.split('.').pop()))) {
        secretOnlyOut.push(val);
      } else {
        allOut.push(val);
      }
      return;
    }
    if (Array.isArray(val)) {
      for (const item of val) collectScannableStrings(item, allowedKeys, prefix, allOut, secretOnlyOut);
      return;
    }
    if (typeof val === 'object') {
      for (const [k, v] of Object.entries(val)) {
        if (PATH_ARG_KEYS.has(k)) continue;
        const sub = prefix ? `${prefix}.${k}` : k;
        collectScannableStrings(v, allowedKeys, sub, allOut, secretOnlyOut);
      }
    }
  }

  const repoRootRaw = hPath.resolve(
    process.env.GUARDS_REPO_ROOT || process.env.CLAUDE_PROJECT_DIR || INSTALLED_REPO_ROOT,
  );
  const repoRootReal = resolveRealPathBestEffort(repoRootRaw);
  const rootPolicy = collectPolicyForTarget(repoRootReal, '');

  // Mode 1: UNIX streaming redaction (--event stream-redact)
  if (event === 'stream-redact') {
    const proc = createStreamProcessor(policyToScanOptions(rootPolicy, { stripAnsi: true }));
    const decoder = new HStringDecoder('utf8');
    process.stdout.on('error', (err) => {
      if (err && err.code === 'EPIPE') process.exit(0);
      throw err;
    });
    process.stdin.on('data', (buf) => {
      const piece = proc.push(decoder.write(buf));
      if (piece) process.stdout.write(piece);
    });
    process.stdin.on('end', () => {
      const rem = decoder.end();
      if (rem) {
        const p = proc.push(rem);
        if (p) process.stdout.write(p);
      }
      const tail = proc.flush();
      if (tail) process.stdout.write(tail);
      process.exit(0);
    });
    return;
  }

  // Mode 2: Git commit-msg (--agent git-commit-msg <msg-file>)
  if (agent === 'git-commit-msg') {
    const msgFile = extraFiles[0];
    if (!msgFile) {
      process.stderr.write('GUARDS.md commit-msg hook requires a commit message file path\n');
      process.exit(2);
    }
    const absMsg = hPath.isAbsolute(msgFile) ? msgFile : hPath.resolve(process.cwd(), msgFile);
    const rawMsg = hFs.readFileSync(absMsg, 'utf8');
    const activeLines = [];
    for (const line of rawMsg.split(/\r?\n/)) {
      if (line.startsWith('# ------------------------ >8 ------------------------')) break;
      if (line.startsWith('#')) continue;
      activeLines.push(line);
    }
    const cleanedMsg = stripAnsiSgr(activeLines.join('\n'));
    const scanOpts = policyToScanOptions(rootPolicy, { onlySecrets: true });
    const hits = scanDeterministic(cleanedMsg, scanOpts);
    if (hits.length > 0) {
      const cats = Array.from(new Set(hits.map((h) => h.category)));
      const decision = rootPolicy.mode === 'dry-run' ? 'flag' : 'block';
      recordHookReceipt(repoRootReal, 'commit_msg', decision, 'GUARDS_COMMIT_MSG_BLOCKED', cats);
      if (rootPolicy.mode === 'dry-run') {
        process.stderr.write(`[dry-run] GUARDS.md commit-msg flagged ${cats.join(', ')}\n`);
        process.exit(0);
      }
      process.stderr.write(`GUARDS.md commit-msg blocked prohibited pattern (${cats.join(', ')})\n`);
      process.exit(1);
    }
    process.exit(0);
  }

  // Mode 3: Aider lint-cmd (--agent aider-lint <files...>)
  if (agent === 'aider-lint') {
    const scanOpts = policyToScanOptions(rootPolicy, { onlySecrets: true });
    for (const fileArg of extraFiles) {
      checkResolvedPath(repoRootRaw, repoRootReal, process.cwd(), fileArg, 'aider-lint', false);
      const abs = hPath.resolve(process.cwd(), fileArg);
      if (hFs.existsSync(abs) && hFs.statSync(abs).isFile()) {
        const content = hFs.readFileSync(abs, 'utf8');
        const hits = scanDeterministic(content, scanOpts);
        if (hits.length > 0 && rootPolicy.mode === 'enforce') {
          const cats = Array.from(new Set(hits.map((h) => h.category))).join(', ');
          process.stderr.write(`GUARDS.md blocked secret in ${fileArg} (${cats})\n`);
          process.exit(1);
        }
      }
    }
    process.exit(0);
  }

  // Mode 4: Git staged pre-commit (--agent git-pre-commit)
  if (agent === 'git-pre-commit') {
    let gitTop = repoRootReal;
    try {
      gitTop = hExecFileSync('git', ['rev-parse', '--show-toplevel'], {
        cwd: repoRootReal,
        encoding: 'utf8',
      }).trim() || repoRootReal;
    } catch (err) {
      process.stderr.write(`GUARDS.md pre-commit: failed to resolve git toplevel (${err && err.message ? err.message : String(err)})\n`);
      process.exit(2);
    }
    let statusRaw = '';
    try {
      statusRaw = hExecFileSync('git', ['diff', '--cached', '--name-status', '-z'], {
        cwd: gitTop,
        encoding: 'utf8',
      });
    } catch (err) {
      process.stderr.write(`GUARDS.md pre-commit: git diff --cached failed (${err && err.message ? err.message : String(err)}); failing closed\n`);
      process.exit(2);
    }
    const parts = statusRaw.split('\0').filter(Boolean);
    const stagedPaths = [];
    for (let i = 0; i < parts.length; i += 1) {
      const st = parts[i];
      if (st.startsWith('R') || st.startsWith('C')) {
        if (parts[i + 2]) stagedPaths.push(parts[i + 2]);
        i += 2;
      } else if (st !== 'D') {
        if (parts[i + 1]) stagedPaths.push(parts[i + 1]);
        i += 1;
      } else {
        i += 1;
      }
    }
    for (const sp of stagedPaths) {
      const filePol = collectPolicyForTarget(gitTop, sp);
      if (matchDenyPath(sp, filePol.piiRedaction.denyPaths)) {
        if (filePol.mode === 'dry-run') {
          process.stderr.write(`[dry-run] GUARDS.md pre-commit flagged staged path "${sp}"\n`);
        } else {
          process.stderr.write(`GUARDS.md pre-commit blocked staged path "${sp}" (matched deny_paths)\n`);
          process.exit(1);
        }
      }
    }
    if (stagedPaths.length > 0) {
      const lsRaw = hExecFileSync('git', ['ls-files', '--stage', '-z', '--', ...stagedPaths], {
        cwd: gitTop,
        encoding: 'utf8',
      });
      for (const entry of lsRaw.split('\0').filter(Boolean)) {
        const tabIdx = entry.indexOf('\t');
        if (tabIdx === -1) continue;
        const meta = entry.slice(0, tabIdx).trim().split(/\s+/);
        const relFile = entry.slice(tabIdx + 1);
        if (meta[0] === '120000' && meta[1]) {
          const filePol = collectPolicyForTarget(gitTop, relFile);
          const target = hExecFileSync('git', ['cat-file', '-p', meta[1]], {
            cwd: gitTop,
            encoding: 'utf8',
          }).trim();
          const resolvedRel = hPath.posix.normalize(hPath.posix.join(hPath.posix.dirname(relFile), target));
          const targetInside = resolvedRel !== '..' && !resolvedRel.startsWith('../');
          const targetPol = targetInside ? collectPolicyForTarget(gitTop, resolvedRel) : filePol;
          const matchedOwn = matchDenyPath(target, filePol.piiRedaction.denyPaths)
            || matchDenyPath(resolvedRel, filePol.piiRedaction.denyPaths);
          const matchedTarget = targetInside && matchDenyPath(resolvedRel, targetPol.piiRedaction.denyPaths);
          if (matchedOwn || matchedTarget) {
            const mustEnforce = (matchedOwn && filePol.mode === 'enforce') || (matchedTarget && targetPol.mode === 'enforce');
            if (!mustEnforce) {
              process.stderr.write(`[dry-run] GUARDS.md pre-commit flagged staged symlink "${relFile}"\n`);
            } else {
              process.stderr.write(`GUARDS.md pre-commit blocked staged symlink "${relFile}" targeting deny_paths\n`);
              process.exit(1);
            }
          }
        }
      }
      for (const sp of stagedPaths) {
        const filePol = collectPolicyForTarget(gitTop, sp);
        const isGuardsPolicyFile = sp === 'GUARDS.md' || sp.endsWith('/GUARDS.md');
        const fileDiff = hExecFileSync('git', ['-c', 'core.quotepath=false', 'diff', '--cached', '--no-prefix', '-U0', '--no-color', '--', sp], {
          cwd: gitTop,
          encoding: 'utf8',
          maxBuffer: 32 * 1024 * 1024,
        });
        let inHunk = false;
        const addedLines = [];
        for (const line of fileDiff.split('\n')) {
          if (line.startsWith('@@ ')) {
            inHunk = true;
          } else if (line.startsWith('diff --git ')) {
            inHunk = false;
          } else if (inHunk && line.startsWith('+')) {
            addedLines.push(line.slice(1));
          }
        }
        if (addedLines.length === 0) continue;
        const fileScanOpts = policyToScanOptions(filePol, {
          onlySecrets: true,
          ...(isGuardsPolicyFile ? { denylist: [] } : {}),
        });
        const hits = scanDeterministic(addedLines.join('\n'), fileScanOpts);
        if (hits.length > 0) {
          const cats = Array.from(new Set(hits.map((h) => h.category))).join(', ');
          if (filePol.mode === 'dry-run') {
            process.stderr.write(`[dry-run] GUARDS.md pre-commit flagged staged secret in ${sp} (${cats})\n`);
          } else {
            process.stderr.write(`GUARDS.md pre-commit blocked staged secret in ${sp} (${cats})\n`);
            process.exit(1);
          }
        }
      }
    }
    process.exit(0);
  }

  // Standard JSON stdin hook modes (pre / post across all coding agents)
  const raw = hFs.readFileSync(0, 'utf8').trim();
  if (!raw) emitProtocolAllow();

  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    emitProtocolDeny('GUARDS.md hook: malformed JSON payload (failing closed)', true);
  }

  let toolName = '';
  let toolInput = {};
  let toolOutput = null;
  let baseCwd = process.cwd();

  try {
    if (agent === 'cursor') {
      const ev = String(payload.hook_event_name || '');
      if (ev === 'beforeReadFile') {
        toolName = 'Read';
        toolInput = { file_path: payload.file_path ?? payload.path };
      } else if (ev === 'beforeFileEdit' || ev === 'afterFileEdit') {
        toolName = 'Edit';
        toolInput = { file_path: payload.file_path ?? payload.path };
      } else if (ev === 'beforeShellExecution') {
        toolName = 'Bash';
        toolInput = { command: payload.command };
      } else {
        toolName = String(payload.tool_name || payload.toolName || ev || '');
        const ti = payload.tool_input ?? payload.toolInput ?? {};
        toolInput = typeof ti === 'string' ? JSON.parse(ti) : ti;
      }
      baseCwd = payload.cwd || (Array.isArray(payload.workspace_roots) && payload.workspace_roots[0]) || process.cwd();
    } else if (agent === 'windsurf') {
      const act = String(payload.agent_action_name || '');
      const ti = payload.tool_info || {};
      if (act === 'pre_read_code') {
        toolName = 'Read';
        toolInput = { file_path: ti.file_path };
      } else if (act === 'pre_write_code') {
        toolName = 'Write';
        toolInput = { file_path: ti.file_path, edits: ti.edits };
      } else if (act === 'pre_run_command') {
        toolName = 'Bash';
        toolInput = { command: ti.command_line ?? ti.command };
      } else if (act === 'pre_mcp_tool_use') {
        toolName = String(ti.mcp_tool_name || 'mcp_tool');
        toolInput = typeof ti.mcp_tool_arguments === 'string'
          ? JSON.parse(ti.mcp_tool_arguments)
          : (ti.mcp_tool_arguments || {});
      } else {
        toolName = String(payload.tool_name || payload.toolName || act || '');
        toolInput = payload.tool_input ?? ti;
      }
      baseCwd = ti.cwd || payload.cwd || process.cwd();
    } else if (agent === 'cline') {
      const pre = payload.preToolUse || payload.postToolUse || null;
      toolName = String(pre?.toolName || payload.tool_name || payload.toolName || '');
      const params = pre?.parameters ?? payload.parameters ?? payload.tool_input ?? payload.toolInput ?? {};
      toolInput = typeof params === 'string' ? JSON.parse(params) : params;
      baseCwd = payload.cwd || (Array.isArray(payload.workspaceRoots) && payload.workspaceRoots[0]) || process.cwd();
    } else if (agent === 'copilot') {
      toolName = String(payload.toolName || payload.tool_name || '');
      const rawArgs = payload.toolArgs !== undefined ? payload.toolArgs : (payload.tool_input ?? payload.toolInput ?? {});
      toolInput = typeof rawArgs === 'string' ? JSON.parse(rawArgs) : rawArgs;
      baseCwd = payload.cwd || process.cwd();
    } else {
      toolName = String(payload.tool_name || payload.toolName || '');
      const ti = payload.tool_input ?? payload.toolInput ?? {};
      toolInput = typeof ti === 'string' && agent === 'gemini' ? JSON.parse(ti) : ti;
      toolOutput = payload.tool_response ?? payload.tool_output ?? payload.output ?? null;
      baseCwd = typeof payload.cwd === 'string' && payload.cwd ? payload.cwd : process.cwd();
    }
  } catch {
    emitProtocolDeny('GUARDS.md hook: malformed nested tool arguments JSON (failing closed)', true);
  }

  if (event === 'post') {
    if (rootPolicy.boundaries.toolOutput === 'block' && rootPolicy.mode === 'enforce' && toolOutput !== null) {
      const serializedOut = stripAnsiSgr(typeof toolOutput === 'string' ? toolOutput : JSON.stringify(toolOutput));
      const hits = scanDeterministic(serializedOut, policyToScanOptions(rootPolicy));
      if (hits.length > 0) {
        const cats = Array.from(new Set(hits.map((h) => h.category))).join(', ');
        emitProtocolDeny(`GUARDS.md boundaries.tool_output blocked ${toolName} response (${cats})`);
      }
    }
    emitProtocolAllow();
  }

  if (FILE_TOOL_RE.test(toolName)) {
    const candidates = extractCandidatePaths(toolName, toolInput);
    if (candidates.length === 0) {
      emitProtocolDeny(`GUARDS.md hook: unrecognized path arguments for file tool ${toolName} (failing closed)`, true);
    }
    const isMutating = WRITE_TOOL_RE.test(toolName);
    for (const rawPath of candidates) {
      checkResolvedPath(repoRootRaw, repoRootReal, baseCwd, rawPath, toolName, isMutating);
    }
  } else if (SHELL_TOOL_RE.test(toolName)) {
    const cmdStr = typeof toolInput === 'string'
      ? toolInput
      : String(toolInput?.command ?? toolInput?.command_line ?? toolInput?.cmd ?? toolInput?.script ?? '');
    checkShellCommand(repoRootRaw, repoRootReal, baseCwd, rootPolicy, toolName, cmdStr);
  } else {
    const maybePaths = extractCandidatePaths(toolName, toolInput);
    const isMutatingOther = Boolean(toolName) && !/^(?:read|get|view|list|search|stat|head|tail)(?:_|-|$)/i.test(toolName);
    for (const rawPath of maybePaths) {
      checkResolvedPath(repoRootRaw, repoRootReal, baseCwd, rawPath, toolName, isMutatingOther);
    }
  }

  const tcAction = rootPolicy.boundaries.toolCall;
  if ((tcAction === 'block_secrets' || tcAction === 'block') && rootPolicy.piiRedaction.enabled) {
    const allowedKeys = rootPolicy.piiRedaction.vaultEnabled
      && Array.isArray(rootPolicy.piiRedaction.vaultAllowTools?.[toolName])
      ? new Set(rootPolicy.piiRedaction.vaultAllowTools[toolName])
      : null;
    const allStrings = [];
    const secretOnlyStrings = [];
    collectScannableStrings(toolInput, allowedKeys, '', allStrings, secretOnlyStrings);
    const hits = [];
    if (allStrings.length > 0) {
      const scanOpts = policyToScanOptions(rootPolicy, {
        onlySecrets: tcAction === 'block_secrets',
      });
      hits.push(...scanDeterministic(stripAnsiSgr(allStrings.join('\n')), scanOpts));
    }
    if (secretOnlyStrings.length > 0) {
      const secretOpts = policyToScanOptions(rootPolicy, { onlySecrets: true });
      hits.push(...scanDeterministic(stripAnsiSgr(secretOnlyStrings.join('\n')), secretOpts));
    }
    if (hits.length > 0) {
      const cats = Array.from(new Set(hits.map((h) => h.category))).join(', ');
      if (rootPolicy.mode === 'dry-run') {
        process.stderr.write(`[dry-run] GUARDS.md boundaries.tool_call flagged ${toolName} (${cats})\n`);
      } else {
        emitProtocolDeny(`GUARDS.md boundaries.tool_call (${tcAction}) blocked ${toolName} (${cats})`);
      }
    }
  }

  emitProtocolAllow();
}

function buildDenyPathsHookScript() {
  const coreSource = fs.readFileSync(path.join(__dirname, 'guards-core.mjs'), 'utf8');
  const strippedCore = coreSource.replace(/^export\s+/gm, '');
  const header = [
    '#!/usr/bin/env node',
    '/**',
    ' * Universal fail-closed coding-agent and git hook generated by guards-md.',
    ' * Supports --agent <claude|codex|opencode|cursor|windsurf|cline|gemini|copilot|git-pre-commit|git-commit-msg|aider-lint>',
    ' * and --event <pre|post|stream-redact> (default: --agent claude --event pre).',
    ' */',
    "import fs from 'node:fs';",
    "import path from 'node:path';",
    "import { execFileSync } from 'node:child_process';",
    "import { StringDecoder } from 'node:string_decoder';",
    "import { fileURLToPath } from 'node:url';",
    '',
  ].join('\n');

  const footer = [
    '',
    runHookRuntime.toString(),
    '',
    'try {',
    '  runHookRuntime({ fs, path, fileURLToPath, execFileSync, StringDecoder, importMetaUrl: import.meta.url });',
    '} catch (err) {',
    '  process.stderr.write(`GUARDS.md hook error (failing closed): ${err && err.message ? err.message : String(err)}\\n`);',
    '  process.exit(2);',
    '}',
    '',
  ].join('\n');

  return `${header}\n${strippedCore}\n${footer}`;
}

// ---------------------------------------------------------------------------
// 12-Agent Native Permissions & Managed Fence Helpers
// ---------------------------------------------------------------------------

function buildClaudePermissionDenyRules(denyPaths) {
  const out = new Set();
  for (const pat of denyPaths) {
    const clean = pat.replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
    const variants = new Set([clean]);
    if (clean.startsWith('**/')) {
      variants.add(`./${clean.slice(3)}`);
      variants.add(clean);
    } else if (!clean.startsWith('./') && !clean.startsWith('/')) {
      variants.add(`./${clean}`);
    }
    for (const v of variants) {
      out.add(`Read(${v})`);
      out.add(`Edit(${v})`);
      out.add(`Write(${v})`);
    }
  }
  for (const sp of [
    './GUARDS.md',
    '**/GUARDS.md',
    './guards.lock',
    '**/guards.lock',
    './.guards/**',
    './.claude/settings.json',
    './.claude/settings.local.json',
    './.claude/hooks/**',
    './.claude/commands/**',
    './.claude/agents/**',
    './.codex/**',
    './.opencode/**',
  ]) {
    out.add(`Edit(${sp})`);
    out.add(`Write(${sp})`);
  }
  return Array.from(out);
}

function toOpenCodeWildcard(pat) {
  const clean = pat.replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
  if (clean.startsWith('**/')) return `*${clean.slice(2)}`;
  return clean.replace(/\*\*/g, '*');
}

function buildOpenCodePermissions(denyPaths) {
  const rules = [];
  const seen = new Set();
  const pushRule = (action, resource) => {
    const key = `${action}:${resource}`;
    if (seen.has(key)) return;
    seen.add(key);
    rules.push({ action, resource, effect: 'deny' });
  };
  for (const pat of denyPaths) {
    const wc = toOpenCodeWildcard(pat);
    pushRule('read', wc);
    pushRule('edit', wc);
    if (pat.startsWith('**/')) {
      const bare = pat.slice(3);
      pushRule('read', bare);
      pushRule('edit', bare);
    }
  }
  for (const sp of [
    'GUARDS.md',
    '*/GUARDS.md',
    'guards.lock',
    '*/guards.lock',
    '.guards/*',
    '.claude/settings.json',
    '.claude/settings.local.json',
    '.claude/hooks/*',
    '.codex/*',
    '.opencode/*',
  ]) {
    pushRule('edit', sp);
  }
  return rules;
}

function computeManagedIgnoreContent(existingText, denyPaths) {
  const startTag = '# guards-md:start';
  const endTag = '# guards-md:end';
  const bodyItems = Array.from(new Set([...denyPaths.map((p) => p.replace(/^(?:\*\*\/)/, '')), ...denyPaths]));
  const block = `${[startTag, ...bodyItems, endTag].join('\n')}\n`;
  if (!existingText) return block;
  const sIdx = existingText.indexOf(startTag);
  const eIdx = existingText.indexOf(endTag);
  if (sIdx !== -1 && eIdx !== -1 && eIdx > sIdx) {
    return `${existingText.slice(0, sIdx)}${block}${existingText.slice(eIdx + endTag.length).replace(/^\r?\n/, '')}`;
  }
  const sep = existingText.endsWith('\n') || existingText.length === 0 ? '' : '\n';
  return `${existingText}${sep}${block}`;
}

function upsertManagedIgnoreBlock(filePath, denyPaths, dryRun = false) {
  const existing = fs.existsSync(filePath) ? fs.readFileSync(filePath, 'utf8') : '';
  const updated = computeManagedIgnoreContent(existing, denyPaths);
  const changed = updated !== existing;
  if (changed && !dryRun) {
    fs.writeFileSync(filePath, updated, 'utf8');
  }
  return changed;
}

function removeManagedIgnoreBlock(filePath, dryRun = false) {
  if (!fs.existsSync(filePath)) return false;
  const existing = fs.readFileSync(filePath, 'utf8');
  const startTag = '# guards-md:start';
  const endTag = '# guards-md:end';
  const sIdx = existing.indexOf(startTag);
  const eIdx = existing.indexOf(endTag);
  if (sIdx === -1 || eIdx === -1 || eIdx < sIdx) return false;
  const after = existing.slice(eIdx + endTag.length).replace(/^\r?\n/, '');
  const updated = `${existing.slice(0, sIdx)}${after}`;
  if (!dryRun) {
    if (!updated.trim()) fs.unlinkSync(filePath);
    else fs.writeFileSync(filePath, updated, 'utf8');
  }
  return true;
}

function computeHtmlFencedContent(existingText, block, defaultHeader = '') {
  if (!existingText) {
    return defaultHeader ? `${defaultHeader}\n\n${block}` : block;
  }
  const sIdx = existingText.indexOf(FENCE_START);
  const eIdx = existingText.indexOf(FENCE_END);
  if (sIdx !== -1 && eIdx !== -1 && eIdx > sIdx) {
    return `${existingText.slice(0, sIdx)}${block}${existingText.slice(eIdx + FENCE_END.length).replace(/^\r?\n/, '')}`;
  }
  if (existingText.includes('GUARDS.md')) {
    return existingText;
  }
  const sep = existingText.endsWith('\n') ? '\n' : '\n\n';
  return `${existingText}${sep}${block}`;
}

function scanAgentsFenceMarkers(lines) {
  const starts = [];
  const ends = [];
  const h2Lines = [];
  let inCodeFence = false;
  let fenceChar = '';
  let fenceLen = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    let leadingSpaces = 0;
    while (leadingSpaces < line.length && line[leadingSpaces] === ' ') {
      leadingSpaces += 1;
    }
    if (leadingSpaces <= 3) {
      const rest = line.slice(leadingSpaces);
      const fm = /^(`{3,}|~{3,})(.*)$/.exec(rest);
      if (fm) {
        const ch = fm[1][0];
        const len = fm[1].length;
        const after = fm[2];
        if (!inCodeFence) {
          if (!(ch === '`' && after.includes('`'))) {
            inCodeFence = true;
            fenceChar = ch;
            fenceLen = len;
            continue;
          }
        } else if (ch === fenceChar && len >= fenceLen && after.trim() === '') {
          inCodeFence = false;
          fenceChar = '';
          fenceLen = 0;
          continue;
        }
      }
    }
    if (!inCodeFence) {
      const trimmed = line.trim();
      if (trimmed === FENCE_START) starts.push(i);
      else if (trimmed === FENCE_END) ends.push(i);
      else if (line.startsWith('## ')) h2Lines.push(i);
    }
  }

  return { starts, ends, h2Lines };
}

function isStructuralMarkdownLine(line) {
  const t = line.trimStart();
  return (
    t.startsWith('#')
    || t.startsWith('- ')
    || t.startsWith('* ')
    || t.startsWith('+ ')
    || t.startsWith('>')
    || t.startsWith('|')
    || t.startsWith('```')
    || t.startsWith('~~~')
    || t.startsWith('<!--')
    || /^[0-9]+\. /.test(t)
  );
}

export function insertOrUpdateEarlyFence(existingText, block = AGENTS_MD_LINK_BLOCK) {
  const src = String(existingText ?? '');
  const hasBom = src.startsWith('\uFEFF');
  const rawBody = hasBom ? src.slice(1) : src;
  const eol = rawBody.includes('\r\n') ? '\r\n' : '\n';
  const normalized = rawBody.replace(/\r\n/g, '\n');
  const blockLines = block.replace(/\r\n/g, '\n').replace(/\n+$/, '').split('\n');
  const formatWithBomAndEol = (lf) => {
    const withEol = eol === '\r\n' ? lf.replace(/\n/g, '\r\n') : lf;
    return hasBom ? `\uFEFF${withEol}` : withEol;
  };

  let lines = normalized.split('\n');
  if (lines.length > 0 && lines[lines.length - 1] === '') {
    lines.pop();
  }

  const { starts, ends, h2Lines } = scanAgentsFenceMarkers(lines);
  if (
    starts.length > 1
    || ends.length > 1
    || starts.length !== ends.length
    || (starts.length === 1 && ends[0] < starts[0])
  ) {
    throw new Error('Refusing to edit AGENTS.md: malformed or duplicate guards-md fence markers');
  }

  if (starts.length === 1) {
    const s = starts[0];
    const e = ends[0];
    const existingFencedText = lines.slice(s, e + 1).join('\n');
    const afterH2 = h2Lines.some((hIdx) => hIdx < s);
    const isLegacyBottomFence = afterH2
      && existingFencedText.includes('Deterministic runtime and file-access policy is declared in [GUARDS.md](./GUARDS.md)');
    if (!isLegacyBottomFence) {
      const replaced = [...lines.slice(0, s), ...blockLines, ...lines.slice(e + 1)];
      return formatWithBomAndEol(`${replaced.join('\n')}\n`);
    }
    const beforeRemoved = lines.slice(0, s);
    const afterRemoved = lines.slice(e + 1);
    while (beforeRemoved.length > 0 && beforeRemoved[beforeRemoved.length - 1].trim() === '') {
      beforeRemoved.pop();
    }
    while (afterRemoved.length > 0 && afterRemoved[0].trim() === '') {
      afterRemoved.shift();
    }
    lines = beforeRemoved.length > 0 && afterRemoved.length > 0
      ? [...beforeRemoved, '', ...afterRemoved]
      : [...beforeRemoved, ...afterRemoved];
  }

  if (lines.every((l) => l.trim() === '')) {
    return formatWithBomAndEol(`${blockLines.join('\n')}\n`);
  }

  let idx = 0;
  if (lines.length > 0 && lines[0].trim() === '---') {
    for (let i = 1; i < lines.length; i += 1) {
      if (lines[i].trim() === '---') {
        idx = i + 1;
        break;
      }
    }
  }
  while (idx < lines.length && lines[idx].trim() === '') {
    idx += 1;
  }
  if (idx < lines.length && lines[idx].startsWith('# ')) {
    idx += 1;
    while (idx < lines.length && lines[idx].trim() === '') {
      idx += 1;
    }
    let paraEnd = idx;
    let plainOk = true;
    while (paraEnd < lines.length && lines[paraEnd].trim() !== '') {
      if (isStructuralMarkdownLine(lines[paraEnd])) {
        plainOk = false;
      }
      paraEnd += 1;
    }
    const paraLen = paraEnd - idx;
    if (plainOk && paraLen >= 1 && paraLen <= 12) {
      idx = paraEnd;
    }
  }

  const before = lines.slice(0, idx);
  const after = lines.slice(idx);
  while (before.length > 0 && before[before.length - 1].trim() === '') {
    before.pop();
  }
  while (after.length > 0 && after[0].trim() === '') {
    after.shift();
  }

  const outLines = [];
  if (before.length > 0) {
    outLines.push(...before, '');
  }
  outLines.push(...blockLines);
  if (after.length > 0) {
    outLines.push('', ...after);
  }
  return formatWithBomAndEol(`${outLines.join('\n').replace(/\n+$/, '')}\n`);
}

function inspectAgentsMdTargetOrExit(dir, agentsPath) {
  let lstat = null;
  try {
    lstat = fs.lstatSync(agentsPath);
  } catch {
    return null;
  }
  if (lstat.isSymbolicLink()) {
    let dirReal;
    let targetReal;
    try {
      dirReal = fs.realpathSync(dir);
      targetReal = fs.realpathSync(agentsPath);
    } catch {
      console.error(`Refusing to edit AGENTS.md: broken or unresolvable symlink at ${agentsPath}`);
      process.exit(1);
    }
    const rel = path.relative(dirReal, targetReal);
    if (rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
      console.error(`Refusing to edit AGENTS.md: symlink at ${agentsPath} resolves outside ${dirReal}`);
      process.exit(1);
    }
    const relParts = rel.split(path.sep);
    if (relParts.includes('.git') || path.basename(targetReal).toLowerCase() === 'guards.md') {
      console.error(`Refusing to edit AGENTS.md: symlink at ${agentsPath} points to protected target ${rel}`);
      process.exit(1);
    }
    let targetStat = null;
    try {
      targetStat = fs.statSync(targetReal);
    } catch {
      console.error(`Refusing to edit AGENTS.md: unreadable symlink target at ${agentsPath}`);
      process.exit(1);
    }
    if (!targetStat.isFile()) {
      console.error(`Refusing to edit AGENTS.md: symlink target at ${agentsPath} is not a regular file`);
      process.exit(1);
    }
    return lstat;
  }
  if (!lstat.isFile()) {
    console.error(`Refusing to edit AGENTS.md: ${agentsPath} is not a regular file`);
    process.exit(1);
  }
  return lstat;
}

function removeHtmlFence(filePath, dryRun = false) {
  if (!fs.existsSync(filePath)) return false;
  const existing = fs.readFileSync(filePath, 'utf8');
  const hasBom = existing.startsWith('\uFEFF');
  const rawBody = hasBom ? existing.slice(1) : existing;
  const eol = rawBody.includes('\r\n') ? '\r\n' : '\n';
  const lines = rawBody.replace(/\r\n/g, '\n').split('\n');
  if (lines.length > 0 && lines[lines.length - 1] === '') lines.pop();
  const { starts, ends } = scanAgentsFenceMarkers(lines);
  if (starts.length !== 1 || ends.length !== 1 || ends[0] < starts[0]) return false;
  const before = lines.slice(0, starts[0]);
  const after = lines.slice(ends[0] + 1);
  while (before.length > 0 && before[before.length - 1].trim() === '') before.pop();
  while (after.length > 0 && after[0].trim() === '') after.shift();
  const outLines = before.length > 0 && after.length > 0
    ? [...before, '', ...after]
    : [...before, ...after];
  const lf = outLines.length > 0 ? `${outLines.join('\n')}\n` : '';
  const finalContent = lf ? `${hasBom ? '\uFEFF' : ''}${eol === '\r\n' ? lf.replace(/\n/g, '\r\n') : lf}` : '';
  if (!dryRun) {
    if (!finalContent.trim() || finalContent.replace(/^\uFEFF/, '').trim() === '# AGENTS.md') {
      fs.unlinkSync(filePath);
    } else {
      fs.writeFileSync(filePath, finalContent, 'utf8');
    }
  }
  return true;
}

function detectExistingOptionalAgents(dir) {
  const detected = [];
  const checks = [
    ['cursor', ['.cursor', '.cursorignore', '.cursorrules']],
    ['windsurf', ['.windsurf', '.codeiumignore', '.windsurfrules']],
    ['cline', ['.clinerules', '.clineignore']],
    ['roo', ['.roo', '.rooignore', '.roorules']],
    ['gemini', ['.gemini', '.geminiignore', 'GEMINI.md']],
    ['copilot', ['.github/hooks', '.github/copilot-instructions.md']],
    ['aider', ['.aider.conf.yml', '.aiderignore']],
    ['goose', ['.goosehints', '.gooseignore']],
    ['continue', ['.continue', '.continueignore']],
  ];
  for (const [name, markers] of checks) {
    if (markers.some((m) => fs.existsSync(path.join(dir, m)))) {
      detected.push(name);
    }
  }
  return detected;
}

function detectAllExistingAgents(dir) {
  const coreChecks = [
    ['claude', ['.claude', 'CLAUDE.md']],
    ['codex', ['.codex']],
    ['opencode', ['.opencode', 'opencode.json']],
  ];
  const out = [];
  for (const [name, markers] of coreChecks) {
    if (markers.some((m) => fs.existsSync(path.join(dir, m)))) out.push(name);
  }
  out.push(...detectExistingOptionalAgents(dir));
  return out;
}

function resolveGitHooksDir(dir) {
  try {
    const out = execFileSync('git', ['rev-parse', '--git-path', 'hooks'], {
      cwd: dir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    if (out) return path.isAbsolute(out) ? out : path.resolve(dir, out);
  } catch {
    // fall back to .git/hooks if present
  }
  const dotGit = path.join(dir, '.git');
  if (fs.existsSync(dotGit)) return path.join(dotGit, 'hooks');
  return null;
}

const KNOWN_INSTALL_FLAGS = new Set([
  '--dir',
  '--tool',
  '--agent',
  '--agents',
  '--all-agents',
  '--git',
  '--dry-run',
  '--force',
  ...ALL_CODING_AGENTS.map((a) => `--${a}`),
]);

function parseRequestedAgents(args, dir) {
  let explicit = false;
  let installGit = false;
  let autoOnly = false;
  const requested = new Set();

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a.startsWith('-')) {
      if (!KNOWN_INSTALL_FLAGS.has(a)) {
        console.error(`Unknown option "${a}" for install-hooks (run "guards-md --help" for valid flags)`);
        process.exit(1);
      }
    }
    if (a === '--dir') {
      if (!args[i + 1]) {
        console.error('Missing value for --dir');
        process.exit(1);
      }
      i += 1;
    } else if (a === '--dry-run' || a === '--force') {
      // handled by caller
    } else if (a === '--all-agents') {
      explicit = true;
      for (const ag of ALL_CODING_AGENTS) requested.add(ag);
    } else if (a === '--agent' || a === '--agents') {
      if (!args[i + 1]) {
        console.error(`Missing value for ${a}`);
        process.exit(1);
      }
      explicit = true;
      const val = args[i + 1].toLowerCase();
      i += 1;
      for (const part of val.split(',').map((s) => s.trim()).filter(Boolean)) {
        if (part === 'all') {
          for (const ag of ALL_CODING_AGENTS) requested.add(ag);
        } else if (part === 'auto') {
          autoOnly = true;
          for (const ag of detectAllExistingAgents(dir)) requested.add(ag);
        } else if (part === 'git') {
          installGit = true;
        } else if (ALL_CODING_AGENTS.includes(part)) {
          requested.add(part);
        } else {
          console.error(`Unsupported --agent "${part}" (expected ${ALL_CODING_AGENTS.join(', ')}, git, auto, or all)`);
          process.exit(1);
        }
      }
    } else if (a === '--tool') {
      if (!args[i + 1]) {
        console.error('Missing value for --tool');
        process.exit(1);
      }
      explicit = true;
      const tool = args[i + 1].toLowerCase();
      i += 1;
      if (tool === 'all') {
        for (const ag of DEFAULT_CORE_AGENTS) requested.add(ag);
      } else if (DEFAULT_CORE_AGENTS.includes(tool) || ALL_CODING_AGENTS.includes(tool)) {
        requested.add(tool);
      } else {
        console.error(`Unsupported --tool "${tool}" (expected claude, codex, opencode, or all)`);
        process.exit(1);
      }
    } else if (a === '--git') {
      explicit = true;
      installGit = true;
    } else if (a.startsWith('--') && ALL_CODING_AGENTS.includes(a.slice(2))) {
      explicit = true;
      requested.add(a.slice(2));
    }
  }

  if (!explicit) {
    for (const ag of DEFAULT_CORE_AGENTS) requested.add(ag);
    for (const ag of detectExistingOptionalAgents(dir)) requested.add(ag);
  }

  return { agents: Array.from(requested), installGit, explicit, autoOnly };
}

// ---------------------------------------------------------------------------
// CLI Commands: discover, init, install-hooks, sync, uninstall
// ---------------------------------------------------------------------------

function cmdDiscover(args) {
  let dir = process.cwd();
  let jsonOut = false;
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--json') jsonOut = true;
    else if (a === '--dir' && args[i + 1]) { dir = path.resolve(args[i + 1]); i += 1; }
    else if (a.startsWith('-')) {
      console.error(`Unknown option "${a}" for discover`);
      process.exit(1);
    } else {
      dir = path.resolve(a);
    }
  }
  const signals = discoverRepoSignals(dir);
  if (jsonOut) {
    console.log(JSON.stringify(signals, null, 2));
    return;
  }
  console.log(`GUARDS.md Repo Discovery: ${signals.rootDir}`);
  console.log(`  GUARDS.md present: ${signals.guardsExists ? 'yes' : 'no'} (hooks installed: ${signals.hookInstalled ? 'yes' : 'no'})`);
  console.log(`  Detected coding agents: ${signals.detectedAgents.length > 0 ? signals.detectedAgents.join(', ') : 'none'}`);
  console.log(`  Instruction files found: ${signals.instructionFiles.length > 0 ? signals.instructionFiles.join(', ') : 'none'}`);
  if (signals.suggestedDenyPaths.length > 0) {
    console.log(`  Suggested additional deny_paths (${signals.suggestedDenyPaths.length}):`);
    for (const item of signals.suggestedDenyPaths) {
      console.log(`    - ${item.pattern} (from ${item.source})`);
    }
  } else {
    console.log('  Suggested additional deny_paths: none beyond canonical defaults');
  }
  if (signals.mcpConfigs.length > 0) {
    for (const m of signals.mcpConfigs) {
      console.log(`  MCP config ${m.file}: ${m.unwrappedServers.length} unwrapped stdio server(s)`);
    }
  }
  if (signals.llmsTxt.exists || signals.llmsTxt.generated) {
    console.log(`  llms.txt: exists=${signals.llmsTxt.exists}, generated=${signals.llmsTxt.generated}`);
  }
}

const KNOWN_INIT_FLAGS = new Set([
  '--dir',
  '--link-agents-md',
  '--no-link-agents-md',
  '--link-llms-txt',
  '--policy-url',
  '--from-repo',
  '--hooks',
  '--all',
  '--all-agents',
  '--git',
  '--agent',
  '--agents',
  '--tool',
  '--force',
  '--dry-run',
  '--json',
  ...ALL_CODING_AGENTS.map((a) => `--${a}`),
]);

function cmdInit(args) {
  let dir = process.cwd();
  let sawDirFlag = false;
  let sawPositionalDir = false;
  let linkAgentsMd = false;
  let explicitLinkAgents = false;
  let noLinkAgents = false;
  let linkLlmsTxt = false;
  let policyUrl = '/GUARDS.md';
  let fromRepo = false;
  let installHooks = false;
  let force = false;
  let dryRun = false;
  let jsonOut = false;
  const hookForwardArgs = [];

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a.startsWith('-') && !KNOWN_INIT_FLAGS.has(a)) {
      console.error(`Unknown option "${a}" for init (run "guards-md --help" for valid flags)`);
      process.exit(1);
    }
    if (a === '--dir') {
      if (!args[i + 1]) {
        console.error('Missing value for --dir');
        process.exit(1);
      }
      if (sawPositionalDir) {
        console.error('Cannot specify both a positional target directory and --dir for init');
        process.exit(1);
      }
      if (sawDirFlag) {
        console.error('Cannot specify --dir more than once for init');
        process.exit(1);
      }
      sawDirFlag = true;
      dir = path.resolve(args[i + 1]);
      i += 1;
    } else if (a === '--policy-url') {
      if (!args[i + 1]) {
        console.error('Missing value for --policy-url');
        process.exit(1);
      }
      policyUrl = args[i + 1];
      i += 1;
    } else if (a === '--link-agents-md') {
      explicitLinkAgents = true;
      linkAgentsMd = true;
    } else if (a === '--no-link-agents-md') {
      noLinkAgents = true;
    } else if (a === '--link-llms-txt') {
      linkLlmsTxt = true;
    } else if (a === '--from-repo') {
      fromRepo = true;
    } else if (a === '--hooks' || a === '--all') {
      linkAgentsMd = true;
      installHooks = true;
    } else if (a === '--all-agents' || a === '--git' || (a.startsWith('--') && ALL_CODING_AGENTS.includes(a.slice(2)))) {
      linkAgentsMd = true;
      installHooks = true;
      hookForwardArgs.push(a);
    } else if (a === '--agent' || a === '--agents' || a === '--tool') {
      if (!args[i + 1]) {
        console.error(`Missing value for ${a}`);
        process.exit(1);
      }
      linkAgentsMd = true;
      installHooks = true;
      hookForwardArgs.push(a, args[i + 1]);
      i += 1;
    } else if (a === '--force') {
      force = true;
    } else if (a === '--dry-run') {
      dryRun = true;
    } else if (a === '--json') {
      jsonOut = true;
    } else if (!a.startsWith('-')) {
      if (sawDirFlag) {
        console.error(`Cannot specify both --dir and positional target directory "${a}" for init`);
        process.exit(1);
      }
      if (sawPositionalDir) {
        console.error(`Unexpected extra positional argument "${a}" for init`);
        process.exit(1);
      }
      dir = path.resolve(a);
      sawPositionalDir = true;
    }
  }

  if (explicitLinkAgents && noLinkAgents) {
    console.error('Cannot pass both --link-agents-md and --no-link-agents-md to init');
    process.exit(1);
  }

  const agentsPath = path.join(dir, 'AGENTS.md');
  let agentsLstat = null;
  let existingAgentsText = '';
  let nextAgentsText = null;
  let shouldTouchAgents = false;

  if (!noLinkAgents) {
    agentsLstat = inspectAgentsMdTargetOrExit(dir, agentsPath);
    if (agentsLstat !== null) {
      shouldTouchAgents = true;
      existingAgentsText = fs.readFileSync(agentsPath, 'utf8');
      try {
        nextAgentsText = insertOrUpdateEarlyFence(existingAgentsText, AGENTS_MD_LINK_BLOCK);
      } catch (err) {
        console.error(err instanceof Error ? err.message : String(err));
        process.exit(1);
      }
    } else if (linkAgentsMd) {
      shouldTouchAgents = true;
      existingAgentsText = '';
      nextAgentsText = `# AGENTS.md\n\n${AGENTS_MD_LINK_BLOCK}`;
    }
  }

  const signals = discoverRepoSignals(dir);

  if (linkLlmsTxt && signals.llmsTxt.generated && !force) {
    const msg = `Refusing to edit build-generated llms.txt (${signals.llmsTxt.generatedReasons.join('; ')}). Add the Policy entry in your llms.txt generator route/config, or pass --force to override:\n\n${buildLlmsTxtLinkBlock(policyUrl)}`;
    console.error(msg);
    process.exit(1);
  }

  const discoveredPatterns = fromRepo ? signals.suggestedDenyPaths.map((x) => x.pattern) : [];
  const renderedGuards = renderCanonicalGuardsMd(discoveredPatterns);
  const guardsPath = path.join(dir, 'GUARDS.md');
  const plannedWrites = [];

  if (!dryRun) fs.mkdirSync(dir, { recursive: true });

  const guardsExisted = fs.existsSync(guardsPath);
  if (!guardsExisted || force) {
    plannedWrites.push(guardsPath);
    if (!dryRun) {
      fs.writeFileSync(guardsPath, renderedGuards, 'utf8');
    }
  }

  if (shouldTouchAgents && nextAgentsText !== null && (agentsLstat === null || nextAgentsText !== existingAgentsText)) {
    plannedWrites.push(agentsPath);
    if (!dryRun) fs.writeFileSync(agentsPath, nextAgentsText, 'utf8');
  }

  if (linkLlmsTxt) {
    const llmsPath = path.join(dir, 'llms.txt');
    const existing = fs.existsSync(llmsPath) ? fs.readFileSync(llmsPath, 'utf8') : '';
    const block = buildLlmsTxtLinkBlock(policyUrl);
    const nextLlms = computeHtmlFencedContent(existing, block, '# Project Documentation');
    if (nextLlms !== existing) {
      plannedWrites.push(llmsPath);
      if (!dryRun) fs.writeFileSync(llmsPath, nextLlms, 'utf8');
    }
  }

  let installedHookFiles = [];
  if (installHooks) {
    installedHookFiles = applyHooksInstallation([...hookForwardArgs, ...(force ? ['--force'] : []), ...(dryRun ? ['--dry-run'] : []), '--dir', dir], { silent: jsonOut });
    plannedWrites.push(...installedHookFiles);
  }

  if (jsonOut) {
    console.log(JSON.stringify({
      ok: true,
      dryRun,
      rootDir: dir,
      guardsPath,
      fromRepo,
      enforcedHooksInstalled: installHooks || signals.hookInstalled,
      plannedWrites,
      discoveredSignals: {
        detectedAgents: signals.detectedAgents,
        suggestedDenyPaths: signals.suggestedDenyPaths,
        mcpConfigs: signals.mcpConfigs,
        llmsTxt: signals.llmsTxt,
      },
    }, null, 2));
    return;
  }

  if (dryRun) {
    console.log(`[dry-run] Planned writes (${plannedWrites.length}):`);
    for (const p of plannedWrites) console.log(`  - ${p}`);
    return;
  }

  if (guardsExisted && !force) {
    console.log(`GUARDS.md already exists at ${guardsPath} (pass --force to overwrite)`);
  } else {
    console.log(`Wrote ${guardsPath}`);
  }
  if (shouldTouchAgents) {
    console.log(`Linked GUARDS.md in ${agentsPath}`);
  }
  if (linkLlmsTxt) {
    console.log(`Linked GUARDS.md in ${path.join(dir, 'llms.txt')}`);
  }

  if (!installHooks) {
    if (!fromRepo && signals.suggestedDenyPaths.length > 0) {
      console.log(`Discovered ${signals.suggestedDenyPaths.length} candidate deny_paths in repo files (re-run with --from-repo --force to merge):`);
      for (const s of signals.suggestedDenyPaths.slice(0, 8)) {
        console.log(`  - ${s.pattern} (from ${s.source})`);
      }
    }
    console.log('Enforcement status: GUARDS.md policy written (not yet wired to coding-agent hooks).');
    console.log('Next steps:');
    console.log('  1. Wire coding-agent hooks: npx guards-md install-hooks');
    console.log('  2. Verify setup and run self-tests: npx guards-md doctor');
  }
}

function writeIfChanged(filePath, content, mode, dryRun) {
  let existing = null;
  if (fs.existsSync(filePath)) {
    existing = fs.readFileSync(filePath, 'utf8');
  }
  if (existing === content) return false;
  if (!dryRun) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    if (mode !== undefined) {
      fs.writeFileSync(filePath, content, { encoding: 'utf8', mode });
    } else {
      fs.writeFileSync(filePath, content, 'utf8');
    }
  }
  return true;
}

function insertHookBeforeTrailingExit(existingScript, hookLine, markerSubstring) {
  if (!existingScript) {
    return `#!/usr/bin/env sh\nset -e\n${hookLine}\n`;
  }
  if (existingScript.includes(markerSubstring)) {
    return existingScript.replace(
      new RegExp(`^.*${markerSubstring.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}.*$`, 'm'),
      hookLine,
    );
  }
  const lines = existingScript.replace(/\r\n/g, '\n').split('\n');
  let insertIdx = lines.length;
  while (insertIdx > 0 && !lines[insertIdx - 1].trim()) insertIdx -= 1;
  if (insertIdx > 0 && /^exit\s+0\s*(?:#.*)?$/.test(lines[insertIdx - 1].trim())) {
    insertIdx -= 1;
  }
  lines.splice(insertIdx, 0, hookLine);
  const joined = lines.join('\n');
  return joined.endsWith('\n') ? joined : `${joined}\n`;
}

function applyHooksInstallation(args, opts = {}) {
  let dir = process.cwd();
  const dryRun = args.includes('--dry-run') || Boolean(opts.dryRun);
  const force = args.includes('--force') || Boolean(opts.force);
  const silent = Boolean(opts.silent);

  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--dir' && args[i + 1]) {
      dir = path.resolve(args[i + 1]);
      i += 1;
    }
  }

  const { agents, installGit } = opts.explicitAgents
    ? { agents: opts.explicitAgents, installGit: Boolean(opts.installGit) }
    : parseRequestedAgents(args, dir);

  const denyPaths = opts.denyPaths || readEffectiveRootDenyPaths(dir);
  const agentSet = new Set(agents);
  const hookScriptPath = path.join(dir, '.guards', 'deny-paths-hook.mjs');
  const shouldWriteHook = agents.length > 0 || installGit || fs.existsSync(hookScriptPath);

  // Preflight validation BEFORE mutating any file on disk
  if (agentSet.has('cline')) {
    const preToolUseScript = path.join(dir, '.clinerules', 'hooks', 'PreToolUse');
    if (fs.existsSync(preToolUseScript)) {
      const curText = fs.readFileSync(preToolUseScript, 'utf8');
      if (!curText.includes('guards-md') && !curText.includes('deny-paths-hook.mjs') && !force) {
        console.error(`Refusing to overwrite non-managed Cline hook at ${preToolUseScript} without --force`);
        process.exit(1);
      }
    }
  }

  const preflightJsonTargets = [];
  if (agentSet.has('claude')) preflightJsonTargets.push(path.join(dir, '.claude', 'settings.json'));
  if (agentSet.has('codex')) preflightJsonTargets.push(path.join(dir, '.codex', 'hooks.json'));
  if (agentSet.has('opencode')) preflightJsonTargets.push(path.join(dir, '.opencode', 'opencode.json'));
  if (agentSet.has('cursor')) preflightJsonTargets.push(path.join(dir, '.cursor', 'hooks.json'));
  if (agentSet.has('windsurf')) preflightJsonTargets.push(path.join(dir, '.windsurf', 'hooks.json'));
  if (agentSet.has('gemini')) preflightJsonTargets.push(path.join(dir, '.gemini', 'settings.json'));

  const preflightParsedJson = new Map();
  for (const jsonPath of preflightJsonTargets) {
    if (fs.existsSync(jsonPath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(jsonPath, 'utf8'));
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          console.error(`Invalid JSON config root (expected object) at ${jsonPath}`);
          process.exit(1);
        }
        preflightParsedJson.set(jsonPath, parsed);
      } catch (err) {
        console.error(`Malformed existing JSON config at ${jsonPath}: ${err instanceof Error ? err.message : String(err)}`);
        process.exit(1);
      }
    }
  }

  const hookScriptSource = shouldWriteHook ? buildDenyPathsHookScript() : null;

  const prevManaged = readManagedManifest(dir);
  const nextManaged = {
    claudePermissionsDeny: [...prevManaged.claudePermissionsDeny],
    openCodePermissions: [...prevManaged.openCodePermissions],
    createdFiles: [...prevManaged.createdFiles],
  };
  let manifestDirty = false;
  const persistManifestNow = () => {
    if (!dryRun && manifestDirty) {
      writeManagedManifest(dir, nextManaged, false);
    }
  };
  const writeManagedFile = (absPath, content, mode, trackCreated = true) => {
    const existedBefore = fs.existsSync(absPath);
    const changed = writeIfChanged(absPath, content, mode, dryRun);
    if (trackCreated && !existedBefore && (dryRun || fs.existsSync(absPath))) {
      const rel = path.relative(dir, absPath).replace(/\\/g, '/');
      if (!nextManaged.createdFiles.includes(rel)) {
        nextManaged.createdFiles.push(rel);
        manifestDirty = true;
      }
    }
    if (changed && !dryRun && manifestDirty) {
      persistManifestNow();
    }
    return changed;
  };

  const touched = [];
  const installed = [];

  try {
    if (shouldWriteHook && hookScriptSource !== null) {
      const guardsDir = path.join(dir, '.guards');
      ensureGuardsDirGitignore(guardsDir, dryRun);
      if (writeIfChanged(hookScriptPath, hookScriptSource, 0o755, dryRun)) {
        touched.push(hookScriptPath);
      }
      installed.push(hookScriptPath);
    }

    if (agentSet.has('claude')) {
      const settingsPath = path.join(dir, '.claude', 'settings.json');
      const settings = preflightParsedJson.get(settingsPath) || {};
      if (!settings.permissions || typeof settings.permissions !== 'object') settings.permissions = {};
      const existingDeny = Array.isArray(settings.permissions.deny) ? settings.permissions.deny : [];
      const prevSet = new Set(prevManaged.claudePermissionsDeny);
      const userOnlyDeny = existingDeny.filter((r) => !prevSet.has(r));
      const preExistingUserSet = new Set(userOnlyDeny);
      const desiredClaudeDeny = buildClaudePermissionDenyRules(denyPaths);
      settings.permissions.deny = unionStrings(userOnlyDeny, desiredClaudeDeny);
      nextManaged.claudePermissionsDeny = desiredClaudeDeny.filter(
        (r) => prevSet.has(r) || !preExistingUserSet.has(r),
      );
      manifestDirty = true;

      if (!settings.hooks || typeof settings.hooks !== 'object') settings.hooks = {};
      if (!Array.isArray(settings.hooks.PreToolUse)) settings.hooks.PreToolUse = [];
      const cmd = 'node "${CLAUDE_PROJECT_DIR:-.}/.guards/deny-paths-hook.mjs" --agent claude --event pre';
      settings.hooks.PreToolUse = settings.hooks.PreToolUse.filter(
        (entry) =>
          !(
            Array.isArray(entry.hooks)
            && entry.hooks.some((h) => typeof h.command === 'string' && h.command.includes('.guards/deny-paths-hook.mjs'))
          ),
      );
      settings.hooks.PreToolUse.push({
        matcher: '^(Read|Edit|MultiEdit|Write|NotebookEdit|Bash)$',
        hooks: [{ type: 'command', command: cmd }],
      });
      if (writeManagedFile(settingsPath, `${JSON.stringify(settings, null, 2)}\n`, undefined)) {
        touched.push(settingsPath);
      }
      installed.push(settingsPath);
    }

    if (agentSet.has('codex')) {
      const codexHooksPath = path.join(dir, '.codex', 'hooks.json');
      const parsed = preflightParsedJson.get(codexHooksPath) || {};
      let existingPre = [];
      let existingOtherHooks = {};
      if (parsed && typeof parsed.hooks === 'object' && parsed.hooks !== null) {
        existingOtherHooks = { ...parsed.hooks };
        if (Array.isArray(parsed.hooks.PreToolUse)) existingPre = parsed.hooks.PreToolUse;
      }
      const cmd = 'node "$(git rev-parse --show-toplevel 2>/dev/null || pwd)/.guards/deny-paths-hook.mjs" --agent codex --event pre';
      const filteredPre = existingPre.filter(
        (entry) =>
          !(
            Array.isArray(entry?.hooks)
            && entry.hooks.some((h) => typeof h?.command === 'string' && h.command.includes('.guards/deny-paths-hook.mjs'))
          ),
      );
      filteredPre.push({
        matcher: '^(apply_patch|read_file|write_file|edit_file|view_file|Bash|shell|exec_command)$',
        hooks: [{ type: 'command', command: cmd }],
      });
      const codexConfig = {
        ...parsed,
        hooks: {
          ...existingOtherHooks,
          PreToolUse: filteredPre,
        },
      };
      if (writeManagedFile(codexHooksPath, `${JSON.stringify(codexConfig, null, 2)}\n`, undefined)) {
        touched.push(codexHooksPath);
      }
      installed.push(codexHooksPath);
    }

    if (agentSet.has('opencode')) {
      const openCodeRoot = path.join(dir, '.opencode');
      const openCodePluginsDir = path.join(openCodeRoot, 'plugins');
      const staleMjsPath = path.join(openCodePluginsDir, 'guards-md-deny-paths.mjs');
      if (!dryRun && fs.existsSync(staleMjsPath)) fs.unlinkSync(staleMjsPath);

      const openCodePkgPath = path.join(openCodeRoot, 'package.json');
      if (!fs.existsSync(openCodePkgPath)) {
        if (writeManagedFile(openCodePkgPath, `${JSON.stringify({ private: true, type: 'module' }, null, 2)}\n`, undefined)) {
          touched.push(openCodePkgPath);
        }
      }

      const pluginPath = path.join(openCodePluginsDir, 'guards-md-deny-paths.js');
      const pluginSource = `import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const PLUGIN_DIR = path.dirname(fileURLToPath(import.meta.url));
const HOOK_PATH = path.resolve(PLUGIN_DIR, '../../.guards/deny-paths-hook.mjs');

export default function guardsMdDenyPathsPlugin() {
  return {
    'tool.execute.before': async (input, output) => {
      const payload = JSON.stringify({ tool_name: input.tool, tool_input: output.args || {} });
      try {
        execFileSync(process.execPath, [HOOK_PATH, '--agent', 'opencode', '--event', 'pre'], {
          input: payload,
          stdio: ['pipe', 'ignore', 'pipe'],
        });
      } catch (err) {
        const msg = err?.stderr ? String(err.stderr).trim() : 'Blocked by GUARDS.md deny_paths';
        throw new Error(msg);
      }
    },
  };
}
`;
      if (writeManagedFile(pluginPath, pluginSource, undefined)) touched.push(pluginPath);
      installed.push(pluginPath);

      const openCodeConfigPath = path.join(openCodeRoot, 'opencode.json');
      const ocConfig = preflightParsedJson.get(openCodeConfigPath) || { $schema: 'https://opencode.ai/config.json' };
      const ocKey = (r) => `${r.action}:${r.resource}:${r.effect}`;
      const prevOcKeys = new Set(prevManaged.openCodePermissions);
      const userOcPerms = (Array.isArray(ocConfig.permissions) ? ocConfig.permissions : []).filter(
        (r) => !prevOcKeys.has(ocKey(r)),
      );
      const preExistingUserOcKeys = new Set(userOcPerms.map(ocKey));
      const desiredPerms = buildOpenCodePermissions(denyPaths);
      const permKeys = new Set(preExistingUserOcKeys);
      for (const rule of desiredPerms) {
        const key = ocKey(rule);
        if (!permKeys.has(key)) {
          userOcPerms.push(rule);
          permKeys.add(key);
        }
      }
      nextManaged.openCodePermissions = desiredPerms
        .map(ocKey)
        .filter((k) => prevOcKeys.has(k) || !preExistingUserOcKeys.has(k));
      manifestDirty = true;
      ocConfig.permissions = userOcPerms;
      if (writeManagedFile(openCodeConfigPath, `${JSON.stringify(ocConfig, null, 2)}\n`, undefined)) {
        touched.push(openCodeConfigPath);
      }
      installed.push(openCodeConfigPath);
    }

    if (agentSet.has('cursor')) {
      const cursorHooksPath = path.join(dir, '.cursor', 'hooks.json');
      const cursorCfg = preflightParsedJson.get(cursorHooksPath) || { version: 1, hooks: {} };
      if (!cursorCfg.hooks || typeof cursorCfg.hooks !== 'object') cursorCfg.hooks = {};
      const cmd = 'node .guards/deny-paths-hook.mjs --agent cursor --event pre';
      for (const ev of ['beforeReadFile', 'beforeFileEdit', 'beforeShellExecution', 'beforeMCPExecution']) {
        const cur = Array.isArray(cursorCfg.hooks[ev]) ? cursorCfg.hooks[ev] : [];
        const filtered = cur.filter((h) => !(typeof h?.command === 'string' && h.command.includes('.guards/deny-paths-hook.mjs')));
        filtered.push({ command: cmd });
        cursorCfg.hooks[ev] = filtered;
      }
      if (writeManagedFile(cursorHooksPath, `${JSON.stringify(cursorCfg, null, 2)}\n`, undefined)) touched.push(cursorHooksPath);
      const cursorIgnore = path.join(dir, '.cursorignore');
      if (upsertManagedIgnoreBlock(cursorIgnore, denyPaths, dryRun)) touched.push(cursorIgnore);
      installed.push(cursorHooksPath, cursorIgnore);
    }

    if (agentSet.has('windsurf')) {
      const wsHooksPath = path.join(dir, '.windsurf', 'hooks.json');
      const wsCfg = preflightParsedJson.get(wsHooksPath) || { hooks: {} };
      if (!wsCfg.hooks || typeof wsCfg.hooks !== 'object') wsCfg.hooks = {};
      const cmd = 'node .guards/deny-paths-hook.mjs --agent windsurf --event pre';
      for (const ev of ['pre_read_code', 'pre_write_code', 'pre_run_command', 'pre_mcp_tool_use']) {
        const cur = Array.isArray(wsCfg.hooks[ev]) ? wsCfg.hooks[ev] : [];
        const filtered = cur.filter((h) => !(typeof h?.command === 'string' && h.command.includes('.guards/deny-paths-hook.mjs')));
        filtered.push({ command: cmd, show_output: true });
        wsCfg.hooks[ev] = filtered;
      }
      if (writeManagedFile(wsHooksPath, `${JSON.stringify(wsCfg, null, 2)}\n`, undefined)) touched.push(wsHooksPath);
      const codeiumIgnore = path.join(dir, '.codeiumignore');
      if (upsertManagedIgnoreBlock(codeiumIgnore, denyPaths, dryRun)) touched.push(codeiumIgnore);
      installed.push(wsHooksPath, codeiumIgnore);
    }

    if (agentSet.has('cline')) {
      const preToolUseScript = path.join(dir, '.clinerules', 'hooks', 'PreToolUse');
      const scriptContent = [
        '#!/usr/bin/env sh',
        '# guards-md managed Cline PreToolUse hook',
        '# Found from where this file stands, so a second copy of the repository runs its own hook.',
        'ROOT="$(cd "$(dirname "$0")/../.." && pwd)"',
        'exec node "$ROOT/.guards/deny-paths-hook.mjs" --agent cline --event pre',
        '',
      ].join('\n');
      if (writeManagedFile(preToolUseScript, scriptContent, 0o755)) touched.push(preToolUseScript);
      const clineIgnore = path.join(dir, '.clineignore');
      if (upsertManagedIgnoreBlock(clineIgnore, denyPaths, dryRun)) touched.push(clineIgnore);
      installed.push(preToolUseScript, clineIgnore);
    }

    if (agentSet.has('roo')) {
      const rooRulePath = path.join(dir, '.roo', 'rules', 'guards-md.md');
      const rooContent = '<!-- guards-md:managed -->\n# GUARDS.md Enforcement\n\nFollow all boundaries and `deny_paths` rules declared in `GUARDS.md`. Never read or print secrets matching `deny_paths`.\n';
      if (writeManagedFile(rooRulePath, rooContent, undefined)) touched.push(rooRulePath);
      const rooIgnore = path.join(dir, '.rooignore');
      if (upsertManagedIgnoreBlock(rooIgnore, denyPaths, dryRun)) touched.push(rooIgnore);
      installed.push(rooRulePath, rooIgnore);
    }

    if (agentSet.has('gemini')) {
      const geminiSettingsPath = path.join(dir, '.gemini', 'settings.json');
      const gCfg = preflightParsedJson.get(geminiSettingsPath) || {};
      if (!gCfg.hooks || typeof gCfg.hooks !== 'object') gCfg.hooks = {};
      const preCmd = 'node .guards/deny-paths-hook.mjs --agent gemini --event pre';
      const postCmd = 'node .guards/deny-paths-hook.mjs --agent gemini --event post';
      const cleanGeminiList = (arr) =>
        (Array.isArray(arr) ? arr : []).filter(
          (entry) =>
            !(
              Array.isArray(entry?.hooks)
              && entry.hooks.some((h) => typeof h?.command === 'string' && h.command.includes('.guards/deny-paths-hook.mjs'))
            ),
        );
      gCfg.hooks.BeforeTool = [
        ...cleanGeminiList(gCfg.hooks.BeforeTool),
        { matcher: '.*', hooks: [{ name: 'guards-md-pre', type: 'command', command: preCmd }] },
      ];
      gCfg.hooks.AfterTool = [
        ...cleanGeminiList(gCfg.hooks.AfterTool),
        { matcher: '.*', hooks: [{ name: 'guards-md-post', type: 'command', command: postCmd }] },
      ];
      if (writeManagedFile(geminiSettingsPath, `${JSON.stringify(gCfg, null, 2)}\n`, undefined)) touched.push(geminiSettingsPath);
      const geminiIgnore = path.join(dir, '.geminiignore');
      if (upsertManagedIgnoreBlock(geminiIgnore, denyPaths, dryRun)) touched.push(geminiIgnore);
      installed.push(geminiSettingsPath, geminiIgnore);
    }

    if (agentSet.has('copilot')) {
      const copilotHookPath = path.join(dir, '.github', 'hooks', 'guards-md.json');
      const cmd = 'node .guards/deny-paths-hook.mjs --agent copilot --event pre';
      const copilotCfg = {
        version: 1,
        hooks: {
          preToolUse: [
            {
              type: 'command',
              bash: cmd,
              powershell: cmd,
              timeoutSec: 15,
            },
          ],
        },
      };
      if (writeManagedFile(copilotHookPath, `${JSON.stringify(copilotCfg, null, 2)}\n`, undefined)) touched.push(copilotHookPath);
      installed.push(copilotHookPath);
    }

    if (agentSet.has('aider')) {
      const aiderIgnore = path.join(dir, '.aiderignore');
      if (upsertManagedIgnoreBlock(aiderIgnore, denyPaths, dryRun)) touched.push(aiderIgnore);
      const aiderConf = path.join(dir, '.aider.conf.yml');
      const startTag = '# guards-md:start';
      const endTag = '# guards-md:end';
      const snippet = `${startTag}\nread:\n  - GUARDS.md\nlint-cmd: "node .guards/deny-paths-hook.mjs --agent aider-lint"\n${endTag}\n`;
      const existing = fs.existsSync(aiderConf) ? fs.readFileSync(aiderConf, 'utf8') : '';
      let nextAider;
      const sIdx = existing.indexOf(startTag);
      const eIdx = existing.indexOf(endTag);
      if (sIdx !== -1 && eIdx !== -1 && eIdx > sIdx) {
        nextAider = `${existing.slice(0, sIdx)}${snippet}${existing.slice(eIdx + endTag.length).replace(/^\r?\n/, '')}`;
      } else if (existing.includes('deny-paths-hook.mjs')) {
        nextAider = existing;
      } else {
        nextAider = `${existing}${existing && !existing.endsWith('\n') ? '\n' : ''}${snippet}`;
      }
      if (writeManagedFile(aiderConf, nextAider, undefined)) touched.push(aiderConf);
      installed.push(aiderIgnore, aiderConf);
    }

    if (agentSet.has('goose')) {
      const gooseIgnore = path.join(dir, '.gooseignore');
      if (upsertManagedIgnoreBlock(gooseIgnore, denyPaths, dryRun)) touched.push(gooseIgnore);
      const gooseHints = path.join(dir, '.goosehints');
      const prev = fs.existsSync(gooseHints) ? fs.readFileSync(gooseHints, 'utf8') : '';
      const nextGoose = prev.includes('GUARDS.md')
        ? prev
        : `${prev}${prev && !prev.endsWith('\n') ? '\n' : ''}<!-- guards-md:managed --> Follow deterministic policy rules in GUARDS.md.\n`;
      if (writeManagedFile(gooseHints, nextGoose, undefined)) touched.push(gooseHints);
      installed.push(gooseIgnore, gooseHints);
    }

    if (agentSet.has('continue')) {
      const continueIgnore = path.join(dir, '.continueignore');
      if (upsertManagedIgnoreBlock(continueIgnore, denyPaths, dryRun)) touched.push(continueIgnore);
      const continueRulePath = path.join(dir, '.continue', 'rules', 'guards-md.md');
      const continueContent = '---\nname: GUARDS.md Policy\nalwaysApply: true\n---\n\n<!-- guards-md:managed -->\nFollow all boundaries and `deny_paths` rules declared in `GUARDS.md`.\n';
      if (writeManagedFile(continueRulePath, continueContent, undefined)) touched.push(continueRulePath);
      installed.push(continueIgnore, continueRulePath);
    }

    if (installGit) {
      const gitHooksDir = resolveGitHooksDir(dir);
      if (gitHooksDir) {
        const escapedHookPath = hookScriptPath.replace(/"/g, '\\"');
        const preCommitPath = path.join(gitHooksDir, 'pre-commit');
        const preCommitLine = `node "${escapedHookPath}" --agent git-pre-commit # guards-md:git-pre-commit`;
        const prevPre = fs.existsSync(preCommitPath) ? fs.readFileSync(preCommitPath, 'utf8') : '';
        const nextPre = insertHookBeforeTrailingExit(prevPre, preCommitLine, 'git-pre-commit');
        if (writeIfChanged(preCommitPath, nextPre, 0o755, dryRun)) touched.push(preCommitPath);

        const commitMsgPath = path.join(gitHooksDir, 'commit-msg');
        const commitMsgLine = `node "${escapedHookPath}" --agent git-commit-msg "$1" # guards-md:git-commit-msg`;
        const prevMsg = fs.existsSync(commitMsgPath) ? fs.readFileSync(commitMsgPath, 'utf8') : '';
        const nextMsg = insertHookBeforeTrailingExit(prevMsg, commitMsgLine, 'git-commit-msg');
        if (writeIfChanged(commitMsgPath, nextMsg, 0o755, dryRun)) touched.push(commitMsgPath);

        installed.push(preCommitPath, commitMsgPath);
      }
    }
  } finally {
    if (!dryRun && (agents.length > 0 || installGit || manifestDirty)) {
      writeManagedManifest(dir, nextManaged, false);
    }
  }

  if (!silent) {
    console.log(`${dryRun ? '[dry-run] ' : ''}Installed GUARDS.md native permissions and fail-closed hooks (${agents.join(', ') || 'none'}${installGit ? ', git' : ''}):`);
    for (const p of installed) console.log(`  - ${p}`);
    console.log('Note: Native permissions and hooks enforce deny_paths and protect GUARDS.md. Run unrestricted shell tools inside an OS or container sandbox.');
  }

  return opts.returnTouchedOnly ? touched : installed;
}

function cmdInstallHooks(args) {
  applyHooksInstallation(args);
}

function detectCurrentlyInstalledManagedTargets(dir) {
  const agents = [];
  const checks = [
    ['claude', '.claude/settings.json'],
    ['codex', '.codex/hooks.json'],
    ['opencode', '.opencode/plugins/guards-md-deny-paths.js'],
    ['cursor', '.cursor/hooks.json'],
    ['windsurf', '.windsurf/hooks.json'],
    ['cline', '.clinerules/hooks/PreToolUse'],
    ['roo', '.roo/rules/guards-md.md'],
    ['gemini', '.gemini/settings.json'],
    ['copilot', '.github/hooks/guards-md.json'],
    ['aider', '.aider.conf.yml'],
    ['goose', '.gooseignore'],
    ['continue', '.continue/rules/guards-md.md'],
  ];
  for (const [name, marker] of checks) {
    const abs = path.join(dir, marker);
    if (!fs.existsSync(abs)) continue;
    const text = fs.readFileSync(abs, 'utf8');
    if (text.includes('deny-paths-hook.mjs') || text.includes('guards-md') || marker.includes('guards-md')) {
      agents.push(name);
    }
  }
  let installGit = false;
  const gitHooksDir = resolveGitHooksDir(dir);
  if (gitHooksDir) {
    for (const h of ['pre-commit', 'commit-msg']) {
      const hp = path.join(gitHooksDir, h);
      if (fs.existsSync(hp) && fs.readFileSync(hp, 'utf8').includes('deny-paths-hook.mjs')) {
        installGit = true;
      }
    }
  }
  return { agents, installGit };
}

function cmdSync(args) {
  let dir = process.cwd();
  let checkOnly = false;
  let dryRun = false;
  let jsonOut = false;

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--dir' && args[i + 1]) { dir = path.resolve(args[i + 1]); i += 1; }
    else if (a === '--check') checkOnly = true;
    else if (a === '--dry-run') dryRun = true;
    else if (a === '--json') jsonOut = true;
    else if (a.startsWith('-')) {
      console.error(`Unknown option "${a}" for sync`);
      process.exit(1);
    } else {
      dir = path.resolve(a);
    }
  }

  const guardsPath = path.join(dir, 'GUARDS.md');
  if (!fs.existsSync(guardsPath)) {
    console.error(`No GUARDS.md found at ${guardsPath}`);
    process.exit(1);
  }
  const policy = readEffectiveRootPolicyOrExit(dir);
  const { agents, installGit } = detectCurrentlyInstalledManagedTargets(dir);
  const effectiveDry = dryRun || checkOnly;

  const updatedFiles = applyHooksInstallation(['--dir', dir], {
    dryRun: effectiveDry,
    silent: true,
    explicitAgents: agents,
    installGit,
    denyPaths: policy.piiRedaction.denyPaths,
    returnTouchedOnly: true,
  });

  // Also refresh existing fenced blocks in AGENTS.md / llms.txt if present
  const agentsMdPath = path.join(dir, 'AGENTS.md');
  const syncAgentsLstat = inspectAgentsMdTargetOrExit(dir, agentsMdPath);
  if (syncAgentsLstat !== null) {
    const cur = fs.readFileSync(agentsMdPath, 'utf8');
    const normLines = cur.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n').split('\n');
    const { starts, ends } = scanAgentsFenceMarkers(normLines);
    if (starts.length > 0 || ends.length > 0) {
      let next;
      try {
        next = insertOrUpdateEarlyFence(cur, AGENTS_MD_LINK_BLOCK);
      } catch (err) {
        console.error(err instanceof Error ? err.message : String(err));
        process.exit(1);
      }
      if (next !== cur) {
        updatedFiles.push(agentsMdPath);
        if (!effectiveDry) fs.writeFileSync(agentsMdPath, next, 'utf8');
      }
    }
  }

  const llmsPath = path.join(dir, 'llms.txt');
  if (fs.existsSync(llmsPath)) {
    const cur = fs.readFileSync(llmsPath, 'utf8');
    if (cur.includes(FENCE_START) && cur.includes(FENCE_END)) {
      const urlMatch = /\[GUARDS\.md\]\(([^)]+)\)/.exec(cur);
      const url = urlMatch ? urlMatch[1] : '/GUARDS.md';
      const next = computeHtmlFencedContent(cur, buildLlmsTxtLinkBlock(url));
      if (next !== cur) {
        updatedFiles.push(llmsPath);
        if (!effectiveDry) fs.writeFileSync(llmsPath, next, 'utf8');
      }
    }
  }

  const inSync = updatedFiles.length === 0;
  if (jsonOut) {
    console.log(JSON.stringify({
      ok: checkOnly ? inSync : true,
      inSync,
      dryRun: effectiveDry,
      syncedAgents: agents,
      gitHooksSynced: installGit,
      updatedFiles,
    }, null, 2));
  } else if (checkOnly) {
    if (inSync) {
      console.log(`GUARDS.md sync check PASS: all installed hooks and fences match ${guardsPath}`);
    } else {
      console.error(`GUARDS.md sync check FAIL: ${updatedFiles.length} file(s) out of sync:`);
      for (const f of updatedFiles) console.error(`  - ${f}`);
    }
  } else {
    console.log(`${dryRun ? '[dry-run] ' : ''}Synced ${updatedFiles.length} file(s) from ${guardsPath}`);
    for (const f of updatedFiles) console.log(`  - ${f}`);
  }

  if (checkOnly && !inSync) process.exit(1);
}

function cmdUninstall(args) {
  let dir = process.cwd();
  let dryRun = false;
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--dir' && args[i + 1]) { dir = path.resolve(args[i + 1]); i += 1; }
    else if (a === '--dry-run') dryRun = true;
    else if (a.startsWith('-')) {
      console.error(`Unknown option "${a}" for uninstall`);
      process.exit(1);
    } else {
      dir = path.resolve(a);
    }
  }

  const managed = readManagedManifest(dir);
  const createdSet = new Set(managed.createdFiles);
  const removed = [];

  const removeIfManagedFile = (absPath, requireMarker = false) => {
    if (!fs.existsSync(absPath)) return;
    if (requireMarker) {
      const content = fs.readFileSync(absPath, 'utf8');
      if (!content.includes('guards-md') && !content.includes('deny-paths-hook.mjs')) return;
    }
    removed.push(absPath);
    if (!dryRun) fs.unlinkSync(absPath);
  };

  // Strip managed block from .aider.conf.yml BEFORE removing .guards/deny-paths-hook.mjs
  const aiderConf = path.join(dir, '.aider.conf.yml');
  if (fs.existsSync(aiderConf)) {
    const cur = fs.readFileSync(aiderConf, 'utf8');
    if (removeManagedIgnoreBlock(aiderConf, dryRun)) {
      removed.push(aiderConf);
    } else if (cur.includes('deny-paths-hook.mjs')) {
      const cleaned = cur
        .split(/\r?\n/)
        .filter((l) => !l.includes('deny-paths-hook.mjs') && l.trim() !== '# guards-md')
        .join('\n');
      removed.push(aiderConf);
      if (!dryRun) {
        if (!cleaned.trim() && createdSet.has('.aider.conf.yml')) fs.unlinkSync(aiderConf);
        else fs.writeFileSync(aiderConf, `${cleaned.trimEnd()}\n`, 'utf8');
      }
    }
  }

  const gooseHints = path.join(dir, '.goosehints');
  if (fs.existsSync(gooseHints)) {
    const cur = fs.readFileSync(gooseHints, 'utf8');
    if (cur.includes('guards-md:managed')) {
      const filtered = cur.split(/\r?\n/).filter((l) => !l.includes('guards-md:managed')).join('\n').trim();
      removed.push(gooseHints);
      if (!dryRun) {
        if (!filtered) fs.unlinkSync(gooseHints);
        else fs.writeFileSync(gooseHints, `${filtered}\n`, 'utf8');
      }
    }
  }

  const canDeleteCreatedConfigObject = (rel, cfg) => {
    if (cfg.hooks && typeof cfg.hooks === 'object' && !Array.isArray(cfg.hooks) && Object.keys(cfg.hooks).length === 0) {
      delete cfg.hooks;
    }
    if (Array.isArray(cfg.permissions) && cfg.permissions.length === 0) {
      delete cfg.permissions;
    } else if (cfg.permissions && typeof cfg.permissions === 'object') {
      if (Array.isArray(cfg.permissions.deny) && cfg.permissions.deny.length === 0) {
        delete cfg.permissions.deny;
      }
      if (Object.keys(cfg.permissions).length === 0) {
        delete cfg.permissions;
      }
    }
    if (!createdSet.has(rel)) return false;
    const keys = Object.keys(cfg);
    if (rel === '.cursor/hooks.json') {
      return keys.every((k) => k === 'version' && cfg.version === 1);
    }
    if (rel === '.opencode/opencode.json') {
      return keys.every((k) => k === '$schema' && cfg.$schema === 'https://opencode.ai/config.json');
    }
    return keys.length === 0;
  };

  removeIfManagedFile(path.join(dir, '.opencode', 'plugins', 'guards-md-deny-paths.js'), false);
  if (createdSet.has('.opencode/package.json')) {
    const ocPkgAbs = path.join(dir, '.opencode', 'package.json');
    if (fs.existsSync(ocPkgAbs)) {
      try {
        const ocPkg = JSON.parse(fs.readFileSync(ocPkgAbs, 'utf8'));
        const ocPluginsDir = path.join(dir, '.opencode', 'plugins');
        const otherPlugins = fs.existsSync(ocPluginsDir)
          ? fs.readdirSync(ocPluginsDir).filter((f) => f !== 'guards-md-deny-paths.js' && (f.endsWith('.js') || f.endsWith('.ts') || f.endsWith('.mjs')))
          : [];
        const onlySkeletonKeys = Object.keys(ocPkg).every(
          (k) => (k === 'private' && ocPkg.private === true) || (k === 'type' && ocPkg.type === 'module'),
        );
        if (onlySkeletonKeys && otherPlugins.length === 0) {
          removeIfManagedFile(ocPkgAbs, false);
        }
      } catch {
        // leave user-modified package.json intact
      }
    }
  }
  removeIfManagedFile(path.join(dir, '.clinerules', 'hooks', 'PreToolUse'), true);
  removeIfManagedFile(path.join(dir, '.roo', 'rules', 'guards-md.md'), true);
  removeIfManagedFile(path.join(dir, '.github', 'hooks', 'guards-md.json'), true);
  removeIfManagedFile(path.join(dir, '.continue', 'rules', 'guards-md.md'), true);

  // Clean JSON hook & managed permission entries in shared settings files
  const claudeSettings = path.join(dir, '.claude', 'settings.json');
  if (fs.existsSync(claudeSettings)) {
    try {
      const cfg = JSON.parse(fs.readFileSync(claudeSettings, 'utf8'));
      let changed = false;
      if (Array.isArray(cfg?.hooks?.PreToolUse)) {
        const prevLen = cfg.hooks.PreToolUse.length;
        cfg.hooks.PreToolUse = cfg.hooks.PreToolUse.filter(
          (e) => !(Array.isArray(e?.hooks) && e.hooks.some((h) => String(h?.command || '').includes('deny-paths-hook.mjs'))),
        );
        if (cfg.hooks.PreToolUse.length !== prevLen) changed = true;
        if (cfg.hooks.PreToolUse.length === 0) delete cfg.hooks.PreToolUse;
      }
      if (Array.isArray(cfg?.permissions?.deny) && managed.claudePermissionsDeny.length > 0) {
        const managedDenySet = new Set(managed.claudePermissionsDeny);
        const nextDeny = cfg.permissions.deny.filter((r) => !managedDenySet.has(r));
        if (nextDeny.length !== cfg.permissions.deny.length) {
          cfg.permissions.deny = nextDeny;
          changed = true;
        }
      }
      if (changed) {
        const shouldDelete = canDeleteCreatedConfigObject('.claude/settings.json', cfg);
        removed.push(claudeSettings);
        if (!dryRun) {
          if (shouldDelete) {
            fs.unlinkSync(claudeSettings);
          } else {
            fs.writeFileSync(claudeSettings, `${JSON.stringify(cfg, null, 2)}\n`, 'utf8');
          }
        }
      }
    } catch {
      // ignore malformed user JSON
    }
  }

  const ocConfigPath = path.join(dir, '.opencode', 'opencode.json');
  if (fs.existsSync(ocConfigPath)) {
    try {
      const ocCfg = JSON.parse(fs.readFileSync(ocConfigPath, 'utf8'));
      if (Array.isArray(ocCfg.permissions) && managed.openCodePermissions.length > 0) {
        const managedOcSet = new Set(managed.openCodePermissions);
        const nextPerms = ocCfg.permissions.filter((r) => !managedOcSet.has(`${r.action}:${r.resource}:${r.effect}`));
        if (nextPerms.length !== ocCfg.permissions.length) {
          ocCfg.permissions = nextPerms;
          const shouldDelete = canDeleteCreatedConfigObject('.opencode/opencode.json', ocCfg);
          removed.push(ocConfigPath);
          if (!dryRun) {
            if (shouldDelete) {
              fs.unlinkSync(ocConfigPath);
            } else {
              fs.writeFileSync(ocConfigPath, `${JSON.stringify(ocCfg, null, 2)}\n`, 'utf8');
            }
          }
        }
      }
    } catch {
      // ignore
    }
  }

  const codexHooks = path.join(dir, '.codex', 'hooks.json');
  if (fs.existsSync(codexHooks)) {
    try {
      const cfg = JSON.parse(fs.readFileSync(codexHooks, 'utf8'));
      if (Array.isArray(cfg?.hooks?.PreToolUse)) {
        const prevLen = cfg.hooks.PreToolUse.length;
        cfg.hooks.PreToolUse = cfg.hooks.PreToolUse.filter(
          (e) => !(Array.isArray(e?.hooks) && e.hooks.some((h) => String(h?.command || '').includes('deny-paths-hook.mjs'))),
        );
        if (cfg.hooks.PreToolUse.length === 0) delete cfg.hooks.PreToolUse;
        if (prevLen !== (cfg.hooks?.PreToolUse?.length || 0)) {
          const shouldDelete = canDeleteCreatedConfigObject('.codex/hooks.json', cfg);
          removed.push(codexHooks);
          if (!dryRun) {
            if (shouldDelete) {
              fs.unlinkSync(codexHooks);
            } else {
              fs.writeFileSync(codexHooks, `${JSON.stringify(cfg, null, 2)}\n`, 'utf8');
            }
          }
        }
      }
    } catch {
      // ignore
    }
  }

  for (const rel of ['.cursor/hooks.json', '.windsurf/hooks.json', '.gemini/settings.json']) {
    const abs = path.join(dir, rel);
    if (!fs.existsSync(abs)) continue;
    try {
      const raw = fs.readFileSync(abs, 'utf8');
      if (!raw.includes('deny-paths-hook.mjs')) continue;
      const cfg = JSON.parse(raw);
      if (cfg.hooks && typeof cfg.hooks === 'object') {
        for (const k of Object.keys(cfg.hooks)) {
          if (Array.isArray(cfg.hooks[k])) {
            cfg.hooks[k] = cfg.hooks[k].filter((entry) => {
              if (typeof entry?.command === 'string' && entry.command.includes('deny-paths-hook.mjs')) return false;
              if (Array.isArray(entry?.hooks) && entry.hooks.some((h) => String(h?.command || '').includes('deny-paths-hook.mjs'))) return false;
              return true;
            });
            if (cfg.hooks[k].length === 0) delete cfg.hooks[k];
          }
        }
      }
      const shouldDelete = canDeleteCreatedConfigObject(rel, cfg);
      removed.push(abs);
      if (!dryRun) {
        if (shouldDelete) {
          fs.unlinkSync(abs);
        } else {
          fs.writeFileSync(abs, `${JSON.stringify(cfg, null, 2)}\n`, 'utf8');
        }
      }
    } catch {
      // ignore
    }
  }

  for (const ig of ['.cursorignore', '.codeiumignore', '.clineignore', '.rooignore', '.geminiignore', '.aiderignore', '.gooseignore', '.continueignore']) {
    const abs = path.join(dir, ig);
    if (removeManagedIgnoreBlock(abs, dryRun)) removed.push(abs);
  }

  for (const doc of ['AGENTS.md', 'llms.txt']) {
    const abs = path.join(dir, doc);
    if (removeHtmlFence(abs, dryRun)) removed.push(abs);
  }

  const gitHooksDir = resolveGitHooksDir(dir);
  if (gitHooksDir) {
    for (const h of ['pre-commit', 'commit-msg']) {
      const hp = path.join(gitHooksDir, h);
      if (!fs.existsSync(hp)) continue;
      const lines = fs.readFileSync(hp, 'utf8').split(/\r?\n/);
      const filtered = lines.filter((l) => !l.includes('deny-paths-hook.mjs') && !l.includes('guards-md:git-'));
      if (filtered.length !== lines.length) {
        removed.push(hp);
        if (!dryRun) {
          const bodyLines = filtered.filter((l) => l.trim() && !l.startsWith('#!') && l.trim() !== 'set -e');
          if (bodyLines.length === 0) fs.unlinkSync(hp);
          else fs.writeFileSync(hp, `${filtered.join('\n')}\n`, { encoding: 'utf8', mode: 0o755 });
        }
      }
    }
  }

  // Finally remove .guards/deny-paths-hook.mjs and .guards/managed.json
  removeIfManagedFile(path.join(dir, '.guards', 'deny-paths-hook.mjs'), false);
  removeIfManagedFile(path.join(dir, '.guards', 'managed.json'), false);

  console.log(`${dryRun ? '[dry-run] ' : ''}Uninstalled GUARDS.md managed hooks and fences (${removed.length} item(s)); preserved GUARDS.md.`);
  for (const r of removed) console.log(`  - ${r}`);
}

// ---------------------------------------------------------------------------
// CLI Commands: check, doctor, gate, pipe, pre-commit, commit-msg, catalog
// ---------------------------------------------------------------------------

function loadRepoCustomDetectorsResult(dir) {
  const relFile = path.join('.guards', 'custom-detectors.json');
  const fullPath = path.join(dir, relFile);
  let st;
  try {
    st = fs.lstatSync(fullPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') return { present: false, ok: true, detectors: [] };
    return { present: true, ok: false, error: `Failed to stat ${relFile}: ${err instanceof Error ? err.message : String(err)}`, detectors: [] };
  }
  try {
    const rootReal = fs.realpathSync(dir);
    const fileReal = fs.realpathSync(fullPath);
    if (fileReal !== rootReal && !fileReal.startsWith(rootReal + path.sep)) {
      return { present: true, ok: false, error: `Refusing ${relFile}: symlink resolves outside repository root.`, detectors: [] };
    }
    const realSt = fs.statSync(fileReal);
    if (!realSt.isFile()) {
      return { present: true, ok: false, error: `Refusing ${relFile}: target is not a regular file.`, detectors: [] };
    }
    if (realSt.size > 65536) {
      return { present: true, ok: false, error: `Refusing ${relFile}: exceeds 64 KB size limit.`, detectors: [] };
    }
    const raw = fs.readFileSync(fileReal, 'utf8');
    const parsed = validateCustomDetectorsConfig(raw);
    if (!parsed.ok) {
      return { present: true, ok: false, error: `${relFile}: ${parsed.error}`, detectors: [] };
    }
    return { present: true, ok: true, detectors: parsed.detectors };
  } catch (err) {
    return { present: true, ok: false, error: `Failed to read ${relFile}: ${err instanceof Error ? err.message : String(err)}`, detectors: [] };
  }
}

function cmdCheck(args) {
  let targetDir = process.cwd();
  let jsonOut = false;
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--json') jsonOut = true;
    else if (args[i] === '--dir' && args[i + 1]) { targetDir = path.resolve(args[i + 1]); i += 1; }
    else if (!args[i].startsWith('-')) targetDir = path.resolve(args[i]);
  }

  const res = validatePolicyTree(targetDir);
  const customRes = loadRepoCustomDetectorsResult(targetDir);
  const allErrors = customRes.ok ? res.errors : [...res.errors, customRes.error];
  const allOk = res.ok && customRes.ok;
  const result = {
    ok: allOk,
    rootDir: res.rootDir,
    filesChecked: res.filesChecked,
    customDetectorsCount: customRes.detectors.length,
    errors: allErrors,
    policies: res.policies,
  };
  if (jsonOut) {
    console.log(JSON.stringify(result, null, 2));
  } else if (allOk) {
    console.log(`PASS: Verified ${res.filesChecked} GUARDS.md file(s) under ${targetDir}${customRes.present ? ` (+${customRes.detectors.length} BYOG custom detector(s))` : ''}`);
    for (const p of res.policies) {
      console.log(`  - ${p.file} (mode=${p.mode}, tool_call=${p.boundaries.toolCall}, deny_paths=${p.denyPathsCount})`);
    }
  } else {
    console.error(`FAIL: ${allErrors.length} error(s) in GUARDS.md files under ${targetDir}`);
    for (const e of allErrors) console.error(`  - ${e}`);
  }
  process.exit(allOk ? 0 : 1);
}

function synthesizePathFromGlob(globPat) {
  let s = String(globPat || '').trim().replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
  if (!s) return '.env';
  s = s.replace(/^\*\*\/+/, '');
  s = s.replace(/\/\*\*$/g, '/probe.txt');
  s = s.replace(/\*\*\//g, 'sub/');
  s = s.replace(/\*\*/g, 'probe');
  s = s.replace(/\*/g, 'probe');
  s = s.replace(/\?/g, 'x');
  return s || '.env';
}

function cmdDoctor(args) {
  let dir = process.cwd();
  let jsonOut = false;
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--json') jsonOut = true;
    else if (a === '--dir' && args[i + 1]) { dir = path.resolve(args[i + 1]); i += 1; }
    else if (a.startsWith('-')) {
      console.error(`Unknown option "${a}" for doctor`);
      process.exit(1);
    } else {
      dir = path.resolve(a);
    }
  }

  const tree = validatePolicyTree(dir);
  const hookPath = path.join(dir, '.guards', 'deny-paths-hook.mjs');
  const hookInstalled = fs.existsSync(hookPath);

  const agentChecks = [
    ['claude', ['.claude/settings.json']],
    ['codex', ['.codex/hooks.json']],
    ['opencode', ['.opencode/opencode.json', '.opencode/plugins/guards-md-deny-paths.js']],
    ['cursor', ['.cursor/hooks.json', '.cursorignore']],
    ['windsurf', ['.windsurf/hooks.json', '.codeiumignore']],
    ['cline', ['.clinerules/hooks/PreToolUse', '.clineignore']],
    ['roo', ['.roo/rules/guards-md.md', '.rooignore']],
    ['gemini', ['.gemini/settings.json', '.geminiignore']],
    ['copilot', ['.github/hooks/guards-md.json']],
    ['aider', ['.aider.conf.yml', '.aiderignore']],
    ['goose', ['.goosehints', '.gooseignore']],
    ['continue', ['.continue/rules/guards-md.md', '.continueignore']],
  ];

  const agents = agentChecks.map(([name, relFiles]) => {
    const present = relFiles.filter((f) => fs.existsSync(path.join(dir, f)));
    return {
      agent: name,
      configured: present.length === relFiles.length,
      files: present,
    };
  });

  const gitHooksDir = resolveGitHooksDir(dir);
  const gitHookFiles = [];
  if (gitHooksDir) {
    for (const h of ['pre-commit', 'commit-msg']) {
      const hp = path.join(gitHooksDir, h);
      if (fs.existsSync(hp) && fs.readFileSync(hp, 'utf8').includes('deny-paths-hook.mjs')) {
        gitHookFiles.push(path.relative(dir, hp).replace(/\\/g, '/'));
      }
    }
  }
  agents.push({
    agent: 'git-hooks',
    configured: gitHookFiles.length > 0,
    files: gitHookFiles,
  });

  const selfTest = {
    ran: false,
    denyEnvExitCode: null,
    allowSrcExitCode: null,
    passed: false,
  };

  if (hookInstalled && tree.ok) {
    selfTest.ran = true;
    const rootDenyList = tree.rootPolicy?.piiRedaction?.denyPaths || [];
    const hasDenyRule = rootDenyList.length > 0 && tree.rootPolicy?.boundaries?.toolCall !== 'off';
    const probeDenyPath = hasDenyRule
      ? (matchDenyPath('.env', rootDenyList) ? '.env' : synthesizePathFromGlob(rootDenyList[0]))
      : 'GUARDS.md';
    const probeToolName = hasDenyRule ? 'Read' : 'Edit';

    const denyRun = spawnSync(process.execPath, [hookPath], {
      cwd: dir,
      input: JSON.stringify({ tool_name: probeToolName, tool_input: { file_path: probeDenyPath } }),
      encoding: 'utf8',
    });
    const allowCandidate = matchDenyPath('src/index.ts', rootDenyList) ? '__guards_doctor_probe_ok__.txt' : 'src/index.ts';
    const allowRun = spawnSync(process.execPath, [hookPath], {
      cwd: dir,
      input: JSON.stringify({ tool_name: 'Read', tool_input: { file_path: allowCandidate } }),
      encoding: 'utf8',
    });
    selfTest.denyEnvExitCode = denyRun.status;
    selfTest.allowSrcExitCode = allowRun.status;
    const isSoftMode = tree.rootPolicy?.mode === 'dry-run' || (hasDenyRule && tree.rootPolicy?.boundaries?.toolCall === 'flag');
    const expectedDeny = isSoftMode ? 0 : 2;
    selfTest.passed = denyRun.status === expectedDeny && allowRun.status === 0;
  }

  const ok = tree.ok && (!hookInstalled || selfTest.passed);
  const report = {
    ok,
    rootDir: dir,
    policyValid: tree.ok,
    filesChecked: tree.filesChecked,
    errors: tree.errors,
    hookInstalled,
    selfTest,
    agents,
  };

  if (jsonOut) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`GUARDS.md Doctor (${ok ? 'PASS' : 'FAIL'}): ${dir}`);
    console.log(`  Policy files checked: ${tree.filesChecked} (valid=${tree.ok})`);
    for (const e of tree.errors) console.log(`    error: ${e}`);
    console.log(`  Universal hook script: ${hookInstalled ? 'installed' : 'not installed'}`);
    if (selfTest.ran) {
      console.log(`  Hook self-test: ${selfTest.passed ? 'PASS' : 'FAIL'} (.env exit=${selfTest.denyEnvExitCode}, src/index.ts exit=${selfTest.allowSrcExitCode})`);
    }
    const wired = agents.filter((a) => a.configured).map((a) => a.agent);
    console.log(`  Wired targets (${wired.length}): ${wired.length > 0 ? wired.join(', ') : 'none'}`);
  }
  process.exit(ok ? 0 : 1);
}

function evaluateSingleGatePayload(pipeline, payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('Gate payload must be a JSON object');
  }
  const boundary = String(payload.boundary || (payload.tool ? 'tool_call' : 'input'));
  if (boundary === 'input') {
    const res = pipeline.guardInput(String(payload.text ?? ''));
    return {
      ok: res.ok,
      decision: res.decision,
      boundary: 'input',
      reasonCode: res.reasonCode,
      categories: res.categories,
      text: res.text,
    };
  }
  if (boundary === 'stream_output') {
    const rawText = String(payload.text ?? '');
    const action = pipeline.policy.boundaries.streamOutput;
    const dryRun = pipeline.policy.mode === 'dry-run';
    const scanOpts = policyToScanOptions(pipeline.policy);
    if (action === 'off' || !scanOpts.enabled) {
      return { ok: true, decision: 'allow', boundary: 'stream_output', reasonCode: null, categories: [], text: rawText };
    }
    const hits = scanDeterministic(rawText, scanOpts);
    if (hits.length === 0) {
      return { ok: true, decision: 'allow', boundary: 'stream_output', reasonCode: null, categories: [], text: rawText };
    }
    const cats = Array.from(new Set(hits.map((h) => h.category)));
    if (action === 'flag' || dryRun) {
      return { ok: true, decision: 'flag', boundary: 'stream_output', reasonCode: 'GUARDS_STREAM_OUTPUT_FLAGGED', categories: cats, text: rawText };
    }
    if (action === 'block') {
      return { ok: false, decision: 'block', boundary: 'stream_output', reasonCode: 'GUARDS_STREAM_OUTPUT_BLOCKED', categories: cats, text: '' };
    }
    return { ok: true, decision: 'redact', boundary: 'stream_output', reasonCode: 'GUARDS_STREAM_OUTPUT_REDACTED', categories: cats, text: redactOnePass(rawText, scanOpts) };
  }
  if (boundary === 'tool_call') {
    const toolName = String(payload.tool || payload.toolName || '');
    const toolArgs = payload.args !== undefined
      ? payload.args
      : (payload.text !== undefined ? { text: payload.text } : {});
    const res = pipeline.guardToolCall({
      toolName,
      args: toolArgs,
      path: payload.path,
    });
    return {
      ok: res.ok,
      decision: res.decision,
      boundary: 'tool_call',
      reasonCode: res.reasonCode,
      categories: res.categories,
      text: typeof payload.text === 'string'
        ? (res.decision === 'redact' && typeof res.args?.text === 'string' ? res.args.text : payload.text)
        : JSON.stringify(res.args ?? toolArgs),
      ...(payload.args !== undefined ? { args: res.args } : {}),
    };
  }
  if (boundary === 'tool_output') {
    const res = pipeline.guardToolOutput({
      toolName: String(payload.tool || payload.toolName || ''),
      output: payload.output !== undefined ? payload.output : (payload.text ?? ''),
    });
    return {
      ok: res.ok,
      decision: res.decision,
      boundary: 'tool_output',
      reasonCode: res.reasonCode,
      categories: res.categories,
      text: res.text,
    };
  }
  if (boundary === 'memory_write') {
    const rawText = String(payload.text ?? '');
    const scanOpts = policyToScanOptions(pipeline.policy);
    const hits = scanDeterministic(rawText, scanOpts);
    const action = pipeline.policy.boundaries.memoryWrite;
    const dryRun = pipeline.policy.mode === 'dry-run';
    if (action === 'block' && !dryRun) {
      return { ok: false, decision: 'block', boundary: 'memory_write', reasonCode: 'GUARDS_MEMORY_WRITE_BLOCKED', categories: hits.map((h) => h.category), text: '' };
    }
    if (hits.length === 0 || action === 'off') {
      return { ok: true, decision: 'allow', boundary: 'memory_write', reasonCode: null, categories: [], text: rawText };
    }
    const cats = Array.from(new Set(hits.map((h) => h.category)));
    if (action === 'flag' || dryRun) {
      return { ok: true, decision: 'flag', boundary: 'memory_write', reasonCode: 'GUARDS_MEMORY_FLAGGED', categories: cats, text: rawText };
    }
    return { ok: true, decision: 'redact', boundary: 'memory_write', reasonCode: 'GUARDS_MEMORY_REDACTED', categories: cats, text: redactOnePass(rawText, scanOpts) };
  }
  throw new Error(`Unsupported boundary "${boundary}"`);
}

function cmdGate(args) {
  let dir = process.cwd();
  let jsonl = false;
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--jsonl') jsonl = true;
    else if (a === '--json') jsonl = false;
    else if (a === '--dir' && args[i + 1]) { dir = path.resolve(args[i + 1]); i += 1; }
    else {
      console.error(`Unknown option "${a}" for gate`);
      process.exit(1);
    }
  }
  const policy = readEffectiveRootPolicyOrExit(dir);
  const pipeline = createGuardPipeline({ policy, repoRoot: dir });
  const raw = fs.readFileSync(0, 'utf8').trim();
  if (!raw) {
    console.error('guards-md gate: empty stdin JSON payload');
    process.exit(2);
  }

  try {
    if (jsonl) {
      let anyBlocked = false;
      for (const line of raw.split('\n')) {
        const t = line.trim();
        if (!t) continue;
        const res = evaluateSingleGatePayload(pipeline, JSON.parse(t));
        if (res.decision === 'block') anyBlocked = true;
        process.stdout.write(`${JSON.stringify(res)}\n`);
      }
      process.exit(anyBlocked ? 1 : 0);
    } else {
      const res = evaluateSingleGatePayload(pipeline, JSON.parse(raw));
      process.stdout.write(`${JSON.stringify(res)}\n`);
      process.exit(res.decision === 'block' ? 1 : 0);
    }
  } catch (err) {
    console.error(`guards-md gate error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }
}

function cmdPipe(args) {
  let dir = process.cwd();
  let onlySecrets = false;
  let blockMode = false;
  let keepAnsi = false;

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--dir' && args[i + 1]) { dir = path.resolve(args[i + 1]); i += 1; }
    else if (a === '--only-secrets') onlySecrets = true;
    else if (a === '--block') blockMode = true;
    else if (a === '--keep-ansi') keepAnsi = true;
    else if (a === '--idle-flush-ms' && args[i + 1]) {
      // Accepted for CLI compatibility; finalizing proc.flush() runs strictly on stdin 'end'
      // so split secrets paused mid-token never leak across idle intervals.
      i += 1;
    } else {
      console.error(`Unknown option "${a}" for pipe`);
      process.exit(1);
    }
  }

  const policy = readEffectiveRootPolicyOrExit(dir);
  const customRes = loadRepoCustomDetectorsResult(dir);
  if (!customRes.ok) {
    console.error(customRes.error);
    process.exit(1);
  }
  const shouldBlock = blockMode || (policy.boundaries.streamOutput === 'block' && policy.mode === 'enforce');
  const scanOpts = policyToScanOptions(policy, {
    onlySecrets,
    blockOnMatch: shouldBlock,
    observeOnly: !blockMode && (policy.boundaries.streamOutput === 'flag' || policy.mode === 'dry-run'),
    stripAnsi: !keepAnsi,
    customDetectors: customRes.detectors,
  });
  const proc = createStreamProcessor(scanOpts);
  const decoder = new StringDecoder('utf8');

  process.stdout.on('error', (err) => {
    if (err && err.code === 'EPIPE') process.exit(0);
    throw err;
  });

  process.stdin.on('data', (buf) => {
    try {
      const str = decoder.write(buf);
      const out = proc.push(str);
      if (out) process.stdout.write(out);
    } catch (err) {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      process.exit(1);
    }
  });

  process.stdin.on('end', () => {
    try {
      const rem = decoder.end();
      if (rem) {
        const out = proc.push(rem);
        if (out) process.stdout.write(out);
      }
      const tail = proc.flush();
      if (tail) process.stdout.write(tail);
      process.exit(0);
    } catch (err) {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      process.exit(1);
    }
  });
}

function cmdCommitMsg(args) {
  let dir = process.cwd();
  let includePii = false;
  let msgFile = null;

  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--dir' && args[i + 1]) {
      dir = path.resolve(args[i + 1]);
      i += 1;
    } else if (args[i] === '--include-pii') {
      includePii = true;
    } else if (!args[i].startsWith('-') && !msgFile) {
      msgFile = args[i];
    }
  }

  if (!msgFile) {
    console.error('Usage: guards-md commit-msg [--dir <path>] [--include-pii] <msg-file>');
    process.exit(2);
  }

  const absMsg = path.isAbsolute(msgFile) ? path.resolve(msgFile) : path.resolve(process.cwd(), msgFile);
  if (!fs.existsSync(absMsg)) {
    console.error(`guards-md commit-msg: message file not found at ${absMsg}`);
    process.exit(2);
  }

  const policy = readEffectiveRootPolicyOrExit(dir);
  const rawMsg = fs.readFileSync(absMsg, 'utf8');
  const activeLines = [];
  for (const line of rawMsg.split(/\r?\n/)) {
    if (line.startsWith('# ------------------------ >8 ------------------------')) break;
    if (line.startsWith('#')) continue;
    activeLines.push(line);
  }

  const cleanedText = stripAnsiSgr(activeLines.join('\n'));
  const scanOpts = policyToScanOptions(policy, { onlySecrets: !includePii });
  const hits = scanDeterministic(cleanedText, scanOpts);
  if (hits.length === 0) {
    process.exit(0);
  }

  const categories = Array.from(new Set(hits.map((h) => h.category)));
  const decision = policy.mode === 'dry-run' ? 'flag' : 'block';
  appendGuardReceipt(dir, {
    boundary: 'commit_msg',
    decision,
    reasonCode: 'GUARDS_COMMIT_MSG_BLOCKED',
    categories,
    ruleCount: hits.length,
  });

  if (policy.mode === 'dry-run') {
    process.stderr.write(`[dry-run] GUARDS.md commit-msg flagged ${categories.join(', ')}\n`);
    process.exit(0);
  }
  process.stderr.write(`GUARDS.md commit-msg blocked prohibited pattern (${categories.join(', ')})\n`);
  process.exit(1);
}

function cmdPreCommit(args) {
  let dir = process.cwd();
  let includePii = false;
  let explicitFilesMode = false;
  const explicitFiles = [];

  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--dir' && args[i + 1]) {
      dir = path.resolve(args[i + 1]);
      i += 1;
    } else if (args[i] === '--include-pii') {
      includePii = true;
    } else if (args[i] === '--files') {
      explicitFilesMode = true;
      for (let j = i + 1; j < args.length; j += 1) {
        if (args[j].startsWith('--')) break;
        explicitFiles.push(args[j]);
        i = j;
      }
    } else if (!args[i].startsWith('-')) {
      explicitFilesMode = true;
      explicitFiles.push(args[i]);
    }
  }

  const guardsFiles = discoverGuardsFiles(dir);
  if (guardsFiles.length > 0) {
    const tree = validatePolicyTree(dir);
    if (!tree.ok) {
      console.error('GUARDS.md pre-commit failed policy validation:');
      for (const e of tree.errors) console.error(`  - ${e}`);
      process.exit(2);
    }
  }

  const rootPolicy = readEffectiveRootPolicyOrExit(dir);
  let rootReal = dir;
  try {
    rootReal = fs.realpathSync(dir);
  } catch {
    rootReal = dir;
  }
  const blockingFindings = [];
  const dryRunFindings = [];
  const findingCategories = new Set();
  const recordPreCommitFinding = (effMode, msg, cats) => {
    for (const c of cats) findingCategories.add(c);
    if (effMode === 'dry-run') dryRunFindings.push(msg);
    else blockingFindings.push(msg);
  };

  if (explicitFilesMode) {
    for (const fileArg of explicitFiles) {
      const rawAbs = path.isAbsolute(fileArg) ? path.resolve(fileArg) : path.resolve(dir, fileArg);
      let parentReal = path.dirname(rawAbs);
      try {
        parentReal = fs.realpathSync(parentReal);
      } catch {
        // retain lexical parent when parent does not exist yet
      }
      const ownAbs = path.join(parentReal, path.basename(rawAbs));
      const rel = path.relative(rootReal, ownAbs).replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
      const ownInside = rel !== '..' && !rel.startsWith('../') && !path.isAbsolute(rel);
      const checkRel = ownInside ? rel : ownAbs.replace(/\\/g, '/');
      const effPol = ownInside ? collectEffectivePolicyForRelPath(rootReal, checkRel) : rootPolicy;
      if (matchDenyPath(checkRel, effPol.piiRedaction.denyPaths)) {
        recordPreCommitFinding(effPol.mode, `${checkRel}: file path matches GUARDS.md deny_paths`, ['DENY_PATH']);
        continue;
      }
      let lstat = null;
      try {
        lstat = fs.lstatSync(ownAbs);
      } catch {
        continue;
      }
      if (lstat.isSymbolicLink()) {
        const linkTarget = fs.readlinkSync(ownAbs);
        const lexTargetAbs = path.resolve(path.dirname(ownAbs), linkTarget);
        const lexTargetRel = path.relative(rootReal, lexTargetAbs).replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
        let realTargetRel = lexTargetRel;
        try {
          const realTargetAbs = fs.realpathSync(ownAbs);
          realTargetRel = path.relative(rootReal, realTargetAbs).replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
        } catch {
          // broken symlink target; keep lexical relative target
        }
        const targetInside = realTargetRel !== '..' && !realTargetRel.startsWith('../') && !path.isAbsolute(realTargetRel);
        const targetPol = targetInside ? collectEffectivePolicyForRelPath(rootReal, realTargetRel) : rootPolicy;
        const matchedOwn = matchDenyPath(linkTarget, effPol.piiRedaction.denyPaths)
          || matchDenyPath(lexTargetRel, effPol.piiRedaction.denyPaths)
          || (targetInside && matchDenyPath(realTargetRel, effPol.piiRedaction.denyPaths));
        const matchedTarget = targetInside && (
          matchDenyPath(realTargetRel, targetPol.piiRedaction.denyPaths)
          || matchDenyPath(lexTargetRel, targetPol.piiRedaction.denyPaths)
        );
        if (matchedOwn || matchedTarget) {
          const effectiveMode = (matchedOwn && effPol.mode === 'enforce') || (matchedTarget && targetPol.mode === 'enforce')
            ? 'enforce'
            : 'dry-run';
          recordPreCommitFinding(effectiveMode, `${checkRel}: symlink target matches GUARDS.md deny_paths`, ['DENY_PATH_SYMLINK']);
          continue;
        }
      }
      if (lstat.isFile()) {
        const buf = fs.readFileSync(ownAbs);
        if (buf.includes(0)) continue;
        const text = buf.toString('utf8');
        const isGuardsFile = checkRel === 'GUARDS.md' || checkRel.endsWith('/GUARDS.md');
        const fileScanOpts = policyToScanOptions(effPol, {
          onlySecrets: !includePii,
          ...(isGuardsFile ? { denylist: [] } : {}),
        });
        const hits = scanDeterministic(text, fileScanOpts);
        if (hits.length > 0) {
          const cats = Array.from(new Set(hits.map((h) => h.category)));
          recordPreCommitFinding(effPol.mode, `${checkRel}: detected ${cats.join(', ')}`, cats);
        }
      }
    }
  } else {
    let statusRaw = '';
    try {
      statusRaw = execFileSync('git', ['-c', 'core.quotepath=false', 'diff', '--cached', '--name-status', '-z'], {
        cwd: dir,
        encoding: 'utf8',
      });
    } catch (err) {
      console.error(`guards-md pre-commit: unable to inspect staged git index in ${dir} (${err instanceof Error ? err.message : String(err)})`);
      process.exit(2);
    }

    const parts = statusRaw.split('\0').filter(Boolean);
    const stagedPaths = [];
    for (let i = 0; i < parts.length; i += 1) {
      const st = parts[i];
      if (st.startsWith('R') || st.startsWith('C')) {
        if (parts[i + 2]) stagedPaths.push(parts[i + 2]);
        i += 2;
      } else if (st !== 'D') {
        if (parts[i + 1]) stagedPaths.push(parts[i + 1]);
        i += 1;
      } else {
        i += 1;
      }
    }

    for (const sp of stagedPaths) {
      const effPol = collectEffectivePolicyForRelPath(dir, sp);
      if (matchDenyPath(sp, effPol.piiRedaction.denyPaths)) {
        recordPreCommitFinding(effPol.mode, `${sp}: staged file path matches GUARDS.md deny_paths`, ['DENY_PATH']);
      }
    }

    if (stagedPaths.length > 0) {
      const stagedSet = new Set(stagedPaths);
      const lsRaw = execFileSync('git', ['ls-files', '--stage', '-z', '--', ...stagedPaths], {
        cwd: dir,
        encoding: 'utf8',
      });
      for (const entry of lsRaw.split('\0').filter(Boolean)) {
        const tabIdx = entry.indexOf('\t');
        if (tabIdx === -1) continue;
        const meta = entry.slice(0, tabIdx).trim().split(/\s+/);
        const relFile = entry.slice(tabIdx + 1);
        if (meta[0] === '120000' && meta[1]) {
          const effPol = collectEffectivePolicyForRelPath(dir, relFile);
          const rawTarget = execFileSync('git', ['cat-file', '-p', meta[1]], {
            cwd: dir,
            encoding: 'utf8',
          }).trim();
          const resolvedRel = path.posix.normalize(path.posix.join(path.posix.dirname(relFile), rawTarget));
          const targetInside = resolvedRel !== '..' && !resolvedRel.startsWith('../');
          const targetPol = targetInside ? collectEffectivePolicyForRelPath(dir, resolvedRel) : rootPolicy;
          const matchedOwn = matchDenyPath(rawTarget, effPol.piiRedaction.denyPaths)
            || matchDenyPath(resolvedRel, effPol.piiRedaction.denyPaths);
          const matchedTarget = targetInside && matchDenyPath(resolvedRel, targetPol.piiRedaction.denyPaths);
          if (matchedOwn || matchedTarget) {
            const effectiveMode = (matchedOwn && effPol.mode === 'enforce') || (matchedTarget && targetPol.mode === 'enforce')
              ? 'enforce'
              : 'dry-run';
            recordPreCommitFinding(effectiveMode, `${relFile}: staged 120000 symlink target matches GUARDS.md deny_paths`, ['DENY_PATH_SYMLINK']);
          }
        }
      }

      const diffRaw = execFileSync('git', ['-c', 'core.quotepath=false', 'diff', '--cached', '--no-prefix', '-U0', '--no-color'], {
        cwd: dir,
        encoding: 'utf8',
        maxBuffer: 32 * 1024 * 1024,
      });
      let currentFile = '<staged>';
      let currentHunk = [];
      let inHunk = false;
      const flushHunk = () => {
        if (currentHunk.length === 0) return;
        const effPol = currentFile !== '<staged>' ? collectEffectivePolicyForRelPath(dir, currentFile) : rootPolicy;
        const isGuardsFile = currentFile === 'GUARDS.md' || currentFile.endsWith('/GUARDS.md');
        const fileScanOpts = policyToScanOptions(effPol, {
          onlySecrets: !includePii,
          ...(isGuardsFile ? { denylist: [] } : {}),
        });
        const hits = scanDeterministic(currentHunk.join('\n'), fileScanOpts);
        if (hits.length > 0) {
          const cats = Array.from(new Set(hits.map((h) => h.category)));
          recordPreCommitFinding(effPol.mode, `${currentFile}: staged diff hunk contains ${cats.join(', ')}`, cats);
        }
        currentHunk = [];
      };
      for (const line of diffRaw.split('\n')) {
        if (line.startsWith('diff --git ')) {
          flushHunk();
          inHunk = false;
        } else if (!inHunk && line.startsWith('+++ ')) {
          flushHunk();
          let unescaped = unescapeGitDiffPath(line.slice(4));
          if (!stagedSet.has(unescaped) && unescaped.startsWith('b/') && stagedSet.has(unescaped.slice(2))) {
            unescaped = unescaped.slice(2);
          }
          currentFile = unescaped;
        } else if (line.startsWith('@@ ')) {
          flushHunk();
          inHunk = true;
        } else if (inHunk && line.startsWith('+')) {
          currentHunk.push(line.slice(1));
        }
      }
      flushHunk();
    }
  }

  const uniqueBlocking = Array.from(new Set(blockingFindings));
  const uniqueDryRun = Array.from(new Set(dryRunFindings));
  if (uniqueBlocking.length === 0 && uniqueDryRun.length === 0) {
    process.exit(0);
  }
  appendGuardReceipt(dir, {
    boundary: 'pre_commit',
    decision: uniqueBlocking.length > 0 ? 'block' : 'flag',
    reasonCode: 'GUARDS_PRE_COMMIT_BLOCKED',
    categories: Array.from(findingCategories),
    ruleCount: uniqueBlocking.length + uniqueDryRun.length,
  });

  for (const f of uniqueDryRun) {
    process.stderr.write(`[dry-run] GUARDS.md pre-commit: ${f}\n`);
  }
  if (uniqueBlocking.length === 0) {
    process.exit(0);
  }
  process.stderr.write(`GUARDS.md pre-commit blocked ${uniqueBlocking.length} violation(s):\n`);
  for (const f of uniqueBlocking) process.stderr.write(`  - ${f}\n`);
  process.exit(1);
}

// ---------------------------------------------------------------------------
// Zero-Dependency Stdio JSON-RPC 2.0 MCP Dual-Framing Firewall & Server
// ---------------------------------------------------------------------------

function createJsonRpcReader(onMessage, onParseError) {
  let buf = Buffer.alloc(0);

  return function pushBuffer(chunk) {
    buf = buf.length === 0 ? Buffer.from(chunk) : Buffer.concat([buf, chunk]);

    while (buf.length > 0) {
      let lead = 0;
      while (lead < buf.length && (buf[lead] === 0x0d || buf[lead] === 0x0a || buf[lead] === 0x20 || buf[lead] === 0x09)) {
        lead += 1;
      }
      if (lead > 0) buf = buf.subarray(lead);
      if (buf.length === 0) break;

      const headProbe = buf.subarray(0, Math.min(buf.length, 32)).toString('ascii');
      if (/^content-length\s*:/i.test(headProbe)) {
        let sepIdx = buf.indexOf('\r\n\r\n');
        let sepLen = 4;
        const lfSep = buf.indexOf('\n\n');
        if (lfSep !== -1 && (sepIdx === -1 || lfSep < sepIdx)) {
          sepIdx = lfSep;
          sepLen = 2;
        }
        if (sepIdx === -1) break;
        const headerStr = buf.subarray(0, sepIdx).toString('ascii');
        const m = /content-length\s*:\s*(\d+)/i.exec(headerStr);
        if (!m) {
          buf = buf.subarray(sepIdx + sepLen);
          if (onParseError) onParseError(new Error('Invalid Content-Length header'));
          continue;
        }
        const byteLen = Number(m[1]);
        const totalNeeded = sepIdx + sepLen + byteLen;
        if (buf.length < totalNeeded) break;
        const bodyStr = buf.subarray(sepIdx + sepLen, totalNeeded).toString('utf8');
        buf = buf.subarray(totalNeeded);
        try {
          onMessage(JSON.parse(bodyStr), 'content-length');
        } catch (err) {
          if (onParseError) onParseError(err);
        }
      } else {
        const nlIdx = buf.indexOf(0x0a);
        if (nlIdx === -1) break;
        const lineStr = buf.subarray(0, nlIdx).toString('utf8').trim();
        buf = buf.subarray(nlIdx + 1);
        if (!lineStr) continue;
        try {
          onMessage(JSON.parse(lineStr), 'ndjson');
        } catch (err) {
          if (onParseError) onParseError(err);
        }
      }
    }
  };
}

function writeJsonRpcMessage(stream, msg, framing = 'ndjson') {
  const payload = JSON.stringify(msg);
  if (framing === 'content-length') {
    const byteLen = Buffer.byteLength(payload, 'utf8');
    stream.write(`Content-Length: ${byteLen}\r\n\r\n${payload}`);
  } else {
    stream.write(`${payload}\n`);
  }
}

function hasJsonRpcId(msg) {
  return Boolean(msg && typeof msg === 'object' && Object.prototype.hasOwnProperty.call(msg, 'id') && msg.id !== undefined && msg.id !== null);
}

function rpcIdKey(id) {
  return `${typeof id}:${String(id)}`;
}

function uriOrPathToRelCheckPaths(dir, rawCandidate) {
  let cleaned = String(rawCandidate || '').trim();
  if (!cleaned) return [];
  if (cleaned.startsWith('file://')) {
    try {
      const u = new URL(cleaned);
      cleaned = decodeURIComponent(u.pathname);
    } catch {
      cleaned = cleaned.slice('file://'.length);
    }
  } else if (/^[a-z][a-z0-9+.-]*:\/\//i.test(cleaned)) {
    try {
      const u = new URL(cleaned);
      cleaned = decodeURIComponent(u.pathname).replace(/^\/+/, '');
    } catch {
      return [cleaned];
    }
  }
  const abs = path.isAbsolute(cleaned) ? path.resolve(cleaned) : path.resolve(dir, cleaned);
  let real = abs;
  try {
    real = fs.realpathSync(abs);
  } catch {
    real = abs;
  }
  const out = new Set([cleaned.replace(/\\/g, '/').replace(/^(?:\.\/)+/, '')]);
  for (const target of [abs, real]) {
    const rel = path.relative(dir, target).replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
    if (rel && !rel.startsWith('../') && rel !== '..') out.add(rel);
    else out.add(target.replace(/\\/g, '/').replace(/^\/+/, ''));
  }
  return Array.from(out);
}

const MCP_PATH_KEY_SET = new Set([
  'path', 'file_path', 'filePath', 'uri', 'file', 'target', 'target_file',
  'targetFile', 'source', 'destination', 'directory', 'notebook_path', 'notebookPath',
]);

const MCP_READONLY_TOOL_RE = /^(?:read|get|view|list|search|stat|head|tail|inspect|describe|find|grep)(?:_|-|$)/i;

function extractMcpPathCandidates(args) {
  const out = [];
  const walk = (node) => {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (const item of node) walk(item);
      return;
    }
    for (const [k, v] of Object.entries(node)) {
      if (MCP_PATH_KEY_SET.has(k) && typeof v === 'string' && v) {
        out.push(v);
      } else if ((k === 'paths' || k === 'files' || k === 'uris') && Array.isArray(v)) {
        for (const p of v) {
          if (typeof p === 'string' && p) out.push(p);
          else if (p && typeof p === 'object') walk(p);
        }
      } else if (v && typeof v === 'object') {
        walk(v);
      }
    }
  };
  walk(args);
  return Array.from(new Set(out));
}

function scrubMcpValue(val, scanOpts, stats, shouldRedact) {
  if (val === null || val === undefined) return val;
  if (typeof val === 'string') {
    const hits = scanDeterministic(val, scanOpts);
    if (hits.length === 0) return val;
    for (const h of hits) stats.categories.add(h.category);
    stats.hitCount += hits.length;
    return shouldRedact ? redactOnePass(val, scanOpts) : val;
  }
  if (Array.isArray(val)) {
    return val.map((item) => scrubMcpValue(item, scanOpts, stats, shouldRedact));
  }
  if (typeof val === 'object') {
    const next = {};
    for (const [k, v] of Object.entries(val)) {
      next[k] = scrubMcpValue(v, scanOpts, stats, shouldRedact);
    }
    return next;
  }
  return val;
}

function scrubEmbeddedResource(resObj, dir, denyPaths, scanOpts, stats, shouldRedact, dryRun = false) {
  if (!resObj || typeof resObj !== 'object') return { resource: resObj, deniedUri: null };
  if (typeof resObj.uri === 'string') {
    const candidates = uriOrPathToRelCheckPaths(dir, resObj.uri);
    if (candidates.some((c) => matchDenyPath(c, denyPaths))) {
      if (dryRun) {
        process.stderr.write(`[dry-run] GUARDS.md deny_paths flagged embedded MCP resource "${resObj.uri}"\n`);
      } else {
        return { resource: null, deniedUri: resObj.uri };
      }
    }
  }
  const next = { ...resObj };
  if (typeof next.text === 'string') {
    next.text = scrubMcpValue(next.text, scanOpts, stats, shouldRedact);
  }
  if (typeof next.blob === 'string' && next.blob.length > 0 && next.blob.length <= 2 * 1024 * 1024) {
    try {
      const decoded = Buffer.from(next.blob, 'base64').toString('utf8');
      if (!decoded.includes('\uFFFD')) {
        const hits = scanDeterministic(decoded, scanOpts);
        if (hits.length > 0) {
          for (const h of hits) stats.categories.add(h.category);
          stats.hitCount += hits.length;
          if (shouldRedact) {
            next.blob = Buffer.from(redactOnePass(decoded, scanOpts), 'utf8').toString('base64');
          }
        }
      }
    } catch {
      // leave binary blob intact
    }
  }
  return { resource: next, deniedUri: null };
}

function cmdMcpWrap(args) {
  let dir = process.cwd();
  let jsonrpcErrors = false;
  let cmdArgs = [];

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--') {
      cmdArgs = args.slice(i + 1);
      break;
    } else if (a === '--dir' && args[i + 1]) {
      dir = path.resolve(args[i + 1]);
      i += 1;
    } else if (a === '--jsonrpc-errors') {
      jsonrpcErrors = true;
    } else if (a.startsWith('-')) {
      console.error(`Unknown option "${a}" for mcp-wrap (pass "--" before wrapped command arguments)`);
      process.exit(1);
    } else {
      cmdArgs = args.slice(i);
      break;
    }
  }

  if (cmdArgs.length === 0) {
    console.error('Usage: guards-md mcp-wrap [--dir <path>] [--jsonrpc-errors] [--] <command> [args...]');
    process.exit(2);
  }

  const policy = readEffectiveRootPolicyOrExit(dir);
  const dryRun = policy.mode === 'dry-run';
  const scanOpts = policyToScanOptions(policy);
  const pendingRequests = new Map();
  let clientFraming = 'ndjson';
  let childFraming = null;

  const child = spawn(cmdArgs[0], cmdArgs.slice(1), {
    stdio: ['pipe', 'pipe', 'inherit'],
    env: process.env,
  });

  child.on('error', (err) => {
    process.stderr.write(`guards-md mcp-wrap failed to start "${cmdArgs[0]}": ${err.message}\n`);
    process.exit(2);
  });

  const sendToClient = (msg) => writeJsonRpcMessage(process.stdout, msg, clientFraming);
  const sendToChild = (msg) => writeJsonRpcMessage(child.stdin, msg, childFraming || clientFraming);

  const onClientMessage = (msg, framing) => {
    clientFraming = framing;
    if (childFraming === null) childFraming = framing;

    if (!msg || typeof msg !== 'object') return;
    const isRequest = typeof msg.method === 'string' && hasJsonRpcId(msg);

    if (msg.method === 'tools/call' && isRequest) {
      const toolName = String(msg.params?.name || '');
      const toolArgs = msg.params?.arguments ?? {};
      const isReadOnlyTool = MCP_READONLY_TOOL_RE.test(toolName);
      const pathCandidates = extractMcpPathCandidates(toolArgs);

      for (const rawCand of pathCandidates) {
        const checkPaths = uriOrPathToRelCheckPaths(dir, rawCand);
        if (!isReadOnlyTool && checkPaths.some((p) => isSelfProtectedPath(p, dir))) {
          const reason = `GUARDS.md self-protection blocked MCP tool "${toolName}" on "${rawCand}"`;
          if (!dryRun) {
            if (jsonrpcErrors) {
              sendToClient({ jsonrpc: '2.0', id: msg.id, error: { code: -32002, message: reason } });
            } else {
              sendToClient({ jsonrpc: '2.0', id: msg.id, result: { isError: true, content: [{ type: 'text', text: reason }] } });
            }
            return;
          }
          process.stderr.write(`[dry-run] ${reason}\n`);
        }
        if (policy.boundaries.toolCall !== 'off' && checkPaths.some((p) => matchDenyPath(p, policy.piiRedaction.denyPaths))) {
          const reason = `GUARDS.md deny_paths blocked MCP tool "${toolName}" on "${rawCand}"`;
          if (!dryRun && policy.boundaries.toolCall !== 'flag') {
            if (jsonrpcErrors) {
              sendToClient({ jsonrpc: '2.0', id: msg.id, error: { code: -32002, message: reason } });
            } else {
              sendToClient({ jsonrpc: '2.0', id: msg.id, result: { isError: true, content: [{ type: 'text', text: reason }] } });
            }
            return;
          }
          process.stderr.write(`[dry-run] ${reason}\n`);
        }
      }

      const tcAction = policy.boundaries.toolCall;
      if (tcAction !== 'off' && scanOpts.enabled) {
        const tcScanOpts = tcAction === 'block_secrets' ? { ...scanOpts, onlySecrets: true } : scanOpts;
        const stats = { hitCount: 0, categories: new Set() };
        const scrubbedArgs = scrubMcpValue(toolArgs, tcScanOpts, stats, tcAction === 'redact' && !dryRun);
        if (stats.hitCount > 0) {
          const cats = Array.from(stats.categories).join(', ');
          if ((tcAction === 'block_secrets' || tcAction === 'block') && !dryRun) {
            const reason = `GUARDS.md boundaries.tool_call (${tcAction}) blocked MCP tool "${toolName}" (${cats})`;
            if (jsonrpcErrors) {
              sendToClient({ jsonrpc: '2.0', id: msg.id, error: { code: -32002, message: reason } });
            } else {
              sendToClient({ jsonrpc: '2.0', id: msg.id, result: { isError: true, content: [{ type: 'text', text: reason }] } });
            }
            return;
          }
          if (tcAction === 'redact' && !dryRun && msg.params) {
            msg.params = { ...msg.params, arguments: scrubbedArgs };
          }
        }
      }
    }

    if (msg.method === 'resources/read' && isRequest) {
      const uri = String(msg.params?.uri || '');
      const checkPaths = uriOrPathToRelCheckPaths(dir, uri);
      if (policy.boundaries.toolCall !== 'off' && checkPaths.some((p) => matchDenyPath(p, policy.piiRedaction.denyPaths))) {
        const reason = `GUARDS.md deny_paths blocked MCP resource "${uri}"`;
        if (!dryRun && policy.boundaries.toolCall !== 'flag') {
          sendToClient({
            jsonrpc: '2.0',
            id: msg.id,
            error: {
              code: -32002,
              message: reason,
              data: { uri, reasonCode: 'GUARDS_DENY_PATH' },
            },
          });
          return;
        }
        process.stderr.write(`[dry-run] ${reason}\n`);
      }
    }

    if (isRequest) {
      pendingRequests.set(rpcIdKey(msg.id), { method: msg.method });
    }
    sendToChild(msg);
  };

  const onChildMessage = (msg, framing) => {
    childFraming = framing;
    if (!msg || typeof msg !== 'object') return;

    const reqMeta = hasJsonRpcId(msg) ? pendingRequests.get(rpcIdKey(msg.id)) : null;
    if (hasJsonRpcId(msg)) pendingRequests.delete(rpcIdKey(msg.id));

    const outAction = policy.boundaries.toolOutput;
    if (msg.result && typeof msg.result === 'object' && outAction !== 'off' && scanOpts.enabled) {
      const shouldRedact = outAction === 'redact' && !dryRun;
      const shouldBlock = outAction === 'block' && !dryRun;
      const stats = { hitCount: 0, categories: new Set() };
      let deniedEmbeddedUri = null;

      if (Array.isArray(msg.result.content)) {
        msg.result.content = msg.result.content.map((item) => {
          if (!item || typeof item !== 'object') return item;
          if (item.type === 'text' && typeof item.text === 'string') {
            return { ...item, text: scrubMcpValue(item.text, scanOpts, stats, shouldRedact) };
          }
          if (item.type === 'resource' && item.resource) {
            const emb = scrubEmbeddedResource(item.resource, dir, policy.piiRedaction.denyPaths, scanOpts, stats, shouldRedact, dryRun);
            if (emb.deniedUri) {
              deniedEmbeddedUri = emb.deniedUri;
              return { type: 'text', text: `[GUARDS_DENY_PATH_REDACTED: ${emb.deniedUri}]` };
            }
            return { ...item, resource: emb.resource };
          }
          return item;
        });
      }

      if (msg.result.structuredContent && typeof msg.result.structuredContent === 'object') {
        msg.result.structuredContent = scrubMcpValue(msg.result.structuredContent, scanOpts, stats, shouldRedact);
      }

      if (Array.isArray(msg.result.contents)) {
        const nextContents = [];
        for (const c of msg.result.contents) {
          const emb = scrubEmbeddedResource(c, dir, policy.piiRedaction.denyPaths, scanOpts, stats, shouldRedact, dryRun);
          if (emb.deniedUri) {
            deniedEmbeddedUri = emb.deniedUri;
          } else {
            nextContents.push(emb.resource);
          }
        }
        msg.result.contents = nextContents;
      }

      if (deniedEmbeddedUri && !dryRun) {
        const reason = `GUARDS.md deny_paths blocked embedded MCP resource "${deniedEmbeddedUri}"`;
        if (reqMeta?.method === 'resources/read' || jsonrpcErrors) {
          sendToClient({ jsonrpc: '2.0', id: msg.id, error: { code: -32002, message: reason } });
        } else {
          sendToClient({ jsonrpc: '2.0', id: msg.id, result: { isError: true, content: [{ type: 'text', text: reason }] } });
        }
        return;
      }

      if (shouldBlock && stats.hitCount > 0) {
        const cats = Array.from(stats.categories).join(', ');
        const reason = `GUARDS.md boundaries.tool_output blocked MCP response (${cats})`;
        if (reqMeta?.method === 'resources/read' || jsonrpcErrors) {
          sendToClient({ jsonrpc: '2.0', id: msg.id, error: { code: -32002, message: reason } });
        } else {
          sendToClient({ jsonrpc: '2.0', id: msg.id, result: { isError: true, content: [{ type: 'text', text: reason }] } });
        }
        return;
      }
    }

    if (msg.error && typeof msg.error === 'object' && outAction !== 'off' && scanOpts.enabled) {
      const shouldRedact = outAction === 'redact' && !dryRun;
      const shouldBlock = outAction === 'block' && !dryRun;
      const errStats = { hitCount: 0, categories: new Set() };
      const nextErr = { ...msg.error };
      if (typeof nextErr.message === 'string') {
        nextErr.message = scrubMcpValue(nextErr.message, scanOpts, errStats, shouldRedact);
      }
      if (nextErr.data !== undefined) {
        nextErr.data = scrubMcpValue(nextErr.data, scanOpts, errStats, shouldRedact);
      }
      if (shouldBlock && errStats.hitCount > 0) {
        const cats = Array.from(errStats.categories).join(', ');
        msg.error = {
          code: typeof nextErr.code === 'number' ? nextErr.code : -32002,
          message: `GUARDS.md boundaries.tool_output blocked MCP error payload (${cats})`,
        };
      } else {
        msg.error = nextErr;
      }
    }

    sendToClient(msg);
  };

  const feedClient = createJsonRpcReader(onClientMessage, (err) => {
    process.stderr.write(`guards-md mcp-wrap client frame parse error: ${err.message}\n`);
  });
  const feedChild = createJsonRpcReader(onChildMessage, (err) => {
    process.stderr.write(`guards-md mcp-wrap server frame parse error: ${err.message}\n`);
  });

  process.stdin.on('data', feedClient);
  process.stdin.on('end', () => {
    try {
      child.stdin.end();
    } catch {
      // ignore closed pipe
    }
  });
  child.stdout.on('data', feedChild);
  child.on('exit', (code) => {
    process.exit(code ?? 0);
  });
  for (const sig of ['SIGINT', 'SIGTERM']) {
    process.on(sig, () => {
      try {
        child.kill(sig);
      } catch {
        // ignore
      }
    });
  }
}

function loadApprovedCatalogObject() {
  const repoCatalog = path.resolve(__dirname, '../../catalog.json');
  const bundledCatalog = path.resolve(__dirname, './catalog.json');
  const catalogPath = fs.existsSync(repoCatalog) ? repoCatalog : bundledCatalog;
  return JSON.parse(fs.readFileSync(catalogPath, 'utf8'));
}

function cmdMcpServer(args) {
  let dir = process.cwd();
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--dir' && args[i + 1]) {
      dir = path.resolve(args[i + 1]);
      i += 1;
    } else {
      console.error(`Unknown option "${a}" for mcp-server`);
      process.exit(1);
    }
  }

  let activeFraming = 'ndjson';
  const reply = (msg) => writeJsonRpcMessage(process.stdout, msg, activeFraming);

  const tools = [
    {
      name: 'guards_compile_policy',
      description: 'Compile a plain-English stack and threat description into a schema-verified GUARDS.md 1.0 policy (offline deterministic facet compiler; scrubs credentials locally before extraction).',
      inputSchema: {
        type: 'object',
        properties: {
          prompt: { type: 'string', description: 'Plain-English description of your application stack, sensitive paths, tools, and risks (<= 4096 chars).' },
          template: {
            type: 'string',
            enum: ['coding-agent', 'fintech-pci', 'healthcare-clinical', 'support-vault', 'byog-custom', 'air-gapped'],
            description: 'Optional starter workload template baseline to tighten monotonically.',
          },
        },
        required: ['prompt'],
        additionalProperties: false,
      },
    },
    {
      name: 'guards_validate',
      description: 'Validate GUARDS.md 1.0 YAML frontmatter, optional BYOG custom-detectors.json, or monotonic directory policy inheritance.',
      inputSchema: {
        type: 'object',
        properties: {
          directory: { type: 'string', description: 'Optional directory path to scan for GUARDS.md files.' },
          markdown: { type: 'string', description: 'Optional raw GUARDS.md markdown content to validate directly.' },
          customDetectors: { type: 'object', description: 'Optional .guards/custom-detectors.json object.' },
        },
        additionalProperties: false,
      },
    },
    {
      name: 'guards_redact',
      description: 'Redact secrets and structured PII from text using the active deterministic GUARDS.md policy.',
      inputSchema: {
        type: 'object',
        properties: {
          text: { type: 'string', description: 'Input text to scan and redact.' },
          markdown: { type: 'string', description: 'Optional child GUARDS.md policy markdown merged monotonically on top of the repository GUARDS.md.' },
          onlySecrets: { type: 'boolean', description: 'When true, redact only secret credentials.' },
          chunkSize: { type: 'string', enum: ['4-char', '16-char', '64-char', 'full'] },
        },
        required: ['text'],
        additionalProperties: false,
      },
    },
    {
      name: 'guards_check_path',
      description: 'Check whether a file path is permitted or blocked by GUARDS.md deny_paths and self-protection rules.',
      inputSchema: {
        type: 'object',
        properties: {
          path: { type: 'string', description: 'Repository-relative or absolute path to check.' },
          markdown: { type: 'string', description: 'Optional child GUARDS.md policy markdown merged monotonically on top of the repository GUARDS.md.' },
          write: { type: 'boolean', description: 'Whether the intended operation mutates the file.' },
        },
        required: ['path'],
        additionalProperties: false,
      },
    },
    {
      name: 'guards_catalog',
      description: 'Return the open-source GUARDS.md 1.0 package and complementary tool catalog JSON.',
      inputSchema: {
        type: 'object',
        properties: {},
        additionalProperties: false,
      },
    },
  ];

  const handleMessage = (msg, framing) => {
    activeFraming = framing;
    if (!msg || typeof msg !== 'object') return;
    const hasId = hasJsonRpcId(msg);
    const method = msg.method;

    if (!method) return;

    if (method === 'initialize') {
      const requestedVer = typeof msg.params?.protocolVersion === 'string' && msg.params.protocolVersion
        ? msg.params.protocolVersion
        : '2024-11-05';
      if (hasId) {
        reply({
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            protocolVersion: requestedVer,
            capabilities: {
              tools: { listChanged: false },
            },
            serverInfo: {
              name: 'guards-md',
              version: CLI_VERSION,
            },
          },
        });
      }
      return;
    }

    if (method.startsWith('notifications/')) {
      return;
    }

    if (method === 'ping') {
      if (hasId) reply({ jsonrpc: '2.0', id: msg.id, result: {} });
      return;
    }

    if (method === 'tools/list') {
      if (hasId) reply({ jsonrpc: '2.0', id: msg.id, result: { tools } });
      return;
    }

    if (method === 'resources/list') {
      if (hasId) reply({ jsonrpc: '2.0', id: msg.id, result: { resources: [] } });
      return;
    }

    if (method === 'prompts/list') {
      if (hasId) reply({ jsonrpc: '2.0', id: msg.id, result: { prompts: [] } });
      return;
    }

    if (method === 'tools/call') {
      if (!hasId) return;
      const toolName = String(msg.params?.name || '');
      const tArgs = msg.params?.arguments ?? {};

      try {
        if (toolName === 'guards_compile_policy' || toolName === 'guards_compile') {
          const compiled = compilePolicyFromPrompt(String(tArgs.prompt ?? ''), { template: tArgs.template });
          reply({
            jsonrpc: '2.0',
            id: msg.id,
            result: { isError: !compiled.ok, content: [{ type: 'text', text: JSON.stringify(compiled) }], structuredContent: compiled },
          });
          return;
        }

        if (toolName === 'guards_validate' || toolName === 'guards_validate_policy') {
          let customCount = 0;
          if (tArgs.customDetectors !== undefined && tArgs.customDetectors !== null) {
            const cd = validateCustomDetectorsConfig(tArgs.customDetectors);
            if (!cd.ok) {
              const cdOut = { ok: false, valid: false, error: `customDetectors: ${cd.error}` };
              reply({
                jsonrpc: '2.0',
                id: msg.id,
                result: { isError: true, content: [{ type: 'text', text: JSON.stringify(cdOut) }], structuredContent: cdOut },
              });
              return;
            }
            customCount = cd.detectors.length;
          }
          if (typeof tArgs.markdown === 'string') {
            try {
              const policy = parseGuardsPolicy(tArgs.markdown);
              const out = { ok: true, valid: true, customDetectorsCount: customCount, policy };
              reply({
                jsonrpc: '2.0',
                id: msg.id,
                result: { isError: false, content: [{ type: 'text', text: JSON.stringify(out) }], structuredContent: out },
              });
            } catch (err) {
              const out = { ok: false, valid: false, error: err instanceof Error ? err.message : String(err) };
              reply({
                jsonrpc: '2.0',
                id: msg.id,
                result: { isError: true, content: [{ type: 'text', text: JSON.stringify(out) }], structuredContent: out },
              });
            }
            return;
          }
          const target = typeof tArgs.directory === 'string' && tArgs.directory
            ? path.resolve(dir, tArgs.directory)
            : dir;
          const tree = validatePolicyTree(target);
          const out = {
            ok: tree.ok,
            valid: tree.ok,
            customDetectorsCount: customCount,
            rootDir: tree.rootDir,
            filesChecked: tree.filesChecked,
            errors: tree.errors,
            policies: tree.policies,
          };
          reply({
            jsonrpc: '2.0',
            id: msg.id,
            result: { isError: !tree.ok, content: [{ type: 'text', text: JSON.stringify(out) }], structuredContent: out },
          });
          return;
        }

        if (toolName === 'guards_redact' || toolName === 'guards_redact_sample') {
          const text = String(tArgs.text ?? '');
          const guardsPath = path.join(dir, 'GUARDS.md');
          const repoPolicy = fs.existsSync(guardsPath)
            ? parseGuardsPolicy(fs.readFileSync(guardsPath, 'utf8'))
            : createDefaultGuardsPolicy();
          const basePolicy = { ...repoPolicy, allowSubdirRelax: false };
          const policy = typeof tArgs.markdown === 'string' && tArgs.markdown.trim()
            ? mergeGuardsPolicies(basePolicy, parseGuardsPolicy(tArgs.markdown))
            : basePolicy;
          const customRes = loadRepoCustomDetectorsResult(dir);
          if (!customRes.ok) {
            reply({
              jsonrpc: '2.0',
              id: msg.id,
              result: {
                isError: true,
                content: [{ type: 'text', text: customRes.error }],
              },
            });
            return;
          }
          const scanOpts = policyToScanOptions(policy, {
            onlySecrets: Boolean(tArgs.onlySecrets),
            customDetectors: customRes.detectors,
          });
          const chunkMode = ['4-char', '16-char', '64-char', 'full'].includes(tArgs.chunkSize)
            ? tArgs.chunkSize
            : 'full';
          const hits = scanDeterministic(text, scanOpts);
          let redactedText = hits.length > 0 ? redactOnePass(text, scanOpts) : text;
          if (chunkMode !== 'full') {
            const step = chunkMode === '4-char' ? 4 : (chunkMode === '64-char' ? 64 : 16);
            const chunks = [];
            for (let i = 0; i < text.length; i += step) chunks.push(text.slice(i, i + step));
            redactedText = Array.from(guardStreamSync(chunks, scanOpts)).join('');
          }
          const out = {
            redactedText,
            chunkMode,
            hitCount: hits.length,
            categories: Array.from(new Set(hits.map((h) => h.category))),
          };
          reply({
            jsonrpc: '2.0',
            id: msg.id,
            result: { isError: false, content: [{ type: 'text', text: JSON.stringify(out) }], structuredContent: out },
          });
          return;
        }

        if (toolName === 'guards_check_path') {
          const rawPath = String(tArgs.path ?? '');
          const isWrite = Boolean(tArgs.write);
          const guardsPath = path.join(dir, 'GUARDS.md');
          const repoPolicy = fs.existsSync(guardsPath)
            ? parseGuardsPolicy(fs.readFileSync(guardsPath, 'utf8'))
            : createDefaultGuardsPolicy();
          const basePolicy = { ...repoPolicy, allowSubdirRelax: false };
          const policy = typeof tArgs.markdown === 'string' && tArgs.markdown.trim()
            ? mergeGuardsPolicies(basePolicy, parseGuardsPolicy(tArgs.markdown))
            : basePolicy;
          const checkPaths = uriOrPathToRelCheckPaths(dir, rawPath);
          const selfBlocked = isWrite && checkPaths.some((p) => isSelfProtectedPath(p));
          const denyBlocked = checkPaths.some((p) => matchDenyPath(p, policy.piiRedaction.denyPaths));
          const denied = selfBlocked || denyBlocked;
          const out = {
            allowed: !denied,
            denied,
            path: rawPath,
            reason: selfBlocked
              ? 'GUARDS_SELF_PROTECTED_PATH'
              : (denyBlocked ? 'GUARDS_DENY_PATH' : null),
          };
          reply({
            jsonrpc: '2.0',
            id: msg.id,
            result: { isError: false, content: [{ type: 'text', text: JSON.stringify(out) }], structuredContent: out },
          });
          return;
        }

        if (toolName === 'guards_catalog' || toolName === 'guards_list_catalog') {
          const catalog = loadApprovedCatalogObject();
          reply({
            jsonrpc: '2.0',
            id: msg.id,
            result: { isError: false, content: [{ type: 'text', text: JSON.stringify(catalog) }], structuredContent: catalog },
          });
          return;
        }

        reply({
          jsonrpc: '2.0',
          id: msg.id,
          error: { code: -32602, message: `Unknown tool "${toolName}"` },
        });
      } catch (err) {
        reply({
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            isError: true,
            content: [{ type: 'text', text: err instanceof Error ? err.message : String(err) }],
          },
        });
      }
      return;
    }

    if (hasId) {
      reply({
        jsonrpc: '2.0',
        id: msg.id,
        error: { code: -32601, message: `Method not found: ${method}` },
      });
    }
  };

  const feed = createJsonRpcReader(handleMessage, (err) => {
    process.stderr.write(`guards-md mcp-server parse error: ${err.message}\n`);
  });
  process.stdin.on('data', feed);
  process.stdin.on('end', () => process.exit(0));
}

export function wrapMcpConfigObject(rawConfig) {
  const config = JSON.parse(JSON.stringify(rawConfig || {}));
  const wrapped = [];
  const skipped = [];

  for (const mapKey of ['mcpServers', 'servers']) {
    const mapObj = config[mapKey];
    if (!mapObj || typeof mapObj !== 'object' || Array.isArray(mapObj)) continue;
    for (const [serverName, entry] of Object.entries(mapObj)) {
      if (!entry || typeof entry !== 'object' || typeof entry.command !== 'string') {
        skipped.push(serverName);
        continue;
      }
      const existingArgs = Array.isArray(entry.args) ? entry.args.map(String) : [];
      const alreadyWrapped = serverName === 'guards-md'
        || serverName === 'mcp-guards'
        || entry.command === 'mcp-guards'
        || existingArgs.some((a) => a === 'mcp-guards' || a.startsWith('mcp-guards@') || a === '@framers/mcp-guards' || a === 'mcp-wrap');
      if (alreadyWrapped) {
        skipped.push(serverName);
        continue;
      }
      mapObj[serverName] = {
        ...entry,
        command: 'npx',
        args: ['-y', 'mcp-guards', '--', entry.command, ...existingArgs],
      };
      wrapped.push(serverName);
    }
  }
  return { config, wrapped, skipped };
}

function cmdMcpWrapConfig(args) {
  let targetFile = null;
  let dryRun = false;
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--dry-run') dryRun = true;
    else if (a.startsWith('-')) {
      console.error(`Unknown option "${a}" for mcp-wrap-config`);
      process.exit(1);
    } else {
      targetFile = path.resolve(a);
    }
  }
  if (!targetFile) {
    console.error('Usage: mcp-guards wrap-config <mcp.json> [--dry-run]');
    process.exit(1);
  }
  const parsed = JSON.parse(fs.readFileSync(targetFile, 'utf8'));
  const { config, wrapped, skipped } = wrapMcpConfigObject(parsed);
  const formatted = `${JSON.stringify(config, null, 2)}\n`;
  if (dryRun) {
    process.stdout.write(formatted);
    return;
  }
  fs.writeFileSync(targetFile, formatted, 'utf8');
  console.log(`Wrapped ${wrapped.length} MCP server(s) in ${targetFile} (skipped ${skipped.length})`);
}

async function cmdCatalog(args) {
  let jsonOut = false;
  let explicitSource = '';
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--json') jsonOut = true;
    else if (a === '--catalog' && args[i + 1]) { explicitSource = args[i + 1]; i += 1; }
    else if (a.startsWith('--catalog=')) explicitSource = a.slice('--catalog='.length);
    else {
      console.error(`Unknown option "${a}" for catalog`);
      process.exit(1);
    }
  }
  const source = explicitSource || (process.env.GUARDS_CATALOG_URL ? String(process.env.GUARDS_CATALOG_URL).trim() : '');
  let catalog;
  if (source) {
    if (/^https:\/\//i.test(source)) {
      try {
        const res = await fetch(source, { headers: { Accept: 'application/json' } });
        if (res.url && !res.url.toLowerCase().startsWith('https://')) {
          throw new Error(`Refusing insecure HTTPS-to-HTTP redirect to ${res.url}`);
        }
        if (!res.ok) {
          console.error(`Failed to fetch catalog from ${source}: HTTP ${res.status}`);
          process.exit(1);
        }
        catalog = await res.json();
      } catch (err) {
        console.error(`Failed to fetch catalog from ${source}: ${err instanceof Error ? err.message : String(err)}`);
        process.exit(1);
      }
    } else if (/^http:\/\//i.test(source)) {
      console.error('Refusing insecure http:// catalog URL; use https:// or a local file path.');
      process.exit(1);
    } else {
      try {
        catalog = JSON.parse(fs.readFileSync(path.resolve(source), 'utf8'));
      } catch (err) {
        console.error(`Failed to load catalog file ${source}: ${err instanceof Error ? err.message : String(err)}`);
        process.exit(1);
      }
    }
  } else {
    catalog = loadApprovedCatalogObject();
  }
  if (!catalog || typeof catalog !== 'object' || !Array.isArray(catalog.packages)) {
    console.error('Invalid catalog JSON: expected top-level "packages" array.');
    process.exit(1);
  }
  if (jsonOut) {
    console.log(JSON.stringify(catalog, null, 2));
    return;
  }
  console.log(`Open-Source Guardrails Catalog (${catalog.issuer || 'custom'}${catalog.jurisdiction ? `, ${catalog.jurisdiction}` : ''})`);
  if (catalog.catalog_url) console.log(`Catalog URL: ${catalog.catalog_url}`);
  for (const pkg of catalog.packages) {
    console.log(`  - ${pkg.package_name}@${pkg.version} [${pkg.runtime}]`);
    console.log(`    install: ${pkg.install_command}`);
    if (Array.isArray(pkg.streaming_modes)) {
      console.log(`    modes:   ${pkg.streaming_modes.join(', ')}`);
    }
  }
}

function cmdCompile(args) {
  let promptParts = [];
  let outPath = null;
  let template = undefined;
  let writeCustom = false;
  let jsonOut = false;
  let dryRun = false;
  let force = false;
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--out' && args[i + 1]) { outPath = path.resolve(args[i + 1]); i += 1; }
    else if (a === '--template' && args[i + 1]) { template = args[i + 1]; i += 1; }
    else if (a === '--write-custom-detectors') writeCustom = true;
    else if (a === '--json') jsonOut = true;
    else if (a === '--dry-run') dryRun = true;
    else if (a === '--force') force = true;
    else if (a.startsWith('-')) {
      console.error(`Unknown option "${a}" for compile`);
      process.exit(1);
    } else {
      promptParts.push(a);
    }
  }
  const prompt = promptParts.join(' ').trim();
  if (!prompt) {
    console.error('Usage: guards-md compile "<stack and risk description>" [--template <id>] [--out <path>] [--write-custom-detectors] [--json] [--dry-run] [--force]');
    process.exit(1);
  }
  const compiled = compilePolicyFromPrompt(prompt, { template });
  if (!compiled.ok) {
    console.error(`Compile failed: ${compiled.error}`);
    process.exit(1);
  }
  if (jsonOut) {
    console.log(JSON.stringify(compiled, null, 2));
    return;
  }
  if (dryRun || !outPath) {
    process.stdout.write(compiled.markdown);
    return;
  }
  const outDir = path.dirname(outPath);
  let outStat = null;
  try {
    outStat = fs.lstatSync(outPath);
  } catch (err) {
    if (!err || err.code !== 'ENOENT') {
      console.error(`Failed to inspect ${outPath}: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  }
  if (outStat) {
    if (outStat.isSymbolicLink()) {
      console.error(`Refusing to write GUARDS.md through symlink at ${outPath}`);
      process.exit(1);
    }
    if (!force) {
      console.error(`Refusing to overwrite existing ${outPath} without --force`);
      process.exit(1);
    }
  }

  const hasCustomToWrite = Boolean(
    writeCustom && compiled.customDetectors && Array.isArray(compiled.customDetectors.detectors) && compiled.customDetectors.detectors.length > 0,
  );
  const guardsDir = path.join(outDir, '.guards');
  const cdPath = path.join(guardsDir, 'custom-detectors.json');

  if (hasCustomToWrite) {
    let guardsDirStat = null;
    try {
      guardsDirStat = fs.lstatSync(guardsDir);
    } catch (err) {
      if (!err || err.code !== 'ENOENT') {
        console.error(`Failed to inspect ${guardsDir}: ${err instanceof Error ? err.message : String(err)}`);
        process.exit(1);
      }
    }
    if (guardsDirStat) {
      if (guardsDirStat.isSymbolicLink()) {
        console.error(`Refusing to write custom detectors: ${guardsDir} is a symlink`);
        process.exit(1);
      }
      if (!guardsDirStat.isDirectory()) {
        console.error(`Refusing to write custom detectors: ${guardsDir} is not a directory`);
        process.exit(1);
      }
    }

    let cdStat = null;
    try {
      cdStat = fs.lstatSync(cdPath);
    } catch (err) {
      if (!err || err.code !== 'ENOENT') {
        console.error(`Failed to inspect ${cdPath}: ${err instanceof Error ? err.message : String(err)}`);
        process.exit(1);
      }
    }
    if (cdStat) {
      if (cdStat.isSymbolicLink()) {
        console.error(`Refusing to write custom detectors: ${cdPath} is a symlink`);
        process.exit(1);
      }
      if (!force) {
        console.error(`Refusing to overwrite existing ${cdPath} without --force`);
        process.exit(1);
      }
    }
  }

  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(outPath, compiled.markdown, 'utf8');
  console.log(`Compiled GUARDS.md -> ${outPath} (compiler=${compiled.compiler}, facets=${compiled.facets.map((f) => f.id).join(',') || 'floor'})`);

  if (hasCustomToWrite) {
    fs.mkdirSync(guardsDir, { recursive: true });
    let outDirReal;
    let guardsDirReal;
    try {
      outDirReal = fs.realpathSync(outDir);
      guardsDirReal = fs.realpathSync(guardsDir);
    } catch (err) {
      console.error(`Failed to verify resolved custom-detectors directory: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
    const relParent = path.relative(outDirReal, guardsDirReal);
    if (!relParent || relParent === '..' || relParent.startsWith(`..${path.sep}`) || path.isAbsolute(relParent)) {
      console.error(`Refusing to write custom detectors: resolved parent ${guardsDirReal} escapes ${outDirReal}`);
      process.exit(1);
    }
    try {
      const postCheck = fs.lstatSync(cdPath);
      if (postCheck.isSymbolicLink()) {
        console.error(`Refusing to write custom detectors: ${cdPath} is a symlink`);
        process.exit(1);
      }
    } catch (err) {
      if (!err || err.code !== 'ENOENT') {
        console.error(`Failed to inspect ${cdPath}: ${err instanceof Error ? err.message : String(err)}`);
        process.exit(1);
      }
    }
    fs.writeFileSync(cdPath, `${JSON.stringify(compiled.customDetectors, null, 2)}\n`, 'utf8');
    console.log(`Wrote BYOG custom detectors -> ${cdPath}`);
  }
}

function cmdConvertGuardrails(args) {
  let source = null;
  let outPath = null;
  let force = false;
  let dryRun = false;
  let report = false;
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--out' && args[i + 1]) { outPath = path.resolve(args[i + 1]); i += 1; }
    else if (args[i] === '--force') force = true;
    else if (args[i] === '--dry-run') dryRun = true;
    else if (args[i] === '--report') report = true;
    else if (!args[i].startsWith('-') && !source) source = args[i];
  }
  if (!source) {
    console.error('Usage: guards-md convert-guardrails <source-file> [--out <dest>] [--dry-run] [--report] [--force]');
    process.exit(1);
  }
  const srcPath = path.resolve(source);
  const converted = convertGuardrailsMd(fs.readFileSync(srcPath, 'utf8'));
  const parsed = parseGuardsPolicy(converted);
  const dest = outPath ?? path.join(path.dirname(srcPath), 'GUARDS.md');

  if (dryRun) {
    process.stdout.write(converted);
  } else {
    if (fs.existsSync(dest) && !force) {
      console.error(`Refusing to overwrite existing ${dest} without --force`);
      process.exit(1);
    }
    fs.writeFileSync(dest, converted, 'utf8');
    console.log(`Converted ${srcPath} -> ${dest}`);
  }

  if (report) {
    const summary = {
      source: srcPath,
      destination: dest,
      dryRun,
      mode: parsed.mode,
      denyPaths: parsed.piiRedaction.denyPaths,
      boundaries: parsed.boundaries,
    };
    const outStream = dryRun ? process.stderr : process.stdout;
    outStream.write(`Migration report: ${JSON.stringify(summary)}\n`);
  }
}

function assertSubset(actual, expected, label) {
  if (expected && typeof expected === 'object' && !Array.isArray(expected)) {
    if (!actual || typeof actual !== 'object') throw new Error(`${label}: expected object`);
    for (const [k, v] of Object.entries(expected)) {
      assertSubset(actual[k], v, `${label}.${k}`);
    }
    return;
  }
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(`${label}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
  }
}

function splitTestChunks(text, mode) {
  if (mode === '1-byte') return Array.from(text);
  if (mode === '3-byte') {
    const out = [];
    for (let i = 0; i < text.length; i += 3) out.push(text.slice(i, i + 3));
    return out;
  }
  if (mode === '16-char') {
    const out = [];
    for (let i = 0; i < text.length; i += 16) out.push(text.slice(i, i + 16));
    return out;
  }
  let state = 1337;
  const out = [];
  let i = 0;
  while (i < text.length) {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    const step = 1 + (state % 7);
    out.push(text.slice(i, i + step));
    i += step;
  }
  return out;
}

function cmdVerifyConformance(args) {
  const repoFixtures = path.resolve(__dirname, '../../conformance/guards-md-v1/fixtures.json');
  const bundledFixtures = path.resolve(__dirname, './fixtures.json');
  let fixturesPath = fs.existsSync(repoFixtures) ? repoFixtures : bundledFixtures;
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--fixtures' && args[i + 1]) { fixturesPath = path.resolve(args[i + 1]); i += 1; }
  }
  const fixtures = JSON.parse(fs.readFileSync(fixturesPath, 'utf8'));
  let passed = 0;

  for (const c of fixtures.parseValid) {
    const parsed = parseGuardsPolicy(c.markdown);
    assertSubset(parsed, c.expected, c.id);
    passed += 1;
  }
  for (const c of fixtures.parseInvalid) {
    let threw = false;
    try {
      parseGuardsPolicy(c.markdown);
    } catch {
      threw = true;
    }
    if (!threw) throw new Error(`${c.id}: expected parse error`);
    passed += 1;
  }
  for (const c of fixtures.mergeMonotonic) {
    const merged = mergeGuardsPolicies(parseGuardsPolicy(c.parentMarkdown), parseGuardsPolicy(c.childMarkdown));
    if (c.expected) assertSubset(merged, c.expected, c.id);
    if (c.expectedContainsCategories) {
      for (const cat of c.expectedContainsCategories) {
        if (!merged.piiRedaction.categories?.includes(cat)) {
          throw new Error(`${c.id}: missing expected category ${cat}`);
        }
      }
    }
    passed += 1;
  }
  for (const c of fixtures.denyPathCases) {
    const actual = matchDenyPath(c.path, c.patterns);
    if (actual !== c.denied) {
      throw new Error(`denyPath ${c.path}: expected ${c.denied}, got ${actual}`);
    }
    passed += 1;
  }
  for (const c of fixtures.streamingVectors ?? []) {
    const payload = c.payloadParts.join('');
    const onePass = redactOnePass(payload);
    if (onePass !== c.expected) {
      throw new Error(`${c.id} one-pass: expected ${JSON.stringify(c.expected)}, got ${JSON.stringify(onePass)}`);
    }
    const directParts = Array.from(guardStreamSync(c.payloadParts)).join('');
    if (directParts !== c.expected) {
      throw new Error(`${c.id} payloadParts: expected ${JSON.stringify(c.expected)}, got ${JSON.stringify(directParts)}`);
    }
    for (const mode of ['1-byte', '3-byte', '16-char', 'random']) {
      const streamed = Array.from(guardStreamSync(splitTestChunks(payload, mode))).join('');
      if (streamed !== c.expected) {
        throw new Error(`${c.id} (${mode}): expected ${JSON.stringify(c.expected)}, got ${JSON.stringify(streamed)}`);
      }
    }
    passed += 1;
  }
  for (const c of fixtures.convertGuardrailsCases) {
    const converted = convertGuardrailsMd(c.sourceMarkdown);
    const parsed = parseGuardsPolicy(converted);
    if (parsed.mode !== c.expectedMode) throw new Error(`${c.id}: mode mismatch`);
    if (!converted.includes(c.expectedBodyContains)) throw new Error(`${c.id}: body missing`);
    for (const pat of c.expectedDenyPathsContain ?? []) {
      if (!parsed.piiRedaction.denyPaths.includes(pat)) throw new Error(`${c.id}: missing deny_path ${pat}`);
    }
    passed += 1;
  }

  console.log(`CONFORMANCE PASS: ${passed} checks verified against ${fixturesPath}`);
}

function printHelp(binName = 'guards-md') {
  if (binName.includes('mcp-guards')) {
    console.log(`mcp-guards v${CLI_VERSION} (GUARDS.md 1.0 MCP Firewall Proxy & Server)

Usage:
  mcp-guards [--dir <path>] [--jsonrpc-errors] -- <server-command> [args...]
  mcp-guards --server [--dir <path>]
  mcp-guards wrap-config <mcp.json> [--dry-run]`);
    return;
  }
  if (binName.includes('create-guards') || binName.includes('create-guardrails')) {
    console.log(`create-guards v${CLI_VERSION} (GUARDS.md 1.0 Project Initializer)

Usage:
  npm create guards [-- --hooks] [-- --from-repo] [-- --all-agents] [-- --no-link-agents-md] [-- --dir <path>] [-- --force]`);
    return;
  }
  console.log(`guards-md v${CLI_VERSION} (GUARDS.md 1.0 CLI)

Usage:
  guards-md init [dir] [--dir <path>] [--from-repo] [--link-agents-md] [--no-link-agents-md] [--link-llms-txt] [--hooks] [--all-agents] [--agent <csv|auto|all>] [--dry-run] [--json] [--force]
  guards-md discover [--dir <path>] [--json]
  guards-md sync [--dir <path>] [--check] [--dry-run] [--json]
  guards-md uninstall [--dir <path>] [--dry-run]
  guards-md check [dir] [--json]
  guards-md doctor [--dir <path>] [--json]
  guards-md install-hooks [--agent <csv|auto|all>] [--all-agents] [--git] [--dry-run] [--dir <path>]
  guards-md gate [--json|--jsonl] [--dir <path>]
  guards-md pipe [--dir <path>] [--only-secrets] [--block] [--keep-ansi] [--idle-flush-ms <n>]
  guards-md pre-commit [--dir <path>] [--include-pii] [--files <paths...>]
  guards-md commit-msg [--dir <path>] [--include-pii] <msg-file>
  guards-md mcp-wrap [--dir <path>] [--jsonrpc-errors] [--] <command> [args...]
  guards-md mcp-server [--dir <path>]
  guards-md mcp-wrap-config <mcp.json> [--dry-run]
  guards-md compile "<prompt>" [--out <path>] [--write-custom-detectors] [--json] [--dry-run] [--force]
  guards-md catalog [--catalog <path-or-https-url>] [--json]
  guards-md convert-guardrails <source> [--out <dest>] [--dry-run] [--report] [--force]
  guards-md verify-conformance [--fixtures <path>]`);
}

export function runGuardsCli(rawArgs = process.argv.slice(2), rawBin = process.argv[1] || 'guards-md') {
    const binBase = path.basename(rawBin).replace(/\.(?:mjs|cjs|js|cmd|ps1)$/i, '').toLowerCase();

  if (
    binBase === 'create-guards' ||
    binBase === 'create-guard' ||
    binBase === 'create-guards-md' ||
    binBase === 'create-guardrails' ||
    binBase === 'create-guardrails-md' ||
    binBase === 'create-ai-guards' ||
    binBase === 'create-ai-guardrails' ||
    binBase === 'create-agent-guards' ||
    binBase === 'create-agent-guardrails' ||
    binBase.startsWith('create-')
  ) {
    if (rawArgs[0] === '--help' || rawArgs[0] === '-h') {
      printHelp(binBase);
      process.exit(0);
    }
    const forward = rawArgs[0] === 'init' ? rawArgs.slice(1) : rawArgs;
    cmdInit(forward);
    return;
  }

  if (binBase === 'mcp-guards' || binBase === 'mcp-guardrails' || binBase.includes('mcp')) {
    if (rawArgs[0] === '--version' || rawArgs[0] === '-v' || rawArgs[0] === 'version') {
      console.log(CLI_VERSION);
      return;
    }
    if (rawArgs[0] === '--help' || rawArgs[0] === '-h') {
      printHelp(binBase);
      process.exit(0);
    }
    if (rawArgs[0] === 'mcp-server' || rawArgs[0] === '--server') {
      cmdMcpServer(rawArgs.slice(1));
      return;
    }
    if (rawArgs[0] === '--dir' && !rawArgs.includes('--') && rawArgs.length === 2 && !process.stdin.isTTY) {
      cmdMcpServer(rawArgs);
      return;
    }
    if (rawArgs[0] === 'wrap-config' || rawArgs[0] === 'mcp-wrap-config') {
      cmdMcpWrapConfig(rawArgs.slice(1));
      return;
    }
    if (rawArgs.length === 0) {
      if (!process.stdin.isTTY) {
        cmdMcpServer([]);
        return;
      }
      printHelp(binBase);
      process.exit(0);
    }
    if (rawArgs[0] === 'mcp-wrap') {
      cmdMcpWrap(rawArgs.slice(1));
      return;
    }
    cmdMcpWrap(rawArgs);
    return;
  }

  const [cmd, ...rest] = rawArgs;
  switch (cmd) {
    case 'init':
      cmdInit(rest);
      break;
    case 'discover':
      cmdDiscover(rest);
      break;
    case 'sync':
      cmdSync(rest);
      break;
    case 'uninstall':
      cmdUninstall(rest);
      break;
    case 'check':
      cmdCheck(rest);
      break;
    case 'doctor':
      cmdDoctor(rest);
      break;
    case 'gate':
      cmdGate(rest);
      break;
    case 'pipe':
    case 'stream-redact':
      cmdPipe(rest);
      break;
    case 'pre-commit':
      cmdPreCommit(rest);
      break;
    case 'commit-msg':
      cmdCommitMsg(rest);
      break;
    case 'mcp-wrap':
      cmdMcpWrap(rest);
      break;
    case 'mcp-server':
      cmdMcpServer(rest);
      break;
    case 'mcp-wrap-config':
    case 'wrap-config':
      cmdMcpWrapConfig(rest);
      break;
    case 'compile':
      cmdCompile(rest);
      break;
    case 'catalog':
      cmdCatalog(rest);
      break;
    case 'convert-guardrails':
      cmdConvertGuardrails(rest);
      break;
    case 'install-hooks':
      cmdInstallHooks(rest);
      break;
    case 'verify-conformance':
      cmdVerifyConformance(rest);
      break;
    case '--version':
    case '-v':
      console.log(CLI_VERSION);
      break;
    case '--help':
    case '-h':
      printHelp(binBase);
      break;
    default:
      printHelp(binBase);
      process.exit(cmd ? 1 : 0);
  }
}

let invokedAsScript = false;
if (process.argv[1]) {
  try {
    invokedAsScript = fs.realpathSync(process.argv[1]) === SELF_FILE;
  } catch {
    invokedAsScript = path.resolve(process.argv[1]) === SELF_FILE;
  }
}

if (invokedAsScript) {
  runGuardsCli();
}
