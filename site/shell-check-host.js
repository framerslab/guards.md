// What the check needs from Node, for one made-up project that is held in memory. Nothing here opens a file, starts a program or
// makes a request: a file is a text, a folder is a Map of names, and a program the check asks is not there.

const HOME = '/home/you';
const SHOP = `${HOME}/shop`;
const CHECK = `${SHOP}/.guards/deny-paths-hook.mjs`;

// What belongs to the question the check has now: its input, what it printed and its exit code.
let run = null;

// ---- process ----------------------------------------------------------------------------------------------------------------

const ENDED = { why: 'the check has given its answer' };
const print = (stream) => (text) => {
  if (run.code === undefined) run[stream] += text;
};

export const process = {
  argv: ['node', CHECK, '--agent', 'claude', '--event', 'pre'],
  env: { CLAUDE_PROJECT_DIR: SHOP, HOME, SHELL: '/bin/bash' },
  execPath: 'node',
  platform: 'linux',
  cwd: () => SHOP,
  stdout: { write: print('stdout') },
  stderr: { write: print('stderr') },
  // Nothing runs after this in Node. Here the check could catch what is thrown and go on, so only the first exit counts.
  exit(code) {
    run.code ??= code;
    throw ENDED;
  },
};

// ---- path -------------------------------------------------------------------------------------------------------------------

const namesIn = (file) => file.split('/').filter((name) => name !== '' && name !== '.');

export const path = {
  sep: '/',
  isAbsolute: (file) => file.startsWith('/'),
  normalize(file) {
    const top = file.startsWith('/') ? '/' : '';
    const names = [];
    for (const name of namesIn(file)) {
      if (name !== '..') names.push(name);
      else if (names.length > 0 && names.at(-1) !== '..') names.pop();
      else if (!top) names.push(name); // above / there is only / again
    }
    if (names.length > 0) return top + names.join('/') + (file.endsWith('/') ? '/' : '');
    return top || (file.endsWith('/') ? './' : '.');
  },
  join: (...files) => path.normalize(files.filter(Boolean).join('/')),
  resolve(...files) {
    let from = files.length - 1; // the last one that starts at the top
    while (from >= 0 && !files[from].startsWith('/')) from -= 1;
    return path.normalize([...(from < 0 ? [process.cwd()] : []), ...files.slice(Math.max(from, 0))].join('/')).replace(/(.)\/$/, '$1');
  },
  dirname(file) {
    const at = file.replace(/\/+$/, '').lastIndexOf('/');
    if (at > 0) return at === 1 && file.startsWith('/') ? '//' : file.slice(0, at);
    return file.startsWith('/') ? '/' : '.';
  },
  basename(file, end = '') {
    if (file === end) return '';
    const name = /([^/]*)\/*$/.exec(file)[1];
    return name !== end && name.endsWith(end) ? name.slice(0, name.length - end.length) : name;
  },
  relative(from, to) {
    const here = namesIn(path.resolve(from));
    const there = namesIn(path.resolve(to));
    let shared = 0;
    while (shared < here.length && here[shared] === there[shared]) shared += 1;
    return [...here.slice(shared).map(() => '..'), ...there.slice(shared)].join('/');
  },
};
path.posix = path;

// ---- Buffer: the check decodes names that are written in base64, hex and the like ---------------------------------------------

const ENCODINGS = new Map([
  ['utf8', 'utf8'], ['utf-8', 'utf8'], ['hex', 'hex'], ['base64', 'base64'], ['base64url', 'base64url'], ['ascii', 'ascii'],
  ['latin1', 'latin1'], ['binary', 'latin1'], ['utf16le', 'utf16le'], ['utf-16le', 'utf16le'], ['ucs2', 'utf16le'], ['ucs-2', 'utf16le'],
]);
const encodingOf = (name) => ENCODINGS.get(String(name).toLowerCase());
const codesOf = (text) => Array.from({ length: text.length }, (_, i) => text.charCodeAt(i));
const letters = (codes) => Array.from(codes, (code) => String.fromCharCode(code)).join('');

// Numbers above 255 are cut to their last eight bits by the array they go into.
const BYTES = {
  utf8: (text) => new TextEncoder().encode(text),
  ascii: codesOf,
  latin1: codesOf,
  utf16le: (text) => codesOf(text).flatMap((code) => [code, code >> 8]),
  hex: (text) => (/^(?:[\da-f]{2})+/i.exec(text)?.[0].match(/../g) ?? []).map((pair) => parseInt(pair, 16)),
  // Node looks at the last eight bits of a letter, takes both alphabets, leaves out what is in neither, and stops at the first =.
  base64(text) {
    const known = letters(Uint8Array.from(codesOf(text))).split('=')[0].replace(/-/g, '+').replace(/_/g, '/').replace(/[^A-Za-z\d+/]/g, '');
    return codesOf(atob(known.length % 4 === 1 ? known.slice(0, -1) : known));
  },
  base64url: (text) => BYTES.base64(text),
};
const TEXTS = {
  utf8: (bytes) => new TextDecoder('utf-8', { ignoreBOM: true }).decode(bytes),
  ascii: (bytes) => letters(bytes.map((byte) => byte & 127)),
  latin1: letters,
  utf16le: (bytes) => letters(Array.from({ length: bytes.length >> 1 }, (_, i) => bytes[2 * i] + 256 * bytes[2 * i + 1])),
  hex: (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join(''),
  base64: (bytes) => btoa(letters(bytes)),
  base64url: (bytes) => TEXTS.base64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, ''),
};

export class Buffer extends Uint8Array {
  static from(value, encoding) {
    return new Buffer(typeof value === 'string' ? BYTES[encodingOf(encoding) ?? 'utf8'](value) : value);
  }

  static isBuffer(value) {
    return value instanceof Buffer;
  }

  static isEncoding(name) {
    return encodingOf(name) !== undefined;
  }

  toString(encoding) {
    return TEXTS[encodingOf(encoding) ?? 'utf8'](this);
  }
}

// ---- Files ------------------------------------------------------------------------------------------------------------------

const failure = (code, file) => Object.assign(new Error(`${code}: ${file}`), { code });

// A file is { text }, a link is { link: where it leads }, a folder is { names: what is in it }.
const stand = (at) => ({
  isFile: () => at.text !== undefined,
  isDirectory: () => at.names !== undefined,
  isSymbolicLink: () => at.link !== undefined,
});

function folderAt(top, names) {
  let at = top;
  for (const name of names) {
    if (!at.names.has(name)) at.names.set(name, { names: new Map() });
    at = at.names.get(name);
  }
  return at;
}

// The part of Node's fs the check uses, over the files of a project: { 'src/config.ts': 'text', … }, or { link } for a link.
export function diskOf(files, closed = []) {
  const top = { names: new Map() };
  const sealed = new Set(closed.map((file) => path.resolve(SHOP, file)));
  for (const [file, held] of Object.entries(files)) {
    const names = namesIn(path.resolve(SHOP, file));
    const name = names.pop();
    folderAt(top, names).names.set(name, typeof held === 'string' ? { text: held } : held);
  }

  // What stands at a path, and that path without the links in it. A link at its end is followed unless `itself` is asked for. The names are taken one
  // by one, as a real disk does it: nosuch/.. is nowhere, and README.md/ is no file.
  const find = (file, itself = false, links = 0) => {
    const whole = file.startsWith('/') ? file : `${process.cwd()}/${file}`;
    const names = whole.split('/').filter((name) => name !== '');
    const isFolder = whole.endsWith('/');
    const way = [top]; // the folders from the top down to here
    const real = [];
    for (const [i, name] of names.entries()) {
      if (!way.at(-1).names) throw failure('ENOTDIR', file);
      if (name === '.') continue;
      if (name === '..') {
        if (way.length > 1) way.pop();
        real.pop();
        continue;
      }
      const next = way.at(-1).names.get(name);
      if (!next) throw failure('ENOENT', file);
      if (next.link !== undefined && !(itself && !isFolder && i === names.length - 1)) {
        if (links === 30) throw failure('ELOOP', file);
        const from = next.link.startsWith('/') ? next.link : `/${[...real, next.link].join('/')}`;
        return find([from, ...names.slice(i + 1)].join('/') + (isFolder ? '/' : ''), itself, links + 1);
      }
      way.push(next);
      real.push(name);
    }
    if (isFolder && !way.at(-1).names) throw failure('ENOTDIR', file);
    return { at: way.at(-1), real: `/${real.join('/')}` };
  };
  const statOf = (at) => ({ ...stand(at), size: new TextEncoder().encode(at.text ?? '').length });

  return {
    statSync: (file) => statOf(find(file).at),
    lstatSync: (file) => statOf(find(file, true).at),
    realpathSync: (file) => find(path.resolve(file)).real, // Node takes the .. out first here
    existsSync(file) {
      try {
        return Boolean(find(file));
      } catch {
        return false;
      }
    },
    readlinkSync(file) {
      const { link } = find(file, true).at;
      if (link === undefined) throw failure('EINVAL', file);
      return link;
    },
    readdirSync(file, { withFileTypes = false } = {}) {
      const { names } = find(file).at;
      if (!names) throw failure('ENOTDIR', file);
      const sorted = [...names.keys()].sort();
      return withFileTypes ? sorted.map((name) => ({ name, ...stand(names.get(name)) })) : sorted;
    },
    // 0 is the input of the program: the call the check is asked about.
    readFileSync(file) {
      if (file === 0) return run.input;
      const { text } = find(file).at;
      if (text === undefined) throw failure('EISDIR', file);
      if (sealed.has(path.resolve(file))) run.looked = true; // what a closed file holds here is made up
      return text;
    },
    writeSync: (stream, text) => process[stream === 2 ? 'stderr' : 'stdout'].write(text),
  };
}

// ---- One question -------------------------------------------------------------------------------------------------------------

const fileURLToPath = (address) => decodeURIComponent(new URL(address).pathname);

// The check gives a search pattern a limit of time this way. A page cannot stop a pattern that has begun: here the page ends the whole
// worker when an answer takes too long, and says that there is none.
const runInNewContext = (line, box) => {
  if (line !== 'out = work()') throw new Error(`The check runs another line than expected: ${line}`);
  box.out = box.work();
};

// What git may say. Neither it nor rg nor any other program is here.
const noRepository = (program) => {
  throw Object.assign(new Error(`${program} is not here`), { status: 128 });
};
// On the retry, list the project's README. An empty list can send the check back to the whole disk.
const readmeOnly = (name, args = []) => {
  if (name !== 'git' || !args.includes('ls-files') || !args.includes(SHOP) || args.includes('--')) return '';
  return args.includes('--cached') && !args.includes('--ignored') ? 'README.md\0' : '';
};

// Hands the check one command, as Claude Code does before it runs it. `program` answers in the place of the programs it asks.
function ask(runHookRuntime, disk, command, program) {
  const call = { hook_event_name: 'PreToolUse', cwd: SHOP, tool_name: 'Bash', tool_input: { command } };
  const asked = [];
  const execFileSync = (name, args) => {
    asked.push(name);
    return program(name, args);
  };
  let failed = null;
  run = { input: JSON.stringify(call), stdout: '', stderr: '', code: undefined, looked: false };
  try {
    runHookRuntime({ fs: disk, path, execFileSync, runInNewContext, fileURLToPath, importMetaUrl: `file://${CHECK}` });
  } catch (err) {
    if (err !== ENDED) failed = err;
  }
  const said = run.stderr.trim();
  if (run.code === 2 && said) return { verdict: 'refused', said, asked };
  if (run.code === 0 && /"permissionDecision":"ask"/.test(run.stdout)) return { verdict: 'asks', said: JSON.parse(run.stdout).permissionDecisionReason, asked };
  if (run.code === 0 && run.stdout === '') return { verdict: asked.length > 0 || run.looked ? 'depends' : 'through', said: '', asked };
  return { verdict: 'none', said: '', asked, failed };
}

// What the check says of a command:
//   refused  and `said` holds its own words
//   asks     a person has to say yes first, and `said` is the question
//   through  it lets the command through
//   depends  on what git or another program says of the project, or on what a closed file holds, which nobody can know here
//   none     it failed, and `failed` is the error
export function judge(runHookRuntime, disk, command) {
  const answer = ask(runHookRuntime, disk, command, noRepository);
  if (answer.verdict !== 'refused' || answer.asked.length === 0) return answer;
  // git can tell the check that rg passes over a file, because .gitignore names it. So a refusal that asked git counts only when it
  // stays one when git lists just the README.
  const stays = answer.asked.every((name) => name === 'git') && ask(runHookRuntime, disk, command, readmeOnly).verdict === 'refused';
  return stays ? answer : { ...answer, verdict: 'depends', said: '' };
}
