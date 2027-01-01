// With no tag, use the CLI package as the reference for a manual release.
import { readFileSync } from 'node:fs';

const places = [];
const workspaceFile = 'packages/guards-rs/Cargo.toml';
function inspect(file, read) {
  try {
    const text = readFileSync(new URL('../../' + file, import.meta.url), 'utf8');
    const add = (version, label = '') => places.push([file + label, version]);
    read(text, add);
  } catch {
    places.push([file, undefined]);
  }
}

function field(file, pattern) {
  inspect(file, (text, add) => add(text.match(pattern)?.[1]));
}

for (const dir of ['guards-cli', 'create-guards', 'guards-core', 'guards-sdk', 'mcp-guards']) {
  inspect(`packages/${dir}/package.json`, (text, add) => add(JSON.parse(text).version));
}
for (const file of ['package.json', 'gemini-extension.json', '.claude-plugin/plugin.json', '.cursor-plugin/plugin.json']) {
  inspect(file, (text, add) => add(JSON.parse(text).version));
}
inspect('.claude-plugin/marketplace.json', (text, add) => {
  const market = JSON.parse(text);
  add(market.metadata.version, ' metadata');
  add(market.plugins[0].version, ' plugin');
});
for (const file of ['server.json', 'packages/mcp-guards/server.json']) {
  inspect(file, (text, add) => {
    const server = JSON.parse(text);
    add(server.version);
    for (const pkg of server.packages) add(pkg.version, ' ' + pkg.registryType);
  });
}
for (const file of ['catalog.json', 'packages/guards-cli/catalog.json']) {
  inspect(file, (text, add) => {
    for (const pkg of JSON.parse(text).packages) {
      if (pkg.tier !== 'reference') continue;
      const version = pkg.id === 'guards-github-action' ? pkg.version.match(/^v(.+)$/)?.[1] : pkg.version;
      add(version, ' ' + pkg.id);
    }
  });
}

for (const file of ['pyproject.toml', 'packages/guards-md-py/pyproject.toml', workspaceFile]) {
  field(file, /^version\s*=\s*["']([^"']+)["']/m);
}
field('packages/guards-dotnet/Guards.Md/Guards.Md.csproj', /<Version>([^<]+)<\/Version>/);
field('packages/guards-rb/guards-md.gemspec', /spec\.version\s*=\s*["']([^"']+)["']/);
field('packages/guards-ex/mix.exs', /^\s*version:\s*"([^"]+)"/m);
field('packages/guards-cpp/include/guards.hpp', /^inline constexpr std::string_view version = "([^"]+)";/m);
field('packages/guards-md-java/pom.xml', /<artifactId>guards-md<\/artifactId>\s*<version>([^<]+)<\/version>/);

const workspace = places.find(([file]) => file === workspaceFile)[1];
for (const name of ['guards', 'guards-md', 'mcp-guards']) {
  const dir = `packages/guards-rs/crates/${name}`;
  inspect(dir + '/Cargo.toml', (text, add) => {
    add(/^version\.workspace\s*=\s*true\s*$/m.test(text) ? workspace : text.match(/^version\s*=\s*"([^"]+)"/m)?.[1]);
    if (name !== 'guards') add(text.match(/^guards\s*=\s*\{[^}]*version\s*=\s*"([^"]+)"/m)?.[1], ' guards dependency');
  });
  if (name !== 'guards') {
    inspect(dir + '/src/main.rs', (text, add) => {
      const value = text.match(/^const VERSION: &str = (.+);/m)?.[1];
      add(value === 'env!("CARGO_PKG_VERSION")' ? workspace : value?.match(/^"([^"]+)"$/)?.[1]);
    });
  }
}

field('packages/guards-cli/guards-md.mjs', /^const CLI_VERSION\s*=\s*['"]([^'"]+)['"]/m);
field('guards.go', /^const Version\s*=\s*"([^"]+)"/m);
field('packages/guards-rb/lib/guards_md.rb', /^\s*VERSION\s*=\s*"([^"]+)"/m);
field('packages/guards-php/src/Guards.php', /const VERSION\s*=\s*['"]([^'"]+)['"]/);
field('packages/guards-dotnet/Guards.Md/GuardsPolicy.cs', /const string Version\s*=\s*"([^"]+)"/);
field('packages/guards-md-java/src/main/java/md/guards/Cli.java', /final String VERSION\s*=\s*"([^"]+)"/);

// The Python commands each have their own help text and --version response.
inspect('packages/guards-md-py/guards_md.py', (text, add) => {
  const patterns = [
    [/"serverInfo":.*"version":\s*"([^"]+)"/g, 1],
    [/"--version"\):\s*print\("([^"\n]+)"\)/g, 3],
    [/(?:\{bin_base\}|guards-md) v(\S+) \(/g, 3],
  ];
  for (const [pattern, expected] of patterns) {
    const matches = [...text.matchAll(pattern)];
    if (matches.length < expected) add(undefined, ' version field');
    for (const match of matches) {
      const offset = match.index + match[0].lastIndexOf(match[1]);
      add(match[1], ':' + text.slice(0, offset).split('\n').length);
    }
  }
});

const [tag, ...extra] = process.argv.slice(2);
const expected = tag === undefined ? places[0][1] : tag.slice(1);
const plain = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/;
const wrong = [];
if (extra.length || (tag !== undefined && !tag.startsWith('v')) || !plain.test(expected)) {
  console.error('Expected a release tag of the form vX.Y.Z or no argument for a manual release.');
  process.exitCode = 1;
}
for (const [place, version] of places) {
  console.log(`${place}  ${version ?? 'missing'}`);
  if (!version || version !== expected) wrong.push(place);
}
if (wrong.length) {
  console.error(`Expected ${expected}. Check these versions:\n${wrong.join('\n')}`);
  process.exitCode = 1;
}
