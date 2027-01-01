#!/usr/bin/env node
// Writes the install table and the examples of site/packages/index.html. Each example is the one of that package's README, which
// scripts/test-readme-examples.mjs runs on every change. So the page never shows code that does not work.
//
//   node scripts/site/packages.mjs           write them
//   node scripts/site/packages.mjs --check   change nothing, exit 1 when the page says something else than the READMEs (CI)
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const read = (name) => fs.readFileSync(path.join(root, name), 'utf8').replace(/\r\n/g, '\n');
const { version } = JSON.parse(read('packages/guards-cli/package.json'));
const code = 'https://github.com/framerslab/guards.md';
const jar = `guards-md-${version}.jar`;

const languages = [
  { id: 'javascript', name: 'JavaScript, TypeScript', title: 'JavaScript and TypeScript', speaks: ['JavaScript', 'TypeScript'], from: ['packages/guards-sdk/README.md', 'js'], install: 'npm install guards-sdk',
    get: 'For Node 18 and newer, Deno, Bun, Cloudflare Workers and the browser. It needs no other package.',
    save: 'Save as example.mjs, run node example.mjs', runtime: 'Node.js 18 or newer, Deno, Bun, Cloudflare Workers, browsers',
    links: [['https://www.npmjs.com/package/guards-sdk', 'guards-sdk on npm'], ['/redaction/#stacks', 'JavaScript examples for OpenAI, Anthropic and the Vercel AI SDK']] },
  { id: 'python', name: 'Python', from: ['packages/guards-md-py/README.md', 'python'], install: 'pip install guards-md',
    get: 'For Python 3.9 and newer, tested with 3.11 to 3.13. It needs no other package. The command <code class="nb">guards-md</code> comes with it.',
    save: 'Save as example.py, run python3 example.py', runtime: 'Python 3.9 or newer',
    links: [['https://pypi.org/project/guards-md/', 'guards-md on PyPI'], [`${code}/tree/master/packages/guards-md-py`, 'Source code for Python']] },
  { id: 'go', name: 'Go', from: ['doc.go', 'go'], install: `go get guards.md@v${version}`,
    get: 'For Go 1.22 and newer, without dependencies. As a command: <code>go run guards.md/<wbr>cmd/<wbr><span class="nb">guards-md@latest</span></code>',
    save: 'In a Go module (go mod init example): save as main.go, run go run main.go', runtime: 'Go 1.22 or newer',
    links: [['https://pkg.go.dev/guards.md', 'guards.md on pkg.go.dev'], [`${code}/blob/master/guards.go`, 'Source code for Go']] },
  { id: 'rust', name: 'Rust', from: ['packages/guards-rs/crates/guards/README.md', 'rust'], install: `cargo add --git ${code} --tag v${version} guards`,
    get: 'For Rust 1.74 and newer. Its only dependency is regex-lite. Not on crates.io yet, so cargo takes it from the repository.',
    save: 'Save as src/main.rs, run cargo run', runtime: 'Rust 1.74 or newer',
    links: [[`${code}/tree/master/packages/guards-rs`, 'Source code for Rust']] },
  { id: 'java', name: 'Java, Kotlin, Scala', title: 'Java, Kotlin and Scala', speaks: ['Java', 'Kotlin', 'Scala'], from: ['packages/guards-md-java/README.md', 'java'], install: `curl -LO ${code}/releases/download/v${version}/${jar}`,
    get: 'One jar for Java 17 and newer, Kotlin, and Scala 2.13 and 3, without other libraries. Not on Maven Central yet.',
    save: `Save as Example.java beside the jar, run java -cp <span class="nb">${jar}</span> Example.java`, runtime: 'Java 17 or newer, Kotlin, Scala 2.13 and 3',
    links: [[`${code}/tree/master/packages/guards-md-java`, 'Source code for Java, with the lines for Gradle and sbt']] },
  { id: 'dotnet', name: '.NET, C#', title: '.NET and C#', speaks: ['C#'], from: ['packages/guards-dotnet/README.md', 'csharp'], install: 'dotnet add package Guards.Md',
    get: 'For .NET 8 and newer, without other packages. Tested with .NET 8.',
    save: 'Save as Program.cs in a console project, run dotnet run', runtime: '.NET 8 or newer',
    links: [['https://www.nuget.org/packages/Guards.Md', 'Guards.Md on NuGet'], [`${code}/tree/master/packages/guards-dotnet`, 'Source code for .NET']] },
  { id: 'ruby', name: 'Ruby', from: ['packages/guards-rb/README.md', 'ruby'], install: 'gem install guards-md',
    get: 'For Ruby 3.1 and newer, without other gems.',
    save: 'Save as example.rb, run ruby example.rb', runtime: 'Ruby 3.1 or newer',
    links: [['https://rubygems.org/gems/guards-md', 'guards-md on RubyGems'], [`${code}/tree/master/packages/guards-rb`, 'Source code for Ruby']] },
  { id: 'php', name: 'PHP', from: ['packages/guards-php/README.md', 'php'], install: `curl -fsSL --create-dirs -o src/Guards.php https://raw.githubusercontent.com/framerslab/guards.md/v${version}/packages/guards-php/src/Guards.php`,
    get: 'One file for PHP 8.1 and newer. Not on Packagist yet, so this puts it into your project.',
    save: 'Save as example.php beside src, run php example.php', runtime: 'PHP 8.1 or newer',
    links: [[`${code}/tree/master/packages/guards-php`, 'Source code for PHP']] },
  { id: 'cpp', name: 'C++', from: ['packages/guards-cpp/README.md', 'cpp'], install: 'curl -LO https://raw.githubusercontent.com/framerslab/guards.md/master/packages/guards-cpp/include/guards.hpp',
    get: 'One header for C++17 and newer, without other libraries. It has a C interface too.',
    save: 'Save as example.cpp beside guards.hpp, run <span class="nb">c++ -std=c++17</span> -I. example.cpp && ./a.out', runtime: 'C++17 or newer',
    links: [[`${code}/tree/master/packages/guards-cpp`, 'Source code for C++, with the lines for CMake and the C interface']] },
  { id: 'elixir', name: 'Elixir', from: ['packages/guards-ex/README.md', 'elixir'], install: `{:guards_md, github: "framerslab/guards.md", tag: "v${version}", sparse: "packages/guards-ex"}`,
    get: 'A line for <code>deps</code> in mix.exs, for Elixir 1.15 and newer, without other packages. Not on Hex yet, so Mix takes it from the repository.',
    save: 'Save as example.exs, run mix run example.exs', runtime: 'Elixir 1.15 or newer on OTP 26 or newer',
    links: [[`${code}/tree/master/packages/guards-ex`, 'Source code for Elixir, with the commands for Mix']] },
];

const escape = (s) => s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
// A flag such as --tag never breaks after its dashes, and a package's name never breaks inside. An address goes on after a slash or between the parts of its host.
const whole = (s) => s.replace(/(^|\s)(--?[a-z][\w-]*)/gi, '$1<span class="nb">$2</span>').replace(/\bguards-[\w.-]+/g, '<span class="nb">$&</span>');
const command = (s) => whole(escape(s)).replace('raw.githubusercontent.', 'raw.<wbr>githubusercontent.<wbr>').replace(/([\w.>])\/(?=[\w.<])/g, '$1/<wbr>');
function example([file, lang]) {
  const text = read(file);
  if (lang === 'go') {
    const found = /(\/\/\tpackage main\n[\s\S]*?)\n\/\/\n\/\/ Output:\n\/\/\n((?:\/\/\t.*\n)+)/.exec(text);
    if (!found) throw new Error(`${file} has no example with its output`);
    return found.slice(1).map((s) => s.replace(/^\/\/\t?/gm, '').trimEnd());
  }
  const at = text.indexOf('```' + lang + '\n');
  const found = at < 0 ? null : /^```\w+\n([\s\S]*?)\n```\s+```text\n([\s\S]*?)\n```/.exec(text.slice(at));
  if (!found) throw new Error(`${file} has no example with its output`);
  return found.slice(1);
}

// The table's words are held against the files of the packages, so that a new version cannot leave a wrong page behind.
const holds = [
  ['packages/guards-sdk/README.md', 'npm install guards-sdk'], ['packages/guards-md-py/README.md', 'pip install guards-md'], ['doc.go', `go get guards.md@v${version}`],
  ['packages/guards-rs/crates/guards/README.md', `cargo add --git ${code} --tag v${version} guards`], ['packages/guards-md-java/README.md', `curl -LO ${code}/releases/download/v${version}/${jar}`],
  ['packages/guards-dotnet/README.md', 'dotnet add package Guards.Md'], ['packages/guards-rb/README.md', 'gem install guards-md'],
  ['packages/guards-md-py/pyproject.toml', 'requires-python = ">=3.9"'], ['go.mod', 'go 1.22'], ['packages/guards-rs/Cargo.toml', 'rust-version = "1.74"'], ['packages/guards-rb/guards-md.gemspec', 'required_ruby_version = ">= 3.1"'],
  ['packages/guards-dotnet/Guards.Md/Guards.Md.csproj', '<TargetFramework>net8.0</TargetFramework>'],
  ['packages/guards-cpp/README.md', 'curl -LO https://raw.githubusercontent.com/framerslab/guards.md/master/packages/guards-cpp/include/guards.hpp'], ['packages/guards-cpp/CMakeLists.txt', 'cxx_std_17'],
];
for (const [name, words] of holds) if (!read(name).includes(words)) throw new Error(`${name} no longer says "${words}": correct the languages in this script`);
const cases = Object.values(JSON.parse(read('conformance/guards-md-v1/fixtures.json'))).filter(Array.isArray).reduce((sum, list) => sum + list.length, 0);
const examples = languages.map((l) => ({ ...l, title: l.title ?? l.name, example: example(l.from) }));
const prints = examples[0].example[1];
for (const l of examples) if (l.example[1] !== prints) throw new Error(`The example for ${l.name} prints something else than the others`);

const rows = examples.map((l) => `              <tr role="row">
                <th role="rowheader" scope="row"><a href="#${l.id}">${l.name}</a></th>
                <td role="cell" data-label="Install"><div class="copy-row"><code id="${l.id}-install">${command(l.install)}</code><button type="button" class="copy-key" data-copy-target="#${l.id}-install" aria-label="Copy the install command for ${l.title}">Copy</button></div></td>
                <td role="cell" data-label="Good to know"><span class="cell">${l.get}</span></td>
              </tr>`).join('\n');

const sections = examples.map((l) => `        <article id="${l.id}" class="lang" aria-labelledby="${l.id}-title">
          <div>
            <h3 id="${l.id}-title">${l.title}</h3>
            <p>${l.get}</p>
            <ul class="lang-links">
${l.links.map(([to, name]) => `              <li><a href="${to}">${name}</a></li>`).join('\n')}
            </ul>
          </div>
          <div class="code-frame">
            <div class="code-head">
              <span>${l.save}</span>
              <button type="button" class="bar-btn" data-copy-target="#${l.id}-example" aria-label="Copy the example for ${l.title}">Copy</button>
            </div>
            <pre id="${l.id}-example" class="code-body" tabindex="0" role="group" aria-label="Example for ${l.title}">${escape(l.example[0])}</pre>
          </div>
        </article>`).join('\n');

const file = path.join(root, 'site/packages/index.html');
const before = fs.readFileSync(file, 'utf8').replace(/\r\n/g, '\n');
let page = before;
const put = (name, text) => {
  const part = new RegExp(`(<!-- ${name}: scripts/site/packages\\.mjs writes this -->\\n)[\\s\\S]*?( *<!-- /${name} -->)`);
  if (!part.test(page)) throw new Error(`site/packages/index.html has no place for ${name}`);
  page = page.replace(part, (_all, start, end) => `${start}${text}\n${end}`);
};
if (!page.includes(`>${cases} shared test cases</a>`)) throw new Error(`The page names another number than the ${cases} shared test cases`);
if (!page.includes('<script type="application/ld+json">\n')) throw new Error('site/packages/index.html has no place for the structured data');
put('install', rows);
put('prints', `          <pre id="prints" class="code-body" tabindex="0" role="group" aria-label="What every example prints">${escape(prints)}</pre>`);
put('examples', sections);
page = page.replace(/(<script type="application\/ld\+json">\n)([\s\S]*?)(\n *<\/script>)/, (_all, start, json, end) => {
  const data = JSON.parse(json);
  const about = data['@graph'].find((x) => x['@type'] === 'WebPage');
  about.mainEntity = {
    '@type': 'ItemList',
    name: 'GUARDS.md libraries',
    itemListElement: examples.map((l, i) => ({
      '@type': 'ListItem',
      position: i + 1,
      item: {
        '@type': 'SoftwareSourceCode',
        name: `GUARDS.md for ${l.title}`,
        url: `https://www.guards.md/packages/#${l.id}`,
        programmingLanguage: l.speaks ?? l.title,
        runtimePlatform: l.runtime,
        codeRepository: code,
        license: 'https://www.apache.org/licenses/LICENSE-2.0',
      },
    })),
  };
  return start + JSON.stringify(data, null, 2).replace(/^/gm, '  ') + end;
});

if (process.argv.includes('--check')) {
  if (page !== before) {
    console.error('site/packages/index.html is not what the READMEs say. Run: node scripts/site/packages.mjs');
    process.exit(1);
  }
  console.log(`The packages page has the install commands and the ${examples.length} examples of the READMEs`);
} else {
  fs.writeFileSync(file, page);
  console.log(`site/packages/index.html: ${examples.length} languages at ${version}`);
}
