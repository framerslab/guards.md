// Run the examples exactly as printed, using local packages and a fresh directory.
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const packages = join(root, 'packages');
type ExampleLang = 'js' | 'python' | 'ruby' | 'csharp' | 'rust' | 'go' | 'java' | 'php';

const examples: ReadonlyArray<readonly [string, ExampleLang, string]> = [
  ['README.md', 'js', 'node'],
  ['packages/guards-sdk/README.md', 'js', 'node'],
  ['packages/guards-core/README.md', 'js', 'node'],
  ['packages/guards-md-py/README.md', 'python', 'python3'],
  ['packages/guards-rb/README.md', 'ruby', 'ruby'],
  ['packages/guards-dotnet/README.md', 'csharp', 'dotnet'],
  ['packages/guards-dotnet/Guards.Md/README.md', 'csharp', 'dotnet'],
  ['packages/guards-rs/crates/guards/README.md', 'rust', 'cargo'],
  ['doc.go', 'go', 'go'],
  ['packages/guards-md-java/README.md', 'java', 'java'],
  ['packages/guards-php/README.md', 'php', 'php'],
];

function extract(file: string, lang: ExampleLang): string[] {
  let text = readFileSync(join(root, file), 'utf8').replaceAll('\r\n', '\n');
  if (file === 'README.md') text = text.split('## In your own app\n')[1]?.split('\n## ')[0] ?? '';
  if (lang === 'go') {
    const match = text.match(/(\/\/\tpackage main\n[\s\S]*?)\n\/\/\n\/\/ Output:\n\/\/\n((?:\/\/\t.*\n)+)/);
    if (!match) throw new Error('Missing Go example or output');
    return match.slice(1).map(s => s.replace(/^\/\/\t?/gm, ''));
  }
  const start = text.indexOf('```' + lang + '\n');
  if (start < 0) throw new Error('Missing example');
  const match = text.slice(start).match(/^```\w+\n([\s\S]*?)\n```\s+```text\n([\s\S]*?)\n```/);
  if (!match) throw new Error('Expected a text block with the output directly below the example');
  return match.slice(1);
}

const env = {
  ...process.env, PYTHONDONTWRITEBYTECODE: '1', GOWORK: 'off', GOTOOLCHAIN: 'local',
  GOPROXY: 'off', GOSUMDB: 'off', GOTELEMETRY: 'off', CARGO_NET_OFFLINE: 'true',
  DOTNET_NOLOGO: '1', DOTNET_CLI_TELEMETRY_OPTOUT: '1', DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE: 'true',
};

function run(cwd: string, command: string, args: string[]): string {
  const result = spawnSync(command, args, { cwd, env, encoding: 'utf8', timeout: 180000 });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(result.stderr.trim() || command + ' failed');
  return result.stdout.replaceAll('\r\n', '\n').trimEnd();
}

function execute(dir: string, lang: ExampleLang, source: string): string {
  const write = (name, body) => writeFileSync(join(dir, name), body + '\n');
  switch (lang) {
    case 'js':
      mkdirSync(join(dir, 'node_modules'));
      for (const name of ['guards-sdk', 'guards-core']) {
        symlinkSync(join(packages, name), join(dir, 'node_modules', name), 'junction');
      }
      write('example.mjs', source);
      return run(dir, process.execPath, ['example.mjs']);
    case 'python':
      write('example.py', source);
      copyFileSync(join(packages, 'guards-md-py/guards_md.py'), join(dir, 'guards_md.py'));
      copyFileSync(join(packages, 'guards-md-py/guards_md_fixtures.py'), join(dir, 'guards_md_fixtures.py'));
      return run(dir, 'python3', ['example.py']);
    case 'ruby':
      write('example.rb', source);
      return run(dir, 'ruby', ['-I', join(packages, 'guards-rb/lib'), 'example.rb']);
    case 'go':
      write('go.mod', 'module example.org/demo\n\ngo 1.22\n\nrequire guards.md v0.0.0\nreplace guards.md => ' + JSON.stringify(root));
      write('main.go', source);
      return run(dir, 'go', ['run', '.']);
    case 'rust':
      mkdirSync(join(dir, 'src'));
      write('src/main.rs', source);
      write('Cargo.toml', '[package]\nname = "example"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nguards = { path = ' +
        JSON.stringify(join(packages, 'guards-rs/crates/guards')) + ' }');
      return run(dir, 'cargo', ['run', '--quiet', '--offline']);
    case 'csharp': {
      const library = join(packages, 'guards-dotnet/Guards.Md');
      for (const file of readdirSync(library).filter(f => f.endsWith('.cs'))) {
        copyFileSync(join(library, file), join(dir, file));
      }
      write('Program.cs', source);
      write('NuGet.Config', '<configuration><packageSources><clear /></packageSources></configuration>');
      write('Example.csproj', '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework>' +
        '<OutputType>Exe</OutputType><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable></PropertyGroup></Project>');
      run(dir, 'dotnet', ['build', '--nologo']);
      return run(dir, 'dotnet', ['bin/Debug/net8.0/Example.dll']);
    }
    case 'java': {
      const library = join(packages, 'guards-md-java/src/main/java/md/guards');
      write('Example.java', source);
      const files = readdirSync(library).filter(f => f.endsWith('.java')).map(f => join(library, f));
      run(dir, 'javac', ['--release', '17', '-d', '.', ...files, 'Example.java']);
      return run(dir, 'java', ['-cp', '.', 'Example']);
    }
    case 'php':
      mkdirSync(join(dir, 'src'));
      copyFileSync(join(packages, 'guards-php/src/Guards.php'), join(dir, 'src/Guards.php'));
      write('example.php', source);
      return run(dir, 'php', ['example.php']);
  }
}

for (const [file, lang, command] of examples) {
  const dir = mkdtempSync(join(tmpdir(), 'guards-example-'));
  try {
    const [source, expected] = extract(file, lang);
    const probe = spawnSync(command, [command === 'go' ? 'version' : '--version'], { env, cwd: dir, encoding: 'utf8' });
    if (probe.error?.code === 'ENOENT' || (lang === 'java' && probe.status !== 0)) {
      console.log('not here', file, '(' + command + ')');
      continue;
    }
    const output = execute(dir, lang, source);
    if (output !== expected.trimEnd()) throw new Error('Output differs from the example');
    console.log('ok', file);
  } catch (error) {
    console.error('FAIL', file, error.message);
    process.exitCode = 1;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
