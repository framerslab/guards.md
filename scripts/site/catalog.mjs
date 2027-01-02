#!/usr/bin/env node
// Generates site/catalog/index.html directly from catalog.json and syncs site/catalog.json.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const rawCatalog = fs.readFileSync(path.join(root, 'catalog.json'), 'utf8');
const catalog = JSON.parse(rawCatalog);

// Keep site/catalog.json byte-identical to root catalog.json.
fs.writeFileSync(path.join(root, 'site', 'catalog.json'), rawCatalog);

const esc = (s) => String(s ?? '')
  .replaceAll('&', '&amp;')
  .replaceAll('<', '&lt;')
  .replaceAll('>', '&gt;')
  .replaceAll('"', '&quot;');

// A long name may go on after a slash, a colon, a dot or an underscore. Its other parts stay whole.
const name = (s) => esc(s).split(/(?<=[\/:._])(?=\w)/).map((part) => (part.includes('-') && part.length <= 24 ? `<span class="nb">${part}</span>` : part.replace(/-(?=\w)/g, '-<wbr>'))).join('<wbr>');
const license = (s) => `<code>${esc(s).split(/(?<=-)(?=or-)/).map((part) => `<span class="nb">${part}</span>`).join('<wbr>')}</code>`;
// A command keeps its line, and its box moves sideways.
const command = (id, text, label) => `<div class="cat-cmd">
                    <pre id="${id}" tabindex="0" role="group" aria-label="${esc(label)}">${esc(text)}</pre>
                    <button type="button" class="bar-btn" data-copy-target="#${id}" aria-label="Copy: ${esc(label)}">Copy</button>
                  </div>`;

const header = fs.readFileSync(path.join(root, 'scripts', 'site', 'header.html'), 'utf8').trimEnd();
const footer = fs.readFileSync(path.join(root, 'scripts', 'site', 'footer.html'), 'utf8').trimEnd();

// The stamp on scripts and styles moves on with every release: the home page has the one that counts.
const stamp = /\?v=\d{8}[a-z]/.exec(fs.readFileSync(path.join(root, 'site', 'index.html'), 'utf8'))[0];
const pkgs = catalog.packages || [];
const comp = catalog.complementary_tools || [];
const refCount = pkgs.filter((p) => p.tier === 'reference').length;
const pluginCount = pkgs.filter((p) => p.tier !== 'reference').length;
const totalCount = pkgs.length + comp.length;

const pkgRows = pkgs.map((p, idx) => {
  const id = `cat-pkg-cmd-${idx + 1}`;
  const tierLabel = p.tier === 'reference' ? 'Reference' : (p.tier === 'optional-plugin' ? 'Optional plugin' : 'Community');
  const boundaries = (p.boundaries || []).map((b) => `<code>${esc(b)}</code>`).join(', ');
  const searchKey = `${p.package_name} ${p.id} ${p.runtime} ${p.license} ${(p.boundaries || []).join(' ')} ${p.install_command}`;
  return `              <tr role="row" data-cat-tier="${esc(p.tier)}" data-cat-search="${esc(searchKey)}">
                <th role="rowheader" scope="row">
                  <a href="${esc(p.repository)}">${name(p.package_name)}</a>
                  <span class="version">${esc(p.version)}</span>
                </th>
                <td role="cell" data-label="Kind"><span class="cell">${esc(tierLabel)} · ${license(p.license)}</span></td>
                <td role="cell" data-label="Runtime &amp; boundaries"><span class="cell">${esc(p.runtime)}<br /><span class="prose-muted">Boundaries: ${boundaries}</span></span></td>
                <td role="cell" data-label="Install">
                  ${command(id, p.install_command, `Install ${p.package_name}`)}
                </td>
              </tr>`;
}).join('\n');

const compRows = comp.map((t, idx) => {
  const id = `cat-comp-cmd-${idx + 1}`;
  const searchKey = `${t.name} ${t.id} ${t.adjacent_layer} ${t.addresses_documented_limit} ${t.license} ${t.pairing_command}`;
  return `              <tr role="row" data-cat-tier="complementary" data-cat-search="${esc(searchKey)}">
                <th role="rowheader" scope="row">
                  <a href="${esc(t.repository)}">${name(t.name)}</a>
                  <span class="version">${esc(t.version)}</span>
                </th>
                <td role="cell" data-label="License"><span class="cell">${license(t.license)}</span></td>
                <td role="cell" data-label="Adjacent layer"><span class="cell">${esc(t.adjacent_layer)}<br /><span class="prose-muted">Covers: <code>${name(t.addresses_documented_limit)}</code></span></span></td>
                <td role="cell" data-label="Pair with GUARDS.md">
                  ${command(id, t.pairing_command, `Use ${t.name}`)}
                </td>
              </tr>`;
}).join('\n');

const sampleJson = `{
  "id": "guards-swift",
  "package_name": "GuardsMD",
  "tier": "community",
  "version": "0.2.0",
  "runtime": "Swift 6.0+ package (Foundation only, macOS and Linux)",
  "license": "Apache-2.0",
  "open_source": true,
  "requires_signup": false,
  "status": "approved",
  "repository": "https://github.com/example-org/guards-swift",
  "download_url": "https://github.com/example-org/guards-swift/archive/refs/tags/v0.2.0.tar.gz",
  "boundaries": ["input", "tool_call", "tool_output", "stream_output", "memory_write"],
  "install_command": "swift package add-dependency https://github.com/example-org/guards-swift --from 0.2.0",
  "verification_command": "swift test --filter ConformanceTests"
}`;

const itemListJsonLd = JSON.stringify({
  '@context': 'https://schema.org',
  '@graph': [
    {
      '@type': 'CollectionPage',
      name: 'GUARDS.md Open Ecosystem Catalog',
      url: 'https://www.guards.md/catalog/',
      description: 'Open-source GUARDS.md reference implementations, optional guardrail plugins, complementary security tools, and Pull Request submission guide.',
      isPartOf: { '@type': 'WebSite', name: 'GUARDS.md', url: 'https://www.guards.md/' },
    },
    {
      '@type': 'BreadcrumbList',
      itemListElement: [
        { '@type': 'ListItem', position: 1, name: 'GUARDS.md', item: 'https://www.guards.md/' },
        { '@type': 'ListItem', position: 2, name: 'Catalog', item: 'https://www.guards.md/catalog/' },
      ],
    },
  ],
}, null, 2);

const html = `<!doctype html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Open ecosystem catalog: GUARDS.md packages, plugins and tools</title>
  <meta name="description" content="Browse ${totalCount} open-source GUARDS.md implementations across 10 languages, optional guardrail plugins, and complementary OSS tools, or submit an addition via Pull Request." />
  <link rel="canonical" href="https://www.guards.md/catalog/" />
  <link rel="alternate" hreflang="en" href="https://www.guards.md/catalog/" />
  <link rel="alternate" hreflang="x-default" href="https://www.guards.md/catalog/" />
  <link rel="preload" href="/fonts/atkinson-hyperlegible-next.woff2" as="font" type="font/woff2" crossorigin />
  <link rel="preload" href="/fonts/atkinson-hyperlegible-mono.woff2" as="font" type="font/woff2" crossorigin />
  <meta name="theme-color" content="#090E0B" />
  <link rel="shortcut icon" href="/favicon.ico" />
  <link rel="icon" href="/favicon.ico" sizes="16x16 32x32 48x48" type="image/x-icon" />
  <link rel="icon" type="image/png" sizes="48x48" href="/favicon-48x48.png" />
  <link rel="icon" type="image/png" sizes="96x96" href="/icon-serp-96.png" />
  <link rel="icon" type="image/png" sizes="32x32" href="/favicon-32x32.png" />
  <link rel="icon" type="image/png" sizes="16x16" href="/favicon-16x16.png" />
  <link rel="icon" type="image/png" sizes="192x192" href="/icon-192.png" />
  <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
  <link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png" />
  <link rel="manifest" href="/site.webmanifest" />
  <meta property="og:site_name" content="GUARDS.md" />
  <meta property="og:title" content="Open ecosystem catalog: GUARDS.md packages, plugins and tools" />
  <meta property="og:description" content="Browse ${totalCount} open-source GUARDS.md implementations, optional plugins, and complementary OSS tools, or open a PR to add yours." />
  <meta property="og:type" content="website" />
  <meta property="og:url" content="https://www.guards.md/catalog/" />
  <meta property="og:image" content="https://www.guards.md/og-image.png${stamp}" />
  <meta property="og:image:width" content="1200" />
  <meta property="og:image:height" content="630" />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:title" content="Open ecosystem catalog: GUARDS.md packages, plugins and tools" />
  <meta name="twitter:description" content="Browse ${totalCount} open-source GUARDS.md implementations, optional plugins, and complementary OSS tools, or open a PR to add yours." />
  <meta name="twitter:image" content="https://www.guards.md/og-image.png${stamp}" />
  <script src="/theme-init.js${stamp}"></script>
  <link rel="modulepreload" href="/ui.js${stamp}" />
  <link rel="stylesheet" href="/styles.css${stamp}" />
  <script type="application/ld+json">
${itemListJsonLd}
  </script>
</head>
<body>
${header}

  <main id="main" tabindex="-1">
    <section class="doc-section page-intro">
      <div class="wrap">
        <h1>Open ecosystem catalog</h1>
        <p class="prose">
          Every package and tool in <a href="/catalog.json"><code>catalog.json</code></a> (<code>npx <span class="nb">guards-md</span> catalog</code>) is open source under an OSI-approved license with a public repository, a direct artifact download URL, and zero signup walls.
        </p>
        <p class="prose">To add one, <a href="#submit">read what gets in</a> and open a pull request, or <a href="https://github.com/framerslab/guards.md/issues/new?template=catalog-submission.yml">propose it in an issue</a>.</p>
        <div class="gov-callout" role="note">
          <strong>Multi-party governance threshold:</strong> Once three independent implementations in this catalog pass the shared <a href="https://github.com/framerslab/guards.md/blob/master/conformance/guards-md-v1/fixtures.json">268-case conformance suite</a>, specification decisions move to a multi-party steering group and transfer to a neutral foundation (<a href="/about/">governance plan</a>).
        </div>

        <div class="cat-toolbar" role="search" aria-label="Filter catalog entries">
          <div class="cat-pills" role="group" aria-label="Category filter">
            <button type="button" class="plain-btn" data-cat-filter="all" aria-pressed="true">All (${totalCount})</button>
            <button type="button" class="plain-btn" data-cat-filter="reference">Reference (${refCount})</button>
            <button type="button" class="plain-btn" data-cat-filter="optional-plugin">Optional plugins (${pluginCount})</button>
            <button type="button" class="plain-btn" data-cat-filter="complementary">Complementary OSS (${comp.length})</button>
          </div>
          <div class="cat-search-wrap">
            <label class="visually-hidden" for="cat-search">Search catalog packages and tools</label>
            <input id="cat-search" class="cat-search-input" type="search" placeholder="Filter the catalog" autocomplete="off" spellcheck="false" />
          </div>
        </div>
        <p id="cat-count" class="prose-muted cat-count-line" aria-live="polite">${totalCount} verified open-source entries</p>
      </div>
    </section>

    <section id="packages" class="doc-section" aria-labelledby="packages-title">
      <div class="wrap">
        <h2 id="packages-title">GUARDS.md implementations and optional plugins</h2>
        <p class="prose">
          Reference packages parse <code>GUARDS.md</code> directly and pass all 268 conformance cases across Linux, macOS, and Windows (<a href="/packages/">language install matrix</a>). Optional plugins extend streaming and tool pipelines when additional classifiers or NLI checks are needed.
        </p>
        <div class="table-scroll" role="region" aria-label="Approved GUARDS.md packages and plugins">
          <table role="table" class="ruled-table stack-table cat-table">
            <thead role="rowgroup">
              <tr role="row">
                <th role="columnheader" scope="col">Package</th>
                <th role="columnheader" scope="col">Kind</th>
                <th role="columnheader" scope="col">Runtime &amp; boundaries</th>
                <th role="columnheader" scope="col">Install</th>
              </tr>
            </thead>
            <tbody role="rowgroup">
${pkgRows}
            </tbody>
          </table>
        </div>
      </div>
    </section>

    <section id="complementary" class="doc-section" aria-labelledby="complementary-title">
      <div class="wrap">
        <h2 id="complementary-title">Complementary open-source security tools</h2>
        <p class="prose">
          Deterministic file and stream hooks do not scan Git history at rest or extract person names from unstructured clinical prose. These open-source tools pair cleanly alongside <code>GUARDS.md</code> to cover those adjacent layers.
        </p>
        <div class="table-scroll" role="region" aria-label="Complementary open-source tools">
          <table role="table" class="ruled-table stack-table cat-table">
            <thead role="rowgroup">
              <tr role="row">
                <th role="columnheader" scope="col">Tool</th>
                <th role="columnheader" scope="col">License</th>
                <th role="columnheader" scope="col">Adjacent layer</th>
                <th role="columnheader" scope="col">Pair with GUARDS.md</th>
              </tr>
            </thead>
            <tbody role="rowgroup">
${compRows}
            </tbody>
          </table>
        </div>
      </div>
    </section>

    <section id="submit" class="doc-section" aria-labelledby="submit-title">
      <div class="wrap">
        <h2 id="submit-title">Add a package, agent integration, or tool via Pull Request</h2>
        <p class="prose">
          Maintainers of coding agents, MCP servers, language ports, and complementary open-source security tools can submit entries directly to <a href="https://github.com/framerslab/guards.md/blob/master/catalog.json"><code>catalog.json</code></a>.
        </p>
        <ul class="plain-list">
          <li><strong>Open-source license required:</strong> <code>Apache-2.0</code>, <code>MIT</code>, <code>BSD-2-Clause</code>, <code>BSD-3-Clause</code>, or <code>ISC</code> (<code>LGPL-2.0-or-later</code> is also accepted for out-of-process complementary CLI tools).</li>
          <li><strong>Direct public artifact:</strong> Both <code>repository</code> and <code>download_url</code> must resolve without an account wall, waitlist, or trial signup.</li>
          <li><strong>Conformance verification:</strong> Native <code>GUARDS.md</code> implementations run against <a href="https://github.com/framerslab/guards.md/blob/master/conformance/guards-md-v1/fixtures.json"><code>conformance/guards-md-v1/fixtures.json</code></a> and include a reproducible <code>verification_command</code>. Complementary tools set <code>"parses_guards_md_natively": false</code> and name <code>addresses_documented_limit</code>.</li>
        </ul>

        <div class="code-frame mt-12">
          <div class="code-head">
            <span>catalog.json entry template (packages[])</span>
            <button type="button" class="bar-btn" data-copy-target="#cat-tpl-json" aria-label="Copy catalog.json entry template">Copy</button>
          </div>
          <pre id="cat-tpl-json" class="code-body keeps-lines" tabindex="0" role="group" aria-label="catalog.json entry template">${esc(sampleJson)}</pre>
        </div>

        <p class="prose"><a href="https://github.com/framerslab/guards.md/blob/master/docs/catalog.md">docs/catalog.md</a> has every step. If you would rather not open a pull request, <a href="https://github.com/framerslab/guards.md/issues/new?template=catalog-submission.yml">propose the entry in an issue</a>.</p>
      </div>
    </section>
  </main>

${footer}
  <script type="module" src="/app.js${stamp}"></script>
  <script type="module" src="/catalog/catalog.js${stamp}"></script>
</body>
</html>
`;

fs.mkdirSync(path.join(root, 'site', 'catalog'), { recursive: true });
fs.writeFileSync(path.join(root, 'site', 'catalog', 'index.html'), html);
console.log(`site/catalog/index.html written (${pkgs.length} packages, ${comp.length} complementary tools)`);
