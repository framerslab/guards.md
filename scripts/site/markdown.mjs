// Markdown to the HTML of this site's pages, for the pages that are made from a file of the repository (docs.mjs).
// It knows what those files use: paragraphs, lists, tables, fenced code, headings, links, bold words and code.
export const escape = (text) => text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
// The name GitHub gives a heading, so that a link to a place in the file leads to the same place on the page.
export const slug = (title) => title.toLowerCase().replace(/[`*]/g, '').replace(/[^\p{L}\p{N}\s_-]/gu, '').trim().replace(/\s/g, '-');

// A flag and a word with hyphens stay whole. A longer name may go on after a slash, a dot or an underscore, and a very long one after any part.
export function code(text) {
  if (text.length <= 16 || /^-\S*$/.test(text)) return `<code class="nb">${escape(text)}</code>`;
  const shown = text.split(/(\s+)/).map((word) => {
    const flag = /^(--?[\w-]+=?)(.*)$/.exec(word);
    if (flag) return `<span class="nb">${escape(flag[1])}</span>${flag[2] ? `<wbr>${escape(flag[2])}` : ''}`;
    const parts = escape(word).split(/(?<=[/_]|\.(?=[a-z]))(?=\S{2})/);
    return parts.map((part) => (/\w-\S/.test(part) && part.length <= 26 ? `<span class="nb">${part}</span>` : /^[a-z]{18,}$/i.test(part) ? part.replace(/.{9}(?=.{6})/g, '$&<wbr>') : part)).join('<wbr>');
  }).join('');
  return `<code>${shown}</code>`;
}

// link(href) says where a link of the file leads on the site. prefix starts the ids of the code boxes.
export function markdown({ link = (href) => href, prefix, label = 'Example', names = { yaml: 'GUARDS.md', sh: 'Command', bash: 'Command', json: 'JSON', text: 'What the agent sees' } }) {
  let frames = 0;

  function inline(text) {
    const out = [];
    for (const part of text.split(/(`[^`]+`|\*\*(?:[^*]|\*(?!\*))+\*\*|\[(?:`[^`]*`|[^\]])+\]\([^)]+\))/)) {
      if (part.startsWith('`') && part.length > 1) out.push(code(part.slice(1, -1)));
      else if (part.startsWith('**') && part.length > 4) out.push(`<strong>${inline(part.slice(2, -2))}</strong>`);
      else if (/^\[.+\]\([^)]+\)$/s.test(part)) {
        const [, shown, to] = /^\[(.+)\]\(([^)]+)\)$/s.exec(part);
        out.push(`<a href="${escape(link(to))}">${inline(shown)}</a>`);
      } else out.push(escape(part).replace(/&quot;/g, '"'));
    }
    return out.join('');
  }

  const cells = (line) => line.trim().replace(/^\||\|$/g, '').split(/(?<!\\)\|/).map((cell) => cell.trim().replaceAll('\\|', '|'));
  function table(rows) {
    const [head, , ...body] = rows.map(cells);
    const out = ['        <div class="table-scroll">', '          <table role="table" class="ruled-table stack-table labels-above">', '            <thead role="rowgroup">', '              <tr role="row">',
      ...head.map((cell) => `                <th role="columnheader" scope="col">${inline(cell)}</th>`), '              </tr>', '            </thead>', '            <tbody role="rowgroup">'];
    for (const [first, ...rest] of body) {
      out.push('              <tr role="row">', `                <th role="rowheader" scope="row"><span class="cell">${inline(first)}</span></th>`);
      rest.forEach((cell, i) => out.push(`                <td role="cell" data-label="${escape(head[i + 1].replace(/`/g, ''))}"><span class="cell">${inline(cell) || 'none'}</span></td>`));
      out.push('              </tr>');
    }
    return [...out, '            </tbody>', '          </table>', '        </div>'].join('\n');
  }

  function frame(lines, kind = '', title = names[kind] || label) {
    frames += 1;
    const id = `${prefix}-${frames}`;
    return ['        <div class="code-frame">', '          <div class="code-head">', `            <span>${escape(title)}</span>`,
      `            <button type="button" class="bar-btn" data-copy-target="#${id}" aria-label="Copy: ${escape(title)}, ${frames}">Copy</button>`, '          </div>',
      `          <pre role="group" id="${id}" class="code-body keeps-lines" tabindex="0" aria-label="${escape(title)}, ${frames}">${escape(lines.join('\n')).replace(/&quot;/g, '"')}</pre>`, '        </div>'].join('\n');
  }

  function blocks(lines, { heading = (text) => slug(text) } = {}) {
    const out = [];
    for (let i = 0; i < lines.length; ) {
      const line = lines[i];
      const take = (fits) => { const from = i; while (i < lines.length && fits(lines[i], i - from)) i += 1; return lines.slice(from, i); };
      if (line.trim() === '' || line === '---') i += 1;
      else if (/^\s*```/.test(line)) {
        const kind = line.trim().slice(3).trim();
        i += 1;
        out.push(frame(take((one) => !/^\s*```/.test(one)), kind));
        i += 1;
      } else if (/^#{3,4} /.test(line)) {
        const text = line.replace(/^#+ /, '');
        out.push(`        <h3 id="${heading(text)}">${inline(text)}</h3>`);
        i += 1;
      } else if (line.startsWith('|')) out.push(table(take((one) => one.startsWith('|'))));
      else if (/^(?:- |\d+\. )/.test(line)) {
        const tag = line.startsWith('- ') ? 'ul' : 'ol';
        const items = take((one, n) => n === 0 || /^(?:- |\d+\. |\s+\S)/.test(one)).join('\n').split(/\n(?=- |\d+\. )/);
        out.push([`        <${tag} class="plain-list">`, ...items.map((one) => `          <li>${inline(one.replace(/^(?:- |\d+\. )/, '').replace(/\n\s*/g, ' '))}</li>`), `        </${tag}>`].join('\n'));
      } else out.push(`        <p>${inline(take((one, n) => one.trim() !== '' && (n === 0 || !/^(?:- |\d+\. |\||\s*```|#)/.test(one))).join(' '))}</p>`);
    }
    return out.join('\n');
  }
  return { inline, blocks, frame, table };
}
