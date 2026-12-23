const escapeHtml = (raw: string): string =>
  String(raw || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');

const renderInlineMd = (raw: string, inlineCodes: string[]): string => {
  let s = String(raw || '').replace(/`([^`\n]+)`/g, (_, code: string) => {
    const id = inlineCodes.length;
    inlineCodes.push(`<code class="md-inline-code">${escapeHtml(code)}</code>`);
    return `\x01MDIC_${id}\x02`;
  });
  s = escapeHtml(s);
  s = s.replace(
    /\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g,
    '<a class="md-link" href="$2" target="_blank" rel="noopener noreferrer">$1</a>'
  );
  s = s.replace(/\*\*\*([^*\n]+)\*\*\*/g, '<strong><em>$1</em></strong>');
  s = s.replace(/\*\*([^*\n]+)\*\*/g, '<strong>$1</strong>');
  s = s.replace(/__([^_\n]+)__/g, '<strong>$1</strong>');
  s = s.replace(/\*([^*\n]+)\*/g, '<em>$1</em>');
  s = s.replace(/~~([^~\n]+)~~/g, '<del>$1</del>');
  return s.replace(/\x01MDIC_(\d+)\x02/g, (_, idx) => inlineCodes[Number(idx)] || '');
};

const renderTable = (lines: string[], start: number, inlineCodes: string[]) => {
  const splitCells = (row: string) =>
    row.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map((c) => c.trim());
  const headers = splitCells(lines[start]);
  let html =
    '<div class="md-table-wrap"><table class="md-table"><thead><tr>' +
    headers.map((h) => `<th>${renderInlineMd(h, inlineCodes)}</th>`).join('') +
    '</tr></thead><tbody>';
  let i = start + 2;
  while (i < lines.length && /\|/.test(lines[i]) && lines[i].trim() !== '') {
    const cells = splitCells(lines[i]);
    html +=
      '<tr>' +
      headers.map((_, idx) => `<td>${renderInlineMd(cells[idx] || '', inlineCodes)}</td>`).join('') +
      '</tr>';
    i++;
  }
  return { html: `${html}</tbody></table></div>`, next: i };
};

export const renderMarkdown = (text: string): string => {
  if (!text) return '';
  const codeBlocks: string[] = [];
  const inlineCodes: string[] = [];
  const normalized = String(text)
    .replace(/\r\n?/g, '\n')
    .replace(/```([a-zA-Z0-9_+-]*)\n([\s\S]*?)```/g, (_, lang: string, code: string) => {
      const id = codeBlocks.length;
      const langLabel = escapeHtml((lang || 'text').toLowerCase());
      const cleanCode = escapeHtml(code.replace(/\n$/, ''));
      codeBlocks.push(
        `<div class="md-code-block"><div class="md-code-header">` +
          `<span class="md-code-lang">${langLabel}</span>` +
          `<button type="button" class="md-copy-btn">复制</button>` +
          `</div><pre><code>${cleanCode}</code></pre></div>`
      );
      return `\n\x01MDCB_${id}\x02\n`;
    });

  const lines = normalized.split('\n');
  const out: string[] = [];
  let i = 0;
  const isSep = (l: string) =>
    /^\s*\|?\s*:?-{2,}:?(?:\s*\|\s*:?-{2,}:?)*\s*\|?\s*$/.test(l || '');
  const isSpecial = (l: string) =>
    !l.trim() ||
    /^\x01MDCB_\d+\x02$/.test(l.trim()) ||
    /^(?:#{1,6}\s+|>\s?|[-*•]\s+|\d+\.\s+|(?:---|\*\*\*|___)\s*$)/.test(l.trim());

  while (i < lines.length) {
    const t = lines[i].trim();
    if (!t) { i++; continue; }
    const cb = t.match(/^\x01MDCB_(\d+)\x02$/);
    if (cb) { out.push(codeBlocks[Number(cb[1])] || ''); i++; continue; }
    if (/^(?:---|\*\*\*|___)$/.test(t)) { out.push('<hr class="md-hr">'); i++; continue; }
    const hd = t.match(/^(#{1,6})\s+(.+)$/);
    if (hd) {
      const lvl = Math.min(4, hd[1].length);
      out.push(`<h${lvl} class="md-h${lvl}">${renderInlineMd(hd[2], inlineCodes)}</h${lvl}>`);
      i++; continue;
    }
    if (i + 1 < lines.length && /\|/.test(lines[i]) && isSep(lines[i + 1])) {
      const tbl = renderTable(lines, i, inlineCodes);
      out.push(tbl.html); i = tbl.next; continue;
    }
    if (/^>\s?/.test(t)) {
      const q: string[] = [];
      while (i < lines.length && /^>\s?/.test(lines[i].trim())) {
        q.push(renderInlineMd(lines[i].trim().replace(/^>\s?/, ''), inlineCodes));
        i++;
      }
      out.push(`<blockquote class="md-blockquote">${q.join('<br>')}</blockquote>`);
      continue;
    }
    if (/^(?:[-*]|•)\s+/.test(t)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*(?:[-*]|•)\s+(.+)$/.test(lines[i])) {
        items.push(`<li>${renderInlineMd(lines[i].replace(/^\s*(?:[-*]|•)\s+/, ''), inlineCodes)}</li>`);
        i++;
      }
      out.push(`<ul class="md-list md-ul">${items.join('')}</ul>`);
      continue;
    }
    if (/^\d+\.\s+/.test(t)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*\d+\.\s+(.+)$/.test(lines[i])) {
        items.push(`<li>${renderInlineMd(lines[i].replace(/^\s*\d+\.\s+/, ''), inlineCodes)}</li>`);
        i++;
      }
      out.push(`<ol class="md-list md-ol">${items.join('')}</ol>`);
      continue;
    }
    const para: string[] = [];
    while (
      i < lines.length &&
      !isSpecial(lines[i]) &&
      !(i + 1 < lines.length && /\|/.test(lines[i]) && isSep(lines[i + 1]))
    ) {
      para.push(renderInlineMd(lines[i], inlineCodes));
      i++;
    }
    out.push(`<p class="md-p">${para.join('<br>')}</p>`);
  }
  return out.join('');
};
