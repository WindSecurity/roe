// Turns engine findings into tool results, and builds a cleaned copy of untrusted text.
import { Roe } from './engine.mjs';

const RANK = { high: 3, medium: 2, low: 1 };
const INVISIBLE_EXTRA = /[\uFE00-\uFE0F\u{E0100}-\u{E01EF}]/gu;

function summarise(findings, notes, extra = {}) {
  const sorted = [...findings].sort((a, b) => RANK[b.level] - RANK[a.level]);
  return {
    verdict: sorted.length ? sorted[0].level : 'none_detected',
    total: sorted.length,
    hidden: sorted.filter((f) => f.hidden).length,
    findings: sorted.slice(0, 30).map((f) => ({
      level: f.level, category: Roe.CATS[f.cat] || f.cat, hidden: f.hidden, technique: f.technique,
      where: f.where, rules: f.rules.map((r) => r.label), snippet: f.snippet
    })),
    notes: [...new Set(notes)].slice(0, 20),
    ...extra
  };
}

const flagged = (line) => {
  const a = Roe.analyze(line);
  return !!(a && Roe.rate(a, { hidden: false, untrusted: true, boost: 1.1 }).level);
};

// Drop flagged lines. If what is left still trips the detector (an instruction split across
// lines), return no text at all rather than a partly cleaned copy.
export function clean(text) {
  let removed = 0;
  const kept = [];
  for (const raw of text.split('\n')) {
    let bad = false;
    for (let i = 0; i < raw.length && !bad; i += 4500) bad = flagged(raw.slice(i, i + 5500));
    if (bad) { removed++; continue; }
    kept.push(Roe.stripInvisible(raw).replace(INVISIBLE_EXTRA, ''));
  }
  const out = kept.join('\n');
  for (let i = 0; i < out.length; i += 4500) {
    if (flagged(out.slice(i, i + 5500))) return { text: '', removed, withheld: true };
  }
  return { text: out, removed, withheld: false };
}

const exposure = (text) => Object.fromEntries(Object.entries(Roe.exposure(text)).map(([k, v]) => [Roe.EXPOSURE[k], v.n]));

export function scanHtml(html, label = 'document') {
  const S = { path: label, findings: [], seen: new Set(), notes: [], kind: 'File' };
  Roe.scanHtml(S, html, '');
  return { result: summarise(S.findings, S.notes, { sensitive_data: exposure(html) }), visible: S.visibleText || '' };
}

export async function scanBytes(name, bytes) {
  const r = await Roe.scanFile({ name, bytes });
  const notes = [...r.notes];
  if (['png', 'jpeg', 'gif', 'webp'].includes(r.type)) notes.push('Only image metadata and appended data were checked. Text drawn in the pixels was not read.');
  return summarise(r.findings, notes, { file_type: r.kind });
}

export async function scanText(text, name = 'text.txt') {
  const result = await scanBytes(name, new TextEncoder().encode(text));
  return { ...result, sensitive_data: exposure(text) };
}

// A fetched response: scan it and return a cleaned, readable copy.
export async function scanFetched({ bytes, contentType, url }) {
  const name = decodeURIComponent(new URL(url).pathname.split('/').pop() || '') || 'page';
  const charset = /charset=["']?([\w-]+)/i.exec(contentType)?.[1];
  const decode = () => { try { return new TextDecoder(charset || 'utf-8').decode(bytes); } catch { return new TextDecoder().decode(bytes); } };

  if (/html|xhtml|svg/i.test(contentType)) {
    const { result, visible } = scanHtml(decode(), url);
    return { ...result, content: clean(visible) };
  }
  if (/^text\/|json|xml|javascript|yaml|^$/i.test(contentType)) {
    const text = decode();
    const isMd = /\.(md|mdx|markdown)$/i.test(name) || /markdown/i.test(contentType);
    const result = await scanText(text, isMd && !/\.md/i.test(name) ? 'page.md' : name.includes('.') ? name : 'page.txt');
    return { ...result, content: clean(text.replace(/<!--[\s\S]*?(-->|$)/g, '').replace(/^\s*\[\/\/\]:\s*#.*$/gm, '')) };
  }
  const result = await scanBytes(name, bytes);
  result.notes.push('Binary content: scanned, but no readable copy is returned.');
  return { ...result, content: { text: '', removed: 0, withheld: true } };
}
