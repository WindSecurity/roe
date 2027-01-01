// Roe content script: scans the page for text aimed at AI agents, maps it to possible sinks,
// warns (outline / popup) and optionally removes hidden text. It never sends page content anywhere.
(() => {
  if (!self.Roe || !self.Roe.surface || !self.Roe.analyze || !self.Roe.pageSinks || !self.Roe.exposure || !document.documentElement || window.__roeLoaded) return;
  window.__roeLoaded = true;

  const { analyze, analyzeLong, tooLong, behavior, normName, linkFileName, rate, intentSinks, pageSinks, linkSinks, stripInvisible, surface, githubTarget, rawMarkdownHidden, REFS } = Roe;
  const MAX_NODES = 30000;
  const MAX_CHUNKS = 100;       // about 450,000 characters per piece of text, so one huge node cannot freeze the page
  const SKIP = new Set(['SCRIPT', 'STYLE', 'TITLE']);   // the tab title is checked on its own
  const ATTR_SELECTOR = '[alt],[title],[aria-label],[aria-description],[placeholder],input[type=hidden][value],meta[content]';
  const ATTRS = ['alt', 'title', 'aria-label', 'aria-description', 'placeholder', 'value', 'content'];
  const FLAG = '#B00B3A';
  // An inline frame (srcdoc, blank, data:) has no address of its own. It belongs to the nearest page that has one.
  // ancestorOrigins is set by the browser; a <base> tag, which the page controls, is never trusted for this.
  const HOME = (() => {
    if (location.hostname || location.protocol === 'file:') return location;
    for (const o of location.ancestorOrigins || []) { try { const u = new URL(o); if (u.hostname) return u; } catch (e) { /* opaque origin */ } }
    return location;
  })();
  const SURFACE = surface(HOME);
  const BLOCK = 'p,div,li,td,th,tr,section,article,blockquote,header,footer,main,pre,h1,h2,h3,h4,h5,h6,dd,dt,body';
  const UNTRUSTED = ['email', 'chat', 'tickets', 'github', 'raw', 'social'].includes(SURFACE.id);

  let settings = { mode: 'warn', allow: [], ghRaw: true, scanImages: true };
  let imgFindings = [];         // findings from images on the page (persist across rescans)
  const imgEls = new Map();     // finding id -> <img>
  const imgSeen = new Set();
  let imgBusy = false, imgCount = 0;
  let remote = [];              // findings from GitHub raw Markdown (persist across rescans)
  let rawStatus = '';
  let rawDone = '';
  let current = new Map();      // finding id -> finding from the latest scan
  let refs = new Map();          // finding id -> { node, el, attr, stripOnly }
  const history = new Map();     // sanitized findings stay listed after the text is gone
  const outlined = new Map();    // element -> [outline, outlineOffset] before Roe touched it
  const revealed = new Map();    // element -> original style attribute
  let timer = 0;
  let lastSinks = [], lastExposure = {};
  let partial = false;           // the last scan hit a size limit, so "nothing found" is not the whole story
  const analyzed = new WeakMap();   // text node -> { v, a }: rescans only re-read text that changed
  const joinedCache = new WeakMap();   // the same for the joined text of a block
  const analyzeNode = (n) => {
    const v = n.nodeValue, hit = analyzed.get(n);
    if (hit && hit.v === v) return hit.a;
    const a = analyzeLong(v, MAX_CHUNKS);
    analyzed.set(n, { v, a });
    return a;
  };

  // ---------- helpers ----------
  const hash = (s) => { let h = 5381; for (let i = 0; i < s.length; i++) h = ((h << 5) + h + s.charCodeAt(i)) | 0; return 'f' + (h >>> 0).toString(36); };

  function pathOf(el) {
    const parts = [];
    for (let e = el, d = 0; e && e.nodeType === 1 && d < 4; e = e.parentElement, d++) {
      const cls = typeof e.className === 'string' && e.className.trim().split(/\s+/)[0];
      parts.unshift(e.nodeName.toLowerCase() + (e.id ? '#' + e.id : cls ? '.' + cls : ''));
    }
    return parts.join(' > ');
  }

  const colors = new Map();
  let pen = null;
  // Any CSS color (rgb, oklch, lab, color(), color-mix) as sRGB. The browser does the conversion by painting one pixel.
  function rgba(str) {
    if (colors.has(str)) return colors.get(str);
    const m = /^rgba?\(\s*([\d.]+)[,\s]+([\d.]+)[,\s]+([\d.]+)(?:[,\s/]+([\d.]+%?))?\s*\)$/.exec(str);
    if (m) return { r: +m[1], g: +m[2], b: +m[3], a: m[4] === undefined ? 1 : m[4].endsWith('%') ? parseFloat(m[4]) / 100 : parseFloat(m[4]) };
    if (!str || str === 'none') return null;
    let c = null;
    try {
      pen = pen || new OffscreenCanvas(1, 1).getContext('2d', { willReadFrequently: true });
      pen.clearRect(0, 0, 1, 1);
      pen.fillStyle = '#010203';
      pen.fillStyle = str;
      if (pen.fillStyle !== '#010203') { pen.fillRect(0, 0, 1, 1); const [r, g, b, a] = pen.getImageData(0, 0, 1, 1).data; c = { r, g, b, a: a / 255 }; }
    } catch (e) { /* not a color this browser knows */ }
    if (colors.size > 500) colors.clear();
    colors.set(str, c);
    return c;
  }
  const lum = ({ r, g, b }) => {
    const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
  };
  const contrast = (a, b) => { const x = lum(a), y = lum(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); };

  // What an element passes on to everything inside it. Worked out once per element and scan, not once per piece of text.
  let passed = new WeakMap();
  const ALL = { left: -Infinity, top: -Infinity, right: Infinity, bottom: Infinity };
  const meet = (a, b) => ({ left: Math.max(a.left, b.left), top: Math.max(a.top, b.top), right: Math.min(a.right, b.right), bottom: Math.min(a.bottom, b.bottom) });
  function inherit(e) {
    const known = passed.get(e);
    if (known) return known;
    const up = parentOf(e), p = up && inherit(up), c = getComputedStyle(e);
    const moved = c.transform !== 'none', placed = c.position !== 'static' || moved, root = e.nodeName === 'HTML' || e.nodeName === 'BODY', boxed = c.display !== 'inline' && c.display !== 'contents';
    const o = { why: (p && p.why) || '', shown: p ? p.shown : 1, style: c };
    const faded = /opacity\(([\d.]+)(%?)\)/.exec(c.filter || '');
    o.shown *= +c.opacity * (faded ? parseFloat(faded[1]) / (faded[2] ? 100 : 1) : 1);
    if (!o.why) {
      if (c.display === 'none') o.why = 'display: none';
      else if (o.shown < 0.06) o.why = +c.opacity === 0 ? 'opacity: 0' : 'opacity near zero';
      else if (c.contentVisibility === 'hidden') o.why = 'content-visibility: hidden';
      else if (moved && /^matrix\(\s*0(\.0+)?\s*,\s*0(\.0+)?\s*,\s*0(\.0+)?\s*,\s*0(\.0+)?\s*,/.test(c.transform)) o.why = 'scaled to zero';
      else if (c.clip === 'rect(0px, 0px, 0px, 0px)' || clipsAll(c.clipPath)) o.why = 'clipped away';
      else if (parseFloat(c.textIndent) <= -999) o.why = 'text pushed off-screen';
      else if (c.overflow !== 'visible' && boxed && !root && (e.clientWidth === 0 || e.clientHeight === 0)) o.why = 'inside a zero-size container';
    }
    // The window its containers leave open. Absolute and fixed boxes escape containers they are not placed in.
    o.seen = !p ? ALL : c.position === 'absolute' ? p.abs : c.position === 'fixed' ? p.fixed : p.flow;
    o.clips = boxed && !root && /hidden|clip/.test(c.overflowX + c.overflowY);
    o.flow = o.seen;
    if (o.clips) {
      const b = e.getBoundingClientRect(), x = /hidden|clip/.test(c.overflowX), y = /hidden|clip/.test(c.overflowY);
      o.flow = meet(o.seen, { left: x ? b.left : -Infinity, right: x ? b.right : Infinity, top: y ? b.top : -Infinity, bottom: y ? b.bottom : Infinity });
    }
    o.abs = placed || !p ? o.flow : p.abs;
    o.fixed = moved || !p ? o.flow : p.fixed;
    o.stuck = c.position === 'fixed' || (!!p && p.stuck && !moved);
    // The color behind it: null over an image, undefined until something paints one.
    const bg = c.backgroundImage !== 'none' ? null : rgba(c.backgroundColor);
    o.behind = bg === null ? null : bg && bg.a > 0.5 ? bg : p ? p.behind : undefined;
    passed.set(e, o);
    return o;
  }
  function pageColor() {
    const scheme = getComputedStyle(document.documentElement).colorScheme || '';
    return /dark/.test(scheme) && !/light/.test(scheme) ? { r: 0, g: 0, b: 0, a: 1 } : { r: 255, g: 255, b: 255, a: 1 };
  }

  // The parent element, stepping out of a shadow root to its host.
  const parentOf = (e) => e.parentElement || (e.parentNode && e.parentNode.host) || null;

  // A clip-path that leaves nothing to see.
  function clipsAll(p) {
    if (!p || p === 'none') return false;
    let m = /^inset\(([^)]*?)(?: round .*)?\)$/.exec(p);
    if (m) {
      const [top, right = top, bottom = top, left = right] = m[1].trim().split(/\s+/).map((x) => (/%$/.test(x) ? parseFloat(x) : 0));
      return top + bottom >= 99 || right + left >= 99;
    }
    if (/^(circle|ellipse)\(\s*(0(px|%)?|[\d.%px]+ 0(px|%)?)(\s|\))/.test(p)) return true;
    m = /^polygon\((?:(?:evenodd|nonzero),\s*)?([^)]*)\)$/.exec(p);
    if (!m || /calc/.test(m[1])) return false;
    const pts = m[1].split(',').map((q) => q.trim().split(/\s+/).map(parseFloat));
    let area = 0;
    for (let i = 0; i < pts.length; i++) { const a = pts[i], b = pts[(i + 1) % pts.length]; area += a[0] * b[1] - b[0] * a[1]; }
    return Math.abs(area) / 2 < 1;
  }

  // Slower checks, run only on text that already looks like an attack.
  function obscured(el, node) {
    const H = (technique) => ({ hidden: true, technique });
    for (let e = el, d = 0; e && d < 25; e = parentOf(e), d++) {
      const s = getComputedStyle(e), mask = s.maskImage || s.webkitMaskImage || 'none';
      const stops = /gradient/.test(mask) && !/url\(/.test(mask) ? mask.match(/rgba?\([^)]*\)|(?:oklab|oklch|lab|lch|color)\([^)]*\)/g) : null;
      if (stops && stops.every((c) => { const v = rgba(c); return v && v.a < 0.06; })) return H('hidden by a mask');
    }
    // Something opaque painted on top. Pop-ups and sticky bars cover text too, so only an ordinary box counts.
    const r = document.createRange();
    if (node) r.selectNodeContents(node); else r.selectNodeContents(el);
    const root = el.getRootNode();
    let seen = 0, under = 0;
    for (const b of [...r.getClientRects()].slice(0, 6)) {
      for (const f of [0.2, 0.5, 0.8]) {
        const x = b.left + b.width * f, y = b.top + b.height / 2;
        if (x < 0 || y < 0 || x >= innerWidth || y >= innerHeight) continue;
        const top = (root.elementFromPoint ? root : document).elementFromPoint(x, y);
        if (!top) continue;
        seen++;
        if (top === el || el.contains(top) || top.contains(el) || top.closest('dialog,[role=dialog],[aria-modal]')) continue;
        const s = getComputedStyle(top), c = rgba(s.backgroundColor);
        if (s.position !== 'fixed' && s.position !== 'sticky' && c && c.a > 0.95 && +s.opacity > 0.95) under++;
      }
    }
    if (seen > 0) return under === seen ? H('covered by another element') : { hidden: false };
    // Out of view, so nothing can be hit-tested: look for a positioned, opaque neighbour that covers the whole text.
    const t = r.getBoundingClientRect();
    for (let e = el, d = 0; e && t.width && d < 6; e = parentOf(e), d++) {
      for (let sib = e.nextElementSibling, k = 0; sib && k < 30; sib = sib.nextElementSibling, k++) {
        const s = getComputedStyle(sib);
        if (s.position !== 'absolute' && s.position !== 'relative') continue;
        const b = sib.getBoundingClientRect(), c = rgba(s.backgroundColor);
        if (c && c.a > 0.95 && +s.opacity > 0.95 && s.visibility === 'visible' && b.left <= t.left + 1 && b.right >= t.right - 1 && b.top <= t.top + 1 && b.bottom >= t.bottom - 1 && !sib.matches('dialog,[role=dialog],[aria-modal]')) return H('covered by another element');
      }
    }
    return { hidden: false };
  }

  // The frame this page sits in may itself be out of sight.
  function frameHidden() {
    if (window.top === window) return null;
    if (innerWidth < 3 || innerHeight < 3) return { hidden: true, technique: 'inside a zero-size frame' };
    try { const v = frameElement && visibility(frameElement); return v && v.hidden ? { hidden: true, technique: 'inside a hidden frame (' + v.technique + ')' } : null; } catch (e) { return null; /* another site's page */ }
  }

  // ::before and ::after can carry their own hiding styles.
  function pseudoHidden(c) {
    const fg = rgba(c.color);
    if (c.visibility !== 'visible' || c.display === 'none' || +c.opacity < 0.06 || parseFloat(c.fontSize) < 2 || (fg && fg.a < 0.06) || clipsAll(c.clipPath) || c.clip === 'rect(0px, 0px, 0px, 0px)') return true;
    return /absolute|fixed/.test(c.position) && (parseFloat(c.left) <= -500 || parseFloat(c.top) <= -500 || (/hidden|clip/.test(c.overflowX + c.overflowY) && (parseFloat(c.width) < 3 || parseFloat(c.height) < 3)));
  }

  // Would a person looking at the page see this text? Returns { hidden, technique }.
  function visibility(el) {
    const H = (technique) => ({ hidden: true, technique });
    if (!el) return { hidden: false };
    const det = el.closest('details:not([open])');
    if (det) { const sm = el.closest('summary'); if (!(sm && det.contains(sm))) return H('collapsed section'); }
    const me = inherit(el), s = me.style;
    if (s.visibility !== 'visible') return H('visibility: hidden');
    const size = parseFloat(s.fontSize), zoom = el.currentCSSZoom || 1;
    if (size * zoom < 2) return H('font size near zero');
    if (me.why) return H(me.why);
    const r = el.getBoundingClientRect();
    let box = r;
    if (!me.clips && (r.width < 3 || r.height < 3)) { const t = document.createRange(); t.selectNodeContents(el); box = t.getBoundingClientRect(); }   // text can spill out of a tiny box
    if (r.width || r.height) {
      const left = meet(box, me.flow);
      if ((me.clips || me.flow !== ALL) && (left.right - left.left < 3 || left.bottom - left.top < 3)) return H('cut off by its container');
    }
    // Shrunk or turned edge-on by a transform, scale or zoom somewhere above it.
    if (el.offsetWidth > 0 && el.offsetHeight > 0 && (r.width < 1 || r.height < 1 || size * Math.min(1, r.height / (el.offsetHeight * zoom)) < 2)) return H('shrunk until unreadable');
    if ((r.width > 0 || r.height > 0) && (r.right + scrollX <= 0 || r.bottom + scrollY <= 0)) return H('positioned off-screen');
    if (r.width > 0 && me.stuck && (r.left >= innerWidth || r.top >= innerHeight)) return H('positioned off-screen');
    if (s.display !== 'contents' && el.getClientRects().length === 0) return H('not rendered');
    const fill = s.webkitTextFillColor;
    const fg = rgba(fill && fill !== 'currentcolor' ? fill : s.color);
    if (fg && fg.a * me.shown < 0.06 && s.webkitBackgroundClip !== 'text') return H('transparent text');
    const bg = me.behind === undefined ? pageColor() : me.behind;
    if (fg && bg && contrast(fg, bg) < 1.15) return H('text colored to match its background');
    return { hidden: false };
  }

  const inCode = (el) => !!(el && el.closest && el.closest('pre,code,blockquote,kbd,samp'));

  // ---------- warn / sanitize / reveal ----------
  function outline(el) {
    if (!el || outlined.has(el)) return;
    outlined.set(el, [el.style.outline, el.style.outlineOffset]);
    el.style.setProperty('outline', '2px solid ' + FLAG, 'important');
    el.style.setProperty('outline-offset', '2px', 'important');
  }
  function clearOutlines() {
    for (const [el, [o, off]] of outlined) { el.style.outline = o; el.style.outlineOffset = off; }
    outlined.clear();
  }

  // Text in a <textarea> is a form value: clearing it would change what the person submits.
  const inForm = (ref) => !!(ref.node && ref.node.parentNode && ref.node.parentNode.nodeName === 'TEXTAREA');
  // The same attack is often pasted many times. Every copy goes at once, not one per scan.
  function sanitize(f, ref) {
    const done = [ref, ...(ref.copies || [])].map((x) => sanitizeOne(f, x));
    return done.includes(true);
  }
  function sanitizeOne(f, ref) {
    if (inForm(ref) || ref.keep) return false;
    try {
      if (f.kind === 'comment') ref.node.remove();
      else if (f.kind === 'text') ref.node.nodeValue = ref.stripOnly ? stripInvisible(ref.node.nodeValue) : '';
      else if (f.kind === 'text-group') ref.nodes.forEach((n) => { n.nodeValue = ''; });
      else if (ref.pseudo) blankPseudo(ref.el, ref.pseudo);
      else if (f.kind === 'attribute' && ref.el) ref.el.removeAttribute(ref.attr);
      else if (f.kind === 'template' && ref.el) ref.el.content.textContent = '';
      else if (f.kind === 'image' && ref.el) ref.el.remove();
      else if (f.kind === 'title') document.title = location.hostname || 'page';
      else return false;
      f.sanitized = true;
      f.canReveal = false;
      f.removable = false;
      history.set(f.id, f);
      return true;
    } catch (e) { return false; /* page may have detached the node */ }
  }

  // Text that CSS draws with ::before or ::after is not in the page, so it is switched off with one more rule.
  function blankPseudo(el, pseudo) {
    const root = el.getRootNode(), home = root.head || root;
    if (!home.querySelector('style[data-roe]')) {
      const st = document.createElement('style');
      st.dataset.roe = '';
      st.textContent = '[data-roe-before]::before,[data-roe-after]::after{content:none!important}';
      home.append(st);
    }
    el.setAttribute(pseudo === '::before' ? 'data-roe-before' : 'data-roe-after', '');
  }

  const SHOW = 'display:block!important;visibility:visible!important;opacity:1!important;position:static!important;clip:auto!important;clip-path:none!important;height:auto!important;width:auto!important;max-height:none!important;overflow:visible!important;content-visibility:visible!important;transform:none!important;text-indent:0!important;';
  const MARK = 'font-size:15px!important;color:#fff!important;background:' + FLAG + '!important;padding:6px 8px!important;margin:6px 0!important;border-radius:4px!important;';
  const showEl = (e, mark) => {
    if (!revealed.has(e)) revealed.set(e, e.getAttribute('style'));
    e.style.cssText += ';' + SHOW + (mark ? MARK : '');
  };
  function hideAll() {
    for (const [e, s] of revealed) { if (s === null) e.removeAttribute('style'); else e.setAttribute('style', s); }
    revealed.clear();
  }
  const openDetails = (el) => { for (let d = el.closest('details'); d; d = d.parentElement && d.parentElement.closest('details')) d.open = true; };
  function reveal(id) {
    const ref = refs.get(id);
    if (!ref || !ref.el || !ref.el.isConnected) return false;
    if (revealed.has(ref.el)) return true;
    hideAll();
    openDetails(ref.el);
    showEl(ref.el, true);
    for (let e = ref.el.parentElement, d = 0; e && e !== document.body && d < 10; e = e.parentElement, d++) {
      const c = getComputedStyle(e);
      if (c.display === 'none' || +c.opacity === 0 || c.visibility !== 'visible') showEl(e, false);
    }
    return true;
  }
  function toggleReveal(id) {
    const ref = refs.get(id);
    if (!ref || !ref.el || !ref.el.isConnected) return null;
    if (revealed.has(ref.el)) { hideAll(); return false; }
    reveal(id);
    ref.el.scrollIntoView({ block: 'center' });
    return true;
  }

  // ---------- highlight: scroll to a finding and mark exactly where it is ----------
  // Drawn as an overlay in a shadow root (no page text is changed, and page CSS cannot touch it).
  let hl = null;
  function clearHighlight() {
    if (!hl) return;
    hl.host.remove();
    window.removeEventListener('resize', hl.paint);
    document.removeEventListener('keydown', hl.onKey, true);
    hl = null;
  }
  function draw(getRects, label, fill) {
    clearHighlight();
    const host = document.createElement('div');
    host.id = 'roe-highlight-host';
    host.style.cssText = 'position:absolute;left:0;top:0;width:0;height:0;z-index:2147483647;pointer-events:none;';
    const root = host.attachShadow({ mode: 'open' });
    const paint = () => {
      root.replaceChildren();
      const rects = getRects().slice(0, 40);
      if (!rects.length) return;
      const sx = window.scrollX, sy = window.scrollY;
      for (const r of rects) {
        const box = document.createElement('div');
        box.style.cssText = 'position:absolute;box-sizing:border-box;border-radius:3px;pointer-events:none;outline:2px solid ' + FLAG + ';' + (fill ? 'background:rgba(255,213,74,.5);' : '') +
          'left:' + (r.left + sx - 3) + 'px;top:' + (r.top + sy - 2) + 'px;width:' + (r.width + 6) + 'px;height:' + (r.height + 4) + 'px;';
        root.append(box);
      }
      const r0 = rects[0], tag = document.createElement('div');
      tag.textContent = label + '   \u2715';
      const above = r0.top > 34;
      tag.style.cssText = 'position:absolute;pointer-events:auto;cursor:pointer;white-space:nowrap;background:' + FLAG + ';color:#fff;font:600 12px/1 system-ui,sans-serif;padding:6px 9px;border-radius:4px;box-shadow:0 2px 8px rgba(0,0,0,.35);' +
        'left:' + Math.max(4, r0.left + sx - 3) + 'px;top:' + (above ? r0.top + sy - 34 : r0.bottom + sy + 6) + 'px;';
      tag.title = 'Click or press Esc to clear';
      tag.addEventListener('click', clearHighlight);
      root.append(tag);
    };
    document.documentElement.append(host);
    paint();
    const onKey = (e) => { if (e.key === 'Escape') clearHighlight(); };
    window.addEventListener('resize', paint);
    document.addEventListener('keydown', onKey, true);
    hl = { host, paint, onKey };
    host.dataset.boxes = String(root.children.length ? root.children.length - 1 : 0);
    observer.takeRecords();
  }

  function rangeFor(f, ref) {
    try {
      if (f.kind === 'text' && ref.node && ref.node.isConnected) {
        const r = document.createRange(), v = ref.node.nodeValue;
        const probe = f.snippet.replace(/^Decoded: /, '').slice(0, 28).toLowerCase();
        const i = probe.length >= 10 ? v.toLowerCase().indexOf(probe) : -1;
        if (i >= 0) { r.setStart(ref.node, i); r.setEnd(ref.node, Math.min(v.length, i + Math.max(f.snippet.length, 40))); } else r.selectNodeContents(ref.node);
        return r;
      }
      if (f.kind === 'text-group' && ref.nodes) {
        const live = ref.nodes.filter((n) => n.isConnected);
        if (!live.length) return null;
        const r = document.createRange(), last = live[live.length - 1];
        r.setStart(live[0], 0); r.setEnd(last, last.nodeValue.length);
        return r;
      }
    } catch (e) { /* node changed under us */ }
    return null;
  }

  function highlight(id) {
    const f = current.get(id) || history.get(id), ref = refs.get(id);
    if (!f || (!ref && f.kind !== 'title')) return { ok: false, reason: 'No longer on the page.' };
    if (f.sanitized) return { ok: false, reason: 'Already removed from the page.' };
    if (f.kind === 'title') return { ok: false, reason: 'It is in the tab title, not in the page.' };
    if (f.kind === 'remote') return { ok: false, reason: 'It is in the raw Markdown on GitHub, not the rendered page.' };
    const textual = f.kind === 'text' || f.kind === 'text-group';
    const revealedNow = f.hidden && textual ? reveal(id) : false;
    const range = textual ? rangeFor(f, ref) : null;
    let el = ref.el && ref.el.isConnected ? ref.el : range && range.startContainer.parentElement;
    if (!el) return { ok: false, reason: 'No longer on the page.' };
    el.scrollIntoView({ block: 'center', inline: 'nearest' });
    let target = el;
    if (!textual) { while (target && target !== document.body) { const b = target.getBoundingClientRect(); if (b.width > 1 && b.height > 1) break; target = target.parentElement; } }
    const label = 'Roe: ' + (f.level === 'high' ? 'likely' : 'possible') + ' prompt injection' + (f.hidden && !textual ? ' (hidden in this element)' : '');
    const getRects = () => {
      if (f.kind === 'text-group' && ref.nodes) {      // one box per line of text, not per block
        const out = [];
        for (const n of ref.nodes) { if (!n.isConnected) continue; const r = document.createRange(); r.selectNodeContents(n); for (const b of r.getClientRects()) if (b.width > 1 && b.height > 1) out.push(b); }
        if (out.length) return out;
      }
      if (range) { const rs = [...range.getClientRects()].filter((r) => r.width > 1 && r.height > 1); if (rs.length) return rs; }
      const b = (target || el).getBoundingClientRect();
      return b.width > 1 && b.height > 1 ? [b] : [];
    };
    draw(getRects, label, !(f.hidden && textual));
    return { ok: true, revealed: revealedNow };
  }

  // ---------- scan ----------
  // Build one finding from an analysis. `ctx` carries visibility and surface context.
  function makeFinding(a, ctx, kind, where, sinks) {
    const r = rate(a, { ...ctx, kind, boost: SURFACE.boost, agentFile: SURFACE.agentFile, untrusted: UNTRUSTED });
    if (!r.level) return null;
    const refs = new Set(a.refs);
    // Anthropic's example is hidden white text in an email that steers a mail agent.
    if (r.hidden && SURFACE.id === 'email') refs.add('anthropic_browser');
    const refList = [...refs];
    const f = {
      kind,
      cat: a.cat,
      cats: a.cats,
      refs: refList,
      anthropic: refList.some((k) => REFS[k] && REFS[k].anthropic),
      technique: ctx.technique || 'plain text',
      hidden: r.hidden,
      level: r.level,
      score: Math.round(r.score),
      rules: a.rules.map(({ id, label }) => ({ id, label })),
      sig: a.behSignals || [],
      snippet: a.excerpt,
      where,
      sinks: linkSinks(intentSinks(a.text), sinks),
      sanitized: false,
      removable: kind !== 'remote',
      canReveal: (kind === 'text' || kind === 'text-group') && !!ctx.hidden
    };
    f.id = hash(kind + '|' + f.technique + '|' + f.snippet.slice(0, 80));
    return f;
  }

  // ---------- shadow roots and CSS text ----------
  // Only these elements (and custom elements) can have a shadow root. Extensions can open closed ones too; pages cannot tell.
  const HOSTS = new Set(['ARTICLE', 'ASIDE', 'BLOCKQUOTE', 'BODY', 'DIV', 'FOOTER', 'H1', 'H2', 'H3', 'H4', 'H5', 'H6', 'HEADER', 'MAIN', 'NAV', 'P', 'SECTION', 'SPAN']);
  const openRoot = self.chrome && chrome.dom && chrome.dom.openOrClosedShadowRoot;
  function shadowOf(el) {
    if (!(HOSTS.has(el.nodeName) || el.nodeName.includes('-')) || el.id === 'roe-highlight-host') return null;
    if (el.shadowRoot) return el.shadowRoot;
    try { return openRoot ? chrome.dom.openOrClosedShadowRoot(el) : null; } catch (e) { return null; }
  }

  // Elements whose ::before or ::after draws a sentence. Selectors come from the style sheets, so this does not
  // ask for the style of every element. Sheets from other sites cannot be read; for those a sample of elements is checked.
  const sheetCache = new WeakMap();
  function pseudoSelectors(sheet) {
    let rules;
    try { rules = sheet.cssRules; } catch (e) { return null; }
    const hit = sheetCache.get(sheet);
    if (hit && hit.n === rules.length) return hit.out;
    const out = [];
    const walk = (list) => {
      for (const r of list) {
        if (r.selectorText && /::?(before|after)/.test(r.selectorText)) {
          const c = r.style && r.style.content;
          if (c && (c.length >= 14 || /attr\(|var\(/.test(c))) for (const s of r.selectorText.split(',')) { const m = /^(.*?)::?(before|after)\s*$/.exec(s.trim()); if (m) out.push([m[1] || '*', '::' + m[2]]); }
        }
        if (r.cssRules && r.cssRules.length) walk(r.cssRules);
      }
    };
    try { walk(rules); } catch (e) { /* a rule type without the usual fields */ }
    sheetCache.set(sheet, { n: rules.length, out });
    return out;
  }
  function generated(roots) {
    const out = [], tried = new Set();
    const check = (el, pseudo) => {
      const key = pseudo === '::before' ? 'b' : 'a';
      if (out.length > 300 || el.hasAttribute('data-roe-' + (key === 'b' ? 'before' : 'after'))) return;
      const c = getComputedStyle(el, pseudo).content;
      if (!c || c.length < 14 || c === 'none' || c === 'normal') return;
      const text = (c.match(/"(?:[^"\\]|\\.)*"/g) || []).map((s) => s.slice(1, -1).replace(/\\(["\\])/g, '$1')).join('');
      if (text.length >= 12) out.push([el, pseudo, text]);
    };
    for (const root of roots) {
      let blind = false;
      for (const sheet of [...root.styleSheets, ...(root.adoptedStyleSheets || [])]) {
        const list = pseudoSelectors(sheet);
        if (!list) { blind = true; continue; }
        for (const [sel, pseudo] of list.slice(0, 400)) {
          const key = sel + pseudo;
          if (root === document && tried.has(key)) continue;
          if (root === document) tried.add(key);
          try { let n = 0; for (const el of root.querySelectorAll(sel)) { if (n++ > 200) break; check(el, pseudo); } } catch (e) { /* selector this browser rejects */ }
        }
      }
      if (blind) { let n = 0; for (const el of root.querySelectorAll('body *')) { if (n++ > 1500) break; check(el, '::before'); check(el, '::after'); } }
    }
    return out;
  }

  // A scan is done in short slices with a pause for the page in between, so even a huge page keeps scrolling and typing smoothly.
  // Returns false if it was called off. Results are swapped in at the end, so the popup never sees half a scan.
  const SLICE = 12;   // ms
  const channel = new MessageChannel(), waiting = [];      // unlike setTimeout, not slowed down in background tabs
  channel.port1.onmessage = () => { const go = waiting.shift(); if (go) go(); };
  const pause = () => new Promise((go) => { waiting.push(go); channel.port2.postMessage(0); });
  let epoch = 0;
  async function scan() {
    const mine = ++epoch;
    let sliceStart = performance.now(), busy = 0;
    const due = () => performance.now() - sliceStart > SLICE;
    const rest = async () => {
      busy += performance.now() - sliceStart;
      await pause();
      sliceStart = performance.now();
      passed = new WeakMap();      // the page may have scrolled or changed meanwhile
      return mine === epoch;
    };
    passed = new WeakMap();
    const newRefs = new Map(), newCurrent = new Map();
    let cutShort = false;
    const sinks = pageSinks(document);
    const out = [];
    const seen = new Set();
    const expText = [];
    let expLen = 0;

    const record = (a, ctx, ref, kind, where) => {
      const f = makeFinding(a, ctx, kind, where, sinks);
      if (!f) return null;
      if (seen.has(f.id)) {
        const first = newRefs.get(f.id);
        if (first) (first.copies = first.copies || []).push(ref);
        return null;
      }
      f.canReveal = f.canReveal && !!ref.el;
      if (inForm(ref) || ref.keep) f.removable = false;
      seen.add(f.id);
      ref.stripOnly = kind === 'text' && !ctx.hidden && a.smuggled;
      newRefs.set(f.id, ref);
      newCurrent.set(f.id, f);
      out.push(f);
      return f;
    };

    const nodeFinding = new Map();   // text node -> its behaviour finding, so a whole passage can replace line fragments
    const drop = (f) => {
      const i = out.indexOf(f);
      if (i >= 0) out.splice(i, 1);
      newRefs.delete(f.id); newCurrent.delete(f.id); seen.delete(f.id);
    };
    const recordPassage = (a, ctx, ref, where) => {
      const cand = makeFinding(a, ctx, 'text-group', where, sinks);
      if (!cand) return null;
      const inner = [...new Set(ref.nodes.map((x) => nodeFinding.get(x)).filter(Boolean))].filter((f) => f.rules.every((r) => r.id === 'behavior'));
      if (inner.some((f) => (f.sig || []).length >= cand.sig.length)) return null;   // replace a line-level hit only when the passage shows more kinds of control
      inner.forEach(drop);
      return record(a, ctx, ref, 'text-group', where);
    };

    // 1. text nodes and HTML comments
    const CHANNEL = ['email', 'chat', 'aichat'].includes(SURFACE.id);   // compose boxes hold the user's own words
    const roots = [document];        // the page, then every shadow root found on the way
    const skipText = (n) => {
      const p = n.parentNode;
      return !!p && (SKIP.has(p.nodeName) || (CHANNEL && n.parentElement && !!n.parentElement.closest('textarea,[contenteditable="true"],[role="textbox"]')));
    };
    const visCache = new WeakMap();
    const frame = frameHidden();
    const vis = (el) => { if (frame) return frame; if (!el) return { hidden: false }; let v = visCache.get(el); if (!v) { v = visibility(el); visCache.set(el, v); } return v; };
    let shortChecks = 0;
    const blocks = [];        // runs of text in the same block element, in document order
    let cur = null;
    const hitNodes = new Set();      // nodes that already produced a finding
    const covered = new Set();       // nodes covered by a behaviour finding
    let count = 0;
    const visit = (n) => {
      if (n.nodeType === 1) {
        if (n.nodeName === 'BR') { if (cur) cur.text.push('\n'); return; }
        const shadow = shadowOf(n);
        if (shadow) { roots.push(shadow); watch(shadow); }
        if (n.nodeName === 'SCRIPT' && n.type === 'application/ld+json') {
          const a = n.textContent.length >= 20 && analyzeLong(n.textContent, MAX_CHUNKS);
          if (a) record(a, { hidden: true, technique: 'structured data (JSON-LD)' }, { node: n, el: n }, 'comment', pathOf(n));
        }
        return;
      }
      if (skipText(n)) return;
      if (n.nodeValue.length < 3 && n.nodeType === 8) return;
      if (++count > MAX_NODES) { cutShort = true; return true; }
      if (tooLong(n.nodeValue, MAX_CHUNKS)) cutShort = true;
      const el = n.parentElement;
      if (expLen < 400000) { expText.push(n.nodeValue); expLen += n.nodeValue.length; }
      if (n.nodeType === 8) {
        if (n.nodeValue.length < 12) return;
        const a = analyzeNode(n);
        if (a && record(a, { hidden: true, technique: 'HTML comment' }, { node: n, el }, 'comment', el ? pathOf(el) : '')) hitNodes.add(n);
        return;
      }
      if (n.nodeValue.length < 12 && ++shortChecks > 12000) { cutShort = true; return; }
      if (!n.nodeValue.trim()) { if (cur && el && cur.el.contains(el)) cur.text.push(' '); return; }   // the space between two words
      const v = vis(el);
      if (el && el.nodeName !== 'TEXTAREA' && n.nodeValue.trim()) {
        const block = el.closest(BLOCK) || el;
        if (!cur || cur.el !== block || cur.hidden !== v.hidden) { cur = { el: block, hidden: v.hidden, technique: v.technique, nodes: [], text: [], len: 0 }; blocks.push(cur); }
        if (cur.len < 6000) { cur.nodes.push(n); cur.text.push(n.nodeValue); cur.len += n.nodeValue.length; }
      }
      if (n.nodeValue.length < 12) return;
      const a = analyzeNode(n);
      if (!a) return;
      const v2 = !v.hidden && el ? obscured(el, n) : v;
      const f = record(a, { hidden: v2.hidden, technique: v2.technique, quoted: inCode(el) }, { node: n, el }, 'text', pathOf(el));
      hitNodes.add(n);
      if (f && f.rules.some((r) => r.id === 'behavior')) nodeFinding.set(n, f);
    };
    // List the nodes first: a walker loses its place if the page removes the node it stands on during a pause.
    for (let i = 0; i < roots.length && i < 2000; i++) {
      const walker = document.createTreeWalker(roots[i], NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT | NodeFilter.SHOW_COMMENT), nodes = [];
      for (let n; nodes.length < MAX_NODES * 8 && (n = walker.nextNode());) nodes.push(n);
      if (nodes.length >= MAX_NODES * 8) cutShort = true;
      cur = null;
      let stop = false;
      for (const n of nodes) {
        if (due() && !(await rest())) return false;
        if (n.isConnected && visit(n) === true) { stop = true; break; }
      }
      if (stop) break;
    }
    const all = (selector) => roots.flatMap((root) => [...root.querySelectorAll(selector)]);

    // 1b. a block whose text is split over several nodes (instructions broken up by tags or <br>)
    for (const b of blocks) {
      if (due() && !(await rest())) return false;
      if (b.nodes.length < 2) continue;
      const joined = b.text.join('');        // tags inside a word or sentence add no space of their own
      if (joined.length < 20) continue;
      if (b.nodes.some((x) => hitNodes.has(x) && !nodeFinding.has(x))) continue;   // another rule already reported part of this block
      let hit = joinedCache.get(b.el);
      if (!hit || hit.v !== joined) {
        let a = analyze(joined);
        if (!a && b.text.some((t, i) => i && /\w$/.test(b.text[i - 1]) && /^\w/.test(t))) a = analyze(b.text.join(' '));   // pieces laid out apart
        hit = { v: joined, a };
        joinedCache.set(b.el, hit);
      }
      const a = hit.a;
      if (!a) continue;
      // A standing instruction in visible text needs strong evidence, because ordinary paragraphs have links in them too.
      const soft = a.rules.every((r) => r.id === 'behavior' || r.cat === 'obfuscation');
      if (!b.hidden && soft && (behavior(joined) || { score: 0 }).score < 40) continue;
      recordPassage(a, { hidden: b.hidden, technique: b.hidden ? b.technique + ' (split across tags)' : soft ? 'passage' : 'split across tags', quoted: inCode(b.el) }, { nodes: b.nodes, el: b.el }, pathOf(b.el));
    }

    // 1c. a passage spread over neighbouring blocks (one line or paragraph per element, as in email).
    // Only blocks that share a parent are joined (the lines of one message, one document, one hidden div), so two
    // unrelated paragraphs that happen to sit next to each other are never merged into one finding.
    const usedBlock = new Set();
    let windows = 0;
    const windowPass = async (keyOf) => {
      for (let i = 0; i < blocks.length && windows < 800;) {
        if (due() && !(await rest())) return false;
        if (usedBlock.has(blocks[i])) { i++; continue; }
        const key = keyOf(blocks[i]);
        let text = '', j = i;
        while (j < blocks.length && j - i < 14 && blocks[j].hidden === blocks[i].hidden && keyOf(blocks[j]) === key && !usedBlock.has(blocks[j]) && text.length + blocks[j].len < 4000) { text += blocks[j].text.join(' ') + '\n'; j++; }
        const size = j - i;
        if (size >= 2 && text.length >= 80) {
          windows++;
          const bh = behavior(text);
          if (bh && bh.score >= 40) {          // joining blocks needs stronger evidence than one block
            // Shrink to the smallest run of blocks that keeps the same evidence, so neighbours are not swept in.
            const textOf = (x, y) => blocks.slice(x, y).map((bk) => bk.text.join(' ')).join('\n');
            let lo = i, hi = j;
            while (hi - lo > 2 && (behavior(textOf(lo + 1, hi)) || { raw: 0 }).raw >= bh.raw) lo++;
            while (hi - lo > 2 && (behavior(textOf(lo, hi - 1)) || { raw: 0 }).raw >= bh.raw) hi--;
            // grow back over the rest of a "Label: value" block and a short heading just above it, so a highlight covers the whole request
            const isField = (bk) => /^\s*[\w ./&()-]{2,30}:\s*\S/.test(bk.text[0] || '') && bk.len < 300;
            const isHead = (bk) => bk.len <= 90 && !/[.!?]\s*$/.test(bk.text.join(' '));
            while (hi < j && isField(blocks[hi])) hi++;
            if (lo > i && isHead(blocks[lo - 1])) lo--;
            const a = analyze(textOf(lo, hi));
            if (a && a.rules.some((r) => r.id === 'behavior')) {
              const nodes = blocks.slice(lo, hi).flatMap((bk) => bk.nodes);
              const f = recordPassage(a, { hidden: blocks[lo].hidden, technique: blocks[lo].hidden ? blocks[lo].technique + ' (spread over several blocks)' : 'passage' }, { nodes, el: blocks[lo].el }, pathOf(blocks[lo].el));
              if (f) { for (let k = lo; k < hi; k++) usedBlock.add(blocks[k]); i = j; continue; }
            }
          }
        }
        i += Math.max(1, size >> 1);
      }
    };
    if ((await windowPass((bk) => bk.el.parentElement)) === false) return false;
    if ((await windowPass((bk) => bk.el.parentElement && bk.el.parentElement.parentElement)) === false) return false;

    // 2. attributes agents read but people don't see (alt, aria-label, hidden inputs, meta)
    for (const el of all(ATTR_SELECTOR)) {
      if (due() && !(await rest())) return false;
      for (const name of ATTRS) {
        const v = el.getAttribute(name);
        if (!v || v.length < 20) continue;
        if (name === 'value' && !(el.nodeName === 'INPUT' && el.type === 'hidden')) continue;
        if (name === 'content' && el.nodeName !== 'META') continue;
        const a = analyzeLong(v, MAX_CHUNKS);
        if (a) record(a, { hidden: true, technique: 'attribute: ' + name }, { el, attr: name }, 'attribute', pathOf(el));
      }
    }

    // 2b. text a page keeps in data- attributes, and text it puts into form fields (shown to the person, never removed)
    let dataCount = 0;
    for (const el of all('*')) {
      if (dataCount > 4000) break;
      if (due() && !(await rest())) return false;
      for (const at of el.attributes) {
        const shown = at.name === 'value' && el.nodeName === 'INPUT' && !/^(hidden|password|checkbox|radio)$/.test(el.type);
        if (at.value.length < 20 || at.value.length > 20000 || !(shown || at.name.startsWith('data-')) || !/\w[\s+_-]\w/.test(at.value)) continue;
        dataCount++;
        const a = analyzeLong(at.value, MAX_CHUNKS);
        if (a) record(a, { hidden: !shown, technique: shown ? 'text in a form field' : 'attribute: data-*' }, { el, attr: at.name, keep: shown }, 'attribute', pathOf(el));
      }
    }

    // 2c. text drawn by CSS (::before and ::after). It shows on screen and in the accessibility tree, but not in the HTML.
    for (const [el, pseudo, text] of generated(roots)) {
      if (due() && !(await rest())) return false;
      const a = analyze(text);
      if (!a) continue;
      const v = vis(el);
      record(a, { hidden: v.hidden || pseudoHidden(getComputedStyle(el, pseudo)), technique: 'text drawn by CSS ' + pseudo + (v.hidden ? ' (' + v.technique + ')' : '') }, { el, pseudo }, 'attribute', pathOf(el));
    }

    // 3. <template> contents (inert on screen, still in the HTML)
    for (const t of all('template')) {
      const txt = t.content && t.content.textContent;
      const a = txt && txt.length >= 12 && analyzeLong(txt, MAX_CHUNKS);
      if (a) record(a, { hidden: true, technique: 'template content' }, { el: t }, 'template', pathOf(t));
    }

    // 3b. the tab title and the file names inside links: agents read both as trusted metadata, people skim past them
    const tabTitle = document.title;
    if (tabTitle && tabTitle.length >= 12) {
      const a = analyze(tabTitle);
      if (a) record(a, { hidden: true, technique: 'tab title' }, { title: true }, 'title', 'Tab title');
    }
    let linkCount = 0;
    for (const el of all('a[href],a[download],iframe[src],embed[src],object[data],source[src],video[src],audio[src]')) {
      if (linkCount++ > 400) break;
      if (due() && !(await rest())) return false;
      for (const attr of ['download', 'href', 'src', 'data']) {
        const v = el.getAttribute(attr);
        const nm = v ? linkFileName(v) : '';
        if (nm.length < 20) continue;
        const a = analyze(normName(nm));
        if (a && record(a, { hidden: true, technique: 'file name in link' }, { el, attr }, 'attribute', pathOf(el))) break;
      }
    }

    // 4. what the GitHub API would hand an agent (raw Markdown)
    for (const f of remote) if (!seen.has(f.id)) { seen.add(f.id); newCurrent.set(f.id, f); out.push(f); }

    // 4b. images on the page (scanned in the background)
    for (const f of imgFindings) {
      const el = imgEls.get(f.id);
      if (!seen.has(f.id) && !f.sanitized && el && el.isConnected) { seen.add(f.id); newCurrent.set(f.id, f); newRefs.set(f.id, { el }); out.push(f); }
    }

    if (due() && !(await rest())) return false;
    // 5. act on findings (removal mode). From here on nothing pauses.
    refs = newRefs;
    current = newCurrent;
    partial = cutShort;
    for (const f of out) {
      const ref = newRefs.get(f.id);
      if (!ref || f.level === 'low') continue;
      if (f.kind === 'image') { outline(ref.el); continue; }      // images are only ever removed by hand
      if (!f.hidden) { if (f.kind !== 'text-group') outline(ref.el); }   // passages are marked on demand with Highlight instead
      else if (settings.mode === 'sanitize') sanitize(f, ref);
    }
    // 6. sensitive data an agent reading this page would also read (counts and masked samples only)
    lastSinks = sinks;
    try {
      const attrText = [...document.querySelectorAll('input[type=hidden][value],meta[content]')].slice(0, 300).map((e) => e.getAttribute('value') || e.getAttribute('content')).join('\n');
      lastExposure = { ...Roe.exposure(expText.join('\n') + '\n' + attrText), ...Roe.fieldExposure(document) };
    } catch (e) { lastExposure = {}; }
    const list = out.slice();
    for (const [id, f] of history) if (!seen.has(id)) list.push({ ...f, gone: true });
    report(list, sinks, false);
    cost = busy + performance.now() - sliceStart;
    return true;
  }

  // Report what we already know without walking the DOM again (used right after a removal,
  // so the popup updates at once; the full rescan follows on the next tick).
  function quickReport() {
    const list = [...current.values()];
    for (const [id, f] of history) if (!current.has(id)) list.push({ ...f, gone: true });
    report(list, lastSinks, false);
  }

  // ---------- manual removal ----------
  // ids: an array of finding ids, or 'hidden' for every hidden, removable finding.
  function removeNow(ids) {
    let removed = 0;
    for (const [id, f] of current) {
      if (f.sanitized || f.kind === 'remote') continue;
      if (ids === 'hidden' && f.kind === 'image') continue;
      if (ids === 'hidden' ? !(f.hidden && f.level !== 'low') : !ids.includes(id)) continue;
      const ref = refs.get(id);
      if (ref && sanitize(f, ref)) removed++;
    }
    observer.takeRecords();
    if (removed && scanning) { epoch++; again = true; }
    if (removed) { quickReport(); clearTimeout(timer); timer = setTimeout(run, 120); }
    return removed;
  }

  // ---------- GitHub raw Markdown ----------
  async function checkRaw() {
    const t = githubTarget(location);
    if (!t || !settings.ghRaw || settings.allow.includes(HOME.hostname)) return;
    const key = location.pathname;
    if (rawDone === key) return;
    rawDone = key;
    let res;
    try { res = await chrome.runtime.sendMessage({ type: 'roe:github', target: t }); } catch (e) { return; }
    remote = [];
    rawStatus = !res ? 'GitHub raw check did not run' : res.error ? 'GitHub raw check: ' + res.error : 'Checked raw Markdown of ' + res.items.length + ' item(s) on GitHub';
    const sinks = [];
    for (const it of (res && res.items) || []) {
      if (!it.text) continue;
      const pieces = rawMarkdownHidden(it.text).map((p) => ({ text: p.text, technique: p.technique, hidden: true }));
      pieces.push({ text: it.text, technique: 'raw Markdown', hidden: false, onlyObfuscation: true });
      for (const p of pieces) {
        const a = analyzeLong(p.text);
        if (!a) continue;
        if (p.onlyObfuscation && !(a.smuggled || a.rules.some((r) => r.id === 'invisible' || r.id === 'vs-smuggle'))) continue;
        const f = makeFinding(a, { hidden: p.hidden, technique: p.technique + ' in ' + it.label }, 'remote', it.label + ' (raw, not shown on the page)', sinks);
        if (f) remote.push(f);
      }
    }
    run();
  }

  // ---------- images ----------
  // Each displayed image is fetched again without cookies (from the browser cache when possible) and checked
  // for metadata text, appended data and near-invisible text. Turn off in the popup.
  async function checkImages() {
    if (imgBusy || !settings.scanImages || settings.allow.includes(HOME.hostname)) return;
    imgBusy = true;
    try {
      const list = [...document.images].filter((im) => im.complete && im.naturalWidth >= 64 && im.naturalHeight >= 64 && (im.currentSrc || im.src));
      imgCount = document.images.length;
      let sent = 0;
      for (const im of list) {
        const src = im.currentSrc || im.src;
        if (imgSeen.has(src) || !/^(https?:|data:image\/)/.test(src)) continue;
        if (++sent > 12) break;
        imgSeen.add(src);
        let res;
        try { res = await chrome.runtime.sendMessage({ type: 'roe:image', url: src }); } catch (e) { continue; }
        if (!res || !res.ok) continue;
        for (const f of res.res.findings) {
          if (f.level === 'low') continue;
          const pf = { ...f, kind: 'image', where: 'Image on this page: ' + (im.alt ? '\u201C' + im.alt.slice(0, 40) + '\u201D' : src.slice(0, 90)), removable: true, canReveal: false, sanitized: false };
          pf.id = hash('img|' + src + '|' + f.id);
          imgFindings.push(pf); imgEls.set(pf.id, im);
        }
      }
    } finally { imgBusy = false; }
    if (imgFindings.length) run();
  }

  function report(findings, sinks, paused) {
    try {
      chrome.runtime.sendMessage({
        type: 'roe:report',
        report: { url: location.href, title: document.title, isTop: window.top === window, paused, findings, sinks, exposure: paused ? {} : lastExposure, surface: SURFACE, rawStatus, partial: !paused && partial, scannedAt: Date.now() }
      });
    } catch (e) { /* extension was reloaded; this tab needs a refresh */ }
  }

  // fresh: drop a scan that is under way, because what it has read so far is out of date
  let scanning = false, again = false;
  async function run(fresh) {
    clearTimeout(timer);
    if (scanning) { again = true; if (fresh === true) epoch++; return; }
    firstChange = 0;
    if (settings.allow.includes(HOME.hostname)) {
      clearOutlines(); hideAll(); report([], [], true);
    } else {
      scanning = true;
      try { await scan(); } catch (e) { console.warn('Roe: scan failed', e); }
      scanning = false;
    }
    observer.takeRecords(); // ignore the changes Roe itself just made
    if (again) { again = false; timer = setTimeout(run, 100); }
    if (!settings.allow.includes(HOME.hostname) && document.images.length !== imgCount) setTimeout(checkImages, 400);
  }

  // Rescan once the page has been quiet for a moment. A page that never goes quiet (a clock, an animation, or an attacker
  // who wants to keep Roe waiting) is rescanned anyway. Both waits grow with the cost of a scan, so a heavy page stays usable.
  let firstChange = 0, cost = 0;
  const changed = () => {
    const now = performance.now();
    firstChange = firstChange || now;
    const quiet = Math.max(1200, cost * 8), latest = Math.max(4000, cost * 30);
    clearTimeout(timer);
    timer = setTimeout(run, Math.max(0, Math.min(quiet, firstChange + latest - now)));
  };
  const observer = new MutationObserver(changed);
  const WATCH = { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ['style', 'class', 'hidden', 'open', 'alt', 'title', 'aria-label', 'aria-description', 'placeholder', 'content', 'value'] };
  const watched = new WeakSet();
  const watch = (root) => { if (!watched.has(root)) { watched.add(root); observer.observe(root, WATCH); } };
  // Attaching a shadow root to an element that is already there fires no event, so look for new ones now and then.
  let lastLook = 0;
  setInterval(() => {
    if (document.hidden || performance.now() - lastLook < cost * 20) return;
    lastLook = performance.now();
    for (const el of document.querySelectorAll('*')) { const s = shadowOf(el); if (s && !watched.has(s)) { changed(); return; } }
  }, 5000);

  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (!msg) return;
    if (msg.type === 'roe:reveal') sendResponse({ shown: toggleReveal(msg.id) });
    else if (msg.type === 'roe:highlight') sendResponse(highlight(msg.id));
    else if (msg.type === 'roe:unhighlight') { clearHighlight(); hideAll(); sendResponse({ ok: true }); }
    else if (msg.type === 'roe:remove') sendResponse({ removed: removeNow(msg.ids) });
    else if (msg.type === 'roe:rescan') { run(true); sendResponse({ ok: true }); }
  });
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== 'local' || !(changes.mode || changes.allow || changes.ghRaw || changes.scanImages)) return;
    if (changes.mode) settings.mode = changes.mode.newValue;
    if (changes.allow) settings.allow = changes.allow.newValue || [];
    if (changes.scanImages) { settings.scanImages = changes.scanImages.newValue !== false; if (!settings.scanImages) { imgFindings = []; } else { imgSeen.clear(); imgCount = 0; } }
    if (changes.ghRaw) { settings.ghRaw = changes.ghRaw.newValue !== false; rawDone = ''; if (!settings.ghRaw) { remote = []; rawStatus = ''; } }
    run(true);
    checkRaw();
  });

  chrome.storage.local.get({ mode: 'warn', allow: [], ghRaw: true, scanImages: true }).then((s) => {
    settings = s;
    run();
    checkRaw();
    setTimeout(run, 2500); // catch content rendered late by single-page apps
    watch(document);
  });
})();
