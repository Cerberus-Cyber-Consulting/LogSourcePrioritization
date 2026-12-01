/* Log Source Prioritization: the ATT&CK matrix as a PNG (ATT&CK view → Export PNG).
 * Draws what the view shows (scope, filters) on a canvas, always in the light palette so the picture fits a
 * document or a slide. No library: text, boxes and the Lucide icons are drawn with the Canvas 2D API.
 * MITRE's copyright designation and license are part of every picture: the ATT&CK license requires them in
 * any copy. The caller passes plain data; this file knows nothing about Alpine or the assessment.
 */
'use strict';

window.LspAttackPng = (() => {
  const SANS = 'Montserrat, system-ui, "Segoe UI", sans-serif';
  const MONO = '"JetBrains Mono", ui-monospace, monospace';
  const PAD = 32, COL_W = 172, COL_GAP = 8, CELL_GAP = 4;
  const NAME_LH = 15.6, META_LH = 14, ICON = 14;
  const MAX_SIDE = 16000; // stay well inside every browser's canvas limit

  /** The light theme's tokens, read by switching <html data-theme> for one synchronous style read (no paint in between). */
  function lightTokens() {
    const root = document.documentElement;
    const before = root.getAttribute('data-theme');
    if (before !== 'light') root.setAttribute('data-theme', 'light');
    const cs = getComputedStyle(root);
    const v = name => cs.getPropertyValue(name).trim();
    const t = {
      surface: v('--rh-surface'), text: v('--rh-text'), text2: v('--rh-text-2'), text3: v('--rh-text-3'),
      border: v('--rh-border'), strong: v('--rh-border-strong'), accent: v('--rh-accent'),
      secureFill: v('--rh-secure-fill'), secureText: v('--rh-secure-text'), warnFill: v('--rh-warn-fill'), warnText: v('--rh-warn-text'),
      active: v('--rh-st-active'), stale: v('--rh-st-stale'), missing: v('--rh-st-missing'), neutralFill: v('--rh-neutral-fill'),
    };
    if (before === null) root.removeAttribute('data-theme');
    else if (before !== 'light') root.setAttribute('data-theme', before);
    return t;
  }

  /** The same looks as .mx-cell.is-* in styles.css: fill, edge, border, dash, hatch, text colour. */
  function looks(t) {
    return {
      covered: { fill: t.secureFill, text: t.secureText, meta: t.secureText, edge: t.active, border: t.border },
      partial: { fill: t.warnFill, text: t.warnText, meta: t.warnText, edge: t.stale, border: t.stale, dashed: true },
      'not-covered': { fill: null, text: t.text2, meta: t.text3, edge: t.missing, border: t.border },
      'out-of-scope': { fill: null, text: t.text3, meta: t.text3, edge: t.strong, border: t.strong, dashed: true },
      'no-data-components': { fill: null, text: t.text3, meta: t.text3, edge: t.strong, border: t.border, hatch: t.neutralFill },
    };
  }

  const font = (weight, size, family = SANS) => `${weight} ${size}px ${family}`;

  /**
   * Word wrap to a width. A word may also break after a hyphen or slash ("Adversary-in-the-" / "Middle");
   * only a part still longer than the width is broken by characters.
   */
  function wrap(ctx, text, width) {
    const lines = [];
    let line = '';
    const fits = s => ctx.measureText(s).width <= width;
    for (const word of String(text).split(/\s+/).filter(Boolean)) {
      const parts = word.match(/[^-/]+[-/]*|[-/]+/g) ?? [word];
      parts.forEach((part, i) => {
        const glue = i === 0 && line ? ' ' : '';
        if (fits(line + glue + part)) { line += glue + part; return; }
        if (line) lines.push(line);
        let rest = part;
        while (!fits(rest) && rest.length > 1) {
          let n = rest.length - 1;
          while (n > 1 && !fits(rest.slice(0, n))) n--;
          lines.push(rest.slice(0, n));
          rest = rest.slice(n);
        }
        line = rest;
      });
    }
    if (line) lines.push(line);
    return lines.length ? lines : [''];
  }

  function rounded(ctx, x, y, w, h, r) {
    ctx.beginPath();
    if (ctx.roundRect) ctx.roundRect(x, y, w, h, r);
    else ctx.rect(x, y, w, h);
  }

  const pascal = name => String(name).replace(/(^|-)([a-z0-9])/g, (_, __, c) => c.toUpperCase());
  const num = (a, k) => Number(a[k] ?? 0);

  /** A Lucide icon (24×24, stroke 2) at x, y in the given size and colour. */
  function icon(ctx, name, x, y, size, color) {
    const node = window.lucide?.icons?.[pascal(name)];
    if (!node) return;
    ctx.save();
    ctx.translate(x, y);
    ctx.scale(size / 24, size / 24);
    ctx.strokeStyle = color;
    ctx.lineWidth = 2;
    ctx.lineCap = 'round';
    ctx.lineJoin = 'round';
    for (const [tag, a] of node) {
      if (tag === 'path') { ctx.stroke(new Path2D(a.d)); continue; }
      ctx.beginPath();
      if (tag === 'circle') ctx.arc(num(a, 'cx'), num(a, 'cy'), num(a, 'r'), 0, Math.PI * 2);
      else if (tag === 'ellipse') ctx.ellipse(num(a, 'cx'), num(a, 'cy'), num(a, 'rx'), num(a, 'ry'), 0, 0, Math.PI * 2);
      else if (tag === 'line') { ctx.moveTo(num(a, 'x1'), num(a, 'y1')); ctx.lineTo(num(a, 'x2'), num(a, 'y2')); }
      else if (tag === 'rect') { rounded(ctx, num(a, 'x'), num(a, 'y'), num(a, 'width'), num(a, 'height'), num(a, 'rx')); }
      else if (tag === 'polyline' || tag === 'polygon') {
        const p = String(a.points).trim().split(/[\s,]+/).map(Number);
        for (let i = 0; i + 1 < p.length; i += 2) (i ? ctx.lineTo : ctx.moveTo).call(ctx, p[i], p[i + 1]);
        if (tag === 'polygon') ctx.closePath();
      }
      ctx.stroke();
    }
    ctx.restore();
  }

  /** Hatch at 135°, like the .is-no-data background. */
  function hatch(ctx, x, y, w, h, color) {
    ctx.save();
    ctx.clip();
    ctx.strokeStyle = color;
    ctx.lineWidth = 2;
    for (let d = -h; d < w + h; d += 8) {
      ctx.beginPath();
      ctx.moveTo(x + d, y);
      ctx.lineTo(x + d + h, y + h);
      ctx.stroke();
    }
    ctx.restore();
  }

  /**
   * spec: { title, subtitle, summary, notes[], legend[{ state, icon, text }],
   *         columns[{ name, count, cells[{ id, name, state, icon, sub }] }], footer[] }
   * Returns a PNG blob.
   */
  async function render(spec) {
    if (document.fonts?.load) {
      await Promise.all([font(700, 12), font(600, 12), font(500, 12), font(400, 10.5, MONO)]
        .map(f => document.fonts.load(f).catch(() => null)));
    }
    const t = lightTokens();
    const look = looks(t);
    const measure = document.createElement('canvas').getContext('2d');

    const cols = Math.max(spec.columns.length, 1);
    const matrixW = cols * COL_W + (cols - 1) * COL_GAP;
    const width = Math.max(matrixW, 900) + 2 * PAD;
    const textW = width - 2 * PAD;
    const nameW = COL_W - 16 - 4 - ICON - 6;

    // Layout pass: wrap every text and sum the heights before the canvas gets its size.
    measure.font = font(600, 12);
    const columns = spec.columns.map(col => {
      measure.font = font(700, 12);
      const head = wrap(measure, col.name, COL_W - 16);
      measure.font = font(600, 12);
      const cells = col.cells.map(c => {
        const lines = wrap(measure, c.name, nameW);
        return { ...c, lines, h: 6 + lines.length * NAME_LH + 2 + META_LH + 6 };
      });
      const headH = 6 + head.length * 16 + 15 + 8 + 2 + 4;
      const h = headH + cells.reduce((s, c) => s + c.h + CELL_GAP, 0);
      return { ...col, head, headH, cells, h };
    });
    const headTitle = (() => { measure.font = font(700, 22); return wrap(measure, spec.title, textW); })();
    const sub = (() => { measure.font = font(500, 13); return wrap(measure, spec.subtitle, textW); })();
    const summary = (() => { measure.font = font(600, 14); return wrap(measure, spec.summary, textW); })();
    const notes = (() => { measure.font = font(500, 12); return (spec.notes ?? []).flatMap(n => wrap(measure, n, textW)); })();
    const footer = (() => { measure.font = font(500, 11); return (spec.footer ?? []).map(p => wrap(measure, p, textW)); })();

    const headerH = headTitle.length * 28 + 4 + sub.length * 18 + 10 + summary.length * 20 + (notes.length ? 4 + notes.length * 17 : 0) + 14 + 24 + 18;
    const matrixH = Math.max(...columns.map(c => c.h), 40);
    const footerH = 18 + footer.reduce((s, p) => s + p.length * 15 + 6, 0);
    const height = PAD + headerH + matrixH + footerH + PAD;

    const scale = Math.max(1, Math.min(2, MAX_SIDE / Math.max(width, height)));
    const canvas = document.createElement('canvas');
    canvas.width = Math.round(width * scale);
    canvas.height = Math.round(height * scale);
    const ctx = canvas.getContext('2d');
    ctx.scale(scale, scale);
    ctx.textBaseline = 'top';
    ctx.fillStyle = t.surface;
    ctx.fillRect(0, 0, width, height);

    // Header: title, tenant and scope, the counts, the filters.
    let y = PAD;
    ctx.fillStyle = t.text;
    ctx.font = font(700, 22);
    for (const l of headTitle) { ctx.fillText(l, PAD, y); y += 28; }
    y += 4;
    ctx.fillStyle = t.text2;
    ctx.font = font(500, 13);
    for (const l of sub) { ctx.fillText(l, PAD, y); y += 18; }
    y += 10;
    ctx.fillStyle = t.text;
    ctx.font = font(600, 14);
    for (const l of summary) { ctx.fillText(l, PAD, y); y += 20; }
    if (notes.length) {
      y += 4;
      ctx.fillStyle = t.text3;
      ctx.font = font(500, 12);
      for (const l of notes) { ctx.fillText(l, PAD, y); y += 17; }
    }
    y += 14;

    // Legend: the same keys as the view, icon and words, never colour alone.
    let x = PAD;
    ctx.font = font(500, 11.5);
    for (const k of spec.legend) {
      const L = look[k.state];
      const w = 8 + 12 + 4 + ctx.measureText(k.text).width + 8 + 3;
      rounded(ctx, x, y, w, 22, 11);
      ctx.fillStyle = t.surface; ctx.fill();
      if (L.fill) { ctx.fillStyle = L.fill; ctx.fill(); }
      if (L.hatch) hatch(ctx, x, y, w, 22, L.hatch);
      rounded(ctx, x + 0.5, y + 0.5, w - 1, 21, 10.5);
      ctx.setLineDash(L.dashed ? [4, 3] : []);
      ctx.strokeStyle = L.border; ctx.lineWidth = 1; ctx.stroke();
      ctx.setLineDash([]);
      ctx.fillStyle = L.edge;
      ctx.fillRect(x + 1, y + 5, 3, 12);
      icon(ctx, k.icon, x + 9, y + 5, 12, L.text);
      ctx.fillStyle = L.text;
      ctx.fillText(k.text, x + 25, y + 5);
      x += w + 8;
    }
    y += 24 + 18;

    // Matrix: tactics as columns.
    const top = y;
    columns.forEach((col, i) => {
      const cx = PAD + i * (COL_W + COL_GAP);
      let cy = top + 6;
      ctx.fillStyle = t.text;
      ctx.font = font(700, 12);
      for (const l of col.head) { ctx.fillText(l, cx + 8, cy); cy += 16; }
      ctx.fillStyle = t.text3;
      ctx.font = font(500, 11);
      ctx.fillText(col.count, cx + 8, cy + 1);
      cy += 15 + 8;
      ctx.fillStyle = t.strong;
      ctx.fillRect(cx, cy, COL_W, 2);
      cy += 2 + 4;
      for (const c of col.cells) {
        const L = look[c.state] ?? look['not-covered'];
        rounded(ctx, cx, cy, COL_W, c.h, 6);
        ctx.fillStyle = t.surface; ctx.fill();
        if (L.fill) { ctx.fillStyle = L.fill; ctx.fill(); }
        if (L.hatch) hatch(ctx, cx, cy, COL_W, c.h, L.hatch);
        rounded(ctx, cx + 0.5, cy + 0.5, COL_W - 1, c.h - 1, 5.5);
        ctx.setLineDash(L.dashed ? [4, 3] : []);
        ctx.strokeStyle = L.border; ctx.lineWidth = 1; ctx.stroke();
        ctx.setLineDash([]);
        // Left edge, 4 px, rounded on the outside like the border-left of .mx-cell.
        ctx.save();
        rounded(ctx, cx, cy, COL_W, c.h, 6);
        ctx.clip();
        ctx.fillStyle = L.edge;
        ctx.fillRect(cx, cy, 4, c.h);
        ctx.restore();
        const ix = cx + 4 + 8;
        icon(ctx, c.icon, ix, cy + 7, ICON, L.text);
        ctx.fillStyle = L.text;
        ctx.font = font(600, 12);
        let ly = cy + 6 + 1;
        for (const l of c.lines) { ctx.fillText(l, ix + ICON + 6, ly); ly += NAME_LH; }
        ctx.fillStyle = L.meta;
        ctx.globalAlpha = 0.85;
        ctx.font = font(400, 10.5, MONO);
        ctx.fillText(c.sub ? `${c.id} · ${c.sub}` : c.id, ix + ICON + 6, ly + 2);
        ctx.globalAlpha = 1;
        cy += c.h + CELL_GAP;
      }
      if (!col.cells.length) {
        ctx.fillStyle = t.text3;
        ctx.font = font(500, 12);
        ctx.fillText('—', cx + 8, cy + 4);
      }
    });

    // Footer: what "covered in theory" means, MITRE's notice and license, the attributions.
    y = top + matrixH + 18;
    ctx.fillStyle = t.border;
    ctx.fillRect(PAD, y - 10, textW, 1);
    ctx.fillStyle = t.text3;
    ctx.font = font(500, 11);
    for (const p of footer) {
      for (const l of p) { ctx.fillText(l, PAD, y); y += 15; }
      y += 6;
    }

    return new Promise((resolve, reject) =>
      canvas.toBlob(b => (b ? resolve(b) : reject(new Error('The browser could not make the PNG.'))), 'image/png'));
  }

  /** Saves a blob under a file name through a temporary link. */
  function download(blob, fileName) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }

  return { render, download };
})();
