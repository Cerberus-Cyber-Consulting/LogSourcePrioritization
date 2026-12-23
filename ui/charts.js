// Chart helpers for LogPriority. ECharts instances live here, outside Alpine state: Alpine wraps
// state in proxies, which ECharts does not tolerate.
// Look: the 'cerberus' theme (ui/brand/echarts-cerberus.js) supplies fonts, text, axes, grid lines,
// legend and tooltip chrome. Series colours come only from tokens (--rh-st-*, read at render time, so
// a theme switch re-renders with the other palette); tooltip HTML uses the .rh-sw / .rh-tt-* classes,
// never inline colours. Charts draw what the engine computed (assessment.json): no coverage maths here.
'use strict';

const RHCharts = (() => {
  const instances = new Set();
  const observers = new WeakMap();
  const token = LogPriorityCharts.token;
  LogPriorityCharts.registerTheme(echarts);

  const esc = text => echarts.format.encodeHTML(String(text ?? ''));
  const swatch = cls => `<span class="rh-sw ${cls}"></span>`;
  const fmtInt = n => Number(n ?? 0).toLocaleString('en-US');

  /**
   * The coverage statuses in stack order (one palette everywhere; lsp-ui "Charts and wording rules").
   * Not measured and unknown carry a hatch as well as their colour, so they never rest on colour alone.
   */
  const STATUS_PARTS = [
    { key: 'active', label: 'Active', token: '--rh-st-active', sw: 'st-active' },
    { key: 'configured', label: 'Configured, no data', token: '--rh-st-active', sw: 'st-configured', hatch: Math.PI / 2 },
    { key: 'stale', label: 'Stale', token: '--rh-st-stale', sw: 'st-stale' },
    { key: 'notCollected', label: 'Not collected', token: '--rh-st-missing', sw: 'st-missing' },
    { key: 'notMeasured', label: 'Not measured', token: '--rh-st-unmeasured', sw: 'st-unmeasured', hatch: Math.PI / 4 },
    { key: 'needsConfirmation', label: 'Needs confirmation', token: '--rh-st-confirm', sw: 'st-confirm' },
    { key: 'notApplicable', label: 'Not applicable', token: '--rh-st-na', sw: 'st-na' },
    { key: 'unknown', label: 'Unknown', token: '--rh-st-unknown', sw: 'st-unknown', hatch: -Math.PI / 4 },
  ];

  /** init once per element (cerberus theme, SVG renderer), replace the option, resize with the container. */
  function renderChart(el, option, onClick) {
    if (!el) return null;
    let chart = echarts.getInstanceByDom(el);
    if (!chart) {
      chart = echarts.init(el, 'cerberus', { renderer: 'svg' });
      instances.add(chart);
      const ro = new ResizeObserver(() => chart.resize());
      ro.observe(el);
      observers.set(chart, ro);
    }
    chart.setOption(option, true);
    chart.off('click');
    if (onClick) chart.on('click', onClick);
    return chart;
  }

  function dispose(chart) {
    observers.get(chart)?.disconnect();
    chart.dispose();
    instances.delete(chart);
  }

  /** Dispose charts whose element left the page (view change). */
  function disposeDetached() {
    for (const chart of [...instances]) if (!chart.getDom().isConnected) dispose(chart);
  }

  /** The theme changed: register the theme again from the new tokens and drop every chart (the next render re-creates them). */
  function retheme() {
    LogPriorityCharts.registerTheme(echarts);
    for (const chart of [...instances]) dispose(chart);
  }

  // Motion 120–200 ms (brand); tooltips stay inside the chart.
  const base = () => ({ animationDuration: 200, tooltip: { confine: true } });
  const shadowPointer = () => ({ type: 'shadow', shadowStyle: { color: token('--rh-hover') } });

  /**
   * Horizontal stacked bars of coverage statuses, one row per layer or domain.
   * rows: [{ label, sub, short, values: { active, stale, notCollected, ... }, muted, strong }]
   * parts: keys of STATUS_PARTS to draw (a part that is zero in every row stays out of the legend).
   * onPick(rowIndex, partKey): a click on a segment.
   * Bars ≤ 20px, a 2px surface gap between segments (1px border on each side), a 4px rounded data
   * end and a square baseline (dataviz marks spec); the counts sit in the row label, never on segments.
   */
  /** Pixels per row of statusBars: the 18px bar plus a two-line label (16 + 14) and space between rows. */
  const ROW_HEIGHT = 46;

  function statusBars(el, rows, partKeys, onPick, { ariaLabel } = {}) {
    if (!el) return null;
    const parts = STATUS_PARTS.filter(p => partKeys.includes(p.key) && rows.some(r => (r.values[p.key] ?? 0) > 0));
    // The height follows the rows: every row keeps room for its two-line label (name and figures), so labels
    // never overlap or drift from their bar when compared profiles add rows.
    const top = parts.length > 5 ? 62 : 40;
    el.style.height = `${top + rows.length * ROW_HEIGHT + 26}px`;
    const surface = token('--rh-surface');
    const text = token('--rh-text');
    const text3 = token('--rh-text-3');
    const lastPart = rows.map(r => {
      for (let i = parts.length - 1; i >= 0; i--) if ((r.values[parts[i].key] ?? 0) > 0) return parts[i].key;
      return null;
    });
    if (ariaLabel) {
      el.setAttribute('role', 'img');
      el.setAttribute('aria-label', ariaLabel);
    }
    const option = {
      ...base(),
      // A fixed label gutter: ECharts under-measures two-line rich labels with containLabel and clips them.
      // Six or more legend items wrap to a second line in a half-width panel: room for it.
      grid: { left: 236, right: 24, top, bottom: 26, containLabel: false },
      legend: { top: 0, left: 0, data: parts.map(p => p.label), selectedMode: false },
      tooltip: {
        trigger: 'axis', confine: true, axisPointer: shadowPointer(),
        formatter: items => {
          const row = rows[items[0].dataIndex];
          const lines = parts.filter(p => (row.values[p.key] ?? 0) > 0)
            .map(p => `${swatch(p.sw)}${esc(p.label)} <b>${fmtInt(row.values[p.key])}</b>`);
          return `<b>${esc(row.label)}</b><br>${lines.join('<br>') || '<span class="rh-tt-muted">no tables</span>'}`
            + (row.sub ? `<br><span class="rh-tt-muted">${esc(row.sub)}</span>` : '');
        },
      },
      xAxis: { type: 'value', minInterval: 1, axisLine: { show: false } },
      yAxis: {
        type: 'category', inverse: true, data: rows.map(r => r.label),
        axisLine: { show: false },
        axisLabel: {
          width: 226, overflow: 'truncate', margin: 10,
          formatter: (value, index) => {
            const r = rows[index];
            // The short text when the row has one (rows: { short }); the tooltip shows the full sub.
            return `{${r.strong ? 'strong' : r.muted ? 'muted' : 'name'}|${value}}\n{sub|${r.short ?? r.sub ?? ''}}`;
          },
          rich: {
            name: { color: text, fontWeight: 600, fontSize: 12, lineHeight: 16 },
            strong: { color: text, fontWeight: 800, fontSize: 12, lineHeight: 16 },
            muted: { color: text3, fontWeight: 500, fontSize: 12, lineHeight: 16 },
            sub: { color: text3, fontSize: 11, lineHeight: 14 },
          },
        },
      },
      series: parts.map(p => ({
        name: p.label, type: 'bar', stack: 'total', barWidth: 18,
        itemStyle: {
          color: token(p.token), borderColor: surface, borderWidth: 1,
          ...(p.hatch ? { decal: { symbol: 'rect', symbolSize: 1, dashArrayX: [1, 0], dashArrayY: [2, 3], rotation: p.hatch, color: surface } } : {}),
        },
        emphasis: { focus: 'series' },
        cursor: onPick ? 'pointer' : 'default',
        data: rows.map((r, i) => ({
          value: r.values[p.key] ?? 0,
          itemStyle: lastPart[i] === p.key ? { borderRadius: [0, 4, 4, 0] } : undefined,
        })),
      })),
    };
    const byLabel = Object.fromEntries(parts.map(p => [p.label, p.key]));
    return renderChart(el, option, onPick ? params => onPick(params.dataIndex, byLabel[params.seriesName]) : null);
  }

  return { renderChart, disposeDetached, retheme, base, shadowPointer, statusBars, STATUS_PARTS, esc, swatch };
})();
