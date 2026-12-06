// The live traffic chart of the dashboard: upload and download rate over the
// last minute, one sample a second, drawn by hand as SVG. Both lines share
// one axis (bytes per second). Text is HTML laid over the plot, so that the
// SVG can stretch to any width without stretching letters.
import { esc } from './dom.js'
import { bytesText } from './format.js'
import { t } from './i18n.js'

/** How many samples the chart shows; store.js keeps as many. */
export const chartSamples = 60

// The plot's own coordinates; it is stretched to the size it is given.
const W = 600
const H = 120

/** The smallest "round" rate (1, 2 or 5 times a power of 1024) that is not below n. */
function ceiling(n) {
  let unit = 1024 // never a scale finer than 1 KB/s: idle chatter would look like traffic
  while (unit * 1000 < n) unit *= 1024
  for (const step of [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000]) if (unit * step >= n) return unit * step
  return unit * 1024
}

const rate = (n) => `${bytesText(n)}/s`

/**
 * Builds the chart inside root and returns { update(samples) }, where samples
 * is the list kept by store.js: { up, down } in bytes per second, oldest first.
 */
export function trafficChart(root) {
  const series = [
    { key: 'down', name: t('dash.download') },
    { key: 'up', name: t('dash.upload') },
  ]
  root.innerHTML = `
    <div class="chart-head">
      <div class="label">${esc(t('dash.traffic'))}</div>
      <div class="chart-legend">
        ${series.map((s) => `<span><i class="swatch ${s.key}"></i>${esc(s.name)} <b data-now="${s.key}"></b></span>`).join('')}
      </div>
    </div>
    <div class="chart-body">
      <div class="chart-scale"><span data-scale="1"></span><span data-scale="0.5"></span><span>0</span></div>
      <div class="chart-plot" role="img">
        <svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" aria-hidden="true">
          <path class="grid" d="M0 0.5H${W}M0 ${H / 2}H${W}M0 ${H - 0.5}H${W}"/>
          ${series.map((s) => `<path class="area ${s.key}"/><path class="line ${s.key}"/>`).join('')}
        </svg>
        <div class="chart-cursor" hidden>
          <i class="hair"></i>
          ${series.map((s) => `<i class="dot ${s.key}"></i>`).join('')}
        </div>
        <div class="chart-tip" hidden></div>
      </div>
    </div>
    <div class="chart-axis"><span>${esc(t('dash.secondsAgo').replace('{n}', chartSamples))}</span><span>${esc(t('dash.now'))}</span></div>`

  const plot = root.querySelector('.chart-plot')
  const cursor = root.querySelector('.chart-cursor')
  const tip = root.querySelector('.chart-tip')
  let samples = []
  let top = 1024
  let hover = -1 // slot under the pointer, 0 = the oldest

  // Slot i of chartSamples; the newest sample sits in the last one.
  const x = (slot) => (slot / (chartSamples - 1)) * W
  const y = (value) => H - (Math.min(value, top) / top) * (H - 2) - 1

  function draw() {
    top = ceiling(Math.max(1, ...samples.map((s) => Math.max(s.up, s.down))))
    const first = chartSamples - samples.length
    for (const { key } of series) {
      const points = samples.map((s, i) => `${x(first + i).toFixed(1)} ${y(s[key]).toFixed(1)}`)
      const line = points.length ? 'M' + points.join('L') : ''
      root.querySelector(`.line.${key}`).setAttribute('d', line)
      root.querySelector(`.area.${key}`).setAttribute('d', points.length > 1 ? `${line}L${W} ${H}L${x(first).toFixed(1)} ${H}Z` : '')
      root.querySelector(`[data-now="${key}"]`).textContent = rate(samples[samples.length - 1]?.[key] ?? 0)
    }
    root.querySelector('[data-scale="1"]').textContent = rate(top)
    root.querySelector('[data-scale="0.5"]').textContent = rate(top / 2)
    const last = samples[samples.length - 1] ?? { up: 0, down: 0 }
    plot.setAttribute('aria-label', `${t('dash.traffic')}: ${t('dash.download')} ${rate(last.down)}, ${t('dash.upload')} ${rate(last.up)}`)
    point()
  }

  /** Shows the values of the slot under the pointer. */
  function point() {
    const sample = samples[hover - (chartSamples - samples.length)]
    cursor.hidden = tip.hidden = !sample
    if (!sample) return
    const left = (hover / (chartSamples - 1)) * 100
    cursor.style.left = `${left}%`
    for (const { key } of series) cursor.querySelector(`.dot.${key}`).style.top = `${(y(sample[key]) / H) * 100}%`
    const ago = chartSamples - 1 - hover
    tip.innerHTML = `
      <div class="chart-tip-time">${esc(ago === 0 ? t('dash.now') : t('dash.secondsAgo').replace('{n}', ago))}</div>
      ${series.map((s) => `<div><i class="swatch ${s.key}"></i>${esc(s.name)}<b>${esc(rate(sample[s.key]))}</b></div>`).join('')}`
    // Beside the hairline, on whichever side has the room.
    tip.style.left = left < 55 ? `calc(${left}% + 12px)` : ''
    tip.style.right = left < 55 ? '' : `calc(${100 - left}% + 12px)`
  }

  plot.addEventListener('pointermove', (e) => {
    const box = plot.getBoundingClientRect()
    hover = Math.round(((e.clientX - box.left) / box.width) * (chartSamples - 1))
    point()
  })
  plot.addEventListener('pointerleave', () => {
    hover = -1
    point()
  })

  return {
    update(next) {
      samples = next
      draw()
    },
  }
}
