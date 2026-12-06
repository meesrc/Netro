import { esc, icon, refs } from '../dom.js'
import { clock } from '../format.js'
import { t } from '../i18n.js'
import { clearLogs, state } from '../store.js'

const lineHTML = (e) => `
  <div class="log-line ${esc(e.level)}">
    <span class="log-time">${clock(e.time)}</span>
    <span class="log-level">${esc(e.level)}</span>
    <span class="log-msg">${esc(e.message)}</span>
  </div>`

export function mount(root) {
  root.innerHTML = `
    <div class="page logs-page">
      <header class="page-head">
        <div>
          <h1 class="page-title">${esc(t('logs.title'))}</h1>
          <p class="page-sub">${esc(t('logs.sub'))}</p>
        </div>
        <button class="btn" data-ref="clear">${icon('trash')}${esc(t('logs.clear'))}</button>
      </header>
      <div class="card log selectable" data-ref="box"></div>
    </div>`

  const r = refs(root)
  let rendered = -1 // number of entries currently in the DOM
  let epoch = -1
  let dropped = state.logsDropped // of state.logsDropped, how many this view has acted on
  let pinned = true // follow new lines only while scrolled to the bottom

  r.clear.addEventListener('click', clearLogs)
  r.box.addEventListener('scroll', () => {
    pinned = r.box.scrollHeight - r.box.scrollTop - r.box.clientHeight < 40
  })

  function sync() {
    const logs = state.logs
    r.clear.disabled = logs.length === 0
    const gone = state.logsDropped - dropped
    dropped = state.logsDropped
    if (epoch === state.logsEpoch && gone === 0 && rendered === logs.length) return

    if (epoch !== state.logsEpoch || rendered <= 0 || gone >= rendered) {
      // First render, or the log was cleared: rebuild.
      r.box.innerHTML = logs.length ? logs.map(lineHTML).join('') : `<p class="log-empty">${esc(t('logs.empty'))}</p>`
    } else {
      // The oldest lines fell off and new ones arrived. Touching only those
      // keeps a text selection and the place the user scrolled to; once the
      // log is full this happens with every single line.
      let height = 0
      for (let i = 0; i < gone; i++) {
        height += r.box.firstElementChild.offsetHeight
        r.box.firstElementChild.remove()
      }
      rendered -= gone
      // Someone reading further up keeps their place (the style sheet turns
      // the browser's own correction off, which not every engine has).
      if (!pinned) r.box.scrollTop -= height
      r.box.insertAdjacentHTML('beforeend', logs.slice(rendered).map(lineHTML).join(''))
    }
    epoch = state.logsEpoch
    rendered = logs.length
    if (pinned) r.box.scrollTop = r.box.scrollHeight
  }

  return { sync }
}
