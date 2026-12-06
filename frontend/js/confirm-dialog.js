// A small dialog that asks before something is deleted.
import { esc, icon, refs, trapFocus } from './dom.js'
import { t } from './i18n.js'

/**
 * Asks whether to delete (or, with another label, to do something else that
 * cannot be taken back); resolves to true when the user says so, to false
 * when the dialog is cancelled, closed or left with Escape.
 */
export function confirmDelete(title, text, { label = t('servers.delete'), glyph = 'trash' } = {}) {
  return new Promise((resolve) => {
    const backdrop = document.createElement('div')
    backdrop.className = 'backdrop'
    backdrop.innerHTML = `
      <form class="card dialog dialog-confirm" role="alertdialog" aria-modal="true" aria-labelledby="confirm-title" aria-describedby="confirm-text">
        <header class="dialog-head">
          <h2 id="confirm-title">${esc(title)}</h2>
          <button type="button" class="btn ghost icon-only" data-ref="close" aria-label="${esc(t('form.cancel'))}">${icon('close')}</button>
        </header>
        <p class="confirm-text" id="confirm-text">${esc(text)}</p>
        <footer class="dialog-foot">
          <button type="button" class="btn" data-ref="cancel">${esc(t('form.cancel'))}</button>
          <button type="submit" class="btn danger-fill" data-ref="ok">${icon(glyph)}${esc(label)}</button>
        </footer>
      </form>`
    const r = refs(backdrop)
    let releaseFocus = () => {}
    let done = false

    function close(answer) {
      if (done) return
      done = true
      document.removeEventListener('keydown', onKey)
      backdrop.remove()
      releaseFocus()
      resolve(answer)
    }
    const onKey = (e) => e.key === 'Escape' && !e.isComposing && close(false)

    r.close.addEventListener('click', () => close(false))
    r.cancel.addEventListener('click', () => close(false))
    backdrop.addEventListener('mousedown', (e) => e.target === backdrop && close(false))
    document.addEventListener('keydown', onKey)
    backdrop.querySelector('form').addEventListener('submit', (e) => {
      e.preventDefault()
      close(true)
    })

    document.body.append(backdrop)
    releaseFocus = trapFocus(backdrop)
    // Enter must not delete by accident: the safe answer has the focus.
    r.cancel.focus()
  })
}