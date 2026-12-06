// The dialog that adds or edits a server subscription: an address that
// lists servers (share links, usually in base64).
import { esc, icon, refs, trapFocus } from './dom.js'
import { t } from './i18n.js'
import { saveSubscription } from './store.js'

/** Opens the dialog; pass a subscription to edit it, nothing to add one. */
export function openSubscriptionDialog(subscription) {
  const backdrop = document.createElement('div')
  backdrop.className = 'backdrop'
  backdrop.innerHTML = `
    <form class="card dialog" role="dialog" aria-modal="true">
      <header class="dialog-head">
        <h2>${esc(t(subscription ? 'servers.subEdit' : 'servers.subAdd'))}</h2>
        <button type="button" class="btn ghost icon-only" data-ref="close" aria-label="${esc(t('form.cancel'))}">${icon('close')}</button>
      </header>
      <div class="dialog-grid">
        <label class="field wide">
          <span>${esc(t('servers.subName'))}</span>
          <input class="input" data-ref="name" placeholder="${esc(t('form.optional'))}" />
        </label>
        <label class="field wide">
          <span>${esc(t('rules.url'))}</span>
          <input class="input mono" data-ref="url" type="url" required spellcheck="false" autocomplete="off" placeholder="https://" />
        </label>
        <small class="set-desc wide">${esc(t('servers.subHelp'))}</small>
      </div>
      <footer class="dialog-foot">
        <button type="button" class="btn" data-ref="cancel">${esc(t('form.cancel'))}</button>
        <button type="submit" class="btn primary" data-ref="save">${esc(t('form.save'))}</button>
      </footer>
    </form>`

  const r = refs(backdrop)
  r.name.value = subscription?.name ?? ''
  r.url.value = subscription?.url ?? ''

  let releaseFocus = () => {}
  let closed = false

  function close() {
    if (closed) return
    closed = true
    document.removeEventListener('keydown', onKey)
    backdrop.remove()
    releaseFocus()
  }

  const onKey = (e) => e.key === 'Escape' && !e.isComposing && close()

  r.close.addEventListener('click', close)
  r.cancel.addEventListener('click', close)
  backdrop.addEventListener('mousedown', (e) => e.target === backdrop && close())
  document.addEventListener('keydown', onKey)

  backdrop.querySelector('form').addEventListener('submit', async (e) => {
    e.preventDefault()
    // Saving downloads the list, which can take a while.
    r.save.disabled = true
    r.save.classList.add('spin')
    const ok = await saveSubscription({ id: subscription?.id ?? '', name: r.name.value.trim(), url: r.url.value.trim() })
    r.save.disabled = false
    r.save.classList.remove('spin')
    if (ok) close()
  })

  document.body.append(backdrop)
  releaseFocus = trapFocus(backdrop)
  ;(subscription ? r.name : r.url).focus()
}