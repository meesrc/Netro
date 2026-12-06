import { esc, icon, refs, setText } from '../dom.js'
import { confirmDelete } from '../confirm-dialog.js'
import { t } from '../i18n.js'
import { openGroupDialog } from '../group-dialog.js'
import { defaultGroup, openProfileDialog, typeLabel } from '../profile-dialog.js'
import { deleteGroup, deleteProfile, deleteSubscription, selectProfile, state, testAll, testLatency, toggleConnection, updateSubscription } from '../store.js'
import { openSubscriptionDialog } from '../subscription-dialog.js'

const two = (n) => String(n).padStart(2, '0')

/** "12-05 14:30" for a Unix timestamp in seconds. */
function when(seconds) {
  const d = new Date(seconds * 1000)
  return `${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}`
}

// The groups that are folded, by key ("group:<name>" or "sub:<id>"). Kept
// for as long as the window is open, across visits to this page.
const folded = new Set()

const latencyClass = (ms) => (ms < 300 ? 'good' : ms < 800 ? 'fair' : 'slow')

function latencyHTML(id) {
  const l = state.latency[id]
  if (!l) return ''
  if (l.loading) return `<span class="latency">…</span>`
  if (l.ms) return `<span class="latency ${latencyClass(l.ms)}">${l.ms} ms</span>`
  return `<span class="latency slow" title="${esc(l.error)}">${esc(t('servers.failed'))}</span>`
}

export function mount(root) {
  root.innerHTML = `
    <div class="page">
      <header class="page-head">
        <div>
          <h1 class="page-title">${esc(t('servers.title'))}</h1>
          <p class="page-sub">${esc(t('servers.sub'))}</p>
        </div>
        <div class="page-actions">
          <button class="btn" data-ref="power">${icon('power')}<span data-ref="powerText"></span></button>
          <button class="btn" data-ref="testAll">${icon('bolt')}${esc(t('servers.testAll'))}</button>
          <button class="btn" data-ref="subscribe">${icon('link')}${esc(t('servers.subscribe'))}</button>
          <button class="btn primary" data-ref="add">${icon('plus')}${esc(t('dash.addServer'))}</button>
        </div>
      </header>
      <div data-ref="list"></div>
    </div>`

  const r = refs(root)

  r.add.addEventListener('click', () => openProfileDialog())
  r.power.addEventListener('click', toggleConnection)
  r.testAll.addEventListener('click', testAll)
  r.subscribe.addEventListener('click', () => openSubscriptionDialog())

  /** Deleting asks first, in a dialog that names what goes. */
  const ask = (kind, name, n) => confirmDelete(t(`servers.${kind}Title`), t(`servers.${kind}Text`).replace('{name}', () => name).replace('{n}', n)) // a function: "$" in a name means nothing special
  const serversOf = (s) => state.profiles.filter((p) => p.sub === s.id || (!p.sub && p.group === s.name)).length

  // One delegated listener serves every row, so rows can be re-rendered freely.
  r.list.addEventListener('click', async (e) => {
    if (e.target.closest('[data-act="add"]')) return openProfileDialog()
    const groupHead = e.target.closest('[data-group]')
    if (groupHead) {
      const name = groupHead.dataset.group
      switch (e.target.closest('[data-act]')?.dataset.act) {
        case 'edit':
          return openGroupDialog(name)
        case 'delete':
          return (await ask('groupDelete', name, state.profiles.filter((p) => !p.sub && p.group === name).length)) ? deleteGroup(name) : undefined
      }
      return toggle('group:' + name)
    }
    const head = e.target.closest('[data-sub]')
    if (head) {
      const id = head.dataset.sub
      switch (e.target.closest('[data-act]')?.dataset.act) {
        case 'update':
          return updateSubscription(id)
        case 'edit':
          return openSubscriptionDialog(state.subscriptions.find((s) => s.id === id))
        case 'delete': {
          const sub = state.subscriptions.find((s) => s.id === id)
          return sub && (await ask('subDelete', sub.name, serversOf(sub))) ? deleteSubscription(id) : undefined
        }
      }
      return toggle('sub:' + id)
    }
    const row = e.target.closest('[data-id]')
    if (!row) return
    const id = row.dataset.id
    switch (e.target.closest('[data-act]')?.dataset.act) {
      case 'test':
        return testLatency(id)
      case 'edit':
        return openProfileDialog(state.profiles.find((p) => p.id === id))
      case 'delete': {
        const p = state.profiles.find((x) => x.id === id)
        return p && (await ask('delete', p.name, 0)) ? deleteProfile(id) : undefined
      }
      default:
        return selectProfile(id)
    }
  })
  r.list.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && e.target.matches('.server')) selectProfile(e.target.dataset.id)
    if ((e.key === 'Enter' || e.key === ' ') && e.target.matches('.sub-head')) {
      e.preventDefault()
      const key = e.target.dataset.key
      toggle(key)
      r.list.querySelector(`.sub-head[data-key="${CSS.escape(key)}"]`)?.focus() // the list was drawn again
    }
  })

  /** Folds or unfolds a group. */
  function toggle(key) {
    if (!folded.delete(key)) folded.add(key)
    sync()
  }

  let renderedKey = null

  function sync() {
    const { profiles, subscriptions, status } = state
    r.testAll.disabled = profiles.length === 0
    // One button for both: it starts the connection, and stops it once there is one.
    const { toggling } = state
    const stop = toggling ? toggling === 'disconnect' : status.running
    setText(r.powerText, t(toggling ? (stop ? 'status.disconnecting' : 'status.connecting') : stop ? 'servers.disconnect' : 'servers.connect'))
    r.power.classList.toggle('primary', !stop)
    r.power.classList.toggle('stop', stop)
    r.power.disabled = state.busy || (!status.running && !profiles.some((p) => p.id === state.activeId))

    // sync runs every second (traffic updates). Replacing the rows that often
    // would swallow clicks that land between mousedown and mouseup, so only
    // re-render when something this list shows has changed.
    const key = JSON.stringify([profiles, subscriptions, state.updatingSubs, state.activeId, state.latency, status.running && status.profileId, [...folded]])
    if (key === renderedKey) return
    renderedKey = key

    if (profiles.length === 0 && subscriptions.length === 0) {
      r.list.innerHTML = `
        <div class="card empty-state">
          ${icon('servers')}
          <p>${esc(t('servers.empty'))}</p>
          <button class="btn primary" data-act="add">${icon('plus')}${esc(t('dash.addServer'))}</button>
        </div>`
      return
    }

    const rows = (list) => `<ul class="server-list">${list
      .map((p) => {
        const active = p.id === state.activeId
        return `
          <li class="card server${active ? ' active' : ''}" data-id="${esc(p.id)}" tabindex="0" role="button" aria-pressed="${active}">
            <span class="radio" aria-hidden="true">${active ? icon('check') : ''}</span>
            <div class="server-info">
              <div class="server-name">
                ${esc(p.name)}
                <span class="badge">${esc(typeLabel(p.type))}</span>
                ${status.running && status.profileId === p.id ? `<span class="badge live">${esc(t('servers.inUse'))}</span>` : ''}
              </div>
              <div class="server-addr mono">${
                p.type === 'chain'
                  ? esc((p.chain ?? []).map((id) => profiles.find((x) => x.id === id)?.name ?? t('form.chainMissing')).join(' → '))
                  : `${esc(p.host)}:${p.port}${p.username ? ` · ${esc(p.username)}` : ''}`
              }</div>
            </div>
            ${latencyHTML(p.id)}
            <div class="server-actions">
              <button class="btn ghost icon-only" data-act="test" title="${esc(t('servers.test'))}" aria-label="${esc(t('servers.test'))}">${icon('bolt')}</button>
              <button class="btn ghost icon-only" data-act="edit" title="${esc(t('servers.edit'))}" aria-label="${esc(t('servers.edit'))}">${icon('edit')}</button>
              <button class="btn ghost danger icon-only" data-act="delete" title="${esc(t('servers.delete'))}" aria-label="${esc(t('servers.delete'))}">${icon('trash')}</button>
            </div>
          </li>`
      })
      .join('')}</ul>`

    /** A group as a card: its heading, a click on which folds it, and its servers. */
    const card = (key, attr, title, actions, list) => {
      const open = !folded.has(key)
      // Folded, it still says when the server in use or the selected one is inside.
      const inside = !open && list.some((p) => p.id === state.activeId)
      return `
        <section class="card server-group${open ? '' : ' folded'}">
          <div class="sub-head" ${attr} data-key="${esc(key)}" role="button" tabindex="0" aria-expanded="${open}">
            <div class="sub-title">
              <span class="chevron">${icon('chevron')}</span>
              ${title}
              ${inside ? `<span class="badge live">${esc(t(status.running && list.some((p) => p.id === status.profileId) ? 'servers.inUse' : 'servers.selected'))}</span>` : ''}
            </div>
            <div class="server-actions">${actions}</div>
          </div>
          ${open && list.length ? rows(list) : ''}
        </section>`
    }

    const group = (s) => {
      // Servers put into a group of the same name by hand are listed with it.
      const list = profiles.filter((p) => p.sub === s.id || (!p.sub && p.group === s.name))
      const meta = [t('servers.subCount').replace('{n}', list.length), s.updatedAt ? t('rules.updatedAt').replace('{t}', when(s.updatedAt)) : ''].filter(Boolean).join(' · ')
      return card(
        'sub:' + s.id,
        `data-sub="${esc(s.id)}"`,
        `<span class="sub-name" title="${esc(s.url)}">${esc(s.name)}</span>
            <span class="badge">${esc(t('rules.subscription'))}</span>
            <span class="sub-meta">${esc(meta)}</span>`,
        `<button class="btn ghost icon-only${state.updatingSubs[s.id] ? ' spin' : ''}" data-act="update" title="${esc(t('rules.update'))}" aria-label="${esc(t('rules.update'))}">${icon('refresh')}</button>
            <button class="btn ghost icon-only" data-act="edit" title="${esc(t('servers.edit'))}" aria-label="${esc(t('servers.edit'))}">${icon('edit')}</button>
            <button class="btn ghost danger icon-only" data-act="delete" title="${esc(t('servers.delete'))}" aria-label="${esc(t('servers.delete'))}">${icon('trash')}</button>`,
        list,
      )
    }

    // First the servers without a group, then the groups made by hand, then the subscriptions.
    const subNames = new Set(subscriptions.map((s) => s.name))
    const own = profiles.filter((p) => !p.sub && !subNames.has(p.group))
    const loose = own.filter((p) => !p.group)
    const names = [...new Set(own.map((p) => p.group).filter(Boolean))]
    names.sort((a, b) => (b === defaultGroup) - (a === defaultGroup)) // the default group first
    const named = names.map((name) => {
      const list = own.filter((p) => p.group === name)
      return card(
        'group:' + name,
        `data-group="${esc(name)}"`,
        `<span class="sub-name">${esc(name)}</span>
            <span class="sub-meta">${esc(t('servers.subCount').replace('{n}', list.length))}</span>`,
        `<button class="btn ghost icon-only" data-act="edit" title="${esc(t('servers.groupRename'))}" aria-label="${esc(t('servers.groupRename'))}">${icon('edit')}</button>
            <button class="btn ghost danger icon-only" data-act="delete" title="${esc(t('servers.delete'))}" aria-label="${esc(t('servers.delete'))}">${icon('trash')}</button>`,
        list,
      )
    })
    r.list.innerHTML = (loose.length ? rows(loose) : '') + named.join('') + subscriptions.map(group).join('')
  }

  return { sync, destroy: () => {} }
}
