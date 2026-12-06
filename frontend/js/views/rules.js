import { esc, icon, refs } from '../dom.js'
import { confirmDelete } from '../confirm-dialog.js'
import { t } from '../i18n.js'
import { openRuleDialog } from '../rule-dialog.js'
import { deleteRuleSet, ruleName, selectRule, state, updateRuleSet } from '../store.js'

const two = (n) => String(n).padStart(2, '0')

/** "12-05 14:30" for a Unix timestamp in seconds. */
function when(seconds) {
  const d = new Date(seconds * 1000)
  return `${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}`
}

export function mount(root) {
  root.innerHTML = `
    <div class="page">
      <header class="page-head">
        <div>
          <h1 class="page-title">${esc(t('rules.title'))}</h1>
          <p class="page-sub">${esc(t('rules.sub'))}</p>
        </div>
        <div class="page-actions">
          <button class="btn primary" data-ref="add">${icon('plus')}${esc(t('rules.add'))}</button>
        </div>
      </header>
      <div data-ref="list"></div>
    </div>`

  const r = refs(root)

  r.add.addEventListener('click', () => openRuleDialog())

  r.list.addEventListener('click', async (e) => {
    const row = e.target.closest('[data-id]')
    if (!row) return
    const id = row.dataset.id
    const ruleSet = state.ruleSets.find((x) => x.id === id)
    switch (e.target.closest('[data-act]')?.dataset.act) {
      case 'edit':
        return openRuleDialog(ruleSet)
      case 'update':
        return state.updatingRules[id] ? undefined : updateRuleSet(id)
      case 'copy':
        // A copy has no id, so saving it creates a new, editable rule set.
        // Nor is it built in, whatever it was copied from.
        return openRuleDialog({ ...ruleSet, id: '', builtin: false, name: `${ruleName(ruleSet)} ${t('rules.copySuffix')}` })
      case 'delete':
        // Asks first, in a dialog that names the rule set.
        return (await confirmDelete(t('rules.deleteTitle'), t('rules.deleteText').replace('{name}', () => ruleName(ruleSet)))) ? deleteRuleSet(id) : undefined
      default:
        return selectRule(id)
    }
  })
  r.list.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && e.target.matches('.server')) selectRule(e.target.dataset.id)
  })

  let renderedKey = null

  const button = (act, label, iconName, extra = '') =>
    `<button class="btn ghost icon-only${extra}" data-act="${act}" title="${esc(label)}" aria-label="${esc(label)}">${icon(iconName)}</button>`

  function sync() {
    const { ruleSets, settings } = state
    // See servers.js: only re-render when what the list shows has changed.
    const key = JSON.stringify([ruleSets, settings.ruleId, state.updatingRules])
    if (key === renderedKey) return
    renderedKey = key

    r.list.innerHTML = `<ul class="server-list">${ruleSets
      .map((rs) => {
        const active = rs.id === settings.ruleId
        const updating = !!state.updatingRules[rs.id]
        const summary = rs.builtin
          ? t('rules.desc.' + rs.id)
          : [
              t('rules.count').replace('{n}', rs.url ? rs.count : rs.rules.length),
              `${t('rules.default')}: ${t('rules.action.' + rs.default)}`,
              rs.url && rs.updatedAt ? t('rules.updatedAt').replace('{t}', when(rs.updatedAt)) : '',
            ]
              .filter(Boolean)
              .join(' · ')
        const actions = rs.builtin
          ? button('copy', t('rules.copy'), 'copy')
          : `${rs.url ? button('update', t('rules.update'), 'refresh', updating ? ' spin' : '') : ''}
             ${button('edit', t('servers.edit'), 'edit')}
             <button class="btn ghost danger icon-only" data-act="delete" title="${esc(t('servers.delete'))}" aria-label="${esc(t('servers.delete'))}">${icon('trash')}</button>`
        return `
          <li class="card server${active ? ' active' : ''}" data-id="${esc(rs.id)}" tabindex="0" role="button" aria-pressed="${active}">
            <span class="radio" aria-hidden="true">${active ? icon('check') : ''}</span>
            <div class="server-info">
              <div class="server-name">
                ${esc(ruleName(rs))}
                ${rs.builtin ? `<span class="badge">${esc(t('rules.builtin'))}</span>` : ''}
                ${rs.url ? `<span class="badge">${esc(t('rules.subscription'))}</span>` : ''}
              </div>
              <div class="server-addr">${esc(summary)}</div>
            </div>
            <div class="server-actions">${actions}</div>
          </li>`
      })
      .join('')}</ul>`
  }

  return { sync, destroy: () => {} }
}
