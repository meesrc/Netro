// The add / edit rule set dialog. A rule set comes from one of three places:
// written by hand, as text with one rule per line:
//   type,value,action      e.g.  domain-suffix,example.com,direct
// built from the programs found in a folder, which fills in the same text
// with process rules; or a subscription: an address the rules are
// downloaded from.
import * as api from './api.js'
import { esc, icon, refs, trapFocus } from './dom.js'
import { t } from './i18n.js'
import { ruleName, saveRuleSet, state } from './store.js'

const actions = ['proxy', 'direct', 'block']

export const rulesToText = (rules) => (rules ?? []).map((r) => `${r.type},${r.value},${r.action}`).join('\n')

/** Parses the textarea; returns { rules } or { line } for the first bad line. */
export function parseRules(text) {
  const rules = []
  const lines = text.split('\n')
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim()
    if (!line || line.startsWith('#')) continue
    const parts = line.split(',').map((p) => p.trim())
    if (parts.length !== 3 || parts.some((p) => !p)) return { line: i + 1 }
    rules.push({ type: parts[0].toLowerCase(), value: parts[1], action: parts[2].toLowerCase() })
  }
  return { rules }
}

/**
 * Appends one rule per program to the textarea, leaving out what is already
 * there. Returns how many were added and how many cannot be written as a
 * rule (a comma separates the fields of a rule, so it cannot be part of one).
 */
export function appendProcessRules(textarea, programs, type, action) {
  const key = (ruleType, value) => ruleType + ',' + value.toLowerCase().replaceAll('\\', '/')
  const present = new Set()
  for (const line of textarea.value.split('\n')) {
    const parts = line.split(',').map((p) => p.trim())
    if (parts.length === 3) present.add(key(parts[0].toLowerCase(), parts[1]))
  }
  const lines = []
  let unusable = 0
  for (const program of programs) {
    const value = type === 'process' ? program.name : program.path
    if (value.includes(',')) {
      unusable++
      continue
    }
    if (present.has(key(type, value))) continue
    present.add(key(type, value))
    lines.push(type + ',' + value + ',' + action)
  }
  if (lines.length) {
    const current = textarea.value.replace(/\s+$/, '')
    textarea.value = (current ? current + '\n' : '') + lines.join('\n') + '\n'
    textarea.scrollTop = textarea.scrollHeight
  }
  return { count: lines.length, unusable }
}

const actionButtons = (ref) =>
  `<div class="segmented" data-ref="${ref}">
    ${actions.map((a) => `<button type="button" data-action="${a}">${esc(t('rules.action.' + a))}</button>`).join('')}
  </div>`

/**
 * Opens the dialog. Pass a rule set with an id to edit it; one without an id
 * (for example a copy of a built-in set) pre-fills a new one.
 */
export function openRuleDialog(ruleSet) {
  const editing = !!ruleSet?.id
  const chosen = { fallback: ruleSet?.default ?? 'proxy', listAction: ruleSet?.listAction || 'proxy' }
  // A set made of nothing but process rules opens where it was made.
  const processOnly = !!ruleSet?.rules?.length && ruleSet.rules.every((rule) => rule.type === 'process' || rule.type === 'process-path')
  let kind = ruleSet?.url ? 'subscription' : processOnly ? 'process' : 'manual'
  const examples = {
    manual: `process,${state.env.os === 'windows' ? 'chrome.exe' : 'chrome'},proxy\ndomain-suffix,example.com,direct\ndomain-keyword,ads,block\ngeosite,category-ads-all,block\nip-cidr,10.0.0.0/8,direct\ngeosite,cn,direct\ngeoip,cn,direct`,
    process:
      state.env.os === 'windows'
        ? 'process,chrome.exe,proxy\nprocess-path,C:\\Games\\Foo\\foo.exe,direct'
        : 'process,chrome,proxy\nprocess-path,/opt/foo/foo,direct',
  }

  const backdrop = document.createElement('div')
  backdrop.className = 'backdrop'
  backdrop.innerHTML = `
    <form class="card dialog dialog-wide" role="dialog" aria-modal="true">
      <header class="dialog-head">
        <h2>${esc(editing ? t('rules.edit') : t('rules.add'))}</h2>
        <button type="button" class="btn ghost icon-only" data-ref="close" aria-label="${esc(t('form.cancel'))}">${icon('close')}</button>
      </header>

      <div class="dialog-grid fit">
        <label class="field">
          <span>${esc(t('form.name'))}</span>
          <input class="input" data-ref="name" required />
        </label>
        <div class="field">
          <span>${esc(t('rules.source'))}</span>
          <div class="segmented" data-ref="kinds">
            <button type="button" data-kind="manual">${esc(t('rules.source.manual'))}</button>
            <button type="button" data-kind="process">${esc(t('rules.source.process'))}</button>
            <button type="button" data-kind="subscription">${esc(t('rules.source.subscription'))}</button>
          </div>
        </div>
      </div>

      <div class="field" data-ref="process">
        <span>${esc(t('rules.scan'))}</span>
        <div class="scan">
          <div class="scan-row">
            <input class="input mono" data-ref="scanDir" spellcheck="false" aria-label="${esc(t('rules.scanDir'))}"
              placeholder="${esc(state.env.os === 'windows' ? 'C:\\Program Files\\App' : state.env.os === 'darwin' ? '/Applications/App.app' : '/opt/app')}" />
            <button type="button" class="btn" data-ref="scanBrowse">${esc(t('rules.scanBrowse'))}</button>
          </div>
          <div class="scan-row">
            <select class="select" data-ref="scanBy" aria-label="${esc(t('rules.scanBy'))}">
              <option value="process">${esc(t('rules.scanBy.process'))}</option>
              <option value="process-path">${esc(t('rules.scanBy.process-path'))}</option>
            </select>
            <select class="select" data-ref="scanAction" aria-label="${esc(t('rules.scanAction'))}">
              ${actions.map((a) => `<option value="${a}">${esc(t('rules.action.' + a))}</option>`).join('')}
            </select>
            <button type="button" class="btn" data-ref="scanGo">${esc(t('rules.scanGo'))}</button>
          </div>
          <small class="field-hint" data-ref="scanNote" hidden></small>
        </div>
      </div>

      <div class="field" data-ref="manual">
        <span>${esc(t('rules.list'))}</span>
        <textarea class="textarea" data-ref="rules" rows="8" spellcheck="false" aria-label="${esc(t('rules.list'))}"></textarea>
        <small class="field-hint" data-ref="help"></small>
        <details class="field-hint" data-ref="geosites">
          <summary>${esc(t('rules.geosites'))}</summary>
          <span class="mono selectable">${esc((state.env.geoSites ?? []).join('  '))}</span>
        </details>
        <small class="field-error" data-ref="error" hidden></small>
      </div>

      <div data-ref="subscription" class="dialog-stack">
        <label class="field">
          <span>${esc(t('rules.url'))}</span>
          <input class="input mono" data-ref="url" type="url" spellcheck="false" placeholder="https://example.com/rules.txt" />
          <small class="field-hint">${esc(t('rules.urlHelp'))}</small>
        </label>
        <div class="field">
          <span>${esc(t('rules.listAction'))}</span>
          ${actionButtons('listAction')}
        </div>
      </div>

      <div class="field">
        <span>${esc(t('rules.default'))}</span>
        ${actionButtons('fallback')}
      </div>

      <footer class="dialog-foot">
        <button type="button" class="btn" data-ref="cancel">${esc(t('form.cancel'))}</button>
        <button type="submit" class="btn primary" data-ref="save">${esc(t('form.save'))}</button>
      </footer>
    </form>`

  const r = refs(backdrop)
  const form = backdrop.querySelector('form')

  function setAction(which, next) {
    chosen[which] = next
    for (const button of r[which].children) button.setAttribute('aria-pressed', String(button.dataset.action === next))
  }

  function setKind(next) {
    kind = next
    const subscription = kind === 'subscription'
    for (const button of r.kinds.children) button.setAttribute('aria-pressed', String(button.dataset.kind === kind))
    // "By program" is the hand-written list with the folder scan above it.
    r.process.hidden = kind !== 'process'
    r.manual.hidden = subscription
    r.geosites.hidden = kind !== 'manual'
    r.help.textContent = t(kind === 'process' ? 'rules.processHelp' : 'rules.help')
    r.rules.placeholder = examples[kind] ?? ''
    r.rules.rows = kind === 'process' ? 6 : 8
    r.subscription.hidden = !subscription
    r.url.required = subscription
    // A hidden field still takes part in validation: whatever was typed
    // there must not keep the other sources from being saved.
    r.url.disabled = !subscription
  }

  let releaseFocus = () => {}

  let closed = false

  function close() {
    // Escape during a slow save closes the dialog; the save finishing must
    // not close it again and move the focus away from whatever is open now.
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
  for (const which of ['fallback', 'listAction']) {
    r[which].addEventListener('click', (e) => {
      const next = e.target.closest('[data-action]')?.dataset.action
      if (next) setAction(which, next)
    })
  }
  r.kinds.addEventListener('click', (e) => {
    const next = e.target.closest('[data-kind]')?.dataset.kind
    if (next) setKind(next)
  })
  r.rules.addEventListener('input', () => (r.error.hidden = true))

  // Scanning a folder turns the programs in it into process rules, appended
  // to the list for the user to review before saving.
  const scanNote = (text) => {
    r.scanNote.textContent = text
    r.scanNote.hidden = !text
  }
  r.scanBrowse.addEventListener('click', async () => {
    try {
      const dir = await api.pickDirectory()
      if (dir) r.scanDir.value = dir
    } catch (err) {
      scanNote(err instanceof Error ? err.message : String(err))
    }
  })
  r.scanDir.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter') return
    e.preventDefault() // not a reason to save the rule set
    r.scanGo.click()
  })
  r.scanGo.addEventListener('click', async () => {
    const label = r.scanGo.textContent
    r.scanGo.disabled = true
    r.scanGo.textContent = t('rules.scanning')
    try {
      const result = await api.scanProcesses(r.scanDir.value.trim())
      const added = appendProcessRules(r.rules, result.programs ?? [], r.scanBy.value, r.scanAction.value)
      let note = result.programs?.length
        ? t('rules.scanResult').replace('{n}', result.programs.length).replace('{m}', added.count)
        : t('rules.scanNone')
      if (added.unusable) note += t('rules.scanSkipped').replace('{n}', added.unusable)
      if (result.truncated) note += t('rules.scanTruncated')
      scanNote(note)
      r.error.hidden = true
    } catch (err) {
      scanNote(err instanceof Error ? err.message : String(err))
    }
    r.scanGo.disabled = false
    r.scanGo.textContent = label
  })

  form.addEventListener('submit', async (e) => {
    e.preventDefault()
    // A name that was shown translated and left alone is not a new name:
    // it stays what it was, and goes on following the language.
    const typed = r.name.value.trim()
    const name = ruleSet?.id && typed === ruleName(ruleSet) ? ruleSet.name : typed
    const next = { id: ruleSet?.id ?? '', name, builtin: false, default: chosen.fallback, rules: [] }
    const subscription = kind === 'subscription'
    if (subscription) {
      next.url = r.url.value.trim()
      next.listAction = chosen.listAction
    } else {
      const parsed = parseRules(r.rules.value)
      if (!parsed.rules) {
        r.error.textContent = t('rules.badLine').replace('{n}', parsed.line)
        r.error.hidden = false
        return
      }
      next.rules = parsed.rules
    }
    // Saving a subscription downloads it, which can take a while.
    r.save.disabled = true
    const label = r.save.textContent
    if (subscription) r.save.textContent = t('rules.downloading')
    // Backend errors (bad CIDR, unreachable address...) arrive as a toast.
    const ok = await saveRuleSet(next)
    r.save.disabled = false
    r.save.textContent = label
    if (ok) close()
  })

  // The name as the list shows it: "Bypass mainland China" is translated until it is renamed.
  r.name.value = ruleSet ? ruleName(ruleSet) : ''
  r.rules.value = rulesToText(ruleSet?.rules)
  r.url.value = ruleSet?.url ?? ''
  setAction('fallback', chosen.fallback)
  setAction('listAction', chosen.listAction)
  setKind(kind)
  document.body.append(backdrop)
  releaseFocus = trapFocus(backdrop)
  r.name.focus()
}
