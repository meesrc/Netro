import { trafficChart } from '../chart.js'
import { esc, icon, refs, setText } from '../dom.js'
import { bytes, bytesText, duration } from '../format.js'
import { t } from '../i18n.js'
import { typeLabel } from '../profile-dialog.js'
import { activeProfile, relaunchElevated, ruleName, selectProfile, selectRule, state, toggleConnection, updateSettings } from '../store.js'

const modes = ['system', 'tun']

export function mount(root, { navigate }) {
  root.innerHTML = `
    <div class="page dash">
      <section class="card hero">
        <div class="hero-guide">
          <h1 class="page-title" data-ref="guide"></h1>
          <p class="page-sub" data-ref="guideSub"></p>
        </div>
        <div class="hero-status">
          <div>
            <div class="hero-headline" data-ref="headline"></div>
            <div class="page-sub" data-ref="hint"></div>
          </div>
          <button class="power" data-ref="power">${icon('power')}</button>
        </div>

        <div class="hero-controls">
          <div class="field">
            <span>${esc(t('dash.server'))}</span>
            <select class="select" data-ref="select" aria-label="${esc(t('dash.server'))}"></select>
            <button class="btn primary" data-ref="add">${icon('plus')}${esc(t('dash.addServer'))}</button>
          </div>
          <div class="field">
            <span>${esc(t('dash.rule'))}</span>
            <select class="select" data-ref="rule" aria-label="${esc(t('dash.rule'))}"></select>
          </div>
          <div class="field">
            <span>${esc(t('dash.mode'))}</span>
            <div class="segmented" role="group" aria-label="${esc(t('dash.mode'))}" data-ref="modes">
              ${modes.map((m) => `<button data-mode="${m}">${esc(t('mode.' + m))}</button>`).join('')}
            </div>
          </div>
        </div>
        <p class="hero-note" data-ref="modeDesc"></p>

        <div class="notice hero-note" data-ref="notice" hidden>
          ${icon('shield')}
          <p class="selectable" data-ref="noticeText"></p>
          <button class="btn" data-ref="relaunch">${esc(t('tun.relaunch'))}</button>
        </div>
        <p class="hero-note" data-ref="udpNote" hidden></p>
      </section>

      <section class="stats">
        <div class="card stat">
          <div class="label">${icon('up')}${esc(t('dash.upload'))}</div>
          <div class="stat-value"><span data-ref="upRate"></span><small data-ref="upUnit"></small></div>
          <div class="stat-sub">${esc(t('dash.total'))} <span data-ref="upTotal"></span></div>
        </div>
        <div class="card stat">
          <div class="label">${icon('down')}${esc(t('dash.download'))}</div>
          <div class="stat-value"><span data-ref="downRate"></span><small data-ref="downUnit"></small></div>
          <div class="stat-sub">${esc(t('dash.total'))} <span data-ref="downTotal"></span></div>
        </div>
        <div class="card stat">
          <div class="label">${esc(t('dash.connections'))}</div>
          <div class="stat-value"><span data-ref="conns"></span></div>
          <div class="stat-sub">${esc(t('dash.uptime'))} <span data-ref="uptime"></span></div>
        </div>
      </section>

      <section class="card chart" data-ref="chart"></section>
    </div>`

  const r = refs(root)
  const chart = trafficChart(r.chart)
  let optionsKey = null
  let rulesKey = null

  r.power.addEventListener('click', toggleConnection)
  r.add.addEventListener('click', () => navigate('servers'))
  r.select.addEventListener('change', () => selectProfile(r.select.value))
  r.rule.addEventListener('change', () => selectRule(r.rule.value))
  r.relaunch.addEventListener('click', relaunchElevated)
  r.modes.addEventListener('click', (e) => {
    const next = e.target.closest('[data-mode]')?.dataset.mode
    // The mode is chosen before connecting; while there is a connection it is locked.
    if (!next || state.status.running || state.toggling) return
    updateSettings((s) => (next === s.mode ? null : { mode: next }))
    sync()
  })

  function sync() {
    const { status, settings, env, busy, toggling, profiles } = state
    const running = status.running
    const profile = activeProfile()
    const mode = settings.mode

    r.power.classList.toggle('on', running)
    r.power.classList.toggle('busy', toggling)
    r.power.disabled = busy || !profile
    r.power.setAttribute('aria-label', !profile ? t('status.noServer') : running ? t('status.tapToDisconnect') : t('status.tapToConnect'))
    // Beside the button: the state, and the server it is about. On the left: what to do next.
    setText(r.hint, profile ? profile.name : '')
    const step = !profile ? 'noServer' : toggling === 'disconnect' ? 'disconnecting' : toggling ? 'connecting' : running ? 'connected' : 'idle'
    setText(r.guide, t(`guide.${step}`))
    setText(r.guideSub, t(`guide.${step}.sub`))
    setText(
      r.headline,
      toggling ? t(toggling === 'disconnect' ? 'status.disconnecting' : 'status.connecting') : running ? t('status.connected') : t('status.disconnected'),
    )

    // Rebuild the <option>s only when the list itself changed.
    const key = profiles.map((p) => `${p.id}\n${p.name}\n${p.type}`).join('\n\n')
    if (key !== optionsKey) {
      optionsKey = key
      r.select.innerHTML = profiles
        .map((p) => `<option value="${esc(p.id)}">${esc(p.name)} · ${esc(typeLabel(p.type))}</option>`)
        .join('')
    }
    r.select.hidden = profiles.length === 0
    r.add.hidden = profiles.length > 0
    // Not disabled while something is in flight: that greyed these controls
    // for the moment a connect takes, which showed as a flicker. A choice
    // made meanwhile waits its turn (see exclusive() in store.js); until it
    // has been applied, what was chosen is left showing.
    if (!busy) r.select.value = state.activeId

    const ruleOptions = state.ruleSets.map((rs) => `<option value="${esc(rs.id)}">${esc(ruleName(rs))}</option>`).join('')
    if (ruleOptions !== rulesKey) {
      rulesKey = ruleOptions
      r.rule.innerHTML = ruleOptions
    }
    if (!busy) r.rule.value = settings.ruleId

    for (const button of r.modes.children) {
      const m = button.dataset.mode
      button.setAttribute('aria-pressed', String(m === mode))
      button.disabled = running || !!toggling || (m === 'tun' && !env.tunSupported)
    }
    r.modes.title = running || toggling ? t('mode.locked') : ''
    setText(r.modeDesc, t(`mode.${mode}.desc`))

    // TUN needs elevation on every OS; only Windows can restart itself elevated.
    r.notice.hidden = !(mode === 'tun' && !env.elevated)
    setText(r.noticeText, env.canRelaunch ? t('tun.needAdmin') : env.elevateHint)
    r.relaunch.hidden = !env.canRelaunch
    // Servers that cannot carry UDP: an HTTP proxy, and several servers in a row.
    const noUdp = profile?.type === 'http' ? 'tun.udpNote' : profile?.type === 'chain' ? 'tun.udpNoteChain' : ''
    r.udpNote.hidden = !(mode === 'tun' && noUdp)
    if (noUdp) setText(r.udpNote, t(noUdp))

    const [upRate, upUnit] = bytes(status.uploadRate)
    const [downRate, downUnit] = bytes(status.downloadRate)
    setText(r.upRate, upRate)
    setText(r.upUnit, `${upUnit}/s`)
    setText(r.upTotal, bytesText(status.upload))
    setText(r.downRate, downRate)
    setText(r.downUnit, `${downUnit}/s`)
    setText(r.downTotal, bytesText(status.download))
    setText(r.conns, status.connections)
    setText(r.uptime, running ? duration(Date.now() - status.startedAt) : '–')
    chart.update(state.traffic)
  }

  return { sync }
}
