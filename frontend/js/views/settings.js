import { esc, refs, setText } from '../dom.js'
import { locale, locales, t } from '../i18n.js'
import { saveLogin, state, toast, updateGeoData, updateSettings, updateXray } from '../store.js'

const themes = ['auto', 'light', 'dark']

const row = (title, desc, control, extra = '') => `
  <div class="set-row ${extra}">
    <div>
      <div class="set-title">${esc(title)}</div>
      ${desc ? `<div class="set-desc">${esc(desc)}</div>` : ''}
    </div>
    ${control}
  </div>`

const toggle = (ref, label) => `<button class="switch" role="switch" data-ref="${ref}" aria-label="${esc(label)}"></button>`

export function mount(root) {
  root.innerHTML = `
    <div class="page settings">
      <header>
        <h1 class="page-title">${esc(t('settings.title'))}</h1>
        <p class="page-sub">${esc(t('settings.sub'))}</p>
      </header>

      <section class="card group">
        <h2 class="label">${esc(t('settings.security'))}</h2>
        ${row(t('settings.login'), t('settings.loginDesc'), toggle('login', t('settings.login')))}
        <form data-ref="loginForm" hidden>
          ${row(t('settings.loginCurrent'), t('settings.loginCurrentDesc'), `<input class="input w-medium" data-ref="loginCurrent" type="password" autocomplete="current-password" aria-label="${esc(t('settings.loginCurrent'))}" />`)}
          ${row(t('settings.loginUser'), '', `<input class="input w-medium" data-ref="loginUser" autocomplete="username" spellcheck="false" aria-label="${esc(t('settings.loginUser'))}" />`)}
          ${row(t('settings.loginPass'), '', `<input class="input w-medium" data-ref="loginPass" type="password" autocomplete="new-password" aria-label="${esc(t('settings.loginPass'))}" />`)}
          <div class="set-row"><span></span><button class="btn primary" type="submit" data-ref="loginSave">${esc(t('settings.loginSave'))}</button></div>
        </form>
      </section>

      <section class="card group">
        <h2 class="label">${esc(t('settings.wan'))}</h2>
        ${row(t('settings.allowWan'), t('settings.allowWanDesc'), toggle('allowWan', t('settings.allowWan')))}
        <div data-ref="proxyAuth" hidden>
          ${row(t('settings.wanHost'), t('settings.wanHostDesc'), `<input class="input mono w-medium" data-ref="wanHost" spellcheck="false" aria-label="${esc(t('settings.wanHost'))}" />`)}
          ${row(t('settings.wanPort'), '', `<input class="input mono w-short" data-ref="wanPort" type="number" min="1" max="65535" aria-label="${esc(t('settings.wanPort'))}" />`)}
          ${row(t('settings.proxyUser'), '', `<input class="input mono w-medium selectable" data-ref="proxyUser" spellcheck="false" autocomplete="off" aria-label="${esc(t('settings.proxyUser'))}" />`)}
          ${row(t('settings.proxyPass'), '', `<input class="input mono w-medium selectable" data-ref="proxyPass" spellcheck="false" autocomplete="off" aria-label="${esc(t('settings.proxyPass'))}" />`)}
        </div>
      </section>

      <section class="card group">
        <h2 class="label">${esc(t('settings.local'))}</h2>
        ${row(t('settings.port'), t('settings.portDesc'), `<input class="input mono w-short" data-ref="port" type="number" min="1" max="65535" aria-label="${esc(t('settings.port'))}" />`)}
        ${row(t('settings.allowLan'), t('settings.allowLanDesc'), toggle('allowLan', t('settings.allowLan')))}
        ${row(t('settings.bypass'), t('settings.bypassDesc'), `<textarea class="textarea w-wide" data-ref="bypass" rows="5" spellcheck="false" aria-label="${esc(t('settings.bypass'))}"></textarea>`, 'top')}
      </section>

      <section class="card group">
        <h2 class="label">${esc(t('settings.tun'))}</h2>
        ${row(t('settings.dns'), t('settings.dnsDesc'), `<input class="input mono w-medium" data-ref="dns" spellcheck="false" aria-label="${esc(t('settings.dns'))}" />`)}
        ${row(t('settings.directDns'), t('settings.directDnsDesc'), `<input class="input mono w-medium" data-ref="directDns" spellcheck="false" placeholder="${esc(t('settings.directDnsAuto'))}" aria-label="${esc(t('settings.directDns'))}" />`)}
        ${row(t('settings.strict'), t('settings.strictDesc'), toggle('strict', t('settings.strict')))}
        ${row(t('settings.ipv6'), t('settings.ipv6Desc'), toggle('ipv6', t('settings.ipv6')))}
        ${row(t('settings.mtu'), '', `<input class="input mono w-short" data-ref="mtu" type="number" min="1280" max="65535" aria-label="${esc(t('settings.mtu'))}" />`)}
      </section>

      <section class="card group">
        <h2 class="label">${esc(t('settings.data'))}</h2>
        ${row(t('settings.geo'), t('settings.geoDesc'), `<div class="set-action"><span class="set-desc" data-ref="geoInfo"></span><button class="btn" data-ref="geoUpdate"></button></div>`)}
        ${row(t('settings.geoAuto'), t('settings.geoAutoDesc'), toggle('geoAuto', t('settings.geoAuto')))}
        ${row(t('settings.geoIpUrl'), t('settings.geoIpUrlDesc'), `<input class="input mono w-wide" data-ref="geoIpUrl" spellcheck="false" placeholder="${esc(t('settings.geoUrlAuto'))}" aria-label="${esc(t('settings.geoIpUrl'))}" />`)}
        ${row(t('settings.geoSiteUrl'), t('settings.geoSiteUrlDesc'), `<input class="input mono w-wide" data-ref="geoSiteUrl" spellcheck="false" placeholder="${esc(t('settings.geoUrlAuto'))}" aria-label="${esc(t('settings.geoSiteUrl'))}" />`)}
      </section>

      <section class="card group">
        <h2 class="label">${esc(t('settings.xray'))}</h2>
        ${row(t('settings.xrayCore'), t('settings.xrayCoreDesc'), `<div class="set-action"><span class="set-desc" data-ref="xrayInfo"></span><button class="btn" data-ref="xrayUpdate"></button></div>`)}
        ${row(t('settings.xrayUrl'), t('settings.xrayUrlDesc'), `<input class="input mono w-wide" data-ref="xrayUrl" spellcheck="false" placeholder="${esc(t('settings.xrayUrlAuto'))}" aria-label="${esc(t('settings.xrayUrl'))}" />`)}
      </section>

      <section class="card group">
        <h2 class="label">${esc(t('settings.appearance'))}</h2>
        ${row(t('settings.theme'), '', `<div class="segmented" data-ref="themes">${themes.map((th) => `<button data-theme-id="${th}">${esc(t('settings.theme.' + th))}</button>`).join('')}</div>`)}
        ${row(t('settings.language'), '', `<select class="select w-medium" data-ref="locales" aria-label="${esc(t('settings.language'))}">${locales.map((l) => `<option value="${l.id}" lang="${l.tag}">${esc(l.label)}</option>`).join('')}</select>`)}
      </section>

      <section class="card group">
        <h2 class="label">${esc(t('settings.about'))}</h2>
        <dl class="about">
          <dt>${esc(t('settings.version'))}</dt><dd class="mono selectable" data-ref="version"></dd>
          <dt>${esc(t('settings.platform'))}</dt><dd class="mono selectable" data-ref="platform"></dd>
          <dt>${esc(t('settings.privilege'))}</dt><dd data-ref="privilege"></dd>
          <dt>${esc(t('settings.configFile'))}</dt><dd class="mono selectable about-path" data-ref="configPath"></dd>
        </dl>
      </section>
    </div>`

  const r = refs(root)
  // Changes are functions of the settings they will meet (see updateSettings):
  // with one change still on its way, the next must build on its result.
  const set = (key, value) => updateSettings((s) => (s[key] === value ? null : { [key]: value }))
  const setTun = (key, value) => updateSettings((s) => (s.tun[key] === value ? null : { tun: { ...s.tun, [key]: value } }))
  const flip = (key) => updateSettings((s) => ({ [key]: !s[key] }))
  const flipTun = (key) => updateSettings((s) => ({ tun: { ...s.tun, [key]: !s.tun[key] } }))

  // Text inputs commit on blur / Enter, so a half-typed port never reaches
  // the backend (which would restart a running session). An invalid or
  // unchanged value is simply put back by sync().
  function commitOn(input, commit) {
    input.addEventListener('blur', () => {
      commit()
      sync()
    })
    input.addEventListener('keydown', (e) => e.key === 'Enter' && input.blur())
  }

  // The local port and the one for the internet cannot be the same.
  commitOn(r.port, () => {
    const n = Math.round(Number(r.port.value))
    if (n >= 1 && n <= 65535 && !(state.settings.allowWan && n === state.settings.wanPort)) set('mixedPort', n)
  })
  commitOn(r.wanPort, () => {
    const n = Math.round(Number(r.wanPort.value))
    if (n >= 1 && n <= 65535 && n !== state.settings.mixedPort) set('wanPort', n)
  })
  // An IP address of this machine; anything else is put back by sync().
  commitOn(r.wanHost, () => {
    const v = r.wanHost.value.trim()
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(v) || (v.includes(':') && /^[0-9a-f:.]+$/i.test(v))) set('wanHost', v)
  })
  commitOn(r.dns, () => {
    const v = r.dns.value.trim()
    if (v) setTun('dns', v)
  })
  commitOn(r.directDns, () => {
    const v = r.directDns.value.trim()
    // Empty is a valid choice here: it means "use the system DNS".
    updateSettings((s) => (v === (s.tun.directDns ?? '') ? null : { tun: { ...s.tun, directDns: v } }))
  })
  commitOn(r.mtu, () => {
    const n = Math.round(Number(r.mtu.value))
    if (n >= 1280 && n <= 65535) setTun('mtu', n)
  })
  // Empty means the official address with the built-in mirrors as fallback.
  // Anything else has to be a web address; other input is put back by sync().
  const commitUrl = (input, key) =>
    commitOn(input, () => {
      const v = input.value.trim()
      if (v === '' || /^https?:\/\/\S+$/i.test(v)) updateSettings((s) => (v === (s[key] ?? '') ? null : { [key]: v }))
    })
  commitUrl(r.geoIpUrl, 'geoIpUrl')
  commitUrl(r.geoSiteUrl, 'geoSiteUrl')
  commitUrl(r.xrayUrl, 'xrayUrl')
  r.xrayUpdate.addEventListener('click', updateXray)
  r.bypass.addEventListener('blur', () => {
    const list = r.bypass.value
      .split(/[\n,;]+/)
      .map((v) => v.trim())
      .filter(Boolean)
    updateSettings((s) => (list.join('\n') === s.bypass.join('\n') ? null : { bypass: list }))
    sync()
  })

  // The login. Switching it on only opens the form: it takes effect when a
  // username and a password are saved. Switching it off is immediate. While
  // there is one, changing it or switching it off takes its password.
  let loginOpen = state.login.enabled
  r.loginUser.value = state.login.username ?? ''
  const needCurrent = () => {
    if (r.loginCurrent.value) return false
    toast(t('settings.loginCurrentNeed'), 'error')
    r.loginCurrent.focus()
    return true
  }
  r.login.addEventListener('click', async () => {
    if (state.login.enabled) {
      if (state.settings.allowWan) return toast(t('settings.loginUsedByWan'), 'error')
      if (needCurrent()) return
      if (await saveLogin(false, '', '', r.loginCurrent.value)) loginOpen = false
      r.loginCurrent.value = ''
    } else {
      loginOpen = !loginOpen
    }
    sync()
    if (loginOpen && !state.login.enabled) r.loginUser.focus()
  })
  r.loginForm.addEventListener('submit', async (e) => {
    e.preventDefault()
    const username = r.loginUser.value.trim()
    const password = r.loginPass.value
    if (!username || (!password && !state.login.hasPassword)) {
      toast(t('settings.loginNeed'), 'error')
      return (username ? r.loginPass : r.loginUser).focus()
    }
    if (state.login.enabled && needCurrent()) return
    r.loginSave.disabled = true
    if (await saveLogin(true, username, password, r.loginCurrent.value)) r.loginPass.value = ''
    r.loginCurrent.value = ''
    r.loginSave.disabled = false
    sync()
  })

  r.allowLan.addEventListener('click', () => flip('allowLan'))
  // Open to the internet only behind the login: its username and password
  // are what those clients have to give the proxy.
  r.allowWan.addEventListener('click', () => {
    if (!state.settings.allowWan && !state.login.enabled) {
      toast(t('settings.allowWanNeedsLogin'), 'error')
      r.login.scrollIntoView({ block: 'center' })
      return r.login.focus()
    }
    // The port offered is the local one's neighbour when the two would clash.
    if (!state.settings.allowWan && state.settings.wanPort === state.settings.mixedPort) {
      return updateSettings((s) => ({ allowWan: true, wanPort: s.mixedPort === 65535 ? 65534 : s.mixedPort + 1 }))
    }
    flip('allowWan')
  })
  // What those clients sign in to the proxy with: its own, not the login's.
  // Shown as it is, to be copied into them. Emptied, the backend makes up a
  // new one at random, which sync() then shows.
  for (const [input, key] of [[r.proxyUser, 'proxyUser'], [r.proxyPass, 'proxyPass']]) {
    commitOn(input, () => {
      const v = key === 'proxyUser' ? input.value.trim() : input.value
      updateSettings((s) => (v === (s[key] ?? '') ? null : { [key]: v }))
    })
  }
  r.strict.addEventListener('click', () => flipTun('strictRoute'))
  r.ipv6.addEventListener('click', () => flipTun('ipv6'))
  r.geoAuto.addEventListener('click', () => flip('geoAutoUpdate'))
  r.geoUpdate.addEventListener('click', updateGeoData)
  r.themes.addEventListener('click', (e) => {
    const theme = e.target.closest('[data-theme-id]')?.dataset.themeId
    if (theme) set('theme', theme)
  })
  // Each language is listed under its own name. The store then rebuilds the whole UI.
  r.locales.addEventListener('change', () => set('language', r.locales.value))

  /**
   * Writes a value into a field unless the user is editing it right now, or
   * changes are still on their way to the backend: until they have arrived
   * the state holds the old values, and showing those would make an edit
   * look rejected. Once they have, this runs again with what was kept.
   */
  function setValue(input, value) {
    value = String(value)
    if (state.busy || document.activeElement === input) return
    if (input.value !== value) input.value = value
  }

  function sync() {
    const s = state.settings
    const env = state.env
    setValue(r.port, s.mixedPort)
    setValue(r.dns, s.tun.dns)
    setValue(r.directDns, s.tun.directDns ?? '')
    setValue(r.mtu, s.tun.mtu)
    setValue(r.bypass, s.bypass.join('\n'))
    r.login.setAttribute('aria-checked', String(state.login.enabled || loginOpen))
    r.loginForm.hidden = !(state.login.enabled || loginOpen)
    r.loginCurrent.closest('.set-row').hidden = !state.login.enabled
    r.loginPass.placeholder = state.login.hasPassword ? t('settings.loginKeep') : ''
    r.allowLan.setAttribute('aria-checked', String(s.allowLan))
    r.allowWan.setAttribute('aria-checked', String(!!s.allowWan))
    r.proxyAuth.hidden = !s.allowWan
    setValue(r.wanHost, s.wanHost ?? '')
    setValue(r.wanPort, s.wanPort ?? '')
    setValue(r.proxyUser, s.proxyUser ?? '')
    setValue(r.proxyPass, s.proxyPass ?? '')
    r.strict.setAttribute('aria-checked', String(s.tun.strictRoute))
    r.ipv6.setAttribute('aria-checked', String(s.tun.ipv6))
    for (const b of r.themes.children) b.setAttribute('aria-pressed', String(b.dataset.themeId === s.theme))
    if (document.activeElement !== r.locales) r.locales.value = locale()

    r.geoAuto.setAttribute('aria-checked', String(!!s.geoAutoUpdate))
    setValue(r.geoIpUrl, s.geoIpUrl ?? '')
    setValue(r.geoSiteUrl, s.geoSiteUrl ?? '')
    const geo = state.geo
    if (geo) {
      // The two files are made together; if they ever differ, the older one is what matters.
      const date = geo.ipDate < geo.siteDate ? geo.ipDate : geo.siteDate
      setText(r.geoInfo, t(geo.downloaded ? 'settings.geoDownloaded' : 'settings.geoBuiltin').replace('{date}', date))
    }
    setText(r.geoUpdate, t(state.updatingGeo ? 'settings.geoUpdating' : 'settings.geoUpdate'))
    r.geoUpdate.disabled = state.updatingGeo

    setValue(r.xrayUrl, s.xrayUrl ?? '')
    const xray = state.xray
    if (xray) {
      setText(r.xrayInfo, !xray.supported ? t('settings.xrayUnsupported') : xray.installed ? t('settings.xrayVersion').replace('{version}', xray.version || '?') : t('settings.xrayMissing'))
      setText(r.xrayUpdate, t(state.updatingXray ? 'settings.xrayGetting' : xray.installed ? 'settings.xrayUpdate' : 'settings.xrayGet'))
      r.xrayUpdate.disabled = state.updatingXray || !xray.supported
    }

    setText(r.version, env.version)
    setText(r.platform, `${env.os}/${env.arch}`)
    setText(r.privilege, env.elevated ? t('settings.elevated') : t('settings.notElevated'))
    setText(r.configPath, env.configPath)
  }

  return { sync }
}
