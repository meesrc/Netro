// Application shell: sidebar navigation, the current view, and the toast.
import { esc, icon, refs, setText } from './dom.js'
import * as api from './api.js'
import { confirmDelete } from './confirm-dialog.js'
import { applyLang, checkDictionaries, locale, onLocaleChange, t } from './i18n.js'
import { applyTheme, dismissToast, init, state, subscribe } from './store.js'
import * as dashboard from './views/dashboard.js'
import * as servers from './views/servers.js'
import * as rules from './views/rules.js'
import * as settings from './views/settings.js'
import * as logs from './views/logs.js'

// Each view module exports mount(container, { navigate }) and returns
// { sync, destroy? }: mount builds the DOM once, sync refreshes it from state.
const views = { dashboard, servers, rules, settings, logs }
const app = document.getElementById('app')

let currentName = 'dashboard'
let current = null
let shell = null

function navigate(name) {
  current?.destroy?.()
  currentName = name
  shell.content.scrollTop = 0
  current = views[name].mount(shell.content, { navigate })
  sync()
}


/** Builds the whole UI. Called at startup and again when the language changes. */
function build() {
  current?.destroy?.()
  // A language change rebuilds the page the user is looking at.
  const scrolled = shell?.content.scrollTop ?? 0
  // data-os lets CSS adapt to platform chrome (macOS overlays the traffic
  // lights on the sidebar because its title bar is hidden).
  app.innerHTML = `
    <div class="shell" data-os="${esc(state.env.os)}">
      <aside class="sidebar">
        <div class="brand"><div class="logo" data-ref="logo">${icon('bolt')}</div><span>Netro</span></div>
        <nav data-ref="nav">
          ${Object.keys(views)
            .map((name) => `<button class="nav-item" data-view="${name}">${icon(name)}${esc(t('nav.' + name))}</button>`)
            .join('')}
        </nav>
        <div class="sidebar-foot">
          <span class="dot" data-ref="dot"></span><span data-ref="foot"></span>
          ${state.env.web ? `<button class="btn ghost icon-only" data-ref="quit" title="${esc(t('web.quitTitle'))}" aria-label="${esc(t('web.quitTitle'))}">${icon('power')}</button>` : ''}
        </div>
      </aside>
      <main class="content" data-ref="content"></main>
      <div class="toast selectable" role="status" data-ref="toast" hidden></div>
    </div>`
  shell = refs(app)
  shell.nav.addEventListener('click', (e) => {
    const button = e.target.closest('[data-view]')
    if (button) navigate(button.dataset.view)
  })
  shell.toast.addEventListener('click', dismissToast)
  // In a web browser there is no tray to quit from (netro -web).
  shell.quit?.addEventListener('click', async () => {
    if (!(await confirmDelete(t('web.quitTitle'), t('web.quitText'), { label: t('web.quit'), glyph: 'power' }))) return
    await api.exit().catch(() => {})
    stopped = true
    app.innerHTML = `<div class="stopped">${esc(t('web.stopped'))}</div>`
  })
  navigate(currentName)
  shell.content.scrollTop = scrolled
}

// Nothing is drawn while the window cannot be seen (minimised or hidden):
// the state keeps changing every second, and is drawn once when it is back.
let stale = false
document.addEventListener('visibilitychange', () => {
  if (!document.hidden && stale) sync()
})

let stopped = false // the program was told to quit: there is nothing left to draw

function sync() {
  if (stopped) return
  if (document.hidden) {
    stale = true
    return
  }
  stale = false
  const running = state.status.running
  shell.logo.classList.toggle('on', running)
  shell.dot.classList.toggle('on', running)
  setText(shell.foot, running ? t('status.connected') : t('status.disconnected'))
  for (const button of shell.nav.children) {
    if (button.dataset.view === currentName) button.setAttribute('aria-current', 'page')
    else button.removeAttribute('aria-current')
  }

  shell.toast.hidden = !state.toast
  if (state.toast) {
    setText(shell.toast, state.toast.text)
    shell.toast.classList.toggle('error', state.toast.kind === 'error')
  }

  applyTheme()
  current.sync()
}

/**
 * Asks for the username and password (Settings → Security) and resolves once
 * they were right. Nothing else has been loaded by then, so the form is in
 * the system's language and theme.
 */
function signIn() {
  applyTheme()
  app.innerHTML = `
    <form class="login card">
      <div class="login-brand"><span class="logo on">${icon('bolt')}</span><h1>${esc(t('login.title'))}</h1></div>
      <label class="field"><span>${esc(t('settings.loginUser'))}</span><input class="input" data-ref="user" autocomplete="username" spellcheck="false" required /></label>
      <label class="field"><span>${esc(t('settings.loginPass'))}</span><input class="input" data-ref="pass" type="password" autocomplete="current-password" required /></label>
      <p class="login-error" data-ref="error" role="alert" hidden>${esc(t('login.wrong'))}</p>
      <button class="btn primary" type="submit" data-ref="submit">${esc(t('login.submit'))}</button>
    </form>`
  const r = refs(app)
  r.user.focus()
  return new Promise((resolve) => {
    app.firstElementChild.addEventListener('submit', async (e) => {
      e.preventDefault()
      r.submit.disabled = true
      r.error.hidden = true
      try {
        await api.login(r.user.value, r.pass.value)
        resolve()
      } catch (err) {
        // Anything but a wrong guess (too many attempts, Netro gone) in its own words.
        const text = String(err?.message ?? err)
        r.error.textContent = /wrong username or password/i.test(text) ? t('login.wrong') : text
        r.error.hidden = false
        r.submit.disabled = false
        r.pass.select()
      }
    })
  })
}

async function start() {
  checkDictionaries()
  applyLang()
  const access = await api.loginState()
  if (access.required && !access.unlocked) await signIn()
  await init()
  build()
  subscribe(sync)
  onLocaleChange(build)
  // The tray menu is drawn by the backend and follows the language shown here.
  const report = () => api.reportLanguage(locale()).catch(() => {})
  onLocaleChange(report)
  report()
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change', applyTheme)
}

start().catch((err) => {
  // Without this a startup failure would leave a blank window.
  app.innerHTML = `<pre class="fatal selectable">${esc(err?.stack ?? err)}</pre>`
})
