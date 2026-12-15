// The single source of truth for the UI. The Go side owns the data; `state`
// mirrors it and is refreshed by backend events and after every call. Views
// subscribe and update their DOM when notified.
import * as api from './api.js'
import { setLocale, t } from './i18n.js'

const idleStatus = {
  running: false,
  mode: 'system',
  profileId: '',
  profileName: '',
  listenAddr: '',
  tunName: '',
  startedAt: 0,
  upload: 0,
  download: 0,
  uploadRate: 0,
  downloadRate: 0,
  connections: 0,
}

export const state = {
  env: null, // GetEnvironment(): os, arch, version, elevated, ...
  profiles: [],
  subscriptions: [], // where some of the profiles (those with .sub) come from
  updatingSubs: {}, // subscription id -> true while it downloads
  activeId: '',
  ruleSets: [], // routing rule sets; settings.ruleId selects one
  settings: null,
  login: { enabled: false, username: '' }, // whether the interface asks for a username and password
  status: idleStatus,
  logs: [],
  logsEpoch: 0, // bumped when the log is cleared, so the view starts over
  logsDropped: 0, // how many of the oldest lines have been dropped so far
  busy: false, // a connect / disconnect / settings change is in flight
  toggling: false, // 'connect' or 'disconnect' while that is what is in flight
  updatingRules: {}, // rule set id -> true while its subscription downloads
  geo: null, // GetGeoData(): dates of the geoip / geosite data in use
  updatingGeo: false,
  xray: null, // GetXray(): { supported, installed, version } of the Xray core
  updatingXray: false,
  traffic: [], // the rates of the last minute, one { up, down } a second, oldest first (see chart.js)
  latency: {}, // profile id -> { loading, ms?, error? }
  toast: null, // { text, kind: 'error' | 'info' }
}

const maxLogs = 500
const trafficSamples = 60 // chart.js: chartSamples
const listeners = new Set()
let queued = false

export const subscribe = (fn) => listeners.add(fn)

/** Schedules one notification per microtask, however many fields changed. */
export function notify() {
  if (queued) return
  queued = true
  queueMicrotask(() => {
    queued = false
    for (const fn of listeners) fn()
  })
}

let toastTimer

export function toast(text, kind = 'info') {
  state.toast = { text, kind }
  clearTimeout(toastTimer)
  toastTimer = setTimeout(dismissToast, kind === 'error' ? 7000 : 2500)
  notify()
}

export function dismissToast() {
  state.toast = null
  notify()
}

const message = (err) => (err instanceof Error ? err.message : typeof err === 'string' ? err : JSON.stringify(err))

/** Runs a backend call and shows a toast when it fails. Resolves to success. */
async function attempt(action) {
  try {
    await action()
    return true
  } catch (err) {
    toast(message(err), 'error')
    return false
  }
}

async function refresh() {
  const cfg = await api.getConfig()
  state.profiles = cfg.profiles ?? []
  state.subscriptions = cfg.subscriptions ?? []
  state.activeId = cfg.activeId
  state.ruleSets = (cfg.ruleSets ?? []).map((rs) => ({ ...rs, rules: rs.rules ?? [] }))
  state.settings = { ...cfg.settings, bypass: cfg.settings.bypass ?? [] }
  state.login = cfg.login ?? { enabled: false, username: '' } // the password itself never comes here
  state.status = await api.getStatus()
  state.geo = await api.getGeoData()
  state.xray = await api.getXray()
  setLocale(state.settings.language) // rebuilds the UI when it changed
  notify()
}

/**
 * Runs an action that changes the session, with the busy flag held. Actions
 * asked for while another one runs wait their turn instead of being dropped:
 * a switch clicked right after a field was edited must still take effect.
 * They are written to read the state when they start, not when they were
 * asked for, so each builds on what the one before it left.
 */
let pending = Promise.resolve()
let waiting = 0

function exclusive(action) {
  waiting++
  // Busy from this very moment, not from when the action gets its turn:
  // whatever is asked for next, even in the same event, must know.
  state.busy = true
  notify()
  const run = pending.then(async () => {
    const ok = await attempt(action)
    // Also on failure: this restores whatever the backend actually kept.
    await refresh().catch(() => {})
    if (--waiting === 0) state.busy = false
    notify()
    return ok
  })
  pending = run.catch(() => {})
  return run
}

export async function init() {
  // The backend reports once a second, connected or not, and each report is
  // the next sample of the traffic chart. It keeps the last minute itself,
  // so a window opened later does not start with an empty chart.
  state.traffic = (await api.getTraffic().catch(() => null)) ?? []
  api.on('netro:status', (status) => {
    state.status = status
    state.traffic.push({ up: status.running ? status.uploadRate : 0, down: status.running ? status.downloadRate : 0 })
    if (state.traffic.length > trafficSamples) state.traffic.shift()
    notify()
  })
  // A subscription or the geo data was updated in the background.
  api.on('netro:config', () => refresh().catch(() => {}))
  api.on('netro:log', (entry) => {
    state.logs.push(entry)
    if (state.logs.length > maxLogs) {
      state.logsDropped += state.logs.length - maxLogs
      state.logs.splice(0, state.logs.length - maxLogs)
    }
    notify()
  })
  state.env = await api.getEnvironment()
  state.logs = (await api.getLogs()) ?? []
  await refresh()
  // Earlier versions kept the language in the web view's storage.
  const old = localStorage.getItem('netro.locale')
  if (old && (state.settings.language || (await updateSettings({ language: old })))) {
    localStorage.removeItem('netro.locale') // only once it is safely in the settings
  }
}

export const activeProfile = () => state.profiles.find((p) => p.id === state.activeId)

// Not queued: a second press while the first is still at work would undo it.
export async function toggleConnection() {
  if (state.busy) return false
  // Which way is decided now: the status flips before the call returns.
  const disconnect = state.status.running
  state.toggling = disconnect ? 'disconnect' : 'connect'
  const ok = await exclusive(() => (disconnect ? api.disconnect() : api.connect()))
  state.toggling = false
  notify()
  return ok
}

/**
 * Runs change(), which looks at the state and returns the backend call to
 * make, or null when there is nothing to change. With other actions waiting
 * it looks only when its turn comes: what is "unchanged" or "the opposite"
 * depends on what those leave behind. (Click server B, then A again before
 * the reconnect is over: A is not "already active" by then.)
 */
function change(decide) {
  if (!state.busy) {
    const call = decide()
    return call ? exclusive(call) : Promise.resolve(true)
  }
  return exclusive(() => decide()?.())
}

export const selectProfile = (id) => change(() => (id === state.activeId ? null : () => api.setActive(id)))

/**
 * Changes settings. patch is the fields to change, or a function that works
 * them out from the current settings and returns null for "nothing to do";
 * use the function whenever the new value depends on the old one (a switch,
 * one field of the tun object).
 */
export const updateSettings = (patch) =>
  change(() => {
    const fields = typeof patch === 'function' ? patch(state.settings) : patch
    return fields ? () => api.updateSettings({ ...state.settings, ...fields }) : null
  })

/** Built-in rule sets are named by the app, so their names are translated. */
// "Bypass mainland China" is an ordinary rule set that comes with a new
// installation: until it is renamed, its name is shown in the interface's language.
export const ruleName = (rs) => (rs.builtin || (rs.id === 'bypass-cn' && rs.name === 'Bypass mainland China') ? t('rules.name.' + rs.id) : rs.name)

export const selectRule = (id) => updateSettings((s) => (id === s.ruleId ? null : { ruleId: id }))

// Saving or deleting the rule set in use reconnects, hence exclusive().
export const saveRuleSet = (ruleSet) => exclusive(() => api.saveRuleSet(ruleSet))

export const deleteRuleSet = (id) => exclusive(() => api.deleteRuleSet(id))

/** Downloads a subscription again. */
export async function updateRuleSet(id) {
  state.updatingRules[id] = true
  notify()
  const ok = await attempt(() => api.updateRuleSet(id))
  delete state.updatingRules[id]
  await refresh().catch(() => {})
  return ok
}

/** Downloads the geoip / geosite data again. */
export async function updateGeoData() {
  if (state.updatingGeo) return false
  state.updatingGeo = true
  notify()
  const ok = await attempt(api.updateGeoData)
  state.updatingGeo = false
  await refresh().catch(() => {})
  if (ok) toast(t('settings.geoUpdated'))
  return ok
}

/** Downloads the Xray core, or a newer one. */
export async function updateXray() {
  if (state.updatingXray) return false
  state.updatingXray = true
  notify()
  let info = null
  const ok = await attempt(async () => {
    info = await api.updateXray()
  })
  state.updatingXray = false
  await refresh().catch(() => {})
  if (ok && info) toast(t(info.upToDate ? 'settings.xrayUpToDate' : 'settings.xrayInstalled').replace('{version}', info.version))
  return ok
}

export async function saveProfile(profile) {
  const ok = await attempt(() => api.saveProfile(profile))
  await refresh().catch(() => {})
  return ok
}

export async function deleteProfile(id) {
  await attempt(() => api.deleteProfile(id))
  delete state.latency[id]
  await refresh().catch(() => {})
}

// Changing a subscription can replace the server in use, which reconnects, hence exclusive().
export const saveSubscription = (subscription) => exclusive(() => api.saveSubscription(subscription))

export const deleteSubscription = (id) => exclusive(() => api.deleteSubscription(id))

// Groups made by hand. Deleting one can remove the server in use.
export const renameGroup = (name, to) => exclusive(() => api.renameGroup(name, to))

export const deleteGroup = (name) => exclusive(() => api.deleteGroup(name))

/** Downloads a subscription's servers again. */
export async function updateSubscription(id) {
  if (state.updatingSubs[id]) return false
  state.updatingSubs[id] = true
  notify()
  const ok = await exclusive(() => api.updateSubscription(id))
  delete state.updatingSubs[id]
  notify()
  if (ok) toast(t('servers.subUpdated').replace('{n}', state.profiles.filter((p) => p.sub === id).length))
  return ok
}

export async function testLatency(id) {
  state.latency[id] = { loading: true }
  notify()
  try {
    state.latency[id] = { loading: false, ms: await api.testLatency(id) }
  } catch (err) {
    state.latency[id] = { loading: false, error: message(err) }
  }
  notify()
}

/**
 * Tests every server, a few at a time: each test of an Xray server starts a
 * core of its own, and a subscription can hold hundreds.
 */
export async function testAll() {
  const ids = state.profiles.map((p) => p.id)
  for (const id of ids) state.latency[id] = { loading: true } // all shown as waiting from the start
  notify()
  const worker = async () => {
    for (let id = ids.shift(); id !== undefined; id = ids.shift()) await testLatency(id)
  }
  await Promise.all(Array.from({ length: 6 }, worker))
}

export async function clearLogs() {
  await attempt(api.clearLogs)
  state.logs = []
  state.logsEpoch++
  notify()
}

export const relaunchElevated = () => attempt(api.relaunchElevated)

/** Applies the theme setting to <html>, following the OS when set to auto. */
/**
 * Switches the login of the interface on or off (Settings → Security). An
 * empty password keeps the one there is. Resolves to success.
 */
export async function saveLogin(enabled, username, password, current = '') {
  try {
    await api.setLogin(enabled, username, password, current)
    await refresh()
    toast(t(enabled ? 'settings.loginSaved' : 'settings.loginOff'))
    return true
  } catch (err) {
    toast(message(err), 'error')
    return false
  }
}

export function applyTheme() {
  const theme = state.settings?.theme ?? 'auto'
  const dark = theme === 'dark' || (theme !== 'light' && matchMedia('(prefers-color-scheme: dark)').matches)
  document.documentElement.dataset.theme = dark ? 'dark' : 'light'
}
