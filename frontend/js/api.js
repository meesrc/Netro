// Calls into the Go backend. Every function maps to an exported method of
// internal/service.Service; keep this list in sync with that file.
//
// The Wails runtime is served by the application itself at /wails/runtime.js,
// so nothing has to be installed or bundled.
import { Call, Events } from '/wails/runtime.js'

const call = (method, ...args) => Call.ByName(`netro/internal/service.Service.${method}`, ...args)

export const getEnvironment = () => call('GetEnvironment')
export const getConfig = () => call('GetConfig')
export const getStatus = () => call('GetStatus')
export const getTraffic = () => call('GetTraffic')
export const getLogs = () => call('GetLogs')
export const clearLogs = () => call('ClearLogs')
export const connect = () => call('Connect')
export const disconnect = () => call('Disconnect')
export const saveProfile = (profile) => call('SaveProfile', profile)
export const deleteProfile = (id) => call('DeleteProfile', id)
export const saveSubscription = (subscription) => call('SaveSubscription', subscription)
export const updateSubscription = (id) => call('UpdateSubscription', id)
export const deleteSubscription = (id) => call('DeleteSubscription', id)
export const renameGroup = (name, to) => call('RenameGroup', name, to)
export const deleteGroup = (name) => call('DeleteGroup', name)
export const saveRuleSet = (ruleSet) => call('SaveRuleSet', ruleSet)
export const updateRuleSet = (id) => call('UpdateRuleSet', id)
export const deleteRuleSet = (id) => call('DeleteRuleSet', id)
export const getGeoData = () => call('GetGeoData')
export const updateGeoData = () => call('UpdateGeoData')
export const getXray = () => call('GetXray')
export const updateXray = () => call('UpdateXray')
export const scanProcesses = (dir) => call('ScanProcesses', dir)
export const pickDirectory = () => call('PickDirectory')
export const setActive = (id) => call('SetActive', id)
export const updateSettings = (settings) => call('UpdateSettings', settings)
export const testLatency = (id) => call('TestLatency', id)
export const testChainHop = (ids, index) => call('TestChainHop', ids, index)
export const relaunchElevated = () => call('RelaunchElevated')
export const reportLanguage = (lang) => call('ReportLanguage', lang)
export const exit = () => call('Exit')
export const loginState = () => call('LoginState')
export const login = (username, password) => call('Login', username, password)
export const setLogin = (enabled, username, password, current) => call('SetLogin', enabled, username, password, current)

/** Subscribes to a backend event; the handler receives the event payload. */
export const on = (name, handler) => Events.On(name, (event) => handler(event.data))
