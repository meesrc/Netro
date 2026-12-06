// The add / edit server dialog. It lives outside the views so re-rendering
// the server list underneath cannot disturb what the user is typing.
import { esc, icon, refs, setText, trapFocus } from './dom.js'
import { t } from './i18n.js'
import * as api from './api.js'
import { saveProfile, state, toast } from './store.js'
import {
  buildXrayLink,
  emptyXrayFields,
  parseXrayLink,
  xrayApplies,
  xrayFingerprints,
  xrayFlows,
  xrayHeaders,
  xrayMethods,
  xrayModes,
  xrayNetworks,
  xrayProtocols,
  xraySecurities,
  xrayVmessSecurities,
} from './xray-link.js'

const schemes = { 'socks5:': 'socks5', 'socks5h:': 'socks5', 'socks:': 'socks5', 'http:': 'http' }
const defaultPort = { socks5: 1080, http: 8080 }
// Links for the Xray core; the backend reads them (internal/xray).
const xraySchemes = ['vless:', 'vmess:', 'trojan:', 'ss:', 'hysteria2:', 'hy2:', 'wireguard:', 'wg:']

/** Parses socks5://user:pass@host:port#name style links; null when invalid. */
export function parseLink(text) {
  text = text.trim()
  const scheme = text.slice(0, text.indexOf(':') + 1).toLowerCase()
  if (xraySchemes.includes(scheme)) {
    let name = ''
    try {
      // vmess:// keeps its name inside; the backend fills that one in.
      if (scheme !== 'vmess:' && text.includes('#')) name = decodeURIComponent(text.slice(text.indexOf('#') + 1))
    } catch {}
    return { type: 'xray', xray: text, name }
  }
  const type = schemes[scheme]
  if (!type) return null
  try {
    // URL only parses the authority of "special" schemes, so read the rest
    // as if it were http.
    const url = new URL('http:' + text.slice(scheme.length))
    if (!url.hostname) return null
    // URL leaves out a port that is the default of the scheme it was given,
    // so ":80" has to be read from the text itself.
    const authority = text.slice(scheme.length).replace(/^\/\//, '').split(/[/?#]/)[0]
    const port = /:(\d+)$/.exec(authority.slice(authority.lastIndexOf('@') + 1))?.[1]
    return {
      type,
      host: url.hostname.replace(/^\[|\]$/g, ''),
      port: Number(port) || defaultPort[type],
      username: decodeURIComponent(url.username),
      password: decodeURIComponent(url.password),
      name: url.hash.length > 1 ? decodeURIComponent(url.hash.slice(1)) : '',
    }
  } catch {
    return null
  }
}

const protocolNames = { vless: 'VLESS', vmess: 'VMess', trojan: 'Trojan', shadowsocks: 'Shadowsocks', hysteria2: 'Hysteria 2', wireguard: 'WireGuard' }
const networkNames = { tcp: 'TCP', ws: 'WebSocket', grpc: 'gRPC', httpupgrade: 'HTTPUpgrade', xhttp: 'XHTTP', kcp: 'mKCP' }
const securityNames = { tls: 'TLS', reality: 'REALITY' }

const options = (values, label = (v) => v) => values.map((v) => `<option value="${esc(v)}">${esc(label(v))}</option>`).join('')

/**
 * The form for an Xray server, one entry per field of xray-link.js, in the
 * order shown. Which of them apply is decided there (xrayApplies); entries
 * without `applies` always do.
 */
const xrayInputs = () => [
  { key: 'protocol', label: t('form.xProtocol'), wide: true, choices: xrayProtocols, names: (v) => protocolNames[v], applies: false },
  { key: 'host', label: t('form.host'), placeholder: 'server.example.com', required: true, applies: false },
  { key: 'port', label: t('form.port'), number: [1, 65535], required: true, applies: false },
  { key: 'secret', label: '', wide: true, required: true, applies: false },
  { key: 'method', label: t('form.xMethod'), wide: true, choices: xrayMethods },
  { key: 'vmessSecurity', label: t('form.xMethod'), wide: true, choices: xrayVmessSecurities },
  { key: 'flow', label: t('form.xFlow'), choices: xrayFlows, names: (v) => v || t('form.none') },
  { key: 'encryption', label: t('form.xEncryption'), placeholder: 'none' },
  { key: 'network', label: t('form.xNetwork'), choices: xrayNetworks, names: (v) => networkNames[v] },
  { key: 'security', label: t('form.xSecurity'), choices: [] },
  { key: 'header', label: t('form.xHeader'), wide: true, choices: xrayHeaders, names: (v) => (v === 'none' ? t('form.none') : 'HTTP') },
  { key: 'path', label: '', optional: true },
  { key: 'hostHeader', label: '', optional: true },
  { key: 'mode', label: t('form.xMode'), wide: true, choices: [] },
  { key: 'extra', label: t('form.xExtra'), wide: true, optional: true },
  { key: 'sni', label: 'SNI', optional: true },
  { key: 'fingerprint', label: t('form.xFingerprint'), choices: xrayFingerprints, names: (v) => v || t('form.xDefault') },
  { key: 'alpn', label: 'ALPN', placeholder: 'h2,http/1.1' },
  { key: 'pinned', label: t('form.xPinned'), optional: true },
  { key: 'insecure', label: t('form.xInsecure'), help: t('form.xInsecureHelp'), wide: true, check: true },
  { key: 'publicKey', label: t('form.xPublicKey'), required: true },
  { key: 'shortId', label: 'Short ID', optional: true },
  { key: 'spiderX', label: 'SpiderX', wide: true, optional: true },
  { key: 'obfs', label: t('form.xObfs'), wide: true, optional: true },
  { key: 'peerKey', label: t('form.xPeerKey'), wide: true, required: true },
  { key: 'local', label: t('form.xLocal'), wide: true, placeholder: '10.0.0.2/32, fd00::2/128' },
  { key: 'reserved', label: 'Reserved', placeholder: '0,0,0' },
  { key: 'mtu', label: 'MTU', number: [576, 1500], placeholder: '1420' },
  { key: 'psk', label: t('form.xPsk'), wide: true, optional: true },
]

/** What a type of server is called in lists. */
export const typeLabel = (type) => (type === 'chain' ? t('form.chain') : String(type).toUpperCase())

/** The group of servers that are not given one (config.DefaultGroup). */
export const defaultGroup = 'Default'

/** The groups there are to choose from: those of the servers, and the subscriptions. */
export const groupNames = () => [...new Set([defaultGroup, ...state.profiles.map((p) => p.group), ...state.subscriptions.map((s) => s.name)].filter(Boolean))]

const xrayRef = (key) => 'x' + key[0].toUpperCase() + key.slice(1)

function xrayInputHTML(input) {
  const ref = xrayRef(input.key)
  // A tick box: its value is '1' when ticked (see readXray).
  if (input.check)
    return `
        <div class="field wide" data-for="manual" data-key="${input.key}">
          <label class="check"><input type="checkbox" data-ref="${ref}" /><span data-ref="${ref}Label">${esc(input.label)}</span></label>
          <small class="set-desc">${esc(input.help)}</small>
        </div>`
  const control = input.choices
    ? `<select class="select" data-ref="${ref}">${options(input.choices, input.names)}</select>`
    : `<input class="input mono" data-ref="${ref}" spellcheck="false" autocomplete="off" ${input.number ? `type="number" min="${input.number[0]}" max="${input.number[1]}"` : ''} placeholder="${esc(input.placeholder ?? (input.optional ? t('form.optional') : ''))}" />`
  return `
        <label class="field${input.wide ? ' wide' : ''}" data-for="manual" data-key="${input.key}">
          <span data-ref="${ref}Label">${esc(input.label)}</span>
          ${control}
        </label>`
}

/** Opens the dialog; pass a profile to edit it, nothing to add a new one. */
export function openProfileDialog(profile) {
  const editing = !!profile
  let type = profile?.type ?? 'socks5'
  const inputs = xrayInputs()
  const fromSub = profile?.sub ? state.subscriptions.find((s) => s.id === profile.sub) : null

  const backdrop = document.createElement('div')
  backdrop.className = 'backdrop'
  backdrop.innerHTML = `
    <form class="card dialog" role="dialog" aria-modal="true">
      <header class="dialog-head">
        <h2>${esc(editing ? t('form.edit') : t('form.add'))}</h2>
        <button type="button" class="btn ghost icon-only" data-ref="close" aria-label="${esc(t('form.cancel'))}">${icon('close')}</button>
      </header>

      <div class="dialog-grid">
        <label class="field">
          <span>${esc(t('form.name'))}</span>
          <input class="input" data-ref="name" placeholder="${esc(t('form.optional'))}" />
        </label>
        <label class="field">
          <span>${esc(t('form.group'))}</span>
          <input class="input" data-ref="group" list="profile-groups" placeholder="${defaultGroup}" autocomplete="off" />
          <datalist id="profile-groups">${groupNames().map((g) => `<option value="${esc(g)}"></option>`).join('')}</datalist>
        </label>
        <div class="field wide">
          <span>${esc(t('form.type'))}</span>
          <div class="segmented" data-ref="types">
            <button type="button" data-type="socks5">SOCKS5</button>
            <button type="button" data-type="http">HTTP</button>
            <button type="button" data-type="xray">Xray</button>
            <button type="button" data-type="chain">${esc(t('form.chain'))}</button>
          </div>
        </div>

        <label class="field" data-for="plain">
          <span>${esc(t('form.host'))}</span>
          <input class="input mono" data-ref="host" spellcheck="false" placeholder="proxy.example.com" />
        </label>
        <label class="field" data-for="plain">
          <span>${esc(t('form.port'))}</span>
          <input class="input mono" data-ref="port" type="number" min="1" max="65535" />
        </label>
        <label class="field" data-for="plain">
          <span>${esc(t('form.username'))}</span>
          <input class="input" data-ref="username" placeholder="${esc(t('form.optional'))}" autocomplete="off" spellcheck="false" />
        </label>
        <label class="field" data-for="plain">
          <span>${esc(t('form.password'))}</span>
          <input class="input" data-ref="password" type="password" placeholder="${esc(t('form.optional'))}" autocomplete="off" />
        </label>
${inputs.map(xrayInputHTML).join('')}

        <div class="field wide" data-for="chain">
          <span class="chain-label">
            ${esc(t('form.chainNodes'))}
            <span class="chain-tools">
              <span class="chain-total" data-ref="chainTotal" hidden></span>
              <button type="button" class="chain-test-all" data-ref="chainTestAll">${icon('bolt')}${esc(t('form.chainTestAll'))}</button>
            </span>
          </span>
          <ol class="chain-list" data-ref="chainList"></ol>
          <div class="chain-add">
            <select class="select" data-ref="chainPick" aria-label="${esc(t('form.chainPick'))}"></select>
            <button type="button" class="btn" data-ref="chainAdd">${icon('plus')}${esc(t('form.chainAdd'))}</button>
          </div>
          <small class="set-desc">${esc(t('form.chainHelp'))}</small>
        </div>

        <label class="field wide" data-for="text">
          <span>${esc(t('form.xray'))}</span>
          <textarea class="textarea mono" data-ref="xray" rows="6" spellcheck="false" placeholder="${esc(t('form.xrayHint'))}"></textarea>
          <small class="field-error" data-ref="xrayTextOnly" hidden></small>
        </label>
        <small class="set-desc wide" data-ref="xrayDropped" hidden></small>
        <small class="set-desc wide" data-ref="xrayNote" hidden></small>
      </div>

      <footer class="dialog-foot">
        <label class="check" data-ref="useLinkLabel">
          <input type="checkbox" data-ref="useLink" />
          <span>${esc(t('form.import'))}</span>
        </label>
        <button type="button" class="btn" data-ref="cancel">${esc(t('form.cancel'))}</button>
        <button type="submit" class="btn primary" data-ref="save">${esc(t('form.save'))}</button>
      </footer>
    </form>`

  const r = refs(backdrop)
  const form = backdrop.querySelector('form')
  const control = (key) => r[xrayRef(key)]

  /** The Xray form as fields (see xray-link.js). */
  function readXray() {
    const f = emptyXrayFields()
    for (const { key, number, check } of inputs)
      f[key] = check ? (control(key).checked ? '1' : '') : number && control(key).value !== '' ? Number(control(key).value) : control(key).value.trim()
    return f
  }

  /** Sets a select to a value, adding it when the list does not have it (a method of a newer core, say). */
  function choose(select, value) {
    if (![...select.options].some((o) => o.value === value)) select.add(new Option(value, value))
    select.value = value
  }

  function writeXray(f) {
    for (const { key, choices, check } of inputs) {
      if (key === 'security' || key === 'mode') continue
      if (check) control(key).checked = !!f[key]
      else if (choices) choose(control(key), String(f[key] ?? ''))
      else control(key).value = f[key] ?? ''
    }
    offerChoices(f.security, f.mode)
  }

  /** Offers the kinds of security and the modes that go with the protocol and transport, keeping the choice when it still applies. */
  function offerChoices(security = r.xSecurity.value, mode = r.xMode.value) {
    const protocol = r.xProtocol.value
    const network = r.xNetwork.value
    const securities = xraySecurities(protocol, network)
    r.xSecurity.innerHTML = options(securities, (v) => securityNames[v] ?? t('form.none'))
    r.xSecurity.value = securities.includes(security) ? security : securities.includes('tls') ? 'tls' : ''
    const modes = xrayModes(protocol, network)
    r.xMode.innerHTML = options(modes)
    r.xMode.value = modes.includes(mode) ? mode : (modes[0] ?? '')
  }

  /**
   * Shows the fields that apply. A plain proxy has its four; an Xray server
   * has the form, or, with "paste a link" ticked, the text box that takes a
   * link or JSON. For a plain proxy the tick opens the one-line link field.
   */
  function layout() {
    const xray = type === 'xray'
    const isChain = type === 'chain'
    const text = xray && asText
    const f = readXray()
    const applies = xrayApplies(f)
    for (const field of backdrop.querySelectorAll('[data-for]')) {
      const kind = field.dataset.for
      const on =
        kind === 'chain' ? isChain : kind === 'plain' ? !xray && !isChain : kind === 'text' ? text : xray && !text && applies[field.dataset.key] !== false
      field.hidden = !on
      // What is not shown takes no part in checking the form either.
      for (const c of field.querySelectorAll('input, select, textarea')) c.disabled = !on
    }
    for (const input of inputs) if (input.required) control(input.key).required = true
    const uuid = f.protocol === 'vless' || f.protocol === 'vmess'
    setText(r.xSecretLabel, uuid ? t('form.xId') : f.protocol === 'wireguard' ? t('form.xPrivateKey') : t('form.password'))
    setText(r.xPathLabel, f.network === 'grpc' ? t('form.xService') : t('form.xPath'))
    setText(r.xHostHeaderLabel, f.network === 'grpc' ? 'Authority' : 'Host')
    r.useLinkLabel.hidden = isChain
    r.host.required = r.port.required = !xray && !isChain
    if (isChain) drawChain()
    r.xray.required = text
    const core = state.xray
    const note = xray && core && !core.installed ? t(core.supported ? 'form.xrayMissing' : 'settings.xrayUnsupported') : ''
    setText(r.xrayNote, note)
    r.xrayNote.hidden = !note
  }

  function setType(next) {
    // Follow the conventional port unless the user already chose another one.
    if (defaultPort[next] && Number(r.port.value) === defaultPort[type]) r.port.value = defaultPort[next]
    type = next
    for (const button of r.types.children) button.setAttribute('aria-pressed', String(button.dataset.type === type))
    layout()
  }

  // The node chain: ids of servers in the order traffic passes them, and
  // what testing each step gave (id -> { loading } | { ms } | { error }).
  let chain = [...(profile?.chain ?? [])]
  let steps = {}
  const server = (id) => state.profiles.find((p) => p.id === id)

  function drawChain() {
    r.chainList.innerHTML = chain
      .map((id, i) => {
        const p = server(id)
        const step = steps[id]
        const result = !step
          ? ''
          : step.loading
            ? `<span class="latency">…</span>`
            : step.ms
              ? `<span class="latency ${step.ms < 300 ? 'good' : step.ms < 800 ? 'fair' : 'slow'}">${step.ms} ms</span>`
              : `<span class="latency slow" title="${esc(step.error)}">${esc(t('servers.failed'))}</span>`
        // The first step is from this machine; each later one from the node before it.
        const from = i === 0 ? t('form.chainLocal') : (server(chain[i - 1])?.name ?? t('form.chainMissing'))
        const hint = t('form.chainTest').replace('{from}', () => from).replace('{to}', () => p?.name ?? '')
        return `
          <li data-index="${i}">
            <span class="chain-no">${i + 1}</span>
            <span class="chain-name">${esc(p?.name ?? t('form.chainMissing'))}${p ? `<span class="badge">${esc(typeLabel(p.type))}</span>` : ''}</span>
            ${result}
            <button type="button" class="btn ghost icon-only" data-act="test" title="${esc(hint)}" aria-label="${esc(hint)}" ${p ? '' : 'disabled'}>${icon('bolt')}</button>
            <button type="button" class="btn ghost icon-only" data-act="up" title="${esc(t('form.chainUp'))}" aria-label="${esc(t('form.chainUp'))}" ${i === 0 ? 'disabled' : ''}>${icon('up')}</button>
            <button type="button" class="btn ghost icon-only" data-act="down" title="${esc(t('form.chainDown'))}" aria-label="${esc(t('form.chainDown'))}" ${i === chain.length - 1 ? 'disabled' : ''}>${icon('down')}</button>
            <button type="button" class="btn ghost danger icon-only" data-act="remove" title="${esc(t('servers.delete'))}" aria-label="${esc(t('servers.delete'))}">${icon('trash')}</button>
          </li>`
      })
      .join('')
    // What can still be added: any server that is not a chain itself and not in it already.
    const free = state.profiles.filter((p) => p.type !== 'chain' && p.id !== profile?.id && !chain.includes(p.id))
    const picked = r.chainPick.value
    r.chainPick.innerHTML = free.length
      ? free.map((p) => `<option value="${esc(p.id)}">${esc(p.name)} · ${esc(typeLabel(p.type))}</option>`).join('')
      : `<option value="">${esc(t('form.chainNone'))}</option>`
    if (free.some((p) => p.id === picked)) r.chainPick.value = picked
    r.chainPick.disabled = r.chainAdd.disabled = free.length === 0
    // Once every step is known the chain works end to end: its total is their sum.
    const known = chain.length > 0 && chain.every((id) => steps[id]?.ms)
    r.chainTotal.hidden = !known
    if (known) setText(r.chainTotal, `${t('form.chainTotal')} ${chain.reduce((sum, id) => sum + steps[id].ms, 0)} ms`)
    r.chainTestAll.disabled = testingAll || chain.length === 0
    r.chainTestAll.classList.toggle('spin', testingAll)
  }

  /** Tests the step that ends at node index; resolves to false when the chain was changed meanwhile. */
  async function testStep(index) {
    const id = chain[index]
    const asked = [...chain]
    steps[id] = { loading: true }
    drawChain()
    let result
    try {
      result = { ms: await api.testChainHop(asked.slice(0, index + 1), index) }
    } catch (err) {
      result = { error: err instanceof Error ? err.message : String(err) }
    }
    // Not when the chain was changed meanwhile: the result is about another one.
    if (closed || asked.join() !== chain.join()) return false
    steps[id] = result
    drawChain()
    return true
  }

  // Every step, one after the other from this machine outwards: each test
  // may start cores of its own, and a later step means little while an
  // earlier one is still unknown.
  let testingAll = false
  r.chainTestAll.addEventListener('click', async () => {
    if (testingAll) return
    testingAll = true
    steps = {}
    for (let i = 0; i < chain.length; i++) {
      if (!server(chain[i])) continue
      if (!(await testStep(i))) break
    }
    testingAll = false
    if (!closed) drawChain()
  })

  r.chainAdd.addEventListener('click', () => {
    if (!r.chainPick.value) return
    chain.push(r.chainPick.value)
    drawChain()
  })
  r.chainList.addEventListener('click', async (e) => {
    const index = Number(e.target.closest('[data-index]')?.dataset.index)
    const act = e.target.closest('[data-act]')?.dataset.act
    if (act === 'remove') {
      chain.splice(index, 1)
      steps = {} // every step after it now starts somewhere else
      return drawChain()
    }
    if (act === 'up' || act === 'down') {
      const to = index + (act === 'up' ? -1 : 1)
      if (to < 0 || to >= chain.length) return
      ;[chain[index], chain[to]] = [chain[to], chain[index]]
      steps = {} // the steps are between other nodes now
      drawChain()
      // The list was drawn again: stay on the button of the node that moved, or its other one at an end.
      const row = r.chainList.querySelector(`li[data-index="${to}"]`)
      const same = row.querySelector(`[data-act="${act}"]`)
      return (same.disabled ? row.querySelector(`[data-act="${act === 'up' ? 'down' : 'up'}"]`) : same).focus()
    }
    if (act === 'test') testStep(index)
  })

  function fill(values, loose = false) {
    r.name.value = values.name ?? ''
    if (values.group !== undefined) r.group.value = values.group
    r.host.value = values.type === 'xray' || values.type === 'chain' ? '' : (values.host ?? '')
    r.port.value = values.port || defaultPort[type] || defaultPort.socks5
    r.username.value = values.username ?? ''
    r.password.value = values.password ?? ''
    setXrayText(values.xray ?? '', loose)
  }

  // An Xray server whose link or JSON has options the form has no fields
  // for is kept as text, in a box of its own; the tick box then stays ticked.
  let asText = false

  /**
   * Takes an Xray link or JSON: into the form when the form can hold it,
   * otherwise it stays text and the box is shown for it.
   */
  function setXrayText(text, loose = false) {
    r.xray.value = text
    r.xrayTextOnly.hidden = r.xrayDropped.hidden = true
    asText = r.useLink.checked = false
    if (!text.trim()) return
    // A stored server is read strictly, so that opening and saving it changes
    // nothing; a link the user asks to have put into the form is read
    // loosely, and what the form has no field for is named.
    const fields = parseXrayLink(text, loose)
    if (fields) {
      writeXray(fields)
      if (!r.name.value) r.name.value = fields.name
      showDropped(fields.dropped)
    } else {
      asText = r.useLink.checked = true
    }
  }

  /** Names the options of a link that were left out when it went into the form. */
  function showDropped(names) {
    r.xrayDropped.hidden = !names?.length
    if (names?.length) setText(r.xrayDropped, t('form.xrayDropped').replace('{list}', () => names.join(', ')))
  }

  /** Says why the server is shown as text and not in the form. */
  function showTextOnly() {
    setText(r.xrayTextOnly, t(r.xray.value.trim().startsWith('{') ? 'form.xrayJsonOnly' : 'form.xrayTextOnly'))
    r.xrayTextOnly.hidden = false
  }

  // "Paste a link" opens a small dialog of its own, over this one, with a
  // box for the link. Confirming it puts what the link says into the form,
  // where it can be changed like anything typed by hand.
  let linkBox = null

  function askLink() {
    if (linkBox) return
    const box = document.createElement('div')
    box.className = 'backdrop'
    box.innerHTML = `
      <form class="card dialog" role="dialog" aria-modal="true">
        <header class="dialog-head">
          <h2>${esc(t('form.import'))}</h2>
          <button type="button" class="btn ghost icon-only" data-ref="linkClose" aria-label="${esc(t('form.cancel'))}">${icon('close')}</button>
        </header>
        <label class="field">
          <span>${esc(t('form.linkLabel'))}</span>
          <textarea class="textarea mono" data-ref="linkText" rows="5" spellcheck="false" placeholder="${esc(t('form.importHint'))}"></textarea>
          <small class="field-error" data-ref="linkError" hidden>${esc(t('form.badLink'))}</small>
        </label>
        <small class="set-desc">${esc(t('form.linkHelp'))}</small>
        <footer class="dialog-foot">
          <button type="button" class="btn" data-ref="linkCancel">${esc(t('form.cancel'))}</button>
          <button type="submit" class="btn primary">${esc(t('form.apply'))}</button>
        </footer>
      </form>`
    const b = refs(box)
    // What the form says now, as a link, once it says enough to be one.
    if (type === 'xray') {
      const f = readXray()
      if (asText) b.linkText.value = r.xray.value
      else if (f.host && f.secret && f.port >= 1 && f.port <= 65535) b.linkText.value = buildXrayLink(f)
    }

    let release = () => {}
    const done = () => {
      if (!linkBox) return
      linkBox = null
      document.removeEventListener('keydown', onLinkKey)
      box.remove()
      release()
      if (closed) return
      r.useLink.checked = asText
      // Only one dialog at a time holds the Tab key.
      releaseFocus = trapFocus(backdrop)
      ;(type === 'xray' ? (asText ? r.xray : r.xHost) : r.host).focus()
    }
    const onLinkKey = (e) => e.key === 'Escape' && !e.isComposing && done()

    b.linkClose.addEventListener('click', done)
    b.linkCancel.addEventListener('click', done)
    box.addEventListener('mousedown', (e) => e.target === box && done())
    b.linkText.addEventListener('input', () => (b.linkError.hidden = true))
    // Enter confirms; a link has no line breaks of its own (Shift+Enter still makes one, for JSON).
    b.linkText.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey && !e.isComposing && !b.linkText.value.trim().startsWith('{')) {
        e.preventDefault()
        box.querySelector('form').dispatchEvent(new Event('submit', { cancelable: true })) // requestSubmit() is missing from older web views
      }
    })
    box.querySelector('form').addEventListener('submit', (e) => {
      e.preventDefault()
      const text = b.linkText.value.trim()
      // Xray JSON is taken as it is; the backend reads it.
      const parsed = text.startsWith('{') ? { type: 'xray', xray: text, name: '' } : parseLink(text)
      if (!parsed) {
        b.linkError.hidden = false
        return b.linkText.focus()
      }
      setType(parsed.type)
      fill({ ...parsed, name: parsed.name || r.name.value, group: undefined }, true)
      layout()
      if (asText) showTextOnly()
      done()
    })

    linkBox = box
    releaseFocus()
    document.body.append(box)
    document.addEventListener('keydown', onLinkKey)
    release = trapFocus(box)
    b.linkText.focus()
    b.linkText.select()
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
    linkBox?.dispatchEvent(new MouseEvent('mousedown')) // closes the link box with it
  }

  // While the link box is open, Escape closes that one.
  const onKey = (e) => e.key === 'Escape' && !e.isComposing && !linkBox && close()

  r.close.addEventListener('click', close)
  r.cancel.addEventListener('click', close)
  // mousedown, not click: a drag that starts in a field and ends on the
  // backdrop must not close the dialog.
  backdrop.addEventListener('mousedown', (e) => e.target === backdrop && close())
  document.addEventListener('keydown', onKey)
  r.types.addEventListener('click', (e) => {
    const next = e.target.closest('[data-type]')?.dataset.type
    if (next) setType(next)
  })
  // Every choice can change which fields apply.
  for (const { key, choices } of inputs) {
    if (!choices) continue
    control(key).addEventListener('change', () => {
      if (key === 'protocol' || key === 'network') offerChoices()
      layout()
    })
  }
  r.useLink.addEventListener('change', () => {
    r.xrayTextOnly.hidden = true
    // Another type was chosen since an Xray server was kept as text: the box
    // has nothing to do with that text any more.
    if (type !== 'xray' && asText) {
      asText = false
      r.useLink.checked = false
      return askLink()
    }
    if (r.useLink.checked) {
      // Ticked only once a link is confirmed that the form cannot hold.
      r.useLink.checked = asText
      return askLink()
    }
    // Unticked while the server is kept as text: back to the form, with what
    // the text says, if the form can hold that.
    const text = r.xray.value.trim()
    const fields = text ? parseXrayLink(text, true) : null
    if (text && !fields) {
      r.useLink.checked = true
      return showTextOnly()
    }
    asText = false
    if (fields) {
      writeXray(fields)
      if (!r.name.value) r.name.value = fields.name
      showDropped(fields.dropped)
    }
    layout()
  })

  form.addEventListener('submit', async (e) => {
    e.preventDefault()
    const xray = type === 'xray'
    const isChain = type === 'chain'
    if (isChain && chain.length < 2) return toast(t('form.chainMin'), 'error')
    r.save.disabled = true
    const ok = await saveProfile({
      id: profile?.id ?? '',
      name: r.name.value.trim(),
      group: fromSub ? '' : r.group.value.trim(),
      type,
      // For an Xray server the backend works these out of the link or JSON.
      host: xray || isChain ? '' : r.host.value.trim(),
      port: xray || isChain ? 0 : Number(r.port.value),
      username: xray || isChain ? '' : r.username.value,
      password: xray || isChain ? '' : r.password.value,
      xray: !xray ? '' : asText ? r.xray.value.trim() : buildXrayLink(readXray()),
      chain: isChain ? chain : [],
    })
    r.save.disabled = false
    if (ok) close()
  })

  writeXray(emptyXrayFields())
  fill(profile ?? {})
  // A subscription's server is listed under its subscription.
  if (fromSub) {
    r.group.value = fromSub.name
    r.group.disabled = true
  }
  setType(type)
  document.body.append(backdrop)
  releaseFocus = trapFocus(backdrop)
  ;(!editing || type === 'chain' ? r.name : type === 'xray' ? (asText ? r.xray : r.xHost) : r.host).focus()
}