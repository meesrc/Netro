// Share links for servers of type Xray, as far as the form in the server
// dialog can express them: buildXrayLink turns the form's fields into a link
// (which is what gets saved; the backend reads it, see internal/xray), and
// parseXrayLink turns a link back into fields. A link that says more than
// the form has fields for is not parsed: it stays text.
//
// The backend's reader (internal/xray/outline.go) must understand whatever
// is built here; xray.TestLinksFromFile checks that with the real core.

export const xrayProtocols = ['vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria2', 'wireguard']
export const xrayNetworks = ['tcp', 'ws', 'grpc', 'httpupgrade', 'xhttp', 'kcp']
export const xrayFingerprints = ['', 'chrome', 'firefox', 'safari', 'ios', 'android', 'edge', '360', 'qq', 'random', 'randomized']
export const xrayMethods = [
  'aes-128-gcm',
  'aes-256-gcm',
  'chacha20-ietf-poly1305',
  'xchacha20-ietf-poly1305',
  '2022-blake3-aes-128-gcm',
  '2022-blake3-aes-256-gcm',
  '2022-blake3-chacha20-poly1305',
]
export const xrayVmessSecurities = ['auto', 'aes-128-gcm', 'chacha20-poly1305', 'none', 'zero']
export const xrayHeaders = ['none', 'http']
export const xrayFlows = ['', 'xtls-rprx-vision', 'xtls-rprx-vision-udp443']
const grpcModes = ['gun', 'multi']
const xhttpModes = ['auto', 'packet-up', 'stream-up', 'stream-one']

/** Protocols that have a transport and a security layer to choose. */
export const xrayHasStream = (protocol) => protocol === 'vless' || protocol === 'vmess' || protocol === 'trojan'

/** The kinds of security a protocol over a transport can have. (REALITY: only what the core allows it on.) */
export function xraySecurities(protocol, network) {
  if (!xrayHasStream(protocol)) return []
  const reality = protocol !== 'vmess' && ['tcp', 'grpc', 'xhttp'].includes(network)
  return reality ? ['none', 'tls', 'reality'] : ['none', 'tls']
}

/** The modes a transport has, first the default; empty when it has none to choose. */
export const xrayModes = (protocol, network) => (network === 'grpc' ? grpcModes : network === 'xhttp' && protocol !== 'vmess' ? xhttpModes : [])

export const emptyXrayFields = () => ({
  protocol: 'vless',
  host: '',
  port: 443,
  secret: '', // user id (vless, vmess), password (trojan, shadowsocks, hysteria2) or private key (wireguard)
  name: '',
  method: 'aes-256-gcm', // shadowsocks
  vmessSecurity: 'auto',
  flow: '', // vless
  encryption: 'none', // vless
  network: 'tcp',
  header: 'none', // tcp: 'http' makes it look like HTTP
  path: '', // the service name for grpc
  hostHeader: '', // the authority for grpc
  mode: '', // grpc: gun / multi; xhttp: auto / packet-up / ...
  extra: '', // xhttp: JSON
  security: 'tls',
  sni: '',
  fingerprint: '',
  alpn: '',
  pinned: '', // SHA-256 of the certificate to accept
  insecure: '', // '1': do not verify the certificate (the app then accepts whichever the server shows when connecting)
  publicKey: '', // reality
  shortId: '',
  spiderX: '',
  obfs: '', // hysteria2: the salamander password
  peerKey: '', // wireguard
  local: '',
  reserved: '',
  mtu: '',
  psk: '',
})

/**
 * Which fields apply to the choices made. The dialog shows exactly these,
 * and only these are written into a link.
 */
export function xrayApplies(f) {
  const stream = xrayHasStream(f.protocol)
  const security = stream ? f.security : ''
  const tls = security === 'tls' || f.protocol === 'hysteria2'
  const hasPath = stream && (['ws', 'httpupgrade', 'xhttp', 'grpc'].includes(f.network) || (f.network === 'tcp' && f.header === 'http'))
  return {
    method: f.protocol === 'shadowsocks',
    vmessSecurity: f.protocol === 'vmess',
    flow: f.protocol === 'vless',
    encryption: f.protocol === 'vless',
    network: stream,
    security: stream,
    header: stream && f.network === 'tcp',
    path: hasPath,
    hostHeader: hasPath,
    mode: stream && xrayModes(f.protocol, f.network).length > 0,
    extra: stream && f.network === 'xhttp' && f.protocol !== 'vmess',
    sni: tls || security === 'reality',
    fingerprint: stream && security !== 'none',
    alpn: tls,
    pinned: tls && f.protocol !== 'vmess',
    insecure: security === 'tls', // TLS over TCP; not Hysteria 2, whose certificate cannot be asked for beforehand
    publicKey: security === 'reality',
    shortId: security === 'reality',
    spiderX: security === 'reality',
    obfs: f.protocol === 'hysteria2',
    peerKey: f.protocol === 'wireguard',
    local: f.protocol === 'wireguard',
    reserved: f.protocol === 'wireguard',
    mtu: f.protocol === 'wireguard',
    psk: f.protocol === 'wireguard',
  }
}

/** The fields with everything that does not apply put back to its default. */
function effective(fields) {
  const f = { ...fields }
  const allowed = xraySecurities(f.protocol, f.network)
  if (allowed.length && !allowed.includes(f.security)) f.security = 'tls'
  const modes = xrayModes(f.protocol, f.network)
  if (!modes.includes(f.mode)) f.mode = modes[0] ?? ''
  const applies = xrayApplies(f)
  const blank = emptyXrayFields()
  for (const key of Object.keys(applies)) if (!applies[key]) f[key] = blank[key]
  if (!applies.security) f.security = 'none'
  return f
}

const utf8ToBase64 = (text) => btoa(String.fromCharCode(...new TextEncoder().encode(text)))

function base64ToUtf8(text) {
  text = text.trim().replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '')
  const binary = atob(text)
  return new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(binary, (c) => c.charCodeAt(0)))
}

const authority = (f) => `${f.host.includes(':') ? `[${f.host}]` : f.host}:${f.port}`
const list = (text) => text.split(/[\s,]+/).filter(Boolean).join(',')

function withQuery(base, pairs) {
  const q = new URLSearchParams()
  for (const [key, value] of pairs) if (value) q.set(key, value)
  const text = q.toString()
  return text ? `${base}?${text}` : base
}

/** Builds the link for the fields (see emptyXrayFields). The name is not part of it. */
export function buildXrayLink(fields) {
  const f = effective(fields)
  const user = encodeURIComponent(f.secret)
  switch (f.protocol) {
    case 'shadowsocks': {
      const info = utf8ToBase64(`${f.method}:${f.secret}`).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
      return `ss://${info}@${authority(f)}`
    }
    case 'hysteria2':
      return withQuery(`hysteria2://${user}@${authority(f)}`, [
        ['sni', f.sni],
        ['alpn', list(f.alpn)],
        ['pinSHA256', f.pinned],
        ['obfs', f.obfs ? 'salamander' : ''],
        ['obfs-password', f.obfs],
      ])
    case 'wireguard':
      return withQuery(`wireguard://${user}@${authority(f)}`, [
        ['publickey', f.peerKey],
        ['address', list(f.local)],
        ['reserved', list(f.reserved)],
        ['mtu', String(f.mtu || '')],
        ['presharedkey', f.psk],
      ])
    case 'vmess': {
      // The JSON form every client exports. "type" and "host" mean other things for gRPC.
      const grpc = f.network === 'grpc'
      const v = { v: '2', ps: '', add: f.host, port: String(f.port), id: f.secret, aid: '0', scy: f.vmessSecurity, net: f.network }
      v.type = grpc ? f.mode : f.network === 'tcp' ? f.header : 'none'
      v.host = f.hostHeader
      v.path = f.path
      v.tls = f.security === 'tls' ? 'tls' : ''
      v.sni = f.sni
      v.alpn = list(f.alpn)
      v.fp = f.fingerprint
      if (f.insecure) v.allowInsecure = '1'
      return 'vmess://' + utf8ToBase64(JSON.stringify(v))
    }
  }
  const grpc = f.network === 'grpc'
  return withQuery(`${f.protocol}://${user}@${authority(f)}`, [
    ['encryption', f.protocol === 'vless' ? f.encryption || 'none' : ''],
    ['flow', f.flow],
    ['security', f.security],
    ['sni', f.sni],
    ['fp', f.fingerprint],
    ['alpn', list(f.alpn)],
    ['pcs', f.pinned],
    ['allowInsecure', f.insecure ? '1' : ''],
    ['pbk', f.publicKey],
    ['sid', f.shortId],
    ['spx', f.spiderX],
    ['type', f.network],
    ['headerType', f.header === 'http' ? 'http' : ''],
    [grpc ? 'authority' : 'host', f.hostHeader],
    [grpc ? 'serviceName' : 'path', f.path],
    ['mode', f.mode && f.mode !== xrayModes(f.protocol, f.network)[0] ? f.mode : ''],
    ['extra', f.extra],
  ])
}

/** Splits scheme://user@host:port?query#name; user is still encoded. */
function splitLink(text) {
  const rest = text.slice(text.indexOf('://') + 3)
  const hashAt = rest.indexOf('#')
  const name = hashAt < 0 ? '' : decodeURIComponent(rest.slice(hashAt + 1))
  const beforeHash = hashAt < 0 ? rest : rest.slice(0, hashAt)
  const queryAt = beforeHash.indexOf('?')
  const query = new URLSearchParams(queryAt < 0 ? '' : beforeHash.slice(queryAt + 1))
  const main = (queryAt < 0 ? beforeHash : beforeHash.slice(0, queryAt)).replace(/\/$/, '')
  const at = main.lastIndexOf('@')
  const m = /^(\[[^\]]+\]|[^:]+):(\d+)$/.exec(main.slice(at + 1))
  const port = m ? Number(m[2]) : 0
  if (!m || port < 1 || port > 65535) return null
  return { user: at < 0 ? '' : main.slice(0, at), host: m[1].replace(/^\[|\]$/g, ''), port, query, name }
}

// A link can be read in two ways. Strictly: anything in it that the form
// has no field for makes it unreadable (null), so that a stored server is
// never changed by merely opening and saving it. Or loosely, for a link the
// user asks to have put into the form: such options are left out, and
// their names collected here to be shown.
let dropped = null

/** Leaves an option out when reading loosely; false when reading strictly. */
function drop(name) {
  if (!dropped) return false
  if (!dropped.includes(name)) dropped.push(name)
  return true
}

/**
 * Copies query parameters into fields by a table of parameter -> field (or a
 * function). Returns false when there is a parameter the table does not
 * have: something the form cannot hold.
 */
function takeQuery(query, f, table) {
  for (const [key, value] of query) {
    const to = table[key] ?? table[key.toLowerCase()]
    if (to === undefined) {
      if (value && !drop(key)) return false
    } else if (typeof to === 'function') {
      if (to(value) === false && !drop(key)) return false
    } else {
      f[to] = value
    }
  }
  return true
}

function parseStandard(protocol, text) {
  const link = splitLink(text)
  if (!link || !link.user) return null
  const f = { ...emptyXrayFields(), protocol, host: link.host, port: link.port, secret: decodeURIComponent(link.user), name: link.name }
  f.security = protocol === 'trojan' ? 'tls' : 'none'
  let authorityValue = ''
  let serviceName = ''
  const ok = takeQuery(link.query, f, {
    type: (v) => void (f.network = v === 'raw' || v === '' ? 'tcp' : v),
    security: (v) => void (f.security = v || f.security),
    sni: 'sni',
    fp: 'fingerprint',
    alpn: 'alpn',
    pcs: 'pinned',
    pbk: 'publicKey',
    sid: 'shortId',
    spx: 'spiderX',
    host: 'hostHeader',
    path: 'path',
    authority: (v) => void (authorityValue = v),
    serviceName: (v) => void (serviceName = v),
    mode: 'mode',
    extra: 'extra',
    flow: 'flow',
    encryption: (v) => void (f.encryption = v || 'none'),
    headerType: (v) => (v === '' || v === 'none' || v === 'http' ? void (f.header = v || 'none') : false),
    allowInsecure: (v) => void (f.insecure = v === '1' || v === 'true' ? '1' : ''),
  })
  if (!ok) return null
  if (f.network === 'grpc') {
    // gRPC knows a service name and an authority, not a path and a host. A
    // link pasted in with those is read the helpful way; one that is stored
    // stays as it is written (as text), since saving it would change it.
    if (!dropped && ((f.path && !serviceName) || (f.hostHeader && !authorityValue))) return null
    f.path = serviceName || f.path
    f.hostHeader = authorityValue || ''
  } else if ((authorityValue && !drop('authority')) || (serviceName && !drop('serviceName'))) {
    return null
  }
  return f
}

function parseVMess(text) {
  const v = JSON.parse(base64ToUtf8(text.slice('vmess://'.length)))
  const known = ['v', 'ps', 'add', 'port', 'id', 'aid', 'scy', 'net', 'type', 'host', 'path', 'tls', 'sni', 'alpn', 'fp', 'allowInsecure']
  for (const key of Object.keys(v)) if (!known.includes(key) && v[key] !== '' && !drop(key)) return null
  if (Number(v.aid || 0) !== 0 && !drop('aid')) return null
  if (!['', 'none', 'tls'].includes(v.tls ?? '')) return null
  const port = Number(v.port)
  if (!v.add || !v.id || !(port >= 1 && port <= 65535)) return null
  const f = {
    ...emptyXrayFields(),
    protocol: 'vmess',
    host: String(v.add),
    port,
    secret: String(v.id),
    vmessSecurity: v.scy || 'auto',
    network: v.net || 'tcp',
    path: v.path ?? '',
    hostHeader: v.host ?? '',
    security: v.tls === 'tls' ? 'tls' : 'none',
    sni: v.sni ?? '',
    alpn: v.alpn ?? '',
    fingerprint: v.fp ?? '',
    insecure: ['1', 'true'].includes(String(v.allowInsecure ?? '')) ? '1' : '',
    name: v.ps ?? '',
  }
  const type = v.type || 'none'
  if (f.network === 'grpc') f.mode = type === 'none' ? 'gun' : type
  else if (f.network === 'tcp') f.header = type
  else if (type !== 'none' && !drop('type')) return null
  return f
}

function parseShadowsocks(text) {
  let body = text.slice('ss://'.length)
  let name = ''
  const hash = body.indexOf('#')
  if (hash >= 0) {
    name = decodeURIComponent(body.slice(hash + 1))
    body = body.slice(0, hash)
  }
  if (body.includes('?')) {
    // A plugin, or something else the form cannot hold.
    for (const [key, value] of new URLSearchParams(body.slice(body.indexOf('?') + 1))) if (value && !drop(key)) return null
    body = body.slice(0, body.indexOf('?'))
  }
  body = body.replace(/\/$/, '')
  let user
  let where
  if (body.includes('@')) {
    user = body.slice(0, body.lastIndexOf('@'))
    where = body.slice(body.lastIndexOf('@') + 1)
    try {
      const decoded = base64ToUtf8(user)
      user = decoded.includes(':') ? decoded : decodeURIComponent(user)
    } catch {
      user = decodeURIComponent(user)
    }
  } else {
    const decoded = base64ToUtf8(body)
    user = decoded.slice(0, decoded.lastIndexOf('@'))
    where = decoded.slice(decoded.lastIndexOf('@') + 1)
  }
  const link = splitLink('ss://' + where)
  const colon = user.indexOf(':')
  if (!link || colon < 1) return null
  return { ...emptyXrayFields(), protocol: 'shadowsocks', host: link.host, port: link.port, method: user.slice(0, colon), secret: user.slice(colon + 1), name }
}

function parseHysteria2(text) {
  const link = splitLink(text)
  if (!link || !link.user) return null
  const f = { ...emptyXrayFields(), protocol: 'hysteria2', host: link.host, port: link.port, secret: decodeURIComponent(link.user), name: link.name }
  let obfs = ''
  const ok = takeQuery(link.query, f, {
    sni: 'sni',
    alpn: 'alpn',
    pinSHA256: 'pinned',
    pcs: 'pinned',
    obfs: (v) => (v === '' || v === 'none' || v === 'salamander' ? void (obfs = v) : false),
    'obfs-password': 'obfs',
    insecure: (v) => v === '' || v === '0' || v === 'false',
  })
  if (!ok) return null
  if (obfs !== 'salamander' && f.obfs) {
    if (!drop('obfs-password')) return null
    f.obfs = ''
  }
  return f
}

function parseWireGuard(text) {
  const link = splitLink(text)
  if (!link || !link.user) return null
  const f = { ...emptyXrayFields(), protocol: 'wireguard', host: link.host, port: link.port, secret: decodeURIComponent(link.user), name: link.name }
  const ok = takeQuery(link.query, f, { publickey: 'peerKey', address: 'local', ip: 'local', reserved: 'reserved', mtu: 'mtu', presharedkey: 'psk' })
  return ok && f.peerKey ? f : null
}

/**
 * Reads a link into fields, or returns null when it is not one of these
 * links or carries options the form has no field for.
 *
 * With loose set, such options are left out instead, and the result has
 * their names in "dropped": what a link put into the form on request loses.
 * Null is then only for what the form cannot hold at all (a transport or a
 * kind of security it does not have).
 */
export function parseXrayLink(text, loose = false) {
  text = text.trim()
  const scheme = text.slice(0, text.indexOf('://')).toLowerCase()
  let f = null
  dropped = loose ? [] : null
  try {
    if (scheme === 'vless' || scheme === 'trojan') f = parseStandard(scheme, text)
    else if (scheme === 'vmess') f = parseVMess(text)
    else if (scheme === 'ss') f = parseShadowsocks(text)
    else if (scheme === 'hysteria2' || scheme === 'hy2') f = parseHysteria2(text)
    else if (scheme === 'wireguard' || scheme === 'wg') f = parseWireGuard(text)
    if (!f || !f.host || !f.secret) return null
    const blank = emptyXrayFields()
    if (xrayHasStream(f.protocol)) {
      if (!xrayNetworks.includes(f.network) || !xraySecurities(f.protocol, f.network).includes(f.security)) return null
      if (!xrayHeaders.includes(f.header) || (f.header === 'http' && f.network !== 'tcp')) {
        if (!drop('headerType')) return null
        f.header = blank.header
      }
      const modes = xrayModes(f.protocol, f.network)
      if (f.mode && !modes.includes(f.mode)) {
        if (!drop('mode')) return null
        f.mode = ''
      }
      if (!f.mode) f.mode = modes[0] ?? ''
      if (!xrayFlows.includes(f.flow)) {
        if (!drop('flow')) return null
        f.flow = blank.flow
      }
      if (!xrayFingerprints.includes(f.fingerprint)) {
        if (!drop('fp')) return null
        f.fingerprint = blank.fingerprint
      }
      if (f.protocol === 'vmess' && !xrayVmessSecurities.includes(f.vmessSecurity)) {
        if (!drop('scy')) return null
        f.vmessSecurity = blank.vmessSecurity
      }
    }
    // Whatever the link says beyond what applies to its choices would be lost on saving.
    const applies = xrayApplies(f)
    for (const key of Object.keys(applies)) {
      if (applies[key] || f[key] === blank[key] || key === 'security' || key === 'mode') continue
      if (!drop(key)) return null
      f[key] = blank[key]
    }
    if (loose) f.dropped = dropped
    return f
  } catch {
    return null
  } finally {
    dropped = null
  }
}
