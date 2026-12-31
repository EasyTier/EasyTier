import {
  WireGuardClientStatePb,
  type WireGuardClientConfig,
} from '../types/network'

export interface WireGuardConfWarning {
  key: string
  params: (string | number)[]
}

export interface WireGuardConfParseResult {
  config: WireGuardClientConfig
  warnings: string[]
  warningDetails: WireGuardConfWarning[]
}

export function createWireGuardClientConfig(): WireGuardClientConfig {
  return {
    name: '',
    enabled: true,
    private_key: '',
    address: '',
    peer_public_key: '',
    preshared_key: undefined,
    endpoint: '',
    allowed_ips: [],
    persistent_keepalive: undefined,
    mtu: undefined,
  }
}

function stripComment(line: string): string {
  const hashIndex = line.indexOf('#')
  const semiIndex = line.indexOf(';')
  let end = line.length
  if (hashIndex >= 0 && hashIndex < end) end = hashIndex
  if (semiIndex >= 0 && semiIndex < end) end = semiIndex
  return line.slice(0, end)
}

function isValidIpv4(ip: string): boolean {
  const parts = ip.split('.')
  if (parts.length !== 4) return false
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false
    const num = Number(part)
    return num >= 0 && num <= 255
  })
}

function parseIpv4OrIpv6Entry(raw: string): { kind: 'ipv4', value: string } | { kind: 'ipv6' } | undefined {
  const trimmed = raw.trim()
  if (!trimmed) return undefined
  const slashIndex = trimmed.indexOf('/')
  const host = slashIndex >= 0 ? trimmed.slice(0, slashIndex).trim() : trimmed
  const prefixRaw = slashIndex >= 0 ? trimmed.slice(slashIndex + 1).trim() : undefined

  if (host.includes(':')) {
    if (prefixRaw !== undefined) {
      if (!/^\d+$/.test(prefixRaw)) return undefined
      const prefix = Number(prefixRaw)
      if (prefix < 0 || prefix > 128) return undefined
    }
    return { kind: 'ipv6' }
  }

  if (!isValidIpv4(host)) return undefined
  let prefix = 32
  if (prefixRaw !== undefined) {
    if (!/^\d+$/.test(prefixRaw)) return undefined
    prefix = Number(prefixRaw)
    if (prefix < 0 || prefix > 32) return undefined
  }
  return { kind: 'ipv4', value: `${host}/${prefix}` }
}

function pushUniqueIgnoreCase(list: string[], value: string): void {
  if (!list.some(item => item.toLowerCase() === value.toLowerCase())) {
    list.push(value)
  }
}

export function parseWireGuardConf(input: string): WireGuardConfParseResult {
  const cleaned = input.replace(/^\uFEFF/, '')
  let section: 'interface' | 'peer' | undefined
  let interfaceCount = 0
  let peerCount = 0

  let privateKey: string | undefined
  let address: string | undefined
  let extraIpv4Addresses = 0
  let skippedIpv6Addresses = 0
  let mtu: number | undefined

  let peerPublicKey: string | undefined
  let presharedKey: string | undefined
  let endpoint: string | undefined
  const allowedIps: string[] = []
  let skippedIpv6AllowedIps = 0
  let persistentKeepalive: number | undefined
  const ignoredKeys: string[] = []

  const lines = cleaned.split(/\r?\n/)
  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1
    const line = stripComment(lines[i]).trim()
    if (!line) continue

    if (line.startsWith('[') && line.endsWith(']')) {
      const name = line.slice(1, -1).trim().toLowerCase()
      if (name === 'interface') {
        interfaceCount++
        if (interfaceCount > 1) {
          throw new Error(`line ${lineNo}: duplicate [Interface] section`)
        }
        section = 'interface'
      } else if (name === 'peer') {
        peerCount++
        if (peerCount > 1) {
          throw new Error(`line ${lineNo}: multiple [Peer] sections are not supported`)
        }
        section = 'peer'
      } else {
        throw new Error(`line ${lineNo}: unsupported section [${line.slice(1, -1).trim()}]`)
      }
      continue
    }

    if (!section) {
      throw new Error(`line ${lineNo}: entry appears before [Interface] or [Peer]`)
    }

    const eqIdx = line.indexOf('=')
    if (eqIdx < 0) {
      throw new Error(`line ${lineNo}: expected Key = Value`)
    }
    const key = line.slice(0, eqIdx).trim()
    const value = line.slice(eqIdx + 1).trim()
    if (!key) {
      throw new Error(`line ${lineNo}: empty key`)
    }

    const lowerKey = key.toLowerCase()
    if (section === 'interface') {
      switch (lowerKey) {
        case 'privatekey':
          if (privateKey !== undefined) throw new Error(`line ${lineNo}: duplicate PrivateKey`)
          privateKey = value
          break
        case 'address':
          for (const token of value.split(',').map(s => s.trim()).filter(Boolean)) {
            const parsed = parseIpv4OrIpv6Entry(token)
            if (!parsed) throw new Error(`line ${lineNo}: invalid Address "${token}"`)
            if (parsed.kind === 'ipv4') {
              if (!address) address = parsed.value
              else extraIpv4Addresses++
            } else {
              skippedIpv6Addresses++
            }
          }
          break
        case 'mtu': {
          if (!/^\d+$/.test(value)) throw new Error(`line ${lineNo}: invalid MTU "${value}"`)
          const parsedMtu = Number(value)
          if (parsedMtu < 576 || parsedMtu > 65535) {
            throw new Error(`line ${lineNo}: MTU out of range (${value})`)
          }
          mtu = parsedMtu
          break
        }
        default:
          pushUniqueIgnoreCase(ignoredKeys, key)
          break
      }
    } else {
      switch (lowerKey) {
        case 'publickey':
          if (peerPublicKey !== undefined) throw new Error(`line ${lineNo}: duplicate PublicKey`)
          peerPublicKey = value
          break
        case 'presharedkey':
          if (presharedKey !== undefined) throw new Error(`line ${lineNo}: duplicate PresharedKey`)
          if (value) presharedKey = value
          break
        case 'endpoint':
          if (endpoint !== undefined) throw new Error(`line ${lineNo}: duplicate Endpoint`)
          endpoint = value
          break
        case 'allowedips':
          for (const token of value.split(',').map(s => s.trim()).filter(Boolean)) {
            const parsed = parseIpv4OrIpv6Entry(token)
            if (!parsed) throw new Error(`line ${lineNo}: invalid AllowedIPs "${token}"`)
            if (parsed.kind === 'ipv4') {
              if (!allowedIps.includes(parsed.value)) allowedIps.push(parsed.value)
            } else {
              skippedIpv6AllowedIps++
            }
          }
          break
        case 'persistentkeepalive': {
          if (value.toLowerCase() === 'off') {
            persistentKeepalive = 0
          } else {
            if (!/^\d+$/.test(value)) {
              throw new Error(`line ${lineNo}: invalid PersistentKeepalive "${value}"`)
            }
            const parsedKeepalive = Number(value)
            if (parsedKeepalive < 0 || parsedKeepalive > 65535) {
              throw new Error(`line ${lineNo}: PersistentKeepalive out of range (${value})`)
            }
            persistentKeepalive = parsedKeepalive
          }
          break
        }
        default:
          pushUniqueIgnoreCase(ignoredKeys, key)
          break
      }
    }
  }

  if (interfaceCount === 0) throw new Error('missing [Interface] section')
  if (peerCount === 0) throw new Error('missing [Peer] section')
  if (!privateKey) throw new Error('missing PrivateKey in [Interface]')
  if (!address) throw new Error('missing IPv4 Address in [Interface]')
  if (!peerPublicKey) throw new Error('missing PublicKey in [Peer]')
  if (!endpoint) throw new Error('missing Endpoint in [Peer]')
  if (allowedIps.length === 0) throw new Error('missing IPv4 AllowedIPs in [Peer]')

  const warnings: string[] = []
  const warningDetails: WireGuardConfWarning[] = []
  if (extraIpv4Addresses > 0) {
    warnings.push(`Ignored ${extraIpv4Addresses} extra IPv4 Address entries; using ${address}`)
    warningDetails.push({ key: 'wg_client_import_warn_extra_ipv4', params: [extraIpv4Addresses, address] })
  }
  if (skippedIpv6Addresses > 0) {
    warnings.push(`Skipped ${skippedIpv6Addresses} IPv6 Address entries`)
    warningDetails.push({ key: 'wg_client_import_warn_skip_ipv6_addr', params: [skippedIpv6Addresses] })
  }
  if (skippedIpv6AllowedIps > 0) {
    warnings.push(`Skipped ${skippedIpv6AllowedIps} IPv6 AllowedIPs entries`)
    warningDetails.push({ key: 'wg_client_import_warn_skip_ipv6_allowed', params: [skippedIpv6AllowedIps] })
  }
  if (ignoredKeys.length > 0) {
    warnings.push(`Ignored unsupported keys: ${ignoredKeys.join(', ')}`)
    warningDetails.push({ key: 'wg_client_import_warn_ignored_keys', params: [ignoredKeys.join(', ')] })
  }

  return {
    config: {
      name: '',
      enabled: true,
      private_key: privateKey,
      address,
      peer_public_key: peerPublicKey,
      preshared_key: presharedKey,
      endpoint,
      allowed_ips: allowedIps,
      persistent_keepalive: persistentKeepalive,
      mtu,
    },
    warnings,
    warningDetails,
  }
}

export function wireGuardClientStateKey(state: WireGuardClientStatePb | string | number): string {
  if (typeof state === 'string') {
    const normalized = state
      .toLowerCase()
      .replace(/^wire_?guard_client_state_pb_/, '')
    if (['disconnected', 'connecting', 'connected', 'error', 'unspecified'].includes(normalized)) {
      return `wg_client_state_${normalized}`
    }
  }
  const enumName = WireGuardClientStatePb[Number(state)]?.toLowerCase()
  return `wg_client_state_${enumName ?? 'unspecified'}`
}

export function wireGuardClientStateSeverity(
  state: WireGuardClientStatePb | string | number,
): 'success' | 'warn' | 'danger' | 'secondary' {
  const key = wireGuardClientStateKey(state)
  if (key.endsWith('connected') && !key.endsWith('disconnected')) return 'success'
  if (key.endsWith('connecting')) return 'warn'
  if (key.endsWith('error')) return 'danger'
  return 'secondary'
}

export function formatDurationSeconds(seconds: bigint | number | string | undefined): string {
  if (seconds == null) return ''
  const total = typeof seconds === 'bigint' ? Number(seconds) : Number(seconds)
  if (!Number.isFinite(total) || total < 0) return ''
  if (total < 60) return `${Math.floor(total)}s`
  const mins = Math.floor(total / 60)
  const secs = Math.floor(total % 60)
  if (mins < 60) return `${mins}m ${secs}s`
  const hours = Math.floor(mins / 60)
  const remMins = mins % 60
  if (hours < 24) return `${hours}h ${remMins}m`
  const days = Math.floor(hours / 24)
  const remHours = hours % 24
  return `${days}d ${remHours}h`
}
