import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, h } from 'vue'
import VpnPortalDialog from '../src/components/VpnPortalDialog.vue'
import {
  formatDurationSeconds,
  parseWireGuardConf,
  wireGuardClientStateKey,
  wireGuardClientStateSeverity,
} from '../src/modules/wireguardClient'
import {
  DEFAULT_NETWORK_CONFIG,
  WireGuardClientStatePb,
  normalizeVpnPortalInfo,
  toBackendNetworkConfig,
  type NetworkInstance,
} from '../src/types/network'

vi.mock('vue-i18n', () => ({
  useI18n: () => ({
    t: (key: string, values?: unknown[]) => values ? `${key}:${values.join(',')}` : key,
  }),
}))

vi.mock('qrcode', () => ({
  default: { toString: vi.fn(async () => '<svg />') },
}))

vi.mock('primevue', () => {
  const PassThrough = defineComponent({
    setup: (_, { attrs, slots }) => () => h('div', attrs, slots.default?.()),
  })
  const Tag = defineComponent({
    props: { value: String, severity: String },
    setup: (props) => () => h('span', { 'data-tag': props.value, 'data-severity': props.severity }, props.value),
  })
  const Input = defineComponent({
    props: ['modelValue', 'id', 'inputId', 'disabled'],
    emits: ['update:modelValue'],
    setup: (props, { attrs, emit }) => () => h('input', {
      ...attrs,
      id: props.id ?? props.inputId,
      disabled: props.disabled,
      value: props.modelValue ?? '',
      onInput: (event: Event) => emit('update:modelValue', (event.target as HTMLInputElement).value),
    }),
  })
  const InputNumber = defineComponent({
    props: ['modelValue', 'id', 'inputId', 'disabled'],
    emits: ['update:modelValue'],
    setup: (props, { attrs, emit }) => () => h('input', {
      ...attrs,
      id: props.id ?? props.inputId,
      type: 'number',
      value: props.modelValue ?? '',
      onInput: (event: Event) => {
        const raw = (event.target as HTMLInputElement).value
        emit('update:modelValue', raw === '' ? null : Number(raw))
      },
    }),
  })
  const Textarea = defineComponent({
    props: ['modelValue', 'id', 'disabled'],
    emits: ['update:modelValue'],
    setup: (props, { attrs, emit }) => () => h('textarea', {
      ...attrs,
      id: props.id,
      disabled: props.disabled,
      value: props.modelValue ?? '',
      onInput: (event: Event) => emit('update:modelValue', (event.target as HTMLTextAreaElement).value),
    }),
  })
  const Button = defineComponent({
    props: { label: String, disabled: Boolean, type: { type: String, default: 'button' } },
    emits: ['click'],
    setup: (props, { attrs, emit }) => () => h('button', {
      ...attrs,
      'data-label': props.label,
      disabled: props.disabled,
      type: props.type,
      onClick: (event: MouseEvent) => emit('click', event),
    }, props.label),
  })

  return {
    Button,
    Dialog: PassThrough,
    InputNumber,
    InputText: Input,
    MultiSelect: PassThrough,
    Tag,
    Textarea,
  }
})

const wrappers: VueWrapper[] = []

function runningInstance(): NetworkInstance {
  return {
    instance_id: 'inst-1',
    running: true,
    detail: {
      my_node_info: {
        virtual_ipv4: { address: { addr: 0x0a900001 }, network_length: 24 },
      },
    } as any,
  }
}

beforeEach(() => {
  vi.useFakeTimers()
})

afterEach(() => {
  while (wrappers.length) {
    wrappers.pop()?.unmount()
  }
  vi.useRealTimers()
})

describe('parseWireGuardConf', () => {
  it('parses standard .conf, skips IPv6 with warnings, and ignores wg-quick options', () => {
    const raw = `
# client configuration
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.8.0.2/24, fd00::2/64
DNS = 1.1.1.1
MTU = 1380
PostUp = iptables -A FORWARD -i %i -j ACCEPT

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
PresharedKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
Endpoint = wg.example.com:51820
AllowedIPs = 10.8.0.1/32, 192.168.50.10/24, ::/0
PersistentKeepalive = 25
`
    const result = parseWireGuardConf(raw)
    expect(result.config).toEqual({
      name: '',
      enabled: true,
      private_key: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
      address: '10.8.0.2/24',
      peer_public_key: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
      preshared_key: 'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=',
      endpoint: 'wg.example.com:51820',
      allowed_ips: ['10.8.0.1/32', '192.168.50.10/24'],
      persistent_keepalive: 25,
      mtu: 1380,
    })
    expect(result.warnings.some(w => w.includes('IPv6 Address'))).toBe(true)
    expect(result.warnings.some(w => w.includes('IPv6 AllowedIPs'))).toBe(true)
    expect(result.warnings.some(w => w.includes('DNS'))).toBe(true)
  })

  it('rejects multiple [Peer] sections and missing IPv4 fields', () => {
    expect(() => parseWireGuardConf(`
[Interface]
PrivateKey = k
Address = 10.8.0.2/24
[Peer]
PublicKey = p1
Endpoint = 1.2.3.4:51820
AllowedIPs = 10.8.0.1/32
[Peer]
PublicKey = p2
`)).toThrow(/multiple \[Peer\]/i)

    expect(() => parseWireGuardConf(`
[Interface]
PrivateKey = k
Address = fd00::2/64
[Peer]
PublicKey = p1
Endpoint = 1.2.3.4:51820
AllowedIPs = 10.8.0.1/32
`)).toThrow(/IPv4 Address/i)
  })
})

describe('VpnPortalInfo wireguard_clients normalization and backend serialization', () => {
  it('normalizes wireguard_clients embedded in VpnPortalInfo and formats state/duration', () => {
    const portal = normalizeVpnPortalInfo({
      vpn_type: 'wireguard',
      clients: [],
      wireguard_clients: [{
        name: 'office',
        configured: true,
        running: true,
        state: 'WIREGUARD_CLIENT_STATE_PB_CONNECTED',
        endpoint: 'wg.example.com:51820',
        local_address: '10.8.0.2/24',
        public_key: 'pub',
        peer_public_key: 'peer',
        allowed_ips: ['10.8.0.1/32'],
        advertised_cidrs: ['10.8.0.1/32'],
        local_tun_cidrs: ['10.8.0.1/32'],
        mtu: 1420,
        tx_bytes: 2048,
        rx_bytes: 4096,
        tx_packets: 10,
        rx_packets: 20,
        last_handshake_age_secs: 75,
      }],
    })
    const info = portal.wireguard_clients[0]
    expect(info.name).toBe('office')
    expect(info.state).toBe(WireGuardClientStatePb.CONNECTED)
    expect(info.tx_bytes).toBe(2048n)
    expect(wireGuardClientStateKey(info.state)).toBe('wg_client_state_connected')
    expect(wireGuardClientStateSeverity(info.state)).toBe('success')
    expect(formatDurationSeconds(info.last_handshake_age_secs)).toBe('1m 15s')
  })

  it('trims vpn_portal_config.external_clients fields in toBackendNetworkConfig', () => {
    const cfg = DEFAULT_NETWORK_CONFIG()
    cfg.vpn_portal_config = {
      enabled: true,
      wireguard_listen: '',
      clients: [],
      external_clients: [{
        name: ' warp ',
        enabled: true,
        private_key: ' priv2 ',
        address: ' 100.96.0.2/32 ',
        peer_public_key: ' pub2 ',
        preshared_key: ' ',
        endpoint: ' 162.159.193.8:2408 ',
        allowed_ips: [' 100.96.0.0/12 ', ''],
      }],
    }
    const backend = toBackendNetworkConfig(cfg)
    expect(backend.vpn_portal_config?.external_clients).toEqual([{
      name: 'warp',
      enabled: true,
      private_key: 'priv2',
      address: '100.96.0.2/32',
      peer_public_key: 'pub2',
      preshared_key: undefined,
      endpoint: '162.159.193.8:2408',
      allowed_ips: ['100.96.0.0/12'],
    }])
  })
})

describe('VpnPortalDialog integrated external WireGuard connections', () => {
  it('supports multiple external connections, imports .conf, saves and removes by name via hot-patch API', async () => {
    const config = DEFAULT_NETWORK_CONFIG()
    let currentWgInfos: any[] = []

    const api: any = {
      get_network_config: vi.fn(async () => structuredClone(config)),
      get_vpn_portal_info: vi.fn(async () => normalizeVpnPortalInfo({
        vpn_type: 'wireguard',
        listener: 'wg://0.0.0.0:22022',
        clients: [],
        wireguard_clients: currentWgInfos,
      })),
      set_wireguard_client: vi.fn(async (_id: string, wg: any) => {
        const entry = {
          name: wg.name,
          configured: true,
          running: true,
          state: WireGuardClientStatePb.CONNECTED,
          endpoint: wg.endpoint,
          resolved_endpoint: '198.51.100.10:51820',
          local_address: wg.address,
          public_key: 'client-pub',
          peer_public_key: wg.peer_public_key,
          allowed_ips: wg.allowed_ips,
          advertised_cidrs: wg.allowed_ips,
          local_tun_cidrs: ['10.8.0.1/32'],
          mtu: wg.mtu ?? 1420,
          persistent_keepalive: wg.persistent_keepalive ?? 25,
          tx_bytes: 2048,
          rx_bytes: 4096,
          tx_packets: 10,
          rx_packets: 20,
          last_handshake_age_secs: 12,
        }
        const idx = currentWgInfos.findIndex(item => item.name === wg.name)
        if (idx >= 0) currentWgInfos[idx] = entry
        else currentWgInfos.push(entry)
      }),
      remove_wireguard_client: vi.fn(async (_id: string, name?: string) => {
        currentWgInfos = currentWgInfos.filter(item => item.name !== name)
      }),
    }

    const wrapper = mount(VpnPortalDialog, {
      props: { instance: runningInstance(), api },
    })
    wrappers.push(wrapper)

    await vi.advanceTimersByTimeAsync(0)
    await flushPromises()
    await wrapper.find('[data-testid="wg-tab-outbound"]').trigger('click')
    expect(wrapper.find('[data-testid="wg-client-panel"]').text()).toContain('wg_client_not_configured')

    await wrapper.find('button[data-label="wg_client_configure"]').trigger('click')
    await wrapper.find('#wg_client_name').setValue('office')
    await wrapper.find('button[data-label="wg_client_import_conf"]').trigger('click')
    await wrapper.find('#wg_client_conf_textarea').setValue(`
[Interface]
PrivateKey = client-priv
Address = 10.8.0.2/24
MTU = 1360

[Peer]
PublicKey = server-pub
Endpoint = wg.example.com:51820
AllowedIPs = 10.8.0.1/32, 192.168.50.0/24
PersistentKeepalive = 30
`)
    await wrapper.find('button[data-label="wg_client_import_apply"]').trigger('click')
    await wrapper.find('form').trigger('submit.prevent')
    await flushPromises()

    expect(api.set_wireguard_client).toHaveBeenCalledWith('inst-1', {
      name: 'office',
      enabled: true,
      private_key: 'client-priv',
      address: '10.8.0.2/24',
      peer_public_key: 'server-pub',
      preshared_key: undefined,
      endpoint: 'wg.example.com:51820',
      allowed_ips: ['10.8.0.1/32', '192.168.50.0/24'],
      persistent_keepalive: 30,
      mtu: 1360,
    })

    // Add a second external connection while the first remains active.
    await wrapper.find('button[data-label="wg_client_configure"]').trigger('click')
    await wrapper.find('#wg_client_name').setValue('cloudflare')
    await wrapper.find('#wg_client_endpoint').setValue('162.159.193.8:2408')
    await wrapper.find('#wg_client_address').setValue('100.96.0.2/32')
    await wrapper.find('#wg_client_private_key').setValue('cf-priv')
    await wrapper.find('#wg_client_peer_public_key').setValue('cf-pub')
    await wrapper.find('#wg_client_allowed_ips').setValue('100.96.0.0/12')
    await wrapper.find('form').trigger('submit.prevent')
    await flushPromises()

    const cards = wrapper.findAll('[data-testid="wg-client-status-card"]')
    expect(cards).toHaveLength(2)
    expect(cards[0].text()).toContain('office')
    expect(cards[0].text()).toContain('wg_client_state_connected')
    expect(cards[0].text()).toContain('wg.example.com:51820 (198.51.100.10:51820)')
    expect(cards[0].text()).toContain('10.8.0.2/24')
    expect(cards[0].text()).toContain('10.8.0.1/32, 192.168.50.0/24')
    expect(cards[0].text()).toContain('wg_client_handshake_ago:12s')
    expect(cards[1].text()).toContain('cloudflare')

    // Remove only the first connection by name; the second stays.
    await cards[0].find('button[aria-label="wg_client_remove"]').trigger('click')
    await cards[0].find('button[data-label="wg_client_remove"]').trigger('click')
    await flushPromises()
    expect(api.remove_wireguard_client).toHaveBeenCalledWith('inst-1', 'office')
    const remaining = wrapper.findAll('[data-testid="wg-client-status-card"]')
    expect(remaining).toHaveLength(1)
    expect(remaining[0].text()).toContain('cloudflare')
  })
})
