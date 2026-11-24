import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import PrimeVue from 'primevue/config'
import { toRaw } from 'vue'
import { afterEach, describe, expect, it, vi } from 'vitest'
import Status from '../src/components/Status.vue'
import type { NetworkInstance } from '../src/types/network'

vi.mock('vue-i18n', () => ({ useI18n: () => ({ t: (key: string) => key }) }))

const wrappers: VueWrapper[] = []

afterEach(() => {
  wrappers.splice(0).forEach(wrapper => wrapper.unmount())
})

async function render(localStun: unknown, peerStun: unknown, lossRate?: number) {
  const instance = {
    instance_id: '12345678-9abc-def0-fedc-ba9876543210',
    running: true,
    detail: {
      my_node_info: {
        hostname: 'local-node',
        virtual_ipv4: { address: { addr: 0x0a00000a }, network_length: 24 },
        version: 'test',
        peer_id: 1,
        stun_info: localStun,
      },
      peer_route_pairs: [{
        route: {
          hostname: 'remote-node',
          ipv4_addr: '10.0.0.2/24',
          version: 'test',
          cost: 1,
          stun_info: peerStun,
        },
        peer: {
          conns: [{
            conn_id: 'connection',
            ...(lossRate === undefined ? {} : { loss_rate: lossRate }),
          }],
        },
      }],
    },
  } as unknown as NetworkInstance
  const wrapper = mount(Status, {
    props: {
      curNetworkInst: instance,
      api: { get_network_config: vi.fn(async () => ({})) } as any,
    },
    global: {
      plugins: [PrimeVue],
      directives: { tooltip: () => {} },
      stubs: { HumanEvent: true, NetworkChart: true, VpnPortalDialog: true },
    },
  })
  wrappers.push(wrapper)
  await flushPromises()
  return wrapper
}

describe('status protobuf JSON rendering', () => {
  it('separates overlay routes from devices and identifies their next hop', async () => {
    const wrapper = await render({}, {})
    const instance = structuredClone(toRaw(wrapper.props('curNetworkInst')))
    const pairs = instance.detail.peer_route_pairs
    Object.assign(pairs[0].route, { cost: 3, next_hop_peer_id: 41 })
    pairs.push({ route: { peer_id: 41, feature_flag: { overlay_owner_peer_id: 1 } } })
    await wrapper.setProps({ curNetworkInst: instance })
    const rows = wrapper.findAll('tbody tr')
    expect(rows).toHaveLength(2)
    expect(rows[1].text()).toContain('status.overlay (3)')
    expect(wrapper.get('details').text()).toContain('Peer ID 41 · status.overlay_owner 1')
  })

  it('sorts nodes in both directions by IPv4 or hostname', async () => {
    const wrapper = await render({}, {})
    const [ipHeader, hostnameHeader] = wrapper.findAll('thead th')
    const ips = () => wrapper.findAll('tbody tr').map(row => row.get('td').text())
    const localFirst = ['10.0.0.10/24', '10.0.0.2/24']
    const remoteFirst = [...localFirst].reverse()

    expect(ips()).toEqual(localFirst)
    await ipHeader.trigger('click')
    expect(ips()).toEqual(remoteFirst)
    await ipHeader.trigger('click')
    expect(ips()).toEqual(localFirst)
    await hostnameHeader.trigger('click')
    expect(ips()).toEqual(localFirst)
    await hostnameHeader.trigger('click')
    expect(ips()).toEqual(remoteFirst)
  })

  it('renders enum names and omitted zero loss in the real peer table', async () => {
    const wrapper = await render({ udp_nat_type: 'FullCone' }, { udp_nat_type: 'PortRestricted' })
    const rows = wrapper.findAll('tbody tr')
    expect(rows[0].text()).toContain('Full Cone')
    expect(rows[0].text()).not.toContain('0%')
    expect(rows[1].text()).toContain('Port Restricted')
    expect(rows[1].text()).toContain('0%')
    await wrapper.findAll('button').find(button => button.text() === 'show_node_details')!.trigger('click')
    expect(wrapper.text()).toContain('UDP NAT Type: Full Cone')
    expect(wrapper.text()).not.toContain('UDP NAT Type: undefined')
  })

  it('renders omitted enum defaults as Unknown but leaves missing STUN data blank', async () => {
    const wrapper = await render({}, undefined, 0.25)
    const rows = wrapper.findAll('tbody tr')
    expect(rows[0].text()).toContain('Unknown')
    expect(rows[1].text()).not.toContain('Unknown')
    expect(rows[1].text()).toContain('25%')
    expect(wrapper.text()).toContain('UDP NAT Type: Unknown')
  })

  it('preserves numeric NAT values from older backends', async () => {
    const wrapper = await render({ udp_nat_type: 1 }, { udp_nat_type: 6 }, 0.5)
    const rows = wrapper.findAll('tbody tr')
    expect(rows[0].text()).toContain('Open Internet')
    expect(rows[1].text()).toContain('Symmetric')
    expect(rows[1].text()).toContain('50%')
  })
})
