import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { nextTick } from 'vue'
import { open, save } from '@tauri-apps/plugin-dialog'
import { readTextFile, writeTextFile } from '@tauri-apps/plugin-fs'
import RemoteManagement from '../src/components/RemoteManagement.vue'
import {
  DEFAULT_NETWORK_CONFIG,
  type NetworkConfig,
} from '../src/types/network'

vi.mock('@tauri-apps/plugin-dialog', () => ({
  open: vi.fn(),
  save: vi.fn(),
}))

vi.mock('@tauri-apps/plugin-fs', () => ({
  readTextFile: vi.fn(),
  writeTextFile: vi.fn(),
}))

const toastAdd = vi.fn()

const BOOLEAN_CONFIG_FIELDS = [
  'dhcp',
  'advanced_settings',
  'latency_first',
  'use_smoltcp',
  'disable_ipv6',
  'enable_kcp_proxy',
  'disable_kcp_input',
  'disable_p2p',
  'bind_device',
  'no_tun',
  'enable_exit_node',
  'relay_all_peer_rpc',
  'multi_thread',
  'enable_relay_network_whitelist',
  'enable_manual_routes',
  'proxy_forward_by_system',
  'disable_encryption',
  'enable_socks5',
  'disable_udp_hole_punching',
  'enable_magic_dns',
  'enable_private_mode',
  'enable_quic_proxy',
  'disable_quic_input',
  'disable_sym_hole_punching',
  'p2p_only',
  'lazy_p2p',
  'need_p2p',
  'disable_upnp',
  'ipv6_public_addr_provider',
  'ipv6_public_addr_auto',
  'disable_relay_data',
  'enable_udp_broadcast_relay',
  'disable_tcp_hole_punching',
] as const satisfies readonly (keyof NetworkConfig)[]

vi.mock('vue-i18n', () => ({
  useI18n: () => ({
    t: (key: string) => key,
  }),
}))

vi.mock('primevue', async () => {
  const { defineComponent, h } = await import('vue')

  const PassThrough = defineComponent({
    name: 'PassThrough',
    props: {
      label: String,
      value: String,
    },
    setup(props, { slots }) {
      return () => h('div', {
        'data-label': props.label,
        'data-value': props.value,
        'data-stub': 'pass-through',
      }, slots.default?.())
    },
  })

  const ButtonStub = defineComponent({
    name: 'Button',
    props: {
      label: String,
      icon: String,
      disabled: Boolean,
    },
    emits: ['click'],
    setup(props, { slots, emit }) {
      return () => h('button', {
        type: 'button',
        disabled: props.disabled,
        'data-label': props.label ?? props.icon,
        onClick: (event: MouseEvent) => emit('click', event),
      }, slots.default?.() ?? props.label ?? props.icon)
    },
  })

  const SelectStub = defineComponent({
    name: 'Select',
    props: {
      modelValue: Object,
      options: Array,
    },
    emits: ['update:modelValue'],
    setup(props, { slots }) {
      return () => h('div', { 'data-stub': 'select' }, [
        slots.value?.({ value: props.modelValue, placeholder: '' }),
      ])
    },
  })

  const MenuStub = defineComponent({
    name: 'Menu',
    props: {
      model: Array,
    },
    setup(props, { expose }) {
      expose({ toggle: vi.fn() })
      return () => h('div', { 'data-stub': 'menu' }, (props.model ?? []).map((item: any) => {
        const disabled = typeof item.disabled === 'function' ? item.disabled() : Boolean(item.disabled)
        return h('button', {
          type: 'button',
          disabled,
          'data-menu': typeof item.label === 'function' ? item.label() : item.label,
          onClick: () => {
            if (!disabled) item.command?.()
          },
        })
      }))
    },
  })

  return {
    Button: ButtonStub,
    ConfirmPopup: PassThrough,
    Divider: PassThrough,
    IftaLabel: PassThrough,
    Menu: MenuStub,
    Message: PassThrough,
    Select: SelectStub,
    Tag: PassThrough,
    useConfirm: () => ({ require: vi.fn() }),
    useToast: () => ({ add: toastAdd }),
  }
})

const INSTANCE_ID = '00000000-0000-0000-0000-000000000001'
const INSTANCE_UUID = {
  part1: 0,
  part2: 0,
  part3: 0,
  part4: 1,
}

function makeFlagConfig(): NetworkConfig {
  const config = {
    ...DEFAULT_NETWORK_CONFIG(),
    instance_id: INSTANCE_ID,
    network_name: 'mesh-save',
  }

  BOOLEAN_CONFIG_FIELDS.forEach((field, index) => {
    config[field] = index % 2 === 0
  })

  return config
}

function cloneConfig(config: NetworkConfig): NetworkConfig {
  return JSON.parse(JSON.stringify(config)) as NetworkConfig
}

function snapshotBooleanConfigFields(config: NetworkConfig): Record<string, unknown> {
  return Object.fromEntries(
    BOOLEAN_CONFIG_FIELDS.map((field) => [field, config[field]]),
  )
}

async function settleRemoteManagement() {
  for (let i = 0; i < 3; i++) {
    await new Promise((resolve) => setTimeout(resolve, 0))
    await flushPromises()
    await nextTick()
  }
}

function makeRemoteApi(overrides: Record<string, unknown> = {}) {
  const config = makeFlagConfig()
  return {
    delete_network: vi.fn(),
    generate_config: vi.fn(async () => ({ toml_config: 'toml-config' })),
    get_network_config: vi.fn(async () => cloneConfig(config)),
    get_network_info: vi.fn(),
    get_vpn_portal_info: vi.fn(),
    get_network_metas: vi.fn(async (instanceIds: string[]) => ({
      metas: Object.fromEntries(instanceIds.map((id) => [id, {
        config_permission: 0xffffffff,
        inst_id: INSTANCE_UUID,
        instance_name: 'mesh-save',
        network_name: 'mesh-save',
        source: 2,
      }])),
    })),
    list_network_instance_ids: vi.fn(async () => ({
      disabled_inst_ids: [INSTANCE_UUID],
      running_inst_ids: [],
    })),
    parse_config: vi.fn(async () => ({ config: cloneConfig(config) })),
    run_network: vi.fn(),
    save_config: vi.fn(async () => undefined),
    update_network_instance_state: vi.fn(),
    import_derp_map: vi.fn(),
    validate_config: vi.fn(),
    ...overrides,
  }
}

function mountRemoteManagement(api: ReturnType<typeof makeRemoteApi>) {
  return mount(RemoteManagement, {
    props: {
      api,
      instanceId: INSTANCE_ID,
    },
    global: {
      stubs: {
        Config: true,
        ConfigEditDialog: true,
        Status: true,
      },
    },
  })
}

describe('RemoteManagement config save', () => {
  it('saves the current network config without dropping boolean fields', async () => {
    const config = makeFlagConfig()
    const expectedFlags = snapshotBooleanConfigFields(config)
    const api = makeRemoteApi({
      get_network_config: vi.fn(async () => cloneConfig(config)),
      list_network_instance_ids: vi.fn(async () => ({
        disabled_inst_ids: [INSTANCE_UUID],
        running_inst_ids: [],
      })),
      save_config: vi.fn(async () => undefined),
    })

    const wrapper = mountRemoteManagement(api)

    try {
      await settleRemoteManagement()

      const saveButton = wrapper.find('button[data-label="web.device_management.save_config"]')
      expect(saveButton.exists()).toBe(true)
      expect(saveButton.attributes('disabled')).toBeUndefined()

      await saveButton.trigger('click')
      await flushPromises()

      expect(api.save_config).toHaveBeenCalledOnce()
      const savedConfig = api.save_config.mock.calls[0][0] as NetworkConfig

      for (const field of BOOLEAN_CONFIG_FIELDS) {
        expect(savedConfig[field], `${field} should be saved`).toBe(expectedFlags[field])
      }
    } finally {
      wrapper.unmount()
    }
  })
})

describe('RemoteManagement config import/export', () => {
  beforeEach(() => {
    toastAdd.mockClear()
    vi.mocked(open).mockReset()
    vi.mocked(save).mockReset()
    vi.mocked(readTextFile).mockReset()
    vi.mocked(writeTextFile).mockReset()
  })

  afterEach(() => {
    delete (window as any).__TAURI_INTERNALS__
  })

  it('exports through the native save dialog when running in Tauri', async () => {
    ;(window as any).__TAURI_INTERNALS__ = {}
    vi.mocked(save).mockResolvedValue('/tmp/exported.toml')
    vi.mocked(writeTextFile).mockResolvedValue()
    const api = makeRemoteApi()
    const wrapper = mountRemoteManagement(api)

    try {
      await settleRemoteManagement()

      const exportItem = wrapper.find('button[data-menu="web.device_management.export_config"]')
      expect(exportItem.exists()).toBe(true)

      await exportItem.trigger('click')
      await flushPromises()

      expect(save).toHaveBeenCalledWith({
        defaultPath: `${INSTANCE_ID}.toml`,
        filters: [{ name: 'TOML', extensions: ['toml'] }],
      })
      expect(writeTextFile).toHaveBeenCalledWith('/tmp/exported.toml', 'toml-config')
      expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({
        severity: 'success',
        detail: 'web.device_management.config_exported',
      }))
    } finally {
      wrapper.unmount()
    }
  })

  it('imports through the native open dialog when running in Tauri', async () => {
    ;(window as any).__TAURI_INTERNALS__ = {}
    vi.mocked(open).mockResolvedValue('/tmp/imported.toml')
    vi.mocked(readTextFile).mockResolvedValue('toml-content')
    const api = makeRemoteApi()
    const wrapper = mountRemoteManagement(api)

    try {
      await settleRemoteManagement()

      const importButton = wrapper.find('button[data-label="web.device_management.import_config"]')
      expect(importButton.exists()).toBe(true)

      await importButton.trigger('click')
      await flushPromises()

      expect(open).toHaveBeenCalledWith({
        multiple: false,
        directory: false,
        filters: [{ name: 'TOML', extensions: ['toml'] }],
      })
      expect(readTextFile).toHaveBeenCalledWith('/tmp/imported.toml')
      expect(api.parse_config).toHaveBeenCalledWith('toml-content')
      expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({
        severity: 'success',
        summary: 'Import Success',
      }))
    } finally {
      wrapper.unmount()
    }
  })

  it('serializes native import and export dialogs while one is pending', async () => {
    ;(window as any).__TAURI_INTERNALS__ = {}
    let resolveOpen!: (value: string | null) => void
    const pendingOpen = new Promise<string | null>((resolve) => {
      resolveOpen = resolve
    })
    vi.mocked(open).mockReturnValue(pendingOpen as any)
    vi.mocked(readTextFile).mockResolvedValue('toml-content')
    const api = makeRemoteApi()
    const wrapper = mountRemoteManagement(api)

    try {
      await settleRemoteManagement()

      const importButton = wrapper.find('button[data-label="web.device_management.import_config"]')
      expect(importButton.attributes('disabled')).toBeUndefined()

      await importButton.trigger('click')
      await flushPromises()

      expect(open).toHaveBeenCalledTimes(1)
      expect(importButton.attributes('disabled')).toBeDefined()

      const exportItem = wrapper.find('button[data-menu="web.device_management.export_config"]')
      expect(exportItem.attributes('disabled')).toBeDefined()
      await exportItem.trigger('click')
      await importButton.trigger('click')
      await flushPromises()

      expect(open).toHaveBeenCalledTimes(1)
      expect(save).not.toHaveBeenCalled()
      expect(api.generate_config).not.toHaveBeenCalled()

      resolveOpen('/tmp/imported.toml')
      await flushPromises()

      expect(readTextFile).toHaveBeenCalledWith('/tmp/imported.toml')
      expect(api.parse_config).toHaveBeenCalledWith('toml-content')
      expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({
        severity: 'success',
        summary: 'Import Success',
      }))
      expect(importButton.attributes('disabled')).toBeUndefined()
      expect(
        wrapper.find('button[data-menu="web.device_management.export_config"]').attributes('disabled'),
      ).toBeUndefined()
    } finally {
      wrapper.unmount()
    }
  })

  it('reports export failures without a response field', async () => {
    let fail = false
    const api = makeRemoteApi({
      get_network_config: vi.fn(async () => {
        if (fail) throw new Error('rpc unavailable')
        return cloneConfig(makeFlagConfig())
      }),
    })
    const wrapper = mountRemoteManagement(api)

    try {
      await settleRemoteManagement()
      fail = true

      await wrapper.find('button[data-menu="web.device_management.export_config"]').trigger('click')
      await flushPromises()

      expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({
        severity: 'error',
        detail: 'Failed to export network config, error: rpc unavailable',
      }))
    } finally {
      wrapper.unmount()
    }
  })

  it('reports edit failures without a response field', async () => {
    const api = makeRemoteApi({
      get_network_config: vi.fn(async () => {
        throw new Error('rpc unavailable')
      }),
      list_network_instance_ids: vi.fn(async () => ({
        disabled_inst_ids: [],
        running_inst_ids: [INSTANCE_UUID],
      })),
    })
    const wrapper = mountRemoteManagement(api)

    try {
      await settleRemoteManagement()

      await wrapper.find('button[data-menu="web.device_management.edit_network"]').trigger('click')
      await flushPromises()

      expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({
        severity: 'error',
        detail: 'Failed to edit network, error: rpc unavailable',
      }))
    } finally {
      wrapper.unmount()
    }
  })
})
