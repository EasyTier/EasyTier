<script setup lang="ts">
import { v4 as uuidv4 } from 'uuid'
import { AutoComplete, Button, Checkbox, Dialog, Divider, InputNumber, InputSwitch, InputText, MultiSelect, Panel, Password, SelectButton, Tag, ToggleButton } from 'primevue'
import InputGroup from 'primevue/inputgroup'
import InputGroupAddon from 'primevue/inputgroupaddon'
import {
  addRow,
  DEFAULT_NETWORK_CONFIG,
  defaultFlagValue,
  formFlags,
  NetworkConfig,
  normalizeNetworkConfig,
  PEER_PROTOCOLS as protos,
  removeRow,
} from '../types/network'
import { computed, ref, onMounted, onUnmounted, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import AclManager from './acl/AclManager.vue'
import UrlListInput from './UrlListInput.vue'
import { createVpnPortalConfig } from '../modules/vpnPortal'
import type { VpnPortalClientConfig } from '../types/network'

const props = defineProps<{
  actionLabel?: string
  configInvalid?: boolean
  hostname?: string
  mode?: 'standalone' | 'member-override'
  inheritedPeers?: string[]
}>()

defineEmits(['runNetwork'])

const curNetwork = defineModel('curNetwork', {
  type: Object as () => NetworkConfig,
  default: DEFAULT_NETWORK_CONFIG,
})

const isMemberOverride = computed(() => props.mode === 'member-override')
const inheritedPeerUrls = computed(() =>
  (props.inheritedPeers ?? []).map((url) => url.trim()).filter((url) => url.length > 0),
)
const hasPeerOverride = computed(() =>
  (curNetwork.value.peer_urls ?? []).some((url) => url.trim().length > 0),
)

function clearPeerOverride() {
  curNetwork.value.peer_urls = []
  curNetwork.value.peers = []
}

// --- network identity: shared secret (default) or admin-issued credential ---
const identityMode = ref<'secret' | 'credential'>('secret')

// A pasted credential switches the form to credential mode; replacing the
// whole config object (loading another network) re-derives the mode from it.
watch(
  () => curNetwork.value.credential_secret,
  (secret) => {
    if (secret) {
      identityMode.value = 'credential'
    }
  },
  { immediate: true },
)
watch(
  curNetwork,
  (network) => {
    identityMode.value = network.credential_secret ? 'credential' : 'secret'
  },
  { immediate: true },
)

const useCredentialMode = () => {
  identityMode.value = 'credential'
}

const useSecretMode = () => {
  // Switching back is an explicit choice: drop the credential so saving
  // uses the network secret instead of silently joining as the credential.
  curNetwork.value.credential_secret = undefined
  identityMode.value = 'secret'
}

const credentialInvalid = computed(
  () => identityMode.value === 'credential' && !(curNetwork.value.credential_secret ?? '').trim(),
)

const secureModeEnabled = computed({
  get: () => curNetwork.value.secure_mode?.enabled === true,
  set: (value: boolean) => {
    curNetwork.value.secure_mode = value ? { enabled: true } : undefined
  },
})

const { t } = useI18n()

const listenerExcludedProtos = new Set(['http', 'https', 'txt', 'srv'])
const listenerProtos: { [proto: string]: number } = Object.fromEntries(
  Object.entries(protos).filter(([proto]) => !listenerExcludedProtos.has(proto))
)

const inetSuggestions = ref([''])

function searchInetSuggestions(e: { query: string }) {
  if (e.query.search('/') >= 0) {
    inetSuggestions.value = [e.query]
  } else {
    const ret = []
    for (let i = 0; i < 32; i++) {
      ret.push(`${e.query}/${i}`)
    }
    inetSuggestions.value = ret
  }
}

const exitNodesSuggestions = ref([''])

function searchExitNodesSuggestions(e: { query: string }) {
  const ret = []
  ret.push(e.query)
  exitNodesSuggestions.value = ret
}

const whitelistSuggestions = ref([''])

function searchWhitelistSuggestions(e: { query: string }) {
  const ret = []
  ret.push(e.query)
  whitelistSuggestions.value = ret
}

interface BoolFlag {
  field: keyof NetworkConfig
  help: string
}

const bool_flags: BoolFlag[] = [
  // Every boolean flag the schema declares, plus the one network option the
  // form offers as a checkbox.
  ...formFlags(),
  { field: 'ipv6_public_addr_auto', help: 'ipv6_public_addr_auto_help' },
]

/**
 * Whether a flag's checkbox is on: what the configuration states, or the value
 * the network runs with when it states nothing. A flag this config leaves unset
 * is not off, it is the default, and several default to on.
 */
function flagChecked(field: keyof NetworkConfig): boolean {
  const value = curNetwork.value[field]

  return typeof value === 'boolean' ? value : defaultFlagValue(field)
}

/** A checkbox states a flag; leaving it alone leaves the config silent. */
function setFlag(field: keyof NetworkConfig, value: boolean) {
  Object.assign(curNetwork.value, { [field]: value })
}

const portForwardProtocolOptions = ref(["tcp", "udp"]);

const editingPortForward = ref(false);
const editingPortForwardIndex = ref(-1);
const editingPortForwardData = ref();

function openPortForwardEditor(index: number) {
  editingPortForwardIndex.value = index;
  // deep copy
  editingPortForwardData.value = JSON.parse(JSON.stringify(curNetwork.value.port_forwards[index]));
  editingPortForward.value = true;
}

function addPortForward() {
  addRow(curNetwork.value.port_forwards)
  if (isCompact.value) {
    openPortForwardEditor(curNetwork.value.port_forwards.length - 1)
  }
}

function savePortForward() {
  curNetwork.value.port_forwards[editingPortForwardIndex.value] = editingPortForwardData.value;
  editingPortForward.value = false;
}

const portForwardContainer = ref<HTMLElement | null>(null);
const isCompact = ref(false);

const UINT64_MAX = (1n << 64n) - 1n

onMounted(() => {
  if (portForwardContainer.value) {
    let resizeObserver = new ResizeObserver(entries => {
      for (const entry of entries) {
        isCompact.value = entry.contentRect.width < 540;
      }
    });
    resizeObserver.observe(portForwardContainer.value);

    onUnmounted(() => {
      if (resizeObserver && portForwardContainer.value) {
        resizeObserver.unobserve(portForwardContainer.value);
      }
    });
  }
});

function syncNormalizedNetwork(network: NetworkConfig | undefined): void {
  if (!network) {
    return
  }

  Object.assign(network, normalizeNetworkConfig(network))
  if (network.vpn_portal_config?.enabled !== false && network.vpn_portal_config
    && !network.vpn_portal_config.wireguard_private_key) {
    network.vpn_portal_config.wireguard_private_key = createVpnPortalConfig().wireguard_private_key
  }
}

watch(() => curNetwork.value, syncNormalizedNetwork, { immediate: true, deep: false })

function parseInstanceRecvBpsLimitInput(value: string): number | string | null | undefined {
  const trimmed = value.trim()
  if (trimmed.length === 0) {
    return null
  }
  if (!/^\d+$/.test(trimmed)) {
    return undefined
  }

  const limit = BigInt(trimmed)
  if (limit === 0n) {
    return null
  }
  if (limit > UINT64_MAX) {
    return undefined
  }

  return limit <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(limit) : limit.toString()
}

const instanceRecvBpsLimitInput = computed<string>({
  get: () => {
    const limit = curNetwork.value.instance_recv_bps_limit
    return limit == null ? '' : String(limit)
  },
  set: (value) => {
    const limit = parseInstanceRecvBpsLimitInput(value)
    if (limit !== undefined) {
      curNetwork.value.instance_recv_bps_limit = limit
    }
  },
})

const vpnPortalEnabled = computed({
  get: () => curNetwork.value.vpn_portal_config !== undefined
    && curNetwork.value.vpn_portal_config.enabled !== false,
  set: (enabled: boolean) => {
    if (enabled && !curNetwork.value.vpn_portal_config) {
      curNetwork.value.vpn_portal_config = createVpnPortalConfig()
    } else if (curNetwork.value.vpn_portal_config) {
      if (enabled && !curNetwork.value.vpn_portal_config.wireguard_private_key) {
        curNetwork.value.vpn_portal_config.wireguard_private_key = createVpnPortalConfig().wireguard_private_key
      }
      curNetwork.value.vpn_portal_config.enabled = enabled
    }
  },
})

const vpnPortalGroupOptions = computed(() => (
  curNetwork.value.acl?.acl_v1?.group?.declares ?? []
).map((group) => group.group_name))

const vpnPortalClientViewKeys = new WeakMap<VpnPortalClientConfig, string>()

function vpnPortalClientViewKey(client: VpnPortalClientConfig): string {
  let key = vpnPortalClientViewKeys.get(client)
  if (!key) {
    key = uuidv4()
    vpnPortalClientViewKeys.set(client, key)
  }
  return key
}

function addVpnPortalClient() {
  curNetwork.value.vpn_portal_config?.clients.push({
    name: `device-${uuidv4().slice(0, 8)}`, virtual_ip: '', groups: [],
  })
}

function removeVpnPortalClient(index: number) {
  curNetwork.value.vpn_portal_config?.clients.splice(index, 1)
}
</script>

<template>
  <div class="frontend-lib">
    <div class="flex flex-col h-full">
      <div class="flex flex-col">
        <div class="w-full self-center ">
          <Panel :header="isMemberOverride ? t('initial_nodes') : t('basic_settings')">
            <div class="flex flex-col gap-y-2">
              <div v-if="!isMemberOverride" class="flex flex-row gap-x-9 flex-wrap">
                <div class="flex flex-col gap-2 basis-5/12 grow">
                  <div class="flex items-center" for="virtual_ip">
                    <label class="mr-2"> {{ t('virtual_ipv4') }} </label>
                    <Checkbox v-model="curNetwork.dhcp" input-id="virtual_ip_auto" :binary="true" />

                    <label for="virtual_ip_auto" class="ml-2">
                      {{ t('virtual_ipv4_dhcp') }}
                    </label>
                  </div>
                  <InputGroup>
                    <InputText id="virtual_ip" v-model="curNetwork.virtual_ipv4" :disabled="curNetwork.dhcp"
                      aria-describedby="virtual_ipv4-help" />
                    <InputGroupAddon>
                      <span>/</span>
                    </InputGroupAddon>
                    <InputNumber v-model="curNetwork.network_length" :disabled="curNetwork.dhcp"
                      inputId="horizontal-buttons" showButtons :step="1" mode="decimal" :min="1" :max="32" fluid
                      class="max-w-20" />
                  </InputGroup>
                </div>
              </div>

              <div v-if="!isMemberOverride" class="flex flex-row gap-x-9 flex-wrap">
                <div class="flex flex-col gap-2 basis-5/12 grow">
                  <label for="network_name">{{ t('network_name') }}</label>
                  <InputText id="network_name" v-model="curNetwork.network_name" aria-describedby="network_name-help" />
                  <div v-if="identityMode === 'secret'" class="flex items-center gap-2">
                    <InputSwitch inputId="secure_mode" v-model="secureModeEnabled" />
                    <label for="secure_mode" class="cursor-pointer">{{ t('secure_mode') }}</label>
                    <span class="pi pi-question-circle text-sm" v-tooltip.top="t('secure_mode_hint')"></span>
                  </div>
                </div>
                <div v-if="identityMode === 'secret'" class="flex flex-col gap-2 basis-5/12 grow">
                  <label for="network_secret">{{ t('network_secret') }}</label>
                  <Password id="network_secret" v-model="curNetwork.network_secret"
                    aria-describedby="network_secret-help" toggleMask :feedback="false" fluid />
                  <button type="button" class="self-start text-sm underline cursor-pointer bg-transparent border-none p-0"
                    @click="useCredentialMode">
                    {{ t('use_credential') }} <i class="pi pi-angle-right"></i>
                  </button>
                </div>
                <div v-else class="flex flex-col gap-2 basis-5/12 grow">
                  <label for="credential_secret">{{ t('credential_secret') }}</label>
                  <Password id="credential_secret" v-model="curNetwork.credential_secret"
                    aria-describedby="credential_secret-help" toggleMask :feedback="false" fluid
                    :class="{ 'p-invalid': credentialInvalid }" />
                  <small id="credential_secret-help" class="text-xs">{{ t('credential_secret_hint') }}</small>
                  <div class="text-xs">{{ t('credential_mode_hint') }}</div>
                  <button type="button" class="self-start text-sm underline cursor-pointer bg-transparent border-none p-0"
                    @click="useSecretMode">
                    <i class="pi pi-angle-left"></i> {{ t('use_network_secret') }}
                  </button>
                </div>
              </div>

              <div class="flex flex-row gap-x-9 flex-wrap">
                <div class="flex flex-col gap-2 basis-5/12 grow">
                  <div class="flex items-center justify-between gap-2 flex-wrap">
                    <div class="flex items-center gap-2">
                      <label for="initial_nodes">{{ t('initial_nodes') }}</label>
                      <span class="pi pi-question-circle self-center"
                        v-tooltip="t(isMemberOverride ? 'initial_nodes_override_help' : 'initial_nodes_help')"></span>
                      <Tag v-if="isMemberOverride"
                        :value="t(hasPeerOverride ? 'initial_nodes_overridden' : 'initial_nodes_inherited')"
                        :severity="hasPeerOverride ? 'info' : 'secondary'" />
                    </div>
                    <Button v-if="isMemberOverride && hasPeerOverride"
                      :label="t('initial_nodes_use_network_default')" icon="pi pi-replay" text size="small"
                      severity="secondary" @click="clearPeerOverride" />
                  </div>
                  <div v-if="isMemberOverride && !hasPeerOverride" data-testid="inherited-peers-preview"
                    class="flex flex-col gap-1 rounded-md border border-surface-200 dark:border-surface-700 bg-surface-50 dark:bg-surface-900/40 px-3 py-2 text-xs text-surface-500 dark:text-surface-400">
                    <div v-for="peer in inheritedPeerUrls" :key="peer"
                      class="font-mono text-surface-700 dark:text-surface-200 break-all">
                      {{ peer }}
                    </div>
                    <div v-if="inheritedPeerUrls.length === 0">{{ t('initial_nodes_inherited_standalone') }}</div>
                  </div>
                  <div class="items-center flex flex-col p-fluid gap-y-2">
                    <UrlListInput id="initial_nodes" v-model="curNetwork.peer_urls" :protos="protos"
                      defaultUrl="tcp://:11010"
                      :add-label="isMemberOverride && !hasPeerOverride ? t('override_initial_nodes') : t('add_initial_node')"
                      :placeholder="t('initial_node_placeholder')" />
                  </div>
                </div>
              </div>
            </div>
          </Panel>

          <Divider />

          <Panel :header="t('advanced_settings')" toggleable collapsed>
            <div class="flex flex-col gap-y-2">

              <div class="flex flex-row gap-x-9 flex-wrap">
                <div class="flex flex-col gap-2 basis-5/12 grow">
                  <label> {{ t('flags_switch') }} </label>
                  <div class="flex flex-row flex-wrap">

                    <div class="basis-[20rem] flex items-center" v-for="flag in bool_flags">
                      <Checkbox :model-value="flagChecked(flag.field)" :input-id="flag.field" :binary="true"
                        @update:model-value="setFlag(flag.field, $event)" />
                      <label :for="flag.field" class="ml-2"> {{ t(flag.field) }} </label>
                      <span class="pi pi-question-circle ml-2 self-center" v-tooltip="t(flag.help)"></span>
                    </div>

                  </div>
                </div>
              </div>

              <div v-if="!isMemberOverride" class="flex flex-row gap-x-9 flex-wrap">
                <div class="flex flex-col gap-2 basis-5/12 grow">
                  <label for="hostname">{{ t('hostname') }}</label>
                  <InputText id="hostname" v-model="curNetwork.hostname" aria-describedby="hostname-help" :format="true"
                    :placeholder="t('hostname_placeholder', [props.hostname])" />
                </div>
              </div>

              <div class="flex flex-row gap-x-9 flex-wrap w-full">
                <div class="flex flex-col gap-2 grow p-fluid">
                  <label for="username">{{ t('proxy_cidrs') }}</label>
                  <AutoComplete id="subnet-proxy" v-model="curNetwork.proxy_cidrs"
                    :placeholder="t('chips_placeholder', ['10.0.0.0/24'])" class="w-full" multiple fluid
                    :suggestions="inetSuggestions" @complete="searchInetSuggestions" />
                </div>
              </div>

              <div class="flex flex-col gap-3">
                <div class="flex items-center gap-3">
                  <Checkbox v-model="vpnPortalEnabled" input-id="vpn_portal_enabled" :binary="true" />
                  <label for="vpn_portal_enabled">{{ t('vpn_portal_enable') }}</label>
                </div>
                <p class="text-sm text-surface-500 dark:text-surface-400">{{ t(isMemberOverride ? 'vpn_portal_config_clients_help' : 'vpn_portal_setup_help') }}</p>
                <details v-if="vpnPortalEnabled && curNetwork.vpn_portal_config">
                  <summary class="cursor-pointer text-sm">{{ t('vpn_portal_advanced') }}</summary>
                  <div class="flex flex-col gap-2 mt-3">
                    <label for="vpn_portal_wireguard_listen">{{ t('vpn_portal_wireguard_listen') }}</label>
                    <InputText id="vpn_portal_wireguard_listen" v-model="curNetwork.vpn_portal_config.wireguard_listen"
                      :placeholder="t('vpn_portal_wireguard_listen_placeholder')" />
                  </div>
                </details>
                <template v-if="isMemberOverride && vpnPortalEnabled && curNetwork.vpn_portal_config">
                  <div class="flex items-center justify-between gap-3">
                    <label>{{ t('vpn_portal_clients') }}</label>
                    <Button icon="pi pi-plus" :label="t('vpn_portal_add_client')" severity="secondary" size="small"
                      :disabled="curNetwork.vpn_portal_config.clients.length >= 64" @click="addVpnPortalClient" />
                  </div>
                  <div v-if="curNetwork.vpn_portal_config.clients.length === 0"
                    class="text-sm text-surface-500 dark:text-surface-400">{{ t('vpn_portal_no_clients') }}</div>
                  <div v-for="(client, index) in curNetwork.vpn_portal_config.clients" :key="vpnPortalClientViewKey(client)"
                    class="flex flex-row gap-3 flex-wrap items-end rounded border border-surface-200 dark:border-surface-700 p-3">
                    <div class="flex flex-col gap-2 grow basis-3/12">
                      <label :for="`vpn_portal_client_name_${index}`">{{ t('vpn_portal_client_name') }}</label>
                      <InputText :id="`vpn_portal_client_name_${index}`" v-model="client.name" />
                    </div>
                    <div class="flex flex-col gap-2 grow basis-3/12">
                      <label :for="`vpn_portal_client_virtual_ip_${index}`">{{ t('vpn_portal_client_virtual_ip') }}</label>
                      <InputText :id="`vpn_portal_client_virtual_ip_${index}`" v-model="client.virtual_ip"
                        :placeholder="t('vpn_portal_client_virtual_ip_placeholder')" />
                    </div>
                    <div v-if="vpnPortalGroupOptions.length" class="flex flex-col gap-2 grow basis-4/12">
                      <label :for="`vpn_portal_client_groups_${index}`">{{ t('vpn_portal_client_groups') }}</label>
                      <MultiSelect :input-id="`vpn_portal_client_groups_${index}`" v-model="client.groups"
                        :options="vpnPortalGroupOptions" appendTo="self" filter fluid
                        :placeholder="t('vpn_portal_client_groups_placeholder')" />
                    </div>
                    <Button icon="pi pi-trash" severity="danger" text rounded
                      :aria-label="t('vpn_portal_remove_client')" @click="removeVpnPortalClient(index)" />
                  </div>
                </template>
              </div>

              <div class="flex flex-row gap-x-9 flex-wrap">
                <div class="flex flex-col gap-2 grow p-fluid">
                  <label for="listener_urls">{{ t('listener_urls') }}</label>
                  <UrlListInput v-model="curNetwork.listener_urls" :protos="listenerProtos"
                    :add-label="t('add_listener_url')" placeholder="0.0.0.0" />
                </div>
              </div>

              <div class="flex flex-row gap-x-9 flex-wrap">
                <div class="flex flex-col gap-2 basis-5/12 grow">
                  <label for="dev_name">{{ t('dev_name') }}</label>
                  <InputText id="dev_name" v-model="curNetwork.dev_name" aria-describedby="dev_name-help" :format="true"
                    :placeholder="t('dev_name_placeholder')" />
                </div>
              </div>

              <div class="flex flex-row gap-x-9 flex-wrap">
                <div class="flex flex-col gap-2 basis-5/12 grow">
                  <div class="flex">
                    <label for="mtu">{{ t('mtu') }}</label>
                    <span class="pi pi-question-circle ml-2 self-center" v-tooltip="t('mtu_help')"></span>
                  </div>
                  <InputNumber id="mtu" v-model="curNetwork.mtu" aria-describedby="mtu-help" :format="false"
                    :placeholder="t('mtu_placeholder')" :min="400" :max="1380" fluid />
                </div>
              </div>

              <div class="flex flex-row gap-x-9 flex-wrap">
                <div class="flex flex-col gap-2 basis-5/12 grow">
                  <div class="flex">
                    <label for="instance_recv_bps_limit">{{ t('instance_recv_bps_limit') }}</label>
                    <span class="pi pi-question-circle ml-2 self-center"
                      v-tooltip="t('instance_recv_bps_limit_help')"></span>
                  </div>
                  <InputText id="instance_recv_bps_limit" v-model="instanceRecvBpsLimitInput"
                    aria-describedby="instance_recv_bps_limit-help" inputmode="numeric" pattern="[0-9]*"
                    :placeholder="t('instance_recv_bps_limit_placeholder')" fluid />
                </div>
              </div>

              <div class="flex flex-row gap-x-9 flex-wrap">
                <div class="flex flex-col gap-2 basis-5/12 grow">
                  <div class="flex">
                    <label for="relay_network_whitelist">{{ t('relay_network_whitelist') }}</label>
                    <span class="pi pi-question-circle ml-2 self-center"
                      v-tooltip="t('relay_network_whitelist_help')"></span>
                  </div>
                  <ToggleButton v-model="curNetwork.enable_relay_network_whitelist" on-icon="pi pi-check"
                    off-icon="pi pi-times" :on-label="t('off_text')" :off-label="t('on_text')" class="w-48" />
                  <div v-if="curNetwork.enable_relay_network_whitelist" class="items-center flex flex-row gap-x-4">
                    <div class="min-w-64 w-full">
                      <AutoComplete id="relay_network_whitelist" v-model="curNetwork.relay_network_whitelist"
                        :placeholder="t('relay_network_whitelist')" class="w-full" multiple fluid
                        :suggestions="whitelistSuggestions" @complete="searchWhitelistSuggestions" />
                    </div>
                  </div>
                </div>
              </div>

              <div class="flex flex-row gap-x-9 flex-wrap ">
                <div class="flex flex-col gap-2 grow">
                  <div class="flex">
                    <label for="routes">{{ t('manual_routes') }}</label>
                    <span class="pi pi-question-circle ml-2 self-center" v-tooltip="t('manual_routes_help')"></span>
                  </div>
                  <ToggleButton v-model="curNetwork.enable_manual_routes" on-icon="pi pi-check" off-icon="pi pi-times"
                    :on-label="t('off_text')" :off-label="t('on_text')" class="w-48" />
                  <div v-if="curNetwork.enable_manual_routes" class="items-center flex flex-row gap-x-4">
                    <div class="min-w-64 w-full">
                      <AutoComplete id="routes" v-model="curNetwork.routes"
                        :placeholder="t('chips_placeholder', ['192.168.0.0/16'])" class="w-full" multiple fluid
                        :suggestions="inetSuggestions" @complete="searchInetSuggestions" />
                    </div>
                  </div>
                </div>
              </div>

              <div class="flex flex-row gap-x-9 flex-wrap ">
                <div class="flex flex-col gap-2 grow">
                  <div class="flex">
                    <label for="socks5_port">{{ t('socks5') }}</label>
                    <span class="pi pi-question-circle ml-2 self-center" v-tooltip="t('socks5_help')"></span>
                  </div>
                  <ToggleButton v-model="curNetwork.enable_socks5" on-icon="pi pi-check" off-icon="pi pi-times"
                    :on-label="t('off_text')" :off-label="t('on_text')" class="w-48" />
                  <div v-if="curNetwork.enable_socks5" class="items-center flex flex-row gap-x-4">
                    <div class="min-w-64 w-full">
                      <InputNumber id="socks5_port" v-model="curNetwork.socks5_port" aria-describedby="rpc_port-help"
                        :format="false" :allow-empty="false" :min="0" :max="65535" class="w-full" />
                    </div>
                  </div>
                </div>
              </div>

              <div class="flex flex-row gap-x-9 flex-wrap w-full">
                <div class="flex flex-col gap-2 grow p-fluid">
                  <div class="flex">
                    <label for="exit_nodes">{{ t('exit_nodes') }}</label>
                    <span class="pi pi-question-circle ml-2 self-center" v-tooltip="t('exit_nodes_help')"></span>
                  </div>
                  <AutoComplete id="exit_nodes" v-model="curNetwork.exit_nodes"
                    :placeholder="t('chips_placeholder', ['192.168.8.8'])" class="w-full" multiple fluid
                    :suggestions="exitNodesSuggestions" @complete="searchExitNodesSuggestions" />
                </div>
              </div>

              <div class="flex flex-row gap-x-9 flex-wrap w-full">
                <div class="flex flex-col gap-2 grow p-fluid">
                  <div class="flex">
                    <label for="mapped_listeners">{{ t('mapped_listeners') }}</label>
                    <span class="pi pi-question-circle ml-2 self-center" v-tooltip="t('mapped_listeners_help')"></span>
                  </div>
                  <UrlListInput v-model="curNetwork.mapped_listeners" :protos="protos"
                    :add-label="t('add_mapped_listener')" />
                </div>
              </div>

            </div>
          </Panel>

          <Divider />

          <Panel :header="t('port_forwards')" toggleable collapsed>
            <div ref="portForwardContainer" class="flex flex-col gap-y-2">
              <div class="flex flex-row gap-x-9 flex-wrap w-full">
                <div class="flex flex-col gap-2 grow p-fluid">
                  <div class="flex">
                    <label for="port_forwards">{{ t('port_forwards_help') }}</label>
                  </div>
                  <div v-for="(row, index) in curNetwork.port_forwards" :key="index" class="form-row">
                    <!-- Wide screen view -->
                    <div v-if="!isCompact" class="flex gap-2 items-end">
                      <SelectButton v-model="row.proto" :options="portForwardProtocolOptions" :allow-empty="false" />
                      <div style="flex-grow: 4;">
                        <InputGroup>
                          <InputText v-model="row.bind_ip" :placeholder="t('port_forwards_bind_addr')" />
                          <InputGroupAddon>
                            <span style="font-weight: bold">:</span>
                          </InputGroupAddon>
                          <InputNumber v-model="row.bind_port" :format="false" inputId="horizontal-buttons" :step="1"
                            mode="decimal" :min="1" :max="65535" fluid class="max-w-20" />
                        </InputGroup>
                      </div>
                      <div style="flex-grow: 4;">
                        <InputGroup>
                          <InputText v-model="row.dst_ip" :placeholder="t('port_forwards_dst_addr')" />
                          <InputGroupAddon>
                            <span style="font-weight: bold">:</span>
                          </InputGroupAddon>
                          <InputNumber v-model="row.dst_port" :format="false" inputId="horizontal-buttons" :step="1"
                            mode="decimal" :min="1" :max="65535" fluid class="max-w-20" />
                        </InputGroup>
                      </div>
                      <div style="flex-grow: 1;">
                        <Button v-if="curNetwork.port_forwards.length > 0" icon="pi pi-trash" severity="danger" text
                          rounded @click="removeRow(index, curNetwork.port_forwards)" />
                      </div>
                    </div>
                    <!-- Small screen view -->
                    <div v-else class="flex justify-between items-center p-2 border-b">
                      <div class="min-w-0 break-all">
                        <span>{{ row.proto }}://{{ row.bind_ip }}:{{ row.bind_port }}/{{ row.dst_ip }}:{{ row.dst_port }}</span>
                        <small v-if="row.comment" class="block">{{ row.comment }}</small>
                      </div>
                      <div class="flex gap-2">
                        <Button icon="pi pi-pencil" class="p-button-sm" @click="openPortForwardEditor(index)" />
                        <Button icon="pi pi-trash" class="p-button-sm p-button-danger"
                          @click="removeRow(index, curNetwork.port_forwards)" />
                      </div>
                    </div>
                    <InputText v-if="!isCompact" v-model="row.comment" class="mt-2 w-full"
                      :aria-label="t('port_forwards_comment')" :placeholder="t('port_forwards_comment')" />
                  </div>

                  <div class="flex justify-content-end mt-4">
                    <Button icon="pi pi-plus" :label="t('port_forwards_add_btn')" severity="success"
                      @click="addPortForward" />
                  </div>

                  <Dialog v-model:visible="editingPortForward" modal :header="t('edit_port_forward')"
                    :style="{ width: '90vw', maxWidth: '600px' }">
                    <div v-if="editingPortForwardData" class="flex flex-col gap-4">
                      <SelectButton v-model="editingPortForwardData.proto" :options="portForwardProtocolOptions"
                        :allow-empty="false" />
                      <InputGroup>
                        <InputText v-model="editingPortForwardData.bind_ip"
                          :placeholder="t('port_forwards_bind_addr')" />
                        <InputGroupAddon>
                          <span style="font-weight: bold">:</span>
                        </InputGroupAddon>
                        <InputNumber v-model="editingPortForwardData.bind_port" :format="false" :step="1" mode="decimal"
                          :min="1" :max="65535" class="max-w-20" />
                      </InputGroup>
                      <InputGroup>
                        <InputText v-model="editingPortForwardData.dst_ip" :placeholder="t('port_forwards_dst_addr')" />
                        <InputGroupAddon>
                          <span style="font-weight: bold">:</span>
                        </InputGroupAddon>
                        <InputNumber v-model="editingPortForwardData.dst_port" :format="false" :step="1" mode="decimal"
                          :min="1" :max="65535" class="max-w-20" />
                      </InputGroup>
                      <InputText v-model="editingPortForwardData.comment" :aria-label="t('port_forwards_comment')"
                        :placeholder="t('port_forwards_comment')" />
                    </div>
                    <template #footer>
                      <Button :label="t('web.common.cancel')" icon="pi pi-times" @click="editingPortForward = false"
                        text />
                      <Button :label="t('web.common.save')" icon="pi pi-save" @click="savePortForward" />
                    </template>
                  </Dialog>
                </div>
              </div>
            </div>
          </Panel>

          <template v-if="!isMemberOverride">
            <Divider />

            <Panel :header="t('acl.title')" toggleable collapsed>
              <div v-if="curNetwork.acl" class="flex flex-col gap-y-2">
                <AclManager v-model="curNetwork.acl" />
              </div>
              <div v-else class="flex justify-center p-4">
                <Button :label="t('acl.enabled')"
                  @click="curNetwork.acl = { acl_v1: { chains: [], group: { declares: [], members: [] } } }" />
              </div>
            </Panel>
          </template>

          <div v-if="!isMemberOverride" class="flex pt-6 justify-center">
            <Button :label="actionLabel || t('run_network')" icon="pi pi-arrow-right" icon-pos="right" :disabled="configInvalid || credentialInvalid"
              @click="$emit('runNetwork', curNetwork)" />
          </div>
        </div>
      </div>
    </div>
  </div>
</template>
