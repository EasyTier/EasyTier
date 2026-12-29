<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { Button, Dialog, InputNumber, InputText, MultiSelect, Tag, Textarea } from 'primevue'
import QRCode from 'qrcode'
import { v4 as uuidv4 } from 'uuid'
import type { RemoteClient } from '../modules/api'
import { copyText, PeriodicTask } from '../modules/utils'
import {
  normalizeVpnPortalEndpoint, suggestVpnPortalAddress, validVpnPortalAddress,
  vpnPortalClientConfig, vpnPortalEndpoint, vpnPortalListener, vpnPortalUsedIps,
} from '../modules/vpnPortal'
import {
  createWireGuardClientConfig, formatDurationSeconds, parseWireGuardConf,
  wireGuardClientStateKey, wireGuardClientStateSeverity,
} from '../modules/wireguardClient'
import {
  VpnPortalClientState, type NetworkConfig, type NetworkInstance, type VpnPortalInfo,
  type WireGuardClientConfig, type WireGuardClientInfo,
} from '../types/network'

const props = defineProps<{
  instance: NetworkInstance,
  api: RemoteClient,
  readonly?: boolean,
}>()
const emit = defineEmits(['close'])
const { t } = useI18n()
const activeTab = ref<'inbound' | 'outbound'>('inbound')
const tabInitialized = ref(false)
const info = ref<VpnPortalInfo>()
const config = ref<NetworkConfig>()
const loading = ref(true)
const busy = ref(false)
const error = ref('')
const loadError = ref('')
const adding = ref(false)
const name = ref('')
const defaultName = ref('')
const address = ref('')
const prefix = ref<number>()
const groups = ref<string[]>([])
const selectedName = ref('')
const deletingName = ref('')
const endpointOverride = ref('')
const copied = ref(false)
const qrCode = ref('')
const qrError = ref('')

// Outbound WireGuard client state
const MAX_WG_CLIENTS = 16
const wgEditing = ref(false)
const wgEditingExistingName = ref('')
const wgDefaultName = ref('')
const wgDeletingName = ref('')
const wgImportOpen = ref(false)
const wgImportText = ref('')
const wgImportError = ref('')
const wgImportWarnings = ref<string[]>([])
const wgForm = ref<WireGuardClientConfig>(createWireGuardClientConfig())
const wgAllowedIpsText = ref('')

let refreshVersion = 0
let disposed = false

const clients = computed(() => info.value?.clients ?? [])
const available = computed(() => info.value?.vpn_type === 'wireguard' && !!info.value.listener)
const wgClients = computed<WireGuardClientInfo[]>(() => (
  (info.value?.wireguard_clients ?? []).filter(item => item.configured || item.running)
))
const wgConfigs = computed<WireGuardClientConfig[]>(() => (
  config.value?.vpn_portal_config?.external_clients ?? []
))
const canEditWgClient = computed(() => !props.readonly && typeof props.api.set_wireguard_client === 'function')
const groupOptions = computed(() => config.value?.acl?.acl_v1?.group?.declares.map(group => group.group_name) ?? [])
const usedIps = computed(() => vpnPortalUsedIps(props.instance, clients.value))
const clientName = computed(() => name.value.trim() || defaultName.value)
const validName = computed(() => /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(clientName.value)
  && !clients.value.some(client => client.name === clientName.value))
const validAddress = computed(() => validVpnPortalAddress(address.value.trim(), prefix.value, usedIps.value))
const canAdd = computed(() => available.value && !props.readonly && validName.value && validAddress.value
  && clients.value.length < 64 && !busy.value)
const selectedClient = computed(() => clients.value.find(client => client.name === selectedName.value))
const automaticEndpoint = computed(() => vpnPortalEndpoint(info.value?.listener ?? '', props.instance.detail?.my_node_info))
const endpoint = computed(() => normalizeVpnPortalEndpoint(
  endpointOverride.value || automaticEndpoint.value, vpnPortalListener(info.value?.listener ?? '')?.port ?? '',
))
const clientConfig = computed(() => vpnPortalClientConfig(selectedClient.value?.client_config ?? '', endpoint.value))

function wgEndpointDisplay(wg: WireGuardClientInfo): string {
  if (wg.resolved_endpoint && wg.resolved_endpoint !== wg.endpoint) {
    return `${wg.endpoint} (${wg.resolved_endpoint})`
  }
  return wg.endpoint || '-'
}

function wgHandshakeDisplay(wg: WireGuardClientInfo): string {
  if (wg.last_handshake_age_secs === undefined) {
    return t('wg_client_never_handshake')
  }
  return t('wg_client_handshake_ago', [formatDurationSeconds(wg.last_handshake_age_secs)])
}

function wgAdvertisedCidrs(wg: WireGuardClientInfo): string[] {
  return wg.advertised_cidrs.length > 0 ? wg.advertised_cidrs : wg.allowed_ips
}

const wgEffectiveName = computed(() => wgForm.value.name.trim() || wgDefaultName.value)
const validWgName = computed(() => {
  const value = wgEffectiveName.value
  if (!value || value.length > 63 || /\s/.test(value)) return false
  if (wgEditingExistingName.value) return true
  return !wgClients.value.some(item => (item.name || 'default') === value)
    && !wgConfigs.value.some(item => (item.name || 'default') === value)
})

const canSaveWgClient = computed(() => {
  if (!canEditWgClient.value || busy.value || !validWgName.value) return false
  const allowed = parseAllowedIpsInput(wgAllowedIpsText.value)
  return wgForm.value.private_key.trim().length > 0
    && wgForm.value.address.trim().length > 0
    && wgForm.value.peer_public_key.trim().length > 0
    && wgForm.value.endpoint.trim().length > 0
    && allowed.length > 0
})

function parseAllowedIpsInput(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map(item => item.trim())
    .filter(item => item.length > 0)
}

function counterNumber(value: bigint | number | string | undefined): number {
  if (value === undefined) return 0
  if (typeof value === 'bigint') return Number(value)
  if (typeof value === 'number') return Number.isFinite(value) ? value : 0
  const parsed = Number(value)
  return Number.isFinite(parsed) ? parsed : 0
}

function formatBytes(value: bigint | number | string | undefined): string {
  const bytes = counterNumber(value)
  if (bytes < 1024) return `${bytes} B`
  const units = ['KiB', 'MiB', 'GiB', 'TiB']
  let current = bytes / 1024
  let idx = 0
  while (current >= 1024 && idx < units.length - 1) {
    current /= 1024
    idx++
  }
  return `${current.toFixed(current >= 100 ? 0 : 1)} ${units[idx]}`
}

async function refresh() {
  if (disposed) return
  const version = ++refreshVersion
  try {
    const [portal, network] = await Promise.all([
      props.api.get_vpn_portal_info(props.instance.instance_id),
      props.api.get_network_config(props.instance.instance_id),
    ])
    if (disposed || version !== refreshVersion) return
    info.value = portal
    config.value = network
    if (!tabInitialized.value) {
      tabInitialized.value = true
      const hasOutbound = Boolean(
        portal?.wireguard_clients?.some(item => item.configured || item.running),
      )
      if (!(portal?.vpn_type === 'wireguard' && !!portal.listener) && hasOutbound) {
        activeTab.value = 'outbound'
      }
    }
  } catch (cause) {
    if (!disposed && version === refreshVersion) throw cause
  }
}

const refreshTask = new PeriodicTask(async () => {
  if (busy.value) return
  try {
    await refresh()
    loadError.value = ''
  } catch (cause) {
    loadError.value = `${t('vpn_portal_load_failed')}: ${String(cause)}`
  } finally {
    loading.value = false
  }
}, 3000)

onMounted(() => refreshTask.start())
onUnmounted(() => {
  disposed = true
  refreshVersion++
  refreshTask.stop()
})

function addDevice() {
  name.value = ''
  // Names determine WireGuard identities; a new device must not recycle a deleted one's default name.
  defaultName.value = `device-${uuidv4().slice(0, 8)}`
  const suggestion = suggestVpnPortalAddress(props.instance, config.value?.vpn_portal_config?.clients ?? [], usedIps.value)
  address.value = suggestion.address
  prefix.value = suggestion.prefix
  groups.value = []
  selectedName.value = ''
  error.value = ''
  adding.value = true
}

async function saveDevice() {
  if (!canAdd.value) return
  busy.value = true
  refreshVersion++
  error.value = ''
  const newName = clientName.value
  try {
    await props.api.add_vpn_portal_client(props.instance.instance_id, {
      name: newName,
      virtual_ip: `${address.value.trim()}/${prefix.value}`,
      groups: groups.value,
    })
    adding.value = false
    selectedName.value = newName
    await refresh()
  } catch (cause) {
    error.value = `${t('vpn_portal_save_failed')}: ${String(cause)}`
  } finally {
    busy.value = false
  }
}

async function removeDevice(clientName: string) {
  if (busy.value || props.readonly) return
  busy.value = true
  refreshVersion++
  error.value = ''
  try {
    await props.api.remove_vpn_portal_client(props.instance.instance_id, clientName)
    deletingName.value = ''
    if (selectedName.value === clientName) selectedName.value = ''
    await refresh()
  } catch (cause) {
    error.value = `${t('vpn_portal_remove_failed')}: ${String(cause)}`
  } finally {
    busy.value = false
  }
}

function startAddWgClient() {
  wgEditingExistingName.value = ''
  wgDefaultName.value = `wg-${uuidv4().slice(0, 6)}`
  wgForm.value = createWireGuardClientConfig()
  wgAllowedIpsText.value = ''
  wgImportOpen.value = false
  wgImportText.value = ''
  wgImportError.value = ''
  wgImportWarnings.value = []
  wgDeletingName.value = ''
  error.value = ''
  wgEditing.value = true
}

function startEditWgClient(targetName: string) {
  const normalized = targetName || 'default'
  const existing = wgConfigs.value.find(item => (item.name || 'default') === normalized)
  wgEditingExistingName.value = normalized
  wgDefaultName.value = normalized
  if (existing) {
    wgForm.value = {
      ...createWireGuardClientConfig(),
      ...existing,
      name: normalized,
      enabled: true,
      allowed_ips: [...(existing.allowed_ips ?? [])],
    }
  } else {
    wgForm.value = {
      ...createWireGuardClientConfig(),
      name: normalized,
    }
  }
  wgAllowedIpsText.value = (wgForm.value.allowed_ips ?? []).join(', ')
  wgImportOpen.value = false
  wgImportText.value = ''
  wgImportError.value = ''
  wgImportWarnings.value = []
  wgDeletingName.value = ''
  error.value = ''
  wgEditing.value = true
}

function applyWgConfImport() {
  wgImportError.value = ''
  wgImportWarnings.value = []
  try {
    const parsed = parseWireGuardConf(wgImportText.value)
    const preservedName = wgForm.value.name
    wgForm.value = { ...parsed.config, name: preservedName, enabled: true }
    wgAllowedIpsText.value = parsed.config.allowed_ips.join(', ')
    wgImportWarnings.value = parsed.warningDetails.map(item => t(item.key, item.params))
    wgImportOpen.value = false
  } catch (cause) {
    wgImportError.value = cause instanceof Error ? cause.message : String(cause)
  }
}

async function saveWgClient() {
  if (!canSaveWgClient.value || !props.api.set_wireguard_client) return
  busy.value = true
  refreshVersion++
  error.value = ''
  try {
    const psk = wgForm.value.preshared_key?.trim()
    await props.api.set_wireguard_client(props.instance.instance_id, {
      name: wgEffectiveName.value,
      enabled: true,
      private_key: wgForm.value.private_key.trim(),
      address: wgForm.value.address.trim(),
      peer_public_key: wgForm.value.peer_public_key.trim(),
      preshared_key: psk ? psk : undefined,
      endpoint: wgForm.value.endpoint.trim(),
      allowed_ips: parseAllowedIpsInput(wgAllowedIpsText.value),
      persistent_keepalive: wgForm.value.persistent_keepalive,
      mtu: wgForm.value.mtu,
    })
    wgEditing.value = false
    wgEditingExistingName.value = ''
    await refresh()
  } catch (cause) {
    error.value = `${t('wg_client_save_failed')}: ${String(cause)}`
  } finally {
    busy.value = false
  }
}

async function removeWgClient(targetName: string) {
  if (busy.value || props.readonly || !props.api.remove_wireguard_client) return
  busy.value = true
  refreshVersion++
  error.value = ''
  try {
    const normalized = targetName || 'default'
    await props.api.remove_wireguard_client(props.instance.instance_id, normalized)
    wgDeletingName.value = ''
    if (wgEditingExistingName.value === normalized) {
      wgEditing.value = false
      wgEditingExistingName.value = ''
    }
    await refresh()
  } catch (cause) {
    error.value = `${t('wg_client_remove_failed')}: ${String(cause)}`
  } finally {
    busy.value = false
  }
}

function stateKey(state: VpnPortalClientState | string): string {
  const normalized = typeof state === 'string'
    ? state.toLowerCase().replace('vpn_portal_client_state_', '')
    : VpnPortalClientState[state]?.toLowerCase()
  return `vpn_portal_state_${normalized ?? 'unspecified'}`
}

function stateSeverity(state: VpnPortalClientState | string): 'success' | 'warn' | 'danger' | 'secondary' {
  const key = stateKey(state)
  if (key.endsWith('online')) return 'success'
  if (key.endsWith('connecting')) return 'warn'
  if (key.endsWith('error')) return 'danger'
  return 'secondary'
}

watch(clientConfig, async (value, _, onCleanup) => {
  let active = true
  onCleanup(() => { active = false })
  qrCode.value = ''
  qrError.value = ''
  copied.value = false
  if (!value) return
  try {
    const svg = await QRCode.toString(value, { type: 'svg', errorCorrectionLevel: 'M', margin: 4 })
    if (active) qrCode.value = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`
  } catch {
    if (active) qrError.value = t('vpn_portal_qr_failed')
  }
})

async function copyConfig() {
  if (!clientConfig.value) return
  const value = clientConfig.value
  try {
    await copyText(value)
    if (clientConfig.value === value) copied.value = true
  } catch {
    error.value = t('vpn_portal_copy_failed')
  }
}

function downloadConfig() {
  if (!clientConfig.value || !selectedClient.value) return
  const url = URL.createObjectURL(new Blob([clientConfig.value], { type: 'text/plain' }))
  const link = document.createElement('a')
  link.href = url
  link.download = `${selectedClient.value.name}.conf`
  document.body.appendChild(link)
  link.click()
  link.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
</script>

<template>
  <Dialog :visible="true" modal :header="t('vpn_portal_devices')" class="w-[48rem] max-w-[95vw]"
    :baseZIndex="2000" @update:visible="emit('close')">
    <div class="flex flex-col gap-4">
      <div role="tablist" class="flex gap-6 border-b border-surface-200 dark:border-surface-700">
        <button type="button" role="tab" :aria-selected="activeTab === 'inbound'"
          data-testid="wg-tab-inbound"
          class="-mb-px cursor-pointer border-b-2 pb-2.5 text-sm font-medium transition-colors focus:outline-none"
          :class="activeTab === 'inbound'
            ? 'border-primary text-primary'
            : 'border-transparent text-surface-500 hover:text-surface-700 dark:hover:text-surface-200'"
          @click="activeTab = 'inbound'">
          {{ t('wg_client_tab_inbound') }}
        </button>
        <button type="button" role="tab" :aria-selected="activeTab === 'outbound'"
          data-testid="wg-tab-outbound"
          class="-mb-px cursor-pointer border-b-2 pb-2.5 text-sm font-medium transition-colors focus:outline-none"
          :class="activeTab === 'outbound'
            ? 'border-primary text-primary'
            : 'border-transparent text-surface-500 hover:text-surface-700 dark:hover:text-surface-200'"
          @click="activeTab = 'outbound'">
          {{ t('wg_client_tab_outbound') }}
          <span v-if="wgClients.length" class="ml-1 text-xs opacity-75">({{ wgClients.length }})</span>
        </button>
      </div>

      <p v-if="loading" class="py-6 text-center">{{ t('web.device_management.loading_network_status') }}</p>
      <p v-if="error || loadError" role="alert" class="text-red-500">{{ error || loadError }}</p>

      <template v-if="activeTab === 'inbound'">
        <p v-if="!loading && !available">{{ t('vpn_portal_not_configured') }}</p>
        <template v-if="available">
          <div class="flex items-center justify-between gap-3">
            <span class="text-sm text-surface-500">{{ t('vpn_portal_devices_help') }}</span>
            <Button v-if="!readonly" icon="pi pi-plus" :label="t('vpn_portal_add_client')"
              :disabled="busy || clients.length >= 64 || adding" @click="addDevice" />
          </div>
          <p v-if="clients.length === 0 && !adding" class="py-6 text-center text-surface-500">{{ t('vpn_portal_no_clients') }}</p>
          <div v-for="client in clients" :key="client.name" class="rounded border border-surface-200 dark:border-surface-700 p-3">
            <div class="flex flex-wrap items-center justify-between gap-3">
              <div>
                <span class="font-medium">{{ client.name }}</span>
                <span class="ml-2 text-sm text-surface-500">{{ client.virtual_ip }}</span>
                <Tag class="ml-2" :severity="stateSeverity(client.state)" :value="t(stateKey(client.state))" />
              </div>
              <div class="flex gap-2">
                <Button size="small" severity="secondary" :label="t('vpn_portal_connect_device')" :disabled="busy"
                  @click="selectedName = client.name; adding = false" />
                <Button v-if="!readonly" icon="pi pi-trash" severity="danger" text
                  :aria-label="t('vpn_portal_remove_client')" :disabled="busy" @click="deletingName = client.name" />
              </div>
            </div>
            <p v-if="client.error" class="mt-2 text-sm text-red-500">{{ client.error }}</p>
            <div v-if="deletingName === client.name" class="mt-3 flex flex-wrap items-center gap-2">
              <span class="text-sm">{{ t('vpn_portal_remove_confirm') }}</span>
              <Button size="small" severity="danger" :label="t('vpn_portal_remove_client')" :disabled="busy"
                @click="removeDevice(client.name)" />
              <Button size="small" text :label="t('web.common.cancel')" :disabled="busy" @click="deletingName = ''" />
            </div>
          </div>

          <form v-if="adding" class="flex flex-col gap-3 rounded border border-surface-200 dark:border-surface-700 p-4"
            @submit.prevent="saveDevice">
            <label for="vpn_portal_client_name">{{ t('vpn_portal_client_name') }}</label>
            <InputText id="vpn_portal_client_name" v-model="name" :placeholder="defaultName" :disabled="busy" />
            <small v-if="!validName" class="text-red-500">{{ t('vpn_portal_invalid_name') }}</small>
            <label for="vpn_portal_client_address">{{ t('vpn_portal_client_address') }}</label>
            <InputText id="vpn_portal_client_address" v-model="address" placeholder="10.126.126.10" :disabled="busy" />
            <small class="text-surface-500">{{ t('vpn_portal_address_help') }}</small>
            <small v-if="address && !validAddress" class="text-red-500">{{ t('vpn_portal_invalid_address') }}</small>
            <details :open="prefix === undefined">
              <summary class="cursor-pointer text-sm">{{ t('vpn_portal_advanced') }}</summary>
              <div class="mt-3 flex flex-col gap-2">
                <label for="vpn_portal_client_prefix">{{ t('vpn_portal_client_prefix') }}</label>
                <InputNumber input-id="vpn_portal_client_prefix" v-model="prefix" :min="0" :max="30" :disabled="busy" />
                <template v-if="groupOptions.length">
                  <label for="vpn_portal_client_groups">{{ t('vpn_portal_client_groups') }}</label>
                  <MultiSelect input-id="vpn_portal_client_groups" v-model="groups" :options="groupOptions"
                    :placeholder="t('vpn_portal_client_groups_placeholder')" appendTo="self" filter fluid :disabled="busy" />
                </template>
              </div>
            </details>
            <div class="flex gap-2">
              <Button type="submit" :label="t('vpn_portal_generate_config')" :disabled="!canAdd" :loading="busy" />
              <Button text :label="t('web.common.cancel')" :disabled="busy" @click="adding = false" />
            </div>
          </form>

          <div v-if="selectedClient" class="flex flex-col gap-3 border-t border-surface-200 dark:border-surface-700 pt-4">
            <div class="font-medium">{{ t('vpn_portal_client_config') }} · {{ selectedClient.name }}</div>
            <p v-if="endpoint" class="text-sm">{{ t('vpn_portal_server_endpoint') }}: {{ endpoint }}</p>
            <details :open="!automaticEndpoint">
              <summary class="cursor-pointer text-sm">{{ t('vpn_portal_custom_endpoint') }}</summary>
              <div class="mt-2 flex flex-col gap-2">
                <label for="vpn_portal_server_endpoint">{{ t('vpn_portal_server_endpoint') }}</label>
                <InputText id="vpn_portal_server_endpoint" v-model="endpointOverride"
                  :placeholder="automaticEndpoint || 'vpn.example.com:22022'" />
                <small>{{ t('vpn_portal_endpoint_help') }}</small>
              </div>
            </details>
            <p v-if="!endpoint" class="text-sm text-amber-600">{{ t('vpn_portal_endpoint_required') }}</p>
            <template v-if="clientConfig">
              <p class="text-sm">{{ t('vpn_portal_scan_help') }}</p>
              <img v-if="qrCode" :src="qrCode" :alt="t('vpn_portal_qr_alt')" width="280" height="280"
                class="max-w-full self-center" />
              <p v-if="qrError" class="text-sm text-amber-600">{{ qrError }}</p>
              <div class="flex flex-wrap gap-2 justify-center">
                <Button icon="pi pi-download" :label="t('vpn_portal_download_config')" @click="downloadConfig" />
                <Button icon="pi pi-copy" severity="secondary"
                  :label="copied ? t('config_copied') : t('vpn_portal_copy_client_config')" @click="copyConfig" />
              </div>
              <details>
                <summary class="cursor-pointer text-sm">{{ t('vpn_portal_show_config') }}</summary>
                <pre class="mt-2 overflow-x-auto whitespace-pre-wrap break-all rounded bg-surface-100 p-3 text-xs dark:bg-surface-800">{{ clientConfig }}</pre>
              </details>
            </template>
          </div>
        </template>
      </template>

      <template v-else>
        <div v-if="!loading" class="flex flex-col gap-3" data-testid="wg-client-panel">
          <div class="flex items-center justify-between gap-4">
            <span class="text-sm text-surface-500">{{ t('wg_client_return_route_tip') }}</span>
            <Button v-if="canEditWgClient && !wgEditing" icon="pi pi-plus" size="small" class="shrink-0"
              :label="t('wg_client_configure')" :disabled="busy || wgClients.length >= MAX_WG_CLIENTS"
              @click="startAddWgClient" />
          </div>

          <p v-if="wgClients.length === 0 && !wgEditing" class="py-6 text-center text-sm text-surface-500">
            {{ t('wg_client_not_configured') }}
          </p>

          <div v-for="wg in wgClients" :key="wg.name || 'default'"
            class="flex flex-col gap-3 rounded-lg border border-surface-200 p-4 dark:border-surface-700"
            data-testid="wg-client-status-card" :data-wg-name="wg.name || 'default'">
            <div class="flex items-center justify-between gap-3">
              <div class="flex min-w-0 flex-wrap items-center gap-2">
                <span class="font-semibold">{{ wg.name || 'default' }}</span>
                <Tag :severity="wireGuardClientStateSeverity(wg.state)" :value="t(wireGuardClientStateKey(wg.state))" />
                <span class="truncate font-mono text-xs text-surface-500">{{ wgEndpointDisplay(wg) }}</span>
              </div>
              <div v-if="canEditWgClient" class="flex shrink-0 items-center gap-1">
                <Button size="small" severity="secondary" outlined :label="t('wg_client_edit')" :disabled="busy"
                  @click="startEditWgClient(wg.name || 'default')" />
                <Button v-if="typeof api.remove_wireguard_client === 'function'" icon="pi pi-trash" size="small"
                  severity="danger" text :aria-label="t('wg_client_remove')" :disabled="busy"
                  @click="wgDeletingName = wg.name || 'default'" />
              </div>
            </div>

            <div class="grid grid-cols-1 gap-x-6 gap-y-2 text-sm sm:grid-cols-2">
              <div class="flex items-baseline gap-2">
                <span class="shrink-0 text-surface-500">{{ t('wg_client_tunnel_ip') }}</span>
                <span class="font-mono">{{ wg.local_address || '-' }}</span>
              </div>
              <div class="flex items-baseline gap-2">
                <span class="shrink-0 text-surface-500">{{ t('wg_client_last_handshake') }}</span>
                <span>{{ wgHandshakeDisplay(wg) }}</span>
              </div>
              <div class="flex items-baseline gap-2">
                <span class="shrink-0 text-surface-500">{{ t('wg_client_traffic') }}</span>
                <span class="whitespace-nowrap font-mono">↑ {{ formatBytes(wg.tx_bytes) }} / ↓ {{ formatBytes(wg.rx_bytes) }}</span>
              </div>
              <div class="flex items-baseline gap-2">
                <span class="shrink-0 text-surface-500">{{ t('wg_client_advertised_cidrs') }}</span>
                <span class="break-all font-mono">{{ wgAdvertisedCidrs(wg).join(', ') || '-' }}</span>
              </div>
            </div>

            <details class="border-t border-surface-200/70 pt-2 text-xs text-surface-500 dark:border-surface-700/70">
              <summary class="cursor-pointer select-none">{{ t('wg_client_details') }}</summary>
              <div class="mt-2 grid grid-cols-1 gap-x-6 gap-y-1.5 sm:grid-cols-2">
                <div v-if="wg.local_tun_cidrs.length" class="flex gap-2">
                  <span class="shrink-0">{{ t('wg_client_local_tun_cidrs') }}:</span>
                  <span class="break-all font-mono text-surface-700 dark:text-surface-200">{{ wg.local_tun_cidrs.join(', ') }}</span>
                </div>
                <div class="flex gap-2">
                  <span class="shrink-0">{{ t('wg_client_packets') }}:</span>
                  <span class="font-mono text-surface-700 dark:text-surface-200">{{ counterNumber(wg.tx_packets) }} / {{ counterNumber(wg.rx_packets) }}</span>
                </div>
                <div class="flex gap-2">
                  <span class="shrink-0">{{ t('wg_client_mtu') }}:</span>
                  <span class="font-mono text-surface-700 dark:text-surface-200">{{ wg.mtu }}</span>
                </div>
                <div class="flex gap-2">
                  <span class="shrink-0">{{ t('wg_client_persistent_keepalive') }}:</span>
                  <span class="font-mono text-surface-700 dark:text-surface-200">{{ wg.persistent_keepalive ? `${wg.persistent_keepalive}s` : t('wg_client_keepalive_off') }}</span>
                </div>
                <div v-if="wg.public_key" class="flex gap-2 sm:col-span-2">
                  <span class="shrink-0">{{ t('wg_client_public_key') }}:</span>
                  <span class="break-all font-mono text-surface-700 dark:text-surface-200">{{ wg.public_key }}</span>
                </div>
              </div>
            </details>

            <p v-if="wg.last_error" class="text-sm text-red-500">{{ wg.last_error }}</p>

            <div v-if="wgDeletingName === (wg.name || 'default')" class="flex flex-wrap items-center gap-2 border-t border-surface-200 pt-3 dark:border-surface-700">
              <span class="text-sm">{{ t('wg_client_remove_confirm') }}</span>
              <Button size="small" severity="danger" :label="t('wg_client_remove')" :disabled="busy"
                @click="removeWgClient(wg.name || 'default')" />
              <Button size="small" text :label="t('web.common.cancel')" :disabled="busy" @click="wgDeletingName = ''" />
            </div>
          </div>

          <form v-if="wgEditing" class="flex flex-col gap-3 rounded-lg border border-surface-200 p-4 dark:border-surface-700"
            @submit.prevent="saveWgClient">
            <div class="flex items-center justify-between gap-2">
              <span class="font-medium">{{ t('wg_client_status_title') }}</span>
              <Button type="button" size="small" severity="secondary" outlined icon="pi pi-file-import"
                :label="t('wg_client_import_conf')" :disabled="busy"
                @click="wgImportOpen = !wgImportOpen" />
            </div>

            <div v-if="wgImportOpen" class="flex flex-col gap-2 rounded bg-surface-50 p-3 dark:bg-surface-900">
              <Textarea id="wg_client_conf_textarea" v-model="wgImportText" rows="5" autoResize
                :placeholder="t('wg_client_import_placeholder')" :disabled="busy" />
              <p v-if="wgImportError" class="text-sm text-red-500">{{ wgImportError }}</p>
              <div class="flex gap-2">
                <Button type="button" size="small" :label="t('wg_client_import_apply')" :disabled="busy || !wgImportText.trim()"
                  @click="applyWgConfImport" />
                <Button type="button" size="small" text :label="t('web.common.cancel')" @click="wgImportOpen = false" />
              </div>
            </div>

            <div v-if="wgImportWarnings.length" class="rounded bg-amber-50 p-2.5 text-xs text-amber-800 dark:bg-amber-950 dark:text-amber-200">
              <div v-for="(warning, idx) in wgImportWarnings" :key="idx">{{ warning }}</div>
            </div>

            <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div class="flex flex-col gap-1.5">
                <label for="wg_client_name" class="text-sm">{{ t('wg_client_name') }}</label>
                <InputText id="wg_client_name" v-model="wgForm.name"
                  :placeholder="wgDefaultName || t('wg_client_name_placeholder')"
                  :disabled="busy || Boolean(wgEditingExistingName)" />
                <small v-if="!validWgName" class="text-red-500">{{ t('wg_client_invalid_name') }}</small>
              </div>
              <div class="flex flex-col gap-1.5">
                <label for="wg_client_endpoint" class="text-sm">{{ t('wg_client_endpoint') }}</label>
                <InputText id="wg_client_endpoint" v-model="wgForm.endpoint"
                  :placeholder="t('wg_client_endpoint_placeholder')" :disabled="busy" />
              </div>
              <div class="flex flex-col gap-1.5">
                <label for="wg_client_address" class="text-sm">{{ t('wg_client_address') }}</label>
                <InputText id="wg_client_address" v-model="wgForm.address"
                  :placeholder="t('wg_client_address_placeholder')" :disabled="busy" />
              </div>
              <div class="flex flex-col gap-1.5">
                <label for="wg_client_allowed_ips" class="text-sm">{{ t('wg_client_allowed_ips') }}</label>
                <InputText id="wg_client_allowed_ips" v-model="wgAllowedIpsText"
                  :placeholder="t('wg_client_allowed_ips_placeholder')" :disabled="busy" />
              </div>
            </div>

            <div class="flex flex-col gap-1.5">
              <label for="wg_client_private_key" class="text-sm">{{ t('wg_client_private_key') }}</label>
              <InputText id="wg_client_private_key" v-model="wgForm.private_key"
                :placeholder="t('wg_client_private_key_placeholder')" :disabled="busy" />
            </div>

            <div class="flex flex-col gap-1.5">
              <label for="wg_client_peer_public_key" class="text-sm">{{ t('wg_client_peer_public_key') }}</label>
              <InputText id="wg_client_peer_public_key" v-model="wgForm.peer_public_key"
                :placeholder="t('wg_client_peer_public_key_placeholder')" :disabled="busy" />
            </div>

            <details>
              <summary class="cursor-pointer select-none text-sm text-surface-500">{{ t('vpn_portal_advanced') }}</summary>
              <div class="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div class="flex flex-col gap-1.5 sm:col-span-2">
                  <label for="wg_client_preshared_key" class="text-sm">{{ t('wg_client_preshared_key') }}</label>
                  <InputText id="wg_client_preshared_key" v-model="wgForm.preshared_key"
                    :placeholder="t('wg_client_preshared_key_placeholder')" :disabled="busy" />
                </div>
                <div class="flex flex-col gap-1.5">
                  <label for="wg_client_persistent_keepalive" class="text-sm">{{ t('wg_client_persistent_keepalive') }}</label>
                  <InputNumber input-id="wg_client_persistent_keepalive" v-model="wgForm.persistent_keepalive"
                    :min="0" :max="65535" :placeholder="t('wg_client_persistent_keepalive_placeholder')" :disabled="busy" />
                </div>
                <div class="flex flex-col gap-1.5">
                  <label for="wg_client_mtu" class="text-sm">{{ t('wg_client_mtu') }}</label>
                  <InputNumber input-id="wg_client_mtu" v-model="wgForm.mtu"
                    :min="576" :max="65535" :placeholder="t('wg_client_mtu_placeholder')" :disabled="busy" />
                </div>
              </div>
            </details>

            <div class="flex gap-2 pt-1">
              <Button type="submit" size="small" :label="t('wg_client_save')" :disabled="!canSaveWgClient" :loading="busy" />
              <Button type="button" size="small" text :label="t('web.common.cancel')" :disabled="busy" @click="wgEditing = false" />
            </div>
          </form>
        </div>
      </template>
    </div>
  </Dialog>
</template>
