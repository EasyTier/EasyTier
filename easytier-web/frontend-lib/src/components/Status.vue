<script setup lang="ts">
import { useTimeAgo } from '@vueuse/core'
import { NetworkInstance } from '../types/network'
import type { NetworkConfig, TunnelInfo, NodeInfo, PeerRoutePair } from '../types/network'
import type { RemoteClient } from '../modules/api'
import { useI18n } from 'vue-i18n';
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { ipv4InetToString, ipv4ToString, ipv6ToString } from '../modules/utils';
import { defaultConnFirst, latencyMs, lossRate, numericValue, peerConns, trafficCounters, trafficRate, udpNatTypeName, type TrafficCounters } from '../modules/statusDisplay';
import { Badge, DataTable, Column, Tag, Chip, Button, Dialog, Timeline, Divider, Card, } from 'primevue';
import NetworkChart from './NetworkChart.vue';
import VpnPortalDialog from './VpnPortalDialog.vue';

const props = defineProps<{
  curNetworkInst: NetworkInstance | null,
  api: RemoteClient,
  readonly?: boolean,
  copyText?: (text: string) => Promise<void>,
}>()

const { t } = useI18n()
const hasFineHover = window.matchMedia?.('(hover: hover) and (pointer: fine)').matches ?? true

const copiedPeerId = ref<string | null>(null)
const statusRoot = ref<HTMLElement | null>(null)
const touchTooltip = ref<{ text: string, left: number, top?: number, bottom?: number } | null>(null)
const touchTooltipElement = ref<HTMLElement | null>(null)
const longPressMs = 500
const longPressMoveTolerance = 12
let lastTouchAt = -Infinity
let touchStart: { x: number, y: number } | null = null
let longPressTimer: ReturnType<typeof setTimeout> | undefined

function cancelLongPress() {
  clearTimeout(longPressTimer)
  longPressTimer = undefined
  touchStart = null
}

function hostnameTooltip(info: PeerRoutePair) {
  return {
    content: formatHostnameWithTunnel(info),
    triggers: hasFineHover ? ['hover', 'focus'] : [],
    hideTriggers: hasFineHover ? ['hover', 'focus'] : [],
  }
}

function onHostnameTouchStart(event: TouchEvent, info: PeerRoutePair) {
  cancelLongPress()
  lastTouchAt = Date.now()
  if (event.touches.length !== 1) {
    return
  }
  touchStart = { x: event.touches[0].clientX, y: event.touches[0].clientY }
  const target = event.currentTarget as HTMLElement
  longPressTimer = setTimeout(() => {
    const rect = target.getBoundingClientRect()
    const width = Math.min(window.innerWidth - 16, 512)
    touchTooltip.value = {
      text: formatHostnameWithTunnel(info),
      left: Math.max(8, Math.min(rect.left, window.innerWidth - width - 8)),
      ...(rect.bottom < window.innerHeight / 2
        ? { top: rect.bottom + 8 }
        : { bottom: window.innerHeight - rect.top + 8 }),
    }
    longPressTimer = undefined
  }, longPressMs)
}

function onHostnameTouchMove(event: TouchEvent) {
  const start = touchStart
  if (!start || event.touches.length !== 1 ||
    Math.abs(event.touches[0].clientX - start.x) > longPressMoveTolerance ||
    Math.abs(event.touches[0].clientY - start.y) > longPressMoveTolerance) cancelLongPress()
}

function onHostnameTouchEnd() {
  lastTouchAt = Date.now()
  cancelLongPress()
}

function onHostnameContextMenu(event: MouseEvent) {
  if (Date.now() - lastTouchAt < 1000) event.preventDefault()
}

function onHostnameDoubleClick(info: PeerRoutePair) {
  if (Date.now() - lastTouchAt <= 500) return
  void copyNodeAddr(info)
}

function onDocumentPointerDown(event: PointerEvent) {
  const target = event.target
  if (target instanceof Element && (
    statusRoot.value?.contains(target.closest('[data-status-hostname]')) ||
    touchTooltipElement.value?.contains(target)
  )) return
  touchTooltip.value = null
  cancelLongPress()
}

const routes = computed(() => props.curNetworkInst?.detail?.peer_route_pairs ?? [])
const overlays = computed(() => new Map(routes.value
  .filter(pair => pair.route?.feature_flag?.overlay_owner_peer_id != null)
  .map(pair => [pair.route.peer_id, pair.route.feature_flag!.overlay_owner_peer_id!])))

const peerRouteInfos = computed(() => {
  if (props.curNetworkInst) {
    const my_node_info = props.curNetworkInst.detail?.my_node_info
    return [{
      route: {
        peer_id: my_node_info?.peer_id,
        ipv4_addr: my_node_info?.virtual_ipv4,
        hostname: my_node_info?.hostname,
        version: my_node_info?.version,
        stun_info: my_node_info?.stun_info
      },
    }, ...routes.value.filter(pair => !overlays.value.has(pair.route?.peer_id))]
  }

  return []
})

function routeCost(info: any) {
  if (info.route) {
    const cost = info.route.cost
    if (overlays.value.has(info.route.next_hop_peer_id))
      return `${t('status.overlay')} (${cost})`
    return cost ? cost === 1 ? 'p2p' : `relay(${cost})` : t('status.local')
  }

  return '?'
}

function resolveObjPath(path: string, obj: any = globalThis, separator = '.') {
  const properties = path.split(separator)
  return properties.reduce((prev, curr) => prev?.[curr], obj)
}

function statsCommon(info: any, field: string): number | undefined {
  if (!info.peer)
    return undefined

  let sum = 0
  let hasValue = false
  for (const conn of peerConns(info)) {
    const value = numericValue(resolveObjPath(field, conn))
    if (value === undefined)
      continue

    sum += value
    hasValue = true
  }
  return hasValue ? sum : undefined
}

function humanFileSize(bytes: number, si = false, dp = 1) {
  const thresh = si ? 1000 : 1024

  if (Math.abs(bytes) < thresh)
    return `${bytes} B`

  const units = si
    ? ['kB', 'MB', 'GB', 'TB', 'PB', 'EB', 'ZB', 'YB']
    : ['KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB', 'ZiB', 'YiB']
  let u = -1
  const r = 10 ** dp

  do {
    bytes /= thresh
    ++u
  } while (Math.round(Math.abs(bytes) * r) / r >= thresh && u < units.length - 1)

  return `${bytes.toFixed(dp)} ${units[u]}`
}

function txBytes(info: PeerRoutePair) {
  const tx = statsCommon(info, 'stats.tx_bytes')
  return tx ? humanFileSize(tx) : ''
}

function rxBytes(info: PeerRoutePair) {
  const rx = statsCommon(info, 'stats.rx_bytes')
  return rx ? humanFileSize(rx) : ''
}

function version(info: PeerRoutePair) {
  return info.route.version === '' ? 'unknown' : info.route.version
}

function ipFormat(info: PeerRoutePair) {
  const ip = info.route.ipv4_addr
  if (typeof ip === 'string')
    return ip
  return ip ? ipv4InetToString(ip) : ''
}

function oneTunnelProto(tunnel?: TunnelInfo): string {
  if (!tunnel)
    return ''

  const local_addr = tunnel.local_addr
  let isIPv6 = false;
  if (local_addr?.url) {
    try {
      const urlObj = new URL(local_addr.url, 'http://dummy');
      // IPv6 addresses in URLs are enclosed in brackets and contain ':'
      isIPv6 = /^\[.*:.*\]$/.test(urlObj.hostname);
    } catch (e) {
      // fallback to original check if URL parsing fails
      isIPv6 = local_addr.url.indexOf('[') >= 0;
    }
  }
  if (isIPv6)
    return `${tunnel.tunnel_type}6`
  else
    return tunnel.tunnel_type
}

function tunnelProto(info: PeerRoutePair) {
  return [...new Set(peerConns(info).map(c => oneTunnelProto(c.tunnel)))].join(',')
}

/**
 * Returns the tunnel detail string for the default connection:
 * "tunnel_type/local_addr/remote_addr".
 * Falls back to "tunnel_type/" when addresses are missing.
 */
function formatTunnelDetail(info: PeerRoutePair): string {
  const conns = defaultConnFirst(info)
  for (const conn of conns) {
    const tunnel = conn.tunnel
    if (!tunnel) continue
    const remoteAddr = tunnel.remote_addr?.url
    // Prefer resolved_remote_addr, fall back to remote_addr
    const resolvedRemoteAddr = tunnel.resolved_remote_addr?.url
    if (remoteAddr && resolvedRemoteAddr && resolvedRemoteAddr !== remoteAddr)
      return `${remoteAddr}/${resolvedRemoteAddr}`
    return resolvedRemoteAddr || remoteAddr || ''
  }
  return ''
}

/**
 * Formats the hostname column content and tooltip text:
 * "Route.hostname(TunnelInfo.tunnel_type/local/remote)"
 */
function formatHostnameWithTunnel(info: PeerRoutePair): string {
  const base = info.route?.hostname ?? ''
  const tunnel = formatTunnelDetail(info)
  return tunnel ? `${base}(${tunnel})` : base
}

/**
 * Copies the formatted hostname+tunnel string to clipboard on double-click.
 */
async function copyNodeAddr(info: PeerRoutePair): Promise<void> {
  const text = formatHostnameWithTunnel(info)
  if (!text) return
  try {
    if (props.copyText) {
      await props.copyText(text)
    } else if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text)
    } else {
      const ta = document.createElement('textarea')
      ta.value = text
      ta.style.position = 'fixed'
      ta.style.opacity = '0'
      document.body.appendChild(ta)
      ta.select()
      document.execCommand('copy')
      document.body.removeChild(ta)
    }
    copiedPeerId.value = info.route.peer_id?.toString() ?? ''
    setTimeout(() => { copiedPeerId.value = null }, 1500)
  } catch (error) {
    console.error('Failed to copy hostname information', error)
  }
}

const myNodeInfo = computed(() => {
  if (!props.curNetworkInst)
    return {} as NodeInfo

  return props.curNetworkInst.detail?.my_node_info
})

interface Chip {
  label: string
  icon: string
}

const myNodeInfoChips = computed(() => {
  if (!props.curNetworkInst)
    return []

  const chips: Array<Chip> = []
  const my_node_info = props.curNetworkInst.detail?.my_node_info
  if (!my_node_info)
    return chips

  // peer id
  chips.push({
    label: `Peer ID: ${my_node_info.peer_id}`,
    icon: '',
  } as Chip)

  // TUN Device Name
  const dev_name = props.curNetworkInst.detail?.dev_name
  if (dev_name) {
    chips.push({
      label: `TUN Device Name: ${dev_name}`,
      icon: '',
    } as Chip)
  }

  // virtual ipv4
  chips.push({
    label: `Virtual IPv4: ${ipv4InetToString(my_node_info.virtual_ipv4)}`,
    icon: '',
  } as Chip)

  // local ipv4s
  const local_ipv4s = my_node_info.ips?.interface_ipv4s
  for (const [idx, ip] of local_ipv4s?.entries() ?? []) {
    chips.push({
      label: `Local IPv4 ${idx}: ${ipv4ToString(ip)}`,
      icon: '',
    } as Chip)
  }

  // local ipv6s
  const local_ipv6s = my_node_info.ips?.interface_ipv6s
  for (const [idx, ip] of local_ipv6s?.entries() ?? []) {
    chips.push({
      label: `Local IPv6 ${idx}: ${ipv6ToString(ip)}`,
      icon: '',
    } as Chip)
  }

  // public ip
  const public_ip = my_node_info.ips?.public_ipv4
  if (public_ip) {
    chips.push({
      label: `Public IP: ${ipv4ToString(public_ip)}`,
      icon: '',
    } as Chip)
  }

  const public_ipv6 = my_node_info.ips?.public_ipv6
  if (public_ipv6) {
    chips.push({
      label: `Public IPv6: ${ipv6ToString(public_ipv6)}`,
      icon: '',
    } as Chip)
  }

  // listeners:
  const listeners = my_node_info.listeners
  for (const [idx, listener] of listeners?.entries() ?? []) {
    chips.push({
      label: `Listener ${idx}: ${listener.url}`,
      icon: '',
    } as Chip)
  }

  const udpNatType = udpNatTypeName(my_node_info.stun_info)
  if (udpNatType) {
    chips.push({
      label: `UDP NAT Type: ${udpNatType}`,
      icon: '',
    } as Chip)
  }

  return chips
})

function natType(info: PeerRoutePair): string {
  return udpNatTypeName(info.route?.stun_info)
}

function isPublicServerRoute(info: PeerRoutePair): boolean {
  return info.route?.feature_flag?.is_public_server ?? false
}

function shouldAvoidRelayData(info: PeerRoutePair): boolean {
  return info.route?.feature_flag?.avoid_relay_data ?? false
}

const peerCount = computed(() => {
  if (!peerRouteInfos.value)
    return 0

  return peerRouteInfos.value.length
})

// calculate tx/rx rate every 2 seconds
let rateIntervalId = 0
const rateInterval = 2000
let prevCounters: TrafficCounters | undefined
let prevSampleAt = 0
const txRate = ref('0')
const rxRate = ref('0')

// 控制节点详细信息chips的显示/隐藏
const showNodeDetails = ref(false)

function sampleRate() {
  const counters = trafficCounters(props.curNetworkInst?.detail?.peer_route_pairs ?? [])
  const now = Date.now()
  // the first sample only sets the baseline; timers can fire late, so use the real elapsed time
  const rate = prevCounters ? trafficRate(prevCounters, counters, (now - prevSampleAt) / 1000) : { tx: 0, rx: 0 }
  txRate.value = humanFileSize(rate.tx)
  rxRate.value = humanFileSize(rate.rx)
  prevCounters = counters
  prevSampleAt = now
}

onMounted(() => {
  document.addEventListener('pointerdown', onDocumentPointerDown)
  rateIntervalId = window.setInterval(() => {
    const curTxSum = txGlobalSum()
    txRate.value = humanFileSize((curTxSum - prevTxSum) / (rateInterval / 1000))
    prevTxSum = curTxSum

    const curRxSum = rxGlobalSum()
    rxRate.value = humanFileSize((curRxSum - prevRxSum) / (rateInterval / 1000))
    prevRxSum = curRxSum
  }, rateInterval)
  sampleRate()
  rateIntervalId = window.setInterval(sampleRate, rateInterval)
})

onUnmounted(() => {
  document.removeEventListener('pointerdown', onDocumentPointerDown)
  clearInterval(rateIntervalId)
  cancelLongPress()
  touchTooltip.value = null
  lastTouchAt = -Infinity
})

const dialogVisible = ref(false)
const dialogContent = ref<any>('')
const dialogHeader = ref('event_log')
const vpnPortalVisible = ref(false)
const networkConfig = ref<NetworkConfig>()
const vpnPortalEnabled = computed(() => props.curNetworkInst?.running
  && networkConfig.value?.vpn_portal_config !== undefined
  && networkConfig.value.vpn_portal_config.enabled !== false)

watch(() => props.curNetworkInst?.instance_id, async (instanceId, _, onCleanup) => {
  let active = true
  touchTooltip.value = null
  cancelLongPress()
  lastTouchAt = -Infinity
  prevCounters = undefined
  vpnPortalVisible.value = false
  networkConfig.value = undefined
  if (!instanceId) return
  let refreshTimer: ReturnType<typeof setTimeout> | undefined
  onCleanup(() => {
    active = false
    clearTimeout(refreshTimer)
  })
  const refresh = async () => {
    try {
      const config = await props.api.get_network_config(instanceId)
      if (active) networkConfig.value = config
    } catch (error) {
      console.error('Failed to load WireGuard settings', error)
    } finally {
      if (active) refreshTimer = setTimeout(refresh, 10_000)
    }
  }
  await refresh()
}, { immediate: true })

function showEventLogs() {
  const detail = props.curNetworkInst?.detail
  if (!detail)
    return

  dialogContent.value = detail.events?.map((event: string) => JSON.parse(event)) ?? []
  dialogHeader.value = 'event_log'
  dialogVisible.value = true
}
</script>

<template>
  <div ref="statusRoot" class="frontend-lib">
    <Teleport to="body">
      <div v-if="touchTooltip" ref="touchTooltipElement" class="status-touch-tooltip" role="tooltip"
        :style="{ left: `${touchTooltip.left}px`, top: touchTooltip.top === undefined ? undefined : `${touchTooltip.top}px`, bottom: touchTooltip.bottom === undefined ? undefined : `${touchTooltip.bottom}px` }">
        {{ touchTooltip.text }}
      </div>
    </Teleport>
    <Dialog v-model:visible="dialogVisible" modal :header="t(dialogHeader)" class="w-full h-auto max-h-full"
      :baseZIndex="2000">
      <Timeline :value="dialogContent">
        <template #opposite="slotProps">
          <small class="text-surface-500 dark:text-surface-400">{{ useTimeAgo(Date.parse(slotProps.item.time))
          }}</small>
        </template>
        <template #content="slotProps">
          <HumanEvent :event="slotProps.item.event" />
        </template>
      </Timeline>
    </Dialog>

    <VpnPortalDialog v-if="vpnPortalVisible && curNetworkInst && vpnPortalEnabled" :key="curNetworkInst.instance_id"
      :instance="curNetworkInst" :api="api" :readonly="readonly" @close="vpnPortalVisible = false" />

    <Card v-if="curNetworkInst?.error_msg">
      <template #title>
        Run Network Error
      </template>
      <template #content>
        <div class="flex flex-col gap-y-5">
          <div class="text-red-500">
            {{ curNetworkInst.error_msg }}
          </div>
        </div>
      </template>
    </Card>

    <template v-else>
      <Card>
        <template #title>
          {{ t('my_node_info') }}
        </template>
        <template #content>
          <div class="flex w-full flex-col gap-y-5">
            <div class="gap-4">
              <!-- 网络流量图表 -->
              <div class="w-full">
                <NetworkChart :upload-rate="txRate" :download-rate="rxRate" />
              </div>
            </div>

            <!-- 展开/收起节点详细信息的divider按钮 -->
            <div class="w-full">
              <Button @click="showNodeDetails = !showNodeDetails"
                :icon="showNodeDetails ? 'pi pi-chevron-up' : 'pi pi-chevron-down'"
                :label="showNodeDetails ? t('hide_node_details') : t('show_node_details')" severity="secondary" outlined
                class="w-full justify-center" size="small" />
            </div>

            <!-- 节点详细信息chips，根据showNodeDetails状态显示/隐藏 -->
            <div v-show="showNodeDetails" class="flex flex-row items-center flex-wrap w-full max-h-40 overflow-scroll">
              <Chip v-for="(chip, i) in myNodeInfoChips" :key="i" :label="chip.label" :icon="chip.icon"
                class="mr-2 mt-2 text-sm" />
            </div>

            <div v-if="myNodeInfo" class="m-0 flex flex-row justify-center gap-x-5 text-sm">
              <Button v-if="vpnPortalEnabled" severity="info" :label="t('vpn_portal_devices')" @click="vpnPortalVisible = true" />
              <Button severity="info" :label="t('show_event_log')" @click="showEventLogs" />
            </div>
          </div>
        </template>
      </Card>

      <Divider />

      <Card>
        <template #title>
          <div class="flex items-center gap-3">
            <div class="flex items-center gap-2">
              <span>{{ t('peer_info') }}</span>
            </div>
            <div class="flex items-center gap-1">
              <Badge :value="peerCount" severity="info"
                class="text-lg font-semibold px-2 py-1 rounded-full bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-200" />
            </div>
          </div>
        </template>
        <template #content>
          <DataTable :value="peerRouteInfos" column-resize-mode="fit" table-class="w-full">
            <Column :field="ipFormat" :header="t('virtual_ipv4')" />
            <Column :header="t('hostname')">
              <template #body="slotProps">
                <div v-if="!slotProps.data.route.cost || !isPublicServerRoute(slotProps.data)"
                  v-tooltip="hostnameTooltip(slotProps.data)" data-status-hostname
                  @touchstart="onHostnameTouchStart($event, slotProps.data)"
                  @touchmove="onHostnameTouchMove($event)"
                  @touchend="onHostnameTouchEnd"
                  @touchcancel="onHostnameTouchEnd"
                  @contextmenu="onHostnameContextMenu($event)"
                  @dblclick.prevent="onHostnameDoubleClick(slotProps.data)"
                  :class="{ 'copy-feedback': copiedPeerId === slotProps.data.route.peer_id?.toString() }">
                  {{ formatHostnameWithTunnel(slotProps.data) }}
                </div>
                <div v-else v-tooltip="hostnameTooltip(slotProps.data)" data-status-hostname
                  class="space-x-1"
                  @touchstart="onHostnameTouchStart($event, slotProps.data)"
                  @touchmove="onHostnameTouchMove($event)"
                  @touchend="onHostnameTouchEnd"
                  @touchcancel="onHostnameTouchEnd"
                  @contextmenu="onHostnameContextMenu($event)"
                  @dblclick.prevent="onHostnameDoubleClick(slotProps.data)"
                  :class="{ 'copy-feedback': copiedPeerId === slotProps.data.route.peer_id?.toString() }">
                  <Tag v-if="isPublicServerRoute(slotProps.data)" severity="info" value="Info">
                    {{ t('status.server') }}
                  </Tag>
                  <Tag v-if="shouldAvoidRelayData(slotProps.data)" severity="warn" value="Warn">
                    {{ t('status.relay') }}
                  </Tag>
                </div>
              </template>
            </Column>
            <Column :field="routeCost" :header="t('route_cost')" />
            <Column :field="tunnelProto" :header="t('tunnel_proto')" />
            <Column :field="latencyMs" :header="t('latency')" />
            <Column :field="txBytes" :header="t('upload_bytes')" />
            <Column :field="rxBytes" :header="t('download_bytes')" />
            <Column :field="lossRate" :header="t('loss_rate')" />
            <Column :field="natType" :header="t('nat_type')" />
            <Column :header="t('status.version')">
              <template #body="slotProps">
                <span>{{ version(slotProps.data) }}</span>
              </template>
            </Column>
          </DataTable>
          <details v-if="overlays.size" class="mt-3 text-sm">
            <summary class="cursor-pointer">{{ t('status.overlay_peers') }} ({{ overlays.size }})</summary>
            <ul class="mt-2 space-y-1">
              <li v-for="[peerId, owner] in overlays" :key="peerId">
                Peer ID {{ peerId }} · {{ t('status.overlay_owner') }} {{ owner }}
              </li>
            </ul>
          </details>
        </template>
      </Card>
    </template>
  </div>
</template>

<style lang="postcss" scoped>
.p-timeline :deep(.p-timeline-event-opposite) {
  @apply flex-none;
}

:deep(.p-datatable .p-datatable-column-title) {
  white-space: nowrap;
}

.copy-feedback {
  outline: 1.5px solid var(--p-primary-color, #3b82f6);
  outline-offset: 2px;
  border-radius: 3px;
  transition: outline-offset 0.15s;
}

[data-status-hostname] {
  touch-action: manipulation;
}

@media (hover: none) and (pointer: coarse) {
  [data-status-hostname] {
    -webkit-user-select: none;
    user-select: none;
    -webkit-touch-callout: none;
  }
}
</style>

<style>
.status-touch-tooltip {
  position: fixed;
  z-index: 10000;
  box-sizing: border-box;
  max-width: min(calc(100vw - 16px), 32rem);
  max-height: 40vh;
  overflow: auto;
  overflow-wrap: anywhere;
  white-space: pre-wrap;
  padding: 7px 12px;
  border-radius: 6px;
  background: rgba(0, 0, 0, .85);
  color: white;
  pointer-events: auto;
  -webkit-user-select: text;
  user-select: text;
  -webkit-touch-callout: default;
}
</style>
