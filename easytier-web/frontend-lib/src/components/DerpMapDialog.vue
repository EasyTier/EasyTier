<script setup lang="ts">
import { Button, Dialog, Textarea } from 'primevue'
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { DerpMapApi } from '../modules/api'
import { isTauriRuntime } from '../modules/desktopFile'
import { copyText } from '../modules/utils'

const props = defineProps<{ api: DerpMapApi }>()
const peers = defineModel<string[]>({ required: true })
const { t } = useI18n()
const local = isTauriRuntime()
const invalidSource = local ? 'invalid_local_source' : 'invalid_source'
const publicMap = 'https://tailcat.dev/derpmap.json'
const visible = ref(false)
const source = ref('')
const copyingResult = ref('')
const loading = ref(false)
const error = ref('')
const result = ref<{ added: number, skipped: number }>()

const inputError = computed(() => {
  const value = source.value.trim()
  if (!value) return ''
  if (value.startsWith('{')) {
    try {
      JSON.parse(value)
      return ''
    } catch {
      return 'invalid_map'
    }
  }
  try {
    const url = new URL(value)
    const allowed = url.protocol === 'https:' || (local && url.protocol === 'http:')
    if (allowed
      && /^https?:\/\/[^/\s]/i.test(value)
      && !url.username && !url.password && !value.includes('#') && url.port !== '0') {
      return ''
    }
  } catch {
    // Only absolute HTTP(S) URLs and JSON objects are supported.
  }
  return invalidSource
})

function open() {
  source.value = ''
  error.value = ''
  copyingResult.value = ''
  result.value = undefined
  visible.value = true
}

async function copyAddress() {
  try {
    await copyText(publicMap)
    copyingResult.value = 'config_copied'
  } catch {
    copyingResult.value = 'config_copy_failed'
  }
}

function peerKey(peer: string) {
  const value = peer.trim().toLowerCase()
  const match = value.match(/^derp:\/\/([^/:]+)(?::(\d+))?\/?$/)
  return match ? `derp://${match[1]}:${Number(match[2] ?? 443)}` : value
}

// Ignore late responses after closing the dialog or switching networks.
let request = 0
function close() {
  request++
  visible.value = false
  loading.value = false
}
watch(peers, close)
onBeforeUnmount(close)

async function addPeers() {
  if (loading.value || !source.value.trim() || inputError.value) return
  const id = ++request
  loading.value = true
  error.value = ''
  result.value = undefined
  try {
    const urls = await props.api.import_derp_map(source.value.trim())
    if (request !== id) return
    if (!urls.length) {
      error.value = 'no_nodes'
      return
    }
    const known = new Set(peers.value.map(peerKey))
    let added = 0
    for (const url of urls) {
      const key = peerKey(url)
      if (known.has(key)) continue
      known.add(key)
      peers.value.push(url)
      added++
    }
    result.value = { added, skipped: urls.length - added }
  } catch (reason) {
    if (request !== id) return
    if (reason === 'invalid_source') {
      error.value = invalidSource
      return
    }
    const codes = ['non_public_address', 'timeout', 'too_large', 'invalid_map', 'no_nodes']
    error.value = typeof reason === 'string' && codes.includes(reason) ? reason : 'fetch_failed'
  } finally {
    if (request === id) loading.value = false
  }
}
</script>

<template>
  <Button type="button" severity="secondary" outlined icon="pi pi-plus" :label="t('derp_map.add')" @click="open" />
  <Dialog :visible="visible" modal :header="t('derp_map.add')" :style="{ width: '34rem', maxWidth: '95vw' }"
    @update:visible="close">
    <div class="flex flex-col gap-3">
      <label for="derp-map-source">{{ t(local ? 'derp_map.local_source' : 'derp_map.source') }}</label>
      <Textarea id="derp-map-source" v-model="source" rows="3" spellcheck="false" autocomplete="off"
        class="w-full font-mono text-sm" :disabled="loading" :invalid="!!inputError"
        @update:model-value="error = ''; result = undefined" />
      <div v-if="inputError || error" role="alert" class="text-red-500 text-sm">
        {{ t('derp_map.' + (inputError || error)) }}
      </div>
      <div v-if="result" role="status" class="text-primary">{{ t('derp_map.success', result) }}</div>
      <p class="text-sm">{{ t('derp_map.help') }}</p>
      <div class="flex flex-col gap-2 rounded-lg p-3 bg-surface-100 dark:bg-surface-800 text-sm">
        <strong>{{ t('derp_map.example') }}</strong>
        <div class="flex items-center flex-wrap gap-2">
          <code class="break-all select-all">{{ publicMap }}</code>
          <Button type="button" severity="secondary" size="small" icon="pi pi-copy"
            :label="t('derp_map.copy')" @click="copyAddress" />
          <span role="status">{{ copyingResult ? t(copyingResult) : '' }}</span>
        </div>
        <p>{{ t('derp_map.tailcat') }}</p>
      </div>
    </div>
    <template #footer>
      <Button type="button" severity="secondary" text :label="t('close')" @click="close" />
      <Button type="button" :label="t('derp_map.confirm')" :loading="loading"
        :disabled="loading || !source.trim() || !!inputError" @click="addPeers" />
    </template>
  </Dialog>
</template>
