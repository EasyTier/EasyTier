<script setup lang="ts">
import { Checkbox, InputText } from 'primevue'
import { useI18n } from 'vue-i18n'

defineProps<{
  id: string
  disabled?: boolean
  error?: string
}>()

const enabled = defineModel<boolean>('enabled')
const mapUrl = defineModel<string>('mapUrl')
const { t } = useI18n()
</script>

<template>
  <div class="flex flex-col gap-2">
    <div class="flex items-center gap-2">
      <Checkbox :input-id="id" v-model="enabled" binary :disabled="disabled && !enabled" />
      <label :for="id">{{ t('enable_derp') }}</label>
      <span class="pi pi-question-circle text-sm" v-tooltip.top="t('enable_derp_help')"></span>
    </div>
    <template v-if="enabled || mapUrl">
      <label :for="`${id}-map-url`">{{ t('derp_map_url') }}</label>
      <InputText :id="`${id}-map-url`" v-model="mapUrl" type="url" :placeholder="t('derp_map_url_help')" />
      <small v-if="error" role="alert" class="text-red-500">{{ t(error) }}</small>
    </template>
  </div>
</template>
