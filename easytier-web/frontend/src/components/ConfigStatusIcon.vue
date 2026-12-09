<script setup lang="ts">
import { computed, ref } from 'vue';
import { Button, Popover, useToast } from 'primevue';
import { useI18n } from 'vue-i18n';
import { Utils } from 'easytier-frontend-lib';
import ApiClient from '../modules/api';

const props = defineProps<{ api?: ApiClient, machineId: string, status?: Utils.ConfigStatus, running?: boolean | null }>();
const { t } = useI18n();
const toast = useToast();
const card = ref();
const retrying = ref(false);
const rolledBack = computed(() => t(props.running === false ? 'web.config_status.rolled_back_stopped' : 'web.config_status.rolled_back'));

const retry = async () => {
    retrying.value = true;
    try {
        await props.api?.retry_config(props.machineId);
        card.value?.hide();
    } catch (e: any) {
        toast.add({ severity: 'error', summary: t('web.console.retry'), detail: e?.response?.data?.message ?? String(e), life: 5000 });
    } finally {
        retrying.value = false;
    }
};
</script>

<template>
    <i v-if="status?.phase === 'PENDING'" class="pi pi-spin pi-spinner text-sm text-blue-500" role="img"
        :aria-label="t('web.config_status.pending')" v-tooltip.top="t('web.config_status.pending')"></i>
    <i v-else-if="status?.phase === 'APPLIED' && Date.now() / 1000 - Number(status.applied_at) < 600"
        class="pi pi-check-circle text-sm text-green-500" role="img" :aria-label="t('web.config_status.applied')"
        v-tooltip.top="t('web.config_status.applied')"></i>
    <template v-else-if="status?.phase === 'ROLLED_BACK'">
        <button type="button" class="pi pi-replay text-sm p-1 -m-1" :aria-label="rolledBack"
            :class="running === false ? 'text-red-500' : 'text-amber-500'" @click="card.toggle($event)"></button>
        <Popover ref="card" appendTo="body">
            <div class="flex flex-col gap-2" style="max-width: min(22rem, calc(100vw - 4rem)); overflow-wrap: anywhere">
                <strong>{{ rolledBack }}</strong>
                <span>{{ status.message || t(`web.config_status.${status.reason}`, status.reason ?? '') }}</span>
                <Button v-if="!status.revision?.startsWith('direct:')" size="small" class="self-start" autofocus
                    icon="pi pi-refresh" :label="t('web.console.retry')" :loading="retrying" @click="retry" />
            </div>
        </Popover>
    </template>
</template>
