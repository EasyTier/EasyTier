<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { Button, Dialog, Message, ProgressBar, RadioButton, Skeleton } from 'primevue';
import { Utils } from 'easytier-frontend-lib';
import { useI18n } from 'vue-i18n';
import ApiClient, { type LatestRelease, type UpdateMode, type UpdateProgress } from '../modules/api';
import { isNewerRelease, releaseOf } from '../modules/release';

const { t } = useI18n();

const props = defineProps<{
    api?: ApiClient;
    /// Follows the device list, so the version changes once the device is back.
    device?: Utils.DeviceInfo;
}>();
const visible = defineModel<boolean>('visible', { required: true });

const release = ref<LatestRelease>();
const releaseError = ref('');
const mode = ref<UpdateMode>('download');
const progress = ref<UpdateProgress | null>(null);
const starting = ref(false);
const startError = ref('');
let poll: Utils.PeriodicTask | undefined;

const errorText = (error: any) => error?.response?.data?.message ?? error?.message ?? String(error);

const currentVersion = computed(() => releaseOf(props.device?.easytier_version));
const support = computed(() => props.device?.remote_update);
const blocker = computed(() => {
    if (!support.value) return 'NOT_SUPPORTED';
    return support.value.blocker === 'NONE' ? undefined : support.value.blocker;
});
const running = computed(() => !!progress.value && !['succeeded', 'failed'].includes(progress.value.stage));
const upToDate = computed(() => !!release.value && !isNewerRelease(release.value.version, currentVersion.value));
const canStart = computed(() => !!props.device?.online && !blocker.value && !!release.value && !upToDate.value);
const options = computed(() => [
    { mode: 'download' as const, allowed: support.value?.allow_download ?? false },
    { mode: 'deliver' as const, allowed: support.value?.allow_delivery ?? false },
]);
// Only transfers can tell how far they are.
const percent = computed(() => {
    const { stage, received_bytes, total_bytes } = progress.value ?? {};
    if (stage !== 'downloading' && !(stage === 'preparing' && received_bytes)) return undefined;
    return total_bytes ? Math.floor((received_bytes ?? 0) * 100 / total_bytes) : undefined;
});

const loadRelease = async () => {
    release.value = undefined;
    releaseError.value = '';
    try {
        release.value = await props.api?.latest_release();
    } catch (error) {
        releaseError.value = errorText(error);
    }
};

const loadProgress = async (machineId: string) => {
    try {
        const latest = await props.api?.update_progress(machineId);
        // The answer may arrive after the dialog moved on to another device.
        if (machineId === props.device?.machine_id) progress.value = latest ?? null;
    } catch (error) {
        console.error(error);
    }
};

const stopPolling = () => {
    poll?.stop();
    poll = undefined;
};

const start = async () => {
    const machineId = props.device?.machine_id;
    if (!machineId || !release.value || !props.api) return;
    starting.value = true;
    startError.value = '';
    try {
        progress.value = await props.api.start_update(machineId, release.value.version, mode.value);
    } catch (error) {
        startError.value = errorText(error);
    } finally {
        starting.value = false;
    }
};

watch([visible, () => props.device?.machine_id], ([open, machineId]) => {
    stopPolling();
    if (!open || !machineId) return;
    progress.value = null;
    startError.value = '';
    mode.value = 'download';
    if (!blocker.value) loadRelease();
    // Keep asking: someone else may start an update of the same device.
    poll = new Utils.PeriodicTask(() => loadProgress(machineId), 1000);
    poll.start();
}, { immediate: true });

onUnmounted(stopPolling);
</script>

<template>
    <Dialog v-model:visible="visible" modal :header="t('web.update.title')" :style="{ width: '32rem' }">
        <div class="flex flex-col gap-4">
            <dl class="update-versions">
                <dt>{{ t('web.device.hostname') }}</dt>
                <dd>{{ device?.alias || device?.hostname }}</dd>
                <dt>{{ t('web.update.current_version') }}</dt>
                <dd class="mono-value">v{{ currentVersion || '?' }}</dd>
                <template v-if="!blocker">
                    <dt>{{ t('web.update.latest_version') }}</dt>
                    <dd v-if="release" class="mono-value">
                        v{{ release.version }}
                        <a :href="release.page_url" target="_blank" rel="noopener noreferrer">{{ t('web.update.release_notes') }}</a>
                    </dd>
                    <dd v-else-if="releaseError">
                        <Button :label="t('web.console.retry')" icon="pi pi-refresh" size="small" text @click="loadRelease" />
                    </dd>
                    <dd v-else><Skeleton width="6rem" height="1.25rem" /></dd>
                </template>
            </dl>

            <Message v-if="blocker" severity="info" :closable="false">{{ t(`web.update.blocker.${blocker}`) }}</Message>
            <Message v-else-if="releaseError" severity="error" :closable="false">
                {{ t('web.update.release_failed', { error: releaseError }) }}
            </Message>

            <template v-if="running && progress">
                <div class="flex flex-col gap-2" role="status">
                    <span>{{ t(`web.update.stage.${progress.mode}.${progress.stage}`, { version: progress.version }) }}</span>
                    <ProgressBar v-if="percent !== undefined" :value="percent" />
                    <ProgressBar v-else mode="indeterminate" class="update-waiting" />
                </div>
                <p class="text-sm muted">{{ t('web.update.background_hint') }}</p>
            </template>
            <template v-else>
                <Message v-if="progress?.stage === 'succeeded'" severity="success" :closable="false">
                    {{ t('web.update.succeeded', { version: progress.version }) }}
                </Message>
                <Message v-else-if="progress?.stage === 'failed'" severity="error" :closable="false">
                    {{ t('web.update.failed', { version: progress.version, error: progress.error }) }}
                </Message>
                <Message v-if="startError" severity="error" :closable="false">{{ startError }}</Message>

                <p v-if="!blocker && upToDate && progress?.stage !== 'succeeded'">{{ t('web.update.up_to_date') }}</p>
                <fieldset v-else-if="!blocker && release && !upToDate" class="flex flex-col gap-3">
                    <legend class="mb-2">{{ t('web.update.mode.title') }}</legend>
                    <div v-for="option in options" :key="option.mode" class="flex items-start gap-3"
                        :class="{ muted: !option.allowed }">
                        <RadioButton v-model="mode" :inputId="`update-mode-${option.mode}`" name="update-mode"
                            :value="option.mode" :disabled="!option.allowed" />
                        <label :for="`update-mode-${option.mode}`" class="flex flex-col gap-1">
                            <span>{{ t(`web.update.mode.${option.mode}`) }}</span>
                            <span class="text-sm muted">
                                {{ t(option.allowed ? `web.update.mode.${option.mode}_hint` : 'web.update.mode.deliver_disabled') }}
                            </span>
                        </label>
                    </div>
                    <p class="text-sm muted">{{ t('web.update.restart_hint') }}</p>
                </fieldset>
            </template>
        </div>
        <template #footer>
            <Button :label="t(running ? 'web.update.close' : 'web.common.cancel')" severity="secondary" @click="visible = false" />
            <Button v-if="!running && canStart" :label="t('web.update.start')" icon="pi pi-arrow-circle-up"
                :loading="starting" @click="start" />
        </template>
    </Dialog>
</template>

<style scoped>
.update-versions {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: 8px 20px;
    align-items: center;
}

.update-versions dd {
    min-width: 0;
    overflow-wrap: anywhere;
}

.update-versions a {
    margin-left: 8px;
    text-decoration: underline;
}

.update-waiting {
    height: 6px;
}
</style>
