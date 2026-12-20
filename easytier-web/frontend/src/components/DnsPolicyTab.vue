<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue';
import { Button, InputNumber, InputSwitch, InputText, Message, Select, Textarea, useToast } from 'primevue';
import { useI18n } from 'vue-i18n';
import { NetworkTypes } from 'easytier-frontend-lib';
import type ApiClient from '../modules/api';
import { dnsPayload, HostsImportError, importHosts, type NetworkDnsSettings } from '../modules/network-dns';

const props = defineProps<{ api: ApiClient; networkId: string }>();
const { t } = useI18n();
const toast = useToast();
const blank = (): NetworkDnsSettings => ({ enabled: false, dns: { domain: 'et.net.', zone: [] } });
const policy = ref<NetworkDnsSettings>(blank());
const saved = ref(JSON.stringify(policy.value));
const managed = ref(false);
const loading = ref(true);
const saving = ref(false);
const error = ref('');
const saveError = ref('');
const importError = ref('');
const hosts = ref('');
let generation = 0;
const dirty = computed(() => JSON.stringify(policy.value) !== saved.value);
const types = Object.entries(NetworkTypes.DnsRecordType)
    .filter(([name, value]) => typeof value === 'number' && name !== 'DNS_RECORD_TYPE_UNSPECIFIED')
    .map(([name]) => name);

async function load() {
    const request = ++generation;
    const id = props.networkId;
    loading.value = true;
    saving.value = false;
    error.value = '';
    saveError.value = '';
    importError.value = '';
    hosts.value = '';
    try {
        const current = await props.api.get_network_dns(id);
        if (request !== generation) return;
        managed.value = current !== null;
        policy.value = current ?? blank();
        for (const zone of policy.value.dns.zone ?? []) {
            for (const record of zone.records ?? []) {
                if (typeof record.type === 'number') record.type = NetworkTypes.DnsRecordType[record.type] as keyof typeof NetworkTypes.DnsRecordType;
            }
        }
        saved.value = JSON.stringify(policy.value);
    } catch (e: any) {
        if (request === generation) error.value = e?.response?.data?.message ?? t('web.dns.load_failed');
    } finally {
        if (request === generation) loading.value = false;
    }
}
watch(() => props.networkId, load, { immediate: true });
onBeforeUnmount(() => generation++);

async function save() {
    const request = generation;
    const id = props.networkId;
    const payload = dnsPayload(policy.value);
    const editing = JSON.stringify(policy.value);
    saving.value = true;
    saveError.value = '';
    try {
        const current = await props.api.update_network_dns(id, payload);
        if (request !== generation) return;
        managed.value = true;
        if (JSON.stringify(policy.value) === editing) policy.value = current;
        saved.value = JSON.stringify(current);
        toast.add({ severity: 'success', summary: t('web.dns.saved'), life: 3000 });
    } catch (e: any) {
        if (request === generation) saveError.value = e?.response?.data?.message ?? t('web.dns.save_failed');
    } finally {
        if (request === generation) saving.value = false;
    }
}

async function release() {
    const request = generation;
    saving.value = true;
    saveError.value = '';
    try {
        await props.api.clear_network_dns(props.networkId);
        if (request !== generation) return;
        policy.value = blank();
        saved.value = JSON.stringify(policy.value);
        managed.value = false;
    } catch (e: any) {
        if (request === generation) saveError.value = e?.response?.data?.message ?? t('web.dns.save_failed');
    } finally {
        if (request === generation) saving.value = false;
    }
}

function addZone() {
    policy.value.dns.zone ??= [];
    policy.value.dns.zone.push({ origin: '', ttl: 60, records: [] });
}

function importRecords() {
    importError.value = '';
    try {
        const imported = importHosts(policy.value.dns, hosts.value);
        policy.value.dns = imported.dns;
        hosts.value = '';
        toast.add({ severity: 'success', summary: t('web.dns.imported', { count: imported.added }), life: 3000 });
    } catch (e) {
        importError.value = e instanceof HostsImportError
            ? t(`web.dns.import_${e.reason}`, { line: e.line }) : String(e);
    }
}
</script>

<template>
    <section class="flex flex-col gap-4 p-4" aria-labelledby="network-dns-title">
        <div>
            <h2 id="network-dns-title" class="text-lg font-semibold">{{ t('web.dns.title') }}</h2>
            <p class="muted text-sm mt-1">{{ t('web.dns.description') }}</p>
        </div>
        <div v-if="loading" role="status">{{ t('web.console.loading') }}</div>
        <Message v-else-if="error" severity="error" :closable="false">
            {{ error }} <Button :label="t('web.console.retry')" text @click="load" />
        </Message>
        <template v-else>
            <fieldset :disabled="saving" class="flex flex-col gap-4 border-0 p-0 m-0 min-w-0" :inert="saving || undefined">
                <div class="flex items-center gap-3">
                    <InputSwitch inputId="network-dns-enabled" v-model="policy.enabled" />
                    <label for="network-dns-enabled">{{ t('web.dns.enabled') }}</label>
                </div>
                <div class="flex flex-col gap-1">
                    <label for="network-dns-domain">{{ t('web.dns.domain') }}</label>
                    <InputText id="network-dns-domain" v-model="policy.dns.domain" placeholder="et.net." class="font-mono max-w-lg" />
                    <small class="muted">{{ t('web.dns.domain_help') }}</small>
                </div>
                <details class="console-panel p-3">
                    <summary class="cursor-pointer font-medium">{{ t('web.dns.import_title') }}</summary>
                    <div class="flex flex-col gap-2 mt-3">
                        <label for="network-dns-hosts">{{ t('web.dns.import_help') }}</label>
                        <Textarea id="network-dns-hosts" v-model="hosts" rows="5" class="font-mono w-full" placeholder="10.4.1.10 nas.example.test&#10;10.4.1.10 files.example.test" />
                        <Message v-if="importError" severity="error" :closable="false">{{ importError }}</Message>
                        <Button :label="t('web.dns.import_action')" icon="pi pi-file-import" :disabled="!hosts.trim()" class="self-start" @click="importRecords" />
                        <small class="muted">{{ t('web.dns.import_scope') }}</small>
                    </div>
                </details>
                <Message severity="info" :closable="false">{{ t('web.dns.zone_help') }}</Message>
                <div v-for="(zone, zi) in policy.dns.zone" :key="zi" class="console-panel p-3 flex flex-col gap-3">
                    <div class="flex flex-wrap items-end gap-3">
                        <div class="flex flex-col gap-1 flex-1 min-w-48">
                            <label :for="`dns-zone-${zi}`">{{ t('web.dns.origin') }}</label>
                            <InputText :id="`dns-zone-${zi}`" v-model="zone.origin" placeholder="nas.example.test." class="font-mono" />
                        </div>
                        <div class="flex flex-col gap-1">
                            <label :for="`dns-zone-ttl-${zi}`">{{ t('web.dns.zone_ttl') }}</label>
                            <InputNumber :inputId="`dns-zone-ttl-${zi}`" v-model="zone.ttl" :min="0" :max="4294967295" :useGrouping="false" :placeholder="t('web.dns.default_zero')" />
                        </div>
                        <Button icon="pi pi-trash" :aria-label="t('web.dns.remove_zone', { zone: zone.origin || zi + 1 })" severity="danger" text @click="policy.dns.zone?.splice(zi, 1)" />
                    </div>
                    <div class="overflow-x-auto">
                        <table class="w-full text-sm" style="min-width: 42rem">
                            <thead><tr class="text-left"><th>{{ t('web.dns.name') }}</th><th>{{ t('web.dns.type') }}</th><th>{{ t('web.dns.value') }}</th><th>{{ t('web.dns.record_ttl') }}</th><th></th></tr></thead>
                            <tbody>
                                <tr v-for="(record, ri) in zone.records" :key="ri">
                                    <td class="p-1"><InputText v-model="record.name" :aria-label="t('web.dns.name')" placeholder="@" class="font-mono w-full" /></td>
                                    <td class="p-1"><Select v-model="record.type" :options="types" :aria-label="t('web.dns.type')" /></td>
                                    <td class="p-1"><InputText v-model="record.value" :aria-label="t('web.dns.value')" class="font-mono w-full" /></td>
                                    <td class="p-1"><InputNumber v-model="record.ttl" :aria-label="t('web.dns.record_ttl')" :min="0" :max="4294967295" :useGrouping="false" :placeholder="t('web.dns.inherit')" inputClass="w-28" /></td>
                                    <td class="p-1"><Button icon="pi pi-times" :aria-label="t('web.dns.remove_record', { name: record.name || ri + 1 })" text severity="danger" @click="zone.records?.splice(ri, 1)" /></td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                    <Button :label="t('web.dns.add_record')" icon="pi pi-plus" severity="secondary" class="self-start" @click="(zone.records ??= []).push({ name: '@', type: 'A', value: '' })" />
                </div>
                <Button :label="t('web.dns.add_zone')" icon="pi pi-plus" severity="secondary" class="self-start" @click="addZone" />
            </fieldset>
            <Message v-if="saveError" severity="error" :closable="false">{{ saveError }}</Message>
            <div class="flex flex-wrap gap-2">
                <Button :label="t('web.dns.save')" icon="pi pi-save" :loading="saving" :disabled="!dirty || saving" @click="save" />
                <Button v-if="managed" :label="t('web.dns.release')" severity="secondary" outlined :disabled="saving" @click="release" />
                <span v-if="dirty" class="muted text-sm self-center">{{ t('web.dns.unsaved') }}</span>
            </div>
        </template>
    </section>
</template>
