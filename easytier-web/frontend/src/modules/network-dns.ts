import type { NetworkTypes } from 'easytier-frontend-lib';

export interface NetworkDnsSettings {
    enabled: boolean;
    dns: NetworkTypes.DnsConfig;
}

export class HostsImportError extends Error {
    constructor(public line: number, public reason: 'address' | 'hostname') {
        super(`Invalid ${reason} on line ${line}`);
    }
}

const ipv4 = /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/;

function addressType(address: string): 'A' | 'AAAA' | undefined {
    if (ipv4.test(address) && address.split('.').every(part => Number(part) <= 255)) return 'A';
    if (!address.includes(':')) return undefined;
    try {
        // URL's IPv6 parser rejects malformed literals and scope identifiers.
        new URL(`http://[${address}]/`);
        return 'AAAA';
    } catch {
        return undefined;
    }
}

function originFor(host: string): string | undefined {
    const name = host.replace(/\\\./g, '.').replace(/\.$/, '');
    if (!name || /[\s/:@?#\[\]\\]/.test(name)) return undefined;
    try {
        const ascii = new URL(`http://${name}/`).hostname.toLowerCase();
        if (ascii.length > 253 || !ascii.includes('.') || ascii.split('.').some(label =>
            !label || label.length > 63 || !/^(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?|\*)$/.test(label))) return undefined;
        return `${ascii}.`;
    } catch {
        return undefined;
    }
}

/** Import atomically; each host owns its exact zone, preserving sibling DNS. */
export function importHosts(dns: NetworkTypes.DnsConfig, text: string): { dns: NetworkTypes.DnsConfig; added: number } {
    const next: NetworkTypes.DnsConfig = JSON.parse(JSON.stringify(dns));
    next.zone ??= [];
    let added = 0;
    for (const [index, original] of text.split(/\r?\n/).entries()) {
        const line = original.split('#', 1)[0].trim().replace(/\\+$/, '').trim();
        if (!line) continue;
        const [address, ...hosts] = line.split(/\s+/);
        const type = addressType(address);
        if (!type) throw new HostsImportError(index + 1, 'address');
        if (!hosts.length) throw new HostsImportError(index + 1, 'hostname');
        for (const host of hosts) {
            const origin = originFor(host);
            if (!origin) throw new HostsImportError(index + 1, 'hostname');
            let zone = next.zone.find(zone => `${zone.origin.toLowerCase().replace(/\.$/, '')}.` === origin);
            if (!zone) {
                zone = { origin, ttl: 60, records: [] };
                next.zone.push(zone);
            }
            zone.records ??= [];
            if (zone.records.some(record => record.name === '@' && record.type === type && record.value === address)) continue;
            zone.records.push({ name: '@', type, value: address });
            added++;
        }
    }
    return { dns: next, added };
}

export function dnsPayload(policy: NetworkDnsSettings): NetworkDnsSettings {
    const next: NetworkDnsSettings = JSON.parse(JSON.stringify(policy));
    const domain = next.dns.domain?.trim();
    if (domain) next.dns.domain = domain;
    else delete next.dns.domain;
    for (const zone of next.dns.zone ?? []) {
        zone.origin = zone.origin.trim();
        if (zone.ttl == null) delete zone.ttl;
        for (const record of zone.records ?? []) {
            record.name = record.name.trim();
            // RDATA contains significant quoting and spacing: keep it intact.
            if (record.ttl == null) delete record.ttl;
        }
    }
    return next;
}
