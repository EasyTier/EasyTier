import { describe, expect, it } from 'vitest';
import { dnsPayload, HostsImportError, importHosts } from '../../frontend/src/modules/network-dns';

describe('network DNS hosts import', () => {
    it('imports multiple aliases into exact zones without taking over the parent domain', () => {
        const hosts = ['book', 'nas', 'esxi', 'idrac', 'new', 'oplist', 'ql', 'router', 'media', 'demo', 'k3s', 'desktop'];
        const result = importHosts({ domain: 'mesh.test.' }, hosts.map(host => `192.0.2.10 ${host}.example.test`).join('\n'));
        expect(result.added).toBe(12);
        expect(result.dns.zone).toHaveLength(12);
        expect(result.dns.zone?.some(zone => zone.origin === 'example.test.')).toBe(false);
        expect(result.dns.zone?.find(zone => zone.origin === 'nas.example.test.')?.records)
            .toEqual([{ name: '@', type: 'A', value: '192.0.2.10' }]);
        expect(importHosts(result.dns, '192.0.2.10 nas.example.test').added).toBe(0);
    });

    it('accepts hosts aliases, IPv6, comments, pasted escapes and internationalized names', () => {
        const result = importHosts({}, '# servers\n192.0.2.10 nas.example.test files.example.test # aliases\n2001:db8::10 ipv6.example.test\n192.0.2.11 new\\.example.test\\\n192.0.2.12 测试.example.test');
        expect(result.added).toBe(5);
        expect(result.dns.zone?.[2].records?.[0].type).toBe('AAAA');
        expect(result.dns.zone?.[3].origin).toBe('new.example.test.');
        expect(result.dns.zone?.[4].origin).toMatch(/^xn--/);
    });

    it('rejects a bad line atomically and reports its position', () => {
        const dns = { domain: 'mesh.test.', zone: [{ origin: 'kept.example.test.', ttl: 0, records: [{ name: '@', type: 'A' as const, value: '192.0.2.1' }] }] };
        const before = JSON.stringify(dns);
        try {
            importHosts(dns, '192.0.2.10 valid.example.test\n999.0.0.1 invalid.example.test');
            throw new Error('Expected import rejection');
        } catch (error) {
            expect(error).toBeInstanceOf(HostsImportError);
            expect((error as HostsImportError).line).toBe(2);
        }
        expect(JSON.stringify(dns)).toBe(before);
        for (const host of ['http://bad.example.test', 'missing', 'bad..example.test', 'example.test/path']) {
            expect(() => importHosts({}, `192.0.2.1 ${host}`)).toThrow(HostsImportError);
        }
    });

    it('preserves existing TXT, SRV and explicit zero TTL while preparing a save', () => {
        const source = { enabled: true, dns: { domain: ' mesh.test. ', zone: [{ origin: ' services.test. ', ttl: 0,
            records: [{ name: ' info ', type: 'TXT' as const, value: '"first  segment" "second"', ttl: 0 },
                { name: '_http._tcp', type: 'SRV' as const, value: '10 5 443 server.test.' }] }] } };
        const saved = dnsPayload(source);
        expect(saved.dns.domain).toBe('mesh.test.');
        expect(saved.dns.zone?.[0].records?.[0]).toEqual({ name: 'info', type: 'TXT', value: '"first  segment" "second"', ttl: 0 });
        expect(saved.dns.zone?.[0].records?.[1].value).toBe('10 5 443 server.test.');
        expect(source.dns.zone[0].origin).toBe(' services.test. ');
        expect(importHosts(saved.dns, '192.0.2.10 nas.example.test').dns.zone?.[0]).toEqual(saved.dns.zone?.[0]);
    });
});
