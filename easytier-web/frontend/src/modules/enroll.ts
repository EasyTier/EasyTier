import type { ConsoleInfo } from './api';
import { getApiBase } from './api-host';

// Devices reach the console through whatever address the deployment exposes,
// which is not necessarily the host the dashboard is opened with (reverse
// proxy, port mapping, NAT). Operators can pin that address with
// --config-server-host, given as host, host:port or a full URL such as
// udp://et.example.com:22020 or wss://et.example.com/ws. Without it the
// browser origin stands in.
const configuredHost = (info: ConsoleInfo): string => info.config_server_host?.trim() ?? '';

// An authority already carrying a port wins over --config-server-port, so
// host:443 keeps working when the console itself listens on 22020.
const hasExplicitPort = (authority: string): boolean =>
    authority.startsWith('[') ? /^\[[^\]]*\]:\d+$/.test(authority) : /^[^:]+:\d+$/.test(authority);

// The config-server URL embedded in the enrollment command.
export const enrollEndpoint = (info: ConsoleInfo): string => {
    const configured = configuredHost(info);
    if (configured) {
        const scheme = configured.match(/^([a-z][a-z0-9+.-]*):\/\/(.*)$/i);
        if (scheme) {
            const protocol = scheme[1].toLowerCase();
            const remainder = scheme[2];
            const suffixIndex = remainder.search(/[/?#]/);
            const authority = suffixIndex === -1 ? remainder : remainder.slice(0, suffixIndex);
            const suffix = suffixIndex === -1 ? '' : remainder.slice(suffixIndex);
            const port = hasExplicitPort(authority) || protocol === 'ws' || protocol === 'wss'
                ? ''
                : `:${info.config_server_port}`;
            return `${protocol}://${authority}${port}${suffix}`;
        }
        const host = configured.split('/')[0];
        return `${info.config_server_protocol}://${hasExplicitPort(host) ? host : `${host}:${info.config_server_port}`}`;
    }
    const host = new URL(getApiBase(), window.location.href).hostname;
    return `${info.config_server_protocol}://${host}:${info.config_server_port}`;
};

// The command a device runs to enroll into this console.
export const enrollCommand = (info: ConsoleInfo): string => {
    const endpoint = enrollEndpoint(info);
    const suffixIndex = endpoint.search(/[?#]/);
    const path = (suffixIndex === -1 ? endpoint : endpoint.slice(0, suffixIndex)).replace(/\/+$/, '');
    const suffix = suffixIndex === -1 ? '' : endpoint.slice(suffixIndex);
    const url = `${path}/${encodeURIComponent(info.username)}${suffix}`;
    let argument = url;
    if (/["$`!\\]/.test(url)) {
        // Double quotes still allow shell expansion. Reopen single quotes around each literal apostrophe.
        argument = `'${url.replace(/'/g, "'\\''")}'`;
    } else if (/[^a-zA-Z0-9_./:@%+,-]/.test(url)) {
        argument = `"${url}"`;
    }
    return `easytier-core --config-server ${argument}`;
};
