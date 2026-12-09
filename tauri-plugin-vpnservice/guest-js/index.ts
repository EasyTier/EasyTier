import { invoke } from '@tauri-apps/api/core'

export async function ping(value: string): Promise<string | null> {
  return await invoke<{ value?: string }>('plugin:vpnservice|ping', {
    payload: {
      value,
    },
  }).then((r) => (r.value ? r.value : null));
}

export interface InvokeResponse {
  errorMsg?: string;
  granted?: boolean;
}

export interface StartVpnRequest {
  ipv4Addr?: string;
  ipv4Addrs?: string[];
  routes?: string[];
  dns?: string;
  dnsServers?: string[];
  searchDomains?: string[];
  disallowedApplications?: string[];
  mtu?: number;
}

export interface VpnStatusResponse {
  running: boolean;
  ipv4Addr?: string;
  ipv4Addrs?: string[];
  routes?: string[];
  dns?: string;
  dnsServers?: string[];
  searchDomains?: string[];
}

export type VpnTileAction = 'start' | 'stop';

export interface VpnTileActionResponse {
  action?: VpnTileAction;
}

export async function prepare_vpn(): Promise<InvokeResponse | null> {
  return await invoke<InvokeResponse>('plugin:vpnservice|prepare_vpn', {})
}

export async function start_vpn(request: StartVpnRequest): Promise<InvokeResponse | null> {
  return await invoke<InvokeResponse>('plugin:vpnservice|start_vpn', {
    ...request,
  })
}

export async function stop_vpn(): Promise<InvokeResponse | null> {
  return await invoke<InvokeResponse>('plugin:vpnservice|stop_vpn', {})
}

export async function get_vpn_status(): Promise<VpnStatusResponse | null> {
  return await invoke<VpnStatusResponse>('plugin:vpnservice|get_vpn_status', {})
}

export async function consume_vpn_tile_action(): Promise<VpnTileActionResponse> {
  return await invoke<VpnTileActionResponse>('plugin:vpnservice|consume_vpn_tile_action', {})
}
