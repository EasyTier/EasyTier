import { describe, expect, it } from 'vitest'
import { DEFAULT_NETWORK_CONFIG, normalizeNetworkConfig, toBackendNetworkConfig } from '../src/types/network'

describe('DERP network configuration', () => {
  const config = { ...DEFAULT_NETWORK_CONFIG(), enable_derp: true, network_secret: 'abcdefghABCDEFGH' }

  it.each([
    [{ network_name: '  ' }, 'derp_name_error'],
    [{ network_secret: '   '.repeat(6) }, 'derp_secret_error'],
    [{ network_secret: '一二三四123' }, 'derp_secret_error'],
    [{ network_secret: 'aé'.repeat(8) }, 'derp_secret_error'],
    [{ network_secret: '1２'.repeat(8) }, 'derp_secret_error'],
    [{ network_secret: '!'.repeat(16) }, 'derp_secret_error'],
    [{ credential_secret: 'temporary' }, 'derp_credential_error'],
    [{ derp_map_url: 'http://example.org/map' }, 'derp_map_url_error'],
    [{ derp_map_url: 'https://' }, 'derp_map_url_error'],
    [{ derp_map_url: 'https://user@example.org/map' }, 'derp_map_url_error'],
    [{ derp_map_url: 'https://example.org/map#' }, 'derp_map_url_error'],
  ] as const)('rejects %j before sending a configuration', (change, error) => {
    expect(() => toBackendNetworkConfig({ ...config, ...change })).toThrow(error)
  })

  it('enables secure mode when importing and compiling a network outside the form', () => {
    expect(normalizeNetworkConfig(config).secure_mode?.enabled).toBe(true)
    expect(toBackendNetworkConfig(config).secure_mode?.enabled).toBe(true)
    expect(config.secure_mode).toBeUndefined()
  })
})
