import { flushPromises, mount } from '@vue/test-utils'
import PrimeVue from 'primevue/config'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createI18n } from 'vue-i18n'
import DerpMapDialog from '../src/components/DerpMapDialog.vue'
import en from '../src/locales/en.yaml'

async function openDialog() {
  const peers = ['tcp://peer.example:11010', 'derp://Existing.example']
  const api = { import_derp_map: vi.fn<() => Promise<string[]>>() }
  const wrapper = mount(DerpMapDialog, {
    props: { api, modelValue: peers },
    global: {
      plugins: [PrimeVue, createI18n({ legacy: false, locale: 'en', messages: { en } })],
      stubs: {
        Dialog: {
          props: ['visible'],
          template: '<section v-if="visible"><slot /><slot name="footer" /></section>',
        },
      },
    },
  })
  const click = async (label: string) => {
    const button = wrapper.findAll('button').find(button => button.text() === label)!
    await button.trigger('click')
    await flushPromises()
  }
  await click('Add DERP map')
  return { wrapper, peers, api, click }
}

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe('DERP map import', () => {
  it('keeps the example in help only, including after copying and reopening', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    vi.spyOn(navigator, 'clipboard', 'get').mockReturnValue({ writeText } as unknown as Clipboard)
    const { wrapper, click, api } = await openDialog()
    const source = wrapper.get('textarea')
    const example = 'https://tailcat.dev/derpmap.json'
    expect(wrapper.get('code').text()).toBe(example)
    expect(source.element.value).toBe('')
    expect(source.attributes('placeholder')).toBeUndefined()
    await click('Copy URL')
    expect(writeText).toHaveBeenCalledWith(example)
    expect(source.element.value).toBe('')
    for (const value of ['', 'file:///tmp/map', 'http://example.org', 'https://', 'https://user@example.org', '{']) {
      await source.setValue(value)
      expect(wrapper.findAll('button').at(-1)!.element.disabled).toBe(true)
    }
    await source.setValue('https://example.org/map')
    await click('Close')
    await click('Add DERP map')
    expect(wrapper.get('textarea').element.value).toBe('')
    expect(api.import_derp_map).not.toHaveBeenCalled()
  })

  it('allows HTTP in the native dialog while rejecting local files and credentials', async () => {
    vi.stubGlobal('__TAURI_INTERNALS__', {})
    const { wrapper, click, api } = await openDialog()
    expect(wrapper.get('label').text()).toBe(en.derp_map.local_source)
    const source = wrapper.get('textarea')
    for (const value of ['file:///tmp/map', 'http://user@example.org/map', 'http://example.org/map#test']) {
      await source.setValue(value)
      expect(wrapper.get('[role="alert"]').text()).toBe(en.derp_map.invalid_local_source)
    }
    api.import_derp_map.mockResolvedValue(['derp://relay.example:443'])
    await source.setValue('http://192.168.1.1/map')
    await click('Add nodes')
    expect(api.import_derp_map).toHaveBeenCalledWith('http://192.168.1.1/map')
  })

  it('appends unique peers in order and counts existing and repeated endpoints', async () => {
    const { wrapper, click, peers, api } = await openDialog()
    api.import_derp_map.mockResolvedValue(['derp://existing.example:443', 'derp://new.example:8443', 'derp://new.example:8443'])
    await wrapper.get('textarea').setValue(' https://example.org/map ')
    await click('Add nodes')
    expect(api.import_derp_map).toHaveBeenCalledWith('https://example.org/map')
    expect(peers).toEqual(['tcp://peer.example:11010', 'derp://Existing.example', 'derp://new.example:8443'])
    expect(wrapper.text()).toContain('DERP nodes added: 1. Duplicates skipped: 2.')
  })

  it('reports fetch and map errors without changing existing peers', async () => {
    const { wrapper, click, peers, api } = await openDialog()
    await wrapper.get('textarea').setValue('{"Regions":{}}')
    for (const error of ['fetch_failed', 'non_public_address', 'timeout', 'invalid_map', 'no_nodes', 'too_large']) {
      api.import_derp_map.mockRejectedValueOnce(error)
      await click('Add nodes')
      expect(wrapper.get('[role="alert"]').text()).toBe(en.derp_map[error])
      expect(peers).toHaveLength(2)
    }
  })

  it('discards late responses after closing and reopening', async () => {
    const { wrapper, click, peers, api } = await openDialog()
    let complete!: (urls: string[]) => void
    api.import_derp_map.mockReturnValue(new Promise(resolve => { complete = resolve }))
    await wrapper.get('textarea').setValue('https://example.org/map')
    await click('Add nodes')
    await click('Close')
    await click('Add DERP map')
    complete(['derp://late.example:443'])
    await flushPromises()
    expect(peers).toHaveLength(2)
    expect(wrapper.text()).not.toContain('DERP nodes added')
  })
})
