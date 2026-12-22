import { open, save } from '@tauri-apps/plugin-dialog';
import { readTextFile, writeTextFile } from '@tauri-apps/plugin-fs';

const TOML_FILTERS = [{ name: 'TOML', extensions: ['toml'] }];

export function isTauriRuntime(): boolean {
    return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export async function saveTomlFile(defaultFileName: string, contents: string): Promise<string | null> {
    const path = await save({
        defaultPath: defaultFileName,
        filters: TOML_FILTERS,
    });
    if (!path) return null;
    await writeTextFile(path, contents);
    return path;
}

export async function openTomlFile(): Promise<string | null> {
    const selected = await open({
        multiple: false,
        directory: false,
        filters: TOML_FILTERS,
    });
    if (!selected) return null;
    const path = Array.isArray(selected) ? selected[0] : selected;
    if (!path) return null;
    return readTextFile(path);
}
