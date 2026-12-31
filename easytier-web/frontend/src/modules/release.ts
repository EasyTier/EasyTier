/// Release of a build version such as "2.7.2-d2b7731a".
export function releaseOf(version: string | undefined): string {
    return (version ?? '').split('-')[0];
}

/// Compares two "major.minor.patch" versions.
export function isNewerRelease(version: string, than: string): boolean {
    const left = version.split('.').map(Number);
    const right = than.split('.').map(Number);
    for (let i = 0; i < 3; i++) {
        const difference = (left[i] || 0) - (right[i] || 0);
        if (difference !== 0) return difference > 0;
    }
    return false;
}
