import type { Page, Scan } from './types';

let scansPageCache: Page<Scan> | null = null;

export function getCachedScans(): Page<Scan> | null {
  return scansPageCache;
}

export function setCachedScans(data: Page<Scan>): void {
  scansPageCache = data;
}
