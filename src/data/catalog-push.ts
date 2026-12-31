/** Push catalog with retries, aborting as soon as a newer catalog
 * supersedes this one (isCurrent() false) so a stale retry can never
 * overwrite the engine's newer catalog. */
export async function pushCatalogWithRetry<T>(
  services: T,
  setCatalog: (services: T) => Promise<unknown>,
  isCurrent: () => boolean,
  sleep: (ms: number) => Promise<void> = (ms) => new Promise((r) => setTimeout(r, ms)),
): Promise<boolean> {
  for (let attempt = 0; attempt < 4; attempt += 1) {
    if (!isCurrent()) return false;
    try {
      await setCatalog(services);
      return isCurrent();
    } catch (e) {
      if (!isCurrent()) return false;
      if (attempt === 3) {
        console.error('setCatalog failed; per-app rules may not apply', e);
        return false;
      }
      await sleep(1000 * (attempt + 1));
    }
  }
  return false;
}
