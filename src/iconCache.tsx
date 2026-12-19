import { createContext, useContext } from 'react';

/**
 * Shared logo cache. App.tsx owns the state (it has the service catalog to
 * build cache entries) and provides it here so <ServiceLogo> and the refresh
 * button can read/update it without prop-drilling through every view.
 */
export interface IconCacheCtx {
  /** service id → data: URL of the cached logo. */
  cache: Record<string, string>;
  /** true while a cache/refresh pass is running. */
  loading: boolean;
  /** Re-download logos from the reference sources and update the cache. */
  refresh: () => Promise<void>;
}

export const IconCacheContext = createContext<IconCacheCtx>({
  cache: {},
  loading: false,
  refresh: async () => {},
});

export const useIconCache = () => useContext(IconCacheContext);