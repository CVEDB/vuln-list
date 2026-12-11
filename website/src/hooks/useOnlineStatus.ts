import { useEffect, useState, useCallback } from 'react';

export interface CacheMetrics {
  advisoriesCount: number;
  cveCount: number;
  metadataCount: number;
  totalCached: number;
}

export function useOnlineStatus() {
  const [isOnline, setIsOnline] = useState<boolean>(() => {
    return typeof navigator !== 'undefined' ? navigator.onLine : true;
  });

  const [cacheMetrics, setCacheMetrics] = useState<CacheMetrics>({
    advisoriesCount: 0,
    cveCount: 0,
    metadataCount: 0,
    totalCached: 0,
  });

  const checkCacheMetrics = useCallback(async () => {
    if (typeof window === 'undefined' || !('caches' in window)) return;
    try {
      let advisoriesCount = 0;
      let cveCount = 0;
      let metadataCount = 0;

      if (await caches.has('vulnerability-data-cache')) {
        const cache = await caches.open('vulnerability-data-cache');
        const keys = await cache.keys();
        advisoriesCount = keys.length;
      }

      if (await caches.has('cve-details-cache')) {
        const cache = await caches.open('cve-details-cache');
        const keys = await cache.keys();
        cveCount = keys.length;
      }

      if (await caches.has('security-metadata-cache')) {
        const cache = await caches.open('security-metadata-cache');
        const keys = await cache.keys();
        metadataCount = keys.length;
      }

      setCacheMetrics({
        advisoriesCount,
        cveCount,
        metadataCount,
        totalCached: advisoriesCount + cveCount + metadataCount,
      });
    } catch (e) {
      // cache inspection non-fatal
    }
  }, []);

  useEffect(() => {
    const handleOnline = () => {
      setIsOnline(true);
      checkCacheMetrics();
    };

    const handleOffline = () => {
      setIsOnline(false);
      checkCacheMetrics();
    };

    window.addEventListener('online', handleOnline);
    window.addEventListener('offline', handleOffline);

    // Initial check
    checkCacheMetrics();
    const interval = setInterval(checkCacheMetrics, 10000);

    return () => {
      window.removeEventListener('online', handleOnline);
      window.removeEventListener('offline', handleOffline);
      clearInterval(interval);
    };
  }, [checkCacheMetrics]);

  return { isOnline, cacheMetrics, refreshCacheMetrics: checkCacheMetrics };
}
