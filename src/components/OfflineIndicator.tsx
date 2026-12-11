import React, { useState } from 'react';
import { WifiOff, Wifi, HardDrive, RefreshCw, CheckCircle2, ChevronDown, ChevronUp, AlertTriangle } from 'lucide-react';
import { CacheMetrics } from '../hooks/useOnlineStatus';

interface OfflineIndicatorProps {
  isOnline: boolean;
  cacheMetrics: CacheMetrics;
  onRefreshCache: () => void;
  onPrecacheData: () => Promise<void>;
  precaching: boolean;
}

export const OfflineIndicator: React.FC<OfflineIndicatorProps> = ({
  isOnline,
  cacheMetrics,
  onRefreshCache,
  onPrecacheData,
  precaching
}) => {
  const [expanded, setExpanded] = useState(false);
  const [showPrecacheSuccess, setShowPrecacheSuccess] = useState(false);

  const handlePrecache = async () => {
    await onPrecacheData();
    setShowPrecacheSuccess(true);
    setTimeout(() => setShowPrecacheSuccess(false), 4000);
  };

  return (
    <>
      {/* Offline Alert Banner (Only when offline) */}
      {!isOnline && (
        <div className="bg-gradient-to-r from-amber-950/90 via-amber-900/80 to-amber-950/90 border-b border-amber-600/50 px-4 py-2.5 text-xs text-amber-200 shadow-lg">
          <div className="max-w-7xl mx-auto flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center space-x-2.5">
              <span className="relative flex h-2.5 w-2.5">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-amber-400 opacity-75"></span>
                <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-amber-500"></span>
              </span>
              <WifiOff className="w-4 h-4 text-amber-400 shrink-0" />
              <span className="font-semibold text-white">
                Offline Mode Active:
              </span>
              <span className="text-amber-200/90">
                Browsing cached security advisories & search responses from Service Worker cache.
              </span>
            </div>

            <div className="flex items-center space-x-3">
              <span className="bg-amber-950/80 border border-amber-700/60 px-2.5 py-0.5 rounded text-[11px] font-mono text-amber-300">
                {cacheMetrics.totalCached} API requests cached
              </span>
              <button
                onClick={() => setExpanded(!expanded)}
                className="flex items-center space-x-1 text-amber-300 hover:text-white underline text-[11px]"
              >
                <span>{expanded ? 'Hide Cache Details' : 'Cache Details'}</span>
                {expanded ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />}
              </button>
            </div>
          </div>

          {/* Expanded Cache breakdown when offline */}
          {expanded && (
            <div className="max-w-7xl mx-auto mt-2 pt-2 border-t border-amber-800/40 grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px]">
              <div className="bg-slate-900/60 p-2 rounded border border-amber-800/30">
                <span className="text-slate-400">Cached Advisories & Search:</span>
                <p className="font-bold text-white text-xs">{cacheMetrics.advisoriesCount} queries</p>
              </div>
              <div className="bg-slate-900/60 p-2 rounded border border-amber-800/30">
                <span className="text-slate-400">Cached CVE Records:</span>
                <p className="font-bold text-white text-xs">{cacheMetrics.cveCount} CVEs</p>
              </div>
              <div className="bg-slate-900/60 p-2 rounded border border-amber-800/30">
                <span className="text-slate-400">Cached Metadata & Tags:</span>
                <p className="font-bold text-white text-xs">{cacheMetrics.metadataCount} items</p>
              </div>
              <div className="bg-slate-900/60 p-2 rounded border border-amber-800/30 flex items-center justify-between">
                <div>
                  <span className="text-slate-400">Connection State:</span>
                  <p className="font-bold text-amber-400 text-xs">Disconnected</p>
                </div>
                <button
                  onClick={onRefreshCache}
                  className="p-1 hover:bg-amber-900/50 rounded text-amber-300"
                  title="Refresh cache keys"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Floating Offline Status & Cache Pre-Sync Badge at bottom-right */}
      <div className="fixed bottom-4 right-4 z-40 flex flex-col items-end space-y-2 pointer-events-auto">
        {showPrecacheSuccess && (
          <div className="flex items-center space-x-2 bg-emerald-950/90 text-emerald-300 border border-emerald-500/50 px-3.5 py-2 rounded-xl shadow-2xl backdrop-blur text-xs animate-bounce">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>Top advisories & tags cached for offline access!</span>
          </div>
        )}

        <div className="flex items-center space-x-2 bg-slate-900/90 backdrop-blur-md border border-slate-700/70 text-slate-300 px-3 py-1.5 rounded-full shadow-xl text-xs">
          {isOnline ? (
            <div className="flex items-center space-x-1.5 text-emerald-400">
              <span className="w-2 h-2 rounded-full bg-emerald-400" />
              <span className="font-medium text-[11px] text-slate-300">Online</span>
            </div>
          ) : (
            <div className="flex items-center space-x-1.5 text-amber-400">
              <span className="w-2 h-2 rounded-full bg-amber-400 animate-pulse" />
              <span className="font-medium text-[11px] text-amber-300">Offline Mode</span>
            </div>
          )}

          <div className="h-3 w-[1px] bg-slate-700" />

          <div className="flex items-center space-x-1 text-slate-400 text-[11px]">
            <HardDrive className="w-3 h-3 text-cyan-400" />
            <span>SW Cache:</span>
            <span className="text-cyan-300 font-mono font-bold">{cacheMetrics.totalCached}</span>
          </div>

          {isOnline && (
            <button
              onClick={handlePrecache}
              disabled={precaching}
              className="ml-1 px-2 py-0.5 rounded text-[10px] font-semibold bg-cyan-950 hover:bg-cyan-900 text-cyan-300 border border-cyan-800/60 transition-colors flex items-center space-x-1 disabled:opacity-50"
              title="Pre-cache popular advisories and tags so they are available offline"
            >
              <RefreshCw className={`w-2.5 h-2.5 ${precaching ? 'animate-spin' : ''}`} />
              <span>{precaching ? 'Caching...' : 'Sync Offline'}</span>
            </button>
          )}
        </div>
      </div>
    </>
  );
};
