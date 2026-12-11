import React, { useState, useEffect } from 'react';
import { AdvisoryData } from '../types';
import { Bookmark, Trash2, ExternalLink, ShieldAlert, CheckCircle2, Clock, AlertTriangle, Download } from 'lucide-react';

interface WatchlistManagerProps {
  bookmarkedAdvisories: AdvisoryData[];
  onRemoveBookmark: (advisory: AdvisoryData) => void;
  onClearWatchlist: () => void;
  onSelectAdvisory: (adv: AdvisoryData) => void;
}

export const WatchlistManager: React.FC<WatchlistManagerProps> = ({
  bookmarkedAdvisories,
  onRemoveBookmark,
  onClearWatchlist,
  onSelectAdvisory
}) => {
  const [statuses, setStatuses] = useState<Record<string, 'Pending' | 'In Progress' | 'Mitigated'>>({});

  useEffect(() => {
    const saved = localStorage.getItem('vulnlist_watchlist_statuses');
    if (saved) {
      try {
        setStatuses(JSON.parse(saved));
      } catch (e) {}
    }
  }, []);

  const handleStatusChange = (id: string, status: 'Pending' | 'In Progress' | 'Mitigated') => {
    const updated = { ...statuses, [id]: status };
    setStatuses(updated);
    localStorage.setItem('vulnlist_watchlist_statuses', JSON.stringify(updated));
  };

  const handleExportCsv = () => {
    if (bookmarkedAdvisories.length === 0) return;
    const headers = ['ID', 'Title', 'Severity', 'OS Distribution', 'Status', 'CVE Count', 'Packages'];
    const rows = bookmarkedAdvisories.map((adv) => [
      `"${adv.updateinfo_id}"`,
      `"${(adv.title || '').replace(/"/g, '""')}"`,
      `"${adv.severity || 'Unspecified'}"`,
      `"${adv.os_dist || 'AlmaLinux'}"`,
      `"${statuses[adv.updateinfo_id] || 'Pending'}"`,
      `"${adv.cves?.length || 0}"`,
      `"${(adv.pkglist?.packages || []).map((p) => p.name).join(', ')}"`
    ]);

    const csvContent = [headers.join(','), ...rows.map((e) => e.join(','))].join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `cvedb-watchlist-${Date.now()}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  if (bookmarkedAdvisories.length === 0) {
    return (
      <div className="py-16 text-center space-y-4 bg-slate-900/40 border border-slate-800 rounded-2xl">
        <div className="w-16 h-16 bg-slate-800/80 rounded-2xl flex items-center justify-center mx-auto text-amber-400">
          <Bookmark className="w-8 h-8" />
        </div>
        <div className="space-y-1">
          <h3 className="text-base font-bold text-slate-200">Watchlist is Empty</h3>
          <p className="text-xs text-slate-400 max-w-md mx-auto">
            Save critical vulnerabilities to your personal watchlist to track mitigation progress across your infrastructure.
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6 animate-in fade-in duration-300">
      
      {/* Header bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 bg-slate-900/80 border border-slate-800 p-4 rounded-xl">
        <div className="flex items-center space-x-2">
          <Bookmark className="w-5 h-5 text-amber-400 fill-amber-400" />
          <div>
            <h2 className="text-base font-bold text-slate-100">Saved Vulnerability Watchlist</h2>
            <p className="text-xs text-slate-400">Tracking {bookmarkedAdvisories.length} saved security advisories</p>
          </div>
        </div>

        <div className="flex items-center space-x-2">
          <button
            onClick={handleExportCsv}
            className="px-3.5 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-xs font-semibold flex items-center space-x-1.5 border border-slate-700 transition-colors"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span>Export CSV</span>
          </button>
          <button
            onClick={onClearWatchlist}
            className="px-3.5 py-1.5 bg-rose-950/40 hover:bg-rose-900/60 text-rose-300 border border-rose-900/50 rounded-lg text-xs font-medium transition-colors"
          >
            Clear Watchlist
          </button>
        </div>
      </div>

      {/* List */}
      <div className="space-y-3">
        {bookmarkedAdvisories.map((adv) => {
          const currentStatus = statuses[adv.updateinfo_id] || 'Pending';
          return (
            <div
              key={adv.updateinfo_id}
              className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 flex flex-col md:flex-row md:items-center justify-between gap-4 hover:border-slate-700 transition-all shadow-lg"
            >
              <div className="space-y-1.5 max-w-2xl">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-xs text-cyan-400 font-bold">{adv.updateinfo_id}</span>
                  <span className="px-2 py-0.5 text-xs font-semibold bg-rose-500/10 text-rose-400 border border-rose-500/30 rounded">
                    {adv.severity || 'Important'}
                  </span>
                  <span className="px-2 py-0.5 text-xs font-medium bg-slate-800 text-slate-300 rounded">
                    {adv.os_dist || 'AlmaLinux'}
                  </span>
                </div>

                <h3
                  onClick={() => onSelectAdvisory(adv)}
                  className="text-base font-bold text-slate-100 hover:text-cyan-400 cursor-pointer transition-colors"
                >
                  {adv.title}
                </h3>
                <p className="text-xs text-slate-400 line-clamp-2">{adv.summary}</p>
              </div>

              {/* Status Selector & Actions */}
              <div className="flex items-center space-x-3 pt-3 md:pt-0 border-t md:border-t-0 border-slate-800">
                <div className="flex flex-col space-y-1">
                  <span className="text-[10px] text-slate-500 uppercase tracking-wider font-semibold">
                    Mitigation Status
                  </span>
                  <select
                    value={currentStatus}
                    onChange={(e) =>
                      handleStatusChange(adv.updateinfo_id, e.target.value as 'Pending' | 'In Progress' | 'Mitigated')
                    }
                    className={`px-3 py-1.5 text-xs font-bold rounded-lg border focus:outline-none ${
                      currentStatus === 'Mitigated'
                        ? 'bg-emerald-950 text-emerald-300 border-emerald-800'
                        : currentStatus === 'In Progress'
                        ? 'bg-amber-950 text-amber-300 border-amber-800'
                        : 'bg-rose-950 text-rose-300 border-rose-900'
                    }`}
                  >
                    <option value="Pending">Pending Fix</option>
                    <option value="In Progress">In Progress</option>
                    <option value="Mitigated">Mitigated / Patched</option>
                  </select>
                </div>

                <button
                  onClick={() => onSelectAdvisory(adv)}
                  className="p-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg text-xs font-semibold flex items-center space-x-1"
                  title="Inspect"
                >
                  <ExternalLink className="w-4 h-4" />
                </button>

                <button
                  onClick={() => onRemoveBookmark(adv)}
                  className="p-2 bg-slate-800 hover:bg-rose-950/60 hover:text-rose-400 text-slate-400 rounded-lg text-xs transition-colors"
                  title="Remove from Watchlist"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              </div>
            </div>
          );
        })}
      </div>

    </div>
  );
};
