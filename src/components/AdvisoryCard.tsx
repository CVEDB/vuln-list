import React from 'react';
import { AdvisoryData } from '../types';
import { ShieldAlert, ExternalLink, Bookmark, Package, Layers, Tag, Zap, Lock, Shield, Cpu, Flame, AlertTriangle } from 'lucide-react';

interface AdvisoryCardProps {
  advisory: AdvisoryData;
  onSelect: (advisory: AdvisoryData) => void;
  isBookmarked: boolean;
  onToggleBookmark: (advisory: AdvisoryData) => void;
  isSelectedForCompare: boolean;
  onToggleCompare: (advisory: AdvisoryData) => void;
  onSelectTag?: (tag: string) => void;
}

export const AdvisoryCard: React.FC<AdvisoryCardProps> = ({
  advisory,
  onSelect,
  isBookmarked,
  onToggleBookmark,
  isSelectedForCompare,
  onToggleCompare,
  onSelectTag
}) => {
  const getSeverityStyle = (severity?: string) => {
    switch ((severity || '').toLowerCase()) {
      case 'critical':
        return 'bg-rose-500/10 text-rose-400 border-rose-500/30 icon-rose';
      case 'important':
        return 'bg-amber-500/10 text-amber-400 border-amber-500/30 icon-amber';
      case 'moderate':
        return 'bg-yellow-500/10 text-yellow-300 border-yellow-500/30 icon-yellow';
      case 'low':
        return 'bg-blue-500/10 text-blue-400 border-blue-500/30 icon-blue';
      default:
        return 'bg-slate-500/10 text-slate-400 border-slate-500/30 icon-slate';
    }
  };

  const getTagBadgeStyle = (tag: string) => {
    const t = tag.toLowerCase();
    if (t.includes('remote code') || t.includes('execution')) {
      return 'bg-rose-950/80 text-rose-300 border-rose-800/80 hover:bg-rose-900/90';
    }
    if (t.includes('privilege') || t.includes('escalation')) {
      return 'bg-amber-950/80 text-amber-300 border-amber-800/80 hover:bg-amber-900/90';
    }
    if (t.includes('buffer') || t.includes('overflow')) {
      return 'bg-purple-950/80 text-purple-300 border-purple-800/80 hover:bg-purple-900/90';
    }
    if (t.includes('denial') || t.includes('dos')) {
      return 'bg-yellow-950/80 text-yellow-300 border-yellow-800/80 hover:bg-yellow-900/90';
    }
    if (t.includes('disclosure') || t.includes('leak')) {
      return 'bg-blue-950/80 text-blue-300 border-blue-800/80 hover:bg-blue-900/90';
    }
    if (t.includes('bypass') || t.includes('traversal')) {
      return 'bg-indigo-950/80 text-indigo-300 border-indigo-800/80 hover:bg-indigo-900/90';
    }
    return 'bg-slate-950 text-cyan-300 border-slate-800 hover:bg-slate-800';
  };

  const formatDate = (d?: any) => {
    if (!d) return 'N/A';
    const timestamp = typeof d === 'object' && d.$date ? d.$date : typeof d === 'number' ? d : new Date(d).getTime();
    if (!timestamp || isNaN(timestamp)) return 'N/A';
    return new Date(timestamp).toLocaleDateString('en-US', {
      year: 'numeric',
      month: 'short',
      day: 'numeric'
    });
  };

  const pkgCount = advisory.pkglist?.packages?.length || 0;
  const cveCount = advisory.cves?.length || 0;
  const tags = advisory.vulnerabilityTags || ['System Security'];

  return (
    <div className="group relative bg-slate-900/70 hover:bg-slate-900 border border-slate-800 hover:border-slate-700/80 rounded-2xl p-5 transition-all duration-200 flex flex-col justify-between shadow-lg hover:shadow-cyan-950/20 space-y-4">
      <div>
        {/* Top Header */}
        <div className="flex items-start justify-between gap-2 mb-3">
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`inline-flex items-center space-x-1 px-2.5 py-1 text-xs font-semibold rounded-md border ${getSeverityStyle(
                advisory.severity
              )}`}
            >
              <ShieldAlert className="w-3.5 h-3.5" />
              <span>{advisory.severity || 'Unspecified'}</span>
            </span>

            <span className="px-2 py-0.5 text-xs font-medium bg-slate-800 text-slate-300 border border-slate-700 rounded-md">
              {advisory.os_dist || 'AlmaLinux'}
            </span>

            <span className="text-[11px] text-slate-500 font-mono">
              {formatDate(advisory.updated_date || advisory.issued_date)}
            </span>
          </div>

          {/* Quick Actions */}
          <div className="flex items-center space-x-1">
            <button
              onClick={(e) => {
                e.stopPropagation();
                onToggleCompare(advisory);
              }}
              className={`p-1.5 rounded-lg border text-xs transition-colors ${
                isSelectedForCompare
                  ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/50'
                  : 'bg-slate-800/60 text-slate-400 border-slate-700/50 hover:text-slate-200 hover:bg-slate-800'
              }`}
              title={isSelectedForCompare ? 'Remove from compare' : 'Add to compare'}
            >
              <Layers className="w-3.5 h-3.5" />
            </button>

            <button
              onClick={(e) => {
                e.stopPropagation();
                onToggleBookmark(advisory);
              }}
              className={`p-1.5 rounded-lg border text-xs transition-colors ${
                isBookmarked
                  ? 'bg-amber-500/20 text-amber-300 border-amber-500/50'
                  : 'bg-slate-800/60 text-slate-400 border-slate-700/50 hover:text-slate-200 hover:bg-slate-800'
              }`}
              title={isBookmarked ? 'Saved in Watchlist' : 'Save to Watchlist'}
            >
              <Bookmark className={`w-3.5 h-3.5 ${isBookmarked ? 'fill-amber-400 text-amber-400' : ''}`} />
            </button>
          </div>
        </div>

        {/* Title & Advisory ID */}
        <h3
          onClick={() => onSelect(advisory)}
          className="text-base font-semibold text-slate-100 hover:text-cyan-400 cursor-pointer transition-colors line-clamp-2 mb-2 group-hover:translate-x-0.5"
        >
          {advisory.title || advisory.updateinfo_id}
        </h3>

        <div className="font-mono text-xs text-cyan-400/90 mb-3 flex items-center space-x-2">
          <span>{advisory.updateinfo_id}</span>
          {advisory.type && (
            <span className="text-[10px] text-slate-500 uppercase tracking-wider bg-slate-950 px-1.5 py-0.5 rounded border border-slate-800">
              {advisory.type}
            </span>
          )}
        </div>

        {/* Clickable Vulnerability Tag Chips */}
        <div className="flex flex-wrap items-center gap-1.5 mb-3">
          {tags.map((tag) => (
            <button
              key={tag}
              onClick={(e) => {
                e.stopPropagation();
                if (onSelectTag) onSelectTag(tag);
              }}
              className={`px-2.5 py-1 text-[11px] font-bold rounded-lg border flex items-center space-x-1 transition-all ${getTagBadgeStyle(
                tag
              )}`}
              title={`Click to filter by ${tag}`}
            >
              <Tag className="w-3 h-3 text-cyan-400" />
              <span>{tag}</span>
            </button>
          ))}
        </div>

        {/* Summary */}
        <p className="text-xs text-slate-400 line-clamp-3 mb-2 leading-relaxed">
          {advisory.summary || advisory.description || 'No summary available for this advisory.'}
        </p>
      </div>

      {/* Footer Info */}
      <div className="pt-3 border-t border-slate-800/80 flex items-center justify-between">
        {/* CVE Tags & Packages info */}
        <div className="flex items-center space-x-3 text-xs text-slate-400">
          {cveCount > 0 ? (
            <div className="flex items-center space-x-1" title={`${cveCount} CVE references`}>
              <span className="font-semibold text-slate-300">{cveCount}</span>
              <span className="text-slate-500">CVE{cveCount > 1 ? 's' : ''}</span>
            </div>
          ) : (
            <span className="text-slate-600 text-[11px]">No CVE link</span>
          )}

          <div className="flex items-center space-x-1" title={`${pkgCount} RPM package fixes`}>
            <Package className="w-3.5 h-3.5 text-slate-500" />
            <span className="font-medium text-slate-300">{pkgCount}</span>
            <span className="text-slate-500 hidden sm:inline">pkg{pkgCount > 1 ? 's' : ''}</span>
          </div>
        </div>

        {/* View Details Button */}
        <button
          onClick={() => onSelect(advisory)}
          className="inline-flex items-center space-x-1.5 text-xs font-semibold text-cyan-400 hover:text-cyan-300 transition-colors"
        >
          <span>Inspect</span>
          <ExternalLink className="w-3.5 h-3.5" />
        </button>
      </div>
    </div>
  );
};
