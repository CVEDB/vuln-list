import React, { useState } from 'react';
import { Bot, Sparkles, Search, Loader2, ShieldCheck, Terminal, Cpu, ArrowRight, AlertCircle } from 'lucide-react';
import { AdvisoryData } from '../types';

interface AiSecurityAssistantProps {
  onSelectAdvisory: (adv: AdvisoryData) => void;
}

export const AiSecurityAssistant: React.FC<AiSecurityAssistantProps> = ({ onSelectAdvisory }) => {
  const [queryCve, setQueryCve] = useState('');
  const [report, setReport] = useState<string | null>(null);
  const [localMatches, setLocalMatches] = useState<AdvisoryData[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const presetQueries = [
    'CVE-2025-4435',
    'CVE-2024-12718',
    'CVE-2025-4138',
    'python3.12 security vulnerabilities',
    'glibc buffer overflow patch instructions'
  ];

  const handleSearch = async (cveToSearch?: string) => {
    const target = (cveToSearch || queryCve).trim();
    if (!target) return;

    setLoading(true);
    setError(null);
    setReport(null);
    setLocalMatches([]);

    try {
      const res = await fetch('/api/ai/cve-lookup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ cveId: target })
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to lookup CVE intelligence');
      }

      setReport(data.report);
      setLocalMatches(data.matchingAdvisories || []);
    } catch (err: any) {
      setError(err.message || 'An error occurred during AI search');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6 animate-in fade-in duration-300">
      
      {/* Banner */}
      <div className="relative bg-gradient-to-r from-slate-900 via-indigo-950/60 to-slate-900 border border-indigo-900/50 rounded-2xl p-6 sm:p-8 shadow-2xl overflow-hidden">
        <div className="absolute top-0 right-0 transform translate-x-12 -translate-y-12 w-64 h-64 bg-cyan-500/10 rounded-full blur-3xl pointer-events-none" />
        
        <div className="relative z-10 max-w-3xl space-y-4">
          <div className="flex items-center space-x-2">
            <div className="p-2 bg-indigo-500/20 text-indigo-300 rounded-lg border border-indigo-500/30">
              <Bot className="w-6 h-6 text-cyan-400" />
            </div>
            <h2 className="text-xl sm:text-2xl font-black text-white tracking-tight">
              AI Vulnerability Intelligence Advisor
            </h2>
            <span className="px-2.5 py-0.5 text-xs font-bold bg-indigo-500/20 text-indigo-300 rounded-full border border-indigo-500/30">
              Gemini 4 Hydrogen Powered
            </span>
          </div>

          <p className="text-sm text-slate-300 leading-relaxed">
            Query any CVE ID or security vulnerability term to generate an instant enterprise threat vector report, CVSS score estimate, affected subsystem analysis, and executable Linux patch scripts.
          </p>

          {/* Search Box */}
          <div className="flex flex-col sm:flex-row gap-3 pt-2">
            <div className="relative flex-1">
              <Search className="w-5 h-5 text-slate-400 absolute left-3.5 top-3.5" />
              <input
                type="text"
                placeholder="Enter CVE ID (e.g. CVE-2025-4435) or vulnerability topic..."
                value={queryCve}
                onChange={(e) => setQueryCve(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && handleSearch()}
                className="w-full pl-11 pr-4 py-3 bg-slate-950 border border-slate-700/80 rounded-xl text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500 shadow-inner"
              />
            </div>
            <button
              onClick={() => handleSearch()}
              disabled={loading}
              className="px-6 py-3 bg-gradient-to-r from-blue-600 via-indigo-600 to-cyan-600 hover:from-blue-500 hover:to-cyan-500 text-white font-semibold text-sm rounded-xl shadow-lg shadow-indigo-500/20 flex items-center justify-center space-x-2 transition-all disabled:opacity-50"
            >
              {loading ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>Analyzing...</span>
                </>
              ) : (
                <>
                  <Sparkles className="w-4 h-4 text-cyan-200" />
                  <span>Analyze CVE</span>
                </>
              )}
            </button>
          </div>

          {/* Quick Preset Chips */}
          <div className="flex flex-wrap items-center gap-2 pt-1">
            <span className="text-xs text-slate-400 font-medium">Quick Prompts:</span>
            {presetQueries.map((preset) => (
              <button
                key={preset}
                onClick={() => {
                  setQueryCve(preset);
                  handleSearch(preset);
                }}
                className="px-2.5 py-1 bg-slate-950/80 hover:bg-slate-900 border border-slate-800 text-xs text-cyan-300 rounded-lg transition-colors font-mono"
              >
                {preset}
              </button>
            ))}
          </div>

        </div>
      </div>

      {/* Error Message */}
      {error && (
        <div className="p-4 bg-rose-950/60 border border-rose-900/60 rounded-xl text-sm text-rose-300 flex items-center space-x-2">
          <AlertCircle className="w-5 h-5 text-rose-400 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Local Dataset Matching Advisories */}
      {localMatches.length > 0 && (
        <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-6 space-y-3">
          <div className="flex items-center space-x-2">
            <ShieldCheck className="w-5 h-5 text-emerald-400" />
            <h3 className="text-sm font-bold text-slate-100">
              Matched Advisories in Local Dataset ({localMatches.length})
            </h3>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {localMatches.map((adv) => (
              <div
                key={adv.updateinfo_id}
                onClick={() => onSelectAdvisory(adv)}
                className="p-4 bg-slate-950 hover:bg-slate-900 border border-slate-800 rounded-xl cursor-pointer transition-colors flex items-center justify-between group"
              >
                <div>
                  <div className="font-mono text-xs text-cyan-400 font-bold">{adv.updateinfo_id}</div>
                  <div className="text-xs text-slate-200 font-medium line-clamp-1">{adv.title}</div>
                  <div className="text-[11px] text-slate-500 mt-1">{adv.os_dist || 'AlmaLinux'}</div>
                </div>
                <ArrowRight className="w-4 h-4 text-slate-500 group-hover:text-cyan-400 group-hover:translate-x-1 transition-all" />
              </div>
            ))}
          </div>
        </div>
      )}

      {/* AI Generated Intelligence Report */}
      {report && (
        <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-6 sm:p-8 space-y-4 shadow-xl">
          <div className="flex items-center justify-between border-b border-slate-800 pb-4">
            <div className="flex items-center space-x-2">
              <Cpu className="w-5 h-5 text-cyan-400" />
              <h3 className="text-base font-bold text-slate-100">AI Threat Report Output</h3>
            </div>
            <span className="text-xs font-mono text-slate-400">Generated via Gemini 4 Hydrogen</span>
          </div>

          <div className="prose prose-invert max-w-none text-xs sm:text-sm text-slate-200 leading-relaxed font-sans whitespace-pre-wrap bg-slate-950 p-6 rounded-xl border border-slate-800/80">
            {report}
          </div>
        </div>
      )}

    </div>
  );
};
