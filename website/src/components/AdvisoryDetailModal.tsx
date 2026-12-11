import React, { useState } from 'react';
import { AdvisoryData, AdvisoryReference } from '../types';
import { CvssD3Visualizer } from './CvssD3Visualizer';
import { X, ShieldAlert, Package, ExternalLink, Bot, Loader2, Sparkles, Check, Copy, Terminal, Calendar, ShieldCheck, Link2, FileText, CheckCircle2, Lock, Cpu, AlertTriangle } from 'lucide-react';

interface AdvisoryDetailModalProps {
  advisory: AdvisoryData | null;
  onClose: () => void;
  isBookmarked: boolean;
  onToggleBookmark: (advisory: AdvisoryData) => void;
}

export const AdvisoryDetailModal: React.FC<AdvisoryDetailModalProps> = ({
  advisory,
  onClose,
  isBookmarked,
  onToggleBookmark
}) => {
  const [aiAnalysis, setAiAnalysis] = useState<string | null>(null);
  const [loadingAi, setLoadingAi] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [customQuestion, setCustomQuestion] = useState('');
  const [copiedScript, setCopiedScript] = useState(false);

  if (!advisory) return null;

  const formatDate = (d?: any) => {
    if (!d) return 'N/A';
    const timestamp = typeof d === 'object' && d.$date ? d.$date : typeof d === 'number' ? d : new Date(d).getTime();
    if (!timestamp || isNaN(timestamp)) return 'N/A';
    return new Date(timestamp).toLocaleDateString('en-US', {
      weekday: 'short',
      year: 'numeric',
      month: 'short',
      day: 'numeric'
    });
  };

  const handleGenerateAiPlan = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    setLoadingAi(true);
    setAiError(null);

    try {
      const res = await fetch('/api/ai/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          advisory,
          userQuery: customQuestion.trim() || undefined
        })
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to generate AI analysis');
      }

      setAiAnalysis(data.analysis);
    } catch (err: any) {
      setAiError(err.message || 'An error occurred during AI analysis');
    } finally {
      setLoadingAi(false);
    }
  };

  const generateDnfCommand = () => {
    if (!advisory.pkglist?.packages || advisory.pkglist.packages.length === 0) {
      return `dnf update --advisory ${advisory.updateinfo_id}`;
    }
    const pkgNames = Array.from(new Set(advisory.pkglist.packages.map(p => p.name))).join(' ');
    return `dnf update ${pkgNames} -y`;
  };

  const handleCopyCommand = () => {
    navigator.clipboard.writeText(generateDnfCommand());
    setCopiedScript(true);
    setTimeout(() => setCopiedScript(false), 2000);
  };

  const cvssVectorMatch = (advisory.summary || advisory.description || '').match(/CVSS:3\.[01]\/[A-Z0-9:/]+/i);
  const vectorStr = cvssVectorMatch ? cvssVectorMatch[0] : undefined;

  // Prevention steps based on category or general enterprise hardening
  const preventionSteps = [
    { title: 'Automated Package Patching', desc: 'Enable `dnf-automatic` or unattended security updates to apply errata releases automatically.' },
    { title: 'SELinux / Mandatory Access Control', desc: 'Ensure SELinux is set to `Enforcing` mode to restrict process capability bounds if exploited.' },
    { title: 'Container Image Vulnerability Scanning', desc: 'Integrate Trivy / Grype SAST scanning in your CI/CD pipeline before deploying to production.' },
    { title: 'Least Privilege Service Sandboxing', desc: 'Configure systemd unit hardening flags (`ProtectSystem=strict`, `PrivateTmp=true`, `NoNewPrivileges=true`).' },
    { title: 'Network Segmentation & Firewall Rules', desc: 'Restrict inbound network access using `firewalld` to only trusted internal subnet IP ranges.' }
  ];

  return (
    <div className="fixed inset-0 z-50 overflow-y-auto bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4 sm:p-6 animate-in fade-in duration-200">
      <div className="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-4xl max-h-[90vh] flex flex-col shadow-2xl shadow-cyan-950/30 overflow-hidden">
        
        {/* Modal Header */}
        <div className="p-6 border-b border-slate-800 flex items-start justify-between bg-slate-950/50">
          <div className="space-y-1.5 pr-6">
            <div className="flex flex-wrap items-center gap-2">
              <span className="px-2.5 py-0.5 text-xs font-bold rounded-md bg-rose-500/10 text-rose-400 border border-rose-500/30 flex items-center space-x-1">
                <ShieldAlert className="w-3.5 h-3.5" />
                <span>{advisory.severity || 'Important'}</span>
              </span>
              <span className="px-2.5 py-0.5 text-xs font-semibold bg-cyan-950 text-cyan-300 border border-cyan-800/60 rounded-md">
                {advisory.os_dist || 'AlmaLinux'}
              </span>
              <span className="font-mono text-xs text-slate-400 flex items-center space-x-1">
                <Calendar className="w-3.5 h-3.5" />
                <span>Updated: {formatDate(advisory.updated_date || advisory.issued_date)}</span>
              </span>
            </div>

            <h2 className="text-xl font-bold text-slate-100">{advisory.title || advisory.updateinfo_id}</h2>
            <div className="font-mono text-xs text-cyan-400">{advisory.updateinfo_id}</div>
          </div>

          <div className="flex items-center space-x-2">
            <button
              onClick={() => onToggleBookmark(advisory)}
              className={`p-2 rounded-lg border text-xs transition-colors ${
                isBookmarked
                  ? 'bg-amber-500/20 text-amber-300 border-amber-500/50'
                  : 'bg-slate-800 text-slate-400 border-slate-700 hover:text-slate-200'
              }`}
            >
              {isBookmarked ? 'Bookmarked' : 'Bookmark'}
            </button>
            <button
              onClick={onClose}
              className="p-2 text-slate-400 hover:text-white rounded-lg hover:bg-slate-800 transition-colors"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        {/* Modal Body */}
        <div className="p-6 overflow-y-auto space-y-6 flex-1">
          
          {/* D3 CVSS Vector Visualizer */}
          <CvssD3Visualizer vectorString={vectorStr} severity={advisory.severity} />

          {/* Quick Patch Banner */}
          <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center space-x-3">
              <div className="p-2.5 bg-blue-500/10 rounded-lg text-cyan-400">
                <Terminal className="w-5 h-5" />
              </div>
              <div>
                <div className="text-xs font-semibold text-slate-200">Recommended DNF Patch Command</div>
                <div className="font-mono text-xs text-cyan-300 mt-0.5">{generateDnfCommand()}</div>
              </div>
            </div>
            <button
              onClick={handleCopyCommand}
              className="flex items-center justify-center space-x-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200 rounded-lg transition-colors border border-slate-700"
            >
              {copiedScript ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copiedScript ? 'Copied' : 'Copy Shell Fix'}</span>
            </button>
          </div>

          {/* How to Prevent (Prevention & Hardening Checklist) */}
          <div className="bg-gradient-to-br from-slate-950 via-emerald-950/20 to-slate-950 p-5 rounded-2xl border border-emerald-900/40 space-y-3">
            <div className="flex items-center space-x-2 border-b border-emerald-900/30 pb-2">
              <ShieldCheck className="w-5 h-5 text-emerald-400" />
              <h3 className="text-sm font-bold text-slate-100">How to Prevent & Enterprise Hardening Guidelines</h3>
            </div>
            
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {preventionSteps.map((step, idx) => (
                <div key={idx} className="p-3 bg-slate-900/90 rounded-xl border border-slate-800/80 space-y-1">
                  <div className="flex items-center space-x-1.5 text-xs font-bold text-emerald-300">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                    <span>{step.title}</span>
                  </div>
                  <p className="text-[11px] text-slate-400 leading-snug">{step.desc}</p>
                </div>
              ))}
            </div>
          </div>

          {/* AI Security Analyzer Section */}
          <div className="bg-gradient-to-br from-slate-950 via-indigo-950/20 to-slate-950 p-5 rounded-xl border border-indigo-900/40">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center space-x-2">
                <Bot className="w-5 h-5 text-cyan-400" />
                <h3 className="text-sm font-bold text-slate-100">AI Threat Intelligence & Prevention Action Plan</h3>
                <span className="px-2 py-0.5 text-[10px] font-bold bg-indigo-500/20 text-indigo-300 rounded border border-indigo-500/30">
                  Gemini 4 Hydrogen
                </span>
              </div>
            </div>

            {!aiAnalysis && !loadingAi && (
              <form onSubmit={handleGenerateAiPlan} className="space-y-3">
                <input
                  type="text"
                  placeholder="Optional: Ask specific questions (e.g., How to prevent this flaw in CI/CD? Is Python web app affected?)"
                  value={customQuestion}
                  onChange={(e) => setCustomQuestion(e.target.value)}
                  className="w-full px-3.5 py-2 bg-slate-900 border border-slate-800 rounded-lg text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-indigo-500"
                />
                <button
                  type="submit"
                  className="w-full py-2.5 bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-500 hover:to-indigo-500 text-white text-xs font-semibold rounded-lg shadow-md flex items-center justify-center space-x-2 transition-all"
                >
                  <Sparkles className="w-4 h-4 text-cyan-300 animate-spin" />
                  <span>Generate Deep AI Intelligence Report & Prevention Steps</span>
                </button>
              </form>
            )}

            {loadingAi && (
              <div className="py-8 text-center space-y-3">
                <Loader2 className="w-8 h-8 text-cyan-400 animate-spin mx-auto" />
                <p className="text-xs text-slate-400">
                  Synthesizing threat vector, exploit severity, and prevention strategy...
                </p>
              </div>
            )}

            {aiError && (
              <div className="p-3 bg-rose-950/50 border border-rose-900/60 rounded-lg text-xs text-rose-300">
                {aiError}
              </div>
            )}

            {aiAnalysis && (
              <div className="space-y-3 pt-2">
                <div className="prose prose-invert max-w-none text-xs text-slate-300 leading-relaxed bg-slate-900/90 p-4 rounded-xl border border-slate-800 whitespace-pre-wrap font-sans">
                  {aiAnalysis}
                </div>
                <div className="flex justify-end">
                  <button
                    onClick={() => setAiAnalysis(null)}
                    className="text-xs text-slate-400 hover:text-cyan-300 underline"
                  >
                    Re-analyze with new question
                  </button>
                </div>
              </div>
            )}
          </div>

          {/* Description & Summary */}
          <div className="space-y-2">
            <h3 className="text-sm font-semibold text-slate-200">Advisory Description & Impact</h3>
            <div className="p-4 bg-slate-950/60 rounded-xl border border-slate-800 text-xs text-slate-300 whitespace-pre-wrap leading-relaxed">
              {advisory.description || advisory.summary || 'No detailed description available.'}
            </div>
          </div>

          {/* External References & Bulletins */}
          {advisory.references && advisory.references.length > 0 && (
            <div className="space-y-3">
              <div className="flex items-center space-x-2">
                <Link2 className="w-4 h-4 text-cyan-400" />
                <h3 className="text-sm font-semibold text-slate-200">External References & Security Bulletins ({advisory.references.length})</h3>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 max-h-56 overflow-y-auto pr-1">
                {advisory.references.map((ref, idx) => (
                  <a
                    key={idx}
                    href={ref.href}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="p-2.5 bg-slate-950 hover:bg-slate-900 border border-slate-800 rounded-xl text-xs flex items-center justify-between group transition-colors"
                  >
                    <div className="space-y-0.5 truncate pr-2">
                      <div className="flex items-center space-x-1.5">
                        <span className="px-1.5 py-0.2 text-[9px] uppercase font-bold bg-cyan-950 text-cyan-300 rounded border border-cyan-800/60">
                          {ref.type || 'ref'}
                        </span>
                        <span className="font-mono text-xs font-bold text-slate-200 group-hover:text-cyan-300 transition-colors">
                          {ref.id || ref.title || 'Reference Link'}
                        </span>
                      </div>
                      {ref.title && ref.title !== ref.id && (
                        <div className="text-[11px] text-slate-400 truncate">{ref.title}</div>
                      )}
                    </div>
                    <ExternalLink className="w-3.5 h-3.5 text-slate-500 group-hover:text-cyan-400 transition-colors shrink-0" />
                  </a>
                ))}
              </div>
            </div>
          )}

          {/* Affected Packages Table */}
          {advisory.pkglist?.packages && advisory.pkglist.packages.length > 0 && (
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-slate-200 flex items-center space-x-2">
                  <Package className="w-4 h-4 text-cyan-400" />
                  <span>Affected RPM Packages ({advisory.pkglist.packages.length})</span>
                </h3>
              </div>
              <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-950/50">
                <table className="w-full text-left text-xs text-slate-300">
                  <thead className="bg-slate-900/80 text-slate-400 border-b border-slate-800 font-mono">
                    <tr>
                      <th className="p-3">Package Name</th>
                      <th className="p-3">Version</th>
                      <th className="p-3">Release</th>
                      <th className="p-3">Architecture</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60 font-mono">
                    {advisory.pkglist.packages.map((pkg, idx) => (
                      <tr key={idx} className="hover:bg-slate-900/40">
                        <td className="p-3 font-semibold text-white">{pkg.name}</td>
                        <td className="p-3 text-cyan-300">{pkg.version}</td>
                        <td className="p-3 text-slate-400">{pkg.release}</td>
                        <td className="p-3 text-slate-400">{pkg.arch || 'noarch'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Solution & Mitigation Notes */}
          {advisory.solution && (
            <div className="space-y-2">
              <h3 className="text-sm font-semibold text-slate-200">Vendor Recommended Solution</h3>
              <div className="p-4 bg-slate-950/60 rounded-xl border border-slate-800 text-xs text-slate-300 whitespace-pre-wrap leading-relaxed font-mono">
                {advisory.solution}
              </div>
            </div>
          )}

        </div>

        {/* Modal Footer */}
        <div className="p-4 border-t border-slate-800 bg-slate-950/80 flex items-center justify-between">
          <div className="text-xs text-slate-500 font-mono">
            {advisory.rights || 'AlmaLinux Security Advisory'}
          </div>
          <button
            onClick={onClose}
            className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-slate-200 rounded-lg transition-colors"
          >
            Close Window
          </button>
        </div>

      </div>
    </div>
  );
};
