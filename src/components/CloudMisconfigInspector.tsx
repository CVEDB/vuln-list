import React, { useState, useEffect } from 'react';
import { CloudMisconfigRule } from '../types';
import { ShieldCheck, Cloud, Copy, Check, Terminal, Code, Filter, ExternalLink } from 'lucide-react';

export const CloudMisconfigInspector: React.FC = () => {
  const [rules, setRules] = useState<CloudMisconfigRule[]>([]);
  const [selectedProvider, setSelectedProvider] = useState<string>('all');
  const [loading, setLoading] = useState<boolean>(true);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  useEffect(() => {
    fetchRules();
  }, [selectedProvider]);

  const fetchRules = async () => {
    setLoading(true);
    try {
      const res = await fetch(`/api/misconfigurations?provider=${selectedProvider}`);
      const data = await res.json();
      setRules(data || []);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  const handleCopyIaC = (id: string, code: string) => {
    navigator.clipboard.writeText(code);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  return (
    <div className="space-y-6 animate-in fade-in duration-300">
      
      {/* Header Banner */}
      <div className="bg-gradient-to-r from-slate-900 via-amber-950/40 to-slate-900 border border-amber-900/50 rounded-2xl p-6 sm:p-8 shadow-2xl flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="space-y-2 max-w-2xl">
          <div className="flex items-center space-x-2">
            <div className="p-2 bg-amber-500/20 text-amber-400 rounded-lg border border-amber-500/30">
              <Cloud className="w-6 h-6" />
            </div>
            <h2 className="text-xl sm:text-2xl font-black text-white tracking-tight">
              Cloud & IaC Misconfigurations Intelligence
            </h2>
          </div>
          <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
            Leading database of cloud infrastructure security misconfigurations across AWS, GCP, Azure, Kubernetes, and Docker containers.
          </p>
        </div>

        {/* Provider Filter */}
        <div className="flex items-center space-x-2 bg-slate-950 p-2 rounded-xl border border-slate-800">
          <Filter className="w-4 h-4 text-amber-400" />
          <span className="text-xs text-slate-400 font-medium">Provider:</span>
          <select
            value={selectedProvider}
            onChange={(e) => setSelectedProvider(e.target.value)}
            className="bg-slate-900 text-xs text-slate-100 font-bold border border-slate-800 rounded-lg px-3 py-1.5 focus:outline-none focus:border-amber-500"
          >
            <option value="all">All Providers</option>
            <option value="AWS">AWS</option>
            <option value="Kubernetes">Kubernetes</option>
            <option value="Docker">Docker</option>
            <option value="GCP">GCP</option>
            <option value="Azure">Azure</option>
          </select>
        </div>
      </div>

      {/* Rules List */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
        {rules.map((rule) => (
          <div
            key={rule.id}
            className="bg-slate-900/90 border border-slate-800 hover:border-slate-700/80 rounded-2xl p-6 space-y-4 shadow-xl flex flex-col justify-between"
          >
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs font-bold text-amber-400">{rule.id}</span>
                <div className="flex items-center space-x-2">
                  <span className="px-2 py-0.5 text-xs font-semibold bg-slate-800 text-slate-300 rounded border border-slate-700">
                    {rule.provider}
                  </span>
                  <span
                    className={`px-2 py-0.5 text-xs font-bold rounded border ${
                      rule.severity === 'Critical'
                        ? 'bg-rose-500/10 text-rose-400 border-rose-500/30'
                        : 'bg-amber-500/10 text-amber-400 border-amber-500/30'
                    }`}
                  >
                    {rule.severity}
                  </span>
                </div>
              </div>

              <h3 className="text-base font-bold text-white">{rule.title}</h3>
              <p className="text-xs text-slate-300 leading-relaxed">{rule.description}</p>

              {/* Remediation Note */}
              <div className="p-3 bg-slate-950/80 rounded-xl border border-slate-800/80 space-y-1">
                <div className="text-[11px] font-bold text-emerald-400 uppercase tracking-wider flex items-center space-x-1">
                  <ShieldCheck className="w-3.5 h-3.5" />
                  <span>How to Prevent & Remediation Strategy</span>
                </div>
                <div className="text-xs text-slate-300 leading-relaxed">{rule.remediation}</div>
              </div>

              {/* References & CIS Benchmarks */}
              <div className="p-2.5 bg-slate-950/50 rounded-xl border border-slate-800/60 flex items-center justify-between text-[11px] text-slate-400 font-mono">
                <div className="flex items-center space-x-1.5">
                  <ExternalLink className="w-3.5 h-3.5 text-amber-400" />
                  <span>CIS Benchmark & NIST SP 800-53 Aligned</span>
                </div>
                <a
                  href={`https://docs.aws.amazon.com/search/doc-search.html?searchQuery=${encodeURIComponent(rule.title)}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-cyan-400 hover:underline flex items-center space-x-1"
                >
                  <span>Doc Reference</span>
                  <ExternalLink className="w-3 h-3" />
                </a>
              </div>

              {/* Sample IaC snippet */}
              <div className="space-y-1">
                <div className="flex items-center justify-between text-[11px] text-slate-400 font-mono">
                  <span>Sample Secure IaC Configuration</span>
                  <button
                    onClick={() => handleCopyIaC(rule.id, rule.sampleIaC)}
                    className="flex items-center space-x-1 text-cyan-400 hover:text-cyan-300"
                  >
                    {copiedId === rule.id ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                    <span>{copiedId === rule.id ? 'Copied' : 'Copy IaC'}</span>
                  </button>
                </div>
                <pre className="p-3 bg-slate-950 rounded-xl border border-slate-800 text-[11px] font-mono text-cyan-200 overflow-x-auto">
                  {rule.sampleIaC}
                </pre>
              </div>
            </div>
          </div>
        ))}
      </div>

    </div>
  );
};
