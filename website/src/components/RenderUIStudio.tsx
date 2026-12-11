import React, { useState, useEffect } from 'react';
import {
  RenderLayout,
  RenderBlock,
  RenderAction,
  AdvisoryData,
  RenderChecklistBlock
} from '../types';
import { AdvisoryCard } from './AdvisoryCard';
import {
  Sparkles,
  Terminal,
  CheckCircle2,
  Copy,
  Check,
  ShieldAlert,
  Flame,
  AlertTriangle,
  ArrowRight,
  ExternalLink,
  Layers,
  Activity,
  Box,
  RefreshCw,
  Search,
  Code,
  Tag,
  CheckSquare,
  Square,
  Bookmark,
  Download
} from 'lucide-react';

interface RenderUIStudioProps {
  onSelectAdvisory: (advisory: AdvisoryData) => void;
  onFilterExplorer: (filter: { q?: string; severity?: string; tag?: string }) => void;
  onExportSbom: () => void;
  onToggleBookmark: (advisory: AdvisoryData) => void;
  bookmarkedIds: Set<string>;
  compareIds: Set<string>;
  onToggleCompare: (advisory: AdvisoryData) => void;
}

interface PresetItem {
  id: string;
  title: string;
  category: string;
  description: string;
  prompt: string;
}

export const RenderUIStudio: React.FC<RenderUIStudioProps> = ({
  onSelectAdvisory,
  onFilterExplorer,
  onExportSbom,
  onToggleBookmark,
  bookmarkedIds,
  compareIds,
  onToggleCompare
}) => {
  const [promptInput, setPromptInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [currentLayout, setCurrentLayout] = useState<RenderLayout | null>(null);
  const [presets, setPresets] = useState<PresetItem[]>([]);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [checklistState, setChecklistState] = useState<Record<string, boolean>>({});
  const [history, setHistory] = useState<Array<{ id: string; prompt: string; title: string }>>([]);

  // Fetch presets on load
  useEffect(() => {
    fetchPresets();
    // Default initial prompt
    generateFromPrompt('Generate an executive triage dashboard for Python 3.12 Remote Code Execution and path traversal vulnerabilities with automated DNF patching and verification commands.');
  }, []);

  const fetchPresets = async () => {
    try {
      const res = await fetch('/api/render/presets');
      const data = await res.json();
      setPresets(data || []);
    } catch (e) {
      console.error('Failed to load render presets', e);
    }
  };

  const generateFromPrompt = async (promptText: string) => {
    if (!promptText.trim()) return;
    setLoading(true);
    setError(null);
    setPromptInput(promptText);

    try {
      const res = await fetch('/api/render/generate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ prompt: promptText })
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data?.error || 'Failed to generate dynamic UI');
      }

      const layout: RenderLayout = data;
      setCurrentLayout(layout);

      // Add to prompt history
      setHistory(prev => {
        const filtered = prev.filter(h => h.prompt !== promptText);
        return [{ id: layout.id, prompt: promptText, title: layout.title }, ...filtered].slice(0, 5);
      });
    } catch (err: any) {
      setError(err?.message || 'Failed to generate dynamic UI');
    } finally {
      setLoading(false);
    }
  };

  const handleCopyText = (id: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const toggleChecklistItem = (itemId: string) => {
    setChecklistState(prev => ({
      ...prev,
      [itemId]: !prev[itemId]
    }));
  };

  const executeAction = (action: RenderAction) => {
    switch (action.type) {
      case 'filter_explorer':
        onFilterExplorer(action.payload || {});
        break;
      case 'export_sbom':
        onExportSbom();
        break;
      case 'copy_command':
        if (action.payload?.command) {
          handleCopyText(action.id, action.payload.command);
        }
        break;
      default:
        break;
    }
  };

  return (
    <div className="space-y-8 animate-in fade-in duration-300">
      
      {/* Hero Header */}
      <div className="relative bg-gradient-to-br from-slate-900 via-indigo-950/40 to-slate-900 border border-indigo-900/40 rounded-3xl p-6 sm:p-8 shadow-2xl overflow-hidden">
        <div className="absolute top-0 right-0 transform translate-x-12 -translate-y-12 w-80 h-80 bg-cyan-500/10 rounded-full blur-3xl pointer-events-none" />
        
        <div className="relative z-10 max-w-4xl space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <span className="px-3 py-1 text-xs font-extrabold uppercase tracking-widest bg-cyan-950 text-cyan-300 border border-cyan-800/60 rounded-full flex items-center space-x-1.5 shadow-sm">
              <Sparkles className="w-3.5 h-3.5 text-cyan-400" />
              <span>CVEDB Render</span>
            </span>
            <span className="text-xs text-slate-400 font-mono">
              Generative Dynamic UI Engine
            </span>
          </div>

          <h2 className="text-2xl sm:text-3xl font-black text-white tracking-tight">
            Generate Dynamic, Personalized UIs from Prompts
          </h2>
          <p className="text-xs sm:text-sm text-slate-300 leading-relaxed max-w-3xl">
            Create tailored security dashboards, incident response workflows, and compliance scorecards on demand without sacrificing reliability. Rendered strictly through predefined, predictable components and safe actions.
          </p>

          {/* Interactive Prompt Input Bar */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              generateFromPrompt(promptInput);
            }}
            className="flex flex-col sm:flex-row gap-3 pt-3"
          >
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-slate-400 absolute left-4 top-3.5" />
              <input
                type="text"
                placeholder="Describe the UI you want to render (e.g. 'Build an emergency triage view for glibc buffer overflow and Docker sockets')..."
                value={promptInput}
                onChange={(e) => setPromptInput(e.target.value)}
                className="w-full pl-11 pr-4 py-3 bg-slate-950 border border-slate-700/80 rounded-xl text-xs sm:text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500 shadow-inner transition-colors"
              />
            </div>
            <button
              type="submit"
              disabled={loading || !promptInput.trim()}
              className="px-6 py-3 bg-gradient-to-r from-blue-600 via-indigo-600 to-cyan-500 hover:from-blue-500 hover:to-cyan-400 text-white font-bold text-xs sm:text-sm rounded-xl shadow-lg shadow-cyan-500/20 flex items-center justify-center space-x-2 transition-all disabled:opacity-50"
            >
              {loading ? (
                <>
                  <RefreshCw className="w-4 h-4 animate-spin text-cyan-200" />
                  <span>Synthesizing UI...</span>
                </>
              ) : (
                <>
                  <Sparkles className="w-4 h-4 text-cyan-200" />
                  <span>Render UI</span>
                </>
              )}
            </button>
          </form>

          {/* Preset Prompts Chips */}
          <div className="pt-2 space-y-2">
            <div className="text-[11px] font-bold text-slate-400 uppercase tracking-wider flex items-center space-x-1.5">
              <span>Try Predefined Component Blueprints:</span>
            </div>
            <div className="flex flex-wrap gap-2">
              {presets.map((preset) => (
                <button
                  key={preset.id}
                  onClick={() => generateFromPrompt(preset.prompt)}
                  className="px-3 py-1.5 bg-slate-950/80 hover:bg-slate-900 border border-slate-800 hover:border-cyan-500/50 text-xs text-slate-300 hover:text-cyan-300 rounded-xl transition-all text-left flex items-center space-x-1.5 group shadow-sm"
                >
                  <Tag className="w-3 h-3 text-cyan-400 group-hover:scale-110 transition-transform" />
                  <span>{preset.title}</span>
                </button>
              ))}
            </div>
          </div>

          {/* Recent History */}
          {history.length > 1 && (
            <div className="flex items-center space-x-2 pt-1 text-xs text-slate-500 overflow-x-auto scrollbar-none">
              <span className="shrink-0 font-mono text-[10px] uppercase">Recent Prompts:</span>
              {history.map((h) => (
                <button
                  key={h.id}
                  onClick={() => generateFromPrompt(h.prompt)}
                  className="shrink-0 px-2.5 py-0.5 bg-slate-900/60 hover:bg-slate-900 border border-slate-800 rounded-md text-[11px] text-slate-400 hover:text-white truncate max-w-[200px]"
                  title={h.prompt}
                >
                  {h.title}
                </button>
              ))}
            </div>
          )}

        </div>
      </div>

      {/* Error Banner */}
      {error && !loading && (
        <div className="p-4 bg-rose-950/60 border border-rose-900/60 rounded-2xl text-xs sm:text-sm text-rose-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center space-x-2.5">
            <AlertTriangle className="w-5 h-5 text-rose-400 shrink-0" />
            <span>{error}</span>
          </div>
          <button
            onClick={() => generateFromPrompt(promptInput)}
            className="px-3.5 py-1.5 bg-rose-900/70 hover:bg-rose-800 text-white text-xs font-bold rounded-lg border border-rose-700/60 flex items-center space-x-1.5 self-start sm:self-auto"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Retry</span>
          </button>
        </div>
      )}

      {/* Render Output Workspace */}
      {loading ? (
        <div className="py-24 text-center space-y-4 bg-slate-900/40 border border-slate-800 rounded-3xl">
          <RefreshCw className="w-10 h-10 text-cyan-400 animate-spin mx-auto" />
          <div className="space-y-1">
            <h3 className="text-base font-bold text-slate-200">Generating Personalized UI Components...</h3>
            <p className="text-xs text-slate-400 max-w-md mx-auto">
              Synthesizing threat metrics, predefined action runners, and associated vulnerability errata records.
            </p>
          </div>
        </div>
      ) : currentLayout ? (
        <div className="space-y-6">
          
          {/* Generated UI Title Bar & Quick Actions */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 bg-slate-900/80 border border-slate-800 p-5 rounded-2xl shadow-xl">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="px-2.5 py-0.5 text-[10px] font-bold bg-blue-500/20 text-cyan-300 rounded border border-blue-500/30 font-mono">
                  RENDERED SPEC
                </span>
                <span className="text-xs text-slate-400 font-mono">
                  {new Date(currentLayout.generatedAt).toLocaleTimeString()}
                </span>
                {currentLayout.tags.map((t) => (
                  <span key={t} className="px-2 py-0.5 text-[10px] bg-slate-800 text-slate-300 rounded border border-slate-700">
                    {t}
                  </span>
                ))}
              </div>
              <h3 className="text-lg sm:text-xl font-bold text-white tracking-tight">
                {currentLayout.title}
              </h3>
              <p className="text-xs text-slate-400 leading-relaxed">
                {currentLayout.subtitle}
              </p>
            </div>

            {/* Predefined Quick Actions */}
            {currentLayout.quickActions && currentLayout.quickActions.length > 0 && (
              <div className="flex flex-wrap items-center gap-2">
                {currentLayout.quickActions.map((action) => (
                  <button
                    key={action.id}
                    onClick={() => executeAction(action)}
                    className={`px-3.5 py-2 rounded-xl text-xs font-semibold flex items-center space-x-1.5 transition-all shadow-md ${
                      action.variant === 'primary'
                        ? 'bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-500 hover:to-cyan-500 text-white'
                        : 'bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700'
                    }`}
                  >
                    {action.type === 'filter_explorer' && <Search className="w-3.5 h-3.5" />}
                    {action.type === 'export_sbom' && <Download className="w-3.5 h-3.5" />}
                    {action.type === 'copy_command' && <Copy className="w-3.5 h-3.5" />}
                    <span>{action.label}</span>
                  </button>
                ))}
              </div>
            )}
          </div>

          {/* Predefined Component Blocks */}
          <div className="space-y-6">
            {currentLayout.blocks.map((block, idx) => (
              <RenderBlockDispatcher
                key={idx}
                block={block}
                copiedId={copiedId}
                onCopy={handleCopyText}
                checklistState={checklistState}
                onToggleChecklist={toggleChecklistItem}
                onSelectAdvisory={onSelectAdvisory}
                bookmarkedIds={bookmarkedIds}
                onToggleBookmark={onToggleBookmark}
                compareIds={compareIds}
                onToggleCompare={onToggleCompare}
                onFilterExplorer={onFilterExplorer}
              />
            ))}
          </div>

        </div>
      ) : null}

    </div>
  );
};

// Dispatcher for safe, predictable predefined components
interface BlockDispatcherProps {
  block: RenderBlock;
  copiedId: string | null;
  onCopy: (id: string, text: string) => void;
  checklistState: Record<string, boolean>;
  onToggleChecklist: (id: string) => void;
  onSelectAdvisory: (advisory: AdvisoryData) => void;
  bookmarkedIds: Set<string>;
  onToggleBookmark: (advisory: AdvisoryData) => void;
  compareIds: Set<string>;
  onToggleCompare: (advisory: AdvisoryData) => void;
  onFilterExplorer: (filter: { q?: string; severity?: string; tag?: string }) => void;
}

const RenderBlockDispatcher: React.FC<BlockDispatcherProps> = ({
  block,
  copiedId,
  onCopy,
  checklistState,
  onToggleChecklist,
  onSelectAdvisory,
  bookmarkedIds,
  onToggleBookmark,
  compareIds,
  onToggleCompare,
  onFilterExplorer
}) => {
  switch (block.type) {
    case 'risk_banner':
      return (
        <div className="bg-gradient-to-r from-rose-950/40 via-slate-900 to-slate-900 border border-rose-900/50 rounded-2xl p-6 shadow-xl space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center space-x-2">
              <span className="p-2 bg-rose-500/20 text-rose-400 rounded-xl border border-rose-500/30">
                <ShieldAlert className="w-5 h-5" />
              </span>
              <div>
                <span className="text-[10px] font-bold uppercase tracking-wider text-rose-400">
                  Threat Impact Assessment
                </span>
                <h4 className="text-base font-bold text-white">{block.title}</h4>
              </div>
            </div>

            {block.threatScore && (
              <div className="px-3 py-1 bg-rose-950 text-rose-300 border border-rose-800 rounded-xl font-mono text-xs font-bold flex items-center space-x-1">
                <Flame className="w-3.5 h-3.5 text-rose-500 animate-pulse" />
                <span>CVSS Threat Score: {block.threatScore}</span>
              </div>
            )}
          </div>

          <p className="text-xs text-slate-300 leading-relaxed">{block.summary}</p>

          {block.impactHighlight && (
            <div className="p-3 bg-slate-950/80 rounded-xl border border-slate-800/80 text-xs text-amber-300 flex items-start space-x-2">
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
              <span><strong>Consequence:</strong> {block.impactHighlight}</span>
            </div>
          )}

          {block.cves && block.cves.length > 0 && (
            <div className="flex flex-wrap items-center gap-2 pt-1">
              <span className="text-xs text-slate-400 font-mono">Linked CVEs:</span>
              {block.cves.map((cve) => (
                <button
                  key={cve}
                  onClick={() => onFilterExplorer({ q: cve })}
                  className="px-2.5 py-1 bg-slate-950 hover:bg-slate-900 border border-slate-800 rounded-lg text-xs font-mono text-cyan-300 hover:text-cyan-200 flex items-center space-x-1 transition-colors"
                >
                  <span>{cve}</span>
                  <ExternalLink className="w-3 h-3 text-slate-500" />
                </button>
              ))}
            </div>
          )}
        </div>
      );

    case 'metric_grid':
      return (
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
          {block.metrics.map((m, i) => (
            <div key={i} className="bg-slate-900/90 border border-slate-800 rounded-2xl p-4 shadow-lg space-y-1">
              <span className="text-xs font-semibold text-slate-400">{m.label}</span>
              <div
                className={`text-xl sm:text-2xl font-black ${
                  m.tone === 'danger'
                    ? 'text-rose-400'
                    : m.tone === 'warning'
                    ? 'text-amber-400'
                    : m.tone === 'success'
                    ? 'text-emerald-400'
                    : 'text-cyan-400'
                }`}
              >
                {m.value}
              </div>
              {m.subtext && <p className="text-[11px] text-slate-500">{m.subtext}</p>}
            </div>
          ))}
        </div>
      );

    case 'action_runner':
      return (
        <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-6 shadow-xl space-y-4">
          <div className="flex items-center space-x-2 border-b border-slate-800 pb-3">
            <Terminal className="w-5 h-5 text-cyan-400" />
            <div>
              <h4 className="text-sm font-bold text-white">{block.title}</h4>
              {block.description && <p className="text-xs text-slate-400">{block.description}</p>}
            </div>
          </div>

          <div className="space-y-3">
            {block.commands.map((cmd) => (
              <div key={cmd.id} className="p-4 bg-slate-950 rounded-xl border border-slate-800 space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-bold text-slate-200">{cmd.label}</span>
                  <button
                    onClick={() => onCopy(cmd.id, cmd.command)}
                    className="flex items-center space-x-1.5 px-3 py-1 bg-slate-900 hover:bg-slate-800 text-xs font-semibold text-cyan-300 rounded-lg border border-slate-800 transition-colors"
                  >
                    {copiedId === cmd.id ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-emerald-400" />
                        <span className="text-emerald-300">Copied Command</span>
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5" />
                        <span>Copy Shell Script</span>
                      </>
                    )}
                  </button>
                </div>

                <pre className="p-3 bg-slate-900/90 rounded-lg text-xs font-mono text-cyan-300 overflow-x-auto border border-slate-800/80">
                  {cmd.command}
                </pre>

                {cmd.impactExplanation && (
                  <p className="text-[11px] text-slate-400 italic">
                    ℹ️ {cmd.impactExplanation}
                  </p>
                )}
              </div>
            ))}
          </div>
        </div>
      );

    case 'checklist':
      return (
        <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-6 shadow-xl space-y-4">
          <div className="flex items-center space-x-2 border-b border-slate-800 pb-3">
            <CheckCircle2 className="w-5 h-5 text-emerald-400" />
            <div>
              <h4 className="text-sm font-bold text-white">{block.title}</h4>
              {block.description && <p className="text-xs text-slate-400">{block.description}</p>}
            </div>
          </div>

          <div className="space-y-2">
            {block.items.map((item) => {
              const isChecked = !!checklistState[item.id];
              return (
                <div
                  key={item.id}
                  onClick={() => onToggleChecklist(item.id)}
                  className={`p-3.5 rounded-xl border cursor-pointer transition-all flex items-center justify-between ${
                    isChecked
                      ? 'bg-emerald-950/20 border-emerald-900/50 text-slate-400 line-through'
                      : 'bg-slate-950 border-slate-800 text-slate-200 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center space-x-3">
                    {isChecked ? (
                      <CheckSquare className="w-4 h-4 text-emerald-400 shrink-0" />
                    ) : (
                      <Square className="w-4 h-4 text-slate-500 shrink-0" />
                    )}
                    <span className="text-xs font-medium">{item.text}</span>
                  </div>

                  {item.priority && (
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                        item.priority === 'Critical'
                          ? 'bg-rose-500/10 text-rose-400 border-rose-500/30'
                          : item.priority === 'High'
                          ? 'bg-amber-500/10 text-amber-400 border-amber-500/30'
                          : 'bg-blue-500/10 text-blue-400 border-blue-500/30'
                      }`}
                    >
                      {item.priority}
                    </span>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      );

    case 'advisories_list':
      return (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h4 className="text-sm font-bold text-white">{block.title}</h4>
              {block.description && <p className="text-xs text-slate-400">{block.description}</p>}
            </div>
            <span className="text-xs text-slate-400 font-mono">
              {block.advisories.length} Identified Records
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
            {block.advisories.map((adv) => (
              <AdvisoryCard
                key={adv.updateinfo_id}
                advisory={adv}
                onSelect={onSelectAdvisory}
                isBookmarked={bookmarkedIds.has(adv.updateinfo_id)}
                onToggleBookmark={onToggleBookmark}
                isSelectedForCompare={compareIds.has(adv.updateinfo_id)}
                onToggleCompare={onToggleCompare}
                onSelectTag={(tag) => onFilterExplorer({ tag })}
              />
            ))}
          </div>
        </div>
      );

    case 'iac_card':
      return (
        <div className="bg-slate-900/90 border border-amber-900/40 rounded-2xl p-6 shadow-xl space-y-3">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <div className="flex items-center space-x-2">
              <Box className="w-5 h-5 text-amber-400" />
              <div>
                <span className="text-[10px] font-bold text-amber-400 uppercase tracking-wider">
                  {block.provider} Infrastructure as Code Fix
                </span>
                <h4 className="text-sm font-bold text-white">{block.title}</h4>
              </div>
            </div>
            <button
              onClick={() => onCopy(block.title, block.code)}
              className="flex items-center space-x-1 px-3 py-1 bg-slate-950 hover:bg-slate-800 border border-slate-800 rounded-lg text-xs font-semibold text-cyan-300"
            >
              {copiedId === block.title ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copiedId === block.title ? 'Copied' : 'Copy IaC'}</span>
            </button>
          </div>

          <pre className="p-4 bg-slate-950 rounded-xl text-xs font-mono text-cyan-200 overflow-x-auto border border-slate-800">
            {block.code}
          </pre>

          {block.remediationNote && (
            <p className="text-xs text-slate-300 leading-relaxed">
              <strong>Hardening Strategy:</strong> {block.remediationNote}
            </p>
          )}
        </div>
      );

    case 'recommendations':
      return (
        <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-6 shadow-xl space-y-3">
          <h4 className="text-sm font-bold text-white flex items-center space-x-2">
            <Activity className="w-4 h-4 text-cyan-400" />
            <span>{block.title}</span>
          </h4>
          <ul className="space-y-2 text-xs text-slate-300 list-disc list-inside">
            {block.bulletPoints.map((pt, i) => (
              <li key={i} className="leading-relaxed">
                {pt}
              </li>
            ))}
          </ul>
        </div>
      );

    default:
      return null;
  }
};
