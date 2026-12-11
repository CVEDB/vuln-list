import React, { useState, useEffect } from 'react';
import {
  Database,
  FileJson,
  ShieldAlert,
  Flame,
  BookOpen,
  ExternalLink,
  RefreshCw,
  Sparkles,
  Filter,
  Search,
  CheckCircle2,
  AlertCircle,
  Copy,
  Check,
  Code,
  ArrowRight,
  Layers,
  Terminal,
  Activity,
  ShieldCheck,
  Clock,
  Play
} from 'lucide-react';
import {
  CVEDB_FEEDS,
  CVEDB_LAST_UPDATED_SNAPSHOT,
  CVEDB_SAMPLE_PRESETS,
  detectCvedbFormat
} from '../security/cvedbIntegration';
import type { CvedbFeedMeta, NormalizedVulnerability, CweDefinition } from '../security/vulnerabilityModel';

interface CvedbIntegrationHubProps {
  onNavigateSlug?: (slug: string) => void;
  onSelectAdvisory?: (vulnId: string) => void;
}

export const CvedbIntegrationHub: React.FC<CvedbIntegrationHubProps> = ({
  onNavigateSlug,
  onSelectAdvisory
}) => {
  const [activeSubTab, setActiveSubTab] = useState<'architecture' | 'importer' | 'kevc' | 'cwe' | 'sync'>('architecture');
  const [selectedCategory, setSelectedCategory] = useState<string>('all');
  const [feedSearch, setFeedSearch] = useState<string>('');
  
  // Importer state
  const [selectedPresetId, setSelectedPresetId] = useState<string>('nvd-cve-2023-0001');
  const [jsonInput, setJsonInput] = useState<string>(
    JSON.stringify(CVEDB_SAMPLE_PRESETS[0].json, null, 2)
  );
  const [detection, setDetection] = useState<any>(null);
  const [isIngesting, setIsIngesting] = useState<boolean>(false);
  const [ingestResult, setIngestResult] = useState<any>(null);
  const [copied, setCopied] = useState<boolean>(false);

  // KEV state
  const [kevList, setKevList] = useState<NormalizedVulnerability[]>([]);
  const [kevLoading, setKevLoading] = useState<boolean>(false);
  const [kevSearch, setKevSearch] = useState<string>('');

  // CWE state
  const [cweList, setCweList] = useState<CweDefinition[]>([]);
  const [cweLoading, setCweLoading] = useState<boolean>(false);
  const [cweSearch, setCweSearch] = useState<string>('');
  const [selectedCwe, setSelectedCwe] = useState<CweDefinition | null>(null);

  // Remote Sync state
  const [syncPath, setSyncPath] = useState<string>('nvd/2023/CVE-2023-0001.json');
  const [isSyncing, setIsSyncing] = useState<boolean>(false);
  const [syncResult, setSyncResult] = useState<any>(null);

  // Detect format live on JSON change
  useEffect(() => {
    try {
      const parsed = JSON.parse(jsonInput);
      const det = detectCvedbFormat(parsed);
      setDetection(det);
    } catch {
      setDetection({ format: 'invalid', confidence: 0, label: 'Invalid JSON Syntax' });
    }
  }, [jsonInput]);

  // Load KEV list when switching to KEV tab
  useEffect(() => {
    if (activeSubTab === 'kevc') {
      loadKevc();
    } else if (activeSubTab === 'cwe') {
      loadCwes();
    }
  }, [activeSubTab]);

  const loadKevc = async () => {
    setKevLoading(true);
    try {
      const res = await fetch('/api/cvedb/kevc');
      if (res.ok) {
        const json = await res.json();
        setKevList(json.data || []);
      }
    } catch (e) {
      console.error('Failed to load KEV list', e);
    } finally {
      setKevLoading(false);
    }
  };

  const loadCwes = async () => {
    setCweLoading(true);
    try {
      const res = await fetch('/api/cvedb/cwe');
      if (res.ok) {
        const json = await res.json();
        setCweList(json.data || []);
        if (json.data?.length > 0 && !selectedCwe) {
          setSelectedCwe(json.data[0]);
        }
      }
    } catch (e) {
      console.error('Failed to load CWE list', e);
    } finally {
      setCweLoading(false);
    }
  };

  const handleSelectPreset = (presetId: string) => {
    setSelectedPresetId(presetId);
    const found = CVEDB_SAMPLE_PRESETS.find(p => p.id === presetId);
    if (found) {
      setJsonInput(JSON.stringify(found.json, null, 2));
      setIngestResult(null);
    }
  };

  const handleIngestJson = async () => {
    setIsIngesting(true);
    setIngestResult(null);
    try {
      const parsed = JSON.parse(jsonInput);
      const res = await fetch('/api/cvedb/import', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(parsed)
      });
      const data = await res.json();
      setIngestResult(data);
    } catch (err: any) {
      setIngestResult({ error: err.message || 'Network or parse error during ingestion' });
    } finally {
      setIsIngesting(false);
    }
  };

  const handleSyncRemote = async () => {
    if (!syncPath.trim()) return;
    setIsSyncing(true);
    setSyncResult(null);
    try {
      const res = await fetch('/api/cvedb/sync-feed', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: syncPath.trim() })
      });
      const data = await res.json();
      setSyncResult(data);
    } catch (err: any) {
      setSyncResult({ error: err.message || 'Remote sync failed' });
    } finally {
      setIsSyncing(false);
    }
  };

  const filteredFeeds = CVEDB_FEEDS.filter(f => {
    const matchesCat = selectedCategory === 'all' || f.category === selectedCategory;
    const matchesSearch = !feedSearch ||
      f.name.toLowerCase().includes(feedSearch.toLowerCase()) ||
      f.id.toLowerCase().includes(feedSearch.toLowerCase()) ||
      f.repoPathPattern.toLowerCase().includes(feedSearch.toLowerCase()) ||
      f.description.toLowerCase().includes(feedSearch.toLowerCase());
    return matchesCat && matchesSearch;
  });

  const filteredKevs = kevList.filter(k => {
    if (!kevSearch) return true;
    const s = kevSearch.toLowerCase();
    return (
      k.id.toLowerCase().includes(s) ||
      k.title.toLowerCase().includes(s) ||
      k.cisaKev?.vendorProject.toLowerCase().includes(s) ||
      k.cisaKev?.product.toLowerCase().includes(s) ||
      k.description.toLowerCase().includes(s)
    );
  });

  const filteredCwes = cweList.filter(c => {
    if (!cweSearch) return true;
    const s = cweSearch.toLowerCase();
    return (
      c.id.toLowerCase().includes(s) ||
      c.name.toLowerCase().includes(s) ||
      c.description.toLowerCase().includes(s)
    );
  });

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="space-y-6">
      {/* Hero Banner */}
      <div className="relative overflow-hidden rounded-2xl bg-gradient-to-br from-slate-900 via-slate-900/90 to-blue-950/60 border border-slate-800 p-6 sm:p-8 shadow-2xl">
        <div className="absolute top-0 right-0 -mr-16 -mt-16 w-80 h-80 bg-cyan-500/10 rounded-full blur-3xl pointer-events-none" />
        <div className="absolute bottom-0 left-0 -ml-16 -mb-16 w-80 h-80 bg-blue-600/10 rounded-full blur-3xl pointer-events-none" />
        
        <div className="relative z-10 flex flex-col md:flex-row md:items-center justify-between gap-6">
          <div className="space-y-3 max-w-3xl">
            <div className="inline-flex items-center space-x-2 px-3 py-1 rounded-full bg-cyan-950/80 border border-cyan-800/60 text-cyan-300 text-xs font-semibold">
              <Database className="w-3.5 h-3.5 text-cyan-400" />
              <span>CVEDB/vuln-list Multi-Feed Engine</span>
              <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-ping" />
            </div>
            <h1 className="text-2xl sm:text-3xl font-black text-white tracking-tight">
              CVEDB Intelligence & All-JSON Ingestion Hub
            </h1>
            <p className="text-sm text-slate-300 leading-relaxed">
              Complete architectural integration of <a href="https://github.com/CVEDB/vuln-list" target="_blank" rel="noreferrer" className="text-cyan-400 underline hover:text-cyan-300 font-medium">CVEDB/vuln-list</a> — normalizing 24+ vulnerability feeds across Linux distributions, package ecosystems, CISA Known Exploited Vulnerabilities (KEVC), CWE catalogs, and NVD feeds into unified security records with canonical SEO slugs.
            </p>
          </div>

          <div className="flex flex-col sm:flex-row gap-3">
            <a
              href="https://github.com/CVEDB/vuln-list"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center justify-center space-x-2 px-4 py-2.5 bg-slate-800/80 hover:bg-slate-700/80 border border-slate-700 text-slate-200 text-xs font-semibold rounded-xl transition-all shadow-md hover:border-slate-600"
            >
              <ExternalLink className="w-4 h-4 text-slate-400" />
              <span>GitHub Repository</span>
            </a>
            <button
              onClick={() => setActiveSubTab('importer')}
              className="inline-flex items-center justify-center space-x-2 px-4 py-2.5 bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-500 hover:to-cyan-500 text-white text-xs font-bold rounded-xl transition-all shadow-lg shadow-blue-500/20"
            >
              <FileJson className="w-4 h-4" />
              <span>Open JSON Ingest Studio</span>
            </button>
          </div>
        </div>

        {/* Global Feeds Metric Ribbon */}
        <div className="relative z-10 grid grid-cols-2 sm:grid-cols-4 gap-3 mt-6 pt-6 border-t border-slate-800/80">
          <div className="bg-slate-950/60 border border-slate-800/80 rounded-xl p-3">
            <div className="flex items-center space-x-2 text-slate-400 text-xs">
              <Layers className="w-3.5 h-3.5 text-blue-400" />
              <span>Integrated Feeds</span>
            </div>
            <div className="text-xl font-black text-white mt-1">24 Feeds</div>
            <div className="text-[11px] text-slate-400">OS, Runtimes, Threat Feeds</div>
          </div>

          <div className="bg-slate-950/60 border border-slate-800/80 rounded-xl p-3">
            <div className="flex items-center space-x-2 text-slate-400 text-xs">
              <Flame className="w-3.5 h-3.5 text-rose-400" />
              <span>CISA KEV Threats</span>
            </div>
            <div className="text-xl font-black text-rose-300 mt-1">Actively Weaponized</div>
            <div className="text-[11px] text-rose-400/80">In-the-wild zero-days</div>
          </div>

          <div className="bg-slate-950/60 border border-slate-800/80 rounded-xl p-3">
            <div className="flex items-center space-x-2 text-slate-400 text-xs">
              <BookOpen className="w-3.5 h-3.5 text-amber-400" />
              <span>CWE Weaknesses</span>
            </div>
            <div className="text-xl font-black text-amber-300 mt-1">Full Catalog</div>
            <div className="text-[11px] text-amber-400/80">Weakness hierarchies</div>
          </div>

          <div className="bg-slate-950/60 border border-slate-800/80 rounded-xl p-3">
            <div className="flex items-center space-x-2 text-slate-400 text-xs">
              <Clock className="w-3.5 h-3.5 text-emerald-400" />
              <span>last_updated.json</span>
            </div>
            <div className="text-xl font-black text-emerald-300 mt-1">Synchronized</div>
            <div className="text-[11px] text-emerald-400/80">Verified manifest timestamps</div>
          </div>
        </div>
      </div>

      {/* Sub Tabs Navigation */}
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-800 pb-2">
        <button
          onClick={() => setActiveSubTab('architecture')}
          className={`flex items-center space-x-2 px-4 py-2 rounded-xl text-xs font-semibold transition-all ${
            activeSubTab === 'architecture'
              ? 'bg-blue-600/20 text-cyan-300 border border-blue-500/50 shadow-sm'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
          }`}
        >
          <Layers className="w-4 h-4 text-cyan-400" />
          <span>Feed Architecture (24 Feeds)</span>
        </button>

        <button
          onClick={() => setActiveSubTab('importer')}
          className={`flex items-center space-x-2 px-4 py-2 rounded-xl text-xs font-semibold transition-all ${
            activeSubTab === 'importer'
              ? 'bg-blue-600/20 text-cyan-300 border border-blue-500/50 shadow-sm'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
          }`}
        >
          <FileJson className="w-4 h-4 text-cyan-400" />
          <span>All-JSON Ingest Studio</span>
          <span className="px-1.5 py-0.5 bg-cyan-500/20 text-cyan-300 text-[10px] rounded-full font-bold">
            Interactive
          </span>
        </button>

        <button
          onClick={() => setActiveSubTab('kevc')}
          className={`flex items-center space-x-2 px-4 py-2 rounded-xl text-xs font-semibold transition-all ${
            activeSubTab === 'kevc'
              ? 'bg-rose-500/20 text-rose-300 border border-rose-500/50 shadow-sm'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
          }`}
        >
          <Flame className="w-4 h-4 text-rose-400" />
          <span>CISA KEV (Active Exploitation)</span>
        </button>

        <button
          onClick={() => setActiveSubTab('cwe')}
          className={`flex items-center space-x-2 px-4 py-2 rounded-xl text-xs font-semibold transition-all ${
            activeSubTab === 'cwe'
              ? 'bg-amber-500/20 text-amber-300 border border-amber-500/50 shadow-sm'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
          }`}
        >
          <BookOpen className="w-4 h-4 text-amber-400" />
          <span>CWE Weakness Catalog</span>
        </button>

        <button
          onClick={() => setActiveSubTab('sync')}
          className={`flex items-center space-x-2 px-4 py-2 rounded-xl text-xs font-semibold transition-all ${
            activeSubTab === 'sync'
              ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/50 shadow-sm'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
          }`}
        >
          <RefreshCw className="w-4 h-4 text-emerald-400" />
          <span>GitHub Live Sync</span>
        </button>
      </div>

      {/* SUB-TAB 1: Feed Architecture Analysis */}
      {activeSubTab === 'architecture' && (
        <div className="space-y-6">
          {/* Controls & Filter Bar */}
          <div className="flex flex-col sm:flex-row gap-4 justify-between items-start sm:items-center bg-slate-900/60 p-4 rounded-xl border border-slate-800">
            <div className="flex flex-wrap items-center gap-2">
              {[
                { id: 'all', label: 'All Feeds (24)' },
                { id: 'os', label: 'Linux OS' },
                { id: 'language-runtime', label: 'Package Registries' },
                { id: 'threat-intel', label: 'Threat Intelligence' },
                { id: 'container', label: 'Container Images' },
                { id: 'weakness-catalog', label: 'Weakness Catalogs' }
              ].map(cat => (
                <button
                  key={cat.id}
                  onClick={() => setSelectedCategory(cat.id)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-all ${
                    selectedCategory === cat.id
                      ? 'bg-cyan-500 text-slate-950 font-bold shadow-md'
                      : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
                  }`}
                >
                  {cat.label}
                </button>
              ))}
            </div>

            <div className="relative w-full sm:w-64">
              <Search className="w-4 h-4 absolute left-3 top-2.5 text-slate-400" />
              <input
                type="text"
                placeholder="Search feed name, path, schema..."
                value={feedSearch}
                onChange={e => setFeedSearch(e.target.value)}
                className="w-full pl-9 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>

          {/* Feeds Grid */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {filteredFeeds.map(feed => (
              <div
                key={feed.id}
                className="bg-slate-900/80 hover:bg-slate-900 border border-slate-800 hover:border-slate-700 rounded-xl p-5 space-y-4 transition-all shadow-md group"
              >
                <div className="flex items-start justify-between">
                  <div className="space-y-1">
                    <span className="text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded-full bg-slate-800 text-slate-300 border border-slate-700">
                      {feed.category}
                    </span>
                    <h3 className="text-base font-bold text-white group-hover:text-cyan-300 transition-colors">
                      {feed.name}
                    </h3>
                  </div>
                  <span className="px-2 py-1 rounded bg-blue-500/10 text-cyan-300 text-[11px] font-mono border border-blue-500/20">
                    {feed.formatType}
                  </span>
                </div>

                <p className="text-xs text-slate-400 line-clamp-2">
                  {feed.description}
                </p>

                {/* Path pattern */}
                <div className="bg-slate-950/80 border border-slate-800/80 rounded-lg p-2.5 space-y-1">
                  <div className="text-[10px] text-slate-500 uppercase font-semibold">Repository Path Pattern:</div>
                  <div className="text-xs font-mono text-cyan-300 truncate">
                    {feed.repoPathPattern}
                  </div>
                </div>

                {/* Schema Highlights */}
                <div className="space-y-1.5">
                  <div className="text-[10px] text-slate-400 font-semibold uppercase">Key Schema Fields:</div>
                  <div className="flex flex-wrap gap-1">
                    {feed.schemaHighlights.map((field, i) => (
                      <span key={i} className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                        {field}
                      </span>
                    ))}
                  </div>
                </div>

                {/* Footer with Sync info and action */}
                <div className="pt-3 border-t border-slate-800/80 flex items-center justify-between text-xs">
                  <div className="flex items-center space-x-1.5 text-slate-400">
                    <Clock className="w-3.5 h-3.5 text-slate-500" />
                    <span className="text-[11px]">Synced: {feed.lastUpdated.slice(0, 10)}</span>
                  </div>
                  <button
                    onClick={() => {
                      // find matching preset
                      const preset = CVEDB_SAMPLE_PRESETS.find(p => p.feed === feed.id);
                      if (preset) {
                        handleSelectPreset(preset.id);
                      }
                      setActiveSubTab('importer');
                    }}
                    className="inline-flex items-center space-x-1 text-cyan-400 hover:text-cyan-300 font-semibold text-xs"
                  >
                    <span>Test Ingest</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* SUB-TAB 2: Interactive All-JSON Ingest Studio */}
      {activeSubTab === 'importer' && (
        <div className="space-y-6">
          {/* Preset Selector */}
          <div className="bg-slate-900/60 p-4 rounded-xl border border-slate-800 space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold text-slate-300 uppercase tracking-wide">
                Load CVEDB Real Sample Presets:
              </span>
              <span className="text-xs text-slate-500">
                Click any preset to populate authentic JSON from CVEDB
              </span>
            </div>
            <div className="flex flex-wrap gap-2">
              {CVEDB_SAMPLE_PRESETS.map(preset => (
                <button
                  key={preset.id}
                  onClick={() => handleSelectPreset(preset.id)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-all flex items-center space-x-2 ${
                    selectedPresetId === preset.id
                      ? 'bg-blue-600 text-white shadow-md'
                      : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
                  }`}
                >
                  <span>{preset.name}</span>
                  <span className="text-[10px] px-1.5 py-0.2 rounded bg-black/30 text-white/80">
                    {preset.badge}
                  </span>
                </button>
              ))}
            </div>
          </div>

          {/* Main Ingest Workspace */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Editor Side */}
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center space-x-2">
                  <Code className="w-4 h-4 text-cyan-400" />
                  <span className="text-sm font-bold text-white">Vulnerability JSON Input</span>
                </div>

                {/* Auto Detection Badge */}
                {detection && (
                  <div className={`px-2.5 py-1 rounded-full text-xs font-semibold flex items-center space-x-1.5 border ${
                    detection.format !== 'unknown' && detection.format !== 'invalid'
                      ? 'bg-emerald-950/80 text-emerald-300 border-emerald-800/60'
                      : 'bg-rose-950/80 text-rose-300 border-rose-800/60'
                  }`}>
                    {detection.format !== 'unknown' && detection.format !== 'invalid' ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    ) : (
                      <AlertCircle className="w-3.5 h-3.5 text-rose-400" />
                    )}
                    <span>Detected: {detection.label}</span>
                  </div>
                )}
              </div>

              <textarea
                value={jsonInput}
                onChange={e => setJsonInput(e.target.value)}
                rows={20}
                className="w-full p-4 bg-slate-950 border border-slate-800 rounded-xl font-mono text-xs text-cyan-200 focus:outline-none focus:border-cyan-500 selection:bg-cyan-500/30 selection:text-cyan-100 shadow-inner"
                placeholder="Paste any vulnerability JSON (NVD, GHSA, Alpine SecDB, AlmaLinux Errata, Ubuntu Tracker, CISA KEV, CWE)..."
              />

              <div className="flex items-center justify-between">
                <button
                  onClick={() => {
                    try {
                      const p = JSON.parse(jsonInput);
                      setJsonInput(JSON.stringify(p, null, 2));
                    } catch {}
                  }}
                  className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold rounded-lg transition-colors"
                >
                  Format JSON
                </button>

                <button
                  onClick={handleIngestJson}
                  disabled={isIngesting || detection?.format === 'invalid'}
                  className="inline-flex items-center space-x-2 px-5 py-2.5 bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-500 hover:to-cyan-500 disabled:opacity-50 text-white text-xs font-bold rounded-xl transition-all shadow-lg shadow-blue-500/20"
                >
                  {isIngesting ? (
                    <RefreshCw className="w-4 h-4 animate-spin" />
                  ) : (
                    <Play className="w-4 h-4" />
                  )}
                  <span>Parse & Ingest into Database</span>
                </button>
              </div>
            </div>

            {/* Ingestion Output & Normalization Preview */}
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center space-x-2">
                  <Database className="w-4 h-4 text-emerald-400" />
                  <span className="text-sm font-bold text-white">Unified Ingestion Output</span>
                </div>
                {ingestResult && (
                  <span className="text-xs text-slate-400">
                    HTTP 200 • Live Normalized
                  </span>
                )}
              </div>

              {!ingestResult ? (
                <div className="h-[480px] flex flex-col items-center justify-center border border-dashed border-slate-800 rounded-xl p-8 text-center text-slate-500 space-y-3">
                  <FileJson className="w-12 h-12 text-slate-700" />
                  <p className="text-sm max-w-sm">
                    Click <strong>Parse & Ingest into Database</strong> to normalize the JSON into the unified database and generate canonical SEO slugs.
                  </p>
                </div>
              ) : ingestResult.error ? (
                <div className="bg-rose-950/40 border border-rose-800/80 rounded-xl p-6 text-rose-300 space-y-3">
                  <div className="flex items-center space-x-2 font-bold text-sm">
                    <AlertCircle className="w-5 h-5 text-rose-400" />
                    <span>Ingestion Failed</span>
                  </div>
                  <p className="text-xs text-rose-200">{ingestResult.error}</p>
                </div>
              ) : (
                <div className="space-y-4 max-h-[520px] overflow-y-auto pr-1">
                  <div className="bg-emerald-950/40 border border-emerald-800/60 rounded-xl p-4 flex items-center justify-between">
                    <div className="flex items-center space-x-2 text-emerald-300 font-bold text-xs">
                      <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                      <span>Successfully Ingested {ingestResult.normalizedCount} Record(s)</span>
                    </div>
                    <span className="text-[11px] font-mono text-emerald-400">
                      Format: {ingestResult.format}
                    </span>
                  </div>

                  {/* CWE Result */}
                  {ingestResult.cwe && (
                    <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
                      <div className="flex items-center justify-between">
                        <span className="text-sm font-bold text-amber-300">{ingestResult.cwe.id}</span>
                        <span className="text-xs px-2 py-0.5 rounded bg-amber-500/20 text-amber-300 font-semibold">
                          CWE Weakness
                        </span>
                      </div>
                      <p className="text-xs text-slate-300">{ingestResult.cwe.description}</p>
                    </div>
                  )}

                  {/* Normalized Vulnerability Cards */}
                  {ingestResult.records?.map((rec: NormalizedVulnerability) => (
                    <div
                      key={rec.id}
                      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3 hover:border-slate-700 transition-all shadow-md"
                    >
                      <div className="flex items-start justify-between">
                        <div className="space-y-1">
                          <div className="flex items-center space-x-2">
                            <span className="text-sm font-bold text-white font-mono">{rec.id}</span>
                            <span className={`text-[10px] font-bold px-2 py-0.5 rounded-full ${
                              rec.severity === 'Critical' ? 'bg-rose-500/20 text-rose-300 border border-rose-500/40' :
                              rec.severity === 'High' ? 'bg-orange-500/20 text-orange-300 border border-orange-500/40' :
                              'bg-amber-500/20 text-amber-300 border border-amber-500/40'
                            }`}>
                              {rec.severity}
                            </span>
                            {rec.isKnownExploited && (
                              <span className="text-[10px] font-bold px-2 py-0.5 rounded-full bg-rose-950 text-rose-300 border border-rose-700/60 animate-pulse">
                                CISA KEV
                              </span>
                            )}
                          </div>
                          <h4 className="text-xs font-semibold text-slate-200">{rec.title}</h4>
                        </div>

                        {rec.cvss && (
                          <div className="text-right">
                            <div className="text-xs font-bold text-cyan-400 font-mono">
                              CVSS {rec.cvss.score}
                            </div>
                            <div className="text-[10px] text-slate-500">{rec.cvss.version}</div>
                          </div>
                        )}
                      </div>

                      <p className="text-xs text-slate-400 line-clamp-3">
                        {rec.description}
                      </p>

                      {/* Affected Packages */}
                      {rec.affectedPackages?.length > 0 && (
                        <div className="bg-slate-950/80 rounded-lg p-2.5 border border-slate-800/80 space-y-1">
                          <div className="text-[10px] text-slate-500 font-semibold uppercase">Affected Packages:</div>
                          {rec.affectedPackages.map((p, idx) => (
                            <div key={idx} className="flex items-center justify-between text-xs font-mono">
                              <span className="text-cyan-300">{p.ecosystem}/{p.name}</span>
                              <span className="text-emerald-400 text-[11px]">
                                {p.fixedVersion ? `fixed: ${p.fixedVersion}` : p.vulnerableVersionRanges?.join(', ')}
                              </span>
                            </div>
                          ))}
                        </div>
                      )}

                      {/* Canonical Slug & Actions */}
                      <div className="pt-3 border-t border-slate-800 flex items-center justify-between text-xs">
                        <div className="text-slate-400 font-mono text-[11px] truncate max-w-[240px]">
                          /security/vuln/.../{rec.slug}
                        </div>
                        <div className="flex items-center space-x-2">
                          {onNavigateSlug && (
                            <button
                              onClick={() => onNavigateSlug(`/security/cve/${rec.cveId || rec.id}`)}
                              className="text-cyan-400 hover:text-cyan-300 font-semibold text-xs flex items-center space-x-1"
                            >
                              <span>View Slug Route</span>
                              <ExternalLink className="w-3 h-3" />
                            </button>
                          )}
                          {onSelectAdvisory && (
                            <button
                              onClick={() => onSelectAdvisory(rec.id)}
                              className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-200 font-semibold rounded text-xs"
                            >
                              Details
                            </button>
                          )}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* SUB-TAB 3: CISA Known Exploited (KEV) Catalog */}
      {activeSubTab === 'kevc' && (
        <div className="space-y-6">
          <div className="bg-rose-950/30 border border-rose-900/60 rounded-xl p-5 flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4">
            <div className="space-y-1">
              <div className="flex items-center space-x-2 text-rose-400 font-bold text-sm">
                <Flame className="w-4 h-4 text-rose-500" />
                <span>CISA Known Exploited Vulnerabilities Catalog (KEVC)</span>
              </div>
              <p className="text-xs text-rose-200/80 max-w-2xl">
                Sourced from CVEDB <code className="bg-black/40 px-1 py-0.5 rounded text-rose-300 font-mono">kevc/</code> feed. These CVEs carry confirmed evidence of active weaponization and ongoing in-the-wild exploitation by threat actors.
              </p>
            </div>

            <div className="relative w-full sm:w-72">
              <Search className="w-4 h-4 absolute left-3 top-2.5 text-slate-400" />
              <input
                type="text"
                placeholder="Filter KEV by CVE, vendor, product..."
                value={kevSearch}
                onChange={e => setKevSearch(e.target.value)}
                className="w-full pl-9 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white placeholder-slate-500 focus:outline-none focus:border-rose-500"
              />
            </div>
          </div>

          {kevLoading ? (
            <div className="p-12 text-center text-slate-400 flex items-center justify-center space-x-2">
              <RefreshCw className="w-5 h-5 animate-spin text-cyan-400" />
              <span>Loading CISA KEV active threats...</span>
            </div>
          ) : filteredKevs.length === 0 ? (
            <div className="p-12 text-center text-slate-500 border border-slate-800 rounded-xl">
              No active KEV entries match your query.
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {filteredKevs.map(kev => (
                <div
                  key={kev.id}
                  className="bg-slate-900/90 border border-rose-900/40 hover:border-rose-700/60 rounded-xl p-5 space-y-3 transition-all shadow-lg"
                >
                  <div className="flex items-start justify-between">
                    <div>
                      <div className="flex items-center space-x-2">
                        <span className="font-mono text-sm font-black text-rose-300">{kev.id}</span>
                        <span className="px-2 py-0.5 rounded-full bg-rose-500/20 text-rose-300 border border-rose-500/40 text-[10px] font-bold">
                          ACTIVELY EXPLOITED
                        </span>
                      </div>
                      <h4 className="text-xs font-bold text-white mt-1">{kev.title}</h4>
                    </div>

                    {kev.cisaKev?.dateAdded && (
                      <div className="text-right text-[11px] text-slate-400">
                        <span className="block text-[10px] text-slate-500 uppercase font-semibold">Added to KEV</span>
                        <span className="font-mono text-rose-300">{kev.cisaKev.dateAdded}</span>
                      </div>
                    )}
                  </div>

                  <p className="text-xs text-slate-300 line-clamp-3">
                    {kev.cisaKev?.shortDescription || kev.description}
                  </p>

                  {/* KEV Details */}
                  <div className="bg-slate-950/80 rounded-lg p-3 border border-slate-800/80 space-y-2 text-xs">
                    <div className="grid grid-cols-2 gap-2">
                      <div>
                        <span className="text-[10px] text-slate-500 block">Vendor / Project:</span>
                        <span className="text-slate-200 font-semibold">{kev.cisaKev?.vendorProject || 'Unknown'}</span>
                      </div>
                      <div>
                        <span className="text-[10px] text-slate-500 block">Product:</span>
                        <span className="text-slate-200 font-semibold">{kev.cisaKev?.product || 'Unknown'}</span>
                      </div>
                    </div>

                    {kev.cisaKev?.requiredAction && (
                      <div className="pt-2 border-t border-slate-800/80">
                        <span className="text-[10px] text-rose-400 font-semibold block uppercase">Required Remediation:</span>
                        <span className="text-slate-300 text-[11px]">{kev.cisaKev.requiredAction}</span>
                      </div>
                    )}

                    {kev.cisaKev?.dueDate && (
                      <div className="text-[11px] text-amber-400">
                        Federal Due Date: <span className="font-mono font-bold">{kev.cisaKev.dueDate}</span>
                      </div>
                    )}
                  </div>

                  <div className="flex items-center justify-between pt-2 border-t border-slate-800/80">
                    <a
                      href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
                      target="_blank"
                      rel="noreferrer"
                      className="text-xs text-slate-400 hover:text-slate-200 flex items-center space-x-1"
                    >
                      <span>CISA Advisory</span>
                      <ExternalLink className="w-3 h-3" />
                    </a>

                    {onSelectAdvisory && (
                      <button
                        onClick={() => onSelectAdvisory(kev.id)}
                        className="px-3 py-1 bg-rose-600/20 hover:bg-rose-600/30 text-rose-300 border border-rose-500/40 text-xs font-semibold rounded-lg transition-colors"
                      >
                        Inspect Threat
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* SUB-TAB 4: CWE Weakness Catalog */}
      {activeSubTab === 'cwe' && (
        <div className="space-y-6">
          <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4 bg-slate-900/60 p-4 rounded-xl border border-slate-800">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center space-x-2">
                <BookOpen className="w-4 h-4 text-amber-400" />
                <span>Common Weakness Enumeration (CWE) Dictionary</span>
              </h3>
              <p className="text-xs text-slate-400">
                Sourced from CVEDB <code className="font-mono text-cyan-300">cwe/</code> JSON catalog with architectural flaw classifications.
              </p>
            </div>

            <div className="relative w-full sm:w-64">
              <Search className="w-4 h-4 absolute left-3 top-2.5 text-slate-400" />
              <input
                type="text"
                placeholder="Search CWE by ID or keyword..."
                value={cweSearch}
                onChange={e => setCweSearch(e.target.value)}
                className="w-full pl-9 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white placeholder-slate-500 focus:outline-none focus:border-amber-500"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            {/* List */}
            <div className="space-y-2 max-h-[600px] overflow-y-auto pr-1">
              {filteredCwes.map(cwe => (
                <div
                  key={cwe.id}
                  onClick={() => setSelectedCwe(cwe)}
                  className={`p-3.5 rounded-xl border cursor-pointer transition-all ${
                    selectedCwe?.id === cwe.id
                      ? 'bg-amber-500/10 border-amber-500/60 shadow-md'
                      : 'bg-slate-900/80 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-xs font-bold text-amber-300">{cwe.id}</span>
                    {cwe.weaknessOrdinalities?.[0] && (
                      <span className="text-[10px] px-1.5 py-0.2 rounded bg-slate-800 text-slate-400">
                        {cwe.weaknessOrdinalities[0]}
                      </span>
                    )}
                  </div>
                  <h4 className="text-xs font-semibold text-white mt-1 line-clamp-1">{cwe.name}</h4>
                  <p className="text-[11px] text-slate-400 line-clamp-2 mt-1">{cwe.description}</p>
                </div>
              ))}
            </div>

            {/* Selected CWE Detail Panel */}
            <div className="md:col-span-2">
              {selectedCwe ? (
                <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-5">
                  <div className="flex items-start justify-between border-b border-slate-800 pb-4">
                    <div>
                      <span className="text-xl font-mono font-black text-amber-300">{selectedCwe.id}</span>
                      <h3 className="text-base font-bold text-white mt-1">{selectedCwe.name}</h3>
                    </div>
                    <a
                      href={`https://cwe.mitre.org/data/definitions/${selectedCwe.id.replace(/\D/g, '')}.html`}
                      target="_blank"
                      rel="noreferrer"
                      className="text-xs text-cyan-400 hover:text-cyan-300 flex items-center space-x-1"
                    >
                      <span>MITRE CWE Definition</span>
                      <ExternalLink className="w-3.5 h-3.5" />
                    </a>
                  </div>

                  <div className="space-y-2">
                    <h4 className="text-xs font-bold text-slate-300 uppercase tracking-wider">Description:</h4>
                    <p className="text-xs text-slate-300 leading-relaxed bg-slate-950 p-3.5 rounded-lg border border-slate-800/80">
                      {selectedCwe.description}
                    </p>
                  </div>

                  {selectedCwe.extendedDescription && (
                    <div className="space-y-2">
                      <h4 className="text-xs font-bold text-slate-300 uppercase tracking-wider">Extended Architectural Context:</h4>
                      <p className="text-xs text-slate-400 leading-relaxed bg-slate-950 p-3.5 rounded-lg border border-slate-800/80">
                        {selectedCwe.extendedDescription}
                      </p>
                    </div>
                  )}

                  {selectedCwe.applicablePlatforms && selectedCwe.applicablePlatforms.length > 0 && (
                    <div className="space-y-2">
                      <h4 className="text-xs font-bold text-slate-300 uppercase tracking-wider">Applicable Platforms:</h4>
                      <div className="flex flex-wrap gap-2">
                        {selectedCwe.applicablePlatforms.map((plat, i) => (
                          <span key={i} className="text-xs font-mono px-2 py-1 rounded bg-slate-800 text-slate-200 border border-slate-700">
                            {plat}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {selectedCwe.relatedWeaknesses && selectedCwe.relatedWeaknesses.length > 0 && (
                    <div className="space-y-2">
                      <h4 className="text-xs font-bold text-slate-300 uppercase tracking-wider">Related Weakness Hierarchy:</h4>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                        {selectedCwe.relatedWeaknesses.map((rel, i) => (
                          <div key={i} className="bg-slate-950 p-2.5 rounded-lg border border-slate-800 text-xs flex items-center justify-between">
                            <span className="text-slate-400">{rel.nature}:</span>
                            <span className="font-mono font-bold text-amber-300">CWE-{rel.cweId}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              ) : (
                <div className="h-64 flex items-center justify-center text-slate-500 border border-slate-800 rounded-xl">
                  Select a CWE from the catalog to inspect definitions.
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* SUB-TAB 5: GitHub Live Sync Tester */}
      {activeSubTab === 'sync' && (
        <div className="space-y-6">
          <div className="bg-slate-900/60 p-6 rounded-xl border border-slate-800 space-y-4">
            <div className="space-y-1">
              <h3 className="text-base font-bold text-white flex items-center space-x-2">
                <RefreshCw className="w-4 h-4 text-emerald-400" />
                <span>Live Feed Ingestion from github.com/CVEDB/vuln-list</span>
              </h3>
              <p className="text-xs text-slate-400">
                Directly retrieve raw JSON files from the official CVEDB GitHub repository, validate schemas on the fly, and index them into the running server.
              </p>
            </div>

            <div className="flex flex-col sm:flex-row gap-3">
              <div className="flex-1 relative">
                <Terminal className="w-4 h-4 absolute left-3 top-3 text-slate-500" />
                <input
                  type="text"
                  placeholder="e.g. nvd/2023/CVE-2023-0001.json or kevc/2002/CVE-2002-0367.json"
                  value={syncPath}
                  onChange={e => setSyncPath(e.target.value)}
                  className="w-full pl-9 pr-3 py-2.5 bg-slate-950 border border-slate-800 rounded-xl text-xs text-white placeholder-slate-500 font-mono focus:outline-none focus:border-cyan-500"
                />
              </div>

              <button
                onClick={handleSyncRemote}
                disabled={isSyncing || !syncPath.trim()}
                className="inline-flex items-center justify-center space-x-2 px-6 py-2.5 bg-gradient-to-r from-emerald-600 to-cyan-600 hover:from-emerald-500 hover:to-cyan-500 disabled:opacity-50 text-white text-xs font-bold rounded-xl transition-all shadow-md"
              >
                {isSyncing ? (
                  <RefreshCw className="w-4 h-4 animate-spin" />
                ) : (
                  <Activity className="w-4 h-4" />
                )}
                <span>Pull & Index from CVEDB</span>
              </button>
            </div>

            {/* Quick Suggestions */}
            <div className="flex flex-wrap items-center gap-2 pt-2">
              <span className="text-[11px] text-slate-500 font-semibold">Quick test paths:</span>
              {[
                'nvd/2023/CVE-2023-0001.json',
                'kevc/2002/CVE-2002-0367.json',
                'alma/8/2021/ALSA-2021:0507.json',
                'ubuntu/2023/CVE-2023-0042.json',
                'cwe/CWE-1004.json'
              ].map(p => (
                <button
                  key={p}
                  onClick={() => setSyncPath(p)}
                  className="text-[11px] font-mono px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700"
                >
                  {p}
                </button>
              ))}
            </div>

            {/* Result display */}
            {syncResult && (
              <div className={`mt-4 p-4 rounded-xl border text-xs space-y-2 ${
                syncResult.status === 'success'
                  ? 'bg-emerald-950/40 border-emerald-800/80 text-emerald-200'
                  : 'bg-rose-950/40 border-rose-800/80 text-rose-200'
              }`}>
                <div className="font-bold flex items-center space-x-2">
                  {syncResult.status === 'success' ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                  ) : (
                    <AlertCircle className="w-4 h-4 text-rose-400" />
                  )}
                  <span>{syncResult.status === 'success' ? 'Live Sync Succeeded' : 'Sync Failed'}</span>
                </div>
                {syncResult.remoteUrl && (
                  <div className="text-[11px] font-mono text-slate-400 break-all">
                    Source: {syncResult.remoteUrl}
                  </div>
                )}
                {syncResult.detection && (
                  <div className="text-[11px] font-mono text-cyan-300">
                    Detected Format: {syncResult.detection.label} (confidence: {Math.round(syncResult.detection.confidence * 100)}%)
                  </div>
                )}
                {syncResult.error && (
                  <div className="text-xs text-rose-300">{syncResult.error}</div>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
