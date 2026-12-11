import React from 'react';
import { Shield, BarChart3, Bot, Compass, Bookmark, Cpu, Activity, Download, Grid, Cloud, Sparkles, Terminal, Key, Globe, Database } from 'lucide-react';
import { AdvisoryStats } from '../types';
import { PWAInstallButton } from './PWAInstallButton';

export type AppTab = 'explorer' | 'categories' | 'directory' | 'cvedb' | 'cloud' | 'analytics' | 'ai' | 'matrix' | 'watchlist' | 'render' | 'apis';

interface HeaderProps {
  activeTab: AppTab;
  setActiveTab: (tab: AppTab) => void;
  stats: AdvisoryStats | null;
  watchlistCount: number;
}

export const Header: React.FC<HeaderProps> = ({ activeTab, setActiveTab, stats, watchlistCount }) => {
  const handleExportSbom = () => {
    const a = document.createElement('a');
    a.href = '/api/export/sbom';
    a.download = 'cvedb-vulnerabilities-sbom.json';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
  };

  return (
    <header className="sticky top-0 z-40 bg-slate-950/90 backdrop-blur-md border-b border-slate-800/80 shadow-2xl">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        
        {/* Top Header Row */}
        <div className="flex items-center justify-between py-3">
          
          {/* Logo Branding */}
          <div className="flex items-center space-x-3 cursor-pointer" onClick={() => setActiveTab('categories')}>
            <div className="relative p-2.5 bg-gradient-to-br from-blue-600 via-indigo-600 to-cyan-500 rounded-xl shadow-lg shadow-blue-500/20 group">
              <Shield className="w-6 h-6 text-white group-hover:scale-110 transition-transform" />
              <div className="absolute -top-0.5 -right-0.5 w-2.5 h-2.5 bg-emerald-400 rounded-full animate-ping" />
              <div className="absolute -top-0.5 -right-0.5 w-2.5 h-2.5 bg-emerald-400 rounded-full" />
            </div>
            <div>
              <div className="flex items-center space-x-2">
                <span className="font-black text-xl tracking-tight bg-gradient-to-r from-white via-slate-100 to-slate-400 bg-clip-text text-transparent">
                  CVEDB <span className="text-cyan-400">Security Database</span>
                </span>
                <span className="px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider bg-cyan-950 text-cyan-300 border border-cyan-800/60 rounded-full">
                  v1.0
                </span>
              </div>
              <p className="text-xs text-slate-400 hidden sm:block">
                The leading database for open source vulnerabilities and cloud misconfigurations
              </p>
            </div>
          </div>

          {/* Metrics & Export */}
          <div className="flex items-center space-x-3 text-xs">
            {stats && (
              <div className="hidden lg:flex items-center space-x-3">
                <div className="flex items-center space-x-2 bg-slate-900/80 border border-slate-800 px-3 py-1.5 rounded-lg">
                  <Activity className="w-3.5 h-3.5 text-cyan-400" />
                  <span className="text-slate-400">Vulnerabilities:</span>
                  <span className="font-bold text-white">{stats.totalAdvisories.toLocaleString()}</span>
                </div>

                <div className="flex items-center space-x-2 bg-rose-950/40 border border-rose-900/40 px-3 py-1.5 rounded-lg">
                  <span className="w-2 h-2 rounded-full bg-rose-500 animate-pulse" />
                  <span className="text-rose-300">Critical:</span>
                  <span className="font-bold text-rose-200">{stats.severityCount['Critical'] || 0}</span>
                </div>
              </div>
            )}

            <PWAInstallButton />

            <button
              onClick={handleExportSbom}
              className="flex items-center space-x-1.5 px-3.5 py-1.5 text-xs font-semibold bg-slate-900 hover:bg-slate-800 border border-slate-700/60 rounded-lg text-slate-200 transition-colors shadow-sm"
              title="Download CycloneDX SBOM JSON"
            >
              <Download className="w-3.5 h-3.5 text-cyan-400" />
              <span>Export SBOM</span>
            </button>
          </div>

        </div>

        {/* Navigation Tabs Bar */}
        <div className="flex space-x-1 overflow-x-auto pb-2 scrollbar-none border-t border-slate-900 pt-2">
          
          <button
            onClick={() => setActiveTab('categories')}
            className={`flex items-center space-x-2 px-3.5 py-1.5 rounded-lg text-xs font-medium transition-all whitespace-nowrap ${
              activeTab === 'categories'
                ? 'bg-blue-600/20 text-cyan-300 border border-blue-500/40 shadow-sm'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
            }`}
          >
            <Grid className="w-4 h-4 text-cyan-400" />
            <span>Explore Hub</span>
          </button>

          <button
            onClick={() => setActiveTab('directory')}
            className={`flex items-center space-x-2 px-3.5 py-1.5 rounded-lg text-xs font-medium transition-all whitespace-nowrap ${
              activeTab === 'directory'
                ? 'bg-emerald-600/20 text-emerald-300 border border-emerald-500/40 shadow-sm font-semibold'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
            }`}
          >
            <Globe className="w-4 h-4 text-emerald-400" />
            <span>Security Directory</span>
            <span className="px-1.5 py-0.2 bg-emerald-500/20 text-emerald-300 text-[9px] font-bold rounded-full border border-emerald-500/30">
              SEO Slugs
            </span>
          </button>

          <button
            onClick={() => setActiveTab('cvedb')}
            className={`flex items-center space-x-2 px-3.5 py-1.5 rounded-lg text-xs font-medium transition-all whitespace-nowrap ${
              activeTab === 'cvedb'
                ? 'bg-gradient-to-r from-cyan-600/30 to-blue-600/30 text-cyan-300 border border-cyan-500/50 shadow-md font-semibold'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
            }`}
          >
            <Database className="w-4 h-4 text-cyan-400" />
            <span>CVEDB Feeds & JSON</span>
            <span className="px-1.5 py-0.2 bg-cyan-500/20 text-cyan-300 text-[9px] font-bold rounded-full border border-cyan-500/30">
              24 Feeds
            </span>
          </button>

          <button
            onClick={() => setActiveTab('explorer')}
            className={`flex items-center space-x-2 px-3.5 py-1.5 rounded-lg text-xs font-medium transition-all whitespace-nowrap ${
              activeTab === 'explorer'
                ? 'bg-blue-600/20 text-cyan-300 border border-blue-500/40 shadow-sm'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
            }`}
          >
            <Compass className="w-4 h-4" />
            <span>Vulnerability Search</span>
          </button>

          <button
            onClick={() => setActiveTab('cloud')}
            className={`flex items-center space-x-2 px-3.5 py-1.5 rounded-lg text-xs font-medium transition-all whitespace-nowrap ${
              activeTab === 'cloud'
                ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40 shadow-sm'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
            }`}
          >
            <Cloud className="w-4 h-4 text-amber-400" />
            <span>Cloud Misconfigurations</span>
          </button>

          <button
            onClick={() => setActiveTab('analytics')}
            className={`flex items-center space-x-2 px-3.5 py-1.5 rounded-lg text-xs font-medium transition-all whitespace-nowrap ${
              activeTab === 'analytics'
                ? 'bg-blue-600/20 text-cyan-300 border border-blue-500/40 shadow-sm'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
            }`}
          >
            <BarChart3 className="w-4 h-4" />
            <span>Analytics Dashboard</span>
          </button>

          <button
            onClick={() => setActiveTab('render')}
            className={`flex items-center space-x-2 px-3.5 py-1.5 rounded-lg text-xs font-medium transition-all whitespace-nowrap relative ${
              activeTab === 'render'
                ? 'bg-gradient-to-r from-blue-600/30 via-indigo-600/30 to-cyan-500/30 text-cyan-300 border border-cyan-500/50 shadow-md'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
            }`}
          >
            <Sparkles className="w-4 h-4 text-cyan-400 animate-pulse" />
            <span className="font-semibold">Render UI</span>
            <span className="px-1.5 py-0.2 bg-gradient-to-r from-cyan-500 to-blue-500 text-[9px] text-white font-bold rounded-full">
              Dynamic
            </span>
          </button>

          <button
            onClick={() => setActiveTab('ai')}
            className={`flex items-center space-x-2 px-3.5 py-1.5 rounded-lg text-xs font-medium transition-all whitespace-nowrap ${
              activeTab === 'ai'
                ? 'bg-indigo-600/30 text-indigo-300 border border-indigo-500/50 shadow-sm'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
            }`}
          >
            <Bot className="w-4 h-4 text-cyan-400" />
            <span>AI Security Assistant</span>
            <span className="px-1.5 py-0.2 bg-gradient-to-r from-blue-500 to-indigo-500 text-[9px] text-white font-bold rounded-full">
              Gemini
            </span>
          </button>

          <button
            onClick={() => setActiveTab('matrix')}
            className={`flex items-center space-x-2 px-3.5 py-1.5 rounded-lg text-xs font-medium transition-all whitespace-nowrap ${
              activeTab === 'matrix'
                ? 'bg-blue-600/20 text-cyan-300 border border-blue-500/40 shadow-sm'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
            }`}
          >
            <Cpu className="w-4 h-4" />
            <span>CVE Matrix & Compare</span>
          </button>

          <button
            onClick={() => setActiveTab('watchlist')}
            className={`flex items-center space-x-2 px-3.5 py-1.5 rounded-lg text-xs font-medium transition-all whitespace-nowrap ${
              activeTab === 'watchlist'
                ? 'bg-blue-600/20 text-cyan-300 border border-blue-500/40 shadow-sm'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
            }`}
          >
            <Bookmark className="w-4 h-4" />
            <span>Saved Watchlist</span>
            {watchlistCount > 0 && (
              <span className="px-1.5 py-0.5 bg-blue-500/30 text-cyan-300 text-[10px] font-bold rounded-full border border-blue-400/30">
                {watchlistCount}
              </span>
            )}
          </button>

          <button
            onClick={() => setActiveTab('apis')}
            className={`flex items-center space-x-2 px-3.5 py-1.5 rounded-lg text-xs font-medium transition-all whitespace-nowrap ${
              activeTab === 'apis'
                ? 'bg-gradient-to-r from-emerald-600/30 to-cyan-600/30 text-cyan-300 border border-cyan-500/50 shadow-sm font-semibold'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
            }`}
          >
            <Key className="w-4 h-4 text-cyan-400" />
            <span>HTTP Server & Scoped Keys</span>
            <span className="px-1.5 py-0.2 bg-cyan-500/30 text-cyan-300 text-[9px] font-bold rounded-full border border-cyan-400/30">
              v1 API
            </span>
          </button>

        </div>

      </div>
    </header>
  );
};
