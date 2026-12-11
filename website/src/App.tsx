import React, { useState, useEffect, useCallback } from 'react';
import { Header, AppTab } from './components/Header';
import { ExploreCategoryHub } from './components/ExploreCategoryHub';
import { SecurityDirectory } from './components/SecurityDirectory';
import { CloudMisconfigInspector } from './components/CloudMisconfigInspector';
import { AdvisoryCard } from './components/AdvisoryCard';
import { AdvisoryDetailModal } from './components/AdvisoryDetailModal';
import { AnalyticsDashboard } from './components/AnalyticsDashboard';
import { AiSecurityAssistant } from './components/AiSecurityAssistant';
import { CompareMatrix } from './components/CompareMatrix';
import { WatchlistManager } from './components/WatchlistManager';
import { RenderUIStudio } from './components/RenderUIStudio';
import { ApiExplorer } from './components/ApiExplorer';
import { CvedbIntegrationHub } from './components/CvedbIntegrationHub';
import { OfflineIndicator } from './components/OfflineIndicator';
import { InstantSearchBar } from './components/InstantSearchBar';
import { useOnlineStatus } from './hooks/useOnlineStatus';
import { AdvisoryData, AdvisoryStats, SearchResponse, SlugEngine } from './types';
import { Search, Filter, RefreshCw, ChevronLeft, ChevronRight, AlertCircle, ShieldAlert, Flame, AlertTriangle, Info, ArrowUpDown, WifiOff, Zap } from 'lucide-react';

export default function App() {
  const initialIsSecurityRoute =
    typeof window !== 'undefined' && window.location.pathname.startsWith('/security');

  const [activeTab, setActiveTab] = useState<AppTab>(initialIsSecurityRoute ? 'directory' : 'categories');
  const [currentSecurityPath, setCurrentSecurityPath] = useState<string>(
    initialIsSecurityRoute ? window.location.pathname : '/security/vuln'
  );

  const navigateSecurityRoute = useCallback((targetPath: string) => {
    const parsed = SlugEngine.parseRoute(targetPath);
    const dest = parsed.canonicalPath || targetPath;
    setCurrentSecurityPath(dest);
    setActiveTab('directory');

    if (typeof window !== 'undefined') {
      if (window.location.pathname !== dest) {
        window.history.pushState({ tab: 'directory', securityPath: dest }, '', dest);
      }
      // Update canonical link tag & title in client navigation
      const canonicalHref = `${window.location.origin}${dest}`;
      let canonicalEl = document.querySelector('link[rel="canonical"]') as HTMLLinkElement | null;
      if (!canonicalEl) {
        canonicalEl = document.createElement('link');
        canonicalEl.rel = 'canonical';
        document.head.appendChild(canonicalEl);
      }
      canonicalEl.href = canonicalHref;

      if (parsed.vulnId) {
        document.title = `${parsed.vulnId} – Security Vulnerability | CVEDB`;
      } else if (parsed.package && parsed.ecosystem) {
        document.title = `${parsed.package} (${parsed.ecosystem}) Vulnerabilities – CVEDB`;
      } else if (parsed.ecosystem) {
        document.title = `${parsed.ecosystem} Security Advisories – CVEDB`;
      } else {
        document.title = 'Security Vulnerability Slug Directory – CVEDB';
      }
    }
  }, []);

  const handleTabChange = useCallback((tab: AppTab) => {
    setActiveTab(tab);
    if (typeof window !== 'undefined') {
      if (tab === 'directory') {
        const dest = currentSecurityPath.startsWith('/security') ? currentSecurityPath : '/security/vuln';
        setCurrentSecurityPath(dest);
        if (!window.location.pathname.startsWith('/security')) {
          window.history.pushState({ tab: 'directory', securityPath: dest }, '', dest);
        }
      } else if (window.location.pathname.startsWith('/security')) {
        window.history.pushState({ tab }, '', '/');
        document.title = 'VulnList Security Advisory Portal';
      }
    }
  }, [currentSecurityPath]);

  useEffect(() => {
    const onPopState = () => {
      const p = window.location.pathname;
      if (p.startsWith('/security')) {
        setCurrentSecurityPath(p);
        setActiveTab('directory');
      } else {
        setActiveTab('categories');
      }
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);
  
  // Search & Filter State
  const [searchQuery, setSearchQuery] = useState('');
  const [instantGridFilter, setInstantGridFilter] = useState(true);
  const [selectedSeverity, setSelectedSeverity] = useState('all');
  const [selectedOs, setSelectedOs] = useState('all');
  const [selectedCategory, setSelectedCategory] = useState('all');
  const [selectedTag, setSelectedTag] = useState('all');
  const [sortBy, setSortBy] = useState('date');
  const [cveFilter, setCveFilter] = useState('');
  const [pkgFilter, setPkgFilter] = useState('');
  const [currentPage, setCurrentPage] = useState(1);

  // Data State
  const [advisories, setAdvisories] = useState<AdvisoryData[]>([]);
  const [totalCount, setTotalCount] = useState(0);
  const [totalPages, setTotalPages] = useState(1);
  const [loading, setLoading] = useState(true);
  const [stats, setStats] = useState<AdvisoryStats | null>(null);

  // Modal & Selection State
  const [selectedAdvisory, setSelectedAdvisory] = useState<AdvisoryData | null>(null);
  const [bookmarkedAdvisories, setBookmarkedAdvisories] = useState<AdvisoryData[]>([]);
  const [compareAdvisories, setCompareAdvisories] = useState<AdvisoryData[]>([]);

  // Load Bookmarks from LocalStorage
  useEffect(() => {
    const saved = localStorage.getItem('vulnlist_bookmarks');
    if (saved) {
      try {
        setBookmarkedAdvisories(JSON.parse(saved));
      } catch (e) {}
    }
  }, []);

  const saveBookmarks = (newBookmarks: AdvisoryData[]) => {
    setBookmarkedAdvisories(newBookmarks);
    localStorage.setItem('vulnlist_bookmarks', JSON.stringify(newBookmarks));
  };

  const handleToggleBookmark = (adv: AdvisoryData) => {
    const exists = bookmarkedAdvisories.some((b) => b.updateinfo_id === adv.updateinfo_id);
    if (exists) {
      saveBookmarks(bookmarkedAdvisories.filter((b) => b.updateinfo_id !== adv.updateinfo_id));
    } else {
      saveBookmarks([...bookmarkedAdvisories, adv]);
    }
  };

  const [toastMessage, setToastMessage] = useState<string | null>(null);

  const showToast = (msg: string) => {
    setToastMessage(msg);
    setTimeout(() => setToastMessage(null), 3000);
  };

  const handleSelectAdvisoryById = async (id: string) => {
    try {
      const res = await fetch(`/api/advisories/${encodeURIComponent(id)}`);
      if (res.ok) {
        const data = await res.json();
        setSelectedAdvisory(data);
        return;
      }
      const cveRes = await fetch(`/api/cve/${encodeURIComponent(id)}`);
      if (cveRes.ok) {
        const cveData = await cveRes.json();
        setSelectedAdvisory({
          updateinfo_id: cveData.id || id,
          title: cveData.title || `${id} Vulnerability`,
          severity: cveData.severity || 'High',
          summary: cveData.summary || cveData.description?.slice(0, 150) || '',
          description: cveData.description || '',
          cve_ids: [cveData.cveId || id],
          pkglist: { packages: cveData.affectedPackages || [] },
          references: cveData.references || []
        } as any);
      }
    } catch (e) {
      console.error('Failed to load advisory modal for', id, e);
    }
  };

  const handleToggleCompare = (adv: AdvisoryData) => {
    const exists = compareAdvisories.some((c) => c.updateinfo_id === adv.updateinfo_id);
    if (exists) {
      setCompareAdvisories(compareAdvisories.filter((c) => c.updateinfo_id !== adv.updateinfo_id));
    } else {
      if (compareAdvisories.length >= 4) {
        showToast('You can compare up to 4 advisories at a time.');
        return;
      }
      setCompareAdvisories([...compareAdvisories, adv]);
    }
  };

  // Service Worker Offline Status & Cache
  const { isOnline, cacheMetrics, refreshCacheMetrics } = useOnlineStatus();
  const [precaching, setPrecaching] = useState(false);
  const [offlineNotice, setOfflineNotice] = useState<string | null>(null);

  const handlePrecacheData = async () => {
    setPrecaching(true);
    try {
      const endpoints = [
        '/api/stats',
        '/api/tags',
        '/api/packages',
        '/api/misconfigurations',
        '/api/health',
        '/api/advisories?page=1&limit=24&q=&severity=all&os=all&category=all&tag=all&sortBy=date&cve=&pkg=',
        '/api/advisories?page=2&limit=24&q=&severity=all&os=all&category=all&tag=all&sortBy=date&cve=&pkg=',
        '/api/advisories?page=1&limit=24&q=&severity=Critical&os=all&category=all&tag=all&sortBy=date&cve=&pkg=',
        '/api/advisories?page=1&limit=24&q=&severity=Important&os=all&category=all&tag=all&sortBy=date&cve=&pkg=',
      ];
      await Promise.allSettled(endpoints.map((url) => fetch(url)));
      await refreshCacheMetrics();
      showToast('Offline cache updated! Security records stored.');
    } catch (e) {
      console.error('Failed to precache data', e);
    } finally {
      setPrecaching(false);
    }
  };

  const fetchStats = async () => {
    try {
      const res = await fetch('/api/stats');
      const data = await res.json();
      setStats(data);
    } catch (e) {
      console.error('Failed to load stats', e);
    }
  };

  const fetchAdvisories = async () => {
    setLoading(true);
    setOfflineNotice(null);
    try {
      const params = new URLSearchParams({
        page: currentPage.toString(),
        limit: '24',
        q: searchQuery,
        severity: selectedSeverity,
        os: selectedOs,
        category: selectedCategory,
        tag: selectedTag,
        sortBy: sortBy,
        cve: cveFilter,
        pkg: pkgFilter
      });

      const res = await fetch(`/api/advisories?${params.toString()}`);
      if (!res.ok) {
        throw new Error(`HTTP error ${res.status}`);
      }
      const data: SearchResponse = await res.json();

      setAdvisories(data.data || []);
      setTotalCount(data.total || 0);
      setTotalPages(data.totalPages || 1);
      // Refresh cache metrics after successful fetch
      refreshCacheMetrics();
    } catch (e) {
      console.error('Failed to load advisories', e);
      if (!navigator.onLine) {
        setOfflineNotice('Offline mode active: this query is not in the local cache yet. You can view previously cached advisories or reset filters.');
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchStats();
    // Prime the service worker cache on first load
    handlePrecacheData();
  }, []);

  useEffect(() => {
    fetchAdvisories();
  }, [currentPage, selectedSeverity, selectedOs, selectedCategory, selectedTag, sortBy]);

  // Reactive Search-As-You-Type for In-Memory Database (No cluster/ES needed)
  useEffect(() => {
    if (instantGridFilter) {
      const timer = setTimeout(() => {
        setCurrentPage(1);
        fetchAdvisories();
      }, 150);
      return () => clearTimeout(timer);
    }
  }, [searchQuery, instantGridFilter]);

  const handleSearchSubmit = (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    setCurrentPage(1);
    fetchAdvisories();
  };

  const handleResetFilters = () => {
    setSearchQuery('');
    setSelectedSeverity('all');
    setSelectedOs('all');
    setSelectedCategory('all');
    setSelectedTag('all');
    setSortBy('date');
    setCveFilter('');
    setPkgFilter('');
    setCurrentPage(1);
    setTimeout(() => fetchAdvisories(), 50);
  };

  // Hub Category Selections
  const handleSelectEcosystem = (ecoName: string) => {
    setSelectedOs(ecoName);
    setActiveTab('explorer');
    setCurrentPage(1);
  };

  const handleSelectCategory = (catId: string) => {
    setSelectedCategory(catId);
    setActiveTab('explorer');
    setCurrentPage(1);
  };

  const handleSelectSeverity = (sevLevel: string) => {
    setSelectedSeverity(sevLevel);
    setSortBy('severity');
    setActiveTab('explorer');
    setCurrentPage(1);
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col font-sans selection:bg-cyan-500/30 selection:text-cyan-200">
      
      {/* Header Bar */}
      <Header
        activeTab={activeTab}
        setActiveTab={handleTabChange}
        stats={stats}
        watchlistCount={bookmarkedAdvisories.length}
      />

      {/* Offline Status & Service Worker Cache Banner & Indicator */}
      <OfflineIndicator
        isOnline={isOnline}
        cacheMetrics={cacheMetrics}
        onRefreshCache={refreshCacheMetrics}
        onPrecacheData={handlePrecacheData}
        precaching={precaching}
      />

      {/* Main Workspace */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-8">
        
        {/* Category Exploration Hub */}
        {activeTab === 'categories' && (
          <ExploreCategoryHub
            onSelectEcosystem={handleSelectEcosystem}
            onSelectCategory={handleSelectCategory}
            onSelectSeverity={handleSelectSeverity}
            onSelectCloudMisconfig={() => handleTabChange('cloud')}
            onSelectPackage={(pkg) => {
              setPkgFilter(pkg);
              setActiveTab('explorer');
            }}
            onSelectCvedb={() => handleTabChange('cvedb')}
          />
        )}

        {/* SEO Vulnerability Slug Directory */}
        {activeTab === 'directory' && (
          <SecurityDirectory
            currentPath={currentSecurityPath}
            onNavigate={navigateSecurityRoute}
          />
        )}

        {/* CVEDB Multi-Feed Intelligence & JSON Ingestion Hub */}
        {activeTab === 'cvedb' && (
          <CvedbIntegrationHub
            onNavigateSlug={navigateSecurityRoute}
            onSelectAdvisory={handleSelectAdvisoryById}
          />
        )}

        {/* Cloud Misconfigurations Tab */}
        {activeTab === 'cloud' && <CloudMisconfigInspector />}

        {/* Advisories Explorer & Search */}
        {activeTab === 'explorer' && (
          <div className="space-y-6 animate-in fade-in duration-200">
            
            {/* Search & Filter Controls */}
            <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-5 shadow-2xl space-y-4">
              
              {/* Quick Severity Selector Pills */}
              <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800/80">
                <div className="flex items-center space-x-2 text-xs text-slate-400 font-bold uppercase tracking-wider">
                  <ShieldAlert className="w-4 h-4 text-rose-500" />
                  <span>Severity Filter:</span>
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  <button
                    onClick={() => {
                      setSelectedSeverity('all');
                      setCurrentPage(1);
                    }}
                    className={`px-3 py-1.5 rounded-lg text-xs font-bold transition-all ${
                      selectedSeverity === 'all'
                        ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/50 shadow-sm'
                        : 'bg-slate-950 text-slate-400 border border-slate-800 hover:text-white'
                    }`}
                  >
                    All Severities
                  </button>

                  <button
                    onClick={() => {
                      setSelectedSeverity('Critical');
                      setCurrentPage(1);
                    }}
                    className={`px-3 py-1.5 rounded-lg text-xs font-bold transition-all flex items-center space-x-1 ${
                      selectedSeverity === 'Critical'
                        ? 'bg-rose-500/20 text-rose-300 border border-rose-500/60 shadow-sm'
                        : 'bg-slate-950 text-rose-400/80 border border-slate-800 hover:bg-rose-950/40'
                    }`}
                  >
                    <Flame className="w-3.5 h-3.5 text-rose-500" />
                    <span>Critical</span>
                    {stats && <span className="ml-1 text-[10px] bg-rose-950 px-1.5 py-0.2 rounded border border-rose-800">{stats.severityCount['Critical'] || 0}</span>}
                  </button>

                  <button
                    onClick={() => {
                      setSelectedSeverity('Important');
                      setCurrentPage(1);
                    }}
                    className={`px-3 py-1.5 rounded-lg text-xs font-bold transition-all flex items-center space-x-1 ${
                      selectedSeverity === 'Important'
                        ? 'bg-amber-500/20 text-amber-300 border border-amber-500/60 shadow-sm'
                        : 'bg-slate-950 text-amber-400/80 border border-slate-800 hover:bg-amber-950/40'
                    }`}
                  >
                    <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                    <span>Important</span>
                    {stats && <span className="ml-1 text-[10px] bg-amber-950 px-1.5 py-0.2 rounded border border-amber-800">{stats.severityCount['Important'] || 0}</span>}
                  </button>

                  <button
                    onClick={() => {
                      setSelectedSeverity('Moderate');
                      setCurrentPage(1);
                    }}
                    className={`px-3 py-1.5 rounded-lg text-xs font-bold transition-all flex items-center space-x-1 ${
                      selectedSeverity === 'Moderate'
                        ? 'bg-yellow-500/20 text-yellow-300 border border-yellow-500/60 shadow-sm'
                        : 'bg-slate-950 text-yellow-400/80 border border-slate-800 hover:bg-yellow-950/40'
                    }`}
                  >
                    <AlertCircle className="w-3.5 h-3.5 text-yellow-400" />
                    <span>Moderate</span>
                    {stats && <span className="ml-1 text-[10px] bg-yellow-950 px-1.5 py-0.2 rounded border border-yellow-800">{stats.severityCount['Moderate'] || 0}</span>}
                  </button>

                  <button
                    onClick={() => {
                      setSelectedSeverity('Low');
                      setCurrentPage(1);
                    }}
                    className={`px-3 py-1.5 rounded-lg text-xs font-bold transition-all flex items-center space-x-1 ${
                      selectedSeverity === 'Low'
                        ? 'bg-blue-500/20 text-blue-300 border border-blue-500/60 shadow-sm'
                        : 'bg-slate-950 text-blue-400/80 border border-slate-800 hover:bg-blue-950/40'
                    }`}
                  >
                    <Info className="w-3.5 h-3.5 text-blue-400" />
                    <span>Low</span>
                    {stats && <span className="ml-1 text-[10px] bg-blue-950 px-1.5 py-0.2 rounded border border-blue-800">{stats.severityCount['Low'] || 0}</span>}
                  </button>
                </div>
              </div>

              {/* Instant Search Bar with Live Reactive As-You-Type Suggestions */}
              <InstantSearchBar
                searchQuery={searchQuery}
                onSearchChange={(q) => setSearchQuery(q)}
                onSelectAdvisory={(adv) => setSelectedAdvisory(adv)}
                onSubmitSearch={() => {
                  setCurrentPage(1);
                  fetchAdvisories();
                }}
                onReset={handleResetFilters}
                instantGridFilter={instantGridFilter}
                onToggleInstantGridFilter={(enabled) => setInstantGridFilter(enabled)}
                totalFilteredCount={totalCount}
              />

              {/* Additional Filter Dropdowns */}
              <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-800/80">
                <div className="flex flex-wrap items-center gap-3">
                  <div className="flex items-center space-x-1.5 text-xs text-slate-400">
                    <Filter className="w-3.5 h-3.5 text-cyan-400" />
                    <span>Ecosystem:</span>
                    <select
                      value={selectedOs}
                      onChange={(e) => {
                        setSelectedOs(e.target.value);
                        setCurrentPage(1);
                      }}
                      className="bg-slate-950 border border-slate-800 text-slate-200 text-xs rounded-lg px-2.5 py-1 focus:outline-none focus:border-cyan-500 font-medium"
                    >
                      <option value="all">All Ecosystems</option>
                      <option value="AlmaLinux">AlmaLinux</option>
                      <option value="Alpine">Alpine Linux</option>
                      <option value="Amazon">Amazon Linux</option>
                      <option value="Debian">Debian GNU/Linux</option>
                      <option value="Red Hat">Red Hat Enterprise Linux</option>
                      <option value="Rocky">Rocky Linux</option>
                    </select>
                  </div>

                  <div className="flex items-center space-x-1.5 text-xs text-slate-400">
                    <span>Category:</span>
                    <select
                      value={selectedCategory}
                      onChange={(e) => {
                        setSelectedCategory(e.target.value);
                        setCurrentPage(1);
                      }}
                      className="bg-slate-950 border border-slate-800 text-slate-200 text-xs rounded-lg px-2.5 py-1 focus:outline-none focus:border-cyan-500 font-medium"
                    >
                      <option value="all">All Categories</option>
                      <option value="Programming Runtimes">Programming Runtimes</option>
                      <option value="Web & Server Tools">Web & Server Tools</option>
                      <option value="Core Linux Kernel & OS">Core Linux Kernel & OS</option>
                      <option value="Cloud & Containers">Cloud & Containers</option>
                    </select>
                  </div>

                  <div className="flex items-center space-x-1.5 text-xs text-slate-400">
                    <span>Vulnerability Type:</span>
                    <select
                      value={selectedTag}
                      onChange={(e) => {
                        setSelectedTag(e.target.value);
                        setCurrentPage(1);
                      }}
                      className="bg-slate-950 border border-slate-800 text-cyan-300 font-bold text-xs rounded-lg px-2.5 py-1 focus:outline-none focus:border-cyan-500"
                    >
                      <option value="all">All Vulnerability Types</option>
                      <option value="Remote Code Execution">⚡ Remote Code Execution</option>
                      <option value="Privilege Escalation">🔑 Privilege Escalation</option>
                      <option value="Buffer Overflow">🛡️ Buffer Overflow</option>
                      <option value="Denial of Service">💥 Denial of Service</option>
                      <option value="Information Disclosure">👁️ Information Disclosure</option>
                      <option value="Bypass & Traversal">🔓 Bypass & Traversal</option>
                      <option value="Cryptographic Flaw">🔐 Cryptographic Flaw</option>
                    </select>
                  </div>

                  <div className="flex items-center space-x-1.5 text-xs text-slate-400">
                    <ArrowUpDown className="w-3.5 h-3.5 text-indigo-400" />
                    <span>Sort By:</span>
                    <select
                      value={sortBy}
                      onChange={(e) => {
                        setSortBy(e.target.value);
                        setCurrentPage(1);
                      }}
                      className="bg-slate-950 border border-slate-800 text-cyan-300 font-bold text-xs rounded-lg px-2.5 py-1 focus:outline-none focus:border-cyan-500"
                    >
                      <option value="date">Date (Newest First)</option>
                      <option value="severity">Severity (Critical First)</option>
                      <option value="title">Title (A-Z)</option>
                    </select>
                  </div>
                </div>

                <div className="text-xs text-slate-400 font-mono">
                  Showing <span className="font-bold text-slate-200">{advisories.length}</span> of{' '}
                  <span className="font-bold text-cyan-400">{totalCount.toLocaleString()}</span> records
                </div>
              </div>

            </div>

            {/* Offline Query Notice Banner */}
            {offlineNotice && (
              <div className="flex items-center justify-between p-4 bg-amber-950/50 border border-amber-600/40 rounded-xl text-xs text-amber-200">
                <div className="flex items-center space-x-2.5">
                  <WifiOff className="w-4 h-4 text-amber-400 shrink-0" />
                  <span>{offlineNotice}</span>
                </div>
                <button
                  onClick={handleResetFilters}
                  className="px-3 py-1 bg-amber-900/60 hover:bg-amber-800 text-amber-100 rounded-lg text-xs font-semibold shrink-0"
                >
                  View Cached Page 1
                </button>
              </div>
            )}

            {/* Results Grid */}
            {loading ? (
              <div className="py-20 text-center space-y-3">
                <RefreshCw className="w-8 h-8 text-cyan-400 animate-spin mx-auto" />
                <p className="text-xs text-slate-400">Loading CVEDB vulnerability records...</p>
              </div>
            ) : advisories.length === 0 ? (
              <div className="py-16 text-center space-y-4 bg-slate-900/30 border border-slate-800 rounded-2xl">
                <AlertCircle className="w-10 h-10 text-slate-500 mx-auto" />
                <div className="space-y-1">
                  <h3 className="text-sm font-bold text-slate-300">No Vulnerability Advisories Found</h3>
                  <p className="text-xs text-slate-500">Try clearing active filters or selecting another vulnerability type.</p>
                </div>
                <button
                  onClick={handleResetFilters}
                  className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-slate-200 rounded-xl"
                >
                  Reset Filters
                </button>
              </div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
                {advisories.map((adv) => (
                  <AdvisoryCard
                    key={adv.updateinfo_id}
                    advisory={adv}
                    onSelect={setSelectedAdvisory}
                    isBookmarked={bookmarkedAdvisories.some((b) => b.updateinfo_id === adv.updateinfo_id)}
                    onToggleBookmark={handleToggleBookmark}
                    isSelectedForCompare={compareAdvisories.some((c) => c.updateinfo_id === adv.updateinfo_id)}
                    onToggleCompare={handleToggleCompare}
                    onSelectTag={(tag) => {
                      setSelectedTag(tag);
                      setActiveTab('explorer');
                      setCurrentPage(1);
                    }}
                  />
                ))}
              </div>
            )}

            {/* Pagination Controls */}
            {totalPages > 1 && (
              <div className="flex items-center justify-between pt-4 border-t border-slate-900">
                <button
                  onClick={() => setCurrentPage((p) => Math.max(p - 1, 1))}
                  disabled={currentPage === 1}
                  className="px-4 py-2 bg-slate-900 hover:bg-slate-800 disabled:opacity-40 text-slate-300 text-xs font-semibold rounded-xl border border-slate-800 flex items-center space-x-1"
                >
                  <ChevronLeft className="w-4 h-4" />
                  <span>Previous</span>
                </button>

                <div className="text-xs font-mono text-slate-400">
                  Page <span className="font-bold text-white">{currentPage}</span> of{' '}
                  <span className="font-bold text-white">{totalPages}</span>
                </div>

                <button
                  onClick={() => setCurrentPage((p) => Math.min(p + 1, totalPages))}
                  disabled={currentPage === totalPages}
                  className="px-4 py-2 bg-slate-900 hover:bg-slate-800 disabled:opacity-40 text-slate-300 text-xs font-semibold rounded-xl border border-slate-800 flex items-center space-x-1"
                >
                  <span>Next</span>
                  <ChevronRight className="w-4 h-4" />
                </button>
              </div>
            )}

          </div>
        )}

        {/* Analytics Dashboard */}
        {activeTab === 'analytics' && (
          <AnalyticsDashboard
            stats={stats}
            onFilterHeatmapCell={(year, severity) => {
              setSelectedSeverity(severity);
              setSearchQuery(year);
              setActiveTab('explorer');
              setCurrentPage(1);
            }}
          />
        )}

        {/* AI Security Assistant */}
        {activeTab === 'ai' && <AiSecurityAssistant onSelectAdvisory={setSelectedAdvisory} />}

        {/* Compare Matrix */}
        {activeTab === 'matrix' && (
          <CompareMatrix
            selectedAdvisories={compareAdvisories}
            onRemoveFromCompare={(adv) => setCompareAdvisories(compareAdvisories.filter((c) => c.updateinfo_id !== adv.updateinfo_id))}
            onClearAll={() => setCompareAdvisories([])}
            onSelectAdvisory={setSelectedAdvisory}
          />
        )}

        {/* Watchlist Manager */}
        {activeTab === 'watchlist' && (
          <WatchlistManager
            bookmarkedAdvisories={bookmarkedAdvisories}
            onRemoveBookmark={handleToggleBookmark}
            onClearWatchlist={() => saveBookmarks([])}
            onSelectAdvisory={setSelectedAdvisory}
          />
        )}

        {/* Dynamic Render UI Studio */}
        {activeTab === 'render' && (
          <RenderUIStudio
            onSelectAdvisory={setSelectedAdvisory}
            onFilterExplorer={({ q, severity, tag }) => {
              if (q) setSearchQuery(q);
              if (severity) setSelectedSeverity(severity);
              if (tag) setSelectedTag(tag);
              setActiveTab('explorer');
              setCurrentPage(1);
            }}
            onExportSbom={() => {
              const a = document.createElement('a');
              a.href = '/api/export/sbom';
              a.download = 'cvedb-vulnerabilities-sbom.json';
              document.body.appendChild(a);
              a.click();
              document.body.removeChild(a);
            }}
            onToggleBookmark={handleToggleBookmark}
            bookmarkedIds={new Set(bookmarkedAdvisories.map((b) => b.updateinfo_id))}
            compareIds={new Set(compareAdvisories.map((c) => c.updateinfo_id))}
            onToggleCompare={handleToggleCompare}
          />
        )}

        {/* Developer API Portal & Interactive Sandbox */}
        {activeTab === 'apis' && <ApiExplorer />}

      </main>

      {/* Advisory Modal */}
      <AdvisoryDetailModal
        advisory={selectedAdvisory}
        onClose={() => setSelectedAdvisory(null)}
        isBookmarked={selectedAdvisory ? bookmarkedAdvisories.some((b) => b.updateinfo_id === selectedAdvisory.updateinfo_id) : false}
        onToggleBookmark={handleToggleBookmark}
      />

      {/* Footer */}
      <footer className="border-t border-slate-900 bg-slate-950/80 py-6 text-center text-xs text-slate-500">
        <div className="max-w-7xl mx-auto px-4 flex flex-col sm:flex-row items-center justify-between gap-3">
          <div className="flex items-center space-x-2">
            <ShieldAlert className="w-4 h-4 text-cyan-400" />
            <span className="font-bold text-slate-300">CVEDB Security Database</span>
          </div>
          <div>The leading database for open source vulnerabilities and cloud misconfigurations</div>
        </div>
      </footer>

      {/* Toast Notification */}
      {toastMessage && (
        <div className="fixed bottom-6 right-6 z-50 bg-slate-900 border border-cyan-500/50 text-cyan-200 text-xs px-4 py-3 rounded-xl shadow-2xl flex items-center space-x-2 animate-in fade-in slide-in-from-bottom-2">
          <Info className="w-4 h-4 text-cyan-400" />
          <span>{toastMessage}</span>
        </div>
      )}

    </div>
  );
}
