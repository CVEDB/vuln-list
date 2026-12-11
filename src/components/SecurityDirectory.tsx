import React, { useState, useEffect, useCallback } from 'react';
import {
  Globe,
  ShieldAlert,
  ShieldCheck,
  Search,
  ExternalLink,
  Copy,
  Check,
  ArrowLeft,
  Package,
  Server,
  Layers,
  RefreshCw,
  AlertTriangle,
  Flame,
  Info,
  Link2,
  Database,
  CheckCircle2,
  XCircle,
  Code,
  Tag,
  ChevronRight,
  Clock
} from 'lucide-react';
import {
  ECOSYSTEM_LIST,
  EcosystemDefinition,
  getEcosystem,
  NormalizedVulnerability,
  PackageSecurityProfile,
  SlugEngine
} from '../types';

interface FeedStatus {
  id: string;
  name: string;
  endpoint: string;
  status: 'idle' | 'syncing' | 'healthy' | 'degraded';
  lastSyncedAt: string | null;
  recordsFetched: number;
  lastError: string | null;
}

interface SecurityDirectoryProps {
  currentPath: string;
  onNavigate: (path: string) => void;
}

const SEVERITY_BADGE: Record<string, string> = {
  Critical: 'bg-rose-500/20 text-rose-300 border-rose-500/50',
  High: 'bg-orange-500/20 text-orange-300 border-orange-500/50',
  Important: 'bg-amber-500/20 text-amber-300 border-amber-500/50',
  Medium: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/50',
  Moderate: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/50',
  Low: 'bg-blue-500/20 text-blue-300 border-blue-500/50',
  Unknown: 'bg-slate-800 text-slate-300 border-slate-700'
};

export const SecurityDirectory: React.FC<SecurityDirectoryProps> = ({ currentPath, onNavigate }) => {
  const parsedRoute = SlugEngine.parseRoute(currentPath || '/security/vuln');

  // If the user typed a non-canonical path via SPA navigation (e.g. /security/vuln/python or lowercase CVE),
  // normalize smoothly to the canonical URL matching server 301 behavior.
  useEffect(() => {
    if (parsedRoute.shouldRedirect && parsedRoute.canonicalPath && parsedRoute.canonicalPath !== currentPath) {
      onNavigate(parsedRoute.canonicalPath);
    }
  }, [currentPath, parsedRoute.shouldRedirect, parsedRoute.canonicalPath, onNavigate]);

  const [ecosystems, setEcosystems] = useState<Array<EcosystemDefinition & { canonicalSlug: string; totalVulnerabilities: number }>>([]);
  const [vulns, setVulns] = useState<NormalizedVulnerability[]>([]);
  const [totalVulns, setTotalVulns] = useState(0);
  const [vulnsLoading, setVulnsLoading] = useState(false);

  // Filters for directory list / ecosystem list
  const [searchInput, setSearchInput] = useState('');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [ecoFilter, setEcoFilter] = useState('all');
  const [sortBy, setSortBy] = useState('date');

  // Detail state
  const [activePackage, setActivePackage] = useState<PackageSecurityProfile | null>(null);
  const [activeVuln, setActiveVuln] = useState<NormalizedVulnerability | null>(null);
  const [relatedVulns, setRelatedVulns] = useState<NormalizedVulnerability[]>([]);
  const [detailLoading, setDetailLoading] = useState(false);
  const [notFoundReason, setNotFoundReason] = useState<string | null>(null);
  const [liveChecking, setLiveChecking] = useState(false);

  // Sources state
  const [sources, setSources] = useState<FeedStatus[]>([]);
  const [syncingSources, setSyncingSources] = useState(false);

  // UI helpers
  const [copiedText, setCopiedText] = useState<string | null>(null);
  const [slugJumpInput, setSlugJumpInput] = useState(currentPath || '/security/vuln');
  const [showJsonLd, setShowJsonLd] = useState(false);

  useEffect(() => {
    setSlugJumpInput(currentPath || '/security/vuln');
    setShowJsonLd(false);
  }, [currentPath]);

  const copyToClipboard = (text: string, label: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedText(label);
    setTimeout(() => setCopiedText(null), 2000);
  };

  // Load ecosystems & feed statuses on mount
  const fetchEcosystemsAndSources = useCallback(async () => {
    try {
      const [ecoRes, srcRes] = await Promise.all([
        fetch('/api/v1/security/ecosystems'),
        fetch('/api/v1/security/sources')
      ]);
      if (ecoRes.ok) {
        const ecoData = await ecoRes.json();
        setEcosystems(ecoData.ecosystems || []);
      }
      if (srcRes.ok) {
        const srcData = await srcRes.json();
        setSources(srcData.sources || []);
      }
    } catch (err) {
      console.error('Failed to load ecosystems/sources', err);
    }
  }, []);

  useEffect(() => {
    fetchEcosystemsAndSources();
  }, [fetchEcosystemsAndSources]);

  // Load normalized vulnerabilities for directory / ecosystem views
  const fetchDirectoryVulns = useCallback(async (targetEco: string) => {
    setVulnsLoading(true);
    try {
      const params = new URLSearchParams({
        q: searchInput,
        ecosystem: targetEco !== 'all' ? targetEco : ecoFilter,
        severity: severityFilter,
        sort: sortBy,
        limit: '24'
      });
      const res = await fetch(`/api/v1/security/vulnerabilities?${params.toString()}`);
      if (res.ok) {
        const data = await res.json();
        setVulns(data.data || []);
        setTotalVulns(data.total || 0);
      }
    } catch (err) {
      console.error('Failed to query vulnerabilities', err);
    } finally {
      setVulnsLoading(false);
    }
  }, [searchInput, ecoFilter, severityFilter, sortBy]);

  // Synchronize view data whenever parsedRoute changes
  useEffect(() => {
    setNotFoundReason(null);
    setActivePackage(null);
    setActiveVuln(null);
    setRelatedVulns([]);

    const loadRouteData = async () => {
      if (parsedRoute.type === 'ecosystem') {
        if (parsedRoute.ecosystem) {
          const ecoDef = getEcosystem(parsedRoute.ecosystem);
          if (!ecoDef) {
            setNotFoundReason(`Ecosystem '${parsedRoute.ecosystem}' is not registered in the directory.`);
            return;
          }
          await fetchDirectoryVulns(ecoDef.slug);
        } else {
          await fetchDirectoryVulns('all');
        }
        return;
      }

      if (parsedRoute.type === 'package' && parsedRoute.ecosystem && parsedRoute.package) {
        setDetailLoading(true);
        try {
          const ecoSlug = SlugEngine.normalizeEcosystemSlug(parsedRoute.ecosystem);
          const pkgPath = SlugEngine.encodePackagePath(parsedRoute.package);
          const res = await fetch(`/api/v1/security/packages/${encodeURIComponent(ecoSlug)}/${pkgPath}`);
          if (!res.ok) {
            setNotFoundReason(`Package '${parsedRoute.package}' in ecosystem '${ecoSlug}' has no registered security profile.`);
          } else {
            const payload = await res.json();
            setActivePackage(payload.data);
          }
        } catch {
          setNotFoundReason('Unable to load package security profile.');
        } finally {
          setDetailLoading(false);
        }
        return;
      }

      if (
        (parsedRoute.type === 'cve' ||
          parsedRoute.type === 'ghsa' ||
          parsedRoute.type === 'osv' ||
          parsedRoute.type === 'advisory' ||
          parsedRoute.type === 'ecosystem-vuln' ||
          parsedRoute.type === 'ecosystem-pkg-vuln') &&
        parsedRoute.vulnId
      ) {
        if (parsedRoute.ecosystem && !getEcosystem(parsedRoute.ecosystem)) {
          setNotFoundReason(`Ecosystem '${parsedRoute.ecosystem}' does not exist.`);
          return;
        }
        setDetailLoading(true);
        try {
          let url = `/api/v1/security/vulnerabilities/${encodeURIComponent(parsedRoute.vulnId)}`;
          if (parsedRoute.type === 'cve') {
            url = `/api/v1/security/vulnerabilities/cve/${encodeURIComponent(parsedRoute.vulnId)}`;
          } else if (parsedRoute.type === 'advisory') {
            url = `/api/v1/security/advisories/${encodeURIComponent(parsedRoute.vulnId)}`;
          }

          const res = await fetch(url);
          if (!res.ok) {
            setNotFoundReason(`Security record '${parsedRoute.vulnId}' was not found in the local index.`);
          } else {
            const payload = await res.json();
            const record = payload.data;
            // Normalize legacy AdvisoryData fallback if advisory endpoint returned raw AlmaLinux advisory
            if (record && !record.affectedPackages && record.updateinfo_id) {
              const converted: NormalizedVulnerability = {
                id: record.updateinfo_id,
                slug: record.updateinfo_id,
                cveId: record.cves?.[0],
                advisoryId: record.updateinfo_id,
                title: record.title,
                description: record.description || record.summary || '',
                summary: record.summary,
                severity: record.severity || 'Medium',
                cwes: [],
                affectedEcosystems: ['almalinux', 'redhat'],
                affectedPackages: (record.pkglist?.packages || []).map((p: any) => ({
                  name: p.name,
                  ecosystem: 'almalinux',
                  vulnerableVersionRanges: [`< ${p.version}-${p.release}`],
                  patchedVersions: [`${p.version}-${p.release}`],
                  fixedVersion: `${p.version}-${p.release}`
                })),
                references: (record.references || []).map((r: any) => ({
                  url: r.href || '',
                  source: r.type || 'Vendor',
                  title: r.title || r.id
                })),
                sources: [
                  {
                    sourceName: 'AlmaLinux Errata',
                    sourceId: record.updateinfo_id,
                    fetchedAt: new Date().toISOString()
                  }
                ],
                aliases: [record.updateinfo_id, ...(record.cves || [])],
                tags: record.vulnerabilityTags || [],
                publishedDate: '2023-01-01T00:00:00Z',
                lastModifiedDate: '2023-01-01T00:00:00Z'
              };
              setActiveVuln(converted);
            } else {
              setActiveVuln(record);
              setRelatedVulns(payload.allMatches || payload.relatedRecords || []);
            }
          }
        } catch {
          setNotFoundReason(`Failed to look up security record '${parsedRoute.vulnId}'.`);
        } finally {
          setDetailLoading(false);
        }
        return;
      }

      setNotFoundReason(`Unrecognized security URL route: ${currentPath}`);
    };

    loadRouteData();
  }, [currentPath, parsedRoute.type, parsedRoute.ecosystem, parsedRoute.package, parsedRoute.vulnId, fetchDirectoryVulns]);

  const handleLiveLookup = async () => {
    if (!parsedRoute.vulnId) return;
    setLiveChecking(true);
    try {
      const url =
        parsedRoute.type === 'cve'
          ? `/api/v1/security/vulnerabilities/cve/${encodeURIComponent(parsedRoute.vulnId)}?live=true`
          : `/api/v1/security/vulnerabilities/${encodeURIComponent(parsedRoute.vulnId)}?live=true`;
      const res = await fetch(url);
      if (res.ok) {
        const payload = await res.json();
        setActiveVuln(payload.data);
        setNotFoundReason(null);
      }
    } catch {
      // handled by keeping notFoundReason
    } finally {
      setLiveChecking(false);
    }
  };

  const handleSyncFeeds = async () => {
    setSyncingSources(true);
    try {
      const res = await fetch('/api/security/sources/sync', { method: 'POST' });
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data.statuses)) {
          setSources(data.statuses);
        }
        await fetchEcosystemsAndSources();
        if (parsedRoute.type === 'ecosystem') {
          await fetchDirectoryVulns(parsedRoute.ecosystem || 'all');
        }
      }
    } catch (err) {
      console.error('Sync failed', err);
    } finally {
      setSyncingSources(false);
    }
  };

  const handleSlugJumpSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = slugJumpInput.trim();
    if (!trimmed) return;
    const normalizedPath = trimmed.startsWith('/') ? trimmed : `/security/cve/${trimmed}`;
    onNavigate(normalizedPath);
  };

  const fullCanonicalUrl =
    typeof window !== 'undefined'
      ? `${window.location.origin}${parsedRoute.canonicalPath || currentPath || '/security/vuln'}`
      : parsedRoute.canonicalPath || '/security/vuln';

  const currentEcoDef = parsedRoute.ecosystem ? getEcosystem(parsedRoute.ecosystem) : undefined;

  return (
    <div className="space-y-6 animate-in fade-in duration-200">
      {/* Top Canonical Slug Navigation Bar */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-4 sm:p-5 shadow-2xl space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="flex items-center space-x-3">
            <div className="p-2.5 rounded-xl bg-gradient-to-br from-cyan-500/20 to-blue-600/20 border border-cyan-500/30">
              <Globe className="w-5 h-5 text-cyan-400" />
            </div>
            <div>
              <div className="flex items-center space-x-2">
                <h1 className="text-lg font-extrabold text-white tracking-tight">
                  SEO Vulnerability Slug Directory
                </h1>
                <span className="px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider bg-emerald-500/10 text-emerald-300 border border-emerald-500/30 rounded-md">
                  Canonical Routes
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Predictable URLs across 16 OS & package ecosystems with 301 normalization, Schema.org JSON-LD & official feed provenance
              </p>
            </div>
          </div>

          {/* Direct Slug Route Jump Bar */}
          <form onSubmit={handleSlugJumpSubmit} className="flex items-center gap-2 w-full lg:w-auto">
            <div className="relative flex-1 lg:w-80">
              <Link2 className="w-3.5 h-3.5 text-cyan-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={slugJumpInput}
                onChange={(e) => setSlugJumpInput(e.target.value)}
                placeholder="/security/cve/CVE-2023-3817 or /security/vuln/pypi/requests"
                className="w-full pl-8 pr-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-xs font-mono text-cyan-200 focus:outline-none focus:border-cyan-500"
              />
            </div>
            <button
              type="submit"
              className="px-3.5 py-2 bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-bold rounded-xl transition-colors whitespace-nowrap"
            >
              Resolve Route
            </button>
          </form>
        </div>

        {/* Breadcrumbs + Canonical URL Copy + Example Quick Jumps */}
        <div className="flex flex-wrap items-center justify-between gap-3 pt-3 border-t border-slate-800/80 text-xs">
          <div className="flex flex-wrap items-center gap-1.5 font-mono">
            <button
              onClick={() => onNavigate('/security/vuln')}
              className="text-cyan-400 hover:text-cyan-300 font-semibold"
            >
              /security/vuln
            </button>
            {parsedRoute.ecosystem && (
              <>
                <ChevronRight className="w-3.5 h-3.5 text-slate-600" />
                <button
                  onClick={() => onNavigate(SlugEngine.getEcosystemUrl(parsedRoute.ecosystem!))}
                  className="text-slate-200 hover:text-cyan-300 font-semibold"
                >
                  {parsedRoute.ecosystem}
                </button>
              </>
            )}
            {parsedRoute.package && (
              <>
                <ChevronRight className="w-3.5 h-3.5 text-slate-600" />
                <button
                  onClick={() => onNavigate(SlugEngine.getPackageUrl(parsedRoute.ecosystem!, parsedRoute.package!))}
                  className="text-slate-200 hover:text-cyan-300 font-semibold"
                >
                  {parsedRoute.package}
                </button>
              </>
            )}
            {parsedRoute.vulnId && (
              <>
                <ChevronRight className="w-3.5 h-3.5 text-slate-600" />
                <span className="text-amber-300 font-bold">{parsedRoute.vulnId}</span>
              </>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => copyToClipboard(fullCanonicalUrl, 'canonical')}
              className="flex items-center space-x-1.5 px-2.5 py-1 bg-slate-950 hover:bg-slate-800 border border-slate-800 rounded-lg text-[11px] font-mono text-slate-300 transition-colors"
            >
              {copiedText === 'canonical' ? (
                <Check className="w-3.5 h-3.5 text-emerald-400" />
              ) : (
                <Copy className="w-3.5 h-3.5 text-cyan-400" />
              )}
              <span>{copiedText === 'canonical' ? 'Copied URL' : 'Copy Canonical URL'}</span>
            </button>

            <a
              href="/sitemap.xml"
              target="_blank"
              rel="noreferrer"
              className="flex items-center space-x-1 px-2.5 py-1 bg-slate-950 hover:bg-slate-800 border border-slate-800 rounded-lg text-[11px] text-slate-300"
            >
              <Code className="w-3.5 h-3.5 text-indigo-400" />
              <span>sitemap.xml</span>
            </a>
          </div>
        </div>

        {/* Example Canonical Slug Shortcuts */}
        <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
          <span className="text-slate-500 font-medium mr-1">Example Slugs:</span>
          {[
            '/security/vuln/debian',
            '/security/vuln/pypi/requests',
            '/security/vuln/npm/lodash',
            '/security/vuln/go/golang.org/x/crypto',
            '/security/cve/CVE-2021-44228',
            '/security/ghsa/GHSA-w596-4wvx-j9j6',
            '/security/advisories/DSA-5501-1'
          ].map((ex) => (
            <button
              key={ex}
              onClick={() => onNavigate(ex)}
              className={`px-2 py-0.5 rounded border font-mono transition-colors ${
                currentPath === ex
                  ? 'bg-cyan-500/20 border-cyan-500/50 text-cyan-300'
                  : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-cyan-300 hover:border-slate-700'
              }`}
            >
              {ex}
            </button>
          ))}
        </div>
      </div>

      {/* 404 Not Found State */}
      {notFoundReason && (
        <div className="bg-slate-900/90 border border-rose-500/40 rounded-2xl p-8 text-center space-y-4">
          <div className="w-12 h-12 mx-auto rounded-full bg-rose-500/15 border border-rose-500/40 flex items-center justify-center">
            <AlertTriangle className="w-6 h-6 text-rose-400" />
          </div>
          <div className="space-y-1">
            <div className="text-xs font-mono uppercase tracking-widest text-rose-400 font-bold">HTTP 404 — Record Not Found</div>
            <h2 className="text-lg font-bold text-white">{notFoundReason}</h2>
            <p className="text-xs text-slate-400 max-w-lg mx-auto">
              Canonical lookups never fabricate synthetic vulnerability records. You can query upstream official intelligence APIs or return to the ecosystem directory.
            </p>
          </div>
          <div className="flex flex-wrap items-center justify-center gap-3 pt-2">
            {parsedRoute.vulnId && (
              <button
                onClick={handleLiveLookup}
                disabled={liveChecking}
                className="px-4 py-2 bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white text-xs font-bold rounded-xl flex items-center space-x-2"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${liveChecking ? 'animate-spin' : ''}`} />
                <span>{liveChecking ? 'Querying OSV.dev & Red Hat...' : `Check Live Feeds for ${parsedRoute.vulnId}`}</span>
              </button>
            )}
            <button
              onClick={() => onNavigate('/security/vuln')}
              className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-bold rounded-xl flex items-center space-x-2"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>Return to Security Directory</span>
            </button>
          </div>
        </div>
      )}

      {/* Loading Indicator for Detail Views */}
      {detailLoading && !notFoundReason && (
        <div className="py-16 text-center space-y-3 bg-slate-900/50 border border-slate-800 rounded-2xl">
          <RefreshCw className="w-8 h-8 text-cyan-400 animate-spin mx-auto" />
          <p className="text-xs text-slate-400 font-mono">Resolving canonical record for {currentPath}...</p>
        </div>
      )}

      {/* VIEW 1: PACKAGE SECURITY PROFILE */}
      {!notFoundReason && !detailLoading && parsedRoute.type === 'package' && activePackage && (
        <div className="space-y-6">
          <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-6 space-y-4">
            <div className="flex flex-col md:flex-row md:items-start justify-between gap-4">
              <div className="space-y-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="px-2.5 py-0.5 text-xs font-bold rounded-md bg-cyan-500/20 text-cyan-300 border border-cyan-500/40">
                    {activePackage.ecosystemName}
                  </span>
                  <span className="px-2.5 py-0.5 text-xs font-mono rounded-md bg-slate-800 text-slate-300 border border-slate-700">
                    {activePackage.packageManager}
                  </span>
                </div>
                <h2 className="text-2xl font-black text-white font-mono break-all">{activePackage.name}</h2>
                <div className="text-xs font-mono text-slate-400">
                  Canonical Slug: <span className="text-cyan-300">{activePackage.canonicalUrl}</span>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-3">
                {activePackage.latestPatchedVersion && (
                  <div className="bg-emerald-950/40 border border-emerald-500/40 rounded-xl px-4 py-2.5 text-right">
                    <div className="text-[10px] uppercase tracking-wider text-emerald-400 font-bold">Latest Patched</div>
                    <div className="text-sm font-mono font-bold text-emerald-200">{activePackage.latestPatchedVersion}</div>
                  </div>
                )}
                <div className="bg-slate-950 border border-slate-800 rounded-xl px-4 py-2.5 text-right">
                  <div className="text-[10px] uppercase tracking-wider text-slate-400 font-bold">Total CVEs</div>
                  <div className="text-sm font-mono font-bold text-white">{activePackage.totalVulnerabilities}</div>
                </div>
              </div>
            </div>

            {/* Severity Breakdown */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-2">
              {(['Critical', 'High', 'Medium', 'Low'] as const).map((sev) => (
                <div key={sev} className="bg-slate-950/80 border border-slate-800 rounded-xl p-3 flex items-center justify-between">
                  <span className="text-xs font-semibold text-slate-400">{sev}</span>
                  <span className={`px-2 py-0.5 text-xs font-bold rounded border ${SEVERITY_BADGE[sev]}`}>
                    {activePackage.severityCounts[sev] || 0}
                  </span>
                </div>
              ))}
            </div>
          </div>

          {/* Vulnerabilities Affecting Package */}
          <div className="space-y-3">
            <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider flex items-center space-x-2">
              <ShieldAlert className="w-4 h-4 text-rose-400" />
              <span>Known Vulnerabilities Affecting {activePackage.name}</span>
            </h3>

            {activePackage.vulnerabilities.length === 0 ? (
              <div className="bg-slate-900/60 border border-slate-800 rounded-2xl p-6 text-center space-y-2">
                <ShieldCheck className="w-8 h-8 text-emerald-400 mx-auto" />
                <div className="text-sm font-bold text-slate-200">No Active CVEs Indexed for {activePackage.name}</div>
                <p className="text-xs text-slate-400">This registered sample package currently has zero unpatched vulnerabilities in the local store.</p>
              </div>
            ) : (
              <div className="space-y-3">
                {activePackage.vulnerabilities.map((v) => {
                  const pkgRange = v.affectedPackages.find(
                    (p) => SlugEngine.normalizePackageSlug(p.ecosystem, p.name) === SlugEngine.normalizePackageSlug(activePackage.ecosystem, activePackage.name)
                  );
                  return (
                    <div
                      key={v.id}
                      className="bg-slate-900/90 border border-slate-800 hover:border-cyan-500/40 rounded-xl p-4 transition-all space-y-3"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <button
                              onClick={() =>
                                onNavigate(
                                  SlugEngine.getEcosystemPackageVulnUrl(activePackage.ecosystem, activePackage.name, v.cveId || v.id)
                                )
                              }
                              className="text-sm font-mono font-bold text-cyan-300 hover:underline"
                            >
                              {v.cveId || v.id}
                            </button>
                            <span className={`px-2 py-0.5 text-[11px] font-bold rounded border ${SEVERITY_BADGE[v.severity] || SEVERITY_BADGE.Unknown}`}>
                              {v.severity} {v.cvss ? `(${v.cvss.score})` : ''}
                            </span>
                            {v.ghsaId && (
                              <button
                                onClick={() => onNavigate(SlugEngine.getGhsaUrl(v.ghsaId!))}
                                className="text-[11px] font-mono text-indigo-300 bg-indigo-950/50 border border-indigo-500/30 px-2 py-0.5 rounded hover:bg-indigo-900/50"
                              >
                                {v.ghsaId}
                              </button>
                            )}
                          </div>
                          <h4 className="text-sm font-bold text-white">{v.title}</h4>
                        </div>

                        <button
                          onClick={() => onNavigate(v.cveId ? SlugEngine.getCveUrl(v.cveId) : SlugEngine.getAdvisoryUrl(v.id))}
                          className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-cyan-300 rounded-lg"
                        >
                          Inspect Full Record
                        </button>
                      </div>

                      {pkgRange && (
                        <div className="flex flex-wrap items-center gap-4 text-xs bg-slate-950/70 border border-slate-800/80 rounded-lg px-3 py-2 font-mono">
                          <div>
                            <span className="text-slate-500">Vulnerable: </span>
                            <span className="text-rose-300">{pkgRange.vulnerableVersionRanges.join(', ')}</span>
                          </div>
                          <div>
                            <span className="text-slate-500">Patched: </span>
                            <span className="text-emerald-300">{pkgRange.patchedVersions.join(', ') || pkgRange.fixedVersion || 'See advisory'}</span>
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}

      {/* VIEW 2: VULNERABILITY / CVE / GHSA / OSV / ADVISORY DETAIL */}
      {!notFoundReason &&
        !detailLoading &&
        (parsedRoute.type === 'cve' ||
          parsedRoute.type === 'ghsa' ||
          parsedRoute.type === 'osv' ||
          parsedRoute.type === 'advisory' ||
          parsedRoute.type === 'ecosystem-vuln' ||
          parsedRoute.type === 'ecosystem-pkg-vuln') &&
        activeVuln && (
          <div className="space-y-6">
            <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-6 space-y-5">
              {/* Top Identifiers & Severity */}
              <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
                <div className="space-y-2.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`px-2.5 py-1 text-xs font-bold rounded-lg border ${SEVERITY_BADGE[activeVuln.severity] || SEVERITY_BADGE.Unknown}`}>
                      {activeVuln.severity}
                    </span>
                    {activeVuln.cvss && (
                      <span className="px-2.5 py-1 text-xs font-mono font-bold rounded-lg bg-slate-950 border border-slate-700 text-cyan-300">
                        CVSS v{activeVuln.cvss.version}: {activeVuln.cvss.score.toFixed(1)}
                      </span>
                    )}
                    {activeVuln.cwes?.map((cwe) => (
                      <span key={cwe} className="px-2 py-0.5 text-[11px] font-mono bg-indigo-950/60 text-indigo-300 border border-indigo-700/40 rounded">
                        {cwe}
                      </span>
                    ))}
                  </div>

                  <h2 className="text-xl sm:text-2xl font-black text-white leading-snug">
                    <span className="font-mono text-cyan-400 mr-2">{activeVuln.cveId || activeVuln.id}:</span>
                    {activeVuln.title}
                  </h2>

                  <div className="flex flex-wrap items-center gap-4 text-xs text-slate-400 font-mono">
                    <span className="flex items-center space-x-1">
                      <Clock className="w-3.5 h-3.5 text-slate-500" />
                      <span>Published: {new Date(activeVuln.publishedDate).toLocaleDateString()}</span>
                    </span>
                    <span>Modified: {new Date(activeVuln.lastModifiedDate).toLocaleDateString()}</span>
                  </div>
                </div>

                {/* Canonical Alias Slugs Switcher */}
                <div className="bg-slate-950 border border-slate-800 rounded-xl p-3 space-y-2 min-w-[260px]">
                  <div className="text-[10px] uppercase tracking-wider text-slate-400 font-bold">Canonical Routes</div>
                  <div className="flex flex-col gap-1.5 text-xs font-mono">
                    {activeVuln.cveId && (
                      <button
                        onClick={() => onNavigate(SlugEngine.getCveUrl(activeVuln.cveId!))}
                        className="text-left text-cyan-300 hover:underline truncate"
                      >
                        {SlugEngine.getCveUrl(activeVuln.cveId)}
                      </button>
                    )}
                    {activeVuln.ghsaId && (
                      <button
                        onClick={() => onNavigate(SlugEngine.getGhsaUrl(activeVuln.ghsaId!))}
                        className="text-left text-indigo-300 hover:underline truncate"
                      >
                        {SlugEngine.getGhsaUrl(activeVuln.ghsaId)}
                      </button>
                    )}
                    {activeVuln.osvId && (
                      <button
                        onClick={() => onNavigate(SlugEngine.getOsvUrl(activeVuln.osvId!))}
                        className="text-left text-emerald-300 hover:underline truncate"
                      >
                        {SlugEngine.getOsvUrl(activeVuln.osvId)}
                      </button>
                    )}
                    {activeVuln.advisoryId && (
                      <button
                        onClick={() => onNavigate(SlugEngine.getAdvisoryUrl(activeVuln.advisoryId!))}
                        className="text-left text-amber-300 hover:underline truncate"
                      >
                        {SlugEngine.getAdvisoryUrl(activeVuln.advisoryId)}
                      </button>
                    )}
                  </div>
                </div>
              </div>

              {/* Description & CVSS Vector */}
              <div className="bg-slate-950/70 border border-slate-800/80 rounded-xl p-4 space-y-2">
                <p className="text-sm text-slate-200 leading-relaxed whitespace-pre-line">{activeVuln.description}</p>
                {activeVuln.cvss?.vectorString && (
                  <div className="pt-2 border-t border-slate-800/70 text-xs font-mono text-slate-400">
                    Vector: <span className="text-cyan-300">{activeVuln.cvss.vectorString}</span>
                  </div>
                )}
              </div>

              {/* Affected Ecosystems & Packages */}
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-bold uppercase tracking-wider text-slate-300 flex items-center space-x-2">
                    <Package className="w-4 h-4 text-cyan-400" />
                    <span>Affected Packages & Version Ranges</span>
                  </h3>
                  <div className="flex flex-wrap gap-1.5">
                    {activeVuln.affectedEcosystems.map((eco) => (
                      <button
                        key={eco}
                        onClick={() => onNavigate(SlugEngine.getEcosystemUrl(eco))}
                        className="px-2 py-0.5 text-[11px] font-mono bg-slate-800 hover:bg-slate-700 text-cyan-300 rounded border border-slate-700"
                      >
                        {eco}
                      </button>
                    ))}
                  </div>
                </div>

                {activeVuln.affectedPackages.length > 0 ? (
                  <div className="overflow-x-auto border border-slate-800 rounded-xl">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-slate-950 text-slate-400 uppercase font-mono text-[11px] border-b border-slate-800">
                        <tr>
                          <th className="px-4 py-2.5">Ecosystem</th>
                          <th className="px-4 py-2.5">Package Name</th>
                          <th className="px-4 py-2.5">Vulnerable Ranges</th>
                          <th className="px-4 py-2.5">Patched Versions</th>
                          <th className="px-4 py-2.5">Package Route</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/70 font-mono">
                        {activeVuln.affectedPackages.map((pkg, idx) => (
                          <tr key={`${pkg.ecosystem}-${pkg.name}-${idx}`} className="bg-slate-900/40 hover:bg-slate-800/40">
                            <td className="px-4 py-2.5 text-slate-300">{pkg.ecosystem}</td>
                            <td className="px-4 py-2.5 font-bold text-white">{pkg.name}</td>
                            <td className="px-4 py-2.5 text-rose-300">{pkg.vulnerableVersionRanges.join(', ')}</td>
                            <td className="px-4 py-2.5 text-emerald-300">{pkg.patchedVersions.join(', ') || pkg.fixedVersion || '—'}</td>
                            <td className="px-4 py-2.5">
                              <button
                                onClick={() => onNavigate(SlugEngine.getPackageUrl(pkg.ecosystem, pkg.name))}
                                className="text-cyan-400 hover:underline"
                              >
                                {SlugEngine.getPackageUrl(pkg.ecosystem, pkg.name)}
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p className="text-xs text-slate-500">No specific package coordinates listed.</p>
                )}
              </div>

              {/* Source Provenance & References */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-2">
                <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-4 space-y-2.5">
                  <div className="text-xs font-bold uppercase tracking-wider text-slate-300 flex items-center space-x-2">
                    <Database className="w-4 h-4 text-emerald-400" />
                    <span>Official Source Provenance</span>
                  </div>
                  <div className="space-y-2">
                    {activeVuln.sources.map((src, i) => (
                      <div key={i} className="flex items-center justify-between text-xs bg-slate-900/80 border border-slate-800 rounded-lg px-3 py-2">
                        <div>
                          <div className="font-bold text-slate-200">{src.sourceName}</div>
                          <div className="text-[11px] font-mono text-slate-400">
                            ID: {src.sourceId} • Synced {new Date(src.fetchedAt).toLocaleDateString()}
                          </div>
                        </div>
                        {(src.url || src.sourceUrl) && (
                          <a
                            href={src.url || src.sourceUrl}
                            target="_blank"
                            rel="noreferrer"
                            className="text-cyan-400 hover:text-cyan-300 p-1"
                          >
                            <ExternalLink className="w-3.5 h-3.5" />
                          </a>
                        )}
                      </div>
                    ))}
                  </div>
                </div>

                <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-4 space-y-2.5">
                  <div className="text-xs font-bold uppercase tracking-wider text-slate-300 flex items-center space-x-2">
                    <ExternalLink className="w-4 h-4 text-cyan-400" />
                    <span>External Advisories & References</span>
                  </div>
                  <div className="space-y-1.5 max-h-48 overflow-y-auto">
                    {activeVuln.references.map((ref, i) => (
                      <a
                        key={i}
                        href={ref.url}
                        target="_blank"
                        rel="noreferrer"
                        className="flex items-center justify-between text-xs bg-slate-900/80 hover:bg-slate-800 border border-slate-800 rounded-lg px-3 py-2 text-cyan-300"
                      >
                        <span className="truncate mr-2">{ref.title || ref.source || ref.url}</span>
                        <ExternalLink className="w-3 h-3 shrink-0" />
                      </a>
                    ))}
                  </div>
                </div>
              </div>

              {/* Schema.org JSON-LD Preview */}
              <div className="pt-2 border-t border-slate-800/80">
                <button
                  onClick={() => setShowJsonLd(!showJsonLd)}
                  className="text-xs font-mono text-indigo-300 hover:text-indigo-200 flex items-center space-x-1.5"
                >
                  <Code className="w-3.5 h-3.5" />
                  <span>{showJsonLd ? 'Hide Schema.org JSON-LD Metadata' : 'Inspect Schema.org JSON-LD Structured Data'}</span>
                </button>
                {showJsonLd && (
                  <pre className="mt-2 p-3 bg-slate-950 border border-slate-800 rounded-xl text-[11px] font-mono text-emerald-300 overflow-x-auto">
                    {JSON.stringify(SlugEngine.generateVulnerabilityJsonLd(activeVuln, fullCanonicalUrl), null, 2)}
                  </pre>
                )}
              </div>
            </div>
          </div>
        )}

      {/* VIEW 3: DIRECTORY ROOT OR ECOSYSTEM DETAIL */}
      {!notFoundReason && parsedRoute.type === 'ecosystem' && (
        <div className="space-y-8">
          {/* Selected Ecosystem Header */}
          {currentEcoDef ? (
            <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-6 space-y-4">
              <div className="flex flex-col md:flex-row md:items-start justify-between gap-4">
                <div className="space-y-2">
                  <div className="flex items-center space-x-2">
                    <button
                      onClick={() => onNavigate('/security/vuln')}
                      className="text-xs text-cyan-400 hover:text-cyan-300 flex items-center space-x-1"
                    >
                      <ArrowLeft className="w-3.5 h-3.5" />
                      <span>All Ecosystems</span>
                    </button>
                    <span className="text-slate-600">/</span>
                    <span className="text-xs font-mono uppercase tracking-wider text-slate-400">{currentEcoDef.type}</span>
                  </div>
                  <h2 className="text-2xl font-black text-white">{currentEcoDef.name}</h2>
                  <p className="text-xs text-slate-300 max-w-2xl">{currentEcoDef.description}</p>
                </div>

                <a
                  href={currentEcoDef.homepageUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="px-3.5 py-2 bg-slate-950 hover:bg-slate-800 border border-slate-700 rounded-xl text-xs font-semibold text-cyan-300 flex items-center space-x-1.5 self-start"
                >
                  <span>Official Tracker</span>
                  <ExternalLink className="w-3.5 h-3.5" />
                </a>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-3">
                  <div className="text-slate-500 font-semibold mb-1">Package Manager</div>
                  <div className="font-mono font-bold text-cyan-300">{currentEcoDef.packageManager}</div>
                </div>
                <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-3">
                  <div className="text-slate-500 font-semibold mb-1">Supported Advisory Sources</div>
                  <div className="text-slate-200">{currentEcoDef.supportedSources.join(' • ')}</div>
                </div>
                <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-3">
                  <div className="text-slate-500 font-semibold mb-1">Package Identification Rules</div>
                  <div className="text-slate-300">{currentEcoDef.packageRules}</div>
                </div>
              </div>

              <div className="space-y-2 pt-1">
                <div className="text-[11px] font-bold uppercase tracking-wider text-slate-400">Browse Tracked Packages</div>
                <div className="flex flex-wrap gap-2">
                  {currentEcoDef.samplePackages.map((pkg) => (
                    <button
                      key={pkg}
                      onClick={() => onNavigate(SlugEngine.getPackageUrl(currentEcoDef.slug, pkg))}
                      className="px-3 py-1.5 bg-slate-950 hover:bg-cyan-950/40 border border-slate-800 hover:border-cyan-500/50 rounded-lg text-xs font-mono text-cyan-200 transition-colors"
                    >
                      {pkg}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          ) : (
            /* All 16 Ecosystems Grid */
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-bold uppercase tracking-wider text-slate-300 flex items-center space-x-2">
                  <Layers className="w-4 h-4 text-cyan-400" />
                  <span>Supported Ecosystems Registry ({ecosystems.length || ECOSYSTEM_LIST.length})</span>
                </h2>
                <span className="text-xs text-slate-500 font-mono">/security/vuln/&#123;ecosystem&#125;</span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
                {(ecosystems.length > 0
                  ? ecosystems
                  : ECOSYSTEM_LIST.map((e) => ({ ...e, canonicalSlug: SlugEngine.getEcosystemUrl(e.slug), totalVulnerabilities: 0 }))
                ).map((eco) => (
                  <div
                    key={eco.id}
                    className="bg-slate-900/90 border border-slate-800 hover:border-cyan-500/40 rounded-xl p-4 flex flex-col justify-between space-y-3 transition-all group"
                  >
                    <div className="space-y-2">
                      <div className="flex items-start justify-between gap-2">
                        <button
                          onClick={() => onNavigate(SlugEngine.getEcosystemUrl(eco.slug))}
                          className="text-left font-bold text-sm text-white group-hover:text-cyan-300 transition-colors"
                        >
                          {eco.name}
                        </button>
                        <span className="px-1.5 py-0.5 text-[10px] font-mono bg-slate-950 border border-slate-800 text-cyan-300 rounded">
                          {eco.totalVulnerabilities} CVEs
                        </span>
                      </div>
                      <div className="text-[11px] font-mono text-slate-400">{eco.packageManager}</div>
                      <div className="text-[11px] text-slate-400 line-clamp-2">{eco.description}</div>
                    </div>

                    <div className="space-y-2 pt-2 border-t border-slate-800/70">
                      <div className="flex flex-wrap gap-1">
                        {eco.samplePackages.slice(0, 3).map((pkg) => (
                          <button
                            key={pkg}
                            onClick={() => onNavigate(SlugEngine.getPackageUrl(eco.slug, pkg))}
                            className="px-1.5 py-0.5 text-[10px] font-mono bg-slate-950 hover:bg-slate-800 text-slate-300 border border-slate-800 rounded"
                          >
                            {pkg}
                          </button>
                        ))}
                      </div>
                      <button
                        onClick={() => onNavigate(SlugEngine.getEcosystemUrl(eco.slug))}
                        className="w-full py-1.5 bg-slate-950 hover:bg-cyan-600/20 border border-slate-800 hover:border-cyan-500/40 rounded-lg text-[11px] font-mono text-cyan-300 transition-colors"
                      >
                        /security/vuln/{eco.slug}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Normalized Vulnerabilities Search & Directory Table */}
          <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-5 space-y-4">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
              <h3 className="text-sm font-bold text-white flex items-center space-x-2">
                <ShieldAlert className="w-4 h-4 text-rose-400" />
                <span>
                  {currentEcoDef ? `${currentEcoDef.name} Normalized Vulnerabilities` : 'Normalized Vulnerability Records'} ({totalVulns})
                </span>
              </h3>

              <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={searchInput}
                    onChange={(e) => setSearchInput(e.target.value)}
                    placeholder="Filter CVE, CWE, package..."
                    className="pl-8 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
                  />
                </div>

                {!currentEcoDef && (
                  <select
                    value={ecoFilter}
                    onChange={(e) => setEcoFilter(e.target.value)}
                    className="bg-slate-950 border border-slate-800 text-slate-200 text-xs rounded-lg px-2.5 py-1.5"
                  >
                    <option value="all">All Ecosystems</option>
                    {ECOSYSTEM_LIST.map((e) => (
                      <option key={e.id} value={e.slug}>
                        {e.name}
                      </option>
                    ))}
                  </select>
                )}

                <select
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value)}
                  className="bg-slate-950 border border-slate-800 text-slate-200 text-xs rounded-lg px-2.5 py-1.5"
                >
                  <option value="all">All Severities</option>
                  <option value="Critical">Critical</option>
                  <option value="High">High</option>
                  <option value="Medium">Medium</option>
                  <option value="Low">Low</option>
                </select>

                <select
                  value={sortBy}
                  onChange={(e) => setSortBy(e.target.value)}
                  className="bg-slate-950 border border-slate-800 text-slate-200 text-xs rounded-lg px-2.5 py-1.5"
                >
                  <option value="date">Newest First</option>
                  <option value="severity">Highest Severity</option>
                  <option value="title">Title A-Z</option>
                </select>
              </div>
            </div>

            {vulnsLoading ? (
              <div className="py-10 text-center text-xs text-slate-400 flex items-center justify-center space-x-2">
                <RefreshCw className="w-4 h-4 animate-spin text-cyan-400" />
                <span>Loading normalized records...</span>
              </div>
            ) : vulns.length === 0 ? (
              <div className="py-10 text-center text-xs text-slate-400">
                No normalized vulnerability records match these filters.
              </div>
            ) : (
              <div className="divide-y divide-slate-800/80">
                {vulns.map((v) => (
                  <div key={v.id} className="py-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          onClick={() =>
                            onNavigate(
                              v.cveId
                                ? SlugEngine.getCveUrl(v.cveId)
                                : v.ghsaId
                                ? SlugEngine.getGhsaUrl(v.ghsaId)
                                : SlugEngine.getAdvisoryUrl(v.advisoryId || v.id)
                            )
                          }
                          className="text-xs font-mono font-bold text-cyan-300 hover:underline"
                        >
                          {v.cveId || v.id}
                        </button>
                        <span className={`px-2 py-0.5 text-[10px] font-bold rounded border ${SEVERITY_BADGE[v.severity] || SEVERITY_BADGE.Unknown}`}>
                          {v.severity}
                        </span>
                        {v.cvss && (
                          <span className="text-[11px] font-mono text-slate-400">CVSS {v.cvss.score.toFixed(1)}</span>
                        )}
                        {v.ghsaId && (
                          <button
                            onClick={() => onNavigate(SlugEngine.getGhsaUrl(v.ghsaId!))}
                            className="text-[11px] font-mono text-indigo-300 hover:underline"
                          >
                            {v.ghsaId}
                          </button>
                        )}
                      </div>
                      <div className="text-sm font-semibold text-white">{v.title}</div>
                      <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono text-slate-400">
                        {v.affectedPackages.slice(0, 4).map((p, idx) => (
                          <button
                            key={idx}
                            onClick={() => onNavigate(SlugEngine.getPackageUrl(p.ecosystem, p.name))}
                            className="px-1.5 py-0.5 bg-slate-950 hover:bg-slate-800 border border-slate-800 rounded text-slate-300"
                          >
                            {p.ecosystem}:{p.name}
                          </button>
                        ))}
                      </div>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        onClick={() =>
                          onNavigate(
                            v.cveId
                              ? SlugEngine.getCveUrl(v.cveId)
                              : v.advisoryId
                              ? SlugEngine.getAdvisoryUrl(v.advisoryId)
                              : SlugEngine.getEcosystemUrl(v.affectedEcosystems[0] || 'debian')
                          )
                        }
                        className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-cyan-300 rounded-lg"
                      >
                        View Canonical Slug
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Official Intelligence Sources & Live Sync */}
          {!currentEcoDef && (
            <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-5 space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h3 className="text-sm font-bold text-white flex items-center space-x-2">
                    <Server className="w-4 h-4 text-emerald-400" />
                    <span>Official Intelligence Feeds & Provenance</span>
                  </h3>
                  <p className="text-xs text-slate-400">
                    Synchronizes real vulnerability advisories directly from official security feeds with deduplication and source tracking.
                  </p>
                </div>
                <button
                  onClick={handleSyncFeeds}
                  disabled={syncingSources}
                  className="px-3.5 py-2 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-bold rounded-xl flex items-center space-x-2 self-start"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${syncingSources ? 'animate-spin' : ''}`} />
                  <span>{syncingSources ? 'Syncing Official Feeds...' : 'Sync Official Feeds'}</span>
                </button>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                {sources.map((src) => (
                  <div key={src.id} className="bg-slate-950/80 border border-slate-800 rounded-xl p-3.5 space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-bold text-slate-200">{src.name}</span>
                      {src.status === 'healthy' ? (
                        <span className="flex items-center space-x-1 text-[10px] font-bold uppercase text-emerald-400">
                          <CheckCircle2 className="w-3 h-3" />
                          <span>Healthy</span>
                        </span>
                      ) : (
                        <span className="flex items-center space-x-1 text-[10px] font-bold uppercase text-amber-400">
                          <AlertTriangle className="w-3 h-3" />
                          <span>{src.status}</span>
                        </span>
                      )}
                    </div>
                    <div className="text-[11px] font-mono text-slate-500 truncate">{src.endpoint}</div>
                    <div className="flex items-center justify-between text-[11px] text-slate-400 pt-1 border-t border-slate-900">
                      <span>Records: {src.recordsFetched}</span>
                      <span>{src.lastSyncedAt ? new Date(src.lastSyncedAt).toLocaleDateString() : 'Never'}</span>
                    </div>
                    {src.lastError && <div className="text-[10px] text-amber-300 font-mono">{src.lastError}</div>}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
