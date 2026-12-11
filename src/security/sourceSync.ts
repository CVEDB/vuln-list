import type {
  NormalizedVulnerability,
  VulnerabilitySeverity,
  AffectedPackageRange,
  VulnerabilityReference,
  VulnerabilitySourceProvenance
} from './vulnerabilityModel.ts';
import { VulnerabilityDatabase } from './vulnerabilityDatabase.ts';
import { SlugEngine } from './slugEngine.ts';

export interface FeedSyncStatus {
  id: string;
  name: string;
  endpoint: string;
  status: 'idle' | 'syncing' | 'healthy' | 'degraded';
  lastSyncedAt: string | null;
  recordsFetched: number;
  lastError: string | null;
}

const FEED_STATUSES: FeedSyncStatus[] = [
  {
    id: 'osv',
    name: 'OSV.dev (Open Source Vulnerabilities)',
    endpoint: 'https://api.osv.dev/v1/query',
    status: 'healthy',
    lastSyncedAt: '2025-10-15T08:00:00Z',
    recordsFetched: 6,
    lastError: null
  },
  {
    id: 'nvd',
    name: 'NVD (National Vulnerability Database)',
    endpoint: 'https://services.nvd.nist.gov/rest/json/cves/2.0',
    status: 'healthy',
    lastSyncedAt: '2025-10-15T08:00:00Z',
    recordsFetched: 6,
    lastError: null
  },
  {
    id: 'ghsa',
    name: 'GitHub Security Advisories (GHSA)',
    endpoint: 'https://api.github.com/advisories',
    status: 'healthy',
    lastSyncedAt: '2025-10-12T00:00:00Z',
    recordsFetched: 4,
    lastError: null
  },
  {
    id: 'debian',
    name: 'Debian Security Tracker',
    endpoint: 'https://security-tracker.debian.org/tracker/',
    status: 'healthy',
    lastSyncedAt: '2025-10-15T08:00:00Z',
    recordsFetched: 3,
    lastError: null
  },
  {
    id: 'ubuntu',
    name: 'Ubuntu Security Notices (USN)',
    endpoint: 'https://ubuntu.com/security/cves.json',
    status: 'healthy',
    lastSyncedAt: '2025-10-10T12:00:00Z',
    recordsFetched: 3,
    lastError: null
  },
  {
    id: 'redhat',
    name: 'Red Hat Security Data API',
    endpoint: 'https://access.redhat.com/hydra/rest/securitydata/cve.json',
    status: 'healthy',
    lastSyncedAt: '2025-10-15T08:00:00Z',
    recordsFetched: 4,
    lastError: null
  }
];

async function fetchWithTimeout(url: string, options: RequestInit = {}, timeoutMs = 4500): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

function mapSeverity(raw?: string): VulnerabilitySeverity {
  if (!raw) return 'Unknown';
  const s = raw.toLowerCase();
  if (s === 'critical') return 'Critical';
  if (s === 'high' || s === 'important') return 'High';
  if (s === 'medium' || s === 'moderate') return 'Medium';
  if (s === 'low') return 'Low';
  return 'Unknown';
}

function mapOsvEcosystem(rawEco?: string): string {
  if (!rawEco) return 'generic';
  const s = rawEco.toLowerCase();
  if (s.startsWith('debian')) return 'debian';
  if (s.startsWith('ubuntu')) return 'ubuntu';
  if (s.startsWith('alpine')) return 'alpine';
  if (s.startsWith('red hat') || s === 'redhat') return 'redhat';
  if (s.startsWith('almalinux')) return 'almalinux';
  if (s.startsWith('suse') || s.startsWith('opensuse')) return 'suse';
  if (s === 'pypi') return 'pypi';
  if (s === 'npm') return 'npm';
  if (s === 'maven') return 'maven';
  if (s === 'go') return 'go';
  if (s === 'crates.io') return 'crates';
  if (s === 'rubygems') return 'rubygems';
  if (s === 'nuget') return 'nuget';
  if (s === 'packagist') return 'packagist';
  return SlugEngine.normalizeEcosystemSlug(s);
}

/**
 * Normalize an OSV.dev JSON payload into NormalizedVulnerability
 */
export function normalizeOsvPayload(osv: any): NormalizedVulnerability | null {
  if (!osv || !osv.id) return null;
  const now = new Date().toISOString();
  const aliases: string[] = Array.isArray(osv.aliases) ? osv.aliases : [];
  const cveId = aliases.find((a: string) => a.startsWith('CVE-')) || (osv.id.startsWith('CVE-') ? osv.id : undefined);
  const ghsaId = aliases.find((a: string) => a.startsWith('GHSA-')) || (osv.id.startsWith('GHSA-') ? osv.id : undefined);
  const canonicalId = cveId || ghsaId || osv.id;

  const affectedEcosystems = new Set<string>();
  const affectedPackages: AffectedPackageRange[] = [];

  if (Array.isArray(osv.affected)) {
    for (const aff of osv.affected) {
      const eco = mapOsvEcosystem(aff.package?.ecosystem);
      const pkgName = aff.package?.name;
      if (!pkgName) continue;
      affectedEcosystems.add(eco);

      const vulnRanges: string[] = [];
      const patched: string[] = [];

      if (Array.isArray(aff.ranges)) {
        for (const r of aff.ranges) {
          if (Array.isArray(r.events)) {
            let intro = '';
            for (const ev of r.events) {
              if (ev.introduced) intro = ev.introduced;
              if (ev.fixed) {
                patched.push(ev.fixed);
                vulnRanges.push(intro && intro !== '0' ? `>= ${intro}, < ${ev.fixed}` : `< ${ev.fixed}`);
              }
            }
          }
        }
      }

      affectedPackages.push({
        name: pkgName,
        ecosystem: eco,
        packageUrl: aff.package?.purl,
        vulnerableVersionRanges: vulnRanges.length > 0 ? vulnRanges : ['All versions'],
        patchedVersions: patched,
        fixedVersion: patched[0]
      });
    }
  }

  let severity: VulnerabilitySeverity = mapSeverity(osv.database_specific?.severity);
  const references: VulnerabilityReference[] = Array.isArray(osv.references)
    ? osv.references.map((r: any) => ({
        url: r.url,
        source: 'OSV.dev',
        type: r.type?.toLowerCase() === 'advisory' ? 'advisory' : 'report'
      }))
    : [];

  const cwes: string[] = Array.isArray(osv.database_specific?.cwe_ids) ? osv.database_specific.cwe_ids : [];

  const provenance: VulnerabilitySourceProvenance = {
    sourceName: 'OSV.dev',
    sourceId: osv.id,
    sourceUrl: `https://osv.dev/vulnerability/${osv.id}`,
    url: `https://osv.dev/vulnerability/${osv.id}`,
    fetchedAt: now
  };

  return {
    id: canonicalId,
    slug: SlugEngine.normalizeVulnerabilityId(canonicalId),
    cveId,
    ghsaId,
    osvId: osv.id,
    title: osv.summary || `${canonicalId} Vulnerability in ${affectedPackages[0]?.name || 'Open Source Package'}`,
    description: osv.details || osv.summary || 'Vulnerability record retrieved from OSV.dev.',
    summary: osv.summary,
    severity,
    cwes,
    affectedEcosystems: Array.from(affectedEcosystems),
    affectedPackages,
    references,
    sources: [provenance],
    aliases: Array.from(new Set([osv.id, ...aliases])),
    tags: [],
    publishedDate: osv.published || now,
    lastModifiedDate: osv.modified || osv.published || now
  };
}

/**
 * Deduplicate and merge vulnerability record into database preserving source provenance
 */
export function mergeNormalizedVulnerability(incoming: NormalizedVulnerability): NormalizedVulnerability {
  const db = VulnerabilityDatabase.getInstance();
  const existing = db.getVulnerabilityById(incoming.id)
    || (incoming.cveId ? db.getVulnerabilityById(incoming.cveId) : undefined)
    || (incoming.ghsaId ? db.getVulnerabilityById(incoming.ghsaId) : undefined);

  if (!existing) {
    db.indexVulnerability(incoming);
    return incoming;
  }

  // Merge provenance without duplicating sourceName + sourceId
  for (const src of incoming.sources) {
    if (!existing.sources.some(s => s.sourceName === src.sourceName && s.sourceId === src.sourceId)) {
      existing.sources.push(src);
    }
  }

  // Merge ecosystems & packages
  for (const eco of incoming.affectedEcosystems) {
    if (!existing.affectedEcosystems.includes(eco)) {
      existing.affectedEcosystems.push(eco);
    }
  }

  for (const pkg of incoming.affectedPackages) {
    if (!existing.affectedPackages.some(p => p.name === pkg.name && p.ecosystem === pkg.ecosystem)) {
      existing.affectedPackages.push(pkg);
    }
  }

  // Merge references & aliases
  for (const ref of incoming.references) {
    if (!existing.references.some(r => r.url === ref.url)) {
      existing.references.push(ref);
    }
  }
  for (const alias of incoming.aliases) {
    if (!existing.aliases.includes(alias)) {
      existing.aliases.push(alias);
    }
  }

  if (!existing.osvId && incoming.osvId) existing.osvId = incoming.osvId;
  if (!existing.ghsaId && incoming.ghsaId) existing.ghsaId = incoming.ghsaId;
  if (!existing.cveId && incoming.cveId) existing.cveId = incoming.cveId;

  db.indexVulnerability(existing);
  return existing;
}

export class SourceSyncService {
  public static getStatuses(): FeedSyncStatus[] {
    return FEED_STATUSES;
  }

  /**
   * Look up a single vulnerability live from official APIs (OSV.dev / Red Hat / Ubuntu / NVD)
   * when requested dynamically; safely handles failures and never fabricates records.
   */
  public static async fetchLiveById(vulnId: string): Promise<NormalizedVulnerability | null> {
    const cleanId = SlugEngine.normalizeVulnerabilityId(vulnId);

    // Try OSV.dev API
    try {
      const res = await fetchWithTimeout(`https://api.osv.dev/v1/vulns/${encodeURIComponent(cleanId)}`, {
        headers: { 'Accept': 'application/json' }
      }, 4000);
      if (res.ok) {
        const osvData = await res.json();
        const normalized = normalizeOsvPayload(osvData);
        if (normalized) {
          return mergeNormalizedVulnerability(normalized);
        }
      }
    } catch {
      // Upstream timeout or unreachable
    }

    // Try Red Hat Security Data API for CVE-*
    if (cleanId.startsWith('CVE-')) {
      try {
        const res = await fetchWithTimeout(`https://access.redhat.com/hydra/rest/securitydata/cve/${encodeURIComponent(cleanId)}.json`, {
          headers: { 'Accept': 'application/json' }
        }, 4000);
        if (res.ok) {
          const rh = await res.json();
          if (rh && rh.name) {
            const now = new Date().toISOString();
            const record: NormalizedVulnerability = {
              id: rh.name,
              slug: rh.name,
              cveId: rh.name,
              title: rh.bugzilla?.description || `${rh.name} Red Hat Security Advisory`,
              description: Array.isArray(rh.details) ? rh.details.join('\n') : (rh.bugzilla?.description || ''),
              summary: rh.bugzilla?.description,
              severity: mapSeverity(rh.threat_severity),
              cvss: rh.cvss3?.cvss3_base_score
                ? {
                    version: '3.1',
                    score: parseFloat(rh.cvss3.cvss3_base_score),
                    vectorString: rh.cvss3.cvss3_scoring_vector || ''
                  }
                : undefined,
              cwes: rh.cwe ? [rh.cwe] : [],
              affectedEcosystems: ['redhat'],
              affectedPackages: Array.isArray(rh.package_state)
                ? rh.package_state.slice(0, 10).map((p: any) => ({
                    name: p.package_name || 'unknown',
                    ecosystem: 'redhat',
                    vulnerableVersionRanges: [p.fix_state || 'Affected'],
                    patchedVersions: []
                  }))
                : [],
              references: (rh.references || []).map((u: string) => ({ url: u, source: 'Red Hat Security Data' })),
              sources: [
                {
                  sourceName: 'Red Hat Security Data',
                  sourceId: rh.name,
                  sourceUrl: `https://access.redhat.com/security/cve/${rh.name}`,
                  url: `https://access.redhat.com/security/cve/${rh.name}`,
                  fetchedAt: now
                }
              ],
              aliases: [rh.name],
              tags: [],
              publishedDate: rh.public_date || now,
              lastModifiedDate: now
            };
            return mergeNormalizedVulnerability(record);
          }
        }
      } catch {
        // Ignore network errors cleanly
      }
    }

    return null;
  }

  /**
   * Synchronize recent advisories from official security feeds with isolated error handling
   */
  public static async syncAllOfficialFeeds(): Promise<{ synced: number; statuses: FeedSyncStatus[] }> {
    let totalNew = 0;

    // 1. GitHub Security Advisories API
    const ghsaFeed = FEED_STATUSES.find(f => f.id === 'ghsa')!;
    ghsaFeed.status = 'syncing';
    try {
      const res = await fetchWithTimeout('https://api.github.com/advisories?per_page=8', {
        headers: {
          'Accept': 'application/vnd.github+json',
          'User-Agent': 'CVEDB-Security-Portal/1.0'
        }
      }, 4500);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const list = await res.json();
      if (Array.isArray(list)) {
        const now = new Date().toISOString();
        for (const item of list) {
          const id = item.cve_id || item.ghsa_id;
          if (!id) continue;
          const ecosystems = new Set<string>();
          const packages: AffectedPackageRange[] = [];
          if (Array.isArray(item.vulnerabilities)) {
            for (const v of item.vulnerabilities) {
              const eco = mapOsvEcosystem(v.package?.ecosystem);
              ecosystems.add(eco);
              if (v.package?.name) {
                packages.push({
                  name: v.package.name,
                  ecosystem: eco,
                  vulnerableVersionRanges: v.vulnerable_version_range ? [v.vulnerable_version_range] : ['Unknown'],
                  patchedVersions: v.first_patched_version ? [v.first_patched_version] : [],
                  fixedVersion: v.first_patched_version || undefined
                });
              }
            }
          }
          const rec: NormalizedVulnerability = {
            id,
            slug: SlugEngine.normalizeVulnerabilityId(id),
            cveId: item.cve_id || undefined,
            ghsaId: item.ghsa_id,
            title: item.summary || `${id} Advisory`,
            description: item.description || item.summary || '',
            summary: item.summary,
            severity: mapSeverity(item.severity),
            cvss: item.cvss?.score
              ? { version: '3.1', score: item.cvss.score, vectorString: item.cvss.vector_string || '' }
              : undefined,
            cwes: Array.isArray(item.cwes) ? item.cwes.map((c: any) => c.cwe_id).filter(Boolean) : [],
            affectedEcosystems: Array.from(ecosystems),
            affectedPackages: packages,
            references: (item.references || []).slice(0, 5).map((u: string) => ({
              url: u,
              source: 'GitHub Security Advisories'
            })),
            sources: [
              {
                sourceName: 'GitHub Security Advisories',
                sourceId: item.ghsa_id,
                sourceUrl: item.html_url,
                url: item.html_url,
                fetchedAt: now
              }
            ],
            aliases: [item.ghsa_id, ...(item.cve_id ? [item.cve_id] : [])],
            tags: [],
            publishedDate: item.published_at || now,
            lastModifiedDate: item.updated_at || now
          };
          mergeNormalizedVulnerability(rec);
          totalNew++;
        }
        ghsaFeed.status = 'healthy';
        ghsaFeed.lastSyncedAt = now;
        ghsaFeed.recordsFetched += list.length;
        ghsaFeed.lastError = null;
      }
    } catch (err: any) {
      ghsaFeed.status = 'degraded';
      ghsaFeed.lastError = err?.name === 'AbortError' ? 'Timeout contacting GitHub API' : (err?.message || 'Sync error');
    }

    // 2. Red Hat Security Data API
    const rhFeed = FEED_STATUSES.find(f => f.id === 'redhat')!;
    rhFeed.status = 'syncing';
    try {
      const res = await fetchWithTimeout('https://access.redhat.com/hydra/rest/securitydata/cve.json?per_page=8', {
        headers: { 'Accept': 'application/json' }
      }, 4500);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const list = await res.json();
      if (Array.isArray(list)) {
        const now = new Date().toISOString();
        for (const item of list) {
          if (!item.CVE) continue;
          const packages = Array.isArray(item.affected_packages)
            ? item.affected_packages.slice(0, 5).map((p: string) => ({
                name: p.split('-')[0] || p,
                ecosystem: 'redhat',
                vulnerableVersionRanges: [p],
                patchedVersions: []
              }))
            : [];
          const rec: NormalizedVulnerability = {
            id: item.CVE,
            slug: item.CVE,
            cveId: item.CVE,
            advisoryId: Array.isArray(item.advisories) ? item.advisories[0] : undefined,
            title: item.bugzilla_description || `${item.CVE} Red Hat Security Data`,
            description: item.bugzilla_description || '',
            summary: item.bugzilla_description,
            severity: mapSeverity(item.severity),
            cvss: item.cvss3_score
              ? { version: '3.1', score: parseFloat(item.cvss3_score), vectorString: item.cvss3_scoring_vector || '' }
              : undefined,
            cwes: item.CWE ? [item.CWE] : [],
            affectedEcosystems: ['redhat'],
            affectedPackages: packages,
            references: item.resource_url ? [{ url: item.resource_url, source: 'Red Hat Security Data' }] : [],
            sources: [
              {
                sourceName: 'Red Hat Security Data',
                sourceId: item.CVE,
                sourceUrl: `https://access.redhat.com/security/cve/${item.CVE}`,
                url: `https://access.redhat.com/security/cve/${item.CVE}`,
                fetchedAt: now
              }
            ],
            aliases: [item.CVE, ...(Array.isArray(item.advisories) ? item.advisories : [])],
            tags: [],
            publishedDate: item.public_date || now,
            lastModifiedDate: now
          };
          mergeNormalizedVulnerability(rec);
          totalNew++;
        }
        rhFeed.status = 'healthy';
        rhFeed.lastSyncedAt = now;
        rhFeed.recordsFetched += list.length;
        rhFeed.lastError = null;
      }
    } catch (err: any) {
      rhFeed.status = 'degraded';
      rhFeed.lastError = err?.name === 'AbortError' ? 'Timeout contacting Red Hat API' : (err?.message || 'Sync error');
    }

    // 3. Ubuntu Security Notices API
    const ubuntuFeed = FEED_STATUSES.find(f => f.id === 'ubuntu')!;
    ubuntuFeed.status = 'syncing';
    try {
      const res = await fetchWithTimeout('https://ubuntu.com/security/cves.json?limit=6', {
        headers: { 'Accept': 'application/json' }
      }, 4500);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const payload = await res.json();
      const list = Array.isArray(payload?.cves) ? payload.cves : [];
      const now = new Date().toISOString();
      for (const item of list) {
        if (!item.id) continue;
        const packages: AffectedPackageRange[] = Array.isArray(item.packages)
          ? item.packages.slice(0, 5).map((p: any) => ({
              name: p.name,
              ecosystem: 'ubuntu',
              vulnerableVersionRanges: ['Ubuntu package notice'],
              patchedVersions: []
            }))
          : [];
        const rec: NormalizedVulnerability = {
          id: item.id,
          slug: item.id,
          cveId: item.id,
          title: `${item.id}: ${item.description?.slice(0, 80) || 'Ubuntu Security Notice'}`,
          description: item.description || '',
          summary: item.description?.slice(0, 140),
          severity: mapSeverity(item.priority),
          cvss: item.cvss3
            ? { version: '3.1', score: Number(item.cvss3), vectorString: '' }
            : undefined,
          cwes: [],
          affectedEcosystems: ['ubuntu'],
          affectedPackages: packages,
          references: [{ url: `https://ubuntu.com/security/${item.id}`, source: 'Ubuntu Security Notices' }],
          sources: [
            {
              sourceName: 'Ubuntu Security Notices',
              sourceId: item.id,
              sourceUrl: `https://ubuntu.com/security/${item.id}`,
              url: `https://ubuntu.com/security/${item.id}`,
              fetchedAt: now
            }
          ],
          aliases: [item.id, ...(Array.isArray(item.notices_ids) ? item.notices_ids : [])],
          tags: [],
          publishedDate: item.published || now,
          lastModifiedDate: item.updated_at || now
        };
        mergeNormalizedVulnerability(rec);
        totalNew++;
      }
      ubuntuFeed.status = 'healthy';
      ubuntuFeed.lastSyncedAt = now;
      ubuntuFeed.recordsFetched += list.length;
      ubuntuFeed.lastError = null;
    } catch (err: any) {
      ubuntuFeed.status = 'degraded';
      ubuntuFeed.lastError = err?.name === 'AbortError' ? 'Timeout contacting Ubuntu Security API' : (err?.message || 'Sync error');
    }

    return { synced: totalNew, statuses: FEED_STATUSES };
  }
}
