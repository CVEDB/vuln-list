import type {
  NormalizedVulnerability,
  VulnerabilitySeverity,
  AffectedPackageRange,
  VulnerabilityReference,
  VulnerabilitySourceProvenance,
  CisaKevData,
  CweDefinition,
  CvedbFeedMeta
} from './vulnerabilityModel.ts';
import { SlugEngine } from './slugEngine.ts';
import { VulnerabilityDatabase } from './vulnerabilityDatabase.ts';

// Manifest of all 24 feeds tracked in https://github.com/CVEDB/vuln-list
export const CVEDB_LAST_UPDATED_SNAPSHOT: Record<string, string> = {
  "alma": "2023-05-05T19:02:04.923Z",
  "alpine": "2023-05-10T18:14:36.986Z",
  "alpine-unfixed": "2023-05-10T12:16:27.752Z",
  "amazon": "2023-05-04T06:24:48.785Z",
  "arch-linux": "2023-05-10T18:59:41.081Z",
  "azure": "2023-05-08T14:22:10.112Z",
  "bottlerocket": "2023-05-06T11:45:00.000Z",
  "chainguard": "2023-05-10T13:08:38.197Z",
  "cwe": "2023-04-28T00:43:22.104Z",
  "debian": "2023-05-10T18:15:21.456Z",
  "debian-oval": "2021-11-10T06:12:41.789Z",
  "ghsa": "2023-05-10T18:22:34.888Z",
  "glad": "2023-05-08T19:04:18.494Z",
  "go-vulndb": "2023-05-06T01:13:27.182Z",
  "kevc": "2023-05-09T19:08:05.377Z",
  "mariner": "2023-05-10T13:06:00.958Z",
  "nvd": "2023-05-10T18:06:42.577Z",
  "oracle-oval": "2023-05-09T18:23:43.747Z",
  "osv": "2023-05-10T19:00:56.795Z",
  "photon": "2023-05-09T12:56:36.676Z",
  "redhat": "2023-05-10T19:33:51.212Z",
  "redhat-oval": "2023-05-10T18:20:12.772Z",
  "rocky": "2023-05-05T19:02:15.915Z",
  "suse-cvrf": "2023-05-10T06:28:52.312Z",
  "ubuntu": "2023-05-10T18:17:12.242Z",
  "wolfi": "2023-05-05T07:03:11.908Z"
};

export const CVEDB_FEEDS: CvedbFeedMeta[] = [
  {
    id: 'nvd',
    name: 'National Vulnerability Database (NVD)',
    category: 'threat-intel',
    repoPathPattern: 'nvd/{year}/CVE-*.json',
    formatType: 'nvd-json',
    lastUpdated: CVEDB_LAST_UPDATED_SNAPSHOT['nvd'],
    description: 'Comprehensive NVD JSON 4.0/5.0 vulnerability feed including CVSS v3.1 metrics, CWE references, and CPE configurations.',
    samplePath: 'nvd/2023/CVE-2023-0001.json',
    schemaHighlights: ['cve.CVE_data_meta.ID', 'impact.baseMetricV3.cvssV3', 'configurations.nodes', 'problemtype.description']
  },
  {
    id: 'ghsa',
    name: 'GitHub Security Advisories (GHSA)',
    category: 'language-runtime',
    repoPathPattern: 'ghsa/{ecosystem}/{package}/GHSA-*.json',
    formatType: 'ghsa-json',
    lastUpdated: CVEDB_LAST_UPDATED_SNAPSHOT['ghsa'],
    description: 'Ecosystem-level advisories for npm, pip, maven, composer, rubygems, nuget, go, crates, hex, and erlang.',
    samplePath: 'ghsa/npm/101/GHSA-cwcx-rxgc-cmw3.json',
    schemaHighlights: ['Advisory.GhsaId', 'Package.Ecosystem', 'Package.Name', 'Versions.VulnerableVersionRange', 'Advisory.CVSS']
  },
  {
    id: 'kevc',
    name: 'CISA Known Exploited Vulnerabilities (KEV)',
    category: 'threat-intel',
    repoPathPattern: 'kevc/{year}/CVE-*.json',
    formatType: 'cisa-kevc',
    lastUpdated: CVEDB_LAST_UPDATED_SNAPSHOT['kevc'],
    description: 'Authoritative catalog of vulnerabilities confirmed by CISA to be actively exploited by threat actors in the wild.',
    samplePath: 'kevc/2002/CVE-2002-0367.json',
    schemaHighlights: ['cveID', 'vendorProject', 'product', 'requiredAction', 'dueDate', 'shortDescription']
  },
  {
    id: 'cwe',
    name: 'Common Weakness Enumeration (CWE)',
    category: 'weakness-catalog',
    repoPathPattern: 'cwe/CWE-*.json',
    formatType: 'cwe-json',
    lastUpdated: CVEDB_LAST_UPDATED_SNAPSHOT['cwe'],
    description: 'Weakness categorization definitions, architectural flaws, parent-child hierarchies, and platform applicability.',
    samplePath: 'cwe/CWE-1004.json',
    schemaHighlights: ['Description', 'RelatedWeaknesses', 'WeaknessOrdinalities', 'ApplicablePlatforms']
  },
  {
    id: 'alpine',
    name: 'Alpine Linux SecDB',
    category: 'os',
    repoPathPattern: 'alpine/{version}/{branch}/{package}.json',
    formatType: 'alpine-secdb',
    lastUpdated: CVEDB_LAST_UPDATED_SNAPSHOT['alpine'],
    description: 'Alpine APK package-level security advisories linking fixed package release tags directly to CVE identifiers.',
    samplePath: 'alpine/3.18/main/apache2.json',
    schemaHighlights: ['name', 'secfixes: { "<version>": ["CVE-..."] }']
  },
  {
    id: 'alma',
    name: 'AlmaLinux OS Errata',
    category: 'os',
    repoPathPattern: 'alma/{version}/{year}/ALSA-*.json',
    formatType: 'alma-errata',
    lastUpdated: CVEDB_LAST_UPDATED_SNAPSHOT['alma'],
    description: 'AlmaLinux enterprise security errata bulletins (ALSA) with module stream and RPM package manifests.',
    samplePath: 'alma/8/2021/ALSA-2021:0507.json',
    schemaHighlights: ['updateinfo_id', 'pkglist.packages', 'description', 'issued_date']
  },
  {
    id: 'ubuntu',
    name: 'Ubuntu CVE Tracker',
    category: 'os',
    repoPathPattern: 'ubuntu/{year}/CVE-*.json',
    formatType: 'ubuntu-tracker',
    lastUpdated: CVEDB_LAST_UPDATED_SNAPSHOT['ubuntu'],
    description: 'Ubuntu security team CVE tracking database with per-release package patch statuses across LTS suites.',
    samplePath: 'ubuntu/2023/CVE-2023-0042.json',
    schemaHighlights: ['Candidate', 'Priority', 'Patches: { "<pkg>": { "<distro>": { Status, Note } } }']
  },
  {
    id: 'wolfi',
    name: 'Wolfi OS Security Advisories',
    category: 'container',
    repoPathPattern: 'wolfi/wolfi/*.json',
    formatType: 'osv-json',
    lastUpdated: CVEDB_LAST_UPDATED_SNAPSHOT['wolfi'],
    description: 'Advisories for the Wolfi undistro container operating system optimized for software supply-chain security.',
    samplePath: 'wolfi/wolfi/CGA-*.json',
    schemaHighlights: ['id', 'summary', 'affected[].package', 'affected[].ranges']
  },
  {
    id: 'chainguard',
    name: 'Chainguard Container Advisories',
    category: 'container',
    repoPathPattern: 'chainguard/chainguard/*.json',
    formatType: 'osv-json',
    lastUpdated: CVEDB_LAST_UPDATED_SNAPSHOT['chainguard'],
    description: 'Minimal zero-CVE container image advisories and patch attestations.',
    samplePath: 'chainguard/chainguard/CGA-*.json',
    schemaHighlights: ['id', 'summary', 'affected', 'aliases']
  },
  {
    id: 'glad',
    name: 'GitLab Advisory Database (GLAD)',
    category: 'language-runtime',
    repoPathPattern: 'glad/{ecosystem}/{package}/GLAD-*.json',
    formatType: 'osv-json',
    lastUpdated: CVEDB_LAST_UPDATED_SNAPSHOT['glad'],
    description: 'Community and commercial advisory database aggregated across software ecosystems.',
    samplePath: 'glad/npm/lodash/GLAD-*.json',
    schemaHighlights: ['identifier', 'package_slug', 'affected_range', 'fixed_versions']
  },
  {
    id: 'redhat',
    name: 'Red Hat Security Advisories (RHSA)',
    category: 'os',
    repoPathPattern: 'redhat/{year}/RHSA-*.json',
    formatType: 'alma-errata',
    lastUpdated: CVEDB_LAST_UPDATED_SNAPSHOT['redhat'],
    description: 'Red Hat Enterprise Linux security errata, CVE severity classifications, and fix package lists.',
    samplePath: 'redhat/2023/RHSA-2023-5430.json',
    schemaHighlights: ['name', 'threat_severity', 'public_date', 'bugzilla', 'affected_packages']
  },
  {
    id: 'amazon',
    name: 'Amazon Linux Security Center (ALAS)',
    category: 'os',
    repoPathPattern: 'amazon/{version}/{year}/ALAS-*.json',
    formatType: 'alma-errata',
    lastUpdated: CVEDB_LAST_UPDATED_SNAPSHOT['amazon'],
    description: 'Amazon Linux 1, AL2, and AL2023 security bulletins detailing RPM updates for AWS cloud environments.',
    samplePath: 'amazon/2/ALAS-2023-2000.json',
    schemaHighlights: ['alas_id', 'cve_ids', 'packages', 'issued']
  },
  {
    id: 'arch-linux',
    name: 'Arch Linux Security Advisories (ASA)',
    category: 'os',
    repoPathPattern: 'arch-linux/AVG-*.json',
    formatType: 'osv-json',
    lastUpdated: CVEDB_LAST_UPDATED_SNAPSHOT['arch-linux'],
    description: 'Arch Linux rolling release vulnerability groups and advisory bulletins.',
    samplePath: 'arch-linux/AVG-1234.json',
    schemaHighlights: ['name', 'packages', 'status', 'severity', 'type', 'issues']
  },
  {
    id: 'rocky',
    name: 'Rocky Linux Errata (RLSA)',
    category: 'os',
    repoPathPattern: 'rocky/{version}/{year}/RLSA-*.json',
    formatType: 'alma-errata',
    lastUpdated: CVEDB_LAST_UPDATED_SNAPSHOT['rocky'],
    description: 'Enterprise Linux 8/9 security errata matching downstream RHEL updates.',
    samplePath: 'rocky/9/2023/RLSA-2023-1234.json',
    schemaHighlights: ['updateinfo_id', 'pkglist.packages', 'issued_date']
  },
  {
    id: 'suse-cvrf',
    name: 'SUSE CVRF/CSAF Feeds',
    category: 'os',
    repoPathPattern: 'cvrf/cvrf-*.xml.json',
    formatType: 'cvrf-json',
    lastUpdated: CVEDB_LAST_UPDATED_SNAPSHOT['suse-cvrf'],
    description: 'SUSE Linux Enterprise and openSUSE vulnerability data formatted in standardized CVRF/CSAF structures.',
    samplePath: 'cvrf/cvrf-suse-su-2023-1234.json',
    schemaHighlights: ['DocumentTitle', 'Vulnerability', 'ProductTree', 'CVSSScoreSets']
  },
  {
    id: 'osv',
    name: 'Open Source Vulnerability (OSV)',
    category: 'threat-intel',
    repoPathPattern: 'osv/{ecosystem}/*.json',
    formatType: 'osv-json',
    lastUpdated: CVEDB_LAST_UPDATED_SNAPSHOT['osv'],
    description: 'Universal Open Source Vulnerability format for automated dependency scanner correlation.',
    samplePath: 'osv/npm/GHSA-*.json',
    schemaHighlights: ['schema_version', 'id', 'modified', 'published', 'affected', 'references']
  }
];

// Helper to normalize severity
export function normalizeSeverity(raw?: string): VulnerabilitySeverity {
  if (!raw) return 'Unknown';
  const s = raw.toLowerCase().trim();
  if (s === 'critical') return 'Critical';
  if (s === 'high' || s === 'important') return 'High';
  if (s === 'medium' || s === 'moderate') return 'Medium';
  if (s === 'low') return 'Low';
  return 'Unknown';
}

// ==========================================
// Specialized Parsers for CVEDB JSON Schemas
// ==========================================

/**
 * 1. Parse NVD CVE 4.0 / 5.0 JSON
 */
export function parseNvdJson(raw: any): NormalizedVulnerability | null {
  if (!raw) return null;
  const now = new Date().toISOString();

  // NVD 4.0 schema
  const cveMeta = raw.cve?.CVE_data_meta || raw.cveMetadata;
  const cveId = cveMeta?.ID || cveMeta?.cveId || (raw.id?.startsWith('CVE-') ? raw.id : undefined);
  if (!cveId) return null;

  // Description
  let description = '';
  if (Array.isArray(raw.cve?.description?.description_data)) {
    description = raw.cve.description.description_data.map((d: any) => d.value).join('\n\n');
  } else if (raw.cveMetadata && Array.isArray(raw.containers?.cna?.descriptions)) {
    description = raw.containers.cna.descriptions.map((d: any) => d.value).join('\n\n');
  }

  // CVSS
  const cvss3 = raw.impact?.baseMetricV3?.cvssV3 || raw.containers?.cna?.metrics?.[0]?.cvssV3_1 || raw.containers?.cna?.metrics?.[0]?.cvssV3_0;
  let severity: VulnerabilitySeverity = 'Unknown';
  if (cvss3?.baseSeverity) {
    severity = normalizeSeverity(cvss3.baseSeverity);
  } else if (raw.impact?.baseMetricV2?.severity) {
    severity = normalizeSeverity(raw.impact.baseMetricV2.severity);
  }

  // CWEs
  const cwes: string[] = [];
  if (Array.isArray(raw.cve?.problemtype?.problemtype_data)) {
    for (const pt of raw.cve.problemtype.problemtype_data) {
      if (Array.isArray(pt.description)) {
        for (const desc of pt.description) {
          if (desc.value && desc.value.startsWith('CWE-')) {
            cwes.push(desc.value);
          }
        }
      }
    }
  }

  // References
  const references: VulnerabilityReference[] = [];
  if (Array.isArray(raw.cve?.references?.reference_data)) {
    for (const r of raw.cve.references.reference_data) {
      if (r.url) {
        references.push({
          url: r.url,
          source: 'NVD',
          title: r.name || 'Vendor / NVD Reference'
        });
      }
    }
  }

  // Affected packages from CPE nodes if available
  const affectedPackages: AffectedPackageRange[] = [];
  const affectedEcosystems = new Set<string>();

  if (Array.isArray(raw.configurations?.nodes)) {
    for (const node of raw.configurations.nodes) {
      const matches = Array.isArray(node.cpe_match) ? node.cpe_match : [];
      for (const m of matches) {
        if (m.cpe23Uri && m.vulnerable) {
          const parts = m.cpe23Uri.split(':');
          const partType = parts[2]; // 'a' = app, 'o' = os
          const vendor = parts[3];
          const product = parts[4];
          const versionEnd = m.versionEndExcluding || m.versionEndIncluding;
          const eco = partType === 'o' ? (vendor === 'canonical' ? 'ubuntu' : vendor === 'debian' ? 'debian' : vendor === 'redhat' ? 'redhat' : 'generic') : 'generic';
          affectedEcosystems.add(eco);
          affectedPackages.push({
            name: product || vendor || 'component',
            ecosystem: eco,
            vulnerableVersionRanges: versionEnd ? [`< ${versionEnd}`] : ['All versions'],
            patchedVersions: m.versionEndExcluding ? [m.versionEndExcluding] : []
          });
        }
      }
    }
  }

  return {
    id: cveId,
    slug: SlugEngine.normalizeVulnerabilityId(cveId),
    cveId,
    title: `${cveId} Security Vulnerability`,
    description: description || 'Vulnerability details sourced from National Vulnerability Database (NVD).',
    summary: description ? description.slice(0, 150) + '...' : undefined,
    severity,
    cvss: cvss3 ? {
      version: cvss3.version?.startsWith('4') ? '4.0' : '3.1',
      score: cvss3.baseScore || 0,
      vectorString: cvss3.vectorString || ''
    } : undefined,
    cwes,
    affectedEcosystems: Array.from(affectedEcosystems),
    affectedPackages: affectedPackages.slice(0, 5),
    references,
    sources: [
      {
        sourceName: 'NVD (National Vulnerability Database)',
        sourceId: cveId,
        url: `https://nvd.nist.gov/vuln/detail/${cveId}`,
        fetchedAt: now
      }
    ],
    aliases: [cveId],
    tags: ['NVD', 'CVE'],
    publishedDate: raw.publishedDate || now,
    lastModifiedDate: raw.lastModifiedDate || raw.publishedDate || now,
    cvedbFeedOrigin: 'nvd'
  };
}

/**
 * 2. Parse GitHub Security Advisories (GHSA) JSON
 */
export function parseGhsaJson(raw: any): NormalizedVulnerability | null {
  if (!raw) return null;
  const adv = raw.Advisory || raw;
  const ghsaId = adv.GhsaId || raw.GhsaId || (raw.id?.startsWith('GHSA-') ? raw.id : undefined);
  if (!ghsaId) return null;

  const now = new Date().toISOString();
  const cveEntry = Array.isArray(adv.Identifiers) ? adv.Identifiers.find((i: any) => i.Type === 'CVE') : undefined;
  const cveId = cveEntry?.Value || (adv.aliases?.find((a: string) => a.startsWith('CVE-')));
  const canonicalId = cveId || ghsaId;

  const rawEco = raw.Package?.Ecosystem || adv.Package?.Ecosystem || 'generic';
  const ecoSlug = SlugEngine.normalizeEcosystemSlug(rawEco);
  const pkgName = raw.Package?.Name || adv.Package?.Name || 'unknown-package';

  const vulnRanges: string[] = [];
  const patched: string[] = [];
  if (Array.isArray(raw.Versions)) {
    for (const v of raw.Versions) {
      if (v.VulnerableVersionRange) vulnRanges.push(v.VulnerableVersionRange);
      if (v.FirstPatchedVersion?.Identifier) patched.push(v.FirstPatchedVersion.Identifier);
    }
  }

  const references: VulnerabilityReference[] = Array.isArray(adv.References)
    ? adv.References.map((r: any) => ({
        url: r.Url || r.url,
        source: 'GitHub Security Advisory',
        title: 'Advisory Reference'
      }))
    : [];

  const severity = normalizeSeverity(adv.Severity || raw.Severity);

  return {
    id: canonicalId,
    slug: SlugEngine.normalizeVulnerabilityId(canonicalId),
    cveId,
    ghsaId,
    title: adv.Summary || `${ghsaId} in ${pkgName}`,
    description: adv.Description || 'GitHub Security Advisory detail.',
    summary: adv.Summary,
    severity,
    cvss: adv.CVSS?.Score ? {
      version: '3.1',
      score: adv.CVSS.Score,
      vectorString: adv.CVSS.VectorString || ''
    } : undefined,
    cwes: [],
    affectedEcosystems: [ecoSlug],
    affectedPackages: [
      {
        name: pkgName,
        ecosystem: ecoSlug,
        vulnerableVersionRanges: vulnRanges.length > 0 ? vulnRanges : ['Affected versions'],
        patchedVersions: patched,
        fixedVersion: patched[0]
      }
    ],
    references,
    sources: [
      {
        sourceName: 'GitHub Security Advisories (GHSA)',
        sourceId: ghsaId,
        url: `https://github.com/advisories/${ghsaId}`,
        fetchedAt: now
      }
    ],
    aliases: Array.from(new Set([ghsaId, ...(cveId ? [cveId] : [])])),
    tags: ['GHSA', rawEco],
    publishedDate: adv.PublishedAt || now,
    lastModifiedDate: adv.UpdatedAt || adv.PublishedAt || now,
    cvedbFeedOrigin: 'ghsa'
  };
}

/**
 * 3. Parse Alpine SecDB JSON (package name + secfixes map)
 */
export function parseAlpineSecDb(raw: any, branch = 'v3.18'): NormalizedVulnerability[] {
  if (!raw || !raw.name || !raw.secfixes) return [];
  const now = new Date().toISOString();
  const pkgName = raw.name;
  const results: NormalizedVulnerability[] = [];

  for (const [fixedVer, cveList] of Object.entries(raw.secfixes)) {
    if (!Array.isArray(cveList)) continue;
    for (const cve of cveList) {
      if (typeof cve !== 'string' || !cve.startsWith('CVE-')) continue;
      results.push({
        id: cve,
        slug: SlugEngine.normalizeVulnerabilityId(cve),
        cveId: cve,
        title: `${cve} Fix in Alpine Linux ${pkgName}`,
        description: `Security patch for ${cve} backported into Alpine Linux package ${pkgName} in version ${fixedVer}.`,
        severity: 'High',
        cwes: [],
        affectedEcosystems: ['alpine'],
        affectedPackages: [
          {
            name: pkgName,
            ecosystem: 'alpine',
            vulnerableVersionRanges: [`< ${fixedVer}`],
            patchedVersions: [fixedVer],
            fixedVersion: fixedVer
          }
        ],
        references: [
          { url: `https://secdb.alpinelinux.org/`, source: 'Alpine SecDB', title: 'Alpine Security Database' },
          { url: `https://nvd.nist.gov/vuln/detail/${cve}`, source: 'NVD', title: 'NVD Record' }
        ],
        sources: [
          {
            sourceName: 'Alpine Linux SecDB',
            sourceId: `${pkgName}-${fixedVer}`,
            url: `https://secdb.alpinelinux.org/`,
            fetchedAt: now
          }
        ],
        aliases: [cve],
        tags: ['Alpine', 'SecDB'],
        publishedDate: now,
        lastModifiedDate: now,
        cvedbFeedOrigin: 'alpine'
      });
    }
  }

  return results;
}

/**
 * 4. Parse AlmaLinux / Rocky Errata Updateinfo JSON
 */
export function parseAlmaErrata(raw: any): NormalizedVulnerability | null {
  if (!raw || !raw.updateinfo_id) return null;
  const now = new Date().toISOString();
  const advisoryId = raw.updateinfo_id; // e.g. ALSA-2021:0507
  const description = raw.description || '';

  // Extract referenced CVEs from description (e.g. CVE-2020-17525)
  const cveMatches = (description.match(/CVE-\d{4}-\d{4,7}/g) || []) as string[];
  const primaryCve = cveMatches[0];
  const canonicalId = primaryCve || advisoryId;

  // Extract affected packages
  const affectedPackages: AffectedPackageRange[] = [];
  const packagesList = raw.pkglist?.packages || [];
  for (const pkg of packagesList.slice(0, 10)) {
    if (pkg.name) {
      affectedPackages.push({
        name: pkg.name,
        ecosystem: 'almalinux',
        vulnerableVersionRanges: [`< ${pkg.version}-${pkg.release}`],
        patchedVersions: [`${pkg.version}-${pkg.release}`],
        fixedVersion: `${pkg.version}-${pkg.release}`,
        architectures: pkg.arch ? [pkg.arch] : undefined
      });
    }
  }

  return {
    id: canonicalId,
    slug: SlugEngine.normalizeVulnerabilityId(canonicalId),
    cveId: primaryCve,
    advisoryId,
    title: `${advisoryId}: Security Update for ${affectedPackages[0]?.name || 'Packages'}`,
    description: description || `Security advisory ${advisoryId} issued for AlmaLinux enterprise repositories.`,
    severity: 'High',
    cwes: [],
    affectedEcosystems: ['almalinux'],
    affectedPackages,
    references: [
      { url: `https://errata.almalinux.org/`, source: 'AlmaLinux Errata', title: advisoryId }
    ],
    sources: [
      {
        sourceName: 'AlmaLinux Errata',
        sourceId: advisoryId,
        url: `https://errata.almalinux.org/`,
        fetchedAt: now
      }
    ],
    aliases: Array.from(new Set([advisoryId, ...cveMatches])),
    tags: ['AlmaLinux', 'Errata'],
    publishedDate: raw.issued_date?.$date ? new Date(raw.issued_date.$date).toISOString() : now,
    lastModifiedDate: now,
    cvedbFeedOrigin: 'alma'
  };
}

/**
 * 5. Parse Ubuntu CVE Tracker JSON
 */
export function parseUbuntuTracker(raw: any): NormalizedVulnerability | null {
  if (!raw || !raw.Candidate) return null;
  const now = new Date().toISOString();
  const cveId = raw.Candidate;
  const priority = normalizeSeverity(raw.Priority);

  const affectedPackages: AffectedPackageRange[] = [];
  if (raw.Patches && typeof raw.Patches === 'object') {
    for (const [pkgName, distros] of Object.entries(raw.Patches)) {
      if (typeof distros === 'object' && distros !== null) {
        const fixedReleases: string[] = [];
        for (const [distro, info] of Object.entries(distros as Record<string, any>)) {
          if (info.Status === 'released' && info.Note) {
            fixedReleases.push(`${distro}: ${info.Note}`);
          }
        }
        affectedPackages.push({
          name: pkgName,
          ecosystem: 'ubuntu',
          vulnerableVersionRanges: ['All unpatched Ubuntu releases'],
          patchedVersions: fixedReleases,
          fixedVersion: fixedReleases[0]
        });
      }
    }
  }

  const references: VulnerabilityReference[] = Array.isArray(raw.References)
    ? raw.References.map((u: string) => ({
        url: u,
        source: 'Ubuntu CVE Tracker',
        title: 'Reference'
      }))
    : [];

  return {
    id: cveId,
    slug: SlugEngine.normalizeVulnerabilityId(cveId),
    cveId,
    title: `${cveId} – Ubuntu Security Advisory`,
    description: raw.Description || raw.UbuntuDescription || 'Ubuntu security notice tracking record.',
    severity: priority,
    cwes: [],
    affectedEcosystems: ['ubuntu'],
    affectedPackages: affectedPackages.slice(0, 5),
    references,
    sources: [
      {
        sourceName: 'Ubuntu Security Notices (USN)',
        sourceId: cveId,
        url: `https://ubuntu.com/security/cve/${cveId}`,
        fetchedAt: now
      }
    ],
    aliases: [cveId],
    tags: ['Ubuntu', 'USN'],
    publishedDate: raw.PublicDate || now,
    lastModifiedDate: now,
    cvedbFeedOrigin: 'ubuntu'
  };
}

/**
 * 6. Parse CISA Known Exploited Vulnerability (KEV) JSON
 */
export function parseCisaKev(raw: any): { vuln: NormalizedVulnerability; kev: CisaKevData } | null {
  if (!raw || !raw.cveID) return null;
  const now = new Date().toISOString();
  const cveId = raw.cveID;

  const kevData: CisaKevData = {
    cveId,
    vendorProject: raw.vendorProject || 'Unknown Vendor',
    product: raw.product || 'Unknown Product',
    vulnerabilityName: raw.vulnerabilityName || `${cveId} Known Exploited Vulnerability`,
    dateAdded: raw.dateAdded || now.slice(0, 10),
    shortDescription: raw.shortDescription || '',
    requiredAction: raw.requiredAction || 'Apply updates per vendor instructions.',
    dueDate: raw.dueDate
  };

  const vuln: NormalizedVulnerability = {
    id: cveId,
    slug: SlugEngine.normalizeVulnerabilityId(cveId),
    cveId,
    title: kevData.vulnerabilityName,
    description: kevData.shortDescription || `Actively exploited vulnerability in ${kevData.vendorProject} ${kevData.product} tracked in CISA KEV catalog.`,
    summary: `CRITICAL: Confirmed active in-the-wild exploitation by threat actors. Required action: ${kevData.requiredAction}`,
    severity: 'Critical',
    cwes: [],
    affectedEcosystems: ['generic'],
    affectedPackages: [
      {
        name: kevData.product.toLowerCase().replace(/\s+/g, '-'),
        ecosystem: 'generic',
        vulnerableVersionRanges: ['Versions prior to CISA remediated patch'],
        patchedVersions: ['See Vendor Advisory']
      }
    ],
    references: [
      {
        url: `https://www.cisa.gov/known-exploited-vulnerabilities-catalog`,
        source: 'CISA KEV Catalog',
        title: 'CISA Known Exploited Vulnerabilities Catalog'
      },
      {
        url: `https://nvd.nist.gov/vuln/detail/${cveId}`,
        source: 'NVD',
        title: 'NVD Record'
      }
    ],
    sources: [
      {
        sourceName: 'CISA Known Exploited Vulnerabilities (KEVC)',
        sourceId: cveId,
        url: `https://www.cisa.gov/known-exploited-vulnerabilities-catalog`,
        fetchedAt: now,
        trustScore: 100
      }
    ],
    aliases: [cveId],
    tags: ['CISA-KEV', 'Actively Exploited', 'Zero-Day', 'Weaponized'],
    publishedDate: kevData.dateAdded ? `${kevData.dateAdded}T00:00:00Z` : now,
    lastModifiedDate: now,
    isKnownExploited: true,
    cisaKev: kevData,
    cvedbFeedOrigin: 'kevc'
  };

  return { vuln, kev: kevData };
}

/**
 * 7. Parse Common Weakness Enumeration (CWE) JSON
 */
export function parseCweJson(raw: any, fallbackId?: string): CweDefinition | null {
  if (!raw || (!raw.Description && !raw.CWEID && !fallbackId)) return null;

  const id = raw.CWEID ? `CWE-${raw.CWEID}` : (fallbackId || 'CWE-Unknown');
  const description = raw.Description || 'CWE Weakness definition.';
  const extendedDescription = raw.ExtendedDescription || undefined;

  const relatedWeaknesses: Array<{ nature: string; cweId: number | string; viewId?: number }> = [];
  if (raw.RelatedWeaknesses?.RelatedWeakness && Array.isArray(raw.RelatedWeaknesses.RelatedWeakness)) {
    for (const r of raw.RelatedWeaknesses.RelatedWeakness) {
      relatedWeaknesses.push({
        nature: r.Nature || 'Related',
        cweId: r.CWEID,
        viewId: r.ViewID
      });
    }
  }

  const platforms: string[] = [];
  if (Array.isArray(raw.ApplicablePlatforms?.Language)) {
    for (const l of raw.ApplicablePlatforms.Language) {
      if (l.Name) platforms.push(l.Name);
    }
  }

  const ordinalities: string[] = [];
  if (Array.isArray(raw.WeaknessOrdinalities?.WeaknessOrdinality)) {
    for (const o of raw.WeaknessOrdinalities.WeaknessOrdinality) {
      if (o.Ordinality) ordinalities.push(o.Ordinality);
    }
  }

  return {
    id,
    name: `${id}: ${description.slice(0, 60)}...`,
    description,
    extendedDescription,
    relatedWeaknesses,
    applicablePlatforms: platforms,
    weaknessOrdinalities: ordinalities
  };
}

// ==========================================
// Format Detection & Unified Ingest Engine
// ==========================================

export interface DetectionResult {
  format: 'nvd-json' | 'ghsa-json' | 'alpine-secdb' | 'alma-errata' | 'ubuntu-tracker' | 'cisa-kevc' | 'cwe-json' | 'osv-json' | 'unknown';
  confidence: number;
  label: string;
  sampleId?: string;
}

export function detectCvedbFormat(data: any): DetectionResult {
  if (!data || typeof data !== 'object') {
    return { format: 'unknown', confidence: 0, label: 'Invalid JSON Object' };
  }

  // 1. CISA KEV
  if (data.cveID && (data.vendorProject || data.requiredAction || data.vulnerabilityName)) {
    return {
      format: 'cisa-kevc',
      confidence: 0.99,
      label: 'CISA Known Exploited Vulnerability (KEV)',
      sampleId: data.cveID
    };
  }

  // 2. Alpine SecDB
  if (data.name && data.secfixes && typeof data.secfixes === 'object') {
    return {
      format: 'alpine-secdb',
      confidence: 0.99,
      label: 'Alpine Linux SecDB (Package & Secfixes)',
      sampleId: data.name
    };
  }

  // 3. AlmaLinux / Rocky Errata
  if (data.updateinfo_id && (data.pkglist || data.description)) {
    return {
      format: 'alma-errata',
      confidence: 0.98,
      label: 'AlmaLinux / Enterprise Errata (updateinfo)',
      sampleId: data.updateinfo_id
    };
  }

  // 4. Ubuntu CVE Tracker
  if (data.Candidate && (data.Patches || data.Priority || data.UbuntuDescription !== undefined)) {
    return {
      format: 'ubuntu-tracker',
      confidence: 0.98,
      label: 'Ubuntu CVE Tracker JSON',
      sampleId: data.Candidate
    };
  }

  // 5. GitHub Security Advisory (GHSA)
  if (data.Advisory?.GhsaId || data.GhsaId || (data.Severity && data.Package?.Ecosystem)) {
    const id = data.Advisory?.GhsaId || data.GhsaId || 'GHSA-Advisory';
    return {
      format: 'ghsa-json',
      confidence: 0.97,
      label: 'GitHub Security Advisory (GHSA)',
      sampleId: id
    };
  }

  // 6. NVD CVE 4.0 / 5.0
  if (data.cve?.CVE_data_meta || data.cveMetadata || (data.impact?.baseMetricV3 && data.cve)) {
    const id = data.cve?.CVE_data_meta?.ID || data.cveMetadata?.cveId || 'CVE-Record';
    return {
      format: 'nvd-json',
      confidence: 0.98,
      label: 'NVD MITRE CVE JSON',
      sampleId: id
    };
  }

  // 7. CWE JSON
  if (data.WeaknessOrdinalities || (data.RelatedWeaknesses && data.Description) || data.CWEID) {
    return {
      format: 'cwe-json',
      confidence: 0.95,
      label: 'Common Weakness Enumeration (CWE)',
      sampleId: data.CWEID ? `CWE-${data.CWEID}` : undefined
    };
  }

  // 8. OSV / GLAD / Wolfi
  if (data.schema_version || (data.id && data.affected && Array.isArray(data.affected))) {
    return {
      format: 'osv-json',
      confidence: 0.95,
      label: 'Open Source Vulnerability (OSV / GLAD)',
      sampleId: data.id
    };
  }

  return {
    format: 'unknown',
    confidence: 0.2,
    label: 'Unrecognized Vulnerability JSON'
  };
}

export interface IngestResult {
  success: boolean;
  format: string;
  normalizedCount: number;
  records: NormalizedVulnerability[];
  cwe?: CweDefinition;
  error?: string;
}

/**
 * Universal CVEDB JSON Ingestion: auto-detects and indexes any JSON record from CVEDB/vuln-list
 */
export function ingestCvedbJson(data: any): IngestResult {
  try {
    const detection = detectCvedbFormat(data);
    const db = VulnerabilityDatabase.getInstance();

    switch (detection.format) {
      case 'cisa-kevc': {
        const parsed = parseCisaKev(data);
        if (!parsed) throw new Error('Failed to parse CISA KEV JSON');
        db.indexVulnerability(parsed.vuln);
        return {
          success: true,
          format: 'cisa-kevc',
          normalizedCount: 1,
          records: [parsed.vuln]
        };
      }

      case 'alpine-secdb': {
        const list = parseAlpineSecDb(data);
        if (list.length === 0) throw new Error('No CVE secfixes found in Alpine JSON');
        for (const item of list) {
          db.indexVulnerability(item);
        }
        return {
          success: true,
          format: 'alpine-secdb',
          normalizedCount: list.length,
          records: list
        };
      }

      case 'alma-errata': {
        const vuln = parseAlmaErrata(data);
        if (!vuln) throw new Error('Failed to parse AlmaLinux errata updateinfo');
        db.indexVulnerability(vuln);
        return {
          success: true,
          format: 'alma-errata',
          normalizedCount: 1,
          records: [vuln]
        };
      }

      case 'ubuntu-tracker': {
        const vuln = parseUbuntuTracker(data);
        if (!vuln) throw new Error('Failed to parse Ubuntu CVE tracker record');
        db.indexVulnerability(vuln);
        return {
          success: true,
          format: 'ubuntu-tracker',
          normalizedCount: 1,
          records: [vuln]
        };
      }

      case 'ghsa-json': {
        const vuln = parseGhsaJson(data);
        if (!vuln) throw new Error('Failed to parse GHSA advisory');
        db.indexVulnerability(vuln);
        return {
          success: true,
          format: 'ghsa-json',
          normalizedCount: 1,
          records: [vuln]
        };
      }

      case 'nvd-json': {
        const vuln = parseNvdJson(data);
        if (!vuln) throw new Error('Failed to parse NVD CVE JSON');
        db.indexVulnerability(vuln);
        return {
          success: true,
          format: 'nvd-json',
          normalizedCount: 1,
          records: [vuln]
        };
      }

      case 'cwe-json': {
        const cwe = parseCweJson(data);
        if (!cwe) throw new Error('Failed to parse CWE definition');
        db.indexCwe(cwe);
        return {
          success: true,
          format: 'cwe-json',
          normalizedCount: 1,
          records: [],
          cwe
        };
      }

      default:
        throw new Error(`Unsupported or unrecognized JSON structure from CVEDB. Detected: ${detection.label}`);
    }
  } catch (err: any) {
    return {
      success: false,
      format: 'unknown',
      normalizedCount: 0,
      records: [],
      error: err?.message || 'Failed to ingest CVEDB record'
    };
  }
}

// Preset Samples for interactive testing in UI
export const CVEDB_SAMPLE_PRESETS: Array<{
  id: string;
  name: string;
  feed: string;
  badge: string;
  json: any;
}> = [
  {
    id: 'nvd-cve-2023-0001',
    name: 'NVD CVE-2023-0001 (Palo Alto Cortex XDR)',
    feed: 'nvd',
    badge: 'NVD JSON 4.0',
    json: {
      "configurations": {
        "CVE_data_version": "4.0",
        "nodes": [
          {
            "children": [],
            "cpe_match": [
              {
                "cpe23Uri": "cpe:2.3:a:paloaltonetworks:cortex_xdr_agent:*:*:*:*:critical_environment:*:*:*",
                "versionEndExcluding": "7.5.101",
                "versionStartIncluding": "7.5",
                "vulnerable": true
              }
            ],
            "operator": "OR"
          }
        ]
      },
      "cve": {
        "CVE_data_meta": {
          "ASSIGNER": "psirt@paloaltonetworks.com",
          "ID": "CVE-2023-0001"
        },
        "description": {
          "description_data": [
            {
              "lang": "en",
              "value": "An information exposure vulnerability in Palo Alto Networks Cortex XDR agent on Windows allows a local admin to disclose cleartext passwords used to execute privileged cytool commands."
            }
          ]
        },
        "problemtype": {
          "problemtype_data": [
            { "description": [{ "lang": "en", "value": "CWE-319" }] }
          ]
        },
        "references": {
          "reference_data": [
            { "url": "https://security.paloaltonetworks.com/CVE-2023-0001", "name": "Vendor Advisory" }
          ]
        }
      },
      "impact": {
        "baseMetricV3": {
          "cvssV3": {
            "attackComplexity": "LOW",
            "attackVector": "LOCAL",
            "availabilityImpact": "HIGH",
            "baseScore": 6.7,
            "baseSeverity": "MEDIUM",
            "confidentialityImpact": "HIGH",
            "integrityImpact": "HIGH",
            "privilegesRequired": "HIGH",
            "scope": "UNCHANGED",
            "userInteraction": "NONE",
            "vectorString": "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
            "version": "3.1"
          }
        }
      },
      "publishedDate": "2023-02-08T18:15Z"
    }
  },
  {
    id: 'ghsa-npm-101',
    name: 'GHSA-cwcx-rxgc-cmw3 (npm 101 Prototype Pollution)',
    feed: 'ghsa',
    badge: 'GHSA JSON',
    json: {
      "Severity": "CRITICAL",
      "Package": {
        "Ecosystem": "NPM",
        "Name": "101"
      },
      "Advisory": {
        "GhsaId": "GHSA-cwcx-rxgc-cmw3",
        "Identifiers": [
          { "Type": "GHSA", "Value": "GHSA-cwcx-rxgc-cmw3" },
          { "Type": "CVE", "Value": "CVE-2021-25943" }
        ],
        "Description": "Prototype pollution vulnerability in '101' versions 1.0.0 through 1.6.3 allows an attacker to cause denial of service or remote code execution.",
        "Summary": "Prototype pollution in 101",
        "PublishedAt": "2021-05-17T20:57:40Z",
        "Severity": "CRITICAL",
        "CVSS": {
          "Score": 9.8,
          "VectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        },
        "References": [
          { "Url": "https://nvd.nist.gov/vuln/detail/CVE-2021-25943" },
          { "Url": "https://github.com/advisories/GHSA-cwcx-rxgc-cmw3" }
        ]
      },
      "Versions": [
        {
          "FirstPatchedVersion": { "Identifier": "1.6.4" },
          "VulnerableVersionRange": ">= 1.0.0, <= 1.6.3"
        }
      ]
    }
  },
  {
    id: 'kevc-cve-2002-0367',
    name: 'CISA KEV CVE-2002-0367 (Microsoft Windows smss.exe)',
    feed: 'kevc',
    badge: 'CISA KEV (Active Threat)',
    json: {
      "cveID": "CVE-2002-0367",
      "vendorProject": "Microsoft",
      "product": "Windows",
      "vulnerabilityName": "Microsoft Windows Privilege Escalation Vulnerability",
      "dateAdded": "2022-03-03",
      "shortDescription": "smss.exe debugging subsystem in Microsoft Windows does not properly authenticate programs that connect, allowing local privilege escalation to administrator or SYSTEM.",
      "requiredAction": "Apply updates per vendor instructions.",
      "dueDate": "2022-03-24"
    }
  },
  {
    id: 'alpine-apache2',
    name: 'Alpine SecDB apache2 (2.4.26-r0 CVE fixes)',
    feed: 'alpine',
    badge: 'Alpine SecDB',
    json: {
      "name": "apache2",
      "secfixes": {
        "2.4.26-r0": [
          "CVE-2017-3167",
          "CVE-2017-3169",
          "CVE-2017-7659",
          "CVE-2017-7668",
          "CVE-2017-7679"
        ],
        "2.4.27-r1": [
          "CVE-2017-9798"
        ],
        "2.4.33-r0": [
          "CVE-2017-15710",
          "CVE-2017-15715"
        ]
      }
    }
  },
  {
    id: 'alma-alsa-2021',
    name: 'AlmaLinux ALSA-2021:0507 (Subversion Updateinfo)',
    feed: 'alma',
    badge: 'AlmaLinux Errata',
    json: {
      "updateinfo_id": "ALSA-2021:0507",
      "description": "Security Fix(es):\n\n* subversion: Remote unauthenticated denial of service in mod_authz_svn (CVE-2020-17525)\n\nFor more details about the security issue(s), refer to the CVE pages.",
      "issued_date": { "$date": 1613372671000 },
      "pkglist": {
        "name": "almalinux-8-subversion",
        "packages": [
          {
            "name": "subversion",
            "version": "1.10.2",
            "release": "4.module_el8.4.0",
            "arch": "x86_64"
          },
          {
            "name": "subversion-tools",
            "version": "1.10.2",
            "release": "4.module_el8.4.0",
            "arch": "x86_64"
          }
        ]
      }
    }
  },
  {
    id: 'ubuntu-cve-2023-0042',
    name: 'Ubuntu Tracker CVE-2023-0042 (GitLab Pages Redirection)',
    feed: 'ubuntu',
    badge: 'Ubuntu Tracker',
    json: {
      "Candidate": "CVE-2023-0042",
      "PublicDate": "2023-01-12T04:15:00Z",
      "Priority": "medium",
      "Description": "An issue has been discovered in GitLab CE/EE affecting all versions prior to 15.5.7. GitLab Pages allows redirection to arbitrary protocols.",
      "References": [
        "https://www.cve.org/CVERecord?id=CVE-2023-0042"
      ],
      "Patches": {
        "gitlab": {
          "jammy": { "Status": "released", "Note": "15.7.2-1ubuntu1" },
          "focal": { "Status": "released", "Note": "15.7.2-0ubuntu0.20.04.1" }
        }
      }
    }
  },
  {
    id: 'cwe-1004',
    name: 'CWE-1004 (Sensitive Cookie Without HttpOnly Flag)',
    feed: 'cwe',
    badge: 'CWE Definition',
    json: {
      "CWEID": 1004,
      "Description": "The product uses a cookie to store sensitive information, but the cookie is not marked with the HttpOnly flag.",
      "RelatedWeaknesses": {
        "RelatedWeakness": [
          { "Nature": "ChildOf", "CWEID": 732, "Ordinal": "Primary" }
        ]
      },
      "ApplicablePlatforms": {
        "Language": [
          { "Name": "Language-Independent" }
        ]
      }
    }
  }
];
