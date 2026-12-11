import type { NormalizedVulnerability } from './vulnerabilityModel.ts';
import { ECOSYSTEM_REGISTRY, getEcosystem } from './ecosystemRegistry.ts';


export interface ParsedRoute {
  type: 'ecosystem' | 'package' | 'ecosystem-vuln' | 'ecosystem-pkg-vuln' | 'cve' | 'ghsa' | 'osv' | 'advisory' | 'unknown';
  ecosystem?: string;
  package?: string;
  vulnId?: string;
  rawPath: string;
  canonicalPath?: string;
  shouldRedirect?: boolean;
  statusCode?: 301 | 404;
}

export class SlugEngine {
  private static readonly CVE_REGEX = /^cve-\d{4}-\d{4,}$/i;
  private static readonly GHSA_REGEX = /^ghsa-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}$/i;
  private static readonly OSV_REGEX = /^(osv|go|dsa|dla|alsa|rhsa|usn)-\d{4}-/i;

  // Known ecosystem aliases for 301 redirects
  private static readonly ECOSYSTEM_ALIASES: Record<string, string> = {
    'python': 'pypi',
    'pip': 'pypi',
    'node': 'npm',
    'nodejs': 'npm',
    'javascript': 'npm',
    'java': 'maven',
    'jvm': 'maven',
    'golang': 'go',
    'rust': 'crates',
    'crates.io': 'crates',
    'ruby': 'rubygems',
    'gem': 'rubygems',
    'dotnet': 'nuget',
    '.net': 'nuget',
    'composer': 'packagist',
    'php': 'packagist',
    'rhel': 'redhat',
    'almalinux': 'almalinux',
    'alma': 'almalinux',
    'containers': 'docker',
    'oci': 'docker'
  };

  /**
   * Normalize ecosystem identifier to canonical slug
   */
  public static normalizeEcosystemSlug(input: string): string {
    const raw = (input || '').toLowerCase().trim();
    if (this.ECOSYSTEM_ALIASES[raw]) {
      return this.ECOSYSTEM_ALIASES[raw];
    }
    const def = getEcosystem(raw);
    return def ? def.slug : raw.replace(/[^a-z0-9_-]/g, '-').replace(/-+/g, '-').replace(/^-|-$/g, '');
  }

  /**
   * Normalize package name according to ecosystem standards
   */
  public static normalizePackageSlug(ecosystem: string, packageName: string): string {
    const eco = this.normalizeEcosystemSlug(ecosystem);
    const raw = (packageName || '').trim().replace(/[\x00-\x1f\x7f]/g, '');

    if (eco === 'pypi') {
      // PEP 503 normalization: lowercase and runs of [._-] become single -
      return raw.toLowerCase().replace(/[-_.]+/g, '-').replace(/[^a-z0-9-]/g, '');
    }

    if (eco === 'npm') {
      // Lowercase scoped or unscoped packages (e.g. @babel/core, lodash)
      return raw.toLowerCase().replace(/[^a-z0-9@._/-]/g, '');
    }

    if (eco === 'go') {
      // Lowercase Go module paths (e.g. golang.org/x/crypto)
      return raw.toLowerCase().replace(/[^a-z0-9._/-]/g, '');
    }

    if (eco === 'maven') {
      // groupId:artifactId
      return raw.toLowerCase().replace(/[^a-z0-9.:_-]/g, '');
    }

    if (eco === 'packagist') {
      return raw.toLowerCase().replace(/[^a-z0-9._/-]/g, '');
    }

    // Default: lowercase safe slug
    return raw.toLowerCase().replace(/[^a-z0-9.+:@_/-]/g, '-').replace(/-+/g, '-');
  }

  /**
   * Safely encode package path segment-by-segment (preserving slashes for Go modules, @scope/pkg, vendor/pkg)
   */
  public static encodePackagePath(pkgSlug: string): string {
    return pkgSlug
      .split('/')
      .filter(Boolean)
      .map(seg => encodeURIComponent(seg))
      .join('/');
  }

  /**
   * Normalize vulnerability identifier to its canonical format
   * (e.g. CVE-2025-12345, GHSA-xxxx-xxxx-xxxx, ALSA-2021:3061)
   */
  public static normalizeVulnerabilityId(input: string): string {
    const raw = (input || '').trim().replace(/[\x00-\x1f\x7f]/g, '');

    // CVE: always uppercase CVE-YYYY-NNNN
    if (this.CVE_REGEX.test(raw)) {
      return raw.toUpperCase();
    }

    // GHSA: always uppercase GHSA-xxxx-xxxx-xxxx
    if (this.GHSA_REGEX.test(raw)) {
      return raw.toUpperCase();
    }

    // OSV/PYSEC/GO/RUSTSEC/Vendor advisories: preserve uppercase prefix
    if (/^[a-zA-Z]+[-:]\d+/i.test(raw)) {
      const match = raw.match(/^([a-zA-Z]+)([-:].+)$/);
      if (match) {
        return match[1].toUpperCase() + match[2];
      }
    }

    return raw;
  }

  /**
   * Check if an identifier string represents a vulnerability identifier rather than a package name
   */
  public static isVulnerabilityIdentifier(param: string): boolean {
    const s = param.trim();
    return (
      this.CVE_REGEX.test(s) ||
      this.GHSA_REGEX.test(s) ||
      /^osv-\d+/i.test(s) ||
      /^(alsa|alba|alea|rhsa|rhba|usn|dla|dsa|alas|cve|ghsa|go|pysec|rustsec|snyk)[-:]\d+/i.test(s) ||
      /^vuln-\d+/i.test(s)
    );
  }

  /**
   * Generate canonical route for an ecosystem
   * e.g. /security/vuln/debian
   */
  public static getEcosystemUrl(ecosystem: string): string {
    const norm = this.normalizeEcosystemSlug(ecosystem);
    return `/security/vuln/${encodeURIComponent(norm)}`;
  }

  /**
   * Generate canonical route for an affected package
   * e.g. /security/vuln/pypi/requests or /security/vuln/go/golang.org/x/crypto
   */
  public static getPackageUrl(ecosystem: string, packageName: string): string {
    const ecoNorm = this.normalizeEcosystemSlug(ecosystem);
    const pkgNorm = this.normalizePackageSlug(ecoNorm, packageName);
    return `/security/vuln/${encodeURIComponent(ecoNorm)}/${this.encodePackagePath(pkgNorm)}`;
  }

  /**
   * Generate canonical route for a vulnerability in an ecosystem package
   * e.g. /security/vuln/npm/lodash/CVE-2021-23337
   */
  public static getEcosystemPackageVulnUrl(ecosystem: string, packageName: string, vulnId: string): string {
    const ecoNorm = this.normalizeEcosystemSlug(ecosystem);
    const pkgNorm = this.normalizePackageSlug(ecoNorm, packageName);
    const vNorm = this.normalizeVulnerabilityId(vulnId);
    return `/security/vuln/${encodeURIComponent(ecoNorm)}/${this.encodePackagePath(pkgNorm)}/${encodeURIComponent(vNorm)}`;
  }

  /**
   * Generate canonical direct CVE URL
   * e.g. /security/cve/CVE-2025-12345
   */
  public static getCveUrl(cveId: string): string {
    const norm = this.normalizeVulnerabilityId(cveId);
    return `/security/cve/${encodeURIComponent(norm)}`;
  }

  /**
   * Generate canonical direct GHSA URL
   * e.g. /security/ghsa/GHSA-w596-4wvx-j9j6
   */
  public static getGhsaUrl(ghsaId: string): string {
    const norm = this.normalizeVulnerabilityId(ghsaId);
    return `/security/ghsa/${encodeURIComponent(norm)}`;
  }

  /**
   * Generate canonical direct OSV URL
   * e.g. /security/osv/OSV-2024-1234
   */
  public static getOsvUrl(osvId: string): string {
    const norm = this.normalizeVulnerabilityId(osvId);
    return `/security/osv/${encodeURIComponent(norm)}`;
  }

  /**
   * Generate canonical direct Advisory URL
   * e.g. /security/advisories/ALSA-2021:3061
   */
  public static getAdvisoryUrl(advisoryId: string): string {
    const norm = this.normalizeVulnerabilityId(advisoryId);
    return `/security/advisories/${encodeURIComponent(norm)}`;
  }

  /**
   * Parse any inbound pathname and determine route structure, canonical route, and redirect needs
   */
  public static parseRoute(pathname: string): ParsedRoute {
    // Strip trailing slash (unless root /)
    const cleanPath = pathname.length > 1 && pathname.endsWith('/') ? pathname.slice(0, -1) : pathname;
    const segments = cleanPath.split('/').filter(Boolean);

    // /security/...
    if (segments[0] !== 'security') {
      return { type: 'unknown', rawPath: pathname };
    }

    // Legacy alias redirect: /security/advisory/{id} -> /security/advisories/{id}
    if (segments[1] === 'advisory' && segments[2]) {
      const canonicalAdv = this.normalizeVulnerabilityId(decodeURIComponent(segments[2]));
      return {
        type: 'advisory',
        vulnId: canonicalAdv,
        rawPath: pathname,
        canonicalPath: `/security/advisories/${canonicalAdv}`,
        shouldRedirect: true,
        statusCode: 301
      };
    }

    // 1. Direct CVE Route: /security/cve/{cve-id}
    if (segments[1] === 'cve' && segments[2]) {
      const rawCve = decodeURIComponent(segments[2]);
      const canonicalCve = this.normalizeVulnerabilityId(rawCve);
      const canonicalPath = `/security/cve/${canonicalCve}`;
      const shouldRedirect = cleanPath !== canonicalPath || pathname.endsWith('/');

      return {
        type: 'cve',
        vulnId: canonicalCve,
        rawPath: pathname,
        canonicalPath,
        shouldRedirect,
        statusCode: shouldRedirect ? 301 : undefined
      };
    }

    // 2. Direct GHSA Route: /security/ghsa/{ghsa-id}
    if (segments[1] === 'ghsa' && segments[2]) {
      const rawGhsa = decodeURIComponent(segments[2]);
      const canonicalGhsa = this.normalizeVulnerabilityId(rawGhsa);
      const canonicalPath = `/security/ghsa/${canonicalGhsa}`;
      const shouldRedirect = cleanPath !== canonicalPath || pathname.endsWith('/');

      return {
        type: 'ghsa',
        vulnId: canonicalGhsa,
        rawPath: pathname,
        canonicalPath,
        shouldRedirect,
        statusCode: shouldRedirect ? 301 : undefined
      };
    }

    // 3. Direct OSV Route: /security/osv/{osv-id}
    if (segments[1] === 'osv' && segments[2]) {
      const rawOsv = decodeURIComponent(segments[2]);
      const canonicalOsv = this.normalizeVulnerabilityId(rawOsv);
      const canonicalPath = `/security/osv/${canonicalOsv}`;
      const shouldRedirect = cleanPath !== canonicalPath || pathname.endsWith('/');

      return {
        type: 'osv',
        vulnId: canonicalOsv,
        rawPath: pathname,
        canonicalPath,
        shouldRedirect,
        statusCode: shouldRedirect ? 301 : undefined
      };
    }

    // 4. Direct Advisory Route: /security/advisories/{advisory-id}
    if (segments[1] === 'advisories' && segments[2]) {
      const rawAdv = decodeURIComponent(segments[2]);
      const canonicalAdv = this.normalizeVulnerabilityId(rawAdv);
      const canonicalPath = `/security/advisories/${canonicalAdv}`;
      const shouldRedirect = cleanPath !== canonicalPath || pathname.endsWith('/');

      return {
        type: 'advisory',
        vulnId: canonicalAdv,
        rawPath: pathname,
        canonicalPath,
        shouldRedirect,
        statusCode: shouldRedirect ? 301 : undefined
      };
    }

    // 5. Vuln Hierarchy: /security/vuln/...
    if (segments[1] === 'vuln') {
      // /security/vuln -> ecosystem directory root
      if (!segments[2]) {
        const shouldRedirect = pathname.endsWith('/');
        return {
          type: 'ecosystem',
          rawPath: pathname,
          canonicalPath: '/security/vuln',
          shouldRedirect,
          statusCode: shouldRedirect ? 301 : undefined
        };
      }

      const rawEco = decodeURIComponent(segments[2]);
      const canonicalEco = this.normalizeEcosystemSlug(rawEco);

      // /security/vuln/{ecosystem}
      if (!segments[3]) {
        const canonicalPath = `/security/vuln/${canonicalEco}`;
        const shouldRedirect = cleanPath !== canonicalPath || pathname.endsWith('/');

        return {
          type: 'ecosystem',
          ecosystem: canonicalEco,
          rawPath: pathname,
          canonicalPath,
          shouldRedirect,
          statusCode: shouldRedirect ? 301 : undefined
        };
      }

      // Check remaining segments (handles multi-segment Go modules, @scope/pkg, vendor/pkg)
      const tailSegments = segments.slice(3).map(s => decodeURIComponent(s));
      const lastSeg = tailSegments[tailSegments.length - 1];

      // Case A: Only 1 segment after ecosystem -> vulnerability ID OR single-segment package name
      if (tailSegments.length === 1) {
        if (this.isVulnerabilityIdentifier(lastSeg)) {
          const canonicalVuln = this.normalizeVulnerabilityId(lastSeg);
          const canonicalPath = `/security/vuln/${canonicalEco}/${canonicalVuln}`;
          const shouldRedirect = cleanPath !== canonicalPath || pathname.endsWith('/');
          return {
            type: 'ecosystem-vuln',
            ecosystem: canonicalEco,
            vulnId: canonicalVuln,
            rawPath: pathname,
            canonicalPath,
            shouldRedirect,
            statusCode: shouldRedirect ? 301 : undefined
          };
        } else {
          const canonicalPkg = this.normalizePackageSlug(canonicalEco, lastSeg);
          const canonicalPath = `/security/vuln/${canonicalEco}/${this.encodePackagePath(canonicalPkg)}`;
          const shouldRedirect = cleanPath !== canonicalPath || pathname.endsWith('/');
          return {
            type: 'package',
            ecosystem: canonicalEco,
            package: canonicalPkg,
            rawPath: pathname,
            canonicalPath,
            shouldRedirect,
            statusCode: shouldRedirect ? 301 : undefined
          };
        }
      }

      // Case B: Multiple segments after ecosystem (e.g. lodash/CVE-2021-23337, @babel/core, golang.org/x/crypto/CVE-2023-48795)
      if (this.isVulnerabilityIdentifier(lastSeg)) {
        const rawPkg = tailSegments.slice(0, -1).join('/');
        const canonicalPkg = this.normalizePackageSlug(canonicalEco, rawPkg);
        const canonicalVuln = this.normalizeVulnerabilityId(lastSeg);
        const canonicalPath = `/security/vuln/${canonicalEco}/${this.encodePackagePath(canonicalPkg)}/${canonicalVuln}`;
        const shouldRedirect = cleanPath !== canonicalPath || pathname.endsWith('/');

        return {
          type: 'ecosystem-pkg-vuln',
          ecosystem: canonicalEco,
          package: canonicalPkg,
          vulnId: canonicalVuln,
          rawPath: pathname,
          canonicalPath,
          shouldRedirect,
          statusCode: shouldRedirect ? 301 : undefined
        };
      } else {
        // Multi-segment package path without a trailing vulnerability ID
        const rawPkg = tailSegments.join('/');
        const canonicalPkg = this.normalizePackageSlug(canonicalEco, rawPkg);
        const canonicalPath = `/security/vuln/${canonicalEco}/${this.encodePackagePath(canonicalPkg)}`;
        const shouldRedirect = cleanPath !== canonicalPath || pathname.endsWith('/');

        return {
          type: 'package',
          ecosystem: canonicalEco,
          package: canonicalPkg,
          rawPath: pathname,
          canonicalPath,
          shouldRedirect,
          statusCode: shouldRedirect ? 301 : undefined
        };
      }
    }

    return { type: 'unknown', rawPath: pathname };
  }

  /**
   * Generate canonical Schema.org JSON-LD structured data for a vulnerability
   */
  public static generateVulnerabilityJsonLd(vuln: NormalizedVulnerability, canonicalUrl: string): object {
    return {
      '@context': 'https://schema.org',
      '@type': 'SpecialAnnouncement',
      'name': `${vuln.id}: ${vuln.title}`,
      'description': vuln.description || vuln.summary || vuln.title,
      'url': canonicalUrl,
      'datePublished': vuln.publishedDate,
      'dateModified': vuln.lastModifiedDate,
      'category': vuln.severity,
      'about': {
        '@type': 'Thing',
        'name': vuln.cveId || vuln.id,
        'identifier': vuln.cveId || vuln.id,
        'description': `CVSS Score: ${vuln.cvss?.score || 'N/A'} (${vuln.severity})`
      },
      'publisher': {
        '@type': 'Organization',
        'name': 'CVEDB Security Database',
        'url': 'https://cvedb.org'
      }
    };
  }

  /**
   * Generate canonical Schema.org JSON-LD for an ecosystem directory
   */
  public static generateEcosystemJsonLd(ecosystemId: string, canonicalUrl: string): object {
    const eco = getEcosystem(ecosystemId);
    return {
      '@context': 'https://schema.org',
      '@type': 'CollectionPage',
      'name': `${eco?.name || ecosystemId} Security Advisories & Vulnerability Database`,
      'description': `Complete security intelligence and CVE directory for ${eco?.name || ecosystemId} packages and runtime components.`,
      'url': canonicalUrl,
      'publisher': {
        '@type': 'Organization',
        'name': 'CVEDB Security Database'
      }
    };
  }
}
