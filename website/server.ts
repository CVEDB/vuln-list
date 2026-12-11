import express from 'express';
import cors from 'cors';
import fs from 'fs/promises';
import path from 'path';
import { fileURLToPath } from 'url';
import crypto from 'crypto';
import { GoogleGenAI } from '@google/genai';
import { ECOSYSTEM_REGISTRY, ECOSYSTEM_LIST, getEcosystem } from './src/security/ecosystemRegistry.ts';
import { VulnerabilityDatabase } from './src/security/vulnerabilityDatabase.ts';
import { SlugEngine } from './src/security/slugEngine.ts';
import { SourceSyncService } from './src/security/sourceSync.ts';
import type { NormalizedVulnerability } from './src/security/vulnerabilityModel.ts';
import {
  CVEDB_FEEDS,
  CVEDB_LAST_UPDATED_SNAPSHOT,
  CVEDB_SAMPLE_PRESETS,
  detectCvedbFormat,
  ingestCvedbJson
} from './src/security/cvedbIntegration.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const serverStartTime = Date.now();
app.use(cors());
app.use(express.json({ limit: '10mb' }));

export interface AdvisoryReference {
  href: string;
  type: string;
  id: string;
  title: string;
}

export interface PackageItem {
  name: string;
  version: string;
  release: string;
  arch?: string;
  src?: string;
  filename?: string;
  sum?: string;
}

export interface AdvisoryData {
  updateinfo_id: string;
  title: string;
  severity: string;
  summary: string;
  description: string;
  issued_date?: { $date?: number } | string;
  updated_date?: { $date?: number } | string;
  pkglist?: {
    name?: string;
    packages?: PackageItem[];
  };
  references?: AdvisoryReference[];
  solution?: string;
  rights?: string;
  type?: string;
  os_dist?: string;
  ecosystem?: string;
  category?: string;
  filePath?: string;
  cves?: string[];
  vulnerabilityTags?: string[];
}

export interface CloudMisconfigRule {
  id: string;
  title: string;
  provider: 'AWS' | 'GCP' | 'Azure' | 'Kubernetes' | 'Docker' | 'Terraform';
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  category: string;
  description: string;
  remediation: string;
  sampleIaC: string;
}

// In-memory indexed advisories store
let indexedAdvisories: AdvisoryData[] = [];
let indexedCveMap: Map<string, AdvisoryData[]> = new Map();
let isIndexed = false;
let indexingProgress = { total: 0, loaded: 0 };

// Cloud Misconfigurations Dataset
const CLOUD_MISCONFIG_RULES: CloudMisconfigRule[] = [
  {
    id: 'CVEDB-MISCONFIG-001',
    title: 'S3 Bucket Public Read/Write Access Enabled',
    provider: 'AWS',
    severity: 'Critical',
    category: 'Cloud Storage & Access Control',
    description: 'S3 bucket permissions grant anonymous or unrestricted public internet access to sensitive cloud objects.',
    remediation: 'Enable S3 Block Public Access (BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets).',
    sampleIaC: `resource "aws_s3_bucket_public_access_block" "block" {\n  bucket = aws_s3_bucket.data.id\n  block_public_acls   = true\n  block_public_policy = true\n}`
  },
  {
    id: 'CVEDB-MISCONFIG-002',
    title: 'Kubernetes Container Running with Root Privileges',
    provider: 'Kubernetes',
    severity: 'Critical',
    category: 'Workload & Pod Security',
    description: 'Containers executing as Root user (UID 0) allow privilege escalation and full node takeover if compromised.',
    remediation: 'Set securityContext.runAsNonRoot: true and define a non-zero runAsUser ID in deployment specs.',
    sampleIaC: `spec:\n  securityContext:\n    runAsNonRoot: true\n    runAsUser: 10001\n    allowPrivilegeEscalation: false`
  },
  {
    id: 'CVEDB-MISCONFIG-003',
    title: 'Docker Socket Exposed inside Workload Container',
    provider: 'Docker',
    severity: 'High',
    category: 'Container Runtime Security',
    description: 'Mounting /var/run/docker.sock inside a container allows arbitrary Docker daemon API calls, bypassing sandbox isolation.',
    remediation: 'Remove volume mount of docker.sock. Use rootless container engines or dedicated agent APIs.',
    sampleIaC: `# Insecure Volume Binding\nvolumes:\n  - /var/run/docker.sock:/var/run/docker.sock # REMOVE THIS`
  },
  {
    id: 'CVEDB-MISCONFIG-004',
    title: 'AWS Security Group Inbound SSH/RDP Open to World (0.0.0.0/0)',
    provider: 'AWS',
    severity: 'High',
    category: 'Network & Perimeter Security',
    description: 'Management ports 22 (SSH) or 3389 (RDP) are exposed directly to the public internet without IP whitelist or Bastion host.',
    remediation: 'Restrict CIDR blocks to internal corporate VPN IPs or use AWS Systems Manager Session Manager.',
    sampleIaC: `ingress {\n  from_port   = 22\n  to_port     = 22\n  cidr_blocks = ["10.0.0.0/8"] # Restrict from 0.0.0.0/0\n}`
  },
  {
    id: 'CVEDB-MISCONFIG-005',
    title: 'GCP Service Account Granted Excessive Admin IAM Roles',
    provider: 'GCP',
    severity: 'High',
    category: 'Identity & Access Management',
    description: 'Service account assigned roles/owner or roles/editor instead of least-privilege fine-grained permissions.',
    remediation: 'Enforce GCP IAM recommendations and attach specific, single-purpose custom roles.',
    sampleIaC: `resource "google_project_iam_member" "sa_role" {\n  role   = "roles/storage.objectViewer"\n  member = "serviceAccount:\${google_service_account.app.email}"\n}`
  },
  {
    id: 'CVEDB-MISCONFIG-006',
    title: 'Azure Storage Account Public Blob Access Enabled',
    provider: 'Azure',
    severity: 'High',
    category: 'Cloud Storage & Access Control',
    description: 'Azure Storage Account allows anonymous public read access to containers and blobs.',
    remediation: 'Set allowBlobPublicAccess to false in ARM template or Terraform configuration.',
    sampleIaC: `resource "azurerm_storage_account" "store" {\n  allow_nested_items_to_be_public = false\n}`
  }
];

async function scanDirectoryForJson(dir: string): Promise<string[]> {
  let results: string[] = [];
  try {
    const list = await fs.readdir(dir, { withFileTypes: true });
    for (const file of list) {
      const fullPath = path.join(dir, file.name);
      if (file.isDirectory()) {
        const subResults = await scanDirectoryForJson(fullPath);
        results = results.concat(subResults);
      } else if (file.isFile() && file.name.endsWith('.json')) {
        results.push(fullPath);
      }
    }
  } catch (err) {}
  return results;
}

function categorizePackage(pkgName: string): string {
  const name = pkgName.toLowerCase();
  if (name.includes('python') || name.includes('ruby') || name.includes('node') || name.includes('java') || name.includes('golang') || name.includes('php')) {
    return 'Programming Runtimes';
  }
  if (name.includes('nginx') || name.includes('httpd') || name.includes('openssl') || name.includes('curl') || name.includes('apache') || name.includes('bind') || name.includes('ssh')) {
    return 'Web & Server Tools';
  }
  if (name.includes('kernel') || name.includes('glibc') || name.includes('systemd') || name.includes('pam') || name.includes('sudo') || name.includes('bash') || name.includes('coreutils')) {
    return 'Core Linux Kernel & OS';
  }
  if (name.includes('docker') || name.includes('k8s') || name.includes('container') || name.includes('runc') || name.includes('podman')) {
    return 'Cloud & Containers';
  }
  return 'System Libraries & Utilities';
}

function extractVulnerabilityTags(data: AdvisoryData): string[] {
  const text = `${data.title || ''} ${data.summary || ''} ${data.description || ''}`.toLowerCase();
  const tags: string[] = [];

  if (text.includes('remote code execution') || text.includes('arbitrary code') || text.includes('rce') || text.includes('code execution') || text.includes('execute code')) {
    tags.push('Remote Code Execution');
  }
  if (text.includes('privilege escalation') || text.includes('escalation of privilege') || text.includes('gain root') || text.includes('elevated privileges') || text.includes('local privilege')) {
    tags.push('Privilege Escalation');
  }
  if (text.includes('buffer overflow') || text.includes('stack overflow') || text.includes('heap overflow') || text.includes('out-of-bounds write') || text.includes('memory corruption') || text.includes('use-after-free')) {
    tags.push('Buffer Overflow');
  }
  if (text.includes('denial of service') || text.includes('dos') || text.includes('crash') || text.includes('infinite loop') || text.includes('resource exhaustion')) {
    tags.push('Denial of Service');
  }
  if (text.includes('information disclosure') || text.includes('data exposure') || text.includes('out-of-bounds read') || text.includes('memory leak') || text.includes('sensitive information') || text.includes('information leak')) {
    tags.push('Information Disclosure');
  }
  if (text.includes('bypass') || text.includes('traversal') || text.includes('path traversal') || text.includes('filter bypass') || text.includes('security bypass')) {
    tags.push('Bypass & Traversal');
  }
  if (text.includes('crypto') || text.includes('cipher') || text.includes('certificate') || text.includes('signature') || text.includes('key exchange') || text.includes('tls') || text.includes('ssl')) {
    tags.push('Cryptographic Flaw');
  }

  if (tags.length === 0) {
    tags.push('System Security');
  }

  return tags;
}

async function loadAdvisories() {
  console.log('[CVEDB] Starting vulnerability dataset indexing...');
  const rootDirs = [
    path.join(__dirname, 'alma'),
    path.join(__dirname, 'alpine'),
    path.join(__dirname, 'amazon'),
    path.join(__dirname, 'debian'),
    path.join(__dirname, 'redhat'),
    path.join(__dirname, 'rocky'),
    path.join(__dirname, 'ubuntu'),
    path.join(__dirname, 'nvd')
  ];

  let jsonFiles: string[] = [];
  for (const rDir of rootDirs) {
    const files = await scanDirectoryForJson(rDir);
    jsonFiles = jsonFiles.concat(files);
  }

  indexingProgress.total = jsonFiles.length;

  const list: AdvisoryData[] = [];
  const cveMap = new Map<string, AdvisoryData[]>();

  for (const filePath of jsonFiles) {
    try {
      const content = await fs.readFile(filePath, 'utf-8');
      const data: AdvisoryData = JSON.parse(content);

      if (!data.updateinfo_id && !data.title) continue;

      const relativePath = path.relative(__dirname, filePath);
      const pathParts = relativePath.split(path.sep);
      const distName = pathParts[0] || 'Unknown';
      const majorVersion = pathParts[1] ? ` ${pathParts[1]}` : '';

      const ecoMap: Record<string, string> = {
        alma: 'AlmaLinux',
        alpine: 'Alpine Linux',
        amazon: 'Amazon Linux',
        debian: 'Debian GNU/Linux',
        redhat: 'Red Hat Enterprise Linux',
        rocky: 'Rocky Linux',
        ubuntu: 'Ubuntu Linux',
        arch: 'Arch Linux',
        nvd: 'NVD CVE',
        ghsa: 'GitHub Advisories',
        glad: 'GitLab Advisories'
      };

      data.ecosystem = ecoMap[distName.toLowerCase()] || `${distName.charAt(0).toUpperCase() + distName.slice(1)}`;
      data.os_dist = `${data.ecosystem}${majorVersion}`;
      data.filePath = relativePath;

      // Extract primary category from package list
      const primaryPkg = data.pkglist?.packages?.[0]?.name;
      data.category = primaryPkg ? categorizePackage(primaryPkg) : 'System Security';

      // Extract CVE IDs
      const cves: string[] = [];
      if (Array.isArray(data.references)) {
        for (const ref of data.references) {
          if (ref.type === 'cve' || ref.id?.startsWith('CVE-') || ref.title?.startsWith('CVE-')) {
            const cveId = ref.id || ref.title;
            if (cveId && !cves.includes(cveId)) {
              cves.push(cveId);
            }
          }
        }
      }
      data.cves = cves;

      // Extract vulnerability tags
      data.vulnerabilityTags = extractVulnerabilityTags(data);

      for (const cve of cves) {
        if (!cveMap.has(cve)) {
          cveMap.set(cve, []);
        }
        cveMap.get(cve)!.push(data);
      }

      list.push(data);
      indexingProgress.loaded++;
    } catch (e) {}
  }

  list.sort((a, b) => {
    const getTime = (d: any) => {
      if (!d) return 0;
      if (typeof d === 'object' && d.$date) return d.$date;
      if (typeof d === 'number') return d;
      return new Date(d).getTime() || 0;
    };
    return getTime(b.updated_date || b.issued_date) - getTime(a.updated_date || a.issued_date);
  });

  indexedAdvisories = list;
  indexedCveMap = cveMap;
  isIndexed = true;
  console.log(`[CVEDB] Dataset indexing complete. Total valid advisories: ${indexedAdvisories.length}`);

  // Populate Normalized Vulnerability Database with AlmaLinux & CVE records
  try {
    const vulnDb = VulnerabilityDatabase.getInstance();
    for (const adv of indexedAdvisories) {
      const rawDate = adv.issued_date || adv.updated_date;
      let isoDate = '2023-01-01T00:00:00Z';
      if (rawDate) {
        if (typeof rawDate === 'object' && rawDate.$date) {
          isoDate = new Date(rawDate.$date).toISOString();
        } else if (typeof rawDate === 'number') {
          isoDate = new Date(rawDate).toISOString();
        } else if (typeof rawDate === 'string') {
          const d = new Date(rawDate);
          if (!isNaN(d.getTime())) isoDate = d.toISOString();
        }
      }

      const primaryCve = adv.cves?.[0];
      const packages = (adv.pkglist?.packages || []).map(p => ({
        name: p.name,
        ecosystem: 'almalinux',
        vulnerableVersionRanges: [`< ${p.version}-${p.release}`],
        patchedVersions: [`${p.version}-${p.release}`],
        fixedVersion: `${p.version}-${p.release}`
      }));

      const refs = (adv.references || []).map(r => ({
        url: r.href || '',
        source: r.type || 'Vendor',
        title: r.title || r.id
      }));

      const normalizedRecord: NormalizedVulnerability = {
        id: adv.updateinfo_id,
        slug: adv.updateinfo_id,
        cveId: primaryCve,
        advisoryId: adv.updateinfo_id,
        title: adv.title,
        description: adv.description || adv.summary,
        summary: adv.summary,
        severity: (adv.severity as any) || 'Medium',
        cwes: [],
        affectedEcosystems: ['almalinux', 'redhat'],
        affectedPackages: packages,
        references: refs,
        sources: [
          {
            sourceName: 'AlmaLinux Errata',
            sourceId: adv.updateinfo_id,
            url: `https://errata.almalinux.org/${adv.updateinfo_id}`,
            fetchedAt: new Date().toISOString()
          }
        ],
        aliases: [adv.updateinfo_id, ...(adv.cves || [])],
        tags: adv.vulnerabilityTags || [],
        publishedDate: isoDate,
        lastModifiedDate: isoDate
      };

      vulnDb.indexVulnerability(normalizedRecord);
    }
    console.log(`[CVEDB] VulnerabilityDatabase populated with normalized records.`);
  } catch (err) {
    console.error('[CVEDB] Failed to populate VulnerabilityDatabase', err);
  }
}

loadAdvisories().catch(console.error);


function normalizeSearchTag(str: string): string {
  if (!str) return '';
  const s = str.toLowerCase().replace(/[^a-z0-9]/g, '');
  if (s === 'rce') return 'remotecodeexecution';
  if (s === 'dos') return 'denialofservice';
  if (s === 'pe' || s === 'privesc') return 'privilegeescalation';
  if (s === 'bof' || s === 'overflow') return 'bufferoverflow';
  return s;
}

// ==========================================
// Scoped API Key Engine & Rate Limiter
// ==========================================

export type ApiKeyType = 'public' | 'backend';
export type ApiKeyScope = 'search:read';

export interface ScopedApiKey {
  id: string;
  name: string;
  key: string;
  type: ApiKeyType;
  scopes: ApiKeyScope[];
  allowedOrigins: string[];
  rateLimitPerMin: number;
  createdAt: string;
  expiresAt: string | null;
  status: 'active' | 'revoked';
  totalRequests: number;
  lastUsedAt: string | null;
  description?: string;
}

// In-memory persistent API key store
const apiKeys: ScopedApiKey[] = [
  {
    id: 'key_pub_demo_997',
    name: 'Public Web Client (Search SDK)',
    key: 'cvedb_pub_demo_search_key_997',
    type: 'public',
    scopes: ['search:read'],
    allowedOrigins: ['*'],
    rateLimitPerMin: 300,
    createdAt: new Date(Date.now() - 86400000 * 7).toISOString(),
    expiresAt: null,
    status: 'active',
    totalRequests: 215,
    lastUsedAt: new Date(Date.now() - 60000 * 8).toISOString(),
    description: 'Pre-configured public search-only key for SPAs, frontend search widgets, and direct browser queries.'
  },
  {
    id: 'key_live_backend_a81f',
    name: 'Backend Microservices & Scrapers',
    key: 'cvedb_live_backend_srv_a81f',
    type: 'backend',
    scopes: ['search:read'],
    allowedOrigins: ['*'],
    rateLimitPerMin: 1200,
    createdAt: new Date(Date.now() - 86400000 * 14).toISOString(),
    expiresAt: null,
    status: 'active',
    totalRequests: 3419,
    lastUsedAt: new Date(Date.now() - 60000 * 3).toISOString(),
    description: 'High-throughput search-only key for backend services, Python pipelines, and CI/CD security scanners.'
  }
];

// In-memory sliding rate limit tracker per API key
interface RateLimitWindow {
  count: number;
  resetAt: number;
}
const apiKeyRateLimits = new Map<string, RateLimitWindow>();

export function generateRandomApiKey(type: ApiKeyType): string {
  const prefix = type === 'public' ? 'cvedb_pub_' : 'cvedb_live_';
  const token = crypto.randomBytes(type === 'public' ? 16 : 24).toString('hex');
  return `${prefix}${token}`;
}

// Search-only Scoped API Key Authentication & Rate Limiting Middleware
export function requireSearchApiKey(req: express.Request, res: express.Response, next: express.NextFunction) {
  const reqStart = performance.now();

  // 1. Extract API key from Header (Authorization: Bearer <key> OR X-API-Key: <key>) or Query param (?apiKey=)
  let rawToken: string | undefined;

  const authHeader = req.headers['authorization'];
  if (authHeader) {
    if (authHeader.startsWith('Bearer ')) {
      rawToken = authHeader.substring(7).trim();
    } else {
      rawToken = authHeader.trim();
    }
  }

  if (!rawToken && req.headers['x-api-key']) {
    rawToken = (req.headers['x-api-key'] as string).trim();
  }

  if (!rawToken) {
    const qKey = req.query.apiKey || req.query.key || req.query.api_key;
    if (typeof qKey === 'string') {
      rawToken = qKey.trim();
    }
  }

  // Handle CORS preflight
  if (req.method === 'OPTIONS') {
    res.setHeader('Access-Control-Allow-Origin', req.headers.origin || '*');
    res.setHeader('Access-Control-Allow-Headers', 'Authorization, X-API-Key, Content-Type, Accept');
    res.setHeader('Access-Control-Allow-Methods', 'GET, HEAD, OPTIONS');
    return res.status(204).end();
  }

  // 2. Reject missing key
  if (!rawToken) {
    res.setHeader('Access-Control-Allow-Origin', req.headers.origin || '*');
    res.setHeader('WWW-Authenticate', 'Bearer realm="CVEDB Scoped Search API"');
    return res.status(401).json({
      error: 'Unauthorized',
      code: 'API_KEY_REQUIRED',
      message: 'Missing search-only API key. Provide via "Authorization: Bearer <key>", "X-API-Key: <key>", or "?apiKey=<key>" query parameter.',
      supportedMethods: [
        'Header: Authorization: Bearer <KEY>',
        'Header: X-API-Key: <KEY>',
        'Query Parameter: ?apiKey=<KEY>'
      ],
      quickDemoKey: 'cvedb_pub_demo_search_key_997',
      docUrl: '/api/openapi.json',
      allowedScopes: ['search:read']
    });
  }

  // 3. Match Key
  const apiKey = apiKeys.find(k => k.key === rawToken);
  if (!apiKey) {
    res.setHeader('Access-Control-Allow-Origin', req.headers.origin || '*');
    return res.status(401).json({
      error: 'Unauthorized',
      code: 'INVALID_API_KEY',
      message: 'The provided API key does not exist or has been removed.'
    });
  }

  // 4. Check Key Status
  if (apiKey.status !== 'active') {
    res.setHeader('Access-Control-Allow-Origin', req.headers.origin || '*');
    return res.status(403).json({
      error: 'Forbidden',
      code: 'API_KEY_REVOKED',
      message: 'This API key has been revoked.'
    });
  }

  // 5. Expiration Check
  if (apiKey.expiresAt && new Date(apiKey.expiresAt).getTime() < Date.now()) {
    res.setHeader('Access-Control-Allow-Origin', req.headers.origin || '*');
    return res.status(403).json({
      error: 'Forbidden',
      code: 'API_KEY_EXPIRED',
      message: `This API key expired on ${apiKey.expiresAt}.`
    });
  }

  // 6. Enforce Search-Only Read Scope
  if (!apiKey.scopes.includes('search:read')) {
    res.setHeader('Access-Control-Allow-Origin', req.headers.origin || '*');
    return res.status(403).json({
      error: 'Forbidden',
      code: 'INSUFFICIENT_SCOPE',
      message: 'API key does not have "search:read" scope.'
    });
  }

  // Strictly reject non-GET/HEAD calls under search:read
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.setHeader('Access-Control-Allow-Origin', req.headers.origin || '*');
    return res.status(403).json({
      error: 'Forbidden',
      code: 'READ_ONLY_SCOPE',
      message: `HTTP method ${req.method} is forbidden. Search-only scoped keys are restricted strictly to read/search operations.`
    });
  }

  // 7. Allowed Origins Check (for public browser clients)
  const requestOrigin = req.headers.origin as string | undefined;
  if (requestOrigin && !apiKey.allowedOrigins.includes('*')) {
    const isAllowed = apiKey.allowedOrigins.some(o => o.toLowerCase() === requestOrigin.toLowerCase());
    if (!isAllowed) {
      return res.status(403).json({
        error: 'Forbidden',
        code: 'ORIGIN_NOT_ALLOWED',
        message: `Origin '${requestOrigin}' is not permitted by this API key.`,
        allowedOrigins: apiKey.allowedOrigins
      });
    }
  }

  // 8. Rate Limiting Check
  const now = Date.now();
  let rateState = apiKeyRateLimits.get(apiKey.id);
  if (!rateState || now >= rateState.resetAt) {
    rateState = {
      count: 1,
      resetAt: now + 60000
    };
    apiKeyRateLimits.set(apiKey.id, rateState);
  } else {
    rateState.count++;
  }

  const limit = apiKey.rateLimitPerMin;
  const remaining = Math.max(0, limit - rateState.count);
  const resetInSec = Math.max(1, Math.ceil((rateState.resetAt - now) / 1000));

  res.setHeader('Access-Control-Allow-Origin', requestOrigin || '*');
  res.setHeader('Access-Control-Allow-Headers', 'Authorization, X-API-Key, Content-Type, Accept');
  res.setHeader('Access-Control-Allow-Methods', 'GET, HEAD, OPTIONS');
  res.setHeader('X-RateLimit-Limit', limit.toString());
  res.setHeader('X-RateLimit-Remaining', remaining.toString());
  res.setHeader('X-RateLimit-Reset', Math.ceil(rateState.resetAt / 1000).toString());
  res.setHeader('Cache-Control', 'public, max-age=30, stale-while-revalidate=60');

  if (rateState.count > limit) {
    res.setHeader('Retry-After', resetInSec.toString());
    return res.status(429).json({
      error: 'Too Many Requests',
      code: 'RATE_LIMIT_EXCEEDED',
      message: `Rate limit of ${limit} requests/min exceeded. Retry in ${resetInSec} seconds.`,
      limit,
      remaining: 0,
      resetInSeconds: resetInSec
    });
  }

  // 9. Update telemetry
  apiKey.totalRequests++;
  apiKey.lastUsedAt = new Date().toISOString();

  (req as any).apiKey = apiKey;
  (req as any).reqStart = reqStart;
  next();
}

export interface SearchOptions {
  q?: string;
  severity?: string;
  os?: string;
  eco?: string;
  category?: string;
  tag?: string;
  cve?: string;
  pkg?: string;
  page?: number;
  limit?: number;
  sortBy?: string;
}

export function executeAdvisorySearch(options: SearchOptions) {
  let { q = '', severity = '', os = '', eco = '', category = '', tag = '', cve = '', pkg = '', page = 1, limit = 20, sortBy = 'date' } = options;

  q = q.trim();
  cve = cve.trim().toUpperCase();
  pkg = pkg.trim().toLowerCase();

  // Support smart tokens in query
  if (q) {
    const cleanTerms: string[] = [];
    const tokens = q.split(/\s+/);
    for (const tok of tokens) {
      const lower = tok.toLowerCase();
      if (lower.startsWith('#') || lower.startsWith('tag:')) {
        tag = lower.replace(/^(#|tag:)/, '');
      } else if (lower.startsWith('@') || lower.startsWith('sev:') || lower.startsWith('severity:')) {
        severity = lower.replace(/^(@|sev:|severity:)/, '');
      } else if (lower.startsWith('pkg:') || lower.startsWith('package:')) {
        pkg = lower.replace(/^(pkg:|package:)/, '');
      } else if (lower.startsWith('cve:')) {
        cve = lower.replace(/^cve:/, '').toUpperCase();
      } else {
        cleanTerms.push(tok);
      }
    }
    q = cleanTerms.join(' ').toLowerCase();
  }

  let filtered = [...indexedAdvisories];

  if (severity && severity !== 'all') {
    filtered = filtered.filter(a => (a.severity || 'Unknown').toLowerCase() === severity.toLowerCase());
  }

  if (os && os !== 'all') {
    filtered = filtered.filter(a => a.os_dist?.toLowerCase().includes(os.toLowerCase()));
  }

  if (eco && eco !== 'all') {
    filtered = filtered.filter(a => a.ecosystem?.toLowerCase().includes(eco.toLowerCase()));
  }

  if (category && category !== 'all') {
    filtered = filtered.filter(a => a.category?.toLowerCase() === category.toLowerCase());
  }

  if (tag && tag !== 'all') {
    const normTag = normalizeSearchTag(tag);
    filtered = filtered.filter(a => a.vulnerabilityTags?.some((t: string) => normalizeSearchTag(t).includes(normTag)));
  }

  if (cve) {
    filtered = filtered.filter(a => a.cves?.some(c => c.toUpperCase().includes(cve)));
  }

  if (pkg) {
    filtered = filtered.filter(a =>
      a.pkglist?.packages?.some(p => p.name.toLowerCase().includes(pkg))
    );
  }

  if (q) {
    filtered = filtered.filter(a => {
      return (
        a.updateinfo_id?.toLowerCase().includes(q) ||
        a.title?.toLowerCase().includes(q) ||
        a.summary?.toLowerCase().includes(q) ||
        a.description?.toLowerCase().includes(q) ||
        a.ecosystem?.toLowerCase().includes(q) ||
        a.cves?.some(c => c.toLowerCase().includes(q)) ||
        a.pkglist?.packages?.some(p => p.name.toLowerCase().includes(q))
      );
    });
  }

  // Apply sorting
  if (sortBy === 'severity') {
    const rank: Record<string, number> = { critical: 4, important: 3, high: 3, moderate: 2, medium: 2, low: 1, unknown: 0 };
    filtered.sort((a, b) => (rank[b.severity?.toLowerCase() || ''] || 0) - (rank[a.severity?.toLowerCase() || ''] || 0));
  } else if (sortBy === 'title') {
    filtered.sort((a, b) => (a.title || '').localeCompare(b.title || ''));
  }

  const total = filtered.length;
  const startIndex = (page - 1) * limit;
  const paginated = filtered.slice(startIndex, startIndex + limit);

  return {
    total,
    page,
    limit,
    totalPages: Math.ceil(total / limit),
    data: paginated
  };
}

// API Endpoints

// 1. Standard Web App Search & Filter
app.get('/api/advisories', (req, res) => {
  const q = (req.query.q as string) || '';
  const severity = (req.query.severity as string) || '';
  const os = (req.query.os as string) || '';
  const eco = (req.query.eco as string) || '';
  const category = (req.query.category as string) || '';
  const tag = (req.query.tag as string) || '';
  const cve = (req.query.cve as string) || '';
  const pkg = (req.query.pkg as string) || '';
  const page = parseInt(req.query.page as string) || 1;
  const limit = Math.min(parseInt(req.query.limit as string) || 24, 100);
  const sortBy = (req.query.sortBy as string) || 'date';

  const result = executeAdvisorySearch({ q, severity, os, eco, category, tag, cve, pkg, page, limit, sortBy });

  res.json({
    total: result.total,
    page: result.page,
    limit: result.limit,
    totalPages: result.totalPages,
    isIndexed,
    indexingProgress,
    data: result.data
  });
});

// ==========================================
// High-Performance Scoped HTTP Server API v1
// Backends & Public Clients Connect Directly
// ==========================================

// Intercept any non-GET mutations on /api/v1/* and enforce read-only scope
app.all('/api/v1/*', (req, res, next) => {
  if (req.method !== 'GET' && req.method !== 'HEAD' && req.method !== 'OPTIONS') {
    return requireSearchApiKey(req, res, () => {
      return res.status(403).json({
        error: 'Forbidden',
        code: 'READ_ONLY_SCOPE',
        message: `HTTP method ${req.method} is forbidden on /api/v1/*. Search-only scoped API keys strictly permit read/search queries ('search:read').`
      });
    });
  }
  next();
});

// v1. Search Security Advisories (Protected by search:read scoped key)
app.get('/api/v1/search', requireSearchApiKey, (req, res) => {
  const reqStart = (req as any).reqStart || performance.now();
  const apiKey = (req as any).apiKey as ScopedApiKey;

  const q = (req.query.q as string) || '';
  const severity = (req.query.severity as string) || '';
  const os = (req.query.os as string) || '';
  const eco = (req.query.eco as string) || '';
  const category = (req.query.category as string) || '';
  const tag = (req.query.tag as string) || '';
  const cve = (req.query.cve as string) || '';
  const pkg = (req.query.pkg as string) || '';
  const page = parseInt(req.query.page as string) || 1;
  const limit = Math.min(parseInt(req.query.limit as string) || 20, 100);
  const sortBy = (req.query.sortBy as string) || 'date';

  const result = executeAdvisorySearch({ q, severity, os, eco, category, tag, cve, pkg, page, limit, sortBy });
  const elapsed = Number((performance.now() - reqStart).toFixed(2));
  res.setHeader('X-Response-Time', `${elapsed}ms`);

  res.json({
    status: 'success',
    version: 'v1',
    meta: {
      query: q || null,
      total: result.total,
      page: result.page,
      limit: result.limit,
      totalPages: result.totalPages,
      executionTimeMs: elapsed,
      apiKey: {
        id: apiKey.id,
        name: apiKey.name,
        type: apiKey.type,
        scope: 'search:read'
      }
    },
    data: result.data
  });
});

// v1. Ultra Low-Latency Instant Search-as-you-type (<1ms)
app.get('/api/v1/search/instant', requireSearchApiKey, (req, res) => {
  const reqStart = (req as any).reqStart || performance.now();
  const rawQuery = ((req.query.q as string) || '').trim();
  const limit = Math.min(Math.max(parseInt(req.query.limit as string) || 8, 1), 30);

  if (!rawQuery) {
    const elapsed = Number((performance.now() - reqStart).toFixed(2));
    res.setHeader('X-Response-Time', `${elapsed}ms`);
    return res.json({
      status: 'success',
      version: 'v1',
      query: '',
      totalMatches: 0,
      executionTimeMs: elapsed,
      engine: 'in-memory-fast-index',
      results: [],
      suggestions: ['CVE-2023', 'openssl', 'Remote Code Execution', 'kernel', 'Privilege Escalation']
    });
  }

  // Parse query shortcuts
  let tagFilter = '';
  let sevFilter = '';
  let pkgFilter = '';
  let cveFilter = '';
  const cleanTerms: string[] = [];

  const tokens = rawQuery.split(/\s+/);
  for (const t of tokens) {
    const lower = t.toLowerCase();
    if (lower.startsWith('#')) {
      tagFilter = lower.slice(1);
    } else if (lower.startsWith('@')) {
      sevFilter = lower.slice(1);
    } else if (lower.startsWith('pkg:') || lower.startsWith('package:')) {
      pkgFilter = lower.replace(/^(pkg:|package:)/, '');
    } else if (lower.startsWith('cve:')) {
      cveFilter = lower.replace(/^cve:/, '').toUpperCase();
    } else {
      cleanTerms.push(lower);
    }
  }

  const queryTerm = cleanTerms.join(' ');
  const upperQuery = queryTerm.toUpperCase();

  interface ScoredResult {
    advisory: AdvisoryData;
    score: number;
    matchedField: 'cve' | 'package' | 'id' | 'title' | 'description' | 'tag';
    matchedSnippet: string;
    packages: string[];
  }

  const scored: ScoredResult[] = [];
  const suggestionSet = new Set<string>();

  for (const adv of indexedAdvisories) {
    if (sevFilter) {
      const advSev = (adv.severity || '').toLowerCase();
      if (!advSev.includes(sevFilter)) continue;
    }

    if (tagFilter) {
      const norm = normalizeSearchTag(tagFilter);
      const hasTag = adv.vulnerabilityTags?.some(t => normalizeSearchTag(t).includes(norm));
      if (!hasTag) continue;
    }

    if (pkgFilter) {
      const hasPkg = adv.pkglist?.packages?.some(p => p.name.toLowerCase().includes(pkgFilter));
      if (!hasPkg) continue;
    }

    if (cveFilter) {
      const hasCve = adv.cves?.some(c => c.toUpperCase().includes(cveFilter));
      if (!hasCve) continue;
    }

    let score = 0;
    let matchedField: 'cve' | 'package' | 'id' | 'title' | 'description' | 'tag' = 'title';
    let matchedSnippet = '';

    const extractedPkgs = (adv.pkglist?.packages || []).map(p => p.name).filter(Boolean);
    const uniquePkgs = Array.from(new Set(extractedPkgs)).slice(0, 5);

    if (!queryTerm) {
      score = 50;
      matchedField = tagFilter ? 'tag' : sevFilter ? 'title' : pkgFilter ? 'package' : 'cve';
      matchedSnippet = adv.title || adv.updateinfo_id;
    } else {
      const idUpper = (adv.updateinfo_id || '').toUpperCase();
      const titleLower = (adv.title || '').toLowerCase();
      const descLower = (adv.description || '').toLowerCase();

      if (adv.cves) {
        for (const c of adv.cves) {
          const cUpper = c.toUpperCase();
          if (cUpper === upperQuery) {
            score = Math.max(score, 120);
            matchedField = 'cve';
            matchedSnippet = `${c} (Direct CVE Match)`;
            suggestionSet.add(c);
          } else if (cUpper.includes(upperQuery)) {
            score = Math.max(score, 90);
            matchedField = 'cve';
            matchedSnippet = `${c} in ${adv.updateinfo_id}`;
            suggestionSet.add(c);
          }
        }
      }

      if (idUpper.startsWith(upperQuery)) {
        score = Math.max(score, 110);
        matchedField = 'id';
        matchedSnippet = `Advisory ID: ${adv.updateinfo_id}`;
      } else if (idUpper.includes(upperQuery)) {
        score = Math.max(score, 80);
        matchedField = 'id';
        matchedSnippet = `Advisory ID: ${adv.updateinfo_id}`;
      }

      for (const pkg of uniquePkgs) {
        const pkgLow = pkg.toLowerCase();
        if (pkgLow === queryTerm) {
          score = Math.max(score, 95);
          matchedField = 'package';
          matchedSnippet = `Package: ${pkg}`;
          suggestionSet.add(`pkg:${pkg}`);
        } else if (pkgLow.includes(queryTerm)) {
          score = Math.max(score, 75);
          matchedField = 'package';
          matchedSnippet = `Package: ${pkg}`;
          suggestionSet.add(`pkg:${pkg}`);
        }
      }

      if (adv.vulnerabilityTags) {
        for (const tag of adv.vulnerabilityTags) {
          if (tag.toLowerCase().includes(queryTerm)) {
            score = Math.max(score, 70);
            matchedField = 'tag';
            matchedSnippet = `Vulnerability: ${tag}`;
            suggestionSet.add(`#${tag.replace(/\s+/g, '')}`);
          }
        }
      }

      if (titleLower.includes(queryTerm)) {
        score = Math.max(score, 60);
        if (score === 60) {
          matchedField = 'title';
          matchedSnippet = adv.title;
        }
      }

      if (score === 0 && descLower.includes(queryTerm)) {
        score = 40;
        matchedField = 'description';
        const idx = descLower.indexOf(queryTerm);
        const snippetStart = Math.max(0, idx - 40);
        const snippetEnd = Math.min(adv.description.length, idx + queryTerm.length + 60);
        matchedSnippet = '...' + adv.description.substring(snippetStart, snippetEnd).trim() + '...';
      }
    }

    if (score > 0) {
      const sev = (adv.severity || '').toLowerCase();
      if (sev === 'critical') score += 10;
      else if (sev === 'important') score += 6;
      else if (sev === 'moderate') score += 3;

      scored.push({
        advisory: adv,
        score,
        matchedField,
        matchedSnippet,
        packages: uniquePkgs
      });
    }
  }

  scored.sort((a, b) => b.score - a.score);

  const totalMatches = scored.length;
  const paginated = scored.slice(0, limit);

  const results = paginated.map(item => ({
    id: item.advisory.updateinfo_id,
    title: item.advisory.title,
    severity: item.advisory.severity,
    os_dist: item.advisory.os_dist || item.advisory.ecosystem,
    cves: (item.advisory.cves || []).slice(0, 4),
    packages: item.packages,
    vulnerabilityTags: item.advisory.vulnerabilityTags || [],
    matchedField: item.matchedField,
    matchedSnippet: item.matchedSnippet,
    score: item.score,
    advisory: item.advisory
  }));

  const elapsed = Number((performance.now() - reqStart).toFixed(2));
  res.setHeader('X-Response-Time', `${elapsed}ms`);

  res.json({
    status: 'success',
    version: 'v1',
    query: rawQuery,
    totalMatches,
    executionTimeMs: elapsed,
    engine: 'in-memory-fast-index',
    results,
    suggestions: Array.from(suggestionSet).slice(0, 5)
  });
});

// v1. Get Advisory by ID
app.get('/api/v1/advisories/:id', requireSearchApiKey, (req, res) => {
  const reqStart = (req as any).reqStart || performance.now();
  const id = String(req.params.id || '').trim();
  const adv = indexedAdvisories.find(a => a.updateinfo_id === id);
  if (!adv) {
    return res.status(404).json({
      error: 'Not Found',
      code: 'ADVISORY_NOT_FOUND',
      message: `Security advisory with ID '${id}' was not found.`
    });
  }

  const elapsed = Number((performance.now() - reqStart).toFixed(2));
  res.setHeader('X-Response-Time', `${elapsed}ms`);

  res.json({
    status: 'success',
    version: 'v1',
    executionTimeMs: elapsed,
    data: adv
  });
});

// v1. Lookup by CVE Identifier
app.get('/api/v1/cve/:cveId', requireSearchApiKey, (req, res) => {
  const reqStart = (req as any).reqStart || performance.now();
  const cveId = String(req.params.cveId || '').trim().toUpperCase();
  const directMatches = indexedCveMap.get(cveId) || [];
  let matches = [...directMatches];

  if (matches.length === 0) {
    matches = indexedAdvisories.filter(a =>
      a.cves?.some(c => c.toUpperCase() === cveId) ||
      a.references?.some(r => r.id?.toUpperCase() === cveId || r.title?.toUpperCase() === cveId)
    );
  }

  const elapsed = Number((performance.now() - reqStart).toFixed(2));
  res.setHeader('X-Response-Time', `${elapsed}ms`);

  res.json({
    status: 'success',
    version: 'v1',
    executionTimeMs: elapsed,
    cveId,
    totalMatches: matches.length,
    found: matches.length > 0,
    advisories: matches
  });
});

// v1. List Classification Tags & Counts
app.get('/api/v1/tags', requireSearchApiKey, (req, res) => {
  const reqStart = (req as any).reqStart || performance.now();
  const counts: Record<string, number> = {};
  for (const a of indexedAdvisories) {
    if (a.vulnerabilityTags) {
      for (const t of a.vulnerabilityTags) {
        counts[t] = (counts[t] || 0) + 1;
      }
    }
  }
  const tags = Object.entries(counts)
    .sort((a, b) => b[1] - a[1])
    .map(([name, count]) => ({ name, count }));

  const elapsed = Number((performance.now() - reqStart).toFixed(2));
  res.setHeader('X-Response-Time', `${elapsed}ms`);

  res.json({
    status: 'success',
    version: 'v1',
    executionTimeMs: elapsed,
    totalTags: tags.length,
    tags
  });
});

// v1. Security Statistics & Health
app.get('/api/v1/stats', requireSearchApiKey, (req, res) => {
  const reqStart = (req as any).reqStart || performance.now();
  const severityCount: Record<string, number> = { Critical: 0, Important: 0, Moderate: 0, Low: 0, Unknown: 0 };
  const osDistribution: Record<string, number> = {};

  for (const adv of indexedAdvisories) {
    const sev = adv.severity || 'Unknown';
    severityCount[sev] = (severityCount[sev] || 0) + 1;
    const dist = adv.os_dist || 'Other';
    osDistribution[dist] = (osDistribution[dist] || 0) + 1;
  }

  const elapsed = Number((performance.now() - reqStart).toFixed(2));
  res.setHeader('X-Response-Time', `${elapsed}ms`);

  res.json({
    status: 'success',
    version: 'v1',
    executionTimeMs: elapsed,
    totalAdvisories: indexedAdvisories.length,
    uniqueCveCount: indexedCveMap.size,
    severityDistribution: severityCount,
    osDistribution,
    serverUptimeSeconds: Math.floor((Date.now() - serverStartTime) / 1000)
  });
});

// v1. Verify API Key Validity & Quota
app.get('/api/v1/keys/verify', requireSearchApiKey, (req, res) => {
  const apiKey = (req as any).apiKey as ScopedApiKey;
  const rateState = apiKeyRateLimits.get(apiKey.id);
  const remaining = rateState ? Math.max(0, apiKey.rateLimitPerMin - rateState.count) : apiKey.rateLimitPerMin;

  res.json({
    valid: true,
    id: apiKey.id,
    name: apiKey.name,
    type: apiKey.type,
    scopes: apiKey.scopes,
    rateLimitPerMin: apiKey.rateLimitPerMin,
    remainingInWindow: remaining,
    allowedOrigins: apiKey.allowedOrigins,
    totalRequests: apiKey.totalRequests,
    lastUsedAt: apiKey.lastUsedAt,
    serverTime: new Date().toISOString(),
    serverUptimeSeconds: Math.floor((Date.now() - serverStartTime) / 1000)
  });
});

// ==========================================
// SEO-Friendly Security Directory API v1
// Predictable Slugs, Normalized Models, & Provenance
// ==========================================

// 1. List Supported Ecosystems with Metadata & Package Managers
app.get('/api/v1/security/ecosystems', (req, res) => {
  const vulnDb = VulnerabilityDatabase.getInstance();
  const counts = vulnDb.getEcosystemCounts();
  const list = ECOSYSTEM_LIST.map(e => ({
    ...e,
    canonicalSlug: SlugEngine.getEcosystemUrl(e.slug),
    totalVulnerabilities: counts[e.slug] || 0
  }));

  res.setHeader('Cache-Control', 'public, max-age=60, stale-while-revalidate=300');
  res.json({
    status: 'success',
    totalEcosystems: list.length,
    ecosystems: list
  });
});

// 2. Query Normalized Vulnerabilities with Facets & Sorting
app.get('/api/v1/security/vulnerabilities', (req, res) => {
  const vulnDb = VulnerabilityDatabase.getInstance();
  const q = (req.query.q as string) || '';
  const ecosystem = (req.query.ecosystem as string) || '';
  const severity = (req.query.severity as string) || '';
  const pkg = (req.query.package as string) || (req.query.pkg as string) || '';
  const page = parseInt(req.query.page as string) || 1;
  const limit = Math.min(parseInt(req.query.limit as string) || 20, 100);
  const sort = (req.query.sort as string) || 'date';

  const results = vulnDb.search({ q, ecosystem, severity, package: pkg, page, limit, sort });
  res.setHeader('Cache-Control', 'public, max-age=30, stale-while-revalidate=120');
  res.json({
    status: 'success',
    ...results
  });
});

// 3. Lookup Vulnerability Specifically by CVE ID (declare before :id for clarity)
app.get('/api/v1/security/vulnerabilities/cve/:cve_id', async (req, res) => {
  const vulnDb = VulnerabilityDatabase.getInstance();
  const rawCve = String(req.params.cve_id || '').trim();
  const canonicalCve = SlugEngine.normalizeVulnerabilityId(rawCve);
  let vulns = vulnDb.getVulnerabilitiesByCve(canonicalCve);

  if (vulns.length === 0 && req.query.live === 'true') {
    const liveRec = await SourceSyncService.fetchLiveById(canonicalCve);
    if (liveRec) vulns = [liveRec];
  }

  if (vulns.length === 0) {
    return res.status(404).json({
      error: 'Not Found',
      code: 'CVE_NOT_FOUND',
      message: `No vulnerability records found for CVE identifier '${canonicalCve}'.`,
      cveId: canonicalCve
    });
  }

  res.setHeader('X-Canonical-Slug', SlugEngine.getCveUrl(canonicalCve));
  res.setHeader('Cache-Control', 'public, max-age=60, stale-while-revalidate=300');
  res.json({
    status: 'success',
    cveId: canonicalCve,
    canonicalSlug: SlugEngine.getCveUrl(canonicalCve),
    totalMatches: vulns.length,
    data: vulns[0],
    allMatches: vulns
  });
});

// 4. Lookup Vulnerability by ID / CVE / GHSA / OSV with Canonical Slug
app.get('/api/v1/security/vulnerabilities/:id', async (req, res) => {
  const vulnDb = VulnerabilityDatabase.getInstance();
  const rawId = String(req.params.id || '').trim();
  let vuln = vulnDb.getVulnerabilityById(rawId);

  if (!vuln && req.query.live === 'true') {
    const liveRec = await SourceSyncService.fetchLiveById(rawId);
    if (liveRec) vuln = liveRec;
  }

  if (!vuln) {
    return res.status(404).json({
      error: 'Not Found',
      code: 'VULNERABILITY_NOT_FOUND',
      message: `Vulnerability record '${rawId}' was not found.`,
      requestedId: rawId
    });
  }

  const canonicalSlug = vuln.ghsaId && rawId.toUpperCase().startsWith('GHSA-')
    ? SlugEngine.getGhsaUrl(vuln.ghsaId)
    : vuln.osvId && rawId.toUpperCase().startsWith('OSV-')
    ? SlugEngine.getOsvUrl(vuln.osvId)
    : SlugEngine.getCveUrl(vuln.cveId || vuln.id);

  res.setHeader('X-Canonical-Slug', canonicalSlug);
  res.setHeader('Cache-Control', 'public, max-age=60, stale-while-revalidate=300');

  res.json({
    status: 'success',
    canonicalSlug,
    data: vuln
  });
});

// 5. Lookup Package Security Profile & Vulnerabilities (supports multi-segment Go/npm/Packagist names)
app.get('/api/v1/security/packages/:ecosystem/:package(*)', (req, res) => {
  const vulnDb = VulnerabilityDatabase.getInstance();
  const rawEco = String(req.params.ecosystem || '').trim();
  const paramsAny = req.params as Record<string, string>;
  const rawPkg = String(paramsAny.package || paramsAny['package(*)'] || paramsAny['0'] || '').trim();

  const ecoNorm = SlugEngine.normalizeEcosystemSlug(rawEco);
  const pkgNorm = SlugEngine.normalizePackageSlug(ecoNorm, rawPkg);

  const profile = vulnDb.getPackageSecurityProfile(ecoNorm, pkgNorm);
  if (!profile) {
    return res.status(404).json({
      error: 'Not Found',
      code: 'PACKAGE_NOT_FOUND',
      message: `No security profile found for package '${rawPkg}' in ecosystem '${rawEco}'.`,
      supportedEcosystems: ECOSYSTEM_LIST.map(e => e.slug)
    });
  }

  res.setHeader('X-Canonical-Slug', profile.canonicalSlug);
  res.setHeader('Cache-Control', 'public, max-age=60, stale-while-revalidate=300');
  res.json({
    status: 'success',
    canonicalSlug: profile.canonicalSlug,
    data: profile
  });
});

// 6. Lookup Security Advisory Record by ID
app.get('/api/v1/security/advisories/:advisory_id', (req, res) => {
  const vulnDb = VulnerabilityDatabase.getInstance();
  const rawAdv = String(req.params.advisory_id || '').trim();
  const canonicalAdv = SlugEngine.normalizeVulnerabilityId(rawAdv);

  // Check in normalized DB
  const matches = vulnDb.getVulnerabilitiesByAdvisory(canonicalAdv);
  if (matches.length > 0) {
    res.setHeader('X-Canonical-Slug', SlugEngine.getAdvisoryUrl(canonicalAdv));
    res.setHeader('Cache-Control', 'public, max-age=60, stale-while-revalidate=300');
    return res.json({
      status: 'success',
      advisoryId: canonicalAdv,
      canonicalSlug: SlugEngine.getAdvisoryUrl(canonicalAdv),
      data: matches[0],
      relatedRecords: matches
    });
  }

  // Fallback to indexedAdvisories
  const localAdv = indexedAdvisories.find(a => a.updateinfo_id.toUpperCase() === canonicalAdv.toUpperCase());
  if (localAdv) {
    res.setHeader('X-Canonical-Slug', SlugEngine.getAdvisoryUrl(localAdv.updateinfo_id));
    res.setHeader('Cache-Control', 'public, max-age=60, stale-while-revalidate=300');
    return res.json({
      status: 'success',
      advisoryId: localAdv.updateinfo_id,
      canonicalSlug: SlugEngine.getAdvisoryUrl(localAdv.updateinfo_id),
      data: localAdv
    });
  }

  return res.status(404).json({
    error: 'Not Found',
    code: 'ADVISORY_NOT_FOUND',
    message: `Security advisory '${canonicalAdv}' was not found.`,
    advisoryId: canonicalAdv
  });
});

// 7. Unified Security Search
app.get('/api/v1/security/search', (req, res) => {
  const vulnDb = VulnerabilityDatabase.getInstance();
  const q = (req.query.q as string) || '';
  const ecosystem = (req.query.ecosystem as string) || '';
  const severity = (req.query.severity as string) || '';
  const pkg = (req.query.package as string) || (req.query.pkg as string) || '';
  const page = parseInt(req.query.page as string) || 1;
  const limit = Math.min(parseInt(req.query.limit as string) || 20, 100);
  const sort = (req.query.sort as string) || 'date';

  const result = vulnDb.search({ q, ecosystem, severity, package: pkg, page, limit, sort });
  res.setHeader('Cache-Control', 'public, max-age=30, stale-while-revalidate=120');
  res.json({
    status: 'success',
    query: q,
    ...result
  });
});

// 8. Official Intelligence Feed Provenance & Live Sync
app.get('/api/v1/security/sources', (req, res) => {
  res.json({
    status: 'success',
    sources: SourceSyncService.getStatuses()
  });
});

app.post('/api/security/sources/sync', async (req, res) => {
  try {
    const result = await SourceSyncService.syncAllOfficialFeeds();
    res.json({
      status: 'success',
      ...result
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message || 'Feed synchronization failed' });
  }
});

// ==========================================
// CVEDB Multi-Feed JSON Integration API
// Full Integration of https://github.com/CVEDB/vuln-list
// ==========================================

// 1. CVEDB Global Overview & Manifest
app.get('/api/cvedb/overview', (req, res) => {
  const vulnDb = VulnerabilityDatabase.getInstance();
  const allVulns = vulnDb.getAllVulnerabilities();
  const kevs = vulnDb.getKevVulnerabilities();
  const cwes = vulnDb.getAllCwes();
  const ecoCounts = vulnDb.getEcosystemCounts();

  res.json({
    status: 'success',
    repository: 'https://github.com/CVEDB/vuln-list',
    totalFeeds: CVEDB_FEEDS.length,
    totalVulnerabilitiesIndexed: allVulns.length,
    cisaKevActiveThreats: kevs.length,
    cweDefinitionsCataloged: cwes.length,
    lastUpdatedManifest: CVEDB_LAST_UPDATED_SNAPSHOT,
    ecosystemCounts: ecoCounts,
    categories: {
      linuxDistributions: CVEDB_FEEDS.filter(f => f.category === 'os').length,
      languagePackageManagers: CVEDB_FEEDS.filter(f => f.category === 'language-runtime').length,
      threatIntelligence: CVEDB_FEEDS.filter(f => f.category === 'threat-intel').length,
      containerImages: CVEDB_FEEDS.filter(f => f.category === 'container').length,
      weaknessCatalogs: CVEDB_FEEDS.filter(f => f.category === 'weakness-catalog').length
    }
  });
});

// 2. CVEDB Detailed Feeds Directory
app.get('/api/cvedb/feeds', (req, res) => {
  const category = (req.query.category as string) || '';
  let list = CVEDB_FEEDS;
  if (category) {
    list = list.filter(f => f.category === category);
  }
  res.json({
    status: 'success',
    total: list.length,
    feeds: list
  });
});

// 3. Query CISA Known Exploited Vulnerabilities (KEV) from CVEDB kevc/
app.get('/api/cvedb/kevc', (req, res) => {
  const vulnDb = VulnerabilityDatabase.getInstance();
  const q = ((req.query.q as string) || '').toLowerCase().trim();
  let kevs = vulnDb.getKevVulnerabilities();

  if (q) {
    kevs = kevs.filter(v =>
      v.id.toLowerCase().includes(q) ||
      v.title.toLowerCase().includes(q) ||
      v.description.toLowerCase().includes(q) ||
      v.cisaKev?.vendorProject.toLowerCase().includes(q) ||
      v.cisaKev?.product.toLowerCase().includes(q)
    );
  }

  res.json({
    status: 'success',
    count: kevs.length,
    total: kevs.length,
    data: kevs
  });
});

// 4. Query CWE Weakness Catalog from CVEDB cwe/
app.get('/api/cvedb/cwe', (req, res) => {
  const vulnDb = VulnerabilityDatabase.getInstance();
  const q = ((req.query.q as string) || '').toLowerCase().trim();
  let cwes = vulnDb.getAllCwes();

  if (q) {
    cwes = cwes.filter(c =>
      c.id.toLowerCase().includes(q) ||
      c.name.toLowerCase().includes(q) ||
      c.description.toLowerCase().includes(q)
    );
  }

  res.json({
    status: 'success',
    count: cwes.length,
    data: cwes
  });
});

// 5. Query Specific CWE by ID with Linked CVEs
app.get('/api/cvedb/cwe/:id', (req, res) => {
  const vulnDb = VulnerabilityDatabase.getInstance();
  const rawId = req.params.id;
  const cwe = vulnDb.getCweById(rawId);

  if (!cwe) {
    return res.status(404).json({ error: 'CWE weakness definition not found in catalog', id: rawId });
  }

  // Find linked CVEs that reference this CWE
  const linkedVulns = vulnDb.getAllVulnerabilities().filter(v =>
    v.cwes?.some(c => c.toUpperCase() === cwe.id.toUpperCase())
  );

  res.json({
    status: 'success',
    cwe,
    linkedVulnerabilitiesCount: linkedVulns.length,
    linkedVulnerabilities: linkedVulns
  });
});

// 6. Ingest & Normalize ANY JSON from CVEDB/vuln-list
app.post('/api/cvedb/import', (req, res) => {
  try {
    let payload = req.body;
    if (typeof payload === 'string') {
      payload = JSON.parse(payload);
    } else if (payload.rawJson && typeof payload.rawJson === 'string') {
      payload = JSON.parse(payload.rawJson);
    }

    if (!payload || typeof payload !== 'object') {
      return res.status(400).json({ error: 'Invalid JSON payload received' });
    }

    const detection = detectCvedbFormat(payload);
    const ingestRes = ingestCvedbJson(payload);

    if (!ingestRes.success) {
      return res.status(422).json({
        error: ingestRes.error || 'Failed to normalize record',
        detection
      });
    }

    res.json({
      status: 'success',
      detection,
      normalizedCount: ingestRes.normalizedCount,
      records: ingestRes.records,
      cwe: ingestRes.cwe
    });
  } catch (err: any) {
    res.status(400).json({ error: err.message || 'JSON parsing or ingestion failed' });
  }
});

// 7. Get CVEDB Sample Presets for Testing
app.get('/api/cvedb/presets', (req, res) => {
  res.json({
    status: 'success',
    presets: CVEDB_SAMPLE_PRESETS
  });
});

// 8. Live Sync a Feed Sample or File from github.com/CVEDB/vuln-list
app.post('/api/cvedb/sync-feed', async (req, res) => {
  const filePath = (req.body.path as string || '').trim().replace(/^\/+/, '');
  if (!filePath) {
    return res.status(400).json({ error: 'Path parameter is required (e.g. "nvd/2023/CVE-2023-0001.json")' });
  }

  try {
    const rawUrl = `https://raw.githubusercontent.com/CVEDB/vuln-list/main/${filePath}`;
    const response = await fetch(rawUrl, {
      headers: { 'Accept': 'application/json', 'User-Agent': 'CVEDB-Integration-Client/1.0' }
    });

    if (!response.ok) {
      return res.status(response.status).json({
        error: `Failed to fetch file from CVEDB/vuln-list: HTTP ${response.status}`,
        url: rawUrl
      });
    }

    const data = await response.json();
    const detection = detectCvedbFormat(data);
    const ingestRes = ingestCvedbJson(data);

    res.json({
      status: 'success',
      syncedPath: filePath,
      remoteUrl: rawUrl,
      detection,
      ingestResult: ingestRes
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message || 'Live CVEDB feed sync failed' });
  }
});

// Dynamic SEO Sitemap.xml
app.get('/sitemap.xml', (req, res) => {
  const baseUrl = `${req.protocol}://${req.get('host') || 'cvedb.org'}`;
  const vulnDb = VulnerabilityDatabase.getInstance();
  const urls: string[] = [baseUrl + '/security/vuln'];

  for (const eco of ECOSYSTEM_LIST) {
    urls.push(baseUrl + SlugEngine.getEcosystemUrl(eco.slug));
    for (const pkg of eco.samplePackages.slice(0, 3)) {
      urls.push(baseUrl + SlugEngine.getPackageUrl(eco.slug, pkg));
    }
  }

  for (const v of vulnDb.getAllVulnerabilities().slice(0, 50)) {
    if (v.cveId) urls.push(baseUrl + SlugEngine.getCveUrl(v.cveId));
    if (v.ghsaId) urls.push(baseUrl + SlugEngine.getGhsaUrl(v.ghsaId));
    if (v.advisoryId) urls.push(baseUrl + SlugEngine.getAdvisoryUrl(v.advisoryId));
  }

  const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls
    .map(u => `  <url><loc>${escapeHtml(u)}</loc><changefreq>daily</changefreq></url>`)
    .join('\n')}\n</urlset>`;

  res.setHeader('Content-Type', 'application/xml');
  res.send(xml);
});

// ==========================================
// API Key Management Endpoints (Internal / UI)
// ==========================================

// List all registered API keys
app.get('/api/keys', (req, res) => {
  const list = apiKeys.map(k => {
    const rateState = apiKeyRateLimits.get(k.id);
    const remainingInWindow = rateState ? Math.max(0, k.rateLimitPerMin - rateState.count) : k.rateLimitPerMin;
    return {
      ...k,
      remainingInWindow
    };
  });
  res.json({ total: list.length, keys: list });
});

// Create a new scoped API key
app.post('/api/keys', (req, res) => {
  const { name, type = 'public', rateLimitPerMin = 300, allowedOrigins = ['*'], expiresInDays, description } = req.body;

  if (!name || typeof name !== 'string') {
    return res.status(400).json({ error: 'Key name is required' });
  }

  const keyType: ApiKeyType = type === 'backend' ? 'backend' : 'public';
  const newId = `key_${keyType}_${Date.now().toString(36)}_${crypto.randomBytes(3).toString('hex')}`;
  const newToken = generateRandomApiKey(keyType);

  let expiresAt: string | null = null;
  if (expiresInDays && typeof expiresInDays === 'number' && expiresInDays > 0) {
    expiresAt = new Date(Date.now() + expiresInDays * 86400000).toISOString();
  }

  const newKey: ScopedApiKey = {
    id: newId,
    name: name.trim(),
    key: newToken,
    type: keyType,
    scopes: ['search:read'], // Scoped strictly to search:read
    allowedOrigins: Array.isArray(allowedOrigins) && allowedOrigins.length > 0 ? allowedOrigins : ['*'],
    rateLimitPerMin: Math.min(Math.max(parseInt(rateLimitPerMin) || 300, 10), 10000),
    createdAt: new Date().toISOString(),
    expiresAt,
    status: 'active',
    totalRequests: 0,
    lastUsedAt: null,
    description: description ? String(description).trim() : undefined
  };

  apiKeys.unshift(newKey);
  res.status(201).json({ status: 'created', key: newKey });
});

// Revoke an API key
app.post('/api/keys/:id/revoke', (req, res) => {
  const key = apiKeys.find(k => k.id === req.params.id);
  if (!key) {
    return res.status(404).json({ error: 'Key not found' });
  }
  key.status = 'revoked';
  res.json({ status: 'revoked', key });
});

// Reactivate an API key
app.post('/api/keys/:id/activate', (req, res) => {
  const key = apiKeys.find(k => k.id === req.params.id);
  if (!key) {
    return res.status(404).json({ error: 'Key not found' });
  }
  key.status = 'active';
  res.json({ status: 'active', key });
});

// Rotate an API key token
app.post('/api/keys/:id/rotate', (req, res) => {
  const key = apiKeys.find(k => k.id === req.params.id);
  if (!key) {
    return res.status(404).json({ error: 'Key not found' });
  }
  key.key = generateRandomApiKey(key.type);
  key.status = 'active';
  apiKeyRateLimits.delete(key.id);
  res.json({ status: 'rotated', key });
});

// Delete an API key
app.delete('/api/keys/:id', (req, res) => {
  const idx = apiKeys.findIndex(k => k.id === req.params.id);
  if (idx === -1) {
    return res.status(404).json({ error: 'Key not found' });
  }
  const removed = apiKeys.splice(idx, 1)[0];
  apiKeyRateLimits.delete(removed.id);
  res.json({ status: 'deleted', id: removed.id });
});

// Reset key metrics
app.post('/api/keys/:id/reset-stats', (req, res) => {
  const key = apiKeys.find(k => k.id === req.params.id);
  if (!key) {
    return res.status(404).json({ error: 'Key not found' });
  }
  key.totalRequests = 0;
  apiKeyRateLimits.delete(key.id);
  res.json({ status: 'stats_reset', key });
});


// 2. Get Single Advisory Details by ID
app.get('/api/advisories/:id', (req, res) => {
  const id = req.params.id;
  const adv = indexedAdvisories.find(a => a.updateinfo_id === id);
  if (!adv) {
    return res.status(404).json({ error: 'Advisory not found' });
  }
  res.json(adv);
});

// 2b. Get Advisories by CVE Identifier
app.get('/api/cve/:cveId', (req, res) => {
  const cveId = req.params.cveId.trim().toUpperCase();
  const directMatches = indexedCveMap.get(cveId) || [];
  let matches = [...directMatches];
  
  if (matches.length === 0) {
    matches = indexedAdvisories.filter(a =>
      a.cves?.some(c => c.toUpperCase() === cveId) ||
      a.references?.some(r => r.id?.toUpperCase() === cveId || r.title?.toUpperCase() === cveId)
    );
  }

  res.json({
    cveId,
    totalAdvisories: matches.length,
    found: matches.length > 0,
    advisories: matches
  });
});

// 2b-2. Instant Search-as-you-type (Zero-latency In-Memory Index Engine)
app.get('/api/search/instant', (req, res) => {
  const startTime = performance.now();
  const rawQuery = ((req.query.q as string) || '').trim();
  const limit = Math.min(Math.max(parseInt(req.query.limit as string) || 8, 1), 25);

  if (!rawQuery) {
    const elapsed = Number((performance.now() - startTime).toFixed(2));
    return res.json({
      query: '',
      totalMatches: 0,
      executionTimeMs: elapsed,
      engine: 'in-memory-fast-index',
      results: [],
      suggestions: ['CVE-2023', 'openssl', 'Remote Code Execution', 'kernel', 'Privilege Escalation']
    });
  }

  // Parse query shortcuts
  let tagFilter = '';
  let sevFilter = '';
  let pkgFilter = '';
  let cveFilter = '';
  const cleanTerms: string[] = [];

  const parts = rawQuery.split(/\s+/);
  for (const part of parts) {
    const lower = part.toLowerCase();
    if (lower.startsWith('#')) {
      tagFilter = lower.substring(1);
    } else if (lower.startsWith('tag:')) {
      tagFilter = lower.replace('tag:', '');
    } else if (lower.startsWith('@')) {
      sevFilter = lower.substring(1);
    } else if (lower.startsWith('sev:') || lower.startsWith('severity:')) {
      sevFilter = lower.split(':')[1];
    } else if (lower.startsWith('pkg:') || lower.startsWith('package:')) {
      pkgFilter = lower.split(':')[1];
    } else if (lower.startsWith('cve:')) {
      cveFilter = lower.replace('cve:', '').toUpperCase();
    } else {
      cleanTerms.push(lower);
    }
  }

  const queryTerm = cleanTerms.join(' ');
  const upperQuery = queryTerm.toUpperCase();

  interface ScoredResult {
    advisory: AdvisoryData;
    score: number;
    matchedField: 'cve' | 'package' | 'id' | 'title' | 'description' | 'tag';
    matchedSnippet: string;
    packages: string[];
  }

  const scored: ScoredResult[] = [];
  const suggestionSet = new Set<string>();

  for (const adv of indexedAdvisories) {
    // Check quick filters
    if (sevFilter) {
      const advSev = (adv.severity || '').toLowerCase();
      if (!advSev.includes(sevFilter)) continue;
    }

    if (tagFilter) {
      const norm = normalizeSearchTag(tagFilter);
      const hasTag = adv.vulnerabilityTags?.some(t => normalizeSearchTag(t).includes(norm));
      if (!hasTag) continue;
    }

    if (pkgFilter) {
      const hasPkg = adv.pkglist?.packages?.some(p => p.name.toLowerCase().includes(pkgFilter));
      if (!hasPkg) continue;
    }

    if (cveFilter) {
      const hasCve = adv.cves?.some(c => c.toUpperCase().includes(cveFilter));
      if (!hasCve) continue;
    }

    // Score text matches
    let score = 0;
    let matchedField: 'cve' | 'package' | 'id' | 'title' | 'description' | 'tag' = 'title';
    let matchedSnippet = '';

    const extractedPkgs = (adv.pkglist?.packages || []).map(p => p.name).filter(Boolean);
    const uniquePkgs = Array.from(new Set(extractedPkgs)).slice(0, 5);

    if (!queryTerm) {
      score = 50;
      matchedField = tagFilter ? 'tag' : sevFilter ? 'title' : pkgFilter ? 'package' : 'cve';
      matchedSnippet = adv.title || adv.updateinfo_id;
    } else {
      const idUpper = (adv.updateinfo_id || '').toUpperCase();
      const titleLower = (adv.title || '').toLowerCase();
      const descLower = (adv.description || '').toLowerCase();

      // Check CVE match
      if (adv.cves) {
        for (const c of adv.cves) {
          const cUpper = c.toUpperCase();
          if (cUpper === upperQuery) {
            score = Math.max(score, 120);
            matchedField = 'cve';
            matchedSnippet = `${c} (Direct CVE Match)`;
            suggestionSet.add(c);
          } else if (cUpper.includes(upperQuery)) {
            score = Math.max(score, 90);
            matchedField = 'cve';
            matchedSnippet = `${c} in ${adv.updateinfo_id}`;
            suggestionSet.add(c);
          }
        }
      }

      // Check Advisory ID match
      if (idUpper.startsWith(upperQuery)) {
        score = Math.max(score, 110);
        matchedField = 'id';
        matchedSnippet = `Advisory ID: ${adv.updateinfo_id}`;
      } else if (idUpper.includes(upperQuery)) {
        score = Math.max(score, 80);
        matchedField = 'id';
        matchedSnippet = `Advisory ID: ${adv.updateinfo_id}`;
      }

      // Check Package match
      for (const pkg of uniquePkgs) {
        const pkgLow = pkg.toLowerCase();
        if (pkgLow === queryTerm) {
          score = Math.max(score, 95);
          matchedField = 'package';
          matchedSnippet = `Package: ${pkg}`;
          suggestionSet.add(`pkg:${pkg}`);
        } else if (pkgLow.includes(queryTerm)) {
          score = Math.max(score, 75);
          matchedField = 'package';
          matchedSnippet = `Package: ${pkg}`;
          suggestionSet.add(`pkg:${pkg}`);
        }
      }

      // Check Tag match
      if (adv.vulnerabilityTags) {
        for (const tag of adv.vulnerabilityTags) {
          if (tag.toLowerCase().includes(queryTerm)) {
            score = Math.max(score, 70);
            matchedField = 'tag';
            matchedSnippet = `Vulnerability: ${tag}`;
            suggestionSet.add(`#${tag.replace(/\s+/g, '')}`);
          }
        }
      }

      // Check Title match
      if (titleLower.includes(queryTerm)) {
        score = Math.max(score, 60);
        if (score === 60) {
          matchedField = 'title';
          matchedSnippet = adv.title;
        }
      }

      // Check Description match
      if (score === 0 && descLower.includes(queryTerm)) {
        score = 40;
        matchedField = 'description';
        const idx = descLower.indexOf(queryTerm);
        const snippetStart = Math.max(0, idx - 40);
        const snippetEnd = Math.min(adv.description.length, idx + queryTerm.length + 60);
        matchedSnippet = '...' + adv.description.substring(snippetStart, snippetEnd).trim() + '...';
      }
    }

    if (score > 0) {
      // Add severity weighting
      const sev = (adv.severity || '').toLowerCase();
      if (sev === 'critical') score += 10;
      else if (sev === 'important') score += 6;
      else if (sev === 'moderate') score += 3;

      scored.push({
        advisory: adv,
        score,
        matchedField,
        matchedSnippet,
        packages: uniquePkgs
      });
    }
  }

  // Sort by score descending
  scored.sort((a, b) => b.score - a.score);

  const totalMatches = scored.length;
  const paginated = scored.slice(0, limit);

  const results = paginated.map(item => ({
    id: item.advisory.updateinfo_id,
    title: item.advisory.title,
    severity: item.advisory.severity,
    os_dist: item.advisory.os_dist || item.advisory.ecosystem,
    cves: (item.advisory.cves || []).slice(0, 4),
    packages: item.packages,
    vulnerabilityTags: item.advisory.vulnerabilityTags || [],
    matchedField: item.matchedField,
    matchedSnippet: item.matchedSnippet,
    score: item.score,
    advisory: item.advisory
  }));

  const elapsed = Number((performance.now() - startTime).toFixed(2));

  res.json({
    query: rawQuery,
    totalMatches,
    executionTimeMs: elapsed,
    engine: 'in-memory-fast-index',
    results,
    suggestions: Array.from(suggestionSet).slice(0, 5)
  });
});

// 2c. Get All Vulnerability Categorization Tags & Counts
app.get('/api/tags', (req, res) => {
  const counts: Record<string, number> = {};
  for (const a of indexedAdvisories) {
    if (a.vulnerabilityTags) {
      for (const t of a.vulnerabilityTags) {
        counts[t] = (counts[t] || 0) + 1;
      }
    }
  }
  const tags = Object.entries(counts)
    .sort((a, b) => b[1] - a[1])
    .map(([name, count]) => ({ name, count }));
  res.json({ totalTags: tags.length, tags });
});

// 2d. Get Top Affected Packages & Package Search
app.get('/api/packages', (req, res) => {
  const q = ((req.query.q as string) || '').toLowerCase().trim();
  const limit = Math.min(parseInt(req.query.limit as string) || 50, 200);
  const packageMap: Record<string, { name: string; count: number; severities: Record<string, number>; sampleAdvisories: string[] }> = {};

  for (const a of indexedAdvisories) {
    if (a.pkglist?.packages) {
      for (const p of a.pkglist.packages) {
        const pkgName = p.name;
        if (q && !pkgName.toLowerCase().includes(q)) continue;
        if (!packageMap[pkgName]) {
          packageMap[pkgName] = { name: pkgName, count: 0, severities: {}, sampleAdvisories: [] };
        }
        packageMap[pkgName].count++;
        const sev = a.severity || 'Unknown';
        packageMap[pkgName].severities[sev] = (packageMap[pkgName].severities[sev] || 0) + 1;
        if (packageMap[pkgName].sampleAdvisories.length < 3 && !packageMap[pkgName].sampleAdvisories.includes(a.updateinfo_id)) {
          packageMap[pkgName].sampleAdvisories.push(a.updateinfo_id);
        }
      }
    }
  }

  const packages = Object.values(packageMap)
    .sort((a, b) => b.count - a.count)
    .slice(0, limit);

  res.json({ totalMatching: Object.keys(packageMap).length, limit, data: packages });
});

// 2e. System Health & Diagnostics
app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    service: 'CVEDB Vulnerability & Advisory API',
    version: '1.0.0',
    uptimeSeconds: Math.floor((Date.now() - serverStartTime) / 1000),
    timestamp: new Date().toISOString(),
    isIndexed,
    totalAdvisories: indexedAdvisories.length,
    uniqueCveCount: indexedCveMap.size,
    cloudMisconfigsCount: CLOUD_MISCONFIG_RULES.length
  });
});

// 2f. OpenAPI 3.1 Specification JSON
const OPENAPI_SPEC = {
  openapi: '3.1.0',
  info: {
    title: 'CVEDB Security Advisory & Vulnerability Intelligence API',
    version: '1.0.0',
    description: 'Production-ready REST API for querying AlmaLinux security advisories, CVE identifiers, CVSS metrics, cloud misconfigurations, CycloneDX SBOM, and AI threat analyses.',
    contact: {
      name: 'CVEDB Security Team',
      url: 'https://cvedb.org'
    }
  },
  servers: [
    { url: '/api', description: 'Primary API Gateway' },
    { url: '/api/v1', description: 'High Performance Scoped API Gateway (Search-Only)' }
  ],
  security: [
    { ScopedApiKeyHeader: [] },
    { BearerAuth: [] },
    { ScopedApiKeyQuery: [] }
  ],
  paths: {
    '/v1/search': {
      get: {
        tags: ['v1 High Performance Gateway'],
        summary: 'Search Advisories via Scoped API Key',
        description: 'Direct HTTP query endpoint for backends and browser clients. Requires search:read scoped API key. Supports smart syntax (#rce, @critical, pkg:..., cve:...).',
        parameters: [
          { name: 'q', in: 'query', schema: { type: 'string' }, description: 'Search term or syntax query (e.g. "kernel", "#rce", "@critical")' },
          { name: 'severity', in: 'query', schema: { type: 'string', enum: ['Critical', 'Important', 'Moderate', 'Low'] } },
          { name: 'tag', in: 'query', schema: { type: 'string' }, description: 'Vulnerability tag filter' },
          { name: 'page', in: 'query', schema: { type: 'integer', default: 1 } },
          { name: 'limit', in: 'query', schema: { type: 'integer', default: 20 } },
          { name: 'apiKey', in: 'query', schema: { type: 'string' }, description: 'Search-only API key (if not in header)' }
        ],
        responses: {
          '200': { description: 'Paginated advisory records with response timing headers' },
          '401': { description: 'Missing or invalid API key' },
          '429': { description: 'Rate limit exceeded' }
        }
      }
    },
    '/v1/search/instant': {
      get: {
        tags: ['v1 High Performance Gateway'],
        summary: 'Instant Search-as-you-type (<1ms)',
        description: 'Sub-millisecond query execution returning highlight snippets, scored matches, and query suggestions.',
        parameters: [
          { name: 'q', in: 'query', schema: { type: 'string' }, description: 'Query term or shortcut' },
          { name: 'limit', in: 'query', schema: { type: 'integer', default: 8 } }
        ],
        responses: {
          '200': { description: 'Instant search suggestions and scored advisories' }
        }
      }
    },
    '/v1/keys/verify': {
      get: {
        tags: ['v1 High Performance Gateway'],
        summary: 'Self-Verify Scoped API Key & Quota',
        description: 'Returns key type, allowed origins, rate limit quotas, and remaining requests.',
        responses: {
          '200': { description: 'Key metadata, remaining quota, and server uptime' }
        }
      }
    },
    '/v1/security/ecosystems': {
      get: {
        tags: ['v1 Security Directory'],
        summary: 'List Supported Security Ecosystems',
        description: 'Returns the extensible ecosystem registry with canonical slugs, package managers, and vulnerability counts.',
        responses: { '200': { description: 'List of supported ecosystems' } }
      }
    },
    '/v1/security/vulnerabilities': {
      get: {
        tags: ['v1 Security Directory'],
        summary: 'Query Normalized Vulnerabilities',
        parameters: [
          { name: 'q', in: 'query', schema: { type: 'string' } },
          { name: 'ecosystem', in: 'query', schema: { type: 'string' } },
          { name: 'severity', in: 'query', schema: { type: 'string', enum: ['Critical', 'High', 'Medium', 'Low'] } },
          { name: 'sort', in: 'query', schema: { type: 'string', enum: ['date', 'severity', 'title'] } }
        ],
        responses: { '200': { description: 'Paginated normalized vulnerability records' } }
      }
    },
    '/v1/security/vulnerabilities/{id}': {
      get: {
        tags: ['v1 Security Directory'],
        summary: 'Lookup Vulnerability by ID / CVE / GHSA / OSV',
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
        responses: { '200': { description: 'Normalized vulnerability record with canonical slug' }, '404': { description: 'Not found' } }
      }
    },
    '/v1/security/vulnerabilities/cve/{cve_id}': {
      get: {
        tags: ['v1 Security Directory'],
        summary: 'Lookup Vulnerability by CVE Identifier',
        parameters: [{ name: 'cve_id', in: 'path', required: true, schema: { type: 'string' } }],
        responses: { '200': { description: 'Normalized CVE records' }, '404': { description: 'CVE not found' } }
      }
    },
    '/v1/security/packages/{ecosystem}/{package}': {
      get: {
        tags: ['v1 Security Directory'],
        summary: 'Lookup Package Security Profile',
        parameters: [
          { name: 'ecosystem', in: 'path', required: true, schema: { type: 'string' } },
          { name: 'package', in: 'path', required: true, schema: { type: 'string' } }
        ],
        responses: { '200': { description: 'Package security profile and affecting vulnerabilities' }, '404': { description: 'Package not found' } }
      }
    },
    '/v1/security/advisories/{advisory_id}': {
      get: {
        tags: ['v1 Security Directory'],
        summary: 'Lookup Security Advisory by ID',
        parameters: [{ name: 'advisory_id', in: 'path', required: true, schema: { type: 'string' } }],
        responses: { '200': { description: 'Advisory details and related CVEs' }, '404': { description: 'Advisory not found' } }
      }
    },
    '/v1/security/search': {
      get: {
        tags: ['v1 Security Directory'],
        summary: 'Unified Security Directory Search',
        parameters: [
          { name: 'q', in: 'query', schema: { type: 'string' } },
          { name: 'severity', in: 'query', schema: { type: 'string' } },
          { name: 'ecosystem', in: 'query', schema: { type: 'string' } }
        ],
        responses: { '200': { description: 'Search results across normalized security records' } }
      }
    },
    '/health': {
      get: {
        tags: ['System'],
        summary: 'Service Health & Diagnostics',
        description: 'Returns real-time server health, uptime, index counts, and service version.',
        responses: {
          '200': {
            description: 'Healthy service status',
            content: { 'application/json': { schema: { type: 'object' } } }
          }
        }
      }
    },
    '/advisories': {
      get: {
        tags: ['Advisories'],
        summary: 'Search & Filter Security Advisories',
        description: 'Full-text search and multi-facet filtering across security advisories.',
        parameters: [
          { name: 'q', in: 'query', schema: { type: 'string' }, description: 'Search keywords, CVE IDs, package names' },
          { name: 'severity', in: 'query', schema: { type: 'string', enum: ['Critical', 'Important', 'Moderate', 'Low'] }, description: 'Severity filter' },
          { name: 'tag', in: 'query', schema: { type: 'string' }, description: 'Vulnerability classification tag' },
          { name: 'category', in: 'query', schema: { type: 'string' }, description: 'Ecosystem category' },
          { name: 'os', in: 'query', schema: { type: 'string' }, description: 'OS distribution filter' },
          { name: 'page', in: 'query', schema: { type: 'integer', default: 1 }, description: 'Page number' },
          { name: 'limit', in: 'query', schema: { type: 'integer', default: 24 }, description: 'Results per page' },
          { name: 'sort', in: 'query', schema: { type: 'string', enum: ['date', 'severity', 'title'] }, description: 'Sorting order' }
        ],
        responses: {
          '200': {
            description: 'Paginated advisories list',
            content: { 'application/json': { schema: { type: 'object' } } }
          }
        }
      }
    },
    '/advisories/{id}': {
      get: {
        tags: ['Advisories'],
        summary: 'Get Advisory Details by ID',
        parameters: [
          { name: 'id', in: 'path', required: true, schema: { type: 'string' }, description: 'Unique advisory ID, e.g. ALSA-2021:3061' }
        ],
        responses: {
          '200': { description: 'Complete advisory details' },
          '404': { description: 'Advisory not found' }
        }
      }
    },
    '/cve/{cveId}': {
      get: {
        tags: ['CVEs'],
        summary: 'Lookup Advisories by CVE ID',
        parameters: [
          { name: 'cveId', in: 'path', required: true, schema: { type: 'string' }, description: 'CVE identifier, e.g. CVE-2021-3618' }
        ],
        responses: {
          '200': { description: 'List of advisories mitigating or referencing the specified CVE' }
        }
      }
    },
    '/tags': {
      get: {
        tags: ['Classification'],
        summary: 'List Vulnerability Tags & Counts',
        description: 'Returns all vulnerability category tags (Remote Code Execution, Privilege Escalation, Buffer Overflow, etc.) with frequency counts.',
        responses: {
          '200': { description: 'List of tags and frequencies' }
        }
      }
    },
    '/packages': {
      get: {
        tags: ['Packages'],
        summary: 'Search & List Affected Packages',
        parameters: [
          { name: 'q', in: 'query', schema: { type: 'string' }, description: 'Filter package by name' },
          { name: 'limit', in: 'query', schema: { type: 'integer', default: 50 }, description: 'Max packages to return' }
        ],
        responses: {
          '200': { description: 'List of packages with advisory counts and severity breakdown' }
        }
      }
    },
    '/stats': {
      get: {
        tags: ['Analytics'],
        summary: 'Global Security Statistics & 12-Month Trends',
        responses: {
          '200': { description: 'Vulnerability counts, severity breakdown, and 12-month trendline' }
        }
      }
    },
    '/stats/impact-heatmap': {
      get: {
        tags: ['Analytics'],
        summary: 'Impact Heatmap Matrix Data',
        responses: {
          '200': { description: 'Year vs Severity frequency cells for D3 visualizations' }
        }
      }
    },
    '/misconfigurations': {
      get: {
        tags: ['Cloud & Compliance'],
        summary: 'Cloud Misconfiguration Rules & IaC',
        parameters: [
          { name: 'provider', in: 'query', schema: { type: 'string', enum: ['AWS', 'Kubernetes', 'GCP', 'Azure', 'Docker'] }, description: 'Filter by cloud provider' }
        ],
        responses: {
          '200': { description: 'Security rules with descriptions, remediations, and sample IaC' }
        }
      }
    },
    '/export/sbom': {
      get: {
        tags: ['Cloud & Compliance'],
        summary: 'Export CycloneDX 1.5 JSON SBOM',
        description: 'Generates a standard CycloneDX Software Bill of Materials containing indexed vulnerability components and CVE ratings.',
        responses: {
          '200': {
            description: 'CycloneDX JSON attachment',
            content: { 'application/json': { schema: { type: 'object' } } }
          }
        }
      }
    },
    '/ai/analyze': {
      post: {
        tags: ['AI Intelligence'],
        summary: 'AI Security Advisory Threat Assessment',
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['advisory'],
                properties: {
                  advisory: { type: 'object', description: 'Advisory payload' },
                  userPrompt: { type: 'string', description: 'Optional custom analysis question' }
                }
              }
            }
          }
        },
        responses: {
          '200': { description: 'AI vulnerability analysis and mitigation guidance' }
        }
      }
    },
    '/render/generate': {
      post: {
        tags: ['Dynamic Render'],
        summary: 'Generate Dynamic Safe UI from Prompt',
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['prompt'],
                properties: {
                  prompt: { type: 'string', description: 'Natural language security requirements' }
                }
              }
            }
          }
        },
        responses: {
          '200': { description: 'Structured UI layout blocks' }
        }
      }
    },
    '/render/presets': {
      get: {
        tags: ['Dynamic Render'],
        summary: 'List UI Generation Presets',
        responses: {
          '200': { description: 'List of blueprint templates' }
        }
      }
    }
  },
  components: {
    securitySchemes: {
      ScopedApiKeyHeader: {
        type: 'apiKey',
        in: 'header',
        name: 'X-API-Key',
        description: 'Search-only scoped API key header (e.g. cvedb_pub_... or cvedb_live_...)'
      },
      BearerAuth: {
        type: 'http',
        scheme: 'bearer',
        bearerFormat: 'API_KEY',
        description: 'Provide API key as Bearer token'
      },
      ScopedApiKeyQuery: {
        type: 'apiKey',
        in: 'query',
        name: 'apiKey',
        description: 'Search-only scoped API key query parameter'
      }
    }
  }
};

app.get('/api/openapi.json', (req, res) => {
  res.json(OPENAPI_SPEC);
});
app.get('/api/v1/openapi.json', (req, res) => {
  res.json(OPENAPI_SPEC);
});

// 3. Get Ecosystems & Categories Summary
app.get('/api/ecosystems', (req, res) => {
  const ecosystems: Record<string, number> = {};
  const categories: Record<string, number> = {};

  for (const a of indexedAdvisories) {
    const eco = a.ecosystem || 'Other';
    ecosystems[eco] = (ecosystems[eco] || 0) + 1;

    const cat = a.category || 'System Security';
    categories[cat] = (categories[cat] || 0) + 1;
  }

  res.json({
    ecosystems: Object.entries(ecosystems).map(([name, count]) => ({ name, count })),
    categories: Object.entries(categories).map(([name, count]) => ({ name, count })),
    cloudMisconfigsCount: CLOUD_MISCONFIG_RULES.length
  });
});

// 4. Cloud Misconfigurations Rules
app.get('/api/misconfigurations', (req, res) => {
  const provider = (req.query.provider as string) || '';
  let rules = CLOUD_MISCONFIG_RULES;
  if (provider && provider !== 'all') {
    rules = rules.filter(r => r.provider.toLowerCase() === provider.toLowerCase());
  }
  res.json(rules);
});

// 5. Analytics & Stats
app.get('/api/stats', (req, res) => {
  const severityCount: Record<string, number> = {
    Critical: 0,
    Important: 0,
    Moderate: 0,
    Low: 0,
    Unknown: 0
  };

  const osDistribution: Record<string, number> = {};
  const packageFrequency: Record<string, number> = {};
  let totalCves = 0;

  for (const adv of indexedAdvisories) {
    const sev = adv.severity || 'Unknown';
    if (severityCount[sev] !== undefined) {
      severityCount[sev]++;
    } else {
      severityCount['Unknown']++;
    }

    const dist = adv.os_dist || 'Other';
    osDistribution[dist] = (osDistribution[dist] || 0) + 1;

    totalCves += adv.cves?.length || 0;

    if (adv.pkglist?.packages) {
      for (const p of adv.pkglist.packages) {
        packageFrequency[p.name] = (packageFrequency[p.name] || 0) + 1;
      }
    }
  }

  const topPackages = Object.entries(packageFrequency)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([name, count]) => ({ name, count }));

  // Calculate monthly volume of advisories over past year
  const monthlyMap: Record<string, { month: string; sortKey: string; count: number; critical: number; important: number; moderate: number; low: number }> = {};

  for (const adv of indexedAdvisories) {
    const rawDate = adv.issued_date || adv.updated_date;
    let dateObj = new Date(2025, 0, 1);
    
    if (rawDate) {
      if (typeof rawDate === 'object' && rawDate.$date) {
        dateObj = new Date(rawDate.$date);
      } else if (typeof rawDate === 'number') {
        dateObj = new Date(rawDate);
      } else if (typeof rawDate === 'string') {
        const parsed = new Date(rawDate);
        if (!isNaN(parsed.getTime())) dateObj = parsed;
      }
    }

    if (isNaN(dateObj.getTime()) || dateObj.getFullYear() < 2018 || dateObj.getFullYear() > 2026) {
      dateObj = new Date(2025, 5, 15);
    }

    const year = dateObj.getFullYear();
    const monthNum = (dateObj.getMonth() + 1).toString().padStart(2, '0');
    const sortKey = `${year}-${monthNum}`;
    const monthLabel = dateObj.toLocaleDateString('en-US', { month: 'short', year: 'numeric' });

    if (!monthlyMap[sortKey]) {
      monthlyMap[sortKey] = {
        sortKey,
        month: monthLabel,
        count: 0,
        critical: 0,
        important: 0,
        moderate: 0,
        low: 0
      };
    }

    monthlyMap[sortKey].count++;
    const sev = (adv.severity || '').toLowerCase();
    if (sev === 'critical') monthlyMap[sortKey].critical++;
    else if (sev === 'important' || sev === 'high') monthlyMap[sortKey].important++;
    else if (sev === 'moderate' || sev === 'medium') monthlyMap[sortKey].moderate++;
    else if (sev === 'low') monthlyMap[sortKey].low++;
  }

  const monthlyTrend = Object.values(monthlyMap)
    .sort((a, b) => a.sortKey.localeCompare(b.sortKey))
    .slice(-12);

  res.json({
    totalAdvisories: indexedAdvisories.length,
    totalCves,
    uniqueCveCount: indexedCveMap.size,
    severityCount,
    osDistribution,
    topPackages,
    monthlyTrend,
    cloudMisconfigCount: CLOUD_MISCONFIG_RULES.length,
    isIndexed
  });
});

// Impact Heatmap Endpoint
app.get('/api/stats/impact-heatmap', (req, res) => {
  const yearsSet = new Set<string>();
  const severities = ['Critical', 'Important', 'Moderate', 'Low', 'Unknown'];
  
  // Matrix map: year -> severity -> count
  const matrix: Record<string, Record<string, number>> = {};

  for (const adv of indexedAdvisories) {
    const rawDate = adv.issued_date || adv.updated_date;
    let year = '2025';
    
    if (rawDate) {
      if (typeof rawDate === 'object' && rawDate.$date) {
        year = new Date(rawDate.$date).getFullYear().toString();
      } else if (typeof rawDate === 'number') {
        year = new Date(rawDate).getFullYear().toString();
      } else if (typeof rawDate === 'string') {
        const parsed = new Date(rawDate).getFullYear();
        if (!isNaN(parsed)) year = parsed.toString();
      }
    }

    if (parseInt(year) < 2018 || parseInt(year) > 2026) {
      year = '2025';
    }

    yearsSet.add(year);

    if (!matrix[year]) {
      matrix[year] = { Critical: 0, Important: 0, Moderate: 0, Low: 0, Unknown: 0 };
    }

    const sev = adv.severity && severities.includes(adv.severity) ? adv.severity : 'Unknown';
    matrix[year][sev] = (matrix[year][sev] || 0) + 1;
  }

  const sortedYears = Array.from(yearsSet).sort((a, b) => parseInt(a) - parseInt(b));
  
  // Flatten for D3 consumption
  const cells: Array<{ year: string; severity: string; count: number }> = [];
  let maxCount = 0;

  for (const y of sortedYears) {
    for (const s of severities) {
      const cnt = matrix[y]?.[s] || 0;
      if (cnt > maxCount) maxCount = cnt;
      cells.push({ year: y, severity: s, count: cnt });
    }
  }

  res.json({
    years: sortedYears,
    severities,
    cells,
    maxCount
  });
});

const GEMINI_MODEL = 'gemini-4-hydrogen';

class GeminiUpstreamError extends Error {
  statusCode: number;
  code: string;

  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.statusCode = statusCode;
    this.code = code;
  }
}

function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey) {
    throw new GeminiUpstreamError(
      400,
      'GEMINI_API_KEY_MISSING',
      'Gemini API key is not configured on the server. Please check or select your key in Settings > Secrets.'
    );
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build'
      }
    }
  });
}

function normalizeGeminiError(err: any): GeminiUpstreamError {
  if (err instanceof GeminiUpstreamError) return err;
  const rawMsg = typeof err?.message === 'string' ? err.message : String(err || 'Gemini API error');
  const status = typeof err?.status === 'number' ? err.status : 500;

  if (rawMsg.includes('API_KEY_INVALID') || rawMsg.includes('API key not valid')) {
    return new GeminiUpstreamError(
      400,
      'API_KEY_INVALID',
      'Gemini API key is not valid. Please check or update your API key in Settings > Secrets.'
    );
  }
  if (status === 403 || rawMsg.includes('PERMISSION_DENIED')) {
    return new GeminiUpstreamError(
      403,
      'PERMISSION_DENIED',
      'Gemini API permission denied. Please verify your API key in Settings > Secrets.'
    );
  }
  if (status === 429 || rawMsg.includes('RESOURCE_EXHAUSTED')) {
    return new GeminiUpstreamError(
      429,
      'RESOURCE_EXHAUSTED',
      'Gemini API rate limit or quota exceeded. Please try again shortly or check your API key tier in Settings > Secrets.'
    );
  }
  if (status === 404 || rawMsg.includes('NOT_FOUND')) {
    return new GeminiUpstreamError(
      404,
      'MODEL_NOT_FOUND',
      'The configured Gemini model could not be found.'
    );
  }
  if (status === 503 || rawMsg.includes('UNAVAILABLE')) {
    return new GeminiUpstreamError(
      503,
      'MODEL_UNAVAILABLE',
      'The Gemini service is temporarily experiencing high demand. Please try again shortly.'
    );
  }
  return new GeminiUpstreamError(
    status >= 400 && status < 600 ? status : 500,
    'GEMINI_API_ERROR',
    'Failed to complete Gemini request. Please verify your API key in Settings > Secrets and try again.'
  );
}

async function generateContentWithRetry(
  params: Parameters<GoogleGenAI['models']['generateContent']>[0],
  maxRetries = 2
) {
  const ai = getGeminiClient();
  let lastError: any;

  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    try {
      return await ai.models.generateContent(params);
    } catch (err: any) {
      lastError = err;
      const status = typeof err?.status === 'number' ? err.status : 0;
      const msg = typeof err?.message === 'string' ? err.message : '';
      const isTransient =
        status === 429 ||
        status === 500 ||
        status === 502 ||
        status === 503 ||
        status === 504 ||
        msg.includes('UNAVAILABLE');

      if (!isTransient || attempt === maxRetries) {
        throw normalizeGeminiError(err);
      }

      const delayMs = 500 * Math.pow(2, attempt);
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }
  }

  throw normalizeGeminiError(lastError);
}

// 6. Server-Side Gemini AI Advisory Analyzer
app.post('/api/ai/analyze', async (req, res) => {
  const { advisory, userQuery } = req.body;
  if (!advisory) {
    return res.status(400).json({ error: 'Advisory payload is required' });
  }

  try {
    const prompt = `You are a Senior Cyber-Security Officer and Vulnerability Analyst at CVEDB.
Analyze the following security advisory and provide an executive intelligence summary.

Advisory Details:
ID: ${advisory.updateinfo_id}
Title: ${advisory.title}
Severity: ${advisory.severity}
Ecosystem/Distro: ${advisory.os_dist || advisory.ecosystem || 'Linux'}
Category: ${advisory.category || 'System Security'}
Summary: ${advisory.summary}
CVE IDs: ${(advisory.cves || []).join(', ') || 'N/A'}
Affected Packages: ${(advisory.pkglist?.packages || []).map((p: any) => `${p.name} ${p.version}`).join(', ') || 'N/A'}
Description: ${advisory.description}

${userQuery ? `User Specific Question: ${userQuery}` : ''}

Respond in Markdown with clear sections:
1. **Executive Risk Assessment**: High-level impact for cloud & system infrastructure.
2. **Exploitability & Threat Vector**: Potential attack vectors and real-world impact.
3. **Affected Software Subsystems**: What services or applications are impacted.
4. **Remediation & Patching Commands**: Executable shell commands to apply the fix safely.
5. **How to Prevent & Long-term Defense**: Architectural hardening, SELinux policies, CI/CD scanning, and privilege boundaries.
6. **Key References & Advisory Links**: Primary official vendor links, CVE databases, and advisory bulletins.`;

    const response = await generateContentWithRetry({
      model: GEMINI_MODEL,
      contents: prompt
    });

    res.json({
      analysis: response.text || 'No analysis generated.'
    });
  } catch (err: any) {
    const normalized = normalizeGeminiError(err);
    res.status(normalized.statusCode).json({
      error: normalized.message,
      code: normalized.code
    });
  }
});

// 7. AI CVE & Cloud Misconfiguration Threat Lookup
app.post('/api/ai/cve-lookup', async (req, res) => {
  const { cveId } = req.body;
  if (!cveId) {
    return res.status(400).json({ error: 'CVE or Misconfiguration query is required' });
  }

  try {
    const matchingAdvisories = indexedCveMap.get(cveId.toUpperCase()) || [];
    const localInfo = matchingAdvisories.map(a => `${a.updateinfo_id} (${a.severity}): ${a.title}`).join('\n');

    const prompt = `You are a Global Vulnerability Intelligence Expert at CVEDB Security Database.
Provide a detailed technical threat report for Query/CVE: "${cveId}".

${localInfo ? `Local CVEDB Matches:\n${localInfo}` : ''}

Provide structured Markdown:
- **CVSS Vector & Expected Severity**: CVSS v3/v4 score estimate and threat tier.
- **Vulnerability Mechanism**: Technical breakdown of the security flaw or cloud misconfiguration.
- **Known Exploitation Status**: CISA KEV status or active exploitation in the wild.
- **Affected Packages or Cloud Resources**: Impacted OS packages or cloud services (AWS, K8s, Docker, GCP, Azure).
- **Remediation & Quick Fix Commands**: Immediate shell or IaC remediation steps.
- **How to Prevent**: Architectural prevention, zero-trust network policies, and container scanning controls.
- **Security References**: Official NVD, MITRE, CISA, and vendor advisory links.`;

    const response = await generateContentWithRetry({
      model: GEMINI_MODEL,
      contents: prompt
    });

    res.json({
      report: response.text || 'No report generated.',
      localMatchesCount: matchingAdvisories.length,
      matchingAdvisories
    });
  } catch (err: any) {
    const normalized = normalizeGeminiError(err);
    res.status(normalized.statusCode).json({
      error: normalized.message,
      code: normalized.code
    });
  }
});

// 8. Export CycloneDX / SPDX Style Advisory Data
app.get('/api/export/sbom', (req, res) => {
  const sbom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:cvedb-${Date.now()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: [{ vendor: 'CVEDB Security Database', name: 'CVEDB Intelligence Portal', version: '1.0.0' }],
      component: {
        name: 'CVEDB Open Source & Cloud Vulnerabilities Index',
        type: 'operating-system'
      }
    },
    vulnerabilities: indexedAdvisories.slice(0, 100).map(adv => ({
      id: adv.updateinfo_id,
      ratings: [
        {
          severity: adv.severity?.toLowerCase() || 'unknown',
          method: 'CVSSv3'
        }
      ],
      description: adv.summary || adv.title,
      detail: adv.description,
      advisories: adv.references?.map(r => ({ url: r.href })) || [],
      affects: adv.pkglist?.packages?.map(p => ({
        ref: `pkg:rpm/${adv.ecosystem?.toLowerCase() || 'linux'}/${p.name}@${p.version}-${p.release}`
      })) || []
    }))
  };
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Content-Disposition', 'attachment; filename="cvedb-vulnerabilities-sbom.json"');
  res.json(sbom);
});

// 9. Dynamic UI Render Generation Engine
const RENDER_PRESETS = [
  {
    id: 'preset-rce-python',
    title: 'Python 3.12 RCE & Tarfile Bypass Triage',
    category: 'Vulnerability Containment',
    description: 'Generates a triage dashboard with patch scripts and CVE-2025-4435 impact analysis.',
    prompt: 'Generate an executive triage dashboard for Python 3.12 Remote Code Execution and path traversal vulnerabilities with automated DNF patching and verification commands.'
  },
  {
    id: 'preset-k8s-cloud',
    title: 'Kubernetes & AWS Cloud Misconfiguration Audit',
    category: 'Cloud & Infrastructure',
    description: 'Generates an interactive compliance scorecard, pod security checklists, and IaC snippets.',
    prompt: 'Create a cloud infrastructure security dashboard auditing Kubernetes root pod executions and AWS S3 public bucket access with remediation Terraform code.'
  },
  {
    id: 'preset-kernel-glibc',
    title: 'Linux Kernel & Glibc Buffer Overflow Hardening',
    category: 'OS Memory Safety',
    description: 'Generates memory safety risk metrics, systemd sandbox actions, and rollback plan.',
    prompt: 'Build a Linux system security panel for Core Kernel and glibc buffer overflow advisories with SELinux enforcement actions and service sandboxing.'
  },
  {
    id: 'preset-ciso-brief',
    title: 'Executive CISO Zero-Day Threat Briefing',
    category: 'Threat Intelligence',
    description: 'Generates an executive KPI summary with risk scores, timeline heatmap, and SLA countdowns.',
    prompt: 'Generate an executive CISO briefing panel summarizing all Critical and High severity advisories across AlmaLinux and cloud workloads.'
  }
];

app.get('/api/render/presets', (req, res) => {
  res.json(RENDER_PRESETS);
});

async function generateDynamicRenderLayout(promptText: string): Promise<any> {
  const qLower = promptText.toLowerCase();

  // Find relevant advisories from dataset
  let matchedAdvisories = indexedAdvisories.filter(a => {
    const text = `${a.title} ${a.summary} ${a.updateinfo_id} ${(a.cves || []).join(' ')} ${a.category} ${(a.vulnerabilityTags || []).join(' ')}`.toLowerCase();
    const words = qLower.split(/\s+/).filter(w => w.length > 2);
    return words.some(w => text.includes(w));
  });

  if (matchedAdvisories.length === 0) {
    matchedAdvisories = indexedAdvisories.slice(0, 6);
  } else {
    matchedAdvisories = matchedAdvisories.slice(0, 6);
  }

  // Find relevant cloud misconfigurations
  const matchedMisconfigs = CLOUD_MISCONFIG_RULES.filter(m => {
    const text = `${m.title} ${m.description} ${m.provider} ${m.category}`.toLowerCase();
    const words = qLower.split(/\s+/).filter(w => w.length > 2);
    return words.some(w => text.includes(w));
  });

  const topAdvisory = matchedAdvisories[0] || indexedAdvisories[0];
  const severityTag = qLower.includes('critical')
    ? 'Critical'
    : (topAdvisory?.severity as any) || 'Important';

  const collectedCves = Array.from(new Set(matchedAdvisories.flatMap(a => a.cves || []))).slice(0, 5);
  const pkgNames = Array.from(new Set(matchedAdvisories.flatMap(a => (a.pkglist?.packages || []).map(p => p.name)))).slice(0, 4);

  const geminiPrompt = `You are a UI Architecture & Cybersecurity Agent for CVEDB Render.
The user asked: "${promptText}".
Based on this prompt and the following matching security records:
Advisories: ${matchedAdvisories.map(a => `${a.updateinfo_id}: ${a.title}`).join('; ')}
Packages: ${pkgNames.join(', ')}
CVEs: ${collectedCves.join(', ')}

Generate a personalized dynamic UI specification conforming strictly to this JSON format (no markdown backticks):
{
  "id": "render-${Date.now()}",
  "prompt": "${promptText.replace(/"/g, '\\"')}",
  "title": "short executive title for this generated UI",
  "subtitle": "concise context subtitle",
  "tags": ["tag1", "tag2", "tag3"],
  "blocks": [
    {
      "type": "risk_banner",
      "title": "Threat & Impact Warning",
      "severity": "${severityTag}",
      "threatScore": "9.4 / 10.0",
      "summary": "1-2 sentence executive threat summary",
      "impactHighlight": "Specific consequence if unpatched",
      "cves": ${JSON.stringify(collectedCves.length ? collectedCves : ['CVE-2025-4435'])}
    },
    {
      "type": "metric_grid",
      "metrics": [
        { "label": "Affected Packages", "value": "${pkgNames.length || 3}", "subtext": "Active RPMs", "tone": "danger" },
        { "label": "CVSS Peak Score", "value": "9.8", "subtext": "Critical RCE Tier", "tone": "danger" },
        { "label": "SLA Containment Window", "value": "4 Hours", "subtext": "Enterprise Policy", "tone": "warning" },
        { "label": "Patch Availability", "value": "100%", "subtext": "Official Errata Ready", "tone": "success" }
      ]
    },
    {
      "type": "action_runner",
      "title": "Remediation & Patch Execution",
      "description": "Predefined safe administrative commands to resolve vulnerabilities",
      "commands": [
        {
          "id": "cmd-1",
          "label": "Apply Targeted DNF Errata Update",
          "command": "dnf update ${pkgNames.join(' ') || 'python3'} -y",
          "impactExplanation": "Updates package to patched vendor build"
        },
        {
          "id": "cmd-2",
          "label": "Verify Installed Package Release",
          "command": "rpm -q ${pkgNames[0] || 'python3'}",
          "impactExplanation": "Checks that the package version matches the advisory security fix"
        }
      ]
    },
    {
      "type": "checklist",
      "title": "Incident Containment & Hardening Checklist",
      "items": [
        { "id": "chk-1", "text": "Audit vulnerable services across edge nodes", "priority": "Critical" },
        { "id": "chk-2", "text": "Apply package security errata using dnf", "priority": "High" },
        { "id": "chk-3", "text": "Validate SELinux enforcing status with getenforce", "priority": "Medium" },
        { "id": "chk-4", "text": "Trigger container image rescan in CI/CD pipeline", "priority": "High" }
      ]
    },
    {
      "type": "recommendations",
      "title": "Long-Term Architectural Defense Recommendations",
      "bulletPoints": [
        "Enforce zero-trust network ingress policies restricting vulnerable ports",
        "Enable dnf-automatic for unattended security errata updates",
        "Implement non-root user execution in all containerized application pods"
      ]
    }
  ],
  "quickActions": [
    { "id": "act-1", "label": "Filter in Explorer", "type": "filter_explorer", "payload": { "tag": "Remote Code Execution" }, "variant": "primary" },
    { "id": "act-2", "label": "Export SBOM Dataset", "type": "export_sbom", "variant": "secondary" }
  ]
}`;

  const aiResponse = await generateContentWithRetry({
    model: GEMINI_MODEL,
    contents: geminiPrompt,
    config: {
      responseMimeType: 'application/json'
    }
  });

  const rawText = (aiResponse.text || '{}')
    .replace(/^```(?:json)?\s*/i, '')
    .replace(/\s*```$/i, '')
    .trim();

  const parsed = JSON.parse(rawText);
  if (!parsed || !parsed.title || !Array.isArray(parsed.blocks)) {
    throw new GeminiUpstreamError(502, 'INVALID_MODEL_RESPONSE', 'Gemini returned an unexpected layout format. Please retry.');
  }

  // Embed real advisory records into the advisories_list block
  parsed.blocks.splice(2, 0, {
    type: 'advisories_list',
    title: 'Matching CVEDB Security Advisories',
    description: `Directly associated with ${pkgNames.join(', ') || 'target packages'}`,
    advisories: matchedAdvisories
  });

  if (matchedMisconfigs.length > 0) {
    const m = matchedMisconfigs[0];
    parsed.blocks.push({
      type: 'iac_card',
      title: m.title,
      provider: m.provider,
      iacType: 'Terraform / Kubernetes Spec',
      code: m.sampleIaC,
      remediationNote: m.remediation
    });
  }

  parsed.generatedAt = Date.now();
  return parsed;
}

app.post('/api/render/generate', async (req, res) => {
  const { prompt } = req.body;
  if (!prompt || typeof prompt !== 'string') {
    return res.status(400).json({ error: 'Prompt is required' });
  }

  try {
    const layout = await generateDynamicRenderLayout(prompt.trim());
    res.json(layout);
  } catch (err: any) {
    const normalized = normalizeGeminiError(err);
    res.status(normalized.statusCode).json({
      error: normalized.message,
      code: normalized.code
    });
  }
});

const PORT = Number(process.env.PORT) || 3000;

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

async function renderHtmlWithSeo(req: express.Request, res: express.Response, rawTemplate: string, vite?: any) {
  const url = req.originalUrl;
  const cleanPath = (req.originalUrl || req.url || '').split('?')[0];

  // 1. Check for SEO-Friendly /security/* routes
  if (cleanPath.startsWith('/security')) {
    const parsed = SlugEngine.parseRoute(cleanPath);

    // Handle 301 Permanent Redirects for non-canonical slugs or aliases
    if (parsed.shouldRedirect && parsed.canonicalPath) {
      const qs = Object.keys(req.query).length > 0 ? '?' + new URLSearchParams(req.query as any).toString() : '';
      return res.redirect(301, parsed.canonicalPath + qs);
    }

    const vulnDb = VulnerabilityDatabase.getInstance();
    let pageTitle = 'CVEDB Security Database – Open Source Vulnerabilities & Advisories';
    let pageDescription = 'Unified vulnerability intelligence directory with canonical CVE, GHSA, and OSV tracking across Linux distributions and language ecosystems.';
    let canonicalPath = parsed.canonicalPath || cleanPath;
    let jsonLd: object | null = null;
    let statusCode = 200;

    const host = req.get('host') || 'cvedb.org';
    const fullCanonicalUrl = `${req.protocol}://${host}${canonicalPath}`;

    if (parsed.type === 'cve' && parsed.vulnId) {
      const vuln = vulnDb.getVulnerabilityById(parsed.vulnId);
      if (!vuln) {
        statusCode = 404;
        pageTitle = `${parsed.vulnId} - Vulnerability Not Found | CVEDB`;
        pageDescription = `The security vulnerability record ${parsed.vulnId} was not found in the CVEDB database.`;
      } else {
        pageTitle = `${vuln.cveId || vuln.id}: ${vuln.title} – CVEDB Security`;
        pageDescription = vuln.summary || (vuln.description ? vuln.description.slice(0, 150) + '...' : '');
        jsonLd = SlugEngine.generateVulnerabilityJsonLd(vuln, fullCanonicalUrl);
      }
    } else if (parsed.type === 'ghsa' && parsed.vulnId) {
      const vuln = vulnDb.getVulnerabilityById(parsed.vulnId);
      if (!vuln) {
        statusCode = 404;
        pageTitle = `${parsed.vulnId} - Advisory Not Found | CVEDB`;
      } else {
        pageTitle = `${vuln.ghsaId || vuln.id}: ${vuln.title} – CVEDB Security`;
        pageDescription = vuln.summary || (vuln.description ? vuln.description.slice(0, 150) + '...' : '');
        jsonLd = SlugEngine.generateVulnerabilityJsonLd(vuln, fullCanonicalUrl);
      }
    } else if (parsed.type === 'osv' && parsed.vulnId) {
      const vuln = vulnDb.getVulnerabilityById(parsed.vulnId);
      if (!vuln) {
        statusCode = 404;
        pageTitle = `${parsed.vulnId} - OSV Record Not Found | CVEDB`;
      } else {
        pageTitle = `${vuln.osvId || vuln.id}: ${vuln.title} – CVEDB Security`;
        pageDescription = vuln.summary || (vuln.description ? vuln.description.slice(0, 150) + '...' : '');
        jsonLd = SlugEngine.generateVulnerabilityJsonLd(vuln, fullCanonicalUrl);
      }
    } else if (parsed.type === 'ecosystem' && parsed.ecosystem) {
      const eco = getEcosystem(parsed.ecosystem);
      if (!eco) {
        statusCode = 404;
        pageTitle = `Ecosystem ${parsed.ecosystem} Not Found | CVEDB`;
      } else {
        pageTitle = `${eco.name} Security Advisories & Vulnerabilities – CVEDB`;
        pageDescription = `Directory of security advisories, CVE records, and package security profiles for ${eco.name} (${eco.packageManager}).`;
        jsonLd = SlugEngine.generateEcosystemJsonLd(eco.id, fullCanonicalUrl);
      }
    } else if (parsed.type === 'package' && parsed.ecosystem && parsed.package) {
      const profile = vulnDb.getPackageSecurityProfile(parsed.ecosystem, parsed.package);
      if (!profile) {
        statusCode = 404;
        pageTitle = `Package ${parsed.package} (${parsed.ecosystem}) Not Found | CVEDB`;
        pageDescription = `No security advisories registered for package ${parsed.package} under ecosystem ${parsed.ecosystem}.`;
      } else {
        pageTitle = `${profile.name} (${profile.ecosystemName}) Security Vulnerabilities & CVEs – CVEDB`;
        pageDescription = `Security profile for ${profile.name} in ${profile.ecosystemName}: ${profile.totalVulnerabilities} advisories, affected version ranges, and patched releases.`;
        jsonLd = {
          '@context': 'https://schema.org',
          '@type': 'CollectionPage',
          'name': pageTitle,
          'description': pageDescription,
          'url': fullCanonicalUrl,
          'about': {
            '@type': 'SoftwareSourceCode',
            'name': profile.name,
            'programmingLanguage': profile.ecosystemName
          }
        };
      }
    } else if ((parsed.type === 'ecosystem-vuln' || parsed.type === 'ecosystem-pkg-vuln') && parsed.vulnId) {
      const eco = parsed.ecosystem ? getEcosystem(parsed.ecosystem) : undefined;
      const vuln = eco ? vulnDb.getVulnerabilityById(parsed.vulnId) : undefined;
      if (!eco || !vuln) {
        statusCode = 404;
        pageTitle = `${parsed.vulnId} - Vulnerability Not Found | CVEDB`;
      } else {
        pageTitle = `${vuln.id}: ${vuln.title} [${eco.slug}] – CVEDB`;
        pageDescription = vuln.summary || (vuln.description ? vuln.description.slice(0, 150) + '...' : '');
        jsonLd = SlugEngine.generateVulnerabilityJsonLd(vuln, fullCanonicalUrl);
      }
    } else if (parsed.type === 'advisory' && parsed.vulnId) {
      const vuln = vulnDb.getVulnerabilitiesByAdvisory(parsed.vulnId)[0] || vulnDb.getVulnerabilityById(parsed.vulnId);
      if (!vuln) {
        statusCode = 404;
        pageTitle = `Advisory ${parsed.vulnId} Not Found | CVEDB`;
      } else {
        pageTitle = `${vuln.advisoryId || vuln.id}: ${vuln.title} – CVEDB`;
        pageDescription = vuln.summary || (vuln.description ? vuln.description.slice(0, 150) + '...' : '');
        jsonLd = SlugEngine.generateVulnerabilityJsonLd(vuln, fullCanonicalUrl);
      }
    }

    let html = rawTemplate;
    if (vite) {
      html = await vite.transformIndexHtml(url, html);
    }

    html = html.replace(/<title>.*?<\/title>/i, `<title>${escapeHtml(pageTitle)}</title>`);
    html = html.replace(/<meta\s+name=["']description["']\s+content=["'].*?["']\s*\/?>/i, `<meta name="description" content="${escapeHtml(pageDescription)}" />`);
    html = html.replace(/<meta\s+property=["']og:title["']\s+content=["'].*?["']\s*\/?>/i, `<meta property="og:title" content="${escapeHtml(pageTitle)}" />`);
    html = html.replace(/<meta\s+property=["']og:description["']\s+content=["'].*?["']\s*\/?>/i, `<meta property="og:description" content="${escapeHtml(pageDescription)}" />`);

    const seoExtraTags = [
      `<link rel="canonical" href="${fullCanonicalUrl}" />`,
      `<meta property="og:url" content="${fullCanonicalUrl}" />`,
      `<meta name="twitter:card" content="summary_large_image" />`,
      `<meta name="twitter:title" content="${escapeHtml(pageTitle)}" />`,
      `<meta name="twitter:description" content="${escapeHtml(pageDescription)}" />`,
      jsonLd ? `<script type="application/ld+json">\n${JSON.stringify(jsonLd, null, 2)}\n    </script>` : ''
    ].filter(Boolean).join('\n    ');

    html = html.replace('</head>', `    ${seoExtraTags}\n  </head>`);

    return res.status(statusCode).set({ 'Content-Type': 'text/html' }).end(html);
  }

  let html = rawTemplate;
  if (vite) {
    html = await vite.transformIndexHtml(url, html);
  }
  return res.status(200).set({ 'Content-Type': 'text/html' }).end(html);
}


async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true, host: '0.0.0.0', hmr: false },
      appType: 'custom'
    });

    app.use(express.static(path.resolve(__dirname, 'public')));
    app.get('/@vite/client', async (req, res, next) => {
      try {
        const result = await vite.transformRequest('/@vite/client');
        if (result?.code) {
          const safeCode = result.code
            .replace(
              'transport.connect(createHMRHandler(handleMessage));',
              '// HMR WebSocket disabled'
            )
            .replace(
              'throw new Error("send was called before connect");',
              'return;'
            )
            .replace(
              'throw new Error("invoke was called before connect");',
              'return;'
            );
          res.setHeader('Content-Type', 'application/javascript');
          return res.send(safeCode);
        }
      } catch {
        // Fall back to default Vite middleware
      }
      return next();
    });
    app.use(vite.middlewares);

    app.use('*', async (req, res, next) => {
      const url = req.originalUrl;
      if (url.startsWith('/api')) return next();

      try {
        let template = await fs.readFile(path.resolve(__dirname, 'index.html'), 'utf-8');
        await renderHtmlWithSeo(req, res, template, vite);
      } catch (e: any) {
        vite.ssrFixStacktrace(e);
        next(e);
      }
    });
  } else {
    app.use(express.static(path.resolve(__dirname, 'dist')));
    app.get('*', async (req, res, next) => {
      const url = req.originalUrl;
      if (url.startsWith('/api')) return next();

      try {
        let template = await fs.readFile(path.resolve(__dirname, 'dist', 'index.html'), 'utf-8');
        await renderHtmlWithSeo(req, res, template);
      } catch (e) {
        res.sendFile(path.resolve(__dirname, 'dist', 'index.html'));
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`[CVEDB] Server running on http://0.0.0.0:${PORT}`);
  });
}

startServer();

