import React, { useState, useEffect } from 'react';
import { ApiEndpoint, ScopedApiKey, ApiKeyType } from '../types';
import {
  Code,
  Terminal,
  Send,
  Copy,
  Check,
  Download,
  Activity,
  Layers,
  Sparkles,
  ShieldAlert,
  Server,
  Cloud,
  ExternalLink,
  Search,
  Filter,
  CheckCircle2,
  AlertTriangle,
  Play,
  RotateCcw,
  Sliders,
  FileJson,
  Cpu,
  Key,
  Globe,
  Zap,
  Lock,
  Unlock,
  RefreshCw,
  Trash2,
  Plus,
  Eye,
  EyeOff,
  Clock,
  ShieldCheck,
  Info
} from 'lucide-react';

const API_ENDPOINTS: ApiEndpoint[] = [
  // v1 High Performance Scoped Endpoints
  {
    id: 'v1-search',
    path: '/api/v1/search',
    method: 'GET',
    category: 'Vulnerabilities',
    title: 'v1 Search Advisories (Scoped Key)',
    summary: 'Direct HTTP query endpoint for backends and public browser clients.',
    description: 'High-performance advisory search supporting full-text query, smart syntax tokens (#rce, @critical, pkg:kernel, cve:2024), facet filtering, and pagination. Requires search:read scoped key.',
    parameters: [
      { name: 'q', in: 'query', type: 'string', description: 'Search keywords or syntax query (e.g. "kernel", "#rce", "@critical", "pkg:openssl")', default: 'openssl' },
      { name: 'severity', in: 'query', type: 'string', description: 'Filter by severity', options: ['all', 'Critical', 'Important', 'Moderate', 'Low'], default: 'all' },
      { name: 'tag', in: 'query', type: 'string', description: 'Vulnerability tag', options: ['all', 'Remote Code Execution', 'Privilege Escalation', 'Buffer Overflow', 'Denial of Service'], default: 'all' },
      { name: 'sortBy', in: 'query', type: 'string', description: 'Sort order', options: ['date', 'severity', 'title'], default: 'date' },
      { name: 'page', in: 'query', type: 'number', description: 'Page number', default: '1' },
      { name: 'limit', in: 'query', type: 'number', description: 'Results per page (max 100)', default: '10' }
    ]
  },
  {
    id: 'v1-search-instant',
    path: '/api/v1/search/instant',
    method: 'GET',
    category: 'Vulnerabilities',
    title: 'v1 Instant Search-as-you-type (<1ms)',
    summary: 'Sub-millisecond query execution returning highlight snippets, scored matches, and query suggestions.',
    description: 'Designed for search widgets and low-latency environments. Returns scored matches, highlight snippets, and query suggestions in ~1ms directly from in-memory index.',
    parameters: [
      { name: 'q', in: 'query', type: 'string', description: 'Instant query or shortcut (#rce, @critical, pkg:kernel)', default: '#rce' },
      { name: 'limit', in: 'query', type: 'number', description: 'Max suggestions to return (1-25)', default: '8' }
    ]
  },
  {
    id: 'v1-advisories-id',
    path: '/api/v1/advisories/{id}',
    method: 'GET',
    category: 'Vulnerabilities',
    title: 'v1 Get Advisory Details by ID',
    summary: 'Lookup comprehensive advisory record and package patch details.',
    description: 'Returns metadata, CVSS vector string, CVE references, affected package versions, and mitigation guidance with caching headers.',
    parameters: [
      { name: 'id', in: 'path', type: 'string', required: true, description: 'Advisory ID (e.g. ALSA-2021:3061)', default: 'ALSA-2021:3061' }
    ]
  },
  {
    id: 'v1-cve-id',
    path: '/api/v1/cve/{cveId}',
    method: 'GET',
    category: 'Vulnerabilities',
    title: 'v1 Lookup by CVE Identifier',
    summary: 'Find all advisories and packages resolving a specific CVE identifier.',
    description: 'Cross-references the CVE identifier across the database and returns mitigating advisories.',
    parameters: [
      { name: 'cveId', in: 'path', type: 'string', required: true, description: 'CVE identifier (e.g. CVE-2025-11395)', default: 'CVE-2025-11395' }
    ]
  },
  {
    id: 'v1-tags',
    path: '/api/v1/tags',
    method: 'GET',
    category: 'Vulnerabilities',
    title: 'v1 Classification Tags & Counts',
    summary: 'Get all tags (RCE, Privilege Escalation, etc.) and advisory frequencies.',
    description: 'Analyzes all indexed advisories and provides aggregate distribution of vulnerability types.',
    parameters: []
  },
  {
    id: 'v1-stats',
    path: '/api/v1/stats',
    method: 'GET',
    category: 'Metrics & Trends',
    title: 'v1 Security Statistics & Trends',
    summary: 'Aggregate security metrics and historical vulnerability volume.',
    description: 'Returns total advisories, unique CVE count, severity distribution, top packages, and monthly trends.',
    parameters: []
  },
  {
    id: 'v1-keys-verify',
    path: '/api/v1/keys/verify',
    method: 'GET',
    category: 'System',
    title: 'v1 Verify Scoped API Key & Quota',
    summary: 'Self-verify API key permissions, rate limits, and remaining quota.',
    description: 'Clients and backends can ping this endpoint to inspect their granted scopes, remaining quota in the current window, and server status.',
    parameters: []
  },
  {
    id: 'v1-security-ecosystems',
    path: '/api/v1/security/ecosystems',
    method: 'GET',
    category: 'Vulnerabilities',
    title: 'v1 Security Ecosystems Registry',
    summary: 'List all 16 supported OS and package ecosystems with canonical slugs.',
    description: 'Returns Debian, Ubuntu, Alpine, Red Hat, PyPI, npm, Maven, Go, Rust, RubyGems, NuGet, Packagist, Docker, and AlmaLinux metadata.',
    parameters: []
  },
  {
    id: 'v1-security-vulnerabilities',
    path: '/api/v1/security/vulnerabilities',
    method: 'GET',
    category: 'Vulnerabilities',
    title: 'v1 Normalized Vulnerabilities',
    summary: 'Filter normalized multi-ecosystem vulnerability records with sorting & pagination.',
    description: 'Supports filtering by ecosystem slug, severity, package name, keyword query, and sorting.',
    parameters: [
      { name: 'q', in: 'query', type: 'string', description: 'Search query (CVE, CWE, package, title)', default: 'openssl' },
      { name: 'ecosystem', in: 'query', type: 'string', description: 'Ecosystem slug (e.g. debian, pypi, npm, go)', default: 'all' },
      { name: 'severity', in: 'query', type: 'string', description: 'Severity level', options: ['all', 'Critical', 'High', 'Medium', 'Low'], default: 'all' },
      { name: 'sort', in: 'query', type: 'string', description: 'Sort field', options: ['date', 'severity', 'title'], default: 'date' }
    ]
  },
  {
    id: 'v1-security-cve',
    path: '/api/v1/security/vulnerabilities/cve/{cve_id}',
    method: 'GET',
    category: 'Vulnerabilities',
    title: 'v1 Lookup Normalized CVE',
    summary: 'Retrieve normalized CVE details, CVSS scores, CWEs, and canonical slug.',
    description: 'Looks up canonical CVE record and optionally falls back to live official feeds when ?live=true.',
    parameters: [
      { name: 'cve_id', in: 'path', type: 'string', required: true, description: 'CVE ID (e.g. CVE-2023-3817)', default: 'CVE-2023-3817' }
    ]
  },
  {
    id: 'v1-security-package',
    path: '/api/v1/security/packages/{ecosystem}/{package}',
    method: 'GET',
    category: 'Vulnerabilities',
    title: 'v1 Package Security Profile',
    summary: 'Inspect package security profile, vulnerable ranges, and patched versions.',
    description: 'Supports PEP 503 PyPI names, scoped @npm packages, and multi-segment Go modules.',
    parameters: [
      { name: 'ecosystem', in: 'path', type: 'string', required: true, description: 'Ecosystem slug', default: 'pypi' },
      { name: 'package', in: 'path', type: 'string', required: true, description: 'Package name', default: 'requests' }
    ]
  },
  {
    id: 'v1-security-search',
    path: '/api/v1/security/search',
    method: 'GET',
    category: 'Vulnerabilities',
    title: 'v1 Unified Security Search',
    summary: 'Search across CVEs, GHSAs, OSVs, packages, and vendor advisories.',
    description: 'Unified normalized search endpoint backing the SEO vulnerability directory.',
    parameters: [
      { name: 'q', in: 'query', type: 'string', description: 'Query term', default: 'lodash' }
    ]
  },
  // System & Management
  {
    id: 'get-health',
    path: '/api/health',
    method: 'GET',
    category: 'System',
    title: 'Service Health & Diagnostics',
    summary: 'Check operational status, uptime, database index count, and version.',
    description: 'Returns real-time server health, uptime seconds, total indexed CVEs and Linux security advisories.',
    parameters: []
  },
  {
    id: 'get-misconfigurations',
    path: '/api/misconfigurations',
    method: 'GET',
    category: 'Cloud & SBOM',
    title: 'Cloud Misconfiguration Security Rules',
    summary: 'Audit cloud infrastructure against known misconfiguration benchmarks.',
    description: 'Retrieves security audit rules with descriptions, severity ratings, and Terraform / K8s IaC remediations.',
    parameters: [
      { name: 'provider', in: 'query', type: 'string', description: 'Cloud provider filter', options: ['all', 'AWS', 'Kubernetes', 'Docker', 'GCP'], default: 'all' }
    ]
  },
  {
    id: 'get-export-sbom',
    path: '/api/export/sbom',
    method: 'GET',
    category: 'Cloud & SBOM',
    title: 'Export CycloneDX 1.5 SBOM',
    summary: 'Generate standardized JSON Software Bill of Materials.',
    description: 'Produces a CycloneDX 1.5 JSON SBOM containing component references and CVSS ratings.',
    parameters: []
  },
  {
    id: 'get-openapi',
    path: '/api/openapi.json',
    method: 'GET',
    category: 'System',
    title: 'OpenAPI 3.1 Specification JSON',
    summary: 'Machine-readable OpenAPI definition for Postman, Insomnia, or CI/CD.',
    description: 'Export complete OpenAPI 3.1.0 schema with parameters, paths, and response models.',
    parameters: []
  }
];

export const ApiExplorer: React.FC = () => {
  // Top Navigation Tab within API Portal
  const [activePortalTab, setActivePortalTab] = useState<'keys' | 'sandbox' | 'integration' | 'reference'>('keys');

  // Keys Management State
  const [apiKeys, setApiKeys] = useState<ScopedApiKey[]>([]);
  const [keysLoading, setKeysLoading] = useState<boolean>(true);
  const [selectedKeyId, setSelectedKeyId] = useState<string>('key_pub_demo_997');
  const [revealedKeys, setRevealedKeys] = useState<Record<string, boolean>>({});

  // Key Creation Modal
  const [showCreateModal, setShowCreateModal] = useState<boolean>(false);
  const [newKeyName, setNewKeyName] = useState<string>('');
  const [newKeyType, setNewKeyType] = useState<ApiKeyType>('public');
  const [newKeyRateLimit, setNewKeyRateLimit] = useState<number>(300);
  const [newKeyOrigins, setNewKeyOrigins] = useState<string>('*');
  const [newKeyExpiresIn, setNewKeyExpiresIn] = useState<number>(0);
  const [newKeyDesc, setNewKeyDesc] = useState<string>('');
  const [isSubmittingKey, setIsSubmittingKey] = useState<boolean>(false);
  const [createdKeyInfo, setCreatedKeyInfo] = useState<ScopedApiKey | null>(null);

  // Sandbox State
  const [selectedEndpoint, setSelectedEndpoint] = useState<ApiEndpoint>(API_ENDPOINTS[0]); // Default to /api/v1/search
  const [authTransport, setAuthTransport] = useState<'bearer' | 'x-api-key' | 'query' | 'none'>('bearer');
  const [paramValues, setParamValues] = useState<Record<string, string>>({});
  const [activeSnippetLang, setActiveSnippetLang] = useState<'curl' | 'javascript' | 'python' | 'go' | 'rust'>('curl');

  // Response State
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [responseStatus, setResponseStatus] = useState<number | null>(null);
  const [responseTime, setResponseTime] = useState<number | null>(null);
  const [responseSize, setResponseSize] = useState<string | null>(null);
  const [responseData, setResponseData] = useState<any>(null);
  const [responseHeaders, setResponseHeaders] = useState<Record<string, string>>({});
  const [responseViewMode, setResponseViewMode] = useState<'json' | 'headers'>('json');
  const [copyFeedback, setCopyFeedback] = useState<string | null>(null);

  // Health Status
  const [healthStatus, setHealthStatus] = useState<{ status: string; uptime: number; total: number } | null>(null);

  const baseUrl = typeof window !== 'undefined' ? window.location.origin : '';

  // Fetch API Keys
  const fetchKeys = async () => {
    try {
      setKeysLoading(true);
      const res = await fetch('/api/keys');
      if (res.ok) {
        const data = await res.json();
        setApiKeys(data.keys || []);
        if (data.keys?.length > 0 && !selectedKeyId) {
          setSelectedKeyId(data.keys[0].id);
        }
      }
    } catch (e) {
      console.error('Failed to load API keys', e);
    } finally {
      setKeysLoading(false);
    }
  };

  useEffect(() => {
    fetchKeys();
  }, []);

  // Health ping
  useEffect(() => {
    fetch('/api/health')
      .then(res => res.json())
      .then(data => {
        setHealthStatus({
          status: data.status || 'ok',
          uptime: data.uptimeSeconds || 0,
          total: data.totalAdvisories || 0
        });
      })
      .catch(() => setHealthStatus(null));
  }, []);

  // Initialize parameters when endpoint changes
  useEffect(() => {
    const initialParams: Record<string, string> = {};
    selectedEndpoint.parameters.forEach(p => {
      initialParams[p.name] = p.default || '';
    });
    setParamValues(initialParams);
  }, [selectedEndpoint.id]);

  const showCopyToast = (label: string) => {
    setCopyFeedback(label);
    setTimeout(() => setCopyFeedback(null), 2500);
  };

  const copyToClipboard = (text: string, label: string) => {
    navigator.clipboard.writeText(text);
    showCopyToast(label);
  };

  const toggleRevealKey = (id: string) => {
    setRevealedKeys(prev => ({ ...prev, [id]: !prev[id] }));
  };

  // Get active key token
  const getActiveKeyToken = (): string => {
    const found = apiKeys.find(k => k.id === selectedKeyId);
    return found ? found.key : (apiKeys[0]?.key || 'cvedb_pub_demo_search_key_997');
  };

  const activeKeyObject = apiKeys.find(k => k.id === selectedKeyId) || apiKeys[0];

  // Key Actions
  const handleCreateKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newKeyName.trim()) return;

    setIsSubmittingKey(true);
    try {
      const allowedOriginsArray = newKeyOrigins.trim() === '*'
        ? ['*']
        : newKeyOrigins.split(',').map(s => s.trim()).filter(Boolean);

      const res = await fetch('/api/keys', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: newKeyName.trim(),
          type: newKeyType,
          rateLimitPerMin: newKeyRateLimit,
          allowedOrigins: allowedOriginsArray.length > 0 ? allowedOriginsArray : ['*'],
          expiresInDays: newKeyExpiresIn > 0 ? newKeyExpiresIn : undefined,
          description: newKeyDesc.trim() || undefined
        })
      });

      if (res.ok) {
        const data = await res.json();
        setCreatedKeyInfo(data.key);
        await fetchKeys();
        setSelectedKeyId(data.key.id);
        setNewKeyName('');
        setNewKeyDesc('');
        setShowCreateModal(false);
      }
    } catch (err) {
      console.error('Failed to create key', err);
    } finally {
      setIsSubmittingKey(false);
    }
  };

  const handleRevokeKey = async (id: string) => {
    try {
      const res = await fetch(`/api/keys/${id}/revoke`, { method: 'POST' });
      if (res.ok) {
        await fetchKeys();
        showCopyToast('API key revoked');
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleActivateKey = async (id: string) => {
    try {
      const res = await fetch(`/api/keys/${id}/activate`, { method: 'POST' });
      if (res.ok) {
        await fetchKeys();
        showCopyToast('API key reactivated');
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleRotateKey = async (id: string) => {
    if (!window.confirm('Are you sure you want to rotate this key? The previous token will immediately stop working.')) return;
    try {
      const res = await fetch(`/api/keys/${id}/rotate`, { method: 'POST' });
      if (res.ok) {
        const data = await res.json();
        setCreatedKeyInfo(data.key);
        await fetchKeys();
        showCopyToast('API key rotated with new token');
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleDeleteKey = async (id: string) => {
    if (!window.confirm('Are you sure you want to delete this API key permanently?')) return;
    try {
      const res = await fetch(`/api/keys/${id}`, { method: 'DELETE' });
      if (res.ok) {
        await fetchKeys();
        showCopyToast('API key deleted');
      }
    } catch (e) {
      console.error(e);
    }
  };

  // Build Resolved URL for Sandbox
  const buildResolvedUrl = (endpoint: ApiEndpoint, params: Record<string, string>, currentAuth: 'bearer' | 'x-api-key' | 'query' | 'none') => {
    let url = endpoint.path;

    // Path parameters
    endpoint.parameters
      .filter(p => p.in === 'path')
      .forEach(p => {
        const val = encodeURIComponent(params[p.name] || p.default || '');
        url = url.replace(`{${p.name}}`, val);
      });

    // Query parameters
    const qParts: string[] = [];
    endpoint.parameters
      .filter(p => p.in === 'query')
      .forEach(p => {
        const val = params[p.name];
        if (val !== undefined && val !== '' && val !== 'all') {
          qParts.push(`${encodeURIComponent(p.name)}=${encodeURIComponent(val)}`);
        }
      });

    // If authMethod is 'query', inject apiKey parameter
    if (currentAuth === 'query' && endpoint.path.startsWith('/api/v1')) {
      qParts.push(`apiKey=${encodeURIComponent(getActiveKeyToken())}`);
    }

    if (qParts.length > 0) {
      url += '?' + qParts.join('&');
    }

    return url;
  };

  // Execute Sandbox Request
  const executeSandboxRequest = async (endpoint: ApiEndpoint, params: Record<string, string>) => {
    setIsLoading(true);
    setResponseStatus(null);
    setResponseData(null);
    setResponseHeaders({});
    const startTime = performance.now();

    try {
      const targetUrl = buildResolvedUrl(endpoint, params, authTransport);
      const headers: Record<string, string> = {
        'Accept': 'application/json'
      };

      // Add Auth headers if needed
      const token = getActiveKeyToken();
      if (authTransport === 'bearer' && endpoint.path.startsWith('/api/v1')) {
        headers['Authorization'] = `Bearer ${token}`;
      } else if (authTransport === 'x-api-key' && endpoint.path.startsWith('/api/v1')) {
        headers['X-API-Key'] = token;
      }

      const res = await fetch(targetUrl, {
        method: endpoint.method,
        headers
      });

      const endTime = performance.now();
      const elapsed = Number((endTime - startTime).toFixed(2));
      setResponseTime(elapsed);
      setResponseStatus(res.status);

      // Extract response headers
      const hdrs: Record<string, string> = {};
      res.headers.forEach((value, key) => {
        hdrs[key] = value;
      });
      setResponseHeaders(hdrs);

      const text = await res.text();
      setResponseSize(`${(new Blob([text]).size / 1024).toFixed(1)} KB`);

      try {
        const parsed = JSON.parse(text);
        setResponseData(parsed);
      } catch (e) {
        setResponseData(text);
      }
    } catch (err: any) {
      const endTime = performance.now();
      setResponseTime(Number((endTime - startTime).toFixed(2)));
      setResponseStatus(500);
      setResponseData({ error: 'Network Error', message: err.message || 'Failed to fetch' });
    } finally {
      setIsLoading(false);
      // Refresh keys after calling to update counts
      fetchKeys();
    }
  };

  // Generate code snippet with active key
  const generateSnippet = (lang: 'curl' | 'javascript' | 'python' | 'go' | 'rust'): string => {
    const token = getActiveKeyToken();
    const endpointPath = selectedEndpoint.path.startsWith('/api/v1') ? selectedEndpoint.path : '/api/v1/search';
    const sampleUrl = `${baseUrl}${endpointPath}?q=kernel`;

    switch (lang) {
      case 'curl':
        return `# 1. Recommended: Bearer Authorization Header
curl -X GET "${sampleUrl}" \\
  -H "Authorization: Bearer ${token}" \\
  -H "Accept: application/json"

# 2. Alternative: X-API-Key Header
curl -X GET "${sampleUrl}" \\
  -H "X-API-Key: ${token}"

# 3. Public Web Client: Query Parameter
curl -X GET "${baseUrl}${endpointPath}?q=kernel&apiKey=${token}"`;

      case 'javascript':
        return `// Direct HTTP Client (Works directly in Browser SPA or Node.js)
const API_URL = '${baseUrl}${endpointPath}';
const SEARCH_API_KEY = '${token}';

async function searchVulnerabilities(query) {
  // Safe for client bundles: Scoped strictly to 'search:read'
  const response = await fetch(\`\${API_URL}?q=\${encodeURIComponent(query)}\`, {
    headers: {
      'Authorization': \`Bearer \${SEARCH_API_KEY}\`,
      'Accept': 'application/json'
    }
  });

  if (!response.ok) {
    if (response.status === 429) {
      console.warn('Rate limit exceeded. Check X-RateLimit-Reset header.');
    }
    throw new Error(\`Search failed with status \${response.status}\`);
  }

  const result = await response.json();
  console.log(\`Found \${result.meta.total} advisories in \${result.meta.executionTimeMs}ms\`);
  return result.data;
}

// Example usage:
searchVulnerabilities('openssl').then(data => console.log(data));`;

      case 'python':
        return `import requests

API_URL = "${baseUrl}${endpointPath}"
API_KEY = "${token}"

headers = {
    "Authorization": f"Bearer {API_KEY}",
    "Accept": "application/json"
}

params = {
    "q": "kernel",
    "severity": "Critical",
    "limit": 20
}

try:
    response = requests.get(API_URL, headers=headers, params=params, timeout=5)
    response.raise_for_status()

    # Rate limit headers inspection
    remaining = response.headers.get("X-RateLimit-Remaining")
    latency = response.headers.get("X-Response-Time")
    print(f"Latency: {latency} | Quota Remaining: {remaining}")

    data = response.json()
    print(f"Matched {data['meta']['total']} advisories.")
    for adv in data['data']:
        print(f"[{adv['severity']}] {adv['updateinfo_id']}: {adv['title']}")

except requests.exceptions.HTTPError as err:
    print(f"API Error: {err.response.status_code} - {err.response.text}")`;

      case 'go':
        return `package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

func main() {
	client := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequest("GET", "${baseUrl}${endpointPath}?q=kernel&limit=10", nil)
	if err != nil {
		panic(err)
	}

	// Attach Search-only Scoped Key
	req.Header.Set("Authorization", "Bearer ${token}")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	fmt.Printf("HTTP %d (Latency: %s)\\n", resp.StatusCode, resp.Header.Get("X-Response-Time"))
	fmt.Println(string(body))
}`;

      case 'rust':
        return `use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, ACCEPT};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = reqwest::Client::new();
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer ${token}"));
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));

    let res = client
        .get("${baseUrl}${endpointPath}?q=kernel&limit=10")
        .headers(headers)
        .send()
        .await?;

    println!("Status: {}", res.status());
    let body = res.text().await?;
    println!("Response: {}", body);
    Ok(())
}`;
    }
  };

  // Total queries across all keys
  const totalQueriesProcessed = apiKeys.reduce((acc, k) => acc + (k.totalRequests || 0), 0);
  const activeKeysCount = apiKeys.filter(k => k.status === 'active').length;
  const publicKeysCount = apiKeys.filter(k => k.type === 'public' && k.status === 'active').length;
  const backendKeysCount = apiKeys.filter(k => k.type === 'backend' && k.status === 'active').length;

  return (
    <div className="space-y-6">

      {/* Gateway Hero Header */}
      <div className="bg-gradient-to-r from-slate-900 via-indigo-950/60 to-slate-900 border border-slate-800 rounded-2xl p-6 sm:p-8 shadow-2xl relative overflow-hidden">
        <div className="absolute top-0 right-0 w-96 h-96 bg-cyan-500/10 rounded-full blur-3xl pointer-events-none" />
        <div className="absolute bottom-0 left-1/3 w-80 h-80 bg-blue-600/10 rounded-full blur-3xl pointer-events-none" />

        <div className="relative z-10 flex flex-col lg:flex-row lg:items-center justify-between gap-6">
          <div className="space-y-3 max-w-3xl">
            <div className="flex flex-wrap items-center gap-2">
              <span className="px-3 py-1 rounded-full text-xs font-bold bg-cyan-950 text-cyan-300 border border-cyan-800/60 flex items-center space-x-1.5 shadow-sm">
                <Zap className="w-3.5 h-3.5 text-cyan-400" />
                <span>High Performance HTTP Server</span>
              </span>
              <span className="px-3 py-1 rounded-full text-xs font-bold bg-emerald-950 text-emerald-300 border border-emerald-800/60 flex items-center space-x-1.5">
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                <span>Search-Only Scoped Keys (`search:read`)</span>
              </span>
              <span className="px-3 py-1 rounded-full text-xs font-bold bg-blue-950 text-blue-300 border border-blue-800/60">
                Direct Client & Backend Access
              </span>
            </div>

            <h1 className="text-2xl sm:text-3xl font-black text-white tracking-tight">
              CVEDB <span className="bg-gradient-to-r from-cyan-400 via-blue-400 to-indigo-300 bg-clip-text text-transparent">Developer API Gateway</span>
            </h1>

            <p className="text-slate-300 text-sm leading-relaxed">
              Connect external backends (Node, Python, Go, Rust) and public clients (single-page apps, search widgets) directly to the in-memory vulnerability engine using scoped API keys. Hardened with sliding-window rate limiters, CORS controls, and sub-millisecond instant search.
            </p>

            <div className="flex flex-wrap items-center gap-4 text-xs text-slate-400 pt-1">
              <div className="flex items-center space-x-1.5">
                <span className="w-2 h-2 rounded-full bg-emerald-400 animate-ping" />
                <span className="w-2 h-2 rounded-full bg-emerald-400 -ml-3.5" />
                <span className="text-slate-300 font-medium">Gateway Active: Port 3000</span>
              </div>
              <span>•</span>
              <div>Uptime: <span className="text-slate-200 font-mono font-bold">{healthStatus ? `${healthStatus.uptime}s` : 'Active'}</span></div>
              <span>•</span>
              <div>Indexed Records: <span className="text-cyan-400 font-bold">{healthStatus ? healthStatus.total.toLocaleString() : '997'}</span></div>
              <span>•</span>
              <div>Rate Limiting: <span className="text-slate-200 font-medium">Sliding 60s Bucket</span></div>
            </div>
          </div>

          <div className="flex flex-col sm:flex-row lg:flex-col gap-3 min-w-[220px]">
            <button
              onClick={() => {
                setShowCreateModal(true);
                setNewKeyName('');
              }}
              className="px-4 py-3 bg-gradient-to-r from-blue-600 via-indigo-600 to-cyan-500 hover:from-blue-500 hover:to-cyan-400 text-white rounded-xl text-xs font-bold transition-all shadow-lg shadow-blue-500/25 flex items-center justify-center space-x-2"
            >
              <Plus className="w-4 h-4" />
              <span>Create Scoped API Key</span>
            </button>

            <div className="flex gap-2">
              <a
                href="/api/openapi.json"
                target="_blank"
                rel="noopener noreferrer"
                className="flex-1 inline-flex items-center justify-center space-x-1.5 px-3 py-2 bg-slate-800/90 hover:bg-slate-700 text-slate-200 rounded-xl text-xs font-semibold border border-slate-700 transition-colors"
              >
                <FileJson className="w-3.5 h-3.5 text-cyan-400" />
                <span>OpenAPI 3.1</span>
              </a>

              <a
                href="/api/export/sbom"
                download="cvedb-vulnerabilities-sbom.json"
                className="flex-1 inline-flex items-center justify-center space-x-1.5 px-3 py-2 bg-slate-800/90 hover:bg-slate-700 text-slate-200 rounded-xl text-xs font-semibold border border-slate-700 transition-colors"
              >
                <Download className="w-3.5 h-3.5 text-emerald-400" />
                <span>SBOM JSON</span>
              </a>
            </div>
          </div>
        </div>

        {/* Gateway Sub-tabs */}
        <div className="flex space-x-2 border-t border-slate-800/80 mt-6 pt-4 overflow-x-auto scrollbar-none">
          <button
            onClick={() => setActivePortalTab('keys')}
            className={`flex items-center space-x-2 px-4 py-2 rounded-xl text-xs font-bold transition-all whitespace-nowrap ${
              activePortalTab === 'keys'
                ? 'bg-blue-600 text-white shadow-md shadow-blue-600/30'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
            }`}
          >
            <Key className="w-4 h-4 text-cyan-300" />
            <span>Scoped API Keys ({apiKeys.length})</span>
          </button>

          <button
            onClick={() => setActivePortalTab('sandbox')}
            className={`flex items-center space-x-2 px-4 py-2 rounded-xl text-xs font-bold transition-all whitespace-nowrap ${
              activePortalTab === 'sandbox'
                ? 'bg-blue-600 text-white shadow-md shadow-blue-600/30'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
            }`}
          >
            <Play className="w-4 h-4 text-emerald-300" />
            <span>Interactive API Sandbox</span>
          </button>

          <button
            onClick={() => setActivePortalTab('integration')}
            className={`flex items-center space-x-2 px-4 py-2 rounded-xl text-xs font-bold transition-all whitespace-nowrap ${
              activePortalTab === 'integration'
                ? 'bg-blue-600 text-white shadow-md shadow-blue-600/30'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
            }`}
          >
            <Code className="w-4 h-4 text-amber-300" />
            <span>Direct Client & SDK Guides</span>
          </button>

          <button
            onClick={() => setActivePortalTab('reference')}
            className={`flex items-center space-x-2 px-4 py-2 rounded-xl text-xs font-bold transition-all whitespace-nowrap ${
              activePortalTab === 'reference'
                ? 'bg-blue-600 text-white shadow-md shadow-blue-600/30'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
            }`}
          >
            <Terminal className="w-4 h-4 text-purple-300" />
            <span>Endpoints Reference ({API_ENDPOINTS.length})</span>
          </button>
        </div>
      </div>

      {/* Copy Toast */}
      {copyFeedback && (
        <div className="fixed bottom-6 right-6 z-50 bg-slate-900 border border-cyan-500 text-cyan-300 text-xs px-4 py-2.5 rounded-xl shadow-2xl flex items-center space-x-2 animate-in fade-in">
          <Check className="w-4 h-4 text-cyan-400" />
          <span>{copyFeedback}</span>
        </div>
      )}

      {/* TAB 1: API KEYS & CREDENTIALS MANAGER */}
      {activePortalTab === 'keys' && (
        <div className="space-y-6">

          {/* Metrics Overview Cards */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="bg-slate-900/80 border border-slate-800/80 p-4 rounded-xl">
              <div className="text-xs text-slate-400 font-medium">Total Registered Keys</div>
              <div className="text-2xl font-black text-white mt-1">{apiKeys.length}</div>
              <div className="text-[11px] text-cyan-400 mt-1 font-mono">{activeKeysCount} active in gateway</div>
            </div>

            <div className="bg-slate-900/80 border border-slate-800/80 p-4 rounded-xl">
              <div className="text-xs text-slate-400 font-medium">Public Client Keys (SPAs)</div>
              <div className="text-2xl font-black text-emerald-400 mt-1">{publicKeysCount}</div>
              <div className="text-[11px] text-slate-400 mt-1">CORS & search-only secured</div>
            </div>

            <div className="bg-slate-900/80 border border-slate-800/80 p-4 rounded-xl">
              <div className="text-xs text-slate-400 font-medium">Backend Microservice Keys</div>
              <div className="text-2xl font-black text-indigo-400 mt-1">{backendKeysCount}</div>
              <div className="text-[11px] text-slate-400 mt-1">Up to 1,200 req/min limit</div>
            </div>

            <div className="bg-slate-900/80 border border-slate-800/80 p-4 rounded-xl">
              <div className="text-xs text-slate-400 font-medium">Direct Queries Processed</div>
              <div className="text-2xl font-black text-cyan-300 mt-1">{totalQueriesProcessed.toLocaleString()}</div>
              <div className="text-[11px] text-slate-400 mt-1">Zero mutations allowed</div>
            </div>
          </div>

          {/* Security Architecture Callout */}
          <div className="bg-cyan-950/20 border border-cyan-800/40 rounded-xl p-4 flex items-start space-x-3.5 text-xs text-cyan-200">
            <ShieldAlert className="w-5 h-5 text-cyan-400 shrink-0 mt-0.5" />
            <div className="space-y-1">
              <span className="font-bold text-white text-sm">Strict Search-Only Scope Enforcement (`search:read`)</span>
              <p className="text-slate-300 leading-relaxed">
                These keys allow external single-page browser clients, command line tools, and backend pipelines to connect directly to the vulnerability engine without an intermediate proxy server. Because keys are strictly constrained to <code className="bg-cyan-950 text-cyan-300 px-1 py-0.5 rounded font-mono">search:read</code>, write operations, database administration, and destructive mutations are permanently blocked with HTTP 403 Forbidden.
              </p>
            </div>
          </div>

          {/* Keys Table Card */}
          <div className="bg-slate-900/80 border border-slate-800/80 rounded-2xl overflow-hidden shadow-xl">
            <div className="p-5 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-bold text-white flex items-center space-x-2">
                  <Key className="w-4 h-4 text-cyan-400" />
                  <span>Configured Search-Only API Keys</span>
                </h2>
                <p className="text-xs text-slate-400">All keys are actively tracked with individual sliding 60-second rate-limiting buckets.</p>
              </div>

              <button
                onClick={() => setShowCreateModal(true)}
                className="px-3.5 py-1.5 bg-blue-600 hover:bg-blue-500 text-white rounded-lg text-xs font-semibold flex items-center space-x-1.5 transition-colors self-start sm:self-auto"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Generate Key</span>
              </button>
            </div>

            {keysLoading ? (
              <div className="p-12 text-center text-slate-400 text-sm flex items-center justify-center space-x-2">
                <RefreshCw className="w-4 h-4 animate-spin text-cyan-400" />
                <span>Loading active API keys...</span>
              </div>
            ) : apiKeys.length === 0 ? (
              <div className="p-12 text-center text-slate-400 text-sm">
                No API keys found. Generate a key above to start querying the HTTP server directly.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs border-collapse">
                  <thead>
                    <tr className="bg-slate-950/60 border-b border-slate-800 text-slate-400 uppercase tracking-wider text-[10px]">
                      <th className="py-3 px-4 font-semibold">Key Name & Target</th>
                      <th className="py-3 px-4 font-semibold">Token / Credential</th>
                      <th className="py-3 px-4 font-semibold">Scope</th>
                      <th className="py-3 px-4 font-semibold">Rate Limit</th>
                      <th className="py-3 px-4 font-semibold">Total Requests</th>
                      <th className="py-3 px-4 font-semibold">Status</th>
                      <th className="py-3 px-4 font-semibold text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {apiKeys.map(k => {
                      const isRevealed = revealedKeys[k.id];
                      const masked = k.key.substring(0, 10) + '••••••••••••••••' + k.key.substring(k.key.length - 4);
                      const isSelected = selectedKeyId === k.id;

                      return (
                        <tr
                          key={k.id}
                          className={`hover:bg-slate-800/40 transition-colors ${
                            isSelected ? 'bg-blue-950/20' : ''
                          }`}
                        >
                          {/* Name & Type */}
                          <td className="py-3.5 px-4">
                            <div className="font-semibold text-white flex items-center space-x-2">
                              <span>{k.name}</span>
                              {isSelected && (
                                <span className="px-1.5 py-0.2 bg-blue-500/20 text-cyan-300 border border-blue-500/40 text-[9px] rounded font-mono">
                                  selected
                                </span>
                              )}
                            </div>
                            <div className="flex items-center space-x-2 mt-1">
                              {k.type === 'public' ? (
                                <span className="inline-flex items-center space-x-1 text-[10px] text-emerald-400 font-medium">
                                  <Globe className="w-3 h-3" />
                                  <span>Public Client (SPA/Browser)</span>
                                </span>
                              ) : (
                                <span className="inline-flex items-center space-x-1 text-[10px] text-indigo-400 font-medium">
                                  <Server className="w-3 h-3" />
                                  <span>Backend Microservice</span>
                                </span>
                              )}
                              <span className="text-slate-600">•</span>
                              <span className="text-[10px] text-slate-400">Origins: {k.allowedOrigins.join(', ')}</span>
                            </div>
                            {k.description && (
                              <p className="text-[11px] text-slate-400 mt-1 line-clamp-1">{k.description}</p>
                            )}
                          </td>

                          {/* Key Token */}
                          <td className="py-3.5 px-4">
                            <div className="flex items-center space-x-2">
                              <span className="font-mono text-xs bg-slate-950 px-2 py-1 rounded border border-slate-800 text-slate-300">
                                {isRevealed ? k.key : masked}
                              </span>
                              <button
                                onClick={() => toggleRevealKey(k.id)}
                                className="p-1 hover:bg-slate-800 rounded text-slate-400 hover:text-slate-200 transition-colors"
                                title={isRevealed ? 'Mask key' : 'Reveal key'}
                              >
                                {isRevealed ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                              </button>
                              <button
                                onClick={() => copyToClipboard(k.key, `Copied ${k.name} key`)}
                                className="p-1 hover:bg-slate-800 rounded text-slate-400 hover:text-cyan-400 transition-colors"
                                title="Copy API key token"
                              >
                                <Copy className="w-3.5 h-3.5" />
                              </button>
                            </div>
                          </td>

                          {/* Scope */}
                          <td className="py-3.5 px-4">
                            <span className="inline-flex items-center space-x-1 px-2 py-0.5 rounded-full bg-cyan-950 text-cyan-300 border border-cyan-800 text-[10px] font-mono font-bold">
                              <ShieldCheck className="w-3 h-3 text-cyan-400" />
                              <span>search:read</span>
                            </span>
                          </td>

                          {/* Rate Limit */}
                          <td className="py-3.5 px-4">
                            <div className="font-mono text-slate-200 font-bold">{k.rateLimitPerMin} / min</div>
                            <div className="text-[10px] text-slate-400 mt-0.5">
                              Remaining: <span className="text-cyan-400 font-mono">{k.remainingInWindow ?? k.rateLimitPerMin}</span>
                            </div>
                          </td>

                          {/* Total Requests */}
                          <td className="py-3.5 px-4">
                            <div className="font-mono font-bold text-white">{k.totalRequests.toLocaleString()}</div>
                            <div className="text-[10px] text-slate-500 mt-0.5">
                              {k.lastUsedAt ? `Used ${new Date(k.lastUsedAt).toLocaleTimeString()}` : 'Never used'}
                            </div>
                          </td>

                          {/* Status */}
                          <td className="py-3.5 px-4">
                            {k.status === 'active' ? (
                              <span className="inline-flex items-center space-x-1 px-2 py-0.5 rounded-full bg-emerald-950 text-emerald-400 border border-emerald-800 text-[10px] font-bold">
                                <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                                <span>Active</span>
                              </span>
                            ) : (
                              <span className="inline-flex items-center space-x-1 px-2 py-0.5 rounded-full bg-rose-950 text-rose-400 border border-rose-800 text-[10px] font-bold">
                                <span className="w-1.5 h-1.5 rounded-full bg-rose-400" />
                                <span>Revoked</span>
                              </span>
                            )}
                          </td>

                          {/* Actions */}
                          <td className="py-3.5 px-4 text-right">
                            <div className="flex items-center justify-end space-x-1">
                              <button
                                onClick={() => {
                                  setSelectedKeyId(k.id);
                                  setActivePortalTab('sandbox');
                                }}
                                className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-cyan-300 rounded text-xs font-semibold transition-colors flex items-center space-x-1"
                                title="Open in Interactive Sandbox"
                              >
                                <Play className="w-3 h-3" />
                                <span>Test</span>
                              </button>

                              <button
                                onClick={() => handleRotateKey(k.id)}
                                className="p-1.5 hover:bg-slate-800 text-slate-400 hover:text-amber-400 rounded transition-colors"
                                title="Rotate Key Token"
                              >
                                <RefreshCw className="w-3.5 h-3.5" />
                              </button>

                              {k.status === 'active' ? (
                                <button
                                  onClick={() => handleRevokeKey(k.id)}
                                  className="p-1.5 hover:bg-slate-800 text-slate-400 hover:text-rose-400 rounded transition-colors"
                                  title="Revoke Key"
                                >
                                  <Lock className="w-3.5 h-3.5" />
                                </button>
                              ) : (
                                <button
                                  onClick={() => handleActivateKey(k.id)}
                                  className="p-1.5 hover:bg-slate-800 text-slate-400 hover:text-emerald-400 rounded transition-colors"
                                  title="Reactivate Key"
                                >
                                  <Unlock className="w-3.5 h-3.5" />
                                </button>
                              )}

                              <button
                                onClick={() => handleDeleteKey(k.id)}
                                className="p-1.5 hover:bg-slate-800 text-slate-400 hover:text-rose-400 rounded transition-colors"
                                title="Delete Key"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Quickstart Integrator Card */}
          <div className="bg-slate-900/60 border border-slate-800 rounded-2xl p-6 flex flex-col md:flex-row items-center justify-between gap-4">
            <div className="space-y-1">
              <h3 className="font-bold text-white text-sm flex items-center space-x-2">
                <Code className="w-4 h-4 text-cyan-400" />
                <span>Ready to connect your client or backend?</span>
              </h3>
              <p className="text-xs text-slate-400">
                Generate production-ready cURL, Node.js, Python, Go, and Rust snippets with your active key pre-filled.
              </p>
            </div>

            <div className="flex items-center space-x-3 shrink-0">
              <button
                onClick={() => setActivePortalTab('integration')}
                className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-cyan-300 font-semibold text-xs rounded-xl border border-slate-700 transition-colors flex items-center space-x-1.5"
              >
                <span>View Integration Snippets</span>
                <ExternalLink className="w-3.5 h-3.5" />
              </button>

              <button
                onClick={() => setActivePortalTab('sandbox')}
                className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white font-semibold text-xs rounded-xl transition-colors flex items-center space-x-1.5 shadow-md shadow-blue-600/30"
              >
                <Play className="w-3.5 h-3.5" />
                <span>Run Live Query</span>
              </button>
            </div>
          </div>

        </div>
      )}

      {/* TAB 2: INTERACTIVE SANDBOX */}
      {activePortalTab === 'sandbox' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">

          {/* Left Column: Request Builder */}
          <div className="lg:col-span-5 space-y-4">
            
            {/* Endpoint Selector Card */}
            <div className="bg-slate-900/80 border border-slate-800/80 rounded-2xl p-5 space-y-4 shadow-xl">
              <div>
                <label className="text-xs font-bold text-slate-300 uppercase tracking-wider block mb-1.5">
                  Target Endpoint
                </label>
                <select
                  value={selectedEndpoint.id}
                  onChange={(e) => {
                    const ep = API_ENDPOINTS.find(item => item.id === e.target.value);
                    if (ep) setSelectedEndpoint(ep);
                  }}
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2 text-xs font-mono text-cyan-300 focus:outline-none focus:border-cyan-500"
                >
                  {API_ENDPOINTS.map(ep => (
                    <option key={ep.id} value={ep.id}>
                      [{ep.method}] {ep.path} — {ep.title}
                    </option>
                  ))}
                </select>
                <p className="text-xs text-slate-400 mt-2">{selectedEndpoint.summary}</p>
              </div>

              {/* Authentication Mode */}
              <div className="border-t border-slate-800 pt-4 space-y-2">
                <label className="text-xs font-bold text-slate-300 uppercase tracking-wider block">
                  Search-Only Scoped API Key
                </label>
                
                <select
                  value={selectedKeyId}
                  onChange={(e) => setSelectedKeyId(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
                >
                  {apiKeys.map(k => (
                    <option key={k.id} value={k.id}>
                      {k.name} ({k.type === 'public' ? 'Public Client' : 'Backend'}, {k.rateLimitPerMin}/min)
                    </option>
                  ))}
                </select>

                <div className="pt-2">
                  <div className="text-[11px] text-slate-400 mb-1 font-semibold">Auth Transport Method:</div>
                  <div className="grid grid-cols-2 gap-1.5">
                    <button
                      type="button"
                      onClick={() => setAuthTransport('bearer')}
                      className={`px-2.5 py-1.5 rounded-lg text-[11px] font-mono font-medium transition-colors border ${
                        authTransport === 'bearer'
                          ? 'bg-blue-600/30 text-cyan-300 border-blue-500/60 font-bold'
                          : 'bg-slate-950 text-slate-400 border-slate-800 hover:text-slate-200'
                      }`}
                    >
                      Bearer Header
                    </button>

                    <button
                      type="button"
                      onClick={() => setAuthTransport('x-api-key')}
                      className={`px-2.5 py-1.5 rounded-lg text-[11px] font-mono font-medium transition-colors border ${
                        authTransport === 'x-api-key'
                          ? 'bg-blue-600/30 text-cyan-300 border-blue-500/60 font-bold'
                          : 'bg-slate-950 text-slate-400 border-slate-800 hover:text-slate-200'
                      }`}
                    >
                      X-API-Key Header
                    </button>

                    <button
                      type="button"
                      onClick={() => setAuthTransport('query')}
                      className={`px-2.5 py-1.5 rounded-lg text-[11px] font-mono font-medium transition-colors border ${
                        authTransport === 'query'
                          ? 'bg-blue-600/30 text-cyan-300 border-blue-500/60 font-bold'
                          : 'bg-slate-950 text-slate-400 border-slate-800 hover:text-slate-200'
                      }`}
                    >
                      ?apiKey= Param (SPA)
                    </button>

                    <button
                      type="button"
                      onClick={() => setAuthTransport('none')}
                      className={`px-2.5 py-1.5 rounded-lg text-[11px] font-mono font-medium transition-colors border ${
                        authTransport === 'none'
                          ? 'bg-rose-950/40 text-rose-300 border-rose-800 font-bold'
                          : 'bg-slate-950 text-slate-400 border-slate-800 hover:text-slate-200'
                      }`}
                      title="Test 401 Unauthorized"
                    >
                      No Key (Test 401)
                    </button>
                  </div>
                </div>
              </div>

              {/* Parameters Form */}
              {selectedEndpoint.parameters.length > 0 && (
                <div className="border-t border-slate-800 pt-4 space-y-3">
                  <div className="text-xs font-bold text-slate-300 uppercase tracking-wider">
                    Parameters ({selectedEndpoint.parameters.length})
                  </div>

                  {selectedEndpoint.parameters.map(param => (
                    <div key={param.name} className="space-y-1">
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-mono text-cyan-300">{param.name}</span>
                        <span className="text-[10px] text-slate-500">{param.in} • {param.type}</span>
                      </div>

                      {param.options ? (
                        <select
                          value={paramValues[param.name] ?? param.default ?? ''}
                          onChange={(e) => setParamValues(prev => ({ ...prev, [param.name]: e.target.value }))}
                          className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
                        >
                          {param.options.map(opt => (
                            <option key={opt} value={opt}>{opt}</option>
                          ))}
                        </select>
                      ) : (
                        <input
                          type="text"
                          value={paramValues[param.name] ?? ''}
                          onChange={(e) => setParamValues(prev => ({ ...prev, [param.name]: e.target.value }))}
                          placeholder={param.default || param.description}
                          className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
                        />
                      )}
                      <p className="text-[10px] text-slate-500">{param.description}</p>
                    </div>
                  ))}
                </div>
              )}

              {/* Live URL Preview */}
              <div className="border-t border-slate-800 pt-4 space-y-1">
                <div className="text-[11px] text-slate-400 font-semibold">Live Request URL:</div>
                <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-800 font-mono text-[11px] text-cyan-300 break-all select-all">
                  {buildResolvedUrl(selectedEndpoint, paramValues, authTransport)}
                </div>
              </div>

              {/* Execute Button */}
              <button
                onClick={() => executeSandboxRequest(selectedEndpoint, paramValues)}
                disabled={isLoading}
                className="w-full py-2.5 bg-gradient-to-r from-blue-600 via-indigo-600 to-cyan-500 hover:from-blue-500 hover:to-cyan-400 disabled:opacity-50 text-white font-bold text-xs rounded-xl shadow-lg shadow-blue-500/20 transition-all flex items-center justify-center space-x-2"
              >
                {isLoading ? (
                  <>
                    <RefreshCw className="w-4 h-4 animate-spin text-white" />
                    <span>Executing Request...</span>
                  </>
                ) : (
                  <>
                    <Send className="w-4 h-4" />
                    <span>Send HTTP Request</span>
                  </>
                )}
              </button>

            </div>

          </div>

          {/* Right Column: Live Response Viewer */}
          <div className="lg:col-span-7 space-y-4">
            
            <div className="bg-slate-900/80 border border-slate-800/80 rounded-2xl overflow-hidden shadow-xl flex flex-col h-full min-h-[500px]">
              
              {/* Response Header Bar */}
              <div className="p-4 border-b border-slate-800 bg-slate-950/60 flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center space-x-3">
                  <span className="text-xs font-bold text-white flex items-center space-x-1.5">
                    <Activity className="w-4 h-4 text-cyan-400" />
                    <span>Response</span>
                  </span>

                  {responseStatus !== null && (
                    <span
                      className={`px-2 py-0.5 rounded text-[11px] font-mono font-bold ${
                        responseStatus >= 200 && responseStatus < 300
                          ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                          : responseStatus === 401
                          ? 'bg-amber-950 text-amber-300 border border-amber-800'
                          : responseStatus === 429
                          ? 'bg-rose-950 text-rose-300 border border-rose-800'
                          : 'bg-rose-950 text-rose-300 border border-rose-800'
                      }`}
                    >
                      HTTP {responseStatus}
                    </span>
                  )}

                  {responseTime !== null && (
                    <span className="text-[11px] font-mono text-emerald-400 flex items-center space-x-1">
                      <Clock className="w-3 h-3" />
                      <span>{responseTime} ms</span>
                    </span>
                  )}

                  {responseSize && (
                    <span className="text-[11px] font-mono text-slate-400 hidden sm:inline">
                      {responseSize}
                    </span>
                  )}
                </div>

                <div className="flex items-center space-x-2">
                  <div className="bg-slate-950 border border-slate-800 rounded-lg p-0.5 flex">
                    <button
                      onClick={() => setResponseViewMode('json')}
                      className={`px-2.5 py-1 text-xs rounded font-medium transition-colors ${
                        responseViewMode === 'json'
                          ? 'bg-blue-600 text-white'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      JSON Body
                    </button>

                    <button
                      onClick={() => setResponseViewMode('headers')}
                      className={`px-2.5 py-1 text-xs rounded font-medium transition-colors ${
                        responseViewMode === 'headers'
                          ? 'bg-blue-600 text-white'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      Headers ({Object.keys(responseHeaders).length})
                    </button>
                  </div>

                  {responseData && (
                    <button
                      onClick={() => copyToClipboard(JSON.stringify(responseData, null, 2), 'Copied response JSON')}
                      className="p-1.5 hover:bg-slate-800 text-slate-400 hover:text-cyan-400 rounded-lg transition-colors border border-slate-800"
                      title="Copy response body"
                    >
                      <Copy className="w-4 h-4" />
                    </button>
                  )}
                </div>
              </div>

              {/* Rate Limit Remaining Banner */}
              {responseHeaders['x-ratelimit-remaining'] && (
                <div className="bg-slate-950 px-4 py-2 border-b border-slate-800/80 flex items-center justify-between text-xs">
                  <span className="text-slate-400 flex items-center space-x-1.5">
                    <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" />
                    <span>Rate Limit Quota in Current 60s Window:</span>
                  </span>
                  <div className="flex items-center space-x-3 font-mono">
                    <span className="text-emerald-400 font-bold">
                      {responseHeaders['x-ratelimit-remaining']} / {responseHeaders['x-ratelimit-limit']} remaining
                    </span>
                    <span className="text-slate-500">•</span>
                    <span className="text-slate-400">
                      Reset: {responseHeaders['x-ratelimit-reset'] ? new Date(Number(responseHeaders['x-ratelimit-reset']) * 1000).toLocaleTimeString() : '60s'}
                    </span>
                  </div>
                </div>
              )}

              {/* Response Content Body */}
              <div className="p-4 flex-1 overflow-auto max-h-[600px] bg-slate-950 font-mono text-xs">
                {isLoading ? (
                  <div className="h-64 flex flex-col items-center justify-center space-y-2 text-slate-400">
                    <RefreshCw className="w-6 h-6 animate-spin text-cyan-400" />
                    <span>Connecting directly to in-memory HTTP server...</span>
                  </div>
                ) : responseData !== null ? (
                  responseViewMode === 'json' ? (
                    <pre className="text-emerald-300 leading-relaxed overflow-x-auto whitespace-pre-wrap">
                      {typeof responseData === 'object'
                        ? JSON.stringify(responseData, null, 2)
                        : String(responseData)}
                    </pre>
                  ) : (
                    <div className="space-y-1 text-slate-300">
                      {Object.entries(responseHeaders).map(([k, v]) => (
                        <div key={k} className="flex border-b border-slate-900 py-1">
                          <span className="text-cyan-400 w-48 shrink-0">{k}:</span>
                          <span className="text-slate-200 font-semibold break-all">{v}</span>
                        </div>
                      ))}
                    </div>
                  )
                ) : (
                  <div className="h-64 flex flex-col items-center justify-center space-y-2 text-slate-500">
                    <Terminal className="w-8 h-8 text-slate-600" />
                    <p>Click "Send HTTP Request" to execute a live call to the server.</p>
                  </div>
                )}
              </div>

            </div>

          </div>

        </div>
      )}

      {/* TAB 3: INTEGRATION SNIPPETS & DIRECT CLIENT SDK */}
      {activePortalTab === 'integration' && (
        <div className="space-y-6">

          {/* Key Selection for Snippets */}
          <div className="bg-slate-900/80 border border-slate-800 p-4 rounded-xl flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center space-x-2">
              <Key className="w-4 h-4 text-cyan-400" />
              <span className="text-xs text-slate-300 font-semibold">Active Key for Code Generation:</span>
              <select
                value={selectedKeyId}
                onChange={(e) => setSelectedKeyId(e.target.value)}
                className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1 text-xs font-mono text-cyan-300 focus:outline-none"
              >
                {apiKeys.map(k => (
                  <option key={k.id} value={k.id}>
                    {k.name} ({k.key})
                  </option>
                ))}
              </select>
            </div>

            <div className="flex items-center space-x-2">
              <span className="text-xs text-slate-400">Language:</span>
              <div className="bg-slate-950 border border-slate-800 rounded-lg p-0.5 flex">
                {(['curl', 'javascript', 'python', 'go', 'rust'] as const).map(lang => (
                  <button
                    key={lang}
                    onClick={() => setActiveSnippetLang(lang)}
                    className={`px-2.5 py-1 text-xs rounded font-medium capitalize transition-colors ${
                      activeSnippetLang === lang
                        ? 'bg-blue-600 text-white'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {lang}
                  </button>
                ))}
              </div>
            </div>
          </div>

          {/* Snippet Code Box */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-2xl overflow-hidden shadow-2xl">
            <div className="p-4 border-b border-slate-800 bg-slate-950/60 flex items-center justify-between">
              <div className="flex items-center space-x-2">
                <Terminal className="w-4 h-4 text-cyan-400" />
                <span className="text-xs font-bold text-white uppercase tracking-wider">
                  {activeSnippetLang} Integration Example
                </span>
              </div>

              <button
                onClick={() => copyToClipboard(generateSnippet(activeSnippetLang), `Copied ${activeSnippetLang} snippet`)}
                className="px-3 py-1 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-xs font-semibold flex items-center space-x-1.5 transition-colors border border-slate-700"
              >
                <Copy className="w-3.5 h-3.5 text-cyan-400" />
                <span>Copy Snippet</span>
              </button>
            </div>

            <div className="p-5 bg-slate-950 font-mono text-xs overflow-x-auto">
              <pre className="text-cyan-200 leading-relaxed">
                {generateSnippet(activeSnippetLang)}
              </pre>
            </div>
          </div>

          {/* Architecture Explainer */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
            <div className="bg-slate-900/60 border border-slate-800 p-5 rounded-2xl space-y-2">
              <div className="flex items-center space-x-2 text-emerald-400 font-bold text-sm">
                <Globe className="w-4 h-4" />
                <span>Public Clients (React, Vue, Browser SPAs)</span>
              </div>
              <p className="text-xs text-slate-300 leading-relaxed">
                Public web clients connect directly to <code className="text-cyan-300 font-mono">/api/v1/search</code> or <code className="text-cyan-300 font-mono">/api/v1/search/instant</code> using <code className="text-cyan-300 font-mono">?apiKey=cvedb_pub_...</code> or headers. Because keys are strictly read-scoped with origin controls and rate limits, there is zero risk of client-side credential exposure altering database records.
              </p>
            </div>

            <div className="bg-slate-900/60 border border-slate-800 p-5 rounded-2xl space-y-2">
              <div className="flex items-center space-x-2 text-indigo-400 font-bold text-sm">
                <Server className="w-4 h-4" />
                <span>Backend Microservices (Node, Python, Go, Rust)</span>
              </div>
              <p className="text-xs text-slate-300 leading-relaxed">
                Server-side security daemons and CI/CD pipelines connect with <code className="text-cyan-300 font-mono">cvedb_live_...</code> keys for high-throughput automated scanning (up to 1,200 req/min). Responses include latency benchmarks, ETag caching, and sliding rate limit headers.
              </p>
            </div>
          </div>

        </div>
      )}

      {/* TAB 4: ENDPOINTS REFERENCE & OPENAPI */}
      {activePortalTab === 'reference' && (
        <div className="space-y-6">

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {API_ENDPOINTS.map(ep => (
              <div
                key={ep.id}
                onClick={() => {
                  setSelectedEndpoint(ep);
                  setActivePortalTab('sandbox');
                }}
                className="bg-slate-900/80 hover:bg-slate-800/80 border border-slate-800/80 hover:border-cyan-500/50 p-4 rounded-xl cursor-pointer transition-all space-y-2 group shadow-sm"
              >
                <div className="flex items-center justify-between">
                  <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
                    ep.path.startsWith('/api/v1') ? 'bg-cyan-950 text-cyan-300 border border-cyan-800' : 'bg-slate-950 text-slate-400 border border-slate-800'
                  }`}>
                    {ep.method}
                  </span>
                  <span className="text-[10px] text-slate-500">{ep.category}</span>
                </div>

                <div className="font-mono text-xs font-bold text-white group-hover:text-cyan-300 transition-colors">
                  {ep.path}
                </div>

                <div className="text-xs text-slate-300 font-semibold">{ep.title}</div>
                <p className="text-[11px] text-slate-400 line-clamp-2 leading-relaxed">{ep.summary}</p>

                <div className="pt-1 flex items-center justify-between text-[10px] text-slate-500">
                  <span>{ep.parameters.length} params</span>
                  <span className="text-cyan-400 group-hover:underline flex items-center space-x-1">
                    <span>Try in Sandbox</span>
                    <Play className="w-2.5 h-2.5" />
                  </span>
                </div>
              </div>
            ))}
          </div>

        </div>
      )}

      {/* CREATE API KEY MODAL */}
      {showCreateModal && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4 animate-in fade-in">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-lg overflow-hidden shadow-2xl space-y-5 p-6">
            
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center space-x-2">
                <Key className="w-5 h-5 text-cyan-400" />
                <h3 className="font-bold text-white text-base">Generate Scoped API Key</h3>
              </div>
              <button
                onClick={() => setShowCreateModal(false)}
                className="text-slate-400 hover:text-white text-sm p-1 rounded-lg hover:bg-slate-800"
              >
                ✕
              </button>
            </div>

            <form onSubmit={handleCreateKey} className="space-y-4 text-xs">
              
              <div>
                <label className="block text-slate-300 font-semibold mb-1">Key Name *</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. Production Frontend SPA or CI/CD Scanner"
                  value={newKeyName}
                  onChange={(e) => setNewKeyName(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-slate-200 focus:outline-none focus:border-cyan-500"
                />
              </div>

              <div>
                <label className="block text-slate-300 font-semibold mb-1.5">Target Client Environment</label>
                <div className="grid grid-cols-2 gap-3">
                  <div
                    onClick={() => {
                      setNewKeyType('public');
                      setNewKeyRateLimit(300);
                    }}
                    className={`p-3 rounded-xl border cursor-pointer transition-all ${
                      newKeyType === 'public'
                        ? 'bg-blue-600/20 border-cyan-500/60 text-white'
                        : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center space-x-1.5 font-bold text-emerald-400">
                      <Globe className="w-4 h-4" />
                      <span>Public Client</span>
                    </div>
                    <p className="text-[11px] text-slate-400 mt-1">Single-page web apps, search widgets, mobile apps. Prefix: <code className="text-cyan-300 font-mono">cvedb_pub_</code></p>
                  </div>

                  <div
                    onClick={() => {
                      setNewKeyType('backend');
                      setNewKeyRateLimit(1200);
                    }}
                    className={`p-3 rounded-xl border cursor-pointer transition-all ${
                      newKeyType === 'backend'
                        ? 'bg-indigo-600/20 border-indigo-500/60 text-white'
                        : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center space-x-1.5 font-bold text-indigo-400">
                      <Server className="w-4 h-4" />
                      <span>Backend Service</span>
                    </div>
                    <p className="text-[11px] text-slate-400 mt-1">Microservices, Python bots, daemons, scanners. Prefix: <code className="text-cyan-300 font-mono">cvedb_live_</code></p>
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-300 font-semibold mb-1">Rate Limit (req / min)</label>
                  <select
                    value={newKeyRateLimit}
                    onChange={(e) => setNewKeyRateLimit(Number(e.target.value))}
                    className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-slate-200 focus:outline-none"
                  >
                    <option value={60}>Standard (60 req/min)</option>
                    <option value={300}>High Performance (300 req/min)</option>
                    <option value={1200}>Enterprise (1,200 req/min)</option>
                    <option value={3000}>Ultra Cluster (3,000 req/min)</option>
                  </select>
                </div>

                <div>
                  <label className="block text-slate-300 font-semibold mb-1">Expiration</label>
                  <select
                    value={newKeyExpiresIn}
                    onChange={(e) => setNewKeyExpiresIn(Number(e.target.value))}
                    className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-slate-200 focus:outline-none"
                  >
                    <option value={0}>Never Expires</option>
                    <option value={30}>30 Days</option>
                    <option value={90}>90 Days</option>
                    <option value={365}>1 Year</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-slate-300 font-semibold mb-1">Allowed CORS Origins</label>
                <input
                  type="text"
                  placeholder="* (for all origins) or https://myapp.com, https://preview.domain"
                  value={newKeyOrigins}
                  onChange={(e) => setNewKeyOrigins(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
                />
              </div>

              <div>
                <label className="block text-slate-300 font-semibold mb-1">Description (Optional)</label>
                <input
                  type="text"
                  placeholder="e.g. Direct search endpoint for public vulnerabilities search bar"
                  value={newKeyDesc}
                  onChange={(e) => setNewKeyDesc(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-slate-200 focus:outline-none"
                />
              </div>

              <div className="pt-2 flex justify-end space-x-2 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setShowCreateModal(false)}
                  className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-xl font-semibold"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isSubmittingKey || !newKeyName.trim()}
                  className="px-5 py-2 bg-gradient-to-r from-blue-600 to-cyan-500 hover:from-blue-500 hover:to-cyan-400 disabled:opacity-50 text-white font-bold rounded-xl shadow-lg shadow-blue-500/20"
                >
                  {isSubmittingKey ? 'Generating...' : 'Create Key'}
                </button>
              </div>

            </form>

          </div>
        </div>
      )}

      {/* NEW KEY DISPLAY MODAL */}
      {createdKeyInfo && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4 animate-in fade-in">
          <div className="bg-slate-900 border border-emerald-500/60 rounded-2xl w-full max-w-lg p-6 shadow-2xl space-y-4">
            
            <div className="flex items-center space-x-2 text-emerald-400 font-bold text-base">
              <CheckCircle2 className="w-5 h-5" />
              <span>Scoped API Key Generated Successfully!</span>
            </div>

            <p className="text-xs text-slate-300">
              Your key has been issued with <span className="text-cyan-300 font-mono font-bold">search:read</span> scope. Copy this key now to authenticate direct client or backend requests.
            </p>

            <div className="bg-slate-950 p-3.5 rounded-xl border border-slate-800 space-y-2">
              <div className="text-[11px] text-slate-400 font-medium">Key Token ({createdKeyInfo.name}):</div>
              <div className="flex items-center justify-between gap-2">
                <code className="text-cyan-300 font-mono text-xs break-all select-all font-bold">
                  {createdKeyInfo.key}
                </code>
                <button
                  onClick={() => copyToClipboard(createdKeyInfo.key, 'API key copied!')}
                  className="px-3 py-1.5 bg-blue-600 hover:bg-blue-500 text-white rounded-lg text-xs font-semibold flex items-center space-x-1 shrink-0"
                >
                  <Copy className="w-3.5 h-3.5" />
                  <span>Copy</span>
                </button>
              </div>
            </div>

            <div className="bg-emerald-950/30 border border-emerald-800/40 rounded-xl p-3 text-[11px] text-emerald-200 flex items-start space-x-2">
              <Info className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
              <span>
                Public keys can be safely embedded in frontend client bundles. Write and administrative mutations are permanently rejected.
              </span>
            </div>

            <div className="pt-2 flex justify-end space-x-2">
              <button
                onClick={() => {
                  setCreatedKeyInfo(null);
                  setActivePortalTab('sandbox');
                }}
                className="px-4 py-2 bg-gradient-to-r from-blue-600 to-cyan-500 text-white font-bold text-xs rounded-xl shadow-md"
              >
                Test in Sandbox Now
              </button>
              <button
                onClick={() => setCreatedKeyInfo(null)}
                className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold rounded-xl"
              >
                Done
              </button>
            </div>

          </div>
        </div>
      )}

    </div>
  );
};
