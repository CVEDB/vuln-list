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
  issued_date?: { $date?: number } | string | number;
  updated_date?: { $date?: number } | string | number;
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

export interface AdvisoryStats {
  totalAdvisories: number;
  totalCves: number;
  uniqueCveCount: number;
  severityCount: Record<string, number>;
  osDistribution: Record<string, number>;
  topPackages: Array<{ name: string; count: number }>;
  monthlyTrend?: Array<{
    month: string;
    count: number;
    critical: number;
    important: number;
    moderate: number;
    low: number;
  }>;
  cloudMisconfigCount: number;
  isIndexed: boolean;
}

export interface SearchResponse {
  total: number;
  page: number;
  limit: number;
  totalPages: number;
  isIndexed: boolean;
  indexingProgress: { total: number; loaded: number };
  data: AdvisoryData[];
}

export type RenderActionType =
  | 'copy_command'
  | 'filter_explorer'
  | 'navigate_tab'
  | 'inspect_advisory'
  | 'add_watchlist'
  | 'export_sbom';

export interface RenderAction {
  id: string;
  label: string;
  type: RenderActionType;
  payload?: any;
  variant?: 'primary' | 'secondary' | 'danger' | 'outline';
}

export interface RenderRiskBannerBlock {
  type: 'risk_banner';
  title: string;
  severity: 'Critical' | 'Important' | 'Moderate' | 'Low' | 'High';
  threatScore?: string;
  summary: string;
  impactHighlight?: string;
  cves?: string[];
}

export interface RenderMetricGridBlock {
  type: 'metric_grid';
  title?: string;
  metrics: Array<{
    label: string;
    value: string | number;
    subtext?: string;
    tone?: 'danger' | 'warning' | 'info' | 'success';
  }>;
}

export interface RenderActionRunnerBlock {
  type: 'action_runner';
  title: string;
  description?: string;
  commands: Array<{
    id: string;
    label: string;
    command: string;
    impactExplanation?: string;
  }>;
}

export interface RenderChecklistBlock {
  type: 'checklist';
  title: string;
  description?: string;
  items: Array<{
    id: string;
    text: string;
    priority?: 'Critical' | 'High' | 'Medium' | 'Low';
    completed?: boolean;
    note?: string;
  }>;
}

export interface RenderAdvisoryListBlock {
  type: 'advisories_list';
  title: string;
  description?: string;
  advisories: AdvisoryData[];
}

export interface RenderIaCCardBlock {
  type: 'iac_card';
  title: string;
  provider: string;
  iacType: string;
  code: string;
  remediationNote?: string;
}

export interface RenderRecommendationsBlock {
  type: 'recommendations';
  title: string;
  bulletPoints: string[];
}

export type RenderBlock =
  | RenderRiskBannerBlock
  | RenderMetricGridBlock
  | RenderActionRunnerBlock
  | RenderChecklistBlock
  | RenderAdvisoryListBlock
  | RenderIaCCardBlock
  | RenderRecommendationsBlock;

export interface RenderLayout {
  id: string;
  prompt: string;
  title: string;
  subtitle: string;
  tags: string[];
  blocks: RenderBlock[];
  quickActions: RenderAction[];
  generatedAt: number;
}

export interface ApiParameter {
  name: string;
  in: 'query' | 'path' | 'header';
  type: string;
  required?: boolean;
  description: string;
  default?: string;
  options?: string[];
  example?: string;
}

export interface ApiEndpoint {
  id: string;
  path: string;
  method: 'GET' | 'POST';
  category: 'Vulnerabilities' | 'Cloud & SBOM' | 'Metrics & Trends' | 'AI & Dynamic Render' | 'System';
  title: string;
  summary: string;
  description: string;
  parameters: ApiParameter[];
  requestBodyExample?: string;
  responseType?: string;
  sampleResponse?: Record<string, any> | Array<any>;
}

export interface InstantSearchResult {
  id: string;
  title: string;
  severity: string;
  os_dist?: string;
  cves: string[];
  packages: string[];
  vulnerabilityTags?: string[];
  matchedField: 'cve' | 'package' | 'id' | 'title' | 'description' | 'tag';
  matchedSnippet: string;
  advisory: AdvisoryData;
  score: number;
}

export interface InstantSearchResponse {
  query: string;
  totalMatches: number;
  executionTimeMs: number;
  engine: 'in-memory-fast-index';
  results: InstantSearchResult[];
  suggestions: string[];
}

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
  remainingInWindow?: number;
  description?: string;
}

export interface ApiKeyVerificationResponse {
  valid: boolean;
  id: string;
  name: string;
  type: ApiKeyType;
  scopes: ApiKeyScope[];
  rateLimitPerMin: number;
  remainingInWindow: number;
  allowedOrigins: string[];
  totalRequests: number;
  lastUsedAt: string | null;
  serverTime: string;
  serverUptimeSeconds: number;
}

export * from './security/vulnerabilityModel.ts';
export * from './security/ecosystemRegistry.ts';
export * from './security/slugEngine.ts';


