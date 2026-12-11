export interface EcosystemDefinition {
  id: string;
  name: string;
  slug: string;
  packageManager: string;
  supportedSources: string[];
  packageRules: string;
  homepageUrl: string;
  type: 'os' | 'language-runtime' | 'container';
  iconType: string;
  description: string;
  samplePackages: string[];
  color: string;
}

export const ECOSYSTEM_REGISTRY: Record<string, EcosystemDefinition> = {
  debian: {
    id: 'debian',
    name: 'Debian GNU/Linux',
    slug: 'debian',
    packageManager: 'apt / dpkg',
    supportedSources: ['Debian Security Tracker', 'OSV.dev', 'NVD'],
    packageRules: 'Debian source and binary package names (e.g., openssl, libc6, linux)',
    homepageUrl: 'https://security-tracker.debian.org/tracker/',
    type: 'os',
    iconType: 'debian',
    description: 'The Universal Operating System with security advisories from the Debian Security Tracker (DSA/DLA).',
    samplePackages: ['openssl', 'linux', 'glibc', 'curl', 'systemd', 'nginx', 'bash'],
    color: 'from-rose-500/20 to-red-600/20 text-rose-300 border-rose-500/40'
  },
  ubuntu: {
    id: 'ubuntu',
    name: 'Ubuntu Linux',
    slug: 'ubuntu',
    packageManager: 'apt / dpkg / snap',
    supportedSources: ['Ubuntu Security Notices (USN)', 'OSV.dev', 'NVD'],
    packageRules: 'Launchpad and Debian-derived source package names (e.g., linux-generic, python3)',
    homepageUrl: 'https://ubuntu.com/security/notices',
    type: 'os',
    iconType: 'ubuntu',
    description: 'Enterprise Linux distribution with automated Ubuntu Security Notices (USN) intelligence.',
    samplePackages: ['linux-generic', 'openssh', 'python3', 'bind9', 'qemu', 'sudo'],
    color: 'from-amber-500/20 to-orange-600/20 text-orange-300 border-orange-500/40'
  },
  alpine: {
    id: 'alpine',
    name: 'Alpine Linux',
    slug: 'alpine',
    packageManager: 'apk',
    supportedSources: ['Alpine SecDB', 'OSV.dev'],
    packageRules: 'Alpine APK package identifiers (e.g., busybox, musl, libssl3)',
    homepageUrl: 'https://secdb.alpinelinux.org/',
    type: 'os',
    iconType: 'alpine',
    description: 'Security-oriented, lightweight Linux distribution based on musl libc and busybox.',
    samplePackages: ['busybox', 'musl', 'openssl', 'zlib', 'apk-tools', 'ca-certificates'],
    color: 'from-sky-500/20 to-blue-600/20 text-sky-300 border-sky-500/40'
  },
  redhat: {
    id: 'redhat',
    name: 'Red Hat Enterprise Linux',
    slug: 'redhat',
    packageManager: 'dnf / yum / rpm',
    supportedSources: ['Red Hat Security Data API (RHSA)', 'NVD'],
    packageRules: 'RPM package coordinate specifications (name-version-release.arch)',
    homepageUrl: 'https://access.redhat.com/security/security-updates/',
    type: 'os',
    iconType: 'redhat',
    description: 'Enterprise server platform with curated Red Hat Security Advisories (RHSA, RHBA, RHEA).',
    samplePackages: ['kernel', 'glibc', 'openssl', 'libvirt', 'httpd', 'sudo'],
    color: 'from-red-600/20 to-red-800/20 text-red-300 border-red-500/40'
  },
  amazonlinux: {
    id: 'amazonlinux',
    name: 'Amazon Linux',
    slug: 'amazonlinux',
    packageManager: 'dnf / yum / rpm',
    supportedSources: ['Amazon Linux Security Center (ALAS)', 'NVD'],
    packageRules: 'Amazon Linux RPM packages (AL2, AL2023)',
    homepageUrl: 'https://alas.aws.amazon.com/',
    type: 'os',
    iconType: 'amazon',
    description: 'Cloud-optimized Linux runtime with Amazon Linux Advisories (ALAS).',
    samplePackages: ['kernel', 'aws-cli', 'openssl', 'systemd', 'containerd'],
    color: 'from-amber-600/20 to-yellow-600/20 text-amber-300 border-amber-500/40'
  },
  suse: {
    id: 'suse',
    name: 'SUSE Linux Enterprise / openSUSE',
    slug: 'suse',
    packageManager: 'zypper / rpm',
    supportedSources: ['SUSE CVRF/CSAF Feeds', 'OSV.dev'],
    packageRules: 'SUSE RPM package naming standards',
    homepageUrl: 'https://www.suse.com/support/security/',
    type: 'os',
    iconType: 'suse',
    description: 'Enterprise open-source OS with CVRF/CSAF standardized security bulletins (SUSE-SU).',
    samplePackages: ['kernel-default', 'openssl', 'zypper', 'glibc', 'xen'],
    color: 'from-emerald-500/20 to-green-600/20 text-emerald-300 border-emerald-500/40'
  },
  pypi: {
    id: 'pypi',
    name: 'Python (PyPI)',
    slug: 'pypi',
    packageManager: 'pip / poetry / uv',
    supportedSources: ['OSV.dev', 'GitHub Security Advisories (GHSA)', 'NVD'],
    packageRules: 'PEP 503 canonical normalized names (lowercase, replace runs of _ . - with single -)',
    homepageUrl: 'https://pypi.org/',
    type: 'language-runtime',
    iconType: 'python',
    description: 'Python Package Index repository containing open source packages and wheels.',
    samplePackages: ['requests', 'urllib3', 'cryptography', 'django', 'flask', 'aiohttp', 'jinja2', 'certifi'],
    color: 'from-blue-500/20 to-yellow-500/20 text-yellow-300 border-yellow-500/40'
  },
  npm: {
    id: 'npm',
    name: 'Node.js (npm)',
    slug: 'npm',
    packageManager: 'npm / pnpm / yarn',
    supportedSources: ['GitHub Security Advisories (GHSA)', 'OSV.dev', 'NVD'],
    packageRules: 'Scoped and non-scoped npm package names (e.g. lodash, @babel/core, express)',
    homepageUrl: 'https://www.npmjs.com/',
    type: 'language-runtime',
    iconType: 'npm',
    description: 'JavaScript & TypeScript ecosystem package registry for web and Node.js environments.',
    samplePackages: ['lodash', 'express', 'axios', 'next', 'semver', 'minimist', 'tar', 'ws'],
    color: 'from-red-500/20 to-rose-600/20 text-rose-300 border-rose-500/40'
  },
  maven: {
    id: 'maven',
    name: 'Maven / Java',
    slug: 'maven',
    packageManager: 'mvn / gradle',
    supportedSources: ['OSV.dev', 'GitHub Security Advisories', 'NVD'],
    packageRules: 'groupId:artifactId colon-separated coordinate pairs (e.g. org.apache.logging.log4j:log4j-core)',
    homepageUrl: 'https://mvnrepository.com/',
    type: 'language-runtime',
    iconType: 'java',
    description: 'JVM ecosystem dependency registry covering Java, Kotlin, Scala, and Android libraries.',
    samplePackages: ['org.apache.logging.log4j:log4j-core', 'org.springframework:spring-core', 'com.fasterxml.jackson.core:jackson-databind'],
    color: 'from-indigo-500/20 to-violet-600/20 text-indigo-300 border-indigo-500/40'
  },
  go: {
    id: 'go',
    name: 'Go Modules',
    slug: 'go',
    packageManager: 'go get / go modules',
    supportedSources: ['Go Vulnerability Database (vuln.go.dev)', 'OSV.dev'],
    packageRules: 'Standard Go import path format (e.g. golang.org/x/crypto, github.com/gin-gonic/gin)',
    homepageUrl: 'https://pkg.go.dev/',
    type: 'language-runtime',
    iconType: 'golang',
    description: 'Go module repository integrated with Go official vulnerability database (GO-YYYY-XXXX).',
    samplePackages: ['golang.org/x/crypto', 'github.com/gin-gonic/gin', 'golang.org/x/net', 'k8s.io/client-go'],
    color: 'from-cyan-500/20 to-teal-600/20 text-cyan-300 border-cyan-500/40'
  },
  crates: {
    id: 'crates',
    name: 'Rust (crates.io)',
    slug: 'crates',
    packageManager: 'cargo',
    supportedSources: ['RustSec Advisory Database (RUSTSEC)', 'OSV.dev', 'GitHub Advisories'],
    packageRules: 'Alphanumeric crate names with hyphens and underscores',
    homepageUrl: 'https://crates.io/',
    type: 'language-runtime',
    iconType: 'rust',
    description: 'Rust language crate registry integrated with RustSec security vulnerability database.',
    samplePackages: ['openssl', 'tokio', 'hyper', 'serde', 'regex', 'chrono'],
    color: 'from-orange-500/20 to-amber-600/20 text-amber-300 border-orange-500/40'
  },
  rubygems: {
    id: 'rubygems',
    name: 'RubyGems',
    slug: 'rubygems',
    packageManager: 'gem / bundler',
    supportedSources: ['RubySec Advisory Database', 'GitHub Advisories', 'OSV.dev'],
    packageRules: 'RubyGem identifier strings (e.g. rails, puma, nokogiri)',
    homepageUrl: 'https://rubygems.org/',
    type: 'language-runtime',
    iconType: 'ruby',
    description: 'Ruby language gem repository with advisories tracked by RubySec and GHSA.',
    samplePackages: ['rails', 'puma', 'nokogiri', 'rack', 'devise', 'activerecord'],
    color: 'from-rose-600/20 to-red-700/20 text-rose-300 border-rose-500/40'
  },
  nuget: {
    id: 'nuget',
    name: 'NuGet (.NET)',
    slug: 'nuget',
    packageManager: 'nuget / dotnet',
    supportedSources: ['GitHub Security Advisories', 'OSV.dev', 'NVD'],
    packageRules: 'Case-insensitive .NET package identifiers (e.g. Newtonsoft.Json, System.Text.Encodings.Web)',
    homepageUrl: 'https://www.nuget.org/',
    type: 'language-runtime',
    iconType: 'dotnet',
    description: '.NET package registry covering C#, F#, and ASP.NET Core libraries.',
    samplePackages: ['Newtonsoft.Json', 'System.Text.Encodings.Web', 'Microsoft.AspNetCore.App'],
    color: 'from-blue-600/20 to-indigo-700/20 text-blue-300 border-blue-500/40'
  },
  packagist: {
    id: 'packagist',
    name: 'Packagist (PHP / Composer)',
    slug: 'packagist',
    packageManager: 'composer',
    supportedSources: ['FriendsOfPHP Security Advisories', 'OSV.dev', 'GitHub Advisories'],
    packageRules: 'vendor/package slash-separated format (e.g. laravel/framework, symfony/http-foundation)',
    homepageUrl: 'https://packagist.org/',
    type: 'language-runtime',
    iconType: 'php',
    description: 'PHP package repository managed with Composer, tracked by FriendsOfPHP database.',
    samplePackages: ['laravel/framework', 'symfony/http-foundation', 'guzzlehttp/guzzle', 'monolog/monolog'],
    color: 'from-purple-500/20 to-indigo-600/20 text-purple-300 border-purple-500/40'
  },
  docker: {
    id: 'docker',
    name: 'Docker & OCI Images',
    slug: 'docker',
    packageManager: 'docker / containerd',
    supportedSources: ['Docker Scout', 'Clair', 'OSV.dev', 'NVD'],
    packageRules: 'repository:tag or image name with optional registry prefix',
    homepageUrl: 'https://hub.docker.com/',
    type: 'container',
    iconType: 'docker',
    description: 'Container base images and application runtimes with base layer vulnerability tracking.',
    samplePackages: ['alpine', 'ubuntu', 'node', 'python', 'golang', 'nginx'],
    color: 'from-sky-600/20 to-cyan-700/20 text-sky-300 border-sky-500/40'
  },
  almalinux: {
    id: 'almalinux',
    name: 'AlmaLinux OS',
    slug: 'almalinux',
    packageManager: 'dnf / rpm',
    supportedSources: ['AlmaLinux Errata', 'OSV.dev', 'NVD'],
    packageRules: 'AlmaLinux RPM packages and updateinfo advisories (ALSA/ALBA/ALEA)',
    homepageUrl: 'https://errata.almalinux.org/',
    type: 'os',
    iconType: 'linux',
    description: '1:1 binary compatible RHEL fork with security errata advisories.',
    samplePackages: ['kernel', 'glibc', 'openssl', 'bind', 'virt:rhel', 'httpd'],
    color: 'from-cyan-600/20 to-blue-700/20 text-cyan-300 border-cyan-500/40'
  }
};

export const ECOSYSTEM_LIST = Object.values(ECOSYSTEM_REGISTRY);

export function getEcosystem(idOrSlug: string): EcosystemDefinition | undefined {
  const norm = idOrSlug.toLowerCase().trim();
  return ECOSYSTEM_REGISTRY[norm] || ECOSYSTEM_LIST.find(e => e.slug === norm || e.id === norm);
}
