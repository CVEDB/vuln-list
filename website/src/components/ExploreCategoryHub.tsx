import React from 'react';
import { Server, Package, ShieldAlert, Cloud, Code, Terminal, Cpu, Box, Globe, ShieldCheck, ArrowRight, AlertTriangle, AlertCircle, Info, Flame, Database } from 'lucide-react';

interface ExploreCategoryHubProps {
  onSelectEcosystem: (eco: string) => void;
  onSelectCategory: (cat: string) => void;
  onSelectSeverity: (sev: string) => void;
  onSelectCloudMisconfig: () => void;
  onSelectPackage: (pkg: string) => void;
  onSelectCvedb?: () => void;
}

export const ExploreCategoryHub: React.FC<ExploreCategoryHubProps> = ({
  onSelectEcosystem,
  onSelectCategory,
  onSelectSeverity,
  onSelectCloudMisconfig,
  onSelectPackage,
  onSelectCvedb
}) => {
  const ecosystems = [
    { name: 'AlmaLinux', desc: 'Enterprise Linux 8 & 10 Security Advisories (ALSA)', icon: Server, color: 'from-blue-600/20 to-cyan-600/20 text-cyan-400 border-cyan-500/30' },
    { name: 'Alpine Linux', desc: 'Lightweight Container & SecDB Vulnerabilities', icon: Box, color: 'from-sky-600/20 to-blue-600/20 text-sky-400 border-sky-500/30' },
    { name: 'Amazon Linux', desc: 'AWS Cloud EC2 & ALAS Security Bulletins', icon: Cloud, color: 'from-amber-600/20 to-orange-600/20 text-amber-400 border-amber-500/30' },
    { name: 'Debian GNU/Linux', desc: 'Debian Security Bug Tracker & OVAL records', icon: Globe, color: 'from-rose-600/20 to-pink-600/20 text-rose-400 border-rose-500/30' },
    { name: 'Red Hat Enterprise Linux', desc: 'RHEL & CentOS RHSA Security Data', icon: Server, color: 'from-red-600/20 to-rose-600/20 text-red-400 border-red-500/30' },
    { name: 'Rocky Linux', desc: 'Rocky UpdateInfo Errata Repository', icon: Cpu, color: 'from-emerald-600/20 to-teal-600/20 text-emerald-400 border-emerald-500/30' },
    { name: 'Ubuntu Linux', desc: 'Canonical Ubuntu USN & CVE Tracker', icon: Globe, color: 'from-orange-600/20 to-amber-600/20 text-orange-400 border-orange-500/30' },
    { name: 'GitHub & GitLab Advisories', desc: 'Open Source Package Vulnerabilities (GHSA & GLAD)', icon: Code, color: 'from-purple-600/20 to-indigo-600/20 text-purple-400 border-purple-500/30' }
  ];

  const categories = [
    { id: 'Programming Runtimes', title: 'Programming Runtimes', desc: 'Python, Node.js, Ruby, Java, Go, PHP packages', icon: Code, samplePkg: 'python3' },
    { id: 'Web & Server Tools', title: 'Web & Server Tools', desc: 'OpenSSL, NGINX, Apache, cURL, BIND9, SSH', icon: Terminal, samplePkg: 'openssl' },
    { id: 'Core Linux Kernel & OS', title: 'Core Linux Kernel & OS', desc: 'Linux Kernel, glibc, systemd, sudo, PAM', icon: Cpu, samplePkg: 'kernel' },
    { id: 'Cloud & Containers', title: 'Cloud & Containers', desc: 'Docker, Kubernetes, runc, containerd, Podman', icon: Box, samplePkg: 'docker' }
  ];

  const severities = [
    {
      level: 'Critical',
      cvss: 'CVSS 9.0 - 10.0',
      desc: 'Urgent Remote Code Execution (RCE), unauthenticated buffer overflows, and root privilege takeovers.',
      impact: 'Immediate enterprise remediation required',
      badge: 'bg-rose-500/10 text-rose-400 border-rose-500/40',
      gradient: 'from-rose-950/40 to-slate-900 border-rose-900/50 hover:border-rose-500/60',
      icon: Flame,
      iconColor: 'text-rose-500'
    },
    {
      level: 'Important',
      cvss: 'CVSS 7.0 - 8.9',
      desc: 'Privilege escalation, authenticated arbitrary code execution, and high-impact data exposure.',
      impact: 'High priority patching cycle',
      badge: 'bg-amber-500/10 text-amber-400 border-amber-500/40',
      gradient: 'from-amber-950/40 to-slate-900 border-amber-900/50 hover:border-amber-500/60',
      icon: AlertTriangle,
      iconColor: 'text-amber-400'
    },
    {
      level: 'Moderate',
      cvss: 'CVSS 4.0 - 6.9',
      desc: 'Denial of Service (DoS), partial memory leaks, and local configuration bypasses.',
      impact: 'Scheduled maintenance update',
      badge: 'bg-yellow-500/10 text-yellow-300 border-yellow-500/40',
      gradient: 'from-yellow-950/30 to-slate-900 border-yellow-900/40 hover:border-yellow-500/50',
      icon: AlertCircle,
      iconColor: 'text-yellow-400'
    },
    {
      level: 'Low',
      cvss: 'CVSS 0.1 - 3.9',
      desc: 'Minor informational disclosure, edge-case bugs, or requiring highly specific local user actions.',
      impact: 'Low urgency routine update',
      badge: 'bg-blue-500/10 text-blue-400 border-blue-500/40',
      gradient: 'from-blue-950/30 to-slate-900 border-blue-900/40 hover:border-blue-500/50',
      icon: Info,
      iconColor: 'text-blue-400'
    }
  ];

  return (
    <div className="space-y-10 animate-in fade-in duration-300">
      
      {/* Category Section Header */}
      <div className="text-center max-w-3xl mx-auto space-y-2">
        <h2 className="text-2xl sm:text-3xl font-black text-white tracking-tight">
          Explore Packages & Vulnerabilities By …
        </h2>
        <p className="text-xs sm:text-sm text-slate-400">
          Navigate open source security advisories by Threat Severity Rating, Operating System Ecosystem, Package Category, or Cloud Infrastructure Misconfiguration.
        </p>
      </div>

      {/* CVEDB Integration Spotlight Banner */}
      {onSelectCvedb && (
        <div className="bg-gradient-to-r from-blue-900/40 via-cyan-900/30 to-slate-900 border border-cyan-500/40 rounded-2xl p-6 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 shadow-xl">
          <div className="space-y-1">
            <div className="flex items-center space-x-2 text-cyan-400 font-bold text-xs uppercase tracking-wider">
              <Database className="w-4 h-4" />
              <span>CVEDB Multi-Feed JSON Ingestion Engine</span>
              <span className="px-1.5 py-0.2 rounded bg-cyan-500/20 text-cyan-300 text-[10px] font-bold">24 Feeds</span>
            </div>
            <h3 className="text-base font-bold text-white">
              Vulnerability Intelligence Feeds & All-JSON Ingestion Engine
            </h3>
            <p className="text-xs text-slate-300 max-w-2xl">
              Seamlessly integrates <code className="text-cyan-300 font-mono">CVEDB/vuln-list</code> tracking NVD, GHSA, Alpine SecDB, AlmaLinux Errata, Ubuntu Tracker, CISA Known Exploited Threats (KEV), and CWE Weakness Catalogs.
            </p>
          </div>
          <button
            onClick={onSelectCvedb}
            className="inline-flex items-center space-x-2 px-5 py-2.5 bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-500 hover:to-cyan-500 text-white text-xs font-bold rounded-xl transition-all shadow-md shrink-0"
          >
            <span>Explore CVEDB Hub</span>
            <ArrowRight className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* 1. Explore by Threat Severity Rating */}
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-lg font-extrabold text-slate-100 flex items-center space-x-2">
            <ShieldAlert className="w-5 h-5 text-rose-500" />
            <span>Explore by Threat Severity Rating</span>
          </h3>
          <span className="text-xs text-slate-400 font-mono">CVSS v3/v4 Aligned</span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {severities.map((sev) => {
            const Icon = sev.icon;
            return (
              <div
                key={sev.level}
                onClick={() => onSelectSeverity(sev.level)}
                className={`bg-gradient-to-br ${sev.gradient} border p-5 rounded-2xl cursor-pointer transition-all duration-200 hover:-translate-y-1 shadow-xl flex flex-col justify-between group`}
              >
                <div className="space-y-3">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center space-x-2">
                      <Icon className={`w-5 h-5 ${sev.iconColor}`} />
                      <span className={`px-2.5 py-0.5 text-xs font-black rounded-md border ${sev.badge}`}>
                        {sev.level}
                      </span>
                    </div>
                    <span className="text-[10px] font-mono text-slate-400 bg-slate-950 px-2 py-0.5 rounded border border-slate-800">
                      {sev.cvss}
                    </span>
                  </div>

                  <p className="text-xs text-slate-300 leading-relaxed font-sans">{sev.desc}</p>
                  <div className="text-[11px] text-slate-400 font-medium italic">{sev.impact}</div>
                </div>

                <div className="pt-3 mt-3 border-t border-slate-800/80 flex items-center justify-between text-xs font-bold text-cyan-400 group-hover:underline">
                  <span>View {sev.level} Vulnerabilities</span>
                  <ArrowRight className="w-4 h-4 group-hover:translate-x-1 transition-transform" />
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* 2. Explore by Ecosystem / OS */}
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-base font-bold text-slate-200 flex items-center space-x-2">
            <Server className="w-5 h-5 text-cyan-400" />
            <span>Explore by Operating System & Ecosystem</span>
          </h3>
          <span className="text-xs text-slate-400">8 Supported Ecosystems</span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {ecosystems.map((eco) => {
            const Icon = eco.icon;
            return (
              <div
                key={eco.name}
                onClick={() => onSelectEcosystem(eco.name)}
                className={`group relative bg-gradient-to-br ${eco.color} bg-slate-900/60 hover:bg-slate-900 border p-5 rounded-2xl cursor-pointer transition-all duration-200 hover:-translate-y-1 shadow-lg flex flex-col justify-between`}
              >
                <div className="space-y-2">
                  <div className="p-2.5 w-fit rounded-xl bg-slate-950/80 border border-slate-800">
                    <Icon className="w-5 h-5" />
                  </div>
                  <h4 className="text-sm font-bold text-white group-hover:text-cyan-300 transition-colors">
                    {eco.name}
                  </h4>
                  <p className="text-xs text-slate-400 leading-relaxed">{eco.desc}</p>
                </div>

                <div className="pt-3 mt-3 border-t border-slate-800/60 flex items-center justify-between text-xs font-semibold text-cyan-400">
                  <span>Explore Advisories</span>
                  <ArrowRight className="w-4 h-4 group-hover:translate-x-1 transition-transform" />
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* 3. Explore by Software Package Category & Cloud Misconfigs */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Package Categories */}
        <div className="lg:col-span-2 space-y-4">
          <h3 className="text-base font-bold text-slate-200 flex items-center space-x-2">
            <Package className="w-5 h-5 text-indigo-400" />
            <span>Explore by Software Package Category</span>
          </h3>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            {categories.map((cat) => {
              const Icon = cat.icon;
              return (
                <div
                  key={cat.id}
                  onClick={() => onSelectCategory(cat.id)}
                  className="bg-slate-900/80 hover:bg-slate-900 border border-slate-800 hover:border-indigo-500/40 p-5 rounded-2xl cursor-pointer transition-all group shadow-md"
                >
                  <div className="flex items-start space-x-3">
                    <div className="p-2.5 bg-indigo-500/10 text-indigo-400 rounded-xl border border-indigo-500/20 group-hover:scale-105 transition-transform">
                      <Icon className="w-5 h-5" />
                    </div>
                    <div className="space-y-1 flex-1">
                      <h4 className="text-sm font-bold text-slate-100 group-hover:text-indigo-300 transition-colors">
                        {cat.title}
                      </h4>
                      <p className="text-xs text-slate-400 line-clamp-2">{cat.desc}</p>
                    </div>
                  </div>
                  <div className="mt-3 pt-2 border-t border-slate-800/80 flex items-center justify-between text-xs">
                    <span className="text-slate-500 font-mono">Sample: {cat.samplePkg}</span>
                    <span className="text-indigo-400 font-semibold group-hover:underline">View Packages</span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Cloud Misconfigurations Banner */}
        <div className="space-y-4">
          <h3 className="text-base font-bold text-slate-200 flex items-center space-x-2">
            <Cloud className="w-5 h-5 text-amber-400" />
            <span>Cloud & Infrastructure</span>
          </h3>

          <div
            onClick={onSelectCloudMisconfig}
            className="bg-gradient-to-br from-amber-950/40 via-slate-900 to-slate-950 border border-amber-900/50 hover:border-amber-500/60 p-6 rounded-2xl cursor-pointer transition-all shadow-xl group flex flex-col justify-between h-[230px]"
          >
            <div className="space-y-3">
              <div className="flex items-center space-x-2">
                <div className="p-2.5 bg-amber-500/10 text-amber-400 rounded-xl border border-amber-500/30">
                  <ShieldCheck className="w-6 h-6" />
                </div>
                <span className="px-2 py-0.5 text-[10px] font-bold bg-amber-500/20 text-amber-300 rounded border border-amber-500/30">
                  NEW
                </span>
              </div>
              <h4 className="text-base font-bold text-white group-hover:text-amber-300 transition-colors">
                Cloud Misconfigurations Database
              </h4>
              <p className="text-xs text-slate-300 leading-relaxed">
                Scan rules for AWS S3 public buckets, Kubernetes root pods, Docker sockets, and GCP IAM excessive privilege policies.
              </p>
            </div>

            <div className="pt-3 border-t border-amber-900/40 flex items-center justify-between text-xs font-bold text-amber-400">
              <span>Inspect Misconfig Rules</span>
              <ArrowRight className="w-4 h-4 group-hover:translate-x-1 transition-transform" />
            </div>
          </div>
        </div>

      </div>

    </div>
  );
};
