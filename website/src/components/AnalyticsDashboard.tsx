import React from 'react';
import { AdvisoryStats } from '../types';
import { D3ImpactHeatmap } from './D3ImpactHeatmap';
import {
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Legend
} from 'recharts';
import { ShieldAlert, Cpu, Activity, BarChart2, Server, PackageCheck, AlertTriangle, TrendingUp } from 'lucide-react';

interface AnalyticsDashboardProps {
  stats: AdvisoryStats | null;
  onFilterHeatmapCell?: (year: string, severity: string) => void;
}

const SEVERITY_COLORS: Record<string, string> = {
  Critical: '#f43f5e',
  Important: '#f97316',
  Moderate: '#eab308',
  Low: '#3b82f6',
  Unknown: '#64748b'
};

export const AnalyticsDashboard: React.FC<AnalyticsDashboardProps> = ({ stats, onFilterHeatmapCell }) => {
  if (!stats) {
    return (
      <div className="py-12 text-center text-slate-400 text-sm">
        Loading analytics metrics...
      </div>
    );
  }

  const severityData = Object.entries(stats.severityCount)
    .filter(([_, value]) => value > 0)
    .map(([name, value]) => ({ name, value }));

  const osData = Object.entries(stats.osDistribution)
    .map(([name, value]) => ({ name, value }))
    .sort((a, b) => b.value - a.value);

  const topPackagesData = stats.topPackages;
  const monthlyTrendData = stats.monthlyTrend || [];

  const criticalCount = stats.severityCount['Critical'] || 0;
  const criticalRatio = stats.totalAdvisories > 0 ? ((criticalCount / stats.totalAdvisories) * 100).toFixed(1) : '0';

  return (
    <div className="space-y-6 animate-in fade-in duration-300">
      
      {/* Overview Cards Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 relative overflow-hidden shadow-lg">
          <div className="flex items-center justify-between mb-2">
            <span className="text-xs font-semibold text-slate-400">Total Advisories Indexed</span>
            <div className="p-2 bg-blue-500/10 text-cyan-400 rounded-lg">
              <Activity className="w-4 h-4" />
            </div>
          </div>
          <div className="text-2xl font-black text-white">{stats.totalAdvisories.toLocaleString()}</div>
          <p className="text-[11px] text-slate-500 mt-1">Across all registered repositories</p>
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 relative overflow-hidden shadow-lg">
          <div className="flex items-center justify-between mb-2">
            <span className="text-xs font-semibold text-slate-400">Critical Threat Share</span>
            <div className="p-2 bg-rose-500/10 text-rose-400 rounded-lg">
              <AlertTriangle className="w-4 h-4" />
            </div>
          </div>
          <div className="text-2xl font-black text-rose-400">{criticalRatio}%</div>
          <p className="text-[11px] text-slate-500 mt-1">{criticalCount} Critical vulnerabilities requiring urgent fix</p>
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 relative overflow-hidden shadow-lg">
          <div className="flex items-center justify-between mb-2">
            <span className="text-xs font-semibold text-slate-400">Unique CVE Records</span>
            <div className="p-2 bg-indigo-500/10 text-indigo-400 rounded-lg">
              <Cpu className="w-4 h-4" />
            </div>
          </div>
          <div className="text-2xl font-black text-indigo-300">{stats.uniqueCveCount.toLocaleString()}</div>
          <p className="text-[11px] text-slate-500 mt-1">Total linked Common Vulnerabilities & Exposures</p>
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 relative overflow-hidden shadow-lg">
          <div className="flex items-center justify-between mb-2">
            <span className="text-xs font-semibold text-slate-400">Target Packages Tracked</span>
            <div className="p-2 bg-emerald-500/10 text-emerald-400 rounded-lg">
              <PackageCheck className="w-4 h-4" />
            </div>
          </div>
          <div className="text-2xl font-black text-emerald-300">{topPackagesData.length > 0 ? topPackagesData[0].name : 'N/A'}</div>
          <p className="text-[11px] text-slate-500 mt-1">Most frequently patched RPM component</p>
        </div>

      </div>

      {/* Monthly Security Advisory Volume Trend Chart (Recharts) */}
      {monthlyTrendData.length > 0 && (
        <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-6 shadow-xl space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800 pb-3">
            <div className="flex items-center space-x-2">
              <TrendingUp className="w-5 h-5 text-cyan-400" />
              <h3 className="text-sm font-bold text-slate-100">Monthly Volume of New Security Advisories (Past 12 Months)</h3>
            </div>
            <span className="text-xs font-mono text-slate-400">Recharts Area Trend Engine</span>
          </div>

          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={monthlyTrendData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <defs>
                  <linearGradient id="totalVolumeGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.8} />
                    <stop offset="95%" stopColor="#06b6d4" stopOpacity={0.0} />
                  </linearGradient>
                  <linearGradient id="criticalVolumeGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.8} />
                    <stop offset="95%" stopColor="#f43f5e" stopOpacity={0.0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="month" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#090d16', borderColor: '#1e293b', borderRadius: '12px', fontSize: '12px' }}
                  itemStyle={{ color: '#f3f4f6' }}
                />
                <Legend />
                <Area type="monotone" dataKey="count" name="Total Advisories" stroke="#06b6d4" strokeWidth={2.5} fillOpacity={1} fill="url(#totalVolumeGrad)" />
                <Area type="monotone" dataKey="critical" name="Critical Severity" stroke="#f43f5e" strokeWidth={2} fillOpacity={1} fill="url(#criticalVolumeGrad)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}

      {/* D3 Impact Heatmap Feature */}
      <D3ImpactHeatmap onSelectFilter={onFilterHeatmapCell} />

      {/* Charts Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        
        {/* Severity Breakdown Pie Chart */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-6 shadow-xl">
          <div className="flex items-center space-x-2 mb-4">
            <ShieldAlert className="w-5 h-5 text-cyan-400" />
            <h3 className="text-sm font-bold text-slate-100">Advisory Severity Distribution</h3>
          </div>

          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={severityData}
                  cx="50%"
                  cy="50%"
                  innerRadius={60}
                  outerRadius={90}
                  paddingAngle={5}
                  dataKey="value"
                  label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
                >
                  {severityData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={SEVERITY_COLORS[entry.name] || '#64748b'} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{ backgroundColor: '#090d16', borderColor: '#1e293b', borderRadius: '8px', fontSize: '12px' }}
                  itemStyle={{ color: '#f3f4f6' }}
                />
                <Legend />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Top Target Packages Bar Chart */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-6 shadow-xl">
          <div className="flex items-center space-x-2 mb-4">
            <BarChart2 className="w-5 h-5 text-indigo-400" />
            <h3 className="text-sm font-bold text-slate-100">Most Frequently Affected Software Packages</h3>
          </div>

          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={topPackagesData} layout="vertical" margin={{ left: 20, right: 20 }}>
                <XAxis type="number" stroke="#64748b" fontSize={11} />
                <YAxis dataKey="name" type="category" stroke="#94a3b8" fontSize={11} width={100} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#090d16', borderColor: '#1e293b', borderRadius: '8px', fontSize: '12px' }}
                  itemStyle={{ color: '#38bdf8' }}
                />
                <Bar dataKey="count" fill="#38bdf8" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

      </div>

      {/* OS Distribution Bar Chart */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-6 shadow-xl">
        <div className="flex items-center space-x-2 mb-4">
          <Server className="w-5 h-5 text-cyan-400" />
          <h3 className="text-sm font-bold text-slate-100">Advisories per Linux Distribution & Release</h3>
        </div>

        <div className="h-60">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={osData}>
              <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
              <YAxis stroke="#64748b" fontSize={12} />
              <Tooltip
                contentStyle={{ backgroundColor: '#090d16', borderColor: '#1e293b', borderRadius: '8px', fontSize: '12px' }}
                itemStyle={{ color: '#818cf8' }}
              />
              <Bar dataKey="value" fill="#818cf8" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

    </div>
  );
};
