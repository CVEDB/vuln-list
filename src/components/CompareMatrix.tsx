import React from 'react';
import { AdvisoryData } from '../types';
import { Layers, X, ShieldAlert, Package, Download, ExternalLink } from 'lucide-react';

interface CompareMatrixProps {
  selectedAdvisories: AdvisoryData[];
  onRemoveFromCompare: (advisory: AdvisoryData) => void;
  onClearAll: () => void;
  onSelectAdvisory: (adv: AdvisoryData) => void;
}

export const CompareMatrix: React.FC<CompareMatrixProps> = ({
  selectedAdvisories,
  onRemoveFromCompare,
  onClearAll,
  onSelectAdvisory
}) => {
  if (selectedAdvisories.length === 0) {
    return (
      <div className="py-16 text-center space-y-4 bg-slate-900/40 border border-slate-800 rounded-2xl">
        <div className="w-16 h-16 bg-slate-800/80 rounded-2xl flex items-center justify-center mx-auto text-cyan-400">
          <Layers className="w-8 h-8" />
        </div>
        <div className="space-y-1">
          <h3 className="text-base font-bold text-slate-200">No Advisories Selected for Matrix Comparison</h3>
          <p className="text-xs text-slate-400 max-w-md mx-auto">
            Click the compare icon (<Layers className="w-3.5 h-3.5 inline text-cyan-400" />) on any advisory card in the Explorer tab to add up to 4 advisories here for side-by-side analysis.
          </p>
        </div>
      </div>
    );
  }

  const handleExportSbom = () => {
    const a = document.createElement('a');
    a.href = '/api/export/sbom';
    a.download = 'cvedb-vulnerabilities-sbom.json';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
  };

  return (
    <div className="space-y-6 animate-in fade-in duration-300">
      
      {/* Header bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 bg-slate-900/80 border border-slate-800 p-4 rounded-xl">
        <div className="flex items-center space-x-2">
          <Layers className="w-5 h-5 text-cyan-400" />
          <div>
            <h2 className="text-base font-bold text-slate-100">Advisory Side-by-Side Matrix</h2>
            <p className="text-xs text-slate-400">Comparing {selectedAdvisories.length} security advisories</p>
          </div>
        </div>

        <div className="flex items-center space-x-2">
          <button
            onClick={handleExportSbom}
            className="px-3.5 py-1.5 bg-cyan-600/20 hover:bg-cyan-600/30 text-cyan-300 border border-cyan-500/40 rounded-lg text-xs font-semibold flex items-center space-x-1.5 transition-colors"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export CycloneDX SBOM</span>
          </button>
          <button
            onClick={onClearAll}
            className="px-3.5 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg text-xs font-medium transition-colors"
          >
            Clear Selection
          </button>
        </div>
      </div>

      {/* Comparison Table */}
      <div className="overflow-x-auto rounded-2xl border border-slate-800 bg-slate-900/60 shadow-2xl">
        <table className="w-full text-left text-xs border-collapse">
          <thead className="bg-slate-950 text-slate-300 border-b border-slate-800 font-mono">
            <tr>
              <th className="p-4 w-40 bg-slate-950/80 border-r border-slate-800 font-sans font-bold">
                Attribute
              </th>
              {selectedAdvisories.map((adv) => (
                <th key={adv.updateinfo_id} className="p-4 min-w-[240px] border-r border-slate-800/80 last:border-r-0">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="font-bold text-cyan-400 text-sm">{adv.updateinfo_id}</div>
                      <div className="text-slate-300 font-sans font-normal line-clamp-1 mt-0.5">{adv.title}</div>
                    </div>
                    <button
                      onClick={() => onRemoveFromCompare(adv)}
                      className="p-1 hover:bg-slate-800 rounded text-slate-400 hover:text-white"
                      title="Remove"
                    >
                      <X className="w-4 h-4" />
                    </button>
                  </div>
                </th>
              ))}
            </tr>
          </thead>

          <tbody className="divide-y divide-slate-800/60 text-slate-300">
            {/* Severity */}
            <tr>
              <td className="p-4 font-semibold text-slate-400 bg-slate-950/40 border-r border-slate-800">
                Severity
              </td>
              {selectedAdvisories.map((adv) => (
                <td key={adv.updateinfo_id} className="p-4 border-r border-slate-800/60">
                  <span className="px-2.5 py-1 rounded bg-rose-500/10 text-rose-400 border border-rose-500/30 font-semibold inline-flex items-center space-x-1">
                    <ShieldAlert className="w-3.5 h-3.5" />
                    <span>{adv.severity || 'Unspecified'}</span>
                  </span>
                </td>
              ))}
            </tr>

            {/* OS Distro */}
            <tr>
              <td className="p-4 font-semibold text-slate-400 bg-slate-950/40 border-r border-slate-800">
                OS Distribution
              </td>
              {selectedAdvisories.map((adv) => (
                <td key={adv.updateinfo_id} className="p-4 border-r border-slate-800/60 font-mono text-cyan-300">
                  {adv.os_dist || 'AlmaLinux'}
                </td>
              ))}
            </tr>

            {/* CVE Count & IDs */}
            <tr>
              <td className="p-4 font-semibold text-slate-400 bg-slate-950/40 border-r border-slate-800">
                Associated CVEs
              </td>
              {selectedAdvisories.map((adv) => (
                <td key={adv.updateinfo_id} className="p-4 border-r border-slate-800/60">
                  {adv.cves && adv.cves.length > 0 ? (
                    <div className="flex flex-wrap gap-1">
                      {adv.cves.map((c) => (
                        <span key={c} className="px-2 py-0.5 bg-slate-950 border border-slate-800 font-mono text-[11px] text-cyan-300 rounded">
                          {c}
                        </span>
                      ))}
                    </div>
                  ) : (
                    <span className="text-slate-500">None linked</span>
                  )}
                </td>
              ))}
            </tr>

            {/* Affected Packages */}
            <tr>
              <td className="p-4 font-semibold text-slate-400 bg-slate-950/40 border-r border-slate-800">
                Affected RPM Packages
              </td>
              {selectedAdvisories.map((adv) => (
                <td key={adv.updateinfo_id} className="p-4 border-r border-slate-800/60 font-mono">
                  {adv.pkglist?.packages && adv.pkglist.packages.length > 0 ? (
                    <div className="space-y-1 max-h-40 overflow-y-auto pr-1">
                      {adv.pkglist.packages.map((p, idx) => (
                        <div key={idx} className="text-[11px] bg-slate-950/80 p-1.5 rounded border border-slate-800">
                          <span className="text-white font-bold">{p.name}</span>{' '}
                          <span className="text-cyan-400">{p.version}</span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <span className="text-slate-500">No package details</span>
                  )}
                </td>
              ))}
            </tr>

            {/* Actions */}
            <tr>
              <td className="p-4 font-semibold text-slate-400 bg-slate-950/40 border-r border-slate-800">
                Action
              </td>
              {selectedAdvisories.map((adv) => (
                <td key={adv.updateinfo_id} className="p-4 border-r border-slate-800/60">
                  <button
                    onClick={() => onSelectAdvisory(adv)}
                    className="w-full py-2 bg-blue-600/20 hover:bg-blue-600/30 text-cyan-300 border border-blue-500/40 rounded-lg text-xs font-semibold flex items-center justify-center space-x-1 transition-colors"
                  >
                    <span>Full Details</span>
                    <ExternalLink className="w-3.5 h-3.5" />
                  </button>
                </td>
              ))}
            </tr>
          </tbody>
        </table>
      </div>

    </div>
  );
};
