import React, { useEffect, useRef, useState } from 'react';
import * as d3 from 'd3';
import { ShieldAlert, Cpu, Lock, Globe, Key, UserCheck, Activity } from 'lucide-react';

interface CvssD3VisualizerProps {
  vectorString?: string;
  severity?: string;
}

export interface ParsedCvss {
  vectorString: string;
  attackVector: { code: string; label: string; score: number; description: string; color: string };
  attackComplexity: { code: string; label: string; score: number; description: string; color: string };
  privilegesRequired: { code: string; label: string; score: number; description: string; color: string };
  userInteraction: { code: string; label: string; score: number; description: string; color: string };
  confidentiality: { code: string; label: string; score: number; description: string; color: string };
  integrity: { code: string; label: string; score: number; description: string; color: string };
  availability: { code: string; label: string; score: number; description: string; color: string };
}

export function parseCvssVector(vector?: string, fallbackSeverity: string = 'Important'): ParsedCvss {
  let vStr = vector || '';
  if (!vStr || !vStr.includes('AV:')) {
    // Generate standard CVSS vector string based on severity if vector is missing
    const sev = (fallbackSeverity || 'Important').toLowerCase();
    if (sev === 'critical') {
      vStr = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
    } else if (sev === 'important' || sev === 'high') {
      vStr = 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:L';
    } else if (sev === 'moderate' || sev === 'medium') {
      vStr = 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L';
    } else {
      vStr = 'CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N';
    }
  }

  const parts: Record<string, string> = {};
  vStr.split('/').forEach(p => {
    const [k, v] = p.split(':');
    if (k && v) parts[k] = v;
  });

  // AV: Attack Vector
  const avMap: Record<string, any> = {
    N: { code: 'N', label: 'Network', score: 1.0, description: 'Remotely exploitable over public internet without network barriers.', color: '#f43f5e' },
    A: { code: 'A', label: 'Adjacent Network', score: 0.75, description: 'Exploitable over local subnets, Bluetooth, or wireless range.', color: '#f97316' },
    L: { code: 'L', label: 'Local Shell', score: 0.55, description: 'Requires local console, SSH, or shell execution access.', color: '#eab308' },
    P: { code: 'P', label: 'Physical Access', score: 0.2, description: 'Requires physical device manipulation or hardware tap.', color: '#3b82f6' }
  };

  // AC: Attack Complexity
  const acMap: Record<string, any> = {
    L: { code: 'L', label: 'Low (Easy)', score: 1.0, description: 'No specialized conditions; repeatable automated exploit script.', color: '#f43f5e' },
    H: { code: 'H', label: 'High (Complex)', score: 0.35, description: 'Requires precise timing, race condition, or target environment prep.', color: '#3b82f6' }
  };

  // PR: Privileges Required
  const prMap: Record<string, any> = {
    N: { code: 'N', label: 'None (Unauthenticated)', score: 1.0, description: 'No credentials or user account required to execute flaw.', color: '#f43f5e' },
    L: { code: 'L', label: 'Low Privileges', score: 0.6, description: 'Requires standard non-privileged user account access.', color: '#f97316' },
    H: { code: 'H', label: 'High Privileges (Admin)', score: 0.25, description: 'Requires administrative / root access rights.', color: '#3b82f6' }
  };

  // UI: User Interaction
  const uiMap: Record<string, any> = {
    N: { code: 'N', label: 'None (Automated)', score: 1.0, description: 'Exploit succeeds automatically without user interaction.', color: '#f43f5e' },
    R: { code: 'R', label: 'Required (User Click)', score: 0.5, description: 'Requires victim to click link or open corrupted file.', color: '#eab308' }
  };

  // C, I, A: Impacts
  const impactMap: Record<string, any> = {
    H: { code: 'H', label: 'High', score: 1.0, color: '#f43f5e' },
    L: { code: 'L', label: 'Low', score: 0.5, color: '#eab308' },
    N: { code: 'N', label: 'None', score: 0.0, color: '#64748b' }
  };

  return {
    vectorString: vStr,
    attackVector: avMap[parts['AV']] || avMap['N'],
    attackComplexity: acMap[parts['AC']] || acMap['L'],
    privilegesRequired: prMap[parts['PR']] || prMap['N'],
    userInteraction: uiMap[parts['UI']] || uiMap['N'],
    confidentiality: impactMap[parts['C']] || impactMap['H'],
    integrity: impactMap[parts['I']] || impactMap['H'],
    availability: impactMap[parts['A']] || impactMap['H']
  };
}

export const CvssD3Visualizer: React.FC<CvssD3VisualizerProps> = ({ vectorString, severity }) => {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [hoveredMetric, setHoveredMetric] = useState<string | null>(null);

  const cvss = parseCvssVector(vectorString, severity);

  useEffect(() => {
    if (!svgRef.current) return;

    // Clear previous SVG content
    const svg = d3.select(svgRef.current);
    svg.selectAll('*').remove();

    const width = 360;
    const height = 280;
    const radius = Math.min(width, height) / 2 - 35;
    const centerX = width / 2;
    const centerY = height / 2;

    const g = svg
      .attr('viewBox', `0 0 ${width} ${height}`)
      .append('g')
      .attr('transform', `translate(${centerX}, ${centerY})`);

    // Dimensions for radar chart
    const features = [
      { name: 'Attack Vector', value: cvss.attackVector.score, label: cvss.attackVector.label, color: cvss.attackVector.color },
      { name: 'Exploit Complexity', value: cvss.attackComplexity.score, label: cvss.attackComplexity.label, color: cvss.attackComplexity.color },
      { name: 'Privilege Required', value: cvss.privilegesRequired.score, label: cvss.privilegesRequired.label, color: cvss.privilegesRequired.color },
      { name: 'User Interaction', value: cvss.userInteraction.score, label: cvss.userInteraction.label, color: cvss.userInteraction.color },
      { name: 'Confidentiality', value: cvss.confidentiality.score, label: cvss.confidentiality.label, color: cvss.confidentiality.color },
      { name: 'System Integrity', value: cvss.integrity.score, label: cvss.integrity.label, color: cvss.integrity.color }
    ];

    const angleSlice = (Math.PI * 2) / features.length;

    // Background concentric circles
    const levels = [0.25, 0.5, 0.75, 1.0];
    levels.forEach(level => {
      g.append('circle')
        .attr('r', radius * level)
        .attr('fill', 'none')
        .attr('stroke', '#1e293b')
        .attr('stroke-width', 1)
        .attr('stroke-dasharray', '2,2');
    });

    // Axis Lines
    features.forEach((f, i) => {
      const angle = angleSlice * i - Math.PI / 2;
      const x = radius * Math.cos(angle);
      const y = radius * Math.sin(angle);

      g.append('line')
        .attr('x1', 0)
        .attr('y1', 0)
        .attr('x2', x)
        .attr('y2', y)
        .attr('stroke', '#334155')
        .attr('stroke-width', 1);

      // Axis Labels
      const labelX = (radius + 20) * Math.cos(angle);
      const labelY = (radius + 20) * Math.sin(angle);

      g.append('text')
        .attr('x', labelX)
        .attr('y', labelY)
        .attr('text-anchor', 'middle')
        .attr('dominant-baseline', 'central')
        .attr('fill', '#94a3b8')
        .attr('font-size', '9px')
        .attr('font-weight', 'bold')
        .text(f.name);
    });

    // Radar polygon coordinates
    const points: [number, number][] = features.map((f, i) => {
      const angle = angleSlice * i - Math.PI / 2;
      return [radius * f.value * Math.cos(angle), radius * f.value * Math.sin(angle)];
    });

    const lineGenerator = d3.line<[number, number]>().curve(d3.curveLinearClosed);
    const pathData = lineGenerator(points);

    // SVG Gradient for polygon fill
    const defs = svg.append('defs');
    const gradient = defs
      .append('radialGradient')
      .attr('id', 'cvss-radar-grad')
      .attr('cx', '50%')
      .attr('cy', '50%')
      .attr('r', '50%');

    gradient.append('stop').attr('offset', '0%').attr('stop-color', '#38bdf8').attr('stop-opacity', 0.6);
    gradient.append('stop').attr('offset', '100%').attr('stop-color', '#f43f5e').attr('stop-opacity', 0.2);

    // Render Radar Filled Polygon
    if (pathData) {
      g.append('path')
        .datum(points)
        .attr('d', pathData)
        .attr('fill', 'url(#cvss-radar-grad)')
        .attr('stroke', '#38bdf8')
        .attr('stroke-width', 2.5)
        .style('opacity', 0)
        .transition()
        .duration(600)
        .style('opacity', 0.95);
    }

    // Interactive Radar Data Circles / Nodes
    features.forEach((f, i) => {
      const angle = angleSlice * i - Math.PI / 2;
      const x = radius * f.value * Math.cos(angle);
      const y = radius * f.value * Math.sin(angle);

      g.append('circle')
        .attr('cx', x)
        .attr('cy', y)
        .attr('r', 5)
        .attr('fill', f.color)
        .attr('stroke', '#ffffff')
        .attr('stroke-width', 1.5)
        .attr('cursor', 'pointer')
        .on('mouseover', function () {
          d3.select(this).transition().duration(150).attr('r', 8);
          setHoveredMetric(`${f.name}: ${f.label}`);
        })
        .on('mouseout', function () {
          d3.select(this).transition().duration(150).attr('r', 5);
          setHoveredMetric(null);
        });
    });

  }, [vectorString, severity]);

  return (
    <div className="bg-slate-950 p-5 rounded-2xl border border-slate-800 space-y-4 shadow-xl">
      
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800/80 pb-3">
        <div className="flex items-center space-x-2">
          <Activity className="w-5 h-5 text-cyan-400" />
          <h3 className="text-sm font-bold text-slate-100">D3 CVSS Vector & Attack Requirement Matrix</h3>
        </div>
        <span className="font-mono text-xs text-cyan-300 bg-slate-900 px-2.5 py-1 rounded border border-slate-800">
          {cvss.vectorString}
        </span>
      </div>

      {/* Main Grid: D3 SVG Chart + Interactive Metric Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-5 items-center">
        
        {/* D3 Radar Chart */}
        <div className="relative flex flex-col items-center justify-center bg-slate-900/60 p-2 rounded-xl border border-slate-800">
          <svg ref={svgRef} className="w-full max-w-[340px] h-[260px]" />
          <div className="h-5 text-[11px] font-mono text-cyan-400 font-semibold text-center">
            {hoveredMetric ? `Hovered Metric: ${hoveredMetric}` : 'Hover nodes to inspect vector metrics'}
          </div>
        </div>

        {/* Breakdown Metric Cards */}
        <div className="space-y-2.5">
          
          {/* Attack Vector */}
          <div className="p-3 bg-slate-900/80 rounded-xl border border-slate-800 space-y-1">
            <div className="flex items-center justify-between text-xs">
              <span className="text-slate-400 font-semibold flex items-center space-x-1.5">
                <Globe className="w-3.5 h-3.5 text-rose-400" />
                <span>Attack Vector (AV)</span>
              </span>
              <span className="font-bold px-2 py-0.5 rounded text-[11px] border" style={{ color: cvss.attackVector.color, borderColor: `${cvss.attackVector.color}40`, backgroundColor: `${cvss.attackVector.color}15` }}>
                {cvss.attackVector.label}
              </span>
            </div>
            <p className="text-[11px] text-slate-400 leading-snug">{cvss.attackVector.description}</p>
          </div>

          {/* Attack Complexity */}
          <div className="p-3 bg-slate-900/80 rounded-xl border border-slate-800 space-y-1">
            <div className="flex items-center justify-between text-xs">
              <span className="text-slate-400 font-semibold flex items-center space-x-1.5">
                <Cpu className="w-3.5 h-3.5 text-amber-400" />
                <span>Attack Complexity (AC)</span>
              </span>
              <span className="font-bold px-2 py-0.5 rounded text-[11px] border" style={{ color: cvss.attackComplexity.color, borderColor: `${cvss.attackComplexity.color}40`, backgroundColor: `${cvss.attackComplexity.color}15` }}>
                {cvss.attackComplexity.label}
              </span>
            </div>
            <p className="text-[11px] text-slate-400 leading-snug">{cvss.attackComplexity.description}</p>
          </div>

          {/* Privileges Required */}
          <div className="p-3 bg-slate-900/80 rounded-xl border border-slate-800 space-y-1">
            <div className="flex items-center justify-between text-xs">
              <span className="text-slate-400 font-semibold flex items-center space-x-1.5">
                <Key className="w-3.5 h-3.5 text-indigo-400" />
                <span>Privileges Required (PR)</span>
              </span>
              <span className="font-bold px-2 py-0.5 rounded text-[11px] border" style={{ color: cvss.privilegesRequired.color, borderColor: `${cvss.privilegesRequired.color}40`, backgroundColor: `${cvss.privilegesRequired.color}15` }}>
                {cvss.privilegesRequired.label}
              </span>
            </div>
            <p className="text-[11px] text-slate-400 leading-snug">{cvss.privilegesRequired.description}</p>
          </div>

          {/* User Interaction */}
          <div className="p-3 bg-slate-900/80 rounded-xl border border-slate-800 space-y-1">
            <div className="flex items-center justify-between text-xs">
              <span className="text-slate-400 font-semibold flex items-center space-x-1.5">
                <UserCheck className="w-3.5 h-3.5 text-cyan-400" />
                <span>User Interaction (UI)</span>
              </span>
              <span className="font-bold px-2 py-0.5 rounded text-[11px] border" style={{ color: cvss.userInteraction.color, borderColor: `${cvss.userInteraction.color}40`, backgroundColor: `${cvss.userInteraction.color}15` }}>
                {cvss.userInteraction.label}
              </span>
            </div>
            <p className="text-[11px] text-slate-400 leading-snug">{cvss.userInteraction.description}</p>
          </div>

        </div>

      </div>

    </div>
  );
};
