import React, { useEffect, useRef, useState } from 'react';
import * as d3 from 'd3';
import { Grid, Flame, Info, Filter, ArrowRight } from 'lucide-react';

interface HeatmapCell {
  year: string;
  severity: string;
  count: number;
}

interface HeatmapData {
  years: string[];
  severities: string[];
  cells: HeatmapCell[];
  maxCount: number;
}

interface D3ImpactHeatmapProps {
  onSelectFilter?: (year: string, severity: string) => void;
}

export const D3ImpactHeatmap: React.FC<D3ImpactHeatmapProps> = ({ onSelectFilter }) => {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [data, setData] = useState<HeatmapData | null>(null);
  const [hoveredCell, setHoveredCell] = useState<{ year: string; severity: string; count: number } | null>(null);
  const [loading, setLoading] = useState<boolean>(true);

  useEffect(() => {
    fetchHeatmapData();
  }, []);

  const fetchHeatmapData = async () => {
    try {
      const res = await fetch('/api/stats/impact-heatmap');
      const json = await res.json();
      setData(json);
    } catch (e) {
      console.error('Failed to load heatmap data', e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!data || !svgRef.current || data.cells.length === 0) return;

    const svg = d3.select(svgRef.current);
    svg.selectAll('*').remove();

    const margin = { top: 30, right: 30, bottom: 50, left: 100 };
    const width = 680 - margin.left - margin.right;
    const height = 260 - margin.top - margin.bottom;

    const g = svg
      .attr('viewBox', `0 0 680 260`)
      .append('g')
      .attr('transform', `translate(${margin.left},${margin.top})`);

    // X Scale: Years
    const xScale = d3
      .scaleBand()
      .range([0, width])
      .domain(data.years)
      .padding(0.08);

    // Y Scale: Severities
    const yScale = d3
      .scaleBand()
      .range([0, height])
      .domain(data.severities)
      .padding(0.08);

    // Color scale: Dark Slate to Bright Cyan & Crimson
    const colorScale = d3
      .scaleSequential()
      .interpolator(d3.interpolateRgb('#091328', '#f43f5e'))
      .domain([0, data.maxCount || 1]);

    // X Axis
    g.append('g')
      .attr('transform', `translate(0, ${height})`)
      .call(d3.axisBottom(xScale).tickSize(0))
      .selectAll('text')
      .attr('fill', '#94a3b8')
      .attr('font-size', '11px')
      .attr('font-weight', 'bold')
      .attr('font-family', 'ui-monospace, monospace')
      .attr('dy', '1.2em');

    // Y Axis
    g.append('g')
      .call(d3.axisLeft(yScale).tickSize(0))
      .selectAll('text')
      .attr('fill', '#e2e8f0')
      .attr('font-size', '11px')
      .attr('font-weight', 'bold')
      .attr('dx', '-0.5em');

    // Remove axis lines
    g.selectAll('.domain').remove();

    // Render Heatmap Grid Cells
    g.selectAll('rect')
      .data(data.cells)
      .enter()
      .append('rect')
      .attr('x', d => xScale(d.year) || 0)
      .attr('y', d => yScale(d.severity) || 0)
      .attr('rx', 6)
      .attr('ry', 6)
      .attr('width', xScale.bandwidth())
      .attr('height', yScale.bandwidth())
      .attr('fill', d => (d.count === 0 ? '#0a0f1d' : colorScale(d.count)))
      .attr('stroke', '#1e293b')
      .attr('stroke-width', 1)
      .attr('cursor', 'pointer')
      .style('opacity', 0)
      .on('mouseover', function (event, d) {
        d3.select(this).attr('stroke', '#06b6d4').attr('stroke-width', 2);
        setHoveredCell(d);
      })
      .on('mouseout', function () {
        d3.select(this).attr('stroke', '#1e293b').attr('stroke-width', 1);
        setHoveredCell(null);
      })
      .on('click', function (event, d) {
        if (onSelectFilter) {
          onSelectFilter(d.year, d.severity);
        }
      })
      .transition()
      .duration(500)
      .delay((d, i) => i * 15)
      .style('opacity', 1);

    // Cell Text Labels (Value count)
    g.selectAll('.cell-text')
      .data(data.cells)
      .enter()
      .append('text')
      .attr('x', d => (xScale(d.year) || 0) + xScale.bandwidth() / 2)
      .attr('y', d => (yScale(d.severity) || 0) + yScale.bandwidth() / 2)
      .attr('text-anchor', 'middle')
      .attr('dominant-baseline', 'central')
      .attr('fill', d => (d.count > data.maxCount * 0.5 ? '#ffffff' : '#94a3b8'))
      .attr('font-size', '10px')
      .attr('font-weight', 'bold')
      .attr('font-family', 'ui-monospace, monospace')
      .attr('pointer-events', 'none')
      .text(d => (d.count > 0 ? d.count : ''));

  }, [data]);

  if (loading) {
    return (
      <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-6 text-center text-xs text-slate-400">
        Generating D3 Impact Heatmap...
      </div>
    );
  }

  return (
    <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-6 space-y-4 shadow-xl">
      
      {/* Title */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800 pb-3">
        <div className="flex items-center space-x-2">
          <Grid className="w-5 h-5 text-rose-500" />
          <h3 className="text-sm font-bold text-slate-100">D3 Vulnerability Impact Heatmap</h3>
        </div>
        <div className="text-xs text-slate-400 font-mono flex items-center space-x-2">
          <span>Distribution across CVSS Severity & Release Date</span>
        </div>
      </div>

      {/* SVG Container */}
      <div className="overflow-x-auto flex justify-center bg-slate-950 p-4 rounded-xl border border-slate-800/80">
        <svg ref={svgRef} className="w-full max-w-[680px] h-[260px]" />
      </div>

      {/* Interactive Tooltip Status Bar */}
      <div className="p-3 bg-slate-950 rounded-xl border border-slate-800 flex items-center justify-between text-xs">
        {hoveredCell ? (
          <div className="flex items-center space-x-3 text-cyan-300 font-mono">
            <span className="font-bold text-white">Year {hoveredCell.year}</span>
            <span>•</span>
            <span className="font-bold text-rose-400">{hoveredCell.severity} Severity</span>
            <span>•</span>
            <span className="font-bold text-cyan-400">{hoveredCell.count} Vulnerabilities</span>
          </div>
        ) : (
          <span className="text-slate-500 text-xs italic">
            Click or hover over any heatmap cell to inspect vulnerability density by year and severity
          </span>
        )}

        <div className="flex items-center space-x-2 text-[11px] text-slate-400">
          <span>Intensity Scale:</span>
          <div className="flex items-center space-x-1">
            <span className="w-3 h-3 rounded bg-[#091328] border border-slate-800" title="0" />
            <span className="w-3 h-3 rounded bg-[#6b1e38]" />
            <span className="w-3 h-3 rounded bg-[#b91c1c]" />
            <span className="w-3 h-3 rounded bg-[#f43f5e]" title="Max" />
          </div>
        </div>
      </div>

    </div>
  );
};
