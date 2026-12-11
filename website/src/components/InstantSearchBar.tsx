import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  Search,
  Zap,
  X,
  CornerDownLeft,
  ArrowRight,
  ShieldAlert,
  Flame,
  AlertTriangle,
  AlertCircle,
  Info,
  Package,
  Hash,
  Terminal,
  ExternalLink,
  Clock,
  Sparkles
} from 'lucide-react';
import { AdvisoryData, InstantSearchResult, InstantSearchResponse } from '../types';

interface InstantSearchBarProps {
  searchQuery: string;
  onSearchChange: (query: string) => void;
  onSelectAdvisory: (advisory: AdvisoryData) => void;
  onSubmitSearch: () => void;
  onReset: () => void;
  instantGridFilter: boolean;
  onToggleInstantGridFilter: (enabled: boolean) => void;
  totalFilteredCount: number;
}

export const InstantSearchBar: React.FC<InstantSearchBarProps> = ({
  searchQuery,
  onSearchChange,
  onSelectAdvisory,
  onSubmitSearch,
  onReset,
  instantGridFilter,
  onToggleInstantGridFilter,
  totalFilteredCount
}) => {
  const [inputValue, setInputValue] = useState(searchQuery);
  const [isOpen, setIsOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [results, setResults] = useState<InstantSearchResult[]>([]);
  const [totalMatches, setTotalMatches] = useState(0);
  const [executionTime, setExecutionTime] = useState<number | null>(null);
  const [suggestions, setSuggestions] = useState<string[]>([]);
  const [selectedIndex, setSelectedIndex] = useState(-1);

  const containerRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const debounceTimerRef = useRef<NodeJS.Timeout | null>(null);

  // Sync external prop with local input
  useEffect(() => {
    setInputValue(searchQuery);
  }, [searchQuery]);

  // Global hotkey: '/' or 'Cmd+K' / 'Ctrl+K' focuses search
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (
        (e.key === '/' && document.activeElement?.tagName !== 'INPUT' && document.activeElement?.tagName !== 'TEXTAREA') ||
        ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k')
      ) {
        e.preventDefault();
        inputRef.current?.focus();
        inputRef.current?.select();
        setIsOpen(true);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  // Click outside listener
  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setIsOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  // Fetch instant search suggestions
  const fetchInstantSearch = useCallback(async (query: string) => {
    if (!query.trim()) {
      setResults([]);
      setTotalMatches(0);
      setExecutionTime(null);
      setSuggestions(['CVE-2023', 'openssl', 'Remote Code Execution', 'kernel', 'Privilege Escalation']);
      setLoading(false);
      return;
    }

    setLoading(true);
    try {
      const res = await fetch(`/api/search/instant?q=${encodeURIComponent(query)}&limit=8`);
      if (res.ok) {
        const data: InstantSearchResponse = await res.json();
        setResults(data.results || []);
        setTotalMatches(data.totalMatches || 0);
        setExecutionTime(data.executionTimeMs);
        setSuggestions(data.suggestions || []);
      }
    } catch (err) {
      console.warn('Instant search fetch failed', err);
    } finally {
      setLoading(false);
    }
  }, []);

  // Debounced input change handler
  const handleInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const val = e.target.value;
    setInputValue(val);
    setSelectedIndex(-1);
    setIsOpen(true);

    if (debounceTimerRef.current) {
      clearTimeout(debounceTimerRef.current);
    }

    debounceTimerRef.current = setTimeout(() => {
      fetchInstantSearch(val);
      if (instantGridFilter) {
        onSearchChange(val);
      }
    }, 120);
  };

  // Keyboard navigation within suggestions
  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (!isOpen) {
      if (e.key === 'ArrowDown') {
        setIsOpen(true);
        e.preventDefault();
      }
      return;
    }

    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setSelectedIndex((prev) => (prev < results.length - 1 ? prev + 1 : 0));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setSelectedIndex((prev) => (prev > 0 ? prev - 1 : results.length - 1));
    } else if (e.key === 'Enter') {
      e.preventDefault();
      if (selectedIndex >= 0 && results[selectedIndex]) {
        onSelectAdvisory(results[selectedIndex].advisory);
        setIsOpen(false);
      } else {
        // Commit search
        onSearchChange(inputValue);
        onSubmitSearch();
        setIsOpen(false);
      }
    } else if (e.key === 'Escape') {
      setIsOpen(false);
    }
  };

  const handleClear = () => {
    setInputValue('');
    onSearchChange('');
    setResults([]);
    setTotalMatches(0);
    onReset();
    inputRef.current?.focus();
  };

  const applyQueryShortcut = (shortcut: string) => {
    let newVal = '';
    if (shortcut.startsWith('#') || shortcut.startsWith('@') || shortcut.startsWith('pkg:') || shortcut.startsWith('cve:')) {
      newVal = shortcut;
    } else {
      newVal = shortcut;
    }
    setInputValue(newVal);
    onSearchChange(newVal);
    fetchInstantSearch(newVal);
    inputRef.current?.focus();
    setIsOpen(true);
  };

  const getSeverityBadge = (sev: string) => {
    const lower = (sev || '').toLowerCase();
    if (lower === 'critical') {
      return (
        <span className="inline-flex items-center space-x-1 px-1.5 py-0.5 rounded text-[10px] font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40">
          <Flame className="w-3 h-3 text-rose-400" />
          <span>Critical</span>
        </span>
      );
    }
    if (lower === 'important' || lower === 'high') {
      return (
        <span className="inline-flex items-center space-x-1 px-1.5 py-0.5 rounded text-[10px] font-bold bg-amber-500/20 text-amber-300 border border-amber-500/40">
          <AlertTriangle className="w-3 h-3 text-amber-400" />
          <span>Important</span>
        </span>
      );
    }
    if (lower === 'moderate' || lower === 'medium') {
      return (
        <span className="inline-flex items-center space-x-1 px-1.5 py-0.5 rounded text-[10px] font-bold bg-yellow-500/20 text-yellow-300 border border-yellow-500/40">
          <AlertCircle className="w-3 h-3 text-yellow-400" />
          <span>Moderate</span>
        </span>
      );
    }
    return (
      <span className="inline-flex items-center space-x-1 px-1.5 py-0.5 rounded text-[10px] font-bold bg-blue-500/20 text-blue-300 border border-blue-500/40">
        <Info className="w-3 h-3 text-blue-400" />
        <span>Low</span>
      </span>
    );
  };

  // Helper to highlight search term in text
  const highlightMatch = (text: string, term: string) => {
    if (!term || !text) return text;
    // Clean modifiers from term
    const clean = term.replace(/[#@]|pkg:|cve:|tag:|sev:/gi, '').trim();
    if (!clean) return text;

    const regex = new RegExp(`(${clean.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')})`, 'gi');
    const parts = text.split(regex);
    return parts.map((part, i) =>
      regex.test(part) ? (
        <mark key={i} className="bg-cyan-500/30 text-cyan-200 px-0.5 rounded font-bold">
          {part}
        </mark>
      ) : (
        part
      )
    );
  };

  return (
    <div ref={containerRef} className="relative w-full space-y-2">
      {/* Search Input Bar */}
      <div className="flex flex-col md:flex-row gap-2.5 items-stretch">
        <div className="relative flex-1 group">
          <div className="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none text-slate-400 group-focus-within:text-cyan-400 transition-colors">
            {loading ? (
              <div className="w-4 h-4 border-2 border-cyan-400 border-t-transparent rounded-full animate-spin" />
            ) : (
              <Search className="w-4 h-4" />
            )}
          </div>

          <input
            ref={inputRef}
            type="text"
            value={inputValue}
            onChange={handleInputChange}
            onFocus={() => {
              setIsOpen(true);
              if (!results.length && inputValue) {
                fetchInstantSearch(inputValue);
              }
            }}
            onKeyDown={handleKeyDown}
            placeholder="Instant Search: Type CVE-2023-*, package name, #rce, @critical, or keywords..."
            className="w-full pl-10 pr-24 py-2.5 bg-slate-950 border border-slate-800 rounded-xl text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500/40 transition-all font-mono"
          />

          {/* Right Action Icons in Input */}
          <div className="absolute inset-y-0 right-0 pr-2 flex items-center space-x-1.5">
            {inputValue && (
              <button
                type="button"
                onClick={handleClear}
                title="Clear query"
                className="p-1 text-slate-500 hover:text-slate-300 hover:bg-slate-800/80 rounded-md transition-colors"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}

            <div className="hidden sm:flex items-center space-x-1 px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 text-[10px] text-slate-400 font-mono">
              <span>⌘K</span>
            </div>
          </div>
        </div>

        {/* Action Controls */}
        <div className="flex items-center space-x-2">
          {/* Instant Search As-You-Type Mode Toggle */}
          <button
            type="button"
            onClick={() => {
              const next = !instantGridFilter;
              onToggleInstantGridFilter(next);
              if (next && inputValue) {
                onSearchChange(inputValue);
              }
            }}
            title={
              instantGridFilter
                ? 'Instant Search Active: Main grid automatically updates on every keystroke via in-memory engine'
                : 'Dropdown Preview Mode: Type to see instant suggestions; submit to filter main grid'
            }
            className={`px-3 py-2.5 rounded-xl text-xs font-semibold flex items-center space-x-1.5 transition-all border ${
              instantGridFilter
                ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/50 shadow-sm shadow-cyan-500/10'
                : 'bg-slate-900 text-slate-400 border-slate-800 hover:bg-slate-800 hover:text-slate-200'
            }`}
          >
            <Zap className={`w-3.5 h-3.5 ${instantGridFilter ? 'text-cyan-400 fill-cyan-400/30' : 'text-slate-500'}`} />
            <span className="hidden sm:inline">Instant Mode</span>
            <span
              className={`text-[9px] px-1.5 py-0.2 rounded font-mono uppercase ${
                instantGridFilter ? 'bg-cyan-950 text-cyan-300 border border-cyan-800' : 'bg-slate-950 text-slate-500'
              }`}
            >
              {instantGridFilter ? 'ON' : 'OFF'}
            </span>
          </button>

          <button
            type="button"
            onClick={() => {
              onSearchChange(inputValue);
              onSubmitSearch();
              setIsOpen(false);
            }}
            className="px-4 py-2.5 bg-blue-600 hover:bg-blue-500 text-white font-semibold text-xs rounded-xl shadow-lg shadow-blue-500/20 flex items-center space-x-1.5 transition-all"
          >
            <Search className="w-3.5 h-3.5" />
            <span>Search</span>
          </button>

          <button
            type="button"
            onClick={handleClear}
            className="px-3 py-2.5 bg-slate-900 hover:bg-slate-800 text-slate-400 hover:text-slate-200 font-medium text-xs rounded-xl border border-slate-800 transition-colors"
          >
            Reset
          </button>
        </div>
      </div>

      {/* Quick Search Syntax Chips */}
      <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-slate-400 pt-1">
        <span className="flex items-center space-x-1 text-slate-400 font-mono text-[10px] uppercase tracking-wider mr-1">
          <Terminal className="w-3 h-3 text-cyan-400" />
          <span>Quick queries:</span>
        </span>

        <button
          type="button"
          onClick={() => applyQueryShortcut('#RemoteCodeExecution')}
          className="px-2 py-0.5 rounded-md bg-slate-950 hover:bg-cyan-950/60 text-slate-300 hover:text-cyan-300 border border-slate-800 hover:border-cyan-500/40 font-mono text-[11px] transition-colors flex items-center space-x-1"
        >
          <Hash className="w-2.5 h-2.5 text-cyan-400" />
          <span>#RCE</span>
        </button>

        <button
          type="button"
          onClick={() => applyQueryShortcut('#PrivilegeEscalation')}
          className="px-2 py-0.5 rounded-md bg-slate-950 hover:bg-cyan-950/60 text-slate-300 hover:text-cyan-300 border border-slate-800 hover:border-cyan-500/40 font-mono text-[11px] transition-colors flex items-center space-x-1"
        >
          <Hash className="w-2.5 h-2.5 text-cyan-400" />
          <span>#PrivEsc</span>
        </button>

        <button
          type="button"
          onClick={() => applyQueryShortcut('@critical')}
          className="px-2 py-0.5 rounded-md bg-slate-950 hover:bg-rose-950/60 text-slate-300 hover:text-rose-300 border border-slate-800 hover:border-rose-500/40 font-mono text-[11px] transition-colors flex items-center space-x-1"
        >
          <Flame className="w-2.5 h-2.5 text-rose-400" />
          <span>@critical</span>
        </button>

        <button
          type="button"
          onClick={() => applyQueryShortcut('pkg:openssl')}
          className="px-2 py-0.5 rounded-md bg-slate-950 hover:bg-blue-950/60 text-slate-300 hover:text-blue-300 border border-slate-800 hover:border-blue-500/40 font-mono text-[11px] transition-colors flex items-center space-x-1"
        >
          <Package className="w-2.5 h-2.5 text-blue-400" />
          <span>pkg:openssl</span>
        </button>

        <button
          type="button"
          onClick={() => applyQueryShortcut('pkg:kernel')}
          className="px-2 py-0.5 rounded-md bg-slate-950 hover:bg-blue-950/60 text-slate-300 hover:text-blue-300 border border-slate-800 hover:border-blue-500/40 font-mono text-[11px] transition-colors flex items-center space-x-1"
        >
          <Package className="w-2.5 h-2.5 text-blue-400" />
          <span>pkg:kernel</span>
        </button>

        <button
          type="button"
          onClick={() => applyQueryShortcut('CVE-2023')}
          className="px-2 py-0.5 rounded-md bg-slate-950 hover:bg-amber-950/60 text-slate-300 hover:text-amber-300 border border-slate-800 hover:border-amber-500/40 font-mono text-[11px] transition-colors flex items-center space-x-1"
        >
          <ShieldAlert className="w-2.5 h-2.5 text-amber-400" />
          <span>CVE-2023</span>
        </button>

        {instantGridFilter && (
          <span className="ml-auto text-[10px] text-cyan-400/90 font-mono flex items-center space-x-1">
            <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-pulse" />
            <span>Reactive index sync active ({totalFilteredCount} matching)</span>
          </span>
        )}
      </div>

      {/* Floating Instant Search Dropdown Panel */}
      {isOpen && (
        <div className="absolute left-0 right-0 top-full mt-2 z-50 bg-slate-950/95 backdrop-blur-xl border border-slate-800/90 rounded-2xl shadow-2xl overflow-hidden divide-y divide-slate-800/80 animate-in fade-in slide-in-from-top-2 duration-150 max-h-[520px] flex flex-col">
          {/* Header Stats Bar */}
          <div className="px-4 py-2 bg-slate-900/80 flex items-center justify-between text-[11px] text-slate-400">
            <div className="flex items-center space-x-2">
              <span className="flex items-center space-x-1 font-semibold text-cyan-300">
                <Zap className="w-3.5 h-3.5 text-cyan-400 fill-cyan-400/20" />
                <span>Instant In-Memory Index</span>
              </span>
              <span className="text-slate-600">•</span>
              {executionTime !== null && (
                <span className="flex items-center space-x-1 font-mono text-slate-300">
                  <Clock className="w-3 h-3 text-slate-500" />
                  <span>{executionTime}ms</span>
                </span>
              )}
            </div>

            <div className="flex items-center space-x-2 font-mono text-[10px]">
              {totalMatches > 0 ? (
                <span className="text-slate-300">
                  Found <strong className="text-cyan-400">{totalMatches}</strong> match{totalMatches === 1 ? '' : 'es'}
                </span>
              ) : inputValue ? (
                <span className="text-slate-400">No matching advisories</span>
              ) : (
                <span className="text-slate-400">Search-as-you-type ready</span>
              )}
            </div>
          </div>

          {/* Results List */}
          <div className="overflow-y-auto flex-1 divide-y divide-slate-900">
            {results.length > 0 ? (
              results.map((item, index) => {
                const isSelected = index === selectedIndex;
                return (
                  <div
                    key={item.id}
                    onMouseEnter={() => setSelectedIndex(index)}
                    onClick={() => {
                      onSelectAdvisory(item.advisory);
                      setIsOpen(false);
                    }}
                    className={`p-3.5 transition-colors cursor-pointer flex flex-col gap-1.5 ${
                      isSelected
                        ? 'bg-slate-900/90 border-l-4 border-cyan-400 pl-3'
                        : 'hover:bg-slate-900/50 border-l-4 border-transparent'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center space-x-2 flex-wrap">
                        <span className="font-mono text-xs font-bold text-slate-200">
                          {highlightMatch(item.id, inputValue)}
                        </span>
                        {getSeverityBadge(item.severity)}
                        {item.os_dist && (
                          <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-900 text-slate-400 border border-slate-800">
                            {item.os_dist}
                          </span>
                        )}
                        <span className="text-[10px] px-1.5 py-0.5 rounded bg-cyan-950/40 text-cyan-400 border border-cyan-800/40 font-mono">
                          matched: {item.matchedField}
                        </span>
                      </div>

                      <div className="flex items-center space-x-1 text-slate-500 text-[10px]">
                        <span className="hidden sm:inline">Inspect</span>
                        <ArrowRight className="w-3 h-3 text-cyan-400" />
                      </div>
                    </div>

                    {/* Title */}
                    <div className="text-xs text-slate-300 font-medium line-clamp-1">
                      {highlightMatch(item.title, inputValue)}
                    </div>

                    {/* Matched Snippet context if not already obvious */}
                    {item.matchedSnippet && item.matchedField !== 'title' && (
                      <div className="text-[11px] text-slate-400 font-mono bg-slate-950/80 px-2 py-1 rounded border border-slate-900">
                        {highlightMatch(item.matchedSnippet, inputValue)}
                      </div>
                    )}

                    {/* CVEs & Packages Badges */}
                    <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                      {item.cves.map((cve) => (
                        <span
                          key={cve}
                          className="px-1.5 py-0.2 rounded text-[10px] font-mono bg-slate-900 text-slate-300 border border-slate-800"
                        >
                          {highlightMatch(cve, inputValue)}
                        </span>
                      ))}

                      {item.packages.slice(0, 3).map((pkg) => (
                        <span
                          key={pkg}
                          className="px-1.5 py-0.2 rounded text-[10px] font-mono bg-blue-950/30 text-blue-300 border border-blue-900/30 flex items-center space-x-1"
                        >
                          <Package className="w-2.5 h-2.5" />
                          <span>{highlightMatch(pkg, inputValue)}</span>
                        </span>
                      ))}

                      {item.vulnerabilityTags?.slice(0, 2).map((tag) => (
                        <span
                          key={tag}
                          className="px-1.5 py-0.2 rounded text-[10px] bg-purple-950/30 text-purple-300 border border-purple-900/30"
                        >
                          #{tag}
                        </span>
                      ))}
                    </div>
                  </div>
                );
              })
            ) : inputValue.trim() ? (
              <div className="p-8 text-center space-y-3">
                <AlertCircle className="w-8 h-8 text-slate-500 mx-auto" />
                <div className="text-sm font-semibold text-slate-300">
                  No direct matches for "{inputValue}"
                </div>
                <p className="text-xs text-slate-500 max-w-sm mx-auto">
                  Try searching by package name like <code className="text-cyan-400">openssl</code>, CVE prefix like{' '}
                  <code className="text-cyan-400">CVE-2023</code>, or severity tag like{' '}
                  <code className="text-cyan-400">@critical</code>.
                </p>
                {suggestions.length > 0 && (
                  <div className="pt-2 flex flex-wrap items-center justify-center gap-1.5">
                    <span className="text-[10px] text-slate-400">Suggestions:</span>
                    {suggestions.map((s) => (
                      <button
                        key={s}
                        type="button"
                        onClick={() => applyQueryShortcut(s)}
                        className="px-2 py-0.5 rounded bg-slate-900 hover:bg-slate-800 text-xs text-cyan-300 border border-slate-800"
                      >
                        {s}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            ) : (
              <div className="p-6 space-y-3">
                <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 flex items-center space-x-1.5">
                  <Sparkles className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Popular Security Queries (Zero Latency)</span>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1">
                  {suggestions.map((s) => (
                    <button
                      key={s}
                      type="button"
                      onClick={() => applyQueryShortcut(s)}
                      className="p-2.5 rounded-xl bg-slate-900/70 hover:bg-slate-800 border border-slate-800/80 text-left transition-colors flex items-center justify-between group"
                    >
                      <span className="font-mono text-xs text-slate-300 group-hover:text-cyan-300">{s}</span>
                      <CornerDownLeft className="w-3 h-3 text-slate-600 group-hover:text-cyan-400" />
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Footer Controls & Keyboard Navigation Hints */}
          <div className="px-4 py-2.5 bg-slate-950/90 flex flex-wrap items-center justify-between gap-2 text-[10px] text-slate-400 border-t border-slate-800">
            <div className="flex items-center space-x-3 font-mono">
              <span className="flex items-center space-x-1">
                <kbd className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-300">↑↓</kbd>
                <span>navigate</span>
              </span>
              <span className="flex items-center space-x-1">
                <kbd className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-300">↵</kbd>
                <span>select / search</span>
              </span>
              <span className="flex items-center space-x-1">
                <kbd className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-300">esc</kbd>
                <span>close</span>
              </span>
            </div>

            {totalMatches > 0 && (
              <button
                type="button"
                onClick={() => {
                  onSearchChange(inputValue);
                  onSubmitSearch();
                  setIsOpen(false);
                }}
                className="text-cyan-400 hover:text-cyan-300 font-semibold flex items-center space-x-1 hover:underline"
              >
                <span>View all {totalMatches} in grid</span>
                <ArrowRight className="w-3 h-3" />
              </button>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
