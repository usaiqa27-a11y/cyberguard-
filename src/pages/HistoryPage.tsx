import React, { useState, useEffect, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { apiClient } from '../api/client';
import { AssessmentRecord, RiskLevel } from '../lib/riskEngine';
import { RiskBadge } from '../components/common/RiskBadge';
import { ScoreGauge } from '../components/common/ScoreGauge';
import { useToast } from '../context/ToastContext';
import {
  History as HistoryIcon,
  Search,
  Filter,
  Trash2,
  ChevronDown,
  ChevronUp,
  Download,
  Calendar,
  KeyRound,
  GlobeLock,
  MailWarning,
  ClipboardCheck,
  CheckCircle2,
} from 'lucide-react';

export const HistoryPage: React.FC = () => {
  const { showToast } = useToast();
  const navigate = useNavigate();

  const [records, setRecords] = useState<AssessmentRecord[]>([]);
  const [searchTerm, setSearchTerm] = useState('');
  const [riskFilter, setRiskFilter] = useState<'ALL' | RiskLevel>('ALL');
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  const fetchHistory = async () => {
    setIsLoading(true);
    try {
      const data = await apiClient.risk.getHistory();
      setRecords(data);
    } catch (err) {
      console.error('Failed to load assessment history', err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchHistory();
  }, []);

  const handleDelete = async (id: string, e: React.MouseEvent) => {
    e.stopPropagation();
    try {
      await apiClient.risk.deleteHistory(id);
      setRecords(prev => prev.filter(r => r.id !== id));
      showToast('Assessment record deleted from history.', 'info');
    } catch (err: any) {
      showToast(err?.message || 'Failed to delete assessment record.', 'error');
    }
  };

  const handleExportJson = () => {
    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(records, null, 2));
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute('href', dataStr);
    downloadAnchor.setAttribute('download', `cyberguard_assessments_${Date.now()}.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
    showToast('Exported assessment history to JSON.', 'success');
  };

  const filteredRecords = useMemo(() => {
    return records.filter(r => {
      if (riskFilter !== 'ALL' && r.riskLevel !== riskFilter) return false;
      if (searchTerm.trim()) {
        const term = searchTerm.toLowerCase();
        const matchesId = r.id.toLowerCase().includes(term);
        const matchesDate = new Date(r.timestamp).toLocaleString().toLowerCase().includes(term);
        if (!matchesId && !matchesDate) return false;
      }
      return true;
    });
  }, [records, riskFilter, searchTerm]);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5 mb-1">
            <div className="p-2 rounded-lg bg-cyan-500/10 text-cyan-500 border border-cyan-500/20">
              <HistoryIcon className="w-5 h-5" />
            </div>
            <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
              Cybersecurity Assessment History
            </h1>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Audit log of past evaluations, composite scoring trends, and remediation outcomes.
          </p>
        </div>

        <button
          onClick={handleExportJson}
          disabled={records.length === 0}
          className="flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-lg border border-slate-200 dark:border-dark-border bg-white dark:bg-dark-surface hover:bg-slate-50 dark:hover:bg-dark-card transition-colors disabled:opacity-40"
        >
          <Download className="w-3.5 h-3.5 text-cyan-500" />
          <span>Export History JSON</span>
        </button>
      </div>

      {/* Filter and Search Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-4 shadow-sm">
        <div className="relative max-w-xs w-full">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            placeholder="Search by ID or timestamp..."
            value={searchTerm}
            onChange={e => setSearchTerm(e.target.value)}
            className="w-full pl-9 pr-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-dark-border bg-slate-50 dark:bg-dark-bg focus:outline-none focus:ring-2 focus:ring-cyan-500"
          />
        </div>

        <div className="flex items-center gap-1.5 flex-wrap text-xs">
          <span className="font-semibold text-slate-400 flex items-center gap-1 mr-1">
            <Filter className="w-3.5 h-3.5" /> Risk Filter:
          </span>
          {(['ALL', 'Low', 'Moderate', 'High', 'Critical'] as const).map(rf => (
            <button
              key={rf}
              onClick={() => setRiskFilter(rf)}
              className={`px-2.5 py-1 text-xs font-semibold rounded-md border transition-colors ${
                riskFilter === rf
                  ? 'bg-cyan-500 text-white border-cyan-500'
                  : 'border-slate-200 dark:border-dark-border text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-dark-card'
              }`}
            >
              {rf}
            </button>
          ))}
        </div>
      </div>

      {/* Assessment Accordion List */}
      {isLoading ? (
        <div className="p-12 text-center text-xs text-slate-400 animate-pulse">
          Loading past assessments...
        </div>
      ) : filteredRecords.length === 0 ? (
        <div className="p-8 text-center border-2 border-dashed border-slate-200 dark:border-dark-border rounded-xl text-slate-400 text-xs">
          No matching assessment logs found.
        </div>
      ) : (
        <div className="space-y-3">
          {filteredRecords.map(rec => {
            const isExpanded = expandedId === rec.id;

            return (
              <div
                key={rec.id}
                className="bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl overflow-hidden shadow-xs transition-all"
              >
                {/* Accordion Header */}
                <div
                  onClick={() => setExpandedId(isExpanded ? null : rec.id)}
                  className="p-4 sm:p-5 flex items-center justify-between gap-4 cursor-pointer hover:bg-slate-50/50 dark:hover:bg-dark-card/50 transition-colors"
                >
                  <div className="flex items-center gap-4">
                    <ScoreGauge score={rec.compositeScore} size="sm" />
                    <div>
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-mono font-bold text-xs text-slate-900 dark:text-slate-100">
                          {rec.id}
                        </span>
                        <RiskBadge level={rec.riskLevel} size="sm" />
                      </div>
                      <p className="text-[11px] text-slate-400 flex items-center gap-1.5 mt-1">
                        <Calendar className="w-3.5 h-3.5" />
                        {new Date(rec.timestamp).toLocaleString()}
                      </p>
                    </div>
                  </div>

                  <div className="flex items-center gap-3">
                    <button
                      onClick={e => handleDelete(rec.id, e)}
                      className="p-1.5 text-slate-400 hover:text-rose-500 transition-colors"
                      title="Delete assessment"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                    {isExpanded ? (
                      <ChevronUp className="w-4 h-4 text-slate-400" />
                    ) : (
                      <ChevronDown className="w-4 h-4 text-slate-400" />
                    )}
                  </div>
                </div>

                {/* Expanded Details Panel */}
                {isExpanded && (
                  <div className="p-5 border-t border-slate-100 dark:border-dark-border/60 bg-slate-50/40 dark:bg-dark-bg/60 space-y-4 text-xs">
                    <div>
                      <h4 className="font-semibold text-slate-700 dark:text-slate-300 uppercase tracking-wider text-[10px] mb-2">
                        Vector Breakdown Scores
                      </h4>
                      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-center">
                        <div className="p-3 rounded-lg bg-white dark:bg-dark-card border border-slate-200 dark:border-dark-border">
                          <span className="text-[10px] uppercase font-bold text-slate-400 flex items-center justify-center gap-1">
                            <KeyRound className="w-3 h-3 text-cyan-500" /> Password
                          </span>
                          <span className="text-base font-bold font-mono text-slate-800 dark:text-slate-100 mt-1 block">
                            {rec.moduleScores.password}/100
                          </span>
                        </div>
                        <div className="p-3 rounded-lg bg-white dark:bg-dark-card border border-slate-200 dark:border-dark-border">
                          <span className="text-[10px] uppercase font-bold text-slate-400 flex items-center justify-center gap-1">
                            <GlobeLock className="w-3 h-3 text-cyan-500" /> URL Phishing
                          </span>
                          <span className="text-base font-bold font-mono text-slate-800 dark:text-slate-100 mt-1 block">
                            {rec.moduleScores.url}/100
                          </span>
                        </div>
                        <div className="p-3 rounded-lg bg-white dark:bg-dark-card border border-slate-200 dark:border-dark-border">
                          <span className="text-[10px] uppercase font-bold text-slate-400 flex items-center justify-center gap-1">
                            <MailWarning className="w-3 h-3 text-cyan-500" /> Email Threat
                          </span>
                          <span className="text-base font-bold font-mono text-slate-800 dark:text-slate-100 mt-1 block">
                            {rec.moduleScores.email}/100
                          </span>
                        </div>
                        <div className="p-3 rounded-lg bg-white dark:bg-dark-card border border-slate-200 dark:border-dark-border">
                          <span className="text-[10px] uppercase font-bold text-slate-400 flex items-center justify-center gap-1">
                            <ClipboardCheck className="w-3 h-3 text-cyan-500" /> Practices
                          </span>
                          <span className="text-base font-bold font-mono text-slate-800 dark:text-slate-100 mt-1 block">
                            {rec.moduleScores.practices}/100
                          </span>
                        </div>
                      </div>
                    </div>

                    {rec.recommendations && rec.recommendations.length > 0 && (
                      <div>
                        <h4 className="font-semibold text-slate-700 dark:text-slate-300 uppercase tracking-wider text-[10px] mb-2">
                          Recommendations at Time of Assessment
                        </h4>
                        <div className="space-y-2">
                          {rec.recommendations.map(r => (
                            <div
                              key={r.id}
                              className="p-3 rounded-lg border border-slate-200 dark:border-dark-border bg-white dark:bg-dark-card flex items-start gap-2"
                            >
                              <span className="text-[10px] font-bold uppercase px-1.5 py-0.5 rounded border bg-slate-100 dark:bg-dark-bg text-slate-500 shrink-0 mt-0.5">
                                {r.severity}
                              </span>
                              <div>
                                <p className="font-semibold text-slate-800 dark:text-slate-200">{r.title}</p>
                                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                                  {r.description}
                                </p>
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
