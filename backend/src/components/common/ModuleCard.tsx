import React from 'react';
import { Link } from 'react-router-dom';
import { ScoreGauge } from './ScoreGauge';
import { RiskBadge } from './RiskBadge';
import { getRiskLevel } from '../../lib/riskEngine';
import { ArrowUpRight } from 'lucide-react';

interface ModuleCardProps {
  id: string;
  title: string;
  description: string;
  icon: React.ReactNode;
  score: number;
  weightPercent: number;
  route: string;
  lastCheckedLabel?: string;
  statusText?: string;
}

export const ModuleCard: React.FC<ModuleCardProps> = ({
  title,
  description,
  icon,
  score,
  weightPercent,
  route,
  lastCheckedLabel = 'Recent',
  statusText,
}) => {
  const riskLevel = getRiskLevel(score);

  return (
    <div className="relative group bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-5 shadow-sm hover:shadow-md hover:border-cyan-500/40 dark:hover:border-cyan-500/40 transition-all duration-200 flex flex-col justify-between">
      <div>
        <div className="flex items-start justify-between gap-3 mb-3">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-lg bg-cyan-500/10 text-cyan-600 dark:text-cyan-400 border border-cyan-500/20">
              {icon}
            </div>
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100 group-hover:text-cyan-600 dark:group-hover:text-cyan-400 transition-colors">
                {title}
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Weight: <span className="font-medium text-slate-700 dark:text-slate-300">{weightPercent}%</span>
              </p>
            </div>
          </div>
          <RiskBadge level={riskLevel} size="sm" showIcon={false} />
        </div>

        <p className="text-xs text-slate-600 dark:text-slate-400 line-clamp-2 mb-4 leading-relaxed">
          {description}
        </p>

        <div className="flex items-center justify-between bg-slate-50 dark:bg-dark-bg/60 border border-slate-100 dark:border-dark-border/60 rounded-lg p-3">
          <div>
            <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400 dark:text-slate-500 block mb-0.5">
              Health Score
            </span>
            <span className="text-sm font-semibold text-slate-800 dark:text-slate-200">
              {statusText || (score >= 80 ? 'Optimal Protection' : score >= 60 ? 'Needs Attention' : 'Vulnerable')}
            </span>
            <span className="text-[10px] text-slate-400 block mt-0.5">
              Assessed {lastCheckedLabel}
            </span>
          </div>
          <ScoreGauge score={score} size="sm" />
        </div>
      </div>

      <div className="mt-4 pt-3 border-t border-slate-100 dark:border-dark-border/50 flex items-center justify-between">
        <Link
          to={route}
          className="inline-flex items-center gap-1.5 text-xs font-semibold text-cyan-600 dark:text-cyan-400 hover:text-cyan-700 dark:hover:text-cyan-300 transition-colors"
        >
          <span>Run Analyzer</span>
          <ArrowUpRight className="w-3.5 h-3.5" />
        </Link>
      </div>
    </div>
  );
};
