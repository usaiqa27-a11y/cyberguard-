import React from 'react';
import { AlertCircle, AlertTriangle, Info, CheckCircle2 } from 'lucide-react';

export interface IndicatorItem {
  id: string;
  label: string;
  severity: 'critical' | 'high' | 'warning' | 'info';
  description: string;
  impactScore?: number;
}

interface IndicatorListProps {
  indicators: IndicatorItem[];
  emptyMessage?: string;
}

export const IndicatorList: React.FC<IndicatorListProps> = ({
  indicators,
  emptyMessage = 'No risk indicators detected. All safety checks passed.',
}) => {
  if (indicators.length === 0) {
    return (
      <div className="flex items-center gap-3 p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-400">
        <CheckCircle2 className="w-5 h-5 shrink-0 text-emerald-400" />
        <p className="text-sm font-medium">{emptyMessage}</p>
      </div>
    );
  }

  return (
    <div className="space-y-2.5">
      {indicators.map(item => {
        let badgeColor = 'bg-slate-500/10 text-slate-400 border-slate-500/30';
        let icon = <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />;

        if (item.severity === 'critical') {
          badgeColor = 'bg-rose-500/10 text-rose-400 border-rose-500/30';
          icon = <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />;
        } else if (item.severity === 'high') {
          badgeColor = 'bg-orange-500/10 text-orange-400 border-orange-500/30';
          icon = <AlertTriangle className="w-4 h-4 text-orange-400 shrink-0 mt-0.5" />;
        } else if (item.severity === 'warning') {
          badgeColor = 'bg-amber-500/10 text-amber-400 border-amber-500/30';
          icon = <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />;
        }

        return (
          <div
            key={item.id}
            className="flex items-start gap-3 p-3.5 rounded-lg border border-slate-200 dark:border-dark-border bg-slate-50/50 dark:bg-dark-card hover:border-slate-300 dark:hover:border-slate-700 transition-colors"
          >
            {icon}
            <div className="flex-1 min-w-0">
              <div className="flex items-center justify-between gap-2 mb-1 flex-wrap">
                <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {item.label}
                </span>
                <div className="flex items-center gap-2">
                  {item.impactScore !== undefined && (
                    <span className="text-[11px] font-mono font-medium text-slate-500 dark:text-slate-400">
                      -{item.impactScore} pts
                    </span>
                  )}
                  <span
                    className={`text-[10px] uppercase font-bold tracking-wider px-2 py-0.5 rounded-full border ${badgeColor}`}
                  >
                    {item.severity}
                  </span>
                </div>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                {item.description}
              </p>
            </div>
          </div>
        );
      })}
    </div>
  );
};
