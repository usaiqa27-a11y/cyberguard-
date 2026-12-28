import React from 'react';
import { getRiskLevel, getRiskColorClass } from '../../lib/riskEngine';

interface ScoreGaugeProps {
  score: number; // 0 to 100
  size?: 'sm' | 'md' | 'lg' | 'xl';
  label?: string;
  sublabel?: string;
  showRiskBadge?: boolean;
}

export const ScoreGauge: React.FC<ScoreGaugeProps> = ({
  score,
  size = 'lg',
  label,
  sublabel,
  showRiskBadge = false,
}) => {
  const safeScore = Math.max(0, Math.min(100, Math.round(score)));
  const riskLevel = getRiskLevel(safeScore);
  const riskColor = getRiskColorClass(riskLevel);

  const dimensionMap = {
    sm: { size: 64, stroke: 6, fontSize: 'text-base font-bold', subText: 'text-[9px]' },
    md: { size: 100, stroke: 8, fontSize: 'text-2xl font-bold', subText: 'text-xs' },
    lg: { size: 160, stroke: 12, fontSize: 'text-4xl font-extrabold', subText: 'text-xs' },
    xl: { size: 210, stroke: 15, fontSize: 'text-5xl font-extrabold', subText: 'text-sm' },
  };

  const { size: dim, stroke, fontSize, subText } = dimensionMap[size];
  const radius = (dim - stroke) / 2;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (safeScore / 100) * circumference;

  return (
    <div
      className="flex flex-col items-center justify-center select-none"
      role="progressbar"
      aria-valuenow={safeScore}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-label={label || `Cybersecurity Score: ${safeScore} out of 100, ${riskLevel} Risk`}
    >
      <div className="relative flex items-center justify-center" style={{ width: dim, height: dim }}>
        {/* Glow ambient background in dark mode */}
        <div
          className="absolute inset-0 rounded-full blur-xl opacity-20 pointer-events-none transition-all duration-700"
          style={{ backgroundColor: riskColor.hex }}
        />

        <svg width={dim} height={dim} className="transform -rotate-90">
          {/* Background track circle */}
          <circle
            cx={dim / 2}
            cy={dim / 2}
            r={radius}
            stroke="currentColor"
            strokeWidth={stroke}
            fill="transparent"
            className="text-slate-200 dark:text-slate-800"
          />
          {/* Animated active score progress arc */}
          <circle
            cx={dim / 2}
            cy={dim / 2}
            r={radius}
            stroke={riskColor.hex}
            strokeWidth={stroke}
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            strokeLinecap="round"
            fill="transparent"
            className="transition-all duration-1000 ease-out"
          />
        </svg>

        {/* Center score readout */}
        <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
          <span className={`tracking-tight ${fontSize} text-slate-900 dark:text-slate-100`}>
            {safeScore}
          </span>
          <span className={`text-slate-500 dark:text-slate-400 font-medium ${subText}`}>
            {size === 'sm' ? '' : '/ 100'}
          </span>
        </div>
      </div>

      {(label || showRiskBadge || sublabel) && (
        <div className="mt-3 text-center">
          {label && (
            <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-200">{label}</h4>
          )}
          {showRiskBadge && (
            <div className="mt-1">
              <span
                className={`inline-block text-xs font-semibold px-2.5 py-0.5 rounded-full border ${riskColor.badge}`}
              >
                {riskLevel} Risk
              </span>
            </div>
          )}
          {sublabel && (
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{sublabel}</p>
          )}
        </div>
      )}
    </div>
  );
};
