import React from 'react';
import { RiskLevel, getRiskColorClass } from '../../lib/riskEngine';
import { ShieldCheck, ShieldAlert, AlertTriangle, AlertOctagon } from 'lucide-react';

interface RiskBadgeProps {
  level: RiskLevel;
  size?: 'sm' | 'md' | 'lg';
  showIcon?: boolean;
}

export const RiskBadge: React.FC<RiskBadgeProps> = ({
  level,
  size = 'md',
  showIcon = true,
}) => {
  const colors = getRiskColorClass(level);

  let icon = <ShieldCheck className="w-3.5 h-3.5" />;
  if (level === 'Moderate') icon = <AlertTriangle className="w-3.5 h-3.5" />;
  if (level === 'High') icon = <ShieldAlert className="w-3.5 h-3.5" />;
  if (level === 'Critical') icon = <AlertOctagon className="w-3.5 h-3.5" />;

  const sizeClasses = {
    sm: 'text-xs px-2 py-0.5 gap-1',
    md: 'text-xs px-2.5 py-1 gap-1.5 font-semibold',
    lg: 'text-sm px-3.5 py-1.5 gap-2 font-bold tracking-wide',
  };

  return (
    <span
      className={`inline-flex items-center rounded-full border shadow-sm ${colors.badge} ${sizeClasses[size]}`}
      role="status"
      aria-label={`Risk Level: ${level}`}
    >
      {showIcon && icon}
      <span>{level} Risk</span>
    </span>
  );
};
