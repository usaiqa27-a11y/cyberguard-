import React from 'react';
import { NavLink } from 'react-router-dom';
import {
  LayoutDashboard,
  KeyRound,
  GlobeLock,
  MailWarning,
  ClipboardCheck,
  Binary,
  Cpu,
  ShieldAlert,
  History,
  BookOpen,
  ChevronLeft,
  ChevronRight,
  Sliders,
} from 'lucide-react';

interface SidebarProps {
  isOpen: boolean;
  onCloseMobile: () => void;
  isCollapsed: boolean;
  onToggleCollapse: () => void;
  onOpenWeightsModal: () => void;
}

export const Sidebar: React.FC<SidebarProps> = ({
  isOpen,
  onCloseMobile,
  isCollapsed,
  onToggleCollapse,
  onOpenWeightsModal,
}) => {
  const navGroups = [
    {
      group: 'Core Assessment',
      items: [
        { label: 'Dashboard', path: '/dashboard', icon: <LayoutDashboard className="w-4 h-4" /> },
        { label: 'Password Analyzer', path: '/analyzer/password', icon: <KeyRound className="w-4 h-4" /> },
        { label: 'URL / Phishing', path: '/analyzer/url', icon: <GlobeLock className="w-4 h-4" /> },
        { label: 'Email Threat Scanner', path: '/analyzer/email', icon: <MailWarning className="w-4 h-4" /> },
        { label: 'Security Practices', path: '/practices', icon: <ClipboardCheck className="w-4 h-4" /> },
      ],
    },
    {
      group: 'Interactive Labs',
      items: [
        { label: 'Crypto & Hash Lab', path: '/crypto-lab', icon: <Binary className="w-4 h-4" /> },
        { label: 'ML Model Lab', path: '/ml-lab', icon: <Cpu className="w-4 h-4" /> },
        { label: 'Login Anomaly View', path: '/login-activity', icon: <ShieldAlert className="w-4 h-4" /> },
      ],
    },
    {
      group: 'Management & Intel',
      items: [
        { label: 'Assessment History', path: '/history', icon: <History className="w-4 h-4" /> },
        { label: 'Security Resources', path: '/resources', icon: <BookOpen className="w-4 h-4" /> },
      ],
    },
  ];

  return (
    <>
      {/* Mobile backdrop */}
      {isOpen && (
        <div
          className="fixed inset-0 z-40 bg-slate-950/50 backdrop-blur-xs lg:hidden"
          onClick={onCloseMobile}
        />
      )}

      {/* Sidebar aside element */}
      <aside
        className={`fixed top-0 bottom-0 left-0 z-40 bg-white dark:bg-dark-surface border-r border-slate-200 dark:border-dark-border transition-all duration-300 flex flex-col justify-between pt-16 ${
          isOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'
        } ${isCollapsed ? 'lg:w-20' : 'w-64'}`}
      >
        <div className="flex-1 overflow-y-auto py-4 px-3 space-y-6">
          {navGroups.map((grp, gIdx) => (
            <div key={gIdx} className="space-y-1">
              {!isCollapsed && (
                <p className="px-3 text-[10px] font-bold uppercase tracking-wider text-slate-400 dark:text-slate-500 mb-2">
                  {grp.group}
                </p>
              )}
              {grp.items.map(item => (
                <NavLink
                  key={item.path}
                  to={item.path}
                  onClick={onCloseMobile}
                  className={({ isActive }) =>
                    `flex items-center gap-3 px-3 py-2.5 rounded-lg text-xs font-medium transition-all group ${
                      isActive
                        ? 'bg-cyan-500/10 text-cyan-600 dark:text-cyan-400 font-semibold border-r-2 border-cyan-500 rounded-r-none'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200 hover:bg-slate-50 dark:hover:bg-dark-card'
                    } ${isCollapsed ? 'justify-center px-0' : ''}`
                  }
                  title={isCollapsed ? item.label : undefined}
                >
                  <span className="shrink-0 group-hover:scale-110 transition-transform">
                    {item.icon}
                  </span>
                  {!isCollapsed && <span className="truncate">{item.label}</span>}
                </NavLink>
              ))}
            </div>
          ))}
        </div>

        {/* Bottom controls */}
        <div className="p-3 border-t border-slate-200 dark:border-dark-border space-y-1">
          <button
            onClick={onOpenWeightsModal}
            className={`w-full flex items-center gap-3 px-3 py-2 rounded-lg text-xs font-medium text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-dark-card transition-colors ${
              isCollapsed ? 'justify-center px-0' : ''
            }`}
            title="Configure Risk Weights"
          >
            <Sliders className="w-4 h-4 text-cyan-500 shrink-0" />
            {!isCollapsed && <span>Engine Weights</span>}
          </button>

          {/* Desktop collapse toggle */}
          <button
            onClick={onToggleCollapse}
            className="w-full hidden lg:flex items-center justify-center p-2 rounded-lg text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 hover:bg-slate-50 dark:hover:bg-dark-card transition-colors"
            aria-label={isCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            {isCollapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
          </button>
        </div>
      </aside>
    </>
  );
};
