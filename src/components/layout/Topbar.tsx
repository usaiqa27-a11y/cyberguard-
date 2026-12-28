import React, { useState } from 'react';
import { useAuth } from '../../context/AuthContext';
import { useTheme } from '../../context/ThemeContext';
import { apiClient } from '../../api/client';
import { Shield, Moon, Sun, Menu, LogOut, Sliders, ChevronDown } from 'lucide-react';

interface TopbarProps {
  onToggleSidebar: () => void;
  onOpenWeightsModal: () => void;
}

export const Topbar: React.FC<TopbarProps> = ({ onToggleSidebar, onOpenWeightsModal }) => {
  const { user, logout } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const [userDropdownOpen, setUserDropdownOpen] = useState(false);

  return (
    <header className="sticky top-0 z-30 h-16 bg-white/80 dark:bg-dark-surface/80 backdrop-blur-md border-b border-slate-200 dark:border-dark-border px-4 lg:px-6 flex items-center justify-between">
      <div className="flex items-center gap-3">
        <button
          onClick={onToggleSidebar}
          className="p-2 rounded-lg text-slate-500 hover:text-slate-700 dark:text-slate-400 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-dark-card transition-colors lg:hidden"
          aria-label="Toggle navigation menu"
        >
          <Menu className="w-5 h-5" />
        </button>

        <div className="flex items-center gap-2.5">
          <div className="relative flex items-center justify-center p-2 rounded-xl bg-cyan-500/10 text-cyan-500 border border-cyan-500/30">
            <Shield className="w-5 h-5" />
            <span className="absolute top-1 right-1 w-2 h-2 rounded-full bg-cyan-400 animate-ping" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="text-base font-extrabold tracking-tight text-slate-900 dark:text-white">
                Cyber<span className="text-cyan-500">Guard</span>
              </span>
              <span className="text-[10px] font-bold uppercase tracking-wider px-1.5 py-0.5 rounded bg-cyan-500/10 text-cyan-500 dark:text-cyan-400 border border-cyan-500/20">
                v2.4 AI
              </span>
            </div>
            <span className="text-[11px] text-slate-400 hidden sm:inline-block">
              Continuous Threat & Risk Assessment
            </span>
          </div>
        </div>
      </div>

      <div className="flex items-center gap-2 sm:gap-3">
        {/* Connection Mode Badge */}
        <span
          className={`hidden sm:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[10px] font-bold uppercase tracking-wider border ${
            apiClient.isMock
              ? 'bg-amber-500/10 text-amber-500 border-amber-500/30'
              : 'bg-emerald-500/10 text-emerald-500 border-emerald-500/30'
          }`}
          title={apiClient.isMock ? 'Using local browser mock data' : `Connected to ${apiClient.baseUrl}`}
        >
          <span
            className={`w-1.5 h-1.5 rounded-full ${
              apiClient.isMock ? 'bg-amber-500' : 'bg-emerald-500 animate-pulse'
            }`}
          />
          {apiClient.isMock ? 'Mock Mode' : 'Live API'}
        </span>

        {/* Risk Weights button */}
        <button
          onClick={onOpenWeightsModal}
          className="hidden md:flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-dark-card border border-slate-200 dark:border-dark-border transition-colors"
          title="Configure Risk Scoring Weights"
        >
          <Sliders className="w-3.5 h-3.5 text-cyan-500" />
          <span>Weights Config</span>
        </button>

        {/* Theme toggle */}
        <button
          onClick={toggleTheme}
          className="p-2 rounded-lg text-slate-500 hover:text-slate-700 dark:text-slate-400 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-dark-card border border-transparent hover:border-slate-200 dark:hover:border-dark-border transition-colors"
          aria-label={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
        >
          {theme === 'dark' ? (
            <Sun className="w-4 h-4 text-amber-400" />
          ) : (
            <Moon className="w-4 h-4 text-slate-600" />
          )}
        </button>

        {/* User profile dropdown */}
        {user && (
          <div className="relative">
            <button
              onClick={() => setUserDropdownOpen(!userDropdownOpen)}
              className="flex items-center gap-2.5 p-1.5 rounded-lg hover:bg-slate-100 dark:hover:bg-dark-card border border-transparent hover:border-slate-200 dark:hover:border-dark-border transition-colors select-none"
              aria-expanded={userDropdownOpen}
              aria-label="User menu"
            >
              <img
                src={user.avatarUrl || `https://api.dicebear.com/7.x/identicon/svg?seed=${user.email}`}
                alt={user.name}
                className="w-8 h-8 rounded-full border border-cyan-500/30 object-cover"
              />
              <div className="hidden sm:block text-left text-xs">
                <p className="font-semibold text-slate-900 dark:text-slate-100 leading-tight">
                  {user.name}
                </p>
                <p className="text-[10px] text-slate-400 truncate max-w-[120px]">
                  {user.role}
                </p>
              </div>
              <ChevronDown className="w-3.5 h-3.5 text-slate-400 hidden sm:block" />
            </button>

            {userDropdownOpen && (
              <div
                className="absolute right-0 mt-2 w-56 rounded-xl bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border shadow-xl py-2 z-50 text-xs animate-fadeIn"
                onMouseLeave={() => setUserDropdownOpen(false)}
              >
                <div className="px-3.5 py-2 border-b border-slate-100 dark:border-dark-border">
                  <p className="font-semibold text-slate-900 dark:text-slate-100">{user.name}</p>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate">{user.email}</p>
                </div>

                <button
                  onClick={() => {
                    setUserDropdownOpen(false);
                    onOpenWeightsModal();
                  }}
                  className="w-full flex items-center gap-2 px-3.5 py-2 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-dark-card text-left transition-colors md:hidden"
                >
                  <Sliders className="w-4 h-4 text-cyan-500" />
                  <span>Configure Weights</span>
                </button>

                <button
                  onClick={() => {
                    setUserDropdownOpen(false);
                    logout();
                  }}
                  className="w-full flex items-center gap-2 px-3.5 py-2 text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-500/10 text-left transition-colors"
                >
                  <LogOut className="w-4 h-4" />
                  <span>Sign Out</span>
                </button>
              </div>
            )}
          </div>
        )}
      </div>
    </header>
  );
};
