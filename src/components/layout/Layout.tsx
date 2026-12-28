import React, { useState } from 'react';
import { Outlet } from 'react-router-dom';
import { Topbar } from './Topbar';
import { Sidebar } from './Sidebar';
import { WeightsSettingsModal } from '../risk/WeightsSettingsModal';

export const Layout: React.FC = () => {
  const [mobileSidebarOpen, setMobileSidebarOpen] = useState(false);
  const [isCollapsed, setIsCollapsed] = useState(false);
  const [weightsModalOpen, setWeightsModalOpen] = useState(false);

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-dark-bg text-slate-900 dark:text-slate-100 flex flex-col">
      <Topbar
        onToggleSidebar={() => setMobileSidebarOpen(!mobileSidebarOpen)}
        onOpenWeightsModal={() => setWeightsModalOpen(true)}
      />

      <div className="flex-1 flex">
        <Sidebar
          isOpen={mobileSidebarOpen}
          onCloseMobile={() => setMobileSidebarOpen(false)}
          isCollapsed={isCollapsed}
          onToggleCollapse={() => setIsCollapsed(!isCollapsed)}
          onOpenWeightsModal={() => setWeightsModalOpen(true)}
        />

        <main
          className={`flex-1 transition-all duration-300 p-4 sm:p-6 lg:p-8 max-w-7xl mx-auto w-full ${
            isCollapsed ? 'lg:ml-20' : 'lg:ml-64'
          }`}
        >
          <Outlet />
        </main>
      </div>

      <WeightsSettingsModal
        isOpen={weightsModalOpen}
        onClose={() => setWeightsModalOpen(false)}
      />
    </div>
  );
};
