import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { AuthProvider } from './context/AuthContext';
import { ThemeProvider } from './context/ThemeContext';
import { ToastProvider } from './context/ToastContext';
import { Layout } from './components/layout/Layout';
import { ProtectedRoute } from './components/layout/ProtectedRoute';
import { AuthPage } from './pages/AuthPage';
import { Dashboard } from './pages/Dashboard';
import { PasswordAnalyzer } from './pages/PasswordAnalyzer';
import { UrlAnalyzer } from './pages/UrlAnalyzer';
import { EmailAnalyzer } from './pages/EmailAnalyzer';
import { PracticesPage } from './pages/PracticesPage';
import { CryptoLab } from './pages/CryptoLab';
import { MlLab } from './pages/MlLab';
import { LoginActivity } from './pages/LoginActivity';
import { HistoryPage } from './pages/HistoryPage';
import { ResourcesPage } from './pages/ResourcesPage';

export const App: React.FC = () => {
  return (
    <ThemeProvider>
      <ToastProvider>
        <AuthProvider>
          <BrowserRouter>
            <Routes>
              {/* Public route */}
              <Route path="/login" element={<AuthPage />} />

              {/* Protected platform routes */}
              <Route
                element={
                  <ProtectedRoute>
                    <Layout />
                  </ProtectedRoute>
                }
              >
                <Route path="/" element={<Navigate to="/dashboard" replace />} />
                <Route path="/dashboard" element={<Dashboard />} />
                <Route path="/analyzer/password" element={<PasswordAnalyzer />} />
                <Route path="/analyzer/url" element={<UrlAnalyzer />} />
                <Route path="/analyzer/email" element={<EmailAnalyzer />} />
                <Route path="/practices" element={<PracticesPage />} />
                <Route path="/crypto-lab" element={<CryptoLab />} />
                <Route path="/ml-lab" element={<MlLab />} />
                <Route path="/login-activity" element={<LoginActivity />} />
                <Route path="/history" element={<HistoryPage />} />
                <Route path="/resources" element={<ResourcesPage />} />
              </Route>

              {/* Fallback */}
              <Route path="*" element={<Navigate to="/dashboard" replace />} />
            </Routes>
          </BrowserRouter>
        </AuthProvider>
      </ToastProvider>
    </ThemeProvider>
  );
};

export default App;
