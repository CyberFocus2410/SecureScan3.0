import React from 'react';
import { BrowserRouter, Routes, Route, Link, Navigate } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider, ProtectedRoute } from './auth/AuthContext';
import { WorkspaceProvider } from './auth/WorkspaceContext';
import { ErrorBoundary } from './components/ErrorBoundary';
import { WorkspaceBar } from './components/WorkspaceBar';
import { HomePage } from './pages/Home/HomePage';
import { AuditProgressPage } from './pages/AuditProgress/AuditProgressPage';
import { SecurityPage } from './pages/Security/SecurityPage';
import { DPDPPage } from './pages/DPDP/DPDPPage';
import { FindingDetailPage } from './pages/Finding/FindingDetailPage';
import { ReportPage } from './pages/Report/ReportPage';
import { ToolHealthPage } from './pages/Admin/ToolHealthPage';
import { ComparePage } from './pages/Compare/ComparePage';
import { LoginPage } from './pages/Auth/LoginPage';
import { OidcCallbackPage } from './pages/Auth/OidcCallbackPage';
import { SessionsPage } from './pages/Auth/SessionsPage';
import { WorkspacePage } from './pages/Workspace/WorkspacePage';
import { PWAInstallPrompt } from './components/PWAInstallPrompt';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: false,
      refetchOnWindowFocus: false,
    },
  },
});

export const App: React.FC = () => {
  return (
    <ErrorBoundary>
      <QueryClientProvider client={queryClient}>
        <BrowserRouter>
          <AuthProvider>
            <WorkspaceProvider>
              <div className="min-h-screen flex flex-col bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 overflow-x-hidden">
                <header className="border-b border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-slate-900/90 backdrop-blur sticky top-0 z-40">
                  <div className="max-w-6xl mx-auto px-4 h-16 flex items-center justify-between">
                    <Link to="/" className="flex items-center gap-2.5 font-bold text-base sm:text-lg text-slate-900 dark:text-white group flex-shrink-0">
                      <img
                        src="/logo.jpg"
                        alt="SecureScan AI Logo"
                        className="w-8 h-8 rounded-lg shadow-sm border border-slate-200 dark:border-slate-700 object-cover group-hover:scale-105 transition-transform"
                      />
                      <span className="tracking-tight font-extrabold bg-gradient-to-r from-slate-900 to-slate-700 dark:from-white dark:to-slate-300 bg-clip-text text-transparent">
                        SecureScan 3.0
                      </span>
                    </Link>
                    <div className="flex items-center gap-3 sm:gap-5 text-xs font-mono text-slate-500">
                      <Link to="/" className="text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white transition-colors font-sans text-xs font-medium">
                        New Audit
                      </Link>
                      <Link to="/workspace" className="text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white transition-colors font-sans text-xs font-medium">
                        Workspace
                      </Link>
                      <Link to="/compare" className="text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white transition-colors font-sans text-xs font-medium">
                        Compare
                      </Link>
                      <Link to="/admin/tools" className="text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white transition-colors font-sans text-xs font-medium">
                        Tool Health
                      </Link>
                      <Link to="/sessions" className="text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white transition-colors font-sans text-xs font-medium">
                        Sessions
                      </Link>
                    </div>
                  </div>
                  <WorkspaceBar />
                </header>

                <main className="flex-1 w-full max-w-full overflow-x-hidden">
                  <Routes>
                    <Route path="/login" element={<LoginPage />} />
                    <Route path="/auth/callback" element={<OidcCallbackPage />} />
                    <Route path="/" element={<ProtectedRoute><HomePage /></ProtectedRoute>} />
                    <Route path="/workspace" element={<ProtectedRoute><WorkspacePage /></ProtectedRoute>} />
                    <Route path="/sessions" element={<ProtectedRoute><SessionsPage /></ProtectedRoute>} />
                    <Route path="/audits/:auditId" element={<ProtectedRoute><AuditProgressPage /></ProtectedRoute>} />
                    <Route path="/audits/:auditId/security" element={<ProtectedRoute><SecurityPage /></ProtectedRoute>} />
                    <Route path="/audits/:auditId/dpdp" element={<ProtectedRoute><DPDPPage /></ProtectedRoute>} />
                    <Route path="/audits/:auditId/report" element={<ProtectedRoute><ReportPage /></ProtectedRoute>} />
                    <Route path="/audits/:auditId/compare" element={<ProtectedRoute><ComparePage /></ProtectedRoute>} />
                    <Route path="/compare" element={<ProtectedRoute><ComparePage /></ProtectedRoute>} />
                    <Route path="/findings/:findingId" element={<ProtectedRoute><FindingDetailPage /></ProtectedRoute>} />
                    <Route path="/admin/tools" element={<ProtectedRoute><ToolHealthPage /></ProtectedRoute>} />
                    <Route path="*" element={<Navigate to="/" replace />} />
                  </Routes>
                </main>

                <PWAInstallPrompt />

                <footer className="border-t border-slate-200 dark:border-slate-800 py-6 px-4 text-center text-xs text-slate-500">
                  <div className="flex items-center justify-center gap-2 mb-2">
                    <img src="/logo.jpg" alt="SecureScan AI" className="w-5 h-5 rounded object-cover opacity-85 shadow-sm" />
                    <span className="font-semibold text-slate-700 dark:text-slate-300">SecureScan 3.0</span>
                  </div>
                  <p className="max-w-xl mx-auto leading-relaxed">
                    Developer-assistance automated security testing &amp; DPDP readiness engine. Not a legal opinion, penetration test, or compliance certificate.
                  </p>
                </footer>
              </div>
            </WorkspaceProvider>
          </AuthProvider>
        </BrowserRouter>
      </QueryClientProvider>
    </ErrorBoundary>
  );
};
export default App;
