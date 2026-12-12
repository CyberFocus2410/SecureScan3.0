import React from 'react';
import { BrowserRouter, Routes, Route, Link, Navigate } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider, ProtectedRoute, useAuth } from './auth/AuthContext';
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
import { ApplicationsPage } from './pages/Subsystems/ApplicationsPage';
import { AssessmentsPage } from './pages/Subsystems/AssessmentsPage';
import { CodeIntelligencePage } from './pages/Subsystems/CodeIntelligencePage';
import { SecurityHubPage } from './pages/Subsystems/SecurityHubPage';
import { DependenciesPage } from './pages/Subsystems/DependenciesPage';
import { CredentialsPage } from './pages/Subsystems/CredentialsPage';
import { FunctionalTestingPage } from './pages/Subsystems/FunctionalTestingPage';
import { ApiIntelligencePage } from './pages/Subsystems/ApiIntelligencePage';
import { DatabasePage } from './pages/Subsystems/DatabasePage';
import { PerformancePage } from './pages/Subsystems/PerformancePage';
import { InfrastructurePage } from './pages/Subsystems/InfrastructurePage';
import { AiSecurityPage } from './pages/Subsystems/AiSecurityPage';
import { IntegrationsPage } from './pages/Subsystems/IntegrationsPage';
import { AtlasPage } from './pages/Platform/AtlasPage';
import { SwarmPage } from './pages/Platform/SwarmPage';
import { CompliancePage } from './pages/Platform/CompliancePage';
import { FinancialRiskPage } from './pages/Platform/FinancialRiskPage';
import { RemediationPage } from './pages/Platform/RemediationPage';
import { MonitoringPage } from './pages/Platform/MonitoringPage';
import { ReleaseGatesPage } from './pages/Platform/ReleaseGatesPage';
import { ReportsCenterPage } from './pages/Platform/ReportsCenterPage';

const SUBSYSTEM_NAV_LINKS: Array<{ to: string; label: string }> = [
  { to: '/applications', label: 'Applications' },
  { to: '/assessments', label: 'Assessments' },
  { to: '/swarm', label: 'AI Swarm' },
  { to: '/atlas', label: 'Atlas' },
  { to: '/code-intelligence', label: 'Code Intel' },
  { to: '/security', label: 'Security Hub' },
  { to: '/dependencies', label: 'Dependencies' },
  { to: '/credentials', label: 'Credentials' },
  { to: '/functional-testing', label: 'Functional' },
  { to: '/api-intelligence', label: 'API Intel' },
  { to: '/database', label: 'Database' },
  { to: '/performance', label: 'Performance' },
  { to: '/infrastructure', label: 'Infrastructure' },
  { to: '/ai-security', label: 'AI Security' },
  { to: '/compliance', label: 'Compliance' },
  { to: '/financial-risk', label: 'Financial Risk' },
  { to: '/remediation', label: 'Remediation' },
  { to: '/monitoring', label: 'Monitoring' },
  { to: '/release-gates', label: 'Release Gates' },
  { to: '/reports', label: 'Reports' },
  { to: '/integrations', label: 'Integrations' },
  { to: '/settings', label: 'Settings' },
];

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: false,
      refetchOnWindowFocus: false,
    },
  },
});

const HeaderNavLinks: React.FC = () => {
  const { status } = useAuth();
  if (status !== 'authenticated') {
    return null;
  }
  return (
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
  );
};

const ProtectedShellNavigation: React.FC = () => {
  const { status } = useAuth();
  if (status !== 'authenticated') {
    return null;
  }
  return (
    <>
      <WorkspaceBar />
      <nav
        aria-label="Platform Subsystems"
        className="border-t border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-950/60"
      >
        <div className="max-w-6xl mx-auto px-4 py-1.5 flex items-center gap-3 overflow-x-auto text-[11px] font-medium whitespace-nowrap">
          {SUBSYSTEM_NAV_LINKS.map((item) => (
            <Link
              key={item.to}
              to={item.to}
              className="text-slate-600 dark:text-slate-400 hover:text-indigo-600 dark:hover:text-indigo-400 transition-colors py-0.5"
            >
              {item.label}
            </Link>
          ))}
        </div>
      </nav>
    </>
  );
};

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
                    <HeaderNavLinks />
                  </div>
                  <ProtectedShellNavigation />
                </header>

                <main className="flex-1 w-full max-w-full overflow-x-hidden">
                  <Routes>
                    <Route path="/login" element={<LoginPage />} />
                    <Route path="/auth/callback" element={<OidcCallbackPage />} />
                    <Route path="/auth/callback/:provider" element={<OidcCallbackPage />} />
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
                    <Route path="/applications" element={<ProtectedRoute><ApplicationsPage /></ProtectedRoute>} />
                    <Route path="/assessments" element={<ProtectedRoute><AssessmentsPage /></ProtectedRoute>} />
                    <Route path="/swarm" element={<ProtectedRoute><SwarmPage /></ProtectedRoute>} />
                    <Route path="/atlas" element={<ProtectedRoute><AtlasPage /></ProtectedRoute>} />
                    <Route path="/code-intelligence" element={<ProtectedRoute><CodeIntelligencePage /></ProtectedRoute>} />
                    <Route path="/security" element={<ProtectedRoute><SecurityHubPage /></ProtectedRoute>} />
                    <Route path="/dependencies" element={<ProtectedRoute><DependenciesPage /></ProtectedRoute>} />
                    <Route path="/credentials" element={<ProtectedRoute><CredentialsPage /></ProtectedRoute>} />
                    <Route path="/functional-testing" element={<ProtectedRoute><FunctionalTestingPage /></ProtectedRoute>} />
                    <Route path="/api-intelligence" element={<ProtectedRoute><ApiIntelligencePage /></ProtectedRoute>} />
                    <Route path="/database" element={<ProtectedRoute><DatabasePage /></ProtectedRoute>} />
                    <Route path="/performance" element={<ProtectedRoute><PerformancePage /></ProtectedRoute>} />
                    <Route path="/infrastructure" element={<ProtectedRoute><InfrastructurePage /></ProtectedRoute>} />
                    <Route path="/ai-security" element={<ProtectedRoute><AiSecurityPage /></ProtectedRoute>} />
                    <Route path="/compliance" element={<ProtectedRoute><CompliancePage /></ProtectedRoute>} />
                    <Route path="/financial-risk" element={<ProtectedRoute><FinancialRiskPage /></ProtectedRoute>} />
                    <Route path="/remediation" element={<ProtectedRoute><RemediationPage /></ProtectedRoute>} />
                    <Route path="/monitoring" element={<ProtectedRoute><MonitoringPage /></ProtectedRoute>} />
                    <Route path="/release-gates" element={<ProtectedRoute><ReleaseGatesPage /></ProtectedRoute>} />
                    <Route path="/reports" element={<ProtectedRoute><ReportsCenterPage /></ProtectedRoute>} />
                    <Route path="/integrations" element={<ProtectedRoute><IntegrationsPage /></ProtectedRoute>} />
                    <Route path="/settings" element={<ProtectedRoute><WorkspacePage /></ProtectedRoute>} />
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
