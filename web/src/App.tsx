import { BrowserRouter, Navigate, Route, Routes, useLocation } from "react-router-dom";
import { Layout } from "./components/Layout";
import { StepUpDialog } from "./components/StepUpDialog";
import { ToastProvider } from "./components/Toast";
import { Spinner } from "./components/ui";
import { detectLanguage, I18nProvider, useI18n } from "./lib/i18n";
import { SessionProvider, useSession, useUser } from "./lib/session";
import { AccountPage } from "./pages/Account";
import { JobDetailPage } from "./pages/JobDetail";
import { JobsPage } from "./pages/Jobs";
import { JobWizardPage } from "./pages/JobWizard";
import { RunDetailPage } from "./pages/RunDetail";
import { RepositoryPage } from "./pages/Repository";
import { RestoreDetailPage, RestoresPage } from "./pages/Restores";
import { RestoreWizardPage } from "./pages/RestoreWizard";
import { RestorePointDetailPage } from "./pages/RestorePointDetail";
import { RestorePointsPage } from "./pages/RestorePoints";
import { ActivityPage } from "./pages/Activity";
import { DashboardPage } from "./pages/Dashboard";
import { ForcePasswordChange } from "./pages/ForcePasswordChange";
import { LoginPage } from "./pages/Login";
import { AuthDonePage } from "./pages/AuthDone";
import { LoggedOutPage } from "./pages/LoggedOut";
import { ReportsPage } from "./pages/Reports";
import { NotFoundPage } from "./pages/NotFound";
import { ServerDetailPage } from "./pages/ServerDetail";
import { ServersPage } from "./pages/Servers";
import { ServerWizardPage } from "./pages/ServerWizard";
import { SettingsPage } from "./pages/Settings";
import { SetupPage } from "./pages/Setup";

function Gate() {
  const { session } = useSession();
  const { isAdmin } = useUser();
  const { t } = useI18n();
  const location = useLocation();
  if (!session) return <div className="center-screen"><Spinner label={t("common.loading")} /></div>;
  if (!session.initialized) {
    return <Routes><Route path="*" element={<SetupPage />} /></Routes>;
  }
  if (location.pathname === "/logged-out" && !session.authenticated) {
    return <Routes><Route path="/logged-out" element={<LoggedOutPage />} /></Routes>;
  }
  if (location.pathname === "/auth/done") {
    return <Routes><Route path="/auth/done" element={<AuthDonePage />} /></Routes>;
  }
  if (!session.authenticated) {
    return (
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="*" element={<Navigate to="/login" replace state={{ from: location.pathname }} />} />
      </Routes>
    );
  }
  if (session.user?.must_change_password) return <ForcePasswordChange />;
  return (
    <>
      <StepUpDialog />
      <Routes>
        <Route path="/login" element={<Navigate to="/" replace />} />
        <Route path="/logged-out" element={<Navigate to="/" replace />} />
        <Route element={<Layout />}>
          <Route index element={<DashboardPage />} />
          <Route path="servers" element={<ServersPage />} />
          <Route path="servers/new" element={isAdmin ? <ServerWizardPage /> : <Navigate to="/servers" replace />} />
          <Route path="servers/:id" element={<ServerDetailPage />} />
          <Route path="jobs" element={<JobsPage />} />
          <Route path="jobs/new" element={isAdmin ? <JobWizardPage /> : <Navigate to="/jobs" replace />} />
          <Route path="jobs/:id" element={<JobDetailPage />} />
          <Route path="jobs/:id/edit" element={isAdmin ? <JobWizardPage /> : <Navigate to="/jobs" replace />} />
          <Route path="runs/:id" element={<RunDetailPage />} />
          <Route path="reports" element={<ReportsPage />} />
          <Route path="restore-points" element={<RestorePointsPage />} />
          <Route path="restore-points/:id" element={<RestorePointDetailPage />} />
          <Route path="repository" element={<RepositoryPage />} />
          <Route path="restores" element={<RestoresPage />} />
          <Route path="restores/:id" element={<RestoreDetailPage />} />
          <Route path="restore/new" element={isAdmin ? <RestoreWizardPage /> : <Navigate to="/restores" replace />} />
          <Route path="activity" element={<ActivityPage />} />
          <Route path="settings/*" element={isAdmin ? <SettingsPage /> : <Navigate to="/" replace />} />
          <Route path="account" element={<AccountPage />} />
          <Route path="*" element={<NotFoundPage />} />
        </Route>
      </Routes>
    </>
  );
}

export function App() {
  return (
    <I18nProvider initial={detectLanguage()}>
      <SessionProvider>
        <ToastProvider>
          <BrowserRouter>
            <a className="skip-link" href="#main">Skip</a>
            <Gate />
          </BrowserRouter>
        </ToastProvider>
      </SessionProvider>
    </I18nProvider>
  );
}
