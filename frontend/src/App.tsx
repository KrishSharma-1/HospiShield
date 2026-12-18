import type { ReactNode } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider, getDefaultRouteForRole, useAuth } from './context/AuthContext';
import { ThemeProvider } from './context/ThemeContext';
import { AuditLogsPage } from './pages/AuditLogsPage';
import { BackupRecoveryPage } from './pages/BackupRecoveryPage';
import { IncidentInvestigationPage } from './pages/IncidentInvestigationPage';
import { LoginPage } from './pages/LoginPage';
import { MedicalRecordsPage } from './pages/MedicalRecordsPage';
import { PatientDetailsPage } from './pages/PatientDetailsPage';
import { PatientDirectoryPage } from './pages/PatientDirectoryPage';
import {
  AdminDashboardPage,
  DoctorDashboardPage,
  NurseDashboardPage,
  ReceptionistDashboardPage,
} from './pages/RoleDashboards';
import { SecurityMonitoringPage } from './pages/SecurityMonitoringPage';
import { SimulationLabPage } from './pages/SimulationLabPage';
import { SystemSettingsPage } from './pages/SystemSettingsPage';
import { ThreatAlertsPage } from './pages/ThreatAlertsPage';
import { UserManagementPage } from './pages/UserManagementPage';
import type { UserRole } from './types/api';

function ProtectedRoute({ allowedRoles, children }: { allowedRoles?: UserRole[]; children: ReactNode }) {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="min-h-screen bg-slate-950 text-slate-300 flex items-center justify-center text-sm">
        Verifying HospitalShield session...
      </div>
    );
  }
  if (!user) {
    return <Navigate to="/login" replace />;
  }
  if (allowedRoles && !allowedRoles.includes(user.role)) {
    return <Navigate to={getDefaultRouteForRole(user.role)} replace />;
  }
  return <>{children}</>;
}

function HomeRedirect() {
  const { user, loading } = useAuth();
  if (loading) return null;
  if (!user) return <Navigate to="/login" replace />;
  return <Navigate to={getDefaultRouteForRole(user.role)} replace />;
}

export default function App() {
  return (
    <ThemeProvider>
      <AuthProvider>
        <BrowserRouter>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/" element={<HomeRedirect />} />

          <Route
            path="/dashboard/admin"
            element={
              <ProtectedRoute allowedRoles={['admin']}>
                <AdminDashboardPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/dashboard/doctor"
            element={
              <ProtectedRoute allowedRoles={['doctor']}>
                <DoctorDashboardPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/dashboard/nurse"
            element={
              <ProtectedRoute allowedRoles={['nurse']}>
                <NurseDashboardPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/dashboard/receptionist"
            element={
              <ProtectedRoute allowedRoles={['receptionist']}>
                <ReceptionistDashboardPage />
              </ProtectedRoute>
            }
          />

          <Route
            path="/patients"
            element={
              <ProtectedRoute allowedRoles={['admin', 'doctor', 'nurse', 'receptionist']}>
                <PatientDirectoryPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/patients/:id"
            element={
              <ProtectedRoute allowedRoles={['admin', 'doctor', 'nurse', 'receptionist']}>
                <PatientDetailsPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/records"
            element={
              <ProtectedRoute allowedRoles={['admin', 'doctor', 'nurse']}>
                <MedicalRecordsPage />
              </ProtectedRoute>
            }
          />

          <Route
            path="/security/monitoring"
            element={
              <ProtectedRoute allowedRoles={['admin', 'security_officer']}>
                <SecurityMonitoringPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/security/alerts"
            element={
              <ProtectedRoute allowedRoles={['admin', 'security_officer']}>
                <ThreatAlertsPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/security/incidents"
            element={
              <ProtectedRoute allowedRoles={['admin', 'security_officer']}>
                <IncidentInvestigationPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/audit"
            element={
              <ProtectedRoute allowedRoles={['admin', 'security_officer']}>
                <AuditLogsPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/backups"
            element={
              <ProtectedRoute allowedRoles={['admin']}>
                <BackupRecoveryPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/users"
            element={
              <ProtectedRoute allowedRoles={['admin']}>
                <UserManagementPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/simulations"
            element={
              <ProtectedRoute allowedRoles={['admin', 'security_officer']}>
                <SimulationLabPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/settings"
            element={
              <ProtectedRoute>
                <SystemSettingsPage />
              </ProtectedRoute>
            }
          />

          <Route path="*" element={<HomeRedirect />} />
        </Routes>
      </BrowserRouter>
      </AuthProvider>
    </ThemeProvider>
  );
}
