import { useEffect, useState, type ReactNode } from 'react';
import { Link, NavLink, useNavigate } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  Bell,
  Compass,
  DatabaseBackup,
  FileLock2,
  FileText,
  FlaskConical,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Settings,
  Shield,
  ShieldAlert,
  Sun,
  UserCog,
  Users,
  X,
} from 'lucide-react';
import { apiRequest } from '../api/client';
import { getDefaultRouteForRole, useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';
import type { NotificationOut, UserRole } from '../types/api';
import { GuidedDemoDrawer } from './GuidedDemoDrawer';

interface NavItem {
  to: string;
  label: string;
  roles: UserRole[];
  icon: ReactNode;
}

const NAV_ITEMS: NavItem[] = [
  { to: '/dashboard/admin', label: 'Admin Dashboard', roles: ['admin'], icon: <LayoutDashboard className="w-4 h-4" /> },
  { to: '/dashboard/doctor', label: 'Doctor Workspace', roles: ['doctor'], icon: <LayoutDashboard className="w-4 h-4" /> },
  { to: '/dashboard/nurse', label: 'Nurse Workspace', roles: ['nurse'], icon: <LayoutDashboard className="w-4 h-4" /> },
  { to: '/dashboard/receptionist', label: 'Reception Desk', roles: ['receptionist'], icon: <LayoutDashboard className="w-4 h-4" /> },
  { to: '/patients', label: 'Patient Directory', roles: ['admin', 'doctor', 'nurse', 'receptionist'], icon: <Users className="w-4 h-4" /> },
  { to: '/records', label: 'Medical Records', roles: ['admin', 'doctor', 'nurse'], icon: <FileLock2 className="w-4 h-4" /> },
  { to: '/security/monitoring', label: 'Security Monitoring', roles: ['admin', 'security_officer'], icon: <Activity className="w-4 h-4" /> },
  { to: '/security/alerts', label: 'Threat Alerts', roles: ['admin', 'security_officer'], icon: <AlertTriangle className="w-4 h-4" /> },
  { to: '/security/incidents', label: 'Incident Investigation', roles: ['admin', 'security_officer'], icon: <ShieldAlert className="w-4 h-4" /> },
  { to: '/audit', label: 'Audit Logs', roles: ['admin', 'security_officer'], icon: <FileText className="w-4 h-4" /> },
  { to: '/backups', label: 'Backup & Recovery', roles: ['admin'], icon: <DatabaseBackup className="w-4 h-4" /> },
  { to: '/users', label: 'Users & Permissions', roles: ['admin'], icon: <UserCog className="w-4 h-4" /> },
  { to: '/simulations', label: 'Simulation Lab', roles: ['admin', 'security_officer'], icon: <FlaskConical className="w-4 h-4" /> },
  { to: '/settings', label: 'System Settings', roles: ['admin', 'doctor', 'nurse', 'receptionist', 'security_officer'], icon: <Settings className="w-4 h-4" /> },
];

export function Layout({ title, children }: { title: string; children: ReactNode }) {
  const { user, logout, securityWarning, clearWarning } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const navigate = useNavigate();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [demoOpen, setDemoOpen] = useState(false);
  const [notifications, setNotifications] = useState<NotificationOut[]>([]);

  const isSecurityRole = user?.role === 'admin' || user?.role === 'security_officer';

  useEffect(() => {
    if (!isSecurityRole) return;
    let active = true;
    apiRequest<NotificationOut[]>('/security/notifications')
      .then((data) => {
        if (active) setNotifications(data);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [isSecurityRole, title]);

  const unreadCount = notifications.filter((n) => !n.is_read).length;

  const markRead = async (id: number) => {
    try {
      const updated = await apiRequest<NotificationOut>(`/security/notifications/${id}/read`, { method: 'PATCH' });
      setNotifications((prev) => prev.map((n) => (n.id === id ? updated : n)));
    } catch {
      // ignore
    }
  };

  if (!user) return null;

  const visibleNav = NAV_ITEMS.filter((item) => item.roles.includes(user.role));

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex">
      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-64 bg-slate-900 border-r border-slate-800 transform transition-transform lg:translate-x-0 lg:static ${
          sidebarOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="h-16 px-4 flex items-center justify-between border-b border-slate-800">
          <Link to={getDefaultRouteForRole(user.role)} className="flex items-center gap-2.5">
            <div className="p-2 rounded-lg bg-sky-500/15 border border-sky-500/30 text-sky-400">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <div className="font-bold text-sm tracking-wide text-white">HospitalShield</div>
              <div className="text-[11px] text-slate-400">Healthcare Cyber SOC</div>
            </div>
          </Link>
          <button
            className="lg:hidden text-slate-400 hover:text-white"
            onClick={() => setSidebarOpen(false)}
            aria-label="Close navigation"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-3 border-b border-slate-800 bg-slate-900/70">
          <div className="text-xs font-semibold text-white truncate">{user.full_name}</div>
          <div className="text-[11px] text-sky-400 uppercase tracking-wider mt-0.5">
            {user.role.replace('_', ' ')} • {user.department_code}
          </div>
        </div>

        <nav className="p-3 space-y-1 overflow-y-auto max-h-[calc(100vh-12rem)]">
          {visibleNav.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              onClick={() => setSidebarOpen(false)}
              className={({ isActive }) =>
                `flex items-center gap-2.5 px-3 py-2 rounded-lg text-sm transition-colors ${
                  isActive
                    ? 'bg-sky-500/15 text-sky-300 border border-sky-500/30 font-medium'
                    : 'text-slate-300 hover:bg-slate-800/80 hover:text-white'
                }`
              }
            >
              {item.icon}
              <span>{item.label}</span>
            </NavLink>
          ))}
        </nav>

        <div className="p-3 border-t border-slate-800 mt-auto">
          <button
            onClick={async () => {
              await logout();
              navigate('/login');
            }}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg bg-slate-800 hover:bg-rose-950/60 hover:text-rose-200 text-slate-300 text-sm transition-colors"
          >
            <LogOut className="w-4 h-4" />
            <span>Sign Out</span>
          </button>
        </div>
      </aside>

      {/* Main content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 bg-slate-900/80 backdrop-blur border-b border-slate-800 px-4 lg:px-6 flex items-center justify-between sticky top-0 z-30">
          <div className="flex items-center gap-3">
            <button
              className="lg:hidden p-2 rounded-lg text-slate-300 hover:bg-slate-800"
              onClick={() => setSidebarOpen(true)}
              aria-label="Open navigation"
            >
              <Menu className="w-5 h-5" />
            </button>
            <h1 className="text-lg font-semibold text-white truncate">{title}</h1>
          </div>

          <div className="flex items-center gap-2 sm:gap-3">
            <button
              type="button"
              onClick={() => setDemoOpen((v) => !v)}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/30 text-sky-300 text-xs font-medium"
            >
              <Compass className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Guided Demo</span>
            </button>
            <button
              type="button"
              onClick={toggleTheme}
              aria-label="Toggle dark or light theme"
              className="p-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200"
            >
              {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>
            <span className="hidden md:inline-flex items-center px-2.5 py-1 rounded-full text-xs bg-emerald-500/10 text-emerald-300 border border-emerald-500/20">
              Synthetic Prototype Mode
            </span>
            {isSecurityRole && (
              <div className="relative">
                <button
                  onClick={() => setNotifOpen((v) => !v)}
                  className="relative p-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200"
                  aria-label="Security Notifications"
                >
                  <Bell className="w-4 h-4" />
                  {unreadCount > 0 && (
                    <span className="absolute -top-1 -right-1 px-1.5 py-0.2 rounded-full bg-rose-500 text-white text-[10px] font-bold">
                      {unreadCount}
                    </span>
                  )}
                </button>
                {notifOpen && (
                  <div className="absolute right-0 mt-2 w-80 sm:w-96 rounded-xl bg-slate-900 border border-slate-700 shadow-2xl p-3 z-50">
                    <div className="flex items-center justify-between pb-2 border-b border-slate-800">
                      <span className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                        Security Alerts ({unreadCount} unread)
                      </span>
                      <button className="text-xs text-slate-400 hover:text-white" onClick={() => setNotifOpen(false)}>
                        Close
                      </button>
                    </div>
                    <div className="mt-2 max-h-72 overflow-y-auto space-y-2">
                      {notifications.length === 0 && (
                        <p className="text-xs text-slate-400 py-4 text-center">No notifications yet.</p>
                      )}
                      {notifications.slice(0, 10).map((n) => (
                        <div
                          key={n.id}
                          className={`p-2.5 rounded-lg border text-xs ${
                            n.is_read
                              ? 'bg-slate-950/60 border-slate-800 text-slate-400'
                              : 'bg-slate-800/80 border-sky-500/30 text-slate-200'
                          }`}
                        >
                          <div className="font-semibold text-white">{n.title}</div>
                          <p className="mt-1 text-slate-300 leading-relaxed">{n.message}</p>
                          {!n.is_read && (
                            <button
                              onClick={() => void markRead(n.id)}
                              className="mt-1.5 text-[11px] text-sky-400 hover:underline"
                            >
                              Mark read
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        </header>

        {securityWarning && (
          <div className="mx-4 lg:mx-6 mt-4 p-3 rounded-xl bg-amber-500/10 border border-amber-500/30 text-amber-200 text-sm flex items-start justify-between gap-3">
            <div>
              <strong className="font-semibold">Security Notice:</strong> {securityWarning}
            </div>
            <button onClick={clearWarning} className="text-xs underline shrink-0">
              Dismiss
            </button>
          </div>
        )}

        <main className="flex-1 p-4 lg:p-6 max-w-7xl w-full mx-auto">
          {demoOpen && <GuidedDemoDrawer role={user.role} onClose={() => setDemoOpen(false)} />}
          {children}
        </main>
      </div>
    </div>
  );
}
