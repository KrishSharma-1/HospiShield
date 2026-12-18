import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import { LockOpen, Plus, UserCheck, UserX } from 'lucide-react';
import { apiRequest, ApiError } from '../api/client';
import { Layout } from '../components/Layout';
import { TableControls } from '../components/TableControls';
import type { DepartmentOut, RoleOut, UserOut } from '../types/api';
import { exportToCsv, exportToPrintablePdf } from '../utils/export';

export function UserManagementPage() {
  const [users, setUsers] = useState<UserOut[]>([]);
  const [roles, setRoles] = useState<RoleOut[]>([]);
  const [departments, setDepartments] = useState<DepartmentOut[]>([]);
  const [showCreate, setShowCreate] = useState(false);

  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [fullName, setFullName] = useState('');
  const [password, setPassword] = useState('');
  const [roleName, setRoleName] = useState('doctor');
  const [deptCode, setDeptCode] = useState('CARD');
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const pageSize = 10;
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    try {
      const [u, r, d] = await Promise.all([
        apiRequest<UserOut[]>('/users'),
        apiRequest<RoleOut[]>('/roles'),
        apiRequest<DepartmentOut[]>('/departments'),
      ]);
      setUsers(u);
      setRoles(r);
      setDepartments(d);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load users.');
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await apiRequest('/users', {
        method: 'POST',
        body: JSON.stringify({
          username,
          email,
          full_name: fullName,
          password,
          role_name: roleName,
          department_code: deptCode,
        }),
      });
      setShowCreate(false);
      setUsername('');
      setEmail('');
      setFullName('');
      setPassword('');
      setMessage('Staff account created with Argon2id password hash.');
      await loadData();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'User creation failed.');
    }
  };

  const toggleActive = async (u: UserOut) => {
    setError(null);
    try {
      await apiRequest(`/users/${u.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ is_active: !u.is_active }),
      });
      await loadData();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Update failed.');
    }
  };

  const unlockAccount = async (u: UserOut) => {
    setError(null);
    try {
      await apiRequest(`/users/${u.id}/unlock`, { method: 'POST' });
      setMessage(`Account '${u.username}' unlocked.`);
      await loadData();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unlock failed.');
    }
  };

  const filteredUsers = useMemo(() => {
    const q = search.trim().toLowerCase();
    return users.filter(
      (u) => !q || u.username.toLowerCase().includes(q) || u.full_name.toLowerCase().includes(q) || u.role.toLowerCase().includes(q)
    );
  }, [users, search]);

  const pagedUsers = filteredUsers.slice((page - 1) * pageSize, page * pageSize);

  const exportRows = () =>
    filteredUsers.map((u) => [u.username, u.full_name, u.role, u.department_name, u.is_active ? 'Active' : 'Deactivated', u.mfa_enabled ? 'Enabled' : 'Optional']);

  return (
    <Layout title="User Accounts, Roles & Access Governance">
      <div className="space-y-4">
        <div className="flex flex-wrap gap-2 items-center justify-between">
          <input
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            placeholder="Search staff username, name, role..."
            className="px-3 py-1.5 rounded-xl bg-slate-900 border border-slate-700 text-xs text-white"
          />
          <button
            onClick={() => setShowCreate((v) => !v)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold"
          >
            <Plus className="w-4 h-4" />
            Add Staff Account
          </button>
        </div>

        <TableControls
          totalItems={filteredUsers.length}
          page={page}
          pageSize={pageSize}
          onPageChange={setPage}
          onExportCsv={() => exportToCsv('hospitalshield-staff.csv', ['Username', 'Name', 'Role', 'Department', 'Status', 'MFA'], exportRows())}
          onExportPdf={() => exportToPrintablePdf('Staff & Roles Governance', ['Username', 'Name', 'Role', 'Department', 'Status', 'MFA'], exportRows())}
        />

        {error && <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-200 text-sm">{error}</div>}
        {message && <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-200 text-sm">{message}</div>}

        {showCreate && (
          <form onSubmit={handleCreate} className="rounded-xl bg-slate-900 border border-slate-800 p-5 grid sm:grid-cols-2 lg:grid-cols-3 gap-4">
            <input required value={username} onChange={(e) => setUsername(e.target.value)} placeholder="Username (e.g. dr_arjun)" className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white" />
            <input required type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="Email" className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white" />
            <input required value={fullName} onChange={(e) => setFullName(e.target.value)} placeholder="Full Name" className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white" />
            <input required type="password" minLength={8} value={password} onChange={(e) => setPassword(e.target.value)} placeholder="Password (min 8 chars)" className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white" />
            <select value={roleName} onChange={(e) => setRoleName(e.target.value)} className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white">
              {roles.map((r) => (
                <option key={r.name} value={r.name}>{r.description} ({r.name})</option>
              ))}
            </select>
            <select value={deptCode} onChange={(e) => setDeptCode(e.target.value)} className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white">
              {departments.map((d) => (
                <option key={d.code} value={d.code}>{d.name}</option>
              ))}
            </select>
            <div className="sm:col-span-2 lg:col-span-3 flex justify-end">
              <button type="submit" className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold">
                Create Staff Account
              </button>
            </div>
          </form>
        )}

        <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="uppercase text-slate-400 border-b border-slate-800 bg-slate-950/60">
              <tr>
                <th className="px-4 py-3">User</th>
                <th className="px-4 py-3">Role</th>
                <th className="px-4 py-3">Department</th>
                <th className="px-4 py-3">MFA</th>
                <th className="px-4 py-3">Status / Lockout</th>
                <th className="px-4 py-3">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {pagedUsers.map((u) => {
                const isLocked = Boolean(u.locked_until && new Date(u.locked_until) > new Date());
                return (
                  <tr key={u.id}>
                    <td className="px-4 py-3">
                      <div className="font-semibold text-white">{u.full_name}</div>
                      <div className="font-mono text-slate-400">{u.username}</div>
                    </td>
                    <td className="px-4 py-3 text-sky-300 uppercase">{u.role.replace('_', ' ')}</td>
                    <td className="px-4 py-3 text-slate-300">{u.department_name}</td>
                    <td className="px-4 py-3 text-slate-300">{u.mfa_enabled ? 'Enabled' : 'Optional'}</td>
                    <td className="px-4 py-3">
                      {!u.is_active ? (
                        <span className="text-rose-400 font-medium">Deactivated</span>
                      ) : isLocked ? (
                        <span className="text-amber-400 font-medium">Locked ({u.failed_login_count} fails)</span>
                      ) : (
                        <span className="text-emerald-400 font-medium">Active</span>
                      )}
                    </td>
                    <td className="px-4 py-3 flex gap-2">
                      {isLocked && (
                        <button onClick={() => void unlockAccount(u)} className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-amber-500/15 text-amber-300 border border-amber-500/30">
                          <LockOpen className="w-3.5 h-3.5" />
                          Unlock
                        </button>
                      )}
                      <button
                        onClick={() => void toggleActive(u)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200"
                      >
                        {u.is_active ? <UserX className="w-3.5 h-3.5 text-rose-400" /> : <UserCheck className="w-3.5 h-3.5 text-emerald-400" />}
                        {u.is_active ? 'Deactivate' : 'Activate'}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </Layout>
  );
}
