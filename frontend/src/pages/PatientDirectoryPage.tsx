import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { Plus, Search } from 'lucide-react';
import { apiRequest, ApiError } from '../api/client';
import { Layout } from '../components/Layout';
import { TableControls } from '../components/TableControls';
import { useAuth } from '../context/AuthContext';
import type { DepartmentOut, PatientOut } from '../types/api';
import { exportToCsv, exportToPrintablePdf } from '../utils/export';

export function PatientDirectoryPage() {
  const { user } = useAuth();
  const [patients, setPatients] = useState<PatientOut[]>([]);
  const [departments, setDepartments] = useState<DepartmentOut[]>([]);
  const [search, setSearch] = useState('');
  const [sortBy, setSortBy] = useState('mrn');
  const [page, setPage] = useState(1);
  const pageSize = 10;
  const [showCreate, setShowCreate] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [mrn, setMrn] = useState('');
  const [fullName, setFullName] = useState('');
  const [dob, setDob] = useState('1992-05-14');
  const [gender, setGender] = useState('Female');
  const [phone, setPhone] = useState('+91-90000-00188');
  const [address, setAddress] = useState('Bengaluru Synthetic Ward');
  const [emergencyContact, setEmergencyContact] = useState('Contact (+91-90000-00189)');
  const [deptCode, setDeptCode] = useState('CARD');
  const [appointmentInfo, setAppointmentInfo] = useState('2026-12-21 10:00 Consultation');

  const canRegister = user?.role === 'admin' || user?.role === 'receptionist';

  const loadPatients = useCallback(async (q = '') => {
    try {
      const qs = q ? `?search=${encodeURIComponent(q)}` : '';
      const data = await apiRequest<PatientOut[]>(`/patients${qs}`);
      setPatients(data);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Failed to load patients');
    }
  }, []);

  useEffect(() => {
    void loadPatients();
    apiRequest<DepartmentOut[]>('/departments').then(setDepartments).catch(() => {});
  }, [loadPatients]);

  const handleRegister = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await apiRequest<PatientOut>('/patients', {
        method: 'POST',
        body: JSON.stringify({
          mrn: mrn.trim().toUpperCase(),
          full_name: fullName.trim(),
          dob,
          gender,
          phone,
          address,
          emergency_contact: emergencyContact,
          department_code: deptCode,
          appointment_info: appointmentInfo,
        }),
      });
      setShowCreate(false);
      setMrn('');
      setFullName('');
      await loadPatients(search);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to register patient');
    }
  };

  const sortedPatients = useMemo(() => {
    const list = [...patients];
    if (sortBy === 'name') list.sort((a, b) => a.full_name.localeCompare(b.full_name));
    else list.sort((a, b) => a.mrn.localeCompare(b.mrn));
    return list;
  }, [patients, sortBy]);

  const pagedPatients = sortedPatients.slice((page - 1) * pageSize, page * pageSize);

  const exportRows = () =>
    sortedPatients.map((p) => [p.mrn, p.full_name, p.department_name, p.dob, p.gender, p.appointment_info || '—']);

  return (
    <Layout title="Synthetic Patient Directory">
      <div className="space-y-4">
        <div className="flex flex-col sm:flex-row gap-3 justify-between">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void loadPatients(search);
            }}
            className="flex gap-2 flex-1 max-w-md"
          >
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-3" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search synthetic name or MRN..."
                className="w-full pl-9 pr-3 py-2 rounded-xl bg-slate-900 border border-slate-700 text-sm text-white focus:outline-none focus:border-sky-500"
              />
            </div>
            <button type="submit" className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-sm text-white">
              Search
            </button>
          </form>

          {canRegister && (
            <button
              onClick={() => setShowCreate((v) => !v)}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-medium"
            >
              <Plus className="w-4 h-4" />
              Register Synthetic Patient
            </button>
          )}
        </div>

        {error && <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-200 text-sm">{error}</div>}

        <TableControls
          totalItems={sortedPatients.length}
          page={page}
          pageSize={pageSize}
          onPageChange={setPage}
          sortOptions={[
            { value: 'mrn', label: 'MRN' },
            { value: 'name', label: 'Patient Name' },
          ]}
          sortValue={sortBy}
          onSortChange={setSortBy}
          onExportCsv={() =>
            exportToCsv('hospitalshield-patients.csv', ['MRN', 'Name', 'Department', 'DOB', 'Gender', 'Appointment'], exportRows())
          }
          onExportPdf={() =>
            exportToPrintablePdf('Synthetic Patient Directory', ['MRN', 'Name', 'Department', 'DOB', 'Gender', 'Appointment'], exportRows())
          }
        />

        {showCreate && canRegister && (
          <form onSubmit={handleRegister} className="rounded-xl bg-slate-900 border border-slate-800 p-5 grid sm:grid-cols-2 lg:grid-cols-3 gap-4">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Synthetic MRN</label>
              <input required value={mrn} onChange={(e) => setMrn(e.target.value)} placeholder="SYN-MRN-2001" className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white" />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Full Name (Synthetic)</label>
              <input required value={fullName} onChange={(e) => setFullName(e.target.value)} placeholder="Kavya Nair (Synthetic)" className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white" />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Department</label>
              <select value={deptCode} onChange={(e) => setDeptCode(e.target.value)} className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white">
                {departments.filter((d) => d.is_clinical).map((d) => (
                  <option key={d.code} value={d.code}>{d.name}</option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">DOB</label>
              <input required value={dob} onChange={(e) => setDob(e.target.value)} className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white" />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Gender</label>
              <input required value={gender} onChange={(e) => setGender(e.target.value)} className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white" />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Phone</label>
              <input required value={phone} onChange={(e) => setPhone(e.target.value)} className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white" />
            </div>
            <div className="sm:col-span-2">
              <label className="block text-xs text-slate-400 mb-1">Address</label>
              <input required value={address} onChange={(e) => setAddress(e.target.value)} className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white" />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Emergency Contact</label>
              <input required value={emergencyContact} onChange={(e) => setEmergencyContact(e.target.value)} className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white" />
            </div>
            <div className="sm:col-span-2 lg:col-span-3 flex items-center justify-between gap-4">
              <input value={appointmentInfo} onChange={(e) => setAppointmentInfo(e.target.value)} placeholder="Appointment schedule" className="flex-1 px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white" />
              <button type="submit" className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-medium">
                Save Patient
              </button>
            </div>
          </form>
        )}

        <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="text-xs uppercase text-slate-400 border-b border-slate-800 bg-slate-950/60">
              <tr>
                <th className="px-4 py-3">MRN</th>
                <th className="px-4 py-3">Patient Name</th>
                <th className="px-4 py-3">Department</th>
                <th className="px-4 py-3">DOB / Gender</th>
                <th className="px-4 py-3">Appointment</th>
                <th className="px-4 py-3">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {pagedPatients.map((p) => (
                <tr key={p.id} className="hover:bg-slate-800/40">
                  <td className="px-4 py-3 font-mono text-xs text-sky-300">{p.mrn}</td>
                  <td className="px-4 py-3 font-medium text-white">{p.full_name}</td>
                  <td className="px-4 py-3 text-slate-300">{p.department_name}</td>
                  <td className="px-4 py-3 text-slate-400 text-xs">{p.dob} • {p.gender}</td>
                  <td className="px-4 py-3 text-slate-400 text-xs">{p.appointment_info || '—'}</td>
                  <td className="px-4 py-3">
                    <Link to={`/patients/${p.id}`} className="text-sky-400 hover:underline text-xs font-medium">
                      View Details
                    </Link>
                  </td>
                </tr>
              ))}
              {patients.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-slate-400 text-sm">
                    No matching synthetic patients in your permitted scope.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </Layout>
  );
}
