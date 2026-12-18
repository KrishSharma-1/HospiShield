import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Link, useParams } from 'react-router-dom';
import { apiRequest, ApiError } from '../api/client';
import { Layout } from '../components/Layout';
import { useAuth } from '../context/AuthContext';
import type { AssignmentOut, PatientOut, RecordOut, UserOut } from '../types/api';

export function PatientDetailsPage() {
  const { id } = useParams();
  const { user } = useAuth();
  const [patient, setPatient] = useState<PatientOut | null>(null);
  const [assignments, setAssignments] = useState<AssignmentOut[]>([]);
  const [records, setRecords] = useState<RecordOut[]>([]);
  const [staffUsers, setStaffUsers] = useState<UserOut[]>([]);
  const [selectedStaffId, setSelectedStaffId] = useState<number>(0);
  const [phone, setPhone] = useState('');
  const [appointment, setAppointment] = useState('');
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const canEditDemographics = user?.role === 'admin' || user?.role === 'receptionist';
  const canAssign = user?.role === 'admin' || user?.role === 'receptionist' || user?.role === 'doctor';
  const canViewClinical = user?.role === 'admin' || user?.role === 'doctor' || user?.role === 'nurse';

  const loadAll = useCallback(async () => {
    if (!id) return;
    setError(null);
    try {
      const p = await apiRequest<PatientOut>(`/patients/${id}`);
      setPatient(p);
      setPhone(p.phone);
      setAppointment(p.appointment_info || '');
      const assigns = await apiRequest<AssignmentOut[]>(`/patients/${id}/assignments`);
      setAssignments(assigns);
      if (canViewClinical) {
        const recs = await apiRequest<RecordOut[]>(`/records?patient_id=${id}`);
        setRecords(recs);
      }
      if (canAssign) {
        const users = await apiRequest<UserOut[]>('/users');
        const clinicalStaff = users.filter((u) => u.is_active && (u.role === 'doctor' || u.role === 'nurse'));
        setStaffUsers(clinicalStaff);
        if (clinicalStaff.length > 0 && selectedStaffId === 0) {
          setSelectedStaffId(clinicalStaff[0].id);
        }
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load patient details.');
    }
  }, [id, canViewClinical, canAssign, selectedStaffId]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleUpdateDemographics = async (e: FormEvent) => {
    e.preventDefault();
    if (!id) return;
    try {
      const updated = await apiRequest<PatientOut>(`/patients/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({ phone, appointment_info: appointment }),
      });
      setPatient(updated);
      setMessage('Demographics and appointment updated.');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Update failed.');
    }
  };

  const handleAssignStaff = async (e: FormEvent) => {
    e.preventDefault();
    if (!id || !selectedStaffId) return;
    try {
      const staff = staffUsers.find((u) => u.id === selectedStaffId);
      await apiRequest(`/patients/${id}/assignments`, {
        method: 'POST',
        body: JSON.stringify({
          staff_user_id: selectedStaffId,
          assignment_role: staff?.role === 'nurse' ? 'ward_nurse' : 'attending_doctor',
        }),
      });
      setMessage('Care-team assignment updated.');
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Assignment failed.');
    }
  };

  return (
    <Layout title={patient ? `Patient: ${patient.full_name}` : 'Patient Details'}>
      {error && <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-200 text-sm mb-4">{error}</div>}
      {message && <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-200 text-sm mb-4">{message}</div>}

      {patient && (
        <div className="space-y-6">
          <div className="grid lg:grid-cols-2 gap-6">
            <div className="rounded-xl bg-slate-900 border border-slate-800 p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-white">Patient Demographics (Synthetic)</h2>
                <span className="font-mono text-xs text-sky-300">{patient.mrn}</span>
              </div>
              <div className="grid grid-cols-2 gap-3 text-sm">
                <div><span className="text-slate-400 text-xs block">DOB</span>{patient.dob}</div>
                <div><span className="text-slate-400 text-xs block">Gender / Blood</span>{patient.gender} • {patient.blood_group}</div>
                <div><span className="text-slate-400 text-xs block">Department</span>{patient.department_name}</div>
                <div><span className="text-slate-400 text-xs block">Emergency Contact</span>{patient.emergency_contact}</div>
                <div className="col-span-2"><span className="text-slate-400 text-xs block">Address</span>{patient.address}</div>
              </div>

              {canEditDemographics && (
                <form onSubmit={handleUpdateDemographics} className="pt-3 border-t border-slate-800 space-y-3">
                  <div>
                    <label className="block text-xs text-slate-400 mb-1">Phone</label>
                    <input value={phone} onChange={(e) => setPhone(e.target.value)} className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white" />
                  </div>
                  <div>
                    <label className="block text-xs text-slate-400 mb-1">Appointment</label>
                    <input value={appointment} onChange={(e) => setAppointment(e.target.value)} className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white" />
                  </div>
                  <button type="submit" className="px-4 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium">
                    Save Demographics
                  </button>
                </form>
              )}
            </div>

            <div className="rounded-xl bg-slate-900 border border-slate-800 p-5 space-y-4">
              <h2 className="text-sm font-semibold text-white">Assigned Care Team (Least-Privilege Scope)</h2>
              <div className="space-y-2">
                {assignments.map((a) => (
                  <div key={a.id} className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between text-xs">
                    <div>
                      <span className="font-medium text-white">{a.staff_full_name}</span>
                      <span className="text-slate-400 ml-2">({a.staff_role})</span>
                    </div>
                    <span className="text-sky-400">{a.assignment_role}</span>
                  </div>
                ))}
              </div>
              {canAssign && staffUsers.length > 0 && (
                <form onSubmit={handleAssignStaff} className="pt-3 border-t border-slate-800 flex gap-2">
                  <select
                    value={selectedStaffId}
                    onChange={(e) => setSelectedStaffId(Number(e.target.value))}
                    className="flex-1 px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white"
                  >
                    {staffUsers.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.full_name} ({s.role} • {s.department_code})
                      </option>
                    ))}
                  </select>
                  <button type="submit" className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium">
                    Assign
                  </button>
                </form>
              )}
            </div>
          </div>

          <div className="rounded-xl bg-slate-900 border border-slate-800 p-5">
            <div className="flex items-center justify-between mb-3">
              <h2 className="text-sm font-semibold text-white">Clinical Medical Records</h2>
              {canViewClinical && <Link to="/records" className="text-xs text-sky-400 hover:underline">Manage in Medical Records</Link>}
            </div>
            {!canViewClinical ? (
              <p className="text-xs text-amber-300">
                Restricted: Confidential diagnoses and lab documents are not accessible to your role.
              </p>
            ) : (
              <div className="space-y-3">
                {records.map((r) => (
                  <div key={r.id} className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-white text-sm">{r.title}</span>
                      <span className="text-xs text-sky-400">v{r.current_version} • {r.record_type}</span>
                    </div>
                    <p className="text-xs text-slate-300 mt-1"><strong>Diagnosis:</strong> {r.diagnosis}</p>
                    <p className="text-xs text-slate-400 mt-1"><strong>Treatment:</strong> {r.treatment_notes}</p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </Layout>
  );
}
