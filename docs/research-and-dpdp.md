# HospitalShield — Societal Research, Survey Design & DPDP Act 2023 Considerations

## 1. Societal Problem Statement (VTU `1BCP308`)

Healthcare digitization in India (clinics, diagnostic centers, and district/teaching hospitals) has accelerated electronic medical record (EMR) adoption, yet cybersecurity controls at smaller and mid-sized facilities often lag behind enterprise threats. A single ransomware outage or insider breach can:
- Halt emergency care and lab reporting.
- Expose sensitive diagnoses, prescriptions, and identity documents.
- Erode patient trust in digital health services.

HospitalShield addresses this societal gap by offering an approachable, open, demonstrable blueprint combining **clinical usability** with **practical defensive security controls**.

---

## 2. Stakeholder Analysis

| Stakeholder | Key Needs | Primary Risks |
|---|---|---|
| **Patients** | Privacy of diagnoses, prescriptions, and phone/address details; reliable care continuity | Identity theft, stigma from leaked reports, delayed treatment during ransomware downtime |
| **Doctors & Nurses** | Fast access to assigned patients' records and version history without friction | Account lockout errors during emergencies, tampered prescriptions |
| **Front-Desk / Receptionists** | Quick registration and demographic updates | Accidental or curious exposure to confidential clinical files |
| **Hospital Administrators** | Visibility into hospital security posture, staff access governance, reliable backups | Silent data exfiltration, irreversible file loss |
| **Security Officers** | Explainable alerts, audit trails that detect tampering, structured incident triage | Alert fatigue from unexplained black-box warnings |

---

## 3. Stakeholder Survey Questions (Field / Student Study Template)

1. *Clinical Staff:* How are patient files currently shared between reception, nursing stations, and doctors (paper, shared PC logins, messaging apps, or EMR)?
2. *Access Control:* Do front-desk or administrative staff currently share accounts or have read access to diagnostic lab reports?
3. *Authentication:* Are individual user logins and automatic session timeouts enforced on ward terminals?
4. *Backups:* How frequently are clinical records backed up, and have offline/isolated recovery drills ever been tested?
5. *Awareness:* Have staff received training to recognize phishing emails or suspicious USB/file attachments?

---

## 4. Existing Solutions vs. HospitalShield Prototype

- **Commercial Hospital SIEM / Enterprise EMR Suites:** Feature-rich but cost-prohibitive and complex for small clinics or student cybersecurity education.
- **Basic Academic Hospital Management Systems (HMS):** Typically implement basic CRUD with a single login table and no backend IDOR defense, no hash-chained audit log, no anomaly rules, and no backup recovery drill.
- **HospitalShield Niche:** Bridges HMS functionality with defensive security engineering—demonstrating RBAC/ABAC, tamper-evident logging, explainable rule detection, encrypted storage, and ransomware recovery in one cohesive educational prototype.

---

## 5. Indian Legal & Privacy Considerations (DPDP Act, 2023)

Under India's **Digital Personal Data Protection Act, 2023** (and related healthcare data governance principles):
- **Data Minimization & Purpose Limitation:** HospitalShield separates administrative demographics (`patients`) from confidential clinical data (`patient_records`, `medical_documents`) and blocks non-clinical roles from viewing clinical reports.
- **Reasonable Security Safeguards:** Argon2id password hashing, AES-256-GCM document encryption at rest, HTTPS in deployment, least-privilege RBAC/ABAC, and tamper-evident audit logging illustrate technical safeguards against unauthorized access or breach.
- **Breach Visibility & Accountability:** Real-time alerts, `security_incidents`, and `audit_logs` support timely detection and internal investigation.
- **Important Legal Caveat:** **This student prototype is NOT certified or legally compliant with the DPDP Act, 2023, ABDM guidelines, or HIPAA.** Full statutory compliance requires formal Data Fiduciary governance, verified consent flows, grievance redressal mechanisms, Data Protection Officer oversight, legal retention schedules, and independent security audits beyond software code.
