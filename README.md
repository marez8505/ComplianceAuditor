# ComplianceAuditor

**A multi-framework security compliance auditing tool for Python.**

Author: Edward Marez | License: MIT  
Course Coverage: ACC **CSIS-3313** Risk Management and Compliance · **CSIS-4323** IT Security Auditing

---

## Overview

ComplianceAuditor is a production-quality Python framework that performs automated security compliance auditing across four industry-standard frameworks. It runs **real checks** against the live Linux system — reading configuration files, querying sysctl parameters, and inspecting file permissions — then produces risk-scored findings, gap analyses, and professional HTML/JSON reports.

```
╔════════════════════════════════════════════════════════╗
║  Supported Frameworks                                  ║
║  ─────────────────────────────────────────────────     ║
║  NIST 800-53 Rev 5    25+ controls (AC/AU/CM/IA/SC/SI) ║
║  CIS Benchmarks Linux 43+ checks  (Level 1 & 2)       ║
║  PCI-DSS 4.0          26+ requirements (Req 1-12)     ║
║  HIPAA Security Rule  25+ safeguards (Admin/Phys/Tech) ║
╚════════════════════════════════════════════════════════╝
```

---

## Installation

```bash
# Clone or copy the project
cd ComplianceAuditor

# Install dependencies
pip install -r requirements.txt

# Install the package (development mode)
pip install -e .
```

**Requirements:** Python 3.8+, `pyyaml`, `jinja2`  
No root required for most checks (some sysctl/iptables reads are best-effort).

---

## Quick Start

```bash
# Run the full demo — audits NIST + CIS, generates all report types
python -m complianceauditor demo

# Audit against NIST 800-53 (Moderate baseline)
python -m complianceauditor audit --framework nist --baseline Moderate

# Audit all frameworks and save results
python -m complianceauditor audit --all --output full_audit.json

# Check a single control interactively
python -m complianceauditor check --control AC-7 --framework nist

# Run risk assessment on saved results
python -m complianceauditor risk --input full_audit.json

# Cross-framework comparison
python -m complianceauditor compare --frameworks nist,pci,hipaa

# Generate HTML full report
python -m complianceauditor report --input full_audit.json --format html --type full

# Generate HTML executive summary
python -m complianceauditor report --input full_audit.json --format html --type executive
```

---

## Compliance Frameworks

### NIST 800-53 Rev 5

NIST SP 800-53 is the gold standard for federal information systems security. It provides a catalog of 1,000+ controls organized into 20 families. ComplianceAuditor implements the six most critical families:

| Family | ID | Controls Checked |
|--------|-----|-----------------|
| Access Control | AC | AC-2, AC-3, AC-6, AC-7, AC-17 |
| Audit & Accountability | AU | AU-2, AU-3, AU-6, AU-8, AU-12 |
| Configuration Management | CM | CM-2, CM-6, CM-7, CM-8 |
| Identification & Authentication | IA | IA-2, IA-5, IA-8 |
| System & Communications Protection | SC | SC-7, SC-8, SC-12, SC-13 |
| System & Information Integrity | SI | SI-2, SI-3, SI-4, SI-5 |

**Who needs it:** US federal agencies (required by FISMA), federal contractors, organizations seeking FedRAMP authorization.

**Baselines:** Low, Moderate (default), High — higher baselines require more controls.

### CIS Benchmarks for Linux

The Center for Internet Security (CIS) Benchmarks provide prescriptive, actionable hardening guidance. These checks run **live** against the system:

| Category | Checks |
|----------|--------|
| Filesystem Configuration | /tmp, /var/tmp mount options, disabled filesystems |
| SSH Configuration | PermitRootLogin, MaxAuthTries, X11Forwarding, Protocol, Ciphers |
| PAM Configuration | Password complexity, account lockout (faillock) |
| User Accounts | PASS_MAX_DAYS, UID 0 audit, empty passwords |
| Network Parameters | IP forwarding, ICMP redirects, SYN cookies (sysctl) |
| File Permissions | /etc/passwd, /etc/shadow, /etc/sudoers permissions |
| Logging & Auditing | auditd, rsyslog installation and status |

**Who needs it:** Any Linux server operator; particularly relevant for SOC 2, ISO 27001, PCI-DSS, and HIPAA technical controls.

**Levels:** Level 1 (basic, no service disruption) and Level 2 (defense-in-depth).

### PCI-DSS 4.0

The Payment Card Industry Data Security Standard applies to any entity that processes, stores, or transmits payment card data. PCI-DSS 4.0 (released 2022, mandatory by 2025) introduces significant changes including customized implementations.

| Requirement | Focus |
|-------------|-------|
| Req 1-2 | Network security controls, secure configurations |
| Req 3-4 | Protect stored data, encrypt transmissions |
| Req 5-6 | Anti-malware, secure development |
| Req 7-8 | Access control, authentication (now requires MFA for all CDE access) |
| Req 9-10 | Physical access, logging and monitoring |
| Req 11-12 | Security testing, policy and governance |

**Who needs it:** Merchants, payment processors, card brands, service providers handling card data.

### HIPAA Security Rule (45 CFR Part 164)

HIPAA's Security Rule protects electronic Protected Health Information (ePHI). It requires Administrative, Physical, and Technical safeguards categorized as "Required" or "Addressable."

| Category | Safeguards |
|----------|-----------|
| Administrative | Risk analysis, workforce security, access management, training, incident response, contingency plan |
| Physical | Facility access, workstation controls, device/media controls |
| Technical | Access control, audit controls, integrity, authentication, transmission security |

**Who needs it:** Covered entities (healthcare providers, health plans, clearinghouses) and their Business Associates.

---

## Risk Assessment Methodology

ComplianceAuditor uses the industry-standard **Likelihood × Impact** risk matrix:

```
Risk Score = Likelihood (1-5) × Impact (1-5) = 1-25

Risk Levels:
  ████ CRITICAL  20-25  Immediate action (24-72 hours)
  ████ HIGH      15-19  Address within 30 days
  ████ MEDIUM    10-14  Address within 90 days
  ████ LOW        5-9   Next planning cycle
  ████ INFO       1-4   Informational / monitoring

Likelihood Scale:        Impact Scale:
  1 = Rare               1 = Negligible
  2 = Unlikely           2 = Minor
  3 = Possible           3 = Moderate
  4 = Likely             4 = Major
  5 = Almost Certain     5 = Catastrophic
```

Each control in the framework JSON definitions carries pre-assigned likelihood and impact scores based on NIST SP 800-30 guidance. When a check fails, its risk score (L × I) is included in the aggregate framework risk score and the overall risk heat map.

---

## Sample Audit Output

```
╔══════════════════════════════════════════════════════════════════════╗
  COMPLIANCE SCORECARD
  Framework:  NIST 800-53 Rev 5
  Baseline:   Moderate
  Host:       audit-server
  Audit Time: 2026-03-31T14:00:00Z
──────────────────────────────────────────────────────────────────────
  Total Checks:       25
  Passed:              9
  Failed:              8
  Not Applicable:      2
  Manual Review:       6
  
  Compliance: [████████░░░░░░░░░░░░░░░░░░░░░░] 52.9%  
  Risk Score: 178
──────────────────────────────────────────────────────────────────────
  TOP 5 RISK FINDINGS:
  
  1. [CRITICAL] AC-17 — Remote Access
     Score: 16 | PermitRootLogin is not disabled
     Fix:   Set in /etc/ssh/sshd_config: PermitRootLogin no
  
  2. [HIGH    ] SI-3 — Malicious Code Protection
     Score: 12 | No anti-malware tools found (ClamAV, AIDE, rkhunter)
     Fix:   Install antivirus/antimalware software (ClamAV on Linux)
  
  3. [HIGH    ] AU-2 — Event Logging  
     Score: 9 | auditd not installed
     Fix:   Install auditd: apt-get install auditd audispd-plugins
  
  4. [MEDIUM  ] IA-5 — Authenticator Management
     Score: 9 | PASS_MIN_LEN=5 (should be ≥8, recommend ≥14)
     Fix:   Set minimum password length to 14+ characters
  
  5. [MEDIUM  ] SC-7 — Boundary Protection
     Score: 16 | No active host-based firewall detected
     Fix:   Enable and configure host-based firewall (iptables/nftables/ufw)
╚══════════════════════════════════════════════════════════════════════╝
```

### Risk Heat Map

```
RISK HEAT MAP  (L=Likelihood, I=Impact  Scale: 1=Low → 5=High)

              I=1      I=2      I=3      I=4      I=5
          Negligible    Minor  Moderate    Major  Catastrophic
────────────────────────────────────────────────────────────────
  L=5 Almost     M        M        H       C:1      C:2
   L=4 Likely    L        M       M:1      H:1      C:1
 L=3 Possible    L        L        M        M        H
L=2 Unlikely     I        L        L        M        M
    L=1 Rare     I        I        L        L        M
────────────────────────────────────────────────────────────────
Legend: C=Critical  H=High  M=Medium  L=Low  I=Info  (N = findings count)
```

---

## Cross-Framework Control Mapping

ComplianceAuditor maps equivalent controls across frameworks so you can remediate once and satisfy multiple requirements:

```
Theme                              NIST      CIS       PCI       HIPAA
─────────────────────────────────────────────────────────────────────────
Account Lockout / Failed Login     AC-7    CIS-5.3.1  PCI-8.3  164.312(d)
SSH Root Login Disabled            AC-17   CIS-5.2.8  PCI-2.1  164.312(a)
Audit Event Logging                AU-2    CIS-4.1.1  PCI-10.1 164.312(b)
Password Policy                    IA-5    CIS-5.4.1  PCI-8.3  164.312(d)
Least Privilege                    AC-6    CIS-6.2.3  PCI-7.1  164.308(a)(4)
Firewall / Boundary Protection     SC-7    CIS-3.1.1  PCI-1.2  164.312(e)(1)
Encryption / Transmission          SC-8/13 CIS-5.2.10 PCI-4.1  164.312(e)
```

**Benefit:** Fixing SSH root login (one configuration change) satisfies NIST AC-17, CIS-5.2.8, PCI-DSS 2.1, and HIPAA 164.312(a) simultaneously.

---

## Project Structure

```
ComplianceAuditor/
├── complianceauditor/
│   ├── __init__.py                    # Package exports
│   ├── __main__.py                    # python -m complianceauditor entry point
│   ├── main.py                        # CLI: audit, check, report, compare, risk, demo
│   ├── audit_trail.py                 # Tamper-evident audit log with SHA-256 hash chaining
│   ├── utils.py                       # Formatting, colors, helpers
│   ├── frameworks/
│   │   ├── base_framework.py          # Abstract base + CheckResult, AuditResult, RiskLevel
│   │   ├── nist_800_53.py             # NIST 800-53 Rev 5 (25+ controls, 6 families)
│   │   ├── cis_linux.py               # CIS Linux Benchmarks (43+ checks, live system)
│   │   ├── pci_dss.py                 # PCI-DSS 4.0 (26+ requirements)
│   │   └── hipaa.py                   # HIPAA Security Rule (25+ safeguards)
│   ├── controls/
│   │   ├── nist_controls.json         # NIST control definitions with L×I scores
│   │   ├── cis_benchmarks.json        # CIS check definitions
│   │   ├── pci_requirements.json      # PCI-DSS requirement definitions
│   │   └── hipaa_safeguards.json      # HIPAA safeguard definitions
│   ├── auditors/
│   │   ├── system_auditor.py          # Live system data collection (files, sysctl, services)
│   │   ├── network_auditor.py         # Firewall, ports, network hardening
│   │   ├── access_auditor.py          # Users, sudo, password policy
│   │   ├── logging_auditor.py         # auditd, rsyslog, NTP
│   │   └── crypto_auditor.py          # SSH ciphers, LUKS, OpenSSL
│   ├── risk/
│   │   ├── risk_engine.py             # L×I risk scoring, RiskAssessment, RiskFinding
│   │   ├── risk_matrix.py             # Text-based 5×5 risk heat map
│   │   └── gap_analyzer.py            # Gap analysis + cross-framework crosswalk
│   └── reporting/
│       ├── report_generator.py        # HTML and JSON report generation
│       ├── scorecard.py               # Terminal compliance scorecard
│       └── templates/
│           ├── audit_report.html      # Full audit report (Jinja2)
│           ├── executive_summary.html # Executive summary (Jinja2)
│           └── scorecard.html         # Scorecard template
├── tests/
│   ├── test_nist_framework.py         # NIST framework + CheckResult + RiskLevel tests
│   ├── test_system_auditor.py         # Live system auditor + CIS check tests
│   ├── test_risk_engine.py            # Risk engine + matrix + audit trail tests
│   └── test_gap_analyzer.py           # Gap analysis + crosswalk + integration tests
├── requirements.txt
├── setup.py
├── LICENSE
└── README.md
```

---

## Course Mapping

### CSIS-3313: Risk Management and Compliance

| Topic | ComplianceAuditor Component |
|-------|-----------------------------|
| Risk identification | `risk_engine.py` — L×I scoring per control |
| Risk analysis | `risk_matrix.py` — 5×5 heat map visualization |
| Risk assessment | `RiskAssessment` — aggregate scores, priority buckets |
| Compliance frameworks | `nist_800_53.py`, `pci_dss.py`, `hipaa.py` |
| Gap analysis | `gap_analyzer.py` — identifies missing controls |
| Control mapping | `CONTROL_CROSSWALK` — equivalency across frameworks |
| Policy documentation | HIPAA/PCI-DSS manual check categories |

### CSIS-4323: IT Security Auditing

| Topic | ComplianceAuditor Component |
|-------|-----------------------------|
| Audit planning | CLI `audit` command with baseline/framework selection |
| Evidence collection | `system_auditor.py` — reads live system config |
| Control testing | `cis_linux.py` — 43+ executable technical checks |
| Audit documentation | `audit_trail.py` — tamper-evident SHA-256 log |
| Finding prioritization | Risk scoring + `top_findings` ranking |
| Audit reporting | `report_generator.py` — HTML full and executive reports |
| Compliance scoring | `scorecard.py` — pass/fail/N/A percentages |
| Technical controls | `crypto_auditor.py`, `network_auditor.py`, `access_auditor.py` |

---

## Running the Tests

```bash
cd ComplianceAuditor

# Run all tests
python -m pytest tests/ -v

# Run with coverage
python -m pytest tests/ --cov=complianceauditor --cov-report=term-missing

# Run individual test files
python -m pytest tests/test_nist_framework.py -v
python -m pytest tests/test_system_auditor.py -v
python -m pytest tests/test_risk_engine.py -v
python -m pytest tests/test_gap_analyzer.py -v

# Run without pytest (stdlib only)
python -m unittest discover tests/ -v
```

---

## Architecture Notes

### System Checks Design

All system checks use graceful fallbacks:
- Files that don't exist return `NOT_APPLICABLE` rather than `ERROR`
- Commands that fail (no root, not installed) return the default value
- Checks that need manual review return `MANUAL` status with guidance

### Hash-Chained Audit Trail

The `AuditTrail` class implements a blockchain-style hash chain:
```
Entry 1: hash(content₁)     → H₁
Entry 2: hash(content₂ + H₁) → H₂
Entry 3: hash(content₃ + H₂) → H₃
...
```
Modifying any entry invalidates all subsequent hashes, making tampering detectable. This satisfies NIST AU-9 (Protection of Audit Information) and PCI-DSS 10.5.

### Adding Custom Frameworks

1. Create a JSON definition file in `complianceauditor/controls/`
2. Subclass `BaseFramework` and implement `load_controls()`, `run_audit()`, `get_framework_info()`
3. Register in `complianceauditor/frameworks/__init__.py`

---

## License

MIT License — Copyright (c) 2026 Edward Marez. See [LICENSE](LICENSE) for full text.
