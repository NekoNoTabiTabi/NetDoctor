# NetDoctor user problems, objectives, and traceability

## Problem statements

**Regular user.** A Regular user can see the network devices and their test results, but cannot easily distinguish an unfamiliar device from a trusted one or identify a device with unstable connectivity from a quick overview. The user needs a clear, accessible view of online, offline, unknown, and unstable measured status without access to administrative actions.

**Administrator.** An Administrator can identify a device or connectivity problem but needs safe, auditable tools to investigate it further and take a local action when appropriate. The Administrator needs continuous ping, traceroute, and a reversible local firewall action, with safeguards against blocking the gateway or this computer.

## Objectives

1. Provide authenticated Regular and Administrator accounts, hashed passwords, and forced change of temporary passwords.
2. Give both roles the same monitoring and reporting views, while exposing administrative controls in a clearly disabled state to Regular users.
3. Present the gateway and discovered devices in an interactive map with accessible status cues and a device detail panel.
4. Let Administrators continuously ping a selected device, view live latency and RTO events, and inspect sent/received/lost counts and latency statistics.
5. Let Administrators trace a selected IP using the host operating system's traceroute utility, with validated input and structured hop results.
6. Let Administrators block or allow a selected IP using only this Windows computer's firewall, with confirmation, protected-address checks, elevation feedback, undo, and audit logging.
7. Provide report preview, default-printer output, PDF export, and retain text and HTML reports.
8. Provide an offline project Q&A assistant grounded in an editable knowledge file.
9. Apply measurable accessibility and HCI principles, and keep documentation aligned with tested implementation behaviour.

## Traceability matrix

| Objective | Feature / evidence | Source files | Automated test |
|---|---|---|---|
| 1 | Login, per-user PBKDF2-HMAC salt/digest, bootstrap admin, forced password change | `netdoctor/auth.py`, `netdoctor/gui.py`, `data/users.json` (created on first run) | `tests/test_enhancements.py::AuthenticationTests` |
| 2 | Permission API; same pages; disabled controls with tooltip | `netdoctor/auth.py`, `netdoctor/gui.py` | `tests/test_enhancements.py::AuthenticationTests` |
| 3 | Canvas map, status text/shape cues, device detail, pure radial layout | `netdoctor/map_layout.py`, `netdoctor/gui.py` | `tests/test_enhancements.py::MapLayoutTests` |
| 4 | Worker-thread continuous ping, parser reuse, RTO, live stats/chart | `netdoctor/admin_tools.py`, `netdoctor/pinger.py`, `netdoctor/gui.py` | `tests/test_enhancements.py::ContinuousPingTests` |
| 5 | `ipaddress` validation, OS-specific argument list, hop parser | `netdoctor/admin_tools.py`, `netdoctor/gui.py` | `tests/test_enhancements.py::TracerouteTests` |
| 6 | Windows Firewall `NetDoctor-` rules, guardrails, audit, undo | `netdoctor/firewall.py`, `netdoctor/gui.py` | `tests/test_enhancements.py::FirewallTests` |
| 7 | Preview, default-printer dispatch, PDF export; TXT/HTML retained | `netdoctor/report.py`, `netdoctor/session.py`, `netdoctor/gui.py`, `requirements.txt` | `tests/test_enhancements.py::PdfReportTests` |
| 8 | Offline keyword Q&A from editable project notes | `netdoctor/knowledge.py`, `docs/project_knowledge.md`, `netdoctor/gui.py` | `tests/test_enhancements.py::KnowledgeTests` |
| 9 | Contrast calculation, disabled states, cues, labels, next-step errors, documentation audit | `netdoctor/hci.py`, `netdoctor/gui.py`, this document, `README.md` | `tests/test_enhancements.py::HciTests` |

## HCI principles applied

| Principle | Application in NetDoctor |
|---|---|
| Perceivability and WCAG AA contrast | Text/background palette pairs are checked in a unit test at a minimum 4.5:1 ratio (`netdoctor/hci.py`). |
| Do not use colour alone | Map nodes combine colour with UP/UP!/DOWN/UNKNOWN text and distinct symbols; UP! flags measured high loss or latency; the legend explains each state. |
| Consistency | Shared typography, spacing, button styles, headings, and status vocabulary are used across pages. |
| Visibility of system status | Scan progress, status bar messages, live ping log/chart, and report completion messages show what the application is doing. |
| Recognition rather than recall | The map legend, selected-device details, labelled controls, and persistent gateway/subnet information keep key context visible. |
| Error prevention | IP validation precedes traceroute; firewall operations require confirmation and reject gateway/local IP addresses. |
| User control and freedom | Continuous ping has a Stop test action; the local firewall block has a matching Allow this IP undo action. |
| Keyboard accessibility | Entry fields support Return; controls use native Tk/ttk focus behaviour and focus styling. |
| Clear disabled state | Administrative controls remain visible but disabled to Regular users and provide an Administrator only tooltip. |
| Helpful error recovery | Errors explain the failure and include a next step where known, such as restarting as Administrator. |

## Documentation-to-application audit

The uploaded repository did not contain a separate Final Technical Report document (PDF/DOCX). This audit therefore compares the application with the included `README.md` and `docs/GAP_ANALYSIS.md`; the separate report should be supplied for a line-by-line report audit.

The current code, not earlier report claims, is the implementation source of truth. The screenshots in `docs/screenshots/` are legacy v2 captures and are not evidence of the v3 network-map layout. The following earlier statements were corrected in the README and this documentation:

- **Standard-library only / no installation required:** no longer accurate because PDF generation uses ReportLab. Install the dependency from `requirements.txt`.
- **Device list / multi-select:** replaced by a clickable network map with one selected device at a time. Testing and administrator tools act on the selected node.
- **Only text and HTML reports:** incomplete. Text and HTML remain, with preview, PDF export, and default-printer dispatch added.
- **No login or user roles:** no longer accurate. The GUI now requires sign-in and supports Regular and Administrator roles.
- **No administrator tools:** no longer accurate. Continuous ping and traceroute are Administrator-only. Local IP blocking is available only on Windows and requires elevation.
- **PDF / printing:** the application code can create a PDF and dispatch it to the OS printer command; actual physical printer output has not been verified by automated tests.
- **Firewall actions:** automated tests mock `netsh`; actual firewall enforcement must be confirmed on a dedicated Windows test machine before claiming live verification.
- **Ask NetDoctor:** this is offline keyword retrieval from project notes, not a generative AI model and not a network-connected assistant.

## Verification boundary

Automated tests cover pure logic, parsers, mocked subprocess calls, temporary user/audit files, contrast calculations, and PDF file creation. They do not prove successful operation on a real LAN, a Windows firewall, or a physical printer. Those items remain marked for manual confirmation in `docs/project_knowledge.md`.
