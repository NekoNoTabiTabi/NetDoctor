# NetDoctor - Network Monitoring and Performance Analysis System

Python 3.10+ with Tkinter. The application uses the Python standard library except for **ReportLab**, which generates PDF reports.

## Install and run

```bash
python -m pip install -r requirements.txt
python main.py                    # sign-in screen, then Tkinter GUI
python main.py --cli              # console mode: scan, test, score, report
python main.py --cli --diagnose   # layer-by-layer diagnosis only
python main.py --cli --network 192.168.1.0/28 --devices 192.168.1.1 --save-baseline
```

Tkinter ships with the python.org installers; on Linux install it with `sudo apt install python3-tk iputils-ping net-tools traceroute`. Use only on networks and devices you own or are authorised to assess.

### First sign-in

On first GUI launch, NetDoctor creates a default **Administrator** account named `admin` and displays a randomly generated temporary password. Sign in with it and change the password before entering the application. Passwords are stored as salted PBKDF2-HMAC-SHA256 hashes, never plain text. An Administrator can create Regular accounts from **Admin Tools**; each new Regular account must change its temporary password at first sign-in. The account store is `data/users.json`.

## User roles

- **Regular:** can view the network map, device details, statistics, diagnosis, security recommendations, reports, and Ask NetDoctor. Administrator controls remain visible but disabled with an “Administrator only” tooltip.
- **Administrator:** has the same views plus continuous ping, traceroute, account creation, and Windows Firewall actions.

## GUI workflow

1. Sign in. Scan the authorised network.
2. Use the interactive **Network Map** to select a device. Nodes show hostname and IP, status symbol/text, and status colour. The device panel shows MAC, vendor, latency, loss, open ports, and baseline status.
3. Test the selected device, run layer diagnosis, save a trusted baseline, and review statistics and recommendations.
4. Administrators can use **Admin Tools** for continuous ping and traceroute. On Windows, “Block on this computer” adds inbound/outbound rules to this computer's Windows Firewall only. Blocking the gateway or this computer's own IP is refused; confirmation and an audit entry are required. **Allow this IP** removes the NetDoctor rules. This is not ARP spoofing and does not affect the router or other devices. Firewall changes require Windows Administrator privileges; the feature is unavailable on non-Windows systems.
5. **Reports** provides an on-screen preview, default-printer dispatch, and PDF export. The original TXT and HTML reports remain available through **Generate report**.
6. **Ask NetDoctor** retrieves answers offline from `docs/project_knowledge.md`. It is a keyword-based project Q&A helper, not a generative or internet-connected AI service.

## Project layout

```text
main.py                         entry point (GUI login or --cli)
netdoctor/
  auth.py                       PBKDF2 password hashing, accounts, permission API
  map_layout.py                 pure network-map node geometry
  admin_tools.py                 continuous ping and traceroute helpers/parsers
  firewall.py                   local Windows Firewall rules and audit log
  knowledge.py                  offline keyword retrieval
  hci.py                        WCAG contrast calculations and palette pairs
  discovery.py, pinger.py, ...  existing discovery, tests, reports and workflow modules
  gui.py                        Tkinter interface
  report.py                     TXT, HTML, PDF, preview/print support
  session.py                    shared workflow for GUI and CLI
data/
  baseline.json                 created when a trusted baseline is saved
  users.json                    created on first GUI run; hashed passwords only
  audit.log                     created after a firewall action
reports/                        generated report files
logs/                           rotating application log
docs/
  GAP_ANALYSIS.md                original report-to-code review plus implementation notes
  USER_REQUIREMENTS_TRACEABILITY.md
  project_knowledge.md           editable source for Ask NetDoctor
  screenshots/                   legacy v2 screenshots (replace with v3 captures before presentation)
 tests/
  test_netdoctor.py              original core tests
  test_enhancements.py           new authentication, admin, map, PDF and HCI tests
```

## Tests

```bash
python -m unittest discover -s tests -t . -v
```

The enhancement tests use temporary files and mocked subprocess output, including default-printer dispatch. They do not send live pings, run real traceroutes, or change the host firewall. See `docs/USER_REQUIREMENTS_TRACEABILITY.md` for the objective-to-feature-to-test matrix and the manual verification boundary.

## Security and verification notes

- Protect `data/users.json` and `data/audit.log` with appropriate operating-system file permissions. The user store contains password hashes and salts, not plain-text passwords.
- The default Administrator password is generated randomly and displayed only during first-run bootstrap. Store it securely until changed.
- Continuous ping and traceroute are Administrator-only diagnostic tools; use them only on networks you are authorised to assess.
- Firewall actions apply to **this computer's Windows Firewall only**. They do not block an IP at the router or across the LAN.
- Actual Windows Firewall enforcement, elevation handling, real-LAN discovery, and physical printer output require manual testing on the target machines. Automated tests mock operating-system commands.
