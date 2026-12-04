# NetDoctor project knowledge (offline Q&A)

These draft answers are written from the current source code, unit tests, and project documentation. The Ask NetDoctor panel retrieves the closest entry by keyword overlap; it does not call an online AI service. Entries marked **[CONFIRM WITH REAL TEST]** need the team's own observed result added after a live test on an authorised network or Windows workstation. Please review and edit the wording before presentation.

## Q: Why did we add Regular and Administrator roles?
We added two roles so people who only need to monitor the network can inspect the same information without being able to change this computer's firewall or run the administrator-only diagnostic tools. The GUI asks the permission API whether an action is allowed; it does not decide access by comparing a role name in each button handler. A Regular account can still view the network map, results, diagnosis, security recommendations, reports, and project notes.

## Q: How do we store passwords?
We do not store plain-text passwords. During account creation we generate a separate random salt for each account and derive a SHA-256 PBKDF2-HMAC digest using 310,000 iterations. At sign-in we derive a new digest from the submitted password and stored salt, then compare it with a constant-time comparison. On first run we create an Administrator account with a randomly generated temporary password and require a password change before opening the monitoring workspace.

## Q: Why did we replace the device list with a network map?
We wanted the user to see the gateway and the devices connected to it at a glance. Each device is drawn as a node connected to the gateway, with its name and IP address. A node also has a text cue: UP, UP! (measured high loss or latency), DOWN, or UNKNOWN. The map uses green for online, red for offline, and amber for devices absent from the saved baseline. We keep the node-position calculation in a separate pure function so its geometry can be tested without starting Tkinter.

## Q: How does the network map decide whether a device is unknown?
After discovery, the session compares devices with the saved baseline. It matches by MAC address where available and falls back to IP when a MAC address is unavailable. If a baseline exists and a device is not in it, the map labels it UNKNOWN. If no baseline has been saved, the info panel says that no baseline is available instead of claiming that every device is trusted.

## Q: How did we implement Continuous ping?
We run one operating-system ping request at a time in a worker thread, rather than running a blocking loop in the Tkinter event thread. We reuse `pinger.parse_ping_output` to read each response. A reply adds a latency sample; a missing reply is logged as RTO. The monitor keeps sent, received, and lost counts and calculates minimum, average, and maximum latency from replies. It also checks for alternating success and timeout observations and flags an intermittent connection. The Stop test button signals a threading event so the worker can exit cleanly. **[CONFIRM WITH REAL TEST: run the monitor against an authorised device, check the live chart and counts, then measure how quickly Stop test returns.]**

## Q: How did we test the ping parser?
During our automated parser tests, we supplied sample Windows, Linux and macOS ping output to `pinger.parse_ping_output` and checked the latency values it extracted. These are test fixtures, not observations from a live network. **[CONFIRM WITH REAL TEST: record a short live ping session on the authorised test LAN and add the observed output and timing here.]**

## Q: What does RTO mean in the Continuous ping log?
RTO means request timed out. In our monitor, it is recorded when the ping command returns no parseable reply for that request. It increments the lost count and appears as a red marker in the latency chart, while successful replies are shown as green latency points.

## Q: How does Trace route work?
Before starting the command, we validate the selected address with Python's `ipaddress` module. We build a list of command arguments and pass that list to `subprocess.run`; we do not build a shell command string. On Windows we use `tracert`; on Linux and macOS we use `traceroute`. The parser turns hop output into hop number, IP address, and average reported milliseconds, and it preserves a timeout as a visible Timeout row. **[CONFIRM WITH REAL TEST: run the command on Windows, Linux and macOS and compare the displayed hops with the terminal output.]**

## Q: What does Block on this computer do?
On Windows, we add inbound and outbound rules to this computer's Windows Defender Firewall. The rule names begin with `NetDoctor-`, so the app can remove its own rules when the user chooses Allow this IP. Before adding rules, the app asks for confirmation and refuses to block the detected gateway or this computer's own IP. Each successful block or allow operation is written to `data/audit.log` with the account name, action, IP address, and timestamp. This is a local firewall action; it is not ARP spoofing and does not change the router or other devices.

## Q: Why can Block on this computer fail?
Windows Firewall changes require an elevated Windows session. If Windows reports access denied or elevation is required, NetDoctor tells the user to restart the application as Administrator. The feature is unavailable on non-Windows operating systems. **[CONFIRM WITH REAL TEST: run a block and undo on a dedicated Windows test machine, verify the rules in Windows Defender Firewall, and confirm the audit log.]**

## Q: What report formats can NetDoctor produce?
The original text and HTML reports remain available. We added an on-screen text preview, a PDF export generated with ReportLab, and a print action that sends a generated PDF to the operating system's default printer. PDF creation is covered by a test that checks that the output exists and is not empty. **[CONFIRM WITH REAL TEST: verify the print dialog or printer queue on the target operating systems.]**

## Q: How does Ask NetDoctor answer questions?
We keep the team's project explanations in this editable Markdown file. The panel splits it into Q&A entries, tokenises the question and each entry, and returns the entry with the greatest keyword overlap. If no keywords match, it says, "I don't have that in our notes." This keeps the first version offline and lets the team review the explanations before presenting them.

## Q: Which Human-Computer Interaction principles did we apply?
We use consistent spacing and typography, high-contrast text/background pairs, visible focus styling, labelled actions, and disabled controls with an Administrator only tooltip. Device status is shown through both colour and text/symbol cues. Error messages describe the problem and, where possible, the next step the user should take. Automated tests calculate the documented text/background contrast ratios and require at least 4.5:1.

## Q: What have we actually tested?
Our automated tests use temporary user stores, sample ping and traceroute output, mocked subprocess calls, temporary audit files, pure map-layout calculations, and generated PDF files. These tests do not require a live network. **[CONFIRM WITH REAL TEST: perform a supervised scan on an authorised LAN; check a Windows workstation for block/allow behaviour and elevation handling; and verify default-printer output.]**
