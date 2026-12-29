# Scanning tools at once

Every module runs on its own thread, so a large scan could start all its tools together, and two scans run at a time.
Each tool now takes a **slot** before it starts.

- **Slots** = the CPU cores or the gigabytes of memory of the scan worker, whichever is fewer, at least 2. A worker with 6
  cores and a 6 GB limit has 6. They count over all running scans (Redis).
- **Low memory:** with less than 768 MB free under the container's limit, the next tool waits until a running one ends.
  One tool may always run.
- **Setting:** Settings > Network > Scanning Tools at Once (`_toolsatonce`, `SF_TOOLS_AT_ONCE`); 0 is automatic.
- A waiting tool is named in the scan log. Its time limit starts when it does, so nothing is cut or skipped. A scan with
  many tools can take longer.

Gated: nmap, naabu, masscan, nuclei, httpx, katana, ffuf, gobuster, nikto, arjun, dalfox, sqlmap, sslscan, sslyze,
testssl.sh, WhatWeb and gowitness. Not gated: the other tools, which are short or light.

The memory each tool needs was not measured. The two figures (1 GB a slot, 768 MB free) are estimates.
