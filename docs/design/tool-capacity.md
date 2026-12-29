# Scanning tools at once

Every module runs on its own thread, so a large scan could start all its tools together, and two scans run at a time.
Each tool now takes a **slot** before it starts.

- **Slots** = the CPU cores of the scan worker, or its gigabytes of memory less 2 for the worker itself, whichever is
  fewer, at least 2. A worker with 6 cores and a 6 GB limit has 4. They count over all running scans (Redis). The limit
  read is the container's own control group, not the machine's memory.
- **Low memory:** with less than 1 GB free under the container's limit, the next tool waits until a running one ends.
  One tool may always run.
- **Setting:** Settings > Network > Scanning Tools at Once (`_toolsatonce`, `SF_TOOLS_AT_ONCE`); 0 is automatic.
- A waiting tool is named in the scan log. Its time limit starts when it does, and the wait is not counted against a
  module's time budget, so nothing is cut or skipped. A scan with
  many tools can take longer.

Gated: nmap, naabu, masscan, nuclei, httpx, katana, ffuf, gobuster, nikto, arjun, dalfox, sqlmap, sslscan, sslyze,
testssl.sh, WhatWeb and gowitness. Not gated: the other tools, which are short or light.

The memory each tool needs was not measured. The figures (2 GB for the worker, 1 GB a slot, 1 GB free) are estimates, so
the limit makes running out of memory much less likely but cannot rule it out: a tool can grow after it has started.
