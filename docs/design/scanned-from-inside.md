# An address scanned from inside its own network

A scanner at home that scans its own public address does not see what the internet sees. The router recognises the address
as its own and may answer as it does for the devices at home, with its admin page or with services that are closed to the
outside. A report on such a scan rated the risk High for an admin page that is not reachable from the internet.

## What happens

1. At the start of a scan that uses modules which connect to the target, the scanner asks which public address it has
   (`spiderfoot/scan/scanner_address.py`): one request each over IPv4 and IPv6 to Cloudflare's `/cdn-cgi/trace` on 1.1.1.1.
   Nothing about the scan or its target is sent. It is not asked in an Internal scan, or when a proxy or Tor is set.
2. When an address of the scan is that address (for IPv6: is in the same /64), the scan adds the result
   `SCANNED_FROM_INSIDE` to it. The scanner's address is never stored for a scan it does not belong to.
3. The informational finding "Address scanned from inside its own network" explains it. No result is dropped or changed.
4. In the AI report, a result about that address, or about a name that leads only to it, is marked "not confirmed from
   outside" when every module that gave it connected to the target itself, or worked from what such a module saw. A port
   that Shodan or another outside source gives too is not marked. The report may not raise a rating for a marked result.

## Settings

`SF_PUBLIC_ADDRESS`, in the environment of the containers that run scans, holds the address (or several, separated by
commas) when it should not be asked for, or `off` to switch the check off. When the address can not be found out, the scan
log says so.

## Limits

- A site with several internet connections, or a VPN, has more than one address: list them in `SF_PUBLIC_ADDRESS`.
- An address that no module reported as a result of its own (`IP_ADDRESS`, `IPV6_ADDRESS`) gets no mark.
- The findings page keeps the rule's own risk for an open port; the finding above has to be read with it.
