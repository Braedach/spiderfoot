"""sf-dns: the DNS server the scan workers use (rc.64).

Every lookup a scan makes - SpiderFoot's own modules and the external tools (nmap, gobuster, ffuf, katana, httpx, nuclei,
testssl, nikto ...) alike - goes through the operating system's resolver, i.e. /etc/resolv.conf. sf-dns is what that
file points at in the workers, so one policy applies to all of them:

1. Stack names (sf-redis, sf-postgres ...) and private reverse lookups go to this network's own DNS.
2. Everything else goes first to the DNS server set in Settings, over DNS over TLS (or DNS over HTTPS for an https://
   address), which a gateway cannot answer in its place.
3. A name the public DNS does not know (no such name, or no address at all) is then asked of this network's own DNS,
   so internal services (a local SearXNG, internal scans' devices) still resolve. The scope guard refuses such
   "known only on this network" names for a public target, whatever their address (IPv4, private or global IPv6).

With no DNS server in Settings, everything goes to this network's own DNS (the behaviour before rc.64).
See docs/design/dns.md.
"""
