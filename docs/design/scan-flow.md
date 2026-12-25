# How a scan runs


A target becomes one starting event. Every module that watches that kind of event receives it and may produce new events,
which go back on the queue. The scan ends when every queue is empty, every module is idle, and what did not answer has been
asked again ([Second chances](second-chances.md), [Gentle scans](gentle-scans.md)).

```mermaid
flowchart TD
    T["Target<br/>domain, IP, range, ASN, email, phone, name"] -->|one starting event| Q(["Event queue"])
    D["sf-dns: every lookup of the scan and its tools<br/>stack names, private reverse lookups: this network's DNS<br/>everything else: the DNS server in Settings, encrypted (TLS or HTTPS)<br/>a name the internet does not know: this network's DNS"] -.- Q
    D -.->|"sf-dns or the DNS server unreachable at scan start"| XF["scan stops and says why<br/>(no silent fallback)"]
    Q --> W{"does the module watch<br/>this event type?"}
    W -->|no| X1["not sent"]
    W -->|yes| P{"private address or internal name,<br/>and the module asks an outside service?"}
    P -->|yes| X3["withheld, counted in the scan log"]
    P -->|no| A{"does the module contact hosts?<br/>(active module, from its module type)"}
    A -->|no: lookups, parsers| MQ
    A -->|yes| G["scope guard (enforced by default)<br/>is this host the target's?<br/>external scan: never a private address,<br/>nor a name that resolves to one here"]
    G -->|"out of scope: refused"| X2["counted in the scan log"]
    G -->|in scope| MQ["module's own queue"]
    MQ --> R["module runs<br/>(shared worker pool)"]
    R --> E["new events"]
    E --> Q
    R -.->|"the source did not answer"| L["kept, and asked again<br/>later in the scan"]
    L -.-> MQ
    Q -.->|"all queues empty, all modules idle"| Z["second look: hosts that seemed closed,<br/>sources still without an answer"]
    Z -.->|"new results"| Q
    Z --> F["scan finished<br/>what was not fully checked is listed, with the reason"]
```

## Where a scan runs

```mermaid
flowchart LR
    C["New Scan or API"] -->|"start scan"| A["sf-api<br/>checks authorisation, stores the settings"]
    A --> Q[("Redis scan queue")] --> W["sf-celery-worker-active<br/>runs the scan (2 at a time; others show Queued)"]
    W --> H["heartbeat every 15 s"]
    H -.->|"no heartbeat for 180 s"| X["marked failed"]
```

- Every lookup a scan makes, by SpiderFoot's modules and the external tools (nmap, httpx, katana ...) alike, goes to
  sf-dns, the stack's DNS server ([DNS](dns.md)). It asks the DNS server in Settings over DNS over TLS
  (or DNS over HTTPS for an `https://` address), so a gateway that redirects every plain DNS query to itself cannot answer for it
  (without this, a scan's active modules can be sent to your own LAN by a rewritten answer). Stack names and private reverse lookups, and names the internet does not know,
  are answered by this network's DNS, so internal scans and your own services (a local SearXNG) still work.
- For a public target the scope guard refuses a name that resolves to a private address, and a name only this network
  knows (the public DNS has no address for it), whatever its address: private IPv4, ULA or a global IPv6 on your LAN.
  A scan the person marked **Internal** on New Scan keeps those names.
- At scan start, the modules that do not fit the scope are left out: an internal scan drops modules that only ask public
  services, an external scan drops internal-only ones. A list of modules picked by hand runs as picked.
- A scan that would run an invasive module needs the authorisation statement; `sf-api` refuses it otherwise.
- The server sits inside your network, so its probes of your own public address reach your router from the inside, not as
  the internet sees it (see [Internal and external testing](internal-network-plan.md)).
- Two scans run at a time and share API keys, the public address, SearXNG and sf-dns. How they do that without losing results:
  [Simultaneous scans](simultaneous-scans.md).
- How every module ended is recorded, and shown as **Sources not fully checked** ([Module outcomes](module-outcomes.md)).
- Network filtering (IDS/IPS, ad blockers, DNS filters) can hide results without an error; New Scan warns about it.

## What a scan runs

| New Scan tab | What runs |
|---|---|
| By Search Type, a search | the profile for that kind of target (`full-footprint`, `ip-address`, `email-address`, `phone-number`, `person-name`, `asn`) |
| By Search Type, All Modules | every module except unreliable ones |
| By Profile | the profile's modules, thread limit and options; keyed modules join once their key is saved |
| By Required Data | the modules producing the chosen data, plus those that feed them |
| By Module | exactly the modules ticked |

A module that needs an API key joins a scan only once its key is saved ([API keys](../guide/api-keys.md)).
