# Settings

The **Settings** page holds the platform-wide options. Other things live elsewhere:

| What | Where |
|---|---|
| module options and module API keys | **Modules** page ([API keys](api-keys.md)) |
| the AI provider, model and key for reports | **AI Connections** |
| your own two-factor sign-in | **Account** ([Accounts and sign-in](accounts.md#two-factor-sign-in)) |
| your own tokens for the REST API | **Access Tokens** |
| scans that repeat on a schedule | **Schedules** |
| messages about scans and watched domains | **Notifications** ([Notifications and monitoring](notifications.md)) |

The page has a tab for each group below. Changes are saved with **Save Changes**; **Export** and **Import** copy the whole configuration
as a JSON file, and **Reset** returns every option to its default. Reset also deletes the saved API keys and passwords,
which can not be undone: use Export first if you want the other options back. A change that could not be written to the
database, or that has a value out of range, is refused with the reason; it is not reported as saved.

**The Export file holds no secrets.** Module API keys and passwords are written as `********`, and an Import that
contains `********` keeps the value already saved. So Export and Import copy options between installs, not keys: to
move module keys, use the encrypted **Export keys** on the Modules page ([API keys](api-keys.md#moving-keys-to-another-install)).
Export, Import and Reset need an administrator account.

## System

**Network & Proxy**

| Option | What it does |
|---|---|
| **DNS Server** | The DNS server every scan uses, reached over DNS over TLS (port 853), or DNS over HTTPS for an `https://` address. Set it: a router or firewall that rewrites plain DNS then cannot change what a scan sees. Empty means your network's own DNS. [How DNS works](../design/dns.md) |
| DNS Timeout, Fetch Timeout | seconds before a DNS lookup or a web request gives up |
| Outbound Proxy Type, Host, Port, User, Password | send module web requests through a SOCKS4, SOCKS5 or HTTP proxy. Empty means a direct connection |
| User-Agent | the browser name modules send; start it with `@` to pick one at random for each scan from a file (one per line), or give the URL of such a list |
| Generic Usernames | names such as `admin` or `info` that are never treated as one person's account |
| Internet TLD List URL, TLD List Cache | where the list of internet top-level domains comes from, and how long it is kept. If it can not be downloaded, a scan uses the last copy, or the one that comes with SpiderFoot |

**Tor**: Use Tor, and the Tor SOCKS host and port (`sf-tor`, `9050` in the stack). Tor is used only to reach `.onion`
addresses for the dark-web modules; ordinary sites never go through it. Turning it off stops all Tor use, and the
dark-web modules then report that they could not check.

**Web Search**: lets the person, email and phone searches look for mentions on the web through **your own** SearXNG
server. Set its address, and keep the number of searches and the delay between them modest: search engines block a
server that asks too often.

**Core**: Max Concurrent Modules (the thread limit per scan when a profile does not set one), debug logging and the
output filter.

**Web & API**: listener addresses and log settings. The stack sets these; leave them as they are.

## Data & Storage

**Database** and **Cache & Queue** show how the services reach PostgreSQL and Redis. The stack sets them from the
settings file; change them there, not here.

Options for MinIO, Elasticsearch and Vector.dev are not shown: those services are not part of this stack. The MinIO
and Vector.dev code is removed (6.2.1); a value saved by an older install is ignored.

## Mail Server

The server that email notifications go through: address, security, port, sender and sign-in, with a test message. Only an
administrator can change it. [Which security and port to choose](notifications.md#the-mail-server).

## Users

Accounts, their roles and passwords, and turning two-factor sign-in off for someone who is locked out. Only
administrators see this tab ([Accounts and sign-in](accounts.md)). Import, Export and Reset do not cover it. Your own
two-factor sign-in is on the **Account** page.

## Single Sign-On

The OpenID Connect, SAML and LDAP services people can sign in through. Only administrators see this tab
([Accounts](accounts.md#single-sign-on), [SAML](saml.md)). Import, Export and Reset do not cover it.

## AI & Search

These options tune the search index behind the AI report and the correlation of related findings. The defaults are
sensible; most installs never change them.

| Group | What it does |
|---|---|
| **Embeddings (RAG)** | turns each finding into numbers so related findings can be found by meaning. The default, `fastembed`, runs on your own CPU, so finding text never leaves the stack. The `openai` and `huggingface` providers send every finding's text to that company. Changing the model means older scans must be indexed again |
| **Reranker (RAG)** | scores the closest matches again and keeps the best few for the AI. The default, `llm`, uses the AI Connections provider, so finding text goes to that provider (the same one that writes your reports) |
| **Vector Search** | the Qdrant search index (`sf-qdrant`) and the vector correlation thresholds. |

The AI provider itself is chosen on **AI Connections**, not here. More: [Results and the AI report](results.md).
