# Settings

The **Settings** page holds the platform-wide options. Other things live elsewhere:

| What | Where |
|---|---|
| module options and module API keys | **Modules** page ([API keys](api-keys.md)) |
| your own two-factor sign-in | **Account** ([Accounts and sign-in](accounts.md#two-factor-sign-in)) |
| your own tokens for the REST API, to see and revoke | **Account** ([Accounts and sign-in](accounts.md#access-tokens)) |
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

**Network Tuning**

The page shows the scan worker's CPU cores and memory, how many tools may run at once, targets with a lowered ceiling and
the latest slowdowns. The figures appear after the first scanning tool has run.

| Setting | What it does |
|---|---|
| **Requests a Second per Target** | [One ceiling](../design/target-rate.md) for each target address, shared by the web tools of all scans. Default 100; 0 removes it |
| **Scanning Tools at Once** | [Tools running at the same time](../design/tool-capacity.md). 0 (default) works it out from cores and memory |

**Network & Proxy**

| Option | What it does |
|---|---|
| **DNS Server** | The DNS server every scan uses, reached over DNS over TLS (port 853), or DNS over HTTPS for an `https://` address. Set it: a router or firewall that rewrites plain DNS then cannot change what a scan sees. Empty means your network's own DNS. Default: `94.140.14.140#unfiltered.adguard-dns.com`; avoid filtering resolvers. [Which server to choose](../design/dns.md#which-dns-server-to-choose) |
| DNS Timeout, Fetch Timeout | seconds before a DNS lookup or a request for a web page gives up. The services modules depend on get longer, at least 30 seconds, whatever is set here ([Second chances](../design/second-chances.md)) |
| Outbound Proxy Type, Host, Port, User, Password | send module web requests through a SOCKS4, SOCKS5 or HTTP proxy. Empty means a direct connection |
| User-Agent | the browser name modules send; start it with `@` to pick one at random for each scan from a file (one per line), or give the URL of such a list |
| Generic Usernames | names such as `admin` or `info` that are never treated as one person's account |
| Internet TLD List URL, TLD List Cache | where the list of internet top-level domains comes from, and how long it is kept. If it can not be downloaded, a scan uses the last copy, or the one that comes with SpiderFoot |

**Tor**: Use Tor, and the Tor SOCKS host and port (`sf-tor`, `9050` in the stack). Tor is used only to reach `.onion`
addresses for the dark-web modules; ordinary sites never go through it. Turning it off stops all Tor use, and the
dark-web modules then report that they could not check.

**Web Search**: lets the person, email and phone searches look for mentions on the web through **your own** SearXNG
server. Set its address, and keep the number of searches and the delay between them modest: search engines block a
server that asks too often. The number of searches is for each module, so a person or email search can use up to three times as many.
The delay counts over all running scans, and grows for a while when a search engine refuses. Engines that refused are asked again
later in the scan, and what is still missing is named on the scan page.

**Rate limits.** If a rate limit is set in front of SearXNG, for example on a reverse proxy, set it **above 300 requests a
second** for each address, or intensive scans will have their web searches refused. SpiderFoot sends only a few searches a
second, but a proxy may count all requests from one address together, over every host it limits (Zoraxy does), so the
scan's own traffic to those hosts uses up the count. **Requests a Second per Target** (Network Tuning) holds the web tools
to 100 by default, but other tools, SpiderFoot's own page requests and anything else from your address are not counted in
it, so 300 does not rule out refusals. If you set no limit, there is nothing to do.

SearXNG's own defaults search the web with few engines: which to add is in [Upgrading](../../UPGRADING.md#searxng).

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

## AI Connections

The provider, model and key behind AI reports and analysis, and which embedding model the search index uses. Only
administrators see this tab ([Results and the AI report](results.md#choosing-the-ai-provider)). Everyone whose role allows it can still
make a report. Keys are saved with the **Save** button of each provider. Import and Export do not cover this tab.

## Users

Accounts, their roles and passwords, and turning two-factor sign-in off for someone who is locked out. Only
administrators see this tab ([Accounts and sign-in](accounts.md)). Import, Export and Reset do not cover it. Your own
two-factor sign-in is on the **Account** page.

## Single Sign-On

The OpenID Connect, SAML and LDAP services people can sign in through. Only administrators see this tab
([Accounts](accounts.md#single-sign-on), [SAML](saml.md)). Import, Export and Reset do not cover it.

## Access Tokens

Tokens for scripts that use the REST API, everyone's in one list. Only administrators see this tab and can make a token
([Accounts](accounts.md#access-tokens)). Every user finds their own on the **Account** page. Import, Export and Reset do not cover it.

## The search index

The index that finds findings with a similar meaning has no page in Settings (the **AI & Search** tab is removed: nothing read its
options). It is set in the stack file, and the defaults suit most installs. **AI Connections** shows which embedding model is in use
and whether Qdrant answers.

| Part | What it does | Used by |
|---|---|---|
| **Embeddings** | turns each finding into numbers so findings with a similar meaning can be found | searching a scan, and the ranked matches in the AI report |
| **Qdrant** (`sf-qdrant`) | stores those numbers and finds the closest | the same |
| **Reranker** | sorts the closest matches again | only the API's `POST /api/v1/rag/correlate` |

**It does not depend on the AI provider.** Whether **AI Connections** uses Anthropic, OpenAI, DeepSeek or Ollama, embeddings are made by
`fastembed` on your own CPU. With Ollama active, reports and the reranker use your Ollama server too, so no finding text leaves your
network for any of this. Choosing Ollama for embeddings as well is possible but gains little.

**Embedding choices** (`SF_EMBEDDING_PROVIDER`):

| Value | What it means |
|---|---|
| `fastembed` (default) | runs on your own CPU, no key, no cost. Finding text stays in the stack; the model file is downloaded once |
| `ollama` | a model on your own Ollama server. Indexing depends on that server being up. See the example below |
| `openai` | needs a key and is paid by use. Every finding's text, and every search, is sent to OpenAI |
| `litellm` | your own LiteLLM gateway. Text goes wherever the gateway sends it |

`sentence_transformer` and `huggingface` are removed: the first was no longer installed, and Hugging Face closed the address the
second used. A provider that cannot work is an error in the search and on AI Connections, never placeholder results.

**Reranker choices** (`SF_RERANKER_PROVIDER`): `llm` (default) asks the active AI Connections provider, so the matches being ranked
are sent to it. `cohere` and `jina` send them to that company and need a key. `ollama` and `litellm` ask your own server. The local
`cross_encoder` is removed: it was no longer installed.

### Changing the embedding model

Vectors from different models cannot be compared, so the whole index has to be made again. Scan results are not touched.

1. In the stack file, set the same `SF_EMBEDDING_PROVIDER`, `SF_EMBEDDING_MODEL` and `SF_EMBEDDING_DIMENSIONS` on every service that
   has them (plus `SF_EMBEDDING_API_KEY` or `SF_EMBEDDING_API_BASE` if the provider needs one). The dimensions must be the model's own
   (384 for the default, 1536 for OpenAI's `text-embedding-3-small`). Redeploy.
2. Empty the index: `DELETE /api/v1/rag/collection?collection=osint_events`, then the same with `collection=index_state` (the
   list of indexed scans).
3. Restart `sf-agents`. It indexes the scans of the last 14 days again by itself; an older scan is indexed when it is first searched.

For Ollama embeddings, pull the model on the Ollama server first (`ollama pull nomic-embed-text`), then use:

```yaml
- SF_EMBEDDING_PROVIDER=ollama
- SF_EMBEDDING_MODEL=nomic-embed-text
- SF_EMBEDDING_DIMENSIONS=768
- SF_EMBEDDING_API_BASE=http://<ollama-host>:11434
```

The AI provider itself is chosen on **AI Connections**. More: [Results and the AI report](results.md).
