# Failed checks are not clean results

A check that could not be made says nothing about what was asked. It must never read as "no account", "not listed",
"does not exist" or "safe".

## DNS without an answer

A lookup is tried three times (`spiderfoot/sflib/dns_retry.py`). When it still has no answer, the module's lookup gives an
empty result, as before, but the module now remembers the name (`spiderfoot/plugins/second_chance.py`):

- The scan page, the exports and the AI report list the module as partly checked, with the names.
- Modules whose whole answer is a few lookups (`ask_dns_again`: DNS block lists, filtering DNS providers, the resolvers)
  handle the event again later in the scan, up to three times. An event with more than five unanswered names, such as a
  network block, is not handled again. A module that would pay an API request again is never handled again for this.
- A name reported as unresolved because its lookup failed keeps that result. It is listed as not checked, so it is not
  taken for proof that the name does not exist.
- Spamhaus no longer switches itself off for the whole scan when the lookup of its test entry gets no answer.

"No such name" and "no such record" are answers, and are not listed.

## A refused request

- A provider that sends its rate limit as HTTP 403 (GitHub does) is treated as HTTP 429: the request is waited out or
  asked again later, and the outcome says "Rate limited". A 403 counts as a rate limit when it has a `Retry-After` header,
  `X-RateLimit-Remaining: 0`, or says so in its message.
- **GitHub** notes every request that did not get HTTP 200 (404 still means that there is no such user) and says in one
  line at the end of the scan how many were not checked and why. Answered requests are kept for the scan and not sent
  again. For a user name it only asks for the repository list of the account with that exact name, the only list that
  can give a result. An API key is optional; it raises GitHub's limit and does not turn on the quota guard.
- **Account Finder** counts a 401, 403, 406, 429, 451, 500, 999, a Cloudflare error or a robot-check page as not checked,
  unless the site's list entry uses that code to mean "exists" or "missing". The site is asked again before the scan ends,
  and what is still refused is listed. Some sites block automated requests from some addresses for good, so expect
  Account Finder to list a number of sites that older versions counted as "no account".
- **Maigret** leaves a site that blocked or did not answer it out of its results. The module reads those sites from
  Maigret's CSV report and runs Maigret once more for just those sites, straight away. A site counts as checked only when
  that second report says so. The scan log names every site still unchecked, and they are counted in the outcome
  ("Request refused" when any site turned the request away, otherwise "Service not reachable"). Some sites refuse automated
  requests every time, so expect some on every search.
