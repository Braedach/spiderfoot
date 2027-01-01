# ffuf: folders that need not be asked in full

The [request ceiling](target-rate.md) sets how fast ffuf goes, so it finishes sooner only by asking less. On one Full
Footprint, sites behind a single proxy took it about six hours: every name and scheme was fuzzed with the whole list.

| Folder | What ffuf does | What can be missed |
|---|---|---|
| Has matched more than `catchall_threshold` paths | Stops asking. The matches were already not kept | Nothing |
| Plain http, port 80, that sends made-up paths to the same path over https | Fuzzes the https folder instead | A path the server answers itself over http only |
| On a site that is a copy of one already fuzzed | Asks only for the paths that matched there | A path that exists on this copy alone |

## When two sites are copies

All of these are the same: resolved address, scheme, port, front page and the answer to a made-up path. The front page
must answer 200, after redirects that stay on the same site. Each page is fetched twice and only what both answers share
is compared, so a sign-in token that changes on every visit does not matter. A site that changes more than a little of
its page between two visits is never taken for a copy.

The paths found on the first copy are asked on each further one, so they are still reported under every name.

A copy under **another host name** is listed as not checked in full, in the module's outcome (scan page, exports and AI
report) and in the scan log. A copy of the same host on another scheme or port is the same site and is not listed.

Nothing is skipped when the scan signs in to the target, when the first folder was left with unchecked paths, or when
**skip_copies** is off. A redirect that leaves the site is not followed.

## gobuster

gobuster skips a folder as a copy only when the **same host name** showed the same page at the same path over another
scheme or port, and that earlier folder was really brute-forced. It used to compare the path and the page alone, so a
second host with the same default or sign-in page was never brute-forced at all. A skipped copy no longer counts against
`max_targets`.

What this changes for time: hosts that only look alike are now brute-forced, and so is an IP address next to the name that
points at it. `max_targets` still bounds the total.

Scope is unchanged: gobuster is only given addresses that passed the scan's scope guard. It still follows redirects itself
(`follow_redirects`, on by default), which the guard does not see.
