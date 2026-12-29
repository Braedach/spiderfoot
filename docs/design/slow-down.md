# Slowing down on signs of trouble

| Sign | What happens | Back to normal |
|---|---|---|
| A target answers "too many requests" | The [ceiling](target-rate.md) of its address is halved, not below a tenth. Refusals within 30 seconds count once. Refused paths are asked again ([refused paths](refused-paths.md)) | 10 minutes after the last refusal |
| More than a fifth of 100 DNS lookups of guessed names fail (DNSTwist, TLD Searcher) | Half as many are open at a time, not below 4. Failed names are tried again as before | Grows by 4 for every 100 with under 2% failed |
| Memory of the scan worker runs low | The next tool waits ([tool capacity](tool-capacity.md)) | When memory is free |

A running tool keeps the pace it started with; the lower ceiling holds for the next one. Refusals are noticed from ffuf,
gobuster, katana and SpiderFoot's own requests to the target, not from nuclei, httpx or nikto. Each change is in the scan log.

sf-dns is not changed: it still answers 96 lookups at a time.
