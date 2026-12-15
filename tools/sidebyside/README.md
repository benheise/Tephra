# Side-by-side: Hinterland with its packs against Tephra

Development only (not released). It compares, on the same targets, the products Hinterland names (with its built-in,
Wappalyzer and Recog packs) and the products Tephra names, at product level: names, versions and the pack behind
each Hinterland detection (its rule-ID prefix). Hinterland's evidence and rule bodies are never read, so the run stays
inside CLEAN-ROOM.md. Results: `docs/reports/gap-2026-12-12.md`.

1. `corpus.py` collects captured responses into `corpus.json` (Tephra's conformance lab captures, plus the WordPress
   and other lab capture folders under `$SBS_LAB` when it is set). `replay.py` serves each on
   127.0.0.1:21000+n and writes `targets-replay.txt` and `replay-map.json`. For live targets, run containers on
   loopback ports and list `host:port` lines.
2. Hinterland: `pwsh Invoke-WebInventory.ps1 -TargetFile targets.txt -OutputDir out -IdentifyPaths -VersionPaths
   -NoTlsScan -NoStore -NoReport -NoCloud -PseudoServiceThreshold 65535` (many ports on one address would otherwise be
   sampled as a pseudo-service).
3. Tephra: `python3 tephra_scan.py [--policy all|outcrop|hinterland|none] [--version-paths] targets.txt tephra.json`.
   The default, `all`, requests GET /, /robots.txt and every probe path in the library and follows each probe's
   redirects: the library's ceiling, which no tool reaches. `outcrop` and `hinterland` request what Craton's tools
   request (no redirect followed on a probe; hinterland's 16 fixed identify paths). Report a score with its policy,
   and keep the scan output next to the report: the images are deleted after a batch, so the output is the only
   record of what was seen.
4. `python3 compare.py out/<run>.jsonl tephra.json <label> [port-to-name map.json]` writes `compare-<label>.json`.
