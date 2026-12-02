## 0.0.1

- First version: 21 checks, 3 actions for each check (report, block screen, close), a default block
  screen, and 3 window protections for Android.
- After an independent review: a restart during a scan no longer loses the scan; start and stop run in
  order; platform errors and slow scans give `unknown` and never throw; a source that cannot be read
  gives `unknown`, not `clean`; "automatic time off" alone is not a threat; wrong certificate hashes
  are refused; stale locations are ignored; the iOS install-source call has a working time limit.
