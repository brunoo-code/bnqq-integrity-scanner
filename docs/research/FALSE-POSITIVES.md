# False-positive regression review

The regression suite uses constructed evidence objects to exercise decision logic. It does not represent captured files from Spotify, Discord, Razer or Logitech, and it does not establish a measured production false-positive rate.

The suite checks these boundary conditions:

- A valid signature and normal executable extension do not become suspicious merely because a product is Spotify, Discord, Razer or Logitech, even with an autorun entry.
- A familiar product name does not suppress an Authenticode digest mismatch.
- A driver reported as NotSigned is not called invalid solely on that result; catalog signing requires separate review.
- UnknownError in driver trust validation preserves network and catalog limitations.
- An unsigned downloaded executable, without correlation, produces no persistence finding.
- A DAT file without PE content does not produce a disguised-executable finding.
- A missing file does not become a malicious-file detection.
- Persistence links are matched on file path, rather than vendor or process name.

Run:

    powershell.exe -NoProfile -File .\tests\Test-FalsePositives.ps1

Existing analysis and HTML-report suites were also executed during this review. To claim a real-world rate, a separate consented and versioned benign corpus plus independently verified cheat corpus is required. Synthetic fixtures can prove a rule branch behaves as specified; they cannot prove the scanner catches real cheats.
