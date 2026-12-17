# Official Windows evaluation media lookup

Checked 2026-12-17. No ISO bytes were downloaded by this lookup.

Microsoft's public Evaluation Center provides the English (United States) Enterprise LTSC x64 link:

https://www.microsoft.com/en-us/evalcenter/download-windows-11-enterprise

The page's LTSC link is:

https://go.microsoft.com/fwlink/?clcid=0x409&country=us&culture=en-us&linkid=2289029

A HEAD request followed the redirect to this Microsoft HTTPS endpoint and returned HTTP 200, application/octet-stream and Content-Length 5,112,850,432 bytes (approximately 4.76 GiB):

https://software-static.download.prss.microsoft.com/dbazure/888969d5-f34g-4e03-ac9d-1f9786c66749/26100.1742.240906-0331.ge_release_svc_refresh_CLIENT_LTSC_EVAL_x64FRE_en-us.iso

## Checksum provenance

The maintainer's pinned Windows automation metadata records the same URL, length and SHA-256:

https://github.com/rgl/windows-vagrant/blob/fd5f5c5a78142739c8316d3997ae5bec81b60f45/windows-evaluation-isos.json

    67cec5865eaa037a72ddc633a717a10a2bed50778862267223ddb9c60ef5da68

That checksum is corroborating community metadata. It is not represented here as a first-party Microsoft checksum retrieved during this lookup.

The current Evaluation Center authenticity link redirects to Microsoft's version 26H2 Enterprise verification page:

https://support.microsoft.com/en-us/servicing/os/windows/docs/2026/09/verify-the-authenticity-of-a-windows-11-enterprise-evaluation-iso-file

Its published EN-US checksum concerns a different non-LTSC image and must not be used to verify this LTSC 2024 ISO. No current, directly retrievable first-party non-IoT LTSC checksum document was established in this lookup.

The pinned metadata identifies image index 1 as Windows 11 Enterprise LTSC Evaluation, version 10.0.26100.1742. This is an older evaluation baseline; guest patching and trust verification remain separate preparation steps. Download origin, expected length, computed digest and source confidence should be preserved in a private acquisition record before use.
