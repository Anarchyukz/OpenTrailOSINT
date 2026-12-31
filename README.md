# OpenTrail OSINT 2.1

OpenTrail is a Kotlin and Jetpack Compose Android application for lawful public-source research. The native workspace combines on-device utilities with online public-source lookups.

## Architecture

- MainActivity — native Compose workspace with Home, Recon, Identity, Utilities, Cases and Evidence sections.
- ReconEngine — lookup and local-analysis functions. Network operations are dispatched to an IO coroutine by the UI.
- CaseStore — app-private local case notes.
- EvidenceStore — app-private saved findings with query, result, capture time, source label and reference URL.
- PdfReportExporter — creates a PDF report through Android's document picker; the user chooses where to save it.

## Available tools

Online public-source lookups: DNS A/AAAA, domain RDAP, public IP RDAP, Certificate Transparency via crt.sh, TLS certificate inspection, public GitHub username lookup, and email syntax/domain DNS checks.

Offline tools: URL structure inspection, SHA-256, SHA-1, MD5, Base64 encode/decode, URL encode/decode, local case notes and evidence storage.

## Evidence and reporting

Run a tool and choose **Save finding to Evidence Locker** to preserve the query, returned result, capture timestamp, source label and (where applicable) public reference URL. The Evidence section lists saved findings and supports deletion. Export from Cases or Evidence to generate a PDF containing saved findings and case notes. The PDF is written only to the location selected in Android's document picker.

Evidence is a record of what the app returned at capture time, not proof that a claim is true. Online results can change or be incomplete. Source URLs are references, not endorsements.

## Build

GitHub Actions builds a debug APK. Pushes and pull requests to main trigger CI; use the workflow's Actions page to inspect build output and download the APK artifact.

## Privacy and responsible use

No account, analytics SDK, cloud sync or paid API key is required. Case notes and evidence are stored in app-private local preferences. Online tools send only the query needed to the named public service. Use public information lawfully and assess only systems you are authorised to investigate. OpenTrail does not bypass logins or access private accounts.
