# OpenTrail OSINT 2.0

OpenTrail is a Kotlin and Jetpack Compose Android application for lawful public-source research. The 2.0 rebuild replaces the original link-first screen with a native workspace and a small on-device research engine.

## Architecture

- MainActivity — native Compose workspace with Home, Recon, Identity, Utilities and Cases sections.
- ReconEngine — isolated lookup and local-analysis functions. Network operations are dispatched to an IO coroutine by the UI.
- CaseStore — private app-local note storage using Android SharedPreferences and JSON. No account or cloud sync is required.

## Available native tools

### Online public-source lookups
- DNS A/AAAA resolution using Android's system resolver.
- Domain registration data through the public RDAP service.
- Public IP allocation data through RDAP (private/local addresses are rejected).
- Certificate Transparency names from crt.sh.
- TLS certificate subject, issuer, validity dates and basic endpoint response.
- Public GitHub username profile lookup using the GitHub public API.
- Email syntax and domain A/AAAA check (does not verify mailbox existence).

### Offline tools
- URL structure inspection without contacting the target.
- SHA-256, SHA-1 and MD5 text hashes.
- Base64 encode/decode.
- URL encode/decode.
- Case notes stored locally on the device.

## Build

GitHub Actions builds a debug APK. Pushes and pull requests to main trigger CI; use the workflow's Actions page to inspect build output and download the APK artifact.

## Privacy and responsible use

OpenTrail does not require an account, analytics SDK, or paid API key. Local utility inputs and case notes remain in app storage. Online lookup tools send only the query needed to the named public service. Do not submit sensitive personal information without a lawful basis. Public records can be incomplete or outdated, and profile matches are not proof of identity.

Use public information lawfully and assess only systems you are authorised to investigate. OpenTrail does not bypass logins or access private accounts.
