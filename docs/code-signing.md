# Code signing and Windows SmartScreen

OneLink's installer (`OneLinkSetup-<version>.exe`) and app (`OneLinkRDP.exe`) are not code-signed yet.
Because of that, Windows shows **"Windows protected your PC"** the first time someone runs a download,
and Edge may say the file "isn't commonly downloaded". Users can click **More info → Run anyway**
(the release notes say so), but for non-technical users that warning is the biggest scare left.

Nothing here has been bought or set up. This page lists the options as of December 2026.

## Key fact: signing doesn't remove the warning on day one

Since 2024 even EV certificates no longer skip SmartScreen. Every kind of certificate starts with no
reputation, and the warning fades as more people download and run files signed with the **same identity**.
What signing buys is that reputation now carries over from one release to the next, instead of
starting from zero for every new unsigned exe (which is what happens today).
It also shows a real publisher name in the UAC and SmartScreen dialogs instead of "Unknown publisher".

## Options

| Option | Cost | Who can get it | Notes |
| --- | --- | --- | --- |
| **SignPath Foundation** (free for open source) | Free | Open-source projects that qualify | OneLink is MIT-licensed, so it may qualify. Signing runs from GitHub Actions. See requirements below. |
| **Azure Artifact Signing** (formerly Trusted Signing) | about $9.99/month (Basic) | Organizations in the US, Canada, EU and UK; individuals only in the US and Canada | Easiest CI setup, no hardware token. Identity check takes a few business days. An individual outside the US and Canada (for example in Norway) can't use it today; a registered company in the EU or UK could. |
| **Certum Open Source Code Signing (cloud)** | €49 | Individual developers of free/open-source software | Cheapest paid route. Issued in your own name ("Open Source Developer ..."). Signing goes through Certum's SimplySign cloud, which normally asks for a code from its phone app, so fully unattended CI signing takes extra setup. 5,000 signatures/month. |
| **OV certificate** (Sectigo, DigiCert, SSL.com and others) | about $150–300/year | Anyone, worldwide | Since June 2023 the private key must live on a hardware token or cloud HSM, so CI signing needs the vendor's cloud signing service. |
| **EV certificate** | $400+/year | Registered businesses | No SmartScreen advantage over OV any more. Not worth the premium. |
| Self-signed | Free | — | Makes the warning worse for the public. Don't. |

### SignPath Foundation requirements (summary)

- OSI-approved licence for all code, no proprietary parts (MIT is fine).
- Already released in the form to be signed, actively maintained, documented on the download page.
- MFA for everyone with access to the repository and SignPath.
- Named roles: authors, reviewers and an approver who signs off each release.
- A short "code signing policy" section on the home/download page (README), with the SignPath
  attribution, team roles and a privacy note. OneLink would need to state what the relay sees
  (hashed room IDs and IP addresses, never the PIN or screen contents) and that users can disable
  update checks.
- Product name and version metadata consistent across builds (already true: `AssemblyProduct` and
  the tag-stamped version).

Apply at https://signpath.org. They can reject projects at their discretion; remote-control tools get
extra scrutiny, so the consent prompt, no hidden/unattended mode and the open source code help.

## What would change in this repo once a certificate exists

1. Add a "Sign" step in `.github/workflows/release.yml` **after** `build.ps1` (sign `OneLinkRDP.exe`)
   and again after `build-installer.ps1` (sign `OneLinkSetup-<version>.exe`, and the uninstaller via
   Inno Setup's `SignTool=` directive so `unins000.exe` is signed too).
2. Compute the SHA-256 checksums **after** signing, since signing changes the file. The workflow
   already hashes after the installer step, so only the order of the new sign steps matters.
3. Keep signing secrets in GitHub Actions secrets or OIDC (Azure), never in the repo.
4. Optional hardening: have the in-app updater also check the Authenticode signer of a downloaded
   update matches the current exe's signer, on top of the SHA-256 check it does today.

## Recommendation

Apply to SignPath Foundation first (free, fits an MIT project, works from GitHub Actions). If they
decline, the cheapest paid route for an individual outside the US and Canada is Certum's €49 open-source certificate. Revisit Azure Artifact Signing if OneLink is ever published
by a registered company in the EU/UK.

Sources: [Microsoft: code signing options for Windows apps](https://learn.microsoft.com/windows/apps/package-and-deploy/code-signing-options),
[Azure Artifact Signing pricing](https://azure.microsoft.com/en-us/pricing/details/artifact-signing/),
[SignPath Foundation terms](https://signpath.org/terms),
[Certum Open Source Code Signing](https://shop.certum.eu/open-source-code-signing-on-simplysign.html).
