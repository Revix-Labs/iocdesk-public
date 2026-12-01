# IOC Desk Mini — Minimalist Build

**The core functionality of IOC Desk, without the clutter.**

**Official website:** [https://iocdesk.com](https://iocdesk.com)

Visit the official website for the complete IOC Desk application, downloads, user documentation, API references and Enterprise capabilities.

---

## Overview

IOC Desk Mini is the minimalist, publicly available source distribution of IOC Desk, a local-first cybersecurity workstation designed to transform raw evidence into reviewed, contextualized and actionable threat intelligence.

Built around the same core analysis engine as IOC Desk, the Minimalist Build provides essential indicator extraction, normalization, evidence inspection, prioritization, historical correlation and review functionality through a simplified desktop interface and command-line application.

It is designed for malware researchers, reverse engineers, incident responders, threat intelligence analysts and cybersecurity professionals who prefer lightweight, independent tooling without unnecessary interface complexity or infrastructure requirements.

- No account.
- No activation.
- No subscription.
- No license server. 
- No mandatory cloud services.
- No publisher signing credentials.

Compile it, run it and get to work.

## Features

- Extract and normalize IPv4 and IPv6 addresses, domains, URLs, email addresses, MD5, SHA-1, SHA-256 and SHA-512 hashes.
- Preserve original observations, evidence context and source provenance.
- Import text, CSV, JSON, directories, ZIP archives, PCAP/PCAPNG captures and printable strings from binary files.
- Process PDF documents and images using optional local PDF and OCR tools.
- Prioritize indicators using deterministic, explainable analysis with evidence-content deduplication.
- Maintain local SQLite investigation history through explicit CLI indexing and lookup.
- Inspect warnings, import diagnostics and evidence relationships.
- Apply warning lists and record Keep, Exclude or Needs review decisions with supporting reasons.
- Save and reopen local JSON reviews.
- Export reviewed intelligence in CSV, JSON, TXT and HTML formats, with defanged output by default.
- Generate evidence-linked Markdown investigation briefs.
- Optionally query VirusTotal, AbuseIPDB and URLhaus using your own credentials and explicit consent.
- Read and export existing case reviews and profiles through the CLI.

## Mini, not a trial

IOC Desk Mini is a standalone application, not a time-limited trial or subscription-gated demonstration.

The Minimalist Build focuses on the essential local investigation workflow:

**Raw evidence → Extraction → Normalization → Context preservation → Prioritization → Review → Export**

It shares the core analytical foundation of IOC Desk while deliberately omitting the more extensive application interface and organizational infrastructure.

The Minimalist Build does not include the Enterprise server, team workspaces, chat, hosted agent integrations, scheduled collection, deployment automation, case creation, saved-profile editing, custom export layouts, comparison and decision reuse, publication workflows, licensing or automatic updates.

For the complete official desktop experience or Enterprise collaboration, visit [iocdesk.com](https://iocdesk.com).

## Support IOC Desk Mini

IOC Desk Mini is completely free to use, forever. If you find it useful and want to support its development, [consider buying me a Redbull](https://buy.polar.sh/polar_cl_W7vKVEfBeAzeG0BHH2T4TkrIW96Uu3o5boZsk3ZABZd). Support is entirely optional and does not unlock or restrict any features.

## Build from source

Install [Rust using rustup](https://rustup.rs/) and use the native toolchain for your operating system.

Use a current stable Rust compiler that satisfies the manifest minimum. A network connection to crates.io is required for the initial build unless dependencies are already cached.

### Windows (x64)

Install Visual Studio 2022 Build Tools with **Desktop development with C++**, the MSVC x64 toolchain and Windows SDK.

Open Developer PowerShell and navigate to this repository.

```powershell
rustup toolchain install stable-x86_64-pc-windows-msvc --profile minimal
cargo +stable-x86_64-pc-windows-msvc build --release
cargo +stable-x86_64-pc-windows-msvc test --locked
.\target\release\iocdesk-desktop.exe
```

The CLI executable is located at `target\release\iocdesk.exe`.

These are unsigned local binaries. WiX, publisher signing certificates and production release credentials are not required.

### Linux (Ubuntu 22.04 or compatible x86-64 desktop)

```bash
sudo apt-get update
sudo apt-get install -y build-essential pkg-config curl ca-certificates \
  libx11-dev libxkbcommon-dev libxrandr-dev libxi-dev libxcursor-dev \
  libgl1-mesa-dev xdg-desktop-portal xdg-desktop-portal-gtk

rustup toolchain install stable --profile minimal
cargo +stable build --release
cargo +stable test --locked
./target/release/iocdesk-desktop
```

A graphical session and working XDG desktop portal are required for the desktop application and file chooser.

WSL2 with WSLg can build and run the Linux desktop. Compile inside the Linux filesystem for optimal performance.

### macOS (Apple Silicon or Intel)

Install Xcode command-line tools:

```bash
xcode-select --install
```

Install Rust, build and launch:

```bash
rustup toolchain install stable --profile minimal
cargo +stable build --release
cargo +stable test --locked
./target/release/iocdesk-desktop
```

This builds for your host architecture. Apple signing and notarization are not required for a locally compiled executable.

Native macOS build validation remains outstanding.

### CLI-only build

For environments that do not require a graphical interface:

```bash
cargo +stable build --release --no-default-features --bin iocdesk
cargo +stable test --locked --no-default-features
```

The initial `cargo build` intentionally does not use `--locked`. The supplied lockfile is seeded from the original pinned dependency versions, with removed direct dependencies and unreachable entries pruned. Cargo may need to normalize the dependency graph.

Review and commit the resulting `Cargo.lock`, then use `--locked` for subsequent builds.

## Quick start

Open the desktop application and select **Load example**, import files or a directory, or paste raw text.

Select an indicator to inspect its evidence, context, priority and warnings. Record a review decision and provide a reason where required.

Save your investigation before replacing it. Select an export format to generate reviewed intelligence.

Exports include kept indicators by default. Enable **Include all decisions** to export all candidates.

### Command-line examples

The following Cargo commands work across supported platforms:

```bash
cargo run --release --bin iocdesk -- --help

cargo run --release --bin iocdesk -- scan examples/sample-report.txt -o review.json

cargo run --release --bin iocdesk -- decide review.json --all --decision exclude --reason "Synthetic test fixture" -o reviewed.json

cargo run --release --bin iocdesk -- export reviewed.json --all --format csv -o indicators.csv

cargo run --release --bin iocdesk -- brief reviewed.json -o brief.md

cargo run --release --bin iocdesk -- data-dir
```

Review actual indicators individually before using them in production.

To apply a warning list, pass `--warning-list examples/warninglist-training-domains.json` to `scan`, or load the warning list through the desktop before analysis.

Use `--refang` only when the intended recipient can safely handle active indicators.

The `--data-dir` option overrides the local application directory. Only one process may hold the directory lock at a time.

## Optional PDF and OCR tools

Install Poppler (`pdftotext`, `pdftoppm`) and Tesseract (`tesseract`) and ensure their executables are available on PATH.

### Ubuntu

```bash
sudo apt-get install -y poppler-utils tesseract-ocr
```

### macOS

```bash
brew install poppler tesseract
```

### Windows

Install compatible native distributions of Poppler and Tesseract, then add their executable directories to PATH.

These are optional runtime dependencies, not build requirements.

OCR of scanned PDF documents is limited to the first ten pages. PCAP import is bounded and is not intended to replace a full packet-analysis engine. Binary import extracts printable strings without executing the imported file.

JSON and STIX-shaped input are scanned as structured evidence rather than imported as a complete STIX object graph.

## Optional reputation lookups

Configure one or more of the following environment variables before launching IOC Desk Mini:

- `IOCDESK_VT_API_KEY`
- `IOCDESK_ABUSEIPDB_API_KEY`
- `IOCDESK_URLHAUS_AUTH_KEY`

Do not commit API credentials or include them in saved investigation files.

In the desktop application, select **Reputation / brief** and explicitly authorize external requests.

Alternatively, use the CLI:

```bash
cargo run --release --bin iocdesk -- enrich review.json --consent-external --max 25 -o reputation.json

cargo run --release --bin iocdesk -- brief review.json --reputation reputation.json -o brief.md
```

Provider lookups transmit eligible public indicators to the configured providers. Results are advisory and never automatically modify analyst decisions.

Review generated briefs before sharing them externally. Provider terms, quotas and charges apply.

## Local priority and investigation history

IOC Desk Mini provides deterministic review prioritization and persistent local investigation indexing.

```bash
cargo run --bin iocdesk -- priority review.json

cargo run --bin iocdesk -- history record review.json --investigation example

cargo run --bin iocdesk -- history find domain example.com

cargo run --bin iocdesk -- history list
```

Investigation history is explicitly indexed rather than automatically synchronized.

The index contains review references and analyst decisions, not original source text. Treat it as sensitive investigative data.

The bundled SQLite dependency is required for history functionality. Desktop history browsing and Enterprise collaboration are not included in the Minimalist Build.

## Privacy, data and safety

IOC Desk Mini is designed to operate locally without mandatory external infrastructure.

Extraction and review do not require automatic licensing, update checks or team-server connections.

Imported evidence must be treated as untrusted. Keep optional external parsing tools updated.

Saved JSON reviews contain source text, provenance and analyst notes. They are not encrypted at rest. Protect the local application directory and exported investigation files appropriately.

Current review limits include:

- 20 MiB of normalized input.
- 200 evidence sources.
- 100,000 indicators.
- 250,000 observations.

Indicator syntax, reputation results, historical sightings and review priority are not proof of maliciousness. Analysts remain responsible for reviewing intelligence before operational use.

## Source and licensing

See [third-party notices](docs/THIRD-PARTY-NOTICES.md) and [Rust library notices](docs/RUST-LIBRARY-NOTICES.html).

These notices are retained from the original release as a conservative superset of dependencies. Regenerate the exact dependency inventory before distributing compiled binaries.

No project-wide source license was included in the original repository. Public source availability alone does not grant permission to redistribute or modify the software.

## Validation

Core extraction, evidence import, enrichment, investigation brief and export tests are retained alongside local service and CLI smoke tests.

Run the documented build and regression tests on each supported platform before distributing compiled binaries.

Source separation and archive contents have been checked statically. Native Rust compilation and GUI execution of this reduced source distribution have not been verified in the preparation environment.

---

**IOC Desk Mini — The core functionality of IOC Desk, without the clutter.**

For the complete IOC Desk experience, official application downloads, documentation and Enterprise capabilities, visit **[iocdesk.com](https://iocdesk.com)**.