# IOC Desk — Free Edition

**Official website:** [https://iocdesk.com](https://iocdesk.com)

Visit the official website for more information, application downloads, user documentation, API references, and IOC Desk Enterprise capabilities.

---

IOC Desk is a local indicator-of-compromise (IOC) extraction and review application. This public source distribution contains the free desktop application, CLI and shared analysis engine. It requires no account, activation, subscription, license server or publisher signing credentials.

## Features

- Extract and normalize IPv4/IPv6 addresses, domains, URLs, email addresses and MD5, SHA-1, SHA-256 and SHA-512 hashes; retain original observations and evidence context.
- Import text, CSV, JSON, folders, ZIP archives, PCAP/PCAPNG and printable strings from binary files. Optional PDF and image OCR use external local tools.
- Inspect warnings and import diagnostics; apply warning lists; mark indicators Keep, Exclude or Needs review, with reasons.
- Save and reopen local JSON reviews; export standard CSV, JSON, TXT or HTML. Outputs are defanged by default.
- Generate evidence-linked Markdown briefs and optionally query VirusTotal, AbuseIPDB or URLhaus with your own API keys and explicit consent.
- Read and export existing case reviews and profiles through the CLI.

The free source edition does not include the Enterprise server, team workspaces, chat, hosted agent integrations, scheduled collection, deployment automation, case creation, saved-profile editing, custom export layouts, comparison/decision reuse, publication workflows, licensing or automatic updates. The desktop is a simplified local workbench, not the full commercial desktop interface.

## Build from source

Install [Rust using rustup](https://rustup.rs/) and use the native toolchain for your operating system. The original release used Rust **1.100.1**; use that version or a compatible newer stable compiler. A network connection to crates.io is needed for the first build unless dependencies are already cached.

### Windows (x64)

Install Visual Studio 2022 Build Tools with **Desktop development with C++**, the MSVC x64 toolchain and Windows SDK. Open Developer PowerShell, then change to this repository:

```powershell
rustup toolchain install 1.100.1-x86_64-pc-windows-msvc --profile minimal
cargo +1.100.1-x86_64-pc-windows-msvc build --release
cargo +1.100.1-x86_64-pc-windows-msvc test --locked
.\target\release\iocdesk-desktop.exe
```

The CLI is `target\release\iocdesk.exe`. These are unsigned local binaries; no WiX or signing certificate is required.

### Linux (Ubuntu 22.04 or compatible x86-64 desktop)

```bash
sudo apt-get update
sudo apt-get install -y build-essential pkg-config curl ca-certificates \
  libx11-dev libxkbcommon-dev libxrandr-dev libxi-dev libxcursor-dev \
  libgl1-mesa-dev xdg-desktop-portal xdg-desktop-portal-gtk
rustup toolchain install 1.100.1 --profile minimal
cargo +1.100.1 build --release
cargo +1.100.1 test --locked
./target/release/iocdesk-desktop
```

A graphical session and working XDG desktop portal are needed for the desktop and file chooser. WSL2 with WSLg can build and run the Linux desktop; compile inside the Linux filesystem for best performance.

### macOS (Apple Silicon or Intel)

Install Xcode command-line tools (`xcode-select --install`) and native Rust, then run:

```bash
rustup toolchain install 1.100.1 --profile minimal
cargo +1.100.1 build --release
cargo +1.100.1 test --locked
./target/release/iocdesk-desktop
```

This builds for your host architecture. No Apple signing or notarization is required for a locally compiled executable. Native macOS build validation is outstanding.

### CLI-only build

```bash
cargo +1.100.1 build --release --no-default-features --bin iocdesk
cargo +1.100.1 test --locked --no-default-features
```

The first `cargo build` intentionally does not use `--locked`: the supplied lockfile is seeded from the original pinned versions with removed direct dependencies and unreachable entries pruned, but Cargo may need to normalize the graph after feature removal. Review and commit the resulting `Cargo.lock`; use `--locked` on subsequent builds. If the pinned toolchain is unavailable, install a compatible stable toolchain and substitute `+stable` throughout.

## Quick start

Open the desktop, select **Load example**, import files or a folder, or paste text. Select an indicator to inspect evidence and warnings. Enter a reason when required and record a decision. Save a review before replacing it. Choose a format and export (kept entries only by default). Enable **Include all decisions** to export all candidates.

CLI examples (use `target/release/iocdesk` on Linux/macOS or `target\release\iocdesk.exe` on Windows, or run the following Cargo commands on any platform):

```bash
cargo run --release --bin iocdesk -- --help
cargo run --release --bin iocdesk -- scan examples/sample-report.txt -o review.json
cargo run --release --bin iocdesk -- decide review.json --all --decision exclude --reason "Synthetic test fixture" -o reviewed.json
cargo run --release --bin iocdesk -- export reviewed.json --all --format csv -o indicators.csv
cargo run --release --bin iocdesk -- brief reviewed.json -o brief.md
cargo run --release --bin iocdesk -- data-dir
```

Review actual indicators individually before using them in production. For a warning list, pass `--warning-list examples/warninglist-training-domains.json` to `scan` or load it in the desktop before analysis. Use `--refang` only when the intended recipient can safely handle active indicators. `--data-dir` overrides the local application directory; only one process may hold the directory lock at a time.

### Optional PDF and OCR tools

Install Poppler (`pdftotext`, `pdftoppm`) and Tesseract (`tesseract`) and ensure they are on PATH. On Ubuntu:

```bash
sudo apt-get install -y poppler-utils tesseract-ocr
```

On macOS with Homebrew: `brew install poppler tesseract`. On Windows install compatible native distributions and add their executable directories to PATH. These are optional runtime tools, not build requirements. OCR of scanned PDFs is limited to the first ten pages. PCAP import is bounded and is not a full packet-analysis engine; binary import extracts printable strings and never executes the file. JSON/STIX-shaped input is scanned as structured evidence, not imported as a full STIX object graph.

### Optional reputation lookups

Set one or more of `IOCDESK_VT_API_KEY`, `IOCDESK_ABUSEIPDB_API_KEY`, `IOCDESK_URLHAUS_AUTH_KEY` in your local environment before launch. Do not commit keys or put them in review files. In the desktop choose **Reputation / brief** and explicitly authorize external requests. CLI:

```bash
cargo run --release --bin iocdesk -- enrich review.json --consent-external --max 25 -o reputation.json
cargo run --release --bin iocdesk -- brief review.json --reputation reputation.json -o brief.md
```

Provider lookups transmit eligible public indicators to configured providers. Results are advisory; they never automatically change a decision. Review a brief before sharing it with any external system. Provider terms, quotas and charges apply.

## Data and safety

Extraction and review run locally; there is no automatic licensing, update or team-server connection. Evidence files are untrusted; keep external parsing tools updated. Review JSON contains source text, provenance and notes and is not encrypted at rest. Protect the local data directory and exported files. Limits include 20 MiB of normalized input, 200 sources, 100,000 indicators and 250,000 observations per review. IOC syntax and reputation signals are not proof of maliciousness.

## Source and licensing

See [third-party notices](docs/THIRD-PARTY-NOTICES.md) and [Rust library notices](docs/RUST-LIBRARY-NOTICES.html). The notices are retained from the original release as a conservative superset of dependencies; regenerate the exact inventory before distributing compiled binaries.

No project-wide source license was included in the supplied repository. The copyright holder must choose and add a license before public publication. Public source availability alone does not grant permission to redistribute or modify it.

## Validation

Core extraction, evidence import, enrichment, brief and export tests are retained, with a local service/CLI smoke test. Run the build and tests above on each supported platform before publishing. The source separation and archive contents were checked statically; actual Rust compilation and GUI execution of this reduced source have not been verified in the preparation environment.
