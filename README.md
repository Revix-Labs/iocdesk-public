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
- Read and export existing case reviews and profiles through the CLI