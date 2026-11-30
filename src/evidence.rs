//! Bounded local evidence import. Input is untrusted; no archive member is executed
//! or extracted onto disk. Normalized text is fed into the existing review engine,
//! so decisions, provenance fingerprints, and publication gates stay authoritative.
use crate::{
    engine,
    model::{InputFormat, SourceInput, digest},
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    fs,
    io::{Cursor, Read, Write},
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use zip::ZipArchive;

const MAX_DEPTH: usize = 12;
const MAX_ARCHIVE_DEPTH: usize = 3;
const MAX_PACKET_COUNT: usize = 20_000;
const MAX_STRING_LINE: usize = 2048;
// Count compressed containers and all expanded members, independently of the
// normalized review size. Container-only trees must also consume a budget.
const MAX_RAW_IMPORT_BYTES: usize = 64 * 1024 * 1024;
const MAX_IMPORT_ENTRIES: usize = 3_200;

struct ImportBudget {
    sources: Vec<SourceInput>,
    bytes_left: usize,
    files_left: usize,
    raw_bytes_left: usize,
    entries_left: usize,
}
impl ImportBudget {
    fn visit(&mut self) -> Result<()> {
        ensure!(self.entries_left > 0, "Evidence import exceeds the entry limit");
        self.entries_left -= 1;
        Ok(())
    }

    fn charge_raw(&mut self, bytes: usize) -> Result<()> {
        ensure!(bytes <= self.raw_bytes_left, "Evidence exceeds the cumulative raw/expanded byte limit");
        self.raw_bytes_left -= bytes;
        Ok(())
    }

    fn add(
        &mut self,
        name: String,
        raw: &[u8],
        content: String,
        format: InputFormat,
    ) -> Result<()> {
        ensure!(!content.is_empty(), "No extractable evidence in {name}");
        ensure!(
            name.len() + 78 <= 4096,
            "Evidence source name exceeds the review limit"
        );
        ensure!(
            content.len() <= self.bytes_left,
            "Expanded evidence exceeds the remaining 20 MiB review budget"
        );
        ensure!(
            self.files_left > 0,
            "Evidence import exceeds 200 source files"
        );
        self.bytes_left -= content.len();
        self.files_left -= 1;
        // SourceInput::sha256 describes the exact normalized text. Preserve the
        // original byte hash in the source name without injecting a false-positive
        // hash IOC into the text being scanned.
        self.sources.push(SourceInput::new(
            format!("{name} [raw-sha256:{}]", digest(raw)),
            content,
            format,
        ));
        Ok(())
    }
}

/// Free, recursive file/directory/ZIP importer. Existing review limits apply
/// after normalization; passing an already populated review cannot bypass them.
pub fn load_paths(
    paths: &[PathBuf],
    existing_count: usize,
    existing_bytes: usize,
) -> Result<Vec<SourceInput>> {
    ensure!(
        existing_count <= engine::MAX_SOURCES && existing_bytes <= engine::MAX_TOTAL_BYTES,
        "Existing review exceeds input limits"
    );
    let mut budget = ImportBudget {
        sources: Vec::new(),
        bytes_left: engine::MAX_TOTAL_BYTES - existing_bytes,
        files_left: engine::MAX_SOURCES - existing_count,
        raw_bytes_left: MAX_RAW_IMPORT_BYTES,
        entries_left: MAX_IMPORT_ENTRIES,
    };
    for path in paths {
        let base = path.parent().unwrap_or_else(|| Path::new(""));
        add_path(path, base, &mut budget, 0)?;
    }
    ensure!(
        !budget.sources.is_empty(),
        "No importable evidence files found"
    );
    Ok(budget.sources)
}

fn add_path(path: &Path, base: &Path, budget: &mut ImportBudget, depth: usize) -> Result<()> {
    ensure!(
        depth <= MAX_DEPTH,
        "Directory nesting exceeds {MAX_DEPTH} levels"
    );
    budget.visit()?;
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("Cannot inspect {}", path.display()))?;
    ensure!(
        !metadata.file_type().is_symlink(),
        "Symlink import is disabled: {}",
        path.display()
    );
    if metadata.is_dir() {
        let mut children = Vec::new();
        for entry in fs::read_dir(path)? {
            ensure!(children.len() < budget.entries_left, "Directory exceeds the remaining entry budget");
            children.push(entry?.path());
        }
        children.sort();
        for child in children {
            add_path(&child, base, budget, depth + 1)?;
        }
    } else {
        ensure!(
            metadata.is_file(),
            "Evidence must be a regular file: {}",
            path.display()
        );
        ensure!(
            metadata.len() <= engine::MAX_TOTAL_BYTES as u64,
            "Evidence file exceeds 20 MiB: {}",
            path.display()
        );
        let bytes = read_bounded(fs::File::open(path)?, engine::MAX_TOTAL_BYTES.min(budget.raw_bytes_left))?;
        let label = path
            .strip_prefix(base)
            .unwrap_or(path)
            .to_string_lossy()
            .to_string();
        add_bytes(&label, &bytes, budget, 0)?;
    }
    Ok(())
}

fn read_bounded<R: Read>(reader: R, max: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take((max + 1) as u64).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= max, "Evidence exceeds the remaining input byte limit");
    Ok(bytes)
}

fn add_bytes(
    name: &str,
    bytes: &[u8],
    budget: &mut ImportBudget,
    archive_depth: usize,
) -> Result<()> {
    budget.charge_raw(bytes.len())?;
    let lower = name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(name)
        .to_ascii_lowercase();
    if lower.ends_with(".zip") {
        ensure!(
            archive_depth < MAX_ARCHIVE_DEPTH,
            "Nested ZIP depth limit reached: {name}"
        );
        let mut zip =
            ZipArchive::new(Cursor::new(bytes)).context("Invalid ZIP evidence archive")?;
        ensure!(
            zip.len() <= budget.entries_left,
            "ZIP contains too many entries"
        );
        for index in 0..zip.len() {
            budget.visit()?;
            let mut entry = zip.by_index(index)?;
            if entry.is_dir() {
                continue;
            }
            if let Some(mode) = entry.unix_mode() {
                ensure!(
                    mode & 0o170000 != 0o120000,
                    "Archive symlink entries are not allowed"
                );
            }
            let inside = entry.name().replace('\\', "/");
            let path = Path::new(&inside);
            ensure!(
                !path.is_absolute()
                    && !inside.contains(':')
                    && !inside.contains('\0')
                    && path.components().all(|c| matches!(c, Component::Normal(_))),
                "Unsafe ZIP member path: {inside}"
            );
            ensure!(
                entry.size() <= budget.raw_bytes_left as u64
                    && entry.size() <= engine::MAX_TOTAL_BYTES as u64,
                "ZIP member exceeds the remaining evidence budget: {inside}"
            );
            let contents = read_bounded(&mut entry, engine::MAX_TOTAL_BYTES.min(budget.raw_bytes_left))?;
            add_bytes(
                &format!("{name}!{inside}"),
                &contents,
                budget,
                archive_depth + 1,
            )?;
        }
        return Ok(());
    }
    ensure!(budget.files_left > 0, "Evidence import exceeds 200 sources");
    let (content, format) = if lower.ends_with(".pcap") || classic_pcap(bytes) {
        (pcap_text(bytes)?, InputFormat::Text)
    } else if lower.ends_with(".pcapng") || bytes.starts_with(b"\x0a\x0d\x0d\x0a") {
        (pcapng_text(bytes)?, InputFormat::Text)
    } else if lower.ends_with(".pdf") {
        (extract_pdf(bytes)?, InputFormat::Text)
    } else if [".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp"]
        .iter()
        .any(|ext| lower.ends_with(ext))
    {
        (extract_ocr(bytes, &lower)?, InputFormat::Text)
    } else if lower.ends_with(".csv") {
        (decode_text(bytes)?, InputFormat::Csv)
    } else if lower.ends_with(".json") || lower.ends_with(".stix") || lower.ends_with(".stix2") {
        (decode_text(bytes)?, InputFormat::Json)
    } else {
        if bytes.starts_with(b"\xff\xfe") || bytes.starts_with(b"\xfe\xff") {
            (decode_text(bytes)?, InputFormat::Text)
        } else {
            match std::str::from_utf8(bytes) {
                Ok(value) if !value.contains('\0') => (value.trim_start_matches('\u{feff}').to_string(), InputFormat::Text),
                _ => (printable_strings(bytes)?, InputFormat::Text),
            }
        }
    };
    budget.add(name.to_string(), bytes, content, format)
}

fn decode_text(bytes: &[u8]) -> Result<String> {
    let text = if bytes.starts_with(b"\xff\xfe") || bytes.starts_with(b"\xfe\xff") {
        let little = bytes[0] == 0xff;
        ensure!((bytes.len() - 2).is_multiple_of(2), "Truncated UTF-16 evidence");
        let units: Vec<u16> = bytes[2..].chunks_exact(2).map(|pair| {
            if little { u16::from_le_bytes([pair[0], pair[1]]) }
            else { u16::from_be_bytes([pair[0], pair[1]]) }
        }).collect();
        String::from_utf16(&units).context("Invalid UTF-16 evidence")?
    } else {
        std::str::from_utf8(bytes).context("Structured evidence must be UTF-8 or BOM-marked UTF-16")?
            .trim_start_matches('\u{feff}').to_string()
    };
    ensure!(!text.contains('\0'), "Structured evidence contains NUL bytes");
    Ok(text)
}

fn append_line(output: &mut String, line: &str) -> Result<()> {
    ensure!(line.len() <= engine::MAX_TOTAL_BYTES.saturating_sub(output.len()),
        "Normalized evidence exceeds the 20 MiB review budget");
    output.push_str(line);
    Ok(())
}

fn printable_strings(bytes: &[u8]) -> Result<String> {
    let mut output = String::new();
    printable_strings_into(bytes, "", 0, &mut output)?;
    Ok(output)
}

fn printable_strings_into(bytes: &[u8], prefix: &str, base: usize, output: &mut String) -> Result<()> {
    let mut offset = 0usize;
    while offset < bytes.len() {
        if !(32..=126).contains(&bytes[offset]) {
            offset += 1;
            continue;
        }
        let start = offset;
        while offset < bytes.len() && (32..=126).contains(&bytes[offset]) {
            offset += 1;
        }
        if offset - start >= 5 {
            for (index, chunk) in bytes[start..offset].chunks(MAX_STRING_LINE).enumerate() {
                append_line(output, &format!("{prefix}byte {}: {}\n",
                    base + start + index * MAX_STRING_LINE, String::from_utf8_lossy(chunk)))?;
            }
        }
    }
    // UTF-16LE printable ASCII strings from binary evidence. Full BOM-marked
    // Unicode text is decoded separately above.
    let mut wide = 0usize;
    while wide + 9 < bytes.len() {
        let begin = wide;
        let mut content = Vec::new();
        while wide + 1 < bytes.len() && bytes[wide + 1] == 0
            && (32..=126).contains(&bytes[wide]) && content.len() < MAX_STRING_LINE {
            content.push(bytes[wide]);
            wide += 2;
        }
        if content.len() >= 5 {
            append_line(output, &format!("{prefix}utf16 byte {}: {}\n",
                base + begin, String::from_utf8_lossy(&content)))?;
        }
        if wide == begin { wide += 1; }
    }
    Ok(())
}

fn classic_pcap(bytes: &[u8]) -> bool {
    bytes.len() >= 24
        && (bytes.starts_with(b"\xd4\xc3\xb2\xa1")
            || bytes.starts_with(b"\xa1\xb2\xc3\xd4")
            || bytes.starts_with(b"\x4d\x3c\xb2\xa1")
            || bytes.starts_with(b"\xa1\xb2\x3c\x4d"))
}
fn u32_at(bytes: &[u8], offset: usize, little: bool) -> Result<u32> {
    let part: [u8; 4] = bytes
        .get(offset..offset + 4)
        .context("Truncated packet header")?
        .try_into()?;
    Ok(if little {
        u32::from_le_bytes(part)
    } else {
        u32::from_be_bytes(part)
    })
}
// Only decode IP headers for recognized link types. Guessing an Ethernet or
// raw-IP layout from arbitrary payload bytes creates false network evidence.
fn packet_line(packet: &[u8], number: usize, offset: usize, link: u32, output: &mut String) -> Result<()> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    let prefix = format!("packet {number}, ");
    append_line(output, &format!("{prefix}byte {offset}:\n"))?;
    let network = match link {
        1 if packet.len() >= 14 => {
            let mut start = 14;
            let mut protocol = u16::from_be_bytes([packet[12], packet[13]]);
            // At most two stacked VLAN tags; other encapsulations remain strings.
            for _ in 0..2 {
                if !matches!(protocol, 0x8100 | 0x88a8) || packet.len() < start + 4 { break; }
                protocol = u16::from_be_bytes([packet[start + 2], packet[start + 3]]);
                start += 4;
            }
            match protocol { 0x0800 => Some((start, 4)), 0x86dd => Some((start, 6)), _ => None }
        }
        101 if !packet.is_empty() => Some((0, packet[0] >> 4)),
        228 => Some((0, 4)),
        229 => Some((0, 6)),
        _ => None,
    };
    if let Some((start, version)) = network {
        let ip = &packet[start..];
        if version == 4 && ip.len() >= 20 && ip[0] >> 4 == 4 {
            let header = usize::from(ip[0] & 15) * 4;
            let total = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
            if header >= 20 && header <= ip.len() && total >= header {
                let source = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
                let destination = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
                append_line(output, &format!("{prefix}IPv4 header byte {}: {source} -> {destination} (protocol {})\n", offset + start, ip[9]))?;
            }
        } else if version == 6 && ip.len() >= 40 && ip[0] >> 4 == 6 {
            let source = Ipv6Addr::from(<[u8; 16]>::try_from(&ip[8..24])?);
            let destination = Ipv6Addr::from(<[u8; 16]>::try_from(&ip[24..40])?);
            append_line(output, &format!("{prefix}IPv6 header byte {}: {source} -> {destination} (next header {})\n", offset + start, ip[6]))?;
        }
    }
    printable_strings_into(packet, &prefix, offset, output)
}
fn pcap_text(bytes: &[u8]) -> Result<String> {
    ensure!(classic_pcap(bytes), "Not a classic PCAP capture");
    let little = bytes[0] == 0xd4 || bytes[0] == 0x4d;
    let link = u32_at(bytes, 20, little)? & 0xffff;
    let snaplen = u32_at(bytes, 16, little)? as usize;
    let mut offset = 24;
    let mut count = 0;
    let mut output = String::new();
    while offset < bytes.len() {
        ensure!(count < MAX_PACKET_COUNT, "PCAP has too many frames");
        ensure!(offset + 16 <= bytes.len(), "Truncated PCAP frame header");
        let len = u32_at(bytes, offset + 8, little)? as usize;
        let original = u32_at(bytes, offset + 12, little)? as usize;
        ensure!(
            len <= original && (snaplen == 0 || len <= snaplen)
                && len <= engine::MAX_TOTAL_BYTES && len <= bytes.len() - offset - 16,
            "Invalid/truncated PCAP frame"
        );
        packet_line(
            &bytes[offset + 16..offset + 16 + len],
            count + 1,
            offset + 16,
            link,
            &mut output,
        )?;
        offset += 16 + len;
        count += 1;
    }
    Ok(output)
}
fn pcapng_text(bytes: &[u8]) -> Result<String> {
    ensure!(
        bytes.starts_with(b"\x0a\x0d\x0d\x0a"),
        "Not a PCAPNG capture"
    );
    let mut offset = 0usize;
    let mut count = 0usize;
    let mut little = true;
    let mut interfaces: Vec<(u32, usize)> = Vec::new();
    let mut output = String::new();
    while offset < bytes.len() {
        ensure!(offset + 12 <= bytes.len(), "Truncated PCAPNG block header");
        if bytes[offset..].starts_with(b"\x0a\x0d\x0d\x0a") {
            interfaces.clear();
            let bom = bytes
                .get(offset + 8..offset + 12)
                .context("Truncated PCAPNG byte-order marker")?;
            little = if bom == b"\x4d\x3c\x2b\x1a" {
                true
            } else if bom == b"\x1a\x2b\x3c\x4d" {
                false
            } else {
                bail!("Invalid PCAPNG byte order")
            };
        }
        let kind = u32_at(bytes, offset, little)?;
        let len = u32_at(bytes, offset + 4, little)? as usize;
        ensure!(
            len >= 12 && len <= bytes.len() - offset && len.is_multiple_of(4),
            "Invalid PCAPNG block size"
        );
        ensure!(
            u32_at(bytes, offset + len - 4, little)? as usize == len,
            "PCAPNG block length mismatch"
        );
        let frame = match kind {
            0x0a0d0d0a => { ensure!(len >= 28, "Truncated PCAPNG section header"); None }
            1 => {
                ensure!(len >= 20, "Truncated PCAPNG interface description");
                let pair = [bytes[offset + 8], bytes[offset + 9]];
                let link = if little { u16::from_le_bytes(pair) } else { u16::from_be_bytes(pair) };
                let snaplen = u32_at(bytes, offset + 12, little)? as usize;
                ensure!(interfaces.len() < MAX_PACKET_COUNT, "Too many PCAPNG interfaces");
                interfaces.push((u32::from(link), snaplen));
                None
            }
            6 => {
                ensure!(len >= 32, "Truncated PCAPNG enhanced packet");
                let interface = u32_at(bytes, offset + 8, little)? as usize;
                let (link, snaplen) = *interfaces.get(interface).context("Unknown PCAPNG packet interface")?;
                let size = u32_at(bytes, offset + 20, little)? as usize;
                let original = u32_at(bytes, offset + 24, little)? as usize;
                ensure!(size <= original && (snaplen == 0 || size <= snaplen), "Invalid PCAPNG captured length");
                Some((offset + 28, size, link))
            }
            3 => {
                ensure!(len >= 16, "Truncated PCAPNG simple packet");
                let (link, snaplen) = *interfaces.first().context("PCAPNG simple packet has no interface")?;
                let original = u32_at(bytes, offset + 8, little)? as usize;
                let size = if snaplen == 0 { original } else { original.min(snaplen) };
                Some((offset + 12, size, link))
            }
            _ => None,
        };
        if let Some((start, size, link)) = frame {
            ensure!(count < MAX_PACKET_COUNT, "PCAPNG has too many frames");
            ensure!(size <= offset + len - 4 - start, "PCAPNG packet extends past its block");
            packet_line(&bytes[start..start + size], count + 1, start, link, &mut output)?;
            count += 1;
        }
        offset += len;
    }
    Ok(output)
}

/// Execute a fixed external extractor without shell interpolation, with a hard
/// wall-clock limit and bounded stdout persisted to a temporary file.
fn run_process(program: &str, args: &[&str], output: Option<&Path>) -> Result<()> {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    if let Some(path) = output {
        command.stdout(Stdio::from(fs::File::create(path)?));
    } else {
        command.stdout(Stdio::null());
    }
    let mut child = command
        .spawn()
        .with_context(|| format!("{program} is required for this evidence type"))?;
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            ensure!(status.success(), "{program} could not extract this file");
            break;
        }
        let over_bytes = output.is_some_and(|path| {
            fs::metadata(path).is_ok_and(|m| m.len() > engine::MAX_TOTAL_BYTES as u64)
        });
        if over_bytes || started.elapsed() > Duration::from_secs(20) {
            let _ = child.kill();
            let _ = child.wait();
            bail!("{program} exceeded its 20 MiB output or 20-second time limit");
        }
        thread::sleep(Duration::from_millis(25));
    }
    Ok(())
}
fn run_extractor(program: &str, args: &[&str]) -> Result<String> {
    let output = tempfile::NamedTempFile::new()?;
    run_process(program, args, Some(output.path()))?;
    let bytes = read_bounded(fs::File::open(output.path())?, engine::MAX_TOTAL_BYTES)?;
    String::from_utf8(bytes).context("Extractor returned non-UTF-8 text")
}
fn extract_pdf(bytes: &[u8]) -> Result<String> {
    ensure!(bytes.starts_with(b"%PDF-"), "Invalid PDF signature");
    let mut temporary = tempfile::Builder::new().suffix(".pdf").tempfile()?;
    temporary.write_all(bytes)?;
    let filename = temporary
        .path()
        .to_str()
        .context("Temporary PDF path is not UTF-8")?;
    let text = run_extractor("pdftotext", &["-layout", filename, "-"])?;
    if !text.trim().is_empty() {
        return Ok(text);
    }
    // Scanned PDFs need pdftoppm and tesseract; restrict OCR to the first
    // ten pages at a modest raster size to avoid unbounded CPU/memory.
    let dir = tempfile::tempdir()?;
    let prefix = dir.path().join("iocdesk-page");
    let prefix = prefix.to_str().context("OCR temporary path is not UTF-8")?;
    run_process(
        "pdftoppm",
        &[
            "-f",
            "1",
            "-l",
            "10",
            "-scale-to",
            "1400",
            "-png",
            filename,
            prefix,
        ],
        None,
    )?;
    let mut pages = fs::read_dir(dir.path())?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    pages.sort();
    let mut output = String::new();
    for (index, page) in pages.into_iter().take(10).enumerate() {
        let page_name = page.to_str().context("OCR page path is not UTF-8")?;
        output.push_str(&format!("Page {}:\n", index + 1));
        output.push_str(&run_extractor("tesseract", &[page_name, "stdout"])?);
        ensure!(
            output.len() <= engine::MAX_TOTAL_BYTES,
            "OCR text exceeds 20 MiB"
        );
    }
    Ok(output)
}
fn extract_ocr(bytes: &[u8], extension: &str) -> Result<String> {
    let suffix = if extension.ends_with(".png") {
        ".png"
    } else if extension.ends_with(".bmp") {
        ".bmp"
    } else if extension.ends_with(".tif") || extension.ends_with(".tiff") {
        ".tiff"
    } else {
        ".jpg"
    };
    let mut temp = tempfile::Builder::new().suffix(suffix).tempfile()?;
    temp.write_all(bytes)?;
    let name = temp.path().to_str().context("OCR path is not UTF-8")?;
    run_extractor("tesseract", &[name, "stdout"])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recursive_free_import_preserves_exact_origin() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("nested")).unwrap();
        fs::write(
            root.path().join("nested").join("incident.txt"),
            "evil.example.com\n",
        )
        .unwrap();
        let result = load_paths(&[root.path().to_path_buf()], 0, 0).unwrap();
        assert_eq!(result.len(), 1);
        assert!(result[0].name.contains("incident.txt"));
        assert!(result[0].name.contains("raw-sha256:"));
    }
    #[test]
    fn pcap_packet_has_provenance_and_ioc() {
        let mut bytes = vec![0xd4, 0xc3, 0xb2, 0xa1];
        bytes.extend_from_slice(&[0u8; 20]);
        bytes.extend_from_slice(&[0u8; 8]);
        bytes.extend_from_slice(&17u32.to_le_bytes());
        bytes.extend_from_slice(&17u32.to_le_bytes());
        bytes.extend_from_slice(b"evil.example.test");
        let result = pcap_text(&bytes).unwrap();
        assert!(result.contains("packet 1, byte 40"));
        assert!(result.contains("evil.example.test"));
    }
    #[test]
    fn utf16le_strings_are_extracted() {
        let bytes: Vec<u8> = "evil.example.net"
            .bytes()
            .flat_map(|value| [value, 0])
            .collect();
        assert!(printable_strings(&bytes).unwrap().contains("evil.example.net"));
    }
    #[test]
    fn zip_members_are_bounded_and_not_written_to_disk() {
        let mut file = Cursor::new(Vec::new());
        {
            let mut archive = zip::ZipWriter::new(&mut file);
            archive
                .start_file("report.txt", zip::write::SimpleFileOptions::default())
                .unwrap();
            archive.write_all(b"8.8.8.8").unwrap();
            archive.finish().unwrap();
        }
        let mut budget = ImportBudget {
            sources: Vec::new(),
            bytes_left: 1024,
            files_left: 2,
            raw_bytes_left: MAX_RAW_IMPORT_BYTES,
            entries_left: MAX_IMPORT_ENTRIES,
        };
        add_bytes("evidence.zip", file.get_ref(), &mut budget, 0).unwrap();
        assert_eq!(budget.sources.len(), 1);
        assert!(budget.sources[0].name.contains("evidence.zip!report.txt"));
    }
    #[test]
    fn text_evidence_with_more_than_twenty_thousand_lines_retains_every_line() {
        let dir = tempfile::tempdir().unwrap();
        let input = (0..20_050)
            .map(|index| format!("observed-{index:05}.example.net\n"))
            .collect::<String>();
        let path = dir.path().join("large-evidence.txt");
        fs::write(&path, &input).unwrap();
        let sources = load_paths(&[path], 0, 0).unwrap();
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].content, input);
        assert_eq!(sources[0].content.lines().count(), 20_050);
        assert!(sources[0].name.contains("raw-sha256:"));
    }
    #[test]
    fn utf16_bom_and_binary_offsets() {
        let mut bytes = vec![0xff, 0xfe];
        bytes.extend("例え.example".encode_utf16().flat_map(u16::to_le_bytes));
        assert_eq!(decode_text(&bytes).unwrap(), "例え.example");
        bytes.push(0);
        assert!(decode_text(&bytes).is_err());
        let bytes = vec![b'x'; MAX_STRING_LINE + 8];
        assert!(printable_strings(&bytes).unwrap().contains("byte 2048: xxxxxxxx"));
    }

    #[test]
    fn packet_network_evidence_requires_known_link_and_preserves_capture_offset() {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x60;
        packet[6] = 17;
        packet[8..24].copy_from_slice(&"2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
        packet[24..40].copy_from_slice(&"2001:db8::2".parse::<std::net::Ipv6Addr>().unwrap().octets());
        let mut output = String::new();
        packet_line(&packet, 4, 120, 101, &mut output).unwrap();
        assert!(output.contains("packet 4, IPv6 header byte 120: 2001:db8::1 -> 2001:db8::2"));
        output.clear();
        packet_line(&packet, 4, 120, 999, &mut output).unwrap();
        assert!(!output.contains("IPv6 header"));
        output.clear();
        packet_line(b"evil.example.net", 5, 240, 999, &mut output).unwrap();
        assert!(output.contains("packet 5, byte 240: evil.example.net"));
    }

    #[test]
    fn bounded_expansion_and_entry_budget() {
        let mut budget = ImportBudget { sources: vec![], bytes_left: 1024, files_left: 2,
            raw_bytes_left: 3, entries_left: 1 };
        assert!(budget.visit().is_ok());
        assert!(budget.visit().is_err());
        assert!(budget.charge_raw(3).is_ok());
        assert!(budget.charge_raw(1).is_err());
        let mut full = "x".repeat(engine::MAX_TOTAL_BYTES);
        assert!(append_line(&mut full, "x").is_err());
    }

    #[test]
    fn a_too_large_input_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("e.txt"), "192.0.2.3").unwrap();
        assert!(load_paths(&[dir.path().to_path_buf()], 0, engine::MAX_TOTAL_BYTES).is_err());
    }
}
