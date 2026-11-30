"""Public Mini release helpers; Python 3.11+, standard library only."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[2]

TARGETS = {
    "x86_64-pc-windows-msvc": ("windows-x64", ".zip", ".exe"),
    "x86_64-unknown-linux-gnu": ("linux-x86_64", ".tar.gz", ""),
}

# Explicit allowlist: do not package the checkout,
# target directory, or local data.
DOCUMENTS = (
    "README.md",
    "docs/THIRD-PARTY-NOTICES.md",
    "docs/RUST-LIBRARY-NOTICES.html",
    "examples/sample-report.txt",
    "examples/typed-indicators.csv",
    "examples/typed-indicators.json",
    "examples/warninglist-training-domains.json",
)

VERSION_RE = re.compile(
    r"(?:0|[1-9][0-9]*)\."
    r"(?:0|[1-9][0-9]*)\."
    r"(?:0|[1-9][0-9]*)\Z"
)


def version(root: Path = ROOT) -> str:
    with (root / "Cargo.toml").open("rb") as f:
        package = tomllib.load(f)["package"]

    value = package["version"]

    if package["name"] != "iocdesk" or not VERSION_RE.fullmatch(value):
        raise ValueError(
            "Expected IOC Desk package with a stable X.Y.Z release version"
        )

    with (root / "Cargo.lock").open("rb") as f:
        lock = tomllib.load(f)

    local = [
        p for p in lock["package"]
        if p["name"] == "iocdesk" and "source" not in p
    ]

    if len(local) != 1 or local[0]["version"] != value:
        raise ValueError(
            "Cargo.lock does not match Cargo.toml; "
            "regenerate and commit it before releasing"
        )

    return value


def asset_name(ver: str, target: str) -> str:
    platform, archive, _ = TARGETS[target]
    return f"iocdesk-mini-v{ver}-{platform}{archive}"


def package(
    target: str,
    ver: str,
    out: Path,
    root: Path = ROOT,
) -> Path:

    if version(root) != ver:
        raise ValueError(
            "Package version does not match checked-out source"
        )

    platform, archive, suffix = TARGETS[target]

    prefix = f"iocdesk-mini-v{ver}-{platform}"
    binaries = root / "target" / target / "release"

    files = [
        (binaries / (name + suffix), name + suffix, True)
        for name in ("iocdesk", "iocdesk-desktop")
    ]

    files.extend(
        (root / path, path, False)
        for path in DOCUMENTS
    )

    for name in (
        "LICENSE",
        "LICENSE.md",
        "LICENSE.txt",
        "COPYING",
        "COPYING.md",
        "COPYING.txt",
    ):
        if (root / name).exists():
            files.append((root / name, name, False))

    for source, _, _ in files:
        if (
            not source.is_file()
            or source.is_symlink()
            or source.stat().st_size == 0
        ):
            raise ValueError(
                f"Missing, empty or unsafe package input: {source}"
            )

        if not source.resolve().is_relative_to(root.resolve()):
            raise ValueError(
                f"Package input outside the repository: {source}"
            )

    out.mkdir(parents=True, exist_ok=True)
    destination = out / (prefix + archive)

    if archive == ".zip":
        with zipfile.ZipFile(
            destination,
            "w",
            zipfile.ZIP_DEFLATED,
            compresslevel=6,
        ) as z:
            for source, name, _ in files:
                z.write(source, f"{prefix}/{name}")

    else:
        with tarfile.open(
            destination,
            "w:gz",
            compresslevel=6,
        ) as tar:
            for source, name, executable in files:
                info = tar.gettarinfo(
                    str(source),
                    f"{prefix}/{name}",
                )

                info.mode = 0o755 if executable else 0o644
                info.uid = info.gid = 0
                info.uname = info.gname = ""

                with source.open("rb") as f:
                    tar.addfile(info, f)

    print(destination)
    return destination


def checksums(ver: str, directory: Path) -> Path:

    expected = {
        asset_name(ver, target)
        for target in TARGETS
    }

    found = {
        p.name
        for p in directory.iterdir()
        if p.name != "SHA256SUMS.txt"
    }

    if expected != found:
        raise ValueError(
            f"Incomplete or unexpected release assets: "
            f"missing={sorted(expected-found)}, "
            f"extra={sorted(found-expected)}"
        )

    lines = []

    for name in sorted(expected):
        path = directory / name

        if (
            not path.is_file()
            or path.is_symlink()
            or path.stat().st_size == 0
        ):
            raise ValueError(f"Invalid release asset: {path}")

        with path.open("rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()

        lines.append(f"{digest}  {name}\n")

    output = directory / "SHA256SUMS.txt"

    output.write_text(
        "".join(lines),
        encoding="ascii",
        newline="\n",
    )

    print(output.read_text(encoding="ascii"), end="")

    return output


def existing_release(repository: str, tag: str) -> dict | None:

    # A failed API call must fail the workflow,
    # not be mistaken for no release.
    pages = json.loads(
        subprocess.check_output(
            [
                "gh",
                "api",
                "--paginate",
                "--slurp",
                f"repos/{repository}/releases?per_page=100",
            ],
            text=True,
        )
    )

    matches = [
        release
        for page in pages
        for release in page
        if release["tag_name"] == tag
    ]

    if len(matches) > 1:
        raise ValueError(
            f"Multiple releases use {tag}; resolve them manually"
        )

    return matches[0] if matches else None


def check_tag(tag: str, commit: str) -> bool:

    ref = f"refs/tags/{tag}"

    result = subprocess.run(
        ["git", "show-ref", "--verify", "--quiet", ref],
        cwd=ROOT,
    )

    if result.returncode == 1:
        return False

    result.check_returncode()

    tagged_commit = subprocess.check_output(
        ["git", "rev-parse", f"{ref}^{{commit}}"],
        cwd=ROOT,
        text=True,
    ).strip()

    if tagged_commit != commit:
        raise ValueError(
            f"{tag} already points to {tagged_commit}, "
            f"not {commit}; bump the version"
        )

    return True


def plan() -> None:

    ver = version()
    tag = f"v{ver}"

    existing = existing_release(
        os.environ["GITHUB_REPOSITORY"],
        tag,
    )

    if existing is None:
        check_tag(tag, os.environ["GITHUB_SHA"])
        build = "true"

    else:
        build = "false"

        state = (
            "draft"
            if existing["draft"]
            else "published release"
        )

        print(
            f"{tag} already has a {state}; leaving it untouched. "
            "Bump the version or remove the draft manually to rebuild."
        )

    with Path(os.environ["GITHUB_OUTPUT"]).open(
        "a",
        encoding="utf-8",
    ) as f:
        f.write(f"version={ver}\ntag={tag}\nbuild={build}\n")


def publish(ver: str, directory: Path) -> None:

    if version() != ver:
        raise ValueError(
            "Release version differs from the checked-out source"
        )

    checksum_file = checksums(ver, directory)

    tag = f"v{ver}"
    repo = os.environ["GITHUB_REPOSITORY"]
    sha = os.environ["GITHUB_SHA"]

    if existing_release(repo, tag) is not None:
        raise ValueError(
            f"{tag} appeared during the build; "
            "refusing to change an existing release"
        )

    has_tag = check_tag(tag, sha)

    notes = (
        f"IOC Desk Mini - Minimalist Build {tag}\n\n"
        f"Source commit: `{sha}`\n\n"
        "Native portable desktop and CLI binaries for "
        "Windows x64 and Linux x86-64.\n\n"
        "Verify downloads using SHA256SUMS.txt. "
        "Binaries are unsigned and are not installers. "
        "Optional PDF/OCR tools are installed separately. "
        "No Enterprise server, activation or signing credentials "
        "are included.\n\n"
        "macOS users may compile IOC Desk from source. "
        "Precompiled macOS binaries are not distributed.\n\n"
        "Published automatically after all matrix builds, "
        "automated Rust tests and asset checks succeed.\n\n"
        "Website: [https://iocdesk.com](https://iocdesk.com)"
    )

    # With assets and no --draft flag,
    # gh uploads assets before publishing.
    args = [
        "gh",
        "release",
        "create",
        tag,
        "--repo",
        repo,
        "--title",
        f"automated release {tag}",
        "--target",
        sha,
        "--notes",
        notes,
    ]

    if has_tag:
        args.append("--verify-tag")

    args.extend(
        str(directory / asset_name(ver, target))
        for target in TARGETS
    )

    args.append(str(checksum_file))

    subprocess.run(args, check=True)


def main() -> None:

    parser = argparse.ArgumentParser(description=__doc__)

    commands = parser.add_subparsers(
        dest="command",
        required=True,
    )

    commands.add_parser("plan")

    pkg = commands.add_parser("package")

    pkg.add_argument(
        "--target",
        choices=TARGETS,
        required=True,
    )

    for name in ("verify", "publish"):
        commands.add_parser(name)

    for sub in (
        pkg,
        commands.choices["verify"],
        commands.choices["publish"],
    ):
        sub.add_argument("--version", required=True)

        sub.add_argument(
            "--directory",
            type=Path,
            required=True,
        )

    args = parser.parse_args()

    if args.command == "plan":
        plan()

    elif args.command == "package":
        package(
            args.target,
            args.version,
            args.directory,
        )

    elif args.command == "verify":
        checksums(
            args.version,
            args.directory,
        )

    elif args.command == "publish":
        publish(
            args.version,
            args.directory,
        )


if __name__ == "__main__":
    main()
