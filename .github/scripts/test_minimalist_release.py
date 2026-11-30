import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import minimalist_release as release


class ReleaseTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.root = Path(self.temp.name)
        self.ver = "0.5.3"

        (self.root / "Cargo.toml").write_text(
            '[package]\nname="iocdesk"\nversion="0.5.3"\n'
        )

        (self.root / "Cargo.lock").write_text(
            'version=4\n[[package]]\n'
            'name="iocdesk"\nversion="0.5.3"\n'
        )

        for name in release.DOCUMENTS:
            path = self.root / name

            path.parent.mkdir(
                parents=True,
                exist_ok=True,
            )

            path.write_text("fixture\n")

        for target, (_, _, suffix) in release.TARGETS.items():

            directory = (
                self.root / "target" / target / "release"
            )

            directory.mkdir(parents=True)

            for name in ("iocdesk", "iocdesk-desktop"):
                (directory / (name + suffix)).write_bytes(
                    b"fixture executable"
                )

        self.out = self.root / "dist"
        self.out.mkdir()

        (self.root / ".env").write_text(
            "DO_NOT_PACKAGE=synthetic"
        )

        (self.root / "private-signing.pem").write_text(
            "synthetic"
        )

    def package_all(self):

        with contextlib.redirect_stdout(io.StringIO()):
            return [
                release.package(
                    target,
                    self.ver,
                    self.out,
                    self.root,
                )
                for target in release.TARGETS
            ]

    def test_supported_targets(self):

        self.assertEqual(
            set(release.TARGETS),
            {
                "x86_64-pc-windows-msvc",
                "x86_64-unknown-linux-gnu",
            },
        )

        self.assertNotIn(
            "x86_64-apple-darwin",
            release.TARGETS,
        )

        self.assertNotIn(
            "aarch64-apple-darwin",
            release.TARGETS,
        )

    def test_version_from_manifest_and_lock(self):

        self.assertEqual(
            release.version(self.root),
            self.ver,
        )

        (self.root / "Cargo.lock").write_text(
            '[[package]]\nname="iocdesk"\nversion="0.5.2"\n'
        )

        with self.assertRaisesRegex(ValueError, "Cargo.lock"):
            release.version(self.root)

    def test_two_archives_only_allowlisted_files(self):

        paths = self.package_all()

        self.assertEqual(len(paths), 2)

        for target, path in zip(release.TARGETS, paths):

            platform, ext, suffix = release.TARGETS[target]

            prefix = f"iocdesk-mini-v{self.ver}-{platform}/"

            expected = {
                prefix + name
                for name in (
                    *release.DOCUMENTS,
                    "iocdesk" + suffix,
                    "iocdesk-desktop" + suffix,
                )
            }

            if ext == ".zip":
                with zipfile.ZipFile(path) as z:
                    self.assertIsNone(z.testzip())
                    self.assertEqual(
                        set(z.namelist()),
                        expected,
                    )

            else:
                with tarfile.open(path, "r:gz") as tar:

                    self.assertEqual(
                        set(tar.getnames()),
                        expected,
                    )

                    for member in tar.getmembers():

                        self.assertTrue(member.isfile())

                        executable = member.name in {
                            prefix + "iocdesk",
                            prefix + "iocdesk-desktop",
                        }

                        self.assertEqual(
                            member.mode,
                            0o755 if executable else 0o644,
                        )

    def test_missing_binary_refused(self):

        target = "x86_64-pc-windows-msvc"

        (
            self.root
            / "target"
            / target
            / "release"
            / "iocdesk-desktop.exe"
        ).unlink()

        with self.assertRaisesRegex(ValueError, "Missing"):
            release.package(
                target,
                self.ver,
                self.out,
                self.root,
            )

    def test_checksums_cover_exact_asset_set(self):

        paths = self.package_all()

        with contextlib.redirect_stdout(io.StringIO()):
            sums = release.checksums(
                self.ver,
                self.out,
            )

        lines = dict(
            line.split("  ")[::-1]
            for line in sums.read_text().splitlines()
        )

        self.assertEqual(
            lines,
            {
                p.name: hashlib.sha256(
                    p.read_bytes()
                ).hexdigest()
                for p in paths
            },
        )

        paths[0].unlink()

        with self.assertRaisesRegex(ValueError, "Incomplete"):
            release.checksums(
                self.ver,
                self.out,
            )

    def test_extra_asset_refused(self):

        self.package_all()

        (self.out / "unexpected.zip").touch()

        with self.assertRaisesRegex(ValueError, "unexpected"):
            release.checksums(
                self.ver,
                self.out,
            )

    def test_macos_asset_refused(self):

        self.package_all()

        (
            self.out
            / f"iocdesk-mini-v{self.ver}-macos-aarch64.tar.gz"
        ).write_bytes(b"unexpected macOS package")

        with self.assertRaisesRegex(ValueError, "unexpected"):
            release.checksums(
                self.ver,
                self.out,
            )

    def test_paginated_release_lookup_and_api_failure(self):

        pages = [
            [
                {
                    "tag_name": "v0.5.2",
                    "draft": False,
                }
            ],
            [
                {
                    "tag_name": "v0.5.3",
                    "draft": True,
                }
            ],
        ]

        with patch.object(
            release.subprocess,
            "check_output",
            return_value=json.dumps(pages),
        ):
            self.assertTrue(
                release.existing_release(
                    "owner/repo",
                    "v0.5.3",
                )["draft"]
            )

            self.assertIsNone(
                release.existing_release(
                    "owner/repo",
                    "v0.5.4",
                )
            )

        with patch.object(
            release.subprocess,
            "check_output",
            side_effect=subprocess.CalledProcessError(1, "gh"),
        ):
            with self.assertRaises(subprocess.CalledProcessError):
                release.existing_release(
                    "owner/repo",
                    "v0.5.3",
                )

    def test_duplicate_release_refused(self):

        item = {
            "tag_name": "v0.5.3",
            "draft": True,
        }

        with patch.object(
            release.subprocess,
            "check_output",
            return_value=json.dumps([[item, item]]),
        ):
            with self.assertRaisesRegex(
                ValueError,
                "Multiple releases",
            ):
                release.existing_release(
                    "owner/repo",
                    "v0.5.3",
                )

    def test_plan_skips_existing_draft_or_public_release(self):

        for draft in (True, False):

            output = self.root / "output"
            output.unlink(missing_ok=True)

            with (
                patch.dict(
                    os.environ,
                    {
                        "GITHUB_REPOSITORY": "owner/repo",
                        "GITHUB_SHA": "abc",
                        "GITHUB_OUTPUT": str(output),
                    },
                ),
                patch.object(
                    release,
                    "version",
                    return_value=self.ver,
                ),
                patch.object(
                    release,
                    "existing_release",
                    return_value={"draft": draft},
                ),
                patch.object(release, "check_tag") as check,
                contextlib.redirect_stdout(io.StringIO()),
            ):
                release.plan()

            self.assertIn(
                "build=false",
                output.read_text(),
            )

            check.assert_not_called()

    def test_plan_builds_new_version(self):

        output = self.root / "output"

        with (
            patch.dict(
                os.environ,
                {
                    "GITHUB_REPOSITORY": "owner/repo",
                    "GITHUB_SHA": "abc",
                    "GITHUB_OUTPUT": str(output),
                },
            ),
            patch.object(
                release,
                "version",
                return_value=self.ver,
            ),
            patch.object(
                release,
                "existing_release",
                return_value=None,
            ),
            patch.object(
                release,
                "check_tag",
                return_value=False,
            ) as check,
        ):
            release.plan()

        self.assertEqual(
            output.read_text(),
            "version=0.5.3\ntag=v0.5.3\nbuild=true\n",
        )

        check.assert_called_once_with(
            "v0.5.3",
            "abc",
        )

    def test_tag_mismatch_refused(self):

        with (
            patch.object(
                release.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0),
            ),
            patch.object(
                release.subprocess,
                "check_output",
                return_value="different\n",
            ),
        ):
            with self.assertRaisesRegex(
                ValueError,
                "already points",
            ):
                release.check_tag(
                    "v0.5.3",
                    "expected",
                )

    def test_publish_has_exact_title_commit_and_all_assets(self):

        self.package_all()

        with (
            patch.dict(
                os.environ,
                {
                    "GITHUB_REPOSITORY": "owner/repo",
                    "GITHUB_SHA": "abc",
                },
            ),
            patch.object(
                release,
                "version",
                return_value=self.ver,
            ),
            patch.object(
                release,
                "existing_release",
                return_value=None,
            ),
            patch.object(
                release,
                "check_tag",
                return_value=True,
            ),
            patch.object(
                release.subprocess,
                "run",
            ) as run,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            release.publish(
                self.ver,
                self.out,
            )

        args = run.call_args.args[0]

        self.assertEqual(
            args[:4],
            ["gh", "release", "create", "v0.5.3"],
        )

        self.assertNotIn("--draft", args)
        self.assertNotIn("--draft=true", args)
        self.assertNotIn("--prerelease", args)

        notes = args[args.index("--notes") + 1]

        self.assertIn("Published automatically", notes)
        self.assertIn("Windows x64 and Linux x86-64", notes)

        self.assertIn("--verify-tag", args)

        self.assertEqual(
            args[args.index("--title") + 1],
            "automated release v0.5.3",
        )

        self.assertEqual(
            args[args.index("--target") + 1],
            "abc",
        )

        # One archive per supported target, plus checksums.
        asset_count = len(release.TARGETS) + 1

        self.assertEqual(
            set(args[-asset_count:]),
            {str(p) for p in self.out.iterdir()},
        )

        self.assertTrue(
            run.call_args.kwargs["check"]
        )

    def test_publish_refuses_release_created_during_build(self):

        self.package_all()

        with (
            patch.dict(
                os.environ,
                {
                    "GITHUB_REPOSITORY": "owner/repo",
                    "GITHUB_SHA": "abc",
                },
            ),
            patch.object(
                release,
                "version",
                return_value=self.ver,
            ),
            patch.object(
                release,
                "existing_release",
                return_value={"draft": True},
            ),
            patch.object(
                release.subprocess,
                "run",
            ) as run,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            with self.assertRaisesRegex(
                ValueError,
                "appeared during the build",
            ):
                release.publish(
                    self.ver,
                    self.out,
                )

        run.assert_not_called()

    def test_publish_propagates_upload_or_release_failure(self):

        self.package_all()

        with (
            patch.dict(
                os.environ,
                {
                    "GITHUB_REPOSITORY": "owner/repo",
                    "GITHUB_SHA": "abc",
                },
            ),
            patch.object(
                release,
                "version",
                return_value=self.ver,
            ),
            patch.object(
                release,
                "existing_release",
                return_value=None,
            ),
            patch.object(
                release,
                "check_tag",
                return_value=False,
            ),
            patch.object(
                release.subprocess,
                "run",
                side_effect=subprocess.CalledProcessError(
                    1,
                    "gh",
                ),
            ) as run,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            with self.assertRaises(subprocess.CalledProcessError):
                release.publish(
                    self.ver,
                    self.out,
                )

        self.assertNotIn(
            "--draft",
            run.call_args.args[0],
        )

        self.assertNotIn(
            "--verify-tag",
            run.call_args.args[0],
        )


if __name__ == "__main__":
    unittest.main()
