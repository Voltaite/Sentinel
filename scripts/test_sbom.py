#!/usr/bin/env python3
"""Unit tests for scripts/sbom.py (stdlib unittest, no network/cargo needed)."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parent / "sbom.py"
spec = importlib.util.spec_from_file_location("sentinel_sbom", MODULE_PATH)
assert spec and spec.loader
sbom = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sbom)


def minimal_sbom(license_entries: list[dict] | None = None) -> dict:
    component_license = (
        [{"expression": "MIT"}] if license_entries is None else license_entries
    )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:00000000-0000-5000-8000-000000000000",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": "pkg:cargo/sentinel@0.1.0",
                "name": "sentinel",
                "version": "0.1.0",
                "purl": "pkg:cargo/sentinel@0.1.0",
                "licenses": [{"expression": "Apache-2.0"}],
            }
        },
        "components": [
            {
                "type": "library",
                "bom-ref": "pkg:cargo/foo@1.0.0",
                "name": "foo",
                "version": "1.0.0",
                "purl": "pkg:cargo/foo@1.0.0",
                "licenses": component_license,
            }
        ],
        "dependencies": [
            {"ref": "pkg:cargo/sentinel@0.1.0", "dependsOn": ["pkg:cargo/foo@1.0.0"]}
        ],
    }


class PnpmLockTests(unittest.TestCase):
    def test_double_document_lock_and_platform_fields(self) -> None:
        lock = """\
---
lockfileVersion: '9.0'

importers:

  .:
    configDependencies: {}
    packageManagerDependencies:
      pnpm:
        specifier: 12.16.1
        version: 12.16.1

packages:

  pnpm@12.16.16:
    resolution: {integrity: sha512-prelude}

---
lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      '@scope/run':
        specifier: ^1.0.0
        version: 1.2.0(svelte@5.0.0)
      plain:
        specifier: ^2.0.0
        version: 2.3.4
    devDependencies:
      vitest:
        specifier: ^5.0.0
        version: 5.1.2

packages:

  '@scope/run@1.2.0':
    resolution: {integrity: sha512-real}

  plain@2.3.4:
    resolution: {integrity: sha512-plain}

  vitest@5.1.2:
    resolution: {integrity: sha512-vitest}

  '@esbuild/linux-x64@0.28.2':
    resolution: {integrity: sha512-esbuild-linux}
    cpu: [x64]
    os: [linux]
    libc: [glibc]

  '@esbuild/linux-arm64@0.28.2':
    resolution: {integrity: sha512-esbuild-arm}
    cpu: [arm64]
    os: [linux]

  '@esbuild/win32-x64@0.28.2':
    resolution: {integrity: sha512-esbuild-win}
    cpu: [x64]
    os: [win32]

  '@rollup/rollup-linux-x64-musl@4.0.0':
    resolution: {integrity: sha512-rollup-musl}
    cpu: [x64]
    os: [linux]
    libc: [musl]

snapshots:

  '@scope/run@1.2.0(svelte@5.0.0)':
    dependencies:
      plain: 2.3.4
"""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pnpm-lock.yaml"
            path.write_text(lock, encoding="utf-8")
            packages, direct = sbom.load_pnpm_lock(path)

        names = {(pkg["name"], pkg["version"]) for pkg in packages}
        self.assertIn(("@scope/run", "1.2.0"), names)
        self.assertIn(("plain", "2.3.4"), names)
        self.assertIn(("vitest", "5.1.2"), names)
        self.assertIn(("@esbuild/linux-x64", "0.28.2"), names)
        self.assertNotIn(("pnpm", "12.16.16"), names)

        by_name = {pkg["name"]: pkg for pkg in packages}
        self.assertEqual(by_name["@esbuild/linux-x64"]["cpu"], ["x64"])
        self.assertEqual(by_name["@esbuild/linux-x64"]["os"], ["linux"])
        self.assertEqual(by_name["@esbuild/linux-x64"]["libc"], ["glibc"])
        self.assertEqual(by_name["@esbuild/linux-arm64"]["cpu"], ["arm64"])
        self.assertEqual(by_name["@esbuild/win32-x64"]["os"], ["win32"])

        self.assertIn(("@scope/run", "1.2.0"), direct)
        self.assertIn(("plain", "2.3.4"), direct)
        self.assertIn(("vitest", "5.1.2"), direct)

        self.assertTrue(sbom.npm_platform_ok(by_name["@esbuild/linux-x64"]))
        self.assertFalse(sbom.npm_platform_ok(by_name["@esbuild/linux-arm64"]))
        self.assertFalse(sbom.npm_platform_ok(by_name["@esbuild/win32-x64"]))
        self.assertFalse(
            sbom.npm_platform_ok(by_name["@rollup/rollup-linux-x64-musl"])
        )


class SpdxTests(unittest.TestCase):
    def test_balanced_parentheses(self) -> None:
        valid = [
            "MIT",
            "MIT OR Apache-2.0",
            "(MIT OR Apache-2.0) AND Unicode-3.0",
            "Apache-2.0 WITH LLVM-exception",
            "(MIT OR Apache-2.0)",
            "ISC AND (Apache-2.0 OR ISC) AND MIT",
        ]
        invalid = [
            "",
            "(MIT OR Apache-2.0",
            "MIT OR Apache-2.0)",
            "((MIT)",
            "MIT OR",
            "OR MIT",
            "MIT AND",
            "()",
            "MIT ()",
            "MIT/Apache-2.0",
            "MIT WITH",
            "MIT WITH (LLVM-exception)",
            "MIT AND ()",
            "MIT OR AND Apache-2.0",
        ]
        for value in valid:
            with self.subTest(value=value):
                self.assertTrue(sbom.spdx_expression_ok(value))
        for value in invalid:
            with self.subTest(value=value):
                self.assertFalse(sbom.spdx_expression_ok(value))


class ValidationTests(unittest.TestCase):
    def test_valid_minimal_sbom_passes(self) -> None:
        self.assertEqual(sbom.validate_sbom(minimal_sbom()), [])

    def test_noassertion_is_rejected_by_default(self) -> None:
        document = minimal_sbom([{"license": {"name": "NOASSERTION"}}])
        errors = sbom.validate_sbom(document)
        self.assertTrue(any("NOASSERTION" in err for err in errors), errors)
        relaxed = sbom.validate_sbom(document, allow_noassertion=True)
        self.assertEqual(relaxed, [])

    def test_empty_license_rejected_even_when_relaxed(self) -> None:
        for value in ([], [{"expression": ""}], [{"license": {"name": ""}}]):
            document = minimal_sbom(value)
            with self.subTest(value=value):
                errors = sbom.validate_sbom(document, allow_noassertion=True)
                self.assertTrue(any("licenses" in err for err in errors), errors)

    def test_root_noassertion_and_missing_reference_rejected(self) -> None:
        document = minimal_sbom()
        document["metadata"]["component"]["licenses"] = [
            {"license": {"name": "NOASSERTION"}}
        ]
        errors = sbom.validate_sbom(document)
        self.assertTrue(any("metadata.component" in err for err in errors), errors)

        document = minimal_sbom()
        document["dependencies"][0]["dependsOn"] = ["pkg:cargo/missing@1.0.0"]
        errors = sbom.validate_sbom(document)
        self.assertTrue(any("unknown dependsOn" in err for err in errors), errors)

        document = minimal_sbom()
        document["dependencies"] = [
            {"ref": "pkg:cargo/foo@1.0.0", "dependsOn": []}
        ]
        errors = sbom.validate_sbom(document)
        self.assertTrue(any("metadata.component" in err for err in errors), errors)


class RenderAndCheckTests(unittest.TestCase):
    def test_check_detects_stale_and_does_not_modify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "sbom.json"
            output.write_text("old contents\n", encoding="utf-8")
            with self.assertRaises(SystemExit) as raised:
                sbom.check_or_write("new contents\n", output, check=True)
            self.assertEqual(raised.exception.code, 1)
            self.assertEqual(output.read_text(encoding="utf-8"), "old contents\n")

            sbom.check_or_write("new contents\n", output, check=False, update=True)
            sbom.check_or_write("new contents\n", output, check=True)

    def test_check_missing_file_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit):
                sbom.check_or_write("x", Path(tmp) / "missing.json", check=True)

    def test_refuses_write_without_explicit_update(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "sbom.json"
            with self.assertRaises(SystemExit):
                sbom.check_or_write("x", output, check=False, update=False)
            self.assertFalse(output.exists())

    def test_atomic_write_leaves_no_temp_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "nested" / "sbom.json"
            sbom.write_atomic(output, "hello\n")
            self.assertEqual(output.read_text(encoding="utf-8"), "hello\n")
            leftovers = [p.name for p in output.parent.iterdir() if p != output]
            self.assertEqual(leftovers, [])

    def test_check_rejects_licenses_report_before_writing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "licenses.tsv"
            result = subprocess.run(
                [
                    sys.executable,
                    str(MODULE_PATH),
                    "--check",
                    "--licenses-report",
                    str(report),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("--check", result.stderr)
            self.assertFalse(report.exists())


if __name__ == "__main__":
    unittest.main()
