#!/usr/bin/env python3
"""Generate a deterministic CycloneDX 1.5 JSON SBOM for Sentinel.

Inputs:
  - Cargo.lock + `cargo metadata --format-version 1 --locked` (Rust crates and
    their declared licenses)
  - web/pnpm-lock.yaml (npm packages)
  - `pnpm -C web licenses list --json` (npm licenses; needs web/node_modules)

The output contains no volatile timestamp (set SOURCE_DATE_EPOCH to embed one),
and the CycloneDX serial number is derived from the component/dependency hashes,
so running the script twice on the same lockfiles produces byte-identical JSON.

Usage:
  scripts/sbom.py --check              # verify docs/sbom/sentinel-sbom.cdx.json
  scripts/sbom.py --update             # atomically rewrite the checked-in SBOM
  scripts/sbom.py --update --licenses-report out.tsv

Both --check and --update require complete license metadata (npm licenses come
from `pnpm -C web licenses list --json`); NOASSERTION fails validation unless
--allow-noassertion is passed for debugging.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import NoReturn

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = ROOT / "docs" / "sbom" / "sentinel-sbom.cdx.json"


def fail(message: str) -> NoReturn:
    print(f"[sbom] ERROR {message}", file=sys.stderr)
    raise SystemExit(1)


def display_path(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def run_json(cmd: list[str], cwd: Path) -> object:
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"{' '.join(cmd)} failed (exit {proc.returncode}): {proc.stderr.strip()[:500]}"
        )
    return json.loads(proc.stdout)


def cargo_metadata() -> dict:
    try:
        meta = run_json(
            ["cargo", "metadata", "--format-version", "1", "--locked"], ROOT
        )
    except Exception as err:  # noqa: BLE001 - surface a clear message
        fail(
            "cargo metadata failed; run `cargo fetch --locked` first "
            f"({err})"
        )
    if not isinstance(meta, dict):
        fail("cargo metadata did not return a JSON object")
    return meta


def load_pnpm_lock(
    path: Path,
) -> tuple[list[dict], list[tuple[str, str]]]:
    """Return (packages, direct_deps).

    Each package entry carries name, version and optional os/cpu/libc lists
    from the lockfile so platform-specific optional packages for other
    platforms can be left out of the Linux x64 SBOM (their license metadata is
    not available in an installed tree).
    """
    text = path.read_text(encoding="utf-8")
    # pnpm writes a small prelude document (package manager settings) and the
    # real project lockfile separated by `---`; use the last document that has
    # both importers and packages.
    docs = re.split(r"(?m)^---\s*$", text)
    doc = None
    for candidate in reversed(docs):
        if "\nimporters:" in candidate and "\npackages:" in candidate:
            doc = candidate
            break
    if doc is None:
        doc = text

    packages: list[dict] = []
    in_packages = False
    current: dict | None = None
    for line in doc.splitlines():
        if line == "packages:":
            in_packages = True
            continue
        if not in_packages:
            continue
        if line and not line.startswith(" "):
            break
        match = re.match(r"^  (?![ ])('[^']+'|\"[^\"]+\"|[^:\s]+):\s*$", line)
        if match:
            key = match.group(1).strip("'\"")
            name, sep, version = key.rpartition("@")
            if not sep or not name or not version:
                current = None
                continue
            current = {"name": name, "version": version, "os": [], "cpu": [], "libc": []}
            packages.append(current)
            continue
        if current is not None:
            prop = re.match(r"^    (os|cpu|libc):\s*\[([^\]]*)\]\s*$", line)
            if prop:
                values = [
                    part.strip().strip("'\"")
                    for part in prop.group(2).split(",")
                    if part.strip()
                ]
                current[prop.group(1)] = values

    direct: list[tuple[str, str]] = []
    in_importers = False
    in_dep_block = False
    current_name: str | None = None
    for line in doc.splitlines():
        if line == "importers:":
            in_importers = True
            continue
        if not in_importers:
            continue
        if line and not line.startswith(" "):
            break
        if re.match(r"^  \.:\s*$", line):
            in_dep_block = False
            current_name = None
            continue
        if re.match(
            r"^    (dependencies|devDependencies|optionalDependencies):\s*$", line
        ):
            in_dep_block = True
            current_name = None
            continue
        if re.match(r"^    \S", line):
            in_dep_block = False
            current_name = None
            continue
        if not in_dep_block:
            continue
        match = re.match(r"^      ('[^']+'|\"[^\"]+\"|[^:\s]+):\s*$", line)
        if match:
            current_name = match.group(1).strip("'\"")
            continue
        if current_name is not None:
            match = re.match(r"^        version:\s*(\S+)\s*$", line)
            if match:
                version = match.group(1).strip("'\"")
                base = version.split("(", 1)[0]
                direct.append((current_name, base))
                current_name = None

    return packages, direct


class LicenseLookupError(RuntimeError):
    """npm license metadata could not be resolved from the installed tree."""


def pnpm_licenses() -> dict[tuple[str, str], str]:
    web = ROOT / "web"
    if not (web / "node_modules").is_dir():
        raise LicenseLookupError(
            "web/node_modules is missing; run `pnpm -C web install --frozen-lockfile`"
        )
    try:
        proc = subprocess.run(
            ["pnpm", "-C", "web", "licenses", "list", "--json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError as err:
        raise LicenseLookupError("pnpm is not installed") from err
    if proc.returncode != 0:
        detail = proc.stderr.strip()[:300]
        raise LicenseLookupError(
            f"pnpm licenses list failed (exit {proc.returncode}): {detail}"
        )
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as err:
        raise LicenseLookupError(f"pnpm licenses list returned invalid JSON: {err}") from err
    if not isinstance(data, dict):
        raise LicenseLookupError("pnpm licenses list did not return a JSON object")
    mapping: dict[tuple[str, str], str] = {}
    for group_license, entries in data.items():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name")
            license_value = entry.get("license") or group_license
            versions = entry.get("versions") or []
            if not isinstance(name, str) or not isinstance(versions, list):
                continue
            if not isinstance(license_value, str):
                license_value = group_license
            for version in versions:
                if isinstance(version, str):
                    mapping[(name, version)] = license_value
    if not mapping:
        raise LicenseLookupError("pnpm licenses list returned no package licenses")
    return mapping


SPDX_TOKEN = re.compile(r"^[A-Za-z0-9.+\-]+$")
SPDX_OPERATORS = {"AND", "OR", "WITH"}


def spdx_expression_ok(value: str) -> bool:
    """Parse a simple SPDX expression with balanced parentheses.

    Supports license identifiers, `+`, `WITH` exceptions, `AND`/`OR` with
    parentheses. Anything unparsable (unbalanced parens, dangling operators,
    empty groups, legacy `MIT/Apache-2.0` slashes) returns False and the caller
    records the raw string as a license name instead.
    """
    tokens = re.findall(r"\(|\)|[^\s()]+", value)
    if not tokens:
        return False

    def parse_operand(pos: int) -> int | None:
        if pos >= len(tokens):
            return None
        token = tokens[pos]
        if token == "(":
            pos = parse_expr(pos + 1, 0)
            if pos is None or pos >= len(tokens) or tokens[pos] != ")":
                return None
            pos += 1
        elif token in SPDX_OPERATORS or token == ")":
            return None
        elif not SPDX_TOKEN.match(token):
            return None
        else:
            pos += 1
        if pos < len(tokens) and tokens[pos] == "WITH":
            if pos + 1 >= len(tokens):
                return None
            exception = tokens[pos + 1]
            if exception in SPDX_OPERATORS or exception in {"(", ")"}:
                return None
            if not SPDX_TOKEN.match(exception):
                return None
            pos += 2
        return pos

    def parse_expr(pos: int, min_prec: int) -> int | None:
        pos = parse_operand(pos)
        if pos is None:
            return None
        while pos < len(tokens) and tokens[pos] in {"AND", "OR"}:
            operator = tokens[pos]
            prec = 1 if operator == "OR" else 2
            if prec < min_prec:
                break
            pos += 1
            pos = parse_expr(pos, prec + 1)
            if pos is None:
                return None
        return pos

    end = parse_expr(0, 0)
    return end == len(tokens)


def license_entries(expression: str | None) -> list[dict]:
    value = (expression or "").strip()
    if not value or value.upper() in {"UNKNOWN", "NOASSERTION"}:
        return [{"license": {"name": "NOASSERTION"}}]
    if spdx_expression_ok(value):
        return [{"expression": value}]
    return [{"license": {"name": value}}]


def npm_platform_ok(pkg: dict) -> bool:
    """Whether a pnpm-lock package applies to the Linux x64/glibc target."""
    if pkg.get("os") and "linux" not in pkg["os"]:
        return False
    if pkg.get("cpu") and "x64" not in pkg["cpu"]:
        return False
    if pkg.get("libc") and "glibc" not in pkg["libc"]:
        return False
    return True


def write_atomic(path: Path, text: str) -> None:
    """Write `text` to a temporary file next to `path`, then rename over it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass
        raise


def npm_purl(name: str, version: str) -> str:
    if name.startswith("@"):
        scope, _, rest = name.partition("/")
        return f"pkg:npm/{scope.replace('@', '%40', 1)}/{rest}@{version}"
    return f"pkg:npm/{name}@{version}"


def cargo_purl(name: str, version: str) -> str:
    return f"pkg:cargo/{name}@{version}"


def build_sbom(
    allow_noassertion: bool = False,
) -> tuple[dict, list[tuple[str, str, str]]]:
    meta = cargo_metadata()
    packages = meta.get("packages") or []
    workspace_members = set(meta.get("workspace_members") or [])
    resolve = meta.get("resolve") or {}
    nodes = resolve.get("nodes") or []

    id_to_pkg: dict[str, dict] = {}
    components: list[dict] = []
    license_rows: list[tuple[str, str, str]] = []

    root_pkg = None
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        version = pkg.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            continue
        pkg_id = pkg.get("id")
        if isinstance(pkg_id, str):
            id_to_pkg[pkg_id] = {
                "name": name,
                "version": version,
                "license": pkg.get("license"),
            }
        if name == "sentinel" and pkg_id in workspace_members:
            root_pkg = pkg

    if root_pkg is None:
        fail("workspace member `sentinel` not found in cargo metadata")
    root_name = str(root_pkg["name"])
    root_version = str(root_pkg["version"])
    root_purl = cargo_purl(root_name, root_version)
    root_license = root_pkg.get("license")
    if not isinstance(root_license, str):
        root_license = None

    cargo_seen: set[tuple[str, str]] = set()
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        version = pkg.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            continue
        key = (name, version)
        if key in cargo_seen:
            continue
        cargo_seen.add(key)
        if name == root_name and version == root_version:
            continue
        license_value = pkg.get("license")
        if not isinstance(license_value, str):
            license_value = None
        purl = cargo_purl(name, version)
        entry: dict = {
            "type": "library",
            "bom-ref": purl,
            "name": name,
            "version": version,
            "purl": purl,
            "licenses": license_entries(license_value),
        }
        if isinstance(pkg.get("checksum"), str):
            entry["hashes"] = [
                {"alg": "SHA-256", "content": pkg["checksum"].lower()}
            ]
        components.append(entry)
        license_rows.append(("cargo", f"{name}@{version}", license_value or "NOASSERTION"))

    # Direct Rust dependencies of the workspace members.
    direct_refs: set[str] = set()
    workspace_node_ids = [
        pkg.get("id")
        for pkg in packages
        if isinstance(pkg, dict)
        and pkg.get("id") in workspace_members
        and isinstance(pkg.get("id"), str)
    ]
    for node in nodes:
        if not isinstance(node, dict):
            continue
        if node.get("id") not in workspace_node_ids:
            continue
        for dep in node.get("deps") or []:
            if not isinstance(dep, dict):
                continue
            dep_id = dep.get("pkg")
            dep_pkg = id_to_pkg.get(dep_id) if isinstance(dep_id, str) else None
            if dep_pkg is None:
                continue
            ref_purl = cargo_purl(dep_pkg["name"], dep_pkg["version"])
            if ref_purl != root_purl:
                direct_refs.add(ref_purl)

    # npm packages from web/pnpm-lock.yaml. Only packages applicable to the
    # Linux x64 deployment target are included: pnpm installs just that
    # variant, so other-platform optional binaries have no license metadata in
    # the installed tree.
    lock_path = ROOT / "web" / "pnpm-lock.yaml"
    npm_pkgs: list[dict] = []
    npm_direct: list[tuple[str, str]] = []
    if lock_path.is_file():
        npm_pkgs, npm_direct = load_pnpm_lock(lock_path)
    npm_license: dict[tuple[str, str], str] = {}
    if npm_pkgs:
        try:
            npm_license = pnpm_licenses()
        except LicenseLookupError as err:
            if not allow_noassertion:
                fail(
                    f"npm license lookup failed: {err}; "
                    "run `pnpm -C web install --frozen-lockfile` or pass --allow-noassertion for debugging"
                )
            print(
                f"[sbom] WARN npm license lookup unavailable ({err}); "
                "npm components get NOASSERTION (--allow-noassertion)",
                file=sys.stderr,
            )

    npm_seen: set[tuple[str, str]] = set()
    npm_meta: dict[str, dict] = {}
    for pkg in npm_pkgs:
        if not npm_platform_ok(pkg):
            continue
        name, version = pkg["name"], pkg["version"]
        key = (name, version)
        if key in npm_seen:
            continue
        npm_seen.add(key)
        license_value = npm_license.get(key)
        purl = npm_purl(name, version)
        npm_meta[purl] = {"name": name, "version": version}
        components.append(
            {
                "type": "library",
                "bom-ref": purl,
                "name": name,
                "version": version,
                "purl": purl,
                "licenses": license_entries(license_value),
            }
        )
        license_rows.append(
            ("npm", f"{name}@{version}", license_value or "NOASSERTION")
        )

    for name, version in npm_direct:
        purl = npm_purl(name, version)
        if purl in npm_meta:
            direct_refs.add(purl)

    components.sort(key=lambda item: (item["type"], item["name"], item["version"], item["purl"]))

    dependency_refs = {root_purl} | {c["bom-ref"] for c in components}
    direct_list = sorted(ref for ref in direct_refs if ref in dependency_refs)
    dependencies = [{"ref": root_purl, "dependsOn": direct_list}]

    serial_payload = json.dumps(
        {
            "root": root_purl,
            "components": components,
            "dependencies": dependencies,
        },
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    digest = hashlib.sha256(serial_payload).digest()
    serial = uuid.uuid5(uuid.NAMESPACE_URL, "sentinel-sbom:" + digest.hex())

    metadata: dict = {
        "properties": [
            {"name": "sentinel:web-target", "value": "linux-x64"},
        ],
        "tools": [
            {
                "type": "application",
                "name": "sentinel-sbom",
                "version": "1",
            }
        ],
        "component": {
            "type": "application",
            "bom-ref": root_purl,
            "name": root_name,
            "version": root_version,
            "purl": root_purl,
            "licenses": license_entries(root_license),
        },
    }
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch:
        try:
            stamp = datetime.fromtimestamp(int(epoch), tz=timezone.utc)
            metadata["timestamp"] = stamp.strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, OverflowError, OSError):
            fail(f"invalid SOURCE_DATE_EPOCH: {epoch!r}")

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": metadata,
        "components": components,
        "dependencies": dependencies,
    }
    license_rows.sort(key=lambda row: (row[0], row[1]))
    return sbom, license_rows


def _validate_licenses(
    owner: str, licenses: object, errors: list[str], allow_noassertion: bool
) -> bool:
    """Validate one `licenses` array; return True when at least one is valid."""
    if not isinstance(licenses, list) or not licenses:
        errors.append(f"{owner}.licenses missing")
        return False
    valid = True
    for index, entry in enumerate(licenses):
        if not isinstance(entry, dict):
            errors.append(f"{owner}.licenses[{index}] is not an object")
            valid = False
            continue
        expression = entry.get("expression")
        if expression is not None:
            if not isinstance(expression, str) or not expression.strip():
                errors.append(f"{owner}.licenses[{index}] empty expression")
                valid = False
                continue
            if expression.strip().upper() in {"NOASSERTION", "UNKNOWN"}:
                if not allow_noassertion:
                    errors.append(
                        f"{owner}.licenses[{index}] NOASSERTION is not allowed"
                    )
                    valid = False
                continue
            if not spdx_expression_ok(expression):
                errors.append(
                    f"{owner}.licenses[{index}] invalid SPDX expression: {expression!r}"
                )
                valid = False
            continue
        license_obj = entry.get("license")
        if not isinstance(license_obj, dict):
            errors.append(f"{owner}.licenses[{index}] missing expression/license")
            valid = False
            continue
        name = license_obj.get("id") or license_obj.get("name")
        if not isinstance(name, str) or not name.strip():
            errors.append(f"{owner}.licenses[{index}] empty license name/id")
            valid = False
            continue
        if name.strip().upper() in {"NOASSERTION", "UNKNOWN"} and not allow_noassertion:
            errors.append(f"{owner}.licenses[{index}] NOASSERTION is not allowed")
            valid = False
    return valid


def validate_sbom(sbom: object, allow_noassertion: bool = False) -> list[str]:
    errors: list[str] = []
    if not isinstance(sbom, dict):
        return ["SBOM is not a JSON object"]
    if sbom.get("bomFormat") != "CycloneDX":
        errors.append("bomFormat is not CycloneDX")
    if sbom.get("specVersion") != "1.5":
        errors.append("specVersion is not 1.5")
    if not isinstance(sbom.get("serialNumber"), str) or not sbom["serialNumber"].startswith("urn:uuid:"):
        errors.append("serialNumber is not a urn:uuid")

    refs: set[str] = set()
    root_ref: str | None = None
    metadata = sbom.get("metadata")
    if not isinstance(metadata, dict):
        errors.append("metadata missing")
    else:
        root = metadata.get("component")
        if not isinstance(root, dict):
            errors.append("metadata.component missing")
        else:
            for field in ("name", "version", "purl", "bom-ref", "type"):
                if not isinstance(root.get(field), str) or not root[field]:
                    errors.append(f"metadata.component.{field} missing")
            if isinstance(root.get("bom-ref"), str) and root["bom-ref"]:
                root_ref = root["bom-ref"]
                if root_ref in refs:
                    errors.append(f"duplicate bom-ref {root_ref}")
                refs.add(root_ref)
            _validate_licenses(
                "metadata.component", root.get("licenses"), errors, allow_noassertion
            )

    components = sbom.get("components")
    if not isinstance(components, list) or not components:
        errors.append("components must be a non-empty array")
        components = []
    purls: set[str] = set()
    for index, comp in enumerate(components):
        if not isinstance(comp, dict):
            errors.append(f"components[{index}] is not an object")
            continue
        for field in ("name", "version", "purl", "bom-ref", "type"):
            if not isinstance(comp.get(field), str) or not comp[field]:
                errors.append(f"components[{index}].{field} missing")
        _validate_licenses(
            f"components[{index}]",
            comp.get("licenses"),
            errors,
            allow_noassertion,
        )
        purl = comp.get("purl")
        if isinstance(purl, str):
            if purl in purls:
                errors.append(f"duplicate purl {purl}")
            purls.add(purl)
        ref = comp.get("bom-ref")
        if isinstance(ref, str):
            if ref in refs:
                errors.append(f"duplicate bom-ref {ref}")
            refs.add(ref)

    dependencies = sbom.get("dependencies")
    if not isinstance(dependencies, list) or not dependencies:
        errors.append("dependencies must be a non-empty array")
    else:
        dep_refs: set[str] = set()
        for index, dep in enumerate(dependencies):
            if not isinstance(dep, dict) or not isinstance(dep.get("ref"), str):
                errors.append(f"dependencies[{index}] invalid")
                continue
            if dep["ref"] in dep_refs:
                errors.append(f"duplicate dependency ref {dep['ref']}")
            dep_refs.add(dep["ref"])
            if dep["ref"] not in refs:
                errors.append(f"dependencies[{index}].ref not found: {dep['ref']}")
            depends_on = dep.get("dependsOn", [])
            if not isinstance(depends_on, list):
                errors.append(f"dependencies[{index}].dependsOn is not an array")
                depends_on = []
            for target in depends_on:
                if not isinstance(target, str):
                    errors.append(f"dependencies[{index}].dependsOn has non-string ref")
                    continue
                if target not in refs:
                    errors.append(f"dependencies[{index}] unknown dependsOn: {target}")
                if target == dep["ref"]:
                    errors.append(f"dependencies[{index}] self dependency")
        if root_ref is not None and root_ref not in dep_refs:
            errors.append("dependencies does not include the metadata.component bom-ref")
    return errors


def render(sbom: dict) -> str:
    return json.dumps(sbom, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def check_or_write(
    text: str, output: Path, check: bool, update: bool = False
) -> None:
    """Check an existing SBOM or atomically replace it on explicit update."""
    if check:
        if not output.is_file():
            fail(
                f"{display_path(output)} is missing; run scripts/sbom.py --update "
                f"--output {display_path(output)}"
            )
        current = output.read_text(encoding="utf-8")
        if current != text:
            fail(
                f"{display_path(output)} is stale; run scripts/sbom.py --update "
                f"--output {display_path(output)} and commit the result"
            )
        print(f"[sbom] OK {display_path(output)} is up to date")
        return
    if not update:
        fail("refusing to write SBOM without an explicit update")
    write_atomic(output, text)
    print(f"[sbom] wrote {display_path(output)}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help=f"SBOM path (default: {DEFAULT_OUTPUT.relative_to(ROOT)})",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--check",
        action="store_true",
        help="compare generated output with the existing file instead of writing",
    )
    mode.add_argument(
        "--update",
        action="store_true",
        help="atomically write the generated SBOM to --output",
    )
    parser.add_argument(
        "--allow-noassertion",
        action="store_true",
        help="debug only: allow NOASSERTION licenses and missing npm license lookup",
    )
    parser.add_argument(
        "--licenses-report",
        type=Path,
        help="also write a sorted ecosystem<TAB>name@version<TAB>license TSV",
    )
    args = parser.parse_args()
    if not args.check and not args.update:
        parser.error("choose --check or --update (explicit write required)")
    if args.check and args.licenses_report:
        parser.error(
            "--licenses-report writes a file and cannot be combined with --check; "
            "use --update for both writes or drop --licenses-report"
        )

    sbom, license_rows = build_sbom(allow_noassertion=args.allow_noassertion)
    errors = validate_sbom(sbom, allow_noassertion=args.allow_noassertion)
    if errors:
        for error in errors:
            print(f"[sbom] INVALID {error}", file=sys.stderr)
        return 1

    text = render(sbom)
    output: Path = args.output if args.output.is_absolute() else ROOT / args.output
    check_or_write(text, output, check=args.check, update=args.update)
    if args.check:
        print(f"[sbom] checked {len(sbom['components'])} components")
    else:
        print(f"[sbom] {len(sbom['components'])} components")

    if args.licenses_report:
        report_path = (
            args.licenses_report
            if args.licenses_report.is_absolute()
            else ROOT / args.licenses_report
        )
        lines = ["ecosystem\tpackage\tlicense"] + [
            f"{eco}\t{pkg}\t{lic}" for eco, pkg, lic in license_rows
        ]
        write_atomic(report_path, "\n".join(lines) + "\n")
        print(f"[sbom] wrote license inventory {display_path(report_path)}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
