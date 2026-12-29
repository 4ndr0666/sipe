#!/usr/bin/env python3
"""Fail-closed v4.0.4 pillar firewall verifier for 4ndr0666/sipe Paper 4 work.

Enforces four orthogonal planes:
  1. MANIFEST_V4_INTACT    - Every entry in root MANIFEST.sha256 matches SHA-256.
  2. SHA256SUMS_V4_INTACT  - Every entry in root SHA256SUMS.v4 matches SHA-256.
  3. PIN_TAG_V4_INTACT     - Git tag v4.0.4 resolves to expected commit SHA.
  4. DIFF_FIREWALL_CONFINED - Every changed/untracked path vs base ref lives under paper4/.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

EXPECTED_V4_COMMIT = "e8db92ae7d5874fb369803cefcd36fbd5a0ca365"
GIT_TIMEOUT_SECONDS = 10


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_checksum_manifest(repo_root: Path, manifest_rel: str) -> tuple[bool, list[str], int]:
    manifest_path = repo_root / manifest_rel
    if not manifest_path.is_file():
        return False, [f"missing manifest file: {manifest_rel}"], 0

    errors: list[str] = []
    checked = 0
    for lineno, raw in enumerate(manifest_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2 or len(parts[0]) != 64:
            errors.append(f"{manifest_rel}:{lineno}: malformed checksum entry")
            continue
        expected_hash, rel_target = parts[0].lower(), parts[1].strip()
        if rel_target.startswith("*"):
            rel_target = rel_target[1:]
        target = repo_root / rel_target
        if not target.is_file():
            errors.append(f"{manifest_rel}:{lineno}: missing target {rel_target}")
            continue
        actual_hash = sha256_file(target)
        checked += 1
        if actual_hash != expected_hash:
            errors.append(
                f"{manifest_rel}:{lineno}: SHA-256 mismatch for {rel_target} "
                f"(expected {expected_hash[:12]}..., got {actual_hash[:12]}...)"
            )

    if checked == 0 and not errors:
        errors.append(f"{manifest_rel}: empty manifest")
    return len(errors) == 0, errors, checked


def run_git(repo_root: Path, args: list[str]) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=GIT_TIMEOUT_SECONDS,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, "", str(exc)


def verify_pin_tag(repo_root: Path, base_ref: str, expected_sha: str) -> tuple[bool, list[str]]:
    rc, out, err = run_git(repo_root, ["rev-parse", f"{base_ref}^{{commit}}"])
    if rc != 0:
        return False, [f"git rev-parse {base_ref}^{{commit}} failed: {err.strip() or 'unknown error'}"]
    actual = out.strip().lower()
    if actual != expected_sha.lower():
        return False, [f"tag {base_ref} resolves to {actual}, expected {expected_sha}"]
    return True, []


def _is_ignored_cache(rel_path: str) -> bool:
    parts = Path(rel_path).parts
    return "__pycache__" in parts or rel_path.endswith(".pyc")


def verify_diff_confined(repo_root: Path, base_ref: str) -> tuple[bool, list[str]]:
    offenders: list[str] = []

    rc, diff_out, diff_err = run_git(repo_root, ["diff", "--name-only", base_ref])
    if rc != 0:
        return False, [f"git diff --name-only {base_ref} failed: {diff_err.strip() or 'unknown error'}"]
    for raw in diff_out.splitlines():
        path = raw.strip()
        if not path or _is_ignored_cache(path):
            continue
        if not path.startswith("paper4/"):
            offenders.append(f"modified vs {base_ref}: {path}")

    rc, status_out, status_err = run_git(
        repo_root, ["status", "--porcelain=v1", "--untracked-files=all"]
    )
    if rc != 0:
        return False, [f"git status failed: {status_err.strip() or 'unknown error'}"]
    for raw in status_out.splitlines():
        if len(raw) < 4:
            continue
        path = raw[3:].strip()
        if " -> " in path:
            path = path.split(" -> ", 1)[1].strip()
        path = path.strip('"')
        if not path or _is_ignored_cache(path):
            continue
        if not path.startswith("paper4/"):
            entry = f"working-tree outside paper4/: {path}"
            if entry not in offenders:
                offenders.append(entry)

    return len(offenders) == 0, sorted(offenders)


def run_firewall_checks(
    repo_root: Path,
    base_ref: str = "v4.0.4",
    expected_sha: str = EXPECTED_V4_COMMIT,
    no_git: bool = False,
) -> dict[str, Any]:
    m_ok, m_err, m_cnt = verify_checksum_manifest(repo_root, "MANIFEST.sha256")
    s_ok, s_err, s_cnt = verify_checksum_manifest(repo_root, "SHA256SUMS.v4")

    planes: dict[str, dict[str, Any]] = {
        "MANIFEST_V4_INTACT": {"ok": m_ok, "checked": m_cnt, "errors": m_err},
        "SHA256SUMS_V4_INTACT": {"ok": s_ok, "checked": s_cnt, "errors": s_err},
    }

    if no_git:
        planes["PIN_TAG_V4_INTACT"] = {"ok": True, "skipped": True, "errors": []}
        planes["DIFF_FIREWALL_CONFINED"] = {"ok": True, "skipped": True, "errors": []}
    else:
        t_ok, t_err = verify_pin_tag(repo_root, base_ref, expected_sha)
        d_ok, d_err = verify_diff_confined(repo_root, base_ref)
        planes["PIN_TAG_V4_INTACT"] = {"ok": t_ok, "base_ref": base_ref, "expected_sha": expected_sha, "errors": t_err}
        planes["DIFF_FIREWALL_CONFINED"] = {"ok": d_ok, "base_ref": base_ref, "errors": d_err}

    all_ok = all(p["ok"] for p in planes.values())
    return {
        "status": "PASS" if all_ok else "FAIL",
        "repo_root": str(repo_root),
        "planes": planes,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify Paper 4 isolation against frozen SIPE v4.0.4 pillar.")
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Path to 4ndr0666/sipe repository root.",
    )
    parser.add_argument("--base-ref", default="v4.0.4", help="Frozen git ref to diff against (default: v4.0.4).")
    parser.add_argument("--expected-sha", default=EXPECTED_V4_COMMIT, help="Expected commit SHA for base-ref.")
    parser.add_argument("--no-git", action="store_true", help="Skip git checks (checksum verification only).")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON receipt.")
    args = parser.parse_args(argv)

    result = run_firewall_checks(
        repo_root=args.repo_root.resolve(),
        base_ref=args.base_ref,
        expected_sha=args.expected_sha,
        no_git=args.no_git,
    )

    if args.as_json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"=== SIPE v4.0.4 FIREWALL :: {result['status']} ===")
        for name, plane in result["planes"].items():
            tag = "SKIP" if plane.get("skipped") else ("OK" if plane["ok"] else "FAIL")
            extra = f" ({plane['checked']} files)" if "checked" in plane else ""
            print(f"  [{tag}] {name}{extra}")
            for err in plane["errors"]:
                print(f"        - {err}")

    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
