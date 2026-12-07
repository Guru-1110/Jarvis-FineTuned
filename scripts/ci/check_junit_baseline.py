"""Compare a pytest JUnit XML report against recorded baseline failure IDs.

Exits non-zero if:
- any failure/error is absent from ``--baseline`` (i.e. ``new_failures > 0``),
- ``--strict`` is passed and any failure, error, skip, or xfail occurred,
- ``--expected-passed`` is set and ``passed != expected_passed``, or
- ``--coverage-xml`` is below ``--min-coverage``.
"""

from __future__ import annotations

import argparse
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Iterable, Optional

_PLATFORM_ALIASES: dict[str, str] = {
    "win": "windows",
    "win32": "windows",
    "windows": "windows",
    "linux": "linux",
    "linux2": "linux",
    "darwin": "darwin",
    "macos": "darwin",
    "osx": "darwin",
}


def normalize_platform_name(raw: Optional[str] = None) -> str:
    """Normalize a platform identifier (e.g. ``win32`` -> ``windows``)."""
    value = (raw if raw is not None else sys.platform).strip().lower()
    if value in _PLATFORM_ALIASES:
        return _PLATFORM_ALIASES[value]
    if value.startswith("linux"):
        return "linux"
    if value.startswith("win"):
        return "windows"
    return value


def load_baseline(
    baseline_arg: Optional[str],
    *,
    baseline_platforms: Optional[Iterable[str]] = None,
    current_platform: Optional[str] = None,
) -> tuple[set[str], str]:
    """Load baseline failure IDs unless empty or scoped to another OS.

    Returns ``(baseline_ids, description)``.
    """
    if baseline_arg is None:
        return set(), "empty (none)"
    cleaned = baseline_arg.strip()
    if not cleaned or cleaned.lower() == "none":
        return set(), "empty (none)"

    if baseline_platforms is not None:
        allowed = {normalize_platform_name(p) for p in baseline_platforms}
        if "all" not in allowed:
            active_os = normalize_platform_name(current_platform)
            if active_os not in allowed:
                scoped = ",".join(sorted(allowed))
                return set(), f"empty (baseline scoped to {scoped}; active={active_os})"

    baseline_path = Path(cleaned)
    ids = {
        line.strip()
        for line in baseline_path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    return ids, str(baseline_path)


def parse_junit(junit_path: Path) -> tuple[int, int, int, int, list[str]]:
    """Return ``(total, passed, skipped, xfailed, failed_ids)`` from JUnit XML."""
    root = ET.parse(junit_path).getroot()
    total = 0
    skipped = 0
    xfailed = 0
    failed: list[str] = []

    for tc in root.iter("testcase"):
        total += 1
        cls = tc.attrib.get("classname", "")
        name = tc.attrib.get("name", "")
        tid = f"{cls}::{name}" if cls else name
        fail = tc.find("failure")
        err = tc.find("error")
        skip = tc.find("skipped")
        if fail is not None or err is not None:
            failed.append(tid)
        elif skip is not None:
            stype = skip.attrib.get("type", "")
            msg = skip.attrib.get("message", "")
            if "xfail" in stype.lower() or "xfail" in msg.lower():
                xfailed += 1
            else:
                skipped += 1

    passed = total - len(failed) - skipped - xfailed
    return total, passed, skipped, xfailed, failed


def parse_coverage_pct(coverage_xml: Path) -> float:
    """Return Cobertura XML overall line coverage percentage."""
    root = ET.parse(coverage_xml).getroot()
    raw = root.attrib.get("line-rate")
    if raw is None:
        raise ValueError(f"Missing line-rate attribute in {coverage_xml}")
    return float(raw) * 100.0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--junit", required=True, type=Path, help="JUnit XML path.")
    parser.add_argument(
        "--baseline",
        type=str,
        default=None,
        help=(
            "File with known baseline failing test IDs (classname::name). "
            "Omit or pass ''/'none' for an empty baseline."
        ),
    )
    parser.add_argument(
        "--baseline-platform",
        nargs="+",
        default=None,
        help=(
            "Platform(s) on which --baseline applies (e.g. 'windows'). "
            "Non-matching platforms use an empty baseline."
        ),
    )
    parser.add_argument(
        "--platform",
        type=str,
        default=None,
        help="Override platform detection (defaults to sys.platform).",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail on any failure, error, skip, or xfail (e.g. Never-list gate).",
    )
    parser.add_argument(
        "--expected-passed",
        type=int,
        default=None,
        help="Require exact passing test count.",
    )
    parser.add_argument(
        "--coverage-xml",
        type=Path,
        default=None,
        help="Optional Cobertura XML report to enforce minimum line coverage.",
    )
    parser.add_argument(
        "--min-coverage",
        type=float,
        default=None,
        help="Minimum line coverage percentage required when --coverage-xml is set.",
    )
    args = parser.parse_args(argv)

    total, passed, skipped, xfailed, failed = parse_junit(args.junit)
    print(
        f"total={total} passed={passed} failed={len(failed)} "
        f"skipped={skipped} xfailed={xfailed}"
    )

    if total <= 0:
        print("ERROR: JUnit report contains 0 testcases.", file=sys.stderr)
        return 1

    exit_code = 0

    if args.strict:
        if failed or skipped or xfailed:
            print(
                f"ERROR: strict gate failed (failed={len(failed)}, "
                f"skipped={skipped}, xfailed={xfailed}).",
                file=sys.stderr,
            )
            for tid in sorted(set(failed)):
                print(f"STRICT_FAILURE: {tid}", file=sys.stderr)
            exit_code = 1
    else:
        baseline, baseline_desc = load_baseline(
            args.baseline,
            baseline_platforms=args.baseline_platform,
            current_platform=args.platform,
        )
        failed_set = set(failed)
        new_failures = sorted(failed_set - baseline)
        baseline_hits = sorted(failed_set & baseline)
        print(f"baseline_source={baseline_desc}")
        print(
            f"baseline_hits_in_run={len(baseline_hits)} "
            f"new_failures={len(new_failures)}"
        )
        for tid in new_failures:
            print(f"NEW_FAILURE: {tid}", file=sys.stderr)
        if new_failures:
            exit_code = 1

    if args.expected_passed is not None and passed != args.expected_passed:
        print(
            f"ERROR: expected passed={args.expected_passed}, got {passed}.",
            file=sys.stderr,
        )
        exit_code = 1

    if args.coverage_xml is not None:
        cov_pct = parse_coverage_pct(args.coverage_xml)
        min_cov = args.min_coverage if args.min_coverage is not None else 0.0
        print(f"coverage={cov_pct:.2f}% min_required={min_cov:.2f}%")
        if cov_pct + 1e-9 < min_cov:
            print(
                f"ERROR: coverage {cov_pct:.2f}% < {min_cov:.2f}%",
                file=sys.stderr,
            )
            exit_code = 1

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
