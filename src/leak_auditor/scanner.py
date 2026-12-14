from dataclasses import dataclass
from pathlib import Path
from leak_auditor.rules import detect_findings

DEFAULT_IGNORED_DIRS: frozenset[str] = frozenset({
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    "node_modules",
})


@dataclass(frozen=True)
class LeakOccurrence:
    file_path: Path
    line_number: int
    finding_type: str
    value: str
    severity: str


def _is_likely_binary(file_path: Path) -> bool:
    try:
        chunk = file_path.read_bytes()[:1024]
    except OSError:
        return True
    return b"\x00" in chunk


def scan_file(file_path: Path) -> list[LeakOccurrence]:
    if not file_path.is_file() or _is_likely_binary(file_path):
        return []

    occurrences: list[LeakOccurrence] = []
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    for line_number, line in enumerate(text.splitlines(), start=1):
        for finding in detect_findings(line):
            occurrences.append(
                LeakOccurrence(
                    file_path=file_path,
                    line_number=line_number,
                    finding_type=finding.finding_type,
                    value=finding.value,
                    severity=finding.severity,
                )
            )

    return occurrences


def scan_directory(
    root_path: Path,
    ignored_dirs: frozenset[str] = DEFAULT_IGNORED_DIRS,
) -> list[LeakOccurrence]:
    if not root_path.exists():
        return []

    if root_path.is_file():
        return scan_file(root_path)

    all_occurrences: list[LeakOccurrence] = []

    for path in sorted(root_path.rglob("*")):
        if any(part in ignored_dirs for part in path.parts):
            continue
        if path.is_file():
            all_occurrences.extend(scan_file(path))

    return all_occurrences