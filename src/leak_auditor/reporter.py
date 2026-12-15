from __future__ import annotations

import json
from collections import Counter
from typing import Any


def _get_field(finding: Any, *names: str, default: Any = "") -> Any:
    for name in names:
        if isinstance(finding, dict) and name in finding:
            return finding[name]
        if hasattr(finding, name):
            return getattr(finding, name)
    return default


def mask_secret(value: str) -> str:
    if not value:
        return "***"
    if len(value) <= 4:
        return "*" * len(value)
    return f"{value[:2]}{'*' * (len(value) - 4)}{value[-2:]}"


def format_text_report(findings: list[Any]) -> str:
    if not findings:
        return "Nenhum possível vazamento encontrado."

    lines = [f"Possíveis vazamentos encontrados: {len(findings)}"]
    for item in findings:
        finding_type = _get_field(item, "finding_type", "type", "category", default="UNKNOWN")
        file_path = _get_field(item, "file_path", "path", "file", default="<desconhecido>")
        line_number = _get_field(item, "line_number", "line", default="?")
        raw_value = str(_get_field(item, "masked_value", "value", "match", "secret", default=""))
        masked = raw_value if "***" in raw_value else mask_secret(raw_value)
        lines.append(f"- [{finding_type}] {file_path}:{line_number} -> {masked}")

    return "\n".join(lines)


def format_json_report(findings: list[Any]) -> str:
    by_type_counter: Counter[str] = Counter()
    serialized_findings: list[dict[str, Any]] = []

    for item in findings:
        finding_type = str(_get_field(item, "finding_type", "type", "category", default="UNKNOWN"))
        by_type_counter[finding_type] += 1

        file_path = _get_field(item, "file_path", "path", "file", default=None)
        line_number = _get_field(item, "line_number", "line", default=None)
        raw_value = str(_get_field(item, "masked_value", "value", "match", "secret", default=""))
        masked = raw_value if "***" in raw_value else mask_secret(raw_value)

        entry: dict[str, Any] = {
            "type": finding_type,
            "masked_value": masked,
        }
        if file_path is not None:
            entry["file"] = str(file_path)
        if line_number is not None:
            entry["line"] = line_number

        serialized_findings.append(entry)

    payload = {
        "total_findings": len(findings),
        "by_type": dict(by_type_counter),
        "findings": serialized_findings,
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)
