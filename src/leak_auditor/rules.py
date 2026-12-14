from dataclasses import dataclass
import re


@dataclass(frozen=True)
class Finding:
    finding_type: str
    value: str
    severity: str = "MEDIUM"


_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CPF_RE = re.compile(r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b")
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(?:api_key|apikey|secret|password|passwd|senha|token)\b\s*[:=]\s*['\"]?([A-Za-z0-9_\-./+!@#$%^&*]{8,})['\"]?"
)


def is_valid_cpf(raw_cpf: str) -> bool:
    digits = re.sub(r"\D", "", raw_cpf)
    if len(digits) != 11 or digits == digits[0] * 11:
        return False

    first_sum = sum(int(digits[i]) * (10 - i) for i in range(9))
    first_check = (first_sum * 10) % 11
    if first_check == 10:
        first_check = 0
    if first_check != int(digits[9]):
        return False

    second_sum = sum(int(digits[i]) * (11 - i) for i in range(10))
    second_check = (second_sum * 10) % 11
    if second_check == 10:
        second_check = 0
    return second_check == int(digits[10])


def detect_findings(line: str) -> list[Finding]:
    findings: list[Finding] = []

    for match in _EMAIL_RE.finditer(line):
        findings.append(Finding(finding_type="EMAIL", value=match.group(0), severity="LOW"))

    for match in _CPF_RE.finditer(line):
        candidate = match.group(0)
        if is_valid_cpf(candidate):
            findings.append(Finding(finding_type="CPF", value=candidate, severity="HIGH"))

    for match in _SECRET_ASSIGN_RE.finditer(line):
        secret_val = match.group(1)
        findings.append(Finding(finding_type="CREDENTIAL", value=secret_val, severity="HIGH"))

    return findings