import pytest
from leak_auditor.rules import detect_findings


@pytest.mark.parametrize(
    "line,expected_type",
    [
        ("cliente_email: maria.silva@exemplo.org", "EMAIL"),
        ("API_KEY=sk_live_9876543210abcdef_example", "CREDENTIAL"),
        ("2026-12-14 ERROR auth failed password=MinhaSenhaSecreta99", "CREDENTIAL"),
        ("cpf_cliente = 52998224725", "CPF"),
    ],
)
def test_detects_sensitive_patterns(line: str, expected_type: str):
    findings = detect_findings(line)
    assert any(item.finding_type == expected_type for item in findings)


@pytest.mark.parametrize(
    "benign_line",
    [
        "PORT=8080",
        "LOG_LEVEL=INFO",
        "cpf_invalido = '111.111.111-11'",
        "comentario = 'nenhum dado sensivel aqui'",
    ],
)
def test_ignores_benign_or_invalid_values(benign_line: str):
    assert detect_findings(benign_line) == []