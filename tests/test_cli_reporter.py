from leak_auditor.cli import main

import json
from pathlib import Path


def test_cli_returns_zero_when_clean(tmp_path: Path, capsys):
    safe_file = tmp_path / "notes.txt"
    safe_file.write_text("tudo certo por aqui\n", encoding="utf-8")

    exit_code = main([str(safe_file)])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "Nenhum possível vazamento encontrado" in captured.out


def test_cli_returns_one_and_masks_secret_in_json(tmp_path: Path, capsys):
    secret_value = "sk_live_supersecret_value_12345"
    target = tmp_path / "config.env"
    target.write_text(f"API_KEY={secret_value}\n", encoding="utf-8")

    exit_code = main([str(target), "--format", "json"])
    captured = capsys.readouterr()

    assert exit_code == 1
    payload = json.loads(captured.out)
    assert payload["total_findings"] == 1
    assert payload["by_type"]["CREDENTIAL"] == 1
    assert secret_value not in captured.out


def test_cli_returns_two_for_missing_path(tmp_path: Path, capsys):
    missing = tmp_path / "nao_existe"

    exit_code = main([str(missing)])
    captured = capsys.readouterr()

    assert exit_code == 2
    assert "Caminho não encontrado" in captured.err
