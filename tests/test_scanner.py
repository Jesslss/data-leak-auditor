from pathlib import Path
from leak_auditor.scanner import scan_directory


def test_scans_env_and_skips_ignored_dirs(project_tree: Path, sample_env_file: Path):
    target_env = project_tree / ".env"
    target_env.write_text(sample_env_file.read_text(encoding="utf-8"), encoding="utf-8")

    results = scan_directory(project_tree)
    scanned_names = {r.file_path.name for r in results}

    assert ".env" in scanned_names
    assert "app.py" in scanned_names
    assert "config" not in scanned_names
    assert "cache.pyc" not in scanned_names


def test_reports_accurate_line_number(tmp_path: Path):
    log_file = tmp_path / "app.log"
    log_file.write_text(
        "linha 1 ok\nlinha 2 ok\n2026-12-14 ERROR token=segredo_super_longo_12345\n",
        encoding="utf-8",
    )

    results = scan_directory(tmp_path)
    assert len(results) == 1
    assert results[0].line_number == 3
    assert results[0].finding_type == "CREDENTIAL"


def test_handles_binary_file_without_crashing(tmp_path: Path):
    binary_file = tmp_path / "imagem.dat"
    binary_file.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe")

    results = scan_directory(tmp_path)
    assert isinstance(results, list)
    assert results == []