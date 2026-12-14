from pathlib import Path
import pytest


@pytest.fixture
def sample_env_file(tmp_path: Path) -> Path:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join([
            "APP_ENV=production",
            "API_KEY=sk_live_9876543210abcdef_example",
            "DB_PASSWORD=SenhaForte123!",
            "SAFE_FLAG=true",
        ]),
        encoding="utf-8",
    )
    return env_file


@pytest.fixture
def project_tree(tmp_path: Path) -> Path:
    root = tmp_path / "repo_simulado"
    (root / "src").mkdir(parents=True)
    (root / ".git").mkdir(parents=True)
    (root / "__pycache__").mkdir(parents=True)

    (root / "src" / "app.py").write_text(
        'contato = "suporte@empresa.com.br"\ncpf_teste = "123.456.789-00"\n',
        encoding="utf-8",
    )
    (root / ".git" / "config").write_text(
        "[core]\n\trepositoryformatversion = 0\n",
        encoding="utf-8",
    )
    (root / "__pycache__" / "cache.pyc").write_bytes(b"\x00\x01\x02\xff")
    return root