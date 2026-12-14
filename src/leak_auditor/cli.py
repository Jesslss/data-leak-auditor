import argparse
from pathlib import Path
import sys
from leak_auditor.reporter import format_json_report, format_text_report
from leak_auditor.scanner import scan_directory


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="leak-auditor",
        description="Audita arquivos e diretórios em busca de possíveis vazamentos de dados.",
    )
    parser.add_argument(
        "target",
        help="Caminho do arquivo ou diretório a ser auditado",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Formato de saída do relatório (padrão: text)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    target_path = Path(args.target)
    if not target_path.exists():
        print(f"Caminho não encontrado: {target_path}", file=sys.stderr)
        return 2

    occurrences = scan_directory(target_path)

    if args.format == "json":
        print(format_json_report(occurrences))
    else:
        print(format_text_report(occurrences))

    return 1 if occurrences else 0


if __name__ == "__main__":
    sys.exit(main())