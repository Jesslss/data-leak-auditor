# 🔍 Data Leak Auditor

![Tests](https://github.com/Jesslss/data-leak-auditor/actions/workflows/tests.yml/badge.svg)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)

Ferramenta de linha de comando (CLI) desenvolvida em **Python** para varredura e auditoria local de arquivos, logs e diretórios em busca de **dados pessoais e credenciais expostas** — apoiando práticas de segurança da informação, governança de dados e conformidade com a **LGPD**.

---

## Funcionalidades

- **Detecção com validação real:**
  - **CPF e CNPJ** com validação matemática dos dígitos verificadores (reduzindo falsos positivos).
  - **Endereços de e-mail**.
  - **Chaves de API e tokens sensíveis** (ex.: padrões AWS, tokens Bearer/chaves genéricas).
  - **Credenciais e senhas em texto claro** (`password`, `passwd`, `secret`, `token` em arquivos de configuração ou logs).
- **Prevenção de exposição secundária (Data Masking):** todos os relatórios ofuscam parcialmente os valores encontrados (ex.: `123.***.***-00`), permitindo compartilhar evidências de auditoria sem vazar o dado original.
- **Saída flexível:** geração de relatórios legíveis no terminal (**texto**) ou estruturados em **JSON** para integração com outras ferramentas.
- **Varredura recursiva:** percorre diretórios e subdiretórios ignorando arquivos binários ou pastas irrelevantes.

---

## Arquitetura do Projeto

O código foi separado em camadas desacopladas para facilitar manutenção, extensibilidade e testes unitários isolados:

```text
data-leak-auditor/
├── .github/workflows/
│   └── tests.yml            # Pipeline CI com pytest no GitHub Actions
├── src/leak_auditor/
│   ├── rules.py             # Regras de detecção, regex e validação de checksum (CPF/CNPJ)
│   ├── scanner.py           # Leitura segura de arquivos e travessia do sistema de arquivos
│   ├── reporter.py          # Mascaramento de dados sensíveis e formatação (Texto / JSON)
│   └── cli.py               # Interface de linha de comando (argparse) e códigos de saída
├── tests/                   # Suíte de testes automatizados em camadas com pytest
├── pyproject.toml           # Metadados e configuração do pacote
└── README.md
