# infra-security-scan

> MCP-сервер для сканирования инфраструктуры (Linux/Windows/GitHub) на malware и IOC. Генерация отчётов.

[![MIT License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org)
[![MCP](https://img.shields.io/badge/MCP-compatible-purple.svg)](https://modelcontextprotocol.io)

## 🎯 Что это

MCP-сервер с 5 инструментами для security scan:

- 🐧 **scan_linux** — сканирование Linux-сервера (SSH: процессы, порты, юзеры, cron)
- 🪟 **scan_windows** — PowerShell скрипты для Windows
- 🐙 **scan_github** — события организации, подозрительная активность
- 🎯 **generate_ioc_list** — извлечение IOC из findings
- 📋 **report_findings** — markdown отчёт по severity

## 📦 Установка

```bash
git clone https://github.com/shekelstrong/infra-security-scan.git
cd infra-security-scan
pip install -r requirements.txt
```

## 🛠 MCP Tools

### scan_linux
```python
result = await scan_linux.run("108.165.164.85", "root", ["processes", "ports", "users", "cron"])
# → {host, checks_run, findings: [{check, status, output}]}
```

Требует SSH ключ в `~/.ssh/id_rsa`.

### scan_windows
```python
result = await scan_windows.run("my-server")
# → {powershell_template: "..."}
```

Пока заглушка с PowerShell-скриптами для ручного запуска.

### scan_github
```python
result = await scan_github.run("shekelstrong", github_token="ghp_...", checks=["public_repos", "suspicious_activity"])
# → {findings: [...]}
```

GitHub API: список публичных репо, members, events.

### generate_ioc_list
```python
result = await generate_ioc_list.run(findings)
# → {iocs: {ips, domains, file_hashes, process_names, ...}}
```

### report_findings
```python
result = await report_findings.run(findings, scan_type="linux")
# → {summary: {critical, high, medium, low}, report: "markdown"}
```

## 📁 Структура

```
infra-security-scan/
├── README.md
├── LICENSE
├── SKILL.md
├── requirements.txt
├── src_mcp/
│   ├── server.py
│   └── tools/
│       ├── scan_linux.py
│       ├── scan_windows.py
│       ├── scan_github.py
│       ├── generate_ioc_list.py
│       └── report_findings.py
└── .github/workflows/ci.yml
```

## 🛡 Security Workflow

```
Linux сервер → scan_linux (SSH)
              ↓
Windows → scan_windows (PowerShell)
              ↓
GitHub → scan_github (API + secrets через gitleaks/trufflehog в CI)
              ↓
findings → generate_ioc_list
       ↓
       report_findings (markdown отчёт)
```

## 📄 License

MIT © Vasiliy Nedopekin (shekelstrong)
