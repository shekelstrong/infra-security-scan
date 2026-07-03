---
name: infra-security-scan
description: Security scan инфраструктуры. Linux через SSH (процессы/порты/юзеры/cron/SSH-ключи), Windows через PowerShell, GitHub org (repos/events). Генерация IOC, markdown-отчёт по severity.
---

# Infra Security Scan

MCP-сервер для security-сканирования инфраструктуры.

## Когда использовать

- Подозрение на компрометацию сервера
- Регулярный аудит (cron раз в неделю)
- Расследование инцидента
- Compliance (проверить что нет подозрительных процессов)

## 5 tools

```
Linux → scan_linux (SSH: ps/net/users/cron)
Windows → scan_windows (PowerShell)
GitHub → scan_github (repos/events)
       ↓
findings → generate_ioc_list → report_findings (markdown)
```

## Алгоритм

### 1. scan_linux
SSH-команды:
- `ps auxf` — топ-20 процессов по CPU
- `ss -tlnp` — listening ports
- `/etc/passwd` — пользователи с shell
- `authorized_keys` — SSH-ключи
- `crontab -l` — cron-задачи

### 2. scan_windows
PowerShell скрипты:
- `Get-Process` — топ процессы
- `Get-Service` — сервисы
- `Get-ScheduledTask` — задачи
- `Get-ItemProperty HKLM:\...\Run` — startup

### 3. scan_github
GitHub API:
- `/users/{org}/repos` — публичные репо
- `/users/{org}/events/public` — события
- `/orgs/{org}/members` — members (для org)

### 4. generate_ioc_list
Извлекает из findings:
- IPs (из netstat/ss)
- Process names (из ps)
- Users (из /etc/passwd)
- File paths (из ssh_keys)

### 5. report_findings
Markdown с severity таблицей (critical/high/medium/low/info).

## Pitfalls

| Ошибка | Последствие | Как избежать |
|---|---|---|
| Сканировать раз в месяц | Пропустишь compromise | Cron каждую неделю |
| Без baseline | Не отличишь норму от аномалии | Сохраняй findings для сравнения |
| Нет SSH-ключа | scan_linux не работает | Настрой `~/.ssh/id_rsa` |
| PowerShell без admin | Многие данные недоступны | Run as Administrator |
| GitHub rate limit | 60 req/h без токена | GITHUB_TOKEN в env |
| Вручную читать отчёт | Пропустишь critical | Автоматический alert в Telegram |

## Red flags в Linux

- Процессы от `tmp/` или `/dev/shm`
- Listening на нестандартных портах (не 22/80/443)
- Cron задачи от root в /tmp
- SSH-ключи в /tmp
- Юзеры с UID 0 кроме root

## Источники

2 скилла: infra-malware-ioc-scan, remote-server-ops.
