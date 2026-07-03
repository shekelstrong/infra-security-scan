"""scan_linux: сканирование Linux-сервера (через SSH)."""


import asyncio
import os


async def run(host: str, ssh_user: str = "root", checks: list = None) -> dict:
    """Сканирует Linux-сервер.

    Args:
        host: SSH host.
        ssh_user: SSH user.
        checks: Какие проверки.

    Returns:
        Словарь с findings.
    """
    checks = checks or ["processes", "ports", "users", "ssh_keys", "cron"]
    findings = []
    ssh_key = os.path.expanduser("~/.ssh/id_rsa")

    ssh_opts = f"-o StrictHostKeyChecking=no -o ConnectTimeout=5 -i {ssh_key}"

    for check in checks:
        if check == "processes":
            cmd = "ps auxf --sort=-%cpu 2>/dev/null | head -20"
        elif check == "ports":
            cmd = "ss -tlnp 2>/dev/null | head -20"
        elif check == "users":
            cmd = "cat /etc/passwd 2>/dev/null | grep -v nologin | head -10"
        elif check == "ssh_keys":
            cmd = "find /root/.ssh /home -name 'authorized_keys' 2>/dev/null | head -10"
        elif check == "cron":
            cmd = "for u in $(cut -f1 -d: /etc/passwd); do crontab -u $u -l 2>/dev/null; done | head -20"
        else:
            continue

        ssh_cmd = f"ssh {ssh_opts} {ssh_user}@{host} '{cmd}'"
        proc = await asyncio.create_subprocess_shell(
            ssh_cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await proc.communicate()

        findings.append({
            "check": check,
            "host": host,
            "status": "ok" if proc.returncode == 0 else "error",
            "output": stdout.decode(errors="ignore")[:2000],
            "error": stderr.decode(errors="ignore")[:200] if stderr else "",
        })

    return {
        "host": host,
        "checks_run": checks,
        "findings": findings,
        "scan_type": "linux",
    }
