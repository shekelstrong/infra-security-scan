"""scan_windows: Windows-сканирование (через WinRM)."""


async def run(host: str, winrm_user: str = "") -> dict:
    """Сканирует Windows-хост.

    Args:
        host: Имя хоста.
        winrm_user: WinRM user.

    Returns:
        Словарь с findings.
    """
    return {
        "host": host,
        "scan_type": "windows",
        "status": "stub",
        "note": "Требует pywinrm + WinRM на целевом хосте. Реализация для self-hosted — запуск PowerShell скриптов через WinRM.",
        "powershell_template": (
            "Get-Process | Sort-Object CPU -Descending | Select-Object -First 20 Name, CPU, Id\n"
            "Get-Service | Where-Object {$_.Status -eq 'Running'} | Select-Object Name, StartType\n"
            "Get-ScheduledTask | Where-Object {$_.State -ne 'Disabled'}\n"
            "Get-ItemProperty 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'\n"
        ),
        "recommendation": "Запусти PowerShell-скрипт вручную или через Ansible + winrm модуль",
    }
