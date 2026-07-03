"""report_findings: генерация отчёта."""


from datetime import datetime


async def run(findings: list, scan_type: str = "linux") -> dict:
    """Генерирует отчёт.

    Args:
        findings: Список findings.
        scan_type: linux/windows/github.

    Returns:
        Markdown отчёт.
    """
    severity_count = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

    for f in findings:
        sev = f.get("severity", "info").lower()
        if sev not in severity_count:
            sev = "info"
        severity_count[sev] += 1

    timestamp = datetime.now().isoformat()
    total = len(findings)

    md = f'''# Отчёт сканирования: {scan_type}

**Дата:** {timestamp}
**Всего findings:** {total}

## По severity

| Severity | Count |
|---|---|
| Critical | {severity_count["critical"]} |
| High | {severity_count["high"]} |
| Medium | {severity_count["medium"]} |
| Low | {severity_count["low"]} |
| Info | {severity_count["info"]} |

## Findings

'''
    for i, f in enumerate(findings, 1):
        md += f"### {i}. {f.get('title', 'Finding')}\n"
        md += f"**Severity:** {f.get('severity', 'info')}\n"
        md += f"**Check:** {f.get('check', '?')}\n"
        if "description" in f:
            md += f"\n{f['description']}\n"
        if "remediation" in f:
            md += f"\n**Remediation:** {f['remediation']}\n"
        md += "\n"

    md += f"## Следующие шаги\n\n1. Закрой все critical/high\n2. Запланируй medium\n3. Low — на backlog\n4. Info — для awareness\n"

    return {
        "format": "markdown",
        "scan_type": scan_type,
        "timestamp": timestamp,
        "summary": severity_count,
        "total": total,
        "report": md,
    }
