"""scan_github: сканирование GitHub-организации."""


import os
import httpx


GITHUB_API = "https://api.github.com"


async def run(org: str, github_token: str = "", checks: list = None) -> dict:
    """Сканирует GitHub.

    Args:
        org: GitHub username или org.
        github_token: Токен.
        checks: Какие проверки.

    Returns:
        Словарь с findings.
    """
    checks = checks or ["public_repos", "members", "secrets", "suspicious_activity"]
    headers = {"Accept": "application/vnd.github+json"}
    if github_token:
        headers["Authorization"] = f"Bearer {github_token}"
    else:
        token = os.environ.get("GITHUB_TOKEN", "")
        if token:
            headers["Authorization"] = f"Bearer {token}"

    findings = []

    async with httpx.AsyncClient(timeout=30) as client:
        # 1. Public repos
        if "public_repos" in checks:
            resp = await client.get(f"{GITHUB_API}/users/{org}/repos?per_page=100", headers=headers)
            if resp.status_code == 200:
                repos = resp.json()
                findings.append({
                    "check": "public_repos",
                    "total": len(repos),
                    "public_count": sum(1 for r in repos if not r.get("private")),
                    "repos_with_secrets": [],  # см. ниже
                })

        # 2. Recent suspicious activity
        if "suspicious_activity" in checks:
            resp = await client.get(
                f"{GITHUB_API}/users/{org}/events/public",
                headers=headers,
            )
            if resp.status_code == 200:
                events = resp.json()
                push_events = [e for e in events if e.get("type") == "PushEvent"]
                findings.append({
                    "check": "suspicious_activity",
                    "recent_pushes": len(push_events),
                    "note": "Вручную проверь push'и которые не твои",
                })

        # 3. Members (только для org)
        if "members" in checks:
            resp = await client.get(f"{GITHUB_API}/orgs/{org}/members", headers=headers)
            if resp.status_code == 200:
                findings.append({
                    "check": "members",
                    "count": len(resp.json()),
                })

    return {
        "org": org,
        "checks_run": checks,
        "findings": findings,
        "scan_type": "github",
        "note": "Для secrets detection используй trufflehog или gitleaks в CI",
    }
