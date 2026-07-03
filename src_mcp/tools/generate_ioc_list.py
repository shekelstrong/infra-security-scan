"""generate_ioc_list: генерация IOC."""


async def run(findings: list) -> dict:
    """Генерирует IOC.

    Args:
        findings: Список findings.

    Returns:
        Список IOC (IP, hash, process, file).
    """
    iocs = {
        "ips": set(),
        "domains": set(),
        "file_hashes": [],
        "process_names": set(),
        "file_paths": set(),
        "users": set(),
        "ssh_keys": set(),
    }

    for f in findings:
        check = f.get("check", "")
        output = f.get("output", "")

        if check == "processes":
            # Извлекаем имена процессов
            for line in output.split("\n"):
                parts = line.split()
                if len(parts) > 10:
                    iocs["process_names"].add(parts[10])
        elif check == "ports":
            # Извлекаем listening ports
            for line in output.split("\n"):
                if "LISTEN" in line:
                    parts = line.split()
                    for p in parts:
                        if ":" in p and p.split(":")[-1].isdigit():
                            iocs["ips"].add(p)
        elif check == "users":
            for line in output.split("\n"):
                if ":" in line and "/bin" in line:
                    user = line.split(":")[0]
                    if user not in ("root", "daemon"):
                        iocs["users"].add(user)
        elif check == "ssh_keys":
            for line in output.split("\n"):
                if line.startswith("/"):
                    iocs["file_paths"].add(line)

    return {
        "total_unique_indicators": sum(len(v) if isinstance(v, set) else len(v) for v in iocs.values()),
        "iocs": {k: sorted(list(v)) for k, v in iocs.items() if v},
    }
