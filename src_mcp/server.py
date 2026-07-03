"""Infra Security Scan MCP Server."""

import asyncio
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import Tool, TextContent

from src_mcp.tools import scan_linux, scan_windows, scan_github, generate_ioc_list, report_findings


app = Server("infra-security-scan")


@app.list_tools()
async def list_tools() -> list[Tool]:
    return [
        Tool(
            name="scan_linux",
            description="Сканирование Linux-сервера: подозрительные процессы, открытые порты, SSH-доступ, IOC.",
            inputSchema={
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "SSH host (или 'localhost')"},
                    "ssh_user": {"type": "string", "default": "root"},
                    "checks": {"type": "array", "items": {"type": "string"}, "description": "processes/ports/ssh/users/cron"},
                },
                "required": ["host"],
            },
        ),
        Tool(
            name="scan_windows",
            description="Сканирование Windows-хоста: процессы, сервисы, реестр startup, scheduled tasks.",
            inputSchema={
                "type": "object",
                "properties": {
                    "host": {"type": "string"},
                    "winrm_user": {"type": "string"},
                },
                "required": ["host"],
            },
        ),
        Tool(
            name="scan_github",
            description="Сканирование GitHub-организации: коммиты, secrets в коде, suspicious activity.",
            inputSchema={
                "type": "object",
                "properties": {
                    "org": {"type": "string", "description": "GitHub org или username"},
                    "github_token": {"type": "string"},
                    "checks": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["org"],
            },
        ),
        Tool(
            name="generate_ioc_list",
            description="Генерация списка IOC (Indicators of Compromise) из findings.",
            inputSchema={
                "type": "object",
                "properties": {
                    "findings": {"type": "array", "items": {"type": "object"}},
                },
                "required": ["findings"],
            },
        ),
        Tool(
            name="report_findings",
            description="Генерация отчёта по результатам сканирования: severity, timeline, remediation.",
            inputSchema={
                "type": "object",
                "properties": {
                    "findings": {"type": "array", "items": {"type": "object"}},
                    "scan_type": {"type": "string", "description": "linux/windows/github"},
                },
                "required": ["findings"],
            },
        ),
    ]


@app.call_tool()
async def call_tool(name: str, arguments: dict) -> list[TextContent]:
    import json
    tools_map = {
        "scan_linux": scan_linux,
        "scan_windows": scan_windows,
        "scan_github": scan_github,
        "generate_ioc_list": generate_ioc_list,
        "report_findings": report_findings,
    }
    try:
        result = await tools_map[name].run(**arguments)
        return [TextContent(type="text", text=json.dumps(result, ensure_ascii=False, indent=2))]
    except Exception as e:
        return [TextContent(type="text", text=f"Error: {type(e).__name__}: {e}")]


async def main():
    async with stdio_server() as (rs, ws):
        await app.run(rs, ws, app.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
