"""MCP stdio acceptance helper, executed inside the isolated web container."""

import asyncio
import base64
import csv
import io
import json
import os
import sys
import urllib.request

from mcp.client import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.types import BlobResourceContents, EmbeddedResource, TextResourceContents
from openpyxl import load_workbook
from pypdf import PdfReader

parameters = json.load(sys.stdin)
scan_id = parameters["scan_id"]
formats = ("html", "pdf", "json", "csv", "xlsx", "markdown", "sarif")
credentials = f"{parameters['reader']}:{parameters['reader_password']}".encode()
token = base64.b64encode(credentials).decode()
request = urllib.request.Request(
    f"http://127.0.0.1:8000/api/reports/?scan_id={scan_id}&format=json",
    headers={"Authorization": f"Basic {token}"},
)
with urllib.request.urlopen(request, timeout=10) as response:
    expected = json.load(response)
assert expected["scope"]["scan_id"] == scan_id
status = expected["scans"][0]["status"]
assert status in {"succeeded", "partial"}


async def exercise(username, password, permitted):
    env = dict(os.environ)
    env.update(CICLOSEC_MCP_ADMIN_USERNAME=username, CICLOSEC_MCP_ADMIN_PASSWORD=password)
    server = StdioServerParameters(
        command=sys.executable, args=["-m", "ciclosec.mcp.server"], env=env
    )
    async with stdio_client(server) as streams:
        async with ClientSession(*streams) as client:
            await client.initialize()
            for format in formats if permitted else ("json",):
                result = await client.call_tool(
                    "generate_report", {"scan_id": scan_id, "format": format}
                )
                if not permitted:
                    assert result.is_error
                    continue
                assert not result.is_error, result
                assert result.structured_content == expected
                resource = result.content[0]
                assert isinstance(resource, EmbeddedResource)
                if format in {"pdf", "xlsx"}:
                    assert isinstance(resource.resource, BlobResourceContents)
                    data = base64.b64decode(resource.resource.blob, validate=True)
                    if format == "pdf":
                        assert any(
                            status in (page.extract_text() or "")
                            for page in PdfReader(io.BytesIO(data)).pages
                        )
                    else:
                        assert load_workbook(io.BytesIO(data)).active.cell(3, 5).value == status
                else:
                    assert isinstance(resource.resource, TextResourceContents)
                    text = resource.resource.text
                    if format == "json":
                        assert json.loads(text) == expected
                    elif format == "sarif":
                        assert (
                            json.loads(text)["runs"][0]["properties"]["scans"][0]["status"]
                            == status
                        )
                    elif format == "csv":
                        assert list(csv.reader(io.StringIO(text)))[2][4] == status
                    else:
                        assert status in text


async def main():
    await exercise(parameters["admin"], parameters["admin_password"], True)
    await exercise(parameters["reader"], parameters["reader_password"], False)
    await exercise(parameters["admin"], "invalid-test-password", False)


def verify_audit():
    import django

    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "ciclosec.project.settings")
    django.setup()
    from ciclosec.scans.models import ReportAuditEntry

    rows = ReportAuditEntry.objects.filter(
        scan_id_value=scan_id, actor__username=parameters["admin"]
    )
    assert set(rows.values_list("format", flat=True)) == set(formats)


asyncio.run(main())
verify_audit()
print("PASS MCP stdio report formats, authorization and audit")
