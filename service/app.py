"""cryptaudit backend service.

Endpoints:
  GET  /                 — service info
  POST /scan/binary      — multipart file upload -> static crypto-weakness report
  POST /scan/web         — JSON target profile   -> live web crypto-attack report
Both return the scored report as JSON; add ?format=html for an HTML report.

Only scan systems and binaries you are authorised to assess.
"""
import os
import tempfile

from fastapi import FastAPI, UploadFile, File, Request
from fastapi.responses import JSONResponse, HTMLResponse

from engine.binary import crypto_scan
from engine.web.auditor import WebAuditor
from report.report import to_dict, to_html

app = FastAPI(title="cryptaudit", version="1.0")

MAX_UPLOAD = 64 * 1024 * 1024   # 64 MB cap on uploaded binaries


@app.get("/")
def index():
    return {
        "service": "cryptaudit",
        "purpose": "crypto weakness audit for binaries and web/APIs",
        "endpoints": ["POST /scan/binary (file)", "POST /scan/web (profile json)"],
    }


def _respond(report: dict, fmt: str):
    if fmt == "html":
        return HTMLResponse(to_html(report))
    return JSONResponse(report)


@app.post("/scan/binary")
async def scan_binary(request: Request, file: UploadFile = File(...)):
    fmt = request.query_params.get("format", "json")
    data = await file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        return JSONResponse({"error": "file too large"}, status_code=413)
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(data)
        path = tf.name
    try:
        findings = crypto_scan.run(path)
    finally:
        os.unlink(path)
    return _respond(to_dict(file.filename, findings), fmt)


@app.post("/scan/web")
async def scan_web(request: Request):
    fmt = request.query_params.get("format", "json")
    profile = await request.json()
    if "base_url" not in profile:
        return JSONResponse({"error": "profile requires base_url"}, status_code=400)
    try:
        findings = WebAuditor(profile).run()
    except Exception as e:
        return JSONResponse({"error": f"audit failed: {e}"}, status_code=502)
    return _respond(to_dict(profile["base_url"], findings), fmt)
