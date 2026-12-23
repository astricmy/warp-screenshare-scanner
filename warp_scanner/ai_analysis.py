"""Análise auxiliar opcional; envia somente contagens agregadas ao relay da staff."""
import json
import os
import re
import unicodedata
from urllib.error import HTTPError

import config
from .discord import cloud_token, saved_invite, temporary_token
from .net import request
from .report_privacy import clean_span


_MODULES = {f"M{i}" for i in range(1, 14)}
_LEVELS = {"CONFIRMADO", "PROVÁVEL", "INDÍCIO", "INFORMATIVO"}
_STATUSES = {"OK", "PARCIAL", "NÃO VERIFICADO"}
_URL = re.compile(r"(?i)\b(?:https?://|www\.)\S+")


def _clean(value, limit):
    if not isinstance(value, str):
        return ""
    value = " ".join("".join(" " if unicodedata.category(ch).startswith("C") else ch for ch in value).split())
    value = _URL.sub("[link removido]", value)
    return clean_span(value)[:limit]


def _payload(report, collected_modules=None):
    modules = []
    for item in report.get("modules", []):
        module_id = item.get("module")
        status = item.get("status")
        if module_id in _MODULES and status in _STATUSES:
            modules.append({"id": module_id, "status": status})
    counts = {}
    source_modules = collected_modules if isinstance(collected_modules, list) else report.get("modules", [])
    for module in source_modules:
        if not isinstance(module, dict):
            continue
        for finding in module.get("findings", []):
            module_id = finding.get("module")
            level = finding.get("level")
            if module_id in _MODULES and level in _LEVELS:
                key = f"{module_id}:{level}"
                counts[key] = min(1000, counts.get(key, 0) + 1)
    raw_verdict = report.get("verdict", "INCONCLUSIVO")
    verdict = next((word for word in ("ALTO RISCO", "SUSPEITO", "INCONCLUSIVO", "LIMPO") if isinstance(raw_verdict, str) and raw_verdict.startswith(word)), "INCONCLUSIVO")
    return {
        "verdict": verdict,
        "score": min(1000, max(0, report.get("score", 0))) if type(report.get("score")) is int else 0,
        "partial_coverage": report.get("partial_coverage") is True,
        "modules": modules[:13],
        "finding_counts": [{"group": key, "count": count} for key, count in sorted(counts.items())[:52]],
    }


def analyze(report, collected_modules=None):
    """Usa o token automático da staff, sem prompt por token e sem dados brutos."""
    unavailable = {"status": "NÃO VERIFICADO", "summary": "Análise auxiliar indisponível.", "observations": [], "limitations": [], "next_steps": []}
    code = report.get("session_code")
    token = temporary_token(code)
    invite = "" if token else saved_invite()
    if not (token or invite) or not isinstance(code, str) or not re.fullmatch(r"WARP-[A-Z0-9]{4,24}", code):
        unavailable["reason"] = "Convite da staff ou sessão da nuvem não configurado."
        return unavailable
    try:
        token = token or cloud_token(invite, code)
        url = os.environ.get("WARP_RELAY_URL", config.RELAY_URL).rstrip("/") + "/analysis"
        body = json.dumps(_payload(report, collected_modules), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        raw = request(url, body, {"Content-Type": "application/json", "Authorization": "Bearer " + token}, max_bytes=4096, timeout=20)
        value = json.loads(raw)
        review = value.get("review") if isinstance(value, dict) else None
        if not isinstance(review, dict) or review.get("status") != "OK":
            return unavailable
        result = {"status": "OK", "summary": _clean(review.get("summary"), 260)}
        for key in ("observations", "limitations", "next_steps"):
            items = review.get(key, [])
            result[key] = [_clean(item, 120) for item in items[:2] if isinstance(item, str) and _clean(item, 120)] if isinstance(items, list) else []
        if not result["summary"]:
            return unavailable
        return result
    except HTTPError as error:
        unavailable["reason"] = "Relay ou serviço de análise indisponível (HTTP " + str(error.code) + ")."
    except (OSError, ValueError, TypeError, KeyError):
        unavailable["reason"] = "Relay, convite ou resposta de análise indisponível."
    return unavailable
