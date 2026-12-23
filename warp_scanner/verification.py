"""Verificação na nuvem dos achados suspeitos: VirusTotal por hash e revisão por IA.

O celular envia ao relay da staff só hashes SHA-256 e metadados técnicos dos
achados (pacote, bibliotecas, certificado, marcadores). Nenhum arquivo sai do
aparelho. O relay consulta o VirusTotal e pede à IA uma avaliação de cada
achado. Regras fixas, aqui, decidem quanto essa avaliação pode mudar o nível:
a IA confirma ou descarta, mas nunca derruba sozinha evidência de conteúdo.
"""
import json
import os
import re
import time
from pathlib import Path, PurePosixPath
from urllib.error import HTTPError

import config
from .net import request

_HEX = re.compile(r"[0-9a-fA-F]{64}")
_LEVELS = ("CONFIRMADO", "PROVÁVEL", "INDÍCIO")
# Evidência de conteúdo (assinatura, bibliotecas no APK, memória): a IA pode
# confirmar, mas um "falso positivo" dela só vira observação.
_PROTECTED = {"cliente modificado", "biblioteca injetada", "memória", "hook", "instrumentação"}
_CHEAT_LABEL = re.compile(r"(?i)(roblox|exploit|executor|hacktool|hack|cheat|riskware|gameguardian|lucky ?patch|"
                          r"inject|frida|delta|arceus|fluxus|codex|hydrogen|krnl|vega ?x|trigon|\bmod\b)")
_DETAIL_KEYS = ("package", "bibliotecas", "biblioteca", "marcadores", "motivo", "origem", "certificado_sha256",
                "esquema_assinatura", "signatarios", "resultado", "eventos", "tipos", "processos", "arquivos",
                "permissoes", "signature_id", "contexto", "categoria", "instalador", "portas", "pastas", "scripts",
                "hubs", "funcoes", "size", "subpastas_executor", "padroes")
_BASENAME_KEYS = {"arquivos", "pastas", "scripts", "hubs"}
MAX_ITEMS = 24
MAX_HASHES = 8


def _text(value, limit=200):
    return str(value).replace("\n", " ")[:limit]


def _details(evidence):
    out = {}
    for key in _DETAIL_KEYS:
        value = evidence.get(key)
        if value in (None, "", []):
            continue
        if isinstance(value, list):
            items = [v if isinstance(v, str) else json.dumps(v, ensure_ascii=False) for v in value[:16]]
            if key in _BASENAME_KEYS:
                items = [PurePosixPath(v).name or v for v in items]
            out[key] = [_text(v, 120) for v in items if v]
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            out[key] = value
        else:
            out[key] = _text(value)
    path = evidence.get("path") or evidence.get("caminho")
    if isinstance(path, str) and path:
        out["arquivo"] = _text(PurePosixPath(path).name, 120)
    return out


def _installed_hash(modules):
    for module in modules:
        if module.get("module") == "M10":
            digest = (module.get("data", {}).get("apk_base") or {}).get("sha256")
            if isinstance(digest, str) and _HEX.fullmatch(digest):
                return digest.lower()
    return ""


def apk_dossier(modules):
    """Resumo técnico do Roblox instalado para a revisão da IA."""
    data = {m.get("module"): m.get("data", {}) or {} for m in modules}
    base = data.get("M10", {}).get("apk_base") or {}
    m13 = data.get("M13", {})
    m1 = data.get("M1", {})
    dossier = {
        "package": base.get("package") or m1.get("package") or "",
        "versao": str(base.get("version_code") or m1.get("versionName") or ""),
        "resultado_assinatura": base.get("resultado") or data.get("M10", {}).get("referencia_instalada") or "",
        "instalador": m1.get("installerPackageName") or "",
        "certificados": [str(c)[:64] for c in base.get("signatarios", []) if isinstance(c, str)][:4],
        "permissoes_extras": [str(p) for p in m13.get("permissoes_extras", [])][:8],
        "apks": [str(a.get("apk")) for a in m13.get("apks", []) if isinstance(a, dict)][:8],
        "bibliotecas_total": m13.get("bibliotecas", 0) if isinstance(m13.get("bibliotecas"), int) else 0,
    }
    return {k: v for k, v in dossier.items() if v not in ("", [], 0)}


def hash_file(path, storage, deadline, limit=600 * 1024 * 1024):
    """SHA-256 em streaming, sem seguir links (APKs modificados passam de 128 MiB)."""
    import hashlib
    import stat
    from .cheats import _open_apk
    fd = _open_apk(Path(path), Path(storage))
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("Arquivo não regular ou grande demais")
        digest = hashlib.sha256()
        while chunk := handle.read(1024 * 1024):
            if time.monotonic() > deadline:
                raise TimeoutError()
            digest.update(chunk)
    return digest.hexdigest()


def select(modules, storage, deadline, hasher=hash_file):
    """Escolhe os achados que valem verificar e encontra o hash de cada um."""
    installed = _installed_hash(modules)
    findings = [f for m in modules for f in m.get("findings", [])
                if f.get("level") in _LEVELS and (f.get("weight", 0) > 0 or f.get("category") in _PROTECTED)]
    findings.sort(key=lambda f: (-f.get("weight", 0), _LEVELS.index(f["level"])))
    chosen, hashes = [], set()
    for finding in findings[:MAX_ITEMS]:
        evidence = finding.get("evidence") or {}
        digest = ""
        if isinstance(evidence.get("sha256"), str) and _HEX.fullmatch(evidence["sha256"]):
            digest = evidence["sha256"].lower()
        elif isinstance(evidence.get("hashes"), list):
            digest = next((h.lower() for h in evidence["hashes"] if isinstance(h, str) and _HEX.fullmatch(h)), "")
        elif installed and finding.get("module") in ("M10", "M13") and finding.get("category") == "cliente modificado":
            digest = installed
        elif isinstance(evidence.get("path"), str) and not evidence["path"].startswith(("/", "[")) \
                and time.monotonic() < deadline and len(hashes) < MAX_HASHES:
            try:
                digest = hasher(Path(storage) / evidence["path"], Path(storage), deadline)
            except (OSError, ValueError, TimeoutError):
                digest = ""
        if digest and digest not in hashes and len(hashes) >= MAX_HASHES:
            digest = ""
        if digest:
            hashes.add(digest)
        chosen.append((finding, digest))
    return chosen


def payload(chosen, modules):
    items = []
    for finding, digest in chosen:
        item = {"id": finding["id"], "module": finding["module"], "level": finding["level"],
                "category": _text(finding.get("category", ""), 60), "description": _text(finding.get("description", "")),
                "details": _details(finding.get("evidence") or {})}
        if digest:
            item["sha256"] = digest
        items.append(item)
    body = {"items": items}
    dossier = apk_dossier(modules)
    if dossier:
        body["apk"] = dossier
    return body


def vt_text(result):
    status = (result or {}).get("status")
    if status == "catalogado":
        hits = result.get("malicioso", 0) + result.get("suspeito", 0)
        parts = [f"{hits}/{result.get('total', 0)} detecções"]
        for key in ("ameaca", "nome"):
            if result.get(key):
                parts.append(_text(result[key], 80))
        return " · ".join(parts)
    return {"nao_catalogado": "hash não catalogado (neutro: executores novos raramente estão no VirusTotal)",
            "limite": "limite do plano gratuito atingido; tente de novo em alguns minutos",
            "nao_configurado": "VirusTotal não configurado no relay",
            "indisponivel": "VirusTotal indisponível"}.get(status, "não consultado")


def decide(finding, vt, ai, weights):
    """Novo (nível, peso, decisão) a partir do VirusTotal e da IA, ou None."""
    level = finding.get("level")
    vt = vt or {}
    hits = vt.get("malicioso", 0) + vt.get("suspeito", 0) if vt.get("status") == "catalogado" else 0
    labels = " ".join([vt.get("ameaca", ""), vt.get("nome", ""), *vt.get("deteccoes", []), *vt.get("nomes", [])])
    cheat_label = hits >= 1 and bool(_CHEAT_LABEL.search(labels))
    verdict = (ai or {}).get("avaliacao")
    confidence = (ai or {}).get("confianca", 0)
    confirmed = max(finding.get("weight", 0), weights.get("confirmed", 100))
    probable = max(finding.get("weight", 0), weights.get("probable", 40))
    if level != "CONFIRMADO":
        if verdict == "cheat_confirmado" and confidence >= 80 and (hits >= 3 or level == "PROVÁVEL"):
            return "CONFIRMADO", confirmed, "confirmado pela IA" + (" e pelo VirusTotal" if hits >= 3 else " com evidência técnica")
        if hits >= 5 and cheat_label and level == "PROVÁVEL":
            return "CONFIRMADO", confirmed, "confirmado pelo VirusTotal"
        if hits >= 5 and cheat_label and level == "INDÍCIO":
            return "PROVÁVEL", probable, "reforçado pelo VirusTotal"
        if verdict == "cheat_confirmado" and confidence >= 80 and level == "INDÍCIO":
            return "PROVÁVEL", probable, "reforçado pela IA"
    if verdict == "falso_positivo" and confidence >= 80 and hits == 0 and level != "CONFIRMADO":
        if finding.get("category") in _PROTECTED:
            return None  # A IA não derruba evidência de conteúdo; a opinião fica registrada.
        return "INDÍCIO", 0, "provável falso positivo segundo a IA"
    return None


def apply(chosen, response, weights):
    virustotal = response.get("virustotal") if isinstance(response.get("virustotal"), dict) else {}
    ia = response.get("ia") if isinstance(response.get("ia"), dict) else {}
    opinions = {i.get("id"): i for i in ia.get("itens", []) if isinstance(i, dict)}
    changes, catalogued, detected = [], 0, 0
    for finding, digest in chosen:
        vt = virustotal.get(digest) if digest else None
        ai = opinions.get(finding["id"])
        evidence = finding.setdefault("evidence", {})
        if vt:
            evidence["virustotal"] = vt_text(vt)
            if vt.get("status") == "catalogado":
                catalogued += 1
                detected += (vt.get("malicioso", 0) + vt.get("suspeito", 0)) > 0
        if ai:
            evidence["verificacao_ia"] = f"{ai.get('avaliacao', '').replace('_', ' ')} ({ai.get('confianca', 0)}%): {_text(ai.get('motivo', ''), 220)}"
        outcome = decide(finding, vt, ai, weights)
        if outcome:
            before = finding["level"]
            finding["level"], finding["weight"], decision = outcome
            evidence["decisao_verificacao"] = f"{before} → {finding['level']} ({decision})"
            changes.append({"id": finding["id"], "descricao": finding.get("description", ""), "antes": before,
                            "depois": finding["level"], "motivo": decision})
    return {"status": "OK", "achados_verificados": len(chosen), "hashes_consultados": sum(1 for _, d in chosen if d),
            "catalogados_virustotal": catalogued, "com_deteccao": detected,
            "ia": ia.get("status", "NÃO VERIFICADO"), "resumo_ia": _text(ia.get("resumo", ""), 400) if ia.get("status") == "OK" else
            _text(ia.get("motivo", "IA indisponível."), 200), "alteracoes": changes}


def verify(ctx, modules, session_code):
    unavailable = {"status": "NÃO VERIFICADO", "alteracoes": []}
    from .discord import cloud_token, saved_invite, temporary_token
    token = temporary_token(session_code)
    invite = "" if token else saved_invite()
    if not (token or invite) or not isinstance(session_code, str) or not re.fullmatch(r"WARP-[A-Z0-9]{4,24}", session_code):
        unavailable["motivo"] = "Convite da staff ou sessão da nuvem não configurado."
        return unavailable
    chosen = select(modules, ctx.storage, time.monotonic() + 25)
    if not chosen:
        return {"status": "OK", "achados_verificados": 0, "alteracoes": [], "motivo": "Nenhum achado suspeito para verificar."}
    try:
        token = token or cloud_token(invite, session_code)
        url = os.environ.get("WARP_RELAY_URL", config.RELAY_URL).rstrip("/") + "/verify"
        body = json.dumps(payload(chosen, modules), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        raw = request(url, body, {"Content-Type": "application/json", "Authorization": "Bearer " + token},
                      max_bytes=262144, timeout=90)
        response = json.loads(raw)
        if not isinstance(response, dict) or response.get("ok") is not True:
            unavailable["motivo"] = "Resposta da verificação inválida."
            return unavailable
        return apply(chosen, response, ctx.settings.get("weights", {}))
    except HTTPError as error:
        unavailable["motivo"] = f"Relay de verificação indisponível (HTTP {error.code})."
    except (OSError, ValueError, TypeError, KeyError):
        unavailable["motivo"] = "Relay de verificação indisponível."
    return unavailable
