"""Reconhecimento estrutural de pastas de executor (Delta, Codex, Arceus X...).

O nome da pasta sozinho é fraco ("Delta" e "Codex" são palavras comuns). A
estrutura criada pelos executores mobile é forte: Autoexec/Autoexecute,
Workspace e Scripts lado a lado, scripts Lua e configurações de hubs
(Infinite Yield .iy, Rayfield .rfld). A combinação decide o nível, o que
reconhece pastas renomeadas e evita falso positivo em pastas homônimas.
"""
from __future__ import annotations

import datetime as dt
import os
import re
import stat
import time
from pathlib import Path

AUTOEXEC = {"autoexec", "autoexecute", "autoexecutor", "autoexecution", "autorun"}
SUPPORT = {"workspace", "scripts", "script", "bin"}
SCRIPT_EXT = {".lua", ".luau", ".txt"}
# Extensões gravadas por hubs/bibliotecas dentro do workspace do executor.
HUB_EXT = {".iy": "Infinite Yield", ".rfld": "Rayfield"}
HUB_DIRS = {"rayfield": "Rayfield", "orion": "Orion", "linorialibsettings": "Linoria",
            "fluentsettings": "Fluent", "infiniteyield": "Infinite Yield", "hydroxide": "Hydroxide",
            "dex": "Dex", "simplespy": "SimpleSpy"}
PLACE_EXT = {".rbxl", ".rbxlx", ".rbxm", ".rbxmx"}
_MAX_ENTRIES = 600
_MAX_DEPTH = 4


def compact(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(value).casefold())


def executor_brands(signatures: dict) -> dict[str, str]:
    """Mapa nome compacto → id para pastas/rótulos de executores da base."""
    brands = {}
    for entry in signatures.get("entries", []):
        if entry.get("categoria") not in {"executor_mobile", "executor_pc"}:
            continue
        for value in [entry.get("nome", "")] + list(entry.get("rotulos", [])) + list(entry.get("pastas", [])):
            if not isinstance(value, str) or "/" in value or "\\" in value:
                continue
            key = compact(value)
            # "Codex / Code X" vira chave composta inútil; aceita só aliases curtos.
            if 3 <= len(key) <= 32 and key not in brands:
                brands[key] = str(entry.get("id", "assinatura"))
    return brands


def brand_of(name: str, brands: dict[str, str]) -> str:
    """Casa o nome inteiro da pasta (inclusive oculta, com ponto) com uma marca."""
    key = compact(name.lstrip("."))
    return brands.get(key, "")


def child_names(path: Path) -> list[tuple[str, bool]]:
    """Nomes e tipos dos filhos imediatos, sem seguir links."""
    items = []
    try:
        with os.scandir(path) as entries:
            for item in entries:
                if len(items) >= _MAX_ENTRIES:
                    break
                try:
                    if item.is_symlink():
                        continue
                    items.append((item.name, item.is_dir(follow_symlinks=False)))
                except OSError:
                    continue
    except OSError:
        return []
    return items


def has_structure(path: Path, branded: bool = False) -> bool:
    """Indica rapidamente se uma pasta tem a forma de um executor (para a varredura).

    Com marca: basta uma subpasta típica. Sem marca: Autoexec junto de
    Workspace/Scripts, para não descer em pastas genéricas "scripts".
    """
    names = {compact(name) for name, is_dir in child_names(path) if is_dir}
    if branded:
        return bool(names & (AUTOEXEC | SUPPORT))
    return bool(names & AUTOEXEC) and bool(names & SUPPORT)


def _iso(value: float) -> str:
    return dt.datetime.fromtimestamp(value, dt.timezone.utc).isoformat()


def classify(path: Path, brands: dict[str, str], *, deadline: float | None = None, now: float | None = None) -> dict:
    """Inventário limitado da pasta: estrutura, scripts, hubs e datas. Nunca lê conteúdo."""
    now = time.time() if now is None else now
    deadline = deadline or time.monotonic() + 3
    info = {"brand": brand_of(path.name, brands), "autoexec": [], "support": [], "scripts": 0,
            "structure_scripts": 0,
            "hubs": [], "places": 0, "empty_structure": False, "files": 0, "directories": 0,
            "newest_mtime": None, "dir_mtime": None, "limited": False}
    try:
        info["dir_mtime"] = path.stat(follow_symlinks=False).st_mtime
    except OSError:
        pass
    hubs = set()
    newest = 0.0
    structure_files = 0
    pending = [(path, 0, None)]
    entries_seen = 0
    while pending:
        directory, depth, role = pending.pop()
        for name, is_dir in child_names(directory):
            entries_seen += 1
            if entries_seen > _MAX_ENTRIES or time.monotonic() > deadline:
                info["limited"] = True
                pending.clear()
                break
            key = compact(name)
            child = directory / name
            if is_dir:
                info["directories"] += 1
                child_role = role
                if depth == 0 and key in AUTOEXEC:
                    info["autoexec"].append(name[:40])
                    child_role = "structure"
                elif depth == 0 and key in SUPPORT:
                    info["support"].append(name[:40])
                    child_role = "structure"
                if key in HUB_DIRS:
                    hubs.add(HUB_DIRS[key])
                if depth + 1 < _MAX_DEPTH:
                    pending.append((child, depth + 1, child_role))
                continue
            info["files"] += 1
            if role == "structure":
                structure_files += 1
            suffix = Path(name).suffix.casefold()
            if suffix in {".lua", ".luau"} or (suffix == ".txt" and role == "structure"):
                info["scripts"] += 1
                if role == "structure":
                    info["structure_scripts"] += 1
            if suffix in HUB_EXT:
                hubs.add(HUB_EXT[suffix])
            if suffix in PLACE_EXT:
                info["places"] += 1
            try:
                mtime = child.stat(follow_symlinks=False).st_mtime
                if mtime <= now + 86400:
                    newest = max(newest, mtime)
            except OSError:
                pass
    info["hubs"] = sorted(hubs)
    info["newest_mtime"] = _iso(newest) if newest else None
    info["empty_structure"] = bool(info["autoexec"] or info["support"]) and structure_files == 0
    return info


def verdict(info: dict) -> tuple[str, str, str] | None:
    """(nível, chave de peso, descrição) ou None quando não há base para relatar.

    Anti falso positivo: um .lua solto numa pasta "Codex" não basta. Exige
    subpastas típicas, scripts dentro delas ou configuração de hub.
    """
    brand = bool(info.get("brand"))
    autoexec = bool(info.get("autoexec"))
    support = bool(info.get("support"))
    hubs = bool(info.get("hubs"))
    structured = info.get("structure_scripts", 0) > 0 or hubs
    if brand and (autoexec or support or hubs):
        if info.get("empty_structure") and not structured:
            return ("PROVÁVEL", "executor_folder", "Pasta de executor com a estrutura esvaziada")
        return ("PROVÁVEL", "executor_folder", "Pasta de executor com estrutura de scripts")
    if not brand and autoexec and (support or structured):
        return ("PROVÁVEL", "executor_structure", "Estrutura de executor em pasta com outro nome")
    if not brand and hubs:
        return ("PROVÁVEL", "hub_artifact", "Configuração de hub de scripts do Roblox")
    if brand and info.get("scripts"):
        return ("INDÍCIO", "hint", "Pasta com nome de executor e scripts Lua soltos")
    if brand:
        return ("INDÍCIO", "artifact", "Pasta com nome de executor, sem estrutura de scripts")
    if autoexec:
        return ("INDÍCIO", "hint", "Pasta de autoexecução de scripts")
    return None


def evidence(info: dict, relative: str) -> dict:
    detail = {"path": relative, "signature_id": info.get("brand") or "estrutura",
              "subpastas_executor": sorted(set(info.get("autoexec", []) + info.get("support", []))),
              "scripts": info.get("scripts", 0), "hubs": info.get("hubs", []),
              "arquivos": info.get("files", 0)}
    if info.get("places"):
        detail["arquivos_de_mapa"] = info["places"]
    if info.get("newest_mtime"):
        detail["mtime"] = info["newest_mtime"]
    if info.get("dir_mtime"):
        detail["mtime_pasta"] = _iso(info["dir_mtime"])
    if info.get("empty_structure"):
        detail["observacao"] = "Subpastas do executor existem, mas estão vazias. Compatível com limpeza recente."
    detail["limite"] = ("Estrutura e nomes são fortes indícios do uso de executor, mas podem ser copiados. "
                        "Confirme na call abrindo a pasta.")
    return detail


def is_regular_dir(path: Path) -> bool:
    try:
        return stat.S_ISDIR(path.stat(follow_symlinks=False).st_mode)
    except OSError:
        return False
