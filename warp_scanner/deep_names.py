"""Nomes procurados na varredura profunda, junto com a busca de .tas.

A busca nativa só devolve caminhos cujo nome final casa com estes padrões.
Diretórios e arquivos usam conjuntos disjuntos, então o tipo de cada
resultado é inferido sem ambiguidade a partir do nome.
"""
from __future__ import annotations

from pathlib import PurePosixPath

from .executor_folders import AUTOEXEC, HUB_EXT, PLACE_EXT, compact, executor_brands

FILE_SUFFIXES = {".tas", *HUB_EXT, ".rbxl", ".rbxlx"}
FILE_PREFIXES = ("frida-server", "frida-inject", "re.frida.server")
STRUCTURE_DIRS = (AUTOEXEC - {"autorun"}) | {"workspace"}


def dir_names(signatures: dict) -> set[str]:
    names = set(STRUCTURE_DIRS)
    for key in executor_brands(signatures):
        names.add(key)
    return names


def find_expression(signatures: dict) -> list[str]:
    """Expressão do toybox find (sem shell) para arquivos e pastas de interesse."""
    files = ["-iname", "*.tas"]
    for suffix in sorted(FILE_SUFFIXES - {".tas"}):
        files += ["-o", "-iname", "*" + suffix]
    for prefix in FILE_PREFIXES:
        files += ["-o", "-iname", prefix + "*"]
    folders = []
    raw = set()
    for entry in signatures.get("entries", []):
        if entry.get("categoria") not in {"executor_mobile", "executor_pc"}:
            continue
        for value in [entry.get("nome", "")] + list(entry.get("rotulos", [])) + list(entry.get("pastas", [])):
            if isinstance(value, str) and 3 <= len(compact(value)) <= 32 and "/" not in value and "*" not in value \
                    and "?" not in value and "[" not in value and "\\" not in value:
                raw.add(value)
    for name in sorted(STRUCTURE_DIRS | {"auto-exec", "auto_exec"} | raw):
        for variant in (name, "." + name):
            folders += (["-o"] if folders else []) + ["-iname", variant]
    return ["(", "-type", "f", "(", *files, ")", "-print0", ")", "-o",
            "(", "-type", "d", "(", *folders, ")", "-print0", ")"]


def classify_name(name: str, signatures_dirs: set[str]) -> str:
    """'tas', 'hub', 'place', 'tool' (arquivos) ou 'dir'; '' quando não casa."""
    low = name.casefold()
    suffix = PurePosixPath(low).suffix
    if suffix == ".tas":
        return "tas"
    if suffix in HUB_EXT:
        return "hub"
    if suffix in PLACE_EXT:
        return "place"
    if low.startswith(FILE_PREFIXES):
        return "tool"
    if compact(name.lstrip(".")) in signatures_dirs:
        return "dir"
    return ""
