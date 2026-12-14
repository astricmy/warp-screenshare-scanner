"""Compara exportações de pacotes selecionadas com os metadados já obtidos por M1."""
import csv
import io
import json
import re
from pathlib import Path

from .roblox import PACKAGE, PACKAGE_RE
from .safety import read_bounded_file

SOURCES = {"aleapp": ("ALEAPP", ".tsv"), "mvt": ("MVT", ".json")}
_LIMIT = 8 * 1024 * 1024


def _selection(ctx, source):
    name = getattr(ctx.args, source + "_packages", "")
    if not name or len(name) > 255 or not name.isprintable() or Path(name).name != name or "\\" in name:
        return None
    if Path(name).suffix.lower() != SOURCES[source][1]:
        return None
    return Path(ctx.storage) / "Download" / name


def select(ctx, ask):
    """A opção na linha de comando não substitui a autorização no aparelho."""
    for source, (label, suffix) in SOURCES.items():
        if not getattr(ctx.args, source + "_packages", ""):
            continue
        path = _selection(ctx, source)
        key = source + "_packages"
        ctx.consent[key] = False
        if path is None:
            print(f"{label} — indique apenas o nome do arquivo {suffix} dentro de Download.")
            continue
        ctx.consent[key] = ask(f"Autoriza comparar os dados do Roblox em Download/{path.name} ({label}) "
                               "com a instalação atual? O arquivo e os dados de outros apps ficam fora do relatório.")


def is_export(ctx, path):
    """O analisador de scripts deve ignorar inclusive exportações recusadas."""
    return Path(path).name.casefold() == "dumpsys_packages.json" or any(
        str(getattr(ctx.args, source + "_packages", "")).casefold() == Path(path).name.casefold()
        for source in SOURCES)


def _aleapp(text):
    rows = csv.DictReader(io.StringIO(text, newline=""), delimiter="\t", strict=True)
    fields = rows.fieldnames or []
    if not {"Name", "Installer", "Public Flags"}.issubset(fields) or len(set(fields)) != len(fields):
        raise ValueError("Cabeçalho desconhecido")
    for row in rows:
        if row.get("Name") == PACKAGE:
            flags = row.get("Public Flags") or ""
            yield {"installer": row.get("Installer"),
                   "debuggable": bool(int(flags, 16) & 2) if re.fullmatch(r"0x[0-9A-Fa-f]{1,8}", flags) else None}


def _mvt(text):
    rows = json.loads(text)
    if not isinstance(rows, list):
        raise ValueError("Lista ausente")
    for row in rows:
        if isinstance(row, dict) and row.get("package_name") == PACKAGE:
            yield {"installer": row.get("installer"), "version": row.get("version_name")}


def _compare(fields, info):
    comparisons = {}
    for key, live_key in (("installer", "installerPackageName"), ("version", "versionName")):
        exported, current = fields.get(key), info.get(live_key)
        if not all(isinstance(v, str) and 0 < len(v) <= 128 and v.casefold() not in {"null", "unknown", "none"}
                   for v in (exported, current)):
            continue
        if key == "installer" and not all(PACKAGE_RE.fullmatch(v) for v in (exported, current)):
            continue
        comparisons[key] = exported == current
    if type(fields.get("debuggable")) is bool and type(info.get("debuggable")) is bool:
        comparisons["debuggable"] = fields["debuggable"] == info["debuggable"]
    return comparisons


def compare(ctx, info, data, checks, findings):
    labels = {"installer": "instalador", "version": "versão", "debuggable": "depuração do aplicativo"}
    for source, (label, _) in SOURCES.items():
        key = source + "_packages"
        if key not in ctx.consent:
            continue
        check = {"name": "Pacote do Roblox no " + label, "status": "NÃO VERIFICADO", "requires": "none",
                 "reason": "Exportação não autorizada ou seleção inválida."}
        checks.append(check)
        path = _selection(ctx, source)
        if not ctx.consent[key] or not path:
            continue
        try:
            raw, _ = read_bounded_file(path, ctx.storage, _LIMIT)
            parse = _aleapp if source == "aleapp" else _mvt
            row, = parse(raw.decode("utf-8-sig"))
            compared = _compare(row, info)
        except (OSError, ValueError, csv.Error, RecursionError):
            check["reason"] = "Arquivo ilegível, acima de 8 MiB, incompatível ou sem registro único do Roblox."
            continue
        if not compared:
            check["reason"] = "Sem campos comparáveis para esta instalação."
            continue
        data.setdefault("exportacoes", {})[source] = compared
        different = [labels[k] for k, same in compared.items() if not same]
        check.update(status="PARCIAL", reason="Comparação com a instalação atual — " + ", ".join(
            labels[k] + (" coincide" if same else " difere") for k, same in compared.items()) + ".")
        if different:
            findings.append(ctx.finding("M1", "exportação de pacotes",
                f"{label} e instalação atual diferem em " + ", ".join(different),
                {"local": label + " › Roblox", "limite": "A exportação pode ser antiga ou de outro aparelho. "
                 "Uma atualização legítima também pode alterar esses dados."}, "INFORMATIVO", "artifact"))
