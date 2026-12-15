"""Revisão explicável antes de calcular o risco. Mantém o histórico das decisões."""
from .cheats import bounded_hash
from pathlib import Path
import time


def apply(modules, ctx):
    trusted = getattr(ctx, "review_trusted_hashes", set())
    observed = {p.relative_to(ctx.storage).as_posix(): p for p in ctx.files if p.is_relative_to(ctx.storage)}
    deadline = time.monotonic() + 6
    seen = set()
    for module in modules:
        for finding in module.get("findings", []):
            evidence = finding.get("evidence")
            if not isinstance(evidence, dict):
                continue
            path = evidence.get("path") or evidence.get("caminho")
            signature = evidence.get("signature_id")
            key = (module["module"], finding["description"], path, signature, evidence.get("domain"), finding["time"])
            reason = None
            if key in seen:
                reason = "Observação repetida da mesma fonte."
            seen.add(key)
            if module["module"] == "M3" and path in observed and signature and trusted and ctx.consent.get("files"):
                digest = evidence.get("sha256")
                if not digest:
                    try:
                        digest = bounded_hash(observed[path], ctx.storage, deadline)
                    except (OSError, ValueError, TimeoutError):
                        pass
                if digest in trusted:
                    reason = "O mesmo arquivo corresponde a uma referência oficial verificada em M10."
            if reason:
                finding.update(level="INFORMATIVO", weight=0, review=reason)
    correlate(modules, ctx)
    return modules


# Categorias que, sozinhas, já são evidência de executor (não apenas contexto).
_STRONG = {"pasta de executor": "pasta com estrutura de executor", "cliente modificado": "cliente Roblox modificado",
           "cliente não oficial": "clone do Roblox instalado", "memória": "API de executor na memória",
           "varredura profunda": "artefato de executor em outra área", "scripts": "script de executor",
           "lixeira": "executor ou script apagado", "remoção": "app relacionado removido",
           "biblioteca injetada": "biblioteca injetada no Roblox", "hook": "hook ativo no Roblox",
           "instrumentação": "ferramenta de instrumentação ativa"}


def correlate(modules, ctx):
    """Marca a convergência de fontes independentes sem somar pontos de novo."""
    sources = {}
    for module in modules:
        for finding in module.get("findings", []):
            if finding.get("level") not in {"CONFIRMADO", "PROVÁVEL"}:
                continue
            label = _STRONG.get(finding.get("category"))
            if label:
                sources.setdefault(label, set()).add(module.get("module"))
    if len(sources) < 2 or not hasattr(ctx, "finding"):
        return
    target = next((m for m in modules if m.get("module") == "M12"), None)
    if target is None:
        return
    target.setdefault("findings", []).append(ctx.finding(
        "M12", "correlação", f"{len(sources)} fontes independentes apontam uso de executor",
        {"fontes": sorted(sources), "modulos": sorted({m for ms in sources.values() for m in ms}),
         "limite": "Resumo da convergência. Os pontos já foram somados nos achados de origem."},
        "PROVÁVEL", "artifact"))
