"""Localização de achados já autorizados, sem pesquisar o restante do aparelho."""
from pathlib import PurePosixPath


_FOLDER_CATEGORIES = {"pasta de executor", "limpeza", "lixeira"}


def add_locations(ctx, modules):
    # Só atribuir caminho absoluto a objetos observados pela caminhada permitida.
    folders = {item["path"] for item in getattr(ctx, "executor_folders", []) or []}
    folders.update(("Download", "/"))
    for module in modules:
        for finding in module.get("findings", []):
            evidence = finding.get("evidence")
            if isinstance(evidence, dict) and finding.get("category") == "lixeira" and isinstance(evidence.get("path"), str):
                folders.add(evidence["path"])
            if isinstance(evidence, dict) and finding.get("category") == "limpeza" and isinstance(evidence.get("path"), str):
                folders.add(evidence["path"])
    observed = {}
    for path in ctx.files:
        try:
            relative = path.relative_to(ctx.storage).as_posix()
        except ValueError:
            continue
        observed[relative] = path.as_posix()
    for module in modules:
        for finding in module.get("findings", []):
            evidence = finding.get("evidence")
            if not isinstance(evidence, dict):
                continue
            name = evidence.get("caminho") or evidence.get("path")
            if not isinstance(name, str) or "[REDIGIDO]" in name:
                continue
            relative = PurePosixPath(name)
            if relative.is_absolute() or ".." in relative.parts:
                continue
            if name in observed:
                evidence["caminho_android"] = observed[name]
            elif module.get("module") == "M4" and name == "Download":
                evidence["caminho_android"] = (ctx.storage / "Download").as_posix()
            elif finding.get("category") in _FOLDER_CATEGORIES and name in folders:
                # Pastas observadas pela própria varredura (executor, limpeza, lixeira).
                evidence["caminho_android"] = (ctx.storage / name).as_posix() if name != "/" else ctx.storage.as_posix()
