"""M3: compara alvos da base; nomes genéricos nunca bastam."""
import datetime as dt
import hashlib
import os
import re
import stat
import time
from pathlib import Path
from .roblox import PACKAGE_RE, package_info, query
from .safety import _open_beneath

NON_CHEAT_CATEGORIES = {"root", "gerenciador_root", "root_manager", "acessibilidade", "macro", "autoclicker", "automacao", "adb", "clonador", "virtualização", "patcher"}


def contextual_match(name, entry):
    """Aceita aliases com espaço, hífen ou camelCase, mas exige contexto no caminho."""
    def words(value):
        value = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", str(value))
        return re.sub(r"[^a-z0-9]+", " ", value.casefold()).strip()

    raw_name = str(name)
    text = words(raw_name)
    basename = words(re.split(r"[/\\]", raw_name)[-1])
    labels = [entry.get("nome", "")] + entry.get("rotulos", []) + entry.get("pastas", [])
    brands = [words(label) for label in labels if isinstance(label, str) and len(label) >= 3]
    context = [words(token) for token in entry.get("tokens_contextuais", []) if isinstance(token, str) and len(token) >= 3]
    file_context = (raw_name.casefold().endswith((".apk", ".xapk", ".apks", ".zip", ".so", ".obb"))
                    or basename.endswith(" apk"))
    for brand in brands:
        if not brand:
            continue
        # "Delta X" deve casar com delta-x, DeltaX e com.roblox.deltax.
        brand_pattern = re.escape(brand).replace(r"\ ", r"\s*")
        pattern = r"(?<!\w)" + brand_pattern + r"(?!\w)"
        if not re.search(pattern, text):
            continue
        # Uma extensão sozinha não transforma um nome genérico em evidência:
        # "Example.apk" pode ser analisado, "SomeExample.apk" não.
        file_brand_match = bool(file_context and re.match(r"^" + brand_pattern + r"(?!\w)", basename))
        # Contexto pode estar incorporado ao alias ou colado no identificador
        # do pacote (por exemplo, com.deltaexecutor).
        intrinsic_context = any(token in brand.split() for token in context)
        separate_context = any(token != "apk" and re.search(r"(?<!\w)" + re.escape(token) + r"(?!\w)", text)
                               for token in context)
        joined_context = any(
            token != "apk" and (
                re.search(r"(?<!\w)" + brand_pattern + r"\s*" + re.escape(token) + r"(?!\w)", text)
                or re.search(r"(?<!\w)" + re.escape(token) + r"\s*" + brand_pattern + r"(?!\w)", text)
            )
            for token in context
        )
        if file_brand_match or intrinsic_context or separate_context or joined_context:
            return True
    return False


def _installed_app_candidates(ctx, entries):
    """Lista apenas identificadores de apps de terceiros que já contenham marca + contexto."""
    check = {"name": "Identificadores de apps instalados", "requires": "adb", "status": "NÃO VERIFICADO",
             "reason": "ADB/root não disponível ou o Android não expôs a lista de pacotes de terceiros."}
    if not ctx.consent.get("installed_apps"):
        check["reason"] = "Consulta opcional de apps instalados não autorizada."
        return [], check
    if not (ctx.privilege.get("adb") or ctx.privilege.get("root")):
        return [], check
    result, capability, _ = query(ctx, ["pm", "list", "packages", "-3"], timeout=8, max_bytes=131072)
    if not result or not result.ok:
        check["requires"] = "root" if ctx.privilege.get("root") else "adb"
        return [], check
    packages = sorted(set(re.findall(r"(?m)^package:([A-Za-z][A-Za-z0-9_.]+)[ \t]*$", result.text)))
    total = len(packages)
    candidates = []
    for package in packages[:1500]:
        for entry in entries:
            if entry.get("categoria") not in {"executor_mobile", "executor_pc"}:
                continue
            if contextual_match(package, entry):
                candidates.append((package, entry))
                break
    del packages, result
    check.update(requires=capability, status="OK" if total <= 1500 else "PARCIAL",
                 reason=f"{min(total, 1500)} identificadores examinados localmente; somente correspondências com marca e contexto entram no relatório. Rótulos de apps não acessíveis por nome aleatório não são verificados.")
    return candidates, check


def relative(path, storage):
    try:
        return path.relative_to(storage).as_posix()
    except ValueError:
        return "[caminho fora da raiz omitido]"


def metadata(path, ctx):
    stat = path.stat()
    return {"path": relative(path, ctx.storage), "size": stat.st_size,
            "mtime": dt.datetime.fromtimestamp(stat.st_mtime, dt.timezone.utc).isoformat(),
            "ctime": dt.datetime.fromtimestamp(stat.st_ctime, dt.timezone.utc).isoformat(),
            "ctime_note": "ctime é alteração de metadados no Android/Linux, não data de criação."}


def bounded_hash(path, storage, deadline):
    """Hash em streaming, com abertura sem seguir links no Android."""
    if os.name == "nt":
        if path.is_symlink() or any(p.is_symlink() for p in path.parents) or not path.resolve().is_relative_to(storage.resolve()):
            raise ValueError("Link ou caminho externo recusado")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    else:
        fd = _open_beneath(path, storage)
    with os.fdopen(fd, "rb") as handle:
        before = os.fstat(handle.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > 128 * 1024 * 1024:
            raise ValueError("Arquivo não regular ou acima do limite")
        digest, count = hashlib.sha256(), 0
        while True:
            if time.monotonic() > deadline:
                raise TimeoutError()
            chunk = handle.read(65536)
            if not chunk:
                break
            count += len(chunk)
            if count > 128 * 1024 * 1024:
                raise ValueError("Arquivo cresceu além do limite")
            digest.update(chunk)
        after = os.fstat(handle.fileno())
        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            raise ValueError("Arquivo mudou durante leitura")
        return digest.hexdigest()


def collect(ctx):
    findings, checks = [], []
    entries = ctx.signatures.get("entries", [])
    checked = matched = 0
    for folder in (getattr(ctx, "file_stats", {}) or {}).get("candidate_folders", [])[:64]:
        base = Path(folder).name.casefold()
        entry = next((item for item in entries if any(isinstance(value, str) and value.casefold() == base
                     for value in item.get("pastas", []))), None)
        if entry:
            findings.append(ctx.finding("M3", "pasta", "Pasta com nome de executor encontrada", {
                "path": folder, "signature_id": entry.get("id"), "signature_verified": False,
                "limite": "O nome da pasta é alterável e não comprova que o conteúdo seja cheat ou tenha sido executado."},
                "INDÍCIO", "artifact"))
    packages = [(package, entry) for entry in entries for package in entry.get("pacotes", []) if PACKAGE_RE.fullmatch(package)]
    for package, entry in packages[:64]:
        info = package_info(ctx, package)
        checked += bool(info.get("verified"))
        if info.get("present"):
            matched += 1
            category = entry.get("categoria", "aplicativo")
            confirmed = entry.get("verificado") is True and category not in NON_CHEAT_CATEGORIES
            findings.append(ctx.finding("M3", category, "Pacote da base instalado: " + entry.get("nome", entry.get("id", "assinatura")),
                {"package": package, "signature_id": entry.get("id"), "signature_verified": entry.get("verificado") is True,
                 "installer": info.get("installerPackageName", "não informado"), "firstInstallTime": info.get("firstInstallTime", "não informado"),
                 "limite": "Presença de ferramenta auxiliar ou referência não validada requer revisão humana."},
                "CONFIRMADO" if confirmed else "INDÍCIO", "confirmed" if confirmed else "hint", info.get("requires", "none")))
    checks.append({"name": "Pacotes da base", "requires": "none", "status": "OK" if packages and checked == len(packages) else "NÃO VERIFICADO" if not checked else "PARCIAL",
                   "reason": "Base sem pacotes validados: preencher em aparelho de teste." if not packages else f"Consultas verificáveis: {checked}/{len(packages)}; limite 64 alvos."})
    installed_candidates, installed_check = _installed_app_candidates(ctx, entries)
    checks.append(installed_check)
    installed_matched = 0
    for package, entry in installed_candidates[:32]:
        installed_matched += 1
        findings.append(ctx.finding("M3", entry.get("categoria", "executor_mobile"),
            "Identificador de app instalado contém marca e contexto de executor",
            {"package": package, "signature_id": entry.get("id"), "signature_verified": False,
             "limite": "O identificador é um rótulo editável, não identifica o conteúdo do APK nem prova execução."},
            "INDÍCIO", "artifact", installed_check.get("requires", "adb")))
    start = time.monotonic()
    observed = 0
    error = False
    known_hashes = {value.lower(): entry for entry in entries if entry.get("verificado") for value in entry.get("hashes_apk", []) if re.fullmatch(r"[a-fA-F0-9]{64}", value)}
    hashed = 0
    for value in getattr(ctx, "files", []):
        if time.monotonic() - start > 20:
            error = True
            break
        path = Path(value)
        if path.suffix.lower() not in (".apk", ".xapk", ".apks", ".zip", ".so", ".obb", ".crdownload"):
            continue
        try:
            if path.is_symlink() or not path.is_file():
                continue
            observed += 1
            detail = metadata(path, ctx)
            # Não lê arquivos só para gerar hashes quando a base não contém hashes úteis.
            if known_hashes and detail["size"] <= 128 * 1024 * 1024 and hashed < 8:
                digest = bounded_hash(path, ctx.storage, start + 20)
                hashed += 1
                if digest in known_hashes:
                    findings.append(ctx.finding("M3", "arquivo", "Hash de arquivo coincide com assinatura validada", {**detail, "sha256": digest, "signature_id": known_hashes[digest]["id"]}, "CONFIRMADO", "confirmed", time=detail["mtime"]))
                    continue
            candidate_path = relative(path, ctx.storage)
            for entry in entries:
                if contextual_match(candidate_path, entry):
                    strong_context = any(re.search(r"(?<!\w)" + re.escape(token) + r"(?!\w)", re.sub(r"[^a-z0-9]+", " ", candidate_path.casefold()))
                                         for token in ("executor", "roblox", "script", "exploit", "inject", "loader"))
                    findings.append(ctx.finding("M3", "arquivo", "Marca de executor no caminho de um APK, biblioteca ou pacote", {**detail, "signature_id": entry.get("id"), "signature_verified": entry.get("verificado") is True, "contexto": "executor/Roblox/script" if strong_context else "marca junto de arquivo APK", "limite": "Nome e caminho são alteráveis e podem ser legítimos; somente hash ou conteúdo validado pode elevar a força."}, "INDÍCIO", "artifact", time=detail["mtime"]))
                    break
        except (OSError, ValueError, TimeoutError):
            error = True
    stats = getattr(ctx, "file_stats", {}) or {}
    checks.append({"name": "Arquivos em diretórios permitidos", "requires": "none", "status": "PARCIAL" if error or stats.get("limited") or stats.get("errors") else "OK", "reason": f"Arquivos de instalação examinados: {observed}; hashes calculados: {hashed}. Links simbólicos não seguidos; limite de 20 segundos e 8 hashes."})
    return {"module": "M3", "requires": "none", "status": "PARCIAL", "reason": "Busca por nomes em caminhos acessíveis, identificadores expostos por ADB e referências de hash. Rótulos aleatórios, dados privados e arquivos inacessíveis não são verificados.", "findings": findings, "data": {"target_packages": len(packages), "checked_packages": checked, "matched_packages": matched, "installed_app_candidates": installed_matched, "candidate_files": observed, "candidate_folders": len((getattr(ctx, "file_stats", {}) or {}).get("candidate_folders", []))}, "checks": checks}
