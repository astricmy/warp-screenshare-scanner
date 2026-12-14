"""M3: compara alvos da base; nomes genéricos nunca bastam."""
import datetime as dt
import hashlib
import os
import re
import stat
import struct
import time
import zipfile
from pathlib import Path
from .roblox import PACKAGE_RE, package_info, query
from .safety import _open_beneath
from .apk_inspect import roblox_package_kind, assess, inspect_bundle, inspect_handle, official_certificates, roblox_identity
from .executor_folders import classify, evidence, executor_brands, is_regular_dir, verdict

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


def installed_packages(ctx):
    """Lista pacotes de terceiros. Tenta root/ADB e depois o próprio Termux.

    O Termux (targetSdk 28) não sofre o filtro de visibilidade de pacotes do
    Android 11+, então `pm list packages` costuma funcionar sem ADB.
    """
    cached = getattr(ctx, "_package_list", None)
    if cached is not None:
        return cached
    packages, capability = None, "none"
    for argv in (["pm", "list", "packages", "-3"], ["cmd", "package", "list", "packages", "-3"]):
        result, capability, _ = query(ctx, argv, timeout=8, max_bytes=262144)
        if result and result.ok:
            found = sorted(set(re.findall(r"(?m)^package:([A-Za-z][A-Za-z0-9_.]+)[ \t]*$", result.text)))
            if found:
                packages = found
                break
    ctx._package_list = (packages, capability)
    return ctx._package_list


def _installed_app_candidates(ctx, entries):
    """Lista apenas identificadores de apps de terceiros que já contenham marca + contexto."""
    check = {"name": "Identificadores de apps instalados", "requires": "none", "status": "NÃO VERIFICADO",
             "reason": "O Android não expôs a lista de pacotes de terceiros ao Termux, ADB ou root."}
    if not ctx.consent.get("installed_apps"):
        check["reason"] = "Consulta opcional de apps instalados não autorizada."
        return [], check, []
    packages, capability = installed_packages(ctx)
    if not packages:
        return [], check, []
    total = len(packages)
    candidates = []
    for package in packages[:3000]:
        for entry in entries:
            if entry.get("categoria") not in {"executor_mobile", "executor_pc"}:
                continue
            if contextual_match(package, entry):
                candidates.append((package, entry))
                break
    check.update(requires=capability, status="OK" if total <= 3000 else "PARCIAL",
                 reason=f"{min(total, 3000)} identificadores examinados localmente; somente correspondências entram no relatório. Apps renomeados com nomes aleatórios não são reconhecidos pelo nome.")
    return candidates, check, packages[:3000]


def tool_findings(ctx, packages, capability):
    """Clientes Roblox não oficiais e ferramentas de ocultação, clonagem ou limpeza."""
    findings = []
    official = set(ctx.signatures.get("roblox", {}).get("pacotes_oficiais", ["com.roblox.client"]))
    tools = [t for t in ctx.signatures.get("ferramentas", {}).get("apps", []) if t.get("verificado") is True]
    for package in packages:
        kind = roblox_package_kind(package, official)
        if kind:
            findings.append(ctx.finding("M3", "cliente não oficial" if kind == "clone" else "app relacionado ao Roblox",
                "App com identificador do Roblox que não é o cliente oficial" if kind == "clone" else
                "App cita o Roblox junto de termo de modificação",
                {"package": package, "limite": "Clones e clientes modificados usam identificadores parecidos com o oficial. Confirme o app na call."},
                "PROVÁVEL" if kind == "clone" else "INDÍCIO", "unofficial_client" if kind == "clone" else "hint", capability))
            continue
        for tool in tools:
            exact = tool.get("pacote") == package
            prefix = isinstance(tool.get("prefixo"), str) and package.startswith(tool["prefixo"])
            if not (exact or prefix):
                continue
            level = tool.get("nivel", "INDÍCIO")
            if level not in {"PROVÁVEL", "INDÍCIO", "INFORMATIVO"}:
                level = "INDÍCIO"
            findings.append(ctx.finding("M3", tool.get("categoria", "ferramenta"),
                "Ferramenta instalada: " + str(tool.get("nome", package)),
                {"package": package, "categoria": tool.get("categoria"),
                 "limite": "Ferramenta com usos legítimos. Pode ocultar, clonar, limpar ou alterar apps; não prova cheat."},
                level, tool.get("peso", "hint"), capability))
            break
    return findings[:32]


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
    folder_deadline = time.monotonic() + 12
    brands = executor_brands(ctx.signatures)
    reported_folders = getattr(ctx, "executor_folders", None)
    if reported_folders is None:
        ctx.executor_folders = reported_folders = []
    for folder in (getattr(ctx, "file_stats", {}) or {}).get("candidate_folders", [])[:64]:
        path = Path(ctx.storage) / folder
        if ".." in Path(folder).parts or not is_regular_dir(path):
            continue
        info = classify(path, brands, deadline=folder_deadline)
        outcome = verdict(info)
        if not outcome:
            continue
        level, weight, description = outcome
        detail = evidence(info, folder)
        reported_folders.append({"path": folder, "nivel": level, "info": info})
        findings.append(ctx.finding("M3", "pasta de executor", description, detail, level, weight,
                                    time=detail.get("mtime")))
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
    installed_candidates, installed_check, package_list = _installed_app_candidates(ctx, entries)
    checks.append(installed_check)
    findings.extend(tool_findings(ctx, package_list, installed_check.get("requires", "none")))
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
    apk_data = _inspect_apks(ctx, findings, checks)
    stats = getattr(ctx, "file_stats", {}) or {}
    checks.append({"name": "Arquivos em diretórios permitidos", "requires": "none", "status": "PARCIAL" if error or stats.get("limited") or stats.get("errors") else "OK", "reason": f"Arquivos de instalação examinados: {observed}; hashes calculados: {hashed}. Links simbólicos não seguidos; limite de 20 segundos e 8 hashes."})
    return {"module": "M3", "requires": "none", "status": "PARCIAL", "reason": "Busca por nomes em caminhos acessíveis, identificadores expostos por ADB e referências de hash. Rótulos aleatórios, dados privados e arquivos inacessíveis não são verificados.", "findings": findings, "data": {"target_packages": len(packages), "checked_packages": checked, "matched_packages": matched, "installed_app_candidates": installed_matched, "candidate_files": observed, "candidate_folders": len((getattr(ctx, "file_stats", {}) or {}).get("candidate_folders", [])), "apks_identificados": apk_data}, "checks": checks}


def _open_apk(path, storage):
    if os.name == "nt":
        if path.is_symlink() or not path.resolve().is_relative_to(Path(storage).resolve()):
            raise ValueError("Link ou caminho externo recusado")
        return os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    return _open_beneath(path, storage)


def _inspect_apks(ctx, findings, checks):
    """Identifica clientes Roblox modificados pelo conteúdo, mesmo com nome disfarçado.

    Lê só o diretório central, o manifesto binário e o bloco de assinatura: um
    executor renomeado para "update.apk" ou "jogo.zip" continua reconhecível.
    """
    official = official_certificates(ctx.signatures)
    deadline = time.monotonic() + 15
    examined = roblox = flagged = 0
    limited = False
    candidates = [Path(p) for p in getattr(ctx, "files", [])
                  if Path(p).suffix.lower() in (".apk", ".xapk", ".apks", ".zip")]
    for path in candidates[:60]:
        if time.monotonic() > deadline:
            limited = True
            break
        try:
            fd = _open_apk(path, ctx.storage)
            with os.fdopen(fd, "rb") as handle:
                size = os.fstat(handle.fileno()).st_size
                if not 0 < size <= 512 * 1024 * 1024:
                    continue
                head = handle.read(4)
                if head != b"PK\x03\x04":
                    continue
                handle.seek(0)
                if path.suffix.lower() in (".xapk", ".apks"):
                    info = inspect_bundle(handle)
                else:
                    info = inspect_handle(handle, size)
                    if path.suffix.lower() == ".zip" and not info.get("manifest_read"):
                        continue
            examined += 1
        except (OSError, ValueError, zipfile.BadZipFile, RuntimeError, struct.error):
            continue
        outcome = assess(info, official)
        if roblox_identity(info):
            roblox += 1
        if not outcome:
            continue
        flagged += 1
        level, weight, description = outcome
        detail = {**metadata(path, ctx), "package": info.get("package") or "não informado",
                  "certificado_sha256": info.get("certificate_sha256") or "não lido",
                  "esquema_assinatura": info.get("signature_scheme") or "não lido",
                  "bibliotecas": info.get("libraries", [])[:12],
                  "limite": "Identificado pelo conteúdo do APK (motor do Roblox e assinatura), não pelo nome do arquivo. "
                            "Um certificado diferente do publicado pelo Roblox indica APK reconstruído."}
        findings.append(ctx.finding("M3", "cliente modificado", description, detail, level, weight, time=detail["mtime"]))
    checks.append({"name": "Conteúdo de APKs e pacotes", "requires": "none",
                   "status": "PARCIAL" if limited or len(candidates) > 60 else "OK" if examined or not candidates else "NÃO VERIFICADO",
                   "reason": f"{examined} APK(s)/pacote(s) lidos sem ferramentas externas; {roblox} com identidade do Roblox; "
                             f"{flagged} com assinatura ou pacote não oficial."})
    return {"examinados": examined, "roblox": roblox, "nao_oficiais": flagged}
