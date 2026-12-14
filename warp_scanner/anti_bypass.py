"""M12: anti-bypass e varredura profunda.

Procura sinais de que o aparelho foi preparado para a telagem: pastas
apagadas ou renomeadas pouco antes, relógio alterado, arquivos com data no
futuro, transferência de arquivos por USB ativa, lixeiras com executores,
apps removidos mantendo dados, espaços/perfis paralelos e marcas de kernel
modificado. Também interpreta os artefatos de executor encontrados pela busca
nativa em todas as áreas acessíveis (SD, outros perfis, Android/data via ADB,
/data/local/tmp e partições com root).

Cada sinal tem um limite explícito. Nenhum, sozinho, prova cheat.
"""
from __future__ import annotations

import datetime as dt
import email.utils
import os
import re
import ssl
import time
from pathlib import Path, PurePosixPath

from .apk_inspect import roblox_package_kind
from .cheats import contextual_match, installed_packages
from .executor_folders import AUTOEXEC, compact, executor_brands
from .roblox import PACKAGE, query

RECENT_SECONDS = 2 * 3600
FUTURE_TOLERANCE = 15 * 60
# ZIPs guardam hora local sem fuso: extrair um arquivo criado em UTC+14 no
# Brasil gera até ~17 h "no futuro" sem que o relógio tenha sido mexido.
ZIP_TIMEZONE_TOLERANCE = 18 * 3600
TRASH_DIRS = {".trash", ".trashes", ".trashbin", ".recycle", ".recyclebin", "recyclebin", "recycle bin",
              ".globaltrash", "trash", "lixeira"}
_KERNEL_MARKERS = re.compile(r"(?i)\b(kernelsu|ksu|sukisu|apatch|kpatch|magisk|rwprocmem|rwmem|"
                             r"memhack|cheat|inject)\b")
_MODULE_MARKERS = re.compile(r"(?i)(kernelsu|sukisu|apatch|kpatch|rwprocmem|rwmem|memhack|cheat|hide_?proc|frida)")
_USERS = re.compile(r"UserInfo\{(\d+):([^:}]{0,64}):([0-9a-fA-Fx]+)\}")


def _check(name, status, reason, requires="none"):
    return {"name": name, "requires": requires, "status": status, "reason": reason}


def _iso(value):
    return dt.datetime.fromtimestamp(value, dt.timezone.utc).isoformat()


def _entries(path):
    try:
        with os.scandir(path) as items:
            for item in items:
                try:
                    if item.is_symlink():
                        continue
                    yield item, item.stat(follow_symlinks=False)
                except OSError:
                    continue
    except OSError:
        return


# ------------------------------------------------------------ limpeza recente

def unexplained_change(directory: Path, now: float, window=RECENT_SECONDS):
    """Diretório alterado recentemente sem um filho que explique a alteração.

    O mtime de uma pasta muda quando algo é criado, removido ou renomeado
    dentro dela. Criar ou renomear para dentro também atualiza o ctime do
    filho; apagar ou mover para fora não deixa filho correspondente. Retorna
    (mtime, filhos recentes) ou None.
    """
    try:
        info = directory.stat(follow_symlinks=False)
    except OSError:
        return None
    if not 0 <= now - info.st_mtime <= window:
        return None
    recent, explained = [], False
    for item, meta in _entries(directory):
        if abs(meta.st_ctime - info.st_mtime) <= 3 or abs(meta.st_mtime - info.st_mtime) <= 3:
            explained = True
        if 0 <= now - meta.st_ctime <= window:
            recent.append(item.name)
    return None if explained else (info.st_mtime, recent[:8])


def cleanup_signals(ctx, now):
    findings = []
    storage = Path(ctx.storage)
    targets = [("", storage), ("Download", storage / "Download")]
    for folder in getattr(ctx, "executor_folders", []) or []:
        targets.append((folder["path"], storage / folder["path"]))
        for child in ("Autoexecute", "Autoexec", "autoexec", "Workspace", "workspace", "Scripts", "scripts"):
            if (storage / folder["path"] / child).is_dir():
                targets.append((folder["path"] + "/" + child, storage / folder["path"] / child))
    checked = 0
    seen = set()
    for label, path in targets:
        key = str(path).casefold()
        if key in seen or not path.is_dir() or path.is_symlink():
            continue
        seen.add(key)
        checked += 1
        change = unexplained_change(path, now)
        if not change:
            continue
        mtime, recent = change
        executor = bool(label) and label != "Download"
        findings.append(ctx.finding("M12", "limpeza",
            ("Pasta de executor alterada recentemente sem arquivo correspondente" if executor else
             "Item removido ou renomeado recentemente " + ("na raiz do armazenamento" if not label else "em " + label)),
            {"path": label or "/", "mtime_pasta": _iso(mtime), "minutos_antes_do_scan": int((now - mtime) // 60),
             "itens_recentes": recent,
             "limite": "Uma pasta muda de data quando algo é apagado ou movido para fora. Apps também apagam "
                       "arquivos temporários. Pergunte o que foi removido."},
            "PROVÁVEL" if executor else "INDÍCIO", "cleanup", time=_iso(mtime)))
    return findings, _check("Remoções recentes sem explicação", "OK" if checked else "NÃO VERIFICADO",
                            f"{checked} pasta(s) comparadas pelo mtime da pasta e ctime dos itens (janela de 2 h).")


# --------------------------------------------------------- relógio e datas

def future_files(ctx, now):
    """Arquivos com data à frente do relógio: o relógio foi atrasado depois de criá-los."""
    hits, zipped = [], 0
    candidates = list(getattr(ctx, "files", []))[:4000]
    storage = Path(ctx.storage)
    try:
        candidates.extend(item.path for item, _ in _entries(storage))
    except OSError:
        pass
    for value in candidates:
        path = Path(value)
        try:
            meta = path.stat(follow_symlinks=False)
        except OSError:
            continue
        ahead = meta.st_mtime - now
        if ahead <= FUTURE_TOLERANCE:
            continue
        if ahead <= ZIP_TIMEZONE_TOLERANCE:
            zipped += 1
            continue
        try:
            relative = path.relative_to(storage).as_posix()
        except ValueError:
            continue
        hits.append({"path": relative, "mtime": _iso(meta.st_mtime), "horas_no_futuro": round(ahead / 3600, 1)})
    hits.sort(key=lambda item: -item["horas_no_futuro"])
    return hits[:10], zipped


def server_clock(ctx):
    """Compara o relógio local com o cabeçalho Date de um servidor HTTPS do Roblox."""
    if not ctx.consent.get("network_tests"):
        return None, "Testes de rede não autorizados."
    from .net import NoRedirect
    import urllib.error
    import urllib.request
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        request = urllib.request.Request("https://www.roblox.com/robots.txt", method="HEAD",
                                         headers={"User-Agent": "WARP-Scanner"})
        note = "Data do servidor HTTPS do Roblox."
        before = time.time()
        try:
            header = _date_header(opener, request)
        except urllib.error.URLError as error:
            if not isinstance(getattr(error, "reason", None), ssl.SSLCertVerificationError):
                raise
            # Relógio muito errado invalida todos os certificados. Só a data é lida,
            # sem enviar dados, para medir a diferença.
            unverified = ssl.create_default_context()
            unverified.check_hostname, unverified.verify_mode = False, ssl.CERT_NONE
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                                 urllib.request.HTTPSHandler(context=unverified))
            header = _date_header(opener, request)
            note = "Certificado recusado pelo relógio do aparelho; data lida sem validação TLS."
        after = time.time()
        if not header:
            return None, "Servidor não informou a data."
        remote = email.utils.parsedate_to_datetime(header).timestamp()
        return round((before + after) / 2 - remote), note
    except (OSError, ValueError, TypeError):
        return None, "Servidor indisponível."


def _date_header(opener, request):
    import urllib.error
    try:
        with opener.open(request, timeout=6) as response:
            return response.headers.get("Date")
    except urllib.error.HTTPError as error:
        return error.headers.get("Date") if error.headers else None


def clock_signals(ctx, now):
    findings, checks = [], []
    hits, zipped = future_files(ctx, now)
    if hits:
        findings.append(ctx.finding("M12", "relógio", "Arquivos com data no futuro: o relógio foi atrasado depois de criá-los",
            {"arquivos": hits, "path": hits[0]["path"], "mtime": hits[0]["mtime"],
             "limite": "Datas mais de 18 h à frente não se explicam por fuso de ZIP. Atrasar o relógio é usado para "
                       "esconder a ordem dos arquivos."},
            "PROVÁVEL", "clock"))
    checks.append(_check("Datas no futuro", "OK",
                         f"{len(hits)} arquivo(s) muito à frente do relógio; {zipped} pouco à frente, tolerados (fuso de ZIP)."))
    skew, reason = server_clock(ctx)
    if skew is None:
        checks.append(_check("Relógio do aparelho x servidor", "NÃO VERIFICADO", reason))
    else:
        checks.append(_check("Relógio do aparelho x servidor", "OK", f"Diferença de {skew} s. {reason}"))
        if abs(skew) >= 3600:
            findings.append(ctx.finding("M12", "relógio", "Relógio do aparelho diferente da hora real",
                {"diferenca_segundos": skew, "diferenca_horas": round(skew / 3600, 1),
                 "limite": "Hora manual errada também ocorre por descuido. Relógio alterado distorce datas de arquivos e "
                           "registros usados na telagem."},
                "PROVÁVEL" if abs(skew) >= 6 * 3600 else "INDÍCIO", "clock"))
    return findings, checks


# --------------------------------------------------------------- USB / MTP

def usb_signals(ctx):
    values = {}
    for prop in ("sys.usb.state", "sys.usb.config", "persist.sys.usb.config"):
        result = ctx.run(["getprop", prop], timeout=3, max_bytes=256)
        value = result.text.strip() if result.ok else ""
        if re.fullmatch(r"[a-z0-9_,]{1,80}", value):
            values[prop] = value
    if not values:
        return [], _check("Transferência de arquivos por USB", "NÃO VERIFICADO", "Propriedades USB indisponíveis.")
    active = values.get("sys.usb.state", values.get("sys.usb.config", ""))
    modes = set(active.split(","))
    findings = []
    if modes & {"mtp", "ptp"}:
        findings.append(ctx.finding("M12", "usb", "Transferência de arquivos por USB (MTP) ativa",
            {"estado": active, "limite": "Com MTP, arquivos podem ser movidos para um computador durante a call. "
                                         "Peça para mostrar o cabo e a notificação de USB."},
            "INDÍCIO", "usb_transfer"))
    return findings, _check("Transferência de arquivos por USB", "OK", "Estado USB atual: " + (active or "não informado") + ".")


# ------------------------------------------------------------------ kernel

def kernel_signals(ctx):
    findings, checks, data = [], [], {}
    try:
        with open("/proc/version", encoding="utf-8", errors="replace") as handle:
            version = handle.read(1024)
        markers = sorted({m.group(1).lower() for m in _KERNEL_MARKERS.finditer(version)})
        data["marcadores_versao"] = markers
        checks.append(_check("Assinatura do kernel (/proc/version)", "OK",
                             "Marcas: " + (", ".join(markers) if markers else "nenhuma") + "."))
        if markers:
            findings.append(ctx.finding("M12", "kernel", "Kernel com marca de root ou de manipulação de memória",
                {"marcadores": markers, "local": "/proc/version",
                 "limite": "Kernels personalizados também são usados por entusiastas. KernelSU/APatch dão root "
                           "difícil de detectar."},
                "INDÍCIO", "root"))
    except OSError:
        checks.append(_check("Assinatura do kernel (/proc/version)", "NÃO VERIFICADO", "Arquivo inacessível."))
    try:
        with open("/proc/sys/kernel/tainted", encoding="ascii") as handle:
            taint = int(handle.read(32).strip() or "0")
        flags = [label for bit, label in ((0, "módulo proprietário"), (1, "módulo forçado"), (12, "módulo fora da árvore"),
                                          (13, "módulo não assinado")) if taint >> bit & 1]
        data["kernel_tainted"] = taint
        checks.append(_check("Estado de contaminação do kernel", "OK",
                             f"Valor {taint}" + (": " + ", ".join(flags) if flags else "") +
                             ". Fabricantes carregam módulos próprios; serve de contexto."))
    except (OSError, ValueError):
        checks.append(_check("Estado de contaminação do kernel", "NÃO VERIFICADO", "Arquivo inacessível."))
    try:
        names = sorted(entry.name for entry in os.scandir("/sys/module"))[:4096]
        suspicious = sorted({name for name in names if _MODULE_MARKERS.search(name)})[:12]
        data["modulos_sysfs"] = len(names)
        checks.append(_check("Módulos do kernel (/sys/module)", "OK",
                             f"{len(names)} módulo(s) listados sem root; {len(suspicious)} com nome suspeito."))
        if suspicious:
            findings.append(ctx.finding("M12", "kernel", "Módulo do kernel com nome de root, injeção ou leitura de memória",
                {"modulos": suspicious, "local": "/sys/module",
                 "limite": "Nome de módulo pode ser imitado. Drivers de leitura de memória são usados por cheats de "
                           "kernel e não aparecem em listas de apps."},
                "PROVÁVEL" if any(re.search(r"(?i)rwprocmem|rwmem|memhack|cheat", n) for n in suspicious) else "INDÍCIO",
                "memory_editor" if any(re.search(r"(?i)rwprocmem|rwmem|memhack|cheat", n) for n in suspicious) else "root"))
    except OSError:
        checks.append(_check("Módulos do kernel (/sys/module)", "NÃO VERIFICADO", "Listagem negada pelo Android."))
    return findings, checks, data


# ------------------------------------------------------------------ lixeiras

def trash_signals(ctx):
    """Lixeiras de gerenciadores de arquivos e da galeria em áreas permitidas."""
    storage = Path(ctx.storage)
    entries = ctx.signatures.get("entries", [])
    brands = executor_brands(ctx.signatures)
    roots = [storage, storage / "Android", storage / "Download"]
    folders = []
    for root in roots:
        for item, _ in _entries(root):
            if item.is_dir(follow_symlinks=False) and (item.name.casefold() in TRASH_DIRS or
                                                       item.name.casefold().startswith(".trash")):
                folders.append(Path(item.path))
    hits = []
    listed = 0
    for folder in folders[:8]:
        stack, budget = [(folder, 0)], 800
        while stack and budget > 0:
            directory, depth = stack.pop()
            for item, meta in _entries(directory):
                budget -= 1
                if budget <= 0:
                    break
                listed += 1
                name = item.name
                low = name.casefold()
                if item.is_dir(follow_symlinks=False):
                    if compact(name) in brands or compact(name) in AUTOEXEC:
                        hits.append((Path(item.path), meta))
                    elif depth < 3:
                        stack.append((Path(item.path), depth + 1))
                    continue
                clean = re.sub(r"^\.trashed-\d+-", "", name)
                if low.endswith((".apk", ".xapk", ".apks", ".lua", ".luau", ".iy", ".rfld")) and (
                        any(contextual_match(clean.replace("_", " ").replace("-", " ").replace(".", " "), e) for e in entries)
                        or low.endswith((".lua", ".luau", ".iy", ".rfld"))):
                    hits.append((Path(item.path), meta))
    findings = []
    for path, meta in hits[:12]:
        try:
            relative = path.relative_to(storage).as_posix()
        except ValueError:
            continue
        findings.append(ctx.finding("M12", "lixeira", "Executor ou script na lixeira",
            {"path": relative, "mtime": _iso(meta.st_mtime), "ctime_metadados": _iso(meta.st_ctime),
             "limite": "Itens na lixeira foram apagados recentemente, mas ainda existem. Peça para abrir a lixeira na call."},
            "PROVÁVEL", "removed", time=_iso(meta.st_ctime)))
    status = "OK" if folders else "NÃO VERIFICADO"
    return findings, _check("Lixeiras de gerenciadores de arquivos", status,
                            f"{len(folders)} lixeira(s) acessível(is), {listed} item(ns) examinados pelo nome." if folders
                            else "Nenhuma lixeira acessível nas pastas permitidas. Lixeiras privadas exigem a call.")


# --------------------------------------------- apps removidos e perfis extras

def residual_packages(ctx):
    """`pm uninstall -k` remove o app e mantém os dados: aparece só em `-u`."""
    if not ctx.consent.get("installed_apps"):
        return [], _check("Apps removidos mantendo dados", "NÃO VERIFICADO", "Consulta de apps não autorizada.")
    installed, capability = installed_packages(ctx)
    result, cap, _ = query(ctx, ["pm", "list", "packages", "-u", "-3"], timeout=8, max_bytes=262144)
    if not installed or not result or not result.ok:
        return [], _check("Apps removidos mantendo dados", "NÃO VERIFICADO", "Lista de pacotes indisponível.")
    every = set(re.findall(r"(?m)^package:([A-Za-z][A-Za-z0-9_.]+)[ \t]*$", result.text))
    residual = sorted(every - set(installed))
    official = set(ctx.signatures.get("roblox", {}).get("pacotes_oficiais", [PACKAGE]))
    tools = {t.get("pacote") for t in ctx.signatures.get("ferramentas", {}).get("apps", []) if t.get("pacote")}
    entries = [e for e in ctx.signatures.get("entries", []) if e.get("categoria") in {"executor_mobile", "executor_pc"}]
    findings = []
    for package in residual[:500]:
        reason = ""
        if roblox_package_kind(package, official):
            reason = "cliente Roblox não oficial"
        elif package in tools:
            reason = "ferramenta de bypass"
        elif any(contextual_match(package, entry) for entry in entries):
            reason = "marca de executor"
        if reason:
            findings.append(ctx.finding("M12", "remoção", "App removido mantendo os dados (" + reason + ")",
                {"package": package, "limite": "O Android guarda os dados quando o app é desinstalado com 'manter dados'. "
                                               "Não informa a data da remoção."},
                "PROVÁVEL", "removed", cap))
    return findings[:12], _check("Apps removidos mantendo dados", "OK",
                                 f"{len(residual)} pacote(s) removido(s) com dados preservados; só os relacionados entram no relatório.", cap)


def profile_signals(ctx):
    result, cap, _ = query(ctx, ["pm", "list", "users"], timeout=5, max_bytes=16384)
    users = _USERS.findall(result.text) if result and result.ok else []
    if not users:
        names = []
        try:
            names = [e.name for e in os.scandir("/storage/emulated") if e.name.isdigit()]
        except OSError:
            pass
        if not names:
            return [], _check("Perfis e espaços paralelos", "NÃO VERIFICADO", "Lista de usuários indisponível sem ADB.")
        users = [(name, "", "0") for name in names]
        cap = "none"
    extra = [(uid, name.strip()) for uid, name, _ in users if uid != "0"]
    findings = []
    if extra:
        findings.append(ctx.finding("M12", "perfil paralelo", "Perfil, espaço seguro ou app duplicado ativo no aparelho",
            {"perfis": [{"id": int(uid), "nome": name[:40] or "sem nome"} for uid, name in extra[:6]],
             "limite": "Pasta segura, perfil de trabalho, Segundo Espaço e apps duplicados isolam apps e arquivos "
                       "desta verificação. Peça para abrir cada perfil na call."},
            "INDÍCIO", "hint", cap))
    return findings, _check("Perfis e espaços paralelos", "OK", f"{len(users)} usuário(s) Android; {len(extra)} adicional(is).", cap)


# -------------------------------------------------- artefatos da busca nativa

def deep_artifacts(ctx):
    """Interpreta os caminhos achados em todas as áreas pela busca nativa."""
    hits = getattr(ctx, "deep_hits", None)
    if hits is None:
        return [], _check("Artefatos de executor em todas as áreas", "NÃO VERIFICADO", "Busca de arquivos não autorizada.")
    brands = executor_brands(ctx.signatures)
    storage = Path(ctx.storage).as_posix().rstrip("/")
    known = {storage + "/" + f["path"] for f in getattr(ctx, "executor_folders", []) or []}
    by_parent = {}
    for hit in hits:
        if hit["kind"] == "dir":
            path = PurePosixPath(hit["path"])
            by_parent.setdefault(str(path.parent), set()).add(compact(path.name.lstrip(".")))
    findings, reported = [], set()

    def under_known(path):
        return any(path == k or path.startswith(k + "/") for k in known)

    for hit in hits:
        path = PurePosixPath(hit["path"])
        text = str(path)
        if under_known(text) or text in reported:
            continue
        kind = hit["kind"]
        level = weight = description = None
        if kind == "dir":
            name = compact(path.name.lstrip("."))
            children = by_parent.get(text, set())
            siblings = by_parent.get(str(path.parent), set())
            if name in brands and children & (AUTOEXEC | {"workspace"}):
                level, weight, description = "PROVÁVEL", "executor_folder", "Pasta de executor com estrutura de scripts"
            elif name in AUTOEXEC and "workspace" in siblings and compact(path.parent.name.lstrip(".")) not in brands:
                text = str(path.parent)
                if under_known(text) or text in reported:
                    continue
                level, weight, description = "PROVÁVEL", "executor_structure", "Estrutura de executor em pasta com outro nome"
            elif name in brands and hit.get("area_kind") in {"primary", "removable", "profile", "adopted"}:
                level, weight, description = "INDÍCIO", "artifact", "Pasta com nome de executor, sem estrutura de scripts"
        elif kind == "hub":
            level, weight, description = "PROVÁVEL", "hub_artifact", "Configuração de hub de scripts do Roblox"
        elif kind == "place":
            level, weight, description = "INDÍCIO", "hint", "Cópia de mapa do Roblox (.rbxl), típica de saveinstance"
        elif kind == "tool":
            level, weight, description = "INDÍCIO", "hint", "Binário de instrumentação (Frida) no aparelho"
        if not level:
            continue
        reported.add(text)
        findings.append(ctx.finding("M12", "varredura profunda", description,
            {"caminho": text, "caminho_android": text, "área": hit.get("area"),
             "limite": "Encontrado pelo nome e pela estrutura na busca em todas as áreas acessíveis. Confirme o conteúdo na call."},
            level, weight, hit.get("requires", "none")))
        if len(findings) >= 20:
            break
    areas = sorted({hit.get("area", "") for hit in hits})
    return findings, _check("Artefatos de executor em todas as áreas", "OK",
                            f"{len(hits)} nome(s) de interesse em {len(areas)} área(s); {len(findings)} relatado(s) após o filtro estrutural.")


def collect(ctx):
    now = time.time()
    findings, checks = [], []
    data = {}
    steps = [
        lambda: cleanup_signals(ctx, now) if ctx.consent.get("files") else
        ([], _check("Remoções recentes sem explicação", "NÃO VERIFICADO", "Leitura de arquivos recusada.")),
        lambda: trash_signals(ctx) if ctx.consent.get("files") else
        ([], _check("Lixeiras de gerenciadores de arquivos", "NÃO VERIFICADO", "Leitura de arquivos recusada.")),
        lambda: deep_artifacts(ctx),
        lambda: usb_signals(ctx),
        lambda: residual_packages(ctx),
        lambda: profile_signals(ctx),
    ]
    for step in steps:
        try:
            found, check = step()
        except (OSError, ValueError, TypeError, KeyError, RuntimeError):
            continue
        findings.extend(found)
        checks.append(check)
    try:
        found, more = clock_signals(ctx, now) if ctx.consent.get("files") else ([], [])
        findings.extend(found)
        checks.extend(more)
    except (OSError, ValueError, TypeError):
        pass
    try:
        found, more, data["kernel"] = kernel_signals(ctx)
        findings.extend(found)
        checks.extend(more)
    except (OSError, ValueError, TypeError):
        pass
    status = "PARCIAL" if any(c["status"] != "OK" for c in checks) else "OK"
    if not any(c["status"] in {"OK", "PARCIAL"} for c in checks):
        status = "NÃO VERIFICADO"
    return {"module": "M12", "requires": "none", "status": status,
            "reason": "Sinais de preparação para a telagem e varredura profunda; cada item tem limite explícito.",
            "findings": findings, "data": data, "checks": checks}
