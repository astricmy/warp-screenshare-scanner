"""M13: varredura profunda do sistema por ADB, Shizuku ou root.

Fontes que o jogador não limpa apagando pastas: o APK instalado do Roblox
(bibliotecas nativas, classes DEX, permissões), falhas registradas pelo
Android (DropBox e tombstones, com o mapa de bibliotecas do processo), o log
de eventos do sistema, as tarefas recentes, as janelas sobrepostas na tela,
binários em /data/local/tmp e, com root, a pasta privada do Roblox e as
configurações de hook e ocultação de root.

Só correspondências, contagens e caminhos técnicos entram no relatório.
"""
import os
import re
import struct
import time
import zipfile
from pathlib import PurePosixPath

from .apk_inspect import ApkError, parse_manifest, roblox_package_kind
from .executor_folders import AUTOEXEC, HUB_EXT, brand_of, compact, executor_brands
from .roblox import PACKAGE, PACKAGE_RE, query

_DENIED = re.compile(r"(?i)(permission denial|permission denied|securityexception|not allowed|"
                     r"can't find service|unknown command|inaccessible or not found)")
_APK_PATH = re.compile(r"/(?:data/app|system/(?:priv-)?app|product/(?:priv-)?app|system_ext/(?:priv-)?app)"
                       r"/[A-Za-z0-9._~+=/-]+\.apk")
# Nomes de bibliotecas nativas usados por injetores, hooks e menus de cheat.
_LIB_STRONG = re.compile(r"(?i)(frida|gadget|inject|executor|exploit|cheat|mod_?menu)")
_LIB_HOOK = re.compile(r"(?i)(dobby|substrate|sandhook|xhook|whale|and64inlinehook|shadowhook|bhook|imgui)")
# Classes que não existem no cliente oficial: removedores de assinatura e
# frameworks de hook embutidos em APKs reassinados.
_DEX_MARKERS = (
    (re.compile(rb"Lbin/mt/signature/"), "removedor de assinatura (MT Manager)"),
    (re.compile(rb"L[A-Za-z0-9_/$]*[Kk]iller[Aa]pplication;"), "removedor de assinatura"),
    (re.compile(rb"L[A-Za-z0-9_/$]*[Ss]ignature[Kk]ill"), "removedor de assinatura"),
    (re.compile(rb"Lorg/lsposed/lspatch/"), "LSPatch (módulo Xposed embutido)"),
    (re.compile(rb"Lde/robv/android/xposed/"), "API Xposed embutida"),
    (re.compile(rb"Lcom/swift/sandhook/"), "SandHook"),
    (re.compile(rb"Ltop/canyie/pine/"), "Pine (hook de métodos)"),
    (re.compile(rb"Lme/weishu/epic/"), "Epic (hook de métodos)"),
    (re.compile(rb"Llab/galaxy/yahfa/"), "YAHFA (hook de métodos)"),
    (re.compile(rb"Lre/frida/"), "Frida"),
    (re.compile(rb"Lcom/lody/virtual/"), "VirtualApp"),
)
# Permissões que o cliente oficial não precisa e que menus flutuantes e
# workspaces de executor exigem.
_EXTRA_PERMISSIONS = {
    "android.permission.SYSTEM_ALERT_WINDOW": "sobrepor outros apps",
    "android.permission.MANAGE_EXTERNAL_STORAGE": "acesso a todos os arquivos",
    "android.permission.REQUEST_INSTALL_PACKAGES": "instalar apps",
}
_SAFE_LIBRARY_OWNERS = ("com.google.", "com.android.", "com.sec.", "com.samsung.", "com.huawei.", "com.miui.",
                        "com.xiaomi.", "com.oplus.", "com.coloros.", "com.oneplus.", "com.vivo.", "com.motorola.",
                        "com.qualcomm.", "com.qti.", "com.mediatek.", "com.lge.", "com.asus.", "com.sonymobile.")
# Marcas que também são palavras comuns: no DEX do APK oficial podem nomear SDKs legítimos.
_GENERIC_BRANDS = {"delta", "argon", "electron", "luna", "nebula", "sentinel", "volt", "wave", "solara", "celery",
                   "kronos", "krystal", "evon", "xeno", "hydrogen", "codex", "trigon", "cryptic", "potassium",
                   "kiwix", "lightx"}
_OVERLAY_TYPES = {"APPLICATION_OVERLAY", "SYSTEM_ALERT", "SYSTEM_OVERLAY", "PHONE", "PRIORITY_PHONE",
                  "SYSTEM_ERROR"}
_EVENT = re.compile(r"(?m)^\s*(\d{9,11})(?:\.\d+)?\s+\d+\s+\d+\s+[A-Z]\s+"
                    r"(am_proc_start|am_proc_died|am_kill|am_crash|am_anr)\s*:\s*\[([^\]\r\n]{0,600})\]")
_PROCESS = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+(?::[A-Za-z0-9_.]+)?$")
_FRIDA_CONTENT = "frida|gum-js-loop|FridaScriptEngine|frida-agent|GumJS"
_FRIDA_PORTS = {"69A2", "69A3"}  # 27042 e 27043

_TMP_SCRIPT = r'''
cd /data/local/tmp 2>/dev/null || exit 3
if printf 'x\000y\n' | grep -a -q y 2>/dev/null; then A=-a; else A=; fi
find . -maxdepth 3 -type f 2>/dev/null | head -n 300 | while IFS= read -r f; do
  case "$(head -c 4 "$f" 2>/dev/null)" in *ELF) e=1 ;; *) e=0 ;; esac
  meta=$(stat -c '%s %Y' "$f" 2>/dev/null) || continue
  fr=0; h=-
  if [ "$e" = 1 ] && [ "${meta%% *}" -lt 96000000 ] 2>/dev/null; then
    grep $A -q -E "$1" "$f" 2>/dev/null && fr=1
    h=$(sha256sum "$f" 2>/dev/null) && h=${h%% *} || h=-
  fi
  printf '%s|%s|%s|%s|%s\n' "$e" "$fr" "$h" "$meta" "$f"
done
'''
_PRIVATE_SCRIPT = r'''
for d in /data/data/com.roblox.client /data/user/0/com.roblox.client /data/user_de/0/com.roblox.client; do
  [ -d "$d" ] && [ ! -L "$d" ] || continue
  cd "$d" 2>/dev/null || continue
  find . -maxdepth 7 -type d 2>/dev/null | head -n 1500 | sed "s|^|D $d |"
  find . -maxdepth 7 -type f 2>/dev/null | head -n 2500 | sed "s|^|F $d |"
done
'''
_HIDE_SCRIPT = r'''
if printf 'x\000y\n' | grep -a -q y 2>/dev/null; then A=-a; else A=; fi
for f in /data/adb/lspd/config/modules_config.db /data/adb/magisk.db /data/adb/ksu/.allowlist /data/adb/ap/package_config; do
  [ -f "$f" ] || continue
  if grep $A -q 'com\.roblox\.client' "$f" 2>/dev/null; then echo "hit $f"; else echo "seen $f"; fi
done
[ -d /data/adb/lspd ] && echo "dir lspd"
'''
_HIDE_SOURCES = {"Magisk DenyList": "/data/adb/magisk.db", "KernelSU": "/data/adb/ksu/.allowlist",
                 "APatch": "/data/adb/ap/package_config"}
_TOMBSTONES = r'''
for f in /data/tombstones/tombstone_[0-9][0-9]; do
  [ -f "$f" ] && [ ! -L "$f" ] || continue
  echo "========================================"
  echo "tombstone $(stat -c %Y "$f" 2>/dev/null)"
  head -c 400000 "$f"
done
'''


def _check(name, status, reason, requires="none"):
    return {"name": name, "requires": requires, "status": status, "reason": reason}


def _privileged(ctx, argv, timeout=10, max_bytes=262144, order=("adb", "root")):
    """Executa só com ADB/Shizuku ou root. Retorna (resultado, capacidade)."""
    for cap in order:
        if not ctx.privilege.get(cap):
            continue
        result = ctx.run(argv, requires=cap, timeout=timeout, max_bytes=max_bytes)
        if result.ok and not _DENIED.search(result.text[:400]):
            return result, cap
    return None, next((cap for cap in order if ctx.privilege.get(cap)), "adb")


def _has_privilege(ctx):
    return bool(ctx.privilege.get("adb") or ctx.privilege.get("root"))


# ------------------------------------------------------------- pacotes

def package_class(ctx, package):
    """(categoria, rótulo, nível, peso) para pacotes de clone, executor ou ferramenta."""
    package = package.split(":", 1)[0]
    if not PACKAGE_RE.fullmatch(package or ""):
        return None
    signatures = ctx.signatures or {}
    official = set(signatures.get("roblox", {}).get("pacotes_oficiais", [PACKAGE]))
    if package in official:
        return None
    kind = roblox_package_kind(package, official)
    if kind == "clone":
        return "cliente não oficial", "Clone do Roblox", "PROVÁVEL", "unofficial_client"
    for entry in signatures.get("entries", []):
        if package in entry.get("pacotes", []):
            strong = entry.get("verificado") is True
            return ("executor", str(entry.get("nome", package)), "PROVÁVEL" if strong else "INDÍCIO",
                    "probable" if strong else "hint")
    for tool in signatures.get("ferramentas", {}).get("apps", []):
        if tool.get("verificado") is not True:
            continue
        prefix = tool.get("prefixo")
        if tool.get("pacote") == package or (isinstance(prefix, str) and package.startswith(prefix)):
            level = tool.get("nivel") if tool.get("nivel") in {"PROVÁVEL", "INDÍCIO"} else "INDÍCIO"
            return tool.get("categoria", "ferramenta"), str(tool.get("nome", package)), level, tool.get("peso", "hint")
    if kind == "suspeito":
        return "app relacionado ao Roblox", "App que cita o Roblox com termo de modificação", "INDÍCIO", "hint"
    return None


# ----------------------------------------------- APK instalado do Roblox

def installed_apks(ctx):
    result, cap, _ = query(ctx, ["pm", "path", PACKAGE], timeout=5, max_bytes=16384)
    if not result or not result.ok:
        return [], cap
    paths = []
    for line in result.text.splitlines():
        value = line.strip().removeprefix("package:")
        if _APK_PATH.fullmatch(value) and ".." not in value.split("/") and value not in paths:
            paths.append(value)
    return paths[:12], cap


def _dex_markers(handle, deadline, brand_regex, limit=96 * 1024 * 1024):
    found, tail, total = set(), b"", 0
    while total < limit and time.monotonic() < deadline:
        chunk = handle.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        window = tail + chunk
        for regex, label in _DEX_MARKERS:
            if regex.search(window):
                found.add(label)
        if brand_regex is not None:
            for match in brand_regex.finditer(window):
                found.add("classes com nome de executor (" + match[1].decode("ascii", "replace") + ")")
        tail = window[-160:]
    return found


def _brand_regex(ctx):
    brands = sorted({b for b in executor_brands(ctx.signatures or {})
                     if len(b) >= 4 and b.isalnum() and b not in _GENERIC_BRANDS}, key=len)
    if not brands:
        return None
    alternatives = "|".join(re.escape(b) for b in brands[-200:])
    return re.compile(rb"L(?:com|io|org|net|me|dev|xyz|gg|lol|app)/(" + alternatives.encode() + rb")[a-z0-9_]*/")


def inspect_installed(paths, ctx, deadline, opener=open):
    """Lê o APK base e os splits já instalados, sem extrair arquivos."""
    info = {"apks": [], "libs": set(), "dex": set(), "permissions": [], "lib_names": set(), "erros": 0}
    brand_regex = _brand_regex(ctx)
    for path in paths:
        if time.monotonic() >= deadline:
            break
        try:
            with opener(path, "rb") as handle, zipfile.ZipFile(handle) as archive:
                names = archive.namelist()
                entry = {"apk": PurePosixPath(path).name, "libs": 0, "dex": 0}
                for name in names:
                    if name.startswith("lib/") and name.endswith(".so"):
                        info["libs"].add(name)
                        info["lib_names"].add(PurePosixPath(name).name)
                        entry["libs"] += 1
                    elif re.fullmatch(r"classes\d*\.dex", name):
                        entry["dex"] += 1
                        with archive.open(name) as dex:
                            info["dex"] |= _dex_markers(dex, deadline, brand_regex)
                if "AndroidManifest.xml" in names and path.endswith("/base.apk"):
                    try:
                        manifest = parse_manifest(archive.read("AndroidManifest.xml"))
                        info["permissions"] = manifest.get("permissions", [])
                    except (ApkError, struct.error, IndexError):
                        pass
                info["apks"].append(entry)
        except (OSError, ValueError, zipfile.BadZipFile, RuntimeError):
            info["erros"] += 1
    return info


def _extracted_libs(ctx, base):
    """Bibliotecas extraídas em /data/app/.../lib/<abi>/ (fora do APK)."""
    root = str(PurePosixPath(base).parent / "lib")
    names = set()
    try:
        for abi in os.listdir(root):
            for name in os.listdir(root + "/" + abi):
                names.add(name)
        return names, "none"
    except OSError:
        pass
    result, cap = _privileged(ctx, ["sh", "-c", 'for d in "$1"/*/; do ls -1 "$d" 2>/dev/null; done', "warp-lib", root],
                              timeout=5, max_bytes=16384)
    if result:
        names = {line.strip() for line in result.text.splitlines() if line.strip().endswith(".so")}
        return names, cap
    return None, cap


def apk_anatomy(ctx, deadline):
    findings, checks, data = [], [], {}
    paths, cap = installed_apks(ctx)
    if not paths:
        checks.append(_check("APK instalado do Roblox", "NÃO VERIFICADO",
                             "Caminho do APK instalado indisponível (Roblox ausente ou consulta negada).", cap))
        return findings, checks, data
    info = inspect_installed(paths, ctx, deadline)
    data.update(apks=info["apks"], bibliotecas=len(info["libs"]), permissoes_extras=[])
    if not info["apks"]:
        checks.append(_check("APK instalado do Roblox", "NÃO VERIFICADO",
                             "O Android não permitiu ler o APK instalado.", cap))
        return findings, checks, data
    strong = sorted(PurePosixPath(n).name for n in info["libs"] if _LIB_STRONG.search(PurePosixPath(n).name))
    hooks = sorted(PurePosixPath(n).name for n in info["libs"]
                   if _LIB_HOOK.search(PurePosixPath(n).name) and PurePosixPath(n).name not in strong)
    if strong:
        findings.append(ctx.finding("M13", "cliente modificado", "Roblox instalado com biblioteca nativa de injeção ou executor",
            {"bibliotecas": strong[:12], "apks": [a["apk"] for a in info["apks"]],
             "limite": "O cliente oficial não traz essas bibliotecas. O nome pode variar entre versões."},
            "PROVÁVEL", "modded_client", cap))
    if hooks:
        findings.append(ctx.finding("M13", "cliente modificado", "Roblox instalado com biblioteca de hook ou menu",
            {"bibliotecas": hooks[:12], "limite": "Bibliotecas de hook também aparecem em SDKs; confirme com a assinatura (M10)."},
            "INDÍCIO", "hint", cap))
    if info["dex"]:
        findings.append(ctx.finding("M13", "cliente modificado", "Código de modificação dentro do APK instalado do Roblox",
            {"marcadores": sorted(info["dex"])[:12],
             "limite": "Removedores de assinatura e frameworks de hook não existem no cliente oficial."},
            "PROVÁVEL", "modded_client", cap))
    extra = {p: label for p, label in _EXTRA_PERMISSIONS.items() if p in info["permissions"]}
    data["permissoes_extras"] = sorted(extra.values())
    if extra:
        findings.append(ctx.finding("M13", "cliente modificado", "Roblox instalado pede permissões que o cliente oficial não usa",
            {"marcadores": sorted(extra.values()),
             "limite": "Menus flutuantes e workspaces de executor exigem essas permissões. Confirme com a assinatura (M10)."},
            "INDÍCIO", "hint", cap))
    base = next((p for p in paths if p.endswith("/base.apk")), None)
    extracted, lib_cap = _extracted_libs(ctx, base) if base else (None, cap)
    if extracted is not None:
        foreign = sorted(n for n in extracted if n.endswith(".so") and n not in info["lib_names"])
        data["bibliotecas_extraidas"] = len(extracted)
        if foreign:
            findings.append(ctx.finding("M13", "biblioteca injetada", "Biblioteca na pasta do app que não veio do APK do Roblox",
                {"bibliotecas": foreign[:12],
                 "limite": "Só root grava nessa pasta. Atualizações parciais raramente deixam sobras."},
                "PROVÁVEL", "injected_library", lib_cap))
    checks.append(_check("APK instalado do Roblox", "OK" if not info["erros"] else "PARCIAL",
        f"{len(info['apks'])} APK(s) lidos: {len(info['libs'])} bibliotecas, DEX e permissões examinados.", cap))
    return findings, checks, data


# ------------------------------------------------ falhas e tombstones

def suspicious_library(path):
    """Rótulo para uma biblioteca carregada no processo do Roblox, ou ''."""
    path = path.strip().rstrip(")")
    low = path.casefold()
    name = PurePosixPath(path.split("!")[-1]).name
    if "memfd:" in low:
        if re.search(r"jit-(?:zygote-)?cache|dalvik|gralloc|hwui|vulkan|ashmem", low):
            return ""
        if ".so" in low or _LIB_STRONG.search(low) or _LIB_HOOK.search(low):
            return "biblioteca carregada da memória (memfd)"
        return ""
    if not re.search(r"\.(?:so|apk|dex|jar|oat|odex)(?:\b|$)|\.so!", low):
        return ""
    if _LIB_STRONG.search(name):
        return "biblioteca com nome de injeção ou executor"
    if low.startswith("/data/local/tmp/"):
        return "biblioteca em /data/local/tmp"
    if low.startswith(("/sdcard/", "/storage/", "/mnt/")):
        return "biblioteca no armazenamento compartilhado"
    match = re.match(r"/data/(?:data|user/\d+|user_de/\d+)/([^/]+)/(.*)", path)
    if match:
        owner, rest = match[1], match[2]
        if owner == PACKAGE:
            if re.match(r"(?:app_webview|code_cache|cache/WebView|app_chimera)/", rest):
                return ""
            return "biblioteca na pasta privada do Roblox"
        return "" if owner.startswith(_SAFE_LIBRARY_OWNERS) else "biblioteca de outro app (" + owner + ")"
    match = re.match(r"/data/app/(?:~~[^/]+/)?([A-Za-z][A-Za-z0-9_.]+)-[^/]+/", path)
    if match and low.endswith(".apk"):
        return ""  # Temas e overlays de recursos de outros apps são mapeados em todos os processos.
    if match:
        owner = match[1]
        if owner == PACKAGE or owner.startswith(_SAFE_LIBRARY_OWNERS) or owner.startswith("com.chrome"):
            return ""
        return "biblioteca de outro app (" + owner + ")"
    if _LIB_HOOK.search(name) and not low.startswith(("/system/", "/apex/", "/vendor/", "/product/", "/system_ext/")):
        return "biblioteca de hook"
    return ""


def crash_entries(text):
    """Separa as entradas do DropBox/tombstones e devolve (processo, cabeçalho, corpo)."""
    entries = []
    for block in re.split(r"(?m)^={20,}\s*$", text or ""):
        if not block.strip():
            continue
        process = ""
        match = re.search(r"(?m)^Process:\s*([A-Za-z0-9_.:]+)", block) or \
            re.search(r">>>\s*([A-Za-z0-9_.:]+)\s*<<<", block) or \
            re.search(r"(?m)^Cmd line:\s*([A-Za-z0-9_.:]+)", block)
        if match:
            process = match[1]
        header = block.strip().splitlines()[0][:120]
        entries.append((process, header, block))
    return entries


def crash_findings(ctx, text, source, cap):
    findings, libraries, apps = [], {}, {}
    roblox_crashes = 0
    for process, header, block in crash_entries(text):
        base = process.split(":", 1)[0]
        if base == PACKAGE:
            roblox_crashes += 1
            for path in re.findall(r"(?:^|\s)((?:/|memfd:)[^\s()]+(?: \(deleted\))?)", block, re.M):
                label = suspicious_library(path)
                if label and len(libraries) < 24:
                    libraries.setdefault(path[:240], (label, header))
        elif base:
            klass = package_class(ctx, base)
            if klass and base not in apps:
                apps[base] = (klass, header)
    for path, (label, header) in list(libraries.items())[:12]:
        findings.append(ctx.finding("M13", "biblioteca injetada", "Biblioteca estranha carregada no Roblox em uma falha registrada",
            {"biblioteca": path, "origem": source, "registro": header, "motivo": label,
             "limite": "A falha registra o mapa real do processo. Bibliotecas de outros apps e da memória indicam injeção."},
            "PROVÁVEL", "injected_library", cap))
    for package, ((category, label, level, weight), header) in list(apps.items())[:8]:
        findings.append(ctx.finding("M13", category, "Falha registrada de app suspeito: " + label,
            {"package": package, "origem": source, "registro": header,
             "limite": "O app rodou neste aparelho, mesmo que já tenha sido removido."},
            level, weight, cap))
    return findings, roblox_crashes


def crashes(ctx):
    findings, checks, data = [], [], {"falhas_roblox": 0}
    if not _has_privilege(ctx):
        checks.append(_check("Falhas registradas (DropBox)", "NÃO VERIFICADO", "Requer ADB, Shizuku ou root.", "adb"))
        return findings, checks, data
    read = 0
    for tag in ("data_app_native_crash", "SYSTEM_TOMBSTONE", "data_app_crash"):
        result, cap = _privileged(ctx, ["dumpsys", "dropbox", "--print", tag], timeout=15, max_bytes=2 * 1024 * 1024)
        if not result:
            continue
        read += 1
        found, count = crash_findings(ctx, result.text, "DropBox " + tag, cap)
        findings.extend(found)
        data["falhas_roblox"] += count
    checks.append(_check("Falhas registradas (DropBox)", "OK" if read == 3 else "PARCIAL" if read else "NÃO VERIFICADO",
                         f"{read}/3 categorias lidas; {data['falhas_roblox']} falha(s) do Roblox examinadas com o mapa de bibliotecas.",
                         "adb"))
    if ctx.privilege.get("root"):
        result = ctx.run(["sh", "-c", _TOMBSTONES], requires="root", timeout=15, max_bytes=4 * 1024 * 1024)
        if result.ok:
            found, count = crash_findings(ctx, result.text, "/data/tombstones", "root")
            findings.extend(found)
            data["falhas_roblox"] += count
            checks.append(_check("Tombstones (/data/tombstones)", "OK", f"{count} tombstone(s) do Roblox examinados.", "root"))
        else:
            checks.append(_check("Tombstones (/data/tombstones)", "NÃO VERIFICADO", "Leitura negada.", "root"))
    return _dedupe(findings), checks, data


def _dedupe(findings):
    seen, unique = set(), []
    for finding in findings:
        evidence = finding.get("evidence", {})
        key = (finding.get("description"), evidence.get("biblioteca"), evidence.get("package"))
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique


# ------------------------------------------- eventos, recentes e janelas

def parse_events(text):
    """[(epoch, evento, processo)] do buffer de eventos do sistema."""
    events = []
    for stamp, event, body in _EVENT.findall(text or ""):
        process = ""
        for field in body.split(","):
            field = field.strip()
            if "/" not in field and _PROCESS.fullmatch(field):
                process = field
                break
        events.append((int(stamp), event, process))
    return events


def _uptime(ctx):
    result, _, _ = query(ctx, ["cat", "/proc/uptime"], timeout=3, max_bytes=128)
    try:
        return float(result.text.split()[0]) if result and result.ok else None
    except (ValueError, IndexError):
        return None


def event_history(ctx, now):
    findings, checks, data = [], [], {}
    if not _has_privilege(ctx):
        checks.append(_check("Log de eventos do sistema", "NÃO VERIFICADO", "Requer ADB, Shizuku ou root.", "adb"))
        return findings, checks, data
    result, cap = _privileged(ctx, ["logcat", "-b", "events", "-d", "-v", "epoch"], timeout=12, max_bytes=4 * 1024 * 1024)
    if not result:
        checks.append(_check("Log de eventos do sistema", "NÃO VERIFICADO", "Leitura do buffer de eventos negada.", cap))
        return findings, checks, data
    lines = result.text.count("\n")
    stamps = [int(s) for s in re.findall(r"(?m)^\s*(\d{9,11})\.\d+\s", result.text)]
    events = parse_events(result.text)
    seen = {}
    for stamp, event, process in events:
        klass = package_class(ctx, process) if process else None
        if klass:
            base = process.split(":", 1)[0]
            first, last, kinds = seen.get(base, (stamp, stamp, set()))
            seen[base] = (min(first, stamp), max(last, stamp), kinds | {event})
    for package, (first, last, kinds) in list(seen.items())[:12]:
        category, label, level, weight = package_class(ctx, package)
        minutes = max(0, int((now - last) / 60))
        findings.append(ctx.finding("M13", category, "App suspeito executado recentemente: " + label,
            {"package": package, "eventos": sorted(kinds), "minutos_antes_do_scan": minutes,
             "limite": "O sistema registrou o processo. Vale mesmo que o app já tenha sido desinstalado."},
            level, weight, cap, time=_iso(last)))
    coverage = (max(stamps) - min(stamps)) / 60 if stamps else 0
    data.update(linhas_eventos=lines, cobertura_minutos=int(coverage), processos_suspeitos=sorted(seen))
    uptime = _uptime(ctx)
    if uptime and uptime > 2 * 3600 and lines < 400 and stamps and (now - min(stamps)) < 20 * 60:
        findings.append(ctx.finding("M13", "limpeza", "Registro de eventos do sistema começa poucos minutos antes do scan",
            {"cobertura_minutos": int(coverage), "linhas": lines, "tempo_ligado_horas": round(uptime / 3600, 1),
             "limite": "O buffer foi esvaziado (logcat -c) ou o aparelho gera poucos eventos. Pergunte ao jogador."},
            "INDÍCIO", "cleanup", cap))
    checks.append(_check("Log de eventos do sistema", "OK",
        f"{len(events)} eventos de processos em {lines} linhas (~{int(coverage)} min de cobertura).", cap))
    return findings, checks, data


def _iso(epoch):
    import datetime as dt
    return dt.datetime.fromtimestamp(epoch, dt.timezone.utc).isoformat()


def recent_tasks(ctx):
    findings, checks = [], []
    if not _has_privilege(ctx):
        checks.append(_check("Tarefas recentes", "NÃO VERIFICADO", "Requer ADB, Shizuku ou root.", "adb"))
        return findings, checks, {}
    result, cap = _privileged(ctx, ["dumpsys", "activity", "recents"], timeout=8, max_bytes=1024 * 1024)
    if not result:
        checks.append(_check("Tarefas recentes", "NÃO VERIFICADO", "Consulta negada.", cap))
        return findings, checks, {}
    packages = set(re.findall(r"realActivity=\{?([A-Za-z][A-Za-z0-9_.]+)/", result.text))
    packages |= set(re.findall(r"\bA=\d+:([A-Za-z][A-Za-z0-9_.]+)", result.text))
    packages |= set(re.findall(r"\bcmp=([A-Za-z][A-Za-z0-9_.]+)/", result.text))
    flagged = []
    for package in sorted(packages):
        klass = package_class(ctx, package)
        if klass and len(flagged) < 12:
            flagged.append(package)
            category, label, level, weight = klass
            findings.append(ctx.finding("M13", category, "App suspeito nas tarefas recentes: " + label,
                {"package": package, "limite": "O app foi aberto e continua na lista de recentes."}, level, weight, cap))
    checks.append(_check("Tarefas recentes", "OK", f"{len(packages)} app(s) na lista de recentes; {len(flagged)} suspeito(s).", cap))
    return findings, checks, {"recentes": len(packages)}


def parse_windows(text):
    """[(pacote, tipo, visível)] das janelas atuais."""
    windows = []
    blocks = re.split(r"(?m)^\s*Window #\d+ ", text or "")
    for block in blocks[1:]:
        title = re.match(r"Window\{[0-9a-f]+ u\d+ ([^}\s]+)", block)
        owner = re.search(r"\bpackage=([A-Za-z][A-Za-z0-9_.]+)", block)
        kind = re.search(r"\bty=([A-Z_]+)", block)
        package = owner[1] if owner else (title[1].split("/")[0] if title else "")
        visible = not re.search(r"mViewVisibility=0x(?:4|8)\b", block) and "isVisible=false" not in block
        windows.append((package, kind[1] if kind else "", visible))
    return windows


def overlay_windows(ctx):
    findings, checks = [], []
    if not _has_privilege(ctx):
        checks.append(_check("Janelas sobrepostas na tela", "NÃO VERIFICADO", "Requer ADB, Shizuku ou root.", "adb"))
        return findings, checks, {}
    result, cap = _privileged(ctx, ["dumpsys", "window", "windows"], timeout=8, max_bytes=2 * 1024 * 1024)
    if not result:
        checks.append(_check("Janelas sobrepostas na tela", "NÃO VERIFICADO", "Consulta negada.", cap))
        return findings, checks, {}
    overlays = [(p, t) for p, t, visible in parse_windows(result.text) if t in _OVERLAY_TYPES and visible and p]
    owners = sorted({p for p, _ in overlays})
    if PACKAGE in owners:
        findings.append(ctx.finding("M13", "cliente modificado", "O Roblox está desenhando uma janela flutuante sobre outros apps",
            {"tipos": sorted({t for p, t in overlays if p == PACKAGE}),
             "limite": "O cliente oficial não cria sobreposições. Botões e menus flutuantes são típicos de executores."},
            "PROVÁVEL", "modded_client", cap))
    for package in owners:
        klass = package_class(ctx, package)
        if klass:
            category, label, level, weight = klass
            findings.append(ctx.finding("M13", category, "App suspeito com janela flutuante aberta: " + label,
                {"package": package, "limite": "A janela estava na tela durante a verificação."}, level, weight, cap))
    others = [p for p in owners if p != PACKAGE and not package_class(ctx, p)]
    checks.append(_check("Janelas sobrepostas na tela", "OK",
        f"{len(overlays)} sobreposição(ões) visível(is); {len(others)} de apps sem relação conhecida (não listados).", cap))
    return findings, checks, {"sobreposicoes": len(overlays)}


# --------------------------------------------- binários e processos

def parse_tmp(text):
    rows = []
    for line in (text or "").splitlines():
        parts = line.split("|", 4)
        if len(parts) != 5:
            continue
        elf, frida, digest, meta, path = parts
        size, _, mtime = meta.partition(" ")
        if size.isdigit() and mtime.isdigit():
            rows.append({"elf": elf == "1", "frida": frida == "1", "size": int(size), "mtime": int(mtime),
                         "sha256": digest.lower() if re.fullmatch(r"[0-9a-fA-F]{64}", digest) else "",
                         "path": "/data/local/tmp/" + path.removeprefix("./")})
    return rows


def tmp_binaries(ctx):
    findings, checks, data = [], [], {}
    if not _has_privilege(ctx):
        checks.append(_check("Binários em /data/local/tmp", "NÃO VERIFICADO", "Requer ADB, Shizuku ou root.", "adb"))
        return findings, checks, data
    result, cap = _privileged(ctx, ["sh", "-c", _TMP_SCRIPT, "warp-tmp", _FRIDA_CONTENT], timeout=25, max_bytes=262144)
    if not result:
        checks.append(_check("Binários em /data/local/tmp", "NÃO VERIFICADO", "Pasta inacessível.", cap))
    else:
        rows = parse_tmp(result.text)
        data["arquivos_tmp"] = len(rows)
        frida = [r for r in rows if r["frida"] or re.match(r"(?i)(re\.)?frida", PurePosixPath(r["path"]).name)]
        others = [r for r in rows if r["elf"] and r not in frida]
        scripts = [r for r in rows if r["path"].casefold().endswith((".lua", ".luau")) or
                   PurePosixPath(r["path"]).suffix.casefold() in HUB_EXT]
        if frida:
            findings.append(ctx.finding("M13", "instrumentação", "Frida em /data/local/tmp (detectado pelo conteúdo)",
                {"arquivos": [r["path"] for r in frida][:8], "hashes": [r["sha256"] for r in frida if r["sha256"]][:8],
                 "limite": "Renomear o arquivo não esconde o conteúdo. Frida injeta código em apps."},
                "PROVÁVEL", "instrumentation", cap, time=_iso(max(r["mtime"] for r in frida))))
        if others:
            findings.append(ctx.finding("M13", "instrumentação", "Executável nativo em /data/local/tmp",
                {"arquivos": [r["path"] for r in others][:8], "hashes": [r["sha256"] for r in others if r["sha256"]][:8],
                 "limite": "Pode ser ferramenta de desenvolvimento. Injetores e servidores de hook costumam ficar aqui."},
                "INDÍCIO", "hint", cap, time=_iso(max(r["mtime"] for r in others))))
        if scripts:
            findings.append(ctx.finding("M13", "scripts", "Scripts do Roblox em /data/local/tmp",
                {"arquivos": [r["path"] for r in scripts][:8], "limite": "Pasta usada por ADB, fora do alcance de gerenciadores comuns."},
                "INDÍCIO", "hint", cap))
        checks.append(_check("Binários em /data/local/tmp", "OK",
            f"{len(rows)} arquivo(s) examinados pelo conteúdo (ELF e assinatura do Frida).", cap))
    # Processos rodando de pastas graváveis: Frida e injetores renomeados.
    result, cap = _privileged(ctx, ["ps", "-A", "-o", "USER,PID,NAME,ARGS"], timeout=6, max_bytes=524288)
    if result:
        suspicious = []
        for line in result.text.splitlines()[1:]:
            fields = line.split(None, 3)
            if len(fields) < 4:
                continue
            user, _pid, name, args = fields
            program = args.split()[0] if args.split() else ""
            if program.startswith(("/data/adb/", "/data/data/com.termux/", "/data/user/0/com.termux/")) \
                    or "app_process" in program:
                continue  # Gerenciadores de root e servidores Java (Shizuku, scrcpy) têm verificação própria.
            if program.startswith(("/data/local/tmp/", "/sdcard/", "/storage/")) or \
                    (program.startswith("/data/") and not program.startswith("/data/app/") and user == "root"):
                suspicious.append((user, program[:200]))
        if suspicious:
            rooted = [s for s in suspicious if s[0] == "root"]
            findings.append(ctx.finding("M13", "instrumentação", "Processo rodando de pasta gravável" + (" como root" if rooted else ""),
                {"processos": [f"{u} {p}" for u, p in suspicious][:8],
                 "limite": "Servidores de hook (Frida) e injetores rodam assim. Ferramentas de desenvolvimento também."},
                "PROVÁVEL" if rooted else "INDÍCIO", "instrumentation" if rooted else "hint", cap))
        checks.append(_check("Processos fora das pastas do sistema", "OK", f"{len(suspicious)} processo(s) suspeito(s).", cap))
    else:
        checks.append(_check("Processos fora das pastas do sistema", "NÃO VERIFICADO", "Lista de processos negada.", cap))
    result, cap = _privileged(ctx, ["cat", "/proc/net/tcp", "/proc/net/tcp6"], timeout=4, max_bytes=262144)
    if result:
        ports = {m[0] for m in re.findall(r"(?m)^\s*\d+:\s+[0-9A-F]+:([0-9A-F]{4})\s+[0-9A-F]+:[0-9A-F]{4}\s+(0A)\b",
                                           result.text)} & _FRIDA_PORTS
        if ports:
            findings.append(ctx.finding("M13", "instrumentação", "Porta padrão do Frida aberta (27042)",
                {"portas": sorted(int(p, 16) for p in ports), "limite": "Outra ferramenta pode usar a mesma porta, mas é rara."},
                "PROVÁVEL", "instrumentation", cap))
        checks.append(_check("Portas de instrumentação", "OK", "Tabela TCP local examinada.", cap))
    else:
        checks.append(_check("Portas de instrumentação", "NÃO VERIFICADO", "Tabela TCP inacessível.", cap))
    return findings, checks, data


def play_protect(ctx):
    findings, checks = [], []
    result, cap, _ = query(ctx, ["settings", "get", "global", "package_verifier_user_consent"], timeout=3, max_bytes=256)
    value = result.text.strip() if result and result.ok else ""
    if value in {"-1", "0", "1"}:
        if value == "-1":
            findings.append(ctx.finding("M13", "configuração", "Verificação de apps do Play Protect desativada",
                {"estado": "desativada", "limite": "Desativar facilita instalar APKs modificados. Também ocorre em aparelhos sem Google."},
                "INDÍCIO", "hint", cap))
        checks.append(_check("Play Protect", "OK", "Estado da verificação de apps consultado.", cap))
    else:
        checks.append(_check("Play Protect", "NÃO VERIFICADO", "Configuração indisponível.", cap))
    return findings, checks


# ---------------------------------------------------------- com root

def private_entries(text):
    """{'dirs': [...], 'files': [...]} relativos à pasta privada do Roblox."""
    dirs, files = [], []
    for line in (text or "").splitlines():
        match = re.match(r"([DF]) (/data/(?:data|user/\d+|user_de/\d+)/com\.roblox\.client) \./?(.*)$", line)
        if not match or not match[3]:
            continue
        (dirs if match[1] == "D" else files).append(match[3])
    return {"dirs": dirs, "files": files}


def private_findings(ctx, entries, cap="root"):
    findings = []
    brands = executor_brands(ctx.signatures or {})
    skip = re.compile(r"^(?:app_webview|code_cache|cache/WebView|lib)(?:/|$)")
    structure, branded, libs, hubs, scripts = set(), set(), [], [], []
    for path in entries["dirs"]:
        if skip.match(path):
            continue
        name = PurePosixPath(path).name
        if compact(name) in AUTOEXEC or compact(name) == "workspace":
            structure.add(path)
        if brand_of(name, brands):
            branded.add(path)
    for path in entries["files"]:
        if skip.match(path):
            continue
        item = PurePosixPath(path)
        suffix = item.suffix.casefold()
        if suffix == ".so":
            libs.append(path)
        elif suffix in HUB_EXT:
            hubs.append(path)
        elif suffix in (".lua", ".luau") and any(compact(p) in AUTOEXEC or compact(p) == "workspace" for p in item.parts[:-1]):
            scripts.append(path)
        if brand_of(item.stem, brands) or any(brand_of(p, brands) for p in item.parts[:-1]):
            branded.add(str(item.parent) if item.parent != PurePosixPath(".") else path)
    if structure or branded:
        findings.append(ctx.finding("M13", "pasta de executor", "Estrutura de executor dentro da pasta privada do Roblox",
            {"pastas": sorted(structure | branded)[:12], "scripts": scripts[:12],
             "limite": "Área acessível só com root. O cliente oficial não cria Autoexec, Workspace nem pastas de executor."},
            "PROVÁVEL", "executor_folder", cap))
    if libs:
        findings.append(ctx.finding("M13", "biblioteca injetada", "Biblioteca nativa na pasta privada do Roblox",
            {"bibliotecas": libs[:12], "limite": "O cliente oficial carrega bibliotecas do APK, não dos dados do app."},
            "PROVÁVEL", "injected_library", cap))
    if hubs:
        findings.append(ctx.finding("M13", "pasta de executor", "Configuração de hub de scripts na pasta privada do Roblox",
            {"arquivos": hubs[:12], "limite": "Gravada por scripts executados dentro do jogo."}, "PROVÁVEL", "hub_artifact", cap))
    return findings


def root_checks(ctx):
    findings, checks = [], []
    if not ctx.privilege.get("root"):
        for name in ("Pasta privada do Roblox", "Hook e ocultação de root"):
            checks.append(_check(name, "NÃO VERIFICADO", "Requer root.", "root"))
        return findings, checks
    result = ctx.run(["sh", "-c", _PRIVATE_SCRIPT], requires="root", timeout=20, max_bytes=1024 * 1024)
    if result.ok:
        entries = private_entries(result.text)
        findings += private_findings(ctx, entries)
        checks.append(_check("Pasta privada do Roblox", "OK",
            f"{len(entries['dirs'])} pastas e {len(entries['files'])} arquivos examinados por nome.", "root"))
    else:
        checks.append(_check("Pasta privada do Roblox", "NÃO VERIFICADO", "Leitura negada.", "root"))
    result = ctx.run(["sh", "-c", _HIDE_SCRIPT], requires="root", timeout=10, max_bytes=4096)
    if result.ok:
        hits = set(re.findall(r"(?m)^hit (\S+)$", result.text))
        if "/data/adb/lspd/config/modules_config.db" in hits:
            findings.append(ctx.finding("M13", "hook", "Roblox no escopo de um módulo LSPosed",
                {"origem": "LSPosed", "limite": "Um módulo Xposed foi ativado para o Roblox e pode alterar o jogo."},
                "PROVÁVEL", "hook_framework", "root"))
        hidden = sorted(label for label, path in _HIDE_SOURCES.items() if path in hits)
        if hidden:
            findings.append(ctx.finding("M13", "ocultação", "Root configurado para se esconder do Roblox",
                {"origem": ", ".join(hidden), "limite": "Também é usado para jogos com antitrapaça agressiva; no Roblox é incomum."},
                "INDÍCIO", "hiding_tool", "root"))
        checks.append(_check("Hook e ocultação de root", "OK",
            f"{len(re.findall(r'(?m)^(?:hit|seen) ', result.text))} configuração(ões) de root examinada(s).", "root"))
    else:
        checks.append(_check("Hook e ocultação de root", "NÃO VERIFICADO", "Leitura negada.", "root"))
    return findings, checks


# ---------------------------------------------------------- coleta

def collect(ctx):
    if not ctx.consent.get("deep_system"):
        return {"module": "M13", "requires": "adb", "status": "NÃO VERIFICADO",
                "reason": "Varredura profunda do sistema não autorizada.", "findings": [], "data": {}, "checks": []}
    now = time.time()
    deadline = time.monotonic() + 60
    findings, checks, data = [], [], {}
    for step in (lambda: apk_anatomy(ctx, deadline), lambda: crashes(ctx), lambda: event_history(ctx, now),
                 lambda: recent_tasks(ctx), lambda: overlay_windows(ctx), lambda: tmp_binaries(ctx)):
        try:
            found, checked, extra = step()
        except Exception as error:  # Uma fonte com formato inesperado não derruba o módulo.
            checks.append(_check("Fonte profunda", "NÃO VERIFICADO", "Formato inesperado: " + type(error).__name__))
            continue
        findings += found
        checks += checked
        data.update(extra)
    for step in (lambda: play_protect(ctx), lambda: root_checks(ctx)):
        try:
            found, checked = step()
        except Exception as error:
            checks.append(_check("Fonte profunda", "NÃO VERIFICADO", "Formato inesperado: " + type(error).__name__))
            continue
        findings += found
        checks += checked
    verified = sum(c["status"] == "OK" for c in checks)
    status = "NÃO VERIFICADO" if not verified else "OK" if verified == len(checks) else "PARCIAL"
    requires = "root" if ctx.privilege.get("root") else "adb" if ctx.privilege.get("adb") else "none"
    return {"module": "M13", "requires": requires, "status": status,
            "reason": f"{verified}/{len(checks)} fontes profundas lidas (APK instalado, falhas, eventos, janelas, binários e configurações).",
            "findings": findings, "data": data, "checks": checks}
