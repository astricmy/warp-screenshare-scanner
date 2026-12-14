"""M7: metadados do processo e diagnósticos recentes do carregador do Roblox."""
import re
from collections import Counter
from pathlib import PurePosixPath
from .exit_history import collect_exit_history
from .roblox import PACKAGE, query, requirements
from .cheats import contextual_match


_MAP = re.compile(r"^[0-9a-fA-F]+-[0-9a-fA-F]+\s+([r-][w-][x-][ps])\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+:[0-9a-fA-F]+\s+\d+\s*(.*)$")
_MAP_LIMIT = 8192


def inspect_maps(text):
    counts = Counter()
    paths = set()
    lines = text.splitlines()
    for line in lines[:_MAP_LIMIT]:
        match = _MAP.fullmatch(line)
        if not match:
            counts["linhas_ilegíveis"] += 1
            continue
        flags, name = match.groups()
        counts["regiões"] += 1
        path = name.removesuffix(" (deleted)")
        if flags[2] == "x":
            counts["executáveis"] += 1
            jit_name = path.removeprefix("/memfd:").removeprefix("/dev/ashmem/").removeprefix("[anon:").removesuffix("]")
            if jit_name in {"jit-cache", "jit-code-cache", "jit-zygote-cache", "dalvik-jit-code-cache"}:
                counts["jit_reconhecido"] += 1
            elif path.startswith("/memfd:"):
                counts["memfd_executável"] += 1
            elif path.endswith(".so") and name.endswith(" (deleted)"):
                counts["biblioteca_executável_removida"] += 1
            elif flags[1] == "w" and (not path or path.startswith(("[anon:", "[anon_shmem:"))):
                counts["anônima_gravável_executável"] += 1
        if path.startswith("/") and not path.startswith("/memfd:") and path.endswith(".so"):
            # /data/app contém bibliotecas legítimas, inclusive splits; sem cert não acusar.
            if not path.startswith(("/system/", "/apex/", "/vendor/", "/product/", "/system_ext/", "/data/app/")) and not path.startswith(("/data/user/0/" + PACKAGE + "/", "/data/data/" + PACKAGE + "/")):
                paths.add(path)
    incomplete = len(lines) > _MAP_LIMIT or bool(counts["linhas_ilegíveis"]) or len(paths) > 64
    return sorted(paths)[:64], counts, incomplete


def parse_maps(text):
    return inspect_maps(text)[0]


def executor_maps(text, entries):
    """Procura aliases somente em mapeamentos executáveis do processo Roblox validado."""
    rows = {}
    for line in text.splitlines()[:_MAP_LIMIT]:
        match = _MAP.fullmatch(line)
        if not match:
            continue
        flags, raw_path = match.groups()
        path = raw_path.removesuffix(" (deleted)")
        if flags[2] != "x" or not path.endswith(".so"):
            continue
        for entry in entries:
            if entry.get("categoria") not in {"executor_mobile", "executor_pc"}:
                continue
            aliases = [entry.get("nome", "")] + entry.get("rotulos", []) + entry.get("pastas", [])
            library = PurePosixPath(path).name.casefold()
            compact_library = re.sub(r"[^a-z0-9]+", "", library)
            direct_library = any(isinstance(alias, str) and len(re.sub(r"[^a-z0-9]+", "", alias.casefold())) >= 3 and
                                 re.sub(r"[^a-z0-9]+", "", alias.casefold()) in compact_library
                                 for alias in aliases)
            if contextual_match(path, entry) or direct_library:
                key = (entry.get("id", "assinatura"), PurePosixPath(path).name)
                rows[key] = {"signature_id": key[0], "biblioteca": key[1],
                             "local": "Android › Roblox › mapas executáveis",
                             "limite": "Nome de biblioteca é indicativo e pode ser imitado; nenhuma prova de execução ou autoria."}
                break
    return [rows[key] for key in sorted(rows)][:12]


def kernel_module_inventory(ctx):
    """Lê apenas os nomes de módulos listados pelo kernel; não lê RAM nem dmesg."""
    check = {"name": "Módulos carregados do kernel", "requires": "root", "status": "NÃO VERIFICADO",
             "reason": "Consulta requer root ou ADB com permissão para ler /proc/modules."}
    if not ctx.consent.get("kernel_inventory"):
        check["reason"] = "Consulta opcional dos nomes de módulos do kernel não autorizada."
        return {"status": check["status"], "count": None, "marcadores": []}, [], check
    if not (ctx.privilege.get("root") or ctx.privilege.get("adb")):
        return {"status": check["status"], "count": None, "marcadores": []}, [], check
    result, capability, _ = query(ctx, ["cat", "/proc/modules"], timeout=4, max_bytes=65536)
    if not result or not result.ok:
        check["requires"] = "root" if ctx.privilege.get("root") else "adb"
        check["reason"] = "Acesso negado ou formato indisponível; /proc/modules não foi lido."
        return {"status": check["status"], "count": None, "marcadores": []}, [], check
    modules = []
    for line in result.text.splitlines():
        match = re.match(r"^([A-Za-z0-9_-]{1,128})\s+\d+\s+\d+\s+", line)
        if match:
            modules.append(match[1])
    if not modules and result.text.strip():
        check.update(requires=capability, status="PARCIAL", reason="Resposta de /proc/modules sem formato reconhecido.")
        return {"status": check["status"], "count": None, "marcadores": []}, [], check
    marker_re = re.compile(r"(?i)(?:roblox|delta|arceus|hydrogen|fluxus|codex|frida|xposed|executor|inject)")
    markers = sorted(name for name in modules if marker_re.search(name))[:16]
    findings = [ctx.finding("M7", "kernel", "Nome indicativo em módulo do kernel", {
        "module": name, "local": "Kernel Android › /proc/modules",
        "limite": "Módulos nomeados podem ser legítimos ou imitados; não comprovam cheat. Módulos embutidos/ocultos podem não aparecer."},
        "INDÍCIO", "artifact", capability) for name in markers]
    check.update(requires=capability, status="OK", reason=f"Lista legível; {len(modules)} módulo(s) carregado(s) enumerado(s). Só nomes foram examinados, sem leitura de memória ou logs do kernel.")
    return {"status": "OK", "count": len(modules), "marcadores": markers}, findings, check


def _proc_metadata(ctx, pid, name, max_bytes):
    # Mantém o diretório do processo aberto e confere o pacote antes da leitura.
    # Se o PID for reutilizado, o diretório antigo deixa de fornecer os metadados.
    script = ('cd "/proc/$1" && [ "$(tr \'\\000\' \'\\n\' <cmdline | head -n 1)" = "$2" ] && '
              f'head -n {_MAP_LIMIT + 1} "$3"')
    return query(ctx, ["sh", "-c", script, "warp-proc", pid, PACKAGE, name], timeout=5, max_bytes=max_bytes)


_TOOL_LIBRARY = re.compile(r"(?<![\w.-])(libfrida-gadget(?:-[a-z0-9_-]+)?\.so|libxposed_art\.so)(?![\w.-])", re.I)
_LINKER_LINE = re.compile(r"^[WEF]/(?:linker|linker64)\s*:\s*(.*)$")
_FRIDA_MARKER = re.compile(r"(?i)(frida-server|frida-helper|frida-agent|frida-gadget|libfrida(?:[-_][a-z0-9_-]+)?\.so|gum-js-loop|gum-js)")


def frida_mapped_libraries(text):
    """Retém apenas marcadores conhecidos em mapas executáveis do Roblox."""
    markers = set()
    for line in text.splitlines()[:_MAP_LIMIT]:
        match = _MAP.fullmatch(line)
        if not match or match.group(1)[2] != "x":
            continue
        marker = _FRIDA_MARKER.search(match.group(2).removesuffix(" (deleted)"))
        if marker:
            markers.add(marker[1].lower())
    return sorted(markers)[:12]


def frida_probe(ctx, pids, mapped=()):
    """Sonda opt-in, somente leitura; filtra localmente processos, sockets e logcat."""
    data = {"process_markers": [], "socket_markers": [], "mapped_markers": list(mapped)[:12],
            "roblox_log_markers": [], "status": "NÃO VERIFICADO"}
    checks = []
    findings = []
    if not ctx.consent.get("frida_probe"):
        reason = "Sonda opcional de Frida não autorizada; nenhum comando foi executado."
        return data, findings, [{"name": "Indicadores de Frida", "requires": "none", "status": "NÃO VERIFICADO", "reason": reason}]
    if not (ctx.privilege.get("root") or ctx.privilege.get("adb")):
        reason = "Requer ADB local pareado ou root para limitar a leitura ao processo do Roblox."
        return data, findings, [{"name": "Indicadores de Frida", "requires": "adb", "status": "NÃO VERIFICADO", "reason": reason}]

    process_result, process_cap, _ = query(ctx, ["ps", "-A", "-o", "PID,NAME"], timeout=5, max_bytes=65536)
    process_names = set()
    if process_result and process_result.ok:
        for line in process_result.text.splitlines()[1:]:
            row = re.match(r"^\s*\d+\s+([A-Za-z0-9_.:/+-]{1,128})\s*$", line)
            if row:
                marker = _FRIDA_MARKER.search(row[1])
                if marker and marker[1].lower() in {"frida-server", "frida-helper", "frida-agent"}:
                    process_names.add(marker[1].lower())
        data["process_markers"] = sorted(process_names)
    checks.append({"name": "Nomes de processos de instrumentação", "requires": process_cap,
                   "status": "PARCIAL" if process_result and process_result.ok else "NÃO VERIFICADO",
                   "reason": "A lista completa foi examinada localmente; somente nomes exatos conhecidos entram no relatório." if process_result and process_result.ok else "Lista de processos negada ou indisponível."})

    socket_result, socket_cap, _ = query(ctx, ["cat", "/proc/net/unix"], timeout=4, max_bytes=65536)
    socket_markers = set()
    if socket_result and socket_result.ok:
        for line in socket_result.text.splitlines()[1:]:
            marker = _FRIDA_MARKER.search(line)
            if marker:
                socket_markers.add(marker[1].lower())
        data["socket_markers"] = sorted(socket_markers)[:12]
    checks.append({"name": "Sockets nomeados em /proc/net/unix", "requires": socket_cap,
                   "status": "PARCIAL" if socket_result and socket_result.ok else "NÃO VERIFICADO",
                   "reason": "O conteúdo foi filtrado localmente; caminhos e nomes de sockets completos não são retidos." if socket_result and socket_result.ok else "Arquivo de sockets negado ou indisponível."})

    log_markers = set()
    visible = 0
    remaining_lines = 250
    if pids:
        for pid in pids[:4]:
            if remaining_lines <= 0:
                break
            status, _, _ = _proc_metadata(ctx, pid, "status", 16384)
            if not status or not status.ok:
                continue
            for capability in ("root", "adb"):
                if not ctx.privilege.get(capability):
                    continue
                sample = ctx.run(["logcat", "-d", "-t", str(remaining_lines), "--pid=" + pid, "-v", "brief"],
                                 requires=capability, timeout=5, max_bytes=65536)
                if not sample.ok:
                    continue
                lines = sample.text.splitlines()[:remaining_lines]
                visible += len(lines)
                remaining_lines -= len(lines)
                for line in lines:
                    marker = _FRIDA_MARKER.search(line)
                    if marker:
                        log_markers.add(marker[1].lower())
                break
    data["roblox_log_markers"] = sorted(log_markers)[:12]
    checks.append({"name": "Logcat recente filtrado ao PID do Roblox", "requires": "adb",
                   "status": "PARCIAL" if visible else "NÃO VERIFICADO",
                   "reason": f"{visible} linhas no máximo de 4 processos foram filtradas no aparelho; somente contagens de marcadores são retidas." if visible else "Roblox fechado, logcat negado ou filtro por PID indisponível."})

    observed = {}
    for source, names in (("processo", process_names), ("socket", socket_markers),
                          ("mapa executável do Roblox", set(mapped)), ("logcat filtrado do Roblox", log_markers)):
        for name in names:
            observed.setdefault(name, set()).add(source)
    for name, sources in sorted(observed.items()):
        findings.append(ctx.finding("M7", "Frida", "Marcador de instrumentação compatível com Frida observado", {
            "marcador": name, "fontes": sorted(sources),
            "limite": "Nome ou linha pode ser imitado; não comprova injeção, uso de cheat ou execução bem-sucedida."},
            "INDÍCIO", "artifact"))
    any_source_read = bool((process_result and process_result.ok) or (socket_result and socket_result.ok) or visible or mapped)
    data["status"] = "PARCIAL" if any_source_read else "NÃO VERIFICADO"
    checks.append({"name": "Resumo da sonda Frida", "requires": "adb",
                   "status": data["status"],
                   "reason": "Sonda somente de nomes e marcadores; ausência de marcador não exclui Frida renomeado ou oculto." if any_source_read else "Nenhuma fonte autorizada ficou legível; resultado não verificado."})
    return data, findings, checks


def linker_diagnostics(ctx, pids):
    check = {"name": "Log recente do carregador de bibliotecas do Roblox",
             "requires": "adb", "status": "NÃO VERIFICADO"}
    if not ctx.consent.get("runtime_logs"):
        return [], dict(check, reason="Leitura opcional do log desativada.")
    if not pids:
        return [], dict(check, reason="Processo do Roblox indisponível.")
    result, _, _ = query(ctx, ["pm", "list", "packages", "-U", PACKAGE], timeout=4, max_bytes=4096)
    uid = re.search(r"(?m)^package:com\.roblox\.client\s+uid:([0-9]+)[ \t]*$", result.text) if result.ok else None
    if not uid:
        return [], dict(check, reason="O Android não expôs o UID do Roblox para filtrar o log.")
    observed = {}
    visible = 0
    for pid in pids:
        argv = ["logcat", "-b", "main", "-d", "-t", "400", "--uid=" + uid[1], "--pid=" + pid,
                "-v", "tag", "linker:W", "linker64:W", "*:S"]
        # Fallback para Termux comum não teria visibilidade do log de outro UID.
        for capability in ("root", "adb"):
            if not ctx.privilege.get(capability):
                continue
            sample = ctx.run(argv, requires=capability, timeout=4, max_bytes=65536)
            if not sample.ok:
                continue
            for line in sample.text.splitlines():
                diagnostic = _LINKER_LINE.match(line)
                if diagnostic:
                    visible += 1
                    for match in _TOOL_LIBRARY.finditer(diagnostic[1]):
                        observed[match[1].lower()] = capability
            break
    findings = [ctx.finding("M7", "log do Roblox", "Carregador do Roblox mencionou biblioteca de instrumentação",
                            {"biblioteca": lib, "local": "Android › logcat › Roblox › linker",
                             "limite": "Um aviso pode indicar tentativa de carga que falhou."},
                            "INFORMATIVO", "artifact", capability) for lib, capability in sorted(observed.items())]
    check["status"] = "PARCIAL" if visible else "NÃO VERIFICADO"
    check["reason"] = (f"{visible} linhas de diagnóstico visíveis na amostra recente." if visible else
                       "Sem diagnósticos visíveis na amostra ou acesso indisponível.")
    return findings, check


# Funções globais que o Roblox não expõe e que todo executor registra no Luau.
# Scripts anti-exploit de jogos citam algumas para testar; um executor carregado
# registra dezenas ao mesmo tempo. O limiar usa essa diferença.
EXECUTOR_API = ("identifyexecutor", "getexecutorname", "hookmetamethod", "hookfunction", "getrawmetatable",
                "setrawmetatable", "getgenv", "getrenv", "getsenv", "getgc", "getconnections",
                "firetouchinterest", "fireclickdetector", "fireproximityprompt", "checkcaller", "newcclosure",
                "islclosure", "iscclosure", "getnamecallmethod", "setnamecallmethod", "queue_on_teleport",
                "getcallingscript", "getscriptbytecode", "setthreadidentity", "getthreadidentity", "cloneref",
                "gethui", "getcustomasset", "isexecutorclosure", "setclipboard", "getscriptclosure", "setreadonly")
MEMORY_STRONG = 12
MEMORY_HINT = 6
MEMORY_BUDGET = 192 * 1024 * 1024
# mksh (sh do Android) usa inteiros de 32 bits: os endereços são convertidos em
# páginas no Python e a shell só repassa números ao dd.
_MEMORY_SCAN = r'''PATH=/system/bin:/system/xbin
pid=$1; pattern=$2; shift 2
export LC_ALL=C
[ -r "/proc/$pid/maps" ] || exit 2
if echo x | grep -a x >/dev/null 2>&1; then text=-a; else text=; fi
[ "$(tr '\000' '\n' <"/proc/$pid/cmdline" | head -n 1)" = com.roblox.client ] || exit 3
for region in "$@"; do
  echo WARPREGION
  dd if="/proc/$pid/mem" bs=4096 skip="${region%:*}" count="${region#*:}" 2>/dev/null
done | grep $text -o -w -E "WARPREGION|$pattern" | sort | uniq -c'''


def memory_regions(maps_text, budget=MEMORY_BUDGET, limit=1500):
    """Regiões de dados graváveis (heap e anônimas) em páginas, dentro do orçamento.

    Strings do Luau ficam em alocações pequenas do alocador nativo: essas regiões
    entram primeiro, depois o restante das anônimas.
    """
    regions, total = [], 0
    lines = maps_text.splitlines()[:_MAP_LIMIT]
    allocator = re.compile(r"\[(?:heap|anon:(?:scudo:primary|scudo:secondary|libc_malloc|jemalloc))")
    lines.sort(key=lambda line: 0 if allocator.search(line) else 1)
    for line in lines:
        row = re.match(r"^([0-9a-fA-F]+)-([0-9a-fA-F]+)\s+(rw[-p]?[ps])\s+\S+\s+\S+\s+\d+\s*(.*)$", line)
        if not row:
            continue
        name = row[4].strip()
        if name and name != "[heap]" and not name.startswith("[anon:"):
            continue
        start, end = int(row[1], 16), int(row[2], 16)
        size = end - start
        if size <= 0 or size > 32 * 1024 * 1024 or start % 4096:
            continue
        if total + size > budget or len(regions) >= limit:
            break
        total += size
        regions.append(f"{start // 4096}:{size // 4096}")
    return regions, total


def parse_memory_counts(text):
    counts = {}
    for line in text.splitlines():
        row = re.fullmatch(r"\s*([0-9]{1,9})\s+([A-Za-z_]{3,40})\s*", line)
        if row:
            counts[row[2]] = int(row[1])
    regions = counts.pop("WARPREGION", 0)
    found = {name: counts[name] for name in EXECUTOR_API if name in counts}
    return regions, found


def memory_scan(ctx, pid, maps_text=""):
    """Procura nomes da API de executores na RAM do Roblox (root + consentimento)."""
    check = {"name": "Varredura da memória do Roblox", "requires": "root", "status": "NÃO VERIFICADO"}
    if not ctx.consent.get("memory_scan"):
        return [], dict(check, reason="Varredura de memória não autorizada.")
    if not ctx.privilege.get("root"):
        return [], dict(check, reason="Requer root: o Android só permite ler a memória de outro app com uid 0.")
    regions, planned = memory_regions(maps_text)
    if not regions:
        return [], dict(check, reason="Mapa de memória do processo indisponível para planejar a leitura.")
    result = ctx.run(["/system/bin/sh", "-c", _MEMORY_SCAN, "warp-mem", pid, "|".join(EXECUTOR_API), *regions],
                     requires="root", timeout=45, max_bytes=16384)
    if not result.ok:
        return [], dict(check, reason="Leitura negada, processo encerrado ou tempo esgotado.")
    regions, found = parse_memory_counts(result.text)
    if not regions:
        return [], dict(check, reason="Nenhuma região de dados legível.")
    findings = []
    distinct = len(found)
    if distinct >= MEMORY_HINT:
        strong = distinct >= MEMORY_STRONG
        findings.append(ctx.finding("M7", "memória", "API de executor carregada na memória do Roblox" if strong else
                                    "Nomes de funções de executor na memória do Roblox",
            {"funcoes": sorted(found)[:32], "funcoes_distintas": distinct, "regioes_lidas": regions,
             "local": "Android › Roblox › memória de dados (heap)",
             "limite": f"O Roblox não registra essas funções. Scripts anti-exploit de jogos citam poucas; a partir de "
                       f"{MEMORY_STRONG} distintas o padrão é de executor injetado. Só nomes e contagens são guardados."},
            "PROVÁVEL" if strong else "INDÍCIO", "memory_executor" if strong else "hint", "root"))
    return findings, dict(check, status="OK", reason=f"{regions} regiões de dados lidas ({planned // 1048576} MiB); "
                                                     f"{distinct} função(ões) de executor distintas encontradas.")


def parse_meminfo(text, pids):
    """Aceita apenas o resumo do processo principal identificado pelo Android."""
    result = []
    blocks = re.split(r"(?m)^[ \t]*\*\* MEMINFO in pid ", text)[1:]
    for block in blocks:
        header = re.match(r"([0-9]{1,7}) \[com\.roblox\.client\] \*\*[ \t]*\r?\n", block)
        if not header or not 0 < int(header[1]) <= 4194304 or (pids and header[1] not in pids):
            continue
        values = {k: int(v) for k, v in re.findall(r"\bTOTAL (PSS|RSS):[ \t]+(\d{1,10})\b", block)}
        if values:
            result.append(values)
    return result if len(result) == 1 else []


def memory_summary(module):
    data = module.get("data") or {}
    if "roblox_running" not in data:
        return "Sem leitura. Verifique o acesso por ADB ou root."
    if not data["roblox_running"] and not data.get("meminfo_kib"):
        return "Processo não localizado. Deixe o Roblox aberto."
    rollup = data.get("smaps_rollup_kib", [])
    fallback = data.get("meminfo_kib", [])
    rss = data.get("ram_residente_kib") or [v["Rss"] for v in rollup if "Rss" in v] or [v["RSS"] for v in fallback if "RSS" in v]
    pss = [v["Pss"] for v in rollup if "Pss" in v] or [v["PSS"] for v in fallback if "PSS" in v]
    parts = [f"{key} {max(samples)/1024:.1f} MiB" for key, samples in (("RSS", rss), ("PSS", pss)) if samples]
    maps = data.get("mapas_observados", {})
    parts.append(f"{maps['regiões']} regiões, {maps.get('executáveis', 0)} executáveis"
                 if maps.get("regiões") else "mapas indisponíveis")
    if not rss and not pss and not maps.get("regiões"):
        return "Android não forneceu métricas nem mapas."
    if fallback:
        parts.append("via meminfo")
    return " · ".join(parts)


def collect(ctx):
    # Consultar primeiro o processo atual. Fontes persistentes podem demorar
    # ou estar indisponíveis sem invalidar os dados já coletados.
    result = _collect_live(ctx)
    data = result["data"]
    pids = data.pop("_pids", [])
    if "roblox_running" in data and (not data["ram_residente_kib"] or not any("Pss" in v for v in data["smaps_rollup_kib"])):
        raw, cap, _ = query(ctx, ["dumpsys", "meminfo", "-s", PACKAGE], timeout=5, max_bytes=131072)
        metrics = parse_meminfo(raw.text, pids) if raw.ok else []
        data["meminfo_kib"] = metrics
        result["checks"].append({"name": "RAM pelo serviço do Android", "requires": cap,
            "status": "PARCIAL" if metrics else "NÃO VERIFICADO",
            "reason": "Resumo do processo confirmado. Não inclui mapas." if metrics else "Resumo do processo indisponível."})
        if metrics:
            data["roblox_running"] = True
            result["status"] = "PARCIAL"
    data["resumo_memoria"] = memory_summary(result)
    from .forensics import collect as collect_deep_artifacts
    try:
        deep, findings, checks = collect_deep_artifacts(ctx)
    except (OSError, ValueError, TypeError, RuntimeError, KeyError, TimeoutError):
        deep = {"status": "NÃO VERIFICADO"}
        findings = []
        checks = [{"name": "Registros adicionais do Android", "requires": "adb",
                   "status": deep["status"], "reason": "Consulta interrompida. Os dados do processo atual foram mantidos."}]
    result["data"]["deep_artifacts"] = deep
    result["checks"].extend(checks)
    result["findings"].extend(findings)
    if deep["status"] == "PARCIAL" and result["status"] == "NÃO VERIFICADO":
        result["status"] = "PARCIAL"
    return result


def _collect_live(ctx):
    required = requirements(ctx)
    findings, checks = [], []
    kernel_data, kernel_findings, kernel_check = kernel_module_inventory(ctx)
    findings.extend(kernel_findings)
    checks.append(kernel_check)
    if required == "none":
        checks.append({"name": "Processos Roblox", "requires": "adb", "status": "NÃO VERIFICADO", "reason": "Requer ADB local pareado ou root; deixe o Roblox aberto em segundo plano."})
        frida_data, frida_findings, frida_checks = frida_probe(ctx, [])
        findings.extend(frida_findings)
        checks.extend(frida_checks)
        return {"module": "M7", "requires": "adb", "status": "PARCIAL" if kernel_check["status"] == "OK" else "NÃO VERIFICADO", "reason": "Sem ADB/root, processos Roblox e módulos do kernel ficam inacessíveis.", "findings": findings, "data": {"kernel_modules": kernel_data, "frida": frida_data}, "checks": checks}
    exit_events, exit_check = collect_exit_history(ctx)
    checks.append(exit_check)
    result, cap, failures = query(ctx, ["pidof", PACKAGE], timeout=4, max_bytes=4096)
    pids = result.text.split() if result and result.ok else []
    all_pids = list(dict.fromkeys(pid for pid in pids if re.fullmatch(r"[0-9]{1,7}", pid) and 0 < int(pid) <= 4194304))
    pids = all_pids[:4]
    completed = 0
    resident_kib = []
    memory_totals = []
    map_counts = Counter()
    mapped_executors = []
    mapped_frida = set()
    maps_read = 0
    maps_incomplete = False
    main_maps = ""
    for pid in pids:
        status, status_cap, failed = _proc_metadata(ctx, pid, "status", 16384)
        if status and status.ok:
            rss = re.search(r"(?m)^VmRSS:[ \t]+(\d+)[ \t]+kB$", status.text)
            if rss:
                resident_kib.append(int(rss[1]))
            tracer = re.search(r"(?m)^TracerPid:\s*(\d+)", status.text)
            if tracer:
                completed += 1
                if int(tracer.group(1)):
                    findings.append(ctx.finding("M7", "instrumentação", "Roblox tem um processo rastreador conectado", {"TracerPid": int(tracer.group(1)), "limite": "Pode ser depuração legítima; não é prova de cheat."}, "INDÍCIO", "hint", status_cap))
        rollup, _, _ = _proc_metadata(ctx, pid, "smaps_rollup", 16384)
        if rollup.ok:
            values = {key: int(value) for key, value in re.findall(
                r"(?m)^(Rss|Pss|Anonymous|Swap):[ \t]+(\d+)[ \t]+kB$", rollup.text)}
            if values:
                memory_totals.append(values)
        maps, maps_cap, failed = _proc_metadata(ctx, pid, "maps", 2 * 1024 * 1024)
        if maps and maps.ok and pid == pids[0]:
            main_maps = maps.text
        if maps and maps.ok:
            paths, observed, incomplete = inspect_maps(maps.text)
            mapped_executors.extend(executor_maps(maps.text, getattr(ctx, "signatures", {}).get("entries", [])))
            if ctx.consent.get("frida_probe"):
                mapped_frida.update(frida_mapped_libraries(maps.text))
            maps_incomplete |= incomplete
            if observed["regiões"]:
                completed += 1
                maps_read += 1
            map_counts.update(observed)
            for path in paths:
                findings.append(ctx.finding("M7", "biblioteca", "Biblioteca carregada fora dos diretórios usuais", {"path": path, "limite": "Caminho incomum exige validação; não identifica conteúdo nem origem."}, "INDÍCIO", "hint", maps_cap))
            for key, label in (("memfd_executável", "Região executável em arquivo de memória"),
                               ("biblioteca_executável_removida", "Biblioteca executável mapeada após remoção do arquivo"),
                               ("anônima_gravável_executável", "Região anônima gravável e executável")):
                if observed[key]:
                    findings.append(ctx.finding("M7", "mapa de memória", label,
                        {"local": "Android › Roblox › mapa de memória", "regiões": observed[key],
                         "limite": "Fotografia dos mapeamentos. Compilação dinâmica e atualizações também podem gerar essas regiões."},
                        "INFORMATIVO", "artifact", maps_cap))
    seen_mapped = set()
    for item in mapped_executors:
        key = (item["signature_id"], item["biblioteca"])
        if key in seen_mapped:
            continue
        seen_mapped.add(key)
        findings.append(ctx.finding("M7", "biblioteca de executor", "Alias de executor em biblioteca executável do processo Roblox", item,
                                    "INDÍCIO", "artifact", required))
    maps_status = "NÃO VERIFICADO"
    if maps_read:
        maps_status = "OK" if maps_read == len(all_pids) and not maps_incomplete else "PARCIAL"
    checks.append({"name": "Mapas de memória do Roblox", "requires": required, "status": maps_status,
                   "reason": f"{maps_read}/{len(all_pids)} processos com mapas legíveis; {map_counts['regiões']} regiões interpretadas. Limite de 4 processos, {_MAP_LIMIT} linhas e 2 MiB por processo."})
    checks.append({"name": "Aliases em bibliotecas executáveis do Roblox", "requires": required,
                   "status": maps_status,
                   "reason": f"{len(seen_mapped)} nome(s) de biblioteca coincidiram com a base, se houver. Nome é evidência fraca e não demonstra injeção."})
    checks.append({"name": "Memória proporcional e anônima do Roblox", "requires": required,
                   "status": "OK" if memory_totals and len(memory_totals) == len(all_pids) and all(len(v) == 4 for v in memory_totals) else "PARCIAL" if memory_totals else "NÃO VERIFICADO",
                   "reason": f"smaps_rollup de {len(memory_totals)}/{len(all_pids)} processos observado; métricas disponíveis em KiB no JSON."})
    checks.append({"name": "TracerPid e bibliotecas do Roblox", "requires": "adb", "status": "PARCIAL" if completed else "NÃO VERIFICADO", "reason": "Leitura limitada a metadados; caminhos incomuns não comprovam injeção." if pids else "Roblox fechado ou pidof indisponível; abrir em segundo plano e repetir."})
    diagnostics, coverage = linker_diagnostics(ctx, pids)
    findings.extend(diagnostics)
    checks.append(coverage)
    checks.append({"name": "RAM residente dos processos Roblox", "requires": required,
                   "status": "OK" if pids and len(resident_kib) == len(pids) else "PARCIAL" if resident_kib else "NÃO VERIFICADO",
                   "reason": "VmRSS por processo em KiB: " + ", ".join(map(str, resident_kib)) if resident_kib else "VmRSS indisponível."})
    memory_findings, memory_check = memory_scan(ctx, pids[0], main_maps) if pids else ([], {
        "name": "Varredura da memória do Roblox", "requires": "root", "status": "NÃO VERIFICADO",
        "reason": "Roblox fechado: deixe o jogo aberto em segundo plano."})
    findings.extend(memory_findings)
    checks.append(memory_check)
    frida_data, frida_findings, frida_checks = frida_probe(ctx, pids, mapped_frida)
    findings.extend(frida_findings)
    checks.extend(frida_checks)
    checks.append({"name": "Portas e processos renomeados", "requires": "root", "status": "NÃO VERIFICADO", "reason": "Não varre conexões nem lista todos os processos; nomes podem ser ocultados."})
    partial = completed or resident_kib or memory_totals or kernel_check["status"] == "OK" or coverage["status"] == "PARCIAL" or exit_check["status"] in ("OK", "PARCIAL") or frida_data["status"] == "PARCIAL" or findings
    return {"module": "M7", "requires": "adb", "status": "PARCIAL" if partial else "NÃO VERIFICADO", "reason": "Metadados do Roblox e sondas opcionais de Frida/kernel; fontes profundas retêm somente marcadores filtrados.", "findings": findings, "data": {"_pids": pids, "roblox_running": bool(pids), "completed_queries": completed, "ram_residente_kib": resident_kib, "smaps_rollup_kib": memory_totals, "mapas_observados": dict(map_counts), "bibliotecas_com_alias": len(seen_mapped), "frida": frida_data, "kernel_modules": kernel_data, "encerramentos_android": exit_events}, "checks": checks}
