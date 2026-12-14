"""Sondas profundas, consentidas e minimizadas para M7."""
import re
import shutil
import time

from .cheats import contextual_match
from .roblox import PACKAGE

# A identificação vem do cabeçalho do processo. A mera menção em uma pilha,
# mensagem de erro ou relatório de outro processo não vincula o registro ao jogo.
_FRAME = re.compile(r"^(?:native:\s*)?#\d{1,4}\s+pc\s+[a-fA-F0-9]+\s+(/\S+?\.so)(?=\s|$)")
_ADDRESS = r"[a-fA-F0-9]{1,16}(?:'[a-fA-F0-9]{8})?"
_TOMBSTONE = re.compile(rf"^(?:--->)?{_ADDRESS}-{_ADDRESS}\s+[r-][w-]x\s+"
                        r"[a-fA-F0-9]+\s+[a-fA-F0-9]+\s+(/\S+?\.so)(?=\s|$)")
_TOOL = re.compile(r"^lib(frida(?:[-_](?:agent|gadget|helper))?|lsposed|xposed(?:_art)?|"
                   r"riru|zygisk|lsplant|magisk|kernelsu|apatch)(?:[-_]\d+)?\.so$", re.I)
_KERNEL = {
    "falha do kernel": re.compile(r"\bkernel panic\b", re.I),
    "erro de verificação de boot": re.compile(r"\b(?:avb|vbmeta|dm-verity)\b.{0,96}\b(?:corrupt(?:ed|ion)?|failed|mismatch)\b", re.I),
    "negação SELinux do Roblox": re.compile(r'\bavc:\s*denied\b.{0,512}\bcomm="com\.roblox\.client"'),
}
_ROOT_MODULES = {
    "shamiko": "shamiko", "zygisk_lsposed": "lsposed", "lsposed": "lsposed",
    "riru": "riru", "hide_my_applist": "hide-my-applist",
    "playintegrityfix": "play-integrity-fix", "tricky_store": "tricky-store",
    "kernelsu": "kernelsu", "apatch": "apatch", "frida": "frida",
}
_OFFLINE_TOOLS = {
    "ALEAPP": ("aleapp.py", "aleapp"),
    "AndroidQF": ("androidqf", "androidqf.py"),
    "MVT Android": ("mvt-android",),
    "Battery Historian": ("battery-historian",),
    "Plaso": ("log2timeline", "log2timeline.py", "psort.py"),
    "ABX decoder": ("abx2xml",),
    "AVBTool": ("avbtool",),
    "SQLite": ("sqlite3",),
    "Autopsy": ("autopsy",),
    "Sleuth Kit": ("mmls", "fls"),
    "F2FS tools": ("dump.f2fs", "fsck.f2fs"),
    "EROFS utils": ("dump.erofs",),
    "Volatility": ("vol", "vol.py"),
    "JADX": ("jadx",),
    "APKTool": ("apktool",),
    "Androguard": ("androguard",),
    "MobSF": ("mobsf",),
}

_PREVIOUS_BOOT_PROJECTION = r'''PATH=/system/bin:/system/xbin; set -o pipefail; set -f
logcat -L -d -b main -b crash --uid="$1" -v brief 2>/dev/null | while IFS= read -r line; do
  case "$line" in
    *"Permission Denial"*|*"Permission denied"*|*"SecurityException"*) exit 2;;
    *"com.roblox.client "*|*"com.roblox.client:"*|*"com.roblox.client/"*)
      [ "$seen" = yes ] || echo observed
      seen=yes
      case "$line" in
        *libfrida-agent.so*|*libfrida-gadget.so*|*gum-js-loop*) echo frida;;
        *libxposed_art.so*|*liblsposed.so*) echo xposed;;
        *libzygisk.so*) echo zygisk;;
        *libriru.so*) echo riru;;
      esac;;
  esac
done'''

# O cabeçalho deve identificar o Roblox antes de qualquer quadro. Mesmo com
# root, o processo Python não recebe o texto livre de um relatório de falha.
_CRASH_PROJECTION = r'''PATH=/system/bin:/system/xbin; set -o pipefail; set -f
[ -f "$1" ] && [ ! -L "$1" ] && [ -s "$1" ] || exit 2
head -c 131072 "$1" | while IFS= read -r line; do
  [ "$finished" = yes ] && continue
  case "$line" in
    "Cmdline: "*|"Cmd line: "*|"Process: "*|"pid: "*" >>> "*" <<<")
      case "$line" in
        "Cmdline: com.roblox.client"|"Cmd line: com.roblox.client"|"Process: com.roblox.client"|"Process: com.roblox.client,"*|"pid: "*" >>> com.roblox.client <<<")
          [ "$active" = yes ] || echo ROBLOX
          active=yes;;
        *) finished=yes;;
      esac;;
    "----- end "*|"logcat:"*|"--------- beginning of "*|"--------- tail end of "*) finished=yes;;
    *".so"*) [ "$active" = yes ] || continue
      case "$line" in *" pc "*|*"r-x "*|*"rwx "*) printf '%s\n' "$line";; esac;;
  esac
done
exit $?'''

# A projeção fica no aparelho. Nem mesmo os nomes de rede e identificadores
# presentes na saída global de netstats devem chegar ao relatório ou ao Python.
_NETSTATS_PROJECTION = r'''PATH=/system/bin:/system/xbin; set -o pipefail; set -f
case "$1" in 1[0-9][0-9][0-9][0-9]) ;; *) exit 2;; esac
dumpsys netstats detail | sed -nE '
  /Permission [Dd]eni|SecurityException/{s/.*/denied/p;d;}
  /^[[:space:]]*UID stats:[[:space:]]*$/ {s/.*/begin/p;d;}
  /^[[:space:]]*[^:]*stats:[[:space:]]*$/ {s/.*/end/p;d;}
  /^[[:space:]]*ident=/ {
    /[[:space:]]uid='"$1"'[[:space:]]+set=(DEFAULT|FOREGROUND)[[:space:]]+tag=0x0[[:space:]]*$/ {s/.*/target/p;d;}
    s/.*/other/p;d;
  }
  /^[[:space:]]*(st|bucketStart)=[0-9]+[[:space:]]/ {
    /[[:space:]](rb|tb|rxBytes|txBytes)=[1-9][0-9]*([[:space:]]|$)/s/.*/bytes/p
  }' | while IFS= read -r item; do
  case "$item" in
    denied) exit 2;;
    begin) section=yes; active=no;;
    end) section=no; active=no;;
    target) active=$section;;
    other) active=no;;
    bytes) if [ "$active" = yes ] && [ "$seen" != yes ]; then echo observed; seen=yes; fi;;
  esac
done'''

_DIRS = (
    ("Tombstones", "/data/tombstones", r"tombstone_[0-9]{1,6}"),
    ("ANR", "/data/anr", r"(?:anr_[0-9_-]{1,64}|traces\.txt)"),
    ("DropBox", "/data/system/dropbox", r"data_app_(?:crash|native_crash|anr)@[0-9]{10,16}\.txt"),
)
_MODULES = "Módulos em /data/adb/modules"
_PSTORE = "Registros persistentes do kernel"
_PREVIOUS = "Logcat anterior do Roblox"
_TOOLS = "Utilitários opcionais no PATH"
_STATS = ("Processos recentes do Roblox", "Atividade do Roblox desde a última carga", "Atividade gráfica do Roblox")
_TRAFFIC = "Uso de rede registrado para o UID do Roblox"
_OPS = "Permissões especiais do Roblox"
_PROBES = (_MODULES, _PSTORE, *(name + " do Roblox" for name, _, _ in _DIRS), _PREVIOUS, *_STATS, _TRAFFIC, _OPS)


def _check(name, reason, capability="adb", observed=False):
    return {"name": name, "requires": capability, "status": "PARCIAL" if observed else "NÃO VERIFICADO",
            "reason": reason}


class _Reader:
    """As consultas profundas compartilham um orçamento de tempo."""
    def __init__(self, ctx):
        self.ctx = ctx
        self.caps = [cap for cap in ("root", "adb") if ctx.privilege.get(cap)]
        self.deadline = time.monotonic() + 24

    def read(self, argv, *, limit=16384, timeout=4):
        for cap in self.caps:
            left = self.deadline - time.monotonic()
            if left < 0.25:
                break
            result = self.ctx.run(argv, requires=cap, timeout=min(timeout, left), max_bytes=limit)
            if result.ok and not re.search(r"(?i)permission deni|securityexception|can't find service", result.text):
                return result.text, cap
        return None, self.caps[0]

    def names(self, directory):
        script = 'PATH=/system/bin; [ -d "$1" ] && [ ! -L "$1" ] && ls -1t "$1"'
        text, cap = self.read(["/system/bin/sh", "-c", script, "warp-list", directory], limit=65536)
        return (text.splitlines()[:128] if text is not None else []), cap


def _crash_libraries(text, entries, deadline):
    tools, aliases = set(), set()
    names = set()
    for line in text.splitlines()[1:]:
        line = line.strip()
        if len(line) > 2048:
            continue
        match = _FRAME.match(line) or _TOMBSTONE.match(line)
        if match:
            name = match[1].rsplit("/", 1)[-1]
            if re.fullmatch(r"[A-Za-z0-9_.+-]{1,120}\.so", name):
                names.add(name)
    for name in sorted(names)[:128]:
        if time.monotonic() >= deadline:
            break
        tool = _TOOL.fullmatch(name)
        if tool:
            tools.add(re.split("[-_]", tool[1].lower())[0])
            continue
        stem = name.removeprefix("lib").removesuffix(".so")
        # Exigir contexto além da extensão, inclusive para nomes genéricos como Delta.
        for entry in entries:
            if entry.get("categoria") in {"executor_mobile", "executor_pc"} and contextual_match(stem, entry):
                aliases.add(str(entry.get("id", "assinatura"))[:80])
                break
    return tools, aliases


def _available_offline_tools():
    # Só consulta presença pelo nome. Não executa ferramentas nem salva caminhos locais.
    return sorted(label for label, commands in _OFFLINE_TOOLS.items()
                  if any(shutil.which(command) for command in commands))


def _game_uid(reader):
    raw, _ = reader.read(["pm", "list", "packages", "--user", "0", "-U", PACKAGE])
    candidates = re.findall(r"(?m)^package:com\.roblox\.client[ \t]+uid:([0-9]{5})[ \t]*$", raw or "")
    if len(candidates) != 1 or not 10000 <= int(candidates[0]) <= 19999:
        return None
    uid = candidates[0]
    owners, _ = reader.read(["cmd", "package", "list", "packages", "--user", "0", "--uid", uid])
    # O AOSP também imprime o UID ao usar --uid. Alguns builds só imprimem o pacote.
    single_owner = rf"package:{re.escape(PACKAGE)}(?:[ \t]+uid:{uid})?"
    return uid if re.fullmatch(single_owner, (owners or "").strip()) else None


def _activity(reader, uid, data, checks):
    # Um registro de processo não dá a duração de uma sessão em primeiro plano.
    queries = (
        (_STATS[0], "procstats", ["--hours", "3"], r"(?m)^\s*\* com\.roblox\.client\s+/\s+(u0a\d+|\d+)\s+/"),
        (_STATS[1], "batterystats", ["--charged"], r"(?m)^[ \t]*Proc com\.roblox\.client:[ \t]*$"),
        (_STATS[2], "gfxinfo", [], r"(?m)^\*\* Graphics info for pid [0-9]+ \[com\.roblox\.client\] \*\*[ \t]*$"),
    )
    for title, service, options, regex in queries:
        if not uid:
            checks.append(_check(title, "UID exclusivo do Roblox no perfil principal indisponível."))
            continue
        text, cap = reader.read(["dumpsys", service, *options, PACKAGE], limit=262144)
        matches = re.finditer(regex, text or "")
        if any(service != "procstats" or match[1] in {uid, f"u0a{int(uid) - 10000}"} for match in matches):
            data[service] = {"processo_observado": True}
            checks.append(_check(title, "O Android registrou o processo do jogo. Isso não mede tempo de partida.", cap, True))
        else:
            checks.append(_check(title, "Registro do processo principal ausente ou em formato incompatível.", cap))


def _traffic(reader, uid, data, checks):
    if not uid:
        checks.append(_check(_TRAFFIC, "UID exclusivo do Roblox indisponível."))
        return
    text, cap = reader.read(["/system/bin/sh", "-c", _NETSTATS_PROJECTION, "warp-netstats", uid],
                            limit=128, timeout=4)
    if (text or "").strip() != "observed":
        checks.append(_check(_TRAFFIC, "Sem registro atribuível na amostra disponível.", cap))
        return
    data["netstats"] = {"atividade_observada": True}
    checks.append(_check(_TRAFFIC, "O UID atual teve tráfego registrado. O Android pode reutilizar UIDs. "
                         "Isso não identifica proxy ou partida.", cap, True))


def _appops(reader, uid, data, checks):
    if not uid:
        checks.append(_check(_OPS, "UID exclusivo do Roblox indisponível."))
        return
    modes = {}
    labels = {"SYSTEM_ALERT_WINDOW": "sobreposição", "REQUEST_INSTALL_PACKAGES": "instalação de apps"}
    for operation in labels:
        raw, cap = reader.read(["cmd", "appops", "get", "--user", "0", PACKAGE, operation],
                               limit=4096, timeout=2)
        values = set(re.findall(r"(?m)^[ \t]*" + operation +
                                r":[ \t]*(allow|deny|ignore|default|foreground)(?=[; \t\r\n]|$)", raw or ""))
        if len(values) == 1:
            modes[operation] = values.pop()
    if modes:
        data["appops"] = modes
    reason = (", ".join(f"{labels[k]} ({v})" for k, v in modes.items()) +
              ". A configuração não demonstra uso.") if modes else "Modos de permissão não disponíveis."
    checks.append(_check(_OPS, reason, cap, bool(modes)))


def _previous_log(reader, uid, data, checks):
    if not uid:
        checks.append(_check(_PREVIOUS, "Não foi possível confirmar o UID exclusivo do Roblox."))
        return
    response, cap = reader.read(["/system/bin/sh", "-c", _PREVIOUS_BOOT_PROJECTION, "warp-log", uid],
                                timeout=6, limit=4096)
    rows = set((response or "").splitlines())
    if "observed" not in rows:
        checks.append(_check(_PREVIOUS, "Sem linhas atribuíveis ao jogo no registro anterior.", cap))
        return
    markers = rows.intersection({"frida", "xposed", "zygisk", "riru"})
    if not reader.ctx.consent.get("frida_probe"):
        markers.discard("frida")
    data["marcadores_log_pre_reinicio"] = sorted(markers)
    checks.append(_check(_PREVIOUS, "Referências no log anterior do jogo — " +
                         (", ".join(sorted(markers)) or "nenhuma na amostra") +
                         ". O UID pode ter sido reutilizado após reinstalação.", cap, True))


def _kernel(reader, data, checks):
    names, cap = reader.names("/sys/fs/pstore")
    selected = [n for n in names if re.fullmatch(r"(?:console|dmesg)-ramoops(?:-[0-9]{1,3})?|last_kmsg", n)]
    markers, count = set(), 0
    # O pmsg contém registros de apps. Só o logcat com UID confirmado trata essa fonte.
    for name in selected[:4]:
        script = 'PATH=/system/bin; [ -f "$1" ] && [ ! -L "$1" ] && head -c 131072 "$1"'
        text, cap = reader.read(["/system/bin/sh", "-c", script, "warp-kernel", "/sys/fs/pstore/" + name],
                                limit=131072)
        if text and text.strip() and "\x00" not in text:
            count += 1
            markers.update(label for label, regex in _KERNEL.items() if regex.search(text))
    data["arquivos_kernel"] = count
    data["marcadores_kernel"] = sorted(markers)
    reason = (f"{count} registro(s) parciais. " + (", ".join(sorted(markers)) or "Sem marcador na amostra.") +
              " Não indica uso de cheat.") if count else "Nenhum registro do kernel disponível para análise."
    checks.append(_check(_PSTORE, reason, cap, count > 0))


def _modules(reader, data, checks):
    names, cap = reader.names("/data/adb/modules")
    markers = {_ROOT_MODULES[n.casefold()] for n in names if n.casefold() in _ROOT_MODULES}
    if not reader.ctx.consent.get("frida_probe"):
        markers.discard("frida")
    data["modulos_root_sinalizados"] = sorted(markers)
    reason = ("Nomes reconhecidos — " + (", ".join(sorted(markers)) or "nenhum na amostra") +
              ". A presença não comprova execução.") if names else "Sem entradas acessíveis no diretório."
    checks.append(_check(_MODULES, reason, cap, bool(names)))


def _crashes(reader, data, checks, findings):
    ctx = reader.ctx
    entries = ctx.signatures.get("entries", [])[:128]
    sources = {}
    data["falhas_por_fonte"] = {}
    for label, directory, pattern in _DIRS:
        names, cap = reader.names(directory)
        targets = [n for n in names if re.fullmatch(pattern, n)][:3]
        read = matched = 0
        for name in targets:
            text, cap = reader.read(["/system/bin/sh", "-c", _CRASH_PROJECTION, "warp-crash", directory + "/" + name],
                                    limit=131100)
            if text is None:
                continue
            read += 1
            if not text.startswith("ROBLOX\n"):
                continue
            matched += 1
            tools, aliases = _crash_libraries(text, entries, reader.deadline)
            if not ctx.consent.get("frida_probe"):
                tools.discard("frida")
            for kind, markers in (("ferramenta", tools), ("assinatura", aliases)):
                for marker in markers:
                    sources.setdefault((kind, marker), {})[label] = cap
        data["falhas_por_fonte"][label] = {"lidos": read, "roblox": matched}
        reason = (f"{read} registro(s) legíveis, {matched} com cabeçalho do Roblox. Apenas o início foi examinado."
                  if read else "Sem arquivos de texto compatíveis e legíveis dentro do limite de coleta.")
        checks.append(_check(label + " do Roblox", reason, cap, matched > 0))
    data["logs_do_roblox"] = sum(s["roblox"] for s in data["falhas_por_fonte"].values())
    for (kind, marker), origins in sorted(sources.items())[:16]:
        key = "signature_id" if kind == "assinatura" else "marcador"
        findings.append(ctx.finding("M7", "falha do Roblox", "Referência em falha do Roblox — " + marker,
            {key: marker, "local": "Android › " + ", ".join(origins), "fontes": list(origins),
             "limite": "Nome em pilha ou mapa de uma falha anterior. Pode ser diagnóstico legítimo e não prova uso atual."},
            "INDÍCIO", "artifact", next(iter(origins.values()))))


def collect(ctx):
    checks, findings = [], []
    data = {"status": "NÃO VERIFICADO"}
    if not getattr(ctx, "consent", {}).get("deep_android_logs"):
        return data, findings, [_check(name, "Consulta opcional recusada.", "none" if name == _TOOLS else "adb")
                                for name in (_TOOLS, *_PROBES)]
    utilities = _available_offline_tools()
    data["ferramentas_offline_disponiveis"] = utilities
    checks.append(_check(_TOOLS, "Nomes encontrados — " + ", ".join(utilities) + ". Uso não verificado."
                         if utilities else "Nenhum dos utilitários opcionais foi localizado.", "none", bool(utilities)))
    reader = _Reader(ctx)
    if not reader.caps:
        checks.extend(_check(name, "Requer acesso já autorizado por ADB ou root.") for name in _PROBES)
        return data, findings, checks

    uid = _game_uid(reader)
    _activity(reader, uid, data, checks)
    _modules(reader, data, checks)
    _kernel(reader, data, checks)
    _previous_log(reader, uid, data, checks)
    _crashes(reader, data, checks, findings)
    _appops(reader, uid, data, checks)
    _traffic(reader, uid, data, checks)
    if time.monotonic() >= reader.deadline:
        checks.append(_check("Limite de coleta", "Atingido o limite de 24 s das consultas adicionais."))
    if any(check["status"] == "PARCIAL" and check["name"] != _TOOLS for check in checks):
        data["status"] = "PARCIAL"
    return data, findings, checks
