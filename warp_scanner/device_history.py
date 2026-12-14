"""M9. Marcos do Android e uso observado do Roblox em uma janela móvel de 72 h."""
import datetime as dt
import re
import time

from .roblox import PACKAGE, package_info, parse_install_time, query

HOUR_MS = 3_600_000
WINDOW_MS = 72 * HOUR_MS
# Programa fixo, sem interpolação. O Android filtra pelo pacote. O sh projeta
# somente datas, transições e instanceId do perfil principal (mesmo armazenamento do scanner).
# Não persiste ID de atividade, classe, nomes de outros apps nem linhas brutas.
EVENT_PROJECTION = r'''PATH=/system/bin:/system/xbin; set -o pipefail; set -f
dumpsys usagestats -c com.roblox.client | while IFS= read -r line; do
  [ "$finished" = 1 ] && continue
  case "$line" in
    *"Permission Denial"*|*"Permission denied"*|*"SecurityException"*) exit 2;;
    *user=*)
      if [ "$active" = 1 ]; then finished=1; continue; fi
      set -- $line
      owner=0
      [ "$1" = user=0 ] && owner=1
      ;;
    *"hour events ("*"beginTime="*"endTime="*)
      [ "$owner" = 1 ] || continue
      if [ "$active" = 1 ]; then finished=1; continue; fi
      active=1
      b= e=
      range=${line#*beginTime=}
      set -- $range
      b=$1
      for f in $range; do case "$f" in endTime=*) e=$f;; esac; done
      printf 'R %s %s\n' "$b" "${e#endTime=}" | tr -d ')'
      ;;
    *"In-memory "*) if [ "$active" = 1 ]; then finished=1; continue; fi ;;
    *"package=com.roblox.client "*)
      [ "$active" = 1 ] || continue
      t= k= i= p=
      for f in $line; do case "$f" in time=*) t=${f#time=};; type=*) k=${f#type=};; package=*) p=${f#package=};; instanceId=*) i=${f#instanceId=};; esac; done
      [ "$p" = com.roblox.client ] || continue
      case "$k" in MOVE_TO_FOREGROUND|MOVE_TO_BACKGROUND) [ -n "$i" ] || i=0;; esac
      case "$k" in ACTIVITY_RESUMED|ACTIVITY_PAUSED|ACTIVITY_STOPPED|MOVE_TO_FOREGROUND|MOVE_TO_BACKGROUND) printf 'E %s %s %s\n' "$t" "$k" "$i";; esac
      ;;
  esac
done'''

# O Android atribui os eventos globais ao pacote "android". O segundo filtro
# rejeita outros pacotes e perfis, inclusive se o fabricante ignorar o primeiro.
BOOT_EVENT_PROJECTION = r'''PATH=/system/bin:/system/xbin; set -o pipefail; set -f
dumpsys usagestats -c android | while IFS= read -r line; do
  case "$line" in
    *"Permission Denial"*|*"Permission denied"*|*"SecurityException"*) exit 2;;
    *user=*) set -- $line; active=0; owner=0; [ "$1" = user=0 ] && owner=1;;
    *"hour events ("*"beginTime="*"endTime="*) active=$owner;;
    *"In-memory "*) active=0;;
    *time=*type=*package=android*)
      [ "$active" = 1 ] || continue
      set -- $line
      [ "$3" = package=android ] || continue
      case "$2" in
        type=DEVICE_SHUTDOWN|type=26|type=UNKNOWN_TYPE_26) kind=SHUTDOWN;;
        type=DEVICE_STARTUP|type=27|type=UNKNOWN_TYPE_27) kind=STARTUP;;
        *) continue;;
      esac
      case "$1" in time=*) stamp=${1#time=};; *) continue;; esac
      case "$stamp" in ''|*[!0-9]*) continue;; esac
      [ ${#stamp} -eq 13 ] || continue
      printf 'B %s %s\n' "$stamp" "$kind"
      ;;
  esac
done'''

_BOOT_REASONS = {"reboot", "shutdown", "poweroff", "cold", "warm", "hard",
                 "watchdog", "kernel_panic", "recovery", "bootloader"}
_BOOT_DETAILS = {"thermal", "battery", "userrequested", "adb", "shell", "recovery",
                 "bootloader", "watchdog", "longkey", "powerkey", "ota", "factory_reset"}


def _check(name, status, reason, requires="none"):
    return dict(name=name, status=status, reason=reason, requires=requires)


def _utc(seconds):
    return dt.datetime.fromtimestamp(seconds, dt.timezone.utc).isoformat()


def _duration(seconds):
    whole = max(0, int(seconds))
    if whole < 60:
        return f"{whole} s"
    days, remainder = divmod(whole, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes = remainder // 60
    parts = []
    if days:
        parts.append(f"{days} d")
    if hours or days:
        parts.append(f"{hours} h")
    parts.append(f"{minutes} min")
    return " ".join(parts)


def uptime_snapshot(ctx, now):
    capability = "none"
    try:
        seconds = int(time.clock_gettime(time.CLOCK_BOOTTIME))
        source = "CLOCK_BOOTTIME"
    except (AttributeError, OSError, ValueError, OverflowError):
        result, capability, _ = query(ctx, ["cat", "/proc/uptime"], timeout=3, max_bytes=128)
        match = re.match(r"^([0-9]{1,12})(?:\.[0-9]{1,3})?(?:\s|$)", result.text.strip()) if result.ok else None
        if not match:
            return None, _check("Tempo ligado do aparelho", "NÃO VERIFICADO",
                                "Relógio de boot e /proc/uptime indisponíveis.", capability)
        seconds, source = int(match[1]), "/proc/uptime"
    if not 0 < seconds <= 20 * 365 * 86400:
        return None, _check("Tempo ligado do aparelho", "NÃO VERIFICADO",
                            "Tempo ligado fora do intervalo plausível.", capability)
    snapshot = {"uptime_seconds": seconds, "uptime_human": _duration(seconds),
                "boot_started_at": _utc(now - seconds) if now - seconds >= 1_230_768_000 else None,
                "source": source,
                "limite": "Estimativa desde a inicialização do kernel; reinício apenas do runtime pode preservar o uptime."}
    return snapshot, _check("Tempo ligado do aparelho", "OK",
                            "Uptime e horário aproximado desde a inicialização do kernel.", capability)


def boot_events(projected, now_ms):
    events = set()
    for line in projected.splitlines()[-200:]:
        match = re.fullmatch(r"B ([0-9]{13}) (SHUTDOWN|STARTUP)", line.strip())
        if not match:
            continue
        stamp, kind = int(match[1]), match[2]
        if now_ms - 24 * HOUR_MS <= stamp <= now_ms + 60_000:
            events.add((stamp, kind))
    rows = sorted(events)
    shutdowns = [stamp for stamp, kind in rows if kind == "SHUTDOWN"]
    startups = [stamp for stamp, kind in rows if kind == "STARTUP"]
    latest = rows[-1] if rows else None
    cycles = sum(first[1] == "SHUTDOWN" and second[1] == "STARTUP" and first[0] < second[0]
                 for first, second in zip(rows, rows[1:]))
    return {"eventos_consultados": len(rows), "desligamentos_registrados": len(shutdowns),
            "inicializacoes_registradas": len(startups),
            "ciclos_shutdown_startup_observados": cycles,
            "ultimo_shutdown": _utc(shutdowns[-1] / 1000) if shutdowns else None,
            "ultima_inicializacao": _utc(startups[-1] / 1000) if startups else None,
            "ultimo_evento": {"tipo": latest[1], "time": _utc(latest[0] / 1000)} if latest else None}


def _boot_reason(value):
    parts = value.strip().casefold().split(",")
    if parts[0] not in _BOOT_REASONS:
        return None
    return {"motivo": parts[0], "detalhe": parts[1] if len(parts) > 1 and parts[1] in _BOOT_DETAILS else None}


def _recorded_reasons(raw, now):
    """O bootstat anexa o instante da gravação em segundos à última coluna."""
    rows = {}
    for line in raw.splitlines()[:4]:
        value, _, stamp = line.strip().rpartition(",")
        reason = _boot_reason(value)
        if not reason or not re.fullmatch(r"[0-9]{10}", stamp):
            continue
        when = int(stamp)
        if now - 86400 <= when <= now:
            rows.setdefault(when, {**reason, "time": _utc(when)})
    return [rows[key] for key in sorted(rows, reverse=True)]


def collect_boot(ctx, now):
    data = {"uptime_seconds": None, "uptime_human": None, "boot_started_at": None,
            "boot_count": None, "motivo": None,
            "historico": {"status": "NÃO VERIFICADO", "eventos_consultados": 0,
                          "desligamentos_registrados": 0, "inicializacoes_registradas": 0,
                          "ciclos_shutdown_startup_observados": 0}}
    checks = []
    uptime, uptime_check = uptime_snapshot(ctx, now)
    if uptime:
        data.update({key: uptime[key] for key in ("uptime_seconds", "uptime_human", "boot_started_at", "source", "limite")})
    checks.append(uptime_check)

    # Propriedades históricas podem descrever um boot diferente do atual.
    for prop in ("sys.boot.reason", "ro.boot.bootreason"):
        result, cap, _ = query(ctx, ["getprop", prop], timeout=3, max_bytes=1024)
        reason = _boot_reason(result.text) if result.ok else None
        if reason:
            data.update(reason, fonte_motivo=prop)
            break
    checks.append(_check("Motivo da inicialização atual", "PARCIAL" if data["motivo"] else "NÃO VERIFICADO",
                         "Categoria indicada pelo Android. O fabricante pode fornecer apenas um motivo genérico.", cap))

    result, capability, _ = query(ctx, ["settings", "get", "global", "boot_count"], timeout=3, max_bytes=128)
    if result.ok and re.fullmatch(r"\s*[0-9]{1,10}\s*", result.text):
        data["boot_count"] = int(result.text.strip())
    count = data["boot_count"]
    checks.append(_check("Contador global de boots", "OK" if count is not None else "NÃO VERIFICADO",
                         f"{count} registrado(s) pelo Android. O contador pode zerar em uma restauração."
                         if count is not None else "Contador indisponível.", capability))

    history_check = {"name": "Histórico de desligamento e inicialização", "requires": "adb",
                     "status": "NÃO VERIFICADO"}
    if ctx.consent.get("boot_history"):
        result, capability, _ = query(ctx, ["getprop", "persist.sys.boot.reason.history"], timeout=3, max_bytes=1024)
        recorded = _recorded_reasons(result.text, now) if result.ok else []
        if recorded:
            data["motivos_registrados_24h"] = recorded
        checks.append(_check("Histórico de motivos do bootstat", "PARCIAL" if recorded else "NÃO VERIFICADO",
                             f"{len(recorded)} registro(s) nas últimas 24 h. A data é a da gravação pelo Android."
                             if recorded else "Sem registros recentes em formato reconhecido.", capability))
    if not ctx.consent.get("boot_history"):
        history_check["reason"] = "Consulta opcional dos eventos globais de boot não autorizada."
    elif not (ctx.privilege.get("root") or ctx.privilege.get("adb")):
        history_check["reason"] = "Histórico global exige acesso root ou ADB autorizado."
    else:
        for cap in ("root", "adb"):
            if not ctx.privilege.get(cap):
                continue
            result = ctx.run(["/system/bin/sh", "-c", BOOT_EVENT_PROJECTION], requires=cap,
                             timeout=8, max_bytes=16_384)
            history = boot_events(result.text, int(now * 1000)) if result.ok else None
            if history and history["eventos_consultados"]:
                history["status"] = "PARCIAL"
                history["reason"] = (f"Últimas 24 h, amostra de {history['desligamentos_registrados']} encerramento(s) "
                                     f"e {history['inicializacoes_registradas']} inicialização(ões) do Android. "
                                     "Horários aproximados. O Android pode reiniciar sem o aparelho desligar.")
                data["historico"] = history
                history_check.update(requires=cap, status=history["status"], reason=history["reason"])
                break
        else:
            history_check["reason"] = "Sem eventos de boot legíveis. A ausência de registros não exclui um reinício."
    checks.append(history_check)
    return data, checks


def marker(value, source, now, milliseconds=False):
    """Rejeita datas futuras, sentinelas e formatos não canônicos de fabricante."""
    if not re.fullmatch(r"[0-9]{10,13}", value.strip()):
        return None
    stamp = int(value.strip()) / (1000 if milliseconds else 1)
    if not 1_230_768_000 <= stamp <= now:
        return None
    return {"fonte": source, "timestamp": _utc(stamp), "segundos_ate_coleta": int(now - stamp)}


def observed_usage(projected, now_ms):
    """Une intervalos por atividade no mesmo pacote. Pontas abertas não são estimadas."""
    rows = projected.splitlines()
    if not rows:
        return None
    span = re.fullmatch(r"R (\d{13}) (\d{13})", rows[0].strip())
    if not span:
        return None
    first, last = map(int, span.groups())
    if first >= last or last > now_ms + 60_000 or last < now_ms - WINDOW_MS:
        return None
    start, end = max(first, now_ms - WINDOW_MS), min(last, now_ms)
    if start >= end:
        return None
    events = []
    gaps = 0
    for line in rows[1:]:
        match = re.fullmatch(r"E (\d{13}) (ACTIVITY_RESUMED|ACTIVITY_PAUSED|ACTIVITY_STOPPED|MOVE_TO_FOREGROUND|MOVE_TO_BACKGROUND) (-?\d{1,10})", line.strip())
        if not match:
            gaps += 1
            continue
        stamp, kind, instance = match.groups()
        if first <= int(stamp) <= last:
            events.append((int(stamp), kind, instance))
    opened, intervals = {}, []
    # Ordem estável no mesmo milissegundo é a ordem do histórico do Android.
    for stamp, kind, instance in sorted(events, key=lambda event: event[0]):
        if kind in {"ACTIVITY_RESUMED", "MOVE_TO_FOREGROUND"}:
            if instance in opened:
                # Uma retomada sem pausa intermediária é ambígua.
                gaps += 1
            opened[instance] = stamp
        else:
            if instance not in opened:
                if kind != "ACTIVITY_STOPPED":
                    gaps += 1
                continue
            a, b = max(start, opened.pop(instance)), min(stamp, end)
            if a < b:
                intervals.append((a, b))
    gaps += len(opened)
    elapsed, current_end = 0, start
    for a, b in sorted(intervals):
        elapsed += max(0, b - max(a, current_end))
        current_end = max(current_end, b)
    # Eventos pareados não permitem provar retenção integral nem observar
    # sessões abertas nas bordas. O total solicitado permanece inconclusivo.
    return {"janela_solicitada_h": 72, "inicio_janela_ms": now_ms - WINDOW_MS,
            "fim_janela_ms": now_ms, "inicio_observado_ms": start, "fim_observado_ms": end,
            "segundos_pareados_observados": elapsed // 1000, "intervalos_pareados": len(intervals),
            "primeiro_inicio_pareado_ms": min((a for a, _ in intervals), default=None),
            "transicoes_incompletas": gaps, "total_exato_72h": None,
            "interpretacao": "Tempo das sessões completas observáveis, limitado à janela. Nenhuma extrapolação para os dias ausentes."}


def reinstall_status(info, usage, now):
    installed = parse_install_time(info.get("owner_first_install"))
    if not info.get("present") or not installed or not 1_230_768_000 <= installed.timestamp() <= now:
        return {"value": None, "reason": "data de instalação do perfil principal indisponível"}
    result = {"value": None, "reason": "instalação recente; uso anterior indeterminado",
              "firstInstallTime": installed.isoformat()}
    if now - installed.timestamp() >= WINDOW_MS / 1000:
        result.update(value=False, reason="instalação registrada há pelo menos 72 h")
    elif usage:
        first = usage.get("primeiro_inicio_pareado_ms")
        if first is not None and first < int(installed.timestamp() * 1000):
            result.update(value=True, reason="reinstalação provável: uso anterior no mesmo perfil")
    return result


def collect(ctx):
    now = time.time()
    boot, boot_checks = collect_boot(ctx, now)
    checks, data = list(boot_checks), {"formatacao_exata": "INDETERMINADO", "marcos": [],
                                       "uso_roblox": None, "boot": boot}
    sources = [
        (["stat", "-c", "%Y", "/data/misc/bootstat/factory_reset"], "bootstat/factory_reset", False,
         "Marco de inicialização do registro de reset da partição de dados. Relógio alterado ou registro recriado muda a estimativa."),
        (["getprop", "ro.runtime.firstboot"], "ro.runtime.firstboot", True,
         "Indicador auxiliar de primeira inicialização do runtime. Pode refletir reinício ou atualização."),
        (["getprop", "ro.build.date.utc"], "ro.build.date.utc", False,
         "Data de compilação da imagem. É apenas contexto da versão instalada."),
    ]
    if ctx.consent.get("boot_history") and (ctx.privilege.get("adb") or ctx.privilege.get("root")):
        sources.extend([
            (["stat", "-c", "%Y", "/data/misc/bootstat/last_boot_time_utc"], "bootstat/last_boot_time_utc", False,
             "Marco gravado após a inicialização do Android. Pode diferir do início do kernel."),
            (["stat", "-c", "%Y", "/cache/recovery/last_log"], "recovery/last_log", False,
             "Modificação do registro de recuperação. Não identifica qual ação foi executada."),
            (["stat", "-c", "%Y", "/cache/recovery/last_install"], "recovery/last_install", False,
             "Modificação do registro de instalação no recovery. Não comprova atualização, sucesso ou formatação."),
            (["stat", "-c", "%Y", "/data/system/last-fstrim"], "system/last-fstrim", False,
             "Modificação do registro de manutenção de armazenamento. Não comprova exclusão de arquivos."),
        ])
    for command, source, millis, meaning in sources:
        result, cap, _ = query(ctx, command, timeout=3, max_bytes=160)
        value = marker(result.text, source, now, millis) if result.ok else None
        if value:
            value["interpretacao"] = meaning
            value["confianca"] = "moderada para o marco local" if source.startswith("bootstat/") else "contextual"
            data["marcos"].append(value)
        if value and source in {"bootstat/last_boot_time_utc", "recovery/last_log", "recovery/last_install", "system/last-fstrim"}:
            meaning = value["timestamp"][:16].replace("T", " ") + " UTC. " + meaning
        checks.append(_check(source, "OK" if value else "NÃO VERIFICADO", meaning if value else "Registro não disponível ou horário inválido.", cap))
    data["limite"] = "O aparelho pode restaurar, alterar ou perder os marcos. A data real da última formatação e reinstalação permanece indeterminada."
    usage = None
    cap = "adb"
    if ctx.privilege.get("root") or ctx.privilege.get("adb"):
        for cap in ("root", "adb"):
            if ctx.privilege.get(cap):
                result = ctx.run(["/system/bin/sh", "-c", EVENT_PROJECTION], requires=cap, timeout=10, max_bytes=256_000)
                if result.ok:
                    usage = observed_usage(result.text, int(time.time() * 1000))
                    if usage:
                        break
    data["uso_roblox"] = usage
    data["reinstall"] = reinstall_status(package_info(ctx, PACKAGE), usage, now)
    checks.append(_check("Uso do Roblox nas últimas 72 h", "PARCIAL" if usage else "NÃO VERIFICADO",
                         "Tempo de atividade no perfil principal. AOSP normalmente expõe até 24 h; períodos ausentes ficam desconhecidos."
                         if usage else "Eventos específicos com intervalo e instâncias verificáveis indisponíveis.", cap))
    observed = data["marcos"] or usage or any(c["status"] != "NÃO VERIFICADO" for c in boot_checks)
    return {"module": "M9", "requires": "none", "status": "PARCIAL" if observed else "NÃO VERIFICADO",
            "reason": "Marcos e uso observado contextualizam a análise e não geram pontos.",
            "data": data, "findings": [], "checks": checks}
