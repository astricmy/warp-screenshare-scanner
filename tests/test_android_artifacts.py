"""Fontes sintéticas. Não consulta um aparelho, serviços externos ou dados de jogador."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from test_android import MockContext, PACKAGE_DUMP, entry, ok
from warp_scanner import device_history as history, environment, forensics, package_exports, roblox
from warp_scanner.core import unavailable
from warp_scanner.presentation import boot_summary
from warp_scanner.report import build, envelope, render_text

NOW = 1793497200


class AndroidArtifactTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.download = self.root / "Download"
        self.download.mkdir()
        self.ctx = MockContext(self.root, adb=True)
        self.ctx.settings["weights"]["artifact"] = 0

    def test_uptime_and_reason_when_history_declined(self):
        self.ctx.responses["adb", ("cat", "/proc/uptime")] = ok("90062.9 199999.7")
        self.ctx.responses["adb", ("getprop", "sys.boot.reason")] = ok("shutdown,battery,private")
        with patch.object(history.time, "clock_gettime", side_effect=OSError, create=True):
            boot, _ = history.collect_boot(self.ctx, NOW)
        self.assertEqual(boot["uptime_human"], "1 d 1 h 1 min")
        self.assertIn("desligamento", boot_summary(boot))
        self.assertNotIn("private", str(boot))
        self.assertNotIn("usagestats", str(self.ctx.calls))
        self.assertEqual(boot["historico"]["status"], "NÃO VERIFICADO")

    def test_no_fabricated_boot_reason(self):
        with patch.object(history.time, "clock_gettime", side_effect=OSError, create=True):
            boot, _ = history.collect_boot(self.ctx, NOW)
        self.assertIsNone(boot["uptime_seconds"])
        self.assertEqual(boot_summary(boot), "não verificado")
        self.assertIn("indeterminado", boot_summary({"motivo": "reboot"}))
        self.assertIsNone(history._boot_reason("unknown,userrequested"))
        self.assertEqual(history._duration(34), "34 s")

    def test_old_boot_reasons_are_never_substituted_for_current_reason(self):
        self.ctx.consent["boot_history"] = True
        self.ctx.responses["adb", ("getprop", "persist.sys.boot.reason.history")] = ok(
            f"shutdown,battery,{NOW-60}\nshutdown,battery,{NOW-60}\nreboot,other,{NOW+50}\nreboot,adb,{NOW-90000}")
        boot, _ = history.collect_boot(self.ctx, NOW)
        self.assertEqual(len(boot["motivos_registrados_24h"]), 1)
        self.assertEqual(boot["motivos_registrados_24h"][0]["detalhe"], "battery")
        self.assertEqual(boot_summary(boot), "não verificado")

    def test_boot_history_and_delivery_layout(self):
        now = NOW * 1000
        projected = (f"B {now - 30000} STARTUP\nB {now - 90000} SHUTDOWN\nB {now - 30000} STARTUP\n"
                     f"B {now - 86400001} SHUTDOWN\nB {now + 61000} STARTUP\n")
        data = history.boot_events(projected, now)
        self.assertEqual(data["eventos_consultados"], 2)
        self.assertEqual(data["ciclos_shutdown_startup_observados"], 1)
        data["status"] = "PARCIAL"
        boot = {"uptime_human": "2 min", "historico": data}
        self.assertIn("tipo indeterminado", boot_summary(boot))
        boot.update(motivo="reboot", detalhe="userrequested")
        self.ctx.args.session_code = "WARP-TESTE"
        self.ctx.settings["thresholds"] = {"high_risk": 60, "suspect": 25}
        modules = [unavailable(f"M{i}", "Simulação") for i in range(1, 12)]
        modules[8].update(status="PARCIAL", data={"boot": boot})
        report = build(self.ctx, modules, {"status": "SIMULAÇÃO"}, synthetic=True)
        remote = envelope(report)
        for output in (render_text(report), remote["payload"]["embeds"][0]["description"]):
            lines = output.splitlines()
            device = next(i for i, line in enumerate(lines) if "Device:" in line)
            self.assertIn("Tempo ligado", lines[device + 1])
            self.assertIn("2 min", lines[device + 1])
            self.assertIn("reinício indicado", lines[device + 2])
            self.assertIn("Android iniciado", lines[device + 2])
            self.assertIn("System Info", lines[device + 3])
        self.assertIn(data["ultimo_shutdown"], remote["attachments"][0]["content"])

    def test_denial_prevents_tool_inventory_and_queries(self):
        with patch.object(forensics.shutil, "which", side_effect=AssertionError):
            data, findings, checks = forensics.collect(self.ctx)
        self.assertEqual(data["status"], "NÃO VERIFICADO")
        self.assertTrue(all(c["status"] == "NÃO VERIFICADO" for c in checks))
        self.assertFalse(findings or self.ctx.calls)

    def test_shared_uid_skips_uid_queries(self):
        self.ctx.consent["deep_android_logs"] = True
        self.ctx.responses["adb", ("pm", "list", "packages", "--user", "0", "-U", roblox.PACKAGE)] = ok(
            "package:com.roblox.client uid:10021")
        self.ctx.responses["adb", ("cmd", "package", "list", "packages", "--user", "0", "--uid", "10021")] = ok(
            "package:com.roblox.client\npackage:org.unrelated")
        with patch.object(forensics.shutil, "which", return_value=None):
            data, _, _ = forensics.collect(self.ctx)
        self.assertEqual(data["status"], "NÃO VERIFICADO")
        for command in ("logcat", "netstats", "procstats", "batterystats", "appops", "gfxinfo"):
            self.assertNotIn(command, str(self.ctx.calls))

    def test_exclusive_uid_and_minimal_activity(self):
        self.ctx.consent["deep_android_logs"] = True
        app = roblox.PACKAGE
        self.ctx.responses["adb", ("pm", "list", "packages", "--user", "0", "-U", app)] = ok(
            f"package:{app} uid:10021")
        owners = ("adb", ("cmd", "package", "list", "packages", "--user", "0", "--uid", "10021"))
        for text, expected in ((f"package:{app} uid:10029", None), (f"package:{app}", "10021"),
                               (f"package:{app} uid:10021", "10021")):
            self.ctx.responses[owners] = ok(text)
            self.assertEqual(forensics._game_uid(forensics._Reader(self.ctx)), expected)
        self.ctx.responses["adb", ("dumpsys", "procstats", "--hours", "3", app)] = ok(
            f"* {app} / u0a22 / v10\n* {app} / u0a21 / v10\n")
        self.ctx.responses["adb", ("dumpsys", "batterystats", "--charged", app)] = ok(f"    Proc {app}:\n")
        self.ctx.responses["adb", ("dumpsys", "gfxinfo", app)] = ok(f"** Graphics info for pid 445 [{app}] **")
        self.ctx.responses["adb", ("cmd", "appops", "get", "--user", "0", app, "SYSTEM_ALERT_WINDOW")] = ok(
            "SYSTEM_ALERT_WINDOW: allow; time=private")
        self.ctx.responses["adb", ("/system/bin/sh", "-c", forensics._NETSTATS_PROJECTION,
                                   "warp-netstats", "10021")] = ok("observed\n")
        with patch.object(forensics.shutil, "which", return_value=None):
            data, findings, checks = forensics.collect(self.ctx)
        self.assertFalse(findings)
        for name in ("procstats", "batterystats", "gfxinfo"):
            self.assertEqual(data[name], {"processo_observado": True})
        self.assertEqual(data["appops"], {"SYSTEM_ALERT_WINDOW": "allow"})
        self.assertEqual(data["netstats"], {"atividade_observada": True})
        self.assertNotIn("10021", str(data))
        self.assertNotIn("private", str(checks))

    def test_system_context_ignores_other_debug_target(self):
        self.ctx.privilege["indicators"] = [{"name": "ro.boot.flash.locked", "value": "1"}]
        self.ctx.responses["none", ("getprop", "ro.boot.vbmeta.device_state")] = ok("unlocked")
        self.ctx.responses["adb", ("settings", "get", "global", "debug_app")] = ok("com.private.app")
        checks = []
        info = environment.system_context(self.ctx, checks)
        self.assertFalse(info["bloqueio_coerente"])
        self.assertFalse(info["debug_roblox"])
        self.assertNotIn("com.private.app", str((checks, info)))
        self.assertNotIn("wait_for_debugger", str(self.ctx.calls))

    def test_exports_scoped_to_the_game_and_minimized(self):
        self.ctx.args.aleapp_packages = "app.tsv"
        self.ctx.args.mvt_packages = "export.json"
        (self.download / "app.tsv").write_text("Name\tInstaller\tPublic Flags\n"
            "org.private.app\tother.store\t0x2\ncom.roblox.client\tcom.android.vending\t0x02\n", encoding="utf8")
        (self.download / "export.json").write_text(json.dumps([
            {"package_name": roblox.PACKAGE, "version_name": "old", "installer": "com.android.vending"}]))
        self.ctx.responses["adb", ("dumpsys", "package", roblox.PACKAGE)] = ok(
            PACKAGE_DUMP.replace("versionName=", "flags=[ HAS_CODE DEBUGGABLE ]\n    versionName="))
        package_exports.select(self.ctx, lambda _: True)
        module = roblox.collect(self.ctx)
        compared = module["data"]["exportacoes"]
        self.assertEqual(compared["aleapp"], {"installer": True, "debuggable": True})
        self.assertEqual(compared["mvt"], {"installer": True, "version": False})
        self.assertNotIn("org.private", str(module))
        self.assertNotIn("export.json", str(module))
        self.assertEqual([f["weight"] for f in module["findings"] if f["category"] == "exportação de pacotes"], [0])

    def test_export_refusal_traversal_and_ambiguous_rows(self):
        self.ctx.args.mvt_packages = "../private.json"
        package_exports.select(self.ctx, lambda _: self.fail("Caminho externo não pode ser selecionado"))
        self.ctx.args.mvt_packages = "selected.json"
        package_exports.select(self.ctx, lambda _: False)
        self.assertTrue(package_exports.is_export(self.ctx, self.download / "selected.json"))
        with patch.object(package_exports, "read_bounded_file", side_effect=AssertionError):
            package_exports.compare(self.ctx, {}, {}, [], [])
        package_exports.select(self.ctx, lambda _: True)
        (self.download / "selected.json").write_text(json.dumps([{"package_name": roblox.PACKAGE}] * 2))
        checks, data = [], {}
        package_exports.compare(self.ctx, {}, data, checks, [])
        self.assertEqual(checks[0]["status"], "NÃO VERIFICADO")
        self.assertFalse(data)

    def test_crash_requires_native_frame_and_context(self):
        lines = ("ROBLOX\nNote: libfrida-gadget.so\n#00 pc 12 /data/app/libexample.so\n"
                 "    #01 pc ab /data/app/libexample_executor.so (offset)\n"
                 "00100000-00110000 r-x 0000 1000 /data/libfrida_agent.so\n")
        tools, aliases = forensics._crash_libraries(lines, [entry()], time.monotonic() + 5)
        self.assertEqual(aliases, {"example"})
        self.assertEqual(tools, {"frida"})
        self.assertEqual(forensics._crash_libraries("ROBLOX\n#00 pc 12 /data/app/libexample.so\n",
                         [entry()], time.monotonic() + 5), (set(), set()))


@unittest.skipUnless(shutil.which("bash"), "Shell POSIX indisponível")
class AndroidProjectionTests(unittest.TestCase):
    def project(self, script, sample, *args):
        script = script.replace("PATH=/system/bin:/system/xbin; ", "")
        result = subprocess.run(["bash", "-c", "dumpsys() { cat; }\n" + script, "demo", *args],
                                input=sample.encode(), capture_output=True, check=True, timeout=5)
        return result.stdout.decode().strip()

    def test_netstats_only_returns_fixed_marker_for_matching_uid(self):
        sample = """UID stats:
  ident=[{networkId="private"}] uid=10021 set=DEFAULT tag=0x0
    st=100 rb=0 tb=0
  ident=[{networkId="hidden"}] uid=100210 set=FOREGROUND tag=0x0
    st=100 rb=55 tb=9
UID tag stats:
  ident=[] uid=10021 set=DEFAULT tag=0x0
    st=100 rb=45 tb=0
"""
        self.assertEqual(self.project(forensics._NETSTATS_PROJECTION, sample, "10021"), "")
        for row in ("st=100 rb=230 tb=0", "bucketStart=100 rxBytes=0 txBytes=1"):
            self.assertEqual(self.project(forensics._NETSTATS_PROJECTION,
                                          sample.replace("st=100 rb=0 tb=0", row), "10021"), "observed")

    def test_boot_only_accepts_owner_and_android(self):
        lines = """user=0
Last 24 hour events (beginTime=1793490000000 endTime=1793497200000 )
  time=1793490100000 type=DEVICE_SHUTDOWN package=android
  time=1793490500000 type=27 package=android.extra
  time=1793490600000 type=UNKNOWN_TYPE_27 package=android
user=10
Last 24 hour events (beginTime=1793490000000 endTime=1793497200000 )
  time=1793490700000 type=DEVICE_SHUTDOWN package=android
"""
        self.assertEqual(self.project(history.BOOT_EVENT_PROJECTION, lines),
                         "B 1793490100000 SHUTDOWN\nB 1793490600000 STARTUP")

    def test_unrelated_process_cannot_supply_crash_frames(self):
        frame = "    #01 pc ab /data/app/libexample_executor.so"
        script = forensics._CRASH_PROJECTION
        script = script[script.index("head -c"):].replace('head -c 131072 "$1"', "cat")
        other = "Process: org.other\nMentions com.roblox.client\n" + frame + "\n"
        self.assertEqual(self.project(script, other), "")
        self.assertEqual(self.project(script, "Cmdline: com.roblox.client\n" + frame + "\n" + other),
                         "ROBLOX\n" + frame)
