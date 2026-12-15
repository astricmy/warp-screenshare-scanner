"""M13: varredura profunda por ADB/Shizuku/root, com saídas simuladas do Android."""
import io
import json
import struct
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace

from warp_scanner import ai_analysis, deep_system
from warp_scanner.core import CommandResult, Context

ROOT = Path(__file__).resolve().parents[1]
SIGNATURES = json.loads((ROOT / "signatures.json").read_text(encoding="utf-8"))
SETTINGS = json.loads((ROOT / "settings.json").read_text(encoding="utf-8"))


def make_ctx(responses=None, privilege=None, consent=None):
    """responses: lista de (trecho do comando, saída) ou função argv -> CommandResult."""
    args = SimpleNamespace(max_files=2000, max_seconds=10, adb_serial="127.0.0.1:5555", max_file_kb=512)
    ctx = Context(args, SIGNATURES, SETTINGS, consent or {"deep_system": True}, Path("/storage/emulated/0"))
    ctx.privilege.update(privilege or {"adb": True})
    calls = []

    def run(argv, requires="none", timeout=8, max_bytes=0):
        joined = " ".join(map(str, argv))
        calls.append((joined, requires))
        if callable(responses):
            return responses(joined, requires)
        for needle, output in responses or []:
            if needle in joined:
                return CommandResult(True, output)
        return CommandResult(False, reason="sem simulação")

    ctx.run = run
    ctx.calls = calls
    return ctx


def manifest(package, permissions=()):
    strings = ["manifest", "package", "application", "uses-permission", "name", package, *permissions]
    body = b"".join(struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\0\0" for s in strings)
    body += b"\0" * (-len(body) % 4)
    start = 28 + 4 * len(strings)
    offsets, position = [], 0
    for s in strings:
        offsets.append(position)
        position += 2 + len(s) * 2 + 2
    pool = struct.pack("<HHIIIIII", 0x0001, 28, start + len(body), len(strings), 0, 0, start, 0)
    pool += struct.pack("<%dI" % len(strings), *offsets) + body

    def tag(name, attrs):
        attributes = b"".join(struct.pack("<IIIHBBI", 0xFFFFFFFF, n, raw, 8, 0, kind, value) for n, raw, kind, value in attrs)
        size = 36 + len(attributes)
        return (struct.pack("<HHIII", 0x0102, 16, size, 1, 0xFFFFFFFF) +
                struct.pack("<IIHHHHHH", 0xFFFFFFFF, name, 20, 20, len(attrs), 0, 0, 0) + attributes)

    chunks = pool + tag(0, [(1, 5, 0x03, 5)])
    for index in range(len(permissions)):
        chunks += tag(3, [(4, 7 + index, 0x03, 7 + index)])
    chunks += tag(2, [])
    return struct.pack("<HHI", 0x0003, 8, 8 + len(chunks)) + chunks


def write_apk(path, libs=("libroblox.so",), dex=b"dex\n035\0", permissions=()):
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", manifest("com.roblox.client", permissions))
        archive.writestr("classes.dex", dex)
        for lib in libs:
            archive.writestr("lib/arm64-v8a/" + lib, b"\x7fELF")


class PackageClassTests(unittest.TestCase):
    def test_clone_tool_and_fan_app(self):
        ctx = make_ctx()
        self.assertEqual(deep_system.package_class(ctx, "com.roblox.client.mod")[3], "unofficial_client")
        self.assertEqual(deep_system.package_class(ctx, "catch_.me_.if_.you_.can_")[0], "editor_memoria")
        self.assertIsNone(deep_system.package_class(ctx, "com.roblox.client"))
        self.assertIsNone(deep_system.package_class(ctx, "com.fan.robloxwallpapers"))
        self.assertIsNone(deep_system.package_class(ctx, "com.whatsapp"))


class InstalledApkTests(unittest.TestCase):
    def test_modded_apk_libs_dex_permissions_and_foreign_extracted_lib(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            base = root / "base.apk"
            write_apk(base, libs=("libroblox.so", "libfrida-gadget.so", "libdobby.so"),
                      dex=b"dex\n035\0....Lbin/mt/signature/KillerApplication;....Lcom/codexexecutor/ui/Menu;....Lcom/delta/sdk/Updates;",
                      permissions=("android.permission.INTERNET", "android.permission.SYSTEM_ALERT_WINDOW"))
            (root / "lib" / "arm64").mkdir(parents=True)
            (root / "lib" / "arm64" / "libroblox.so").write_bytes(b"x")
            (root / "lib" / "arm64" / "libunknown.so").write_bytes(b"x")
            ctx = make_ctx()
            original = deep_system.installed_apks
            deep_system.installed_apks = lambda c: ([base.as_posix()], "none")
            try:
                findings, checks, data = deep_system.apk_anatomy(ctx, time.monotonic() + 30)
            finally:
                deep_system.installed_apks = original
        descriptions = {f["description"]: f for f in findings}
        self.assertIn("Roblox instalado com biblioteca nativa de injeção ou executor", descriptions)
        self.assertIn("Roblox instalado com biblioteca de hook ou menu", descriptions)
        dex = descriptions["Código de modificação dentro do APK instalado do Roblox"]
        self.assertIn("removedor de assinatura (MT Manager)", dex["evidence"]["marcadores"])
        brands = [m for m in dex["evidence"]["marcadores"] if m.startswith("classes com nome")]
        self.assertEqual(brands, ["classes com nome de executor (codexexecutor)"])
        self.assertEqual(data["permissoes_extras"], ["sobrepor outros apps"])
        foreign = descriptions["Biblioteca na pasta do app que não veio do APK do Roblox"]
        self.assertEqual(foreign["evidence"]["bibliotecas"], ["libunknown.so"])
        self.assertEqual(checks[0]["status"], "OK")

    def test_clean_apk_has_no_findings(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder) / "base.apk"
            write_apk(base, permissions=("android.permission.INTERNET",))
            ctx = make_ctx()
            original = deep_system.installed_apks
            deep_system.installed_apks = lambda c: ([base.as_posix()], "none")
            try:
                findings, checks, _ = deep_system.apk_anatomy(ctx, time.monotonic() + 30)
            finally:
                deep_system.installed_apks = original
        self.assertEqual(findings, [])
        self.assertEqual(checks[0]["status"], "OK")

    def test_pm_path_is_validated(self):
        ctx = make_ctx([("pm path", "package:/data/app/~~a==/com.roblox.client-b==/base.apk\n"
                                    "package:/data/app/~~a==/com.roblox.client-b==/split_config.arm64_v8a.apk\n"
                                    "package:/sdcard/evil.apk\npackage:/data/app/../x/base.apk\n")])
        paths, _ = deep_system.installed_apks(ctx)
        self.assertEqual(len(paths), 2)


class CrashTests(unittest.TestCase):
    def test_library_classification(self):
        cases = {
            "/data/local/tmp/libinj.so": True,
            "/system/lib64/libc.so": False,
            "/memfd:jit-cache (deleted)": False,
            "/memfd:libfrida-agent-64.so (deleted)": True,
            "/data/app/~~a==/com.google.android.webview-b==/base.apk": False,
            "/data/app/~~a==/com.zte.theme-b==/base.apk": False,
            "/data/app/~~a==/com.delta.exec-b==/lib/arm64/libmenu.so": True,
            "/data/data/com.roblox.client/files/libhook.so": True,
            "/data/data/com.roblox.client/app_webview/libx.so": False,
            "/data/app/~~a==/com.roblox.client-b==/lib/arm64/libroblox.so": False,
            "/data/user_de/0/com.google.android.gms/app_chimera/m/x.so": False,
        }
        for path, suspicious in cases.items():
            self.assertEqual(bool(deep_system.suspicious_library(path)), suspicious, path)

    def test_dropbox_native_crash_with_injected_library_and_clone_crash(self):
        text = (
            "========================================\n"
            "2026-12-14 10:00:00 data_app_native_crash (text, 900 bytes)\n"
            "Process: com.roblox.client\nBuild: x\n\nbacktrace:\n"
            "      #00 pc 00000000000a1b2c  /apex/com.android.runtime/lib64/bionic/libc.so (abort+164)\n"
            "      #01 pc 0000000000001234  /data/app/~~a==/com.roblox.client-b==/lib/arm64/libroblox.so\n"
            "memory map (3 entries):\n"
            "    7a0000-7a1000 r-xp 0 1000  /data/local/tmp/libinj.so\n"
            "    7b0000-7b1000 r-xp 0 1000  /memfd:jit-cache (deleted)\n"
            "========================================\n"
            "2026-12-14 09:00:00 data_app_crash (text, 100 bytes)\n"
            "Process: com.roblox.client.mod\njava.lang.RuntimeException\n"
        )
        ctx = make_ctx()
        findings, count = deep_system.crash_findings(ctx, text, "DropBox", "adb")
        self.assertEqual(count, 1)
        libraries = [f["evidence"].get("biblioteca") for f in findings if f["category"] == "biblioteca injetada"]
        self.assertEqual(libraries, ["/data/local/tmp/libinj.so"])
        self.assertTrue(any(f["evidence"].get("package") == "com.roblox.client.mod" for f in findings))

    def test_crashes_need_privilege(self):
        ctx = make_ctx(privilege={"adb": False, "root": False})
        findings, checks, _ = deep_system.crashes(ctx)
        self.assertEqual((findings, checks[0]["status"]), ([], "NÃO VERIFICADO"))


class EventTests(unittest.TestCase):
    def test_suspicious_process_started_and_cleared_log(self):
        now = time.time()
        stamp = int(now - 300)
        events = (f"{stamp}.100  1000  1234 I am_proc_start: [0,4321,10234,com.roblox.client.mod,activity,{{com.roblox.client.mod/a.Main}}]\n"
                  f"{stamp + 5}.200  1000  1234 I am_proc_start: [0,4322,10235,com.whatsapp,service,{{com.whatsapp/b.S}}]\n"
                  f"{stamp + 9}.300  1000  1234 I am_crash: [4321,0,com.roblox.client.mod,1,java.lang.Error,x,y,1,0]\n")
        ctx = make_ctx([("logcat -b events", events), ("/proc/uptime", "36000.00 1000.00\n")])
        findings, checks, data = deep_system.event_history(ctx, now)
        apps = [f for f in findings if f["evidence"].get("package") == "com.roblox.client.mod"]
        self.assertEqual(len(apps), 1)
        self.assertEqual(apps[0]["evidence"]["eventos"], ["am_crash", "am_proc_start"])
        self.assertTrue(any(f["category"] == "limpeza" for f in findings))
        self.assertEqual(data["processos_suspeitos"], ["com.roblox.client.mod"])

    def test_full_buffer_is_not_cleanup(self):
        now = time.time()
        lines = "".join(f"{int(now - 600 + i)}.0  1000  1 I am_proc_died: [0,{i},com.android.chrome,900,17]\n" for i in range(500))
        ctx = make_ctx([("logcat -b events", lines), ("/proc/uptime", "36000.00 1.00\n")])
        findings, _, _ = deep_system.event_history(ctx, now)
        self.assertEqual(findings, [])


class WindowAndTaskTests(unittest.TestCase):
    WINDOWS = (
        "WINDOW MANAGER WINDOWS (dumpsys window windows)\n"
        "  Window #2 Window{a1 u0 com.roblox.client}:\n"
        "    mOwnerUid=10200 showForAllUsers=false package=com.roblox.client appop=SYSTEM_ALERT_WINDOW\n"
        "    mAttrs={(0,0)(wrapxwrap) gr=TOP LEFT ty=APPLICATION_OVERLAY fmt=TRANSLUCENT}\n"
        "    mViewVisibility=0x0 mHaveFrame=true\n"
        "  Window #3 Window{b2 u0 com.facebook.orca}:\n"
        "    mOwnerUid=10300 package=com.facebook.orca\n"
        "    mAttrs={(0,0)(wrapxwrap) ty=APPLICATION_OVERLAY}\n"
        "    mViewVisibility=0x0\n"
        "  Window #4 Window{c3 u0 catch_.me_.if_.you_.can_}:\n"
        "    package=catch_.me_.if_.you_.can_\n"
        "    mAttrs={ty=APPLICATION_OVERLAY}\n"
        "    mViewVisibility=0x8\n"
        "  Window #5 Window{d4 u0 com.roblox.client/com.roblox.client.ActivityNativeMain}:\n"
        "    package=com.roblox.client\n    mAttrs={ty=BASE_APPLICATION}\n    mViewVisibility=0x0\n"
    )

    def test_roblox_overlay_is_flagged_and_hidden_windows_ignored(self):
        ctx = make_ctx([("dumpsys window windows", self.WINDOWS)])
        findings, checks, data = deep_system.overlay_windows(ctx)
        self.assertEqual([f["description"] for f in findings],
                         ["O Roblox está desenhando uma janela flutuante sobre outros apps"])
        self.assertEqual(data["sobreposicoes"], 2)
        self.assertIn("1 de apps sem relação conhecida", checks[0]["reason"])

    def test_recent_tasks(self):
        text = ("  * Recent #0: Task{1 #12 type=standard A=10200:com.roblox.client U=0}\n"
                "    realActivity={com.roblox.client.mod/a.Main}\n  * Recent #1: Task{2 #13 A=10300:com.whatsapp}\n")
        ctx = make_ctx([("dumpsys activity recents", text)])
        findings, checks, data = deep_system.recent_tasks(ctx)
        self.assertEqual([f["evidence"]["package"] for f in findings], ["com.roblox.client.mod"])
        self.assertEqual(data["recentes"], 3)


class BinaryTests(unittest.TestCase):
    def test_tmp_processes_and_frida_port(self):
        tmp = ("1|1|" + "ab" * 32 + "|5000000 1765700000|./srv\n1|0|-|20000 1765700000|./tool/injector\n"
               "0|0|-|12 1765700000|./farm.lua\n0|0|-|10 1765700000|./notes.txt\n")
        ps = ("USER PID NAME ARGS\nroot 1 init /system/bin/init second_stage\n"
              "root 900 srv /data/local/tmp/srv -l 0.0.0.0\nroot 901 ksud /data/adb/ksud daemon\n"
              "root 960 python /data/data/com.termux/files/usr/bin/python scan.py\n"
              "shell 950 app_process /system/bin/app_process -Djava.class.path=/data/local/tmp/scrcpy.jar\n")
        tcp = ("  sl  local_address rem_address   st\n"
               "   0: 00000000:69A2 00000000:0000 0A 00000000:00000000\n"
               "   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000\n")
        ctx = make_ctx([("warp-tmp", tmp), ("ps -A", ps), ("/proc/net/tcp", tcp)])
        findings, checks, data = deep_system.tmp_binaries(ctx)
        by = {f["description"]: f for f in findings}
        self.assertEqual(by["Frida em /data/local/tmp (detectado pelo conteúdo)"]["evidence"]["arquivos"], ["/data/local/tmp/srv"])
        self.assertEqual(by["Frida em /data/local/tmp (detectado pelo conteúdo)"]["evidence"]["hashes"], ["ab" * 32])
        self.assertEqual(by["Executável nativo em /data/local/tmp"]["evidence"]["arquivos"], ["/data/local/tmp/tool/injector"])
        self.assertIn("Scripts do Roblox em /data/local/tmp", by)
        process = by["Processo rodando de pasta gravável como root"]
        self.assertEqual(process["evidence"]["processos"], ["root /data/local/tmp/srv"])
        self.assertEqual(process["level"], "PROVÁVEL")
        self.assertEqual(by["Porta padrão do Frida aberta (27042)"]["evidence"]["portas"], [27042])
        self.assertEqual(data["arquivos_tmp"], 4)


class RootTests(unittest.TestCase):
    def test_private_folder_structure_libs_and_webview_ignored(self):
        text = ("D /data/data/com.roblox.client ./files\nD /data/data/com.roblox.client ./files/Delta\n"
                "D /data/data/com.roblox.client ./files/Delta/Autoexecute\n"
                "D /data/data/com.roblox.client ./app_webview\n"
                "F /data/data/com.roblox.client ./files/Delta/Autoexecute/farm.lua\n"
                "F /data/data/com.roblox.client ./files/libhook.so\n"
                "F /data/data/com.roblox.client ./app_webview/libwebview.so\n"
                "F /data/data/com.roblox.client ./files/Delta/workspace/IY_FE.iy\n")
        ctx = make_ctx(privilege={"root": True})
        findings = deep_system.private_findings(ctx, deep_system.private_entries(text))
        by = {f["description"]: f for f in findings}
        self.assertIn("files/Delta", by["Estrutura de executor dentro da pasta privada do Roblox"]["evidence"]["pastas"])
        self.assertEqual(by["Biblioteca nativa na pasta privada do Roblox"]["evidence"]["bibliotecas"], ["files/libhook.so"])
        self.assertIn("Configuração de hub de scripts na pasta privada do Roblox", by)

    def test_clean_private_folder(self):
        text = ("D /data/data/com.roblox.client ./files\nD /data/data/com.roblox.client ./files/logs\n"
                "F /data/data/com.roblox.client ./shared_prefs/prefs.xml\n")
        ctx = make_ctx(privilege={"root": True})
        self.assertEqual(deep_system.private_findings(ctx, deep_system.private_entries(text)), [])

    def test_hook_scope_and_hidden_root(self):
        def run(joined, requires):
            if "magisk.db" in joined:
                return CommandResult(True, "hit /data/adb/lspd/config/modules_config.db\nhit /data/adb/magisk.db\ndir lspd\n")
            return CommandResult(True, "")
        ctx = make_ctx(run, privilege={"root": True})
        findings, checks = deep_system.root_checks(ctx)
        by = {f["description"]: f for f in findings}
        self.assertEqual(by["Roblox no escopo de um módulo LSPosed"]["level"], "PROVÁVEL")
        self.assertEqual(by["Root configurado para se esconder do Roblox"]["evidence"]["origem"], "Magisk DenyList")
        self.assertTrue(all(c["status"] == "OK" for c in checks))

    def test_without_root_nothing_runs(self):
        ctx = make_ctx(privilege={"adb": True})
        findings, checks = deep_system.root_checks(ctx)
        self.assertEqual(findings, [])
        self.assertFalse(any("su" in call for call, _ in ctx.calls))


class CollectTests(unittest.TestCase):
    def test_consent_gate(self):
        ctx = make_ctx(consent={"deep_system": False})
        result = deep_system.collect(ctx)
        self.assertEqual((result["status"], ctx.calls), ("NÃO VERIFICADO", []))

    def test_without_privilege_reports_coverage_and_never_raises(self):
        ctx = make_ctx(privilege={"adb": False, "root": False})
        result = deep_system.collect(ctx)
        self.assertEqual(result["module"], "M13")
        self.assertEqual(result["findings"], [])
        self.assertTrue(any(c["reason"] == "Requer ADB, Shizuku ou root." for c in result["checks"]))

    def test_ai_payload_accepts_m13(self):
        report = {"verdict": "SUSPEITO", "score": 40, "partial_coverage": True,
                  "modules": [{"module": f"M{i}", "status": "OK"} for i in range(1, 14)]}
        modules = [{"findings": [{"module": "M13", "level": "PROVÁVEL"}]}]
        payload = ai_analysis._payload(report, modules)
        self.assertEqual(len(payload["modules"]), 13)
        self.assertEqual(payload["finding_counts"], [{"group": "M13:PROVÁVEL", "count": 1}])


if __name__ == "__main__":
    unittest.main()
