"""Pastas de executor, APK sem ferramentas externas, anti-bypass e memória."""
import hashlib
import io
import json
import os
import struct
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace

from warp_scanner import anti_bypass, apk_inspect, cheats, deep_names, processes, review, tas
from warp_scanner.core import CommandResult, Context, adb_prefix
from warp_scanner.executor_folders import classify, executor_brands, verdict
from warp_scanner.safety import iter_allowed_files

ROOT = Path(__file__).resolve().parents[1]
SIGNATURES = json.loads((ROOT / "signatures.json").read_text(encoding="utf-8"))
SETTINGS = json.loads((ROOT / "settings.json").read_text(encoding="utf-8"))
OFFICIAL = SIGNATURES["roblox"]["official_certificates_sha256"][0]


def make_ctx(storage, consent=None, privilege=None, run=None):
    args = SimpleNamespace(max_files=2000, max_seconds=10, adb_serial=None, max_file_kb=512)
    ctx = Context(args, SIGNATURES, SETTINGS, consent or {"files": True, "installed_apps": True}, Path(storage))
    if privilege:
        ctx.privilege.update(privilege)
    if run:
        ctx.run = run
    return ctx


def touch(root, *paths):
    for rel in paths:
        path = Path(root) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("fixture", encoding="utf-8")


# ------------------------------------------------------------- APK sintético

def _lp(data):
    return struct.pack("<I", len(data)) + data


def axml(package, debuggable=False):
    strings = ["manifest", "package", "application", "debuggable", package]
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
        attributes = b"".join(struct.pack("<IIIHBBI", 0xFFFFFFFF, n, raw, 8, 0, kind, value)
                              for n, raw, kind, value in attrs)
        size = 36 + len(attributes)
        return (struct.pack("<HHIII", 0x0102, 16, size, 1, 0xFFFFFFFF) +
                struct.pack("<IIHHHHHH", 0xFFFFFFFF, name, 20, 20, len(attrs), 0, 0, 0) + attributes)

    chunks = pool + tag(0, [(1, 4, 0x03, 4)]) + tag(2, [(3, 0xFFFFFFFF, 0x12, 0xFFFFFFFF if debuggable else 0)])
    return struct.pack("<HHI", 0x0003, 8, 8 + len(chunks)) + chunks


def der(tag, content):
    length = len(content)
    head = bytes([length]) if length < 128 else bytes([0x82]) + length.to_bytes(2, "big")
    return bytes([tag]) + head + content


CERT_A = der(0x30, der(0x02, b"\x01") + der(0x0C, b"executor-fixture"))


def build_apk(package="com.roblox.client", libs=("libroblox.so",), certificate=CERT_A, scheme="v2", debuggable=False):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("AndroidManifest.xml", axml(package, debuggable))
        archive.writestr("classes.dex", b"dex\n035\0")
        for lib in libs:
            archive.writestr("lib/arm64-v8a/" + lib, b"\x7fELF")
        if scheme == "v1":
            signed = der(0x30, der(0x02, b"\x01") + der(0x31, b"") + der(0x30, der(0x06, b"\x2a")) +
                         der(0xA0, certificate))
            archive.writestr("META-INF/CERT.RSA", der(0x30, der(0x06, b"\x2a\x86") + der(0xA0, signed)))
    data = buffer.getvalue()
    if scheme != "v2":
        return data
    eocd = data.rfind(b"PK\x05\x06")
    cd_offset = struct.unpack_from("<I", data, eocd + 16)[0]
    signed_data = _lp(b"") + _lp(_lp(certificate)) + _lp(b"")
    signer = _lp(signed_data) + _lp(b"") + _lp(b"")
    value = _lp(_lp(signer))
    pair = struct.pack("<QI", 4 + len(value), 0x7109871A) + value
    size = len(pair) + 8 + 16
    block = struct.pack("<Q", size) + pair + struct.pack("<Q", size) + b"APK Sig Block 42"
    patched = bytearray(data[:cd_offset] + block + data[cd_offset:])
    eocd += len(block)
    struct.pack_into("<I", patched, eocd + 16, cd_offset + len(block))
    return bytes(patched)


class ApkInspectTests(unittest.TestCase):
    def test_manifest_libraries_and_v2_certificate(self):
        info = apk_inspect.inspect_bytes(build_apk(debuggable=True))
        self.assertEqual(info["package"], "com.roblox.client")
        self.assertTrue(info["roblox_library"])
        self.assertTrue(info["debuggable"])
        self.assertEqual(info["signature_scheme"], "v2")
        self.assertEqual(info["certificate_sha256"], hashlib.sha256(CERT_A).hexdigest())

    def test_v1_pkcs7_certificate(self):
        info = apk_inspect.inspect_bytes(build_apk(scheme="v1"))
        self.assertEqual(info["signature_scheme"], "v1")
        self.assertEqual(info["certificate_sha256"], hashlib.sha256(CERT_A).hexdigest())

    def test_assess_resigned_cloned_and_official(self):
        official = {OFFICIAL}
        resigned = apk_inspect.inspect_bytes(build_apk())
        self.assertEqual(apk_inspect.assess(resigned, official)[1], "modded_client")
        clone = apk_inspect.inspect_bytes(build_apk(package="com.delta.client"))
        self.assertIn("outro identificador", apk_inspect.assess(clone, official)[2])
        resigned["certificate_sha256"] = OFFICIAL
        self.assertIsNone(apk_inspect.assess(resigned, official))
        unrelated = apk_inspect.inspect_bytes(build_apk(package="com.example.game", libs=("libgame.so",)))
        self.assertIsNone(apk_inspect.assess(unrelated, official))

    def test_disguised_apk_is_found_by_content(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "Download").mkdir()
            (root / "Download" / "atualizacao.zip").write_bytes(build_apk())
            ctx = make_ctx(root)
            ctx.files = list(iter_allowed_files(root, SIGNATURES, stats=ctx.file_stats))
            findings = []
            data = cheats._inspect_apks(ctx, findings, [])
            self.assertEqual(data["nao_oficiais"], 1)
            self.assertEqual(findings[0]["level"], "PROVÁVEL")
            self.assertEqual(findings[0]["evidence"]["path"], "Download/atualizacao.zip")


# -------------------------------------------------------- pastas de executor

class ExecutorFolderTests(unittest.TestCase):
    def scan(self, root):
        ctx = make_ctx(root)
        ctx.files = list(iter_allowed_files(root, SIGNATURES, 2000, 10, ctx.file_stats))
        result = cheats.collect(ctx)
        return ctx, {f["evidence"]["path"]: f for f in result["findings"] if f["category"] == "pasta de executor"}

    def test_delta_folder_with_structure_is_probable(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            touch(root, "Delta/Autoexecute/a.lua", "Delta/Workspace/IY_FE.iy", "Delta/Scripts/farm.txt")
            ctx, found = self.scan(root)
            self.assertEqual(found["Delta"]["level"], "PROVÁVEL")
            self.assertEqual(found["Delta"]["weight"], SETTINGS["weights"]["executor_folder"])
            self.assertIn("Infinite Yield", found["Delta"]["evidence"]["hubs"])
            self.assertIn(root / "Delta" / "Autoexecute" / "a.lua", ctx.files)

    def test_renamed_and_hidden_folders(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            touch(root, "Meus Arquivos/Autoexec/x.lua", "Meus Arquivos/Workspace/cfg.json", ".arceusx/Workspace/a.lua")
            _, found = self.scan(root)
            self.assertEqual(found["Meus Arquivos"]["description"], "Estrutura de executor em pasta com outro nome")
            self.assertEqual(found[".arceusx"]["level"], "PROVÁVEL")

    def test_homonymous_folders_stay_weak(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            touch(root, "Codex/notas.lua", "Delta/foto.txt", "Projetos/scripts/build.lua")
            _, found = self.scan(root)
            self.assertEqual(found["Codex"]["level"], "INDÍCIO")
            self.assertEqual(found["Codex"]["weight"], SETTINGS["weights"]["hint"])
            self.assertEqual(found["Delta"]["weight"], 0)
            self.assertNotIn("Projetos", found)

    def test_emptied_structure_is_reported(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for sub in ("Autoexecute", "Workspace", "Scripts"):
                (root / "Delta" / sub).mkdir(parents=True)
            info = classify(root / "Delta", executor_brands(SIGNATURES))
            self.assertTrue(info["empty_structure"])
            self.assertEqual(verdict(info)[2], "Pasta de executor com a estrutura esvaziada")

    def test_workspace_inside_roblox_data_folder(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            touch(root, "Android/data/com.roblox.client/files/Fluxus/Workspace/hub.lua")
            ctx, found = self.scan(root)
            self.assertIn("Android/data/com.roblox.client/files/Fluxus", found)
            self.assertIn(root / "Android/data/com.roblox.client/files/Fluxus/Workspace/hub.lua", ctx.files)


# ---------------------------------------------------- varredura profunda

class DeepScanTests(unittest.TestCase):
    def test_expression_and_name_classes_are_disjoint(self):
        expression = deep_names.find_expression(SIGNATURES)
        self.assertEqual(expression.count("("), expression.count(")"))
        dirs = deep_names.dir_names(SIGNATURES)
        self.assertEqual(deep_names.classify_name("macro.tas", dirs), "tas")
        self.assertEqual(deep_names.classify_name("IY_FE.iy", dirs), "hub")
        self.assertEqual(deep_names.classify_name("Delta", dirs), "dir")
        self.assertEqual(deep_names.classify_name(".Autoexecute", dirs), "dir")
        self.assertEqual(deep_names.classify_name("frida-server-16", dirs), "tool")
        self.assertEqual(deep_names.classify_name("fotos", dirs), "")

    def test_local_walk_collects_deep_hits_outside_allowed_roots(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            touch(root, "SD/Hydrogen/autoexec/a.lua", "SD/Hydrogen/workspace/b.lua", "Jogo/cfg.rfld", "x.tas")
            ctx = make_ctx(root)
            ctx.privilege = {"root": False, "adb": False}
            found, _, _ = tas.collect(ctx, 5)
            self.assertEqual(len(found), 1)
            kinds = {(hit["kind"], Path(hit["path"]).name) for hit in ctx.deep_hits}
            self.assertIn(("dir", "Hydrogen"), kinds)
            self.assertIn(("hub", "cfg.rfld"), kinds)
            ctx.executor_folders = []
            findings, check = anti_bypass.deep_artifacts(ctx)
            descriptions = {f["description"] for f in findings}
            self.assertIn("Pasta de executor com estrutura de scripts", descriptions)
            self.assertIn("Configuração de hub de scripts do Roblox", descriptions)

    def test_known_folders_are_not_duplicated(self):
        ctx = make_ctx("/storage/emulated/0")
        ctx.executor_folders = [{"path": "Delta"}]
        ctx.deep_hits = [{"kind": "dir", "path": "/storage/emulated/0/Delta", "name": "Delta", "area_kind": "primary"},
                         {"kind": "dir", "path": "/storage/emulated/0/Delta/Autoexecute", "name": "Autoexecute",
                          "area_kind": "primary"}]
        self.assertEqual(anti_bypass.deep_artifacts(ctx)[0], [])


# ---------------------------------------------------------- anti-bypass

class AntiBypassTests(unittest.TestCase):
    def test_deleted_entry_is_unexplained_but_created_entry_is_not(self):
        # Metadados simulados: o ctime real depende do sistema (no Windows é a
        # criação; no Linux, os.utime também o atualiza para "agora").
        from unittest.mock import patch
        now = time.time()
        old = now - 86400
        folder = SimpleNamespace(stat=lambda follow_symlinks=False: SimpleNamespace(st_mtime=now - 60))
        keep = (SimpleNamespace(name="keep.txt"), SimpleNamespace(st_ctime=old, st_mtime=old))
        with patch.object(anti_bypass, "_entries", return_value=[keep]):
            self.assertIsNotNone(anti_bypass.unexplained_change(folder, now))
        created = (SimpleNamespace(name="novo"), SimpleNamespace(st_ctime=now - 60, st_mtime=now - 60))
        with patch.object(anti_bypass, "_entries", return_value=[keep, created]):
            self.assertIsNone(anti_bypass.unexplained_change(folder, now))
        stale = SimpleNamespace(stat=lambda follow_symlinks=False: SimpleNamespace(st_mtime=old))
        with patch.object(anti_bypass, "_entries", return_value=[keep]):
            self.assertIsNone(anti_bypass.unexplained_change(stale, now))

    def test_future_files_tolerate_zip_timezones(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            touch(root, "Download/zip.txt", "Download/clock.lua")
            now = time.time()
            os.utime(root / "Download/zip.txt", (now, now + 10 * 3600))
            os.utime(root / "Download/clock.lua", (now, now + 30 * 3600))
            ctx = make_ctx(root)
            ctx.files = [root / "Download/zip.txt", root / "Download/clock.lua"]
            hits, zipped = anti_bypass.future_files(ctx, now)
            self.assertEqual([h["path"] for h in hits], ["Download/clock.lua"])
            self.assertEqual(zipped, 1)

    def test_trash_with_executor_and_scripts(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            touch(root, "Android/.Trash/files/.trashed-1790000000-Delta Executor.apk",
                  "Android/.Trash/files/.trashed-1790000000-farm.lua", "Android/.Trash/files/foto.jpg")
            findings, check = anti_bypass.trash_signals(make_ctx(root))
            self.assertEqual(len(findings), 2)
            self.assertEqual(check["status"], "OK")

    def test_mtp_and_kernel_markers(self):
        def run(argv, requires="none", timeout=8, max_bytes=0):
            return CommandResult(True, "mtp,adb\n" if argv[-1] == "sys.usb.state" else "")
        findings, check = anti_bypass.usb_signals(make_ctx("/x", run=run))
        self.assertEqual(findings[0]["description"], "Transferência de arquivos por USB (MTP) ativa")
        self.assertRegex("Linux version 5.10-ksu-g1234", anti_bypass._KERNEL_MARKERS)
        self.assertIsNone(anti_bypass._KERNEL_MARKERS.search("Linux version 5.10.198-android12-9-g8a1b"))

    def test_residual_and_installed_packages(self):
        listing = {"-3": "package:com.example.app\npackage:com.roblox.client2\npackage:catch_.me_.if_.you_.can_\n",
                   "-u": "package:com.example.app\npackage:com.roblox.client2\npackage:com.tsng.hidemyapplist\n"
                         "package:catch_.me_.if_.you_.can_\n"}

        def run(argv, requires="none", timeout=8, max_bytes=0):
            if argv[:3] == ["pm", "list", "packages"]:
                return CommandResult(True, listing["-u" if "-u" in argv else "-3"])
            return CommandResult(False)
        ctx = make_ctx("/x", run=run)
        packages, capability = cheats.installed_packages(ctx)
        self.assertEqual(capability, "none")
        tools = {f["description"]: f["level"] for f in cheats.tool_findings(ctx, packages, capability)}
        self.assertEqual(tools["App com identificador do Roblox que não é o cliente oficial"], "PROVÁVEL")
        self.assertEqual(tools["Ferramenta instalada: GameGuardian"], "PROVÁVEL")
        findings, _ = anti_bypass.residual_packages(ctx)
        self.assertEqual([f["evidence"]["package"] for f in findings], ["com.tsng.hidemyapplist"])

    def test_fan_apps_are_not_clones(self):
        ctx = make_ctx("/x")
        findings = cheats.tool_findings(ctx, ["com.skins.forroblox.free", "free.robux.roblox.quiz",
                                              "com.fixture.robloxmodmenu"], "none")
        self.assertEqual([(f["evidence"]["package"], f["level"]) for f in findings],
                         [("com.fixture.robloxmodmenu", "INDÍCIO")])

    def test_official_vng_client_is_not_a_clone(self):
        ctx = make_ctx("/x")
        self.assertEqual(cheats.tool_findings(ctx, ["com.roblox.client", "com.roblox.client.vnggames"], "none"), [])


# --------------------------------------------------- memória e capacidades

class MemoryAndCapabilityTests(unittest.TestCase):
    MAPS = "7a00000000-7a00100000 rw-p 00000000 00:00 0   [anon:scudo:primary]\n"

    def ctx_with(self, counts):
        output = " 4 WARPREGION\n" + "".join(f" 2 {name}\n" for name in counts)

        def run(argv, requires="none", timeout=8, max_bytes=0):
            return CommandResult(True, output)
        return make_ctx("/x", consent={"memory_scan": True}, privilege={"root": True}, run=run)

    def test_many_executor_functions_are_probable(self):
        findings, check = processes.memory_scan(self.ctx_with(processes.EXECUTOR_API[:14]), "123", self.MAPS)
        self.assertEqual(findings[0]["level"], "PROVÁVEL")
        self.assertEqual(check["status"], "OK")

    def test_game_anticheat_strings_do_not_trigger(self):
        findings, _ = processes.memory_scan(self.ctx_with(["getgenv", "hookmetamethod", "identifyexecutor"]), "1", self.MAPS)
        self.assertEqual(findings, [])

    def test_memory_scan_requires_consent_and_root(self):
        ctx = self.ctx_with(processes.EXECUTOR_API)
        ctx.consent = {}
        self.assertEqual(processes.memory_scan(ctx, "1", self.MAPS)[0], [])
        ctx.consent, ctx.privilege["root"] = {"memory_scan": True}, False
        self.assertEqual(processes.memory_scan(ctx, "1", self.MAPS)[0], [])

    def test_shizuku_prefix_without_adb_pairing(self):
        ctx = make_ctx("/x", privilege={"adb": True, "adb_via": "shizuku"})
        self.assertEqual(adb_prefix(ctx), ["rish", "-c"])
        ctx.args.adb_serial = "127.0.0.1:5555"
        self.assertEqual(adb_prefix(ctx)[:3], ["adb", "-s", "127.0.0.1:5555"])

    def test_correlation_summarizes_independent_sources(self):
        ctx = make_ctx("/x")
        folder = ctx.finding("M3", "pasta de executor", "Pasta", {"path": "Delta"}, "PROVÁVEL", "executor_folder")
        client = ctx.finding("M10", "cliente modificado", "APK", {"target": "x"}, "PROVÁVEL", "modded_client")
        modules = [{"module": "M3", "findings": [folder]}, {"module": "M10", "findings": [client]},
                   {"module": "M12", "findings": []}]
        review.correlate(modules, ctx)
        summary, = modules[2]["findings"]
        self.assertEqual(summary["weight"], 0)
        self.assertEqual(len(summary["evidence"]["fontes"]), 2)


if __name__ == "__main__":
    unittest.main()
