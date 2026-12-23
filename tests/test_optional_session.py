"""O scan local termina mesmo quando o celular nunca recebeu um convite."""
from contextlib import ExitStack, redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import scan
from warp_scanner import ui
from warp_scanner.core import unavailable


class OptionalSessionTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.mock = lambda target, **kw: stack.enter_context(patch(target, **kw))
        stack.enter_context(patch.dict(os.environ, {"WARP_SESSION_TOKEN": "", "WARP_RELAY_URL": scan.config.RELAY_URL}))
        self.stdout = stack.enter_context(redirect_stdout(io.StringIO()))
        self.mock("getpass.getpass", side_effect=AssertionError("Pedido de token"))
        self.mock("builtins.input", side_effect=AssertionError("Pergunta inesperada"))
        self.invite = self.mock("scan.saved_invite", return_value="")
        self.cloud = self.mock("scan.cloud_token", return_value="auto.fixture")
        self.send = self.mock("scan.send", return_value=(True, "Enviado"))
        self.avatar = self.mock("scan.fetch_headshot", return_value=None)

    def test_full_local_flow_saves_both_formats_without_interactive_session(self):
        # Substitui o aparelho e cada coletor. O fluxo principal e a gravação são reais.
        self.mock("scan.os", new=SimpleNamespace(**{**vars(os), "name": "posix"}))
        self.mock("scan.Path.is_file", return_value=True)
        self.mock("scan.ui.consent_screen", return_value={"discord": False, "files": False})
        self.mock("scan.ui.adb_guide")
        self.mock("warp_scanner.package_exports.select")
        self.mock("warp_scanner.privilege.privilege_probe", return_value={"mode": "PADRÃO"})
        self.mock("scan.load_signatures", return_value=({}, "fixture", ""))
        self.mock("scan.collect_integrity", return_value={"status": "TESTE"})
        collectors = ("roblox", "identity", "cheats", "traces", "downloads_browser", "environment",
                      "processes", "scripts_clipboard", "device_history", "authenticity", "network",
                      "anti_bypass", "deep_system")
        for i, name in enumerate(collectors, 1):
            self.mock(f"warp_scanner.{name}.collect", return_value=unavailable(f"M{i}", "teste"))
        with tempfile.TemporaryDirectory() as folder:
            rc = scan.main(["--adb", "--plain", "--nick", "Exemplo", "--output", folder])
            self.assertEqual(rc, 0)
            files = sorted(Path(folder).glob("relatorio_*"))
            self.assertEqual([f.suffix for f in files], [".json", ".txt"])
            result = json.loads(files[0].read_text(encoding="utf-8"))
            self.assertFalse(result["session_code"])
            self.assertEqual(len(result["modules"]), 13)
        self.assertIn("Verificação local concluída", self.stdout.getvalue())
        self.cloud.assert_not_called()
        self.send.assert_not_called()

    def test_no_cloud_questions_without_invite_or_on_dry_run(self):
        self.mock("warp_scanner.discord.saved_invite", return_value="")
        self.mock("warp_scanner.ui.choice", return_value=True)
        ask = self.mock("warp_scanner.ui.yes_no", return_value=True)
        for dry_run in (False, True):
            consent = ui.consent_screen(dry_run=dry_run)
            self.assertFalse(consent["cloud_verification"] or consent["ai_analysis"])
        self.assertFalse(any("VirusTotal" in call.args[0] or "OpenAI" in call.args[0] for call in ask.call_args_list))

    def test_invite_creates_distinct_sessions_and_sends_only_after_approval(self):
        self.invite.return_value = "fixture"
        args = scan.arguments(["--nick", "Exemplo"])
        other = scan.arguments([])
        scan.prepare_session(args)
        scan.prepare_session(other)
        self.assertRegex(args.session_code, r"^WARP-[A-F0-9]{16}$")
        self.assertNotEqual(args.session_code, other.session_code)
        self.assertFalse(args.verify_ownership)
        self.mock("scan.save_report", return_value=True)
        self.mock("scan.ui.yes_no", side_effect=[False, True])
        self.mock("scan.envelope", return_value={"payload": {}})
        report = {"session_code": args.session_code, "scan_id": "fixture"}
        self.assertEqual(scan.finish_report(report, [], args), 0)
        self.cloud.assert_not_called()
        self.send.assert_not_called()
        self.assertEqual(scan.finish_report(report, [], args), 0)
        self.cloud.assert_called_once_with("fixture", args.session_code)
        self.send.assert_called_once_with({"payload": {}}, token="auto.fixture", direct=False)

    def test_public_code_alone_cannot_authorize_delivery(self):
        args = scan.arguments(["--session-code", "WARP-TESTE", "--nick", "Exemplo"])
        scan.prepare_session(args)
        self.assertTrue(args.verify_ownership)
        self.assertFalse(scan.deliver({"session_code": args.session_code}, [], False))
        self.send.assert_not_called()
        self.cloud.assert_not_called()

    def test_expired_invite_never_prompts_for_fallback(self):
        self.invite.return_value = "fixture"
        self.cloud.side_effect = ValueError
        self.assertFalse(scan.deliver({"session_code": "WARP-TESTE"}, [], False))
        self.send.assert_not_called()
        self.assertNotIn("fixture", self.stdout.getvalue())

    def test_local_save_failure_is_reported(self):
        self.mock("scan.save_report", return_value=False)
        self.assertEqual(scan.finish_report({}, [], scan.arguments([])), 1)
        self.send.assert_not_called()

    def test_new_phone_without_invite_can_use_cloud_and_share_only_after_consent(self):
        from warp_scanner.discord import temporary_token
        from warp_scanner import ai_analysis, verification
        code = "WARP-ABCDEF"
        token = "auto.fixture"
        self.mock("warp_scanner.discord.saved_invite", return_value="")
        self.mock("warp_scanner.ui.choice", return_value=True)
        self.mock("warp_scanner.ui.yes_no", return_value=True)
        self.mock("scan.save_report", return_value=True)
        self.mock("scan.envelope", return_value={"payload": {}})
        self.mock("warp_scanner.ai_analysis._payload", return_value={})
        ai = self.mock("warp_scanner.ai_analysis.request", return_value=b'{}')
        self.mock("warp_scanner.verification.select", return_value=[{}])
        self.mock("warp_scanner.verification.payload", return_value={})
        vt = self.mock("warp_scanner.verification.request", return_value=b'{}')

        def run(args):
            self.assertNotIn("WARP_SCAN_ONCE", os.environ)
            self.assertFalse(temporary_token("WARP-OUTRO"))
            scan.prepare_session(args)
            self.assertFalse(args.verify_ownership)
            consent = ui.consent_screen(session_code=code)
            self.assertTrue(consent["ai_analysis"] and consent["cloud_verification"])
            report = {"session_code": code, "scan_id": "fixture"}
            ai_analysis.analyze(report)
            verification.verify(SimpleNamespace(storage=Path(".")), [], code)
            for call in (ai, vt):
                self.assertEqual(call.call_args.args[2]["Authorization"], "Bearer "+token)
            self.send.assert_not_called()
            return scan.finish_report(report, [], args)

        self.mock("scan.run_scan", side_effect=run)
        with patch.dict(os.environ, {"WARP_SCAN_ONCE": token}):
            self.assertEqual(scan.main(["--adb", "--session-code", code]), 0)
        self.assertFalse(temporary_token(code))
        self.send.assert_called_once_with({"payload": {}}, token=token, direct=False)
        self.cloud.assert_not_called()
        self.assertNotIn(token, self.stdout.getvalue())

    def test_temporary_authorization_is_never_forwarded_to_another_relay(self):
        with patch.dict(os.environ, {"WARP_RELAY_URL":"https://other.invalid", "WARP_SCAN_ONCE":"auto.fixture"}):
            with self.assertRaises(ValueError):
                scan.main(["--session-code", "WARP-ABCDEF"])
        self.send.assert_not_called()
