"""Verificação na nuvem: seleção de achados, hashes, regras de decisão e relatório."""
import hashlib
import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from warp_scanner import verification
from warp_scanner.report import verification_lines

ROOT = Path(__file__).resolve().parents[1]
WEIGHTS = json.loads((ROOT / "settings.json").read_text(encoding="utf-8"))["weights"]
INSTALLED = "c" * 64


def finding(fid, level="PROVÁVEL", category="cliente modificado", weight=70, module="M3", **evidence):
    return {"id": fid, "module": module, "level": level, "category": category, "description": "Achado " + fid,
            "weight": weight, "evidence": evidence}


def vt(hits=0, label="", status="catalogado"):
    return {"status": status, "malicioso": hits, "suspeito": 0, "total": 60, "ameaca": label, "nome": "", "deteccoes": [], "nomes": []}


def ai(verdict, confidence=90):
    return {"avaliacao": verdict, "confianca": confidence, "motivo": "teste"}


class DecideTests(unittest.TestCase):
    def test_ai_confirms_probable_with_technical_evidence(self):
        self.assertEqual(verification.decide(finding("a"), vt(), ai("cheat_confirmado"), WEIGHTS)[:2], ("CONFIRMADO", 100))

    def test_ai_alone_cannot_confirm_a_hint(self):
        outcome = verification.decide(finding("a", level="INDÍCIO", weight=10), vt(), ai("cheat_confirmado"), WEIGHTS)
        self.assertEqual(outcome[:2], ("PROVÁVEL", 40))

    def test_low_confidence_changes_nothing(self):
        self.assertIsNone(verification.decide(finding("a"), vt(), ai("cheat_confirmado", 60), WEIGHTS))

    def test_virustotal_cheat_label_confirms_probable(self):
        outcome = verification.decide(finding("a"), vt(9, "riskware.roblox/delta"), None, WEIGHTS)
        self.assertEqual(outcome[0], "CONFIRMADO")
        self.assertIn("VirusTotal", outcome[2])

    def test_virustotal_generic_malware_does_not_confirm(self):
        self.assertIsNone(verification.decide(finding("a"), vt(9, "trojan.banker/agent"), None, WEIGHTS))

    def test_ai_false_positive_downgrades_name_only_hint(self):
        outcome = verification.decide(finding("a", category="arquivo", level="PROVÁVEL", weight=40), vt(0), ai("falso_positivo"), WEIGHTS)
        self.assertEqual(outcome[:2], ("INDÍCIO", 0))

    def test_ai_cannot_clear_content_evidence_or_detected_files(self):
        self.assertIsNone(verification.decide(finding("a"), vt(0), ai("falso_positivo", 99), WEIGHTS))
        self.assertIsNone(verification.decide(finding("a", category="arquivo"), vt(4, "x"), ai("falso_positivo", 99), WEIGHTS))

    def test_confirmed_stays_confirmed(self):
        self.assertIsNone(verification.decide(finding("a", level="CONFIRMADO", category="arquivo"), vt(0), ai("falso_positivo"), WEIGHTS))


class SelectTests(unittest.TestCase):
    def test_hash_sources_and_privacy_of_details(self):
        with tempfile.TemporaryDirectory() as folder:
            storage = Path(folder)
            (storage / "Download").mkdir()
            (storage / "Download" / "jogo.zip").write_bytes(b"apk-content")
            modules = [
                {"module": "M10", "data": {"apk_base": {"sha256": INSTALLED, "package": "com.roblox.client", "signatarios": ["d" * 64]}}},
                {"module": "M3", "findings": [finding("f1", path="Download/jogo.zip", package="com.roblox.client")]},
                {"module": "M13", "findings": [finding("f2", module="M13", marcadores=["LSPatch"]),
                                               finding("f3", module="M13", category="instrumentação", weight=40,
                                                       hashes=["E" * 64], arquivos=["/data/local/tmp/sub/srv"])]},
                {"module": "M8", "findings": [finding("f4", category="scripts", weight=55, sha256="f" * 64)]},
                {"module": "M6", "findings": [finding("f5", category="configuração", level="INFORMATIVO", weight=0)]},
            ]
            chosen = verification.select(modules, storage, time.monotonic() + 10)
            digests = {f["id"]: d for f, d in chosen}
            self.assertEqual(digests["f1"], hashlib.sha256(b"apk-content").hexdigest())
            self.assertEqual(digests["f2"], INSTALLED)
            self.assertEqual(digests["f3"], "e" * 64)
            self.assertEqual(digests["f4"], "f" * 64)
            self.assertNotIn("f5", digests)
            body = verification.payload(chosen, modules)
        items = {i["id"]: i for i in body["items"]}
        self.assertEqual(items["f1"]["details"]["arquivo"], "jogo.zip")
        self.assertEqual(items["f3"]["details"]["arquivos"], ["srv"])
        self.assertNotIn(folder, json.dumps(body))
        self.assertEqual(body["apk"]["certificados"], ["d" * 64])

    def test_hash_limit(self):
        modules = [{"module": "M8", "findings": [finding(f"id{i:06d}", sha256=f"{i:064x}") for i in range(12)]}]
        chosen = verification.select(modules, "/x", time.monotonic() + 1)
        self.assertEqual(sum(1 for _, d in chosen if d), verification.MAX_HASHES)


class FlowTests(unittest.TestCase):
    def test_apply_updates_findings_and_summary(self):
        f1, f2 = finding("f1"), finding("f2", category="arquivo", weight=40)
        chosen = [(f1, "a" * 64), (f2, "")]
        response = {"ok": True, "virustotal": {"a" * 64: vt(8, "hacktool.roblox")},
                    "ia": {"status": "OK", "resumo": "APK modificado.", "itens": [
                        {"id": "f1", **ai("cheat_confirmado", 95)}, {"id": "f2", **ai("falso_positivo", 85)}]}}
        summary = verification.apply(chosen, response, WEIGHTS)
        self.assertEqual((f1["level"], f1["weight"]), ("CONFIRMADO", 100))
        self.assertEqual((f2["level"], f2["weight"]), ("INDÍCIO", 0))
        self.assertEqual(f1["evidence"]["virustotal"], "8/60 detecções · hacktool.roblox")
        self.assertIn("PROVÁVEL → CONFIRMADO", f1["evidence"]["decisao_verificacao"])
        self.assertEqual(len(summary["alteracoes"]), 2)
        lines = verification_lines(summary)
        self.assertIn("IA: APK modificado.", lines)

    def test_without_invite_nothing_is_sent(self):
        ctx = SimpleNamespace(storage=Path("/x"), settings={"weights": WEIGHTS})
        with patch("warp_scanner.discord.saved_invite", return_value=""), \
                patch.object(verification, "request", side_effect=AssertionError("envio")):
            result = verification.verify(ctx, [], "WARP-TESTE")
        self.assertEqual(result["status"], "NÃO VERIFICADO")

    def test_end_to_end_with_relay(self):
        f1 = finding("f1", sha256="a" * 64)
        modules = [{"module": "M3", "findings": [f1]}]
        ctx = SimpleNamespace(storage=Path("/x"), settings={"weights": WEIGHTS})
        sent = {}

        def fake_request(url, body, headers, max_bytes, timeout):
            sent.update(url=url, body=json.loads(body))
            return json.dumps({"ok": True, "virustotal": {"a" * 64: vt(0, status="nao_catalogado")},
                               "ia": {"status": "OK", "resumo": "ok", "itens": [{"id": "f1", **ai("cheat_confirmado", 90)}]}}).encode()
        with patch("warp_scanner.discord.saved_invite", return_value="convite"), \
                patch("warp_scanner.discord.cloud_token", return_value="tok"), \
                patch.object(verification, "request", side_effect=fake_request):
            result = verification.verify(ctx, modules, "WARP-TESTE")
        self.assertTrue(sent["url"].endswith("/verify"))
        self.assertEqual(sent["body"]["items"][0]["sha256"], "a" * 64)
        self.assertEqual(f1["level"], "CONFIRMADO")
        self.assertIn("não catalogado", f1["evidence"]["virustotal"])
        self.assertEqual(result["status"], "OK")


if __name__ == "__main__":
    unittest.main()
