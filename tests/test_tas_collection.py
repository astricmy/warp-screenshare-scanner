from contextlib import redirect_stdout
import io
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from warp_scanner import tas
from warp_scanner.tas_roots import Area


class DeviceWideTASTests(unittest.TestCase):
    def test_android_progress_keeps_area_names_out_of_terminal(self):
        areas = [Area(Path("storage") / str(i), f"PRIVATE_AREA_{i}", "primary") for i in range(3)]
        output = io.StringIO()
        with patch.object(tas.tas_roots, "discover", return_value=(areas, [])), \
             patch.object(tas.Path, "is_file", return_value=True), \
             patch.object(tas.tas_android, "scan_area", return_value=([], "OK", "")), \
             redirect_stdout(output), patch.object(output, "isatty", return_value=True):
            _, summary, checks = tas.collect(SimpleNamespace(privilege={}), 10)
        self.assertEqual(summary["status"], "OK")
        self.assertEqual(len(checks), 3)
        self.assertIn("3/3", output.getvalue())
        self.assertNotIn("PRIVATE_AREA", output.getvalue())

    def test_loose_files_across_volumes_with_one_inaccessible_area(self):
        with tempfile.TemporaryDirectory() as folder:
            workspace = Path(folder)
            areas = [Area(workspace / name, name, kind) for name, kind in (
                ("Interno", "primary"), ("Cartao", "removable"), ("Termux", "termux"), ("Protegida", "data"))]
            for area in areas[:3]:
                nested = area.path / "Jogos" / "replays"
                nested.mkdir(parents=True)
                (nested / "partida.TAS").touch()
            with zipfile.ZipFile(areas[0].path / "copia.zip", "w") as archive:
                archive.writestr("interno.tas", "fixture")
            ctx = SimpleNamespace(storage=areas[0].path, privilege={},
                                  finding=lambda m,c,d,e,l,w,**kw: {"evidence": e})
            with patch.object(tas.tas_roots, "discover", return_value=(areas, [])), \
                 patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("ZIP aberto")):
                matches, summary, checks = tas.collect(ctx, 10)
        self.assertEqual(len(matches), 3)
        self.assertTrue(all(f["evidence"]["caminho_android"].endswith("partida.TAS") for f in matches))
        self.assertEqual(summary["status"], "PARCIAL")
        self.assertEqual([c["status"] for c in checks], ["OK", "OK", "OK", "NÃO VERIFICADO"])
