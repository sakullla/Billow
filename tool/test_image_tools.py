"""Offline regression tests. Run python -m unittest discover -s tool -p test_image_tools.py."""
import base64
from contextlib import redirect_stdout
from io import BytesIO, StringIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from xml.etree import ElementTree

from PIL import Image

import generate_app_icons as icons
from split_function_icons import NAMES, split


class ImageToolsTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.config = self.root / "config.toml"
        self.config.write_text(
            'model_provider="example"\nmodel="responses"\n[model_providers.example]\n'
            'base_url="https://example.invalid/v1/"\nexperimental_bearer_token="dummy-secret"\n',
            encoding="utf-8",
        )
        self.output = self.root / "output.png"

    def run_cli(self, *args):
        stdout = StringIO()
        with patch("sys.argv", ["generate_app_icons.py", "--config", str(self.config), *args]), \
                redirect_stdout(stdout):
            icons.main()
        self.assertNotIn("dummy-secret", stdout.getvalue())
        return stdout.getvalue()

    @patch.object(icons, "request_json")
    def test_check_only_lists_models(self, request):
        request.return_value = {"data": [{"id": "demo-model"}]}
        self.run_cli("--check", "--model", "demo-model")
        request.assert_called_once_with("https://example.invalid/v1/models", "dummy-secret", timeout=60)

    @patch.object(icons, "write_assets")
    @patch.object(icons, "request_json")
    def test_standalone_uses_responses_directly_and_keeps_the_icon_set(self, request, write):
        brief = self.root / "brief.txt"
        brief.write_text("应用图标", encoding="utf-8-sig")
        buf = BytesIO()
        Image.new("RGBA", (30, 20)).save(buf, format="PNG")
        data = "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()
        request.return_value = {"output": [{"type": "image_generation_call", "result": data}]}
        self.run_cli("--prompt-file", str(brief), "--size", "1536x1024", "--output", str(self.output))
        request.assert_called_once()
        url, _, payload = request.call_args.args
        self.assertEqual(url, "https://example.invalid/v1/responses")
        self.assertEqual(payload["input"], "应用图标")
        self.assertEqual(payload["tools"][0]["size"], "1536x1024")
        with Image.open(self.output) as image:
            self.assertEqual((image.size, image.mode), ((30, 20), "RGBA"))
        write.assert_not_called()

    @patch.object(icons, "request_json")
    def test_dry_run_and_existing_files_do_not_trigger_generation(self, request):
        self.output.write_bytes(b"keep")
        self.run_cli("--dry-run", "--output", str(self.output))
        with self.assertRaisesRegex(SystemExit, "exists"):
            self.run_cli("--output", str(self.output))
        request.assert_not_called()
        self.assertEqual(self.output.read_bytes(), b"keep")

    @patch.object(icons, "request_json")
    def test_malformed_provider_results_preserve_existing_file(self, request):
        self.output.write_bytes(b"keep")
        for invalid in ("", "!!", "YWJj"):
            request.return_value = {"output": [{"type": "image_generation_call", "result": invalid}]}
            with self.assertRaises(SystemExit):
                self.run_cli("--output", str(self.output), "--force")
            self.assertEqual(self.output.read_bytes(), b"keep")

    def test_function_icons_match_reviewed_sheet(self):
        folder = icons.ROOT / "docs/images/billow-2026-12-17"
        with Image.open(folder / "function-icons.png") as sheet:
            symbols = split(sheet)
        self.assertEqual(tuple(symbols), NAMES)
        for name, data in symbols.items():
            svg = ElementTree.fromstring(data)
            self.assertEqual(svg.attrib["viewBox"], "0 0 24 24")
            self.assertEqual(len(svg), 2)
            self.assertTrue(all(path.attrib["d"] for path in svg))
            self.assertEqual(data, (folder / "icons" / f"{name}.svg").read_text(encoding="utf-8"))

    def test_invalid_grid_fails_before_export(self):
        for size in ((128, 64), (128, 128)):
            with self.assertRaises(ValueError):
                split(Image.new("RGB", size, "white"))

    def use_temp_assets(self):
        assets = self.root / "assets"
        assets.mkdir()
        self.enterContext(patch.multiple(
            icons, ROOT=self.root, ASSETS=assets, SOURCE=assets / "icon-source.png",
            PUBLIC=self.root / "public", ANDROID_RES=self.root / "res",
        ))

    @patch.object(icons, "request_json")
    def test_default_checks_all_outputs_before_generation(self, request):
        self.use_temp_assets()
        for relative in ("assets/icon-prompt.txt", "assets/mark.png", "public/brand-mark.svg",
                         "res/drawable/ic_tile.xml", "res/drawable/ic_stat_billow.xml"):
            with self.subTest(relative=relative):
                target = self.root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b"keep")
                with self.assertRaisesRegex(SystemExit, "force"):
                    self.run_cli()
                self.assertEqual(target.read_bytes(), b"keep")
                self.assertFalse(icons.SOURCE.exists())
                target.unlink()
        request.assert_not_called()

    @patch.object(icons, "request_json")
    def test_reuse_source_protects_android_drawables_and_preserves_prompt(self, request):
        self.use_temp_assets()
        icons.SOURCE.write_bytes(b"source")
        prompt = icons.ASSETS / "icon-prompt.txt"
        prompt.write_bytes(b"brief")
        drawables = icons.ANDROID_RES / "drawable"
        drawables.mkdir(parents=True)
        for name in ("ic_tile.xml", "ic_stat_billow.xml"):
            target = drawables / name
            target.write_bytes(b"keep")
            with self.assertRaisesRegex(SystemExit, name):
                self.run_cli("--reuse-source")
            self.assertEqual(target.read_bytes(), b"keep")
            target.unlink()
        self.assertEqual(prompt.read_bytes(), b"brief")
        self.assertEqual(icons.SOURCE.read_bytes(), b"source")
        request.assert_not_called()

    @patch.object(icons, "write_assets")
    @patch.object(icons, "request_json")
    def test_app_icon_generation_records_the_sent_prompt(self, request, write):
        self.use_temp_assets()
        brief = self.root / "custom.txt"
        brief.write_text("自定义浪形标志", encoding="utf-8-sig")
        buf = BytesIO()
        Image.new("RGB", (32, 32)).save(buf, format="PNG")
        request.return_value = {"output": [{"type": "image_generation_call",
                                           "result": base64.b64encode(buf.getvalue()).decode()}]}
        self.run_cli("--prompt-file", str(brief), "--model", "demo-model")
        self.assertEqual(request.call_args.args[2]["input"], "自定义浪形标志")
        self.assertEqual((icons.ASSETS / "icon-prompt.txt").read_text(encoding="utf-8"),
                         "Model: demo-model\n\n自定义浪形标志\n")
        write.assert_called_once_with(buf.getvalue(), force=False)
