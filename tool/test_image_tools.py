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
