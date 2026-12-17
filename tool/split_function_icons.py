"""Convert Billow's 4 x 4 indigo icon sheet into individual, tintable SVGs.

    python tool/split_function_icons.py function-icons.png icons/

The sheet may have a white or transparent background. Check the order and
silhouettes visually before adopting a newly generated sheet.
"""
import argparse
from pathlib import Path

import numpy as np
from PIL import Image, ImageOps

from trace_mark import trace

NAMES = (
    "network", "apps", "bolt", "sliders",
    "sun", "cpu", "info", "activity",
    "home", "globe", "layers", "settings",
    "route", "database", "terminal", "power",
)


def vector(cell: Image.Image, name: str) -> str:
    # Composite on white before separating the dark outline and blue accent.
    flat = Image.new("RGB", cell.size, "white")
    flat.paste(cell, mask=cell.getchannel("A"))
    pixels = np.asarray(flat)
    ink = pixels[:, :, 1] < 180
    blue = ink & (pixels[:, :, 2] > 165)
    shape = Image.fromarray(ink)
    box = shape.getbbox()
    if not box or not box[0] or not box[1] or box[2] == cell.width or box[3] == cell.height:
        raise ValueError(f"{name}: empty or clipped symbol, check the grid")
    side = max(box[2] - box[0], box[3] - box[1])

    def path(mask: Image.Image) -> str:
        square = Image.new("L", (side, side))
        crop = mask.crop(box)
        square.paste(crop.convert("L"), ((side - crop.width) // 2, (side - crop.height) // 2))
        return trace(square, 24, 2, resolution=160, tolerance=0.85, min_area=25)

    body = path(shape)
    accent = path(Image.fromarray(blue))
    if not body or not accent:
        raise ValueError(f"{name}: missing outline or accent")
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill-rule="evenodd">\n'
        f'  <path fill="var(--icon-ink, #232344)" d="{body}"/>\n'
        f'  <path fill="var(--icon-accent, #6965F6)" d="{accent}"/>\n'
        '</svg>\n'
    )


def split(sheet: Image.Image) -> dict[str, str]:
    if sheet.width != sheet.height:
        raise ValueError("Expected a square 4 x 4 sheet")
    edges = [round(i * sheet.width / 4) for i in range(5)]
    images = {}
    for i, name in enumerate(NAMES):
        y, x = divmod(i, 4)
        bounds = (edges[x], edges[y], edges[x + 1], edges[y + 1])
        images[name] = vector(sheet.crop(bounds).convert("RGBA"), name)
    return images


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sheet", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    with Image.open(args.sheet) as source:
        images = split(ImageOps.exif_transpose(source))
    targets = {args.destination / f"{name}.svg": data for name, data in images.items()}
    if not args.force and any(path.exists() for path in targets):
        parser.error("Icons already exist. Choose a new folder or use --force.")
    args.destination.mkdir(parents=True, exist_ok=True)
    for path, data in targets.items():
        path.write_text(data, encoding="utf-8")
    print(f"Wrote {len(targets)} icons to {args.destination}")


if __name__ == "__main__":
    main()
