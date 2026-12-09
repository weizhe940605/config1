#!/usr/bin/env python3
"""Package subidj manifest/JavaScript pairs into duoidj bundled plugins.

Run from the repository root:
    python3 scripts/package_subidj.py
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
from pathlib import Path


def package(source_dir: Path, output_dir: Path, dry_run: bool = False) -> list[str]:
    manifests = sorted(source_dir.glob("*-manifest.json"))
    if not manifests:
        raise SystemExit(f"No *-manifest.json files found in {source_dir}")

    generated: list[tuple[Path, bytes]] = []
    missing: list[str] = []

    for manifest_path in manifests:
        stem = manifest_path.name.removesuffix("-manifest.json")
        js_path = source_dir / f"{stem}.js"
        if not js_path.is_file():
            missing.append(str(js_path))
            continue

        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise SystemExit(f"Cannot read {manifest_path}: {exc}") from exc

        js_bytes = js_path.read_bytes()
        integrity = "sha256-" + base64.b64encode(hashlib.sha256(js_bytes).digest()).decode("ascii")
        bundled = copy.deepcopy(manifest)
        plugin_id = str(bundled.get("id", ""))
        if ".ext." in plugin_id:
            bundled["id"] = plugin_id.replace(".ext.", ".bundled.", 1)
        elif ".bundled." not in plugin_id:
            bundled["id"] = f"{plugin_id}.bundled" if plugin_id else f"com.idj.bundled.{stem}"
        bundled["entry"] = f"{stem}.js"
        bundled.setdefault("integrity", {}).setdefault("files", {})[f"{stem}.js"] = integrity

        generated.extend(
            [
                (output_dir / f"{stem}.js", js_bytes),
                (
                    output_dir / f"{stem}-manifest.json",
                    (json.dumps(bundled, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
                ),
            ]
        )

    if missing:
        raise SystemExit("Missing JavaScript partner(s):\n" + "\n".join(missing))

    if not dry_run:
        output_dir.mkdir(parents=True, exist_ok=True)
        for path, content in generated:
            path.write_bytes(content)

    return [str(path) for path, _ in generated]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path("subidj"), help="Source directory")
    parser.add_argument("--output", type=Path, default=Path("duoidj"), help="Output directory")
    parser.add_argument("--dry-run", action="store_true", help="List files without writing them")
    args = parser.parse_args()

    files = package(args.source, args.output, args.dry_run)
    action = "Would generate" if args.dry_run else "Generated"
    print(f"{action} {len(files) // 2} plugin pair(s):")
    for path in files:
        print(f"  {path}")


if __name__ == "__main__":
    main()
