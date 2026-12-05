"""Invoke the user's external mld-tools installation on staged melodies."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from Keitai_ExternalTools import MLD_TOOLS, resolve_tool, tool_python


def process_melodies(melodies, tools=None, dry_run=False):
    melodies = Path(melodies)
    if dry_run:
        print(f"[DRY] Would run external mld-tools on {melodies}.")
        return
    folder = resolve_tool(MLD_TOOLS, tools)
    if folder is None:
        print("mld-tools skipped at user request; staged melody files retained.")
        return
    if melodies.is_symlink():
        raise ValueError(f"Melody output must be a regular directory: {melodies}")
    with tempfile.TemporaryDirectory(prefix="keitai-mld-", dir=melodies.parent) as work:
        recovered = Path(work) / "extracted"
        recovered.mkdir()
        subprocess.run([tool_python(folder), str(folder / MLD_TOOLS.entrypoint),
                        str(melodies), "--out_dir", str(recovered)],
                       stdin=subprocess.DEVNULL, check=True, timeout=300,
                       env=dict(os.environ, PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1"))
        if not any(recovered.rglob("*.mld")):
            print("mld-tools produced no MLD files; staged melody files retained.")
            return
        # Match upstream's lossless melody handling: retain all staged sources,
        # including .dwn files and anything the external parser cannot decode.
        converted = melodies / "extracted"
        converted.mkdir(exist_ok=True)
        for item in sorted(recovered.iterdir()):
            target = converted / item.name
            number = 1
            while target.exists():
                target = converted / f"{item.stem}_{number}{item.suffix}"
                number += 1
            shutil.move(str(item), str(target))
