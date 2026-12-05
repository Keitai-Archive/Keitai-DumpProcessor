#!/usr/bin/env python3
"""
Recursive sorter for Keitai assets with:
- .img header extraction (legacy 0x80 and NEC 0xBC JPEG payloads)
- .mht / .dmt extraction:
  * Standard MHTML (multipart/related)
  * Fallback for HTTP-capture style files (concatenated HTTP/1.x responses)
- .ucp extraction (UCP files are ZIP archives)
- .afd extraction (AFD files contain embedded GIF images)
- Optional phone model suffix added to filenames (before extension) for:
  * emoji, gifs, jpgs, bmp

Usage:
  python Keitai_DumpProcessor.py /path/to/input /path/to/output
  python Keitai_DumpProcessor.py --p "SH-10C" --no-flatten /in /out
"""

import argparse
import os
import sys
import shutil
import tempfile
import mimetypes
import subprocess
import re
import struct
import zipfile
import io
from typing import Optional, Tuple
from pathlib import Path
from urllib.parse import urlparse
from Keitai_PanasonicHeaderStrip import scan_and_strip_dir, PREAMBLE_OFFSET
from Keitai_Media import find_gifs, image_info, media_end
from Keitai_Formats import detected_payloads, is_http_container, nf32_responses
from Keitai_Java import APPLI_EXTENSIONS, iter_sort_inputs, prepare_java
from Keitai_ExternalTools import KEITAI_TOOLS, MLD_TOOLS, ToolConfigurationError, resolve_tool, settings_path
from Keitai_Melodies import process_melodies
from Keitai_Sony import sony_assets, sony_container, MAX_CONTAINER_BYTES

try:
    from PIL import Image
except ImportError:
    print("This script requires Pillow. Install it with: pip install pillow", file=sys.stderr)
    sys.exit(1)

# email parser (used for real MHTML)
try:
    from email import policy
    from email.parser import BytesParser
    HAVE_EMAIL = True
except Exception:
    HAVE_EMAIL = False

# -------- Config / Mappings --------

APPLI_EXTS = APPLI_EXTENSIONS
KISEKAE_EXTS = {'.ucp', '.ucm', '.vui'}
MACHICHARA_EXTS = {'.cfd', '.mmd'}
FLASH_EXTS = {'.swf'}
BOOK_EXTS = {'.zbf'}
HTML_EXTS = {'.html', '.htm'}
JPG_EXTS = {'.jpg', '.jpeg'}
PNG_EXTS = {'.png'}
BMP_EXTS = {'.bmp'}
GIF_EXTS = {'.gif'}
MIDI_EXTS = {'.mid'}
MELODIES_EXTS = {'.mld', '.mel', '.dwn'}
TORUCA_EXTS = {'.trc'}
VIDEO_EXTS = {'.3gp', '.3g2', '.mp4', '.m4a', '.mp2'}
PDF_EXTS = {'.pdf'}
AUDIO_EXTS = {'.amr', '.awb'}

CATEGORIES_ORDER = [
    "emoji",
    "gifs",
    "charaden",
    "appli",
    "kisekae",
    "machichara",
    "flash",
    "book files",
    "html",
    "pdf",
    "camera photos",
    "jpgs",
    "png",
    "bmp",
    "midi",
    "melodies",
    "toruca",
    "videos",
    "audio",
    "system icons",
]

# categories that receive a phone suffix
PHONE_SUFFIX_CATS = {"emoji", "gifs", "jpgs", "bmp"}

# How the suffix is formatted in filenames (before extension)
PHONE_SUFFIX_FMT = "_{tag}"

# -------- Helpers --------

def is_file_all_zeros(fp: Path, offset: int = 0) -> bool:
    """Check if a file contains only null bytes (0x00)."""
    try:
        chunk_size = 1024 * 1024  # 1MB chunks
        with open(fp, 'rb') as f:
            f.seek(offset)
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                if any(b != 0 for b in chunk):
                    return False
        return True
    except Exception:
        return False

def is_empty_scratchpad(fp: Path) -> bool:
    """Recognize raw empty SPs and SPs with KeitaiTools' 64-byte size table."""
    if is_file_all_zeros(fp):
        return True
    try:
        with fp.open('rb') as stream:
            header = stream.read(64)
        if len(header) != 64:
            return False
        sizes = []
        padding = False
        for size in struct.unpack('<16I', header):
            if size == 0xFFFFFFFF:
                padding = True
            elif padding:
                return False
            else:
                sizes.append(size)
        if sizes and sum(sizes) == fp.stat().st_size - 64:
            return is_file_all_zeros(fp, offset=64)
    except OSError:
        pass
    return False


def plan_appli_destinations(root: Path, files, input_root: Path, output: Path,
                            flatten: bool, reserved: set):
    """Reserve one basename for each app's entire JAR/JAM/SP/SDF set."""
    groups = {}
    for name in files:
        path = root / name
        if path.suffix.lower() in APPLI_EXTS:
            groups.setdefault(path.stem.casefold(), []).append(path)
    targets, empty = {}, set()
    for paths in groups.values():
        is_empty = any(p.suffix.lower() == '.sp' and is_empty_scratchpad(p) for p in paths)
        folder = output / 'appli'
        if is_empty:
            folder /= 'Empty_SP'
            empty.update(paths)
        if not flatten:
            folder /= root.relative_to(input_root)
        stem = paths[0].stem
        index = 0
        while True:
            basename = stem if index == 0 else f'{stem}_{index}'
            # Reserve missing components too, so separate apps stay separate.
            candidates = [folder / (basename + ext) for ext in APPLI_EXTS]
            if all(not p.exists() and str(p).casefold() not in reserved for p in candidates):
                break
            index += 1
        reserved.update(str(p).casefold() for p in candidates)
        targets.update({p: folder / (basename + p.suffix) for p in paths})
    return targets, empty


def is_image_corrupt(fp: Path) -> bool:
    """
    Check if an image file is corrupt or not viewable.
    Returns True if corrupt, False if valid.
    """
    try:
        image_info(fp.read_bytes())
        return False  # Image is valid
    except Exception:
        return True  # Image is corrupt

def preprocess_mhtml(raw: bytes) -> bytes:
    """
    Some containers (e.g., Decomail DMT) prepend a non-MIME line like 'Decomail-Template'
    before the real MIME headers. Trim to the first MIME header if found.
    """
    starts = [raw.find(marker) for marker in (b"MIME-Version:", b"Content-Type:")]
    starts = [i for i in starts if 0 <= i < 512]
    if starts:
        return raw[min(starts):]
    return raw

def is_camera_image(im) -> bool:
    """Use camera EXIF when available, including photos below VGA resolution."""
    w, h = im.size
    try:
        model = im.getexif().get(272) or ""
    except Exception:
        model = ""
    return bool(str(model).strip("\x00 ")) or (w > 640) or (h > 480)


def is_camera_photo(p: Path) -> bool:
    ext = p.suffix.lower()
    if ext in JPG_EXTS | PNG_EXTS | BMP_EXTS:
        try:
            with Image.open(p) as im:
                return is_camera_image(im)
        except Exception:
            return False
    return False

def is_emoji_gif(p: Path) -> bool:
    if p.suffix.lower() in GIF_EXTS:
        try:
            with Image.open(p) as im:
                return im.size == (20, 20)
        except Exception:
            return False
    return False

def unique_path(p: Path) -> Path:
    if not p.exists():
        return p
    stem, suffix = p.stem, p.suffix
    n = 1
    while True:
        candidate = p.with_name(f"{stem}_{n}{suffix}")
        if not candidate.exists():
            return candidate
        n += 1

def copy_or_move(src: Path, dst: Path, move: bool):
    dst.parent.mkdir(parents=True, exist_ok=True)
    if move:
        shutil.move(str(src), str(dst))
    else:
        shutil.copy2(str(src), str(dst))

def sanitize_filename(name: str) -> str:
    lower = name.lower()
    for ext in ('.jpg', '.jpeg'):
        if lower.endswith(ext):
            name = name[:-(len(ext))]
            break
    name = ''.join(ch for ch in name if ch >= ' ')
    for ch in '<>:"/\\|?*':
        name = name.replace(ch, '_')
    name = name.rstrip(' .')
    reserved = {
        'con','prn','aux','nul','com1','com2','com3','com4','com5','com6','com7','com8','com9',
        'lpt1','lpt2','lpt3','lpt4','lpt5','lpt6','lpt7','lpt8','lpt9'
    }
    if name.lower() in reserved:
        name = f"{name}_"
    if len(name) > 240:
        name = name[:240]
    return name or "extracted"

def sanitize_tag(tag: str) -> str:
    """Safe compact tag for filenames like SH-10C, N902iS, etc."""
    tag = (tag or "").strip()
    tag = tag.replace(" ", "_")
    allowed = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-+.")
    return "".join(ch if ch in allowed else "-" for ch in tag) or ""

def append_phone_suffix(path: Path, category: str, phone_tag: str) -> Path:
    if not phone_tag or category not in PHONE_SUFFIX_CATS:
        return path
    return path.with_name(path.stem + PHONE_SUFFIX_FMT.format(tag=phone_tag) + path.suffix)

class UnsupportedImageContainer(ValueError):
    pass


def img_payload_offset(src: Path) -> int:
    """Identify supported wrappers by JPEG magic, never by extension alone."""
    with src.open('rb') as f:
        head = f.read(0xBF)
    for offset in (0, 0x80, 0xBC):
        if head[offset:offset + 3] == b'\xff\xd8\xff':
            return offset
    raise UnsupportedImageContainer("No JPEG at a supported .img payload offset (0, 0x80, 0xBC)")


def extract_img_header_name(src: Path) -> str:
    offset = img_payload_offset(src)
    if offset == 0:
        return sanitize_filename(src.stem)
    with open(src, 'rb') as f:
        # NEC's 0xBC wrapper stores its name at 0x1F, not 0x30.
        f.seek(0x1F if offset == 0xBC else 0x30)
        raw = f.read(36)
    raw = raw.split(b'\x00', 1)[0]
    try:
        name = raw.decode('shift_jis', errors='ignore').strip()
    except Exception:
        name = ""
    return sanitize_filename(name or src.stem)

def write_img_payload_as_jpg(src: Path, dest: Path) -> None:
    offset = img_payload_offset(src)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with open(src, 'rb') as fin, open(dest, 'wb') as fout:
        fin.seek(offset)
        shutil.copyfileobj(fin, fout)


def process_img_file(src: Path, out_base: Path, rel_parent: Path,
                     flatten: bool, dry_run: bool, phone_tag: str,
                     counts: dict, corrupt_tracker: dict, move: bool = False,
                     name_prefix: str = ""):
    """Export bounded payloads, preserving damaged media for later recovery."""
    payloads = detected_payloads(src)
    if not payloads:
        raise UnsupportedImageContainer("No supported media payload in this container")
    damaged = False
    image_extensions = {'.jpg', '.gif', '.png', '.bmp'}
    categories = {'.jpg': 'jpgs', '.gif': 'gifs', '.png': 'png', '.bmp': 'bmp',
                  '.swf': 'flash', '.pdf': 'pdf', '.mld': 'melodies', '.mid': 'midi',
                  '.3gp': 'videos', '.3g2': 'videos', '.mp4': 'videos', '.m4a': 'videos'}
    for item in payloads:
        category = categories[item.extension]
        warning = item.warning
        if item.extension in image_extensions | {'.swf'}:
            with src.open('rb') as stream:
                stream.seek(item.offset)
                data = stream.read(item.size)
            try:
                if item.extension in image_extensions:
                    with Image.open(io.BytesIO(data)) as im:
                        if item.extension == '.gif':
                            category = 'emoji' if im.size == (20, 20) else 'gifs'
                        elif is_camera_image(im):
                            category = 'camera photos'
                    image_info(data)
                else:
                    media_end(data)
            except Exception as error:
                warning = warning or str(error)
        base = name_prefix + sanitize_filename(item.name)
        destination_base = out_base
        if warning:
            damaged = True
            print(f"[WARN] Media preserved with integrity warning: {src}: {warning}", file=sys.stderr)
            destination_base = out_base / category / 'Corrupt'
            dest = destination_base / (base + item.extension) if flatten else destination_base / rel_parent / (base + item.extension)
            if category in corrupt_tracker:
                corrupt_tracker[category] += 1
        else:
            dest = build_dest_forced_name(out_base, category, rel_parent, flatten, base, item.extension)
        dest = append_phone_suffix(dest, category, phone_tag)
        dest = unique_path(dest)
        if dry_run:
            print(f"[DRY] EXTRACT media at {item.offset:#x} {src} -> {dest}")
        else:
            dest.parent.mkdir(parents=True, exist_ok=True)
            with src.open('rb') as source, dest.open('wb') as target:
                source.seek(item.offset)
                remaining = item.size
                while remaining:
                    chunk = source.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise OSError(f"Media payload ended early: {src}")
                    target.write(chunk)
                    remaining -= len(chunk)
        counts[category] += 1
    if move and not dry_run and not damaged:
        src.unlink()


def build_dest(base_out: Path, category: str, src: Path, root_in: Path, flatten: bool, new_ext: Optional[str]=None) -> Path:
    rel = src.relative_to(root_in)
    if flatten:
        name = src.stem + (new_ext if new_ext else src.suffix)
        return base_out / category / name
    else:
        subdir = rel.parent if str(rel.parent) != '.' else Path()
        name = src.stem + (new_ext if new_ext else src.suffix)
        return base_out / category / subdir / name

def build_dest_forced_name(base_out: Path, category: str, src_rel_parent: Path, flatten: bool, forced_basename: str, ext: str) -> Path:
    if flatten:
        return base_out / category / (forced_basename + ext)
    else:
        return base_out / category / src_rel_parent / (forced_basename + ext)

# -------- UCP Extraction --------

def extract_ucp_file(src: Path, out_base: Path, inp_root: Path, flatten: bool, dry_run: bool) -> int:
    folder_name = sanitize_filename(src.stem)
    rel_parent = src.parent.relative_to(inp_root) if src.parent != inp_root else Path()
    
    if flatten:
        extract_dir = out_base / "kisekae" / folder_name
    else:
        extract_dir = out_base / "kisekae" / rel_parent / folder_name
    
    # Place the original .ucp in the kisekae root (respecting rel_parent)
    if flatten:
        ucp_dest = out_base / "kisekae" / src.name
    else:
        ucp_dest = out_base / "kisekae" / rel_parent / src.name
    
    if dry_run:
        print(f"[DRY] KEEP UCP {src} -> {ucp_dest}")
        print(f"[DRY] EXTRACT UCP {src} -> {extract_dir}/")
        try:
            with zipfile.ZipFile(src, 'r') as zf:
                for name in zf.namelist():
                    print(f"[DRY]   - {name}")
                return len(zf.namelist()) + 1  # +1 for the kept original
        except Exception as e:
            print(f"[DRY]   Error reading UCP: {e}")
            return 1  # still count the original copy
    else:
        try:
            extract_dir.mkdir(parents=True, exist_ok=True)
            ucp_dest.parent.mkdir(parents=True, exist_ok=True)
            
            # Copy the original .ucp file to the kisekae root
            ucp_dest = unique_path(ucp_dest)
            shutil.copy2(str(src), str(ucp_dest))
            
            # Extract the ZIP contents into the subfolder
            with zipfile.ZipFile(src, 'r') as zf:
                zf.extractall(extract_dir)
                return len(zf.namelist()) + 1  # +1 for the kept original
        except Exception as e:
            print(f"[WARN] Failed to extract UCP {src}: {e}", file=sys.stderr)
            return 0

# -------- AFD (Charaden) GIF Extraction --------

def find_gif_boundaries(data: bytes) -> list:
    """Parse GIF blocks so palette/LZW bytes cannot be mistaken for trailers."""
    return find_gifs(data)

def extract_gifs_from_afd(src: Path, out_base: Path, inp_root: Path, flatten: bool, 
                          dry_run: bool, phone_tag: str, corrupt_tracker: dict) -> int:
    """
    Extract embedded GIF images from AFD (charaden) files.
    Creates a subfolder named after the AFD file and extracts GIFs there.
    Moves corrupt GIFs to a Corrupt subfolder.
    Returns the number of GIFs extracted.
    """
    try:
        data = src.read_bytes()
    except Exception as e:
        print(f"[WARN] Failed to read AFD file {src}: {e}", file=sys.stderr)
        return 0
    
    gifs = find_gif_boundaries(data)
    if not gifs:
        return 0
    
    folder_name = sanitize_filename(src.stem)
    rel_parent = src.parent.relative_to(inp_root) if src.parent != inp_root else Path()
    
    if flatten:
        extract_dir = out_base / "charaden" / folder_name
    else:
        extract_dir = out_base / "charaden" / rel_parent / folder_name
    
    extracted_count = 0
    for idx, (start, end) in enumerate(gifs):
        gif_data = data[start:end]
        gif_name = f"gif_{idx:02d}.gif"
        gif_path = unique_path(extract_dir / gif_name)
        
        if dry_run:
            print(f"[DRY] EXTRACT GIF from AFD {src} -> {gif_path} ({len(gif_data)} bytes)")
        else:
            try:
                gif_path.parent.mkdir(parents=True, exist_ok=True)
                with open(gif_path, 'wb') as f:
                    f.write(gif_data)
                
                # Check if the extracted GIF is corrupt
                if is_image_corrupt(gif_path):
                    # Move to Corrupt subfolder
                    corrupt_dir = extract_dir / "Corrupt"
                    corrupt_dir.mkdir(parents=True, exist_ok=True)
                    corrupt_path = unique_path(corrupt_dir / gif_path.name)
                    shutil.move(str(gif_path), str(corrupt_path))
                    corrupt_tracker["gifs"] += 1
                
                extracted_count += 1
            except Exception as e:
                print(f"[WARN] Failed to write GIF {gif_path}: {e}", file=sys.stderr)
    
    return extracted_count if not dry_run else len(gifs)

# -------- Classification --------

def process_sony_file(src, out, inp, flatten, dry_run, phone_tag, counts, move=False):
    """Keep the exact container before exporting any decoded derivatives."""
    with src.open('rb') as stream:
        category = sony_container(stream.read(16))
    original = unique_path(build_dest(out, category, src, inp, flatten))
    if dry_run:
        print(f"[DRY] COPY Sony container {src} -> {original}")
    else:
        copy_or_move(src, original, move=False)
    counts[category] += 1
    if src.stat().st_size > MAX_CONTAINER_BYTES:
        print(f"[WARN] Sony container retained without decoding (size limit): {src}", file=sys.stderr)
        return
    damaged = False
    for asset in sony_assets(src.read_bytes(), src.stem):
        if asset.warning:
            damaged = True
            print(f"[WARN] Sony image retained in original container: {src}: {asset.name}: {asset.warning}", file=sys.stderr)
            continue
        name = Path(sanitize_filename(asset.name))
        dest = build_dest_forced_name(out, asset.category, src.parent.relative_to(inp),
                                     flatten, name.stem, name.suffix)
        dest = unique_path(append_phone_suffix(dest, asset.category, phone_tag))
        if dry_run:
            print(f"[DRY] EXTRACT Sony asset {src} -> {dest}")
        else:
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(asset.data)
        counts[asset.category] += 1
    if move and not dry_run and not damaged:
        src.unlink()

def classify(path: Path) -> Tuple[Optional[str], Optional[str]]:
    ext = path.suffix.lower()

    with path.open('rb') as stream:
        sony_category = sony_container(stream.read(16))
    if sony_category:
        return sony_category, "extract_sony"

    if ext in GIF_EXTS:
        return ("emoji" if is_emoji_gif(path) else "gifs"), None

    if ext == '.afd':
        return "charaden", "extract_afd_gifs"

    if ext in APPLI_EXTS:
        return "appli", None
    
    # Special handling for UCP files - they need extraction
    if ext == '.ucp':
        return "kisekae", "extract_ucp"
    
    if ext in KISEKAE_EXTS:
        return "kisekae", None
    if ext in MACHICHARA_EXTS:
        return "machichara", None
    if ext in FLASH_EXTS:
        return "flash", None
    if ext in BOOK_EXTS:
        return "book files", None
    if ext in HTML_EXTS:
        return "html", None
    if ext in PDF_EXTS:
        with path.open('rb') as stream:
            wrapped = stream.read(37)
        if wrapped.startswith(b'docomo:') and wrapped[32:37] == b'%PDF-':
            return "pdf", "extract_detected_assets"
        return "pdf", None
    if ext in MELODIES_EXTS:
        return "melodies", "process_mlds"
    if ext in MIDI_EXTS:
        return "midi", None
    if ext in TORUCA_EXTS:
        return "toruca", None
    if ext in VIDEO_EXTS:
        return "videos", None
    if ext in AUDIO_EXTS:
        return "audio", None

    if ext in JPG_EXTS | PNG_EXTS | BMP_EXTS:
        if is_camera_photo(path):
            return "camera photos", None
        if ext in JPG_EXTS:
            return "jpgs", None
        if ext in PNG_EXTS:
            return "png", None
        if ext in BMP_EXTS:
            return "bmp", None

    if ext == '.img':
        return "jpgs", "extract_img_header_jpg"

    if ext in ('.mht', '.dmt'):
        return None, "extract_mhtdmt"

    if is_http_container(path):
        return None, "extract_mhtdmt"
    payloads = detected_payloads(path)
    if payloads:
        return None, "extract_detected_assets"
    return None, None

# -------- MHTML / HTTP-dump extraction --------

def _guess_name_from_part(part, idx: int) -> str:
    loc = part.get('Content-Location')
    if loc:
        try:
            path = urlparse(loc).path
            base = os.path.basename(path) or f"part{idx}"
        except Exception:
            base = f"part{idx}"
    else:
        base = part.get_param('filename', header='content-disposition')
        if not base:
            base = part.get_param('name', header='content-type')
        if not base:
            ext = mimetypes.guess_extension(part.get_content_type()) or ''
            base = f"part{idx}{ext}"
    base = os.path.basename(base)
    if '.' not in base:
        ext = mimetypes.guess_extension(part.get_content_type()) or ''
        base += ext
    mime_ext = _ext_from_ctype(part.get_content_type())
    if mime_ext and Path(base).suffix.lower() not in {'.swf', '.gif', '.jpg', '.jpeg', '.png',
                                                   '.bmp', '.html', '.htm', '.pdf', '.3gp',
                                                   '.3g2', '.mp4', '.m4a', '.mid'}:
        base = Path(base).stem + mime_ext
    return base

def process_mhtml_standard(raw: bytes, container_path: Path, out_base: Path, inp_root: Path,
                           flatten: bool, counts: dict, dry_run: bool, phone_tag: str, corrupt_tracker: dict) -> bool:
    if not HAVE_EMAIL:
        return False
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    if not msg.is_multipart():
        return False

    group = sanitize_filename(container_path.stem)
    rel_parent = container_path.parent.relative_to(inp_root) if container_path.parent != inp_root else Path()
    extracted_any = False

    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir_path = Path(tmpdir)

        for idx, part in enumerate(msg.walk()):
            if part.is_multipart():
                continue
            ctype = (part.get_content_type() or '').lower()
            name_probe = _guess_name_from_part(part, idx)
            ext = Path(name_probe).suffix.lower()
            allowed_ctypes = {"application/x-shockwave-flash", "image/gif", "image/jpeg",
                              "image/png", "image/bmp", "text/html", "application/pdf",
                              "video/3gpp", "audio/3gpp", "video/3gpp2", "video/mp4", "audio/mp4", "audio/midi"}
            allowed_exts   = {'.swf', '.gif', '.jpg', '.jpeg', '.png', '.bmp', '.html', '.htm', '.pdf', '.3gp', '.3g2', '.mp4', '.m4a', '.mid'}
            if ctype not in allowed_ctypes and ext not in allowed_exts:
                continue

            payload = part.get_payload(decode=True)
            if not payload:
                continue

            # sanitize_filename strips .jpg; preserve the extension for classify().
            fname = sanitize_filename(Path(name_probe).stem) + Path(name_probe).suffix
            stage_path = tmpdir_path / fname
            stage_path.parent.mkdir(parents=True, exist_ok=True)
            with open(stage_path, 'wb') as w:
                w.write(payload)

            category, action = classify(stage_path)
            if not category and not action:
                continue

            if action in ("extract_img_header_jpg", "extract_detected_assets"):
                process_img_file(stage_path, out_base, rel_parent / group,
                                 flatten, dry_run, phone_tag, counts, corrupt_tracker,
                                 name_prefix=group + "_" if flatten else "")
                extracted_any = True
            else:
                if not flatten:
                    dest_path = out_base / category / (rel_parent / group) / stage_path.name
                else:
                    dest_path = out_base / category / f"{group}_{stage_path.name}"
                dest_path = append_phone_suffix(dest_path, category, phone_tag)
                dest_path = unique_path(dest_path)
                
                # Check if it's a corrupt image
                image_categories = {"emoji", "gifs", "jpgs", "png", "bmp", "camera photos"}
                is_corrupt = False
                if category in image_categories and not dry_run:
                    is_corrupt = is_image_corrupt(stage_path)
                    if is_corrupt:
                        # Adjust destination to Corrupt subfolder
                        if flatten:
                            dest_path = out_base / category / "Corrupt" / dest_path.name
                        else:
                            dest_path = out_base / category / "Corrupt" / (rel_parent / group) / stage_path.name
                        dest_path = unique_path(dest_path)
                        corrupt_tracker[category] += 1
                
                if dry_run:
                    corrupt_tag = " (CORRUPT)" if is_corrupt else ""
                    print(f"[DRY] EXTRACT({container_path.suffix}){corrupt_tag} {stage_path} -> {dest_path}")
                else:
                    dest_path.parent.mkdir(parents=True, exist_ok=True)
                    shutil.move(str(stage_path), str(dest_path))
                counts[category] += 1
                extracted_any = True

    return extracted_any

HTTP_MARKER = re.compile(br'HTTP/1\.[01]\s+\d{3}')

def _parse_headers(data: bytes, start: int):
    i1 = data.find(b'\r\n\r\n', start)
    i2 = data.find(b'\n\n', start)
    if i1 == -1 and i2 == -1:
        return None
    end = min([x for x in (i1, i2) if x != -1])
    header_blob = data[start:end]
    try:
        text = header_blob.decode('iso-8859-1', errors='replace')
    except Exception:
        text = ""
    lines = re.split(r'\r?\n', text)
    status_line = lines[0] if lines else ""
    headers = {}
    for line in lines[1:]:
        if not line.strip():
            continue
        if ':' in line:
            k, v = line.split(':', 1)
            headers[k.strip().lower()] = v.strip()
    body_start = end + (4 if header_blob.find(b'\r\n') != -1 else 2)
    return status_line, headers, body_start

def _ext_from_ctype(ctype: str) -> Optional[str]:
    ctype = (ctype or '').lower()
    if 'x-shockwave-flash' in ctype:
        return '.swf'
    if 'image/gif' in ctype:
        return '.gif'
    if 'image/jpeg' in ctype:
        return '.jpg'
    if 'image/png' in ctype:
        return '.png'
    if 'image/bmp' in ctype:
        return '.bmp'
    if '3gpp2' in ctype:
        return '.3g2'
    if '3gpp' in ctype:
        return '.3gp'
    if 'video/mp4' in ctype:
        return '.mp4'
    if 'audio/mp4' in ctype:
        return '.m4a'
    if 'audio/midi' in ctype:
        return '.mid'
    if 'text/html' in ctype or 'application/xhtml+xml' in ctype:
        return '.html'
    if 'application/pdf' in ctype:
        return '.pdf'
    return None

def process_httpdump(raw: bytes, container_path: Path, out_base: Path, inp_root: Path,
                     flatten: bool, counts: dict, dry_run: bool, phone_tag: str, corrupt_tracker: dict) -> bool:
    extracted_any = False
    group = sanitize_filename(container_path.stem)
    rel_parent = container_path.parent.relative_to(inp_root) if container_path.parent != inp_root else Path()

    matches = list(HTTP_MARKER.finditer(raw))
    for idx, m in enumerate(matches):
        start = m.start()
        parsed = _parse_headers(raw, start)
        if not parsed:
            continue
        status_line, headers, body_start = parsed
        ctype = headers.get('content-type', '')
        ext = _ext_from_ctype(ctype)
        if not ext:
            continue
        try:
            clen = int(headers.get('content-length', '0'))
        except ValueError:
            clen = 0
        if clen <= 0 or body_start + clen > len(raw):
            next_start = matches[idx + 1].start() if idx + 1 < len(matches) else len(raw)
            body = raw[body_start:next_start]
        else:
            body = raw[body_start:body_start + clen]

        fname = f"part{idx:02d}{ext}"
        with tempfile.TemporaryDirectory() as tmpdir:
            stage_path = Path(tmpdir) / fname
            with open(stage_path, 'wb') as w:
                w.write(body)

            category, action = classify(stage_path)
            if not category and not action:
                continue

            if action in ("extract_img_header_jpg", "extract_detected_assets"):
                process_img_file(stage_path, out_base, rel_parent / group,
                                 flatten, dry_run, phone_tag, counts, corrupt_tracker,
                                 name_prefix=group + "_" if flatten else "")
                extracted_any = True
            else:
                if not flatten:
                    dest_path = out_base / category / (rel_parent / group) / stage_path.name
                else:
                    dest_path = out_base / category / f"{group}_{stage_path.name}"
                dest_path = append_phone_suffix(dest_path, category, phone_tag)
                dest_path = unique_path(dest_path)
                
                # Check if it's a corrupt image
                image_categories = {"emoji", "gifs", "jpgs", "png", "bmp", "camera photos"}
                is_corrupt = False
                if category in image_categories and not dry_run:
                    is_corrupt = is_image_corrupt(stage_path)
                    if is_corrupt:
                        # Adjust destination to Corrupt subfolder
                        if flatten:
                            dest_path = out_base / category / "Corrupt" / dest_path.name
                        else:
                            dest_path = out_base / category / "Corrupt" / (rel_parent / group) / stage_path.name
                        dest_path = unique_path(dest_path)
                        corrupt_tracker[category] += 1
                
                if dry_run:
                    corrupt_tag = " (CORRUPT)" if is_corrupt else ""
                    print(f"[DRY] EXTRACT({container_path.suffix}){corrupt_tag} {stage_path} -> {dest_path}")
                else:
                    dest_path.parent.mkdir(parents=True, exist_ok=True)
                    shutil.move(str(stage_path), str(dest_path))
                counts[category] += 1
                extracted_any = True

    return extracted_any

def process_mhtdmt_file(src_container: Path, out_base: Path, inp_root: Path,
                        flatten: bool, counts: dict, dry_run: bool, phone_tag: str, corrupt_tracker: dict):
    raw = src_container.read_bytes()
    if raw.startswith(b'NF32PS00'):
        messages, tail = nf32_responses(raw)
        recovered = False
        for index, message in enumerate(messages):
            label = src_container.with_name(src_container.stem + f"_response{index:03d}")
            recovered = process_httpdump(message, label, out_base, inp_root,
                                        flatten, counts, dry_run, phone_tag, corrupt_tracker) or recovered
        if tail and any(byte not in (0, 255) for byte in tail):
            print(f"[WARN] Saved-page tail retained in source: {src_container}", file=sys.stderr)
            recovered = process_httpdump(tail, src_container.with_name(src_container.stem + "_tail"),
                                        out_base, inp_root, flatten, counts, dry_run,
                                        phone_tag, corrupt_tracker) or recovered
        return recovered
    # Keep the original HTTP responses for fallback; trimming to a MIME header
    # would otherwise remove the first response and silently lose its payload.
    # Try real MHTML first
    if HAVE_EMAIL:
        if process_mhtml_standard(preprocess_mhtml(raw), src_container, out_base, inp_root, flatten, counts, dry_run, phone_tag, corrupt_tracker):
            return True
    # Fallback to HTTP-dump
    return process_httpdump(raw, src_container, out_base, inp_root, flatten, counts, dry_run, phone_tag, corrupt_tracker)

# -------- Main --------

def main():
    parser = argparse.ArgumentParser(description="Sort keitai-related files into category folders.")
    parser.add_argument("input_dir", type=Path, nargs="?")
    parser.add_argument("output_dir", type=Path, nargs="?")
    parser.add_argument("--move", action="store_true", help="Move files instead of copying.")
    parser.add_argument("--flatten", action=argparse.BooleanOptionalAction, default=True,
                        help="Flatten output within each category (default). Use --no-flatten to preserve source subfolders.")
    parser.add_argument("--dry-run", action="store_true", help="Show what would happen without writing files.")
    parser.add_argument("--complete", action="store_true", help="Archive every input and export recognized assets with a per-file manifest; requires a fresh output folder.")
    parser.add_argument("--p", dest="phone", type=str, default="", help="Phone model tag to append to GIF/JPG/BMP/emoji filenames (e.g., SH-10C).")
    parser.add_argument("--keitai-tools", type=Path, help="External KeitaiTools folder (or kttools.py); remembered after use.")
    parser.add_argument("--mld-tools", type=Path, help="External mld-tools folder (or extract_mld.py); remembered after use.")
    parser.add_argument("--configure-tools", action="store_true", help="Set up and remember external tool folders without processing a dump.")
    parser.add_argument("--skip-java", action="store_true", help="Skip automatic raw Java discovery and conversion.")
    parser.add_argument("--skip-mld", action="store_true", help="Keep sorted melodies without running mld-tools.")
    args = parser.parse_args()

    if args.configure_tools:
        if args.dry_run:
            parser.error("--configure-tools cannot be combined with --dry-run.")
        errors = 0
        for tool, supplied in ((KEITAI_TOOLS, args.keitai_tools), (MLD_TOOLS, args.mld_tools)):
            try:
                resolve_tool(tool, supplied)
            except ToolConfigurationError as exc:
                print(f"[WARN] {exc}", file=sys.stderr)
                errors += 1
        print(f"Tool settings: {settings_path()}")
        return 1 if errors else 0
    if args.input_dir is None or args.output_dir is None:
        parser.error("input_dir and output_dir are required unless --configure-tools is used.")

    inp = args.input_dir.resolve()
    out = args.output_dir.resolve()
    if not inp.exists() or not inp.is_dir():
        print(f"Input directory does not exist: {inp}", file=sys.stderr)
        sys.exit(2)

    if inp == out:
        parser.error("Input and output directories must be different.")

    if args.complete:
        from Keitai_AssetRecovery import process_tree
        try:
            result = process_tree(inp, out, phone=args.phone, flatten=args.flatten,
                                  dry_run=args.dry_run, move=args.move)
        except (OSError, ValueError) as error:
            parser.exit(2, f"Complete export failed: {error}\n")
        return 1 if result['summary']['statuses'].get('error') else 0

    with prepare_java(inp, out, tools=args.keitai_tools, dry_run=args.dry_run,
                      enabled=not args.skip_java) as java:
        return sort_dump(args, inp, out, java)


def sort_dump(args, original_input: Path, out: Path, java):
    # decide based on the ORIGINAL phone string (not the sanitized one)
    phone_raw = (args.phone or "").strip()
    auto_strip_preamble = phone_raw.lower().startswith("p")
    phone_tag = sanitize_tag(args.phone)

    # totals for preamble stripping across the whole run
    prestrip_totals = {".jpg": 0, ".jpeg": 0, ".gif": 0, ".swf": 0, ".ucp": 0, ".cfd": 0}
    linkskip_paths = set()
    counts = {cat: 0 for cat in CATEGORIES_ORDER}
    # make sure we can count MLDs even if "mlds" is not pre-initialized
    counts.setdefault("melodies", 0)
    # track extracted GIFs from AFD separately
    afd_gifs_extracted = 0
    # track files moved to Empty_SP
    empty_sp_files = 0
    # track corrupt images
    corrupt_images = {"emoji": 0, "gifs": 0, "jpgs": 0, "png": 0, "bmp": 0, "camera photos": 0}

    errors = java.errors
    unsupported_img_files = 0
    processed_dirs = set()
    reserved_appli = set()

    for inp, root, dirs, files in iter_sort_inputs(original_input, java.generated_root,
                                                  out, java.consumed_files):
        root_path = Path(root)

        # If phone model starts with 'p', strip 0x50 junk headers in-place for JPG/GIF/SWF in this folder
        if auto_strip_preamble and root_path not in processed_dirs:
            res_summary, res_skipped = scan_and_strip_dir(root_path, offset=PREAMBLE_OFFSET, dry_run=args.dry_run)
            for ext, n in res_summary.items():
                prestrip_totals[ext] = prestrip_totals.get(ext, 0) + n
            linkskip_paths.update(res_skipped)
            processed_dirs.add(root_path)

        appli_targets, empty_appli = plan_appli_destinations(
            root_path, files, inp, out, args.flatten, reserved_appli)

        for fname in files:
            src = root_path / fname

            # if this file was identified as a link-like fake, skip it completely
            if auto_strip_preamble and src in linkskip_paths:
                if args.dry_run:
                    print(f"[DRY] SKIP link-like file (no export): {src}")
                continue

            try:
                category, action = classify(src)
                
                if action == "extract_sony":
                    process_sony_file(src, out, inp, args.flatten, args.dry_run,
                                      phone_tag, counts, move=args.move)

                elif action == "extract_afd_gifs":
                    # Extract before a --move removes the input container.
                    gif_count = extract_gifs_from_afd(src, out, inp, args.flatten, args.dry_run, phone_tag, corrupt_images)
                    afd_gifs_extracted += gif_count
                    # First, copy/move the AFD file itself to charaden
                    dest = build_dest(out, "charaden", src, inp, args.flatten)
                    dest = unique_path(dest)
                    if args.dry_run:
                        print(f"[DRY] {'MOVE' if args.move else 'COPY'} {src} -> {dest}")
                    else:
                        copy_or_move(src, dest, move=args.move)
                    counts["charaden"] += 1
                    
                    
                elif action in ("extract_img_header_jpg", "extract_detected_assets"):
                    rel_parent = src.parent.relative_to(inp)
                    process_img_file(src, out, rel_parent, args.flatten,
                                     args.dry_run, phone_tag, counts,
                                     corrupt_images, move=args.move)

                elif action == "extract_ucp":
                    # Extract UCP (ZIP) file
                    extracted_count = extract_ucp_file(src, out, inp, args.flatten, args.dry_run)
                    counts["kisekae"] += extracted_count
                    
                    if args.move and not args.dry_run:
                        try: src.unlink()
                        except Exception: pass

                elif action == "process_mlds":
                    # Stage MLDs into out/melodies; we'll run the tool once after the walk.
                    melodies_dir = Path(out) / "melodies"
                    if not args.dry_run:
                        melodies_dir.mkdir(parents=True, exist_ok=True)

                    dest = unique_path(melodies_dir / src.name)
                    if args.dry_run:
                        print(f"[DRY] {'MOVE' if args.move else 'COPY'} (MLD stage) {src} -> {dest}")
                    else:
                        copy_or_move(src, dest, move=args.move)

                    # ensure key exists and count under 'melodies'
                    counts.setdefault("melodies", 0)
                    counts["melodies"] += 1

                elif action == "extract_mhtdmt":
                    processed = process_mhtdmt_file(src, out, inp, args.flatten, counts, args.dry_run, phone_tag, corrupt_images)
                    if args.move and processed and not args.dry_run and src.suffix.lower() in ('.mht', '.dmt'):
                        try: src.unlink()
                        except Exception: pass

                elif category:
                    # Check if this is an image file that might be corrupt
                    image_categories = {"emoji", "gifs", "jpgs", "png", "bmp", "camera photos"}
                    is_corrupt = False
                    
                    if category in image_categories:
                        is_corrupt = is_image_corrupt(src)
                    
                    # Build destination path
                    dest = appli_targets[src] if category == "appli" else build_dest(out, category, src, inp, args.flatten)
                    dest = append_phone_suffix(dest, category, phone_tag)
                    
                    # If corrupt, move to Corrupt subfolder
                    if is_corrupt:
                        if args.flatten:
                            dest = out / category / "Corrupt" / dest.name
                        else:
                            # Insert "Corrupt" before the filename
                            rel_parent = src.parent.relative_to(inp) if src.parent != inp else Path()
                            dest = out / category / "Corrupt" / rel_parent / dest.name
                        corrupt_images[category] += 1
                    
                    if category != "appli":
                        dest = unique_path(dest)
                    
                    if args.dry_run:
                        corrupt_tag = " (CORRUPT)" if is_corrupt else ""
                        empty_tag = " (Empty SP)" if src in empty_appli else ""
                        print(f"[DRY] {'MOVE' if args.move else 'COPY'}{corrupt_tag}{empty_tag} {src} -> {dest}")
                    else:
                        copy_or_move(src, dest, move=args.move)
                    counts[category] += 1
                    if src in empty_appli:
                        empty_sp_files += 1
                else:
                    continue

            except UnsupportedImageContainer as e:
                unsupported_img_files += 1
                print(f"[SKIP] Unsupported .img left in input: {src}: {e}", file=sys.stderr)
            except Exception as e:
                errors += 1
                print(f"[WARN] Failed to process {src}: {e}", file=sys.stderr)

    # --- Post-pass: dedupe/rename MLDs with extract_mld.py (once) ---
    try:
        melodies_in_dir = Path(out) / "melodies"
        if melodies_in_dir.is_dir() and not args.skip_mld:
            process_melodies(melodies_in_dir, tools=args.mld_tools, dry_run=args.dry_run)
    except subprocess.CalledProcessError as e:
        errors += 1
        print(f"[WARN] extract_mld.py failed with exit code {e.returncode}: {e}", file=sys.stderr)
    except Exception as e:
        errors += 1
        print(f"[WARN] Post-pass MLD processing failed: {e}", file=sys.stderr)

    # --- Summary output ---
    print("\n=== Summary ===")
    total = 0
    for cat in CATEGORIES_ORDER:
        n = counts.get(cat, 0)
        total += n
        print(f"{cat:14s}: {n}")
    print(f"Errors: {errors}")
    print(f"Total processed: {total}")
    if unsupported_img_files:
        print(f"Unsupported .img files left in input: {unsupported_img_files}")
    
    if empty_sp_files > 0:
        print(f"\nFiles moved to Empty_SP folder: {empty_sp_files}")
    
    if afd_gifs_extracted > 0:
        print(f"\nGIFs extracted from AFD files: {afd_gifs_extracted}")

    # preamble-strip stats
    strip_total = sum(prestrip_totals.values())
    if strip_total > 0 or args.dry_run:
        print("\n=== Preamble strip (offset 0x50) ===")
        for ext in (".jpg", ".jpeg", ".gif", ".swf", ".ucp", ".cfd"):
            print(f"{ext:6s}: {prestrip_totals[ext]}")
        print(f"TOTAL : {strip_total}")

    # Link-like skip stats
    skip_total = len(linkskip_paths)
    if skip_total > 0 or args.dry_run:
        print("\n=== Link-like files skipped ===")
        by_ext = {}
        for p in linkskip_paths:
            by_ext[p.suffix.lower()] = by_ext.get(p.suffix.lower(), 0) + 1
        for ext, n in sorted(by_ext.items()):
            print(f"{ext:6s}: {n}")
        print(f"TOTAL : {skip_total}")

    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main() or 0)
