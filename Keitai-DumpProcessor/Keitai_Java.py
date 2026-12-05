"""Discover raw Java stores and run KeitaiTools on temporary copies.

The converter runs in a separate Python process so its generic ``util`` and
``phonetypes`` modules cannot collide with the processor's other support tools.
"""
from contextlib import contextmanager
from dataclasses import dataclass, field
import json
import logging
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile
from Keitai_ExternalTools import KEITAI_TOOLS, ToolConfigurationError, resolve_tool, tool_python


APPLI_EXTENSIONS = {".jar", ".jam", ".sp", ".scr", ".jad", ".rms", ".sdf"}


@dataclass
class JavaStore:
    path: Path
    types: tuple
    expected_jars: int
    source_files: set = field(default_factory=set)


@dataclass
class JavaPreparation:
    generated_root: object = None
    consumed_files: set = field(default_factory=set)
    errors: int = 0


def _entries(directory):
    """Case-insensitive lookups, excluding links out of an extracted dump."""
    return {p.name.lower(): p for p in directory.iterdir() if not p.is_symlink()}


def _files(directory):
    return {name: p for name, p in _entries(directory).items() if p.is_file()}


def _store_at(directory):
    entries = _entries(directory)
    files = {name: p for name, p in entries.items() if p.is_file()}
    folders = {name: p for name, p in entries.items() if p.is_dir()}

    # NEC and Panasonic layouts: require a JAR with its matching metadata.
    if all(name in folders for name in ("adf", "jar", "sp")):
        adfs, jars = _files(folders["adf"]), _files(folders["jar"])
        named = [p for name, p in jars.items()
                 if name.startswith("jar") and name[3:].isdigit()
                 and any(prefix + name[3:] in adfs for prefix in ("adf", "adffile"))]
        numbered = [p for name, p in jars.items() if name.isdigit() and name in adfs]
        if named:
            expected = sum(name.startswith("jar") and name[3:].isdigit() for name in jars)
            return JavaStore(directory, ("Null3Folder", "NullPlain3Folder", "NullPlain3FolderCSP"), expected)
        if numbered:
            return JavaStore(directory, ("ModernP",), sum(name.isdigit() for name in jars))

    # Numbered per-app directories. An empty numbered directory is insufficient.
    nec_jars, df_jars = [], []
    sharp_jars, sharp_sources = [], set()
    for name, folder in folders.items():
        # Avoid descending through every arbitrary directory during this probe.
        if not (any(c.isdigit() for c in name) or "_" in name or name.endswith(".jav")):
            continue
        child = _files(folder)
        if name.isdigit() and "jar" in child and any(n.startswith("adf") for n in child):
            nec_jars.extend(p for n, p in child.items() if n in ("jar", "mini"))
        raw_jars = [p for n, p in child.items() if n in ("jar", "fulljar", "minijar")]
        if raw_jars and ("jam" in child or "fjjam.db" in files):
            df_jars.extend(raw_jars)
        if name.endswith(".jav"):
            pairs = [p for n, p in child.items()
                     if n.endswith(".jar") and p.stem.lower() + ".adf" in child]
            sharp_jars.extend(pairs)
            for jar in pairs:
                sharp_sources.update(p for p in child.values()
                                     if p.stem.lower() == jar.stem.lower()
                                     and p.suffix.lower() in {".jar", ".adf", ".scp"})
    if nec_jars and "fjjam.db" not in files:
        return JavaStore(directory, ("ModernN",), len(nec_jars))
    if df_jars:
        return JavaStore(directory, ("D/F",), len(df_jars))
    if sharp_jars:
        return JavaStore(directory, ("SHOld",), len(sharp_jars), sharp_sources)

    # Flat Sharp containers contain both the JAR and its metadata.
    apls = [p for p in files.values() if p.suffix.lower() == ".apl"]
    if apls:
        return JavaStore(directory, ("SH",), len(apls))

    motorola_markers = {"j2mepck", "j2mest.sys", "j2mest.usr", "trjava.log"}
    if motorola_markers <= files.keys():
        jars = [p for name, p in files.items()
                if name.endswith(".jar") and p.stem.lower() + ".adf" in files]
        if jars:
            stems = {p.stem.lower() for p in jars}
            sources = {p for p in files.values() if p.stem.lower() in stems
                       and p.suffix.lower() in {".adf", ".jar", ".rms"}}
            return JavaStore(directory, ("M",), len(jars), sources)

    sony_jars = [p for name, p in files.items()
                 if name.endswith(".jar") and p.stem.lower() + ".dat" in files]
    if sony_jars:
        sources = {p for jar in sony_jars for p in files.values()
                   if p.stem.lower() == jar.stem.lower()
                   and p.suffix.lower() in {".jar", ".dat", ".scr"}}
        return JavaStore(directory, ("SO",), len(sony_jars), sources)
    return None


def discover_java_stores(root, excluded=None):
    """Search arbitrary directory trees; never stop at a misleading ancestor."""
    stores = []
    for directory, dirs, _ in os.walk(root, followlinks=False):
        path = Path(directory)
        dirs[:] = sorted(name for name in dirs
                         if not (path / name).is_symlink()
                         and (excluded is None or (path / name).resolve() != excluded))
        try:
            store = _store_at(path)
        except OSError as exc:
            print(f"[WARN] Could not inspect Java layout in {path}: {exc}", file=sys.stderr)
            continue
        if store:
            stores.append(store)
    return stores


def iter_sort_inputs(original, generated, output, consumed):
    """Keep generated paths relative to the same logical input directory."""
    for source_root in (original, generated):
        if source_root is None:
            continue
        for directory, dirs, files in os.walk(source_root, followlinks=False):
            path = Path(directory)
            dirs[:] = sorted(name for name in dirs
                             if not (path / name).is_symlink()
                             and (path / name).resolve() != output)
            files = sorted(name for name in files
                           if not (path / name).is_symlink() and path / name not in consumed)
            yield source_root, directory, dirs, files


@contextmanager
def prepare_java(input_root, output, tools=None, dry_run=False, enabled=True):
    preparation = JavaPreparation()
    if not enabled:
        yield preparation
        return
    stores = discover_java_stores(input_root, output)
    if not stores:
        print("Java discovery: no supported raw app stores found.")
        yield preparation
        return

    print(f"Java discovery: {len(stores)} raw app store(s) found.")
    configuration_error = None
    if not dry_run:
        try:
            tools = resolve_tool(KEITAI_TOOLS, tools)
        except ToolConfigurationError as exc:
            configuration_error = str(exc)
            tools = None
    with tempfile.TemporaryDirectory(prefix="keitai-java-") if not dry_run else _no_workspace() as temporary:
        if temporary:
            preparation.generated_root = Path(temporary) / "generated"
        for index, store in enumerate(stores, 1):
            relative = store.path.relative_to(input_root)
            if dry_run:
                print(f"[DRY] CONVERT Java {store.path} ({'/'.join(store.types)}; {store.expected_jars} JAR(s))")
                continue
            if tools is None:
                if configuration_error:
                    preparation.errors += 1
                    print(f"[WARN] {configuration_error}", file=sys.stderr)
                else:
                    print(f"Java conversion skipped for {relative} at user request.")
                continue

            work = Path(temporary) / str(index)
            stage = work / "source"
            log_relative = Path("java_conversion_logs") / f"store_{index:03}.log"
            log_path = output / log_relative
            partial = False
            try:
                def ignore(directory, names):
                    paths = [Path(directory) / name for name in names]
                    # Flat extractors also inspect new/old subfolders; those
                    # are discovered independently, with their own source paths.
                    flat = store.types in (("SO",), ("SH",), ("M",))
                    return [p.name for p in paths if p.is_symlink() or p.resolve() == output
                            or (flat and p.is_dir())]
                shutil.copytree(store.path, stage, ignore=ignore)
                log_path.parent.mkdir(parents=True, exist_ok=True)
                result_path = work / "result.json"
                command = [tool_python(tools), str(Path(__file__).resolve()), "--worker",
                           str(tools), str(stage), str(result_path), *store.types]
                environment = dict(os.environ, PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1")
                with log_path.open("w", encoding="utf-8") as log:
                    result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=log,
                                            stderr=subprocess.STDOUT, timeout=300, env=environment)
                if not result_path.is_file():
                    raise RuntimeError(f"Converter exited with {result.returncode} without a result; check conversion log.")
                converted = json.loads(result_path.read_text(encoding="utf-8"))
                if result.returncode or converted.get("error"):
                    raise RuntimeError(converted.get("error", f"Converter exited with {result.returncode}"))
                for warning in converted.get("warnings", []):
                    print(f"[WARN] Java recovery: {warning}", file=sys.stderr)
                generated = Path(converted["output"])
                exported_jars = converted["files"].get(".jar", 0)
                partial = exported_jars < store.expected_jars
                if partial:
                    preparation.errors += 1
                    print(f"[WARN] {store.path}: Recovered {exported_jars} of {store.expected_jars} expected JARs; check conversion log.", file=sys.stderr)
                target = preparation.generated_root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copytree(generated, target, dirs_exist_ok=True)
                if not partial:
                    preparation.consumed_files.update(store.source_files)
                print(f"Java converted: {relative} ({converted['phone_type']}; {exported_jars} JAR(s))")
            except Exception as exc:
                if not partial:
                    preparation.errors += 1
                print(f"[WARN] Java conversion failed for {store.path}: {exc}. See {log_path}", file=sys.stderr)
        yield preparation


@contextmanager
def _no_workspace():
    yield None


def _worker(tools, source, result_path, types):
    """Call the extractors directly: the upstream CLI may prompt on failure."""
    result = {}
    try:
        sys.path.insert(0, str(tools))
        import kttools
        from util.structure_utils import get_output_folder_name
        logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")
        # A fixed layout bypasses broad upstream tests; ambiguous 3-folder
        # layouts still use the upstream detectors in their established order.
        phone_type = types[0] if len(types) == 1 else next(
            (name for name in types if kttools.PHONE_TYPES[name]().test_structure(str(source))), None)
        if phone_type is None and "NullPlain3Folder" in types:
            # Upstream's detectors require adfN even when adffileN alone is
            # sufficient for its extractor. Discovery already verified pairs.
            folders = _entries(source)
            if any(name.startswith("adffile") for name in _files(folders["adf"])):
                split_sp = any(p.is_dir() for p in folders["sp"].iterdir())
                phone_type = "NullPlain3FolderCSP" if split_sp else "NullPlain3Folder"
        if phone_type is None:
            raise ValueError("No KeitaiTools extractor recognized the candidate layout.")
        extractor = kttools.PHONE_TYPES[phone_type]()
        extractor.extract(str(source))
        output = source.parent / get_output_folder_name()
        for function, _ in sorted(kttools.POSTPROCESS_OPTIONS, key=lambda item: item[0].__name__):
            function(str(output))
        counts = {}
        warnings = []

        def warn(message):
            warnings.append(message)
            logger = logging.getLogger(__name__)
            logger.warning(message)

        for path in output.rglob("*"):
            if path.is_file():
                if path.suffix.lower() not in APPLI_EXTENSIONS:
                    continue
                counts[path.suffix.lower()] = counts.get(path.suffix.lower(), 0) + 1
                if path.suffix.lower() == ".jar":
                    jam = path.with_suffix(".jam")
                    mini_jam = path.with_name(path.stem.removesuffix("_mini") + ".jam")
                    if not jam.is_file() and not mini_jam.is_file():
                        warn(f"{path.name}: no matching JAM; keeping the recovered JAR.")
                    # A damaged archive is still valuable preservation data.
                    # Inspection must never discard it or the rest of a store.
                    try:
                        with zipfile.ZipFile(path) as archive:
                            bad_member = archive.testzip()
                        if bad_member is not None:
                            warn(f"{path.name}: CRC check failed for {bad_member!r}; keeping the JAR unchanged.")
                    except Exception as exc:
                        warn(f"{path.name}: archive integrity check failed ({type(exc).__name__}: {exc}); keeping the JAR unchanged.")
        if not counts.get(".jar"):
            raise ValueError("KeitaiTools produced no JAR files.")
        result.update(phone_type=phone_type, output=str(output), files=counts, warnings=warnings)
    except Exception as exc:
        result["error"] = str(exc)
        if isinstance(exc, ImportError):
            result["error"] += ". Install converter dependencies with: python -m pip install construct scsu"
        logging.exception("Java conversion failed")
    result_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return 1 if "error" in result else 0


if __name__ == "__main__":
    if len(sys.argv) < 6 or sys.argv[1] != "--worker":
        sys.exit("This module is invoked by Keitai_DumpProcessor.py.")
    sys.exit(_worker(Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4]), sys.argv[5:]))
