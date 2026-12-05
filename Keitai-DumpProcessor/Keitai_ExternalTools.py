"""Remember user-managed external tools; never download or bundle them."""
from dataclasses import dataclass
import json
import os
from pathlib import Path
import sys
import tempfile


@dataclass(frozen=True)
class ExternalTool:
    key: str
    name: str
    entrypoint: str
    option: str
    environment: str
    website: str


KEITAI_TOOLS = ExternalTool(
    "keitai_tools", "KeitaiTools", "kttools.py", "--keitai-tools", "KEITAI_TOOLS_DIR",
    "https://github.com/memory-hunter/keitai-tools")
MLD_TOOLS = ExternalTool(
    "mld_tools", "mld-tools", "extract_mld.py", "--mld-tools", "MLD_TOOLS_DIR",
    "https://github.com/kagekiyo7/mld-tools")


class ToolConfigurationError(ValueError):
    pass


def settings_path():
    override = os.environ.get("KEITAI_DUMP_PROCESSOR_CONFIG")
    if override:
        return Path(override).expanduser().resolve()
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config")))
    return base / "Keitai-DumpProcessor" / "settings.json"


def read_settings():
    path = settings_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("tools", {}), dict):
            raise ValueError("Expected an object with a tools object")
        return data
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        raise ToolConfigurationError(f"Could not read settings at {path}: {exc}") from exc


def _folder(value, tool):
    text = str(value).strip().strip('"')
    path = Path(os.path.expandvars(text)).expanduser().resolve()
    if path.name.lower() == tool.entrypoint.lower() and path.is_file():
        path = path.parent
    if not (path / tool.entrypoint).is_file():
        raise ToolConfigurationError(f"{path} does not contain {tool.entrypoint}.")
    return path


def _remember(tool, folder):
    settings = read_settings()
    tools = settings.setdefault("tools", {})
    if tools.get(tool.key) == str(folder):
        return
    tools[tool.key] = str(folder)
    path = settings_path()
    temporary = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         prefix="settings-", suffix=".tmp", delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(settings, stream, indent=2)
            stream.write("\n")
        temporary.replace(path)
    except OSError as exc:
        raise ToolConfigurationError(f"Could not save {tool.name}'s folder to {path}: {exc}") from exc
    finally:
        if temporary and temporary.exists():
            temporary.unlink()
    print(f"Remembered {tool.name}: {folder}")


def _interactive_stdin():
    if not sys.stdin.isatty():
        return False
    if os.name == "nt":
        # Windows' NUL device can report isatty=True despite providing no input.
        import ctypes
        import msvcrt
        mode = ctypes.c_ulong()
        try:
            handle = ctypes.c_void_p(msvcrt.get_osfhandle(sys.stdin.fileno()))
            return bool(ctypes.windll.kernel32.GetConsoleMode(handle, ctypes.byref(mode)))
        except (OSError, ValueError):
            return False
    return True


def resolve_tool(tool, explicit=None, *, interactive=None, remember=True):
    """CLI > environment > saved setting; prompt only in an interactive console.

    None means the user explicitly chose to skip setup for this run. Missing or
    invalid configuration in unattended runs raises an actionable error.
    """
    candidate = explicit or os.environ.get(tool.environment) or None
    if candidate is None:
        candidate = read_settings().get("tools", {}).get(tool.key)
    problem = None
    if candidate:
        try:
            folder = _folder(candidate, tool)
            if remember:
                _remember(tool, folder)
            return folder
        except ToolConfigurationError as exc:
            problem = str(exc)
    if interactive is None:
        interactive = _interactive_stdin()
    detail = f" {problem}" if problem else ""
    unavailable = (f"{tool.name} needs an external installation.{detail} "
                   f"Install from {tool.website}, then pass {tool.option} PATH once "
                   f"or run --configure-tools in an interactive console.")
    if not interactive:
        raise ToolConfigurationError(unavailable)
    if problem:
        print(f"Saved or supplied {tool.name} folder is unavailable: {problem}")
    print(f"\nSet up {tool.name} (folder containing {tool.entrypoint}).")
    try:
        while True:
            print("  1. Provide an existing installation folder")
            print("  2. Show installation instructions")
            print("  3. Skip this tool for this run")
            choice = input("Choose 1, 2, or 3: ").strip()
            if choice in ("", "3"):
                return None
            if choice == "2":
                print(f"Install {tool.name} using the instructions at {tool.website}")
                print("You can clone the repository or download and extract its source ZIP.")
                print("Then enter its folder below, or leave it blank to continue without it.")
            elif choice != "1":
                print("Please choose 1, 2, or 3.")
                continue
            value = input(f"{tool.name} folder: ").strip()
            if not value:
                return None
            try:
                folder = _folder(value, tool)
                if remember:
                    _remember(tool, folder)
                return folder
            except ToolConfigurationError as exc:
                print(exc)
    except EOFError:
        raise ToolConfigurationError(unavailable) from None


def tool_python(folder):
    """Use a tool's own virtual environment when present."""
    for environment in (".venv", "venv"):
        relative = "Scripts/python.exe" if os.name == "nt" else "bin/python"
        candidate = folder / environment / relative
        if candidate.is_file():
            return str(candidate)
    return sys.executable
