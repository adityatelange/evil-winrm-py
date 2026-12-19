#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
evil-winrm-py
https://github.com/adityatelange/evil-winrm-py
"""

import argparse
import base64
import hashlib
import json
import logging
import os
import re
import shutil
import signal
import sys
import tempfile
import textwrap
import time
import traceback
from importlib import resources
from importlib import util as importlib_util
from pathlib import Path

from prompt_toolkit import PromptSession, prompt
from prompt_toolkit.completion import Completer, Completion
from prompt_toolkit.document import Document
from prompt_toolkit.filters import has_completions
from prompt_toolkit.formatted_text import ANSI
from prompt_toolkit.history import FileHistory
from prompt_toolkit.key_binding import KeyBindings
from prompt_toolkit.shortcuts import clear
from pypsrp.complex_objects import PSInvocationState
from pypsrp.exceptions import AuthenticationError, WinRMTransportError, WSManFaultError
from pypsrp.powershell import PowerShell, RunspacePool
from requests.exceptions import ConnectionError
from spnego.exceptions import NoCredentialError, OperationNotAvailableError, SpnegoError
from tqdm import tqdm

# check if kerberos is installed
try:
    from gssapi.creds import Credentials as GSSAPICredentials
    from gssapi.exceptions import ExpiredCredentialsError, MissingCredentialsError
    from gssapi.raw import Creds as RawCreds
    from krb5._exceptions import Krb5Error

    is_kerb_available = True
except ImportError:
    is_kerb_available = False

    # If kerberos is not available, define a dummy exception
    class Krb5Error(Exception):
        pass


# check if mcp is installed
is_mcp_available = importlib_util.find_spec("mcp") is not None


from evil_winrm_py import __version__
from evil_winrm_py.pypsrp_ewp.wsman import WSManEWP

# --- Constants ---
LOG_PATH = Path.cwd().joinpath("evil_winrm_py.log")
HISTORY_FILE = Path.home().joinpath(".evil_winrm_py_history")
HISTORY_LENGTH = 1000
MENU_COMMANDS = {
    "services": {
        "syntax": "services",
        "info": "Show the running services (except system services)",
        "jea": False,
    },
    "upload": {
        "syntax": "upload <local_path> [remote_path]",
        "info": "Upload a file (defaults to current directory if remote_path omitted)",
        "jea": False,
    },
    "download": {
        "syntax": "download <remote_path> [local_path]",
        "info": "Download a file (defaults to current directory if local_path omitted)",
        "jea": False,
    },
    "loadps": {
        "syntax": "loadps <local_path>.ps1",
        "info": "Load PowerShell functions from a local script",
        "jea": False,
    },
    "runps": {
        "syntax": "runps <local_path>.ps1",
        "info": "Run a local PowerShell script on the remote host",
        "jea": False,
    },
    "loaddll": {
        "syntax": "loaddll <local_path>.dll",
        "info": "Load a local DLL (in-memory) as a module on the remote host",
        "jea": False,
    },
    "runexe": {
        "syntax": "runexe <local_path>.exe [args]",
        "info": "Upload and execute (in-memory) a local EXE on the remote host",
        "jea": False,
    },
    "menu": {
        "syntax": "menu",
        "info": "Show this menu",
        "jea": True,
    },
    "clear": {
        "syntax": "clear, cls",
        "info": "Clear the screen",
        "jea": True,
    },
    "exit": {
        "syntax": "exit",
        "info": "Exit the shell",
        "jea": True,
    },
}
COMMAND_SUGGESTIONS = []
JEA_MODE = False
# When True, JEA input is submitted as raw PowerShell script (add_script) instead
# of structured cmdlet pipelines. Set automatically on connect when the endpoint's
# language mode is not NoLanguage (e.g. ConstrainedLanguage), where script text is
# accepted and language constructs such as variables and scriptblocks are usable.
JEA_SCRIPT_MODE = False
PS_PARAM_RE = re.compile(r"^-([A-Za-z_][A-Za-z0-9_]*):?$")

# --- Colors ---
# ANSI escape codes for colored output
RESET = "\033[0m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
BLUE = "\033[34m"
MAGENTA = "\033[35m"
CYAN = "\033[36m"
GREY = "\033[90m"
BOLD = "\033[1m"


# --- Logging Setup ---
log = logging.getLogger(__name__)


# --- Helper Functions ---
class DelayedKeyboardInterrupt:
    """
    A context manager to delay the handling of a SIGINT (Ctrl+C) signal until
    the enclosed block of code has completed execution.

    This is useful for ensuring that critical sections of code are not
    interrupted by a keyboard interrupt, while still allowing the signal
    to be handled after the block finishes.
    """

    def __enter__(self):
        self.signal_received = False
        self.old_handler = signal.getsignal(signal.SIGINT)

        def handler(sig, frame):
            print(RED + "\n[-] Caught Ctrl+C. Stopping current command..." + RESET)
            self.signal_received = (sig, frame)

        signal.signal(signal.SIGINT, handler)

    def __exit__(self, type, value, traceback):
        signal.signal(signal.SIGINT, self.old_handler)
        if self.signal_received:
            # raise the signal after the task is done
            self.old_handler(*self.signal_received)


def tokenize_ps_line(line: str) -> list[str]:
    """
    Splits a command line into tokens on whitespace, emitting unquoted '|'
    and ';' as their own separator tokens. A single- or double-quoted span
    becomes one token with its quotes stripped (an empty quoted span yields an
    empty-string token), and a doubled quote inside a span of the same kind is
    a literal quote (PowerShell style, e.g. 'it''s' -> it's).
    """
    tokens = []
    current = []
    started = False  # whether a token is in progress (so "" still emits a token)
    i, n = 0, len(line)

    def flush():
        nonlocal started
        if started:
            tokens.append("".join(current))
            current.clear()
            started = False

    while i < n:
        ch = line[i]
        if ch in ("'", '"'):
            quote = ch
            started = True  # even an empty quoted span yields a token
            j = i + 1
            while j < n:
                if line[j] == quote:
                    # A doubled quote inside the span is a literal quote char,
                    # matching PowerShell (e.g. 'it''s' -> it's); otherwise the
                    # quote closes the span.
                    if j + 1 < n and line[j + 1] == quote:
                        current.append(quote)
                        j += 2
                        continue
                    break
                current.append(line[j])
                j += 1
            i = j + 1
            continue
        if ch.isspace():
            flush()
            i += 1
            continue
        if ch in ("|", ";"):
            flush()
            tokens.append(ch)
            i += 1
            continue
        started = True
        current.append(ch)
        i += 1
    flush()
    return tokens


def split_ps_statements(tokens: list[str]) -> list[list[list[str]]]:
    """
    Groups tokens from tokenize_ps_line into a nested structure:
    statements (split on ';') -> pipeline stages (split on '|') -> the
    tokens of each stage (a cmdlet name followed by its arguments).
    """
    statements = []
    stages = []
    stage_tokens = []

    def flush_stage():
        if stage_tokens:
            stages.append(list(stage_tokens))
            stage_tokens.clear()

    def flush_statement():
        flush_stage()
        if stages:
            statements.append(list(stages))
            stages.clear()

    for tok in tokens:
        if tok == "|":
            flush_stage()
        elif tok == ";":
            flush_statement()
        else:
            stage_tokens.append(tok)
    flush_statement()
    return statements


def build_cmdlet_pipeline(ps: PowerShell, command: str) -> bool:
    """
    Parses `command` into one or more cmdlet pipelines and adds them to `ps`
    via add_cmdlet/add_argument/add_parameter/add_statement, i.e. as
    structured PSRP invocations rather than script text. This is what makes
    it work against NoLanguage-mode JEA endpoints, which reject the script
    text that Invoke-Expression and add_script() rely on.

    Only plain `Cmdlet -Param value` pipelines are handled. Scriptblocks,
    variables, operators and other language constructs are unavailable in
    NoLanguage mode, so there is no way to express them here.

    Returns True if at least one statement was added to the pipeline.
    """
    statements = split_ps_statements(tokenize_ps_line(command))
    if not statements:
        return False

    added = False
    for statement_index, stages in enumerate(statements):
        if statement_index > 0:
            ps.add_statement()
        for stage_tokens in stages:
            cmdlet, *arg_tokens = stage_tokens
            if not cmdlet:
                # An empty token (e.g. a bare '' command) is not a cmdlet name.
                continue
            ps.add_cmdlet(cmdlet)
            added = True
            i, n = 0, len(arg_tokens)
            while i < n:
                tok = arg_tokens[i]
                match = PS_PARAM_RE.match(tok)
                if match:
                    name = match.group(1)
                    has_value = i + 1 < n and not PS_PARAM_RE.match(arg_tokens[i + 1])
                    if has_value:
                        ps.add_parameter(name, arg_tokens[i + 1])
                        i += 2
                    else:
                        ps.add_parameter(name)
                        i += 1
                else:
                    ps.add_argument(tok)
                    i += 1
    return added


def detect_jea_language_mode(r_pool: RunspacePool) -> str | None:
    """
    Probes the endpoint's PowerShell language mode by submitting a tiny script.
    NoLanguage endpoints reject any script text and RestrictedLanguage ones
    reject the $ExecutionContext reference, so a failure here means script
    input can't be used. Returns the mode name (e.g. "ConstrainedLanguage",
    "FullLanguage") or None on failure.
    """
    try:
        ps = PowerShell(r_pool)
        ps.add_script("$ExecutionContext.SessionState.LanguageMode")
        ps.invoke()
        if ps.had_errors or not ps.output:
            for error in ps.streams.error:
                log.debug("JEA language mode probe rejected: {}".format(error))
            return None
        return str(ps.output[0]).strip() or None
    except Exception as e:
        log.debug("JEA language mode probe failed: {}".format(e))
        return None


def configure_jea_input_mode(r_pool: RunspacePool) -> None:
    """
    Picks how JEA input is submitted based on the endpoint's language mode:
    raw script when the endpoint allows it, cmdlet pipelines otherwise.
    """
    global JEA_SCRIPT_MODE
    mode = detect_jea_language_mode(r_pool)
    # Allowlist: only modes known to accept script text switch to add_script.
    # Anything else (NoLanguage, RestrictedLanguage, unknown, probe failure)
    # keeps the cmdlet-pipeline path, which works on every mode.
    JEA_SCRIPT_MODE = mode in ("FullLanguage", "ConstrainedLanguage")
    log.info("JEA language mode: {}".format(mode or "unknown (probe rejected)"))
    if JEA_SCRIPT_MODE:
        print(
            MAGENTA + "[%] JEA mode ({}): Input submitted as PowerShell script. "
            "Run 'Get-Command' to see allowed cmdlets.".format(mode) + RESET
        )
    else:
        label = mode or "NoLanguage/RestrictedLanguage"
        print(
            MAGENTA + "[%] JEA mode ({}): Commands run as cmdlet pipelines. "
            "Run 'Get-Command' to see allowed cmdlets.".format(label) + RESET
        )


def format_ps_object(obj) -> str:
    """Render a PSRP output object to text for display in JEA mode.

    JEA (NoLanguage) endpoints rarely expose Out-String/Format-* cmdlets, so
    the remote pipeline can't format objects for us. pypsrp still deserializes
    them into objects carrying their properties, so we format client-side:

    - If the object stringifies to something meaningful (e.g. an IP address),
      use that.
    - If it only stringifies to its .NET type name (e.g.
      'Microsoft.PowerShell.Commands.GenericMeasureInfo'), dump its properties
      as aligned 'Name : Value' lines, like Format-List does.
    """
    props = {}
    for attr in ("adapted_properties", "extended_properties"):
        props.update(getattr(obj, attr, None) or {})

    text = str(obj)
    # PowerShell's ToString() falls back to the .NET type name when an object
    # has no custom string form (e.g. GenericMeasureInfo). Detect that by
    # comparing against the object's own declared types, rather than guessing
    # from the shape of the text (an IP or version number is "dotted" too).
    type_names = getattr(obj, "types", None) or []
    is_type_name = not text or text in type_names

    to_string = getattr(obj, "to_string", None)
    if to_string is None:
        base = [
            str(v) for v in (getattr(obj, "property_sets", None) or []) if v is not None
        ]
        if base:
            return "\n".join(base)

    if props and is_type_name:
        width = max(len(str(k)) for k in props)
        lines = []
        for key, value in props.items():
            value_str = "" if value is None else str(value)
            lines.append(f"{str(key):<{width}} : {value_str}")
        return "\n".join(lines)
    return text


def run_ps_cmd(r_pool: RunspacePool, command: str) -> tuple[str, list, bool]:
    """Runs a PowerShell command and returns the output, streams, and error status."""
    log.info("Executing command: {}".format(command))
    ps = PowerShell(r_pool)
    if JEA_MODE:
        if not build_cmdlet_pipeline(ps, command):
            return "", [], False
        ps.invoke()
        rendered = "\n".join(format_ps_object(line) for line in ps.output)
        return rendered, ps.streams, ps.had_errors
    else:
        ps.add_cmdlet("Invoke-Expression").add_parameter("Command", command)
        ps.add_cmdlet("Out-String").add_parameter("Stream")
    ps.invoke()
    return "\n".join(ps.output), ps.streams, ps.had_errors


def get_prompt(r_pool: RunspacePool) -> str:
    """Returns the prompt string for the interactive shell."""
    if JEA_MODE:
        # A JEA session offers no reliable way to read the working directory:
        # $pwd.Path is a property expression (blocked in NoLanguage mode)
        # use a static prompt.
        return f"{RED}evil-winrm-py{RESET} {YELLOW}{BOLD}PS{RESET} (JEA)> "
    output, streams, had_errors = run_ps_cmd(
        r_pool, "$pwd.Path"
    )  # Get current working directory
    if not had_errors:
        return f"{RED}evil-winrm-py{RESET} {YELLOW}{BOLD}PS{RESET} {output}> "
    return "PS ?> "  # Fallback prompt


def get_menu_command_names() -> list[str]:
    """Menu command names available in the current mode. In JEA mode, only
    commands flagged with "jea": True are included."""
    return [name for name, cmd in MENU_COMMANDS.items() if not JEA_MODE or cmd["jea"]]


def show_menu() -> None:
    """Displays the help menu for interactive commands."""
    print(BOLD + "\nMenu:" + RESET)
    for command in MENU_COMMANDS.values():
        disabled = JEA_MODE and not command["jea"]
        color = GREY if disabled else CYAN
        tag = "(Disabled) " if disabled else ""
        print(f"{color}[+] {command['syntax']:<55} - {tag}{command['info']}{RESET}")
    if JEA_MODE:
        print(
            "Note: Type cmdlet pipelines directly "
            "(e.g. Get-Service | Select-Object -First 5).\n"
        )
    else:
        print(
            "Note: Relative paths for upload/download resolve against the current "
            "remote directory; use absolute paths for UNC/network shares.\n"
        )


def get_directory_and_partial_name(text: str, sep: str) -> tuple[str, str]:
    """
    Parses the input text to find the directory prefix and the partial name.
    """
    if sep not in ["\\", "/"]:
        raise ValueError("Separator must be either '\\' or '/'")
    # Find the last separator. Remote (Windows) paths may be typed with either
    # a backslash or a forward slash, so for backslash-based paths honour both.
    if sep == "\\":
        last_sep_index = max(text.rfind("\\"), text.rfind("/"))
    else:
        last_sep_index = text.rfind(sep)
    if last_sep_index == -1:
        # No separator found, the whole text is the partial name in the current directory
        directory_prefix = ""
        partial_name = text
    else:
        split_at = last_sep_index + 1
        directory_prefix = text[:split_at]
        partial_name = text[split_at:]
    return directory_prefix, partial_name


def strip_surrounding_quote(text: str) -> str:
    """
    Removes an opening quote (either ' or ") from a partially-typed path so it
    can be matched against the filesystem. The raw text (with quote) is kept by
    the caller for completion start_position sizing; only the value used to
    search is unquoted. A matching closing quote, if present, is dropped too.
    """
    if text[:1] in ('"', "'"):
        quote = text[0]
        text = text[1:]
        if text.endswith(quote):
            text = text[:-1]
    return text


def _ps_single_quote(value: str) -> str:
    """Wraps a value in single quotes for PowerShell, escaping embedded quotes."""
    escaped = value.replace("'", "''")
    return f"'{escaped}'"


def get_remote_path_suggestions(
    r_pool: RunspacePool,
    directory_prefix: str,
    partial_name: str,
    dirs_only: bool = False,
) -> list[str]:
    """
    Returns a list of remote path suggestions based on the current directory
    and the partial name entered by the user.
    """

    if JEA_MODE:
        # Path completion needs script blocked in NoLanguage mode, and JEA
        # endpoints disable the filesystem provider by default. Skip it.
        return []

    exp = "FullName"
    attrs = ""
    if not re.match(r"^[a-zA-Z]:", directory_prefix):
        # If the path doesn't start with a drive letter, prepend the current directory
        pwd, streams, had_errors = run_ps_cmd(
            r_pool, "$pwd.Path"
        )  # Get current working directory
        directory_prefix = f"{pwd}\\{directory_prefix}"
        exp = "Name"

    if dirs_only:
        attrs = "-Attributes Directory"

    command = f'Get-ChildItem -LiteralPath "{directory_prefix}" -Filter "{partial_name}*" {attrs} -Fo | select -Exp {exp}'
    ps = PowerShell(r_pool)
    ps.add_cmdlet("Invoke-Expression").add_parameter("Command", command)
    ps.add_cmdlet("Out-String").add_parameter("Stream")
    ps.invoke()
    return ps.output


def get_remote_command_suggestions(
    r_pool: RunspacePool, command_prefix: str
) -> list[str]:
    """
    Returns a list of remote PowerShell command names (cmdlets/aliases) that start
    with the provided prefix.
    """

    if JEA_MODE:
        # NoLanguage mode rejects the script below, so call Get-Command (a
        # default RestrictedRemoteServer command) directly
        ps = PowerShell(r_pool)
        pattern = f"{command_prefix}*" if command_prefix else "*"

        ps.add_cmdlet("Get-Command").add_parameter("Name", pattern)
        ps.invoke()
        if ps.had_errors:
            return []
        names = {str(o).strip() for o in ps.output if str(o).strip()}
        return sorted(names)

    prefix_literal = _ps_single_quote(command_prefix or "")
    ps_script = textwrap.dedent(f"""
        $prefix = {prefix_literal};
        if ([string]::IsNullOrEmpty($prefix)) {{
            $pattern = '*';
        }} else {{
            $pattern = "$prefix*";
        }}
        $cmds = Get-Command -Name $pattern -ErrorAction SilentlyContinue |
            Select-Object -ExpandProperty Name;
        if (-not $cmds) {{
            $cmds = Get-Alias -Name $pattern -ErrorAction SilentlyContinue |
                Select-Object -ExpandProperty Name;
        }}
        $cmds | Sort-Object -Unique
        """).strip()

    output, _, had_errors = run_ps_cmd(r_pool, ps_script)
    if had_errors:
        return []
    suggestions = [line.strip() for line in output.splitlines() if line.strip()]
    return suggestions


def get_local_path_suggestions(
    directory_prefix: str, partial_name: str, extension: str = None
) -> list[str]:
    """
    Returns a list of local path suggestions based on path entered by the user.
    Optionally filters files by extension (e.g., ".ps1").
    """
    suggestions = []

    # Expand the tilde to the user's home directory
    home = str(Path.home())

    try:
        entries = Path(directory_prefix).expanduser().iterdir()
        for entry in entries:
            if entry.match(f"{partial_name}*"):
                if entry.is_dir():
                    entry = (
                        f"{entry}{os.sep}"  # Append a trailing slash for directories
                    )
                    if directory_prefix.startswith("~"):
                        # If the directory prefix starts with ~, replace home with ~
                        entry = str(entry).replace(home, "~", 1)
                    suggestions.append(str(entry))
                else:
                    if (extension is None) or (
                        entry.suffix.lower() == extension.lower()
                    ):
                        if directory_prefix.startswith("~"):
                            # If the directory prefix starts with ~, replace home with ~
                            entry = str(entry).replace(home, "~", 1)
                        suggestions.append(str(entry))
    except (FileNotFoundError, NotADirectoryError, PermissionError):
        pass
    finally:
        if extension:
            # Sort suggestions alphabetically, prioritizing those that match the extension
            return sorted(suggestions, key=lambda x: not x.endswith(extension))
        return suggestions


class CommandPathCompleter(Completer):
    """
    Completer for command paths in the interactive shell.
    This completer suggests command names based on the user's input.
    """

    def __init__(self, r_pool: RunspacePool):
        self.r_pool = r_pool

    def get_completions(self, document: Document, complete_event):
        dirs_only = False  # Whether to suggest only directories
        text_before_cursor = document.text_before_cursor.lstrip()
        tokens = text_before_cursor.split(maxsplit=1)

        if not tokens:  # Empty input, suggest all commands
            for cmd_sugg in get_menu_command_names() + COMMAND_SUGGESTIONS:
                yield Completion(cmd_sugg, start_position=0, display=cmd_sugg)
            return

        command_typed_part = tokens[0]

        # Handle .\name or ./name as first-token paths (run from current remote directory)
        if command_typed_part.startswith(".\\") or command_typed_part.startswith("./"):
            # strip a surrounding quote if any
            path_being_completed = strip_surrounding_quote(command_typed_part)
            directory_prefix, partial_name = get_directory_and_partial_name(
                path_being_completed, sep="\\"
            )
            suggestions = get_remote_path_suggestions(
                self.r_pool, directory_prefix, partial_name
            )
            for sugg_path in suggestions:
                text_to_insert_in_prompt = f".\\" + sugg_path
                if " " in sugg_path:
                    text_to_insert_in_prompt = f'& ".\\{sugg_path}"'
                yield Completion(
                    text_to_insert_in_prompt,
                    start_position=-len(command_typed_part),
                    display=sugg_path,
                )
            return

        # Case 1: Completing the command name itself
        # There's only one token and no trailing space.
        if len(tokens) == 1 and not text_before_cursor.endswith(" "):
            # User is typing the command, -> "downl"
            seen_commands = set()
            for cmd_sugg in get_menu_command_names() + COMMAND_SUGGESTIONS:
                if cmd_sugg.startswith(command_typed_part):
                    seen_commands.add(cmd_sugg.lower())
                    yield Completion(
                        cmd_sugg + " ",  # Full suggested command
                        start_position=-len(
                            command_typed_part
                        ),  # Replace the typed part
                        display=cmd_sugg,
                    )
            remote_cmds = get_remote_command_suggestions(
                self.r_pool, command_typed_part
            )
            lower_prefix = command_typed_part.lower()
            for remote_cmd in remote_cmds:
                cmd_lower = remote_cmd.lower()
                if lower_prefix and not cmd_lower.startswith(lower_prefix):
                    continue
                if cmd_lower in seen_commands:
                    continue
                seen_commands.add(cmd_lower)
                yield Completion(
                    remote_cmd + " ",
                    start_position=-len(command_typed_part),
                    display=remote_cmd,
                )
            return

        # Case 2: Completing a path argument
        path_typed_segment = ""  # What the user has typed for the current path argument
        if len(tokens) == 2:
            path_typed_segment = tokens[1]

        actual_command_name = command_typed_part.strip().lower()

        # Keep the quote characters so start_position sizing below matches the
        # raw typed text; the branches strip them before computing suggestions.
        args = quoted_command_split(path_typed_segment.strip(), strip_quotes=False)

        suggestions = []
        is_remote = False  # Remote suggestions are bare names; local are full paths
        current_arg_text_being_completed = ""
        directory_prefix = partial_name = ""

        if actual_command_name == "upload":
            # syntax: upload <local_path> <remote_path>
            num_args_present = len(args)

            if num_args_present == 0:
                # User typed "upload "
                # Completing the 1st argument (local_path), currently empty
                current_arg_text_being_completed = ""
                directory_prefix, partial_name = get_directory_and_partial_name(
                    current_arg_text_being_completed, sep=os.sep
                )
                suggestions = get_local_path_suggestions(directory_prefix, partial_name)
            elif num_args_present == 1:
                # We have one argument part, e.g., "upload arg1" or "upload local_path "
                if path_typed_segment.endswith(" "):
                    # 1st argument (local_path) is complete
                    # Completing the 2nd argument (remote_path), currently empty
                    current_arg_text_being_completed = ""
                    directory_prefix, partial_name = get_directory_and_partial_name(
                        current_arg_text_being_completed, sep="\\"
                    )
                    suggestions = get_remote_path_suggestions(
                        self.r_pool, directory_prefix, partial_name
                    )
                    is_remote = True
                else:
                    # Still completing the 1st argument (local_path), e.g., "upload arg1"
                    current_arg_text_being_completed = path_being_completed = args[0]
                    path_being_completed = strip_surrounding_quote(
                        current_arg_text_being_completed
                    )
                    directory_prefix, partial_name = get_directory_and_partial_name(
                        path_being_completed, sep=os.sep
                    )
                    suggestions = get_local_path_suggestions(
                        directory_prefix, partial_name
                    )
            elif num_args_present == 2:
                #  We have two argument parts
                # e.g., "upload local_path arg2" or "upload local_path remote_path "
                if path_typed_segment.endswith(" "):
                    # 2nd argument (remote_path) is complete. No more suggestions for "upload".
                    pass
                else:
                    # Completing the 2nd argument (remote_path), e.g., "upload local_path arg2"
                    current_arg_text_being_completed = path_being_completed = args[1]
                    path_being_completed = strip_surrounding_quote(
                        current_arg_text_being_completed
                    )
                    directory_prefix, partial_name = get_directory_and_partial_name(
                        path_being_completed, sep="\\"
                    )
                    suggestions = get_remote_path_suggestions(
                        self.r_pool, directory_prefix, partial_name
                    )
                    is_remote = True
            else:
                # More than 2 arguments, e.g., "upload local_path remote_path extra_arg"
                pass
        elif actual_command_name == "download":
            # syntax: download <remote_path> <local_path>
            num_args_present = len(args)

            if num_args_present == 0:
                # User typed "download "
                # Completing 1st arg (remote_path), empty
                current_arg_text_being_completed = ""
                directory_prefix, partial_name = get_directory_and_partial_name(
                    current_arg_text_being_completed, sep="\\"
                )
                suggestions = get_remote_path_suggestions(
                    self.r_pool, directory_prefix, partial_name
                )
                is_remote = True
            elif num_args_present == 1:
                # We have "download arg1" or "download local_path "
                if path_typed_segment.endswith(" "):
                    # First arg (remote_path) is complete. Completing 2nd arg (local_path), empty.
                    current_arg_text_being_completed = ""
                    directory_prefix, partial_name = get_directory_and_partial_name(
                        current_arg_text_being_completed, sep=os.sep
                    )
                    suggestions = get_local_path_suggestions(
                        directory_prefix, partial_name
                    )
                else:
                    # Still completing 1st arg (remote_path)
                    current_arg_text_being_completed = path_being_completed = args[0]
                    path_being_completed = strip_surrounding_quote(
                        current_arg_text_being_completed
                    )
                    directory_prefix, partial_name = get_directory_and_partial_name(
                        path_being_completed, sep="\\"
                    )
                    suggestions = get_remote_path_suggestions(
                        self.r_pool, directory_prefix, partial_name
                    )
                    is_remote = True
            elif num_args_present == 2:
                # We have two argument parts
                # e.g., "download remote_path arg2" or "download remote_path local_path "
                if path_typed_segment.endswith(" "):
                    # 2nd argument (local_path) is complete. No more suggestions for "download".
                    pass
                else:
                    # Completing 2nd arg (local_path)
                    current_arg_text_being_completed = path_being_completed = args[1]
                    path_being_completed = strip_surrounding_quote(
                        current_arg_text_being_completed
                    )
                    directory_prefix, partial_name = get_directory_and_partial_name(
                        path_being_completed, sep=os.sep
                    )
                    suggestions = get_local_path_suggestions(
                        directory_prefix, partial_name
                    )
            else:
                # More than 2 arguments, e.g., "download remote_path local_path extra_arg"
                pass
        elif actual_command_name in ["loadps", "runps"]:
            # syntax: loadps <local_path>
            num_args_present = len(args)

            if num_args_present == 0:
                # User typed "loadps "
                # Completing the 1st argument (local_path), currently empty
                current_arg_text_being_completed = ""
                directory_prefix, partial_name = get_directory_and_partial_name(
                    current_arg_text_being_completed, sep=os.sep
                )
                suggestions = get_local_path_suggestions(
                    directory_prefix, partial_name, extension=".ps1"
                )
            elif num_args_present == 1:
                # We have "loadps arg1" or "loadps local_path "
                if path_typed_segment.endswith(" "):
                    # 1st argument (local_path) is complete, currently empty.
                    current_arg_text_being_completed = ""
                    directory_prefix, partial_name = get_directory_and_partial_name(
                        current_arg_text_being_completed, sep=os.sep
                    )
                    suggestions = get_local_path_suggestions(
                        directory_prefix, partial_name, extension=".ps1"
                    )
                else:
                    # Still completing the 1st argument (local_path)
                    current_arg_text_being_completed = path_being_completed = args[0]
                    path_being_completed = strip_surrounding_quote(
                        current_arg_text_being_completed
                    )
                    directory_prefix, partial_name = get_directory_and_partial_name(
                        path_being_completed, sep=os.sep
                    )
                    suggestions = get_local_path_suggestions(
                        directory_prefix, partial_name, extension=".ps1"
                    )
            else:
                # More than 1 argument, e.g., "loadps local_path extra_arg"
                pass
        elif actual_command_name in ["loaddll"]:
            # syntax: loaddll <local_path>
            num_args_present = len(args)

            if num_args_present == 0:
                # User typed "loaddll "
                # Completing the 1st argument (local_path), currently empty
                current_arg_text_being_completed = ""
                directory_prefix, partial_name = get_directory_and_partial_name(
                    current_arg_text_being_completed, sep=os.sep
                )
                suggestions = get_local_path_suggestions(
                    directory_prefix, partial_name, extension=".dll"
                )
            elif num_args_present == 1:
                # We have "loaddll arg1" or "loaddll local_path "
                if path_typed_segment.endswith(" "):
                    # 1st argument (local_path) is complete, currently empty.
                    current_arg_text_being_completed = ""
                    directory_prefix, partial_name = get_directory_and_partial_name(
                        current_arg_text_being_completed, sep=os.sep
                    )
                    suggestions = get_local_path_suggestions(
                        directory_prefix, partial_name, extension=".dll"
                    )
                else:
                    # Still completing the 1st argument (local_path)
                    current_arg_text_being_completed = path_being_completed = args[0]
                    path_being_completed = strip_surrounding_quote(
                        current_arg_text_being_completed
                    )
                    directory_prefix, partial_name = get_directory_and_partial_name(
                        path_being_completed, sep=os.sep
                    )
                    suggestions = get_local_path_suggestions(
                        directory_prefix, partial_name, extension=".dll"
                    )
            else:
                # More than 1 argument, e.g., "loaddll local_path extra_arg"
                pass
        elif actual_command_name in ["runexe"]:
            # syntax: runexe <local_path>
            num_args_present = len(args)

            if num_args_present == 0:
                # User typed "runexe "
                # Completing the 1st argument (local_path), currently empty
                current_arg_text_being_completed = ""
                directory_prefix, partial_name = get_directory_and_partial_name(
                    current_arg_text_being_completed, sep=os.sep
                )
                suggestions = get_local_path_suggestions(
                    directory_prefix, partial_name, extension=".exe"
                )
            elif num_args_present == 1:
                # We have "runexe arg1" or "runexe local_path "
                if path_typed_segment.endswith(" "):
                    # 1st argument (local_path) is complete, currently empty.
                    current_arg_text_being_completed = ""
                    directory_prefix, partial_name = get_directory_and_partial_name(
                        current_arg_text_being_completed, sep=os.sep
                    )
                    suggestions = get_local_path_suggestions(
                        directory_prefix, partial_name, extension=".exe"
                    )
                else:
                    # Still completing the 1st argument (local_path)
                    current_arg_text_being_completed = path_being_completed = args[0]
                    path_being_completed = strip_surrounding_quote(
                        current_arg_text_being_completed
                    )
                    directory_prefix, partial_name = get_directory_and_partial_name(
                        path_being_completed, sep=os.sep
                    )
                    suggestions = get_local_path_suggestions(
                        directory_prefix, partial_name, extension=".exe"
                    )
            else:
                # More than 1 argument, e.g., "runexe local_path extra_arg"
                pass
        else:
            if actual_command_name == "cd":
                dirs_only = True

            current_arg_text_being_completed = path_typed_segment
            path_being_completed = strip_surrounding_quote(path_typed_segment)

            directory_prefix, partial_name = get_directory_and_partial_name(
                path_being_completed, sep="\\"
            )
            suggestions = get_remote_path_suggestions(
                self.r_pool, directory_prefix, partial_name, dirs_only
            )
            is_remote = True

        for sugg_path in suggestions:

            # Remote paths without a drive letter come back as bare names, so
            # prepend the directory_prefix (local suggestions are already full paths)
            if (
                is_remote
                and not re.match(r"^[a-zA-Z]:", directory_prefix)
                and directory_prefix
                and directory_prefix.endswith(("\\", "/"))
            ):
                sugg_path = f"{directory_prefix}{sugg_path}"

            text_to_insert_in_prompt = sugg_path

            if " " in sugg_path:
                # If the path contains spaces, quote it
                text_to_insert_in_prompt = f'"{sugg_path}"'

            yield Completion(
                text_to_insert_in_prompt,
                start_position=-len(
                    current_arg_text_being_completed
                ),  # Use the length of quoted part
                display=sugg_path,
            )


def get_ps_script(script_name: str) -> str:
    """
    Returns the content of a PowerShell script from the package resources.
    """
    try:
        with resources.path("evil_winrm_py._ps", script_name) as script_path:
            return script_path.read_text()
    except FileNotFoundError:
        print(RED + f"[-] Script {script_name} not found." + RESET)
        log.error(f"Script {script_name} not found.")
        return ""


def quoted_command_split(command: str, strip_quotes: bool = True) -> list[str]:
    """
    Splits a command string into tokens, respecting both double- and single-
    quoted spans so paths containing spaces stay intact.

    A quote opens a span when it starts a token, or when a matching closing
    quote exists later in the line; otherwise it is a literal character, so
    unquoted ``don't`` and ``O'Brien`` survive intact. An unterminated quote at
    the start of a token swallows the rest of the line, which is what
    partially-typed input looks like during tab completion. A doubled quote
    inside a span is a literal quote (PowerShell style, 'it''s' -> it's).

    Whitespace outside of quotes separates tokens.

    By default (``strip_quotes=True``) the surrounding quotes are removed from
    each returned token, which is what command dispatch wants. Pass
    ``strip_quotes=False`` to keep the quote characters in place (used by the
    completer, which needs the raw typed length to position completions).
    """
    tokens = []
    current = ""  # characters collected for the token in progress
    in_token = False  # whether a token is currently being built
    i, n = 0, len(command)

    def closing_quote(start: int) -> int:
        """
        Index of the quote that closes the span opened at `start`, or -1 when
        the span runs to the end of the input. A doubled quote is a literal
        quote, so it is skipped as a pair while scanning.
        """
        q = command[start]
        j = start + 1
        while j < n:
            if command[j] == q:
                if j + 1 < n and command[j + 1] == q:
                    j += 2
                    continue
                return j
            j += 1
        return -1

    while i < n:
        ch = command[i]
        if ch in ('"', "'"):
            close = closing_quote(i)
            if not in_token or close != -1:
                in_token = True
                start = i + 1
                if close == -1:
                    # Unterminated span at a token start: take the rest of the
                    # line as one token (partially-typed completion input).
                    body = command[start:]
                    current += body if strip_quotes else ch + body
                    i = n
                    continue
                raw = command[start:close]
                current += raw.replace(ch + ch, ch) if strip_quotes else ch + raw + ch
                i = close + 1
                continue
            # Quote in the middle of an unquoted token without a match, e.g.
            # the apostrophe in "don't": keep it as a literal character.
            current += ch
            in_token = True
            i += 1
            continue
        if ch == " ":
            # Unquoted whitespace ends the current token, if any.
            if in_token:
                tokens.append(current)
                current = ""
                in_token = False
            i += 1
            continue
        in_token = True
        current += ch
        i += 1

    if in_token:
        tokens.append(current)
    return tokens


def download_file(r_pool: RunspacePool, remote_path: str, local_path: str) -> None:
    ps = PowerShell(r_pool)
    script = get_ps_script("fetch.ps1")
    ps.add_script(script)
    ps.add_parameter("FilePath", remote_path)
    ps.begin_invoke()

    ts = int(time.time())
    tmp_file_path = Path(tempfile.gettempdir()) / f"evil-winrm-py.file_{ts}.tmp"

    metadata = {}
    pbar = None  # Created once the Metadata line (with FileSize) arrives

    try:
        # Create a temporary file to store the downloaded data
        with open(tmp_file_path, "ab+") as bin:
            cursor = 0
            while ps.state == PSInvocationState.RUNNING:
                with DelayedKeyboardInterrupt():
                    ps.poll_invoke()
                output = ps.output
                # The remote may still be RUNNING without having emitted any
                # output yet; wait for the next poll instead of indexing [].
                for line in output[cursor:]:
                    line = json.loads(line)
                    if line["Type"] == "Metadata":
                        metadata = line
                        pbar = tqdm(
                            total=metadata.get("FileSize"),
                            unit="B",
                            unit_scale=True,
                            unit_divisor=1024,
                            desc=f"Downloading {remote_path}",
                            dynamic_ncols=True,
                            mininterval=0.1,
                        )
                    elif line["Type"] == "Chunk":
                        Base64Data = line["Base64Data"]
                        chunk = base64.b64decode(Base64Data)
                        bin.write(chunk)
                        if pbar is not None:
                            # Advance by the actual chunk length; the remote
                            # reports a fixed ChunkSize, so the final (partial)
                            # chunk would otherwise over-count the bar.
                            pbar.update(len(chunk))
                    elif line["Type"] == "Error":
                        print(RED + f"[-] Error: {line['Message']}" + RESET)
                        log.error(f"Error: {line['Message']}")
                        return
                cursor = len(output)
            if pbar is not None:
                pbar.close()

        if ps.had_errors:
            if ps.streams.error:
                for error in ps.streams.error:
                    print(error)

        # Verify the downloaded file's hash
        hexdigest = hashlib.md5(open(tmp_file_path, "rb").read()).hexdigest()
        remote_hash = metadata.get("FileHash")
        if remote_hash and remote_hash.lower() == hexdigest:
            # If the hash matches, rename the temporary file to the final name
            tmp_file_path = Path(tmp_file_path)
            try:
                shutil.move(tmp_file_path, local_path)
            except Exception as e:
                print(RED + f"[-] Error saving file: {e}" + RESET)
                log.error(f"Error saving file: {e}")
                return
            print(
                GREEN
                + "[+] File downloaded successfully and saved as: "
                + local_path
                + RESET
            )
            log.info("File downloaded successfully and saved as: {}".format(local_path))
        else:
            print(
                RED
                + "[-] File hash mismatch. Downloaded file may be corrupted."
                + RESET
            )
            log.error("File hash mismatch. Downloaded file may be corrupted.")

    except KeyboardInterrupt:
        if pbar is not None:
            pbar.leave = (
                False  # Make the progress bar disappear on close after interrupt
            )
            pbar.close()
        if ps.state == PSInvocationState.RUNNING:
            log.info("Stopping command execution.")
            ps.stop()
    finally:
        # Remove the temporary file on any exit path except a successful move,
        # where it has already been renamed to the destination (so unlink is a
        # no-op). This covers remote errors, hash mismatch, save failures and
        # interrupts, none of which should leave an orphaned temp file behind.
        Path(tmp_file_path).unlink(missing_ok=True)


def upload_file(r_pool: RunspacePool, local_path: str, remote_path: str) -> None:
    hexdigest = hashlib.md5(open(local_path, "rb").read()).hexdigest().upper()
    with open(local_path, "rb") as bin:
        file_size = Path(local_path).stat().st_size
        chunk_size_bytes = 65536  # 64 KB
        # At least one chunk, so a 0-byte file is still created on the remote.
        total_chunks = max(1, (file_size + chunk_size_bytes - 1) // chunk_size_bytes)
        metadata = {"FileHash": ""}  # Declare a psuedo metadata

        pbar = tqdm(
            total=file_size,
            unit="B",
            unit_scale=True,
            unit_divisor=1024,
            desc=f"Uploading {local_path}",
            dynamic_ncols=True,
            mininterval=0.1,
        )
        try:
            temp_file_path = ""
            for i in range(total_chunks):
                start_offset = i * chunk_size_bytes
                bin.seek(start_offset)
                chunk = bin.read(chunk_size_bytes)

                if not chunk and i > 0:  # End of file (but still send an empty file)
                    break

                if total_chunks == 1:
                    # Only chunk: create the file and finalize (hash + move) in
                    # one step, regardless of whether it fills a full 64 KB (or
                    # is empty, so a 0-byte file is created too).
                    chunk_type = 3
                elif i == 0:
                    chunk_type = 0  # First chunk, tells PS script to create file
                elif i == total_chunks - 1:
                    chunk_type = 1  # Last chunk, tells PS script to calculate hash
                else:
                    chunk_type = 2  # Intermediate chunk

                base64_chunk = base64.b64encode(chunk).decode("utf-8")

                script = get_ps_script("send.ps1")
                with DelayedKeyboardInterrupt():
                    ps = PowerShell(r_pool)
                    ps.add_script(script)
                    ps.add_parameter("Base64Chunk", base64_chunk)
                    ps.add_parameter("ChunkType", chunk_type)

                    if chunk_type == 1:
                        # If it's the last chunk, we provide the file path and hash
                        ps.add_parameter("TempFilePath", temp_file_path)
                        ps.add_parameter("FilePath", remote_path)
                        ps.add_parameter("FileHash", hexdigest)
                    elif chunk_type == 2:
                        ps.add_parameter("TempFilePath", temp_file_path)
                    elif chunk_type == 3:
                        ps.add_parameter("FilePath", remote_path)
                        ps.add_parameter("FileHash", hexdigest)

                    ps.begin_invoke()

                    while ps.state == PSInvocationState.RUNNING:
                        ps.poll_invoke()
                output = ps.output

                for line in output:
                    line = json.loads(line)
                    if line["Type"] == "Metadata":
                        metadata = line
                        if "TempFilePath" in metadata:
                            temp_file_path = metadata["TempFilePath"]

                    if line["Type"] == "Error":
                        print(RED + f"[-] Error: {line['Message']}" + RESET)
                        log.error(f"Error: {line['Message']}")
                        pbar.leave = False  # Make the progress bar disappear on close
                        return
                if ps.had_errors:
                    if ps.streams.error:
                        for error in ps.streams.error:
                            print(error)
                # Advance by this chunk's actual size so the final (partial)
                # chunk does not over-count the bar.
                pbar.update(len(chunk))
            pbar.close()

            # Verify the downloaded file's hash
            if metadata["FileHash"] == hexdigest:
                print(
                    GREEN
                    + "[+] File uploaded successfully as: "
                    + metadata["FilePath"]
                    + RESET
                )
                log.info(
                    "File uploaded successfully as: {}".format(metadata["FilePath"])
                )
            else:
                print(
                    RED
                    + "[-] File hash mismatch. Uploaded file may be corrupted."
                    + RESET
                )
                log.error("File hash mismatch. Uploaded file may be corrupted.")

        except KeyboardInterrupt:
            if "pbar" in locals() and pbar:
                pbar.leave = (
                    False  # Make the progress bar disappear on close after interrupt
                )
                pbar.close()
            if ps.state == PSInvocationState.RUNNING:
                log.info("Stopping command execution.")
                ps.stop()


def _read_text_auto_encoding(path) -> str:
    """
    Reads file with enc utf-8-sig, utf-8, utf-16, and latin-1.
    Tries multiple encodings to read the file and returns the content as a string.
    Raises UnicodeError (or the underlying OSError) if all encodings fail.
    """
    text_file_encodings = ["utf-8-sig", "utf-8", "utf-16", "latin-1"]
    for enc in text_file_encodings:
        try:
            with open(path, "r", encoding=enc) as f:
                text = f.read()
            log.debug(f"Read '{path}' using encoding {enc}")
            return text
        except UnicodeDecodeError:
            continue
    raise UnicodeError("All preferred encodings failed for file: {}".format(path))


def load_ps(r_pool: RunspacePool, local_path: str):
    ps = PowerShell(r_pool)
    try:
        try:
            script = _read_text_auto_encoding(local_path)
        except Exception as e:
            print(RED + f"[-] Error reading ps script file: {e}" + RESET)
            log.error(f"Error reading ps script file: {e}")
            return
        # Remove block comments (<#...#>) to avoid matching commented-out functions
        content = re.sub(r"<#.*?#>", "", script, flags=re.DOTALL)
        # Find all function names in the script
        pattern = r"function\s+([a-zA-Z0-9_-]+)\s*(?={|$)"
        function_names = re.findall(pattern, content, re.MULTILINE | re.IGNORECASE)

        ps.add_script(f". {{ {script} }}")  # Dot sourcing the script
        ps.begin_invoke()

        while ps.state == PSInvocationState.RUNNING:
            with DelayedKeyboardInterrupt():
                ps.poll_invoke()

        if ps.streams.error:
            print(RED + "[-] Failed to load PowerShell script." + RESET)
            log.error(f"Failed to load PowerShell script '{local_path}'.")
            for error in ps.streams.error:
                print(RED + error._to_string + RESET)
                log.error("Error: {}".format(error._to_string))
                log.error("\tCategoryInfo: {}".format(error.message))
                log.error("\tFullyQualifiedErrorId: {}".format(error.fq_error))
        else:
            print(GREEN + "[+] PowerShell script loaded successfully." + RESET)
            log.info(f"PowerShell script '{local_path}' loaded successfully.")
            global COMMAND_SUGGESTIONS
            # Update the command suggestions with the function names
            new_suggestions = []
            for func in function_names:
                if func not in COMMAND_SUGGESTIONS:
                    new_suggestions += [func]
            if new_suggestions:
                COMMAND_SUGGESTIONS += new_suggestions
                print(
                    CYAN
                    + "[*] New commands available (use TAB to autocomplete):"
                    + RESET
                )
                print(", ".join(new_suggestions))
    except KeyboardInterrupt:
        if ps.state == PSInvocationState.RUNNING:
            log.info("Stopping command execution.")
            ps.stop()


def run_ps(r_pool: RunspacePool, local_path: str) -> None:
    """Runs a local PowerShell script on the remote host."""
    ps = PowerShell(r_pool)
    try:
        try:
            script = _read_text_auto_encoding(local_path)
        except Exception as e:
            print(RED + f"[-] Error reading ps script file: {e}" + RESET)
            log.error(f"Error reading ps script file: {e}")
            return

        ps.add_script(script)
        ps.begin_invoke()

        cursor = 0
        while ps.state == PSInvocationState.RUNNING:
            with DelayedKeyboardInterrupt():
                ps.poll_invoke()
            output = ps.output
            for line in output[cursor:]:
                print(line)
            cursor = len(output)

        if ps.streams.error:
            print(RED + "[-] Failed to run PowerShell script." + RESET)
            log.error(f"Failed to run PowerShell script '{local_path}'.")
            for error in ps.streams.error:
                print(RED + error._to_string + RESET)
                log.error("Error: {}".format(error._to_string))
                log.error("\tCategoryInfo: {}".format(error.message))
                log.error("\tFullyQualifiedErrorId: {}".format(error.fq_error))
        else:
            print(GREEN + "[+] PowerShell script ran successfully." + RESET)
            log.info(f"PowerShell script '{local_path}' ran successfully.")
    except KeyboardInterrupt:
        if ps.state == PSInvocationState.RUNNING:
            log.info("Stopping command execution.")
            ps.stop()


def load_dll(r_pool: RunspacePool, local_path: str) -> None:
    """Uploads in-memory and loads a local DLL on the remote host, then invokes a specified function."""
    ps = PowerShell(r_pool)
    try:
        with open(local_path, "rb") as dll_file:
            dll_data = dll_file.read()
            base64_dll = base64.b64encode(dll_data).decode("utf-8")

        script = get_ps_script("loaddll.ps1")
        ps.add_script(script)
        ps.add_parameter("Base64Dll", base64_dll)
        ps.begin_invoke()

        cursor = 0
        name = ""
        while ps.state == PSInvocationState.RUNNING:
            with DelayedKeyboardInterrupt():
                ps.poll_invoke()
            output = ps.output
            for line in output[cursor:]:
                line = json.loads(line)
                if line["Type"] == "Error":
                    print(RED + f"[-] Error: {line['Message']}" + RESET)
                    log.error(f"Error: {line['Message']}")
                    return
                elif line["Type"] == "Metadata":
                    if "Name" in line:
                        name = line["Name"]
                        print(GREEN + f"[+] Loading '{name}' as a module..." + RESET)
                        log.info(f"Loading '{name}' as a module...")
                    elif "Funcs" in line:
                        print(
                            CYAN
                            + "[*] New commands available available (use TAB to autocomplete):"
                            + RESET
                        )
                        print(", ".join(line["Funcs"]))
                        global COMMAND_SUGGESTIONS
                        new_suggestions = []
                        for func in line["Funcs"]:
                            if func not in COMMAND_SUGGESTIONS:
                                new_suggestions += [func]
                        if new_suggestions:
                            COMMAND_SUGGESTIONS += new_suggestions
            cursor = len(output)

        if ps.streams.error:
            print(RED + "[-] Failed to load DLL" + RESET)
            log.error(f"Failed to load DLL '{local_path}'")
            for error in ps.streams.error:
                print(RED + error._to_string + RESET)
                log.error("Error: {}".format(error._to_string))
                log.error("\tCategoryInfo: {}".format(error.message))
                log.error("\tFullyQualifiedErrorId: {}".format(error.fq_error))
        else:
            # Fall back to the local file name if the remote never reported one.
            loaded_name = name or Path(local_path).name
            print(GREEN + f"[+] DLL '{loaded_name}' loaded successfully." + RESET)
            log.info(f"DLL '{local_path}' loaded successfully.")
    except KeyboardInterrupt:
        if ps.state == PSInvocationState.RUNNING:
            log.info("Stopping command execution.")
            ps.stop()


def run_exe(r_pool: RunspacePool, local_path: str, args: list[str] = None) -> None:
    """Uploads in-memory and runs a local executable on the remote host."""
    ps = PowerShell(r_pool)
    args = args or []  # No arguments -> empty array, not a single empty string
    file_path = Path(local_path)
    file_size = file_path.stat().st_size
    print(
        BLUE + f"[*] Uploading in-memory ({file_size} bytes) and executing..." + RESET
    )
    log.info(f"Uploading in-memory {file_size} bytes and executing...")
    try:
        with open(local_path, "rb") as exe_file:
            exe_data = exe_file.read()
            base64_exe = base64.b64encode(exe_data).decode("utf-8")

        script = get_ps_script("exec.ps1")
        ps.add_script(script)
        ps.add_parameter("Base64Exe", base64_exe)
        ps.add_parameter("Args", args)
        ps.begin_invoke()

        cursor = 0
        while ps.state == PSInvocationState.RUNNING:
            with DelayedKeyboardInterrupt():
                ps.poll_invoke()
            output = ps.output
            for line in output[cursor:]:
                print(line)
            cursor = len(output)

        if ps.streams.error:
            print(RED + "[-] Failed to run executable." + RESET)
            log.error(f"Failed to run executable '{local_path}'.")
            for error in ps.streams.error:
                print(RED + error._to_string + RESET)
                log.error("Error: {}".format(error._to_string))
                log.error("\tCategoryInfo: {}".format(error.message))
                log.error("\tFullyQualifiedErrorId: {}".format(error.fq_error))
        else:
            print(GREEN + "[+] Executable ran successfully." + RESET)
            log.info(f"Executable '{local_path}' ran successfully.")
    except KeyboardInterrupt:
        if ps.state == PSInvocationState.RUNNING:
            log.info("Stopping command execution.")
            ps.stop()


def interactive_shell(r_pool: RunspacePool) -> None:
    """Runs the interactive pseudo-shell."""
    log.info("Starting interactive PowerShell session...")

    # Set up history file
    if not HISTORY_FILE.exists():
        Path(HISTORY_FILE).touch()
    prompt_history = FileHistory(HISTORY_FILE)
    prompt_session = PromptSession(history=prompt_history)

    # Set up command completer
    completer = CommandPathCompleter(r_pool)

    # Set up key bindings
    kb = KeyBindings()

    @kb.add("enter", filter=has_completions)
    def _(event):
        """Accept the highlighted completion without executing the command."""
        event.current_buffer.apply_completion(
            event.current_buffer.complete_state.current_completion or Completion("", 0)
        )

    while True:
        try:
            try:
                prompt_text = ANSI(get_prompt(r_pool))
            except (KeyboardInterrupt, EOFError):
                return
            command = prompt_session.prompt(
                prompt_text,
                completer=completer,
                complete_while_typing=False,
                key_bindings=kb,
            )

            if not command or not command.strip():
                continue

            # Match built-in commands against the first whitespace-delimited token
            # only, so a remote command that merely starts with a built-in name
            # (e.g. "downloadstring(...)") is not hijacked by the built-in handler.
            command_name = str(command).strip().lower().split(maxsplit=1)[0]

            # Check for exit command
            if command_name == "exit":
                log.info("Exiting interactive shell.")
                return
            elif command_name in ["clear", "cls"]:
                log.info("Clearing the screen.")
                clear()  # Clear the screen
                continue
            elif command_name == "menu":
                log.info("Displaying menu.")
                show_menu()
                continue
            elif not JEA_MODE and command_name == "services":
                log.info("Displaying services.")
                get_services_command = (
                    "Get-ItemProperty 'Registry::HKLM\\System\\CurrentControlSet\\Services\\*' -ErrorAction "
                    "SilentlyContinue | Where-Object { $_.ImagePath -and ($_.ImagePath -notmatch 'system') } "
                    "| Select-Object @{n='Service';e={$_.PSChildName}}, @{n='Path';e={$_.ImagePath}}"
                )
                services, streams, had_errors = run_ps_cmd(r_pool, get_services_command)
                if not services:
                    print(RED + "[-] Can not retrieve service information" + RESET)
                    continue
                print(services)
                continue

            elif not JEA_MODE and command_name == "download":
                command_parts = quoted_command_split(command)
                if len(command_parts) < 2:
                    print(
                        RED + "[-] Usage: download <remote_path> [local_path]" + RESET
                    )
                    continue
                remote_path = command_parts[1]
                local_path = command_parts[2] if len(command_parts) >= 3 else "."

                remote_file, streams, had_errors = run_ps_cmd(
                    r_pool, f"(Resolve-Path -Path '{remote_path}').Path"
                )
                if not remote_file:
                    print(
                        RED
                        + f"[-] Remote file '{remote_path}' does not exist or you do not have permission to access it."
                        + RESET
                    )
                    continue

                file_name = remote_file.split("\\")[-1]

                if Path(local_path).expanduser().is_dir() or local_path.endswith(
                    os.sep
                ):
                    local_path = (
                        Path(local_path).expanduser().resolve().joinpath(file_name)
                    )
                else:
                    local_path = Path(local_path).expanduser().resolve()

                download_file(r_pool, remote_file, str(local_path))
                continue
            elif not JEA_MODE and command_name == "upload":
                command_parts = quoted_command_split(command)
                if len(command_parts) < 2:
                    print(RED + "[-] Usage: upload <local_path> [remote_path]" + RESET)
                    continue
                local_path = command_parts[1]
                remote_path = command_parts[2] if len(command_parts) >= 3 else "."

                if not Path(local_path).expanduser().is_file():
                    print(
                        RED
                        + f"[-] Local file '{local_path}' does not exist or is not a regular file."
                        + RESET
                    )
                    continue

                file_name = local_path.split(os.sep)[-1]

                if not re.match(r"^[a-zA-Z]:", remote_path):
                    # If the path doesn't start with a drive letter, prepend the current directory
                    pwd, streams, had_errors = run_ps_cmd(r_pool, "$pwd.Path")
                    if remote_path == ".":
                        remote_path = f"{pwd}\\{file_name}"
                    else:
                        remote_path = f"{pwd}\\{remote_path}"

                if remote_path.endswith("\\"):
                    remote_path = f"{remote_path}{file_name}"

                upload_file(
                    r_pool, str(Path(local_path).expanduser().resolve()), remote_path
                )
                continue
            elif not JEA_MODE and command_name == "loadps":
                command_parts = quoted_command_split(command)
                if len(command_parts) < 2:
                    print(RED + "[-] Usage: loadps <local_path>" + RESET)
                    continue
                local_path = command_parts[1]
                local_path = Path(local_path).expanduser().resolve()

                if not local_path.exists():
                    print(
                        RED
                        + f"[-] Local PowerShell script '{local_path}' does not exist."
                        + RESET
                    )
                    continue
                elif local_path.suffix.lower() != ".ps1":
                    print(
                        RED
                        + "[-] Please provide a valid PowerShell script file with .ps1 extension."
                        + RESET
                    )
                    continue

                load_ps(r_pool, local_path)
                continue
            elif not JEA_MODE and command_name == "runps":
                command_parts = quoted_command_split(command)
                if len(command_parts) < 2:
                    print(RED + "[-] Usage: runps <local_path>" + RESET)
                    continue
                local_path = command_parts[1]
                local_path = Path(local_path).expanduser().resolve()

                if not local_path.exists():
                    print(
                        RED
                        + f"[-] Local PowerShell script '{local_path}' does not exist."
                        + RESET
                    )
                    continue
                elif local_path.suffix.lower() != ".ps1":
                    print(
                        RED
                        + "[-] Please provide a valid PowerShell script file with .ps1 extension."
                        + RESET
                    )
                    continue

                run_ps(r_pool, local_path)
                continue
            elif not JEA_MODE and command_name == "loaddll":
                command_parts = quoted_command_split(command)
                if len(command_parts) < 2:
                    print(RED + "[-] Usage: loaddll <local_path>" + RESET)
                    continue
                local_path = command_parts[1]
                local_path = Path(local_path).expanduser().resolve()

                if not local_path.exists():
                    print(RED + f"[-] Local dll '{local_path}' does not exist." + RESET)
                    continue
                elif local_path.suffix.lower() != ".dll":
                    print(
                        RED
                        + "[-] Please provide a valid dll file with .dll extension."
                        + RESET
                    )
                    continue
                load_dll(r_pool, local_path)
                continue
            elif not JEA_MODE and command_name == "runexe":
                command_parts = quoted_command_split(command)
                if len(command_parts) < 2:
                    print(RED + "[-] Usage: runexe <local_path> [args]" + RESET)
                    continue
                local_path = command_parts[1]
                local_path = Path(local_path).expanduser().resolve()

                if not local_path.exists():
                    print(
                        RED
                        + f"[-] Local executable '{local_path}' does not exist."
                        + RESET
                    )
                    continue
                elif local_path.suffix.lower() != ".exe":
                    print(
                        RED
                        + "[-] Please provide a valid executable file with .exe extension."
                        + RESET
                    )
                    continue

                # Pass the already-split argument tokens through unchanged so
                # quoted arguments (e.g. "a b") stay intact instead of being
                # re-split on spaces.
                args = command_parts[2:]

                run_exe(r_pool, local_path, args)
                continue
            else:
                try:
                    ps = PowerShell(r_pool)
                    if JEA_MODE:
                        if JEA_SCRIPT_MODE:
                            ps.add_script(command)
                        elif not build_cmdlet_pipeline(ps, command):
                            continue
                    else:
                        ps.add_cmdlet("Invoke-Expression").add_parameter(
                            "Command", command
                        )
                        ps.add_cmdlet("Out-String").add_parameter("Stream")
                    ps.begin_invoke()
                    log.info("Executing command: {}".format(command))

                    cursor = 0
                    while ps.state == PSInvocationState.RUNNING:
                        with DelayedKeyboardInterrupt():
                            ps.poll_invoke()
                        output = ps.output
                        for line in output[cursor:]:
                            print(format_ps_object(line) if JEA_MODE else line)
                        cursor = len(output)
                    log.info("Command execution completed.")
                    log.info(
                        "Output: {}".format(
                            "\n".join(
                                format_ps_object(o) if JEA_MODE else str(o)
                                for o in output
                            )
                        )
                    )

                    if ps.streams.error:
                        for error in ps.streams.error:
                            print(RED + error._to_string + RESET)
                            log.error("Error: {}".format(error._to_string))
                            log.error("\tCategoryInfo: {}".format(error.message))
                            log.error(
                                "\tFullyQualifiedErrorId: {}".format(error.fq_error)
                            )
                except KeyboardInterrupt:
                    if ps.state == PSInvocationState.RUNNING:
                        log.info("Stopping command execution.")
                        ps.stop()
        except KeyboardInterrupt:
            print("\nCaught Ctrl+C. Type 'exit' or press Ctrl+D to exit.")
            continue  # Allow user to continue or type exit
        except EOFError:
            return  # Exit on Ctrl+D
        except Exception as e:
            # Never let a single bad command take the whole session down.
            print(RED + f"[-] {type(e).__name__}: {e}" + RESET)
            log.exception("Unhandled error in interactive shell")
            continue


# --- Main Function ---
def print_banner() -> None:
    """Prints the ASCII logo, version, and a credit line.

    Called after argument parsing so --no-banner can suppress it and
    --no-colors has already taken effect (GREY/RESET are set accordingly).
    """
    print("""          _ _            _
  _____ _(_| |_____ __ _(_)_ _  _ _ _ __ ___ _ __ _  _ 
 / -_\\ V | | |___\\ V  V | | ' \\| '_| '  |___| '_ | || |
 \\___|\\_/|_|_|    \\_/\\_/|_|_||_|_| |_|_|_|  | .__/\\_, |
                                            |_|   |__/  v{}""".format(__version__))
    print(GREY + "  github.com/adityatelange/evil-winrm-py\n" + RESET)


# The command names the console_scripts entry points install (see setup.py);
# completions are registered for both so Tab works whichever the user types.
COMPLETION_COMMANDS = ("evil-winrm-py", "ewp")


def generate_completion(parser: argparse.ArgumentParser, shell: str) -> str:
    """Return a bash or zsh completion script for the given parser.

    The option names are read from the live parser, so the script always
    matches the flags actually available in this build (e.g. the Kerberos and
    MCP flags appear only when their optional dependencies are installed).

    evil-winrm-py takes no positional arguments, so a bare word completes to
    nothing; only the value of a flag that takes a local file path (the PEM
    options) completes to filenames.
    """
    # Collect every option string (-i, --ip, ...) except the completions flag
    # itself, which is not useful to re-complete.
    options = []
    file_flags = []  # options whose value is a local file path (PEM files)
    for action in parser._actions:
        for opt in action.option_strings:
            if opt == "--completions":
                continue
            options.append(opt)
            # --cert-pem / --priv-key-pem take a local file path.
            if "pem" in opt:
                file_flags.append(opt)
    options = sorted(set(options))
    words = " ".join(options)

    if shell == "bash":
        names = " ".join(COMPLETION_COMMANDS)
        file_flag_words = " ".join(sorted(set(file_flags)))
        return (
            "# bash completion for evil-winrm-py\n"
            "_evil_winrm_py() {\n"
            '    local cur="${COMP_WORDS[COMP_CWORD]}"\n'
            '    local prev="${COMP_WORDS[COMP_CWORD-1]}"\n'
            f'    local opts="{words}"\n'
            f'    local file_flags="{file_flag_words}"\n'
            "    # Complete filenames only for the value of a PEM-path flag.\n"
            '    if [[ " $file_flags " == *" $prev "* ]]; then\n'
            '        COMPREPLY=( $(compgen -f -- "$cur") )\n'
            "        return 0\n"
            "    fi\n"
            "    # Otherwise only options complete; there are no positional args.\n"
            '    COMPREPLY=( $(compgen -W "$opts" -- "$cur") )\n'
            "    return 0\n"
            "}\n"
            f"complete -F _evil_winrm_py {names}\n"
        )
    else:  # zsh
        # One _arguments spec line per option, with its help text as the
        # description shown in the completion menu.
        spec_lines = []
        for action in parser._actions:
            if not action.option_strings or "--completions" in action.option_strings:
                continue
            desc = (action.help or "").replace("'", "'\\''").replace(":", " ")
            takes_value = (
                action.nargs != 0
                and not isinstance(
                    action, (argparse._StoreTrueAction, argparse._StoreFalseAction)
                )
                and action.const is None
            )
            for opt in action.option_strings:
                if not takes_value:
                    spec_lines.append(f"        '{opt}[{desc}]'")
                elif opt in file_flags:
                    # PEM-path flags complete to filenames.
                    spec_lines.append(f"        '{opt}=[{desc}]:file:_files'")
                else:
                    spec_lines.append(f"        '{opt}=[{desc}]:value:'")
        specs = " \\\n".join(spec_lines)
        names = " ".join(COMPLETION_COMMANDS)
        # No trailing '*:file:_files': evil-winrm-py takes no positional args,
        # so only PEM-flag values complete to filenames.
        return (
            "#compdef {names}\n"
            "# zsh completion for evil-winrm-py\n"
            "_evil_winrm_py() {{\n"
            "    _arguments \\\n"
            "{specs}\n"
            "}}\n"
            "compdef _evil_winrm_py {names}\n"
        ).format(names=names, specs=specs)


def main():
    parser = argparse.ArgumentParser(
        epilog="For more information about this project, visit https://github.com/adityatelange/evil-winrm-py"
        "\nFor user guide, visit https://github.com/adityatelange/evil-winrm-py/blob/main/docs/usage.md",
        formatter_class=argparse.RawTextHelpFormatter,
    )

    parser.add_argument(
        "-i",
        "--ip",
        required=(False if is_mcp_available else True),
        help="remote host IP or hostname",
    )
    parser.add_argument("-u", "--user", help="username")
    parser.add_argument("-p", "--password", help="password")
    parser.add_argument("-H", "--hash", help="nthash")
    parser.add_argument(
        "-c",
        "--configuration-name",
        default="Microsoft.PowerShell",
        help="session configuration (JEA endpoint) to connect to (default: Microsoft.PowerShell)",
    )
    parser.add_argument(
        "--priv-key-pem",
        help="local path to private key PEM file",
    )
    parser.add_argument(
        "--cert-pem",
        help="local path to certificate PEM file",
    )
    parser.add_argument("--uri", default="wsman", help="wsman URI (default: /wsman)")
    parser.add_argument(
        "--ua",
        default="Microsoft WinRM Client",
        help='user agent for the WinRM client (default: "Microsoft WinRM Client")',
    )
    parser.add_argument(
        "--port", type=int, default=5985, help="remote host port (default 5985)"
    )
    if is_kerb_available:
        parser.add_argument(
            "--spn-prefix",
            help="specify spn prefix",
        )
        parser.add_argument(
            "--spn-hostname",
            help="specify spn hostname",
        )
        parser.add_argument(
            "-k", "--kerberos", action="store_true", help="use kerberos authentication"
        )
    parser.add_argument(
        "--no-pass", action="store_true", help="do not prompt for password"
    )
    parser.add_argument("--ssl", action="store_true", help="use ssl")
    parser.add_argument("--log", action="store_true", help="log session to file")
    parser.add_argument("--debug", action="store_true", help="enable debug logging")
    parser.add_argument("--no-colors", action="store_true", help="disable colors")
    parser.add_argument(
        "--no-banner", action="store_true", help="do not print the startup banner"
    )
    parser.add_argument(
        "--completions",
        choices=["bash", "zsh"],
        help="print a shell completion script for bash or zsh and exit",
    )
    parser.add_argument(
        "--version", action="version", version=__version__, help="show version"
    )
    if is_mcp_available:
        parser.add_argument(
            "--mcp",
            action="store_true",
            help="start MCP server in streamable HTTP mode",
        )
        parser.add_argument(
            "--mcp-port",
            type=int,
            default=8000,
            help="port for MCP streamable HTTP mode (default 8000)",
        )
        parser.add_argument(
            "--mcp-host",
            default="127.0.0.1",
            help="host for MCP streamable HTTP mode (default 127.0.0.1)",
        )

    args = parser.parse_args()

    # Print the requested completion script and exit before any connection
    # logic, so it works without -i/--ip and does not print the banner.
    if args.completions:
        print(generate_completion(parser, args.completions))
        return 0

    if is_mcp_available:
        if args.mcp:
            from evil_winrm_py.mcp import winrm_mcp

            return winrm_mcp(args)
        if not args.ip:
            parser.error(
                "argument -i/--ip: expected one argument (unless --mcp is used)"
            )

    # Set Default values
    auth = "ntlm"  # this can be 'negotiate'
    encryption = "auto"
    username = args.user

    # --- Run checks on provided arguments ---
    if args.no_colors or os.environ.get("NO_COLOR"):
        global RESET, RED, GREEN, YELLOW, BLUE, MAGENTA, CYAN, GREY, BOLD
        RESET = RED = GREEN = YELLOW = BLUE = MAGENTA = CYAN = GREY = BOLD = ""

    # Printed after parsing so --no-banner suppresses it and --no-colors is honored.
    if not args.no_banner:
        print_banner()

    if args.cert_pem or args.priv_key_pem:
        auth = "certificate"
        encryption = "never"
        args.ssl = True
        args.no_pass = True
        if not args.cert_pem or not args.priv_key_pem:
            print(
                RED
                + "[-] Both cert.pem and priv-key.pem must be provided for certificate authentication."
                + RESET
            )
            sys.exit(1)

    if args.hash and args.password:
        print(RED + "[-] You cannot use both password and hash." + RESET)
        sys.exit(1)

    if args.hash:
        ntlm_hash_pattern = r"^[0-9a-fA-F]{32}$"
        if re.match(ntlm_hash_pattern, args.hash):
            args.password = "00000000000000000000000000000000:{}".format(args.hash)
        else:
            print(RED + "[-] Invalid NTLM hash format." + RESET)
            sys.exit(1)

    if args.uri:
        if args.uri.startswith("/"):
            args.uri = args.uri.lstrip("/")

    if args.ssl and (args.port == 5985):
        args.port = 5986

    if args.log or args.debug:
        level = logging.INFO
        # Disable all loggers except the root logger
        if args.debug:
            print(BLUE + "[*] Debug logging enabled." + RESET)
            level = logging.DEBUG
            os.environ["KRB5_TRACE"] = str(LOG_PATH)  # Enable Kerberos trace logging
        else:
            # Disable all loggers except the root logger
            for name in logging.root.manager.loggerDict:
                if not name.startswith("evil_winrm_py"):
                    logging.getLogger(name).disabled = True
        # Set up logging to a file
        try:
            logging.basicConfig(
                level=level,
                format="%(asctime)s - %(levelname)s - %(name)s - %(message)s",
                filename=LOG_PATH,
            )
            print(BLUE + "[*] Logging session to {}".format(LOG_PATH) + RESET)
        except PermissionError as pe:
            print(
                RED + "[-] Permission denied to write to log file '{}'."
                " Please check the permissions or run with elevated privileges.".format(
                    LOG_PATH
                )
                + RESET
            )
            log.disabled = True
    else:
        log.disabled = True

    # --- Initialize WinRM Session ---
    log.info("--- Evil-WinRM-Py v{} started ---".format(__version__))
    try:
        if is_kerb_available:
            if args.kerberos:
                auth = "kerberos"
                args.spn_prefix = (
                    args.spn_prefix or "http"
                )  # can also be cifs, ldap, HOST
                if not args.user:
                    try:
                        cred = GSSAPICredentials(RawCreds())
                        username = cred.name
                    except MissingCredentialsError:
                        print(
                            MAGENTA
                            + "[%] No credentials cache found for Kerberos authentication."
                            + RESET
                        )
                        sys.exit(1)
                    except ExpiredCredentialsError as ece:
                        print(
                            RED + "[-] The Kerberos credentials have expired. " + RESET
                        )
                        log.error("Expired credentials error: {}".format(ece))
                        sys.exit(1)
                # User needs to set environment variables `KRB5CCNAME` and `KRB5_CONFIG` as per requirements
                # example: export KRB5CCNAME=/tmp/krb5cc_1000
                # example: export KRB5_CONFIG=/etc/krb5.conf
            elif args.spn_prefix or args.spn_hostname:
                args.spn_prefix = args.spn_hostname = None  # Reset to None
                print(
                    MAGENTA
                    + "[%] SPN prefix/hostname is only used with Kerberos authentication."
                    + RESET
                )
        else:
            args.spn_prefix = args.spn_hostname = None

        if args.no_pass:
            args.password = None
        elif args.user and not args.password:
            args.password = prompt("Password: ", is_password=True)
            if not args.password:
                args.password = None

        is_jea = args.configuration_name != "Microsoft.PowerShell"
        config_suffix = (
            " using config '{}'".format(args.configuration_name) if is_jea else ""
        )

        if username:
            log.info(
                "[*] Connecting to '{}:{}' as '{}'{}"
                "".format(args.ip, args.port, username, config_suffix)
            )
            print(
                BLUE + "[*] Connecting to '{}:{}' as '{}'{}"
                "".format(args.ip, args.port, username, config_suffix) + RESET
            )
        else:
            log.info(
                "[*] Connecting to '{}:{}'{}".format(args.ip, args.port, config_suffix)
            )
            print(
                BLUE
                + "[*] Connecting to '{}:{}'{}".format(
                    args.ip, args.port, config_suffix
                )
                + RESET
            )

        if is_jea:
            global JEA_MODE
            JEA_MODE = True

        with WSManEWP(
            server=args.ip,
            port=args.port,
            auth=auth,
            encryption=encryption,
            username=args.user,
            password=args.password,
            ssl=args.ssl,
            cert_validation=False,
            path=args.uri,
            negotiate_service=args.spn_prefix,
            negotiate_hostname_override=args.spn_hostname,
            certificate_key_pem=args.priv_key_pem,
            certificate_pem=args.cert_pem,
            user_agent=args.ua,
        ) as wsman:
            with RunspacePool(
                wsman, configuration_name=args.configuration_name
            ) as r_pool:
                if is_jea:
                    configure_jea_input_mode(r_pool)
                interactive_shell(r_pool)
    except (KeyboardInterrupt, EOFError):
        sys.exit(0)
    except WinRMTransportError as wte:
        print(RED + "[-] {}".format(wte) + RESET)
        log.error("WinRM transport error: {}".format(wte))
        sys.exit(1)
    except ConnectionError as ce:
        print(
            RED + "[-] Failed to connect to the remote host: {}:{}"
            "".format(args.ip, args.port) + RESET
        )
        log.error("Connection error: {}".format(ce))
        sys.exit(1)
    except AuthenticationError as ae:
        print(RED + "[-] {}".format(ae) + RESET)
        log.error("Authentication failed: {}".format(ae))
        sys.exit(1)
    except WSManFaultError as wfe:
        print(RED + "[-] {}".format(wfe) + RESET)
        log.error("WSMan fault error: {}".format(wfe))
        sys.exit(1)
    except Krb5Error as ke:
        print(RED + "[-] {}".format(ke) + RESET)
        log.error("Kerberos error: {}".format(ke))
        sys.exit(1)
    except (OperationNotAvailableError, NoCredentialError) as se:
        print(RED + "[-] {}".format(se._context_message) + RESET)
        print(RED + "[-] {}".format(se._BASE_MESSAGE) + RESET)
        log.error("SpnegoError error: {}".format(se))
        sys.exit(1)
    except SpnegoError as se:
        print(RED + "[-] {}".format(se._context_message) + RESET)
        print(RED + "[-] {}".format(se.message) + RESET)
        log.error("SpnegoError error: {}".format(se))
        sys.exit(1)
    except Exception as e:
        traceback.print_exc()
        log.exception("An unexpected error occurred: {}".format(e), exc_info=True)
        sys.exit(1)
    finally:
        log.info("--- Evil-WinRM-Py v{} ended ---".format(__version__))
