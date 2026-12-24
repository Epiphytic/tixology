"""Resolve signed path policy before an assigned host can use a repository tool."""

from dataclasses import dataclass
import fcntl
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import tempfile
import time
from uuid import uuid4

from execution_brief import unique_object
from tix_command import recovery_deadline, recovery_options, tix_binary

FORMAT = "path-policy-v1"
MAX_PATHS = 256
MAX_LEDGER_BYTES = 512 * 1024
MAX_DELIVERIES = 4096
LOCK_SECONDS = 2.0
ACK = re.compile(r"printf '%s\\n' 'tix-policy-ack:([0-9a-f]{32})'")
NO_REPOSITORY_ACCESS = {"update_plan", "request_user_input", "TaskCreate", "TaskList",
                        "TaskGet", "TaskUpdate", "TodoWrite", "AskUserQuestion",
                        "update_steps", "ask_question", "enter_plan_mode", "exit_plan_mode",
                        "send_message"}
EXACT_READ_KEYS = {
    "Read": "file_path",
    "read_file": "Path",
    "view_file": "AbsolutePath",
}
EXACT_EDIT_KEYS = {
    "Edit": "file_path",
    "MultiEdit": "file_path",
    "Write": "file_path",
    "NotebookEdit": "notebook_path",
    "edit_file": "Path",
    "write_file": "Path",
    "write_to_file": "TargetFile",
    "replace_file_content": "TargetFile",
    "multi_replace_file_content": "TargetFile",
}
SEARCH_READ_KEYS = {
    "Glob": ("path", True),
    "Grep": ("path", True),
    "grep_search": ("SearchPath", False),
    "find_by_name": ("SearchDirectory", False),
    "list_dir": ("DirectoryPath", False),
}
ALL_PATH_KEYS = frozenset({
    "file_path", "notebook_path", "Path", "AbsolutePath",
    "TargetFile", "SearchPath", "SearchDirectory", "DirectoryPath", "path",
})


@dataclass(frozen=True)
class ToolAccess:
    kind: str
    paths: frozenset[str]
    unknown: bool = False


class Ledger:
    """Serialize checks and writes for one private, bounded assignment receipt."""

    def __init__(self, path, session, *, open_session=False, clear=False):
        self.path = path
        self.session = session
        self.open_session = open_session
        self.clear = clear

    def __enter__(self):
        parent = self.path.parent.stat()
        if parent.st_uid != os.getuid() or parent.st_mode & 0o077:
            raise ValueError("path policy receipt directory is not private")
        self.lock = self.open_private(self.path.with_suffix(".lock"), os.O_RDWR | os.O_CREAT)
        try:
            deadline = time.monotonic() + LOCK_SECONDS
            while True:
                try:
                    fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise ValueError("path policy check overlapped an unfinished tool check") from None
                    time.sleep(0.025)
            try:
                source = self.open_private(self.path, os.O_RDONLY)
            except FileNotFoundError:
                self.data = {"session": self.session, "tracked": [], "announced": [],
                             "pending": [], "reset": None}
            else:
                with os.fdopen(source, "rb") as stream:
                    raw = stream.read(MAX_LEDGER_BYTES + 1)
                if len(raw) > MAX_LEDGER_BYTES:
                    raise ValueError("path policy receipt exceeds its limit")
                self.data = json.loads(raw, object_pairs_hook=unique_object)
                self.original = json.dumps(self.data, sort_keys=True)
                if self.data["session"] != self.session:
                    if self.clear:
                        self.data.update(session=self.session, announced=[], pending=[], reset=None, commit_notice_paths=[])
                    elif self.open_session:
                        self.data.update(session=self.session, announced=[], pending=[], reset=None, tracked=[], commit_notice_paths=[])
                    else:
                        raise ValueError("path policy session changed without an authorized reset")
            if not hasattr(self, "original"):
                self.original = ""
            return self
        except BaseException:
            os.close(self.lock)
            raise

    @staticmethod
    def open_private(path, flags):
        descriptor = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        info = os.fstat(descriptor)
        if info.st_uid != os.getuid() or info.st_mode & 0o077 or not stat.S_ISREG(info.st_mode):
            os.close(descriptor)
            raise ValueError("path policy receipt file is not private")
        return descriptor

    def __exit__(self, error_type, *_):
        try:
            if error_type is None:
                payload = json.dumps(self.data, sort_keys=True)
                if len(payload) > MAX_LEDGER_BYTES or len(self.data["announced"]) > MAX_DELIVERIES:
                    raise ValueError("path policy receipt is full; start a new authorized session")
                if payload != self.original or not self.path.exists():
                    with tempfile.NamedTemporaryFile(mode="w", dir=self.path.parent, delete=False) as draft:
                        temporary = Path(draft.name)
                        try:
                            draft.write(payload)
                            draft.flush()
                            os.fsync(draft.fileno())
                            os.replace(temporary, self.path)
                        finally:
                            temporary.unlink(missing_ok=True)
        finally:
            os.close(self.lock)

    def track(self, paths):
        tracked = set(self.data["tracked"]) | set(paths)
        if len(tracked) > MAX_PATHS:
            raise ValueError("path policy session footprint exceeds 256 paths; start a new authorized session")
        self.data["tracked"] = sorted(tracked)


def record_key(rule):
    id_, revision = rule["id"], rule["revision"]
    if not isinstance(id_, str) or not id_ or type(revision) is not int or revision < 1:
        raise ValueError("invalid signed rule identity")
    return id_, revision


def unseen(rules, delivered, session, *, reset=False):
    return [rule for rule in rules if reset or (session, *record_key(rule)) not in delivered]


def output(reason=None, *, context=None, host=None):
    if host == "agy":
        return {"decision": "deny", "reason": reason} if reason is not None else {}
    if reason is None and context is None:
        return {}
    detail = {"hookEventName": "PreToolUse"}
    if reason is not None:
        detail.update(permissionDecision="deny", permissionDecisionReason=reason)
    if context is not None:
        detail["additionalContext"] = context
    return {"hookSpecificOutput": detail}


def mandatory_text(rules):
    records = [{key: rule[key] for key in ("id", "revision", "requirements")} for rule in rules]
    return json.dumps(records, ensure_ascii=False, separators=(",", ":"))


def acknowledge(ledger, command, *, host=None):
    match = ACK.fullmatch(command)
    if match is None:
        return None
    pending = ledger.data["pending"]
    ledger.data["pending"] = [entry for entry in pending if entry[3] != match[1]]
    if len(ledger.data["pending"]) == len(pending):
        return output("No current Tixology policy acknowledgment matches this command.", host=host)
    return {}


def denied(result, kind):
    if not result["ready"]:
        return "The signed Tixology policy has a conflict or requires a missing permission."
    if result["unresolved_paths"]:
        return "Tixology path policy needs the exact affected paths. Use a tool with explicit file paths."
    prohibited = {"read"} if kind == "read" else {"read", "write", "claim", "complete", "approve"}
    if any(req["effect"] == "forbid" and req["kind"] == "permission" and req["action"] in prohibited
           for req in result["requirements"]):
        return "Signed Tixology policy prohibits this access."
    return None


def check_tool(ledger, access, event, resolve, *, host=None):
    result = resolve(access.kind, access.paths, access.unknown)
    if reason := denied(result, access.kind):
        return output(reason, host=host)
    if access.kind != "edit":
        return {}
    rules = result["rules"]
    ledger.track(access.paths)
    delivered = {(ledger.session, *entry) for entry in ledger.data["announced"]}
    fresh = unseen(rules, delivered, ledger.session)
    if fresh:
        token = uuid4().hex
        for rule in fresh:
            key = list(record_key(rule))
            ledger.data["announced"].append(key)
            ledger.data["pending"].append([*key, event, token])
        return output(
            "New signed Tixology obligations apply before this edit. Read these rules and run the "
            "acknowledgment command on its own before retrying the edit.\n"
            + mandatory_text(fresh) + f"\nprintf '%s\\n' 'tix-policy-ack:{token}'",
            host=host,
        )
    applicable = {record_key(rule) for rule in rules}
    if any(tuple(entry[:2]) in applicable for entry in ledger.data["pending"]):
        return output("A delivered Tixology policy still needs the acknowledgment from the first denied edit.",
                      host=host)
    return {}


def restore(ledger, event, resolve, expected_paths):
    paths = frozenset(ledger.data["tracked"]) | frozenset(expected_paths)
    if len(paths) > MAX_PATHS:
        raise ValueError("path policy reset footprint exceeds its limit")
    result = resolve("edit", paths, False)
    if not result["ready"]:
        raise ValueError("signed policy cannot be restored for the current assignment")
    if ledger.data["reset"] == event:
        return {}
    rules = unseen(result["rules"], set(), ledger.session, reset=True)
    ledger.data["announced"] = [list(record_key(rule)) for rule in rules]
    ledger.data["pending"] = []
    ledger.data["reset"] = event
    return ({"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext":
            "Current signed Tixology obligations.\n" + mandatory_text(rules)}} if rules else {})


def seed(ledger, policy):
    existing = {tuple(entry) for entry in ledger.data["announced"]}
    existing.update(record_key(rule) for rule in policy["rules"])
    ledger.data["announced"] = [list(entry) for entry in sorted(existing)]


def patch_paths(text):
    if not isinstance(text, str):
        return ()
    lines = text.splitlines()
    if not lines or lines[0] != "*** Begin Patch" or lines[-1] != "*** End Patch":
        return ()
    headers = ("*** Add File: ", "*** Delete File: ", "*** Update File: ", "*** Move to: ")
    return tuple(line.removeprefix(header) for line in lines for header in headers if line.startswith(header))


def shell_words(command):
    # Only simple literal commands are recognized. Shell expansion, redirects,
    # comments, process substitution and compound programs have unknown effects.
    if not isinstance(command, str):
        return []
    quote = None
    for char in command:
        if quote:
            if char == quote:
                quote = None
            elif quote == '"' and char in '$`!\\':
                return []
        elif char in ("'", '"'):
            quote = char
        elif char in "\n\r;|&<>`$(){}[]*?~!\\#":
            return []
    try:
        return shlex.split(command)
    except ValueError:
        return []


GIT_READ_OPTIONS = {
    "status": {"-s", "-b", "-sb", "-bs", "--short", "--branch", "--porcelain",
               "--porcelain=v1", "--porcelain=v2", "-uno", "--untracked-files=no"},
    "diff": {"--cached", "--staged", "--stat", "--shortstat", "--name-only", "--name-status",
             "--check", "--no-renames", "--no-ext-diff", "--no-textconv", "--no-color",
             "--color=never", "-w", "--ignore-space-at-eol"},
    "log": {"--oneline", "--stat", "--name-only", "--name-status", "--graph", "--all",
            "--decorate", "--decorate=short", "--no-decorate", "--no-color", "--no-ext-diff",
            "--no-textconv", "--color=never", "--no-walk", "-n", "-p", "--patch"},
}


def separate_paths(words):
    index = words.index("--") if "--" in words else len(words)
    return words[:index], words[index + 1:]


def literal_pathspecs(paths):
    # Git interprets even quoted glob patterns and pathspec magic.
    return all(path and not path.startswith(":") and not any(char in path for char in "*?[]")
               for path in paths)


def commit_has_message(words):
    message = False
    arguments = iter(words)
    for word in arguments:
        if word in {"--quiet", "--no-gpg-sign", "--signoff", "--allow-empty", "--allow-empty-message"}:
            continue
        if re.fullmatch(r"-[qs]+", word):
            continue
        if word == "--message" or re.fullmatch(r"-[qs]*m", word):
            value = next(arguments, None)
            if value is None or value.startswith("-"):
                return False
            message = True
        elif word.startswith("--message="):
            message = True
        else:
            return False
    return message


COMMIT_DIFF = ("--literal-pathspecs", "--no-replace-objects", "show", "--format=", "--no-ext-diff",
               "--no-textconv", "--no-renames", "--no-notes", "--no-show-signature", "--no-color",
               "--diff-merges=first-parent")


def git_paths(words):
    flags, paths = separate_paths(words)
    if (len(flags) == len(COMMIT_DIFF) + 1 and tuple(flags[:-1]) == COMMIT_DIFF
            and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", flags[-1]) and paths):
        return "read", paths, False
    while words and words[0] in {"--no-pager", "--no-optional-locks"}:
        words = words[1:]
    if not words:
        return None
    operation, *arguments = words
    flags, paths = separate_paths(arguments)
    if not literal_pathspecs(paths):
        return None
    if operation == "add" and paths and all(flag in {"-v", "--verbose"} for flag in flags):
        return "edit", paths, False
    if operation == "commit" and commit_has_message(arguments):
        return "commit", (), False
    if operation in GIT_READ_OPTIONS and all(
        not word.startswith("-") or word in GIT_READ_OPTIONS[operation]
        or operation == "log" and re.fullmatch(r"-(?:n)?\d+|--(?:max-count=\d+|format=.*|pretty=.*)", word)
        or operation == "diff" and re.fullmatch(r"-U\d+|--unified=\d+", word)
        for word in flags
    ):
        return "read", paths, not paths
    return None


def search_paths(words):
    command, *arguments = words
    before, after = separate_paths(arguments)
    if command == "ls":
        if any(word.startswith("-") and not re.fullmatch(r"-[1aAdFhlrt]+", word) for word in before):
            return None
        paths = [word for word in before if not word.startswith("-")] + after
    else:
        options = [word for word in before if word.startswith("-")]
        if any(word not in {"--files", "--hidden", "--line-number", "--no-heading", "--fixed-strings",
                            "--ignore-case", "--case-sensitive", "-l", "-n", "-i", "-s", "-F", "-H"}
               for word in options):
            return None
        paths = [word for word in before if not word.startswith("-")] + after
        if "--files" not in options:
            paths = paths[1:]
    return "read", paths, not paths


def shell_access(command):
    if isinstance(command, str):
        # Codex can dispatch a patch through the shell for models that do not
        # expose the native patch tool. Accept only one literal here-document.
        patch = re.fullmatch(r"apply_patch <<'PATCH'\n(.*)\nPATCH\n?", command, re.DOTALL)
        if patch and "\nPATCH\n" not in patch[1] and (paths := patch_paths(patch[1])):
            return "edit", paths, False
    words = shell_words(command)
    if words == ["pwd"] or (len(words) >= 1 and words[0] == "true"):
        return "read", (), False
    if len(words) >= 2 and words[0] == "cargo" and words[1] in {"build", "test"}:
        return "test", (), True
    if words[:1] == ["git"] and (access := git_paths(words[1:])):
        return access
    if words and words[0] in {"ls", "rg"} and (access := search_paths(words)):
        return access
    if len(words) >= 2 and words[0] == "cat":
        paths = words[2:] if words[1] == "--" else words[1:]
        if paths and all(not value.startswith("-") for value in paths):
            return "read", paths, False
    if len(words) == 4 and (
        words[0] in {"head", "tail"} and words[1] == "-n" and words[2].isdigit()
        or words[:2] == ["sed", "-n"] and re.fullmatch(r"\d+(?:,\d+)?p", words[2])
    ) and not words[3].startswith("-"):
        return "read", words[3:], False
    if len(words) == 4 and words[0:2] in (["mv", "--"], ["cp", "--"]):
        return "edit", words[2:], False
    if len(words) == 3 and words[0:2] == ["rm", "--"]:
        return "edit", words[2:], False
    return "edit", (), True


def is_tix_read(words, binary):
    if not words or words[0] not in ("tix", binary):
        return False
    if len(words) == 3 and words[1] in {"read", "status", "comments"} and not words[2].startswith("-"):
        return True
    return len(words) == 4 and words[1:3] in (["workflow", "status"], ["request", "GET"])


def path_candidates(root, cwd, paths):
    collected = set()
    unknown = False
    for value in paths:
        if not isinstance(value, str) or not value or "\x00" in value:
            unknown = True
            continue
        path = cwd / value
        # Check the name and the resolved destination. Collapsing '..' before
        # resolving a symlink would lose the path the host actually uses.
        lexical = Path(os.path.abspath(path))
        try:
            resolved = path.resolve()
            aliases = (lexical.relative_to(root), resolved.relative_to(root))
        except (OSError, ValueError, RuntimeError):
            unknown = True
            continue
        collected.update(alias.as_posix() for alias in aliases if alias.parts)
        try:
            info = resolved.stat()
        except FileNotFoundError:
            if not resolved.parent.is_dir():
                unknown = True
        else:
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                unknown = True
        if not all(alias.parts for alias in aliases):
            unknown = True
    return frozenset(collected), unknown


def footprint(event, root):
    if isinstance(event.get("toolCall"), dict) and "tool_name" not in event:
        call = event["toolCall"]
        tool, arguments = call.get("name"), call.get("args")
    else:
        tool, arguments = event.get("tool_name"), event.get("tool_input")
    if tool == "apply_patch" and isinstance(arguments, str):
        arguments = {"patch": arguments}
    if not isinstance(arguments, dict):
        return ToolAccess("edit", frozenset(), True)
    cwd = root
    if tool in {"Bash", "exec_command", "shell_command", "run_command"}:
        cmd_key = "CommandLine" if tool == "run_command" else None
        kind, paths, unknown = shell_access(
            arguments.get(cmd_key) if cmd_key else arguments.get("command", arguments.get("cmd"))
        )
        workdir = arguments.get("Cwd" if tool == "run_command" else "workdir")
        if workdir:
            if not isinstance(workdir, str):
                return ToolAccess("edit", frozenset(), True)
            cwd = (root / workdir).resolve()
            if not cwd.is_relative_to(root):
                return ToolAccess("edit", frozenset(), True)
        if kind == "commit":
            return staged_access(root, cwd)
    elif tool == "apply_patch":
        paths = patch_paths(arguments.get("command", arguments.get("patch", arguments.get("input"))))
        kind, unknown = "edit", not paths
    elif tool in EXACT_READ_KEYS or tool in EXACT_EDIT_KEYS:
        if tool in EXACT_READ_KEYS:
            expected_key, kind = EXACT_READ_KEYS[tool], "read"
        else:
            expected_key, kind = EXACT_EDIT_KEYS[tool], "edit"
        if any(key in arguments for key in ALL_PATH_KEYS if key != expected_key):
            return ToolAccess(kind, frozenset(), True)
        value = arguments.get(expected_key)
        if not isinstance(value, str) or not value:
            return ToolAccess(kind, frozenset(), True)
        paths, unknown = (value,), False
    elif tool in SEARCH_READ_KEYS:
        expected_key, optional = SEARCH_READ_KEYS[tool]
        if any(key in arguments for key in ALL_PATH_KEYS if key != expected_key):
            return ToolAccess("read", frozenset(), True)
        if expected_key not in arguments:
            if optional:
                paths = (".",)
            else:
                return ToolAccess("read", frozenset(), True)
        else:
            paths = (arguments[expected_key],)
        kind, unknown = "read", True
    elif tool == "manage_task":
        action = arguments.get("Action")
        if (action in {"list", "status", "kill"}
                and "Input" not in arguments
                and set(arguments).issubset({"Action", "TaskId"})):
            return None
        return ToolAccess("edit", frozenset(), True)
    elif tool == "manage_subagents":
        action = arguments.get("Action")
        if (action in {"list", "kill", "kill_all"}
                and set(arguments).issubset({"Action", "ConversationIds"})):
            return None
        return ToolAccess("edit", frozenset(), True)
    elif tool in NO_REPOSITORY_ACCESS:
        return None
    else:
        return ToolAccess("edit", frozenset(), True)
    checked, uncertain = path_candidates(root, cwd, paths)
    return ToolAccess(kind, checked, unknown or uncertain)


def signed_policy(binding, revision, env, *, event_id=None, include_declared_revision_paths=False, deadline=None):
    def resolve(access, paths, unknown):
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", binding["ticket"]) or len(paths) > MAX_PATHS:
            raise ValueError("invalid path policy request")
        command = [tix_binary(env)]
        if "origin" in binding:
            command += ["--origin", binding["origin"]]
        command += ["--project", binding["project"], "request", "POST",
                    f"/tasks/{binding['ticket']}/policy/check", "--json", "-"]
        body = dict(revision=revision, generation=binding["generation"], access=access,
                    paths=sorted(paths), unknown=unknown)
        if include_declared_revision_paths:
            body["include_declared_revision_paths"] = True
        if event_id is not None:
            body["event_id"] = event_id
        result = subprocess.run(command, input=json.dumps(body), capture_output=True, check=True,
                                **recovery_options(min(deadline or float("inf"), recovery_deadline(4500)),
                                                   env=env), text=True)
        reply = json.loads(result.stdout, object_pairs_hook=unique_object)
        expected = {"format": FORMAT, "project": binding["project"], "ticket": binding["ticket"],
                    "revision": revision}
        if (any(reply.get(key) != value for key, value in expected.items())
                or any(type(reply.get(key)) is not bool for key in ("ready", "unresolved_paths"))
                or any(not isinstance(reply.get(key), list) for key in ("requirements", "rules", "paths"))
                or not paths <= set(reply["paths"])
                or not include_declared_revision_paths and len(paths) != len(reply["paths"])):
            raise ValueError("invalid signed path policy response")
        return reply

    return resolve


def git(root, *args):
    return subprocess.check_output(
        ["git", "--no-optional-locks", "-C", str(root), *args], stdin=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, timeout=2,
    )


def staged_access(root, cwd):
    try:
        # A nested repository can have a different index from the assigned
        # worktree. Git reports index paths relative to its top level.
        if Path(os.fsdecode(git(cwd, "rev-parse", "--show-toplevel").rstrip(b"\n"))).resolve() != root:
            return ToolAccess("edit", frozenset(), True)
        raw = git(root, "diff", "--cached", "--no-ext-diff", "--no-textconv", "--no-renames",
                  "--name-only", "-z", "--")
        paths = frozenset(path.decode() for path in raw.split(b"\0") if path)
    except (OSError, UnicodeError, subprocess.SubprocessError):
        return ToolAccess("edit", frozenset(), True)
    # Index paths still identify deletes after their parent directories
    # disappear. The commit uses these entries, independent of working files.
    return ToolAccess("edit", paths)


def changed_paths(root, base, head=None):
    if any(not isinstance(commit, str) or not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", commit)
           for commit in (base, head) if commit is not None):
        raise ValueError("handoff needs full Git commit IDs")
    arguments = ("diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--name-only", "-z", base)
    raw = git(root, *arguments, *([head] if head else []), "--")
    if head is None:
        raw += git(root, "ls-files", "--others", "--exclude-standard", "-z")
    paths = frozenset(path.decode() for path in raw.split(b"\0") if path)
    if len(paths) > MAX_PATHS:
        raise ValueError("handoff path policy exceeds 256 changed paths")
    return paths


def verify_handoff(ledger, root, resolve, head=None, base=None):
    changed = changed_paths(root, base or ledger.data["base"], head)
    policy = resolve("edit", changed, False)
    if reason := denied(policy, "edit"):
        raise ValueError(reason)
    if not changed:
        return
    delivered = {(ledger.session, *entry) for entry in ledger.data["announced"]}
    if (unseen(policy["rules"], delivered, ledger.session)
            or {record_key(rule) for rule in policy["rules"]} & {tuple(entry[:2]) for entry in ledger.data["pending"]}):
        raise ValueError("review the current path obligations before handing off these changes")
    for requirement in policy["requirements"]:
        kind, effect = requirement["kind"], requirement["effect"]
        if kind == "paired_file_edit":
            present = requirement["file"] in changed
            if present != (effect == "require"):
                raise ValueError(f"signed path policy requires a different handoff for {requirement['file']}")
