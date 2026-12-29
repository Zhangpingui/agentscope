# -*- coding: utf-8 -*-
"""Path patterns shared by Read, Write and Edit."""
import fnmatch
import glob
import ntpath
from types import NotImplementedType
from typing import Any

from ._backend import BackendBase
from .._base import ToolBase
from ...permission import PermissionBehavior, PermissionRule
from ...permission._rule import _RuleResolutionError


def _split_glob_prefix(
    backend: BackendBase,
    pattern: str,
) -> tuple[str, str | None]:
    """Split a glob into an unescaped literal path prefix and suffix."""
    sep = "\\/" if backend.os_name == "nt" else "/"
    chars: list[str] = []
    last_sep_chars_len = -1
    last_sep_pat_idx = -1
    idx, length = 0, len(pattern)
    while idx < length:
        ch = pattern[idx]
        if ch in ("*", "?"):
            break
        if ch == "[":
            if (
                idx + 2 < length
                and pattern[idx + 2] == "]"
                and pattern[idx + 1] != "!"
            ):
                chars.append(pattern[idx + 1])
                idx += 3
                continue
            if "]" in pattern[idx + 1 :]:
                break
        if ch in sep:
            last_sep_chars_len = len(chars)
            last_sep_pat_idx = idx
        chars.append(ch)
        idx += 1
    else:
        return "".join(chars), None
    if last_sep_pat_idx < 0:
        return "", pattern
    prefix = backend.dirname("".join(chars[: last_sep_chars_len + 1]))
    return prefix, pattern[last_sep_pat_idx + 1 :].lstrip(sep)


class _FileTool(ToolBase):
    """Share file-rule matching across Read, Write and Edit."""

    _backend: BackendBase

    async def match_rule(
        self,
        rule_content: str | None,
        tool_input: dict[str, Any],
    ) -> bool:
        """Match a single file glob or an unrestricted tool-name rule."""
        if rule_content is None:
            return True
        path = tool_input.get("file_path")
        if not path or not rule_content:
            return False
        index = await _first_file_match(self._backend, path, [rule_content])
        return index is not None

    async def _match_rule_batch(
        self,
        rules: list[PermissionRule],
        tool_input: dict[str, Any],
    ) -> PermissionRule | None | NotImplementedType:
        """Resolve one ordered group without bypassing custom matchers."""
        matcher = getattr(self.match_rule, "__func__", None)
        if matcher is not _FileTool.match_rule:
            return NotImplemented
        path = tool_input.get("file_path")
        if not path:
            return next((r for r in rules if not r.rule_content), None)
        index = await _first_file_match(
            self._backend,
            path,
            [rule.rule_content for rule in rules],
            allow=rules[0].behavior == PermissionBehavior.ALLOW,
        )
        return rules[index] if index is not None else None


async def _first_file_match(
    backend: BackendBase,
    file_path: str,
    patterns: list[str | None],
    *,
    allow: bool = False,
) -> int | None:
    """Resolve only the rules preceding the first direct match."""
    key = backend.path_key(file_path)
    pending: list[tuple[str, str, str | None]] = []
    direct = None
    for index, pattern in enumerate(patterns):
        if pattern and backend.os_name == "nt":
            pattern = ntpath.normcase(pattern)
        if not pattern or fnmatch.fnmatchcase(key, pattern):
            direct = index
            break
        prefix, suffix = _split_glob_prefix(backend, pattern)
        pending.append((pattern, prefix, suffix))

    if not pending:
        return direct

    # Deduplicate literal prefixes without collapsing components before
    # symlink resolution. No result is reused across permission rechecks.
    prefixes = dict.fromkeys(prefix for _, prefix, _ in pending if prefix)
    try:
        expanded_file = await backend.expanduser(file_path)
        expanded_prefixes = [
            await backend.expanduser(prefix) for prefix in prefixes
        ]
        paths = [
            expanded_file,
            backend.dirname(expanded_file),
            *expanded_prefixes,
        ]
        if any(not backend.isabs(path) for path in paths):
            cwd = await backend.getcwd()
            if not backend.isabs(cwd):
                raise ValueError("Invalid backend working directory")
            paths = [backend.join_path(cwd, path) for path in paths]
        target, parent, *roots = await backend.realpaths(paths)
    except Exception as exc:
        # Unresolved rules cannot grant permission. A later direct grant
        # still applies independently of the unavailable resolver.
        if allow:
            return direct
        raise _RuleResolutionError from exc

    # A link at the leaf also has an entry in its resolved parent.
    entry = backend.join_path(parent, backend.basename(expanded_file))
    candidates = (backend.path_key(target), backend.path_key(entry))
    resolved = dict(zip(prefixes, roots, strict=True))
    for index, (pattern, prefix, suffix) in enumerate(pending):
        if any(fnmatch.fnmatchcase(path, pattern) for path in candidates):
            return index
        if prefix:
            root = glob.escape(backend.path_key(resolved[prefix]))
            rule = root if suffix is None else backend.join_path(root, suffix)
            if any(fnmatch.fnmatchcase(path, rule) for path in candidates):
                return index
    return direct


def suggest_file_pattern(backend: BackendBase, file_path: str) -> str:
    """Suggest the normalized parent, or the file itself at a root."""
    path = backend.normpath(file_path)
    if backend.os_name == "nt":
        path = path.replace("\\", "/")
    parent = backend.dirname(path)
    if not parent or backend.dirname(parent) == parent:
        return glob.escape(path)
    return f"{glob.escape(parent)}/**"
