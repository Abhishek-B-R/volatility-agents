"""Recognise credentials, mask them, and make evidence safe to print."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .model import Process
from .rules import CredentialType, RuleSet

VARIABLE = "Credential variable"
CREDENTIAL_FILE = "Open credential file"
URL_PASSWORD = "Password in URL"  # noqa: S105
# Values that say "there is a secret" without being one.
PLACEHOLDER = re.compile(r"^(true|false|yes|no|none|null|[0-9]{1,6}|/.*|\$.*|\*+|<.*>)$", re.IGNORECASE)
# The user name can be empty, and the password can hold an @.
_URL = re.compile(r"(\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@\"'\\]{0,128}:)((?:[^\s/\"'\\]|\\(?![nrt\"'])){1,4096})(?=@)")
# The fixed start of a token names its type and is not secret.
_PREFIX = re.compile(
    r"sk-ant-|sk-|gh[pousr]_|github_pat_|glpat-|AKIA|ASIA|AIza|xox[a-z]-|hf_|[sr]k_live_|npm_|eyJ|-----BEGIN"
)
_NAMES = (
    r"(?:API[_-]?KEY|ACCESS[_-]?KEY|SECRET(?:[_-]?KEY)?|TOKEN|PASSWORD|PASSWD|PASSPHRASE|_PASS|_PWD|PRIVATE[_-]?KEY|CREDENTIALS?)"
)
_SECRET_NAME = re.compile(_NAMES + "$", re.IGNORECASE)
# NAME=value, "name": "value", --name value, and "--name", "value" in a list.
# Inside JSON or a script the quotes can be escaped.
_NAMED = re.compile(
    rf"{_NAMES}(?:\\{{0,3}}[\"'])?[ \t]{{0,4}}[:=][ \t]{{0,4}}"
    rf"|(?<![A-Za-z0-9_-])--?[A-Za-z0-9_-]{{0,40}}{_NAMES}"
    r"(?:[ \t]{1,4}|\\{0,3}[\"'],\s{0,2}(?=\\{0,3}[\"']))(?!-)",
    re.IGNORECASE,
)
_QUOTE = re.compile(r"\\{0,3}[\"']")
_QUOTE_OR_LINE_END = re.compile(r"\\*[\"']|\\{1,3}n|\n")
_BARE_VALUE = re.compile(r"[^\s\\\"';]{6,}")
_REST_OF_LINE = re.compile(r"[^\\\"'\n]{6,4096}")
_AUTHORIZATION = re.compile(
    r"(authorization[\\\"']{0,4}\s{0,4}[:=]\s{0,4}[\\\"']{0,4}(?:[A-Za-z][A-Za-z0-9-]{1,20}\s{1,4})?)"
    r"([^\s\\\"';]{6,})",
    re.IGNORECASE,
)
_BEARER = re.compile(r"(\bbearer\s{1,4})((?=[A-Za-z._~+/=-]{0,64}[0-9])[A-Za-z0-9._~+/=-]{16,})", re.IGNORECASE)
AUTHORIZATION = "Authorization header"
_UNSAFE = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\ud800-\udfff]")


def printable(text: str) -> str:
    """Escape characters that could drive a terminal or hide text."""

    def escape(match: re.Match[str]) -> str:
        code = ord(match.group())
        return {9: "\\t", 10: "\\n", 13: "\\r"}.get(code, f"\\x{code:02x}" if code < 256 else f"\\u{code:04x}")

    return _UNSAFE.sub(escape, text)


@dataclass(frozen=True)
class Match:
    type: CredentialType
    value: str
    start: int


# A token that continues a longer word is part of something else. A letter that
# ends an escape sequence (\\n, \\u000a, %20, a terminal color) is not a word.
_WORD = re.compile(r"[A-Za-z0-9_-]", re.ASCII)
_ESCAPE = re.compile(r"(?:\\[nrtbf]|\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}|%[0-9a-fA-F]{2}|\[[0-9;]{0,10}m)$")


def _continues_word(before: str) -> bool:
    return bool(_WORD.match(before[-1:])) and not _ESCAPE.search(before)


def _without_overlap(found: List[Match]) -> List[Match]:
    found.sort(key=lambda match: (match.start, -len(match.value)))
    kept: List[Match] = []
    for match in found:
        if not kept or match.start >= kept[-1].start + len(kept[-1].value):
            kept.append(match)
    return kept


@dataclass
class Exposure:
    pid: int
    type: str
    value: str
    places: List[str] = field(default_factory=list)
    copies: int = 0  # in process memory
    token: bool = False  # recognised by its own format
    also: List[int] = field(default_factory=list)


class Scanner:
    """Searches for every credential type."""

    def __init__(self, rules: RuleSet) -> None:
        self.rules = rules
        # What may not stand next to a token is checked after the match. In the
        # pattern it would stop the regular expression engine from jumping to
        # the fixed first characters, which is several times faster.
        self.text = [(t, re.compile(rf"(?:{t.pattern.pattern})(?![A-Za-z0-9])")) for t in rules.credentials]
        self.data = [(t, re.compile(pattern.pattern.encode())) for t, pattern in self.text]

    def in_text(self, text: str) -> List[Match]:
        found = [
            Match(kind, match.group(), match.start())
            for kind, pattern in self.text for match in pattern.finditer(text)
            if not _continues_word(text[max(0, match.start() - 12) : match.start()])
        ]
        return _without_overlap(found)

    def in_bytes(self, data: bytes) -> List[Match]:
        found = [
            Match(kind, match.group().decode("ascii", "replace"), match.start())
            for kind, pattern in self.data for match in pattern.finditer(data)
            if not _continues_word(data[max(0, match.start() - 12) : match.start()].decode("latin-1"))
        ]
        return _without_overlap(found)

    def is_variable(self, name: str, value: str) -> bool:
        return (
            len(value) >= 6
            and bool(self.rules.credential_variables.search(name))
            and not PLACEHOLDER.match(value)
        )


def mask(value: str) -> str:
    """Show enough to recognise the kind of value and nothing to reuse it."""
    prefix = _PREFIX.match(value)
    return f"{prefix.group() if prefix else ''}**** ({len(value)} characters)"


def fingerprint(exposure: Exposure) -> str:
    """Short hash that lets reports be compared without showing the value.

    Only given for machine-made tokens. The hash of a password could be guessed.
    """
    if not exposure.token:
        return "withheld"
    return hashlib.sha256(exposure.value.encode("utf-8", "replace")).hexdigest()[:12]


_ADDRESS = re.compile(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+(:[0-9]+)?")


def _is_distinct(value: str) -> bool:
    """Say whether a value can be masked wherever it occurs.

    A word such as "ollama", often set as a dummy key, would blank ordinary
    text. Such a value is masked only next to a telling name.
    """
    kinds = sum(bool(re.search(kind, value)) for kind in ("[a-z]", "[A-Z]", "[0-9]", r"[^A-Za-z0-9._-]"))
    return len(value) >= 6 and (kinds > 1 or len(value) >= 16) and not _ADDRESS.fullmatch(value)


class Redactor:
    """Masks credentials in any text the plugins print."""

    def __init__(self, scanner: Scanner, known: Iterable[str] = (), reveal: bool = False) -> None:
        self.scanner = scanner
        self.reveal = reveal
        # Longest first, so that a value containing another is replaced whole.
        # Inside JSON a value can also appear with its special characters escaped.
        values = {value for value in known if _is_distinct(value)}
        values |= {json.dumps(value)[1:-1] for value in values}
        self.known = sorted(values, key=len, reverse=True)

    def __call__(self, text: str) -> str:
        """Mask credentials and escape what a terminal could act on."""
        return printable(self.mask(text))

    def mask(self, text: str) -> str:
        if not self.reveal:
            for value in self.known:
                text = text.replace(value, mask(value))
            for match in reversed(self.scanner.in_text(text)):
                text = text[: match.start] + mask(match.value) + text[match.start + len(match.value) :]
            text = _URL.sub(r"\1****", text)
            for pattern in (_AUTHORIZATION, _BEARER):
                text = pattern.sub(_mask_value, text)
            text = _mask_named(text)
        return text

    def clean(self, value: Any) -> Any:
        """Mask credentials in every text inside a JSON value."""
        if isinstance(value, str):
            return self.mask(value)
        if isinstance(value, dict):
            return {
                self.mask(str(key)): self._hide(item) if _SECRET_NAME.search(str(key)) else self.clean(item)
                for key, item in value.items()
            }
        if isinstance(value, list):
            cleaned = []
            named = False  # the entry before was an option such as --password
            for item in value:
                hidden = named and isinstance(item, str) and not item.startswith("-")
                cleaned.append(self._hide(item) if hidden else self.clean(item))
                named = isinstance(item, str) and item.startswith("-") and bool(_SECRET_NAME.search(item))
            return cleaned
        return value

    def _hide(self, value: Any) -> Any:
        """Mask what stands under the name of a credential."""
        if self.reveal or value is None or isinstance(value, bool):
            return value
        if isinstance(value, dict):
            return self.clean(value)
        if isinstance(value, list):
            return [self._hide(item) for item in value]
        return mask(str(value)) if len(str(value)) >= 6 else value


class _Quotes:
    """Follows a text from left to right and knows which quotes are open."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.position = 0
        self.count: Dict[str, int] = {}

    def is_open(self, quote: str, position: int) -> bool:
        for match in _QUOTE_OR_LINE_END.finditer(self.text, self.position, position):
            found = match.group()
            around = self.text[max(0, match.start() - 1) : match.start()] + self.text[match.end() : match.end() + 1]
            if found == "\n":
                self.count = {}
            elif found[-1] == "n":
                # A line that ends inside a JSON string does not end the string.
                self.count = {'"': self.count.get('"', 0)}
            elif found != "'" or len(around) < 2 or not around.isalnum():  # not as in: don't
                self.count[found] = self.count.get(found, 0) + 1
        self.position = max(self.position, position)
        return self.count.get(quote, 0) % 2 == 1


def _quoted_end(text: str, start: int, quote: str) -> int:
    """Where the quoted value that begins at start ends, or -1."""
    limit = start + 4096
    end = text.find(quote, start, limit)
    # In "a \\" b" the second quote is part of the value.
    while len(quote) == 1 and end > start and text[end - 1] == "\\":
        end = text.find(quote, end + 1, limit)
    return -1 if end == -1 or "\n" in text[start:end] else end


def _mask_named(text: str) -> str:
    """Mask the value after a telling name.

    In: grep "password=" file | curl "address"  the quote after the = closes a
    quotation. Taking it for the start of a value would hide the command.
    """
    quotes = _Quotes(text)
    pieces = []
    done = 0
    for match in _NAMED.finditer(text):
        start = end = match.end()
        if start < done:
            continue
        quote = _QUOTE.match(text, start)
        value: Optional[re.Match[str]] = None
        if quote:
            start = quote.end()
            if not quotes.is_open(quote.group(), quote.start()):
                end = _quoted_end(text, start, quote.group())
                value = _REST_OF_LINE.match(text, start) if end == -1 else None
            else:
                value = _BARE_VALUE.match(text, start)
        else:
            value = _BARE_VALUE.match(text, start)
        if value:
            end = value.end()
        if end - start >= 6 and "****" not in text[start:end]:
            pieces += [text[done:start], mask(text[start:end])]
            done = end
    return "".join([*pieces, text[done:]])


def _mask_value(match: re.Match[str]) -> str:
    """Mask the last group and keep the text around it."""
    group = match.lastindex or 0
    value = match.group(group)
    if "****" in value:
        return match.group()  # masked by an earlier step
    whole, offset = match.group(), match.start()
    return whole[: match.start(group) - offset] + mask(value) + whole[match.end(group) - offset :]


def split_assignment(argument: str) -> Optional[Tuple[str, str]]:
    """Read '--api-key=value' or 'API_KEY=value' as a name and a value."""
    name, separator, value = argument.partition("=")
    if not separator:
        return None
    return name.lstrip("-").replace("-", "_"), value


def static_exposures(process: Process, scanner: Scanner) -> List[Exposure]:
    """Credentials in the environment, arguments and open files of a process."""
    found: Dict[str, Exposure] = {}

    def add(kind: str, value: str, place: str, token: bool) -> None:
        exposure = found.setdefault(value, Exposure(process.pid, kind, value, token=token))
        if place not in exposure.places:
            exposure.places.append(place)

    def examine(name: str, value: str, place: str) -> None:
        matches = scanner.in_text(value)
        for match in matches:
            add(match.type.name, match.value, place, True)
        for url in _URL.finditer(value):
            add(URL_PASSWORD, url.group(2), place, False)
        if not matches:
            for header in _AUTHORIZATION.finditer(value):
                add(AUTHORIZATION, header.group(2), place, False)
        if not matches and scanner.is_variable(name, value):
            add(VARIABLE, value, place, False)

    for name, value in process.environment.items():
        examine(name, value, f"environment {name}")
    arguments: Sequence[str] = process.arguments
    for index, argument in enumerate(arguments):
        name, value = split_assignment(argument) or ("", argument)
        examine(name, value, f"argument {index}")
        # --api-key value
        if argument.startswith("--") and "=" not in argument and index + 1 < len(arguments):
            following = arguments[index + 1]
            if not following.startswith("-") and scanner.is_variable(argument.lstrip("-").replace("-", "_"), following):
                examine(argument.lstrip("-").replace("-", "_"), following, f"argument {index + 1}")
    exposures = list(found.values())
    for descriptor in process.descriptors:
        if descriptor.kind == "file" and scanner.rules.credential_files.search(descriptor.path):
            exposures.append(
                Exposure(process.pid, CREDENTIAL_FILE, descriptor.path, [f"file descriptor {descriptor.number}"])
            )
    return exposures


def fold_run_ons(exposures: Sequence[Exposure]) -> List[Exposure]:
    """Count a token that runs on into the next string as a copy of the token.

    Rust and Go keep strings side by side without a terminator, so a key that
    sits next to an ID in memory matches as one longer key. When a shorter
    token of the same type was found too and the longer one starts with it,
    the longer match is that token.
    """
    known: Dict[str, Set[str]] = {}
    lengths: Dict[str, List[int]] = {}
    for exposure in exposures:
        if exposure.token:
            known.setdefault(exposure.type, set()).add(exposure.value)
    for kind, values in known.items():
        # Shortest first, so that run-ons of run-ons fold to the key itself.
        lengths[kind] = sorted({len(value) for value in values})
    kept: Dict[Tuple[int, str], Exposure] = {}
    for exposure in sorted(exposures, key=lambda item: len(item.value)):
        base = exposure.value
        if exposure.token:
            values = known[exposure.type]
            base = next(
                (base[:size] for size in lengths[exposure.type] if size < len(base) and base[:size] in values), base
            )
        same = kept.get((exposure.pid, base))
        if same is None:
            exposure.value = base
            kept[(exposure.pid, base)] = exposure
        else:
            same.copies += exposure.copies
            same.places.extend(place for place in exposure.places if place not in same.places)
    order = {id(exposure): number for number, exposure in enumerate(exposures)}
    return sorted(kept.values(), key=lambda exposure: order[id(exposure)])


def share(exposures: Sequence[Exposure]) -> None:
    """Fill in which other processes hold the same value."""
    holders: Dict[str, Set[int]] = {}
    for exposure in exposures:
        holders.setdefault(exposure.value, set()).add(exposure.pid)
    for exposure in exposures:
        exposure.also = sorted(holders[exposure.value] - {exposure.pid})


@dataclass
class HeldValue:
    """One credential value and every reported process that held it."""

    type: str
    value: str
    token: bool
    holders: List[Exposure]

    @property
    def copies(self) -> int:
        return sum(exposure.copies for exposure in self.holders)

    def representative(self) -> Exposure:
        """The holder that recognised the value by its own format, if any."""
        return next((exposure for exposure in self.holders if exposure.token), self.holders[0])


def by_value(exposures: Sequence[Exposure]) -> List[HeldValue]:
    """Group the exposures so that each value is listed once."""
    groups: Dict[str, List[Exposure]] = {}
    for exposure in exposures:
        groups.setdefault(exposure.value, []).append(exposure)
    held = []
    for value, holders in groups.items():
        holders.sort(key=lambda exposure: exposure.pid)
        typed = next((exposure for exposure in holders if exposure.token), holders[0])
        held.append(HeldValue(typed.type, value, any(e.token for e in holders), holders))
    held.sort(key=lambda item: (item.holders[0].pid, item.type, -len(item.holders)))
    return held
