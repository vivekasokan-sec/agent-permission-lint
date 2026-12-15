"""JSONC parser with locations.

Accepts the JSON the MCP clients use, plus the comments and trailing commas
that show up in VS Code mcp.json and in other hand-edited client files.
``#`` line comments are accepted outside strings so a suppression directive
can sit in a file a strict client would reject; the directive is for this
linter, not for the client.
"""

from agent_permission_lint.models import Node


class JsoncError(Exception):
    def __init__(self, message: str, line: int, column: int) -> None:
        super().__init__(f"{message} (line {line}, column {column})")
        self.line = line
        self.column = column


class _Parser:
    def __init__(self, text: str) -> None:
        if text.startswith("\ufeff"):
            text = text[1:]
        self.text = text
        self.n = len(text)
        self.i = 0
        self.line = 1
        self.col = 1
        self.depth = 0
        self.comments: list[tuple[int, str]] = []

    def parse(self) -> Node:
        self._skip()
        if self.i >= self.n:
            return Node("null", None, 1, 1, 1, 1)
        node = self._value()
        self._skip()
        if self.i < self.n:
            raise JsoncError("trailing data after JSON value", self.line, self.col)
        return node

    def _bump(self) -> str:
        char = self.text[self.i]
        self.i += 1
        if char == "\n":
            self.line += 1
            self.col = 1
        elif char != "\r":
            self.col += 1
        return char

    def _peek(self, offset: int = 0) -> str:
        index = self.i + offset
        if index >= self.n:
            return ""
        return self.text[index]

    def _skip(self) -> None:
        while self.i < self.n:
            char = self.text[self.i]
            if char in " \t\r\n":
                self._bump()
                continue
            if char == "/" and self._peek(1) == "/":
                self._line_comment(2)
                continue
            if char == "/" and self._peek(1) == "*":
                self._block_comment()
                continue
            if char == "#":
                self._line_comment(1)
                continue
            return

    def _line_comment(self, marks: int) -> None:
        line = self.line
        for _ in range(marks):
            self._bump()
        start = self.i
        while self.i < self.n and self.text[self.i] != "\n":
            self._bump()
        self.comments.append((line, self.text[start : self.i]))

    def _block_comment(self) -> None:
        line = self.line
        self._bump()
        self._bump()
        start = self.i
        while self.i < self.n:
            if self.text[self.i] == "*" and self._peek(1) == "/":
                text = self.text[start : self.i]
                self._bump()
                self._bump()
                self.comments.append((line, text))
                return
            self._bump()
        raise JsoncError("unterminated block comment", line, 1)

    def _value(self) -> Node:
        self._skip()
        if self.i >= self.n:
            raise JsoncError("unexpected end of file", self.line, self.col)
        line, col = self.line, self.col
        char = self.text[self.i]
        if char == "{":
            return self._object(line, col)
        if char == "[":
            return self._array(line, col)
        if char == '"':
            value = self._string()
            return Node("string", value, line, col, self.line, self.col)
        if char == "t":
            return self._literal("true", "bool", True, line, col)
        if char == "f":
            return self._literal("false", "bool", False, line, col)
        if char == "n":
            return self._literal("null", "null", None, line, col)
        if char == "-" or char.isdigit():
            return self._number(line, col)
        raise JsoncError("unexpected character", line, col)

    def _literal(self, word: str, kind: str, value: object, line: int, col: int) -> Node:
        if not self.text.startswith(word, self.i):
            raise JsoncError(f"expected {word}", line, col)
        end = self.i + len(word)
        if end < self.n and (self.text[end].isalnum() or self.text[end] == "_"):
            raise JsoncError(f"expected {word}", line, col)
        for _ in word:
            self._bump()
        return Node(kind, value, line, col, self.line, self.col)

    def _number(self, line: int, col: int) -> Node:
        start = self.i
        if self.text[self.i] == "-":
            self._bump()
        if self.i >= self.n or not self.text[self.i].isdigit():
            raise JsoncError("invalid number", line, col)
        if self.text[self.i] == "0" and self.i + 1 < self.n and self.text[self.i + 1].isdigit():
            raise JsoncError("invalid number", line, col)
        while self.i < self.n and self.text[self.i].isdigit():
            self._bump()
        if self.i < self.n and self.text[self.i] == ".":
            self._bump()
            if self.i >= self.n or not self.text[self.i].isdigit():
                raise JsoncError("invalid number", line, col)
            while self.i < self.n and self.text[self.i].isdigit():
                self._bump()
        if self.i < self.n and self.text[self.i] in "eE":
            self._bump()
            if self.i < self.n and self.text[self.i] in "+-":
                self._bump()
            if self.i >= self.n or not self.text[self.i].isdigit():
                raise JsoncError("invalid number", line, col)
            while self.i < self.n and self.text[self.i].isdigit():
                self._bump()
        return Node("number", self.text[start : self.i], line, col, self.line, self.col)

    def _string(self) -> str:
        self._bump()
        chars: list[str] = []
        while self.i < self.n:
            char = self._bump()
            if char == '"':
                return "".join(chars)
            if char == "\\":
                chars.append(self._escape())
                continue
            if char == "\n":
                raise JsoncError("unterminated string", self.line, self.col)
            chars.append(char)
        raise JsoncError("unterminated string", self.line, self.col)

    def _escape(self) -> str:
        if self.i >= self.n:
            raise JsoncError("unterminated escape", self.line, self.col)
        escaped = self._bump()
        simple = {
            '"': '"',
            "\\": "\\",
            "/": "/",
            "b": "\b",
            "f": "\f",
            "n": "\n",
            "r": "\r",
            "t": "\t",
        }
        if escaped in simple:
            return simple[escaped]
        if escaped != "u":
            raise JsoncError("invalid escape", self.line, self.col)
        digits = self.text[self.i : self.i + 4]
        if len(digits) < 4 or any(char not in "0123456789abcdefABCDEF" for char in digits):
            raise JsoncError("invalid unicode escape", self.line, self.col)
        for _ in range(4):
            self._bump()
        return chr(int(digits, 16))

    def _object(self, line: int, col: int) -> Node:
        self._enter(line, col)
        self._bump()
        items: dict[str, Node] = {}
        while True:
            self._skip()
            if self.i < self.n and self.text[self.i] == "}":
                self._bump()
                self.depth -= 1
                return Node("object", items, line, col, self.line, self.col)
            if self.i >= self.n or self.text[self.i] != '"':
                raise JsoncError("expected a string key", self.line, self.col)
            key = self._string()
            self._skip()
            if self.i >= self.n or self.text[self.i] != ":":
                raise JsoncError("expected ':' after key", self.line, self.col)
            self._bump()
            items[key] = self._value()
            self._skip()
            if self.i < self.n and self.text[self.i] == ",":
                self._bump()
                continue
            if self.i < self.n and self.text[self.i] == "}":
                self._bump()
                self.depth -= 1
                return Node("object", items, line, col, self.line, self.col)
            raise JsoncError("expected ',' or '}'", self.line, self.col)

    def _array(self, line: int, col: int) -> Node:
        self._enter(line, col)
        self._bump()
        items: list[Node] = []
        while True:
            self._skip()
            if self.i < self.n and self.text[self.i] == "]":
                self._bump()
                self.depth -= 1
                return Node("array", items, line, col, self.line, self.col)
            items.append(self._value())
            self._skip()
            if self.i < self.n and self.text[self.i] == ",":
                self._bump()
                continue
            if self.i < self.n and self.text[self.i] == "]":
                self._bump()
                self.depth -= 1
                return Node("array", items, line, col, self.line, self.col)
            raise JsoncError("expected ',' or ']'", self.line, self.col)

    def _enter(self, line: int, col: int) -> None:
        self.depth += 1
        if self.depth > 64:
            raise JsoncError("value nested too deeply", line, col)


def parse_jsonc(text: str) -> tuple[Node, list[tuple[int, str]]]:
    parser = _Parser(text)
    return parser.parse(), parser.comments
