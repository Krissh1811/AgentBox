"""A deliberately small shell language.

We never hand the command string to /bin/sh. We parse it here, the policy
checks the parsed form, and the sandbox executes exactly that parsed form,
so the checker and the executor cannot disagree about what a string means.

Supported: quotes, backslash, globs, | && || ; newline, > >> < 2> 2>> 2>&1.
Rejected: $ ` ( ) { } & << (anything that could run a hidden command).

Result: [{"op": None|";"|"&&"|"||", "stages": [stage, ...]}, ...]
stage:  {"words": [[text, glob_pattern_or_None], ...], "redirects": [[op, target]]}
"""


class ShellError(ValueError):
    pass


FORBIDDEN = set("$`(){}")
GLOB = set("*?[")


def _escape_glob(ch):
    return "[" + ch + "]" if ch in GLOB else ch


def tokenize(cmd):
    """Return a list of ("word", text, pattern) and ("op", symbol)."""
    tokens, i, n = [], 0, len(cmd)
    text, pattern, has_glob, in_word = [], [], False, False

    def flush():
        nonlocal text, pattern, has_glob, in_word
        if in_word:
            tokens.append(("word", "".join(text), "".join(pattern) if has_glob else None))
        text, pattern, has_glob, in_word = [], [], False, False

    def literal(s):
        nonlocal in_word
        in_word = True
        for ch in s:
            text.append(ch)
            pattern.append(_escape_glob(ch))

    while i < n:
        c = cmd[i]
        if c == "\0":
            raise ShellError("NUL byte in command")
        if c == "'":
            end = cmd.find("'", i + 1)
            if end < 0:
                raise ShellError("unterminated single quote")
            literal(cmd[i + 1:end])
            i = end + 1
        elif c == '"':
            i += 1
            buf = []
            while i < n and cmd[i] != '"':
                if cmd[i] == "\\" and i + 1 < n and cmd[i + 1] in '"\\$`':
                    i += 1
                buf.append(cmd[i])
                i += 1
            if i >= n:
                raise ShellError("unterminated double quote")
            literal("".join(buf))  # no expansion ever happens
            i += 1
        elif c == "\\":
            if i + 1 >= n:
                raise ShellError("trailing backslash")
            if cmd[i + 1] != "\n":
                literal(cmd[i + 1])
            i += 2
        elif c in " \t\r":
            flush()
            i += 1
        elif c == "#" and not in_word:
            while i < n and cmd[i] != "\n":
                i += 1
        elif c in FORBIDDEN:
            raise ShellError(f"'{c}' (expansion, substitution or grouping) is not supported")
        elif c == "2" and not in_word and cmd.startswith("2>", i):
            for sym in ("2>&1", "2>>", "2>"):
                if cmd.startswith(sym, i):
                    tokens.append(("op", sym))
                    i += len(sym)
                    break
        elif c in "|&;<>\n":
            flush()
            for sym in ("||", "&&", ">>", "<<", ">&", "<&", "&>", "|&", "|", "&", ";", "<", ">", "\n"):
                if cmd.startswith(sym, i):
                    break
            if sym in ("<<", ">&", "<&", "&>", "|&", "&"):
                raise ShellError(f"'{sym}' is not supported")
            tokens.append(("op", ";" if sym == "\n" else sym))
            i += len(sym)
        else:
            in_word = True
            text.append(c)
            pattern.append(c)
            has_glob = has_glob or c in GLOB
            i += 1
    flush()
    return tokens


def parse(cmd):
    tokens = tokenize(cmd)
    result, stages = [], []
    stage = {"words": [], "redirects": []}
    pending_op = None
    i = 0

    def end_stage():
        nonlocal stage
        if not stage["words"]:
            raise ShellError("missing command")
        stages.append(stage)
        stage = {"words": [], "redirects": []}

    while i < len(tokens):
        tok = tokens[i]
        if tok[0] == "word":
            stage["words"].append([tok[1], tok[2]])
        elif tok[1] == "2>&1":
            stage["redirects"].append(["2>&1", None])
        elif tok[1] in ("<", ">", ">>", "2>", "2>>"):
            if i + 1 >= len(tokens) or tokens[i + 1][0] != "word":
                raise ShellError(f"'{tok[1]}' needs a file name")
            stage["redirects"].append([tok[1], tokens[i + 1][1]])
            i += 1
        elif tok[1] == "|":
            end_stage()
        else:  # ; && ||
            if not stage["words"] and not stages and tok[1] == ";":
                i += 1  # blank line
                continue
            end_stage()
            result.append({"op": pending_op, "stages": stages})
            stages, pending_op = [], tok[1]
        i += 1

    if stage["words"] or stage["redirects"] or stages:
        end_stage()
        result.append({"op": pending_op, "stages": stages})
    elif pending_op in ("&&", "||"):
        raise ShellError(f"nothing after '{pending_op}'")
    if not result:
        raise ShellError("empty command")
    return result


def command_names(parsed):
    return [s["words"][0][0] for p in parsed for s in p["stages"]]
