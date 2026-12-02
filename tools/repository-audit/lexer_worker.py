"""Bounded lexer subprocess: no target execution, imports, paths or source output."""
import bisect
import hashlib
import json
import sys
from pathlib import Path

VERSION = '2.20.0'
MAX_BYTES = 262144
MAX_TOKENS = 20000


def run(language, raw):
    import pygments
    from pygments.lexers.javascript import JavascriptLexer, TypeScriptLexer
    from pygments.lexers.jsx import JsxLexer, TsxLexer
    from pygments.lexers.php import PhpLexer
    from pygments.lexers.python import PythonLexer
    from pygments.lexers.scripting import LuaLexer
    from pygments.lexers.shell import BashLexer, PowerShellLexer
    from pygments.token import Comment, Error, Literal, Name, Text
    if pygments.__version__ != VERSION:
        raise ValueError('LEXER_VERSION_MISMATCH')
    lexers = {'php': PhpLexer, 'js': JavascriptLexer, 'ts': TypeScriptLexer,
              'jsx': JsxLexer, 'tsx': TsxLexer, 'lua': LuaLexer,
              'bash': BashLexer, 'powershell': PowerShellLexer, 'python': PythonLexer}
    if language not in lexers or len(raw) > MAX_BYTES:
        raise ValueError('LEXER_INPUT_INVALID')
    text = raw.decode('utf-8-sig').replace('\r\n', '\n').replace('\r', '\n')
    newlines = [-1] + [i for i, c in enumerate(text) if c == '\n']
    def digest(kind, value):
        return hashlib.sha256((str(kind) + '\0' + value).encode()).hexdigest()
    tokens = []
    position = 0
    for pos, kind, value in lexers[language]().get_tokens_unprocessed(text):
        if not value:
            continue
        if pos != position or text[pos:pos + len(value)] != value or kind in Error:
            raise ValueError('LEXER_UNRECOGNIZED_INPUT')
        position += len(value)
        if (kind in Comment and not kind in Comment.Preproc) or (kind in Text and value.isspace()):
            continue
        if len(tokens) >= MAX_TOKENS:
            raise ValueError('LEXER_TOKEN_LIMIT')
        strict = digest(kind, value)
        if kind in Name and not kind in Name.Builtin:
            relaxed = digest('name', '')
        elif kind in Literal.Number:
            relaxed = digest('number', '')
        elif kind in Literal.String:
            relaxed = digest('string', '')
        else:
            relaxed = strict
        tokens.append([strict, relaxed, bisect.bisect_left(newlines, pos), bisect.bisect_left(newlines, position - 1)])
    if position != len(text):
        raise ValueError('LEXER_INCOMPLETE_INPUT')
    return tokens


def main():
    try:
        # Linux/Unix only: no weaker runtime fallback when resource limits are absent.
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024,) * 2)
        resource.setrlimit(resource.RLIMIT_CPU, (3, 3))
        if len(sys.argv) != 3:
            raise ValueError('LEXER_ARGUMENTS')
        # Only the trusted parent interpreter's installed distribution directory.
        # -I -S prevents startup hooks, .pth files and target-repository imports.
        library = Path(sys.argv[2])
        if not library.is_absolute() or not (library / 'pygments' / '__init__.py').is_file():
            raise ValueError('LEXER_PACKAGE_MISSING')
        sys.path.append(str(library))
        result = run(sys.argv[1], sys.stdin.buffer.read(MAX_BYTES + 1))
        print(json.dumps({'tokens': result}, separators=(',', ':')))
        return 0
    except (ImportError, ValueError, UnicodeError, OSError, MemoryError, RecursionError) as exc:
        # Only known constant codes may cross the child boundary; never echo source or exceptions.
        known = {'LEXER_VERSION_MISMATCH', 'LEXER_INPUT_INVALID', 'LEXER_UNRECOGNIZED_INPUT',
                 'LEXER_TOKEN_LIMIT', 'LEXER_INCOMPLETE_INPUT', 'LEXER_ARGUMENTS', 'LEXER_PACKAGE_MISSING'}
        code = str(exc) if type(exc) is ValueError and str(exc) in known else 'LEXER_BLOCKED'
        if isinstance(exc, UnicodeError): code = 'LEXER_ENCODING_ERROR'
        print(json.dumps({'status': code}, separators=(',', ':')))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
