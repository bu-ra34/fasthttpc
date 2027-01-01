"""Hata ve günlük mesajları İngilizcedir (0.9.0): kullanıcıya görünen metinde Türkçe kalmaz.

Yorumlar ve docstring'ler bu denetimin dışındadır; onlar Türkçe kalır. Kütüphanenin kendi
davranışı da mesaj METNİNE bağlı olmamalıdır: metin değişince bozulacak kod da burada aranır.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

import fasthttpc

ROOT = Path(fasthttpc.__file__).parent
FILES = sorted(ROOT.rglob("*.py"))
TURKISH = re.compile(
    "[çğıöşüÇĞİÖŞÜ]|"
    r"\b(veya|ile|degil|olamaz|olmali|yeniden|deneme|sonra|ikinci|gecersiz|bozuk|kesik|uzun|"
    r"beklenmeyen|bilinmeyen|bilinmiyor|desteklenm\w+|reddedildi|kapali|istek|yanit|sunucu|"
    r"baglanti\w*|grubu|tipi|kabul|tamam)\b")
ALLOWED = {"Buğra"}


def _strings(tree: ast.AST) -> "list[ast.Constant]":
    statements = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr)}   # docstring'ler
    return [n for n in ast.walk(tree)
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in statements]


def test_mesajlarda_turkce_metin_kalmadi():
    left = [f"{f.relative_to(ROOT)}:{n.lineno}: {n.value!r}"
            for f in FILES for n in _strings(ast.parse(f.read_text("utf-8")))
            if n.value not in ALLOWED and TURKISH.search(n.value)]
    assert not left, "\n".join(left)


def test_kutuphane_hata_metnine_bakarak_karar_vermez():
    """``"..." in str(e)``, ``e.args[0] == "..."`` gibi kod mesaj değişince sessizce bozulur."""
    def reads_message(node: ast.AST) -> bool:
        for n in ast.walk(node):
            if (isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("str", "repr")
                    and n.args and isinstance(n.args[0], ast.Name) and n.args[0].id in ("e", "exc", "err", "st")):
                return True
            if isinstance(n, ast.Attribute) and n.attr == "args":
                return True
        return False

    bad = [f"{f.relative_to(ROOT)}:{n.lineno}"
           for f in FILES for n in ast.walk(ast.parse(f.read_text("utf-8")))
           if isinstance(n, ast.Compare) and reads_message(n)]
    assert not bad, bad
