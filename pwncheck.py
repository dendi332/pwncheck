#!/usr/bin/env python3
"""pwncheck: проверка пароля на утечки (HIBP, k-anonymity) и оценка стойкости.

Пароль НИКОГДА не отправляется в сеть и не логируется.
В сеть уходят только первые 5 символов SHA-1 хеша.
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import math
import os
import secrets
import string
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable

API_URL = "https://api.pwnedpasswords.com/range/"
GUESSES_PER_SEC = 1e10  # быстрый офлайн-подбор по утёкшей базе (GPU, SHA-1/MD5)

COMMON = {
    "password", "123456", "12345678", "123456789", "1234567890", "qwerty",
    "qwerty123", "admin", "letmein", "welcome", "iloveyou", "monkey",
    "dragon", "111111", "abc123", "password1", "1q2w3e4r", "qazwsx",
    "football", "master", "login", "passw0rd", "zaq12wsx", "000000",
    "йцукен", "пароль", "привет", "qwertyuiop", "admin123", "root", "user",
}
KEY_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890",
            "йцукенгшщзхъ", "фывапролджэ", "ячсмитьбю"]
LEET = str.maketrans({"@": "a", "0": "o", "1": "i", "3": "e", "$": "s", "5": "s", "7": "t", "!": "i"})
LABELS = ["Очень слабый", "Слабый", "Средний", "Хороший", "Отличный"]


# ───────────────────────── HIBP / k-anonymity ─────────────────────────
class PwnedAPIError(Exception):
    """Ошибка сети или API."""


def sha1_hex(password: str) -> str:
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def http_fetch(prefix: str) -> str:
    """Запрашивает список суффиксов хешей по 5-символьному префиксу."""
    req = urllib.request.Request(
        API_URL + prefix,
        headers={"User-Agent": "pwncheck-learning-project",
                 "Add-Padding": "true"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.read().decode("utf-8")
    except (urllib.error.URLError, TimeoutError) as e:
        raise PwnedAPIError(f"не удалось связаться с API: {e}") from e


def parse_range_response(text: str, suffix: str) -> int:
    """Ищет наш суффикс в ответе. Возвращает число утечек (0 = не найден)."""
    for line in text.splitlines():
        sfx, _, count = line.partition(":")
        if sfx.strip().upper() == suffix:
            return int(count.strip() or 0)
    return 0


def check_pwned(password: str, fetch: Callable[[str], str] = http_fetch) -> int:
    digest = sha1_hex(password)
    prefix, suffix = digest[:5], digest[5:]
    return parse_range_response(fetch(prefix), suffix)


# ───────────────────────── Оценка стойкости ─────────────────────────
@dataclass
class Strength:
    entropy: float
    score: int
    label: str
    crack_time: str
    tips: list[str] = field(default_factory=list)


def _predictable_mask(pw: str) -> list[bool]:
    """Отмечает символы, которые легко угадать: повторы, последовательности, ряды клавиатуры."""
    n, low = len(pw), pw.lower()
    mask = [False] * n
    i = 0
    while i < n:  # повторы: aaaa
        j = i
        while j + 1 < n and low[j + 1] == low[i]:
            j += 1
        if j - i >= 2:
            for k in range(i + 1, j + 1):
                mask[k] = True
        i = j + 1
    for step in (1, -1):  # последовательности: abc, 321
        i = 0
        while i < n - 1:
            j = i
            while j + 1 < n and ord(low[j + 1]) - ord(low[j]) == step:
                j += 1
            if j - i >= 2:
                for k in range(i + 1, j + 1):
                    mask[k] = True
            i = max(j, i + 1)
    for k in range(n - 2):  # клавиатурные ряды: qwe, asd, йцу
        tri = low[k:k + 3]
        if any(tri in row or tri[::-1] in row for row in KEY_ROWS):
            mask[k + 1] = mask[k + 2] = True
    return mask


def human_time(sec: float) -> str:
    if sec < 1:
        return "мгновенно"
    if sec < 60:
        return f"{sec:.0f} сек"
    if sec < 3600:
        return f"{sec / 60:.0f} мин"
    if sec < 86400:
        return f"{sec / 3600:.0f} ч"
    if sec < 86400 * 365:
        return f"{sec / 86400:.0f} дн"
    years = sec / (86400 * 365)
    if years < 1e3:
        return f"{years:.0f} лет"
    if years < 1e6:
        return f"{years / 1e3:.0f} тыс. лет"
    if years < 1e9:
        return f"{years / 1e6:.0f} млн лет"
    return "более миллиарда лет"


def analyze(pw: str) -> Strength:
    tips: list[str] = []
    pool = 0
    if any(c in string.ascii_lowercase for c in pw): pool += 26
    if any(c in string.ascii_uppercase for c in pw): pool += 26
    if any(c in string.digits for c in pw): pool += 10
    if any(c in string.punctuation for c in pw): pool += 33
    if any(not c.isascii() for c in pw): pool += 64
    pool = max(pool, 1)

    mask = _predictable_mask(pw)
    bad = sum(mask)
    effective_len = len(pw) - 0.75 * bad
    entropy = effective_len * math.log2(pool)

    low = pw.lower()
    base = low.rstrip(string.digits + string.punctuation)
    variants = {low, low.translate(LEET), base, base.translate(LEET)}
    if variants & COMMON:
        entropy = min(entropy, 12.0)
        tips.append("Это популярный пароль (или его простая вариация): его подбирают первым")

    if len(pw) < 12:
        tips.append("Длина меньше 12 символов: длина важнее «хитрых» символов")
    if bad:
        tips.append("Есть повторы, последовательности или клавиатурные ряды (aaa, 1234, qwerty)")
    if pool < 62 and len(pw) < 16:
        tips.append("Добавьте разные типы символов: строчные, заглавные, цифры, спецсимволы")
    if pw.isdigit():
        tips.append("Пароль состоит только из цифр")

    score = 0 if entropy < 28 else 1 if entropy < 36 else 2 if entropy < 60 else 3 if entropy < 80 else 4
    seconds = 2.0 ** (min(entropy, 300) - 1) / GUESSES_PER_SEC
    return Strength(entropy, score, LABELS[score], human_time(seconds), tips)


# ───────────────────────── Генератор ─────────────────────────
def generate(length: int = 20) -> str:
    length = max(length, 12)
    groups = [string.ascii_lowercase, string.ascii_uppercase, string.digits, "!@#$%^&*-_=+?"]
    alphabet = "".join(groups)
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in g for c in pw) for g in groups):
            return pw


# ───────────────────────── CLI ─────────────────────────
USE_COLOR = bool(sys.stdout and sys.stdout.isatty())  # в оконном .exe stdout равен None
if sys.platform == "win32" and USE_COLOR:
    os.system("")  # включает ANSI-цвета в консоли Windows
if sys.stdout is not None and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(errors="replace")  # не падать на кодировках консоли Windows


def color(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def report(pw: str, offline: bool) -> int:
    s = analyze(pw)
    palette = ["31", "31", "33", "32", "32"]
    bar = "█" * (s.score + 1) + "░" * (4 - s.score)
    print(f"\nСтойкость : {color(bar + ' ' + s.label, palette[s.score])}")
    print(f"Энтропия  : ~{s.entropy:.0f} бит")
    print(f"Подбор    : {s.crack_time} (офлайн, {GUESSES_PER_SEC:.0e} попыток/сек)")

    pwned = None
    if offline:
        print("Утечки    : пропущено (--offline)")
    else:
        try:
            pwned = check_pwned(pw)
        except PwnedAPIError as e:
            print(color(f"Утечки    : ошибка, {e}", "33"))
            return 2
        if pwned:
            print("Утечки    : " + color(f"НАЙДЕН в утечках {pwned:,} раз. Не используйте!".replace(",", " "), "31;1"))
        else:
            print("Утечки    : " + color("в известных утечках не найден", "32"))

    for t in s.tips:
        print(f"  • {t}")
    return 1 if pwned else 0


def batch(path: str, offline: bool) -> int:
    cache: dict[str, str] = {}

    def cached_fetch(prefix: str) -> str:
        if prefix not in cache:
            cache[prefix] = http_fetch(prefix)
        return cache[prefix]

    worst = 0
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            pw = line.rstrip("\r\n")
            if not pw:
                continue
            s = analyze(pw)
            leak = "n/a"
            if not offline:
                try:
                    c = check_pwned(pw, cached_fetch)
                    leak = f"утечек: {c}" if c else "чисто"
                    worst = max(worst, 1 if c else 0)
                except PwnedAPIError as e:
                    print(f"ошибка API: {e}")
                    return 2
            print(f"#{n:<3} длина {len(pw):<3} {s.label:<13} {leak}")
    return worst


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Проверка пароля: утечки (HIBP k-anonymity) + стойкость")
    ap.add_argument("--file", help="файл с паролями (по одному в строке)")
    ap.add_argument("--generate", action="store_true", help="сгенерировать стойкий пароль")
    ap.add_argument("--length", type=int, default=20, help="длина для --generate (по умолч. 20)")
    ap.add_argument("--offline", action="store_true", help="только оценка стойкости, без сети")
    args = ap.parse_args(argv)

    if args.generate:
        pw = generate(args.length)
        print(pw)
        return report(pw, args.offline)
    if args.file:
        return batch(args.file, args.offline)

    pw = getpass.getpass("Пароль (ввод скрыт): ")
    if not pw:
        print("Пустой пароль.")
        return 2
    return report(pw, args.offline)


if __name__ == "__main__":
    sys.exit(main())
