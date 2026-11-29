import unicodedata

A = ord("A")


def normalize(text):
    """Majuscules et accents retirés ; tout le reste est conservé."""
    text = text.upper().replace("Œ", "OE").replace("Æ", "AE")
    decomposed = unicodedata.normalize("NFD", text)
    return "".join(c for c in decomposed if not unicodedata.combining(c))


def _shifts(key):
    """Convertit la clé en liste de décalages (A = 0, ..., Z = 25)."""
    if not isinstance(key, str):
        raise ValueError("La clé doit être une chaîne de lettres.")
    key = normalize(key)
    if not key or not all("A" <= c <= "Z" for c in key):
        raise ValueError(
            "La clé doit contenir au moins une lettre, et uniquement des lettres."
        )
    return [ord(c) - A for c in key]


def _apply(text, key, sign):
    shifts = _shifts(key)
    result = []
    i = 0  # nombre de lettres traitées : la clé n'avance que sur les lettres
    for c in normalize(text):
        if "A" <= c <= "Z":
            shift = sign * shifts[i % len(shifts)]
            result.append(chr((ord(c) - A + shift) % 26 + A))
            i += 1
        else:
            result.append(c)
    return "".join(result)


def encrypt(text, key):
    return _apply(text, key, +1)


def decrypt(text, key):
    return _apply(text, key, -1)
