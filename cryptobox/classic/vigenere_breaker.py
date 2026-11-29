from collections import Counter

from cryptobox.classic.vigenere import normalize, decrypt

A = ord("A")


def letters_only(text):
    """Texte normalisé (majuscules, sans accents), réduit aux seules lettres A-Z."""
    return "".join(c for c in normalize(text) if "A" <= c <= "Z")


def split_columns(letters, length):
    """Colonne j = lettres j, j+L, j+2L, ... (indices à partir de 0)."""
    return [letters[j::length] for j in range(length)]


def most_frequent(column):
    """Lettre la plus fréquente ; en cas d'égalité, la première dans l'ordre alphabétique."""
    counts = Counter(column)
    best = max(counts.values())
    return min(letter for letter, n in counts.items() if n == best)


def key_letter(column):
    """Lettre de clé d'une colonne, en supposant que sa lettre la plus fréquente est un E chiffré."""
    shift = (ord(most_frequent(column)) - ord("E")) % 26
    return chr(A + shift)


def find_key(ciphertext, length):
    """Retrouve la clé de longueur `length` par analyse de fréquences."""
    if isinstance(length, bool) or not isinstance(length, int) or length < 1:
        raise ValueError("La longueur de clé doit être un entier positif.")
    letters = letters_only(ciphertext)
    if len(letters) < length:
        raise ValueError("Texte trop court pour cette longueur de clé.")
    return "".join(key_letter(col) for col in split_columns(letters, length))


def break_vigenere(ciphertext, length):
    """Retourne (clé trouvée, texte déchiffré)."""
    key = find_key(ciphertext, length)
    return key, decrypt(ciphertext, key)


def explore(ciphertext, lengths=range(2, 11)):
    """Pour chaque longueur testée, retourne (longueur, clé, texte déchiffré)."""
    return [(L, *break_vigenere(ciphertext, L)) for L in lengths]
