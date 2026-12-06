import hashlib
import itertools
import string

CHUNK_SIZE = 1024 * 1024  # lecture par blocs de 1 Mio


def hash_text(text):
    """Empreinte SHA-256 (64 caractères hexadécimaux) d'un texte encodé en UTF-8."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def hash_file(path):
    """Empreinte SHA-256 d'un fichier, lu par blocs (même pour un gros fichier)."""
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(CHUNK_SIZE), b""):
                digest.update(chunk)
    except OSError as error:
        raise ValueError(f"Impossible de lire le fichier : {error}")
    return digest.hexdigest()


def compare_files(path_a, path_b):
    """Retourne (identiques ?, empreinte du fichier A, empreinte du fichier B)."""
    hash_a = hash_file(path_a)
    hash_b = hash_file(path_b)
    return hash_a == hash_b, hash_a, hash_b


def normalize_hash(value):
    """Vérifie qu'une empreinte est bien formée (64 caractères hexadécimaux)."""
    value = value.strip().lower()
    if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError("L'empreinte doit contenir 64 caractères hexadécimaux.")
    return value


def crack_password(target, length=4, alphabet=string.ascii_uppercase):
    """Force brute : essaie AAAA, AAAB, ... ZZZZ ; retourne le mot de passe ou None."""
    if isinstance(length, bool) or not isinstance(length, int) or length < 1:
        raise ValueError("La longueur doit être un entier positif.")
    target = normalize_hash(target)
    for letters in itertools.product(alphabet, repeat=length):
        candidate = "".join(letters)
        if hash_text(candidate) == target:
            return candidate
    return None
