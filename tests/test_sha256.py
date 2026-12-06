import hashlib
import pytest
from cryptobox.hashing.sha256 import (
    CHUNK_SIZE,
    hash_text,
    hash_file,
    compare_files,
    normalize_hash,
    crack_password,
)

ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
VIDE = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
BSD = "49d9777da612e1f4e9269fa9f93ea324a66f9dcc7722ad812de124ef3f266d93"


def test_exemples_enonce():
    assert hash_text("abc") == ABC
    assert hash_text("") == VIDE
    assert hash_text("BSD") == BSD


def test_format_empreinte():
    h = hash_text("n'importe quoi")
    assert len(h) == 64 and h == h.lower()


def test_effet_avalanche():
    a, b = hash_text("BSD"), hash_text("BSE")
    differences = sum(x != y for x, y in zip(a, b))
    assert differences > 40


def test_texte_accentue():
    assert hash_text("é") == hashlib.sha256("é".encode("utf-8")).hexdigest()


def test_hash_fichier(tmp_path):
    fichier = tmp_path / "abc.txt"
    fichier.write_bytes(b"abc")
    assert hash_file(fichier) == ABC


def test_hash_fichier_vide(tmp_path):
    fichier = tmp_path / "vide.txt"
    fichier.write_bytes(b"")
    assert hash_file(fichier) == VIDE


def test_hash_gros_fichier(tmp_path):
    contenu = b"a" * (2 * CHUNK_SIZE + 5)  # dépasse deux blocs
    fichier = tmp_path / "gros.bin"
    fichier.write_bytes(contenu)
    assert hash_file(fichier) == hashlib.sha256(contenu).hexdigest()


def test_comparer_fichiers(tmp_path):
    a, b, c = tmp_path / "a.txt", tmp_path / "b.txt", tmp_path / "c.txt"
    a.write_bytes(b"abc")
    b.write_bytes(b"abc")
    c.write_bytes(b"abd")
    same, hash_a, hash_b = compare_files(a, b)
    assert same and hash_a == hash_b == ABC
    same, hash_a, hash_c = compare_files(a, c)
    assert not same and hash_a != hash_c


def test_fichier_introuvable(tmp_path):
    with pytest.raises(ValueError):
        hash_file(tmp_path / "inexistant.txt")


def test_normalize_hash():
    assert normalize_hash("  " + ABC.upper() + "\n") == ABC
    for bad in ["", "abc", "z" * 64, ABC[:-1]]:
        with pytest.raises(ValueError):
            normalize_hash(bad)


def test_retrouver_mot_de_passe_4_lettres():
    assert crack_password(hash_text("MOTS")) == "MOTS"
    assert crack_password(hash_text("AAAA")) == "AAAA"


def test_retrouver_mot_de_passe_longueur_3():
    assert crack_password(hash_text("SEL"), length=3) == "SEL"


def test_mot_de_passe_introuvable():
    assert crack_password(hash_text("abcd")) is None
    assert crack_password(hash_text("ZZZ"), length=2) is None


def test_longueur_invalide():
    for bad in (0, -1, "4", True):
        with pytest.raises(ValueError):
            crack_password(ABC, length=bad)
