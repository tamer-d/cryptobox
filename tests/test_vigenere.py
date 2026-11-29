import pytest
from cryptobox.classic.vigenere import encrypt, decrypt, normalize


def test_exemple_enonce_1():
    assert encrypt("ATTAQUE A L'AUBE", "CLE") == "CEXCBYG L P'CFFG"


def test_exemple_enonce_2():
    assert encrypt("LA CLE, 14H", "TP") == "EP VAX, 14W"


def test_dechiffrement_exemples():
    assert decrypt("CEXCBYG L P'CFFG", "CLE") == "ATTAQUE A L'AUBE"
    assert decrypt("EP VAX, 14W", "TP") == "LA CLE, 14H"


def test_normalize():
    assert normalize("Clé à l'école") == "CLE A L'ECOLE"
    assert normalize("cœur Ça") == "COEUR CA"


def test_aller_retour():
    for message in ["Clé à l'école", "", "123 !!", "Où êtes-vous ?"]:
        for key in ["A", "CLE", "VKJSXCX", "clé"]:
            assert decrypt(encrypt(message, key), key) == normalize(message)


def test_cle_a_est_identite():
    assert encrypt("ABC", "A") == "ABC"


def test_cle_plus_longue_que_le_texte():
    assert decrypt(encrypt("HI", "VKJSXCX"), "VKJSXCX") == "HI"


@pytest.mark.parametrize("bad_key", ["", "AB C", "A1", None, 42])
def test_cle_invalide(bad_key):
    with pytest.raises(ValueError):
        encrypt("ABC", bad_key)
    with pytest.raises(ValueError):
        decrypt("ABC", bad_key)