import pytest
from cryptobox.asymmetric.rsa_toy import (
    is_prime,
    check_e,
    find_d,
    power_mod,
    make_keys,
    encrypt_number,
    decrypt_number,
    word_to_numbers,
    numbers_to_word,
    encrypt_word,
    decrypt_numbers,
    parse_numbers,
    factor,
    crack_private_key,
)


def test_cles_exemple_jouet():
    assert make_keys(5, 11, 3) == (55, 40, 27)


def test_cles_exemple_classique():
    assert make_keys(61, 53, 17) == (3233, 3120, 2753)


def test_chiffrer_dechiffrer_nombre():
    assert encrypt_number(9, 3, 55) == 14
    assert decrypt_number(14, 27, 55) == 9


def test_chiffrer_65():
    assert encrypt_number(65, 17, 3233) == 2790
    assert decrypt_number(2790, 2753, 3233) == 65


def test_chiffrer_mot_bsd():
    assert encrypt_word("BSD", 3, 55) == [1, 2, 27]
    assert decrypt_numbers([1, 2, 27], 27, 55) == "BSD"


def test_mot_en_minuscules_et_accents():

    assert word_to_numbers("bsd") == [1, 18, 3]
    assert word_to_numbers("Été") == [4, 19, 4]


def test_aller_retour_alphabet_complet():
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    n, phi, d = make_keys(61, 53, 17)
    assert decrypt_numbers(encrypt_word(alphabet, 17, n), d, n) == alphabet


def test_power_mod_exemples():
    assert power_mod(9, 3, 55) == 14
    assert power_mod(5, 0, 7) == 1
    assert power_mod(2, 10, 1000) == 24


def test_power_mod_identique_a_pow():
    for m in range(0, 30):
        for e in (0, 1, 2, 3, 17, 64):
            for n in (2, 7, 55, 3233):
                assert power_mod(m, e, n) == pow(m, e, n)


def test_check_e():
    assert check_e(3, 40)
    assert check_e(7, 40)
    assert not check_e(4, 40)
    assert not check_e(5, 40)


def test_find_d():
    assert find_d(3, 40) == 27

    assert find_d(17, 3120) == 2753


def test_is_prime():
    assert [n for n in range(2, 30) if is_prime(n)] == [
        2,
        3,
        5,
        7,
        11,
        13,
        17,
        19,
        23,
        29,
    ]
    assert not is_prime(1) and not is_prime(0) and not is_prime(-7)


@pytest.mark.parametrize(
    "p, q, e",
    [
        (4, 11, 3),  # p n'est pas premier
        (5, 5, 3),  # p = q
        (5, 11, 4),  # e pas premier avec phi
        (5, 11, 1),  # e trop petit
        (5, 11, 40),  # e >= phi
        (5, 11, "3"),  # e pas un entier
        (5.0, 11, 3),  # p pas un entier
    ],
)
def test_cles_invalides(p, q, e):
    with pytest.raises(ValueError):
        make_keys(p, q, e)


def test_nombre_trop_grand():
    with pytest.raises(ValueError):
        encrypt_number(55, 3, 55)
    with pytest.raises(ValueError):
        encrypt_number(-1, 3, 55)
    with pytest.raises(ValueError):
        decrypt_number(55, 27, 55)


def test_n_trop_petit_pour_des_lettres():

    with pytest.raises(ValueError):
        encrypt_word("A", 3, 15)


@pytest.mark.parametrize("bad", ["", "AB1", "A B"])
def test_mot_invalide(bad):
    with pytest.raises(ValueError):
        word_to_numbers(bad)


def test_chiffre_hors_alphabet():
    with pytest.raises(ValueError):
        numbers_to_word([1, 26])


def test_parse_numbers():
    assert parse_numbers("1 2, 27") == [1, 2, 27]
    assert parse_numbers(" 2330\n6940 ") == [2330, 6940]
    with pytest.raises(ValueError):
        parse_numbers("12 abc")
    with pytest.raises(ValueError):
        parse_numbers("   ")


def test_factor():
    assert factor(55) == (5, 11)
    assert factor(3233) == (53, 61)
    assert factor(2491) == (47, 53)


@pytest.mark.parametrize(
    "n", [2, 3, 13, 9240]
)  # trop petit, premier, composé de plus de 2 facteurs
def test_factor_impossible(n):

    with pytest.raises(ValueError):
        factor(n)


def test_casse_de_la_cle():
    assert crack_private_key(55, 3) == (5, 11, 40, 27)
    assert crack_private_key(3233, 17) == (53, 61, 3120, 2753)


def test_casse_aller_retour():
    n, e = 2491, 11
    cipher = encrypt_word("MOTS", e, n)
    _, _, _, d = crack_private_key(n, e)
    assert decrypt_numbers(cipher, d, n) == "MOTS"
