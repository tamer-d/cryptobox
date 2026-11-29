import pytest
from cryptobox.classic.vigenere import encrypt, normalize
from cryptobox.classic.vigenere_breaker import (
    letters_only,
    split_columns,
    most_frequent,
    key_letter,
    find_key,
    break_vigenere,
    explore,
)

TEXTE = """Le village de pêcheurs s'éveillait lentement sous une lumière pâle, et les premières barques quittaient déjà le port. Les vieux marins, assis sur le quai, observaient le ciel avec l'air de ceux qui connaissent la mer depuis toujours. Ils savaient que le vent allait tourner avant midi, et que les nuages gris qui s'accumulaient à l'horizon n'annonçaient rien de bon. Pourtant, personne n'avait envie de rester à terre : la saison avait été difficile, les filets étaient souvent revenus presque vides, et chacun espérait une meilleure prise pour finir l'année.

Au bout de la jetée, une petite fille regardait les bateaux s'éloigner. Elle tenait dans ses mains un carnet où elle notait, chaque matin, le nom des embarcations et l'heure de leur départ. Son grand-père lui avait expliqué qu'il fallait toujours garder une trace de ce que l'on voyait, car les souvenirs finissent par se mélanger avec le temps. Elle avait donc pris l'habitude de tout écrire : la couleur des voiles, la force du vent, le cri des mouettes, et même la manière dont les hommes se saluaient avant de partir.

Vers la fin de la matinée, le ciel s'assombrit brusquement. Les cloches de l'église sonnèrent pour avertir les équipages, mais la plupart des bateaux étaient déjà loin. Les femmes se rassemblèrent sur le quai, silencieuses, les yeux tournés vers le large. Chacune pensait à un mari, à un fils, à un frère, et personne n'osait parler de peur de rendre l'attente plus longue. Le vent se leva enfin, soulevant des vagues sombres qui venaient se briser contre les rochers avec un bruit sourd.

Quand les premières voiles réapparurent, tard dans l'après-midi, un long soupir parcourut la foule. Les barques rentraient une à une, secouées par la houle, mais toutes revenaient. Les hommes, fatigués et trempés, déchargèrent leurs caisses en plaisantant à demi, comme pour effacer la peur de la journée. La petite fille nota soigneusement chaque retour dans son carnet, puis elle ajouta une dernière phrase : aujourd'hui, la mer a été généreuse, et le village a pu dormir tranquille. Le soir venu, on alluma des lanternes sur le port, et l'on partagea le poisson dans la cour de la vieille auberge, où l'on chanta jusqu'à tard dans la nuit."""


def test_letters_only():
    assert letters_only("Clé à l'école, 12 !") == "CLEALECOLE"


def test_split_columns():
    assert split_columns("ABCDEFG", 3) == ["ADG", "BE", "CF"]


def test_most_frequent_egalite():
    assert most_frequent("BBAA") == "A"


def test_key_letter():
    assert key_letter("EEEX") == "A"
    assert key_letter("GGGX") == "C"
    assert key_letter("AAAB") == "W"


@pytest.mark.parametrize("key", ["MA", "CLE", "BSDX", "TIGRE", "SOLEIL", "MONTAGNES"])
def test_retrouve_la_cle(key):
    assert find_key(encrypt(TEXTE, key), len(key)) == key


def test_dechiffrement_lisible():
    key, plain = break_vigenere(encrypt(TEXTE, "TIGRE"), 5)
    assert key == "TIGRE"
    assert plain == normalize(TEXTE)


def test_explore_plus_petite_longueur_lisible():
    rows = explore(encrypt(TEXTE, "CLE"))
    assert [r[0] for r in rows] == list(range(2, 11))
    by_len = {L: (key, txt) for L, key, txt in rows}
    assert by_len[3][1] == normalize(TEXTE)
    assert by_len[6][0] == "CLECLE"  # multiple de la vraie longueur : clé répétée
    assert by_len[2][1] != normalize(TEXTE)


def test_erreurs():
    with pytest.raises(ValueError):
        find_key("ABC", 5)
    with pytest.raises(ValueError):
        find_key("ABCDEF", 0)
    with pytest.raises(ValueError):
        find_key("ABCDEF", "3")
