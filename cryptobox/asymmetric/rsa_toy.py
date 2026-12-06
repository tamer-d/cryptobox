from cryptobox.classic.vigenere import normalize

A = ord("A")


# ---------- Outils mathématiques ----------


def is_prime(n):
    """Test de primalité par divisions successives (suffisant pour un RSA jouet)."""
    if n < 2:
        return False
    k = 2
    while k * k <= n:
        if n % k == 0:
            return False
        k += 1
    return True


def check_e(e, phi):
    """Vrai si aucun nombre de 2 à e ne divise à la fois e et phi."""
    return all(not (e % k == 0 and phi % k == 0) for k in range(2, e + 1))


def find_d(e, phi):
    """Premier d >= 1 tel que (e * d) % phi == 1."""
    for d in range(1, phi):
        if (e * d) % phi == 1:
            return d
    raise ValueError("Aucun d trouvé : e n'est pas premier avec phi.")


def power_mod(m, e, n):
    """m^e mod n, calculée à la main : r = 1, puis e fois r = (r * m) % n."""
    if n < 2:
        raise ValueError("Le module n doit être au moins égal à 2.")
    if e < 0:
        raise ValueError("L'exposant doit être positif ou nul.")
    r = 1
    for _ in range(e):
        r = (r * m) % n
    return r


# ---------- Clés ----------


def _check_int(name, value):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} doit être un entier.")


def make_keys(p, q, e):
    """Retourne (n, phi, d) à partir de deux nombres premiers p, q et de e."""
    for name, value in (("p", p), ("q", q), ("e", e)):
        _check_int(name, value)
    if not is_prime(p) or not is_prime(q):
        raise ValueError("p et q doivent être des nombres premiers.")
    if p == q:
        raise ValueError("p et q doivent être différents.")
    n = p * q
    phi = (p - 1) * (q - 1)
    if not 1 < e < phi or not check_e(e, phi):
        raise ValueError("e doit vérifier 1 < e < phi et être premier avec phi.")
    return n, phi, find_d(e, phi)


# ---------- Chiffrer et déchiffrer ----------


def encrypt_number(m, e, n):
    _check_int("m", m)
    if not 0 <= m < n:
        raise ValueError(f"Le nombre à chiffrer doit vérifier 0 <= m < n (n = {n}).")
    return power_mod(m, e, n)


def decrypt_number(c, d, n):
    _check_int("c", c)
    if not 0 <= c < n:
        raise ValueError(f"Le nombre à déchiffrer doit vérifier 0 <= c < n (n = {n}).")
    return power_mod(c, d, n)


def word_to_numbers(word):
    """A = 0, ..., Z = 25 ; chaque lettre devient un nombre."""
    word = normalize(word)
    if not word or not all("A" <= c <= "Z" for c in word):
        raise ValueError(
            "Le mot doit contenir au moins une lettre, et uniquement des lettres A-Z."
        )
    return [ord(c) - A for c in word]


def numbers_to_word(numbers):
    if any(not 0 <= x <= 25 for x in numbers):
        raise ValueError(
            "Un nombre déchiffré n'est pas une lettre (0 à 25) : mauvaise clé ?"
        )
    return "".join(chr(A + x) for x in numbers)


def encrypt_word(word, e, n):
    """Chiffre chaque lettre seule : un mot de k lettres donne k nombres."""
    if n <= 25:
        raise ValueError("Il faut n > 25 pour chiffrer des lettres.")
    return [encrypt_number(m, e, n) for m in word_to_numbers(word)]


def decrypt_numbers(numbers, d, n):
    """Déchiffre une suite de nombres (un par lettre) et retourne le mot."""
    return numbers_to_word([decrypt_number(c, d, n) for c in numbers])


def parse_numbers(text):
    """'2330 6940, 7063' devient [2330, 6940, 7063]."""
    parts = text.replace(",", " ").split()
    if not parts:
        raise ValueError("Aucun nombre fourni.")
    try:
        return [int(part) for part in parts]
    except ValueError:
        raise ValueError("La suite doit contenir uniquement des nombres entiers.")


# ---------- Casser une petite clé ----------


def factor(n):
    """Cherche le plus petit diviseur de n (2, 3, 4, ...) ; retourne (p, q) avec p <= q."""
    if n < 4:
        raise ValueError(
            "n est trop petit pour être le produit de deux nombres premiers."
        )
    k = 2
    while k * k <= n:
        if n % k == 0:
            q = n // k
            if not is_prime(q):
                raise ValueError("n n'est pas le produit de deux nombres premiers.")
            return k, q
        k += 1
    raise ValueError("n est premier : impossible de le factoriser en p x q.")


def crack_private_key(n, e):
    """À partir de la clé publique (n, e), retourne (p, q, phi, d)."""
    p, q = factor(n)
    phi = (p - 1) * (q - 1)
    if not 1 < e < phi or not check_e(e, phi):
        raise ValueError("e doit vérifier 1 < e < phi et être premier avec phi.")
    return p, q, phi, find_d(e, phi)
