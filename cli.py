import argparse
import sys

from cryptobox.asymmetric import rsa_toy
from cryptobox.classic import (
    caesar,
    substitution,
    transposition,
    vigenere,
    vigenere_breaker,
)
from cryptobox.hashing import sha256


def read_text(value):
    """Texte donné tel quel, '-' pour l'entrée standard, '@fichier' pour lire un fichier."""
    if value == "-":
        return sys.stdin.read()
    if value.startswith("@"):
        try:
            with open(value[1:], encoding="utf-8-sig") as f:
                return f.read()
        except OSError as error:
            raise ValueError(f"Impossible de lire le fichier : {error}")
    return value


def format_brute(text, results, highlight=None):
    """Met en forme le résultat de la force brute sous forme de petit tableau."""
    text = text.strip().replace("\n", " ")
    rows = {k: c.replace("\n", " ") for k, c in results.items()}
    keys = list(rows)
    width = max([len("texte déchiffré")] + [len(c) for c in rows.values()])
    separator = f"{'-' * 3}-+-{'-' * width}"

    lines = [
        "=== CryptoBox | César : force brute ===",
        f"Texte chiffré : {text}",
        f"Clés testées  : {len(rows)} (k = {keys[0]} à {keys[-1]})",
        "",
        f"{'k':>3} | texte déchiffré",
        separator,
    ]
    for k, candidate in rows.items():
        mark = ""
        if highlight and highlight.upper() in candidate:
            mark = "  <-- correspondance"
        lines.append(f"{k:>3} | {candidate}{mark}")
    lines.append(separator)
    lines.append(f"Terminé : {len(rows)} clés testées.")
    return "\n".join(lines)


def format_vigenere_break(length, key, plaintext):
    """Affiche la clé trouvée par le casseur, puis le texte déchiffré."""
    return "\n".join(
        [
            "=== CryptoBox | Vigenère : casseur ===",
            f"Longueur de clé : {length}",
            f"Clé trouvée     : {key}",
            "",
            "Texte déchiffré :",
            plaintext,
        ]
    )


def format_exploration(rows, n_letters, preview=40):
    """Tableau L / clé / début du texte déchiffré, pour choisir la bonne longueur."""
    key_width = max(len("clé"), *(len(key) for _, key, _ in rows))
    lines = [
        "=== CryptoBox | Vigenère : exploration des longueurs ===",
        f"Lettres analysées : {n_letters}",
        f"Longueurs testées : {rows[0][0]} à {rows[-1][0]}",
        "",
        f"{'L':>3} | {'clé':<{key_width}} | début du texte déchiffré",
        f"{'-' * 4}+{'-' * (key_width + 2)}+{'-' * (preview + 4)}",
    ]
    for length, key, plaintext in rows:
        flat = plaintext.replace("\n", " ")
        snippet = flat[:preview] + ("..." if len(flat) > preview else "")
        lines.append(f"{length:>3} | {key:<{key_width}} | {snippet}")
    lines.append(f"{'-' * 4}+{'-' * (key_width + 2)}+{'-' * (preview + 4)}")
    lines.append("La bonne longueur est la plus petite qui donne un texte lisible.")
    return "\n".join(lines)


def add_cipher(methods, name, module, help_text, key_help, key_type=str):
    """Ajoute la méthode `name` avec ses actions encrypt et decrypt."""
    method = methods.add_parser(name, help=help_text)
    actions = method.add_subparsers(dest="action", required=True)
    for action in ("encrypt", "decrypt"):
        p = actions.add_parser(action, help=f"{action} un message")
        p.add_argument("text", help="le message, '-' (entrée standard) ou '@fichier'")
        p.add_argument("-k", "--key", required=True, type=key_type, help=key_help)
        p.set_defaults(func=getattr(module, action))
    return actions


def build_parser():
    parser = argparse.ArgumentParser(
        prog="cryptobox",
        description="CryptoBox : outils de cryptographie classique.",
    )
    methods = parser.add_subparsers(dest="method", required=True)

    caesar_actions = add_cipher(
        methods, "caesar", caesar, "chiffre de César", "décalage (entier)", key_type=int
    )
    brute = caesar_actions.add_parser("brute", help="teste les 25 clés")
    brute.add_argument("text", help="le message, '-' (entrée standard) ou '@fichier'")
    brute.add_argument(
        "--contains",
        metavar="MOT",
        help="repère les clés dont le résultat contient ce mot",
    )

    add_cipher(
        methods,
        "substitution",
        substitution,
        "substitution simple",
        "clé de 26 lettres distinctes",
    )
    add_cipher(
        methods,
        "transposition",
        transposition,
        "transposition par colonnes",
        "mot-clé (lettres A-Z)",
    )

    vigenere_actions = add_cipher(
        methods,
        "vigenere",
        vigenere,
        "chiffre de Vigenère",
        "clé (lettres)",
    )
    break_ = vigenere_actions.add_parser(
        "break", help="casse Vigenère par analyse de fréquences"
    )
    break_.add_argument(
        "text", help="le texte chiffré, '-' (entrée standard) ou '@fichier'"
    )
    mode = break_.add_mutually_exclusive_group(required=True)
    mode.add_argument("-L", "--length", type=int, help="longueur de la clé")
    mode.add_argument(
        "--explore",
        action="store_true",
        help="teste les longueurs 2 à 10 (longueur inconnue)",
    )

    # ----- Brique 3 : RSA jouet -----
    rsa = methods.add_parser("rsa", help="RSA jouet : clés, chiffrement, casse")
    rsa_actions = rsa.add_subparsers(dest="action", required=True)

    keygen = rsa_actions.add_parser(
        "keygen", help="calcule n, phi et d à partir de p, q et e"
    )
    for letter in ("p", "q", "e"):
        keygen.add_argument(f"-{letter}", type=int, required=True)

    for action, flag in (("encrypt", "-e"), ("decrypt", "-d")):
        sub = rsa_actions.add_parser(
            action, help=f"{action} un mot (ou des nombres avec --numbers)"
        )
        sub.add_argument(
            "text",
            help="un mot, ou une suite de nombres ; '-' ou '@fichier' possibles",
        )
        sub.add_argument("-n", type=int, required=True, help="module n")
        sub.add_argument(
            flag,
            type=int,
            required=True,
            dest="exponent",
            help="exposant public e" if flag == "-e" else "exposant privé d",
        )
        sub.add_argument(
            "--numbers",
            action="store_true",
            help="travailler sur des nombres au lieu de lettres",
        )

    crack = rsa_actions.add_parser(
        "crack", help="casse une petite clé publique en factorisant n"
    )
    crack.add_argument("text", help="la suite de nombres chiffrés")
    crack.add_argument("-n", type=int, required=True, help="module n")
    crack.add_argument("-e", type=int, required=True, help="exposant public e")
    crack.add_argument(
        "--numbers",
        action="store_true",
        help="afficher des nombres au lieu d'un mot",
    )

    # ----- Brique 3 : SHA-256 -----
    sha = methods.add_parser("sha256", help="empreintes SHA-256")
    sha_actions = sha.add_subparsers(dest="action", required=True)
    text_cmd = sha_actions.add_parser(
        "text", help="empreinte d'un texte (vide si omis)"
    )
    text_cmd.add_argument(
        "text", nargs="?", default="", help="le texte à hacher (UTF-8)"
    )
    file_cmd = sha_actions.add_parser("file", help="empreinte d'un fichier")
    file_cmd.add_argument("path", help="chemin du fichier")
    compare_cmd = sha_actions.add_parser("compare", help="compare deux fichiers")
    compare_cmd.add_argument("file_a")
    compare_cmd.add_argument("file_b")
    crack_cmd = sha_actions.add_parser(
        "crack", help="retrouve un mot de passe par force brute"
    )
    crack_cmd.add_argument(
        "digest", help="l'empreinte SHA-256 (64 caractères hexadécimaux)"
    )
    crack_cmd.add_argument(
        "--length",
        type=int,
        default=4,
        help="nombre de lettres majuscules (4 par défaut)",
    )
    return parser


def format_rsa_keys(p, q, e, n, phi, d):
    """Affiche le calcul des clés RSA, étape par étape."""
    return "\n".join(
        [
            "=== CryptoBox | RSA jouet : génération des clés ===",
            f"p = {p}, q = {q}, e = {e}",
            f"n   = p x q = {n}",
            f"phi = (p - 1)(q - 1) = {phi}",
            f"d   : plus petit d tel que (e x d) mod phi = 1 -> d = {d}",
            "",
            f"Clé publique : (n = {n}, e = {e})",
            f"Clé privée   : (n = {n}, d = {d})",
        ]
    )


def format_rsa_crack(n, e, p, q, phi, d, result):
    """Affiche la casse d'une petite clé RSA, étape par étape."""
    return "\n".join(
        [
            "=== CryptoBox | RSA jouet : casse d'une petite clé ===",
            f"Clé publique : (n = {n}, e = {e})",
            "",
            f"Plus petit diviseur de n : p = {p}",
            f"q = n / p = {q}",
            f"phi = (p - 1)(q - 1) = {phi}",
            f"d = {d}",
            "",
            f"Message déchiffré : {result}",
        ]
    )


def format_compare(path_a, path_b, same, hash_a, hash_b):
    """Compare deux fichiers à partir de leurs empreintes."""
    verdict = "FICHIERS IDENTIQUES" if same else "FICHIERS DIFFERENTS (modifiés)"
    return "\n".join(
        [
            "=== CryptoBox | SHA-256 : comparaison de fichiers ===",
            f"{path_a} : {hash_a}",
            f"{path_b} : {hash_b}",
            "",
            f"Résultat : {verdict}",
        ]
    )


def format_password_search(digest, length, found):
    """Affiche le résultat de la recherche d'un mot de passe par force brute."""
    lines = [
        "=== CryptoBox | SHA-256 : recherche d'un mot de passe ===",
        f"Empreinte           : {digest}",
        f"Espace de recherche : {26**length} mots de {length} lettres majuscules",
        "",
    ]
    if found is None:
        lines.append(
            f"Aucun mot de {length} lettres majuscules ne correspond à cette empreinte."
        )
    else:
        lines.append(f"Mot de passe trouvé : {found}")
    return "\n".join(lines)


def run_rsa(args):
    """Exécute une commande `rsa` et retourne le texte à afficher."""
    if args.action == "keygen":
        n, phi, d = rsa_toy.make_keys(args.p, args.q, args.e)
        return format_rsa_keys(args.p, args.q, args.e, n, phi, d)

    numbers_or_word = read_text(args.text)
    if args.action == "encrypt":
        if args.numbers:
            values = rsa_toy.parse_numbers(numbers_or_word)
            result = [rsa_toy.encrypt_number(m, args.exponent, args.n) for m in values]
        else:
            result = rsa_toy.encrypt_word(numbers_or_word, args.exponent, args.n)
        return " ".join(str(x) for x in result)

    numbers = rsa_toy.parse_numbers(numbers_or_word)
    if args.action == "decrypt":
        d = args.exponent
        if args.numbers:
            return " ".join(str(rsa_toy.decrypt_number(c, d, args.n)) for c in numbers)
        return rsa_toy.decrypt_numbers(numbers, d, args.n)

    # crack : on retrouve d à partir de la clé publique (n, e)
    p, q, phi, d = rsa_toy.crack_private_key(args.n, args.e)
    if args.numbers:
        result = " ".join(str(rsa_toy.decrypt_number(c, d, args.n)) for c in numbers)
    else:
        result = rsa_toy.decrypt_numbers(numbers, d, args.n)
    return format_rsa_crack(args.n, args.e, p, q, phi, d, result)


def run_sha256(args):
    """Exécute une commande `sha256` et retourne le texte à afficher."""
    if args.action == "text":
        return sha256.hash_text(args.text)
    if args.action == "file":
        return f"{sha256.hash_file(args.path)}  {args.path}"
    if args.action == "compare":
        same, hash_a, hash_b = sha256.compare_files(args.file_a, args.file_b)
        return format_compare(args.file_a, args.file_b, same, hash_a, hash_b)
    found = sha256.crack_password(args.digest, args.length)
    return format_password_search(
        sha256.normalize_hash(args.digest), args.length, found
    )


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.method == "rsa":
            print(run_rsa(args))
            return 0
        if args.method == "sha256":
            print(run_sha256(args))
            return 0
        text = read_text(args.text)
        if args.method == "caesar" and args.action == "brute":
            results = caesar.brute_force(text)
            print(format_brute(text, results, args.contains))
        elif args.method == "vigenere" and args.action == "break":
            if args.explore:
                rows = vigenere_breaker.explore(text)
                n_letters = len(vigenere_breaker.letters_only(text))
                print(format_exploration(rows, n_letters))
            else:
                key, plaintext = vigenere_breaker.break_vigenere(text, args.length)
                print(format_vigenere_break(args.length, key, plaintext))
        else:
            print(args.func(text, args.key))
    except ValueError as error:
        print(f"Erreur : {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
