import argparse
import sys

from cryptobox.classic import (
    caesar,
    substitution,
    transposition,
    vigenere,
    vigenere_breaker,
)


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
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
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
