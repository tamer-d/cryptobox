# CryptoBox

Boîte à outils de cryptographie en ligne de commande, développée dans le cadre du module **Sécurité** (M2 Bioinformatique).

Le projet est découpé en **briques**. Chaque brique ajoute une famille d'algorithmes, écrits **sans aucune bibliothèque de cryptographie**, uniquement avec la bibliothèque standard de Python.

| Brique | Contenu | État |
|---|---|---|
| 1 | Chiffrements classiques : César, Substitution, Transposition par colonnes | Terminée |
| 2 | Chiffrement de Vigenère et casseur par analyse de fréquences | Terminée |

## Sommaire

- [Installation](#installation)
- [Utilisation générale](#utilisation-générale)
- [Brique 1 : chiffrements classiques](#brique-1--chiffrements-classiques)
- [Brique 2 : Vigenère et son casseur](#brique-2--vigenère-et-son-casseur)
- [Tests](#tests)
- [Structure du projet](#structure-du-projet)

---

## Installation

Python **3.10 ou plus** est requis (développé avec Python 3.12).

```bash
git clone https://github.com/tamer-d/cryptobox.git
cd cryptobox
python -m venv venv
```

Activation de l'environnement virtuel :

| Système | Commande |
|---|---|
| Windows (PowerShell) | `venv\Scripts\Activate.ps1` |
| Windows (cmd) | `venv\Scripts\activate.bat` |
| Linux / macOS | `source venv/bin/activate` |

Puis :

```bash
pip install -r requirements.txt
```

La seule dépendance est `pytest`, utilisé pour les tests. L'outil lui-même n'a aucune dépendance.

---

## Utilisation générale

Toutes les commandes se lancent depuis la racine du projet :

```bash
python cli.py <méthode> <action> <texte> [options]
```

### D'où vient le texte ?

| Ce que l'on écrit | Ce que fait l'outil |
|---|---|
| `"BONJOUR"` | utilise ce texte directement |
| `"@chiffre.txt"` | lit le contenu du fichier (encodage **UTF-8**) |
| `-` | lit l'entrée standard |

```bash
python cli.py vigenere decrypt "@chiffre.txt" -k CLE
echo "LA CLE, 14H" | python cli.py vigenere encrypt - -k TP
```

Le `@chemin` se met entre guillemets (nécessaire sous PowerShell).

### Aide intégrée

```bash
python cli.py --help
python cli.py vigenere --help
python cli.py vigenere break --help
```

### Codes de sortie

| Code | Signification |
|---|---|
| `0` | succès |
| `1` | erreur détectée par l'outil (clé invalide, fichier illisible, texte trop court...), avec un message `Erreur : ...` |
| `2` | erreur d'utilisation (option manquante, valeur incorrecte) |

### Aide-mémoire des commandes

| Commande | Rôle |
|---|---|
| `caesar encrypt TEXTE -k N` | chiffre avec un décalage `N` |
| `caesar decrypt TEXTE -k N` | déchiffre avec le décalage `N` |
| `caesar brute TEXTE [--contains MOT]` | teste les 25 clés |
| `substitution encrypt TEXTE -k CLE26` | chiffre avec une clé de 26 lettres |
| `substitution decrypt TEXTE -k CLE26` | déchiffre |
| `transposition encrypt TEXTE -k MOT` | chiffre par colonnes avec un mot-clé |
| `transposition decrypt TEXTE -k MOT` | déchiffre |
| `vigenere encrypt TEXTE -k CLE` | chiffre avec Vigenère |
| `vigenere decrypt TEXTE -k CLE` | déchiffre |
| `vigenere break TEXTE -L N` | retrouve une clé de longueur `N` |
| `vigenere break TEXTE --explore` | longueur inconnue : teste `L` de 2 à 10 |

---

## Brique 1 : chiffrements classiques

| Chiffrement | Fonctions | Clé |
|---|---|---|
| **César** | chiffrer, déchiffrer, **force brute** (25 clés) | un entier (décalage) |
| **Substitution simple** | chiffrer, déchiffrer | 26 lettres distinctes |
| **Transposition par colonnes** | chiffrer, déchiffrer | un mot-clé (lettres A-Z) |

### Conventions

- Le texte est converti en **majuscules**.
- **César et Substitution** : seules les lettres A-Z sont transformées. Espaces, ponctuation, chiffres et accents sont laissés tels quels.
- **Transposition** : seules les lettres A-Z sont conservées, tout le reste est retiré avant le chiffrement. Le déchiffrement redonne donc le message en majuscules, sans espaces.
- **César** : la clé est prise modulo 26 (`29` équivaut à `3`, `-1` à `25`).
- **Transposition** : les colonnes sont lues dans l'ordre alphabétique des lettres du mot-clé. Si une lettre est répétée, les colonnes sont départagées **de gauche à droite**. Si la dernière ligne de la grille est incomplète, elle n'est pas complétée : le déchiffrement gère ce cas.
- Une clé invalide (substitution qui n'a pas 26 lettres distinctes, mot-clé vide ou non alphabétique, clé César non entière) déclenche une erreur claire, jamais un résultat silencieusement faux.

### César

Chaque lettre est décalée de `k` positions dans l'alphabet.

```bash
python cli.py caesar encrypt "BONJOUR" -k 3
# ERQMRXU

python cli.py caesar decrypt "ERQMRXU" -k 3
# BONJOUR
```

Les caractères qui ne sont pas des lettres sont conservés, et la clé est prise modulo 26 :

```bash
python cli.py caesar encrypt "Bonjour, le monde !" -k 29
# ERQMRXU, OH PRQGH !

python cli.py caesar decrypt "ABC" -k -1
# BCD
```

### César : force brute

La commande `brute` teste les 25 clés possibles et affiche un tableau. On repère à l'œil la ligne lisible.

```bash
python cli.py caesar brute "ERQMRXU"
```

```
=== CryptoBox | César : force brute ===
Texte chiffré : ERQMRXU
Clés testées  : 25 (k = 1 à 25)

  k | texte déchiffré
----+----------------
  1 | DQPLQWT
  2 | CPOKPVS
  3 | BONJOUR
  4 | ANMINTQ
  ...
 24 | GTSOTZW
 25 | FSRNSYV
----+----------------
Terminé : 25 clés testées.
```

L'option `--contains MOT` signale la ligne qui contient un mot attendu :

```bash
python cli.py caesar brute "ERQMRXU" --contains BONJOUR
# la ligne "  3 | BONJOUR  <-- correspondance" est signalée
```

### Substitution

La clé donne, dans l'ordre, la lettre qui remplace A, B, C, ..., Z.

```bash
python cli.py substitution encrypt "ATTAQUE" -k QWERTYUIOPASDFGHJKLZXCVBNM
# QZZQJXT

python cli.py substitution decrypt "QZZQJXT" -k QWERTYUIOPASDFGHJKLZXCVBNM
# ATTAQUE
```

Le déchiffrement applique la table inverse (clé vers alphabet).

### Transposition par colonnes

Le message est écrit ligne par ligne sous le mot-clé, puis les colonnes sont lues dans l'ordre alphabétique des lettres du mot-clé.

```bash
python cli.py transposition encrypt "RENDEZVOUSAMIDI" -k PORTE
# ESIEVMRZANOIDUD

python cli.py transposition decrypt "ESIEVMRZANOIDUD" -k PORTE
# RENDEZVOUSAMIDI
```

Détail de l'exemple (`PORTE`) :

```
P  O  R  T  E
R  E  N  D  E
Z  V  O  U  S
A  M  I  D  I
```

Colonnes lues dans l'ordre E, O, P, R, T : `ESI` + `EVM` + `RZA` + `NOI` + `DUD`.

---

## Brique 2 : Vigenère et son casseur

Vigenère est un **César dont le décalage change à chaque lettre** : la clé `CLE` donne les décalages 2, 11, 4, qui se répètent le long du texte.

| Module | Rôle |
|---|---|
| `cryptobox/classic/vigenere.py` | chiffrer et déchiffrer |
| `cryptobox/classic/vigenere_breaker.py` | retrouver la clé par analyse de fréquences |

### Partie A : chiffrer et déchiffrer

#### Conventions

- Tout est mis en **majuscules** et les **accents sont retirés** : `Clé à l'école` devient `CLE A L'ECOLE` (`œ` devient `OE`, `æ` devient `AE`).
- Espaces, chiffres et ponctuation sont **recopiés tels quels**.
- La clé **n'avance que sur les lettres** : sur un espace, une virgule ou un chiffre, aucune lettre de clé n'est consommée.
- La clé est normalisée comme le texte (`clé` équivaut à `CLE`). Elle doit contenir au moins une lettre et rien d'autre : sinon, erreur claire.

#### Commandes

```bash
python cli.py vigenere encrypt "ATTAQUE A L'AUBE" -k CLE
# CEXCBYG L P'CFFG

python cli.py vigenere decrypt "EP VAX, 14W" -k TP
# LA CLE, 14H

python cli.py vigenere encrypt "Clé à l'école" -k CLE
# EWI C W'IEZPG
```

Détail du premier exemple : après `ATTAQUE` (7 lettres), le `A` suivant utilise la 8e lettre de clé, `L`, et l'apostrophe de `L'AUBE` ne consomme aucune lettre de clé.

### Partie B : le casseur

Le casseur reçoit un texte chiffré **en français, assez long** pour que les fréquences soient fiables, ainsi que la **longueur `L` de la clé**, et retrouve la clé tout seul.

#### Principe

1. Ne garder que les lettres du texte chiffré (retours à la ligne, espaces et ponctuation ne comptent pas).
2. Découper en `L` colonnes : lettres 1, 1+L, 1+2L... dans la colonne 1, lettres 2, 2+L... dans la colonne 2, etc.
3. Dans chaque colonne, toutes les lettres ont été décalées par **la même lettre de clé** : c'est un simple César. La lettre la plus fréquente est un `E` chiffré.
4. Décalage = cette lettre − `E` (modulo 26). La lettre de clé est la lettre de rang égal à ce décalage (A = 0, B = 1...).
5. Assembler les `L` lettres : c'est la clé. On vérifie en déchiffrant avec le module de la partie A : le texte doit être lisible.

En cas d'égalité entre deux lettres dans une colonne, la première dans l'ordre alphabétique est retenue : le résultat est ainsi déterministe.

#### Longueur de clé connue

```bash
python cli.py vigenere break "@chiffre.txt" -L 5
```

```
=== CryptoBox | Vigenère : casseur ===
Longueur de clé : 5
Clé trouvée     : TIGRE

Texte déchiffré :
LE VILLAGE DE PECHEURS S'EVEILLAIT LENTEMENT SOUS UNE LUMIERE PALE, ET LES PREMIERES BARQUES ...
```

Le texte déchiffré conserve la mise en forme du texte chiffré (espaces, ponctuation, retours à la ligne). Il est en majuscules et sans accents.

#### Longueur de clé inconnue

L'option `--explore` essaie `L` de 2 à 10 et affiche, pour chaque longueur, la clé trouvée et le début du texte déchiffré :

```bash
python cli.py vigenere break "@chiffre.txt" --explore
```

```
=== CryptoBox | Vigenère : exploration des longueurs ===
Lettres analysées : 1763
Longueurs testées : 2 à 10

  L | clé        | début du texte déchiffré
----+------------+--------------------------------------------
  2 | RR         | NV KIYNRVE QG GTCUGLGS F'GMTIYNRXT YGEIE...
  3 | RRI        | NV TIYWRVN QG PTCDGLPS F'PMTRYNAXT HGERE...
  4 | RRGR       | NV VIYNCVE QR GTCFGLGD F'GMEIYNCXT YREIE...
  5 | TIGRE      | LE VILLAGE DE PECHEURS S'EVEILLAIT LENTE...
  6 | ERIRRR     | AV TIYNEVN QG GGCDGLGF F'PMTILNAXT YTERE...
  7 | RERRRIR    | NI KIYWRVR QG GCCUTLGS O'GMGIYNAXT LGEIN...
  8 | RRGTRREI   | NV VGYNEEE QR ETCHPLGD D'GMGRYNCVT YTNIE...
  9 | RRARRRPRI  | NV BIYNTVN QG XTCUILPS F'XMTIANAXT PGEIG...
 10 | TIGRETIGRE | LE VILLAGE DE PECHEURS S'EVEILLAIT LENTE...
----+------------+--------------------------------------------
La bonne longueur est la plus petite qui donne un texte lisible.
```

**Comment lire ce tableau.** Seule la ligne `L = 5` est la bonne longueur : son texte est lisible. La ligne `L = 10` est aussi lisible, mais sa clé est celle de `L = 5` répétée deux fois. Un multiple de la vraie longueur donne toujours la bonne clé, répétée. La bonne longueur est donc **la plus petite qui donne un texte lisible**.

---

## Tests

Les exemples des énoncés, ainsi que des cas limites, sont vérifiés par `pytest` :

- **Brique 1** : clés négatives ou supérieures à 26, mots-clés à lettres répétées, dernière ligne de grille incomplète, aller-retour sur des messages de 0 à 59 lettres, clés invalides.
- **Brique 2** : exemples de l'énoncé, accents, clé qui n'avance que sur les lettres, clé plus longue que le texte, clés invalides, casseur sur des clés de 2 à 9 lettres, exploration des longueurs, texte trop court.
- **CLI** : toutes les commandes, la lecture de fichier avec `@`, et les messages d'erreur.

```bash
python -m pytest -v
```

---

## Structure du projet

```
cryptobox/
├── cryptobox/
│   ├── __init__.py
│   └── classic/
│       ├── __init__.py
│       ├── caesar.py
│       ├── substitution.py
│       ├── transposition.py
│       ├── vigenere.py
│       └── vigenere_breaker.py
├── tests/
│   ├── __init__.py
│   ├── test_caesar.py
│   ├── test_substitution.py
│   ├── test_transposition.py
│   ├── test_vigenere.py
│   ├── test_vigenere_breaker.py
│   └── test_cli.py
├── cli.py                # interface en ligne de commande
├── requirements.txt
└── README.md
```

Le cœur (`cryptobox/`) ne contient que des fonctions pures, sans affichage ni lecture au clavier. La CLI se contente de les appeler, ce qui permet de les tester indépendamment et de réutiliser les mêmes algorithmes avec une autre interface.
