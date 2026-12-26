# CryptoBox

Boîte à outils de cryptographie en ligne de commande, développée dans le cadre du module **Sécurité** (M2 Bioinformatique).

Le projet est découpé en **briques**. Chaque brique ajoute une famille d'algorithmes, écrits **sans aucune bibliothèque de cryptographie**. Les briques 1 à 3 n'utilisent que la bibliothèque standard de Python ; la brique 4 ajoute OpenCV pour comparer des images.

| Brique | Contenu                                                                              |
| ------ | ------------------------------------------------------------------------------------ |
| 1      | Chiffrements classiques : César, Substitution, Transposition par colonnes            |
| 2      | Chiffrement de Vigenère et casseur par analyse de fréquences                         |
| 3      | Chiffrement asymétrique : RSA jouet et empreintes SHA-256                            |
| 4      | Enquête sur des empreintes : comparaison d'images (OpenCV) et déchiffrement Vigenère |

## Sommaire

- [Installation](#installation)
- [Utilisation générale](#utilisation-générale)
- [Brique 1 : chiffrements classiques](#brique-1--chiffrements-classiques)
- [Brique 2 : Vigenère et son casseur](#brique-2--vigenère-et-son-casseur)
- [Brique 3 : RSA jouet et empreintes SHA-256](#brique-3--rsa-jouet-et-empreintes-sha-256)
- [Brique 4 : enquête sur des empreintes](#brique-4--enquête-sur-des-empreintes)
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

| Système              | Commande                    |
| -------------------- | --------------------------- |
| Windows (PowerShell) | `venv\Scripts\Activate.ps1` |
| Windows (cmd)        | `venv\Scripts\activate.bat` |
| Linux / macOS        | `source venv/bin/activate`  |

Les briques 1 à 3 n'ont **aucune dépendance** : elles n'utilisent que la bibliothèque standard de Python. Deux paquets sont facultatifs :

| Paquet          | Utilité                             | Installation                |
| --------------- | ----------------------------------- | --------------------------- |
| `pytest`        | lancer les tests                    | `pip install pytest`        |
| `opencv-python` | brique 4 (comparaison d'empreintes) | `pip install opencv-python` |

Sans OpenCV, toutes les commandes des briques 1 à 3 fonctionnent normalement : la bibliothèque n'est chargée que par les commandes `forensics`.

---

## Utilisation générale

Toutes les commandes se lancent depuis la racine du projet :

```bash
python cli.py <méthode> <action> <texte> [options]
```

### D'où vient le texte ?

| Ce que l'on écrit | Ce que fait l'outil                            |
| ----------------- | ---------------------------------------------- |
| `"BONJOUR"`       | utilise ce texte directement                   |
| `"@chiffre.txt"`  | lit le contenu du fichier (encodage **UTF-8**) |
| `-`               | lit l'entrée standard                          |

```bash
python cli.py vigenere decrypt "@chiffre.txt" -k CLE
echo "LA CLE, 14H" | python cli.py vigenere encrypt - -k TP
```

Le `@chemin` se met entre guillemets (nécessaire sous PowerShell).

Ces trois formes valent pour toutes les commandes qui prennent un texte, y compris `rsa` et le message de `forensics solve`. Seule exception : `sha256 text` hache le texte tel quel ; pour un fichier, utiliser `sha256 file`.

### Aide intégrée

```bash
python cli.py --help
python cli.py vigenere --help
python cli.py vigenere break --help
```

### Codes de sortie

| Code | Signification                                                                                                      |
| ---- | ------------------------------------------------------------------------------------------------------------------ |
| `0`  | succès                                                                                                             |
| `1`  | erreur détectée par l'outil (clé invalide, fichier illisible, texte trop court...), avec un message `Erreur : ...` |
| `2`  | erreur d'utilisation (option manquante, valeur incorrecte)                                                         |

### Aide-mémoire des commandes

| Commande                                                | Rôle                                                       |
| ------------------------------------------------------- | ---------------------------------------------------------- |
| `caesar encrypt TEXTE -k N`                             | chiffre avec un décalage `N`                               |
| `caesar decrypt TEXTE -k N`                             | déchiffre avec le décalage `N`                             |
| `caesar brute TEXTE [--contains MOT]`                   | teste les 25 clés                                          |
| `substitution encrypt TEXTE -k CLE26`                   | chiffre avec une clé de 26 lettres                         |
| `substitution decrypt TEXTE -k CLE26`                   | déchiffre                                                  |
| `transposition encrypt TEXTE -k MOT`                    | chiffre par colonnes avec un mot-clé                       |
| `transposition decrypt TEXTE -k MOT`                    | déchiffre                                                  |
| `vigenere encrypt TEXTE -k CLE`                         | chiffre avec Vigenère                                      |
| `vigenere decrypt TEXTE -k CLE`                         | déchiffre                                                  |
| `vigenere break TEXTE -L N`                             | retrouve une clé de longueur `N`                           |
| `vigenere break TEXTE --explore`                        | longueur inconnue : teste `L` de 2 à 10                    |
| `rsa keygen -p P -q Q -e E`                             | calcule `n`, `phi` et `d`                                  |
| `rsa encrypt MOT -n N -e E [--numbers]`                 | chiffre un mot (lettre par lettre) ou des nombres          |
| `rsa decrypt SUITE -n N -d D [--numbers]`               | déchiffre une suite de nombres                             |
| `rsa crack SUITE -n N -e E [--numbers]`                 | casse une petite clé publique en factorisant `n`           |
| `sha256 text [TEXTE]`                                   | empreinte d'un texte (texte vide si omis)                  |
| `sha256 file CHEMIN`                                    | empreinte d'un fichier                                     |
| `sha256 compare A B`                                    | dit si deux fichiers sont identiques ou modifiés           |
| `sha256 crack EMPREINTE [--length N]`                   | retrouve un mot de passe par force brute                   |
| `forensics match TRACE DOSSIER [--threshold S]`         | compare une trace à toutes les empreintes d'un dossier     |
| `forensics solve TRACE DOSSIER MESSAGE [--threshold S]` | compare, puis déchiffre le message avec la clé du coupable |

---

## Brique 1 : chiffrements classiques

| Chiffrement                    | Fonctions                                       | Clé                      |
| ------------------------------ | ----------------------------------------------- | ------------------------ |
| **César**                      | chiffrer, déchiffrer, **force brute** (25 clés) | un entier (décalage)     |
| **Substitution simple**        | chiffrer, déchiffrer                            | 26 lettres distinctes    |
| **Transposition par colonnes** | chiffrer, déchiffrer                            | un mot-clé (lettres A-Z) |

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

| Module                                  | Rôle                                       |
| --------------------------------------- | ------------------------------------------ |
| `cryptobox/classic/vigenere.py`         | chiffrer et déchiffrer                     |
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

## Brique 3 : RSA jouet et empreintes SHA-256

| Module                            | Rôle                                |
| --------------------------------- | ----------------------------------- |
| `cryptobox/asymmetric/rsa_toy.py` | RSA jouet, codé à la main           |
| `cryptobox/hashing/sha256.py`     | empreintes SHA-256 (avec `hashlib`) |

### Partie A : RSA jouet

#### Principe

RSA utilise deux clés : la **clé publique** `(n, e)` chiffre, la **clé privée** `(n, d)` déchiffre. Connaître la clé publique ne permet pas de retrouver la clé privée sans factoriser `n`.

1. Choisir deux nombres premiers `p` et `q`.
2. Calculer `n = p × q` et `φ = (p − 1)(q − 1)`.
3. Choisir `e` premier avec `φ`.
4. Trouver `d` tel que `(e × d) mod φ = 1`.
5. Chiffrer : `c = mᵉ mod n`. Déchiffrer : `m = cᵈ mod n`.

Le module est codé **à la main**, sans bibliothèque RSA ni `pow(m, e, n)` :

- `e` est vérifié avec la règle : aucun nombre de 2 à `e` ne divise à la fois `e` et `φ` ;
- `d` est trouvé en essayant `d = 1, 2, 3...` jusqu'à `(e × d) mod φ = 1` ;
- `power_mod(m, e, n)` calcule la puissance modulaire : `r = 1`, puis `e` fois `r = (r × m) mod n`.

#### Conventions

- Les mots utilisent `A = 0, B = 1, ..., Z = 25`. **Chaque lettre est chiffrée seule** : un mot de 8 lettres donne 8 nombres. Les mots sont mis en majuscules et les accents sont retirés, comme pour Vigenère.
- Il faut `n > 25` pour chiffrer des lettres.
- Avec `--numbers`, les nombres doivent vérifier `0 ≤ m < n` : au-delà, le nombre serait réduit modulo `n` et le déchiffrement ne redonnerait pas le même nombre.
- `p` et `q` doivent être premiers et différents ; `e` doit vérifier `1 < e < φ` et être premier avec `φ`. Sinon, erreur claire.
- Les suites de nombres se séparent par des espaces ou des virgules.

#### Générer les clés

```bash
python cli.py rsa keygen -p 5 -q 11 -e 3
```

```
=== CryptoBox | RSA jouet : génération des clés ===
p = 5, q = 11, e = 3
n   = p x q = 55
phi = (p - 1)(q - 1) = 40
d   : plus petit d tel que (e x d) mod phi = 1 -> d = 27

Clé publique : (n = 55, e = 3)
Clé privée   : (n = 55, d = 27)
```

Un second exemple :

```bash
python cli.py rsa keygen -p 61 -q 53 -e 17
# n = 3233, phi = 3120, d = 2753
```

#### Chiffrer et déchiffrer

L'exposant public se donne avec `-e` pour chiffrer, l'exposant privé avec `-d` pour déchiffrer.

```bash
python cli.py rsa encrypt BSD -n 55 -e 3
# 1 2 27

python cli.py rsa decrypt "1 2 27" -n 55 -d 27
# BSD
```

Avec `--numbers`, la commande travaille sur des nombres au lieu de lettres :

```bash
python cli.py rsa encrypt 9 -n 55 -e 3 --numbers
# 14

python cli.py rsa decrypt 14 -n 55 -d 27 --numbers
# 9

python cli.py rsa encrypt 65 -n 3233 -e 17 --numbers
# 2790
```

#### Casser une petite clé

À partir de la clé **publique** `(n, e)` seulement, `rsa crack` cherche le plus petit diviseur de `n` (2, 3, 4...), ce qui donne `p` et `q`, puis calcule `φ` et `d`, et déchiffre.

```bash
python cli.py rsa encrypt BSD -n 2491 -e 11
# 1 949 286

python cli.py rsa crack "1 949 286" -n 2491 -e 11
```

```
=== CryptoBox | RSA jouet : casse d'une petite clé ===
Clé publique : (n = 2491, e = 11)

Plus petit diviseur de n : p = 47
q = n / p = 53
phi = (p - 1)(q - 1) = 2392
d = 435

Message déchiffré : BSD
```

Cette attaque ne fonctionne que parce que `n` est petit : factoriser un `n` de 617 chiffres (2048 bits) est hors de portée.

### Partie B : empreintes SHA-256

#### Principe

SHA-256 associe à n'importe quelle donnée une **empreinte de 256 bits**, soit 64 caractères hexadécimaux.

- la même entrée donne toujours la même empreinte ;
- la taille de l'empreinte est fixe, quelle que soit l'entrée ;
- on ne peut pas retrouver l'entrée à partir de l'empreinte (sens unique) ;
- un seul caractère modifié change complètement l'empreinte (effet avalanche).

Hacher n'est pas chiffrer : il n'y a pas de clé et on ne peut pas revenir en arrière.

#### Empreinte d'un texte

Le texte est haché en **UTF-8**, tel qu'il est écrit. Sans argument, la commande hache le texte vide.

```bash
python cli.py sha256 text abc
# ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad

python cli.py sha256 text
# e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855

python cli.py sha256 text BSD
# 49d9777da612e1f4e9269fa9f93ea324a66f9dcc7722ad812de124ef3f266d93
```

#### Empreinte d'un fichier

Le fichier est lu **par blocs de 1 Mio** : même un très gros fichier ne charge pas toute la mémoire.

```bash
python cli.py sha256 file chemin/du/fichier.txt
```

#### Comparer deux fichiers

Deux fichiers sont identiques si et seulement si leurs empreintes sont identiques.

```bash
python cli.py sha256 compare a.txt c.txt
```

```
=== CryptoBox | SHA-256 : comparaison de fichiers ===
a.txt : ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
c.txt : a52d159f262b2c6ddb724a61840befc36eb30c88877a4030b65cbe86298449c9

Résultat : FICHIERS DIFFERENTS (modifiés)
```

Dans cet exemple, `a.txt` contient `abc` et `c.txt` contient `abd` : une seule lettre change, et les deux empreintes n'ont plus rien en commun.

#### Retrouver un mot de passe par force brute

À partir d'une empreinte, `sha256 crack` essaie tous les mots de 4 lettres majuscules (`AAAA`, `AAAB`... `ZZZZ`) et garde celui qui a la même empreinte. L'option `--length` change le nombre de lettres.

```bash
python cli.py sha256 text MOTS
# 5044cfac1a2b45eff004427f84339b3c1784f9b3f9366201681ea858cc3dbf37

python cli.py sha256 crack 5044cfac1a2b45eff004427f84339b3c1784f9b3f9366201681ea858cc3dbf37
```

```
=== CryptoBox | SHA-256 : recherche d'un mot de passe ===
Empreinte           : 5044cfac1a2b45eff004427f84339b3c1784f9b3f9366201681ea858cc3dbf37
Espace de recherche : 456976 mots de 4 lettres majuscules

Mot de passe trouvé : MOTS
```

Un mot de passe court se retrouve toujours par force brute : avec 26 lettres et 4 positions, il n'y a que 456 976 possibilités.

---

## Brique 4 : enquête sur des empreintes

Cette brique retrouve à qui appartient une **trace d'empreinte** en la comparant à des empreintes connues, puis utilise la **clé de Vigenère** associée à son propriétaire pour déchiffrer un message.

| Module                               | Rôle                                                                     |
| ------------------------------------ | ------------------------------------------------------------------------ |
| `cryptobox/forensics/fingerprint.py` | score de ressemblance entre images (OpenCV), classement, lecture du code |

Elle s'appuie sur le module Vigenère de la brique 2 et sur OpenCV :

```bash
pip install opencv-python
```

### Préparer les images

- Un dossier contient **une empreinte par fichier**. Le nom du fichier est la **clé de Vigenère** de son propriétaire : `NANA.png`, `BAMBOU.png`. Il peut aussi commencer par le nom d'une équipe : `Team07_NANA.png` (la clé suit le dernier `_`).
- La clé ne contient que des lettres. Extensions acceptées : `.png`, `.jpg`, `.jpeg`, `.bmp`, `.tif`, `.tiff`, `.webp`.
- Les images sont lues en **niveaux de gris**. La trace est utilisée telle quelle : l'outil la tourne lui-même et en prend le centre.
- Une empreinte trop petite par rapport à la trace, un fichier illisible ou un nom invalide donnent une erreur claire.

### Principe du score

1. Les deux images sont réduites de moitié.
2. Pour chaque angle de −60° à +60°, par pas de 3°, la trace est tournée et on en garde le **centre** (la moitié de sa largeur et de sa hauteur).
3. Ce centre est comparé à toutes les positions de l'empreinte (`cv2.matchTemplate`, mesure `TM_CCOEFF_NORMED` : une corrélation entre −1 et 1).
4. Le **score** est le meilleur résultat sur tous les angles.

Règle de décision : le coupable est l'empreinte au meilleur score, si ce score est **strictement supérieur à 0,60**. Sinon, aucune empreinte ne correspond et la réponse est `INCONNU`. Une empreinte très ressemblante mais avec un score plus bas (un « faux jumeau ») ne passe pas devant le vrai propriétaire : on garde toujours le meilleur score.

### Comparer la trace aux empreintes

```bash
python cli.py forensics match trace.png empreintes
```

```
=== CryptoBox | Enquête : comparaison de la trace ===
Trace    : trace.png
Suspects : 3 empreintes dans empreintes
Seuil    : 0.60

  # |  score | clé
------------------------
  1 |  0.940 | NANA    <-- au-dessus du seuil
  2 |  0.310 | ZEBRE
  3 |  0.170 | BAMBOU
------------------------
Verdict : coupable = clé NANA (score 0.940, écart avec le suivant : 0.630).
```

L'option `--threshold` change le seuil (0.60 par défaut). Si plusieurs scores dépassent le seuil, la commande le signale.

### Déchiffrer le message du coupable

```bash
python cli.py forensics solve trace.png empreintes "@message.txt"
```

La commande fait la même comparaison que `match`, puis déchiffre le message avec la clé du meilleur score :

```
Clé de Vigenère : NANA

Message déchiffré :
RAPPORT : LA CLE USB A ETE TROUVEE,
SOUS UN BUREAU. LE CODE EST
PORTE42.

```

- Le message se donne comme les autres textes : directement, avec `-` ou avec `@fichier`.
- Les retours à la ligne et la ponctuation ne font pas avancer la clé, comme dans la brique 2.
- Le code est ce qui suit « LE CODE EST » à la fin de la phrase déchiffrée. Si ces mots sont absents, la commande le signale (clé mal lue ou message mal recopié).
- Si aucun score ne dépasse le seuil, il n'y a rien à déchiffrer :

```
Verdict : aucun score ne dépasse 0.60 : personne n'a ce doigt.

Rien à déchiffrer.
Réponse : INCONNU
```

---

## Tests

Les tests utilisent `pytest` (`pip install pytest`). Ils vérifient les exemples des énoncés, ainsi que des cas limites :

- **Brique 1** : clés négatives ou supérieures à 26, mots-clés à lettres répétées, dernière ligne de grille incomplète, aller-retour sur des messages de 0 à 59 lettres, clés invalides.
- **Brique 2** : exemples de l'énoncé, accents, clé qui n'avance que sur les lettres, clé plus longue que le texte, clés invalides, casseur sur des clés de 2 à 9 lettres, exploration des longueurs, texte trop court.
- **Brique 3** : clés RSA de l'énoncé, chiffrement de `9`, `65` et `BSD`, `power_mod` comparée à `pow`, clés et nombres invalides, factorisation et casse d'une clé ; SHA-256 des exemples, fichier vide, fichier de plus de deux blocs, comparaison de fichiers, force brute.

```bash
python -m pytest -v
```

---

## Structure du projet

```
cryptobox/
├── cryptobox/
│   ├── __init__.py
│   ├── asymmetric/
│   │   ├── __init__.py
│   │   └── rsa_toy.py
│   ├── classic/
│   │   ├── __init__.py
│   │   ├── caesar.py
│   │   ├── substitution.py
│   │   ├── transposition.py
│   │   ├── vigenere.py
│   │   └── vigenere_breaker.py
│   ├── forensics/
│   │   ├── __init__.py
│   │   └── fingerprint.py
│   └── hashing/
│       ├── __init__.py
│       └── sha256.py
├── tests/
│   ├── __init__.py
│   ├── test_caesar.py
│   ├── test_substitution.py
│   ├── test_transposition.py
│   ├── test_vigenere.py
│   ├── test_vigenere_breaker.py
│   ├── test_rsa_toy.py
│   ├── test_sha256.py
│   ├── test_fingerprint.py
│   ├── test_cli.py
│   ├── test_cli_brique3.py
│   └── test_cli_brique4.py
├── cli.py                # interface en ligne de commande
└── README.md
```

Le cœur (`cryptobox/`) ne contient que des fonctions pures, sans affichage ni lecture au clavier. La CLI se contente de les appeler, ce qui permet de les tester indépendamment et de réutiliser les mêmes algorithmes avec une autre interface.
