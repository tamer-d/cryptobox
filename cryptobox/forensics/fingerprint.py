import re
from pathlib import Path

import cv2

THRESHOLD = 0.60
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".bmp", ".tif", ".tiff", ".webp"}


def load_gray(path):
    """Charge une image en niveaux de gris (cv2.imread(fichier, 0))."""
    image = cv2.imread(str(path), 0)
    if image is None:
        raise ValueError(f"Impossible de lire l'image : {path}")
    return image


def score(trace, empreinte):
    """Score de ressemblance entre une trace et une empreinte (programme de l'énoncé)."""
    t = cv2.resize(trace, None, fx=0.5, fy=0.5)
    e = cv2.resize(empreinte, None, fx=0.5, fy=0.5)
    h, w = t.shape
    if e.shape[0] < h // 2 or e.shape[1] < w // 2:
        raise ValueError("L'empreinte est trop petite par rapport à la trace.")
    meilleur = -1
    for angle in range(-60, 61, 3):
        M = cv2.getRotationMatrix2D((w / 2, h / 2), angle, 1)
        r = cv2.warpAffine(t, M, (w, h), borderMode=cv2.BORDER_REPLICATE)
        centre = r[h // 4 : 3 * h // 4, w // 4 : 3 * w // 4]
        res = cv2.matchTemplate(e, centre, cv2.TM_CCOEFF_NORMED)
        meilleur = max(meilleur, res.max())
    return float(meilleur)


def parse_suspect_name(path):
    """'NANA.png' donne ('-', 'NANA') ; 'Team07_VKJSXCX.png' donne ('Team07', 'VKJSXCX').

    Le nom du fichier est la clé de Vigenère ; si une équipe est indiquée, elle
    précède la clé et se termine par le dernier '_'.
    """
    stem = Path(path).stem
    team, sep, key = stem.rpartition("_")
    if sep and not team:
        raise ValueError(f"Nom de fichier invalide : {Path(path).name}")
    key = key.upper()
    if not re.fullmatch(r"[A-Z]+", key):
        raise ValueError(
            f"La clé lue dans {Path(path).name} doit contenir uniquement des lettres "
            "(nom attendu : CLE.png ou equipe_CLE.png)."
        )
    return (team or "-"), key


def rank_suspects(trace, folder):
    """Compare la trace à toutes les empreintes du dossier ; retourne [(équipe, clé, score)]."""
    folder = Path(folder)
    if not folder.is_dir():
        raise ValueError(f"Dossier introuvable : {folder}")
    files = sorted(f for f in folder.iterdir() if f.suffix.lower() in IMAGE_EXTENSIONS)
    if not files:
        raise ValueError(f"Aucune image dans le dossier : {folder}")
    ranking = []
    for f in files:
        team, key = parse_suspect_name(f)
        ranking.append((team, key, score(trace, load_gray(f))))
    return sorted(ranking, key=lambda row: row[2], reverse=True)


def find_culprit(ranking, threshold=THRESHOLD):
    """Le coupable est le meilleur score s'il dépasse le seuil ; sinon None (INCONNU)."""
    if ranking and ranking[0][2] > threshold:
        return ranking[0]
    return None


def extract_code(phrase):
    """Retourne ce qui suit « LE CODE EST » dans la phrase déchiffrée."""
    flat = " ".join(phrase.split())
    match = re.search(r"LE CODE EST\s+(.+?)\s*[.!]*\s*$", flat)
    if not match:
        raise ValueError("La phrase déchiffrée ne contient pas « LE CODE EST ».")
    return match.group(1)
