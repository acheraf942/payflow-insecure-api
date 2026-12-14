# ---------- Étape 1 : builder ----------
# Image Python classique, juste pour installer les dépendances avec pip.
# Rien de cette étape ne part dans l'image finale, sauf ce qu'on copie explicitement.
# Python 3.13 car l'image distroless debian13 utilise Python 3.13 (paquets compatibles).
FROM python:3.13-slim-trixie AS builder

WORKDIR /app

COPY requirements.txt .
# --target = on installe les paquets dans un dossier à part, facile à recopier ensuite
# --no-cache-dir = on ne garde pas le cache de pip (image plus légère)
RUN pip install --no-cache-dir --target=/app/deps -r requirements.txt


# ---------- Étape 2 : image finale ----------
# Distroless = juste Python et ses librairies : pas de shell, pas de apt, pas de curl/wget/nc.
# Le tag :nonroot fait tourner le conteneur avec l'utilisateur nonroot (UID 65532) et pas root.
FROM gcr.io/distroless/python3-debian13:nonroot

WORKDIR /app

# On récupère seulement les dépendances installées et le code de l'appli
COPY --from=builder /app/deps /app/deps
COPY app/ ./app/

# Python va chercher les dépendances dans /app/deps
ENV PYTHONPATH=/app/deps

# On le redit clairement : pas de root
USER nonroot

EXPOSE 8000

# Le point d'entrée de l'image distroless est déjà "python3",
# donc on donne juste les arguments (pas de shell pour lancer la commande)
CMD ["-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
