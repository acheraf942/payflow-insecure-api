import hashlib
import subprocess
import yaml
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from app.config import APP_NAME, APP_VERSION
from app.database import get_connection, init_db

app = FastAPI(title=APP_NAME, version=APP_VERSION)
init_db()


class WebhookConfigPayload(BaseModel):
    config_yaml: str


@app.get("/health")
def health_check():
    return {"status": "ok", "service": APP_NAME, "version": APP_VERSION}


@app.get("/transactions/{merchant_id}")
def list_merchant_transactions(merchant_id: str):
    conn = get_connection()
    cursor = conn.cursor()
    # Requête paramétrée : le "?" est remplacé par la base de données elle-même,
    # merchant_id est toujours traité comme une valeur et jamais comme du SQL
    # (avant : f-string => injection SQL avec ' OR '1'='1)
    cursor.execute(
        "SELECT id, merchant_id, amount, currency, status FROM transactions WHERE merchant_id = ?",
        (merchant_id,),
    )
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return {"merchant_id": merchant_id, "count": len(rows), "transactions": rows}


@app.get("/diagnostics/check-host")
def check_partner_host(host: str):
    # Arguments passés en liste et sans shell=True : pas de /bin/sh au milieu,
    # donc ; | && dans host ne sont plus interprétés, host reste un simple texte
    # (avant : shell=True => injection de commande avec "x; whoami")
    output = subprocess.check_output(["echo", "Host check queued for", host], text=True)
    return {"host": host, "status": "checked", "detail": output.strip()}


@app.post("/webhooks/parse-config")
def parse_webhook_config(payload: WebhookConfigPayload):
    # safe_load ne crée que des types simples (dict, list, str, int...)
    # et refuse les tags !!python/... qui permettaient d'exécuter du code
    # (avant : yaml.Loader => exécution de code avec !!python/object/apply)
    try:
        parsed = yaml.safe_load(payload.config_yaml)
    except yaml.YAMLError:
        raise HTTPException(status_code=400, detail="Invalid YAML")
    if not isinstance(parsed, dict):
        raise HTTPException(status_code=400, detail="Invalid YAML mapping")
    return {"status": "parsed", "config": parsed}


@app.get("/invoices/{invoice_id}/etag")
def get_invoice_cache_etag(invoice_id: str):
    """
    Computes a public HTTP cache ETag for an invoice header.
    Note: Used strictly for HTTP caching/deduplication, NOT for passwords or cryptographic integrity.
    """
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT invoice_id, amount, currency FROM invoices WHERE invoice_id = ?",
        (invoice_id,),
    )
    row = cursor.fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Invoice not found")

    raw_cache_key = f"{row['invoice_id']}:{row['amount']}:{row['currency']}"
    # Faux positif Semgrep : MD5 sert juste à faire un ETag de cache HTTP,
    # pas pour un mot de passe, une signature ou de la sécurité.
    # Le CDN attend un MD5 de 32 caractères (test test_invoice_cache_etag_format),
    # passer à SHA-256 casserait ce contrat. On ignore seulement cette règle sur cette ligne.
    etag = hashlib.md5(raw_cache_key.encode("utf-8")).hexdigest()  # nosemgrep: python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5
    return {"invoice_id": invoice_id, "etag": etag}
