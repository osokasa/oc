"""Starts Omicron:  python run.py

If certs/cert.pem and certs/key.pem exist (make them with: python scripts/make_dev_cert.py),
the site runs on HTTPS at https://127.0.0.1:8443, otherwise on http://127.0.0.1:8000.
"""
import os
from pathlib import Path

import uvicorn

FOLDER = Path(__file__).resolve().parent
CERT_FILE = FOLDER / "certs" / "cert.pem"
KEY_FILE = FOLDER / "certs" / "key.pem"

if __name__ == "__main__":
    use_https = CERT_FILE.exists() and KEY_FILE.exists()
    os.environ["OMICRON_HTTPS"] = "1" if use_https else "0"  # read by app/config.py
    options = {"host": os.getenv("HOST", "127.0.0.1"), "port": int(os.getenv("PORT", "8443" if use_https else "8000"))}
    if use_https:
        options.update(ssl_certfile=str(CERT_FILE), ssl_keyfile=str(KEY_FILE))
    uvicorn.run("app.main:app", **options)
