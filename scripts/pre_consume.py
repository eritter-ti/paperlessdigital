#!/usr/bin/env python3
"""
Pre-consume do Paperless-ngx.

Roda ANTES de o Paperless consumir e apagar o arquivo da pasta consume.
Grava a pasta de origem (caminho relativo a /consume) num arquivo de estado,
para o post_consume.py conseguir espelhar a árvore e montar as tags pai/filho.

Nunca deve impedir o consumo: qualquer erro é só registrado no log.
"""
import hashlib
import json
import os
import time
from pathlib import Path

CONSUME_DIR = Path("/usr/src/paperless/consume")
STATE_DIR = Path("/usr/src/paperless/data/assinatura_state")


def log(msg):
    print(f"[ASSINATURA-PRE] {msg}", flush=True)


def rel_dir_from(path_str):
    """Pasta do arquivo relativa a /consume, ou None se o arquivo não veio de lá."""
    if not path_str or path_str.strip().lower() in ("none", "null"):
        return None
    p = Path(path_str)
    try:
        rel = p.resolve().relative_to(CONSUME_DIR.resolve())
    except (ValueError, OSError):
        s = path_str.replace("\\", "/")
        if "/consume/" not in s:
            return None
        rel = Path(s.split("/consume/", 1)[1])
    parts = [x for x in rel.parent.parts if x not in ("", ".")]
    if ".." in parts:
        return None
    return Path(*parts)


def md5_of(path):
    h = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def write_atomic(path, data):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


def main():
    source = os.environ.get("DOCUMENT_SOURCE_PATH", "")
    working = os.environ.get("DOCUMENT_WORKING_PATH", "")
    task_id = os.environ.get("TASK_ID", "").strip()

    rel = rel_dir_from(source)
    if rel is None:
        log(f"Arquivo fora da pasta consume ({source}); nada a registrar.")
        return

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    data = {"rel_dir": rel.as_posix(), "source": source, "ts": time.time()}

    # Chave 1: TASK_ID (o post-consume recebe o mesmo valor)
    if task_id:
        write_atomic(STATE_DIR / f"task_{task_id}.json", data)

    # Chave 2: MD5 do arquivo (= Document.checksum), caso o TASK_ID não venha
    hash_src = source if os.path.isfile(source) else working
    if hash_src and os.path.isfile(hash_src):
        write_atomic(STATE_DIR / f"md5_{md5_of(hash_src)}.json", data)

    log(f"Pasta de origem registrada: '{rel.as_posix()}'")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # nunca bloquear o consumo
        log(f"Falha ao registrar a origem (o consumo segue normalmente): {exc}")
