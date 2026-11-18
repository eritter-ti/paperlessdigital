#!/usr/bin/env python3
"""
Post-consume do Paperless-ngx:
  1. Lê a pasta de origem gravada pelo pre_consume.py (quando este script roda,
     o Paperless já apagou o arquivo da pasta consume).
  2. Assina o PDF (PAdES / ICP-Brasil) e valida localmente.
  3. Salva em /assinados/<mesma árvore de pastas da origem>/<nome>_ass.pdf
  4. Cria/vincula tags hierárquicas (pai -> filho) + tag de status.
  5. Remove as pastas de origem que ficaram vazias.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import signers, fields
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator.context import ValidationContext
from asn1crypto import x509

DOCUMENT_ID = os.environ.get("DOCUMENT_ID", "")
TASK_ID = os.environ.get("TASK_ID", "").strip()

BASE = Path("/usr/src/paperless")
CERT_PATH = BASE / "certs/certificado.pfx"
PASS_PATH = BASE / "certs/senha.txt"
CA_DIR = BASE / "certs/ca"
CA_CHAIN = [
    CA_DIR / "AC_Certisign_RFB_G5.crt",
    CA_DIR / "AC_SAFEWEB_RFB_v5.crt",
    CA_DIR / "AC_Secretaria_RFB_v4.crt",
]
ROOT_CERT = CA_DIR / "ICP-Brasilv5.crt"
OUTPUT_DIR = BASE / "assinados"
CONSUME_DIR = BASE / "consume"
STATE_DIR = BASE / "data/assinatura_state"

STATUS_OK = "Assinado digitalmente"
STATUS_JA = "Já assinado"
STATUS_PROT = "Protegido"
STATUS_ERRO = "Erro na assinatura"
STATUS_TAGS = (STATUS_OK, STATUS_JA, STATUS_PROT, STATUS_ERRO)

TAG_NAME_MAX = 128
# Marca acrescentada a pastas com mesmo nome em pais diferentes.
# "​" = espaço de largura zero (invisível). Para uma marca visível use, por exemplo, " ·".
DUP_MARK = "​"
JUNK_FILES = {"thumbs.db", "desktop.ini", ".ds_store"}
STATE_MAX_AGE = 7 * 24 * 3600


def log(msg):
    print(f"[ASSINATURA] {msg}", flush=True)


# ---------------------------------------------------------------- Django ORM
_models = None


def models():
    """Carrega o ORM do Paperless no próprio processo (erros aparecem no log)."""
    global _models
    if _models is None:
        src = str(BASE / "src")
        if src not in sys.path:
            sys.path.insert(0, src)
        os.environ.setdefault("DJANGO_SETTINGS_MODULE", "paperless.settings")
        import django
        django.setup()
        from documents.models import Document, Tag
        _models = (Document, Tag)
    return _models


# ------------------------------------------------------ pasta de origem
def safe_rel(value):
    p = Path(str(value).replace("\\", "/"))
    parts = [x for x in p.parts if x not in ("", ".")]
    if p.is_absolute() or ".." in parts:
        return None
    return Path(*parts)


def rel_from_consume_path(path_str):
    if not path_str or path_str.strip().lower() in ("none", "null"):
        return None
    s = path_str.replace("\\", "/")
    if "/consume/" not in s:
        return None
    return safe_rel(Path(s.split("/consume/", 1)[1]).parent)


def state_files(checksum):
    files = []
    if TASK_ID:
        files.append(STATE_DIR / f"task_{TASK_ID}.json")
    if checksum:
        files.append(STATE_DIR / f"md5_{checksum}.json")
    return files


def resolve_relative_dir(doc):
    for f in state_files(doc.checksum):
        if not f.is_file():
            continue
        try:
            rel = safe_rel(json.loads(f.read_text(encoding="utf-8")).get("rel_dir", "."))
        except Exception as e:
            log(f"Falha ao ler {f.name}: {e}")
            continue
        if rel is not None:
            log(f"Pasta de origem ({f.name}): '{rel.as_posix()}'")
            return rel

    rel = rel_from_consume_path(os.environ.get("DOCUMENT_SOURCE_PATH", ""))
    if rel is not None:
        return rel

    log("AVISO: pasta de origem não registrada (o pre_consume.py está ativo?). "
        "Salvando na raiz de assinados.")
    return Path(".")


def drop_state(checksum):
    for f in state_files(checksum):
        try:
            f.unlink(missing_ok=True)
        except OSError:
            pass
    try:
        now = time.time()
        for f in STATE_DIR.glob("*.json"):
            if now - f.stat().st_mtime > STATE_MAX_AGE:
                f.unlink(missing_ok=True)
    except OSError:
        pass


# ------------------------------------------------------ tags pai/filho
def parent_field(Tag):
    """Tags aninhadas usam django-treenode (campo tn_parent); aceita 'parent' também."""
    names = {f.name for f in Tag._meta.get_fields()}
    for candidate in ("tn_parent", "parent"):
        if candidate in names:
            return candidate
    return None


def _find(Tag, name):
    return Tag.objects.filter(name__iexact=name).order_by("pk").first()


def _create(Tag, name, pfield, parent):
    from django.db import IntegrityError, transaction
    kwargs = {"name": name, "matching_algorithm": Tag.MATCH_NONE}
    if pfield:
        kwargs[pfield] = parent
    try:
        with transaction.atomic():
            return Tag.objects.create(**kwargs)
    except IntegrityError:  # criada em paralelo por outro worker
        return _find(Tag, name)


def _set_parent(tag, pfield, parent):
    setattr(tag, pfield, parent)
    tag.save()


def clean_name(name):
    return name.replace(DUP_MARK, "")


def get_child_tag(Tag, pfield, name, parent, chain):
    """
    Uma tag por (nome da pasta, pai). O Paperless exige nomes únicos, então
    pastas com o mesmo nome em pais diferentes recebem DUP_MARK no final
    (invisível por padrão): '2024', '2024​', '2024​​'...
    """
    name = clean_name(name).strip()[:TAG_NAME_MAX - 10]
    if pfield is None:
        return _find(Tag, name) or _create(Tag, name, None, None)

    pid = parent.pk if parent else None
    candidates = [t for t in Tag.objects.filter(name__istartswith=name)
                  if clean_name(t.name).lower() == name.lower()]

    # 1) já existe a tag desta pasta neste pai
    for t in candidates:
        if getattr(t, f"{pfield}_id") == pid:
            return t

    # 2) cria uma nova, acrescentando a marca até o nome ficar livre
    taken = {t.name.lower() for t in candidates}
    for n in range(0, 50):
        new_name = name + DUP_MARK * n
        if new_name.lower() in taken:
            continue
        tag = _create(Tag, new_name, pfield, parent)
        if tag is not None and getattr(tag, f"{pfield}_id") == pid:
            if n:
                log(f"Pasta '{name}' já existe em outro ramo; criada tag separada sob "
                    f"'{parent.name if parent else '(raiz)'}'.")
            return tag
        taken.add(new_name.lower())  # outro worker pegou esse nome
    raise RuntimeError(f"Não foi possível criar tag única para '{name}'.")


def apply_tags(rel_dir, status):
    Document, Tag = models()
    pfield = parent_field(Tag)
    if pfield is None and rel_dir.parts:
        log("AVISO: esta versão do Paperless não tem tags aninhadas; tags criadas sem vínculo pai.")

    doc = Document._base_manager.get(pk=int(DOCUMENT_ID))
    doc.tags.remove(*Tag.objects.filter(name__in=STATUS_TAGS))

    parent, chain, names = None, [], []
    for part in rel_dir.parts:
        tag = get_child_tag(Tag, pfield, part, parent, chain)
        doc.tags.add(tag)
        chain.append(tag.pk)
        names.append(tag.name)
        parent = tag

    status_tag = _find(Tag, status) or _create(Tag, status, None, None)
    doc.tags.add(status_tag)
    path_txt = " > ".join(names) if names else "(raiz)"
    log(f"Documento {DOCUMENT_ID}: tags {path_txt} + '{status}'.")


def safe_apply_tags(rel_dir, status):
    try:
        apply_tags(rel_dir, status)
    except Exception as e:
        log(f"Falha ao aplicar tags ({status}): {e}")


# ------------------------------------------------------ assinatura
def usable_pdf(p):
    return bool(p) and p.strip().lower() not in ("none", "null") \
        and os.path.isfile(p) and p.lower().endswith(".pdf")


def check_existing_signatures(file_path):
    with open(file_path, "rb") as inf:
        reader = PdfFileReader(inf)
        return any(sig is not None for _, _, sig in fields.enumerate_sig_fields(reader))


def sign_pdf(file_path, passphrase, output_path):
    signer = signers.SimpleSigner.load_pkcs12(
        pfx_file=str(CERT_PATH),
        passphrase=passphrase.encode("utf-8"),
        ca_chain_files=[str(c) for c in CA_CHAIN],
    )
    if signer is None:
        raise RuntimeError("Não foi possível carregar o certificado PFX.")

    metadata = signers.PdfSignatureMetadata(
        field_name=f"Assinatura_ICP_{DOCUMENT_ID}",
        reason="Documento arquivado no GED",
        location="Servidor GED",
    )

    def _try_sign(input_pdf):
        with open(input_pdf, "rb") as inf:
            writer = IncrementalPdfFileWriter(inf)
            with open(output_path, "wb") as outf:
                signers.sign_pdf(writer, signature_meta=metadata, signer=signer, output=outf)

    try:
        _try_sign(file_path)
    except Exception as e:
        if "hybrid" not in str(e).lower() and "xref" not in str(e).lower():
            raise
        log(f"Xref híbrida no documento {DOCUMENT_ID}. Normalizando com qpdf...")
        fd, fixed = tempfile.mkstemp(prefix=f"qpdf_fixed_{DOCUMENT_ID}_", suffix=".pdf")
        os.close(fd)
        try:
            subprocess.run(["qpdf", "--object-streams=disable", file_path, fixed], check=True)
            _try_sign(fixed)
        finally:
            if os.path.exists(fixed):
                os.remove(fixed)


def validate_signed(path):
    root_der = subprocess.check_output(
        ["openssl", "x509", "-in", str(ROOT_CERT), "-outform", "DER"])
    vc = ValidationContext(trust_roots=[x509.Certificate.load(root_der)],
                           allow_fetching=False, revocation_mode="soft-fail")
    with open(path, "rb") as f:
        sigs = list(PdfFileReader(f).embedded_signatures)
        if not sigs:
            raise RuntimeError("O PDF gerado não contém assinatura detectável.")
        statuses = [validate_pdf_signature(s, signer_validation_context=vc) for s in sigs]
        if not all(s.intact and s.valid and s.trusted for s in statuses):
            details = "\n".join(s.pretty_print_details() for s in statuses)
            raise RuntimeError("A assinatura não passou na validação local:\n" + details)


def publish(temp_path, target_dir, stem):
    """Publica com hard link sem sobrescrever: nome_ass.pdf, nome_ass_1.pdf, ..."""
    i = 0
    while True:
        out = target_dir / (f"{stem}_ass.pdf" if i == 0 else f"{stem}_ass_{i}.pdf")
        try:
            os.link(temp_path, out)
            return out
        except FileExistsError:
            i += 1


def produce_output(src, target_dir, stem, sign):
    fd, temp_path = tempfile.mkstemp(prefix=f".{stem}_", suffix=".pdf", dir=str(target_dir))
    os.close(fd)
    try:
        if sign:
            passphrase = PASS_PATH.read_text(encoding="utf-8").strip()
            sign_pdf(src, passphrase, temp_path)
            validate_signed(temp_path)
        else:
            shutil.copy2(src, temp_path)
        return publish(temp_path, target_dir, stem)
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)


# ------------------------------------------------------ limpeza da origem
def cleanup_source_folders(rel_dir):
    if not rel_dir.parts:
        return
    try:
        root = CONSUME_DIR.resolve()
        current = (CONSUME_DIR / rel_dir).resolve()
        if current == root or not current.is_relative_to(root):
            return
        while current != root:
            if not current.is_dir():
                current = current.parent
                continue
            entries = list(current.iterdir())
            if any(e.is_dir() or (e.name.lower() not in JUNK_FILES and not e.name.startswith("._"))
                   for e in entries):
                break  # ainda há arquivos/pastas reais
            for e in entries:
                e.unlink(missing_ok=True)
            current.rmdir()
            log(f"Pasta de entrada vazia removida: {current}")
            current = current.parent
    except Exception as e:
        log(f"Não foi possível limpar a pasta de origem: {e}")


# ------------------------------------------------------ main
def main():
    if not DOCUMENT_ID.isdigit():
        raise RuntimeError("DOCUMENT_ID ausente ou inválido.")

    Document, _ = models()
    doc = Document._base_manager.get(pk=int(DOCUMENT_ID))
    relative_dir = resolve_relative_dir(doc)

    source = os.environ.get("DOCUMENT_SOURCE_PATH", "")
    archive = os.environ.get("DOCUMENT_ARCHIVE_PATH", "")
    original_name = os.environ.get("DOCUMENT_ORIGINAL_FILENAME") or doc.original_filename or ""
    stem = Path(original_name.replace("\\", "/")).stem
    if not stem or stem in (".", ".."):
        stem = f"documento_{DOCUMENT_ID}"

    target_dir = OUTPUT_DIR / relative_dir

    try:
        target_dir.mkdir(parents=True, exist_ok=True)
        # O original é verificado primeiro: o arquivo de archive (OCR) perde a assinatura.
        if usable_pdf(source) and check_existing_signatures(source):
            out = produce_output(source, target_dir, stem, sign=False)
            log(f"PDF original já assinado copiado para: {out}")
            status = STATUS_JA
        else:
            to_sign = archive if usable_pdf(archive) else (source if usable_pdf(source) else None)
            if not to_sign:
                raise ValueError("O documento não é um PDF válido.")
            out = produce_output(to_sign, target_dir, stem, sign=True)
            log(f"PDF assinado e validado: {out}")
            status = STATUS_OK
    except Exception as exc:
        from pyhanko.pdf_utils.crypt.api import PdfKeyNotAvailableError
        if isinstance(exc, PdfKeyNotAvailableError):
            log("Documento protegido por senha.")
            safe_apply_tags(relative_dir, STATUS_PROT)
            drop_state(doc.checksum)
            return
        safe_apply_tags(relative_dir, STATUS_ERRO)
        drop_state(doc.checksum)
        raise

    apply_tags(relative_dir, status)
    cleanup_source_folders(relative_dir)
    drop_state(doc.checksum)


if __name__ == "__main__":
    main()
