import os
import io
import json
import base64
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file
import pyotp
import qrcode
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography import x509

app = Flask(__name__)

CERTS_DIR = '/certs'
DATA_DIR = '/data'
CONFIG_FILE = os.path.join(DATA_DIR, 'auth_config.json')
SECRET_FILE = os.path.join(DATA_DIR, 'secret.key')
EXPECTED_CERT_TYPE = os.environ.get(
    "EXPECTED_CERT_TYPE", "CNPJ"
).strip().upper()

EXPECTED_CERT_CPF = re.sub(
    r"\D", "", os.environ.get("EXPECTED_CERT_CPF", "")
)

EXPECTED_CERT_CNPJ = re.sub(
    r"\D", "", os.environ.get("EXPECTED_CERT_CNPJ", "")
)

IDENTITY_CONFIG_FILE = os.path.join(DATA_DIR, "cert_identity.json")
CA_DIR = os.path.join(CERTS_DIR, "ca")
ROOT_CA = os.path.join(CA_DIR, "ICP-Brasilv5.crt")
#INTERMEDIATE_CAS = [
    #os.path.join(CA_DIR, "AC_SAFEWEB_RFB_v5.crt"),
    #os.path.join(CA_DIR, "AC_Secretaria_RFB_v4.crt"),
INTERMEDIATE_CAS = [
    os.path.join(CA_DIR, "AC_Certisign_RFB_G5.crt"),
    os.path.join(CA_DIR, "AC_Secretaria_RFB_v4.crt"),
]


def get_identity_config():
    """Lê a identidade esperada em configuração persistente."""
    if os.path.isfile(IDENTITY_CONFIG_FILE):
        with open(IDENTITY_CONFIG_FILE, "r", encoding="utf-8") as f:
            config = json.load(f)
        tipo = str(config.get("tipo", "")).strip().upper()
        documento = re.sub(r"\D", "", str(config.get("documento", "")))
    else:
        tipo = EXPECTED_CERT_TYPE
        documento = EXPECTED_CERT_CPF if tipo == "CPF" else EXPECTED_CERT_CNPJ

    if tipo not in ("CPF", "CNPJ"):
        raise ValueError("Tipo de certificado deve ser CPF ou CNPJ.")

    tamanho = 11 if tipo == "CPF" else 14
    if len(documento) != tamanho:
        documento = ""

    return {"tipo": tipo, "documento": documento}


def save_identity_config(tipo, documento):
    """Salva a identidade esperada sem alterar o certificado ativo."""
    tipo = str(tipo).strip().upper()
    documento = re.sub(r"\D", "", str(documento))

    if tipo not in ("CPF", "CNPJ"):
        raise ValueError("Selecione e-CPF ou e-CNPJ.")

    tamanho = 11 if tipo == "CPF" else 14
    if len(documento) != tamanho:
        raise ValueError(f"O documento deve conter {tamanho} dígitos.")

    os.makedirs(DATA_DIR, exist_ok=True)
    temporario = IDENTITY_CONFIG_FILE + ".tmp"
    with open(temporario, "w", encoding="utf-8") as f:
        os.chmod(temporario, 0o600)
        json.dump({"tipo": tipo, "documento": documento}, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(temporario, IDENTITY_CONFIG_FILE)


def validar_identidade_certificado(cert):
    """Confere a identidade do titular contra a configuração persistida."""
    config = get_identity_config()
    tipo = config["tipo"]
    documento = config["documento"]
    tamanho = 11 if tipo == "CPF" else 14

    if not documento or len(documento) != tamanho:
        raise ValueError(f"{tipo} esperado não está configurado corretamente.")

    valores = []
    for oid in (
        x509.oid.NameOID.COMMON_NAME,
        x509.oid.NameOID.SERIAL_NUMBER,
    ):
        valores.extend(
            attr.value
            for attr in cert.subject.get_attributes_for_oid(oid)
        )

    padrao = rf"(?<!\d)\d{{{tamanho}}}(?!\d)"
    candidatos = set()
    for valor in valores:
        candidatos.update(re.findall(padrao, valor))

    if documento not in candidatos:
        raise ValueError(
            f"O {tipo} do titular não corresponde ao documento configurado."
        )


def validar_cadeia_certificado(cert):
    """Verifica a cadeia usando as CAs configuradas e informa o emissor."""

    if not os.path.isfile(ROOT_CA):
        raise ValueError("Certificado raiz ICP-Brasil não encontrado.")

    for ca in INTERMEDIATE_CAS:
        if not os.path.isfile(ca):
            raise ValueError(
                "Certificado intermediário não encontrado: "
                + os.path.basename(ca)
            )

    with tempfile.TemporaryDirectory() as temp_dir:
        leaf_path = os.path.join(temp_dir, "titular.pem")
        intermediates_path = os.path.join(temp_dir, "intermediarias.pem")

        with open(leaf_path, "wb") as f:
            f.write(cert.public_bytes(
                __import__("cryptography").hazmat.primitives.serialization.Encoding.PEM
            ))

        with open(intermediates_path, "wb") as bundle:
            for ca in INTERMEDIATE_CAS:
                with open(ca, "rb") as f:
                    bundle.write(f.read())
                    bundle.write(b"\n")

        resultado = subprocess.run(
            [
                "openssl", "verify",
                "-verbose",
                "-show_chain",
                "-CAfile", ROOT_CA,
                "-untrusted", intermediates_path,
                "-purpose", "any",
                leaf_path,
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )

        if resultado.returncode != 0:
            app.logger.error(
                "Falha na cadeia ICP-Brasil. Subject=%s; "
                "Issuer esperado=%s; OpenSSL=%s",
                cert.subject.rfc4514_string(),
                cert.issuer.rfc4514_string(),
                (resultado.stderr or resultado.stdout).strip(),
            )
            raise ValueError(
                "Falha na validação da cadeia de certificação."
            )

# Garante que todos os workers compartilhem exatamente a mesma secret_key
os.makedirs(DATA_DIR, exist_ok=True)
if not os.path.exists(SECRET_FILE):
    with open(SECRET_FILE, 'wb') as f:
        f.write(os.urandom(32))
with open(SECRET_FILE, 'rb') as f:
    app.secret_key = f.read()

def load_auth_config():
    if os.path.exists(CONFIG_FILE):
        with open(CONFIG_FILE, 'r') as f:
            return json.load(f)
    return None

def save_auth_config(config):
    with open(CONFIG_FILE, 'w') as f:
        json.dump(config, f)

def get_current_cert_info():
    cert_path = os.path.join(CERTS_DIR, 'certificado.pfx')
    pass_path = os.path.join(CERTS_DIR, 'senha.txt')
    if not os.path.exists(cert_path) or not os.path.exists(pass_path):
        return None
    try:
        with open(pass_path, 'r') as f:
            password = f.read().strip().encode()
        with open(cert_path, 'rb') as f:
            pfx_data = f.read()
        pkey, cert, _ = pkcs12.load_key_and_certificates(pfx_data, password)
        if not cert:
            return None
        
        subject = cert.subject.rfc4514_string()
        issuer = cert.issuer.rfc4514_string()
        valid_to = cert.not_valid_after_utc
        days_left = (valid_to - datetime.now(timezone.utc)).days
        
        return {
            'subject': subject,
            'issuer': issuer,
            'valid_to': valid_to.strftime('%d/%m/%Y %H:%M:%S UTC'),
            'days_left': days_left,
            'is_valid': days_left > 0
        }
    except Exception as e:
        return {'error': str(e)}

@app.route('/')
def index():
    if not session.get('authenticated'):
        return redirect(url_for('login'))
    cert_info = get_current_cert_info()
    identity_config = get_identity_config()
    return render_template(
        'dashboard.html',
        cert=cert_info,
        identity_config=identity_config
    )


@app.route('/save-cert-identity', methods=['POST'])
def save_cert_identity():
    if not session.get('authenticated'):
        return redirect(url_for('login'))

    try:
        save_identity_config(
            request.form.get('tipo', ''),
            request.form.get('documento', '')
        )
        flash('Identidade esperada salva. O certificado ativo não foi alterado.')
    except Exception as exc:
        flash(f'Erro ao salvar identidade: {exc}')

    return redirect(url_for('index'))

@app.route('/setup-mfa', methods=['GET', 'POST'])
def setup_mfa():
    config = load_auth_config()
    if config and config.get('mfa_configured'):
        return redirect(url_for('login'))

    if request.method == 'GET':
        secret = pyotp.random_base32()
        session['temp_secret'] = secret
        totp_uri = pyotp.totp.TOTP(secret).provisioning_uri(
            name="admin-ged",
            issuer_name="Paperless ICP-Brasil"
        )
        img = qrcode.make(totp_uri)
        buf = io.BytesIO()
        img.save(buf, format='PNG')
        qr_b64 = base64.b64encode(buf.getvalue()).decode('utf-8')
        return render_template('setup_mfa.html', qr_b64=qr_b64, secret=secret)

    admin_pass = request.form.get('password')
    otp_code = request.form.get('otp', '').strip()
    secret = session.get('temp_secret')

    if not admin_pass or len(admin_pass) < 6:
        flash("A senha deve ter no mínimo 6 caracteres.", "error")
        return redirect(url_for('setup_mfa'))

    if not secret:
        flash("Sessão expirada. Tente novamente.", "error")
        return redirect(url_for('setup_mfa'))

    totp = pyotp.TOTP(secret)
    # valid_window=1 tolera 30 segundos de divergência de relógio
    if not totp.verify(otp_code, valid_window=1):
        flash("Código de autenticação inválido. Verifique o relógio do celular e tente novamente.", "error")
        return redirect(url_for('setup_mfa'))

    save_auth_config({
        'password': admin_pass,
        'totp_secret': secret,
        'mfa_configured': True
    })
    session.pop('temp_secret', None)
    flash("MFA configurado com sucesso! Faça login.", "success")
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    config = load_auth_config()
    if not config or not config.get('mfa_configured'):
        return redirect(url_for('setup_mfa'))

    if request.method == 'POST':
        password = request.form.get('password')
        otp = request.form.get('otp', '').strip()

        if password == config.get('password') and pyotp.TOTP(config.get('totp_secret')).verify(otp, valid_window=1):
            session['authenticated'] = True
            return redirect(url_for('index'))
        flash("Credenciais ou token MFA inválidos.", "error")

    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


def salvar_arquivo_restrito(caminho, conteudo):
    """Grava conteúdo sensível com permissão 600."""
    fd, temporario = tempfile.mkstemp(dir=CERTS_DIR)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(conteudo)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporario, caminho)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(temporario)
        except FileNotFoundError:
            pass
        raise



def validar_pendente():
    """Valida o certificado e testa uma assinatura PDF isolada."""
    from pyhanko.sign import signers
    from pyhanko.sign.validation import validate_pdf_signature
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko_certvalidator.context import ValidationContext
    from asn1crypto import x509 as asn1_x509

    pfx_path = os.path.join(CERTS_DIR, "certificado.pendente.pfx")
    pass_path = os.path.join(CERTS_DIR, "senha.pendente.txt")

    if not os.path.isfile(pfx_path) or not os.path.isfile(pass_path):
        raise ValueError("Não há certificado pendente armazenado.")

    with open(pass_path, "rb") as f:
        password = f.read().strip()
    with open(pfx_path, "rb") as f:
        pfx_data = f.read()

    pkey, cert, _ = pkcs12.load_key_and_certificates(pfx_data, password)
    if not pkey or not cert:
        raise ValueError("O arquivo não contém chave privada e certificado.")

    resultados = []
    agora = datetime.now(timezone.utc)

    if agora < cert.not_valid_before_utc:
        resultados.append("REPROVADO: certificado ainda não está válido.")
    elif agora >= cert.not_valid_after_utc:
        resultados.append("REPROVADO: certificado expirado.")
    else:
        resultados.append("APROVADO: período de validade.")

    try:
        validar_identidade_certificado(cert)
        resultados.append("APROVADO: identidade CPF/CNPJ autorizado.")
    except Exception as exc:
        resultados.append(f"REPROVADO: identidade: {exc}")

    try:
        validar_cadeia_certificado(cert)
        resultados.append("APROVADO: cadeia ICP-Brasil.")
    except Exception as exc:
        resultados.append(f"REPROVADO: cadeia ICP-Brasil: {exc}")

    # Só testar a assinatura se as verificações anteriores passaram.
    anteriores_ok = all(x.startswith("APROVADO:") for x in resultados)

    if anteriores_ok:
        try:
            # PDF mínimo de uma página, criado exclusivamente em memória.
            objetos = [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 144] /Resources << >> /Contents 4 0 R >>",
                b"<< /Length 0 >>\nstream\n\nendstream",
            ]
            pdf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
            offsets = [0]
            for numero, objeto in enumerate(objetos, 1):
                offsets.append(len(pdf))
                pdf.extend(f"{numero} 0 obj\n".encode())
                pdf.extend(objeto)
                pdf.extend(b"\nendobj\n")
            xref = len(pdf)
            pdf.extend(f"xref\n0 {len(offsets)}\n".encode())
            pdf.extend(b"0000000000 65535 f \n")
            for offset in offsets[1:]:
                pdf.extend(f"{offset:010d} 00000 n \n".encode())
            pdf.extend(
                f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\n"
                f"startxref\n{xref}\n%%EOF\n".encode()
            )

            with tempfile.TemporaryDirectory(prefix="cert-test-") as temp_dir:
                original = os.path.join(temp_dir, "teste.pdf")
                signed = os.path.join(temp_dir, "teste-assinado.pdf")

                with open(original, "wb") as f:
                    f.write(pdf)

                signer = signers.SimpleSigner.load_pkcs12(
                    pfx_file=pfx_path,
                    passphrase=password,
                    ca_chain_files=INTERMEDIATE_CAS,
                )
                if signer is None:
                    raise ValueError("Não foi possível carregar o PFX para assinatura.")

                with open(original, "rb") as inf:
                    writer = IncrementalPdfFileWriter(inf)
                    metadata = signers.PdfSignatureMetadata(
                        field_name="Assinatura_Teste_Certificado",
                        reason="Teste isolado do gerenciador de certificados",
                        location="GED",
                    )
                    with open(signed, "wb") as outf:
                        signers.sign_pdf(
                            writer,
                            signature_meta=metadata,
                            signer=signer,
                            output=outf,
                        )

                root_der = subprocess.check_output([
                    "openssl", "x509", "-in", ROOT_CA, "-outform", "DER"
                ], timeout=15)
                root_cert = asn1_x509.Certificate.load(root_der)
                context = ValidationContext(
                    trust_roots=[root_cert],
                    allow_fetching=False,
                    revocation_mode="soft-fail",
                )

                with open(signed, "rb") as f:
                    reader = PdfFileReader(f)
                    signatures = list(reader.embedded_signatures)
                    if not signatures:
                        raise ValueError("O PDF de teste não contém assinatura.")

                    statuses = [
                        validate_pdf_signature(
                            signature,
                            signer_validation_context=context,
                        )
                        for signature in signatures
                    ]

                    if not all(
                        status.intact and status.valid and status.trusted
                        for status in statuses
                    ):
                        details = "\n".join(
                            status.pretty_print_details() for status in statuses
                        )
                        raise ValueError(
                            "A assinatura de teste não passou na validação:\n"
                            + details
                        )

            resultados.append(
                "APROVADO: assinatura PDF de teste íntegra, válida e confiável."
            )

        except Exception as exc:
            app.logger.exception("Falha no teste real de assinatura do certificado.")
            resultados.append(f"REPROVADO: teste de assinatura PDF: {exc}")
    else:
        resultados.append(
            "REPROVADO: teste de assinatura não executado porque uma validação anterior falhou."
        )

    aprovado = all(item.startswith("APROVADO:") for item in resultados)
    return cert, resultados, aprovado, pfx_data, password

@app.route('/upload-cert', methods=['POST'])
def upload_cert():
    if not session.get('authenticated'):
        return redirect(url_for('login'))

    cert_file = request.files.get('cert')
    password = request.form.get('cert_password', '')

    if not cert_file or not cert_file.filename.lower().endswith(('.pfx', '.p12')):
        flash("Envie um arquivo válido nos formatos .pfx ou .p12.", "error")
        return redirect(url_for('index'))

    cert_bytes = cert_file.stream.read(10 * 1024 * 1024 + 1)
    if not cert_bytes or len(cert_bytes) > 10 * 1024 * 1024:
        flash("Arquivo vazio ou maior que o limite de 10 MB.", "error")
        return redirect(url_for('index'))

    try:
        pkey, cert, _ = pkcs12.load_key_and_certificates(
            cert_bytes, password.encode("utf-8")
        )

        if not pkey or not cert:
            raise ValueError("O arquivo não contém chave privada e certificado.")

        agora = datetime.now(timezone.utc)
        inicio_validade = getattr(cert, "not_valid_before_utc", None)
        fim_validade = getattr(cert, "not_valid_after_utc", None)

        if inicio_validade is None:
            inicio_validade = cert.not_valid_before.replace(tzinfo=timezone.utc)
        if fim_validade is None:
            fim_validade = cert.not_valid_after.replace(tzinfo=timezone.utc)

        if agora < inicio_validade:
            raise ValueError(
                f"O certificado ainda não está válido. Início: {inicio_validade:%d/%m/%Y %H:%M UTC}."
            )
        if agora > fim_validade:
            raise ValueError(
                f"O certificado venceu em {fim_validade:%d/%m/%Y %H:%M UTC}."
            )

        os.makedirs(CERTS_DIR, exist_ok=True)
        salvar_arquivo_restrito(
            os.path.join(CERTS_DIR, "certificado.pendente.pfx"), cert_bytes
        )
        salvar_arquivo_restrito(
            os.path.join(CERTS_DIR, "senha.pendente.txt"),
            password.encode("utf-8")
        )

        flash(
            f"Certificado e senha armazenados como pendentes. "
            f"Validade até {fim_validade:%d/%m/%Y %H:%M UTC}. "
            "A cadeia ICP-Brasil e a assinatura não foram testadas.",
            "success"
        )

    except Exception as exc:
        app.logger.warning("Falha ao validar ou armazenar certificado pendente: %s", exc)
        flash(f"Certificado não armazenado: {exc}", "error")

    return redirect(url_for('index'))

@app.route('/test-pending-cert', methods=['POST'])
def test_pending_cert():
    if not session.get('authenticated'):
        return redirect(url_for('login'))

    try:
        _, resultados, aprovado, _, _ = validar_pendente()
        for resultado in resultados:
            flash(resultado, "success" if resultado.startswith("APROVADO:") else "error")

        if aprovado:
            flash(
                "Todas as verificações passaram. Você pode ativar o certificado.",
                "success"
            )
        else:
            flash(
                "O certificado continua pendente e NÃO será usado para assinar documentos.",
                "error"
            )
    except Exception as exc:
        app.logger.warning("Não foi possível testar o certificado pendente: %s", exc)
        flash(
            "Não foi possível testar o certificado pendente. Confira a senha armazenada "
            "e os logs da aplicação.",
            "error"
        )

    return redirect(url_for('index'))


@app.route('/activate-pending-cert', methods=['POST'])
def activate_pending_cert():
    if not session.get('authenticated'):
        return redirect(url_for('login'))

    temporarios = []
    backups = {}
    instalados = []
    sucesso = False

    try:
        _, resultados, aprovado, pfx_data, password = validar_pendente()

        if not aprovado:
            for resultado in resultados:
                flash(resultado, "error")
            flash(
                "Ativação bloqueada: todas as validações precisam ser aprovadas.",
                "error"
            )
            return redirect(url_for('index'))

        os.makedirs(CERTS_DIR, exist_ok=True)

        arquivos = {
            os.path.join(CERTS_DIR, "certificado.pfx"): pfx_data,
            os.path.join(CERTS_DIR, "senha.txt"): password,
        }

        # Preparar os dois novos arquivos antes de modificar os ativos.
        for destino, conteudo in arquivos.items():
            fd, temporario = tempfile.mkstemp(
                prefix=".cert-stage-", dir=CERTS_DIR
            )
            temporarios.append(temporario)

            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(conteudo)
                    f.flush()
                    os.fsync(f.fileno())
            except Exception:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise

        # Guardar os arquivos anteriores em backups identificados por data.
        timestamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        try:
            for destino in arquivos:
                if os.path.exists(destino):
                    backup = f"{destino}.backup-{timestamp}"
                    backups[destino] = backup
                    os.replace(destino, backup)
        except Exception:
            # Se a movimentação falhar, devolver todos os arquivos já movidos.
            for destino, backup in backups.items():
                try:
                    if os.path.exists(backup):
                        os.replace(backup, destino)
                except OSError:
                    app.logger.exception(
                        "FALHA CRÍTICA: não foi possível restaurar %s", destino
                    )
            raise

        try:
            # Instalar ambos os arquivos.
            for destino, conteudo in arquivos.items():
                temporario = temporarios.pop(0)
                os.replace(temporario, destino)
                instalados.append(destino)

            sucesso = True

        except Exception:
            # Remover qualquer arquivo novo que já tenha sido instalado.
            for destino in reversed(instalados):
                try:
                    if os.path.exists(destino):
                        os.unlink(destino)
                except OSError:
                    app.logger.exception(
                        "Falha ao remover arquivo durante rollback."
                    )

            # Restaurar os arquivos anteriores.
            for destino, backup in backups.items():
                try:
                    if os.path.exists(backup):
                        os.replace(backup, destino)
                except OSError:
                    app.logger.exception(
                        "FALHA CRÍTICA: não foi possível restaurar %s",
                        destino
                    )

            raise

        if sucesso:
            # Preservar os backups para permitir recuperação manual.
            app.logger.info(
                "Certificado ativado. Backups anteriores preservados: %s",
                list(backups.values()),
            )

            flash(
                "Certificado ativado após aprovação da validade, identidade, "
                "cadeia ICP-Brasil e assinatura PDF de teste.",
                "success"
            )
            app.logger.info(
                "Certificado A1 ativado após validação completa."
            )

    except Exception:
        app.logger.exception("Falha ao ativar certificado pendente.")
        flash(
            "Não foi possível concluir a ativação. Confira os logs "
            "e verifique o estado dos arquivos ativos antes de tentar novamente.",
            "error"
        )

    finally:
        for temporario in temporarios:
            try:
                if os.path.exists(temporario):
                    os.unlink(temporario)
            except OSError:
                app.logger.exception(
                    "Não foi possível remover arquivo temporário."
                )

    return redirect(url_for('index'))

ASSINADOS_DIR = '/assinados'
ASSINADOS_CACHE_TTL = 60  # segundos; evita varrer o SMB a cada busca
_assinados_cache = {'ts': 0.0, 'itens': []}
_TZ_SP = __import__('zoneinfo').ZoneInfo('America/Sao_Paulo')


def _normalizar(texto):
    """Minúsculas e sem acentos (também resolve nomes NFD vindos do macOS/SMB)."""
    import unicodedata
    t = unicodedata.normalize('NFKD', str(texto))
    return ''.join(c for c in t if not unicodedata.combining(c)).casefold()


def _varrer_assinados():
    """Lista os PDFs de /assinados, incluindo todas as subpastas."""
    import time
    agora = time.time()
    if agora - _assinados_cache['ts'] < ASSINADOS_CACHE_TTL:
        return _assinados_cache['itens']

    itens = []
    for raiz, pastas, arquivos in os.walk(ASSINADOS_DIR):
        pastas[:] = [p for p in pastas if not p.startswith('.')]
        for nome in arquivos:
            # arquivos ocultos = temporários de assinatura em andamento / lixo do macOS
            if nome.startswith('.') or not nome.lower().endswith('.pdf'):
                continue
            caminho = os.path.join(raiz, nome)
            try:
                st = os.stat(caminho)
            except OSError:
                continue
            rel = os.path.relpath(caminho, ASSINADOS_DIR).replace(os.sep, '/')
            itens.append({
                'nome': rel,                       # caminho relativo (usado no download)
                'arquivo': nome,                   # só o nome do arquivo
                'pasta': os.path.dirname(rel),     # pasta de origem
                'tamanho': st.st_size,
                'mtime': st.st_mtime,
                'modificado': datetime.fromtimestamp(
                    st.st_mtime, timezone.utc
                ).astimezone(_TZ_SP).strftime('%d/%m/%Y %H:%M'),
            })

    itens.sort(key=lambda item: item['mtime'], reverse=True)
    _assinados_cache['ts'] = agora
    _assinados_cache['itens'] = itens
    return itens


@app.route('/assinados')
def listar_assinados():
    if not session.get('authenticated'):
        return redirect(url_for('login'))

    termo = request.args.get('q', '').strip()
    palavras = _normalizar(termo).split()
    erro_assinados = None

    if not os.path.isdir(ASSINADOS_DIR):
        arquivos = []
        erro_assinados = 'Não foi possível acessar a pasta de documentos assinados.'
    else:
        try:
            arquivos = _varrer_assinados()
        except OSError:
            app.logger.exception('Falha ao varrer a pasta de assinados.')
            arquivos = []
            erro_assinados = 'Não foi possível acessar a pasta de documentos assinados.'

    # Busca no caminho completo (pastas + nome), todas as palavras, sem acento
    if palavras:
        arquivos = [
            a for a in arquivos
            if all(p in _normalizar(a['nome']) for p in palavras)
        ]

    return render_template(
        'dashboard.html',
        cert=get_current_cert_info(),
        identity_config=get_identity_config(),
        arquivos_assinados=arquivos,
        termo_busca=termo,
        erro_assinados=erro_assinados
    )


@app.route('/assinados/download/<path:nome>')
def baixar_assinado(nome):
    from flask import abort, send_from_directory

    if not session.get('authenticated'):
        return redirect(url_for('login'))

    nome = nome.replace(chr(92), '/')
    partes = nome.split('/')
    if (
        not nome.lower().endswith('.pdf')
        or any(p in ('', '.', '..') or p.startswith('.') for p in partes)
    ):
        abort(404)

    base = os.path.realpath(ASSINADOS_DIR)
    caminho = os.path.realpath(os.path.join(base, *partes))
    if not caminho.startswith(base + os.sep) or not os.path.isfile(caminho):
        abort(404)

    return send_from_directory(
        base,
        os.path.relpath(caminho, base),
        as_attachment=True,
        download_name=os.path.basename(caminho),
        mimetype='application/pdf'
    )

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8001)
