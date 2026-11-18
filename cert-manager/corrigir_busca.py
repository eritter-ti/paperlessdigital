#!/usr/bin/env python3
"""
Corrige a busca/download de assinados do cert-manager.

Lê app.py.producao (código que está rodando no container), substitui APENAS o
bloco de /assinados (listagem + download) e grava o resultado em app.py.
Login, MFA e gestão de certificado ficam intactos.

Uso (na pasta /opt/paperless/cert-manager):
    python3 corrigir_busca.py
"""
import shutil
import sys
import time
from pathlib import Path

ORIGEM = Path("app.py.producao")
DESTINO = Path("app.py")
INICIO = "ASSINADOS_DIR = '/assinados'"
FIM = "if __name__ == '__main__':"

NOVO_BLOCO = r'''ASSINADOS_DIR = '/assinados'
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

'''


def main():
    if not ORIGEM.is_file():
        sys.exit(f"ERRO: {ORIGEM} não encontrado. Rode na pasta do cert-manager.")
    codigo = ORIGEM.read_text(encoding="utf-8")

    i = codigo.find(INICIO)
    j = codigo.find(FIM, i if i >= 0 else 0)
    if i < 0 or j < 0 or codigo.count(INICIO) != 1:
        sys.exit("ERRO: não encontrei o bloco de /assinados no app.py.producao. Nada foi alterado.")

    novo = codigo[:i] + NOVO_BLOCO + codigo[j:]
    compile(novo, str(DESTINO), "exec")  # aborta se houver erro de sintaxe

    if DESTINO.exists():
        backup = DESTINO.with_name(f"app.py.bak-incompleto-{time.strftime('%Y%m%d-%H%M%S')}")
        shutil.copy2(DESTINO, backup)
        print(f"Backup do app.py atual: {backup}")

    DESTINO.write_text(novo, encoding="utf-8")
    print(f"OK: {DESTINO} gerado a partir de {ORIGEM} ({novo.count(chr(10))} linhas).")


if __name__ == "__main__":
    main()
