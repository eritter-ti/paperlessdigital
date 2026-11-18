# Automação de Assinatura PAdES / ICP-Brasil no Paperless-ngx

Sistema completo de automação para assinatura digital de documentos PDF consumidos pelo **Paperless-ngx**, utilizando certificados ICP-Brasil (PAdES), com espelhamento hierárquico de pastas em armazenamento SMB (TrueNAS), gestão de tags no Django e um painel web dedicado (`cert-manager`) para consulta e download.

---

## 🏗️ Arquitetura e Componentes

- **`scripts/pre_consume.py`**: Interceta o documento antes do consumo pelo Paperless e regista a pasta de origem para manter o mapeamento correto.
- **`scripts/post_consume.py`**: Executa o OCR, aplica a assinatura digital PAdES via `pyhanko`, normaliza o PDF com o `qpdf`, gera o espelho na estrutura de pastas do TrueNAS e aplica etiquetas hierárquicas (Pai/Filho) no Django.
- **`cert-manager/`**: Aplicação web desenvolvida em Flask e Gunicorn, equipada com cache em memória e busca recursiva ultrarrápida, otimizada para evitar timeouts em ambientes SMB.
- **Cadeia ICP-Brasil (`*.crt`)**: Conjunto de certificados públicos das Autoridades Certificadoras para validação criptográfica.

---

## 📋 Pré-requisitos
- Servidor Linux (Ubuntu/Debian) com **Docker** e **Docker Compose** instalados.
- Partilha SMB (TrueNAS) montada localmente no host.
- Certificado digital A1 (ficheiro `.pfx` e respetiva senha).

---

## 🚀 Guia de Instalação Passo a Passo (Para Dummies)

### Passo 1: Posicionar-se na pasta do projeto
```bash
cd /opt/paperless

Passo 2: Configurar as Variáveis de Ambiente
1. Copie o ficheiro de exemplo para criar o seu .env:
cp .env.example .env

2. Edite o ficheiro .env e preencha as credenciais da base de dados e parâmetros do certificado:
nano .env

3. Crie a pasta de certificados (caso não exista):
mkdir -p /opt/paperless/certs

Coloque o seu certificado digital A1 na pasta com o nome exato certificado.pfx.

Crie o ficheiro de texto com a senha do certificado (sem quebras de linha adicionais):
echo "sua_senha_aqui" > /opt/paperless/certs/senha.txt

Ajuste as permissões de segurança para que o Docker consiga ler os ficheiros:
chmod 644 /opt/paperless/certs/senha.txt
chmod 644 /opt/paperless/certs/certificado.pfx
chown -R 1000:1000 /opt/paperless/certs

Passo 4: Subir a Infraestrutura com o Docker Compose
docker compose up -d --build

Passo 5: Validar a Execução
docker ps


Aceda ao Painel Web de Certificados no navegador:
http://IP_DO_SERVIDOR:8001/assinados



