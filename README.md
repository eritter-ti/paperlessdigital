# Automação de Assinatura PAdES / ICP-Brasil no Paperless-ngx

Sistema completo de automação para assinatura digital de documentos PDF consumidos pelo **Paperless-ngx**, utilizando certificados ICP-Brasil (PAdES), com espelhamento hierárquico de pastas em armazenamento SMB (TrueNAS), gestão de tags no Django e um painel web dedicado (`cert-manager`) para consulta, gestão e **importação/validação via interface gráfica** dos certificados digitais.

---

## 🏗️ Arquitetura e Componentes

- **`scripts/pre_consume.py`**: Interceta o documento antes do consumo pelo Paperless e regista a pasta de origem para manter o mapeamento correto.
- **`scripts/post_consume.py`**: Executa o OCR, aplica a assinatura digital PAdES via `pyhanko`, normaliza o PDF com o `qpdf`, gera o espelho na estrutura de pastas do TrueNAS e aplica etiquetas hierárquicas (Pai/Filho) no Django.
- **`cert-manager/`**: Aplicação web desenvolvida em Flask e Gunicorn, equipada com cache em memória, busca recursiva ultrarrápida e **interface gráfica interativa para upload, importação e validação automática do certificado digital e senha**.
- **Cadeia ICP-Brasil (`*.crt`)**: Conjunto de certificados públicos das Autoridades Certificadoras para validação criptográfica.

---

## 📋 Pré-requisitos
- Servidor Linux (Ubuntu/Debian) com **Docker** e **Docker Compose** instalados.
- Partilha SMB (TrueNAS) montada localmente no host.
- Certificado digital A1 (ficheiro `.pfx` ou `.p12` e a respetiva senha).

---

## 🚀 Guia de Instalação Passo a Passo (Para Dummies)

### Passo 1: Posicionar-se na pasta do projeto
No terminal do seu servidor, aceda ao diretório de instalação:
```bash
cd /opt/paperless
```

### Passo 2: Configurar as Variáveis de Ambiente
1. Copie o ficheiro de exemplo para criar o seu `.env`:
   ```bash
   cp .env.example .env
   ```
2. Edite o ficheiro `.env` e preencha as credenciais da base de dados e parâmetros gerais:
   ```bash
   nano .env
   ```

### Passo 3: Subir a Infraestrutura com o Docker Compose
Inicie os serviços do ecossistema em segundo plano:
```bash
docker compose up -d --build
```

### Passo 4: Validar a Execução dos Contentores
1. Verifique se todos os contentores estão ativos e operacionais:
   ```bash
   docker ps
   ```
2. Confirme que o contentor `cert-manager` está em execução na porta `8001`.

### Passo 5: Importação e Validação do Certificado via Interface Gráfica
> **Nota Importante:** Não é necessário colocar arquivos de certificado manualmente no servidor. Todo o processo de configuração, upload e validação é feito de forma segura e guiada pela interface web.

1. Abra o navegador e aceda ao painel web:
   `http://IP_DO_SERVIDOR:8001`
2. Efetue o login com as credenciais configuradas.
3. Navegue até à secção de **Gestão de Certificados / Configuração**.
4. Faça o **upload do ficheiro de certificado digital A1 (`.pfx` / `.p12`)** diretamente pela interface.
5. Introduza a **senha** do certificado no campo correspondente.
6. Clique no botão de **Validar / Importar**. O sistema fará a leitura automática, validará a cadeia ICP-Brasil, testará a chave privada e gravará o certificado de forma segura no volume persistente do gestor.

---

## 🛠️ Manutenção e Comandos Úteis

- **Ver os logs de erro da assinatura em tempo real:**
  ```bash
  docker logs paperless-webserver-1 --tail 100 -f
  ```
- **Reiniciar apenas o painel de certificados:**
  ```bash
  docker compose up -d --force-recreate cert-manager
  ```
- **Atualizar o repositório local com o Git:**
  ```bash
  git add .
  git commit -m "chore: atualiza configuracoes ou scripts"
  git push origin main
