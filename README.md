# Automação de Assinatura PAdES / ICP-Brasil no Paperless-ngx

Este projeto automatiza a assinatura digital de documentos PDF consumidos pelo Paperless-ngx, mantendo a árvore de pastas espelhada do TrueNAS (SMB) e criando etiquetas hierárquicas (Pai/Filho) no Django.

## Estrutura
- `scripts/pre_consume.py`: Regista o caminho de origem do ficheiro antes do consumo.
- `scripts/post_consume.py`: Aplica a assinatura PAdES via `pyhanko`, normaliza com `qpdf`, gera o espelho em `/assinados` e gere as tags hierárquicas.
- `cert-manager/`: Painel web em Flask/Gunicorn para gestão e consulta de documentos assinados.
