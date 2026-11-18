#!/usr/bin/env bash
echo "[CERTIFICAÇÃO] Instalando dependências de assinatura digital ICP-Brasil..."
python3 -m pip install pyhanko[cryptography] requests
echo "[CERTIFICAÇÃO] Dependências instaladas com sucesso!"
