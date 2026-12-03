"""
Ponto de Entrada Principal - Threat Modeling Automation Studio.
Inicia o painel Web ou a CLI dependendo dos argumentos.
"""

import sys
from pathlib import Path

# Adiciona raiz ao sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent))

from threat_cli import main as cli_main
from src.web_app import start_server

if __name__ == "__main__":
    # Se nenhum argumento for passado ou --ui for passado, inicia o servidor Web interativo
    if len(sys.argv) == 1 or "--ui" in sys.argv or "-u" in sys.argv:
        port = 8080
        for i, arg in enumerate(sys.argv):
            if arg in ("--port", "-p") and i + 1 < len(sys.argv):
                try:
                    port = int(sys.argv[i + 1])
                except ValueError:
                    pass
        start_server(port)
    else:
        cli_main()
