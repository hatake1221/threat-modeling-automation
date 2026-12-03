"""
Configurações da Automação de Modelagem de Ameaças (STRIDE + Ollama + Draw.io + Jira).
"""

import os
from pathlib import Path

# Raiz do projeto
BASE_DIR = Path(__file__).resolve().parent.parent

# Carregamento simplificado de variáveis de ambiente sem dependência obrigatória
def load_dotenv(env_path: Path):
    if not env_path.exists():
        return
    try:
        with open(env_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k not in os.environ:
                    os.environ[k] = v
    except Exception as e:
        print(f"[Aviso] Falha ao ler .env: {e}")

# Tenta carregar .env da raiz do projeto
load_dotenv(BASE_DIR / ".env")

class Config:
    PROJECT_ROOT: Path = BASE_DIR
    DIAGRAMS_DIR: Path = BASE_DIR / "diagrams"
    DOCS_DIR: Path = BASE_DIR / "docs"

    # Ollama
    OLLAMA_URL: str = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434")
    OLLAMA_MODEL: str = os.getenv("OLLAMA_MODEL", "qwen2.5-coder:14b")
    OLLAMA_TIMEOUT: int = int(os.getenv("OLLAMA_TIMEOUT", "180"))

    # Jira Atlassian
    JIRA_URL: str = os.getenv("JIRA_URL", "").rstrip("/")
    JIRA_EMAIL: str = os.getenv("JIRA_EMAIL", "")
    JIRA_API_TOKEN: str = os.getenv("JIRA_API_TOKEN", "")
    JIRA_PROJECT_KEY: str = os.getenv("JIRA_PROJECT_KEY", "SEC")
    JIRA_ISSUE_TYPE: str = os.getenv("JIRA_ISSUE_TYPE", "Task")
    JIRA_DRY_RUN: bool = os.getenv("JIRA_DRY_RUN", "true").lower() in ("true", "1", "yes")

    # Draw.io Threat Modeling
    DRAWIO_LIB_DIR: Path = BASE_DIR / "diagrams" / "drawio-threatmodeling-master" / "drawio-threatmodeling-master"

    @classmethod
    def is_jira_configured(cls) -> bool:
        return bool(cls.JIRA_URL and cls.JIRA_EMAIL and cls.JIRA_API_TOKEN)
