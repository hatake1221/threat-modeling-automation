"""
Cliente de Integração com Jira Atlassian (REST API v2 / v3).
Permite ler histórias/requisitos, criar sub-tarefas de ameaças e anexar relatórios/diagramas Draw.io.
"""

import base64
import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from src.config import Config


class JiraClient:
    """Gerencia a integração e sincronização com o Atlassian Jira."""

    def __init__(
        self,
        jira_url: Optional[str] = None,
        email: Optional[str] = None,
        api_token: Optional[str] = None,
        project_key: Optional[str] = None,
        dry_run: Optional[bool] = None,
    ):
        self.jira_url = (jira_url or Config.JIRA_URL).rstrip("/")
        self.email = email or Config.JIRA_EMAIL
        self.api_token = api_token or Config.JIRA_API_TOKEN
        self.project_key = project_key or Config.JIRA_PROJECT_KEY
        self.dry_run = dry_run if dry_run is not None else Config.JIRA_DRY_RUN

        # Se não há credenciais configuradas, ativa automaticamente modo simulação/dry-run
        if not (self.jira_url and self.email and self.api_token):
            self.dry_run = True

    def _get_headers(self) -> Dict[str, str]:
        auth_str = f"{self.email}:{self.api_token}"
        encoded_auth = base64.b64encode(auth_str.encode("utf-8")).decode("utf-8")
        return {
            "Authorization": f"Basic {encoded_auth}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    def test_connection(self) -> Tuple[bool, str]:
        """Testa se as credenciais do Jira são válidas e acessíveis."""
        if self.dry_run and not (self.jira_url and self.email and self.api_token):
            return True, "[Modo Simulação Ativo] Credenciais do Jira não configuradas. Simulação pronta para uso!"

        try:
            url = f"{self.jira_url}/rest/api/2/myself"
            req = urllib.request.Request(url, headers=self._get_headers())
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                display_name = data.get("displayName", self.email)
                return True, f"Jira conectado com sucesso! Autenticado como: {display_name}"
        except Exception as e:
            return False, f"Falha na conexão com Jira ({self.jira_url}): {e}"

    def get_issue(self, issue_key: str) -> Dict[str, Any]:
        """Obtém resumo e descrição de uma história de usuário ou tarefa no Jira."""
        if self.dry_run:
            print(f"[Jira Dry-Run] Simulando leitura da issue {issue_key}...")
            return {
                "key": issue_key,
                "summary": "Implementação do Fluxo de Pagamentos e Checkout Pix",
                "description": (
                    "Como cliente, quero realizar pagamentos via Pix no checkout para concluir compras instantaneamente.\n\n"
                    "Critérios de Aceite:\n"
                    "1. O cliente envia pedido pelo Web App para o API Gateway via HTTPS.\n"
                    "2. O API Gateway valida autenticação JWT e repassa para o Payments API.\n"
                    "3. O Payments API se comunica com o Banco Central/Parceiro Pix e grava transação no PostgreSQL.\n"
                    "4. Logs de auditoria devem ser persistidos no serviço de Logs."
                ),
                "status": "In Progress",
            }

        url = f"{self.jira_url}/rest/api/2/issue/{issue_key}"
        req = urllib.request.Request(url, headers=self._get_headers())
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                fields = data.get("fields", {})
                desc = fields.get("description", "")
                if isinstance(desc, dict):
                    # Se vier em formato ADF (Atlassian Document Format)
                    desc = self._adf_to_text(desc)
                return {
                    "key": data.get("key"),
                    "summary": fields.get("summary", ""),
                    "description": desc or "",
                    "status": fields.get("status", {}).get("name", "Unknown"),
                }
        except urllib.error.URLError as e:
            raise ConnectionError(f"Erro ao buscar issue {issue_key} no Jira: {e}")

    def add_comment(self, issue_key: str, comment_text: str) -> Dict[str, Any]:
        """Adiciona um comentário no Jira com o relatório de modelagem de ameaças."""
        if self.dry_run:
            print(f"[Jira Dry-Run] Comentário adicionado com sucesso na issue {issue_key} (Simulado).")
            return {"id": "sim-comment-1", "issue_key": issue_key, "status": "Simulated"}

        url = f"{self.jira_url}/rest/api/2/issue/{issue_key}/comment"
        payload = {"body": comment_text}
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=self._get_headers())

        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def create_threat_subtask(self, parent_key: str, threat: dict) -> Dict[str, Any]:
        """Cria uma sub-tarefa no Jira para uma ameaça STRIDE identificada."""
        cat = threat.get("categoria_stride", "STRIDE")
        comp = threat.get("componente", "Geral")
        threat_title = threat.get("ameaca", "Ameaça de Segurança")
        summary = f"[STRIDE:{cat}] {comp} - {threat_title}"[:120]

        severity = threat.get("severidade", "Média")
        priority_map = {
            "Crítica": "Highest",
            "Alta": "High",
            "Média": "Medium",
            "Baixa": "Low",
        }
        jira_priority = priority_map.get(severity, "Medium")

        description = (
            f"*Ameaça STRIDE:* {cat}\n"
            f"*Componente Afetado:* {comp}\n"
            f"*Severidade:* {severity}\n"
            f"*Descrição do Ataque:* {threat.get('ameaca')}\n"
            f"*Impacto:* {threat.get('impacto', 'N/A')}\n"
            f"*Mitigação Recomendada:* {threat.get('mitigacao', 'N/A')}\n"
            f"*Referência:* {threat.get('owasp_cwe', 'N/A')}\n"
        )

        if self.dry_run:
            sim_id = f"{self.project_key}-SIM-{abs(hash(summary)) % 1000}"
            print(f"[Jira Dry-Run] Sub-tarefa criada: {sim_id} | {summary}")
            return {"key": sim_id, "summary": summary, "status": "Simulated"}

        url = f"{self.jira_url}/rest/api/2/issue"
        payload = {
            "fields": {
                "project": {"key": self.project_key},
                "parent": {"key": parent_key},
                "summary": summary,
                "description": description,
                "issuetype": {"name": "Sub-task"},
                "priority": {"name": jira_priority},
            }
        }
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=self._get_headers())

        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            err_msg = e.read().decode("utf-8")
            raise RuntimeError(f"Erro ao criar sub-tarefa no Jira ({e.code}): {err_msg}")

    def sync_threat_matrix_to_jira(
        self,
        issue_key: str,
        threat_matrix: List[dict],
        executive_summary: str,
        create_subtasks_for_high_severity: bool = True,
    ) -> Dict[str, Any]:
        """Sincroniza a matriz completa com o Jira: posta comentário tabular e cria sub-tarefas para riscos altos."""
        # 1. Monta comentário em sintaxe nativa do Jira
        comment_lines = [
            f"h2. 🛡️ Relatório de Modelagem de Ameaças STRIDE (Ollama Qwen 14B)",
            f"{executive_summary}\n",
            "|| ID || Categoria || Componente || Severidade || Ameaça || Mitigação ||",
        ]

        for t in threat_matrix:
            tid = t.get("id", "THR")
            cat = t.get("categoria_stride", "")
            comp = t.get("componente", "")
            sev = t.get("severidade", "")
            color = "red" if sev in ("Crítica", "Alta") else "green"
            sev_badge = f"{{color:{color}}}*{sev}*{{color}}"
            desc = t.get("ameaca", "").replace("\n", " ")
            mit = t.get("mitigacao", "").replace("\n", " ")
            comment_lines.append(f"| {tid} | *{cat}* | {comp} | {sev_badge} | {desc} | {mit} |")

        comment_body = "\n".join(comment_lines)
        self.add_comment(issue_key, comment_body)

        created_subtasks = []
        if create_subtasks_for_high_severity:
            for t in threat_matrix:
                if t.get("severidade") in ("Crítica", "Alta"):
                    subtask = self.create_threat_subtask(issue_key, t)
                    created_subtasks.append(subtask)

        return {
            "issue_key": issue_key,
            "comment_added": True,
            "subtasks_created": len(created_subtasks),
            "subtasks": created_subtasks,
        }

    def attach_file(self, issue_key: str, file_path: str) -> bool:
        """Faz upload de arquivo (ex: .drawio anotado) diretamente para o ticket do Jira."""
        if self.dry_run:
            print(f"[Jira Dry-Run] Arquivo '{Path(file_path).name}' anexado com sucesso na issue {issue_key} (Simulado).")
            return True

        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"Arquivo para anexo não encontrado: {file_path}")

        url = f"{self.jira_url}/rest/api/2/issue/{issue_key}/attachments"
        boundary = "----WebKitFormBoundary7MA4YWxkTrZu0gW"
        filename = path.name

        with open(path, "rb") as f:
            file_bytes = f.read()

        body = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n"
        ).encode("utf-8") + file_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")

        headers = self._get_headers()
        headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
        headers["X-Atlassian-Token"] = "no-check"

        req = urllib.request.Request(url, data=body, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status in (200, 201)
        except Exception as e:
            print(f"[Aviso] Falha ao enviar anexo para Jira: {e}")
            return False

    def _adf_to_text(self, adf_doc: dict) -> str:
        """Converte Atlassian Document Format (ADF) para texto simples."""
        texts = []
        def _extract(node):
            if isinstance(node, dict):
                if node.get("type") == "text":
                    texts.append(node.get("text", ""))
                for child in node.get("content", []):
                    _extract(child)
            elif isinstance(node, list):
                for item in node:
                    _extract(item)
        _extract(adf_doc)
        return " ".join(texts)
