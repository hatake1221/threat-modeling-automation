"""
Motor de Modelagem de Ameaças STRIDE utilizando Ollama e Qwen 14B.
Gera análises rigorosas de segurança, matrizes STRIDE e relatórios AppSec em Markdown.
Saída de diagrama segue o padrão michenriksen/drawio-threatmodeling.
"""

import json
import os
import re
import urllib.request
import urllib.error
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from src.config import Config
from src.drawio_engine import DFDModel, DrawioEngine


# ---------------------------------------------------------------------------
# Templates de tabelas no padrão EXATO do michenriksen/drawio-threatmodeling
# ---------------------------------------------------------------------------
_TA_ROW_TEMPLATE = (
    '<tr><td style="border: 1px solid #b85450; padding: 4px 6px;">{id}</td>'
    '<td style="border: 1px solid #b85450; padding: 4px 6px;">{description}</td></tr>'
)
_ASSET_ROW_TEMPLATE = (
    '<tr><td style="border: 1px solid #d6b656; padding: 4px 6px;">{id}</td>'
    '<td style="border: 1px solid #d6b656; padding: 4px 6px;">{description}</td></tr>'
)
_SC_ROW_TEMPLATE = (
    '<tr><td style="border: 1px solid #82b366; padding: 4px 6px;">{id}</td>'
    '<td style="border: 1px solid #82b366; padding: 4px 6px;">{description}</td></tr>'
)

MICHENRIKSEN_SYSTEM_CONTEXT = """
Você é um Principal Application Security Engineer especialista em Threat Modeling segundo a metodologia STRIDE e o padrão michenriksen/drawio-threatmodeling.

== PADRÃO DE SAÍDA OBRIGATÓRIO ==
Você DEVE sempre retornar um JSON com as seguintes seções:

1. "threat_actors" — Lista de atores de ameaça identificados (formato michenriksen):
   [{"id": "TA01", "description": "Nome e descrição do ator (ex: Atacante Externo / Insider malicioso)", "componentes": ["API Gateway"]}]

2. "assets" — Lista de ativos críticos que precisam de proteção (formato michenriksen):
   [{"id": "A01", "description": "Nome e descrição do ativo (ex: Token JWT / Dados PII do cliente)", "componentes": ["PostgreSQL DB", "Auth Service"]}]

3. "security_controls" — Controles de segurança recomendados (formato michenriksen):
   [{"id": "C01", "description": "Nome e descrição do controle (ex: mTLS entre microsserviços)", "componentes": ["API Gateway", "Payment Service"]}]

4. "matriz_de_ameacas" — Ameaças STRIDE identificadas
5. "resumo_executivo" — Visão geral da postura de segurança
6. "estatisticas" — Contadores por severidade

IDs OBRIGATÓRIOS:
- Threat Actors: TA01, TA02, TA03 ...
- Assets: A01, A02, A03 ...
- Security Controls: C01, C02, C03 ...

Você DEVE responder EXCLUSIVAMENTE em formato JSON válido, sem qualquer texto fora do JSON.
"""


class ThreatAnalyzer:
    """Orquestra a análise STRIDE via Ollama com o modelo Qwen 14B."""

    def __init__(self, ollama_url: Optional[str] = None, model: Optional[str] = None):
        self.ollama_url = (ollama_url or Config.OLLAMA_URL).rstrip("/")
        self.model = model or Config.OLLAMA_MODEL

    def is_ollama_available(self) -> Tuple[bool, str]:
        """Testa se o serviço Ollama e o modelo estão disponíveis."""
        try:
            req = urllib.request.Request(f"{self.ollama_url}/api/tags")
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                models = [m.get("name", "") for m in data.get("models", [])]
                if self.model in models or any(self.model in m for m in models):
                    return True, f"Ollama conectado com sucesso! Modelo '{self.model}' ativo."
                return True, f"Ollama online, mas modelo '{self.model}' não encontrado. Disponíveis: {models}"
        except Exception as e:
            return False, f"Falha ao conectar no Ollama em {self.ollama_url}: {e}"

    def _call_ollama(self, prompt: str, system_prompt: Optional[str] = None) -> str:
        """Executa chamada HTTP síncrona para a API do Ollama com formato JSON."""
        url = f"{self.ollama_url}/api/generate"
        payload = {
            "model": self.model,
            "prompt": prompt,
            "stream": True,
            "format": "json",
            "options": {
                "temperature": 0.2,  # Baixa temperatura para precisão em segurança
                "top_p": 0.9,
                "num_predict": 2400,
            },
        }
        if system_prompt:
            payload["system"] = system_prompt

        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})

        try:
            tokens = []
            # Lê continuamente linha a linha (streaming evita qualquer timeout HTTP de socket ocioso)
            with urllib.request.urlopen(req, timeout=300) as response:
                for line in response:
                    if line:
                        chunk = json.loads(line.decode("utf-8"))
                        token = chunk.get("response", "")
                        tokens.append(token)
                        if chunk.get("done"):
                            break
            return "".join(tokens)
        except urllib.error.URLError as e:
            raise ConnectionError(f"Erro ao comunicar com Ollama ({self.ollama_url}): {e}")

    def analyze_dfd(self, dfd_model: DFDModel) -> Dict[str, Any]:
        """Realiza análise STRIDE em um modelo DFD extraído do Draw.io."""
        dfd_summary = dfd_model.summary_for_llm()

        system_prompt = MICHENRIKSEN_SYSTEM_CONTEXT

        user_prompt = f"""
Analise o seguinte diagrama de arquitetura e fluxo de dados (DFD) e gere uma análise completa de Threat Modeling no padrão michenriksen/drawio-threatmodeling:

{dfd_summary}

== REGRAS OBRIGATÓRIAS ==
1. Identifique de 3 a 5 Threat Actors (TA01, TA02...) — atores humanos ou sistemas que podem abusar da arquitetura.
2. Identifique de 5 a 8 Assets (A01, A02...) — dados ou componentes críticos que precisam ser protegidos.
3. Identifique de 5 a 8 Security Controls (C01, C02...) — controles de segurança recomendados para mitigar os riscos.
4. Analise de 6 a 8 ameaças STRIDE priorizando fluxos que cruzam fronteiras de confiança.
5. Cada ameaça deve ter: id, componente, categoria_stride, ameaca, severidade (Crítica/Alta/Média/Baixa), impacto, mitigacao, owasp_cwe.

Estrutura JSON OBRIGATÓRIA (responda SOMENTE este JSON, sem texto adicional):
{{
  "resumo_executivo": "Visão geral da postura de segurança",
  "estatisticas": {{
    "total_ameacas": 0,
    "criticas": 0,
    "altas": 0,
    "medias": 0,
    "baixas": 0
  }},
  "threat_actors": [
    {{"id": "TA01", "description": "Atacante Externo — ator não autenticado tentando acessar APIs públicas", "componentes": ["API Gateway"]}}
  ],
  "assets": [
    {{"id": "A01", "description": "Credenciais de Usuário — senhas e tokens de sessão armazenados no banco", "componentes": ["Auth Service", "PostgreSQL DB"]}}
  ],
  "security_controls": [
    {{"id": "C01", "description": "Autenticação JWT com expiração curta e rotação de refresh token", "componentes": ["API Gateway", "Auth Service"]}}
  ],
  "matriz_de_ameacas": [
    {{
      "id": "THR-001",
      "componente": "Nome do Componente ou Fluxo",
      "categoria_stride": "Spoofing",
      "ameaca": "Descrição detalhada do vetor de ataque",
      "severidade": "Alta",
      "impacto": "Impacto no negócio e no sistema",
      "mitigacao": "Mitigação técnica concreta",
      "owasp_cwe": "CWE-287 / OWASP A07:2021"
    }}
  ]
}}
"""

        raw_json = self._call_ollama(user_prompt, system_prompt)
        parsed = self._extract_json(raw_json)

        # Garante que threat_actors, assets e security_controls existam e tenham IDs padronizados (TA01, A01, C01)
        if not parsed.get("threat_actors"):
            parsed["threat_actors"] = [
                {"id": "TA01", "description": "Atacante Externo — acesso não autorizado via internet"},
                {"id": "TA02", "description": "Insider malicioso — usuário interno com privilégios excessivos"},
            ]
        if not parsed.get("assets"):
            parsed["assets"] = [
                {"id": "A01", "description": "Dados de autenticação (credenciais e tokens)"},
                {"id": "A02", "description": "Dados pessoais dos usuários (PII)"},
            ]
        if not parsed.get("security_controls"):
            parsed["security_controls"] = [
                {"id": "C01", "description": "Autenticação multifator (MFA) em todos os pontos de entrada"},
                {"id": "C02", "description": "Criptografia em trânsito (TLS 1.3) e em repouso (AES-256)"},
            ]

        for idx, item in enumerate(parsed["threat_actors"], start=1):
            if not re.match(r"^TA\d{2,}$", str(item.get("id", "")).upper()):
                item["id"] = f"TA{idx:02d}"
            else:
                item["id"] = str(item["id"]).upper()

        for idx, item in enumerate(parsed["assets"], start=1):
            if not re.match(r"^A\d{2,}$", str(item.get("id", "")).upper()):
                item["id"] = f"A{idx:02d}"
            else:
                item["id"] = str(item["id"]).upper()

        for idx, item in enumerate(parsed["security_controls"], start=1):
            if not re.match(r"^C\d{2,}$", str(item.get("id", "")).upper()):
                item["id"] = f"C{idx:02d}"
            else:
                item["id"] = str(item["id"]).upper()

        # Atualiza contadores de estatísticas
        threats = parsed.get("matriz_de_ameacas", [])
        stats = {
            "total_ameacas": len(threats),
            "criticas": sum(1 for t in threats if t.get("severidade") == "Crítica"),
            "altas": sum(1 for t in threats if t.get("severidade") == "Alta"),
            "medias": sum(1 for t in threats if t.get("severidade") == "Média"),
            "baixas": sum(1 for t in threats if t.get("severidade") == "Baixa"),
        }
        parsed["estatisticas"] = stats

        return parsed

    def generate_dfd_from_story(self, story_text: str) -> Dict[str, Any]:
        """A partir de uma história de usuário ou especificação Jira, o Qwen gera a topologia DFD."""
        system_prompt = (
            "Você é um Arquiteto de Software e Segurança. "
            "Converta a descrição funcional ou técnica de uma história de usuário em um Data Flow Diagram (DFD) formal. "
            "Você DEVE responder EXCLUSIVAMENTE em formato JSON válido."
        )

        user_prompt = f"""
A partir da seguinte história de usuário / especificação técnica, decomponha a arquitetura em componentes DFD, fronteiras de confiança e fluxos de dados:

--- Descrição da História ---
{story_text}
-----------------------------

Gere uma topologia DFD contendo:
1. Fronteiras de Confiança (ex: Internet, API Gateway/DMZ, Rede Interna / Nuvem, Banco de Dados).
2. Entidades Externas (Atores, Clientes, Usuários, Terceiros).
3. Processos (Serviços, APIs, Funções, Workers).
4. Armazéns de Dados (Bancos SQL/NoSQL, Caches Redis, Buckets S3, Filas RabbitMQ).
5. Fluxos de Dados conectando os elementos com o protocolo/ação (ex: HTTPS POST /login, SQL Select, etc.).

Estrutura JSON esperada:
{{
  "title": "Nome da Arquitetura / Funcionalidade",
  "boundaries": [
    {{"id": "b1", "name": "Zona Externa (Internet)"}},
    {{"id": "b2", "name": "Rede Privada (Data Center / Cloud)"}}
  ],
  "components": [
    {{"id": "c1", "name": "Usuário Web", "type": "External Entity", "boundary_id": "b1"}},
    {{"id": "c2", "name": "API Gateway", "type": "Process", "boundary_id": "b2"}},
    {{"id": "c3", "name": "PostgreSQL", "type": "Data Store", "boundary_id": "b2"}}
  ],
  "flows": [
    {{"id": "f1", "source": "c1", "target": "c2", "label": "HTTPS REST"}},
    {{"id": "f2", "source": "c2", "target": "c3", "label": "TCP / SQL"}}
  ]
}}
"""

        raw_json = self._call_ollama(user_prompt, system_prompt)
        return self._extract_json(raw_json)

    def generate_markdown_report(
        self,
        analysis_result: Dict[str, Any],
        source_name: str = "Diagrama DFD",
        dfd_model: Optional[DFDModel] = None,
    ) -> str:
        """Gera um relatório completo de modelagem de ameaças no padrão docs/matriz_stride.md."""
        now_str = datetime.now().strftime("%d/%m/%Y %H:%M")
        resumo = analysis_result.get("resumo_executivo", "Análise de segurança realizada via automação.")
        stats = analysis_result.get("estatisticas", {})
        threats = analysis_result.get("matriz_de_ameacas", [])
        threat_actors = analysis_result.get("threat_actors", [])
        assets = analysis_result.get("assets", [])
        security_controls = analysis_result.get("security_controls", [])

        md = []
        md.append(f"# Relatório de Modelagem de Ameaças STRIDE")
        md.append(f"**Origem:** `{source_name}`  ")
        md.append(f"**Data da Análise:** {now_str}  ")
        md.append(f"**Motor de IA:** Ollama (`{self.model}`)  ")
        md.append(f"**Padrão:** michenriksen/drawio-threatmodeling + Microsoft STRIDE  \n")

        md.append("## 1. Resumo Executivo")
        md.append(f"{resumo}\n")

        md.append("### Indicadores de Risco:")
        md.append(f"- **Total de Ameaças Mapeadas:** {stats.get('total_ameacas', len(threats))}")
        md.append(f"- 🔴 **Críticas:** {stats.get('criticas', 0)}")
        md.append(f"- 🟠 **Altas:** {stats.get('altas', 0)}")
        md.append(f"- 🟡 **Médias:** {stats.get('medias', 0)}")
        md.append(f"- 🟢 **Baixas:** {stats.get('baixas', 0)}\n")

        if threat_actors:
            md.append("## 2. Threat Actors Identificados")
            md.append("| ID | Descrição |")
            md.append("| :--- | :--- |")
            for ta in threat_actors:
                md.append(f"| **{ta.get('id', 'TA?')}** | {ta.get('description', '')} |")
            md.append("")

        if assets:
            md.append("## 3. Ativos Críticos (Assets)")
            md.append("| ID | Descrição |")
            md.append("| :--- | :--- |")
            for a in assets:
                md.append(f"| **{a.get('id', 'A?')}** | {a.get('description', '')} |")
            md.append("")

        if security_controls:
            md.append("## 4. Controles de Segurança Recomendados")
            md.append("| ID | Controle |")
            md.append("| :--- | :--- |")
            for sc in security_controls:
                md.append(f"| **{sc.get('id', 'C?')}** | {sc.get('description', '')} |")
            md.append("")

        if dfd_model:
            md.append("## 5. Topologia Analisada (DFD)")
            md.append(dfd_model.summary_for_llm())
            md.append("\n")

        md.append("## 6. Matriz Completa de Ameaças e Mitigações (STRIDE)")
        md.append(
            "| ID | Componente | Categoria STRIDE | Severidade | Ameaça / Cenário | Mitigação Recomendada | Referência |"
        )
        md.append("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |")

        for t in threats:
            tid = t.get("id", "THR")
            comp = t.get("componente", "")
            cat = t.get("categoria_stride", "")
            sev = t.get("severidade", "")
            threat_desc = t.get("ameaca", "").replace("\n", " ")
            mitigation = t.get("mitigacao", "").replace("\n", " ")
            ref = t.get("owasp_cwe", "-")

            md.append(f"| **{tid}** | `{comp}` | **{cat}** | `{sev}` | {threat_desc} | {mitigation} | {ref} |")

        md.append("\n## 7. Recomendações e Próximos Passos")
        md.append("1. **Backlog de Segurança (Jira):** Criar issues/tarefas técnicas vinculadas para as ameaças de severidade Crítica e Alta.")
        md.append("2. **Validação em Arquitetura:** Rever fluxos que cruzam fronteiras de confiança e garantir autenticação mútua (mTLS) ou tokens com curta expiração.")
        md.append("3. **Testes de Segurança (SAST/DAST):** Implementar verificações automatizadas de integridade e auditoria em CI/CD.")

        return "\n".join(md)

    def save_report_to_docs(self, markdown_content: str, filename_prefix: str = "relatorio_stride") -> Path:
        """Salva o relatório Markdown no diretório docs/ do projeto."""
        Config.DOCS_DIR.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        report_file = Config.DOCS_DIR / f"{filename_prefix}_{timestamp}.md"
        with open(report_file, "w", encoding="utf-8") as f:
            f.write(markdown_content)
        return report_file

    def _extract_json(self, text: str) -> Dict[str, Any]:
        """Extrai e valida JSON retornado pelo modelo LLM."""
        text = text.strip()
        # Remove blocos markdown ```json ... ``` se presentes
        if "```" in text:
            match = re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", text)
            if match:
                text = match.group(1).strip()

        try:
            return json.loads(text)
        except json.JSONDecodeError:
            # Fallback: tenta localizar primeira { e última }
            start = text.find("{")
            end = text.rfind("}")
            if start != -1 and end != -1 and end > start:
                try:
                    return json.loads(text[start : end + 1])
                except Exception:
                    pass
            raise ValueError(f"Não foi possível converter a resposta do modelo em JSON válido: {text[:200]}...")
