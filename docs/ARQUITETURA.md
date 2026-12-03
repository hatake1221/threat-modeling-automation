# Arquitetura e Documentação Técnica

Este documento detalha o funcionamento interno do **Threat Modeling Automation Studio**, seus módulos, contratos de dados e endpoints HTTP.

---

## 1. Visão Geral do Pipeline

```text
  [.drawio / .xml]  ──►  DrawioEngine.parse_content()
                                │
                                ▼ (DFDModel: nós, fronteiras, fluxos)
                         ThreatAnalyzer.analyze_dfd()
                                │  (Ollama /api/generate com stream=true)
                                ▼
                     JSON Estruturado (michenriksen + STRIDE)
                      ├── threat_actors     (TA01...)
                      ├── assets            (A01...)
                      ├── security_controls (C01...)
                      └── matriz_de_ameacas (THR-001...)
                                │
          ┌─────────────────────┼─────────────────────┐
          ▼                     ▼                     ▼
  DrawioEngine.          ThreatAnalyzer.        JiraClient.
  annotate_diagram_      generate_markdown_     sync_threat_matrix_
  with_threats()         report()               to_jira()
          │                     │                     │
          ▼                     ▼                     ▼
   [*_anotado.drawio]      [docs/*.md]        [Comentário + Subtasks]
```

---

## 2. Módulos (`src/`)

### `src/config.py`
- Resolve `BASE_DIR` dinamicamente via `Path(__file__).resolve().parent.parent` (sem caminhos fixos de máquina).
- Carrega variáveis do arquivo `.env` na raiz do projeto sem exigir `python-dotenv`.
- Expõe a classe `Config` com diretórios (`DIAGRAMS_DIR`, `DOCS_DIR`, `DRAWIO_LIB_DIR`) e parâmetros do Ollama e Jira.

### `src/drawio_engine.py`
Responsável por ler, gerar e anotar arquivos compatíveis com Draw.io e `michenriksen/drawio-threatmodeling`:
- **`decompress_xml(raw_data)`**: detecta `<mxGraphModel>` direto ou conteúdo comprimido em `base64` + `zlib` (`-15`) + URL encoding dentro de `<diagram>`.
- **`parse_content(content)`**:
  - Suporta tanto `<mxCell>` diretos quanto `<UserObject label=...><mxCell .../></UserObject>`.
  - Detecta **Trust Boundaries** por estilo tracejado (`dashed=1` com cores de fronteira / `fillColor=none`), `shape=requiredInterface`, containers `swimlane` ou palavras-chave no rótulo.
  - Resolve coordenadas absolutas quando componentes estão dentro de *swimlanes* (`parent != "1"`).
  - Classifica nós em `External Entity`, `Process` ou `Data Store` e marca fluxos que cruzam fronteiras (`crosses_boundary=True`).
- **`generate_dfd_xml(dfd_data)`**: gera XML Draw.io a partir de uma topologia JSON (limpo, com `mxGeometry.set("as", "geometry")`).
- **`annotate_diagram_with_threats(original_xml, analysis_result)`**:
  - Aceita o dicionário completo da análise (ou uma lista de ameaças por retrocompatibilidade).
  - Calcula a caixa envolvente global do diagrama e insere abaixo dele as tabelas estilizadas no padrão `michenriksen`:
    - **Threat Actors** (`#b85450` / `#f8cecc`)
    - **Assets** (`#d6b656` / `#fff2cc`)
    - **Security Controls** (`#82b366` / `#d5e8d4`)
    - **STRIDE Threats & Mitigations** (`#9673a6` / `#e1d5e7`)
  - Insere labels `<UserObject label="<b>TA01</b>">` / `A01` / `C01` e badges de contagem `⚠ N` nos componentes correspondentes, respeitando coordenadas absolutas de *swimlanes*.

### `src/threat_analyzer.py`
- Comunica-se com a API REST do Ollama (`/api/tags` e `/api/generate`) usando `urllib.request` com `stream=True` e `format="json"`.
- Utiliza o *system prompt* `MICHENRIKSEN_SYSTEM_CONTEXT` para garantir que o `qwen2.5-coder:14b` sempre devolva `threat_actors`, `assets`, `security_controls` e `matriz_de_ameacas`.
- Aplica normalização de IDs (`TA01`, `A01`, `C01`) e fallback caso alguma seção venha vazia.
- Gera relatórios formatados em Markdown (`generate_markdown_report`) e salva em `docs/`.

### `src/jira_client.py`
- Integração com Atlassian Jira REST API v2 (`/rest/api/2/myself`, `/issue/{key}`, `/issue/{key}/comment`, `/issue`, `/issue/{key}/attachments`) usando Basic Auth (`email:api_token`).
- Quando `JIRA_DRY_RUN=true` ou sem credenciais configuradas, opera automaticamente em **Modo Simulação** (sem requisições externas).

### `src/web_app.py`
- Servidor HTTP local baseado em `socketserver.ThreadingTCPServer` (permite múltiplas requisições simultâneas sem travar a interface durante chamadas longas ao Ollama).
- Interface web single-file (HTML + CSS + JS vanilla, sem build step ou dependências externas).

---

## 3. Contrato JSON Esperado do Modelo LLM (`analyze_dfd`)

```json
{
  "resumo_executivo": "Visão geral da postura de segurança",
  "estatisticas": {
    "total_ameacas": 6,
    "criticas": 1,
    "altas": 3,
    "medias": 2,
    "baixas": 0
  },
  "threat_actors": [
    {
      "id": "TA01",
      "description": "Atacante Externo tentando acesso não autorizado",
      "componentes": ["API Gateway"]
    }
  ],
  "assets": [
    {
      "id": "A01",
      "description": "Credenciais e tokens JWT",
      "componentes": ["Auth Service", "PostgreSQL DB"]
    }
  ],
  "security_controls": [
    {
      "id": "C01",
      "description": "Validação JWT com expiração curta e TLS 1.3",
      "componentes": ["API Gateway", "Auth Service"]
    }
  ],
  "matriz_de_ameacas": [
    {
      "id": "THR-001",
      "componente": "API Gateway",
      "categoria_stride": "Spoofing",
      "ameaca": "Falsificação de token JWT",
      "severidade": "Alta",
      "impacto": "Acesso indevido a rotas protegidas",
      "mitigacao": "Validar assinatura assimétrica, iss, aud e expiração curta",
      "owasp_cwe": "CWE-287 / OWASP A07:2021"
    }
  ]
}
```

---

## 4. Endpoints da API Local (`web_app.py`)

| Método | Rota | Descrição |
| :--- | :--- | :--- |
| `GET` | `/` | Interface Web do Threat Modeling Studio |
| `GET` | `/api/status` | Status de conexão com Ollama e Jira |
| `GET` | `/api/diagrams` | Lista arquivos `.drawio` e `.xml` em `diagrams/` |
| `GET` | `/api/diagram-content?file=...` | Retorna o XML de um diagrama selecionado |
| `GET` | `/api/jira-issue?key=...` | Busca resumo/descrição de uma issue do Jira |
| `GET` | `/api/reports` | Lista relatórios `.md` salvos em `docs/` |
| `GET` | `/api/report-download?file=...` | Download de um relatório Markdown |
| `POST` | `/api/parse-preview` | Extrai nós, fronteiras e fluxos de um XML |
| `POST` | `/api/analyze-stride` | Executa análise STRIDE via Ollama e retorna JSON |
| `POST` | `/api/export-annotated` | Gera e devolve `.drawio` anotado no padrão `michenriksen` |
| `POST` | `/api/save-report` | Salva relatório Markdown em `docs/` |
| `POST` | `/api/sync-jira` | Publica comentário, cria subtarefas e anexa `.drawio` |
| `POST` | `/api/generate-from-story` | Gera `.drawio` a partir de texto e já executa STRIDE |
| `POST` | `/api/save-config` | Atualiza `.env` e recarrega `Config` em runtime |
