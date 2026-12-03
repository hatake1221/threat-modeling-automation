"""
Painel Web Local de Modelagem de Ameaças (Zero Dependências Externas).
Interface interativa moderna para análise de diagramas Draw.io, execução do Qwen 14B e integração com Jira.
"""

import http.server
import json
import os
import socketserver
import urllib.parse
from pathlib import Path
from typing import Any, Dict

from src.config import Config
from src.drawio_engine import DrawioEngine
from src.jira_client import JiraClient
from src.threat_analyzer import ThreatAnalyzer

HTML_PAGE = """<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Threat Modeling Studio | Ollama + Qwen 14B + Draw.io + Jira</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;700&family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg: #0d1117;
            --surface: #161b22;
            --surface-hover: #21262d;
            --border: #30363d;
            --primary: #58a6ff;
            --primary-glow: rgba(88, 166, 255, 0.2);
            --danger: #f85149;
            --warning: #d29922;
            --success: #3fb950;
            --purple: #bc8cff;
            --text: #c9d1d9;
            --text-heading: #f0f6fc;
            --text-muted: #8b949e;
        }

        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
            background: var(--bg);
            color: var(--text);
            line-height: 1.5;
            min-height: 100vh;
        }

        /* Top Header */
        header {
            background: var(--surface);
            border-bottom: 1px solid var(--border);
            padding: 1rem 2rem;
            display: flex;
            justify-content: space-between;
            align-items: center;
            position: sticky;
            top: 0;
            z-index: 100;
        }
        .brand {
            display: flex;
            align-items: center;
            gap: 12px;
        }
        .brand-icon {
            font-size: 1.8rem;
            filter: drop-shadow(0 0 10px var(--primary-glow));
        }
        .brand-title {
            font-size: 1.2rem;
            font-weight: 700;
            color: var(--text-heading);
            letter-spacing: -0.5px;
        }
        .brand-sub {
            font-size: 0.8rem;
            color: var(--text-muted);
            font-family: 'JetBrains Mono', monospace;
        }

        .status-pills {
            display: flex;
            gap: 12px;
        }
        .pill {
            display: flex;
            align-items: center;
            gap: 6px;
            padding: 6px 12px;
            border-radius: 20px;
            font-size: 0.8rem;
            font-family: 'JetBrains Mono', monospace;
            background: var(--bg);
            border: 1px solid var(--border);
        }
        .pill-dot {
            width: 8px;
            height: 8px;
            border-radius: 50%;
            background: var(--success);
            box-shadow: 0 0 8px var(--success);
        }
        .pill-dot.warn { background: var(--warning); box-shadow: 0 0 8px var(--warning); }

        /* Main Container */
        .container {
            max-width: 1400px;
            margin: 0 auto;
            padding: 2rem;
        }

        /* Tabs */
        .tabs {
            display: flex;
            gap: 8px;
            border-bottom: 1px solid var(--border);
            margin-bottom: 2rem;
        }
        .tab-btn {
            background: none;
            border: none;
            color: var(--text-muted);
            padding: 10px 18px;
            font-size: 0.95rem;
            font-weight: 600;
            cursor: pointer;
            border-bottom: 2px solid transparent;
            transition: all 0.2s;
            display: flex;
            align-items: center;
            gap: 8px;
        }
        .tab-btn:hover { color: var(--text-heading); }
        .tab-btn.active {
            color: var(--primary);
            border-bottom-color: var(--primary);
        }

        /* Tab Content */
        .tab-pane { display: none; }
        .tab-pane.active { display: block; animation: fadeIn 0.3s ease; }

        @keyframes fadeIn {
            from { opacity: 0; transform: translateY(6px); }
            to { opacity: 1; transform: translateY(0); }
        }

        /* Cards & Grid */
        .grid-2 {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 20px;
        }
        .card {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: 1.5rem;
            margin-bottom: 1.5rem;
        }
        .card-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 1.2rem;
            padding-bottom: 0.8rem;
            border-bottom: 1px solid var(--border);
        }
        .card-title {
            font-size: 1.05rem;
            font-weight: 600;
            color: var(--text-heading);
            display: flex;
            align-items: center;
            gap: 8px;
        }

        /* Form elements */
        label {
            display: block;
            font-size: 0.85rem;
            font-weight: 600;
            margin-bottom: 6px;
            color: var(--text-heading);
        }
        select, input[type="text"], input[type="password"], textarea {
            width: 100%;
            background: var(--bg);
            border: 1px solid var(--border);
            border-radius: 6px;
            padding: 10px 12px;
            color: var(--text);
            font-family: inherit;
            font-size: 0.9rem;
            margin-bottom: 14px;
            transition: border-color 0.2s;
        }
        select:focus, input:focus, textarea:focus {
            outline: none;
            border-color: var(--primary);
            box-shadow: 0 0 0 3px var(--primary-glow);
        }
        textarea {
            resize: vertical;
            min-height: 120px;
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.85rem;
        }

        /* Buttons */
        .btn {
            background: var(--primary);
            color: #000;
            font-weight: 600;
            border: none;
            border-radius: 6px;
            padding: 10px 18px;
            font-size: 0.9rem;
            cursor: pointer;
            display: inline-flex;
            align-items: center;
            gap: 8px;
            transition: all 0.2s;
        }
        .btn:hover {
            filter: brightness(1.15);
            box-shadow: 0 0 15px var(--primary-glow);
        }
        .btn-secondary {
            background: var(--surface-hover);
            color: var(--text);
            border: 1px solid var(--border);
        }
        .btn-secondary:hover {
            background: var(--border);
            color: #fff;
        }
        .btn-success { background: var(--success); color: #fff; }
        .btn-jira { background: #0052cc; color: #fff; }
        .btn-jira:hover { background: #0747a6; box-shadow: 0 0 15px rgba(0, 82, 204, 0.4); }

        /* Component Badges */
        .components-list {
            display: flex;
            flex-direction: column;
            gap: 8px;
            max-height: 380px;
            overflow-y: auto;
            padding-right: 6px;
        }
        .comp-item {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 8px 12px;
            background: var(--bg);
            border: 1px solid var(--border);
            border-radius: 6px;
            font-size: 0.85rem;
        }
        .badge {
            font-size: 0.72rem;
            padding: 2px 8px;
            border-radius: 12px;
            font-weight: 600;
            font-family: 'JetBrains Mono', monospace;
        }
        .badge-entity { background: rgba(88, 166, 255, 0.15); color: var(--primary); border: 1px solid var(--primary); }
        .badge-process { background: rgba(63, 185, 80, 0.15); color: var(--success); border: 1px solid var(--success); }
        .badge-store { background: rgba(210, 153, 34, 0.15); color: var(--warning); border: 1px solid var(--warning); }
        .badge-boundary { background: rgba(248, 81, 73, 0.15); color: var(--danger); border: 1px solid var(--danger); }

        /* Threat Table */
        .threat-table-wrapper {
            overflow-x: auto;
            margin-top: 1rem;
            border: 1px solid var(--border);
            border-radius: 8px;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            font-size: 0.85rem;
            text-align: left;
        }
        th, td {
            padding: 12px 14px;
            border-bottom: 1px solid var(--border);
        }
        th {
            background: var(--surface-hover);
            color: var(--text-heading);
            font-weight: 600;
        }
        tr:hover td {
            background: rgba(255, 255, 255, 0.02);
        }
        .sev-critica { color: #ff4d4f; font-weight: 700; }
        .sev-alta { color: #fa8c16; font-weight: 600; }
        .sev-media { color: #fadb14; }
        .sev-baixa { color: #52c41a; }

        /* Spinner & Progress */
        .spinner {
            display: inline-block;
            width: 16px;
            height: 16px;
            border: 2px solid rgba(255, 255, 255, 0.3);
            border-radius: 50%;
            border-top-color: #fff;
            animation: spin 0.8s linear infinite;
        }
        @keyframes spin { to { transform: rotate(360deg); } }

        /* Stats boxes */
        .stats-row {
            display: grid;
            grid-template-columns: repeat(5, 1fr);
            gap: 12px;
            margin-bottom: 1.5rem;
        }
        .stat-card {
            background: var(--bg);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 12px;
            text-align: center;
        }
        .stat-value {
            font-size: 1.6rem;
            font-weight: 700;
            color: var(--text-heading);
            font-family: 'JetBrains Mono', monospace;
        }
        .stat-label {
            font-size: 0.75rem;
            color: var(--text-muted);
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }

        .alert-box {
            background: rgba(88, 166, 255, 0.1);
            border: 1px solid var(--primary);
            padding: 12px 16px;
            border-radius: 6px;
            font-size: 0.9rem;
            margin-bottom: 1rem;
            display: flex;
            align-items: center;
            gap: 10px;
        }
    </style>
</head>
<body>

    <header>
        <div class="brand">
            <span class="brand-icon">🛡️</span>
            <div>
                <div class="brand-title">Threat Modeling Studio</div>
                <div class="brand-sub">STRIDE Automation • Ollama (Qwen 14B) • Draw.io • Jira</div>
            </div>
        </div>
        <div class="status-pills">
            <div class="pill">
                <span class="pill-dot" id="ollama-dot"></span>
                <span id="ollama-status">Ollama: Checando...</span>
            </div>
            <div class="pill">
                <span class="pill-dot warn" id="jira-dot"></span>
                <span id="jira-status">Jira: Simulação</span>
            </div>
        </div>
    </header>

    <div class="container">
        <!-- Navegação de Abas -->
        <div class="tabs">
            <button class="tab-btn active" data-tab="tab-diagram" onclick="switchTab('tab-diagram')">📊 Analisar Diagrama Draw.io</button>
            <button class="tab-btn" data-tab="tab-jira-story" onclick="switchTab('tab-jira-story')">📝 Gerar DFD via História / Jira</button>
            <button class="tab-btn" data-tab="tab-reports" onclick="switchTab('tab-reports')">📁 Relatórios Salvos (docs/)</button>
            <button class="tab-btn" data-tab="tab-config" onclick="switchTab('tab-config')">⚙️ Configurações</button>
        </div>

        <!-- ABA 1: Analisar Diagrama Draw.io -->
        <div id="tab-diagram" class="tab-pane active">
            <div class="grid-2">
                <!-- Seletor e Upload -->
                <div class="card">
                    <div class="card-header">
                        <span class="card-title">1. Selecionar Diagrama DFD (.drawio / .xml)</span>
                    </div>
                    <label>Escolher diagrama da pasta <code>diagrams/</code>:</label>
                    <div style="display: flex; gap: 8px; margin-bottom: 14px;">
                        <select id="diagram-select" onchange="loadSelectedDiagram()" style="margin-bottom: 0;">
                            <option value="">Carregando diagramas...</option>
                        </select>
                        <button class="btn btn-secondary" onclick="loadDefaultSampleDiagram()" title="Carrega o diagrama de exemplo pronto com componentes DFD">
                            🎲 Exemplo Pronto
                        </button>
                    </div>

                    <div style="margin: 10px 0; text-align: center; color: var(--text-muted); font-size: 0.8rem;">— OU COLE O XML ABAIXO —</div>

                    <label>Conteúdo XML do Draw.io:</label>
                    <textarea id="diagram-xml" placeholder="Cole o XML do Draw.io ou use o arquivo de exemplo..."></textarea>

                    <div style="display: flex; gap: 10px;">
                        <button class="btn btn-secondary" onclick="parseDiagramPreview()">🔍 Mapear Componentes</button>
                        <button class="btn" id="btn-run-stride" onclick="runStrideAnalysis()">
                            <span>⚡ Analisar STRIDE com Qwen 14B</span>
                        </button>
                    </div>
                </div>

                <!-- Prévia de Componentes Mapeados -->
                <div class="card">
                    <div class="card-header">
                        <span class="card-title">2. Topologia Detectada (DFD)</span>
                        <span class="badge badge-entity" id="comp-count-badge">0 elementos</span>
                    </div>
                    <div class="components-list" id="components-preview">
                        <div style="color: var(--text-muted); font-size: 0.85rem; text-align: center; padding: 2rem;">
                            Selecione um diagrama ou clique em "Mapear Componentes" para visualizar as Entidades, Processos, Armazéns e Fronteiras.
                        </div>
                    </div>
                </div>
            </div>

            <!-- Resultados da Análise STRIDE -->
            <div class="card" id="results-card" style="display: none;">
                <div class="card-header">
                    <span class="card-title">🛡️ Matriz de Ameaças STRIDE Identificada</span>
                    <div style="display: flex; gap: 10px;">
                        <button class="btn btn-secondary" onclick="exportAnnotatedDiagram()">📥 Baixar .drawio Anotado</button>
                        <button class="btn btn-secondary" onclick="saveMarkdownReport()">💾 Salvar Relatório (.md)</button>
                        <button class="btn btn-jira" onclick="syncToJiraModal()">🚀 Sincronizar com Jira</button>
                    </div>
                </div>

                <!-- Estatísticas -->
                <div class="stats-row">
                    <div class="stat-card">
                        <div class="stat-value" id="stat-total">0</div>
                        <div class="stat-label">Total Ameaças</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-value sev-critica" id="stat-crit">0</div>
                        <div class="stat-label">Críticas</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-value sev-alta" id="stat-high">0</div>
                        <div class="stat-label">Altas</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-value sev-media" id="stat-med">0</div>
                        <div class="stat-label">Médias</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-value sev-baixa" id="stat-low">0</div>
                        <div class="stat-label">Baixas</div>
                    </div>
                </div>

                <div class="alert-box" id="exec-summary">
                    Resumo executivo da análise de segurança...
                </div>

                <!-- Padrão michenriksen: Threat Actors, Assets, Security Controls -->
                <div style="display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; margin-bottom: 1.5rem;">
                    <div class="threat-table-wrapper" style="margin-top: 0; border-color: #b85450;">
                        <table>
                            <thead>
                                <tr><th colspan="2" style="background: rgba(248, 206, 204, 0.15); color: #f8cecc;">🎯 Threat Actors</th></tr>
                                <tr><th style="width: 65px;">ID</th><th>Description</th></tr>
                            </thead>
                            <tbody id="ta-tbody"></tbody>
                        </table>
                    </div>
                    <div class="threat-table-wrapper" style="margin-top: 0; border-color: #d6b656;">
                        <table>
                            <thead>
                                <tr><th colspan="2" style="background: rgba(255, 242, 204, 0.15); color: #fff2cc;">💎 Assets</th></tr>
                                <tr><th style="width: 65px;">ID</th><th>Description</th></tr>
                            </thead>
                            <tbody id="assets-tbody"></tbody>
                        </table>
                    </div>
                    <div class="threat-table-wrapper" style="margin-top: 0; border-color: #82b366;">
                        <table>
                            <thead>
                                <tr><th colspan="2" style="background: rgba(213, 232, 212, 0.15); color: #d5e8d4;">🛡️ Security Controls</th></tr>
                                <tr><th style="width: 65px;">ID</th><th>Description</th></tr>
                            </thead>
                            <tbody id="sc-tbody"></tbody>
                        </table>
                    </div>
                </div>

                <!-- Tabela de Ameaças -->
                <div class="threat-table-wrapper">
                    <table>
                        <thead>
                            <tr>
                                <th>ID</th>
                                <th>STRIDE</th>
                                <th>Componente</th>
                                <th>Severidade</th>
                                <th>Ameaça / Cenário</th>
                                <th>Mitigação Técnica Recomendada</th>
                                <th>CWE / OWASP</th>
                            </tr>
                        </thead>
                        <tbody id="threats-tbody"></tbody>
                    </table>
                </div>
            </div>
        </div>

        <!-- ABA 2: Gerar DFD via História / Jira -->
        <div id="tab-jira-story" class="tab-pane">
            <div class="card">
                <div class="card-header">
                    <span class="card-title">📝 Gerar Diagrama DFD & Ameaças a partir de Requisito ou Jira</span>
                </div>
                <div class="grid-2">
                    <div>
                        <label>Buscar História do Jira (Chave da Issue):</label>
                        <div style="display: flex; gap: 8px;">
                            <input type="text" id="jira-story-key" placeholder="Ex: PROJ-101 ou SEC-42" style="margin-bottom: 0;">
                            <button class="btn btn-secondary" onclick="fetchJiraStory()">Buscar no Jira</button>
                        </div>
                    </div>
                    <div>
                        <label>Nome do Arquivo de Saída:</label>
                        <input type="text" id="output-diagram-name" value="novo_sistema.drawio">
                    </div>
                </div>

                <div style="display: flex; justify-content: space-between; align-items: flex-end; margin-top: 14px; margin-bottom: 6px; flex-wrap: wrap; gap: 8px;">
                    <label style="margin-bottom: 0;">Descrição da Arquitetura / Critérios de Aceite:</label>
                    <div style="display: flex; gap: 8px; align-items: center;">
                        <select id="template-select" onchange="applyArchitectureTemplate()" style="margin-bottom: 0; padding: 6px 10px; font-size: 0.82rem; width: auto;">
                            <option value="">✨ Escolha um Exemplo Pré-definido...</option>
                            <option value="ecommerce">🛒 E-commerce & Checkout Pix</option>
                            <option value="banking">🏦 Internet Banking (OAuth2 + mTLS)</option>
                            <option value="saas">☁️ Plataforma SaaS Multi-tenant</option>
                            <option value="health">🏥 Telemedicina & Prontuário</option>
                        </select>
                        <button class="btn btn-secondary" onclick="applyRandomTemplate()" style="padding: 6px 12px; font-size: 0.82rem;" title="Preenche um exemplo de arquitetura aleatório">
                            🎲 Inserir Exemplo
                        </button>
                        <button class="btn btn-success" onclick="applyAndRunInstantSample()" style="padding: 6px 12px; font-size: 0.82rem;" title="Insere o exemplo e dispara a geração com Qwen 14B">
                            ⚡ Exemplo + Analisar
                        </button>
                    </div>
                </div>
                <textarea id="story-description" style="min-height: 180px;" placeholder="Ex: Usuário acessa Web App via HTTPS. O Web App autentica no Auth Service via API Gateway. O Core Service persiste transações no PostgreSQL e grava logs no S3..."></textarea>

                <button class="btn" id="btn-generate-dfd" onclick="generateDfdFromStory()">
                    <span>🚀 Gerar Diagrama Draw.io & Modelar Ameaças</span>
                </button>
            </div>
        </div>

        <!-- ABA 3: Relatórios Salvos -->
        <div id="tab-reports" class="tab-pane">
            <div class="card">
                <div class="card-header">
                    <span class="card-title">📁 Relatórios de Modelagem de Ameaças em <code>docs/</code></span>
                    <button class="btn btn-secondary" onclick="loadReportsList()">🔄 Atualizar Lista</button>
                </div>
                <div class="components-list" id="reports-list">
                    <div style="color: var(--text-muted); font-size: 0.85rem;">Carregando relatórios...</div>
                </div>
            </div>
        </div>

        <!-- ABA 4: Configurações -->
        <div id="tab-config" class="tab-pane">
            <div class="card" style="max-width: 800px;">
                <div class="card-header">
                    <span class="card-title">⚙️ Configurações do Ambiente</span>
                </div>
                
                <h3 style="font-size: 0.95rem; margin-bottom: 12px; color: var(--primary);">Parâmetros do Ollama</h3>
                <label>URL do Ollama:</label>
                <input type="text" id="cfg-ollama-url" value="http://127.0.0.1:11434">
                <label>Modelo LLM:</label>
                <input type="text" id="cfg-ollama-model" value="qwen2.5-coder:14b">

                <h3 style="font-size: 0.95rem; margin: 20px 0 12px; color: #0052cc;">Parâmetros do Atlassian Jira</h3>
                <label>Jira URL (ex: https://sua-empresa.atlassian.net):</label>
                <input type="text" id="cfg-jira-url" placeholder="https://seu-dominio.atlassian.net">
                <label>E-mail da Conta Jira:</label>
                <input type="text" id="cfg-jira-email" placeholder="usuario@empresa.com">
                <label>Token de API do Jira:</label>
                <input type="password" id="cfg-jira-token" placeholder="ATATT3xFfGF0...">
                <label>Chave do Projeto (Project Key):</label>
                <input type="text" id="cfg-jira-project" value="SEC">
                <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 16px;">
                    <input type="checkbox" id="cfg-jira-dryrun" checked>
                    <label for="cfg-jira-dryrun" style="margin-bottom: 0;">Modo Simulação (Dry-Run ativo para testes)</label>
                </div>

                <button class="btn" onclick="saveConfig()">Salvar Configurações</button>
            </div>
        </div>
    </div>

    <script>
        let currentAnalysisResult = null;
        let currentOriginalXml = "";

        // Modelos de Arquitetura pré-configurados para testes rápidos
        const ARCHITECTURE_TEMPLATES = {
            ecommerce: {
                name: "checkout_pix_ecommerce.drawio",
                text: "Arquitetura de E-Commerce com Pagamento Pix e Cartão:\\n" +
                      "1. Entidades Externas: Cliente Web/Mobile e Gateway Adquirente de Cartão.\\n" +
                      "2. Processos: API Gateway (validação JWT), Order Service (gestão de pedidos), Payment Service (processamento Pix e cartão), Notification Service (envio de emails).\\n" +
                      "3. Armazéns de Dados: Banco PostgreSQL (pedidos), Redis Cache (sessões e idempotência), Fila RabbitMQ (eventos assíncronos).\\n" +
                      "4. Fronteiras de Confiança: Internet Pública (Usuário), DMZ de Entrada (API Gateway), Rede Privada Backend (Serviços e Bancos).\\n" +
                      "5. Fluxos: Cliente envia HTTPS POST /checkout para API Gateway -> API Gateway encaminha gRPC para Order Service -> Order Service aciona Payment Service -> Payment Service grava no PostgreSQL e publica evento no RabbitMQ."
            },
            banking: {
                name: "internet_banking_pix.drawio",
                text: "Sistema de Internet Banking e Transferências Pix:\\n" +
                      "1. Entidades: Correntista (App Mobile) e Sistema de Pagamentos Instantâneos do BACEN (SPI).\\n" +
                      "2. Processos: API Gateway com WAF, Auth Service (OAuth2 / MFA), Core Banking Service (validação de saldo e limites), SPI Connector (mTLS com BACEN).\\n" +
                      "3. Armazéns de Dados: Banco Relacional Core Banking (contas e extratos), Redis (limites diários e anti-replay), Tópico Kafka (auditoria de transações).\\n" +
                      "4. Fronteiras de Confiança: Internet Não Confiável (Mobile App), DMZ Bancária (API Gateway e Auth), Core Interno Seguro (Contas e Saldo), Rede Externa BACEN.\\n" +
                      "5. Fluxos: App envia requisição assinada para API Gateway -> Auth valida token e MFA -> Core Banking verifica saldo -> SPI Connector transmite via mTLS para o BACEN."
            },
            saas: {
                name: "saas_multitenant_cloud.drawio",
                text: "Plataforma SaaS Multi-tenant B2B:\\n" +
                      "1. Entidades: Administrador da Empresa Cliente e Usuários Colaboradores.\\n" +
                      "2. Processos: Load Balancer HTTPS, Tenant Router Service (isola dados por tenant ID), Document Processor (OCR e processamento de arquivos), Analytics Worker.\\n" +
                      "3. Armazéns de Dados: Cluster MongoDB Multi-tenant, Amazon S3 Bucket (armazenamento de arquivos criptografados KMS), Redis Cache.\\n" +
                      "4. Fronteiras de Confiança: Internet Pública, Cluster Kubernetes Privado (VPC), Repositório de Objetos AWS S3.\\n" +
                      "5. Fluxos: Usuário faz upload de PDF via HTTPS -> Tenant Router valida permissões RBAC -> Document Processor salva arquivo no S3 com criptografia SSE-KMS e grava metadados no MongoDB."
            },
            health: {
                name: "telemedicina_prontuario.drawio",
                text: "Sistema de Telemedicina e Prontuário Eletrônico do Paciente (PEP):\\n" +
                      "1. Entidades: Paciente (App Web), Médico (App Especialista) e Farmácia Parceira (Receita Digital).\\n" +
                      "2. Processos: Portal Web HTTPS, Telehealth Video Service (WebRTC), Electronic Health Record Service (PEP), Digital Signature Service (Certificado ICP-Brasil).\\n" +
                      "3. Armazéns de Dados: PostgreSQL Criptografado (Histórico Clínico e Dados LGPD/HIPAA), Object Storage Seguro (Exames e Imagens DICOM), Logs Audit Imutáveis.\\n" +
                      "4. Fronteiras de Confiança: Internet (Pacientes e Médicos), Zona de Aplicação em Nuvem (Serviços WebRTC e PEP), Zona Segura de Dados Médicos Sensíveis.\\n" +
                      "5. Fluxos: Médico atende por WebRTC criptografado -> Assina prontuário com certificado digital -> EHR Service grava no PostgreSQL com chave por paciente e emite receita para farmácia."
            }
        };

        function applyArchitectureTemplate() {
            const select = document.getElementById("template-select");
            const key = select.value;
            if (!key || !ARCHITECTURE_TEMPLATES[key]) return;

            const tmpl = ARCHITECTURE_TEMPLATES[key];
            document.getElementById("story-description").value = tmpl.text;
            document.getElementById("output-diagram-name").value = tmpl.name;
        }

        function applyRandomTemplate() {
            const keys = Object.keys(ARCHITECTURE_TEMPLATES);
            const randomKey = keys[Math.floor(Math.random() * keys.length)];
            document.getElementById("template-select").value = randomKey;
            applyArchitectureTemplate();
        }

        async function applyAndRunInstantSample() {
            applyRandomTemplate();
            await generateDfdFromStory();
        }

        async function loadDefaultSampleDiagram() {
            const select = document.getElementById("diagram-select");
            for (let i = 0; i < select.options.length; i++) {
                if (select.options[i].value.includes("exemplo_dfd")) {
                    select.selectedIndex = i;
                    await loadSelectedDiagram();
                    return;
                }
            }
            if (select.options.length > 1) {
                select.selectedIndex = 1;
                await loadSelectedDiagram();
            }
        }

        // Inicialização
        document.addEventListener("DOMContentLoaded", () => {
            fetchStatus();
            loadDiagramsList();
        });

        function switchTab(tabId) {
            document.querySelectorAll(".tab-pane").forEach(el => el.classList.remove("active"));
            document.querySelectorAll(".tab-btn").forEach(el => {
                el.classList.toggle("active", el.dataset.tab === tabId);
            });
            document.getElementById(tabId).classList.add("active");

            if (tabId === "tab-reports") loadReportsList();
        }

        async function fetchStatus() {
            try {
                const res = await fetch("/api/status");
                const data = await res.json();
                
                const ollamaStatusEl = document.getElementById("ollama-status");
                const ollamaDot = document.getElementById("ollama-dot");
                if (data.ollama_available) {
                    ollamaStatusEl.innerText = `Ollama: ${data.ollama_model} (Online)`;
                    ollamaDot.className = "pill-dot";
                } else {
                    ollamaStatusEl.innerText = "Ollama: Offline";
                    ollamaDot.className = "pill-dot warn";
                }

                const jiraStatusEl = document.getElementById("jira-status");
                const jiraDot = document.getElementById("jira-dot");
                if (data.jira_connected) {
                    jiraStatusEl.innerText = "Jira: Conectado";
                    jiraDot.className = "pill-dot";
                } else {
                    jiraStatusEl.innerText = "Jira: Simulação (Dry-Run)";
                    jiraDot.className = "pill-dot warn";
                }

                // Preenche formulário de config
                document.getElementById("cfg-ollama-url").value = data.ollama_url || "http://127.0.0.1:11434";
                document.getElementById("cfg-ollama-model").value = data.ollama_model || "qwen2.5-coder:14b";
                document.getElementById("cfg-jira-url").value = data.jira_url || "";
                document.getElementById("cfg-jira-email").value = data.jira_email || "";
                document.getElementById("cfg-jira-project").value = data.jira_project || "SEC";
                document.getElementById("cfg-jira-dryrun").checked = data.jira_dry_run;
            } catch (e) {
                console.error("Falha ao buscar status:", e);
            }
        }

        async function loadDiagramsList() {
            try {
                const res = await fetch("/api/diagrams");
                const files = await res.json();
                const select = document.getElementById("diagram-select");
                select.innerHTML = '<option value="">-- Selecione um diagrama existente --</option>';
                files.forEach(f => {
                    const opt = document.createElement("option");
                    opt.value = f;
                    opt.innerText = f;
                    select.appendChild(opt);
                });
                if (files.length > 0) {
                    select.value = files[0];
                    loadSelectedDiagram();
                }
            } catch (e) {
                console.error(e);
            }
        }

        async function loadSelectedDiagram() {
            const select = document.getElementById("diagram-select");
            const file = select.value;
            if (!file) return;

            try {
                const res = await fetch(`/api/diagram-content?file=${encodeURIComponent(file)}`);
                const content = await res.text();
                document.getElementById("diagram-xml").value = content;
                parseDiagramPreview();
            } catch (e) {
                alert("Falha ao carregar diagrama: " + e);
            }
        }

        async function parseDiagramPreview() {
            const xml = document.getElementById("diagram-xml").value;
            if (!xml) return alert("Insira o XML do diagrama primeiro.");

            try {
                const res = await fetch("/api/parse-preview", {
                    method: "POST",
                    headers: {"Content-Type": "application/json"},
                    body: JSON.stringify({xml: xml})
                });
                const data = await res.json();
                renderComponentsPreview(data);
            } catch (e) {
                alert("Erro ao analisar XML: " + e);
            }
        }

        function renderComponentsPreview(data) {
            const list = document.getElementById("components-preview");
            list.innerHTML = "";
            let count = 0;

            const badgeMap = {
                "External Entity": "badge-entity",
                "Process": "badge-process",
                "Data Store": "badge-store"
            };

            (data.nodes || []).forEach(n => {
                count++;
                const item = document.createElement("div");
                item.className = "comp-item";
                const badgeClass = badgeMap[n.type] || "badge-process";
                item.innerHTML = `
                    <div>
                        <b>${n.name}</b>
                        ${n.boundary ? `<span style="color:var(--text-muted);font-size:0.75rem;">(${n.boundary})</span>` : ""}
                    </div>
                    <span class="badge ${badgeClass}">${n.type}</span>
                `;
                list.appendChild(item);
            });

            (data.flows || []).forEach(f => {
                const item = document.createElement("div");
                item.className = "comp-item";
                const crossBadge = f.crosses ? '<span class="badge badge-boundary">CRUZA FRONTEIRA</span>' : '';
                item.innerHTML = `
                    <div style="font-size:0.8rem;">
                        <b>${f.source}</b> ➔ <b>${f.target}</b> ${f.label ? `<code>[${f.label}]</code>` : ""}
                    </div>
                    ${crossBadge}
                `;
                list.appendChild(item);
            });

            document.getElementById("comp-count-badge").innerText = `${count} nós mapeados`;
        }

        async function runStrideAnalysis() {
            const xml = document.getElementById("diagram-xml").value;
            if (!xml) return alert("Selecione um diagrama para análise.");

            const btn = document.getElementById("btn-run-stride");
            btn.innerHTML = '<span class="spinner"></span> Analisando com Qwen 14B...';
            btn.disabled = true;

            try {
                const res = await fetch("/api/analyze-stride", {
                    method: "POST",
                    headers: {"Content-Type": "application/json"},
                    body: JSON.stringify({xml: xml})
                });
                const data = await res.json();
                if (!res.ok || data.error) {
                    throw new Error(data.error || `HTTP ${res.status}`);
                }
                currentAnalysisResult = data;
                currentOriginalXml = xml;
                renderThreatResults(data);
            } catch (e) {
                alert("Erro na análise STRIDE: " + e);
            } finally {
                btn.innerHTML = '<span>⚡ Analisar STRIDE com Qwen 14B</span>';
                btn.disabled = false;
            }
        }

        function renderThreatResults(data) {
            document.getElementById("results-card").style.display = "block";
            document.getElementById("exec-summary").innerText = data.resumo_executivo || "Análise concluída com sucesso.";

            const stats = data.estatisticas || {};
            document.getElementById("stat-total").innerText = stats.total_ameacas || (data.matriz_de_ameacas || []).length;
            document.getElementById("stat-crit").innerText = stats.criticas || 0;
            document.getElementById("stat-high").innerText = stats.altas || 0;
            document.getElementById("stat-med").innerText = stats.medias || 0;
            document.getElementById("stat-low").innerText = stats.baixas || 0;

            const fillMiniTable = (tbodyId, items) => {
                const tb = document.getElementById(tbodyId);
                tb.innerHTML = "";
                (items || []).forEach(item => {
                    const tr = document.createElement("tr");
                    tr.innerHTML = `<td><code>${item.id || ""}</code></td><td>${item.description || ""}</td>`;
                    tb.appendChild(tr);
                });
            };
            fillMiniTable("ta-tbody", data.threat_actors);
            fillMiniTable("assets-tbody", data.assets);
            fillMiniTable("sc-tbody", data.security_controls);

            const tbody = document.getElementById("threats-tbody");
            tbody.innerHTML = "";

            const sevClassMap = {
                "Crítica": "sev-critica",
                "Alta": "sev-alta",
                "Média": "sev-media",
                "Baixa": "sev-baixa"
            };

            (data.matriz_de_ameacas || []).forEach(t => {
                const tr = document.createElement("tr");
                const sevCls = sevClassMap[t.severidade] || "sev-media";
                tr.innerHTML = `
                    <td><code>${t.id || 'THR'}</code></td>
                    <td><b>${t.categoria_stride}</b></td>
                    <td><code>${t.componente}</code></td>
                    <td class="${sevCls}">${t.severidade}</td>
                    <td>
                        <div><b>${t.ameaca}</b></div>
                        ${t.impacto ? `<div style="color:var(--text-muted);font-size:0.75rem;margin-top:4px;">Impacto: ${t.impacto}</div>` : ""}
                    </td>
                    <td>${t.mitigacao}</td>
                    <td><code>${t.owasp_cwe || '-'}</code></td>
                `;
                tbody.appendChild(tr);
            });

            document.getElementById("results-card").scrollIntoView({behavior: "smooth"});
        }

        async function exportAnnotatedDiagram() {
            if (!currentAnalysisResult || !currentOriginalXml) return alert("Execute a análise primeiro.");

            try {
                const res = await fetch("/api/export-annotated", {
                    method: "POST",
                    headers: {"Content-Type": "application/json"},
                    body: JSON.stringify({
                        xml: currentOriginalXml,
                        analysis: currentAnalysisResult,
                        threats: currentAnalysisResult.matriz_de_ameacas
                    })
                });
                const blob = await res.blob();
                const url = window.URL.createObjectURL(blob);
                const a = document.createElement("a");
                a.href = url;
                a.download = "diagrama_com_ameacas_stride.drawio";
                document.body.appendChild(a);
                a.click();
                a.remove();
            } catch (e) {
                alert("Falha ao exportar diagrama anotado: " + e);
            }
        }

        async function saveMarkdownReport() {
            if (!currentAnalysisResult) return alert("Execute a análise primeiro.");

            try {
                const res = await fetch("/api/save-report", {
                    method: "POST",
                    headers: {"Content-Type": "application/json"},
                    body: JSON.stringify({analysis: currentAnalysisResult})
                });
                const data = await res.json();
                alert(`Relatório salvo com sucesso em:\\n${data.path}`);
            } catch (e) {
                alert("Falha ao salvar relatório: " + e);
            }
        }

        async function syncToJiraModal() {
            if (!currentAnalysisResult) return alert("Execute a análise primeiro.");
            const issueKey = prompt("Informe a chave da issue no Jira (ex: PROJ-101):", "PROJ-101");
            if (!issueKey) return;

            try {
                const res = await fetch("/api/sync-jira", {
                    method: "POST",
                    headers: {"Content-Type": "application/json"},
                    body: JSON.stringify({
                        issue_key: issueKey,
                        analysis: currentAnalysisResult,
                        original_xml: currentOriginalXml
                    })
                });
                const data = await res.json();
                alert(`Sincronização com Jira concluída!\\nIssue: ${data.issue_key}\\nComentário adicionado: Sim\\nSub-tarefas criadas: ${data.subtasks_created}`);
            } catch (e) {
                alert("Erro ao sincronizar com Jira: " + e);
            }
        }

        async function fetchJiraStory() {
            const key = document.getElementById("jira-story-key").value;
            if (!key) return alert("Informe a chave da issue.");

            try {
                const res = await fetch(`/api/jira-issue?key=${encodeURIComponent(key)}`);
                const data = await res.json();
                document.getElementById("story-description").value = `${data.summary}\\n\\n${data.description}`;
            } catch (e) {
                alert("Erro ao buscar issue: " + e);
            }
        }

        async function generateDfdFromStory() {
            const desc = document.getElementById("story-description").value;
            const outputName = document.getElementById("output-diagram-name").value || "novo_sistema.drawio";
            if (!desc) return alert("Informe a descrição do sistema ou história de usuário.");

            const btn = document.getElementById("btn-generate-dfd");
            btn.innerHTML = '<span class="spinner"></span> Qwen 14B criando arquitetura e modelando ameaças...';
            btn.disabled = true;

            try {
                const res = await fetch("/api/generate-from-story", {
                    method: "POST",
                    headers: {"Content-Type": "application/json"},
                    body: JSON.stringify({description: desc, output_name: outputName})
                });
                const data = await res.json();
                if (!res.ok || data.error) {
                    throw new Error(data.error || `HTTP ${res.status}`);
                }
                currentAnalysisResult = data.analysis;
                currentOriginalXml = data.diagram_xml;
                document.getElementById("diagram-xml").value = data.diagram_xml;
                parseDiagramPreview();
                renderThreatResults(data.analysis);
                switchTab("tab-diagram");
                alert(`Diagrama gerado com sucesso em diagrams/${outputName}!`);
            } catch (e) {
                alert("Erro na geração: " + e);
            } finally {
                btn.innerHTML = '<span>🚀 Gerar Diagrama Draw.io & Modelar Ameaças</span>';
                btn.disabled = false;
            }
        }

        async function loadReportsList() {
            try {
                const res = await fetch("/api/reports");
                const files = await res.json();
                const list = document.getElementById("reports-list");
                list.innerHTML = "";
                if (files.length === 0) {
                    list.innerHTML = '<div style="color:var(--text-muted);font-size:0.85rem;">Nenhum relatório gerado ainda.</div>';
                    return;
                }
                files.forEach(f => {
                    const item = document.createElement("div");
                    item.className = "comp-item";
                    item.innerHTML = `
                        <div>
                            <b>${f.name}</b>
                            <div style="color:var(--text-muted);font-size:0.75rem;">Tamanho: ${f.size} bytes</div>
                        </div>
                        <a class="btn btn-secondary" style="font-size:0.75rem;padding:4px 10px;" href="/api/report-download?file=${encodeURIComponent(f.name)}" download>Baixar</a>
                    `;
                    list.appendChild(item);
                });
            } catch (e) {
                console.error(e);
            }
        }

        async function saveConfig() {
            const payload = {
                ollama_url: document.getElementById("cfg-ollama-url").value,
                ollama_model: document.getElementById("cfg-ollama-model").value,
                jira_url: document.getElementById("cfg-jira-url").value,
                jira_email: document.getElementById("cfg-jira-email").value,
                jira_token: document.getElementById("cfg-jira-token").value,
                jira_project: document.getElementById("cfg-jira-project").value,
                jira_dryrun: document.getElementById("cfg-jira-dryrun").checked
            };

            try {
                const res = await fetch("/api/save-config", {
                    method: "POST",
                    headers: {"Content-Type": "application/json"},
                    body: JSON.stringify(payload)
                });
                const data = await res.json();
                alert("Configurações salvas com sucesso!");
                fetchStatus();
            } catch (e) {
                alert("Erro ao salvar config: " + e);
            }
        }
    </script>
</body>
</html>
"""


class ThreatModelingHandler(http.server.SimpleHTTPRequestHandler):
    """Manipulador de requisições REST e UI para a automação de Threat Modeling."""

    analyzer = ThreatAnalyzer()
    jira = JiraClient()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(HTML_PAGE.encode("utf-8"))
            return

        elif path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
            return

        elif path == "/api/status":
            ollama_ok, ollama_msg = self.analyzer.is_ollama_available()
            jira_ok, jira_msg = self.jira.test_connection()
            resp = {
                "ollama_available": ollama_ok,
                "ollama_msg": ollama_msg,
                "ollama_url": Config.OLLAMA_URL,
                "ollama_model": Config.OLLAMA_MODEL,
                "jira_connected": jira_ok and not self.jira.dry_run,
                "jira_dry_run": self.jira.dry_run,
                "jira_url": Config.JIRA_URL,
                "jira_email": Config.JIRA_EMAIL,
                "jira_project": Config.JIRA_PROJECT_KEY,
            }
            self._send_json(resp)
            return

        elif path == "/api/diagrams":
            Config.DIAGRAMS_DIR.mkdir(parents=True, exist_ok=True)
            files = []
            for ext in ("*.drawio", "*.xml"):
                for p in Config.DIAGRAMS_DIR.glob(ext):
                    files.append(p.name)
            self._send_json(sorted(files))
            return

        elif path == "/api/diagram-content":
            filename = query.get("file", [""])[0]
            file_path = Config.DIAGRAMS_DIR / filename
            if file_path.exists():
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(content.encode("utf-8"))
            else:
                self.send_error(404, "Arquivo não encontrado")
            return

        elif path == "/api/jira-issue":
            key = query.get("key", [""])[0]
            try:
                issue_data = self.jira.get_issue(key)
                self._send_json(issue_data)
            except Exception as e:
                self.send_error(500, str(e))
            return

        elif path == "/api/reports":
            Config.DOCS_DIR.mkdir(parents=True, exist_ok=True)
            files = []
            for p in sorted(Config.DOCS_DIR.glob("*.md"), reverse=True):
                files.append({"name": p.name, "size": p.stat().st_size})
            self._send_json(files)
            return

        elif path == "/api/report-download":
            filename = query.get("file", [""])[0]
            file_path = Config.DOCS_DIR / filename
            if file_path.exists():
                with open(file_path, "rb") as f:
                    data = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "text/markdown; charset=utf-8")
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
                self.end_headers()
                self.wfile.write(data)
            else:
                self.send_error(404, "Relatório não encontrado")
            return

        self.send_error(404, "Endpoint não encontrado")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        body = self._read_json_body()

        if path == "/api/parse-preview":
            xml = body.get("xml", "")
            dfd = DrawioEngine.parse_content(xml)
            nodes_info = [
                {"name": n.name, "type": n.element_type, "boundary": n.boundary_name}
                for n in dfd.nodes.values()
            ]
            flows_info = [
                {"source": f.source_name, "target": f.target_name, "label": f.label, "crosses": f.crosses_boundary}
                for f in dfd.flows
            ]
            self._send_json({"nodes": nodes_info, "flows": flows_info})
            return

        elif path == "/api/analyze-stride":
            try:
                xml = body.get("xml", "")
                dfd = DrawioEngine.parse_content(xml)
                analysis = self.analyzer.analyze_dfd(dfd)
                self._send_json(analysis)
            except Exception as e:
                self._send_json({"error": str(e)}, status=500)
            return

        elif path == "/api/export-annotated":
            xml = body.get("xml", "")
            analysis_payload = body.get("analysis") or body.get("threats", [])
            annotated_xml = DrawioEngine.annotate_diagram_with_threats(xml, analysis_payload)
            self.send_response(200)
            self.send_header("Content-Type", "application/xml; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="threat_model_annotated.drawio"')
            self.end_headers()
            self.wfile.write(annotated_xml.encode("utf-8"))
            return

        elif path == "/api/save-report":
            analysis = body.get("analysis", {})
            md = self.analyzer.generate_markdown_report(analysis)
            saved_path = self.analyzer.save_report_to_docs(md)
            self._send_json({"path": str(saved_path)})
            return

        elif path == "/api/sync-jira":
            issue_key = body.get("issue_key", "")
            analysis = body.get("analysis", {})
            orig_xml = body.get("original_xml", "")
            threats = analysis.get("matriz_de_ameacas", [])
            resumo = analysis.get("resumo_executivo", "")

            # Sincroniza comentários e sub-tarefas
            sync_res = self.jira.sync_threat_matrix_to_jira(issue_key, threats, resumo)

            # Se houver diagrama original, gera versão anotada no padrão michenriksen e anexa na issue
            if orig_xml and (threats or analysis.get("threat_actors")):
                annotated_xml = DrawioEngine.annotate_diagram_with_threats(orig_xml, analysis)
                annotated_path = Config.DIAGRAMS_DIR / f"anotado_{issue_key}.drawio"
                with open(annotated_path, "w", encoding="utf-8") as f:
                    f.write(annotated_xml)
                self.jira.attach_file(issue_key, str(annotated_path))

            self._send_json(sync_res)
            return

        elif path == "/api/generate-from-story":
            try:
                desc = body.get("description", "")
                output_name = body.get("output_name", "novo_dfd.drawio")

                # 1. Qwen decompõe em topologia DFD
                dfd_topology = self.analyzer.generate_dfd_from_story(desc)
                # 2. Gera XML Draw.io
                dfd_xml = DrawioEngine.generate_dfd_xml(dfd_topology, diagram_name=dfd_topology.get("title", "DFD"))
                # 3. Salva em diagrams/
                out_path = Config.DIAGRAMS_DIR / output_name
                with open(out_path, "w", encoding="utf-8") as f:
                    f.write(dfd_xml)

                # 4. Analisa STRIDE sobre a arquitetura recém criada
                dfd_model = DrawioEngine.parse_content(dfd_xml)
                analysis = self.analyzer.analyze_dfd(dfd_model)

                self._send_json({"diagram_xml": dfd_xml, "analysis": analysis, "file_path": str(out_path)})
            except Exception as e:
                self._send_json({"error": str(e)}, status=500)
            return

        elif path == "/api/save-config":
            # Atualiza .env local
            env_file = Config.PROJECT_ROOT / ".env"
            with open(env_file, "w", encoding="utf-8") as f:
                f.write(f"OLLAMA_URL={body.get('ollama_url')}\n")
                f.write(f"OLLAMA_MODEL={body.get('ollama_model')}\n")
                f.write(f"JIRA_URL={body.get('jira_url')}\n")
                f.write(f"JIRA_EMAIL={body.get('jira_email')}\n")
                if body.get("jira_token"):
                    f.write(f"JIRA_API_TOKEN={body.get('jira_token')}\n")
                f.write(f"JIRA_PROJECT_KEY={body.get('jira_project')}\n")
                f.write(f"JIRA_DRY_RUN={str(body.get('jira_dryrun')).lower()}\n")

            # Recarrega no runtime
            Config.OLLAMA_URL = body.get("ollama_url")
            Config.OLLAMA_MODEL = body.get("ollama_model")
            Config.JIRA_URL = body.get("jira_url")
            Config.JIRA_EMAIL = body.get("jira_email")
            if body.get("jira_token"):
                Config.JIRA_API_TOKEN = body.get("jira_token")
            Config.JIRA_PROJECT_KEY = body.get("jira_project")
            Config.JIRA_DRY_RUN = bool(body.get("jira_dryrun"))

            self.analyzer = ThreatAnalyzer()
            self.jira = JiraClient()
            self._send_json({"status": "success"})
            return

        self.send_error(404, "Endpoint não encontrado")

    def _read_json_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", 0))
        if length > 0:
            raw = self.rfile.read(length).decode("utf-8")
            try:
                return json.loads(raw)
            except Exception:
                return {}
        return {}

    def _send_json(self, data: Any, status: int = 200):
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.end_headers()
        self.wfile.write(json.dumps(data, ensure_ascii=False).encode("utf-8"))


def start_server(port: int = 8080):
    """Inicia o servidor web local."""
    handler = ThreatModelingHandler
    # Permite reutilizar porta rapidamente e atender múltiplas requisições sem travar durante Ollama
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    with socketserver.ThreadingTCPServer(("", port), handler) as httpd:
        print(f"\n=======================================================")
        print(f"  🛡️  Threat Modeling Studio (Ollama + Draw.io + Jira)")
        print(f"  Servidor local ativo em: http://localhost:{port}")
        print(f"  Pressione Ctrl+C para encerrar")
        print(f"=======================================================\n")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nEncerrando servidor...")
