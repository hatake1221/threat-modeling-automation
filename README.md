# Threat Modeling Automation Studio

Automação local de **Modelagem de Ameaças (STRIDE / DFD)** utilizando **Ollama (`qwen2.5-coder:14b`)**, **Draw.io** no padrão [`michenriksen/drawio-threatmodeling`](https://github.com/michenriksen/drawio-threatmodeling) e integração opcional com **Atlassian Jira**.

O projeto opera **100% localmente e sem dependências externas em Python** (apenas biblioteca padrão), garantindo privacidade para diagramas e especificações arquiteturais sensíveis.

---

## Principais Funcionalidades

- **Leitura de diagramas Draw.io (`.drawio` / `.xml`)**:
  - Descompacta automaticamente XML comprimido (`base64 + deflate`) ou plano.
  - Identifica **External Entities**, **Processes**, **Data Stores**, **Data Flows** (marcando fluxos que cruzam fronteiras de confiança) e **Trust Boundaries** (incluindo *swimlanes*).
- **Análise STRIDE com LLM local (Ollama + Qwen 14B)**:
  - Usa streaming HTTP para evitar *timeouts* em modelos locais.
  - Gera **Threat Actors (`TA01`...)**, **Assets (`A01`...)**, **Security Controls (`C01`...)** e **Matriz de Ameaças STRIDE** com severidade, impacto, mitigação técnica e referência `CWE / OWASP`.
- **Anotação automática no padrão `michenriksen/drawio-threatmodeling`**:
  - Insere tabelas padronizadas de **Threat Actors**, **Assets**, **Security Controls** e **STRIDE Threats & Mitigations** no diagrama.
  - Adiciona os *stencils* oficiais **`TA01`**, **`A01`**, **`C01`** e badges de severidade sobre os componentes afetados (com resolução de coordenadas para *swimlanes*).
- **Geração de DFD a partir de texto ou issue do Jira**:
  - Converte histórias de usuário ou templates prontos (E-commerce, Internet Banking, SaaS Multi-tenant, Telemedicina) em um diagrama `.drawio` estruturado e já modelado.
- **Painel Web Local + CLI DevSecOps**:
  - Interface web em `http://localhost:8080` e CLI para terminal/pipelines.
- **Integração com Atlassian Jira**:
  - Lê histórias de usuário, publica comentários tabulares de ameaças, cria subtarefas para riscos `Crítica`/`Alta` e anexa o `.drawio` anotado (com **Modo Simulação / Dry-Run** ativo por padrão).

---

## Exemplo Visual: Arquitetura e Resultado da Análise

Abaixo está um exemplo real incluído no repositório ([`diagrams/ecommerce_dfd.drawio`](diagrams/ecommerce_dfd.drawio) → [`diagrams/ecommerce_dfd_anotado.drawio`](diagrams/ecommerce_dfd_anotado.drawio)) mostrando uma arquitetura de **E-Commerce com Checkout Pix e Cartão** e a modelagem gerada no padrão **`michenriksen/drawio-threatmodeling`**.

### 1. Arquitetura de Entrada (DFD + Trust Boundaries)

```mermaid
flowchart LR
    subgraph B1["Trust Boundary: Zona Externa (Internet Pública)"]
        USER["Cliente E-Commerce\n(Browser / App Mobile)"]
    end

    subgraph B2["Trust Boundary: Zona DMZ / Borda Segura (Ingress)"]
        APIGW(("API Gateway & WAF\nRate Limit & TLS"))
        AUTH(("Auth Service\nOAuth2 / JWT"))
    end

    subgraph B3["Trust Boundary: Rede Privada Backend (VPC Segura)"]
        ORDER(("Order Service\nGestão de Pedidos"))
        PAY(("Payment Service\nCheckout & Pix"))
        CAT(("Catalog Service\nProdutos & Estoque"))
        PG[("PostgreSQL DB\nPedidos & Clientes")]
        REDIS[("Redis Cluster\nCache & Idempotência")]
        MONGO[("MongoDB\nCatálogo de Produtos")]
    end

    subgraph B4["Trust Boundary: Provedor Externo (Gateway / BACEN)"]
        ACQ["Gateway Adquirente\n(Rede Bancária / Pix)"]
    end

    USER -->|"HTTPS POST /login & /checkout"| APIGW
    APIGW -->|"Validação JWT"| AUTH
    APIGW -->|"gRPC /createOrder"| ORDER
    APIGW -->|"gRPC /getProducts"| CAT
    ORDER -->|"SQL Insert"| PG
    ORDER -->|"gRPC /processPayment"| PAY
    PAY -->|"TCP / Idempotência"| REDIS
    PAY -->|"HTTPS mTLS (Transação Pix)"| ACQ
    CAT -->|"TCP Query (Estoque)"| MONGO

    style B1 fill:none,stroke:#FF3333,stroke-width:2px,stroke-dasharray: 5 5
    style B2 fill:none,stroke:#FF3333,stroke-width:2px,stroke-dasharray: 5 5
    style B3 fill:none,stroke:#FF3333,stroke-width:2px,stroke-dasharray: 5 5
    style B4 fill:none,stroke:#FF3333,stroke-width:2px,stroke-dasharray: 5 5
```

> **Fluxos críticos detectados automaticamente (cruzando fronteiras de confiança):**
> `Cliente E-Commerce ➔ API Gateway & WAF` | `API Gateway & WAF ➔ Order Service` | `API Gateway & WAF ➔ Catalog Service` | `Payment Service ➔ Gateway Adquirente`

---

### 2. Resultado Gerado pelo Qwen 14B (Padrão `michenriksen`)

Ao executar a análise, a automação injeta no `.drawio` os labels **`TA01`**, **`A01`**, **`C01`** e badges **`⚠`** diretamente sobre os componentes, além das quatro tabelas abaixo logo abaixo do diagrama (e gera o relatório completo em `docs/`):

#### 🎯 Threat Actors (`TA`)
| ID | Description | Componentes Associados |
| :--- | :--- | :--- |
| **`TA01`** | Atacante Externo / Botnet tentando *credential stuffing* e abuso de API | `Cliente E-Commerce`, `API Gateway` |
| **`TA02`** | Atacante MitM interceptando tráfego ou manipulando tokens JWT | `API Gateway`, `Auth Service` |
| **`TA03`** | Fraudador explorando *replay* ou alteração de valor no checkout Pix | `Order Service`, `Payment Service` |
| **`TA04`** | Parceiro externo comprometido enviando *webhooks* falsos de pagamento | `Gateway Adquirente` |

#### 💎 Assets (`A`)
| ID | Description | Componentes Associados |
| :--- | :--- | :--- |
| **`A01`** | Credenciais de clientes e tokens OAuth2/JWT | `Auth Service`, `API Gateway` |
| **`A02`** | Dados pessoais (PII) e histórico de pedidos (LGPD) | `PostgreSQL DB`, `Order Service` |
| **`A03`** | Chaves de idempotência e estado transacional Pix | `Redis Cluster`, `Payment Service` |
| **`A04`** | Integridade do catálogo, preços e estoque de produtos | `Catalog Service`, `MongoDB` |

#### 🛡️ Security Controls (`C`)
| ID | Description | Componentes Associados |
| :--- | :--- | :--- |
| **`C01`** | WAF, Rate Limiting e TLS 1.3 no API Gateway | `API Gateway` |
| **`C02`** | JWT RS256 com expiração curta e validação estrita de *claims* | `Auth Service` |
| **`C03`** | Chave de idempotência atômica no Redis e validação *server-side* de preço | `Payment Service`, `Redis Cluster` |
| **`C04`** | Autenticação mTLS e assinatura HMAC na integração com Gateway Pix | `Payment Service`, `Gateway Adquirente` |

#### 📊 Matriz STRIDE (`THR`)
| ID | Categoria STRIDE | Componente | Severidade | Ameaça / Cenário Mapeado | Mitigação Recomendada |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **THR-001** | **Spoofing** | `API Gateway` | 🟠 **Alta** | Falsificação de token JWT por algoritmo `none` ou chave fraca | Validar assinatura RS256/EdDSA, `iss`, `aud` e expiração curta |
| **THR-002** | **Spoofing** | `Auth Service` | 🔴 **Crítica** | *Credential stuffing* e força bruta no endpoint de login | Rate limiting por IP/conta, MFA e bloqueio adaptativo |
| **THR-003** | **Tampering** | `Order Service` | 🔴 **Crítica** | Manipulação de preço ou quantidade no payload do pedido | Recalcular preços no servidor consultando o `Catalog Service` |
| **THR-004** | **Tampering** | `Payment Service` | 🟠 **Alta** | *Replay* de requisição Pix gerando cobrança ou liberação duplicada | Exigir `Idempotency-Key` com lock atômico no Redis e mTLS |
| **THR-005** | **Information Disclosure** | `PostgreSQL DB` | 🟠 **Alta** | Exposição de dados PII por SQL Injection ou backup sem criptografia | Queries parametrizadas, criptografia AES-256 e menor privilégio |
| **THR-006** | **Denial of Service** | `Redis Cluster` | 🟡 **Média** | Esgotamento de memória por chaves sem TTL ou *cache poisoning* | Definir TTL obrigatório, ACLs Redis e política `maxmemory` |
| **THR-007** | **Repudiation** | `Gateway Adquirente` | 🟠 **Alta** | Falsificação ou repúdio de callback/webhook de confirmação Pix | Validar assinatura HMAC do webhook, mTLS e auditoria imutável |

> Para abrir o resultado final diretamente no Draw.io com as cores, sombras e stencils da biblioteca, abra [`diagrams/ecommerce_dfd_anotado.drawio`](diagrams/ecommerce_dfd_anotado.drawio).

---

## Pré-requisitos

1. **Python 3.10+** (zero pacotes `pip` necessários — usa apenas `stdlib`).
2. **Ollama** instalado e em execução (`http://127.0.0.1:11434`), com o modelo baixado:
   ```bash
   ollama pull qwen2.5-coder:14b
   ```
3. **Draw.io Desktop** ou [app.diagrams.net](https://app.diagrams.net/) para visualizar/editar os diagramas `.drawio`.
4. *(Opcional)* Conta/API Token do **Atlassian Jira** caso queira desativar o modo `DRY_RUN` e sincronizar tickets reais.

---

## Instalação e Configuração

1. Clone o repositório e entre na pasta do projeto:
   ```bash
   git clone https://github.com/hatake1221/threat-modeling-automation.git
   cd threat-modeling-automation
   ```

2. Crie o arquivo `.env` a partir do modelo `.env.example`:
   ```bash
   cp .env.example .env
   ```
   *(No Windows PowerShell: `Copy-Item .env.example .env`)*

3. Ajuste as variáveis no `.env` conforme seu ambiente:
   ```ini
   # Ollama Local
   OLLAMA_URL=http://127.0.0.1:11434
   OLLAMA_MODEL=qwen2.5-coder:14b
   OLLAMA_TIMEOUT=180

   # Atlassian Jira (deixe JIRA_DRY_RUN=true para testar localmente sem alterar o Jira)
   JIRA_DRY_RUN=true
   JIRA_URL=https://sua-empresa.atlassian.net
   JIRA_EMAIL=seu-email@empresa.com
   JIRA_API_TOKEN=
   JIRA_PROJECT_KEY=SEC
   JIRA_ISSUE_TYPE=Task
   ```

---

## Como Executar

### Opção 1: Painel Web Studio (Recomendado)

No Windows, você pode executar `iniciar_automacao.bat`, ou em qualquer sistema operacional rodar:

```bash
python main.py --ui
```

Acesse no navegador: **`http://localhost:8080`**

O painel possui 4 abas:
1. **Analisar Diagrama Draw.io**: selecione um `.drawio` de `diagrams/` (ou cole o XML), mapeie a topologia, execute o Qwen 14B, visualize **Threat Actors / Assets / Security Controls / STRIDE** e baixe o `.drawio` anotado ou relatório `.md`.
2. **Gerar DFD via História / Jira**: escolha um template pronto, informe uma descrição ou busque uma issue do Jira para gerar o DFD e modelar as ameaças automaticamente.
3. **Relatórios Salvos (`docs/`)**: visualize e baixe relatórios Markdown gerados.
4. **Configurações**: atualize URL/modelo do Ollama e credenciais do Jira diretamente pela interface.

### Opção 2: Linha de Comando (CLI)

```bash
# Testar conexão com Ollama e Jira
python threat_cli.py test

# Executar teste rápido com arquitetura de e-commerce de exemplo
python threat_cli.py sample

# Analisar um diagrama .drawio existente, gerar relatório .md e versão _anotado.drawio
python threat_cli.py analyze --diagram diagrams/ecommerce_dfd.drawio --annotate

# Analisar e sincronizar com uma issue do Jira
python threat_cli.py analyze --diagram diagrams/ecommerce_dfd.drawio --jira-issue SEC-101

# Ler história do Jira, gerar DFD, modelar ameaças e publicar de volta
python threat_cli.py from-jira --issue PROJ-101
```

---

## Estrutura do Projeto

```text
.
├── diagrams/                              # Diagramas DFD (.drawio / .xml) e exemplos
│   ├── drawio-threatmodeling-master/      # Biblioteca de stencils michenriksen/drawio-threatmodeling
│   ├── ecommerce_dfd.drawio               # Exemplo de DFD de E-Commerce (Pix / Cartão)
│   ├── ecommerce_dfd_anotado.drawio       # Exemplo anotado com tabelas e stencils
│   ├── exemplo_dfd.drawio                 # Exemplo DFD de referência
│   └── exemplo_dfd_anotado.drawio         # Versão anotada do exemplo
├── docs/                                  # Documentação técnica e relatórios Markdown
│   ├── ARQUITETURA.md                     # Arquitetura detalhada, fluxos, APIs e schemas
│   ├── matriz_stride.md                   # Referência de estrutura STRIDE/DFD
│   └── matriz_stride_exemplo.md           # Exemplo de saída JSON da matriz STRIDE
├── src/                                   # Código-fonte modular (Python stdlib)
│   ├── config.py                          # Carregamento portátil de .env e caminhos relativos
│   ├── drawio_engine.py                   # Parser DFD, gerador XML e anotador michenriksen
│   ├── threat_analyzer.py                 # Integração Ollama (streaming) + relatórios Markdown
│   ├── jira_client.py                     # Cliente REST API v2 do Jira (com Dry-Run)
│   └── web_app.py                         # Servidor HTTP local (ThreadingTCPServer) e UI
├── .env.example                           # Modelo de variáveis de ambiente
├── .gitignore                             # Exclusão de .env, caches e arquivos locais
├── iniciar_automacao.bat                  # Atalho de inicialização para Windows
├── LICENSE                                # Licença MIT
├── main.py                                # Ponto de entrada (Web UI / CLI)
├── README.md                              # Documentação principal
└── threat_cli.py                          # Interface de linha de comando
```

---

## Usando a Biblioteca de Stencils no Draw.io

Para desenhar novos diagramas manualmente com os stencils oficiais incluídos no repositório:

1. Abra o **Draw.io Desktop** ou [app.diagrams.net](https://app.diagrams.net/).
2. Vá em **File > Open Library from > Device...**
3. Selecione o arquivo:
   `diagrams/drawio-threatmodeling-master/drawio-threatmodeling-master/dfd.xml`

---

## Documentação Complementar

Consulte [docs/ARQUITETURA.md](docs/ARQUITETURA.md) para detalhes sobre:
- Fluxo de dados entre `DrawioEngine`, `ThreatAnalyzer`, `JiraClient` e `WebApp`
- Endpoints REST do painel web local
- Contrato JSON retornado pelo Qwen 14B
- Regras de classificação de nós, *Trust Boundaries* e *Swimlanes*

---

## Créditos e Licença

- Padrão visual e biblioteca de stencils DFD baseados em [`michenriksen/drawio-threatmodeling`](https://github.com/michenriksen/drawio-threatmodeling).
- Projeto distribuído sob a licença **MIT** ([LICENSE](LICENSE)).
