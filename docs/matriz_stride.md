# Análise AppSec utilizando a metodologia STRIDE e DFD

## Estrutura de Dados de Fluxo (DFD)

### Entidades
1. **Usuário Final**
2. **API Gateway**
3. **Auth Service**
4. **Core Service**
5. **PostgreSQL**

### Processos
1. **Autenticação**
   - O Usuário Final envia suas credenciais para o Auth Service.
   - O Auth Service verifica as credenciais e retorna um token de autenticação se as credenciais forem válidas.

2. **Autorização**
   - O Usuário Final envia o token de autenticação para o API Gateway.
   - O API Gateway verifica o token e permite ou nega o acesso ao Core Service.

3. **Processamento de Requisições**
   - O Core Service processa as requisições do Usuário Final.
   - O Core Service interage com o PostgreSQL para armazenar ou recuperar dados.

### Armazéns de Dados
1. **Base de Dados PostgreSQL**
   - Armazena informações de usuários, sessões e outros dados relevantes.

### Fronteiras de Confiança
1. **Fronteira entre Usuário Final e API Gateway**
2. **Fronteira entre API Gateway e Auth Service**
3. **Fronteira entre API Gateway e Core Service**
4. **Fronteira entre Core Service e PostgreSQL**

## Análise STRIDE

### Threat: Spoofing (Falsificação)
- **Descrição**: Um ator malicioso pode se passar por um usuário legítimo.
- **Impacto**: Acesso não autorizado ao sistema.
- **Mitigação**: Implementar autenticação de dois fatores e verificar a origem das requisições.

### Threat: Tampering (Alteração)
- **Descrição**: Um ator malicioso pode alterar dados em trânsito.
- **Impacto**: Integridade dos dados comprometida.
- **Mitigação**: Usar HTTPS para criptografar comunicações e assinar dados antes de armazená-los.

### Threat: Repudiation (Negação)
- **Descrição**: Um ator malicioso pode negar ter realizado uma ação.
- **Impacto**: Falta de auditoria e rastreabilidade.
- **Mitigação**: Manter logs detalhados de todas as ações e usar assinaturas digitais.

### Threat: Information Disclosure (Divulgação de Informações)
- **Descrição**: Um ator malicioso pode acessar informações confidenciais.
- **Impacto**: Dados sensíveis expostos.
- **Mitigação**: Implementar políticas de acesso restritas e usar criptografia para dados sensíveis.

### Threat: Denial of Service (Negação de Serviço)
- **Descrição**: Um ator malicioso pode fazer com que o sistema fique indisponível.
- **Impacto**: Interrupção dos serviços.
- **Mitigação**: Implementar limites de taxa de requisições, usar balanceadores de carga e monitorar o sistema para detectar e mitigar ataques.

### Threat: Elevation of Privilege (Elevação de Privilegios)
- **Descrição**: Um ator malicioso pode obter privilégios adicionais.
- **Impacto**: Acesso não autorizado a recursos sensíveis.
- **Mitigação**: Implementar controles de acesso rigorosos e auditar regularmente as permissões dos usuários.

Esta análise fornece uma visão geral da segurança da arquitetura de microsserviços proposta, identificando e mitigando os principais riscos associados a cada componente do sistema.
