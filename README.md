# AI SecPot

**AI SecPot** é um honeypot inteligente baseado no **Cowrie**, projetado para detectar, classificar e relatar atividades maliciosas em tempo real com o suporte de **Inteligência Artificial**. Ele aprimora as capacidades tradicionais de um honeypot com análise contextual, enriquecimento de dados e integração com serviços externos para fornecer informações completas sobre ameaças cibernéticas.

## Principais Funcionalidades:

- **Integração com Cowrie**  

  Construido para rodar sob o Cowrie, AI SecPot herda suporte para sessões SSH e Telnet falsas, além da captura de comandos, uploads de arquivos e muito mais.

- **Classificação por IA com LLM Agent**  
  Todas as ações detectadas são enviadas primeiro para um **Agente de LLM (Large Language Model)**, que realiza a análise e classificação do comportamento antes do envio para o servidor central. Isso permite:
  - Detecção contextualizada
  - Classificação precisa de ameaças
  - Identificação de padrões maliciosos

- **Envio em Tempo Real via Webhook do Discord**  

  Após a análise por IA, os dados são enviados em tempo real para um servidor central através de um webhook no Discord, facilitando a centralização do monitoramento e resposta a incidentes.

- **Enriquecimento de Dados com IP Intelligence**  

  AI SecPot utiliza APIs externas para aumentar a qualidade dos dados:
  - **IPAbuseDB** para verificar a reputação de IPs maliciosos
  - **Geolocalização de IP** para identificar a origem geográfica do ator da ameaça

- **Sinalização de Eventos Relevantes**  

  O honeypot sinaliza e registra diversos tipos de eventos, incluindo:
  - Conexões SSH/Telnet
  - Envio de arquivos para o sistema 
  - Tentativas de login (válidas e inválidas)
  - Comandos executados na sessão falsa
  - Envio de um resumo das últimas interações detectadas no servidor a cada 60 minutos


## Benefícios:

- Automatização da análise de ameaças
- Detecção inteligente com contexto
- Alertas imediatos via Discord
- Facilidade de integração com outras ferramentas de segurança
- Visão aprimorada sobre atividades de ataque com enriquecimento de dados
- Contribui fornecendo um resumo rápido das ações maliciosas para o analista

## Casos de Uso:

- Monitoramento de ameaças em ambientes de rede expostos
- Coleta de inteligência sobre técnicas utilizadas por atacantes, auxiliando em Threat Intelligence
- Análise de comportamento automatizada e em tempo real
- Feed de dados para SOCs, CERTs, analistas de segurança



## Como configurar e utilizar o projeto: