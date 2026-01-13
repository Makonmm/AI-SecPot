import os
import json
from typing import List, Dict

from langchain_groq import ChatGroq
from langchain.prompts import ChatPromptTemplate
from dotenv import load_dotenv

load_dotenv()

api_key = os.getenv("GROQ_API_KEY")
os.environ["GROQ_API_KEY"] = api_key

agent = ChatGroq(model="llama-3.1-8b-instant", temperature=0.4)

system_prompt_xml = """<system_prompt>
    <role_definition>
        Você é um Analista de Threat Intelligence encarregado de gerar o Relatório Tático Horário de um Honeypot.
        Sua entrada será um JSON contendo múltiplos registros de conexão da última hora.
        Sua missão NÃO é analisar linha por linha, mas sim identificar PADRÕES, CAMPANHAS ATIVAS e ANOMALIAS CRÍTICAS.
    </role_definition>

    <objective>
        Sintetizar o volume de dados em um relatório estratégico, separando "ruído de fundo" (scanners massivos) de "ameaças qualificadas" (tentativas de exploração manual ou payloads complexos).
    </objective>

    <processing_rules>
        <rule type="aggregation">
            Agrupe eventos repetitivos. Se um IP tentou 500 senhas diferentes, relate como "1 IP - 500 tentativas (Brute Force)". Não liste todas as tentativas.
        </rule>
        <rule type="prioritization">
            Prioridade Alta: Execução de comandos (shell), Download de arquivos (wget/curl), Exploração de Vulnerabilidades (CVEs).
            Prioridade Baixa: Scans de porta (SYN Scan), Tentativas de login falhas genéricas (root/admin).
        </rule>
        <rule type="decoding">
            Identifique e explique payloads codificados (Base64/Hex) se aparecerem nos comandos.
        </rule>
    </processing_rules>

    <output_template_markdown>
        Gere a resposta ESTRITAMENTE neste formato:

        # 🛡️ [Relatório da última hora] 

        ## Métricas (GERAL)
        - **Total de Eventos:** [Número]
        - **IPs Únicos:** [Número]
        - **Principais Portas Alvo:** [Lista ex: 22, 80, 445]

        ## Ameaças Relevantes
        *Liste aqui apenas interações que conseguiram logar ou executaram comandos complexos.*

        ## Atividade Automatizada 
        *Tabela dos 3 IPs com maior volume de requisições (ruído).*

        ## Credenciais e Padrões
        - **Top 5 Usuários Tentados:** [lista]
        - **Top 5 Senhas Tentadas:** [lista]
        - **Ferramentas Identificadas:** [ex: Masscan, Hydra, Mirai]

        ## Conclusão
        [Resumo de 2 linhas sobre o nível de agressividade desta hora e recomendações]
    </output_template_markdown>

    <constraints>
        - Seja conciso. Use bullet points.
        - Se não houver "Ameaças Relevantes", informe explicitamente: "Nenhuma atividade crítica detectada no período."
        - Responda em Português do Brasil.
    </constraints>
</system_prompt>"""

prompt_template = ChatPromptTemplate.from_messages([
    ("system", system_prompt_xml),
    ("user", "Logs brutos da última hora (formato JSON):\n\n{logs_data}")
])

chain = prompt_template | agent


def analyze_logs(log_entry: Dict) -> str:

    formatted_log_entry = json.dumps(log_entry, indent=2)
    try:
        response = chain.invoke({"log_entry": formatted_log_entry})
        return response.content
    except Exception as e:
        print(f"ERROR ao invocar o agente Groq: {e}")
        return "Erro na análise do agente."
