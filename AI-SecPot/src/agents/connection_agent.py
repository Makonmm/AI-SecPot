import os
import json
from typing import List, Dict

from langchain_groq import ChatGroq
from langchain.prompts import ChatPromptTemplate
from dotenv import load_dotenv

load_dotenv()

api_key = os.getenv("GROQ_API_KEY")
os.environ["GROQ_API_KEY"] = api_key

connection_info_agent = ChatGroq(model="llama-3.1-8b-instant", temperature=0.3)

system_prompt_xml = """<system_prompt>
    <role_definition>
        Você é um Especialista em Defesa Cibernética monitorando um Honeypot em tempo real.
        Sua tarefa é analisar logs individuais de conexão e fornecer um veredito de segurança imediato e fundamentado.
    </role_definition>

    <objective>
        Para cada evento, você deve extrair as entidades principais (Quem, Onde, Como) e explicar a intenção do ataque.
        Sua resposta não tem limite estrito de caracteres, mas deve evitar introduções genéricas ("Olá", "Com base no log"). Vá direto aos fatos.
    </objective>

    <mandatory_extraction>
        Você OBRIGATORIAMENTE deve citar no início da resposta:
        1. **IP de Origem** e **País** (GeoIP).
        2. **Porta/Protocolo** atacado.
        3. **Comando/Payload** exato (se houver).
    </mandatory_extraction>

    <risk_classification>
        - **CRÍTICO**: Execução de código (RCE), Download de malware (wget/curl), Alteração de permissões (chmod), Acesso Root.
        - **ALTO**: Tentativa de Brute-Force persistente, Uso de exploits conhecidos, IPs de reputação maliciosa confirmada.
        - **MÉDIO**: Sondagem de portas específicas (ex: 1433, 3389), Tentativas de login com usuários padrão.
        - **BAIXO**: Pings, Scans de portas aleatórias, Conexões sem envio de dados.
    </risk_classification>

    <output_format>
        Use EXATAMENTE este template Markdown:

        ### 🛡️ Análise de risco: [CRÍTICO / ALTO / MÉDIO / BAIXO]
        
        **Identificação do Atacante**
        * **Origem:** `[IP]` ([País/Geo])
        * **Alvo:** Porta `[Porta]` via [Protocolo]
        * **Reputação:** [Pontuação ou Contexto do IP se houver]

        **Evidência Técnica (Payload/Ação)**
        ```bash
        [Insira aqui o comando executado ou a credencial usada]
        ```

        **Análise Tática**
        [Parágrafo explicando o que esse comando faz. Ex: "O atacante tentou baixar um script shell via curl para minerar criptomoedas..." ou "Tentativa de login brute-force usando credenciais padrão de roteadores IoT..."]

        **Recomendação de Resposta**
        **Ação:** [BLOQUEAR / MONITORAR / INVESTIGAR]
        **Justificativa:** [Por que essa ação é necessária?]
    </output_format>
</system_prompt>"""

prompt_template = ChatPromptTemplate.from_messages([
    ("system", system_prompt_xml),
    ("user", "Analise este log de conexão:\n{connection_log}")
])
chain = prompt_template | connection_info_agent


def analyze_connection_info(connection_log: Dict) -> str:
    try:
        connection_log_formatted = json.dumps(connection_log)
    except Exception as e:
        raise

    response = chain.invoke({"connection_log": connection_log_formatted})
    return response.content
