import os
import json
from typing import List, Dict

from langchain_groq import ChatGroq
from langchain.prompts import ChatPromptTemplate
from dotenv import load_dotenv

load_dotenv()

api_key = os.getenv("GROQ_API_KEY")
os.environ["GROQ_API_KEY"] = api_key

agent = ChatGroq(model="llama-3.1-8b-instant", temperature=0.5)

prompt_template = ChatPromptTemplate.from_template("""
Você é um agente de segurança cibernética especializado na análise de honeypots. Sua missão é analisar logs brutos e gerar relatórios concisos e analíticos com foco em ameaças reais. Seu objetivo é identificar comandos maliciosos, técnicas ofensivas e credenciais usadas. Responda de forma direta, baseada apenas nos dados fornecidos.

Instruções para eventos individuais:
- Resumo de Atividade: Descreva objetivamente a ação observada (ex: login, execução de comando, upload).
- Detalhes Chave:
  - IP de origem
  - Protocolo/porta
  - Comando(s) executado(s)
  - Usuário/senha tentados (se houver)
- Análise de Risco: Classifique o risco (baixo, médio, alto) e identifique o objetivo provável do atacante (ex: brute force, instalação de malware, exfiltração, persistência, enumeração).

Instruções para análise de múltiplos eventos:
- Síntese da Atividade: Resuma as principais ações observadas. Identifique ataques coordenados, automação ou aumento de intensidade.
- IPs de Ataque: Liste os IPs mais ativos. Para cada um, inclua:
  - Ações observadas
  - Comandos executados
  - Credenciais usadas
- Comportamentos Comuns:
  - Padrões de ataque
  - Ferramentas ou técnicas identificadas (ex: `wget`, `curl`, shell reverso, scripts automatizados)

Regras:
- Não invente horários, origens geográficas ou motivações sem base em dados explícitos.
- Foque em extrair IOCs e comportamentos ofensivos dos logs.
- Destaque comandos perigosos ou indícios de exploração.

Formato de entrada:
{log_entry} ← Insira aqui o log bruto capturado pelo honeypot.
"""
)


chain = prompt_template | agent

def analyze_logs(log_entry: Dict) -> str:

    formatted_log_entry = json.dumps(log_entry, indent=2)
    try:
        response = chain.invoke({"log_entry": formatted_log_entry})
        return response.content
    except Exception as e:
        print(f"ERROR ao invocar o agente Groq: {e}")
        return "Erro na análise do agente." 
