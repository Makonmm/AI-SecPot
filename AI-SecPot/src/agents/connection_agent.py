import os
import json
from typing import List, Dict

from langchain_groq import ChatGroq
from langchain.prompts import ChatPromptTemplate
from dotenv import load_dotenv

load_dotenv()

api_key = os.getenv("GROQ_API_KEY")
os.environ["GROQ_API_KEY"] = api_key

connection_info_agent = ChatGroq(model="llama-3.1-8b-instant", temperature=0.7)

prompt_template = ChatPromptTemplate.from_template("""
Analise o seguinte evento de conexão a um honeypot. Correlacione as informações de IP, geolocalização, e dados de reputação e faça sua análise RÁPIDA e RESUMIDA (SUA ANÁLISE NÃO PODE PASSAR DE 2000 CARACTERES).

Baseado nessas informações, forneça uma análise objetiva, RESUMIDA, clara e direta, classifique o nível de ameaça em **baixo**, **moderado** ou **alto**. 

Além disso, forneça uma recomendação direta sobre o que deve ser feito em relação a esse evento.

Dados: {connection_log}
""")

chain = prompt_template | connection_info_agent


def analyze_connection_info(connection_log: Dict) -> str:
    try:
        connection_log_formatted = json.dumps(connection_log)
    except Exception as e:
        raise

    response = chain.invoke({"connection_log": connection_log_formatted})
    return response.content
