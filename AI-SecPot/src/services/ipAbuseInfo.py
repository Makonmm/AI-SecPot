import os
import requests
from dotenv import load_dotenv

load_dotenv()

api_key = os.getenv("IP_ABUSE_API_KEY")
os.environ["IP_ABUSE_API_KEY"] = api_key

def abuse_ip_info(ip_address):
    url = 'https://api.abuseipdb.com/api/v2/check'
    headers = {
        'Key': api_key,
        'Accept': 'application/json',
    }
    params = {
        'ipAddress': ip_address,
        'maxAgeInDays': 90,
        'verbose': ''
    }

    try:
        response = requests.get(url, headers=headers, params=params)
        response.raise_for_status()  
        data = response.json()
        return data
    except requests.exceptions.RequestException as e:
        print(f"Erro ao buscar dados de reputação: {e}")
        return {}

def format_abuse_info(abuse_info_dict):
    if not abuse_info_dict:
        return "Nenhuma informação de reputação encontrada."

    data = abuse_info_dict.get("data", {})
    ip_address = data.get("ipAddress", "N/D")
    is_whitelisted = data.get("isWhitelisted", "N/D")
    score = data.get("abuseConfidenceScore", "N/D")
    country = data.get("countryName", "N/D")
    usage = data.get("usageType", "N/D")
    isp = data.get("isp", "N/D")
    domain = data.get("domain", "N/D")
    total_reports = data.get("totalReports", 0)
    last_report = data.get("lastReportedAt", "Sem histórico")
    hostnames = data.get("hostnames", [])

    reports = data.get("reports", [])
    last_report_obj = reports[0] if reports else {}

    last_comment = last_report_obj.get("comment", "Sem comentário")
    reporter_country = last_report_obj.get("reporterCountryName", "-")
    reporter_country_code = last_report_obj.get("reporterCountryCode", "-")
    reporter_id = last_report_obj.get("reporterId", "-")
    categories = last_report_obj.get("categories", [])
    reported_at = last_report_obj.get("reportedAt", "-")

    categories_str = ", ".join(str(cat) for cat in categories) if categories else "Nenhuma"

    formatted = f"""

- Domínio: {domain}
- Hostnames: {', '.join(hostnames) if hostnames else 'Nenhum'}
- Total de denúncias: {total_reports}
- Última denúncia: {last_report}

🗒️ **Comentário recente:** {last_comment}
- Reportado por: {reporter_country} ({reporter_country_code})
- ID do report: {reporter_id}
- Categorias: {categories_str}
- Data da denúncia: {reported_at}
- Whitelisted: {"Sim" if is_whitelisted else "Não"}
""".strip()

    return formatted
