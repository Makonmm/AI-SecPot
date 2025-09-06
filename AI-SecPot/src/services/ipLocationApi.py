import requests

def ip_info(query):
    try:
        response = requests.get(f"http://ip-api.com/json/{query}")
        info = response.json()

        if response.status_code != 200:
            if 'status' in info and info['status'] == 'fail':
                return f"Erro na API: {info.get('message', 'Mensagem de erro desconhecida')}"
            else:
                return f"Erro HTTP: Status {response.status_code}"
        else:
            return info
    except requests.exceptions.RequestException as e:
        return f"Erro de conexão: {e}"
    except json.JSONDecodeError as e:
        print("Erro ao tentar decodificar o objeto JSON")
        return {}
def format_ip_info(info_dict):
    if info_dict.get('status') == 'success':
        country = info_dict.get('country', 'N/A')
        country_code = info_dict.get('countryCode', 'N/A')
        region_name = info_dict.get('regionName', 'N/A')
        postal_code = info_dict.get('zip', 'N/A')
        lat = info_dict.get('lat', 'N/A')
        lon = info_dict.get('lon', 'N/A')
        city = info_dict.get('city', 'N/A')
        isp = info_dict.get('isp', 'N/A')
        query_ip = info_dict.get('query', 'N/A')

        formatted_string = (
            f"\n"
            f"🔍 **Detalhes de localização do IP [{query_ip}]**\n"
            f"  - **Localização:** {city}, {region_name}, {country}\n"
            f"  - **Coordenadas:** {lat}, {lon}\n"
            f"  - **CEP:** {postal_code}\n"
            f"  - **Provedor de Internet (ISP):** {isp}\n"
        )
        return formatted_string
    elif info_dict.get('status') == 'fail':
        message = info_dict.get('message', 'Erro na API.')
        return f"**Erro ao buscar geo informações do IP:** {message}"
    else:
        return "**Resposta da API em formato inesperado.**"
