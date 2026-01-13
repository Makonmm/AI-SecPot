import os
import requests
import time
from dotenv import load_dotenv

load_dotenv()


class WebHookSender:

    def __init__(self, url=None):
        self.webhook_url = url or os.getenv("DISCORD_WEBHOOK")

    def send_text(self, message: str, max_try=5, delay=5):
        chunk_message = message[:2000]
        attempt = 0
        while max_try > attempt:
            try:
                if len(message) >= 2000:
                    print("Mensagem muito grande, enviando chunk")
                    payload = {"content": chunk_message}
                    response = requests.post(
                        self.webhook_url, json=payload, timeout=60)
                    response.raise_for_status()
                    return True
                else:
                    payload = {"content": message}
                    response = requests.post(
                        self.webhook_url, json=payload, timeout=60)
                    response.raise_for_status()
                    return True
            except Exception as e:
                print(
                    f"ERRO: {e}. Tentando novamente, tentativa: {attempt + 1}/{max_try}...")
                attempt += 1
                if max_try > attempt:
                    time.sleep(delay)
        print("O erro persistiu, verifique a url do webhook e/ou reinicie o programa")
        return False

    def send_log_info(self, ip: str, command: str, analysis: str):
        message = (
            f"**----------------------------------------------------------------**\n"
            f"⚠️ **Alerta de comandos no Honeypot**\n\n"
            f"📍 **IP:** `{ip}`\n"
            f"💻 **Comando:** `{command}`\n"
            f"🧠 **Análise do Agente:**\n```{analysis}```\n"
        )
        self.send_text(message)

    def send_logs_general(self, ip: str, port: int, timestamp: str, geo_info, analysis, abuse=None):
        message = (
            f"**----------------------------------------------------------------**\n"
            f"⚠️  **Alerta de conexão no Honeypot**\n\n"
            f"✅ **Conexão recebida, possível tentativa de reconhecimento...**\n"
            f"📍 **IP: `{ip}:{port}`**\n"
            f"🕒 **Horário: {timestamp}**\n"
            f"🌎 **Informações de geolocalização do IP:\n** {geo_info}\n"
            #            f"🔐 **Reputação do IP [ {ip} ]\n** {abuse}\n"
            f"🧠 **Análise do Agente: **\n```{analysis}```\n "

        )
#        if len(message) > 1900:
 #           message = message[:1897] + "...\n"
        self.send_text(message)

    def send_log_file_upload(self, ip: str, file, timestamp: str, message: str):
        message = (
            f"**----------------------------------------------------------------**\n"
            f"⚠️  **Alerta de UPLOAD de arquivo no Honeypot**\n\n"
            f"[📦] **O seguinte arquivo foi enviado ao servidor: {file}**\n"
            f"[-->] **Mensagem**: `{message}**`\n\n"
            f"📍 **IP**: `{ip}`\n"
            f"🕒 **Horário: {timestamp}**\n"
        )
        self.send_text(message)

    def send_relatory(self, relatory):
        message = (
            f"\n\n"
            f"**----------------------------------------------------------------**\n"
            f"[📝]**Relatóro dos logs da última hora** \n\n"
            f"```{relatory}```"

        )
        return self.send_text(message)

    def send_credentials(self, user, password, ip):
        message = (
            f"**----------------------------------------------------------------**\n"
            f"⚠️  **Alerta Login Detectado**\n\n"
            f"📍 **IP: {ip}**\n"
            f"🗝️ **Credenciais utilizadas: {user}/{password}**\n"
        )
        self.send_text(message)
