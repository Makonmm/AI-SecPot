import os
import threading
import json
import time
import psutil
import traceback
from collections import deque
from datetime import datetime, timedelta, UTC, timezone
from queue import Queue, Empty
from concurrent.futures import ThreadPoolExecutor
from agents.analyzer_agent import analyze_logs
from agents.connection_agent import analyze_connection_info
from utils.webhook import WebHookSender
from services.ipLocationApi import ip_info, format_ip_info
from services.ipAbuseInfo import abuse_ip_info, format_abuse_info

LOG_PATH = "/opt/cowrie/var/log/cowrie/cowrie.json"
SENDER = WebHookSender()
event_queue = Queue()
stop_event = threading.Event()


def format_timestamp(timestamp_str):
    try:
        dt_utc = datetime.strptime(
            timestamp_str, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
        return dt_utc.astimezone(timezone(timedelta(hours=-3))).strftime("%d/%m/%Y  %H:%M:%S")
    except Exception as e:
        print(f"Erro ao formatar timestamp: {e}")
        return "Desconhecido"


def tail_log(filepath):
    while not os.path.exists(filepath):
        print(f"[*] Aguardando arquivo de log Cowrie em {filepath}...")
        time.sleep(5)

    with open(filepath, "r") as f:
        f.seek(0, os.SEEK_END)
        while not stop_event.is_set():
            line = f.readline()
            if not line:
                time.sleep(0.2)
                continue
            try:
                log_entry = json.loads(line.strip())
                event_queue.put(log_entry)
            except json.JSONDecodeError as e:
                print(f"[!] JSON inválido: {e}")


def get_logs_from_last_hour(filepath, minutes=60):
    logs = deque(maxlen=50)
    interval = timedelta(minutes=minutes)
    start_time = datetime.now(UTC)

    try:
        with open(filepath, "r") as f:
            f.seek(0, os.SEEK_END)

            while (datetime.now(UTC) - start_time) < interval:
                line = f.readline()
                if not line:
                    time.sleep(0.2)
                    continue
                try:
                    log_entry = json.loads(line.strip())
                    timestamp = log_entry.get("timestamp")
                    if timestamp:
                        log_time = datetime.strptime(
                            timestamp, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
                        if log_time >= (datetime.now(UTC) - interval):
                            logs.append(log_entry)
                except Exception as e:
                    print(f"[!] Erro no log: {e}")
                    print(f"[!] Linha com erro: {line.strip()}")

        return list(logs)
    except FileNotFoundError:
        print(f"[!] Arquivo de log não encontrado: {filepath}")
        return []


def extract_command_event(log_entry):
    timestamp = format_timestamp(log_entry.get("timestamp", ""))
    eid = log_entry.get("eventid")
    if eid == "cowrie.command.input":
        return {"ip": log_entry.get("src_ip", "UNKNOWN IP"), "command": log_entry.get("input", "")}
    elif eid == "cowrie.session.connect":
        return {"ip": log_entry.get("src_ip", "UNKNOWN IP"), "port": log_entry.get("src_port", "UNKNOWN PORT"), "time": timestamp}
    elif eid == "cowrie.login.success":
        return {"ip": log_entry.get("src_ip", "UNKNOWN IP"), "user": log_entry.get("username", ""), "pass": log_entry.get("password", ""), "time": timestamp}
    elif eid == "cowrie.session.file_upload":
        return {"ip": log_entry.get("src_ip", "UNKNOWN IP"), "file": log_entry.get("filename", ""), "time": timestamp, "msg": log_entry.get("message", "")}
    return None


def handle_connection_event(ip, port, timestamp):
    try:
        geo_info = ip_info(ip)
        abuse_info = abuse_ip_info(ip)
        return {
            "ip": ip,
            "port": port,
            "timestamp": timestamp,
            "geo_info": format_ip_info(geo_info),
            "abuse": format_abuse_info(abuse_info)
        }
    except Exception as e:
        print(f"[❌] Erro em handle_connection_event: {e}")
        return None


def check_future_result(future):
    try:
        future.result()
    except Exception as e:
        print(f"[❌] Erro em uma tarefa assíncrona: {e}")
        traceback.print_exc()


def process_event(executor, log_entry):
    info = extract_command_event(log_entry)
    if not info:
        return
    try:
        if "command" in info:
            print("Comando detectado no servidor")
            analysis = analyze_connection_info(log_entry)
            future = executor.submit(
                SENDER.send_log_info, ip=info["ip"], command=info["command"], analysis=analysis)
            future.add_done_callback(check_future_result)
        elif "pass" in info:
            print("Login detectado no servidor")
            future = executor.submit(
                SENDER.send_credentials, user=info["user"], password=info["pass"], ip=info["ip"])
            future.add_done_callback(check_future_result)
        elif "file" in info:
            print("Upload de arquivo detectado")
            future = executor.submit(
                SENDER.send_log_file_upload, ip=info["ip"], file=info["file"], timestamp=info["time"], message=info["msg"])
            future.add_done_callback(check_future_result)
        elif "port" in info:
            print(f"Conexão detectada as {datetime.now(UTC)}")
            data = handle_connection_event(
                ip=info["ip"], port=info["port"], timestamp=info["time"])
            if data:
                analysis = analyze_connection_info(data)
                future = executor.submit(
                    SENDER.send_logs_general, **data, analysis=analysis)
                future.add_done_callback(check_future_result)
    except Exception as e:
        print(
            f"[❌] Erro ao tentar processar evento: {e}\n{traceback.format_exc()}")


def event_worker(executor):
    while not stop_event.is_set():
        try:
            log_entry = event_queue.get(timeout=5)
            process_event(executor, log_entry)
            event_queue.task_done()
        except Empty:
            pass
        except Exception as e:
            print(f"[!] Worker falhou: {e}")
            if 'log_entry' in locals():
                event_queue.task_done()


def periodic_summary():
    while not stop_event.is_set():
        try:
            logs = get_logs_from_last_hour(LOG_PATH, minutes=60)
            if logs:
                report = analyze_logs(logs)
                SENDER.send_relatory(relatory=report)
            print("[#] Relatório enviado")
        except Exception as e:
            print(f"[!] Falha no relatório: {e}")


def memory_monitor(threshold_mb=512):
    while not stop_event.is_set():
        mem = psutil.virtual_memory()
        if mem.used / 1024 / 1024 > threshold_mb:
            print(
                f"[⚠️] Alerta: Uso de memória alto: {mem.used / 1024 / 1024:.2f}MB")
        time.sleep(60)


def main():
    print(
        f"[⚠️] Iniciando monitoramento do honeypot as {datetime.now(UTC).strftime('%d/%m/%Y %H:%M:%S')}")
    with ThreadPoolExecutor(max_workers=15) as executor:
        for _ in range(15):
            threading.Thread(target=event_worker, args=(
                executor,), daemon=True).start()
        threading.Thread(target=periodic_summary, daemon=True).start()
        threading.Thread(target=memory_monitor, daemon=True).start()
        tail_log(LOG_PATH)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        stop_event.set()
        print("[!] Encerrando... liberando recursos.")
