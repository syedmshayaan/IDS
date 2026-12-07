import random
from datetime import datetime
from dashboard.database import insert_alert, insert_packet, insert_sandbox_job
from sandbox.client import send_to_sandbox

CACHE = {
    "ddos":     "ml/injected_cache/ddos.csv",
    "portscan": "ml/injected_cache/portscan.csv",
    "bot":      "ml/injected_cache/bot.csv",
}
LABELS   = {"ddos": "DDoS", "portscan": "PortScan", "bot": "Bot"}
SEVERITY = {"DDoS": "critical", "PortScan": "medium", "Bot": "high"}

def inject(kind, count=10):
    import pandas as pd
    if kind not in CACHE:
        raise ValueError("unknown attack kind")

    label = LABELS[kind]
    rows  = pd.read_csv(CACHE[kind])
    sample = rows.sample(n=min(count, len(rows)), replace=len(rows) < count)

    for _, row in sample.iterrows():
        src_ip = f"10.200.{random.randint(1,254)}.{random.randint(1,254)}"
        dst_ip = "127.0.0.1"
        stamp  = datetime.now().isoformat()

        insert_packet({
            "timestamp": stamp, "src_ip": src_ip, "dst_ip": dst_ip,
            "src_port": random.randint(20000, 60000),
            "dst_port": int(row.get("Destination Port", 80)) or 80,
            "protocol": 6, "length": int(row.get("Average Packet Size", 60)) or 60,
            "flags": "S", "prediction": label,
        })

        payload = f"print('src={src_ip} dst={dst_ip} type={label}')"
        result  = send_to_sandbox(payload)
        insert_sandbox_job({
            "timestamp": stamp, "payload": payload,
            "verdict": result.get("verdict", "unknown"),
            "output": result.get("output", ""), "job_id": result.get("job_id", ""),
        })

        insert_alert({
            "timestamp": stamp, "src_ip": src_ip, "dst_ip": dst_ip,
            "attack_type": label, "severity": SEVERITY[label], "verdict": "ml_labelled",
        })

    print(f"[+] Injected {len(sample)} {label} flows from CICIDS2017")
    return len(sample)
