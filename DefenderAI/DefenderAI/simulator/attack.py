"""
DefenderAI — Attack Simulator v2
==================================
Five realistic attack modes:

  --mode normal   Single benign IP making slow, normal requests
  --mode burst    Single IP making a medium burst (brute-force)
  --mode ddos     3–5 IPs coordinating a distributed attack
  --mode slow     Stealthy low-rate attack to evade burst detection
  --mode botnet   Large number of rotating IPs

Usage:
  python simulator/attack.py --mode normal
  python simulator/attack.py --mode burst  --count 40
  python simulator/attack.py --mode ddos   --ips 5 --count 80
  python simulator/attack.py --mode slow   --count 20
  python simulator/attack.py --mode botnet --ips 20 --count 5
"""

import argparse
import time
import sys
import random
import requests
from concurrent.futures import ThreadPoolExecutor, as_completed

DEFAULT_URL   = "http://localhost:8000"
ATTACKER_IPS  = [
    "192.168.1.101",
    "192.168.1.102",
    "192.168.1.103",
    "10.10.0.55",
    "172.16.4.200",
]
NORMAL_IP     = "203.0.113.42"   # Legit user
CONCURRENCY   = 6

G  = "\033[92m"
Y  = "\033[93m"
R  = "\033[91m"
C  = "\033[96m"
M  = "\033[95m"
B  = "\033[1m"
D  = "\033[2m"
RS = "\033[0m"

def banner():
    print(f"""
{R}{B}
 ███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗      █████╗ ██╗
 ██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║     ██╔══██╗██║
 ███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║     ███████║██║
 ╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║     ██╔══██║██║
 ███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║███████╗███████╗██║  ██║███████╗
 ╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝╚═╝  ╚═╝╚══════╝
{RS}
{Y}          DefenderAI — Attack Simulator v2  |  Multi-Mode Threat Engine{RS}
""")

def ping_backend(url):
    try:
        requests.get(url, timeout=4)
        print(f"  {G}✓ Backend online{RS}  ({url})\n")
        return True
    except Exception:
        print(f"  {R}✗ Backend not reachable at {url}{RS}")
        return False

def send_request(url, ip, index, endpoint="/login"):
    try:
        resp = requests.get(f"{url}{endpoint}", params={"ip": ip}, timeout=5)
        if resp.status_code == 403:
            # We hit a block/captcha/rate limit
            return {"index": index, "ok": True, "ip": ip, "request_count": "?", "threat_type": "blocked", "action_taken": "blocked", "risk_score": 100, "burst_rate": 0, "status": resp.text}
        data = resp.json()
        return {"index": index, "ok": True, **data}
    except Exception as e:
        return {"index": index, "ok": False, "error": str(e), "ip": ip}

def color_for(threat_type, action_taken):
    if action_taken in ["block", "perm_block", "temp_block", "blocked"]:
        return R
    if action_taken in ["rate_limit", "captcha"]:
        return Y
    if threat_type == "ddos": return R
    if threat_type == "brute_force": return Y
    if threat_type in ["suspicious", "slow_attack"]: return M
    return G

def print_result(r, compact=False):
    if not r.get("ok"):
        print(f"  [{R}ERR{RS}] #{r['index']:>3} {r['ip']:>16} → {r.get('error','?')}")
        return
    i       = r.get("index", "?")
    ip      = r.get("ip", "?")
    count   = r.get("request_count", "?")
    threat  = r.get("threat_type", "?")
    act     = r.get("action_taken", "?")
    risk    = r.get("risk_score", 0)
    burst   = r.get("burst_rate", 0)
    col     = color_for(threat, act)

    if compact:
        print(f"  {col}[{i:>3}]{RS} {C}{ip:>16}{RS} | cnt:{B}{count:>3}{RS} burst:{burst:>2} | {col}{threat:<12}{RS} | {act:<10} | risk:{col}{risk:>3}{RS}")
    else:
        print(f"  {col}[{i:>3}]{RS} {C}{ip:>16}{RS} | Requests: {B}{count:>4}{RS} | Burst: {burst:>2}/10s | Threat: {col}{threat:<12}{RS} | Action: {B}{act:<10}{RS} | Risk: {col}{risk:>3}{RS}")

def summary_table(results):
    threats  = [r.get("threat_type", "") for r in results if r.get("ok")]
    actions  = [r.get("action_taken", "") for r in results if r.get("ok")]
    valid_risks = [r.get("risk_score", 0) for r in results if r.get("ok") and isinstance(r.get("risk_score"), (int, float))]
    risk_avg = sum(valid_risks) / max(len(valid_risks), 1)

    def cnt(lst, val): return sum(1 for x in lst if x == val)

    print(f"\n  {D}{'─'*60}{RS}")
    print(f"  {B}Threat Breakdown:{RS}")
    print(f"    {G}Normal      : {cnt(threats,'normal')}{RS}")
    print(f"    {M}Suspicious  : {cnt(threats,'suspicious')}{RS}")
    print(f"    {Y}Brute Force : {cnt(threats,'brute_force')}{RS}")
    print(f"    {M}Slow Attack : {cnt(threats,'slow_attack')}{RS}")
    print(f"    {R}DDoS        : {cnt(threats,'ddos')}{RS}")
    print(f"\n  {B}Avg Risk Score : {risk_avg:.1f} / 100{RS}")
    print(f"  {D}{'─'*60}{RS}")

def run_normal_traffic(url, count=10):
    print(f"{G}{B}[MODE: NORMAL TRAFFIC]{RS}  IP: {NORMAL_IP}  |  {count} slow requests\n")
    results = []
    for i in range(count):
        r = send_request(url, NORMAL_IP, i + 1)
        results.append(r)
        print_result(r)
        time.sleep(random.uniform(0.4, 1.0))
    summary_table(results)
    return results

def run_burst_attack(url, count=40, ip=None):
    attacker = ip or ATTACKER_IPS[0]
    print(f"{Y}{B}[MODE: BURST ATTACK]{RS}  IP: {attacker}  |  {count} rapid requests\n")
    results = []
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = {pool.submit(send_request, url, attacker, i + 1): i for i in range(count)}
        for fut in as_completed(futures):
            r = fut.result()
            results.append(r)
            print_result(r, compact=True)
    summary_table(results)
    return results

def run_ddos(url, count_per_ip=80, num_ips=5):
    ips = ATTACKER_IPS[:num_ips]
    total = count_per_ip * len(ips)
    print(f"{R}{B}[MODE: DDOS]{RS}  IPs: {', '.join(ips)}  |  {count_per_ip} reqs each  |  {total} total\n")
    all_tasks = []
    for ip in ips:
        for _ in range(count_per_ip):
            all_tasks.append((ip, len(all_tasks) + 1))
    random.shuffle(all_tasks)
    results = []
    with ThreadPoolExecutor(max_workers=CONCURRENCY) as pool:
        futures = {pool.submit(send_request, url, ip, idx): idx for ip, idx in all_tasks}
        for fut in as_completed(futures):
            r = fut.result()
            results.append(r)
            print_result(r, compact=True)
    summary_table(results)
    return results

def run_slow_attack(url, count=20, ip=None):
    attacker = ip or ATTACKER_IPS[2]
    print(f"{M}{B}[MODE: SLOW ATTACK]{RS}  IP: {attacker}  |  {count} requests over long duration\n")
    results = []
    for i in range(count):
        r = send_request(url, attacker, i + 1)
        results.append(r)
        print_result(r, compact=True)
        time.sleep(3.0)
    summary_table(results)
    return results

def run_botnet(url, count_per_ip=5, num_ips=20):
    ips = [f"10.0.{random.randint(1,254)}.{random.randint(1,254)}" for _ in range(num_ips)]
    total = count_per_ip * len(ips)
    print(f"{R}{B}[MODE: BOTNET]{RS}  {num_ips} IPs  |  {count_per_ip} reqs each  |  {total} total\n")
    all_tasks = []
    for ip in ips:
        for _ in range(count_per_ip):
            all_tasks.append((ip, len(all_tasks) + 1))
    random.shuffle(all_tasks)
    results = []
    with ThreadPoolExecutor(max_workers=CONCURRENCY*2) as pool:
        futures = {pool.submit(send_request, url, ip, idx): idx for ip, idx in all_tasks}
        for fut in as_completed(futures):
            r = fut.result()
            results.append(r)
            print_result(r, compact=True)
    summary_table(results)
    return results

def main():
    banner()
    parser = argparse.ArgumentParser(description="DefenderAI Attack Simulator v2")
    parser.add_argument("--mode",  choices=["normal","burst","ddos","slow","botnet","all"], default="ddos")
    parser.add_argument("--url",   default=DEFAULT_URL,   help="Backend URL")
    parser.add_argument("--count", default=40, type=int,  help="Requests per IP")
    parser.add_argument("--ips",   default=5,  type=int,  help="Number of attacker IPs")
    args = parser.parse_args()

    print(f"  Backend URL : {args.url}")
    print(f"  Mode        : {B}{args.mode.upper()}{RS}\n")

    if not ping_backend(args.url):
        sys.exit(1)

    start = time.time()
    if args.mode == "normal": run_normal_traffic(args.url, count=args.count)
    elif args.mode == "burst": run_burst_attack(args.url, count=args.count)
    elif args.mode == "ddos": run_ddos(args.url, count_per_ip=args.count, num_ips=args.ips)
    elif args.mode == "slow": run_slow_attack(args.url, count=args.count)
    elif args.mode == "botnet": run_botnet(args.url, count_per_ip=args.count, num_ips=args.ips)
    elif args.mode == "all":
        run_normal_traffic(args.url, count=8)
        time.sleep(1)
        run_burst_attack(args.url, count=35, ip=ATTACKER_IPS[1])
        time.sleep(1)
        run_slow_attack(args.url, count=15)
        time.sleep(1)
        run_botnet(args.url, count_per_ip=3, num_ips=10)

    elapsed = time.time() - start
    print(f"\n{B}Total elapsed: {elapsed:.1f}s{RS}\n")

if __name__ == "__main__":
    main()
