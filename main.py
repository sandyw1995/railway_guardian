# filename: main.py
import time
import requests
import sys
import re
from web3 import Web3

# --- Configuration for THIS Guardian ---
# Your API keys are placed here.
NETWORK_CONFIG = {
    "name": "Ethereum",
    "rpc_url": "https://mainnet.infura.io/v3/aca6d4e86a9943faaa4698af7c8eab69",
    "scan_api_url": "https://api.etherscan.io/api",
    "scan_api_key": "QSDJMBSBU242AU2F7MPGMYP4NCR5QIPWWA"
}
CRITICAL_KEYWORDS = ["owner", "admin", "governance", "set", "migrate", "upgrade", "pause", "unpause", "withdraw", "sweep", "destruct", "init", "kill"]
LOG_FILE = "phoenix_vulnerabilities.txt" # This file will be created on the server
# ------------------------------------

def get_source_code(session, address):
    params = { 'module': 'contract', 'action': 'getsourcecode', 'address': address, 'apikey': NETWORK_CONFIG['scan_api_key'] }
    try:
        response = session.get(NETWORK_CONFIG['scan_api_url'], params=params, timeout=20)
        response.raise_for_status()
        data = response.json()
        if data['status'] == '1' and data['result'][0]['SourceCode']:
            source_code = data['result'][0]['SourceCode']
            if source_code.startswith('{{'): source_code = source_code[1:-1]
            if source_code.startswith('{'):
                import json
                try:
                    sources = json.loads(source_code)['sources']
                    return "\n".join([content['content'] for content in sources.values()])
                except: return source_code
            else:
                return source_code
    except Exception as e:
        print(f"  [~] API Error for {address}: {e}")
    return None

def analyze_code(source_code):
    vulnerabilities = []
    source_code_lower = source_code.lower()
    for line in source_code_lower.split('\n'):
        if "function" in line and ("public" in line or "external" in line) and not ("onlyowner" in line or "onlyadmin" in line):
            for keyword in CRITICAL_KEYWORDS:
                if keyword in line:
                    vulnerabilities.append(f"Potential Unprotected Function: {line.strip()}")
                    break
    if ".call.value" in source_code_lower:
        vulnerabilities.append("Potential Re-entrancy Risk: Contract uses low-level '.call.value'.")
    return vulnerabilities

def process_contract(session, contract_address, block_num):
    print(f"    [+] Analyzing: {contract_address}")
    source_code = get_source_code(session, contract_address)
    if source_code:
        vulnerabilities = analyze_code(source_code)
        if vulnerabilities:
            print("\n" + "="*70)
            print(f"  [!!!] PHOENIX ALERT! POTENTIAL VULNERABILITY FOUND! [!!!]")
            print(f"  [+] Network: {NETWORK_CONFIG['name']}")
            print(f"  [+] Contract: {contract_address} (Block: {block_num})")
            for vuln in vulnerabilities: print(f"  [!] {vuln}")
            print("="*70 + "\n")
            # We print to log instead of writing to a file on Railway
            # as file system is ephemeral.
            print(f"VULNERABILITY_LOG: Network={NETWORK_CONFIG['name']}, Contract={contract_address}, Block={block_num}, Issues={vulnerabilities}")


def scan_blocks(w3, session, start, end):
    print(f"\n[*] Scanning blocks on {NETWORK_CONFIG['name']} from {start} to {end}...")
    for block_num in range(start, end + 1):
        try:
            # Using print flush to see logs immediately on Railway
            print(f"  -> Scanning Block #{block_num}...", end='\r', flush=True)
            block = w3.eth.get_block(block_num, full_transactions=True)
            for tx in block.transactions:
                if tx['to'] is None and len(tx['input']) > 4:
                    receipt = w3.eth.get_transaction_receipt(tx.hash)
                    if receipt and receipt.contractAddress:
                        time.sleep(0.2) # To respect the 5 req/sec limit of the scan API
                        process_contract(session, receipt.contractAddress, block_num)
        except Exception as e:
            print(f"\n    [!] Error scanning block {block_num}: {e}")

def watch_new_blocks(w3, session):
    last_block = w3.eth.block_number
    while True:
        try:
            latest_block = w3.eth.block_number
            if latest_block > last_block:
                scan_blocks(w3, session, last_block + 1, latest_block)
                last_block = latest_block
            print(f"[*] Scanned up to block {latest_block}. Waiting...", end='\r', flush=True)
            time.sleep(15)
        except Exception as e:
            print(f"\n  [!] Error in watch loop: {e}. Waiting 60s...")
            time.sleep(60)

def main():
    print(f"--- Phoenix Guardian on Railway - {NETWORK_CONFIG['name']} ---")
    
    # This script will run in real-time mode by default on Railway
    # The mode selection is removed for simplicity of deployment.
    
    w3 = Web3(Web3.HTTPProvider(NETWORK_CONFIG['rpc_url']))
    if not w3.is_connected():
        print(f"[X] FATAL: Could not connect to {NETWORK_CONFIG['name']} RPC.")
        return
    print(f"[+] Connected to {NETWORK_CONFIG['name']}.")

    with requests.Session() as session:
        watch_new_blocks(w3, session)

if __name__ == "__main__":
    main()
