import socket
import sys
import concurrent.futures
import time

def scan_port(ip, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.5)
        result = sock.connect_ex((ip, port))
        sock.close()
        if result == 0:
            return port
    except:
        pass
    return None

def main():
    if len(sys.argv) < 2:
        print("Usage: py tiny_nmap.py <target_ip>")
        sys.exit(1)
        
    target = sys.argv[1].split('/')[0] # remove CIDR if any
    if target.startswith('http'):
        target = target.replace('http://', '').replace('https://', '')
        
    # Extended top ports
    ports = [20, 21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5432, 5900, 8080, 8443]
    
    print(f"Starting ALISS Python NMAP Fallback on {target}...")
    print(f"Scanning top {len(ports)} ports...")
    
    start_time = time.time()
    open_ports = []
    
    try:
        target_ip = socket.gethostbyname(target)
    except Exception as e:
        print(f"Failed to resolve {target}: {e}")
        sys.exit(1)
        
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
        futures = {executor.submit(scan_port, target_ip, port): port for port in ports}
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if res:
                open_ports.append(res)
                
    print(f"\nScan completed in {time.time() - start_time:.2f} seconds.")
    if open_ports:
        print(f"Host is up ({target_ip}).")
        print("PORT\tSTATE\tSERVICE")
        for p in sorted(open_ports):
            print(f"{p}/tcp\topen\tunknown")
    else:
        print("All scanned ports are filtered/closed.")

if __name__ == "__main__":
    main()
