import re
import argparse
from datetime import datetime

# Patterns d'attaques simples (Signatures)
PATTERNS = {
    "SQL_INJECTION": r"(?i)(union\s+select|' OR '1'='1|--|#)",
    "XSS_ATTACK": r"(?i)(<script>|javascript:|onerror=)",
    "PATH_TRAVERSAL": r"(\.\./\.\./)",
    "SHELL_SHOCK": r"(\(\)\s*\{\s*:;\s*\})"
}

def analyze_log(logfile):
    print(f"[*] Analyzing {logfile} for suspicious activity...")
    issues_found = 0
    
    try:
        with open(logfile, 'r') as f:
            for line_num, line in enumerate(f, 1):
                for attack_type, pattern in PATTERNS.items():
                    if re.search(pattern, line):
                        print(f"[!] ALERT [{attack_type}] on line {line_num}:")
                        print(f"    Payload: {line.strip()[:100]}...") # Affiche un extrait
                        issues_found += 1
    except FileNotFoundError:
        print("Error: Log file not found.")

    print(f"\n[+] Analysis complete. {issues_found} potential threats detected.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Simple Log Analyzer for Security Incidents")
    parser.add_argument("logfile", help="Path to the access log file")
    args = parser.parse_args()
    
    analyze_log(args.logfile)
