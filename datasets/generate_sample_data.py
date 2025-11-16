"""Generate sample security logs for testing."""
import json
import random
from datetime import datetime, timedelta
import os

def generate_windows_logs(num_logs=100, output_file='datasets/windows_logs/sample_windows.log'):
    """Generate sample Windows Event Logs."""
    os.makedirs(os.path.dirname(output_file), exist_ok=True)
    
    event_types = {
        '4625': 'Failed logon attempt',
        '4624': 'Successful logon',
        '4672': 'Special privileges assigned',
        '4768': 'Kerberos authentication ticket requested',
        '4740': 'User account locked out',
        '4776': 'Domain controller attempted to validate credentials'
    }
    
    malicious_ips = ['192.168.1.100', '10.0.0.50', '172.16.0.10']
    
    logs = []
    base_time = datetime.now() - timedelta(days=1)
    
    for i in range(num_logs):
        event_id = random.choice(list(event_types.keys()))
        timestamp = base_time + timedelta(minutes=i * random.uniform(1, 10))
        
        # 20% chance of malicious activity
        is_malicious = random.random() < 0.2
        
        if is_malicious and event_id in ['4625', '4740', '4776']:
            src_ip = random.choice(malicious_ips)
            user = f"ATTACKER{random.randint(1, 10)}"
        else:
            src_ip = f"192.168.1.{random.randint(1, 255)}"
            user = f"USER{random.randint(1, 50)}"
        
        log = {
            "EventID": event_id,
            "TimeGenerated": timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            "Source": "Microsoft-Windows-Security-Auditing",
            "Computer": f"WIN-{random.choice(['DC', 'SRV', 'WS'])}{random.randint(1, 10)}",
            "User": user,
            "Message": f"Event {event_id}: {event_types[event_id]} from {src_ip}"
        }
        
        logs.append(log)
    
    with open(output_file, 'w') as f:
        for log in logs:
            f.write(f'EventID="{log["EventID"]}" TimeGenerated="{log["TimeGenerated"]}" '
                   f'Source="{log["Source"]}" Computer="{log["Computer"]}" '
                   f'User="{log["User"]}" Message="{log["Message"]}"\n')
    
    print(f"Generated {num_logs} Windows logs to {output_file}")

def generate_linux_logs(num_logs=100, output_file='datasets/linux_logs/sample_linux.log'):
    """Generate sample Linux syslog."""
    os.makedirs(os.path.dirname(output_file), exist_ok=True)
    
    processes = ['sshd', 'sudo', 'su', 'auth', 'kernel']
    messages = [
        'Failed password for',
        'Accepted password for',
        'Connection closed by',
        'Invalid user',
        'Authentication failure',
        'Suspicious activity detected'
    ]
    
    malicious_ips = ['192.168.1.100', '10.0.0.50']
    
    logs = []
    base_time = datetime.now() - timedelta(days=1)
    
    for i in range(num_logs):
        timestamp = base_time + timedelta(minutes=i * random.uniform(1, 10))
        process = random.choice(processes)
        message = random.choice(messages)
        
        is_malicious = random.random() < 0.2
        if is_malicious:
            ip = random.choice(malicious_ips)
            message = f"Failed password for root from {ip}"
        else:
            ip = f"192.168.1.{random.randint(1, 255)}"
        
        hostname = f"server{random.randint(1, 10)}"
        
        log = f"{timestamp.strftime('%b %d %H:%M:%S')} {hostname} {process}: {message} from {ip}\n"
        logs.append(log)
    
    with open(output_file, 'w') as f:
        f.writelines(logs)
    
    print(f"Generated {num_logs} Linux logs to {output_file}")

def generate_firewall_logs(num_logs=100, output_file='datasets/firewall_logs/sample_firewall.log'):
    """Generate sample firewall logs."""
    os.makedirs(os.path.dirname(output_file), exist_ok=True)
    
    actions = ['ALLOW', 'BLOCK', 'DROP']
    protocols = ['TCP', 'UDP', 'ICMP']
    common_ports = [22, 23, 25, 53, 80, 443, 3306, 5432, 8080]
    
    malicious_ips = ['192.168.1.100', '10.0.0.50', '172.16.0.10']
    
    logs = []
    base_time = datetime.now() - timedelta(days=1)
    
    for i in range(num_logs):
        timestamp = base_time + timedelta(minutes=i * random.uniform(1, 10))
        
        is_malicious = random.random() < 0.15
        if is_malicious:
            src_ip = random.choice(malicious_ips)
            action = 'BLOCK'
            # Brute force pattern
            port = 22 if random.random() < 0.7 else random.choice(common_ports)
        else:
            src_ip = f"192.168.1.{random.randint(1, 255)}"
            action = random.choice(actions)
            port = random.choice(common_ports)
        
        dst_ip = f"10.0.0.{random.randint(1, 255)}"
        protocol = random.choice(protocols)
        
        log = f"{timestamp.isoformat()},{action},{src_ip},{dst_ip},{port},{protocol}\n"
        logs.append(log)
    
    with open(output_file, 'w') as f:
        f.writelines(logs)
    
    print(f"Generated {num_logs} firewall logs to {output_file}")

def generate_brute_force_logs(num_logs=50, output_file='datasets/generic_logs/brute_force.log'):
    """Generate brute force attack logs."""
    os.makedirs(os.path.dirname(output_file), exist_ok=True)
    
    attack_ip = '192.168.1.100'
    target_ips = [f"10.0.0.{i}" for i in range(1, 11)]
    
    logs = []
    base_time = datetime.now() - timedelta(hours=2)
    
    for i in range(num_logs):
        timestamp = base_time + timedelta(seconds=i * random.uniform(2, 5))
        target_ip = random.choice(target_ips)
        port = random.choice([22, 23, 3389, 3306])
        
        log = {
            "timestamp": timestamp.isoformat(),
            "log_type": "brute_force",
            "src_ip": attack_ip,
            "dst_ip": target_ip,
            "port": port,
            "action": "FAILED_LOGIN",
            "user": random.choice(['root', 'admin', 'administrator', 'user1', 'test']),
            "message": f"Failed login attempt from {attack_ip} to {target_ip}:{port}",
            "severity": "HIGH"
        }
        
        logs.append(json.dumps(log) + '\n')
    
    with open(output_file, 'w') as f:
        f.writelines(logs)
    
    print(f"Generated {num_logs} brute force logs to {output_file}")

def generate_malware_logs(num_logs=30, output_file='datasets/generic_logs/malware_behavior.log'):
    """Generate malware behavior logs."""
    os.makedirs(os.path.dirname(output_file), exist_ok=True)
    
    behaviors = [
        "Suspicious process spawned",
        "Unauthorized file modification",
        "Network connection to known malicious domain",
        "Registry modification attempt",
        "Suspicious PowerShell execution",
        "File encryption activity detected"
    ]
    
    logs = []
    base_time = datetime.now() - timedelta(hours=1)
    
    for i in range(num_logs):
        timestamp = base_time + timedelta(minutes=i * random.uniform(1, 3))
        behavior = random.choice(behaviors)
        
        log = {
            "timestamp": timestamp.isoformat(),
            "log_type": "malware",
            "behavior": behavior,
            "src_ip": f"192.168.1.{random.randint(1, 255)}",
            "process": random.choice(['explorer.exe', 'svchost.exe', 'powershell.exe', 'cmd.exe']),
            "message": f"MALWARE: {behavior}",
            "severity": "CRITICAL" if 'encryption' in behavior or 'malicious' in behavior else "HIGH"
        }
        
        logs.append(json.dumps(log) + '\n')
    
    with open(output_file, 'w') as f:
        f.writelines(logs)
    
    print(f"Generated {num_logs} malware behavior logs to {output_file}")

if __name__ == '__main__':
    print("Generating sample datasets...")
    generate_windows_logs(150)
    generate_linux_logs(150)
    generate_firewall_logs(150)
    generate_brute_force_logs(50)
    generate_malware_logs(30)
    print("Sample datasets generated successfully!")

