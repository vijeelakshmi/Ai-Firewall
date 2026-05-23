from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
from flask_socketio import SocketIO, emit
import threading
import time
import json
import random
import psutil
import subprocess
from datetime import datetime, timedelta
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import numpy as np
import pandas as pd
import joblib
import os
import logging
from collections import deque

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading', 
                   ping_timeout=60, ping_interval=25)

# Helper function for JSON serialization
def json_serializer(obj):
    """JSON serializer for objects not serializable by default json code"""
    if isinstance(obj, (datetime, pd.Timestamp)):
        return obj.isoformat()
    if isinstance(obj, (np.int64, np.int32)):
        return int(obj)
    if isinstance(obj, (np.float64, np.float32)):
        return float(obj)
    if isinstance(obj, set):
        return list(obj)
    raise TypeError(f'Type {type(obj)} not serializable')

# Global data structures
class AIFirewall:
    def __init__(self):
        self.metrics = {
            'total_packets': 0,
            'allowed_packets': 0,
            'blocked_packets': 0,
            'ai_threats': 0,
            'ddos_attacks': 0,
            'port_scans': 0,
            'start_time': datetime.now().isoformat()  # Convert to string
        }
        
        self.rules = self.load_rules()
        self.blocked_ips = {}
        self.threats_log = deque(maxlen=100)
        self.traffic_log = deque(maxlen=1000)
        self.connection_stats = {}
        self.is_running = True
        
        # AI Model
        self.ai_model = self.load_ai_model()
        self.scaler = StandardScaler()
        self.normal_traffic = []
        
        # Traffic simulation thread
        self.simulation_thread = threading.Thread(target=self.traffic_simulation)
        self.simulation_thread.daemon = True
        self.simulation_thread.start()
        
        # Real monitoring thread
        self.monitor_thread = threading.Thread(target=self.real_traffic_monitor)
        self.monitor_thread.daemon = True
        self.monitor_thread.start()
    
    def load_rules(self):
        """Load firewall rules from JSON file"""
        try:
            with open('config/firewall_rules.json', 'r') as f:
                return json.load(f)
        except FileNotFoundError:
            # Default rules
            return {
                "rules": [
                    {
                        "id": 1,
                        "name": "Allow HTTP/HTTPS",
                        "protocol": "TCP",
                        "source_ip": "any",
                        "dest_ip": "any",
                        "src_port": "any",
                        "dst_port": "80,443",
                        "action": "ALLOW",
                        "enabled": True
                    },
                    {
                        "id": 2,
                        "name": "Allow SSH from Internal",
                        "protocol": "TCP",
                        "source_ip": "192.168.1.0/24",
                        "dest_ip": "any",
                        "src_port": "any",
                        "dst_port": "22",
                        "action": "ALLOW",
                        "enabled": True
                    },
                    {
                        "id": 3,
                        "name": "Block Telnet",
                        "protocol": "TCP",
                        "source_ip": "any",
                        "dest_ip": "any",
                        "src_port": "any",
                        "dst_port": "23",
                        "action": "DENY",
                        "enabled": True
                    },
                    {
                        "id": 4,
                        "name": "Block RDP from Internet",
                        "protocol": "TCP",
                        "source_ip": "0.0.0.0/0",
                        "dest_ip": "any",
                        "src_port": "any",
                        "dst_port": "3389",
                        "action": "DENY",
                        "enabled": True
                    }
                ],
                "default_policy": "DENY"
            }
    
    def load_ai_model(self):
        """Load or create AI model"""
        try:
            if os.path.exists('models/ai_model.pkl'):
                return joblib.load('models/ai_model.pkl')
        except:
            pass
        
        # Create a new model for demo
        model = IsolationForest(contamination=0.1, random_state=42)
        # Train with dummy data initially
        dummy_data = np.random.randn(100, 5)
        model.fit(dummy_data)
        # Create models directory if it doesn't exist
        os.makedirs('models', exist_ok=True)
        joblib.dump(model, 'models/ai_model.pkl')
        return model
    
    def check_ip_in_subnet(self, ip, subnet):
        """Check if IP is in subnet (CIDR notation)"""
        if subnet == "any" or subnet == "0.0.0.0/0":
            return True
        
        if '/' not in subnet:
            return ip == subnet
        
        # Simple CIDR check for demo
        try:
            ip_parts = list(map(int, ip.split('.')))
            net_addr, bits = subnet.split('/')
            net_parts = list(map(int, net_addr.split('.')))
            bits = int(bits)
            
            # Calculate mask
            mask = (~((1 << (32 - bits)) - 1)) & 0xFFFFFFFF
            
            # Convert to 32-bit integers
            ip_int = (ip_parts[0] << 24) + (ip_parts[1] << 16) + (ip_parts[2] << 8) + ip_parts[3]
            net_int = (net_parts[0] << 24) + (net_parts[1] << 16) + (net_parts[2] << 8) + net_parts[3]
            
            return (ip_int & mask) == (net_int & mask)
        except:
            return False
    
    def evaluate_packet(self, packet):
        """Evaluate packet against firewall rules"""
        self.metrics['total_packets'] += 1
        
        # Check if IP is blocked
        if packet['src_ip'] in self.blocked_ips:
            self.metrics['blocked_packets'] += 1
            return False, "IP Blocked", "MANUAL"
        
        # AI Detection
        ai_result = self.ai_detect_threat(packet)
        if ai_result['is_threat']:
            self.metrics['ai_threats'] += 1
            self.threats_log.append({
                'timestamp': datetime.now().isoformat(),
                'src_ip': packet['src_ip'],
                'threat_type': ai_result['threat_type'],
                'confidence': ai_result['confidence'],
                'action': 'BLOCKED'
            })
            # Auto-block high confidence threats
            if ai_result['confidence'] > 0.8:
                self.block_ip(packet['src_ip'], f"AI Detected: {ai_result['threat_type']}", 60)
            self.metrics['blocked_packets'] += 1
            return False, f"AI Threat: {ai_result['threat_type']}", "AI"
        
        # Check rules
        for rule in self.rules['rules']:
            if not rule['enabled']:
                continue
            
            # Protocol match
            if rule['protocol'] != 'any' and rule['protocol'] != packet['protocol']:
                continue
            
            # Source IP match
            if not self.check_ip_in_subnet(packet['src_ip'], rule['source_ip']):
                continue
            
            # Destination IP match
            if rule['dest_ip'] != 'any' and not self.check_ip_in_subnet(packet['dest_ip'], rule['dest_ip']):
                continue
            
            # Port matching
            if rule['dst_port'] != 'any':
                rule_ports = str(rule['dst_port']).split(',')
                if str(packet['dst_port']) not in rule_ports:
                    continue
            
            # Rule matched
            if rule['action'] == 'ALLOW':
                self.metrics['allowed_packets'] += 1
                return True, f"Rule: {rule['name']}", "RULE"
            else:
                self.metrics['blocked_packets'] += 1
                return False, f"Rule: {rule['name']}", "RULE"
        
        # Default policy
        if self.rules['default_policy'] == 'ALLOW':
            self.metrics['allowed_packets'] += 1
            return True, "Default Policy", "DEFAULT"
        else:
            self.metrics['blocked_packets'] += 1
            return False, "Default Policy", "DEFAULT"
    
    def ai_detect_threat(self, packet):
        """AI-based threat detection"""
        features = self.extract_features(packet)
        
        # Check for known attack patterns
        threat_type = self.pattern_detection(packet)
        
        if threat_type:
            return {
                'is_threat': True,
                'threat_type': threat_type,
                'confidence': round(random.uniform(0.7, 0.95), 2)
            }
        
        # Use ML model for anomaly detection
        try:
            if len(self.normal_traffic) > 50:  # Only if we have enough training data
                features_scaled = self.scaler.transform([features])
                prediction = self.ai_model.predict(features_scaled)
                if prediction[0] == -1:  # Anomaly
                    return {
                        'is_threat': True,
                        'threat_type': 'Anomalous Traffic',
                        'confidence': round(random.uniform(0.6, 0.85), 2)
                    }
        except Exception as e:
            logger.error(f"AI detection error: {e}")
        
        # Store normal traffic for training
        if packet.get('allowed', False):
            self.normal_traffic.append(features)
            if len(self.normal_traffic) > 1000:
                self.normal_traffic = self.normal_traffic[-1000:]
        
        return {'is_threat': False, 'threat_type': None, 'confidence': 0}
    
    def extract_features(self, packet):
        """Extract features for ML model"""
        # Extract numerical features from packet
        features = [
            len(packet.get('payload', '')),  # Payload size
            packet.get('src_port', 0),        # Source port
            packet.get('dst_port', 0),        # Destination port
            packet.get('packet_size', 64),    # Packet size
            packet.get('ttl', 64),            # TTL
        ]
        return features
    
    def pattern_detection(self, packet):
        """Pattern-based threat detection"""
        # Track connection statistics
        key = f"{packet['src_ip']}:{packet['dest_ip']}"
        current_time = time.time()
        
        # Clean up old stats
        for k in list(self.connection_stats.keys()):
            if current_time - self.connection_stats[k].get('last_seen', 0) > 60:
                del self.connection_stats[k]
        
        if key not in self.connection_stats:
            self.connection_stats[key] = {
                'count': 0,
                'ports': set(),
                'start_time': current_time,
                'last_seen': current_time
            }
        
        stats = self.connection_stats[key]
        stats['count'] += 1
        stats['last_seen'] = current_time
        stats['ports'].add(packet['dst_port'])
        
        # DDoS detection
        if stats['count'] > 100 and (current_time - stats['start_time']) < 5:  # More than 100 packets in 5 seconds
            self.metrics['ddos_attacks'] += 1
            return "DDoS Attack"
        
        # Port scanning detection
        if len(stats['ports']) > 10 and (current_time - stats['start_time']) < 10:  # More than 10 ports in 10 seconds
            self.metrics['port_scans'] += 1
            return "Port Scanning"
        
        # Suspicious ports
        suspicious_ports = [23, 445, 3389, 1433, 5900, 8080, 22, 21]
        if packet['dst_port'] in suspicious_ports and packet['src_ip'].startswith('10.'):
            return "Suspicious Port Access"
        
        return None
    
    def block_ip(self, ip, reason, duration_minutes=60):
        """Block an IP address"""
        expiry = datetime.now().timestamp() + (duration_minutes * 60)
        self.blocked_ips[ip] = {
            'reason': reason,
            'expiry': expiry,
            'timestamp': datetime.now().isoformat(),
            'duration': duration_minutes
        }
    
    def unblock_ip(self, ip):
        """Unblock an IP address"""
        if ip in self.blocked_ips:
            del self.blocked_ips[ip]
    
    def add_rule(self, rule):
        """Add a new firewall rule"""
        rule['id'] = len(self.rules['rules']) + 1
        if 'enabled' not in rule:
            rule['enabled'] = True
        if 'src_port' not in rule:
            rule['src_port'] = 'any'
        if 'dest_ip' not in rule:
            rule['dest_ip'] = 'any'
        if 'source_ip' not in rule:
            rule['source_ip'] = 'any'
        if 'dst_port' not in rule:
            rule['dst_port'] = 'any'
        
        self.rules['rules'].append(rule)
        self.save_rules()
    
    def save_rules(self):
        """Save rules to file"""
        os.makedirs('config', exist_ok=True)
        with open('config/firewall_rules.json', 'w') as f:
            json.dump(self.rules, f, indent=2, default=json_serializer)
    
    def traffic_simulation(self):
        """Simulate network traffic for demo"""
        protocols = ['TCP', 'UDP', 'ICMP']
        services = {
            80: 'HTTP',
            443: 'HTTPS',
            22: 'SSH',
            53: 'DNS',
            25: 'SMTP',
            23: 'TELNET',
            3389: 'RDP',
            21: 'FTP',
            3306: 'MySQL',
            5432: 'PostgreSQL'
        }
        
        while self.is_running:
            try:
                # Generate random packet
                packet = {
                    'timestamp': datetime.now().isoformat(),
                    'src_ip': f"192.168.{random.randint(1, 255)}.{random.randint(1, 255)}",
                    'dest_ip': '192.168.1.100',
                    'protocol': random.choice(protocols),
                    'src_port': random.randint(1024, 65535),
                    'dst_port': random.choice(list(services.keys())),
                    'packet_size': random.randint(64, 1500)
                }
                
                # 5% chance of attack packet
                if random.random() < 0.05:
                    packet['src_ip'] = f"10.0.{random.randint(1, 255)}.{random.randint(1, 255)}"
                    # Simulate attack patterns
                    if random.random() < 0.5:
                        # Port scan
                        packet['dst_port'] = random.choice([22, 23, 80, 443, 3389, 445, 8080, 21, 3306])
                    else:
                        # DDoS
                        packet['packet_size'] = random.randint(1400, 1500)
                        packet['dst_port'] = 80  # Target web server
                
                # Evaluate packet
                allowed, reason, action_type = self.evaluate_packet(packet)
                
                # Log traffic
                log_entry = {
                    **packet,
                    'allowed': allowed,
                    'reason': reason,
                    'action_type': action_type,
                    'service': services.get(packet['dst_port'], 'OTHER')
                }
                
                self.traffic_log.append(log_entry)
                
                # Emit real-time update via WebSocket
                try:
                    socketio.emit('traffic_update', log_entry)
                except Exception as e:
                    logger.error(f"WebSocket emit error: {e}")
                
                # Update metrics periodically
                if len(self.traffic_log) % 10 == 0:
                    try:
                        # Convert metrics to JSON-serializable format
                        metrics_copy = self.metrics.copy()
                        socketio.emit('metrics_update', metrics_copy)
                    except Exception as e:
                        logger.error(f"Metrics emit error: {e}")
                
                time.sleep(random.uniform(0.1, 0.5))
            except Exception as e:
                logger.error(f"Traffic simulation error: {e}")
                time.sleep(1)
    
    def real_traffic_monitor(self):
        """Monitor real network traffic"""
        while self.is_running:
            try:
                # Get network stats using psutil
                net_io = psutil.net_io_counters()
                connections = psutil.net_connections()
                
                # Process active connections
                for conn in connections:
                    if hasattr(conn, 'status') and conn.status == 'ESTABLISHED':
                        if hasattr(conn, 'laddr') and hasattr(conn, 'raddr'):
                            if conn.laddr and conn.raddr:
                                packet = {
                                    'timestamp': datetime.now().isoformat(),
                                    'src_ip': conn.laddr.ip if conn.laddr.ip else '',
                                    'dest_ip': conn.raddr.ip if conn.raddr.ip else '',
                                    'protocol': 'TCP',
                                    'src_port': conn.laddr.port if conn.laddr.port else 0,
                                    'dst_port': conn.raddr.port if conn.raddr.port else 0,
                                    'packet_size': 0,
                                    'real_traffic': True
                                }
                                
                                if packet['src_ip'] and packet['dest_ip']:
                                    allowed, reason, action_type = self.evaluate_packet(packet)
                                    
                                    log_entry = {
                                        **packet,
                                        'allowed': allowed,
                                        'reason': reason,
                                        'action_type': action_type
                                    }
                                    
                                    self.traffic_log.append(log_entry)
                                    try:
                                        socketio.emit('traffic_update', log_entry)
                                    except:
                                        pass
                
                time.sleep(2)
            except Exception as e:
                logger.error(f"Error in real traffic monitor: {e}")
                time.sleep(5)

# Initialize firewall
firewall = AIFirewall()

# API Routes
@app.route('/')
def index():
    # Check if frontend file exists
    frontend_path = os.path.join('..', 'frontend', 'index.html')
    if os.path.exists(frontend_path):
        return send_from_directory('../frontend', 'index.html')
    else:
        return jsonify({
            'message': 'AI Firewall API is running',
            'status': 'online',
            'endpoints': [
                '/api/metrics',
                '/api/rules',
                '/api/blocked-ips',
                '/api/threats',
                '/api/traffic'
            ]
        })

@app.route('/api/metrics', methods=['GET'])
def get_metrics():
    """Get current metrics"""
    start_time = datetime.fromisoformat(firewall.metrics['start_time']) if isinstance(firewall.metrics['start_time'], str) else firewall.metrics['start_time']
    uptime = (datetime.now() - start_time).total_seconds()
    
    metrics_copy = firewall.metrics.copy()
    metrics_copy['uptime'] = round(uptime, 2)
    metrics_copy['active_rules'] = len([r for r in firewall.rules['rules'] if r['enabled']])
    metrics_copy['blocked_ips_count'] = len(firewall.blocked_ips)
    
    # Calculate success rate
    if firewall.metrics['total_packets'] > 0:
        metrics_copy['success_rate'] = round((firewall.metrics['allowed_packets'] / firewall.metrics['total_packets']) * 100, 2)
    else:
        metrics_copy['success_rate'] = 100
    
    return jsonify(metrics_copy)

@app.route('/api/rules', methods=['GET'])
def get_rules():
    """Get all firewall rules"""
    return jsonify(firewall.rules)

@app.route('/api/rules', methods=['POST'])
def add_rule():
    """Add a new firewall rule"""
    try:
        rule = request.json
        required_fields = ['name', 'protocol', 'action']
        if not all(field in rule for field in required_fields):
            return jsonify({'error': 'Missing required fields'}), 400
        
        firewall.add_rule(rule)
        return jsonify({'message': 'Rule added successfully', 'rule': rule}), 201
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/rules/<int:rule_id>', methods=['PUT'])
def update_rule(rule_id):
    """Update a firewall rule"""
    try:
        data = request.json
        for rule in firewall.rules['rules']:
            if rule['id'] == rule_id:
                rule.update(data)
                firewall.save_rules()
                return jsonify({'message': 'Rule updated successfully'}), 200
        return jsonify({'error': 'Rule not found'}), 404
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/rules/<int:rule_id>', methods=['DELETE'])
def delete_rule(rule_id):
    """Delete a firewall rule"""
    try:
        firewall.rules['rules'] = [r for r in firewall.rules['rules'] if r['id'] != rule_id]
        firewall.save_rules()
        return jsonify({'message': 'Rule deleted successfully'}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/blocked-ips', methods=['GET'])
def get_blocked_ips():
    """Get all blocked IPs"""
    # Clean expired blocks
    current_time = time.time()
    expired_ips = []
    for ip, block_info in firewall.blocked_ips.items():
        if block_info['expiry'] < current_time:
            expired_ips.append(ip)
    
    for ip in expired_ips:
        firewall.unblock_ip(ip)
    
    return jsonify(firewall.blocked_ips)

@app.route('/api/blocked-ips', methods=['POST'])
def block_ip():
    """Block an IP address"""
    try:
        data = request.json
        ip = data.get('ip')
        reason = data.get('reason', 'Manual Block')
        duration = data.get('duration', 60)
        
        if not ip:
            return jsonify({'error': 'IP address required'}), 400
        
        firewall.block_ip(ip, reason, duration)
        return jsonify({'message': f'IP {ip} blocked successfully'}), 201
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/blocked-ips/<ip>', methods=['DELETE'])
def unblock_ip(ip):
    """Unblock an IP address"""
    try:
        firewall.unblock_ip(ip)
        return jsonify({'message': f'IP {ip} unblocked successfully'}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/threats', methods=['GET'])
def get_threats():
    """Get recent threats"""
    threats = list(firewall.threats_log)
    return jsonify(threats)

@app.route('/api/traffic', methods=['GET'])
def get_traffic():
    """Get recent traffic"""
    limit = request.args.get('limit', 100, type=int)
    traffic = list(firewall.traffic_log)[-limit:]
    return jsonify(traffic)

@app.route('/api/simulate/attack', methods=['POST'])
def simulate_attack():
    """Simulate various attacks"""
    try:
        attack_type = request.json.get('type', 'ddos')
        
        if attack_type == 'ddos':
            # Simulate DDoS
            attacker_ip = f"10.0.{random.randint(1, 255)}.{random.randint(1, 255)}"
            for _ in range(50):
                packet = {
                    'timestamp': datetime.now().isoformat(),
                    'src_ip': attacker_ip,
                    'dest_ip': '192.168.1.100',
                    'protocol': 'TCP',
                    'src_port': random.randint(1024, 65535),
                    'dst_port': 80,
                    'packet_size': 1500
                }
                firewall.evaluate_packet(packet)
        
        elif attack_type == 'port_scan':
            # Simulate port scan
            attacker_ip = f"10.0.{random.randint(1, 255)}.{random.randint(1, 255)}"
            for port in [22, 23, 80, 443, 3389, 445, 8080, 21, 25, 3306]:
                packet = {
                    'timestamp': datetime.now().isoformat(),
                    'src_ip': attacker_ip,
                    'dest_ip': '192.168.1.100',
                    'protocol': 'TCP',
                    'src_port': random.randint(1024, 65535),
                    'dst_port': port,
                    'packet_size': 64
                }
                firewall.evaluate_packet(packet)
        
        elif attack_type == 'brute_force':
            # Simulate brute force attack
            attacker_ip = f"10.0.{random.randint(1, 255)}.{random.randint(1, 255)}"
            for _ in range(30):
                packet = {
                    'timestamp': datetime.now().isoformat(),
                    'src_ip': attacker_ip,
                    'dest_ip': '192.168.1.100',
                    'protocol': 'TCP',
                    'src_port': random.randint(1024, 65535),
                    'dst_port': 22,  # SSH
                    'packet_size': 128
                }
                firewall.evaluate_packet(packet)
        
        return jsonify({'message': f'{attack_type} attack simulated successfully'}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/ai/train', methods=['POST'])
def train_ai_model():
    """Retrain AI model with new data"""
    try:
        # Collect normal traffic patterns
        normal_traffic = []
        for packet in list(firewall.traffic_log)[-500:]:  # Use last 500 packets
            if packet.get('allowed', False):
                features = firewall.extract_features(packet)
                normal_traffic.append(features)
        
        if len(normal_traffic) > 100:
            normal_traffic = np.array(normal_traffic)
            firewall.scaler.fit(normal_traffic)
            normal_traffic_scaled = firewall.scaler.transform(normal_traffic)
            firewall.ai_model.fit(normal_traffic_scaled)
            os.makedirs('models', exist_ok=True)
            joblib.dump(firewall.ai_model, 'models/ai_model.pkl')
            return jsonify({'message': f'AI model retrained successfully with {len(normal_traffic)} samples'}), 200
        else:
            return jsonify({'error': f'Not enough training data. Need at least 100 samples, have {len(normal_traffic)}'}), 400
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/system/status', methods=['GET'])
def system_status():
    """Get system status"""
    try:
        status = {
            'api_status': 'online',
            'simulation_running': firewall.is_running,
            'ai_model_loaded': firewall.ai_model is not None,
            'active_rules': len(firewall.rules['rules']),
            'blocked_ips': len(firewall.blocked_ips),
            'memory_usage': psutil.Process().memory_percent(),
            'cpu_percent': psutil.cpu_percent()
        }
        return jsonify(status)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# WebSocket events
@socketio.on('connect')
def handle_connect():
    print('Client connected')
    emit('connected', {'data': 'Connected to AI Firewall', 'timestamp': datetime.now().isoformat()})

@socketio.on('disconnect')
def handle_disconnect():
    print('Client disconnected')

@socketio.on('request_metrics')
def handle_metrics_request():
    """Handle client request for current metrics"""
    metrics_copy = firewall.metrics.copy()
    start_time = datetime.fromisoformat(firewall.metrics['start_time']) if isinstance(firewall.metrics['start_time'], str) else firewall.metrics['start_time']
    metrics_copy['uptime'] = (datetime.now() - start_time).total_seconds()
    emit('metrics_update', metrics_copy)

if __name__ == '__main__':
    # Create necessary directories
    os.makedirs('models', exist_ok=True)
    os.makedirs('config', exist_ok=True)
    os.makedirs('logs', exist_ok=True)
    
    print("=" * 50)
    print("AI-Powered Firewall")
    print("=" * 50)
    print(f"Dashboard: http://localhost:5000")
    print(f"API Endpoints: http://localhost:5000/api/")
    print(f"WebSocket: ws://localhost:5000/socket.io/")
    print("=" * 50)
    print("Press Ctrl+C to stop the server")
    print("=" * 50)
    
    try:
        socketio.run(app, host='0.0.0.0', port=5000, debug=True, allow_unsafe_werkzeug=True)
    except KeyboardInterrupt:
        print("\nShutting down firewall...")
        firewall.is_running = False
        print("Firewall stopped.")