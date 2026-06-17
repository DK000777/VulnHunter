"""
Automated Vulnerability Scanner Module
Supports NMAP, Nikto, and custom vulnerability detection
"""

import subprocess
import json
import re
import logging
from datetime import datetime
from typing import List, Dict, Optional
from dataclasses import dataclass, asdict
from concurrent.futures import ThreadPoolExecutor, as_completed
import nmap

logger = logging.getLogger(__name__)

@dataclass
class Vulnerability:
    """Vulnerability data structure"""
    id: str
    name: str
    severity: str
    cvss_score: float
    description: str
    affected_service: str
    port: int
    cve_id: Optional[str] = None
    solution: Optional[str] = None
    references: List[str] = None
    
    def __post_init__(self):
        if self.references is None:
            self.references = []

@dataclass
class ScanResult:
    """Scan result data structure"""
    target: str
    scan_type: str
    timestamp: str
    vulnerabilities: List[Vulnerability]
    open_ports: List[Dict]
    services: List[Dict]
    scan_duration: float
    
    def to_dict(self):
        return {
            'target': self.target,
            'scan_type': self.scan_type,
            'timestamp': self.timestamp,
            'vulnerabilities': [asdict(v) for v in self.vulnerabilities],
            'open_ports': self.open_ports,
            'services': self.services,
            'scan_duration': self.scan_duration
        }

class VulnerabilityScanner:
    """Automated vulnerability scanner"""
    
    def __init__(self, config: Dict):
        self.config = config
        self.nm = nmap.PortScanner()
        self.nmap_path = config.get('nmap_path', 'nmap')
        self.default_ports = config.get('default_ports', '1-65535')
        self.timeout = config.get('scan_timeout', 3600)
        self.max_threads = config.get('max_threads', 10)
        
        # Common vulnerability signatures
        self.vuln_signatures = self._load_vulnerability_signatures()
    
    def _load_vulnerability_signatures(self) -> Dict:
        """Load known vulnerability signatures"""
        return {
            'ftp': {
                'anonymous_login': {
                    'severity': 'medium',
                    'cvss': 5.3,
                    'description': 'Anonymous FTP login allowed',
                    'solution': 'Disable anonymous login'
                }
            },
            'http': {
                'directory_listing': {
                    'severity': 'low',
                    'cvss': 3.7,
                    'description': 'Directory listing enabled',
                    'solution': 'Disable directory listing'
                },
                'outdated_server': {
                    'severity': 'medium',
                    'cvss': 6.5,
                    'description': 'Outdated web server version',
                    'solution': 'Update to latest version'
                }
            },
            'ssh': {
                'weak_algorithms': {
                    'severity': 'medium',
                    'cvss': 5.9,
                    'description': 'Weak SSH encryption algorithms',
                    'solution': 'Disable weak ciphers and key exchange algorithms'
                },
                'version_1': {
                    'severity': 'high',
                    'cvss': 7.5,
                    'description': 'SSH protocol version 1 enabled',
                    'solution': 'Disable SSHv1, use SSHv2 only'
                }
            },
            'smb': {
                'smbv1': {
                    'severity': 'high',
                    'cvss': 8.8,
                    'description': 'SMBv1 protocol enabled (WannaCry vulnerable)',
                    'solution': 'Disable SMBv1'
                }
            }
        }
    
    def scan_target(self, target: str, scan_type: str = 'full') -> ScanResult:
        """Perform vulnerability scan on target"""
        logger.info(f"Starting {scan_type} scan on {target}")
        start_time = datetime.now()
        
        try:
            # Port scan
            open_ports = self._port_scan(target)
            
            # Service detection
            services = self._service_detection(target, open_ports)
            
            # Vulnerability detection
            vulnerabilities = self._detect_vulnerabilities(target, services)
            
            duration = (datetime.now() - start_time).total_seconds()
            
            result = ScanResult(
                target=target,
                scan_type=scan_type,
                timestamp=start_time.isoformat(),
                vulnerabilities=vulnerabilities,
                open_ports=open_ports,
                services=services,
                scan_duration=duration
            )
            
            logger.info(f"Scan completed for {target} in {duration:.2f}s")
            logger.info(f"Found {len(vulnerabilities)} vulnerabilities")
            
            return result
            
        except Exception as e:
            logger.error(f"Scan failed for {target}: {e}")
            raise
    
    def _port_scan(self, target: str) -> List[Dict]:
        """Perform port scan using NMAP"""
        logger.info(f"Port scanning {target}")
        
        try:
            self.nm.scan(target, ports=self.default_ports, arguments='-sS -T4')
            
            open_ports = []
            for host in self.nm.all_hosts():
                for proto in self.nm[host].all_protocols():
                    ports = self.nm[host][proto].keys()
                    for port in ports:
                        state = self.nm[host][proto][port]['state']
                        if state == 'open':
                            open_ports.append({
                                'port': port,
                                'protocol': proto,
                                'state': state
                            })
            
            logger.info(f"Found {len(open_ports)} open ports")
            return open_ports
            
        except Exception as e:
            logger.error(f"Port scan failed: {e}")
            return []
    
    def _service_detection(self, target: str, open_ports: List[Dict]) -> List[Dict]:
        """Detect services on open ports"""
        logger.info("Detecting services")
        
        services = []
        for port_info in open_ports:
            port = port_info['port']
            try:
                self.nm.scan(target, ports=str(port), arguments='-sV')
                for host in self.nm.all_hosts():
                    for proto in self.nm[host].all_protocols():
                        if port in self.nm[host][proto]:
                            service_info = self.nm[host][proto][port]
                            services.append({
                                'port': port,
                                'protocol': proto,
                                'service': service_info.get('name', 'unknown'),
                                'version': service_info.get('version', ''),
                                'product': service_info.get('product', ''),
                                'extrainfo': service_info.get('extrainfo', '')
                            })
            except Exception as e:
                logger.warning(f"Service detection failed for port {port}: {e}")
        
        return services
    
    def _detect_vulnerabilities(self, target: str, services: List[Dict]) -> List[Vulnerability]:
        """Detect vulnerabilities based on service information"""
        logger.info("Detecting vulnerabilities")
        
        vulnerabilities = []
        
        for service in services:
            service_name = service['service'].lower()
            version = service.get('version', '')
            
            # Check for known vulnerabilities
            if service_name in self.vuln_signatures:
                for vuln_name, vuln_info in self.vuln_signatures[service_name].items():
                    # Simple version check (can be enhanced)
                    if self._is_vulnerable_version(service_name, version, vuln_name):
                        vuln = Vulnerability(
                            id=f"{service_name}_{vuln_name}",
                            name=vuln_name,
                            severity=vuln_info['severity'],
                            cvss_score=vuln_info['cvss'],
                            description=vuln_info['description'],
                            affected_service=f"{service_name} {version}",
                            port=service['port'],
                            solution=vuln_info['solution']
                        )
                        vulnerabilities.append(vuln)
        
        # Additional vulnerability checks using NSE scripts
        vulnerabilities.extend(self._run_nse_scripts(target, services))
        
        return vulnerabilities
    
    def _is_vulnerable_version(self, service: str, version: str, vuln_name: str) -> bool:
        """Check if service version is vulnerable (simplified)"""
        # This is a simplified check - in production, use CVE database
        if not version:
            return True  # Assume vulnerable if version unknown
        
        # Add specific version checks here
        return True
    
    def _run_nse_scripts(self, target: str, services: List[Dict]) -> List[Vulnerability]:
        """Run NMAP NSE scripts for vulnerability detection"""
        logger.info("Running NSE vulnerability scripts")
        
        vulnerabilities = []
        
        try:
            # Common vulnerability scripts
            nse_scripts = [
                'vuln',
                'auth',
                'brute',
                'exploit'
            ]
            
            for script_category in nse_scripts:
                try:
                    result = self.nm.scan(
                        target,
                        arguments=f'--script={script_category} -T4'
                    )
                    
                    # Parse NSE results
                    for host in self.nm.all_hosts():
                        if host in self.nm and 'script' in str(self.nm[host]):
                            vulnerabilities.extend(
                                self._parse_nse_results(self.nm[host])
                            )
                            
                except Exception as e:
                    logger.warning(f"NSE script {script_category} failed: {e}")
                    
        except Exception as e:
            logger.error(f"NSE script execution failed: {e}")
        
        return vulnerabilities
    
    def _parse_nse_results(self, host_data) -> List[Vulnerability]:
        """Parse NSE script results"""
        vulnerabilities = []
        
        # Parse NSE output and create vulnerability objects
        # This is a simplified parser
        try:
            for proto in host_data.all_protocols():
                for port in host_data[proto]:
                    if 'script' in host_data[proto][port]:
                        for script_name, script_output in host_data[proto][port]['script'].items():
                            if 'vuln' in script_name.lower():
                                vuln = Vulnerability(
                                    id=f"nse_{script_name}",
                                    name=script_name,
                                    severity='medium',
                                    cvss_score=5.0,
                                    description=script_output[:200],
                                    affected_service=f"{proto}/{port}",
                                    port=port,
                                    solution='Review NSE output for remediation'
                                )
                                vulnerabilities.append(vuln)
                                
        except Exception as e:
            logger.warning(f"NSE result parsing failed: {e}")
        
        return vulnerabilities
    
    def scan_multiple_targets(self, targets: List[str], scan_type: str = 'full') -> List[ScanResult]:
        """Scan multiple targets concurrently"""
        logger.info(f"Scanning {len(targets)} targets concurrently")
        
        results = []
        
        with ThreadPoolExecutor(max_workers=self.max_threads) as executor:
            future_to_target = {
                executor.submit(self.scan_target, target, scan_type): target
                for target in targets
            }
            
            for future in as_completed(future_to_target):
                target = future_to_target[future]
                try:
                    result = future.result()
                    results.append(result)
                except Exception as e:
                    logger.error(f"Scan failed for {target}: {e}")
        
        return results
    
    def quick_scan(self, target: str) -> ScanResult:
        """Perform quick scan (top 100 ports)"""
        original_ports = self.default_ports
        self.default_ports = '1-100'
        try:
            return self.scan_target(target, 'quick')
        finally:
            self.default_ports = original_ports
    
    def stealth_scan(self, target: str) -> ScanResult:
        """Perform stealth scan (slow, less detectable)"""
        logger.info(f"Performing stealth scan on {target}")
        
        # Use stealth NMAP options
        try:
            self.nm.scan(target, arguments='-sS -T1 -f --data-length 24')
            return self.scan_target(target, 'stealth')
        except Exception as e:
            logger.error(f"Stealth scan failed: {e}")
            raise
