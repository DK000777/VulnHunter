"""
Metasploit API Integration Module
Provides interface to Metasploit Framework RPC API
"""

import logging
import requests
import json
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, asdict
from datetime import datetime

logger = logging.getLogger(__name__)

@dataclass
class Exploit:
    """Exploit data structure"""
    name: str
    module_type: str
    description: str
    references: List[str]
    platform: List[str]
    rank: int
    authors: List[str]
    
    def to_dict(self):
        return asdict(self)

@dataclass
class Session:
    """Metasploit session data structure"""
    sid: str
    type: str
    tunnel_local: str
    tunnel_peer: str
    via_exploit: str
    via_payload: str
    description: str
    workspace: str
    target_host: str
    target_port: int
    username: str
    uuid: str
    
    def to_dict(self):
        return asdict(self)

@dataclass
class ExploitResult:
    """Exploit execution result"""
    success: bool
    session_id: Optional[str] = None
    error_message: Optional[str] = None
    timestamp: str = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now().isoformat()

class MetasploitWrapper:
    """Wrapper for Metasploit RPC API"""
    
    def __init__(self, config: Dict):
        self.config = config
        self.host = config.get('host', 'localhost')
        self.port = config.get('port', 55553)
        self.username = config.get('username', 'msf')
        self.password = config.get('password', 'password')
        self.token = None
        self.connected = False
        
        # API endpoints
        self.base_url = f"http://{self.host}:{self.port}/api/"
        
    def connect(self) -> bool:
        """Connect to Metasploit RPC API"""
        try:
            logger.info(f"Connecting to Metasploit RPC at {self.host}:{self.port}")
            
            # Authenticate
            auth_data = {
                'username': self.username,
                'password': self.password
            }
            
            response = requests.post(
                f"{self.base_url}auth/login",
                json=auth_data,
                timeout=10
            )
            
            if response.status_code == 200:
                result = response.json()
                if result.get('success') and result.get('token'):
                    self.token = result['token']
                    self.connected = True
                    logger.info("Successfully connected to Metasploit RPC")
                    return True
                else:
                    logger.error("Authentication failed")
                    return False
            else:
                logger.error(f"Connection failed: {response.status_code}")
                return False
                
        except Exception as e:
            logger.error(f"Failed to connect to Metasploit: {e}")
            return False
    
    def _make_request(self, method: str, endpoint: str, data: Dict = None) -> Dict:
        """Make authenticated request to Metasploit API"""
        if not self.connected:
            if not self.connect():
                raise Exception("Not connected to Metasploit")
        
        headers = {
            'Authorization': f'Bearer {self.token}',
            'Content-Type': 'application/json'
        }
        
        url = f"{self.base_url}{endpoint}"
        
        try:
            if method == 'GET':
                response = requests.get(url, headers=headers, timeout=30)
            elif method == 'POST':
                response = requests.post(url, headers=headers, json=data, timeout=30)
            else:
                raise ValueError(f"Unsupported method: {method}")
            
            if response.status_code == 200:
                return response.json()
            else:
                logger.error(f"API request failed: {response.status_code}")
                return {'error': f"HTTP {response.status_code}"}
                
        except Exception as e:
            logger.error(f"Request failed: {e}")
            return {'error': str(e)}
    
    def search_exploits(self, search_term: str) -> List[Exploit]:
        """Search for exploits by term"""
        logger.info(f"Searching for exploits: {search_term}")
        
        result = self._make_request('POST', 'modules/search', {
            'type': 'exploit',
            'term': search_term
        })
        
        exploits = []
        if 'modules' in result:
            for module in result['modules']:
                exploit = Exploit(
                    name=module.get('name', ''),
                    module_type=module.get('type', 'exploit'),
                    description=module.get('description', ''),
                    references=module.get('references', []),
                    platform=module.get('platform', []),
                    rank=module.get('rank', 0),
                    authors=module.get('authors', [])
                )
                exploits.append(exploit)
        
        logger.info(f"Found {len(exploits)} exploits")
        return exploits
    
    def get_exploit_info(self, exploit_name: str) -> Dict:
        """Get detailed information about an exploit"""
        logger.info(f"Getting exploit info: {exploit_name}")
        
        result = self._make_request('POST', 'modules/info', {
            'type': 'exploit',
            'name': exploit_name
        })
        
        return result
    
    def execute_exploit(self, exploit_name: str, options: Dict = None) -> ExploitResult:
        """Execute an exploit module"""
        logger.info(f"Executing exploit: {exploit_name}")
        
        if options is None:
            options = {}
        
        # Create exploit job
        result = self._make_request('POST', 'modules/execute', {
            'type': 'exploit',
            'name': exploit_name,
            'options': options
        })
        
        if result.get('success'):
            session_id = result.get('session_id')
            logger.info(f"Exploit executed successfully, session: {session_id}")
            return ExploitResult(
                success=True,
                session_id=session_id
            )
        else:
            error_msg = result.get('error', 'Unknown error')
            logger.error(f"Exploit execution failed: {error_msg}")
            return ExploitResult(
                success=False,
                error_message=error_msg
            )
    
    def get_sessions(self) -> List[Session]:
        """Get all active sessions"""
        logger.info("Retrieving active sessions")
        
        result = self._make_request('GET', 'sessions')
        
        sessions = []
        if 'sessions' in result:
            for session_data in result['sessions']:
                session = Session(
                    sid=str(session_data.get('id', '')),
                    type=session_data.get('type', ''),
                    tunnel_local=session_data.get('tunnel_local', ''),
                    tunnel_peer=session_data.get('tunnel_peer', ''),
                    via_exploit=session_data.get('via_exploit', ''),
                    via_payload=session_data.get('via_payload', ''),
                    description=session_data.get('description', ''),
                    workspace=session_data.get('workspace', ''),
                    target_host=session_data.get('target_host', ''),
                    target_port=session_data.get('target_port', 0),
                    username=session_data.get('username', ''),
                    uuid=session_data.get('uuid', '')
                )
                sessions.append(session)
        
        logger.info(f"Found {len(sessions)} active sessions")
        return sessions
    
    def session_command(self, session_id: str, command: str) -> Dict:
        """Execute command in a session"""
        logger.info(f"Executing command in session {session_id}: {command}")
        
        result = self._make_request('POST', f'sessions/{session_id}/execute', {
            'command': command
        })
        
        return result
    
    def kill_session(self, session_id: str) -> bool:
        """Kill a session"""
        logger.info(f"Killing session {session_id}")
        
        result = self._make_request('POST', f'sessions/{session_id}/kill')
        
        return result.get('success', False)
    
    def generate_payload(self, payload_type: str, options: Dict = None) -> Dict:
        """Generate a payload"""
        logger.info(f"Generating payload: {payload_type}")
        
        if options is None:
            options = {}
        
        result = self._make_request('POST', 'modules/generate', {
            'type': 'payload',
            'name': payload_type,
            'options': options
        })
        
        return result
    
    def get_exploit_options(self, exploit_name: str) -> Dict:
        """Get required and optional options for an exploit"""
        logger.info(f"Getting options for exploit: {exploit_name}")
        
        result = self._make_request('POST', 'modules/options', {
            'type': 'exploit',
            'name': exploit_name
        })
        
        return result
    
    def auto_exploit(self, target: str, port: int, service: str) -> ExploitResult:
        """Automatically select and execute exploit based on target service"""
        logger.info(f"Auto-exploiting {target}:{port} ({service})")
        
        # Search for relevant exploits
        search_term = f"{service} {port}"
        exploits = self.search_exploits(search_term)
        
        if not exploits:
            logger.warning(f"No exploits found for {service}")
            return ExploitResult(
                success=False,
                error_message=f"No exploits found for service: {service}"
            )
        
        # Select highest ranked exploit
        best_exploit = max(exploits, key=lambda x: x.rank)
        
        # Get required options
        options_info = self.get_exploit_options(best_exploit.name)
        
        # Set basic options
        options = {
            'RHOSTS': target,
            'RPORT': str(port)
        }
        
        # Execute exploit
        return self.execute_exploit(best_exploit.name, options)
    
    def get_console_output(self, console_id: str) -> str:
        """Get output from a Metasploit console"""
        result = self._make_request('GET', f'console/{console_id}/read')
        
        if 'data' in result:
            return result['data']
        return ""
    
    def create_console(self) -> str:
        """Create a new Metasploit console"""
        result = self._make_request('POST', 'console/create')
        
        if result.get('success') and 'id' in result:
            return result['id']
        return ""
    
    def write_console(self, console_id: str, command: str) -> bool:
        """Write command to console"""
        result = self._make_request('POST', f'console/{console_id}/write', {
            'command': command
        })
        
        return result.get('success', False)
    
    def disconnect(self):
        """Disconnect from Metasploit RPC"""
        logger.info("Disconnecting from Metasploit RPC")
        self.connected = False
        self.token = None
