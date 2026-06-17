#!/usr/bin/env python3
"""
Advanced Penetration Testing Framework
Main application entry point
"""

import os
import sys
import yaml
import logging
from pathlib import Path

# Add project root to path
PROJECT_ROOT = Path(__file__).parent
sys.path.insert(0, str(PROJECT_ROOT))

from core.scanner import VulnerabilityScanner
from core.metasploit_wrapper import MetasploitWrapper
from core.report_generator import ReportGenerator
from core.scheduler import TaskScheduler
from api.server import create_app

def setup_logging(config):
    """Configure logging based on config"""
    log_config = config.get('logging', {})
    log_dir = Path(log_config.get('file', './logs/framework.log')).parent
    log_dir.mkdir(parents=True, exist_ok=True)
    
    logging.basicConfig(
        level=getattr(logging, log_config.get('level', 'INFO')),
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.FileHandler(log_config.get('file', './logs/framework.log')),
            logging.StreamHandler()
        ]
    )
    return logging.getLogger(__name__)

def load_config(config_path='config.yaml'):
    """Load configuration from YAML file"""
    if not os.path.exists(config_path):
        raise FileNotFoundError(f"Configuration file not found: {config_path}")
    
    with open(config_path, 'r') as f:
        return yaml.safe_load(f)

def initialize_directories(config):
    """Create necessary directories"""
    dirs = [
        Path(config.get('reports', {}).get('output_dir', './reports')),
        Path(config.get('database', {}).get('path', './data')).parent,
        Path(config.get('logging', {}).get('file', './logs')).parent
    ]
    
    for dir_path in dirs:
        dir_path.mkdir(parents=True, exist_ok=True)

def main():
    """Main entry point"""
    try:
        # Load configuration
        config = load_config()
        
        # Initialize directories
        initialize_directories(config)
        
        # Setup logging
        logger = setup_logging(config)
        logger.info("Starting Penetration Testing Framework")
        
        # Initialize core components
        scanner = VulnerabilityScanner(config.get('scanner', {}))
        metasploit = MetasploitWrapper(config.get('metasploit', {}))
        report_gen = ReportGenerator(config.get('reports', {}))
        scheduler = TaskScheduler(config.get('scheduler', {}))
        
        # Create and run Flask app
        app = create_app(scanner, metasploit, report_gen, scheduler, config)
        
        logger.info("Framework initialized successfully")
        logger.info("Starting web server on http://0.0.0.0:5000")
        
        app.run(host='0.0.0.0', port=5000, debug=True)
        
    except Exception as e:
        print(f"Error starting framework: {e}")
        sys.exit(1)

if __name__ == '__main__':
    main()
