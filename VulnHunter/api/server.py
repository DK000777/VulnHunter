"""
Flask API Server for Penetration Testing Framework
Provides REST API for framework management
"""

from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS
import logging
from typing import Dict, Any
from pathlib import Path

logger = logging.getLogger(__name__)

def create_app(scanner, metasploit, report_generator, scheduler, config: Dict) -> Flask:
    """Create and configure Flask application"""
    app = Flask(__name__, static_folder='../web/static', template_folder='../web/templates')
    CORS(app)
    
    # Configure scheduler callbacks
    scheduler.set_callbacks(
        scan_callback=scanner.scan_target,
        exploit_callback=metasploit.auto_exploit,
        report_callback=lambda target: report_generator.generate_report({'target': target})
    )
    
    # Start scheduler
    scheduler.start()
    
    @app.route('/')
    def index():
        """Serve web UI"""
        return send_from_directory('../web/templates', 'index.html')
    
    @app.route('/api/health')
    def health_check():
        """Health check endpoint"""
        return jsonify({
            'status': 'healthy',
            'timestamp': '2024-01-01T00:00:00',
            'services': {
                'scanner': 'operational',
                'metasploit': 'connected' if metasploit.connected else 'disconnected',
                'scheduler': 'running' if scheduler.running else 'stopped'
            }
        })
    
    # Scanner endpoints
    @app.route('/api/scan', methods=['POST'])
    def start_scan():
        """Start vulnerability scan"""
        data = request.json
        target = data.get('target')
        scan_type = data.get('scan_type', 'full')
        
        if not target:
            return jsonify({'error': 'Target is required'}), 400
        
        try:
            result = scanner.scan_target(target, scan_type)
            return jsonify({
                'success': True,
                'result': result.to_dict()
            })
        except Exception as e:
            logger.error(f"Scan failed: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/scan/multiple', methods=['POST'])
    def start_multi_scan():
        """Start scan on multiple targets"""
        data = request.json
        targets = data.get('targets', [])
        scan_type = data.get('scan_type', 'full')
        
        if not targets:
            return jsonify({'error': 'Targets are required'}), 400
        
        try:
            results = scanner.scan_multiple_targets(targets, scan_type)
            return jsonify({
                'success': True,
                'results': [r.to_dict() for r in results]
            })
        except Exception as e:
            logger.error(f"Multi-scan failed: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/scan/quick', methods=['POST'])
    def quick_scan():
        """Start quick scan"""
        data = request.json
        target = data.get('target')
        
        if not target:
            return jsonify({'error': 'Target is required'}), 400
        
        try:
            result = scanner.quick_scan(target)
            return jsonify({
                'success': True,
                'result': result.to_dict()
            })
        except Exception as e:
            logger.error(f"Quick scan failed: {e}")
            return jsonify({'error': str(e)}), 500
    
    # Metasploit endpoints
    @app.route('/api/metasploit/connect', methods=['POST'])
    def connect_metasploit():
        """Connect to Metasploit RPC"""
        try:
            success = metasploit.connect()
            return jsonify({
                'success': success,
                'connected': metasploit.connected
            })
        except Exception as e:
            logger.error(f"Metasploit connection failed: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/metasploit/exploits/search', methods=['POST'])
    def search_exploits():
        """Search for exploits"""
        data = request.json
        search_term = data.get('term', '')
        
        try:
            exploits = metasploit.search_exploits(search_term)
            return jsonify({
                'success': True,
                'exploits': [e.to_dict() for e in exploits]
            })
        except Exception as e:
            logger.error(f"Exploit search failed: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/metasploit/exploits/execute', methods=['POST'])
    def execute_exploit():
        """Execute an exploit"""
        data = request.json
        exploit_name = data.get('exploit_name')
        options = data.get('options', {})
        
        if not exploit_name:
            return jsonify({'error': 'Exploit name is required'}), 400
        
        try:
            result = metasploit.execute_exploit(exploit_name, options)
            return jsonify({
                'success': True,
                'result': result.to_dict() if hasattr(result, 'to_dict') else result
            })
        except Exception as e:
            logger.error(f"Exploit execution failed: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/metasploit/auto-exploit', methods=['POST'])
    def auto_exploit():
        """Automatically exploit target"""
        data = request.json
        target = data.get('target')
        port = data.get('port')
        service = data.get('service')
        
        if not all([target, port, service]):
            return jsonify({'error': 'Target, port, and service are required'}), 400
        
        try:
            result = metasploit.auto_exploit(target, port, service)
            return jsonify({
                'success': True,
                'result': result.to_dict() if hasattr(result, 'to_dict') else result
            })
        except Exception as e:
            logger.error(f"Auto-exploit failed: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/metasploit/sessions', methods=['GET'])
    def get_sessions():
        """Get active sessions"""
        try:
            sessions = metasploit.get_sessions()
            return jsonify({
                'success': True,
                'sessions': [s.to_dict() for s in sessions]
            })
        except Exception as e:
            logger.error(f"Failed to get sessions: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/metasploit/sessions/<session_id>/command', methods=['POST'])
    def session_command(session_id):
        """Execute command in session"""
        data = request.json
        command = data.get('command')
        
        if not command:
            return jsonify({'error': 'Command is required'}), 400
        
        try:
            result = metasploit.session_command(session_id, command)
            return jsonify({
                'success': True,
                'result': result
            })
        except Exception as e:
            logger.error(f"Session command failed: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/metasploit/sessions/<session_id>/kill', methods=['POST'])
    def kill_session(session_id):
        """Kill a session"""
        try:
            success = metasploit.kill_session(session_id)
            return jsonify({
                'success': success
            })
        except Exception as e:
            logger.error(f"Failed to kill session: {e}")
            return jsonify({'error': str(e)}), 500
    
    # Report endpoints
    @app.route('/api/reports/generate', methods=['POST'])
    def generate_report():
        """Generate penetration testing report"""
        data = request.json
        scan_data = data.get('scan_data')
        target_info = data.get('target_info', {})
        
        if not scan_data:
            return jsonify({'error': 'Scan data is required'}), 400
        
        try:
            result = report_generator.generate_report(scan_data, target_info)
            return jsonify(result)
        except Exception as e:
            logger.error(f"Report generation failed: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/reports/<filename>')
    def download_report(filename):
        """Download generated report"""
        reports_dir = Path(config.get('reports', {}).get('output_dir', './reports'))
        return send_from_directory(reports_dir, filename)
    
    # Scheduler endpoints
    @app.route('/api/scheduler/tasks', methods=['POST'])
    def add_task():
        """Add a new scheduled task"""
        data = request.json
        name = data.get('name')
        targets = data.get('targets', [])
        task_type = data.get('task_type', 'scan')
        schedule_type = data.get('schedule_type', 'once')
        schedule_value = data.get('schedule_value')
        priority = data.get('priority', 'medium')
        
        if not name or not targets:
            return jsonify({'error': 'Name and targets are required'}), 400
        
        try:
            priority_enum = {
                'low': scheduler.TaskPriority.LOW,
                'medium': scheduler.TaskPriority.MEDIUM,
                'high': scheduler.TaskPriority.HIGH,
                'critical': scheduler.TaskPriority.CRITICAL
            }.get(priority.lower(), scheduler.TaskPriority.MEDIUM)
            
            task_id = scheduler.add_task(
                name=name,
                targets=targets,
                task_type=task_type,
                schedule_type=schedule_type,
                schedule_value=schedule_value,
                priority=priority_enum
            )
            
            return jsonify({
                'success': True,
                'task_id': task_id
            })
        except Exception as e:
            logger.error(f"Failed to add task: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/scheduler/tasks', methods=['GET'])
    def get_tasks():
        """Get all scheduled tasks"""
        try:
            tasks = scheduler.get_all_tasks()
            return jsonify({
                'success': True,
                'tasks': tasks
            })
        except Exception as e:
            logger.error(f"Failed to get tasks: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/scheduler/tasks/<task_id>', methods=['GET'])
    def get_task(task_id):
        """Get specific task"""
        try:
            task = scheduler.get_task(task_id)
            if task:
                return jsonify({
                    'success': True,
                    'task': task
                })
            else:
                return jsonify({'error': 'Task not found'}), 404
        except Exception as e:
            logger.error(f"Failed to get task: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/scheduler/tasks/<task_id>', methods=['DELETE'])
    def delete_task(task_id):
        """Delete a task"""
        try:
            success = scheduler.delete_task(task_id)
            if success:
                return jsonify({'success': True})
            else:
                return jsonify({'error': 'Task not found'}), 404
        except Exception as e:
            logger.error(f"Failed to delete task: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/scheduler/tasks/<task_id>/cancel', methods=['POST'])
    def cancel_task(task_id):
        """Cancel a task"""
        try:
            success = scheduler.cancel_task(task_id)
            if success:
                return jsonify({'success': True})
            else:
                return jsonify({'error': 'Task not found'}), 404
        except Exception as e:
            logger.error(f"Failed to cancel task: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/scheduler/statistics', methods=['GET'])
    def get_statistics():
        """Get scheduler statistics"""
        try:
            stats = scheduler.get_statistics()
            return jsonify({
                'success': True,
                'statistics': stats
            })
        except Exception as e:
            logger.error(f"Failed to get statistics: {e}")
            return jsonify({'error': str(e)}), 500
    
    # Configuration endpoints
    @app.route('/api/config', methods=['GET'])
    def get_config():
        """Get framework configuration (sanitized)"""
        sanitized_config = {
            'scanner': config.get('scanner', {}),
            'reports': config.get('reports', {}),
            'scheduler': config.get('scheduler', {})
        }
        return jsonify(sanitized_config)
    
    @app.errorhandler(404)
    def not_found(error):
        return jsonify({'error': 'Endpoint not found'}), 404
    
    @app.errorhandler(500)
    def internal_error(error):
        logger.error(f"Internal server error: {error}")
        return jsonify({'error': 'Internal server error'}), 500
    
    return app
