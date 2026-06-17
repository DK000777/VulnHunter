"""
Multi-target Scheduling Module
Manages scheduled penetration testing tasks across multiple targets
"""

import schedule
import time
import threading
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Callable
from dataclasses import dataclass, asdict, field
from enum import Enum
import json
from pathlib import Path

logger = logging.getLogger(__name__)

class TaskStatus(Enum):
    """Task status enumeration"""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"

class TaskPriority(Enum):
    """Task priority enumeration"""
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

@dataclass
class ScheduledTask:
    """Scheduled task data structure"""
    task_id: str
    name: str
    targets: List[str]
    task_type: str  # 'scan', 'exploit', 'report'
    schedule_type: str  # 'once', 'interval', 'cron'
    schedule_value: str  # interval in seconds or cron expression
    status: TaskStatus = TaskStatus.PENDING
    priority: TaskPriority = TaskPriority.MEDIUM
    created_at: str = None
    next_run: str = None
    last_run: str = None
    retry_count: int = 0
    max_retries: int = 3
    result: Optional[Dict] = None
    error_message: Optional[str] = None
    
    def __post_init__(self):
        if self.created_at is None:
            self.created_at = datetime.now().isoformat()
    
    def to_dict(self):
        return {
            **asdict(self),
            'status': self.status.value,
            'priority': self.priority.value
        }

class TaskScheduler:
    """Multi-target task scheduler"""
    
    def __init__(self, config: Dict):
        self.config = config
        self.max_concurrent = config.get('max_concurrent_scans', 5)
        self.default_interval = config.get('default_interval', 3600)
        self.retry_attempts = config.get('retry_attempts', 3)
        
        self.tasks: Dict[str, ScheduledTask] = {}
        self.running_tasks: Dict[str, threading.Thread] = {}
        self.task_counter = 0
        
        # Callback functions
        self.scan_callback: Optional[Callable] = None
        self.exploit_callback: Optional[Callable] = None
        self.report_callback: Optional[Callable] = None
        
        # Scheduler thread
        self.scheduler_thread = None
        self.running = False
        
        # Task storage
        self.storage_path = Path('./data/scheduled_tasks.json')
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)
        
        # Load existing tasks
        self._load_tasks()
    
    def set_callbacks(self, scan_callback: Callable, exploit_callback: Callable, report_callback: Callable):
        """Set callback functions for task execution"""
        self.scan_callback = scan_callback
        self.exploit_callback = exploit_callback
        self.report_callback = report_callback
    
    def start(self):
        """Start the scheduler"""
        if self.running:
            logger.warning("Scheduler already running")
            return
        
        self.running = True
        self.scheduler_thread = threading.Thread(target=self._run_scheduler, daemon=True)
        self.scheduler_thread.start()
        logger.info("Task scheduler started")
    
    def stop(self):
        """Stop the scheduler"""
        self.running = False
        if self.scheduler_thread:
            self.scheduler_thread.join(timeout=5)
        logger.info("Task scheduler stopped")
    
    def _run_scheduler(self):
        """Main scheduler loop"""
        while self.running:
            try:
                schedule.run_pending()
                self._check_task_completion()
                time.sleep(1)
            except Exception as e:
                logger.error(f"Scheduler error: {e}")
                time.sleep(5)
    
    def _check_task_completion(self):
        """Check for completed tasks and clean up"""
        completed_tasks = []
        
        for task_id, thread in list(self.running_tasks.items()):
            if not thread.is_alive():
                completed_tasks.append(task_id)
                del self.running_tasks[task_id]
        
        for task_id in completed_tasks:
            task = self.tasks.get(task_id)
            if task:
                logger.info(f"Task {task_id} completed")
    
    def add_task(self, name: str, targets: List[str], task_type: str, 
                 schedule_type: str = 'once', schedule_value: str = None,
                 priority: TaskPriority = TaskPriority.MEDIUM) -> str:
        """Add a new scheduled task"""
        self.task_counter += 1
        task_id = f"task_{self.task_counter}"
        
        if schedule_value is None:
            schedule_value = str(self.default_interval)
        
        task = ScheduledTask(
            task_id=task_id,
            name=name,
            targets=targets,
            task_type=task_type,
            schedule_type=schedule_type,
            schedule_value=schedule_value,
            priority=priority,
            max_retries=self.retry_attempts
        )
        
        self.tasks[task_id] = task
        
        # Schedule the task
        if schedule_type == 'once':
            schedule.every(int(schedule_value)).seconds.do(self._execute_task, task_id).tag(task_id)
        elif schedule_type == 'interval':
            schedule.every(int(schedule_value)).seconds.do(self._execute_task, task_id).tag(task_id)
        elif schedule_type == 'daily':
            schedule.every().day.at(schedule_value).do(self._execute_task, task_id).tag(task_id)
        elif schedule_type == 'weekly':
            schedule.every().week.at(schedule_value).do(self._execute_task, task_id).tag(task_id)
        
        # Calculate next run time
        task.next_run = self._calculate_next_run(schedule_type, schedule_value)
        
        self._save_tasks()
        logger.info(f"Task {task_id} added: {name}")
        
        return task_id
    
    def _calculate_next_run(self, schedule_type: str, schedule_value: str) -> str:
        """Calculate next run time for task"""
        now = datetime.now()
        
        if schedule_type == 'once' or schedule_type == 'interval':
            next_run = now + timedelta(seconds=int(schedule_value))
        elif schedule_type == 'daily':
            time_parts = schedule_value.split(':')
            hour, minute = int(time_parts[0]), int(time_parts[1])
            next_run = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
            if next_run <= now:
                next_run += timedelta(days=1)
        elif schedule_type == 'weekly':
            next_run = now + timedelta(weeks=1)
        else:
            next_run = now + timedelta(hours=1)
        
        return next_run.isoformat()
    
    def _execute_task(self, task_id: str):
        """Execute a scheduled task"""
        task = self.tasks.get(task_id)
        if not task:
            logger.error(f"Task {task_id} not found")
            return
        
        # Check if task is already running
        if task.status == TaskStatus.RUNNING:
            logger.warning(f"Task {task_id} already running")
            return
        
        # Check concurrent task limit
        if len(self.running_tasks) >= self.max_concurrent:
            logger.warning(f"Max concurrent tasks reached, queuing {task_id}")
            return
        
        # Update task status
        task.status = TaskStatus.RUNNING
        task.last_run = datetime.now().isoformat()
        task.next_run = self._calculate_next_run(task.schedule_type, task.schedule_value)
        
        # Execute in separate thread
        thread = threading.Thread(target=self._run_task, args=(task_id,), daemon=True)
        self.running_tasks[task_id] = thread
        thread.start()
    
    def _run_task(self, task_id: str):
        """Run task execution logic"""
        task = self.tasks.get(task_id)
        if not task:
            return
        
        try:
            logger.info(f"Executing task {task_id}: {task.name}")
            
            # Execute based on task type
            if task.task_type == 'scan':
                result = self._execute_scan_task(task)
            elif task.task_type == 'exploit':
                result = self._execute_exploit_task(task)
            elif task.task_type == 'report':
                result = self._execute_report_task(task)
            else:
                raise ValueError(f"Unknown task type: {task.task_type}")
            
            task.result = result
            task.status = TaskStatus.COMPLETED
            task.retry_count = 0
            
            logger.info(f"Task {task_id} completed successfully")
            
        except Exception as e:
            logger.error(f"Task {task_id} failed: {e}")
            task.status = TaskStatus.FAILED
            task.error_message = str(e)
            task.retry_count += 1
            
            # Retry if attempts remaining
            if task.retry_count < task.max_retries:
                logger.info(f"Retrying task {task_id} (attempt {task.retry_count + 1})")
                task.status = TaskStatus.PENDING
                schedule.every(60).seconds.do(self._execute_task, task_id).tag(f"{task_id}_retry")
        
        finally:
            self._save_tasks()
    
    def _execute_scan_task(self, task: ScheduledTask) -> Dict:
        """Execute scan task"""
        if not self.scan_callback:
            raise Exception("Scan callback not set")
        
        results = []
        for target in task.targets:
            try:
                result = self.scan_callback(target)
                results.append(result.to_dict() if hasattr(result, 'to_dict') else result)
            except Exception as e:
                logger.error(f"Scan failed for {target}: {e}")
                results.append({'target': target, 'error': str(e)})
        
        return {'targets': task.targets, 'results': results}
    
    def _execute_exploit_task(self, task: ScheduledTask) -> Dict:
        """Execute exploit task"""
        if not self.exploit_callback:
            raise Exception("Exploit callback not set")
        
        results = []
        for target in task.targets:
            try:
                result = self.exploit_callback(target)
                results.append(result.to_dict() if hasattr(result, 'to_dict') else result)
            except Exception as e:
                logger.error(f"Exploit failed for {target}: {e}")
                results.append({'target': target, 'error': str(e)})
        
        return {'targets': task.targets, 'results': results}
    
    def _execute_report_task(self, task: ScheduledTask) -> Dict:
        """Execute report task"""
        if not self.report_callback:
            raise Exception("Report callback not set")
        
        results = []
        for target in task.targets:
            try:
                result = self.report_callback(target)
                results.append(result)
            except Exception as e:
                logger.error(f"Report generation failed for {target}: {e}")
                results.append({'target': target, 'error': str(e)})
        
        return {'targets': task.targets, 'results': results}
    
    def cancel_task(self, task_id: str) -> bool:
        """Cancel a scheduled task"""
        task = self.tasks.get(task_id)
        if not task:
            return False
        
        # Cancel scheduled job
        schedule.clear(task_id)
        
        # Cancel running task
        if task_id in self.running_tasks:
            task.status = TaskStatus.CANCELLED
            # Note: Thread cancellation is not directly supported in Python
            # The task will complete but won't be retried
        
        task.status = TaskStatus.CANCELLED
        self._save_tasks()
        logger.info(f"Task {task_id} cancelled")
        
        return True
    
    def delete_task(self, task_id: str) -> bool:
        """Delete a task"""
        if task_id not in self.tasks:
            return False
        
        # Cancel first
        self.cancel_task(task_id)
        
        # Remove from tasks
        del self.tasks[task_id]
        
        self._save_tasks()
        logger.info(f"Task {task_id} deleted")
        
        return True
    
    def get_task(self, task_id: str) -> Optional[Dict]:
        """Get task information"""
        task = self.tasks.get(task_id)
        if task:
            return task.to_dict()
        return None
    
    def get_all_tasks(self) -> List[Dict]:
        """Get all tasks"""
        return [task.to_dict() for task in self.tasks.values()]
    
    def get_tasks_by_status(self, status: TaskStatus) -> List[Dict]:
        """Get tasks by status"""
        return [
            task.to_dict() 
            for task in self.tasks.values() 
            if task.status == status
        ]
    
    def get_running_tasks(self) -> List[Dict]:
        """Get currently running tasks"""
        return self.get_tasks_by_status(TaskStatus.RUNNING)
    
    def get_pending_tasks(self) -> List[Dict]:
        """Get pending tasks"""
        return self.get_tasks_by_status(TaskStatus.PENDING)
    
    def update_task(self, task_id: str, **kwargs) -> bool:
        """Update task parameters"""
        task = self.tasks.get(task_id)
        if not task:
            return False
        
        for key, value in kwargs.items():
            if hasattr(task, key):
                setattr(task, key, value)
        
        self._save_tasks()
        logger.info(f"Task {task_id} updated")
        
        return True
    
    def _save_tasks(self):
        """Save tasks to storage"""
        try:
            tasks_data = {
                'tasks': [task.to_dict() for task in self.tasks.values()],
                'task_counter': self.task_counter
            }
            
            with open(self.storage_path, 'w') as f:
                json.dump(tasks_data, f, indent=2, default=str)
                
        except Exception as e:
            logger.error(f"Failed to save tasks: {e}")
    
    def _load_tasks(self):
        """Load tasks from storage"""
        try:
            if not self.storage_path.exists():
                return
            
            with open(self.storage_path, 'r') as f:
                data = json.load(f)
            
            self.task_counter = data.get('task_counter', 0)
            
            for task_data in data.get('tasks', []):
                task = ScheduledTask(
                    task_id=task_data['task_id'],
                    name=task_data['name'],
                    targets=task_data['targets'],
                    task_type=task_data['task_type'],
                    schedule_type=task_data['schedule_type'],
                    schedule_value=task_data['schedule_value'],
                    status=TaskStatus(task_data.get('status', 'pending')),
                    priority=TaskPriority(task_data.get('priority', 2)),
                    created_at=task_data.get('created_at'),
                    next_run=task_data.get('next_run'),
                    last_run=task_data.get('last_run'),
                    retry_count=task_data.get('retry_count', 0),
                    max_retries=task_data.get('max_retries', 3),
                    result=task_data.get('result'),
                    error_message=task_data.get('error_message')
                )
                
                self.tasks[task.task_id] = task
                
                # Reschedule if not completed
                if task.status != TaskStatus.COMPLETED and task.status != TaskStatus.CANCELLED:
                    if task.schedule_type == 'once':
                        schedule.every(int(task.schedule_value)).seconds.do(self._execute_task, task.task_id).tag(task.task_id)
                    elif task.schedule_type == 'interval':
                        schedule.every(int(task.schedule_value)).seconds.do(self._execute_task, task.task_id).tag(task.task_id)
                    elif task.schedule_type == 'daily':
                        schedule.every().day.at(task.schedule_value).do(self._execute_task, task.task_id).tag(task.task_id)
                    elif task.schedule_type == 'weekly':
                        schedule.every().week.at(task.schedule_value).do(self._execute_task, task.task_id).tag(task.task_id)
            
            logger.info(f"Loaded {len(self.tasks)} tasks from storage")
            
        except Exception as e:
            logger.error(f"Failed to load tasks: {e}")
    
    def get_statistics(self) -> Dict:
        """Get scheduler statistics"""
        total_tasks = len(self.tasks)
        running = len(self.get_running_tasks())
        pending = len(self.get_pending_tasks())
        completed = len(self.get_tasks_by_status(TaskStatus.COMPLETED))
        failed = len(self.get_tasks_by_status(TaskStatus.FAILED))
        
        return {
            'total_tasks': total_tasks,
            'running': running,
            'pending': pending,
            'completed': completed,
            'failed': failed,
            'success_rate': (completed / total_tasks * 100) if total_tasks > 0 else 0,
            'active_threads': len(self.running_tasks)
        }
