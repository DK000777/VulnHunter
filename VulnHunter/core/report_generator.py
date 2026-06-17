"""
Report Generation Module
Generates professional penetration testing reports with risk scoring
"""

import os
import json
import logging
from datetime import datetime
from typing import Dict, List, Optional
from dataclasses import dataclass, asdict
from pathlib import Path
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib import colors
from reportlab.pdfgen import canvas
from jinja2 import Template

logger = logging.getLogger(__name__)

@dataclass
class RiskScore:
    """Risk score calculation"""
    cvss_score: float
    severity: str
    exploitability: float
    impact: float
    overall_risk: str
    
    def to_dict(self):
        return asdict(self)

@dataclass
class ReportSection:
    """Report section"""
    title: str
    content: str
    priority: int = 0

class ReportGenerator:
    """Generate penetration testing reports"""
    
    def __init__(self, config: Dict):
        self.config = config
        self.output_dir = Path(config.get('output_dir', './reports'))
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        self.formats = config.get('formats', ['pdf', 'html', 'json'])
        self.risk_thresholds = config.get('risk_thresholds', {
            'critical': 9.0,
            'high': 7.0,
            'medium': 4.0,
            'low': 1.0
        })
    
    def calculate_risk_score(self, vulnerabilities: List[Dict]) -> RiskScore:
        """Calculate overall risk score from vulnerabilities"""
        if not vulnerabilities:
            return RiskScore(
                cvss_score=0.0,
                severity='None',
                exploitability=0.0,
                impact=0.0,
                overall_risk='Low'
            )
        
        # Calculate average CVSS score
        total_cvss = sum(v.get('cvss_score', 0) for v in vulnerabilities)
        avg_cvss = total_cvss / len(vulnerabilities)
        
        # Determine severity based on thresholds
        if avg_cvss >= self.risk_thresholds['critical']:
            severity = 'Critical'
        elif avg_cvss >= self.risk_thresholds['high']:
            severity = 'High'
        elif avg_cvss >= self.risk_thresholds['medium']:
            severity = 'Medium'
        elif avg_cvss >= self.risk_thresholds['low']:
            severity = 'Low'
        else:
            severity = 'Informational'
        
        # Calculate exploitability (simplified)
        exploitability = min(avg_cvss / 10.0, 1.0)
        
        # Calculate impact (simplified)
        impact = min(avg_cvss / 10.0, 1.0)
        
        # Overall risk assessment
        if avg_cvss >= 7.0:
            overall_risk = 'High'
        elif avg_cvss >= 4.0:
            overall_risk = 'Medium'
        else:
            overall_risk = 'Low'
        
        return RiskScore(
            cvss_score=round(avg_cvss, 1),
            severity=severity,
            exploitability=round(exploitability, 2),
            impact=round(impact, 2),
            overall_risk=overall_risk
        )
    
    def generate_report(self, scan_data: Dict, target_info: Dict = None) -> Dict:
        """Generate report in multiple formats"""
        logger.info("Generating penetration testing report")
        
        # Calculate risk scores
        vulnerabilities = scan_data.get('vulnerabilities', [])
        risk_score = self.calculate_risk_score(vulnerabilities)
        
        # Prepare report data
        report_data = {
            'metadata': {
                'generated_at': datetime.now().isoformat(),
                'target': scan_data.get('target', 'Unknown'),
                'scan_type': scan_data.get('scan_type', 'Unknown'),
                'scan_duration': scan_data.get('scan_duration', 0),
                'report_version': '1.0'
            },
            'target_info': target_info or {},
            'executive_summary': self._generate_executive_summary(scan_data, risk_score),
            'risk_score': risk_score.to_dict(),
            'vulnerabilities': self._categorize_vulnerabilities(vulnerabilities),
            'open_ports': scan_data.get('open_ports', []),
            'services': scan_data.get('services', []),
            'recommendations': self._generate_recommendations(vulnerabilities),
            'appendix': {
                'scan_details': scan_data,
                'methodology': self._get_methodology()
            }
        }
        
        # Generate reports in requested formats
        generated_files = {}
        
        for format_type in self.formats:
            try:
                if format_type == 'pdf':
                    file_path = self._generate_pdf_report(report_data)
                    generated_files['pdf'] = str(file_path)
                elif format_type == 'html':
                    file_path = self._generate_html_report(report_data)
                    generated_files['html'] = str(file_path)
                elif format_type == 'json':
                    file_path = self._generate_json_report(report_data)
                    generated_files['json'] = str(file_path)
                    
            except Exception as e:
                logger.error(f"Failed to generate {format_type} report: {e}")
        
        logger.info(f"Report generated: {generated_files}")
        return {
            'success': True,
            'files': generated_files,
            'risk_score': risk_score.to_dict()
        }
    
    def _generate_executive_summary(self, scan_data: Dict, risk_score: RiskScore) -> str:
        """Generate executive summary"""
        target = scan_data.get('target', 'Unknown')
        vuln_count = len(scan_data.get('vulnerabilities', []))
        port_count = len(scan_data.get('open_ports', []))
        
        summary = f"""
Executive Summary
==================

This penetration testing report presents the findings from the security assessment 
conducted on {target}.

Key Findings:
- Total Vulnerabilities Found: {vuln_count}
- Open Ports Identified: {port_count}
- Overall Risk Level: {risk_score.overall_risk}
- Average CVSS Score: {risk_score.cvss_score}

The assessment identified {risk_score.severity.lower()} security issues that require 
immediate attention. The vulnerabilities range from {risk_score.severity.lower()} 
severity issues that could potentially be exploited by attackers.

Recommendations:
1. Address critical and high-severity vulnerabilities immediately
2. Implement security hardening measures for identified services
3. Conduct regular security assessments
4. Establish continuous monitoring for security events
"""
        return summary
    
    def _categorize_vulnerabilities(self, vulnerabilities: List[Dict]) -> Dict:
        """Categorize vulnerabilities by severity"""
        categories = {
            'critical': [],
            'high': [],
            'medium': [],
            'low': [],
            'informational': []
        }
        
        for vuln in vulnerabilities:
            severity = vuln.get('severity', 'unknown').lower()
            if severity in categories:
                categories[severity].append(vuln)
            else:
                categories['informational'].append(vuln)
        
        return categories
    
    def _generate_recommendations(self, vulnerabilities: List[Dict]) -> List[Dict]:
        """Generate prioritized recommendations"""
        recommendations = []
        
        # Group by severity
        by_severity = self._categorize_vulnerabilities(vulnerabilities)
        
        # Critical recommendations
        if by_severity['critical']:
            recommendations.append({
                'priority': 'Critical',
                'action': 'Immediately patch all critical vulnerabilities',
                'details': f"Found {len(by_severity['critical'])} critical vulnerabilities that require immediate remediation"
            })
        
        # High recommendations
        if by_severity['high']:
            recommendations.append({
                'priority': 'High',
                'action': 'Address high-severity vulnerabilities within 7 days',
                'details': f"Found {len(by_severity['high'])} high-severity vulnerabilities"
            })
        
        # Medium recommendations
        if by_severity['medium']:
            recommendations.append({
                'priority': 'Medium',
                'action': 'Plan remediation for medium-severity issues',
                'details': f"Found {len(by_severity['medium'])} medium-severity vulnerabilities"
            })
        
        # General recommendations
        recommendations.extend([
            {
                'priority': 'General',
                'action': 'Implement regular vulnerability scanning',
                'details': 'Schedule automated scans on a weekly or monthly basis'
            },
            {
                'priority': 'General',
                'action': 'Keep systems updated',
                'details': 'Apply security patches and updates promptly'
            },
            {
                'priority': 'General',
                'action': 'Network segmentation',
                'details': 'Implement proper network segmentation to limit attack surface'
            }
        ])
        
        return recommendations
    
    def _get_methodology(self) -> str:
        """Get testing methodology description"""
        return """
Testing Methodology
===================

This assessment was conducted using the following methodology:

1. Reconnaissance
   - Port scanning and service identification
   - Service version detection
   - Operating system fingerprinting

2. Vulnerability Assessment
   - Automated vulnerability scanning
   - Service-specific vulnerability checks
   - Configuration analysis

3. Exploitation Testing
   - Verified exploit attempts
   - Metasploit framework integration
   - Proof-of-concept validation

4. Reporting
   - Risk-based vulnerability prioritization
   - Remediation recommendations
   - Executive and technical summaries
"""
    
    def _generate_pdf_report(self, report_data: Dict) -> Path:
        """Generate PDF report"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"pentest_report_{timestamp}.pdf"
        filepath = self.output_dir / filename
        
        doc = SimpleDocTemplate(str(filepath), pagesize=letter)
        styles = getSampleStyleSheet()
        story = []
        
        # Custom styles
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=24,
            textColor=colors.darkblue,
            alignment=TA_CENTER,
            spaceAfter=30
        )
        
        heading_style = ParagraphStyle(
            'CustomHeading',
            parent=styles['Heading2'],
            fontSize=16,
            textColor=colors.darkblue,
            spaceAfter=12
        )
        
        # Title
        story.append(Paragraph("Penetration Testing Report", title_style))
        story.append(Spacer(1, 0.2*inch))
        
        # Metadata
        metadata = report_data['metadata']
        story.append(Paragraph(f"<b>Target:</b> {metadata['target']}", styles['Normal']))
        story.append(Paragraph(f"<b>Date:</b> {metadata['generated_at']}", styles['Normal']))
        story.append(Paragraph(f"<b>Scan Type:</b> {metadata['scan_type']}", styles['Normal']))
        story.append(Spacer(1, 0.3*inch))
        
        # Executive Summary
        story.append(Paragraph("Executive Summary", heading_style))
        story.append(Paragraph(report_data['executive_summary'], styles['Normal']))
        story.append(Spacer(1, 0.3*inch))
        
        # Risk Score
        risk = report_data['risk_score']
        story.append(Paragraph("Risk Assessment", heading_style))
        risk_data = [
            ['Metric', 'Value'],
            ['Overall Risk', risk['overall_risk']],
            ['Average CVSS', str(risk['cvss_score'])],
            ['Severity', risk['severity']],
            ['Exploitability', str(risk['exploitability'])],
            ['Impact', str(risk['impact'])]
        ]
        risk_table = Table(risk_data, colWidths=[2*inch, 2*inch])
        risk_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        story.append(risk_table)
        story.append(Spacer(1, 0.3*inch))
        
        # Vulnerabilities
        story.append(Paragraph("Vulnerabilities", heading_style))
        vulns = report_data['vulnerabilities']
        
        for severity in ['critical', 'high', 'medium', 'low']:
            if vulns[severity]:
                story.append(Paragraph(f"{severity.capitalize()} Severity ({len(vulns[severity])})", styles['Heading3']))
                for vuln in vulns[severity][:5]:  # Limit to top 5 per severity
                    story.append(Paragraph(f"<b>{vuln.get('name', 'Unknown')}</b>", styles['Normal']))
                    story.append(Paragraph(f"CVSS: {vuln.get('cvss_score', 'N/A')}", styles['Normal']))
                    story.append(Paragraph(vuln.get('description', '')[:200], styles['Normal']))
                    story.append(Spacer(1, 0.1*inch))
        
        # Build PDF
        doc.build(story)
        
        return filepath
    
    def _generate_html_report(self, report_data: Dict) -> Path:
        """Generate HTML report"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"pentest_report_{timestamp}.html"
        filepath = self.output_dir / filename
        
        html_template = """
<!DOCTYPE html>
<html>
<head>
    <title>Penetration Testing Report</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; }
        .container { max-width: 1200px; margin: 0 auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
        h1 { color: #2c3e50; border-bottom: 3px solid #3498db; padding-bottom: 10px; }
        h2 { color: #34495e; margin-top: 30px; }
        .risk-box { background: #ecf0f1; padding: 20px; border-radius: 5px; margin: 20px 0; }
        .risk-critical { background: #e74c3c; color: white; }
        .risk-high { background: #e67e22; color: white; }
        .risk-medium { background: #f39c12; color: white; }
        .risk-low { background: #27ae60; color: white; }
        table { width: 100%; border-collapse: collapse; margin: 20px 0; }
        th, td { padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }
        th { background: #3498db; color: white; }
        tr:hover { background: #f5f5f5; }
        .badge { padding: 4px 8px; border-radius: 4px; font-size: 12px; font-weight: bold; }
        .badge-critical { background: #e74c3c; color: white; }
        .badge-high { background: #e67e22; color: white; }
        .badge-medium { background: #f39c12; color: white; }
        .badge-low { background: #27ae60; color: white; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Penetration Testing Report</h1>
        
        <div class="risk-box">
            <h3>Target: {{ metadata.target }}</h3>
            <p><strong>Date:</strong> {{ metadata.generated_at }}</p>
            <p><strong>Scan Type:</strong> {{ metadata.scan_type }}</p>
            <p><strong>Duration:</strong> {{ metadata.scan_duration }}s</p>
        </div>
        
        <h2>Risk Assessment</h2>
        <div class="risk-box risk-{{ risk_score.overall_risk.lower() }}">
            <h3>Overall Risk: {{ risk_score.overall_risk }}</h3>
            <p>Average CVSS Score: {{ risk_score.cvss_score }}</p>
            <p>Severity: {{ risk_score.severity }}</p>
        </div>
        
        <h2>Vulnerabilities Summary</h2>
        <table>
            <tr>
                <th>Severity</th>
                <th>Count</th>
            </tr>
            {% for severity, vulns in vulnerabilities.items() %}
            <tr>
                <td><span class="badge badge-{{ severity }}">{{ severity|capitalize }}</span></td>
                <td>{{ vulns|length }}</td>
            </tr>
            {% endfor %}
        </table>
        
        <h2>Detailed Vulnerabilities</h2>
        {% for severity in ['critical', 'high', 'medium', 'low'] %}
        {% if vulnerabilities[severity] %}
        <h3>{{ severity|capitalize }} Severity</h3>
        <table>
            <tr>
                <th>Name</th>
                <th>CVSS</th>
                <th>Description</th>
            </tr>
            {% for vuln in vulnerabilities[severity][:10] %}
            <tr>
                <td>{{ vuln.name }}</td>
                <td>{{ vuln.cvss_score }}</td>
                <td>{{ vuln.description[:100] }}</td>
            </tr>
            {% endfor %}
        </table>
        {% endif %}
        {% endfor %}
        
        <h2>Recommendations</h2>
        {% for rec in recommendations %}
        <div class="risk-box">
            <h4>{{ rec.priority }}: {{ rec.action }}</h4>
            <p>{{ rec.details }}</p>
        </div>
        {% endfor %}
    </div>
</body>
</html>
        """
        
        template = Template(html_template)
        html_content = template.render(**report_data)
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        return filepath
    
    def _generate_json_report(self, report_data: Dict) -> Path:
        """Generate JSON report"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"pentest_report_{timestamp}.json"
        filepath = self.output_dir / filename
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=2, default=str)
        
        return filepath
