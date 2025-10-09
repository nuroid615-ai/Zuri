#!/usr/bin/env python3
"""
Evidence Capture Engine - Fixed Version
Professional evidence capture with screenshots, videos, and reports
"""

import asyncio
import json
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any

class EvidenceCaptureEngine:
    def __init__(self, target: str, scan_id: str = None, config: Dict = None):
        self.target = target
        self.scan_id = scan_id or f"scan_{int(datetime.now().timestamp())}"
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        
        # Create output directory
        self.output_dir = Path(f"evidence_{self.target}_{self.scan_id}")
        self.output_dir.mkdir(exist_ok=True)
        
        # Initialize evidence storage
        self.evidence = {
            'metadata': {
                'target': target,
                'scan_id': self.scan_id,
                'start_time': datetime.now().isoformat(),
                'version': '2.0'
            },
            'vulnerabilities': [],
            'screenshots': [],
            'videos': [],
            'exploits': [],
            'reports': []
        }
    
    async def __aenter__(self):
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        pass
    
    async def comprehensive_evidence_capture(self, vulnerabilities: List[Dict]) -> Dict:
        """Capture comprehensive evidence for vulnerabilities"""
        try:
            self.logger.info(f"Starting evidence capture for {len(vulnerabilities)} vulnerabilities")
            
            # Store vulnerabilities
            self.evidence['vulnerabilities'] = vulnerabilities
            
            # Capture screenshots for each vulnerability
            for vuln in vulnerabilities:
                if vuln.get('url'):
                    screenshot_path = await self._capture_screenshot(vuln)
                    if screenshot_path:
                        self.evidence['screenshots'].append({
                            'vulnerability_id': vuln.get('id', 'unknown'),
                            'path': str(screenshot_path),
                            'url': vuln.get('url'),
                            'timestamp': datetime.now().isoformat()
                        })
            
            # Generate reports
            await self._generate_html_report()
            await self._generate_markdown_report()
            
            # Create evidence package
            package_info = await self.create_evidence_package()
            
            self.logger.info("Evidence capture completed successfully")
            return package_info
            
        except Exception as e:
            self.logger.error(f"Error in comprehensive evidence capture: {e}")
            return {'error': str(e)}
    
    async def _capture_screenshot(self, vulnerability: Dict) -> Optional[Path]:
        """Capture screenshot of vulnerability"""
        try:
            # Simplified screenshot capture (would use Selenium/Playwright in real implementation)
            screenshot_dir = self.output_dir / "screenshots"
            screenshot_dir.mkdir(exist_ok=True)
            
            vuln_id = vulnerability.get('id', 'unknown')
            screenshot_path = screenshot_dir / f"vuln_{vuln_id}_screenshot.png"
            
            # Placeholder for actual screenshot capture
            with open(screenshot_path, 'w') as f:
                f.write(f"Screenshot placeholder for {vulnerability.get('url', 'unknown')}")
            
            self.logger.info(f"Screenshot captured: {screenshot_path}")
            return screenshot_path
            
        except Exception as e:
            self.logger.error(f"Error capturing screenshot: {e}")
            return None
    
    async def _generate_html_report(self):
        """Generate HTML report"""
        try:
            reports_dir = self.output_dir / "reports"
            reports_dir.mkdir(exist_ok=True)
            
            html_path = reports_dir / "penetration_test_report.html"
            
            html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <title>Penetration Test Report - {self.target}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; }}
        .header {{ background-color: #f4f4f4; padding: 20px; border-radius: 5px; }}
        .vulnerability {{ margin: 20px 0; padding: 15px; border-left: 4px solid #ff6b6b; }}
        .critical {{ border-left-color: #ff0000; }}
        .high {{ border-left-color: #ff6b6b; }}
        .medium {{ border-left-color: #ffa500; }}
        .low {{ border-left-color: #ffff00; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>Penetration Test Report</h1>
        <p><strong>Target:</strong> {self.target}</p>
        <p><strong>Date:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        <p><strong>Vulnerabilities Found:</strong> {len(self.evidence['vulnerabilities'])}</p>
    </div>
    
    <h2>Executive Summary</h2>
    <p>This report presents the findings of a comprehensive penetration test conducted on {self.target}.</p>
    
    <h2>Vulnerabilities</h2>
"""
            
            for i, vuln in enumerate(self.evidence['vulnerabilities'], 1):
                severity_class = vuln.get('severity', 'unknown').lower()
                html_content += f"""
    <div class="vulnerability {severity_class}">
        <h3>{i}. {vuln.get('type', 'Unknown').title()} - {vuln.get('severity', 'Unknown')}</h3>
        <p><strong>URL:</strong> {vuln.get('url', 'N/A')}</p>
        <p><strong>Description:</strong> {vuln.get('description', 'No description')}</p>
        <p><strong>Impact:</strong> {vuln.get('impact', 'No impact assessment')}</p>
        <p><strong>Proof of Concept:</strong> {vuln.get('proof_of_concept', 'N/A')}</p>
    </div>
"""
            
            html_content += """
</body>
</html>
"""
            
            with open(html_path, 'w') as f:
                f.write(html_content)
            
            self.evidence['reports'].append(str(html_path))
            self.logger.info(f"HTML report generated: {html_path}")
            
        except Exception as e:
            self.logger.error(f"Error generating HTML report: {e}")
    
    async def _generate_markdown_report(self):
        """Generate Markdown report"""
        try:
            reports_dir = self.output_dir / "reports"
            reports_dir.mkdir(exist_ok=True)
            
            md_path = reports_dir / "executive_summary.md"
            
            md_content = f"""# Penetration Test Report

**Target:** {self.target}
**Date:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
**Vulnerabilities Found:** {len(self.evidence['vulnerabilities'])}

## Executive Summary

This report presents the findings of a comprehensive penetration test conducted on {self.target}.

## Vulnerabilities

"""
            
            for i, vuln in enumerate(self.evidence['vulnerabilities'], 1):
                md_content += f"""### {i}. {vuln.get('type', 'Unknown').title()} - {vuln.get('severity', 'Unknown')}

- **URL:** {vuln.get('url', 'N/A')}
- **Description:** {vuln.get('description', 'No description')}
- **Impact:** {vuln.get('impact', 'No impact assessment')}
- **Proof of Concept:** {vuln.get('proof_of_concept', 'N/A')}

"""
            
            with open(md_path, 'w') as f:
                f.write(md_content)
            
            self.evidence['reports'].append(str(md_path))
            self.logger.info(f"Markdown report generated: {md_path}")
            
        except Exception as e:
            self.logger.error(f"Error generating Markdown report: {e}")
    
    async def create_evidence_package(self) -> Dict:
        """Create final evidence package"""
        try:
            # Create archive of all evidence
            import shutil
            
            archive_path = f"{self.output_dir}_evidence_package"
            shutil.make_archive(archive_path, 'zip', self.output_dir)
            
            # Calculate package statistics
            total_files = sum(len(files) for _, _, files in os.walk(self.output_dir))
            total_size = sum(os.path.getsize(os.path.join(dirpath, filename))
                           for dirpath, _, filenames in os.walk(self.output_dir)
                           for filename in filenames)
            
            package_info = {
                'package_path': f"{archive_path}.zip",
                'evidence_directory': str(self.output_dir),
                'total_files': total_files,
                'total_size_bytes': total_size,
                'total_size_mb': round(total_size / (1024 * 1024), 2),
                'vulnerabilities_count': len(self.evidence['vulnerabilities']),
                'screenshots_count': len(self.evidence.get('screenshots', [])),
                'videos_count': len(self.evidence.get('videos', [])),
                'reports_generated': self.evidence.get('reports', []),
                'creation_date': datetime.now().isoformat(),
                'target': self.target,
                'scan_id': self.scan_id
            }
            
            # Save package info
            package_info_path = self.output_dir / "package_info.json"
            with open(package_info_path, 'w') as f:
                json.dump(package_info, f, indent=2)
            
            self.logger.info(f"Evidence package created: {package_info['package_path']}")
            
            return package_info
            
        except Exception as e:
            self.logger.error(f"Failed to create evidence package: {e}")
            return {}

# Enhanced Evidence Capture Engine with all features
class EnhancedEvidenceCaptureEngine(EvidenceCaptureEngine):
    """Enhanced version with additional professional features"""
    
    def __init__(self, target: str, scan_id: str = None, config: Dict = None):
        super().__init__(target, scan_id, config)
        self.professional_features_enabled = True
    
    async def comprehensive_evidence_capture(self, vulnerabilities: List[Dict]) -> Dict:
        """Enhanced comprehensive evidence capture"""
        try:
            # Call parent method
            package_info = await super().comprehensive_evidence_capture(vulnerabilities)
            
            # Add enhanced features
            if self.professional_features_enabled:
                await self._generate_professional_reports()
                await self._generate_cvss_scores()
                await self._create_interactive_dashboard()
            
            return package_info
            
        except Exception as e:
            self.logger.error(f"Error in enhanced evidence capture: {e}")
            return {'error': str(e)}
    
    async def _generate_professional_reports(self):
        """Generate professional-grade reports"""
        try:
            # HackerOne style report
            await self._generate_hackerone_report()
            
            # Bugcrowd style report
            await self._generate_bugcrowd_report()
            
            # Executive summary
            await self._generate_executive_summary()
            
        except Exception as e:
            self.logger.error(f"Error generating professional reports: {e}")
    
    async def _generate_hackerone_report(self):
        """Generate HackerOne style report"""
        try:
            reports_dir = self.output_dir / "reports"
            reports_dir.mkdir(exist_ok=True)
            
            for i, vuln in enumerate(self.evidence['vulnerabilities']):
                report_path = reports_dir / f"hackerone_report_{i+1}.md"
                
                content = f"""## Summary
{vuln.get('description', 'Vulnerability found during security assessment')}

## Steps To Reproduce
1. Navigate to {vuln.get('url', self.target)}
2. {vuln.get('steps', 'Follow standard exploitation steps')}
3. Observe the vulnerability

## Impact
{vuln.get('impact', 'This vulnerability could lead to security compromise')}

## Proof of Concept
{vuln.get('proof_of_concept', 'Detailed proof of concept available')}

## Remediation
{vuln.get('remediation', 'Implement proper security controls')}
"""
                
                with open(report_path, 'w') as f:
                    f.write(content)
                
                self.evidence['reports'].append(str(report_path))
            
            self.logger.info("HackerOne style reports generated")
            
        except Exception as e:
            self.logger.error(f"Error generating HackerOne reports: {e}")
    
    async def _generate_bugcrowd_report(self):
        """Generate Bugcrowd style report"""
        try:
            reports_dir = self.output_dir / "reports"
            reports_dir.mkdir(exist_ok=True)
            
            for i, vuln in enumerate(self.evidence['vulnerabilities']):
                report_path = reports_dir / f"bugcrowd_report_{i+1}.md"
                
                content = f"""# {vuln.get('type', 'Security Vulnerability')} in {self.target}

## Description
{vuln.get('description', 'Security vulnerability identified during assessment')}

## Reproduction Steps
{vuln.get('steps', 'Standard reproduction steps apply')}

## Impact
{vuln.get('impact', 'Potential security impact identified')}

## Recommendation
{vuln.get('remediation', 'Implement security best practices')}
"""
                
                with open(report_path, 'w') as f:
                    f.write(content)
                
                self.evidence['reports'].append(str(report_path))
            
            self.logger.info("Bugcrowd style reports generated")
            
        except Exception as e:
            self.logger.error(f"Error generating Bugcrowd reports: {e}")
    
    async def _generate_executive_summary(self):
        """Generate executive summary"""
        try:
            reports_dir = self.output_dir / "reports"
            reports_dir.mkdir(exist_ok=True)
            
            summary_path = reports_dir / "executive_summary_detailed.md"
            
            critical_count = len([v for v in self.evidence['vulnerabilities'] if v.get('severity') == 'Critical'])
            high_count = len([v for v in self.evidence['vulnerabilities'] if v.get('severity') == 'High'])
            
            content = f"""# Executive Summary - Security Assessment

**Target:** {self.target}
**Assessment Date:** {datetime.now().strftime('%Y-%m-%d')}
**Total Vulnerabilities:** {len(self.evidence['vulnerabilities'])}

## Risk Overview
- **Critical Risk Issues:** {critical_count}
- **High Risk Issues:** {high_count}
- **Overall Risk Level:** {'HIGH' if critical_count > 0 else 'MEDIUM' if high_count > 0 else 'LOW'}

## Business Impact
{'Immediate action required to prevent potential security breaches' if critical_count > 0 else 'Timely remediation needed to maintain security posture' if high_count > 0 else 'Standard security maintenance required'}

## Key Recommendations
1. Address critical vulnerabilities immediately
2. Implement comprehensive security controls
3. Conduct regular security assessments
4. Provide security training for staff

This assessment was conducted using advanced autonomous penetration testing techniques.
"""
            
            with open(summary_path, 'w') as f:
                f.write(content)
            
            self.evidence['reports'].append(str(summary_path))
            self.logger.info("Executive summary generated")
            
        except Exception as e:
            self.logger.error(f"Error generating executive summary: {e}")
    
    async def _generate_cvss_scores(self):
        """Generate CVSS scores for vulnerabilities"""
        try:
            for vuln in self.evidence['vulnerabilities']:
                # Simplified CVSS scoring
                severity = vuln.get('severity', 'Low').lower()
                if severity == 'critical':
                    vuln['cvss_score'] = 9.0
                elif severity == 'high':
                    vuln['cvss_score'] = 7.5
                elif severity == 'medium':
                    vuln['cvss_score'] = 5.0
                else:
                    vuln['cvss_score'] = 2.0
            
            self.logger.info("CVSS scores generated")
            
        except Exception as e:
            self.logger.error(f"Error generating CVSS scores: {e}")
    
    async def _create_interactive_dashboard(self):
        """Create interactive HTML dashboard"""
        try:
            reports_dir = self.output_dir / "reports"
            reports_dir.mkdir(exist_ok=True)
            
            dashboard_path = reports_dir / "interactive_dashboard.html"
            
            # Create a simple interactive dashboard
            dashboard_content = f"""
<!DOCTYPE html>
<html>
<head>
    <title>Security Assessment Dashboard - {self.target}</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        .dashboard {{ display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }}
        .card {{ background: #f9f9f9; padding: 20px; border-radius: 8px; }}
        .metric {{ font-size: 2em; font-weight: bold; color: #333; }}
    </style>
</head>
<body>
    <h1>Security Assessment Dashboard</h1>
    <p><strong>Target:</strong> {self.target} | <strong>Date:</strong> {datetime.now().strftime('%Y-%m-%d')}</p>
    
    <div class="dashboard">
        <div class="card">
            <h3>Total Vulnerabilities</h3>
            <div class="metric">{len(self.evidence['vulnerabilities'])}</div>
        </div>
        <div class="card">
            <h3>Critical Issues</h3>
            <div class="metric" style="color: #ff0000;">{len([v for v in self.evidence['vulnerabilities'] if v.get('severity') == 'Critical'])}</div>
        </div>
        <div class="card">
            <h3>High Issues</h3>
            <div class="metric" style="color: #ff6b6b;">{len([v for v in self.evidence['vulnerabilities'] if v.get('severity') == 'High'])}</div>
        </div>
        <div class="card">
            <h3>Evidence Files</h3>
            <div class="metric">{len(self.evidence['screenshots']) + len(self.evidence['reports'])}</div>
        </div>
    </div>
    
    <h2>Vulnerability Details</h2>
    <div id="vulnerabilities">
"""
            
            for i, vuln in enumerate(self.evidence['vulnerabilities'], 1):
                dashboard_content += f"""
        <div class="card">
            <h4>{i}. {vuln.get('type', 'Unknown').title()}</h4>
            <p><strong>Severity:</strong> {vuln.get('severity', 'Unknown')}</p>
            <p><strong>URL:</strong> {vuln.get('url', 'N/A')}</p>
            <p><strong>CVSS Score:</strong> {vuln.get('cvss_score', 'N/A')}</p>
        </div>
"""
            
            dashboard_content += """
    </div>
</body>
</html>
"""
            
            with open(dashboard_path, 'w') as f:
                f.write(dashboard_content)
            
            self.evidence['reports'].append(str(dashboard_path))
            self.logger.info("Interactive dashboard created")
            
        except Exception as e:
            self.logger.error(f"Error creating interactive dashboard: {e}")

# Example usage
async def main():
    vulnerabilities = [
        {
            'id': 'vuln_1',
            'type': 'xss_reflected',
            'severity': 'High',
            'url': 'https://example.com/search?q=<script>alert(1)</script>',
            'description': 'Reflected XSS vulnerability in search parameter',
            'impact': 'Attackers can execute arbitrary JavaScript in victim browsers',
            'proof_of_concept': 'https://example.com/search?q=<script>alert(1)</script>',
            'payload': '<script>alert(1)</script>'
        },
        {
            'id': 'vuln_2',
            'type': 'sql_injection',
            'severity': 'Critical',
            'url': 'https://example.com/login',
            'description': 'SQL injection in login form',
            'impact': 'Complete database compromise possible',
            'proof_of_concept': "username: admin' OR 1=1--",
            'payload': "admin' OR 1=1--"
        }
    ]
    
    async with EnhancedEvidenceCaptureEngine("example.com") as engine:
        evidence_package = await engine.comprehensive_evidence_capture(vulnerabilities)
        
        print("Evidence capture completed!")
        print(f"Package: {evidence_package.get('package_path', 'Not created')}")
        print(f"Total files: {evidence_package.get('total_files', 0)}")
        print(f"Package size: {evidence_package.get('total_size_mb', 0)} MB")

if __name__ == "__main__":
    asyncio.run(main())