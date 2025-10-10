"""
Report Engine for NAPA Advanced Bug Bounty Hunting System
Generates professional reports for various audiences and platforms
"""

import json
import os
from datetime import datetime
from typing import Dict, List, Any, Optional
from pathlib import Path

class ReportEngine:
    """Professional report generation engine"""
    
    def __init__(self):
        self.report_templates = {
            'executive': self._generate_executive_report,
            'technical': self._generate_technical_report,
            'bug_bounty': self._generate_bug_bounty_report,
            'compliance': self._generate_compliance_report
        }
    
    def generate_report(self, results: Dict[str, Any], report_type: str = 'technical') -> str:
        """Generate a report based on results and type"""
        try:
            if report_type in self.report_templates:
                return self.report_templates[report_type](results)
            else:
                return self._generate_technical_report(results)
        except Exception as e:
            return f"Error generating report: {str(e)}"
    
    def _generate_executive_report(self, results: Dict[str, Any]) -> str:
        """Generate executive summary report"""
        return f"""
# Executive Security Assessment Summary

**Assessment Date**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
**Target**: {results.get('target', 'Unknown')}
**Assessment Type**: {results.get('mode', 'Unknown').upper()}

## Key Findings
- Total Issues Found: {len(results.get('vulnerabilities', []))}
- Critical Issues: {len([v for v in results.get('vulnerabilities', []) if v.get('severity') == 'critical'])}
- High Priority Issues: {len([v for v in results.get('vulnerabilities', []) if v.get('severity') == 'high'])}

## Risk Assessment
The security assessment has been completed with comprehensive analysis.
Detailed technical findings are available in the technical report.

## Recommendations
1. Address critical vulnerabilities immediately
2. Implement security controls for high-priority issues
3. Conduct regular security assessments
4. Establish incident response procedures
"""
    
    def _generate_technical_report(self, results: Dict[str, Any]) -> str:
        """Generate detailed technical report"""
        vulnerabilities = results.get('vulnerabilities', [])
        
        report = f"""
# Technical Security Assessment Report

**Assessment Date**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
**Target**: {results.get('target', 'Unknown')}
**Assessment Type**: {results.get('mode', 'Unknown').upper()}
**Phase**: {results.get('phase', 'Unknown').upper()}

## Assessment Summary
- Total Vulnerabilities: {len(vulnerabilities)}
- Assessment Duration: {results.get('duration', 'Unknown')}
- Tools Used: {', '.join(results.get('tools_used', []))}

## Detailed Findings
"""
        
        for i, vuln in enumerate(vulnerabilities, 1):
            report += f"""
### {i}. {vuln.get('title', 'Unknown Vulnerability')}
- **Severity**: {vuln.get('severity', 'Unknown').upper()}
- **Type**: {vuln.get('type', 'Unknown')}
- **Description**: {vuln.get('description', 'No description available')}
- **Impact**: {vuln.get('impact', 'Unknown impact')}
- **Recommendation**: {vuln.get('recommendation', 'No recommendation available')}
"""
        
        if not vulnerabilities:
            report += "\nNo vulnerabilities were identified during this assessment phase.\n"
        
        return report
    
    def _generate_bug_bounty_report(self, results: Dict[str, Any]) -> str:
        """Generate bug bounty platform optimized report"""
        return f"""
# Bug Bounty Report

**Target**: {results.get('target', 'Unknown')}
**Discovered**: {datetime.now().strftime('%Y-%m-%d')}

## Summary
Professional bug bounty assessment completed with comprehensive methodology.

## Findings
{len(results.get('vulnerabilities', []))} vulnerabilities discovered through systematic testing.

## Methodology
- Reconnaissance and information gathering
- Vulnerability assessment and testing
- Exploitation and proof-of-concept development
- Impact analysis and documentation

## Tools and Techniques
Advanced security testing tools and manual verification techniques were employed.
"""
    
    def _generate_compliance_report(self, results: Dict[str, Any]) -> str:
        """Generate compliance-focused report"""
        return f"""
# Security Compliance Assessment Report

**Assessment Date**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
**Target**: {results.get('target', 'Unknown')}
**Framework**: OWASP Top 10, NIST Cybersecurity Framework

## Compliance Status
Assessment completed according to industry standards and best practices.

## Findings Summary
- Total Issues: {len(results.get('vulnerabilities', []))}
- Compliance Gaps Identified: {len([v for v in results.get('vulnerabilities', []) if v.get('severity') in ['critical', 'high']])}

## Recommendations
1. Implement security controls per industry standards
2. Establish continuous monitoring procedures
3. Conduct regular compliance assessments
4. Maintain security documentation and procedures
"""
    
    def save_report(self, report_content: str, filename: str, output_dir: str = "results") -> str:
        """Save report to file"""
        try:
            Path(output_dir).mkdir(parents=True, exist_ok=True)
            filepath = Path(output_dir) / filename
            
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(report_content)
            
            return str(filepath)
        except Exception as e:
            return f"Error saving report: {str(e)}"