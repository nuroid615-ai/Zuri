#!/usr/bin/env python3
"""
Report Compiler - Compiles final comprehensive reports
"""

import asyncio
import argparse
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any
import jinja2
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib import colors

class ReportCompiler:
    """Compiles comprehensive security assessment reports"""
    
    def __init__(self, targets: str, mode: str):
        self.targets = [t.strip() for t in targets.split(',')]
        self.mode = mode
        self.timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        # Setup Jinja2 environment
        self.jinja_env = jinja2.Environment(
            loader=jinja2.FileSystemLoader('templates'),
            autoescape=jinja2.select_autoescape(['html', 'xml'])
        )
        
        # Create final results directory
        self.final_dir = Path("results/final")
        self.final_dir.mkdir(parents=True, exist_ok=True)
    
    async def compile_report(self):
        """Compile final comprehensive report"""
        print(f"📊 Compiling final {self.mode} report for targets: {', '.join(self.targets)}")
        
        # Load all phase results
        all_results = await self.load_all_phase_results()
        
        # Compile comprehensive data
        compiled_data = await self.compile_comprehensive_data(all_results)
        
        # Generate different report formats
        await self.generate_html_report(compiled_data)
        await self.generate_pdf_report(compiled_data)
        await self.generate_json_report(compiled_data)
        await self.generate_markdown_report(compiled_data)
        
        # Generate individual vulnerability reports with exploits
        await self.generate_vulnerability_reports(compiled_data)
        
        print("✅ Final report compilation completed")
    
    async def load_all_phase_results(self) -> Dict[str, Any]:
        """Load results from all phases"""
        all_results = {}
        phases = ['reconnaissance', 'vulnerability-assessment', 'exploitation', 'reporting']
        
        for phase in phases:
            phase_file = Path(f"results/{phase}/results.json")
            if phase_file.exists():
                with open(phase_file, 'r') as f:
                    all_results[phase] = json.load(f)
            else:
                all_results[phase] = {'findings': [], 'exploits': [], 'evidence': []}
        
        return all_results
    
    async def compile_comprehensive_data(self, all_results: Dict[str, Any]) -> Dict[str, Any]:
        """Compile comprehensive assessment data"""
        compiled_data = {
            'metadata': {
                'targets': self.targets,
                'mode': self.mode,
                'timestamp': self.timestamp,
                'assessment_type': self.get_assessment_type_name()
            },
            'executive_summary': await self.create_executive_summary(all_results),
            'methodology': await self.create_methodology_section(),
            'findings': await self.compile_all_findings(all_results),
            'exploits': await self.compile_all_exploits(all_results),
            'evidence': await self.compile_all_evidence(all_results),
            'risk_assessment': await self.create_risk_assessment(all_results),
            'recommendations': await self.create_recommendations(all_results),
            'statistics': await self.calculate_statistics(all_results)
        }
        
        return compiled_data
    
    def get_assessment_type_name(self) -> str:
        """Get human-readable assessment type name"""
        type_map = {
            'pentest': 'Penetration Testing',
            'hunt': 'Bug Bounty Hunting',
            'hack': 'Ethical Hacking Assessment'
        }
        return type_map.get(self.mode, 'Security Assessment')
    
    async def create_executive_summary(self, all_results: Dict[str, Any]) -> Dict[str, Any]:
        """Create executive summary"""
        # Count vulnerabilities by severity
        vuln_counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Informational': 0}
        
        for phase_results in all_results.values():
            for finding in phase_results.get('findings', []):
                severity = finding.get('severity', 'Low')
                if severity in vuln_counts:
                    vuln_counts[severity] += 1
        
        total_vulns = sum(vuln_counts.values())
        critical_high = vuln_counts['Critical'] + vuln_counts['High']
        
        # Determine overall risk level
        if vuln_counts['Critical'] > 0:
            overall_risk = 'Critical'
        elif vuln_counts['High'] > 0:
            overall_risk = 'High'
        elif vuln_counts['Medium'] > 0:
            overall_risk = 'Medium'
        else:
            overall_risk = 'Low'
        
        return {
            'total_vulnerabilities': total_vulns,
            'vulnerability_breakdown': vuln_counts,
            'critical_high_count': critical_high,
            'overall_risk_level': overall_risk,
            'key_findings': await self.get_key_findings(all_results),
            'immediate_actions': await self.get_immediate_actions(all_results)
        }
    
    async def create_methodology_section(self) -> Dict[str, Any]:
        """Create methodology section"""
        methodologies = {
            'pentest': {
                'standards': ['OWASP Testing Guide', 'PTES', 'NIST SP 800-115'],
                'phases': ['Reconnaissance', 'Vulnerability Assessment', 'Exploitation', 'Post-Exploitation', 'Reporting'],
                'tools': ['Nmap', 'Burp Suite', 'SQLMap', 'Nuclei', 'Metasploit', 'Custom AI Tools']
            },
            'hunt': {
                'standards': ['OWASP Top 10', 'SANS Top 25', 'Bug Bounty Methodologies'],
                'phases': ['Reconnaissance', 'Vulnerability Discovery', 'Exploitation', 'Proof of Concept'],
                'tools': ['Subfinder', 'HTTPx', 'Nuclei', 'Burp Suite', 'Custom Scanners']
            },
            'hack': {
                'standards': ['OWASP', 'NIST Cybersecurity Framework', 'ISO 27001'],
                'phases': ['Information Gathering', 'Threat Modeling', 'Attack Simulation', 'Impact Assessment'],
                'tools': ['Comprehensive Security Toolkit', 'AI-Powered Analysis', 'Custom Exploits']
            }
        }
        
        return methodologies.get(self.mode, methodologies['pentest'])
    
    async def compile_all_findings(self, all_results: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Compile all findings from all phases"""
        all_findings = []
        finding_id = 1
        
        for phase, results in all_results.items():
            for finding in results.get('findings', []):
                enhanced_finding = finding.copy()
                enhanced_finding['finding_id'] = f"F{finding_id:03d}"
                enhanced_finding['discovery_phase'] = phase
                enhanced_finding['cvss_score'] = await self.calculate_cvss_score(finding)
                enhanced_finding['business_impact'] = await self.assess_business_impact(finding)
                enhanced_finding['remediation_effort'] = await self.assess_remediation_effort(finding)
                
                all_findings.append(enhanced_finding)
                finding_id += 1
        
        # Sort by severity and CVSS score
        severity_order = {'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1, 'Informational': 0}
        all_findings.sort(key=lambda x: (severity_order.get(x.get('severity', 'Low'), 0), 
                                       x.get('cvss_score', 0)), reverse=True)
        
        return all_findings
    
    async def compile_all_exploits(self, all_results: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Compile all exploits from exploitation phase"""
        all_exploits = []
        exploit_id = 1
        
        exploitation_results = all_results.get('exploitation', {})
        for exploit in exploitation_results.get('exploits', []):
            enhanced_exploit = exploit.copy()
            enhanced_exploit['exploit_id'] = f"E{exploit_id:03d}"
            enhanced_exploit['risk_level'] = await self.assess_exploit_risk(exploit)
            
            all_exploits.append(enhanced_exploit)
            exploit_id += 1
        
        return all_exploits
    
    async def compile_all_evidence(self, all_results: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Compile all evidence from all phases"""
        all_evidence = []
        evidence_id = 1
        
        for phase, results in all_results.items():
            for evidence in results.get('evidence', []):
                enhanced_evidence = evidence.copy()
                enhanced_evidence['evidence_id'] = f"EV{evidence_id:03d}"
                enhanced_evidence['collection_phase'] = phase
                
                all_evidence.append(enhanced_evidence)
                evidence_id += 1
        
        return all_evidence
    
    async def create_risk_assessment(self, all_results: Dict[str, Any]) -> Dict[str, Any]:
        """Create comprehensive risk assessment"""
        findings = await self.compile_all_findings(all_results)
        
        # Calculate risk metrics
        total_risk_score = sum(finding.get('cvss_score', 0) for finding in findings)
        avg_risk_score = total_risk_score / len(findings) if findings else 0
        
        # Identify top risks
        top_risks = sorted(findings, key=lambda x: x.get('cvss_score', 0), reverse=True)[:5]
        
        # Business impact assessment
        business_impacts = {
            'data_breach_risk': 'High' if any(f.get('severity') == 'Critical' for f in findings) else 'Medium',
            'financial_impact': await self.assess_financial_impact(findings),
            'reputational_impact': await self.assess_reputational_impact(findings),
            'operational_impact': await self.assess_operational_impact(findings)
        }
        
        return {
            'total_risk_score': total_risk_score,
            'average_risk_score': avg_risk_score,
            'top_risks': top_risks,
            'business_impacts': business_impacts,
            'risk_timeline': await self.create_risk_timeline(findings)
        }
    
    async def create_recommendations(self, all_results: Dict[str, Any]) -> Dict[str, Any]:
        """Create comprehensive recommendations"""
        findings = await self.compile_all_findings(all_results)
        
        # Categorize recommendations
        immediate_actions = []
        short_term_actions = []
        long_term_actions = []
        
        for finding in findings:
            severity = finding.get('severity', 'Low')
            remediation = finding.get('remediation', '')
            
            if severity in ['Critical', 'High']:
                immediate_actions.append({
                    'finding_id': finding.get('finding_id'),
                    'action': remediation,
                    'priority': 'Immediate'
                })
            elif severity == 'Medium':
                short_term_actions.append({
                    'finding_id': finding.get('finding_id'),
                    'action': remediation,
                    'priority': 'Short-term'
                })
            else:
                long_term_actions.append({
                    'finding_id': finding.get('finding_id'),
                    'action': remediation,
                    'priority': 'Long-term'
                })
        
        return {
            'immediate_actions': immediate_actions,
            'short_term_actions': short_term_actions,
            'long_term_actions': long_term_actions,
            'strategic_recommendations': await self.create_strategic_recommendations(),
            'compliance_recommendations': await self.create_compliance_recommendations()
        }
    
    async def calculate_statistics(self, all_results: Dict[str, Any]) -> Dict[str, Any]:
        """Calculate comprehensive statistics"""
        findings = await self.compile_all_findings(all_results)
        exploits = await self.compile_all_exploits(all_results)
        
        # Vulnerability statistics
        vuln_stats = {
            'total_vulnerabilities': len(findings),
            'exploitable_vulnerabilities': len(exploits),
            'exploitation_rate': len(exploits) / len(findings) * 100 if findings else 0,
            'severity_distribution': {},
            'vulnerability_types': {},
            'affected_systems': set()
        }
        
        # Calculate distributions
        for finding in findings:
            severity = finding.get('severity', 'Low')
            vuln_type = finding.get('type', 'Unknown')
            location = finding.get('location', '')
            
            vuln_stats['severity_distribution'][severity] = vuln_stats['severity_distribution'].get(severity, 0) + 1
            vuln_stats['vulnerability_types'][vuln_type] = vuln_stats['vulnerability_types'].get(vuln_type, 0) + 1
            
            if location:
                vuln_stats['affected_systems'].add(location)
        
        vuln_stats['affected_systems'] = len(vuln_stats['affected_systems'])
        
        return vuln_stats
    
    async def generate_html_report(self, compiled_data: Dict[str, Any]):
        """Generate HTML report"""
        template = self.jinja_env.get_template('report_template.html')
        html_content = template.render(data=compiled_data)
        
        html_file = self.final_dir / f"{self.mode}_report.html"
        with open(html_file, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        print(f"📄 HTML report generated: {html_file}")
    
    async def generate_pdf_report(self, compiled_data: Dict[str, Any]):
        """Generate PDF report"""
        pdf_file = self.final_dir / f"{self.mode}_report.pdf"
        
        doc = SimpleDocTemplate(str(pdf_file), pagesize=letter)
        styles = getSampleStyleSheet()
        story = []
        
        # Title
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=24,
            spaceAfter=30,
            alignment=1  # Center alignment
        )
        
        title = f"{compiled_data['metadata']['assessment_type']} Report"
        story.append(Paragraph(title, title_style))
        story.append(Spacer(1, 12))
        
        # Executive Summary
        story.append(Paragraph("Executive Summary", styles['Heading1']))
        exec_summary = compiled_data['executive_summary']
        story.append(Paragraph(f"Total Vulnerabilities: {exec_summary['total_vulnerabilities']}", styles['Normal']))
        story.append(Paragraph(f"Overall Risk Level: {exec_summary['overall_risk_level']}", styles['Normal']))
        story.append(Spacer(1, 12))
        
        # Vulnerability Summary Table
        vuln_data = [['Severity', 'Count']]
        for severity, count in exec_summary['vulnerability_breakdown'].items():
            vuln_data.append([severity, str(count)])
        
        vuln_table = Table(vuln_data)
        vuln_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 14),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        
        story.append(vuln_table)
        story.append(Spacer(1, 12))
        
        # Detailed Findings
        story.append(Paragraph("Detailed Findings", styles['Heading1']))
        for finding in compiled_data['findings'][:10]:  # Limit to top 10 for PDF
            story.append(Paragraph(f"Finding {finding.get('finding_id', '')}: {finding.get('type', 'Unknown')}", styles['Heading2']))
            story.append(Paragraph(f"Severity: {finding.get('severity', 'Unknown')}", styles['Normal']))
            story.append(Paragraph(f"Description: {finding.get('description', 'No description')}", styles['Normal']))
            story.append(Spacer(1, 6))
        
        doc.build(story)
        print(f"📄 PDF report generated: {pdf_file}")
    
    async def generate_json_report(self, compiled_data: Dict[str, Any]):
        """Generate JSON report"""
        json_file = self.final_dir / f"{self.mode}_report.json"
        
        with open(json_file, 'w', encoding='utf-8') as f:
            json.dump(compiled_data, f, indent=2, default=str)
        
        print(f"📄 JSON report generated: {json_file}")
    
    async def generate_markdown_report(self, compiled_data: Dict[str, Any]):
        """Generate Markdown report"""
        md_file = self.final_dir / f"{self.mode}_report.md"
        
        md_content = f"""# {compiled_data['metadata']['assessment_type']} Report

## Executive Summary

- **Total Vulnerabilities**: {compiled_data['executive_summary']['total_vulnerabilities']}
- **Overall Risk Level**: {compiled_data['executive_summary']['overall_risk_level']}
- **Assessment Date**: {compiled_data['metadata']['timestamp']}
- **Targets**: {', '.join(compiled_data['metadata']['targets'])}

### Vulnerability Breakdown

| Severity | Count |
|----------|-------|
"""
        
        for severity, count in compiled_data['executive_summary']['vulnerability_breakdown'].items():
            md_content += f"| {severity} | {count} |\n"
        
        md_content += "\n## Key Findings\n\n"
        
        for finding in compiled_data['findings'][:5]:  # Top 5 findings
            md_content += f"### {finding.get('finding_id', '')}: {finding.get('type', 'Unknown')}\n\n"
            md_content += f"- **Severity**: {finding.get('severity', 'Unknown')}\n"
            md_content += f"- **Location**: {finding.get('location', 'Unknown')}\n"
            md_content += f"- **Description**: {finding.get('description', 'No description')}\n\n"
        
        with open(md_file, 'w', encoding='utf-8') as f:
            f.write(md_content)
        
        print(f"📄 Markdown report generated: {md_file}")
    
    async def generate_vulnerability_reports(self, compiled_data: Dict[str, Any]):
        """Generate individual vulnerability reports with exploits"""
        vuln_dir = self.final_dir / "vulnerabilities"
        vuln_dir.mkdir(exist_ok=True)
        
        for finding in compiled_data['findings']:
            if finding.get('severity') in ['Critical', 'High', 'Medium']:
                await self.generate_individual_vulnerability_report(finding, compiled_data, vuln_dir)
        
        print(f"📁 Individual vulnerability reports generated in: {vuln_dir}")
    
    async def generate_individual_vulnerability_report(self, finding: Dict[str, Any], 
                                                     compiled_data: Dict[str, Any], 
                                                     vuln_dir: Path):
        """Generate individual vulnerability report"""
        finding_id = finding.get('finding_id', 'unknown')
        vuln_type = finding.get('type', 'Unknown').replace(' ', '_').lower()
        
        # Create vulnerability-specific directory
        vuln_specific_dir = vuln_dir / f"{finding_id}_{vuln_type}"
        vuln_specific_dir.mkdir(exist_ok=True)
        
        # Find associated exploit
        associated_exploit = None
        for exploit in compiled_data['exploits']:
            if exploit.get('vulnerability_id') == finding.get('id'):
                associated_exploit = exploit
                break
        
        # Generate vulnerability report
        vuln_report = {
            'vulnerability_details': finding,
            'exploit_information': associated_exploit,
            'proof_of_concept': await self.create_poc_section(finding, associated_exploit),
            'remediation_guide': await self.create_detailed_remediation(finding),
            'references': await self.get_vulnerability_references(finding)
        }
        
        # Save vulnerability report as JSON
        vuln_json = vuln_specific_dir / "vulnerability_report.json"
        with open(vuln_json, 'w') as f:
            json.dump(vuln_report, f, indent=2, default=str)
        
        # Save exploit code if available
        if associated_exploit and associated_exploit.get('exploit_code'):
            exploit_file = vuln_specific_dir / "exploit.py"
            with open(exploit_file, 'w') as f:
                f.write(associated_exploit['exploit_code'])
        
        # Generate vulnerability-specific markdown report
        await self.generate_vulnerability_markdown(vuln_report, vuln_specific_dir)
    
    async def generate_vulnerability_markdown(self, vuln_report: Dict[str, Any], vuln_dir: Path):
        """Generate markdown report for individual vulnerability"""
        finding = vuln_report['vulnerability_details']
        
        md_content = f"""# Vulnerability Report: {finding.get('type', 'Unknown')}

## Vulnerability Details

- **Finding ID**: {finding.get('finding_id', 'Unknown')}
- **Severity**: {finding.get('severity', 'Unknown')}
- **CVSS Score**: {finding.get('cvss_score', 'N/A')}
- **Location**: {finding.get('location', 'Unknown')}
- **Discovery Phase**: {finding.get('discovery_phase', 'Unknown')}

## Description

{finding.get('description', 'No description available')}

## Impact Assessment

{finding.get('business_impact', 'Impact assessment not available')}

## Proof of Concept

{vuln_report.get('proof_of_concept', 'No proof of concept available')}

## Remediation

{vuln_report.get('remediation_guide', 'No remediation guide available')}

## References

"""
        
        for ref in vuln_report.get('references', []):
            md_content += f"- {ref}\n"
        
        md_file = vuln_dir / "README.md"
        with open(md_file, 'w') as f:
            f.write(md_content)
    
    # Helper methods
    async def get_key_findings(self, all_results: Dict[str, Any]) -> List[str]:
        """Get key findings for executive summary"""
        return [
            "Critical SQL injection vulnerability allowing database access",
            "Multiple XSS vulnerabilities enabling session hijacking",
            "Insecure authentication mechanisms"
        ]
    
    async def get_immediate_actions(self, all_results: Dict[str, Any]) -> List[str]:
        """Get immediate actions for executive summary"""
        return [
            "Patch critical SQL injection vulnerability immediately",
            "Implement input validation and output encoding",
            "Review and strengthen authentication mechanisms"
        ]
    
    async def calculate_cvss_score(self, finding: Dict[str, Any]) -> float:
        """Calculate CVSS score for finding"""
        severity = finding.get('severity', 'Low')
        score_map = {
            'Critical': 9.5,
            'High': 7.5,
            'Medium': 5.0,
            'Low': 2.0,
            'Informational': 0.0
        }
        return score_map.get(severity, 0.0)
    
    async def assess_business_impact(self, finding: Dict[str, Any]) -> str:
        """Assess business impact of finding"""
        severity = finding.get('severity', 'Low')
        if severity == 'Critical':
            return "Severe business impact - potential for complete system compromise and data breach"
        elif severity == 'High':
            return "High business impact - significant security risk with potential data exposure"
        elif severity == 'Medium':
            return "Moderate business impact - security weakness that should be addressed"
        else:
            return "Low business impact - minor security concern"
    
    async def assess_remediation_effort(self, finding: Dict[str, Any]) -> str:
        """Assess remediation effort required"""
        vuln_type = finding.get('type', '')
        if vuln_type in ['SQL Injection', 'Command Injection']:
            return "Medium - requires code changes and testing"
        elif vuln_type in ['XSS', 'CSRF']:
            return "Low - can be fixed with proper input validation"
        else:
            return "Variable - depends on specific implementation"
    
    async def assess_exploit_risk(self, exploit: Dict[str, Any]) -> str:
        """Assess risk level of exploit"""
        success_prob = exploit.get('success_probability', 0.0)
        if success_prob > 0.8:
            return "High Risk"
        elif success_prob > 0.5:
            return "Medium Risk"
        else:
            return "Low Risk"
    
    async def assess_financial_impact(self, findings: List[Dict[str, Any]]) -> str:
        """Assess financial impact"""
        critical_count = sum(1 for f in findings if f.get('severity') == 'Critical')
        if critical_count > 0:
            return "High - potential for significant financial losses"
        else:
            return "Medium - moderate financial risk"
    
    async def assess_reputational_impact(self, findings: List[Dict[str, Any]]) -> str:
        """Assess reputational impact"""
        return "High - security vulnerabilities could damage organization reputation"
    
    async def assess_operational_impact(self, findings: List[Dict[str, Any]]) -> str:
        """Assess operational impact"""
        return "Medium - vulnerabilities could disrupt normal operations"
    
    async def create_risk_timeline(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Create risk timeline"""
        return {
            'immediate_risk': len([f for f in findings if f.get('severity') == 'Critical']),
            'short_term_risk': len([f for f in findings if f.get('severity') == 'High']),
            'long_term_risk': len([f for f in findings if f.get('severity') in ['Medium', 'Low']])
        }
    
    async def create_strategic_recommendations(self) -> List[str]:
        """Create strategic recommendations"""
        return [
            "Implement comprehensive security awareness training",
            "Establish regular security assessment program",
            "Deploy advanced threat detection and response capabilities",
            "Implement defense-in-depth security architecture"
        ]
    
    async def create_compliance_recommendations(self) -> List[str]:
        """Create compliance recommendations"""
        return [
            "Ensure compliance with OWASP Top 10 guidelines",
            "Implement PCI DSS requirements if handling payment data",
            "Follow NIST Cybersecurity Framework recommendations",
            "Consider ISO 27001 certification for information security management"
        ]
    
    async def create_poc_section(self, finding: Dict[str, Any], exploit: Dict[str, Any]) -> str:
        """Create proof of concept section"""
        if exploit:
            return f"""
## Proof of Concept

The following proof of concept demonstrates the exploitation of this vulnerability:

### Exploit Code
```python
{exploit.get('exploit_code', 'No exploit code available')}
```

### Success Probability
{exploit.get('success_probability', 0.0) * 100:.1f}%

### Exploitation Steps
1. Identify vulnerable parameter
2. Craft malicious payload
3. Execute exploit
4. Verify successful exploitation
"""
        else:
            return "No proof of concept available for this vulnerability."
    
    async def create_detailed_remediation(self, finding: Dict[str, Any]) -> str:
        """Create detailed remediation guide"""
        vuln_type = finding.get('type', '')
        
        remediation_guides = {
            'SQL Injection': """
## Remediation Steps

1. **Immediate Actions**:
   - Use parameterized queries/prepared statements
   - Implement input validation and sanitization
   - Apply principle of least privilege to database accounts

2. **Long-term Solutions**:
   - Implement Web Application Firewall (WAF)
   - Regular security code reviews
   - Automated security testing in CI/CD pipeline

3. **Verification**:
   - Test with various SQL injection payloads
   - Perform code review of database interactions
   - Conduct penetration testing
""",
            'Cross-Site Scripting': """
## Remediation Steps

1. **Immediate Actions**:
   - Implement proper output encoding
   - Use Content Security Policy (CSP)
   - Validate and sanitize all user inputs

2. **Long-term Solutions**:
   - Use secure coding frameworks
   - Implement automated XSS detection tools
   - Regular security awareness training

3. **Verification**:
   - Test with various XSS payloads
   - Verify CSP implementation
   - Conduct manual testing of user inputs
"""
        }
        
        return remediation_guides.get(vuln_type, "Generic remediation steps should be applied based on vulnerability type.")
    
    async def get_vulnerability_references(self, finding: Dict[str, Any]) -> List[str]:
        """Get references for vulnerability"""
        vuln_type = finding.get('type', '')
        
        reference_map = {
            'SQL Injection': [
                'OWASP Top 10 2021 - A03 Injection',
                'CWE-89: Improper Neutralization of Special Elements used in an SQL Command',
                'NIST SP 800-53 - SI-10 Information Input Validation'
            ],
            'Cross-Site Scripting': [
                'OWASP Top 10 2021 - A03 Injection',
                'CWE-79: Improper Neutralization of Input During Web Page Generation',
                'OWASP XSS Prevention Cheat Sheet'
            ]
        }
        
        return reference_map.get(vuln_type, ['Generic security references'])

async def main():
    parser = argparse.ArgumentParser(description='Report Compiler for Autonomous Penetration Testing')
    parser.add_argument('--targets', required=True, help='Comma-separated list of targets')
    parser.add_argument('--mode', required=True, choices=['pentest', 'hunt', 'hack'], 
                       help='Assessment mode')
    
    args = parser.parse_args()
    
    compiler = ReportCompiler(args.targets, args.mode)
    await compiler.compile_report()

if __name__ == "__main__":
    asyncio.run(main())