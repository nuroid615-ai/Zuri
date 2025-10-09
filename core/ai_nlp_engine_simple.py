"""
Simplified AI Natural Language Processing Engine for NAPA
Basic functionality without heavy dependencies
"""

import asyncio
import json
import logging
import re
from typing import Dict, List, Any, Optional, Tuple
from datetime import datetime
import random

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class AILanguageEngine:
    """
    Simplified AI Language Engine for human-like communication and report generation
    Provides basic NLP functionality without heavy dependencies
    """
    
    def __init__(self):
        """Initialize the AI Language Engine with basic capabilities"""
        self.logger = logging.getLogger(__name__)
        
        # Basic templates and patterns
        self.vulnerability_templates = {
            'xss': "Cross-Site Scripting vulnerability allows attackers to inject malicious scripts",
            'sqli': "SQL Injection vulnerability enables database manipulation and data extraction",
            'ssrf': "Server-Side Request Forgery allows attackers to make requests from the server",
            'lfi': "Local File Inclusion vulnerability permits reading sensitive files",
            'rce': "Remote Code Execution vulnerability allows arbitrary command execution"
        }
        
        self.communication_styles = {
            'technical': {'formality': 'high', 'detail': 'comprehensive', 'audience': 'developers'},
            'executive': {'formality': 'high', 'detail': 'summary', 'audience': 'management'},
            'security': {'formality': 'medium', 'detail': 'detailed', 'audience': 'security_team'},
            'casual': {'formality': 'low', 'detail': 'moderate', 'audience': 'general'}
        }
        
        self.logger.info("AI Language Engine initialized with basic functionality")
    
    async def generate_human_like_report(self, vulnerability_data: Dict[str, Any], 
                                       audience: str = 'technical') -> str:
        """Generate a human-like vulnerability report"""
        try:
            style = self.communication_styles.get(audience, self.communication_styles['technical'])
            
            report = f"# Security Assessment Report\n\n"
            report += f"**Generated**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            report += f"**Target**: {vulnerability_data.get('target', 'Unknown')}\n"
            report += f"**Assessment Type**: {vulnerability_data.get('mode', 'Unknown').upper()}\n\n"
            
            vulnerabilities = vulnerability_data.get('vulnerabilities', [])
            
            if style['audience'] == 'management':
                report += self._generate_executive_summary(vulnerabilities)
            else:
                report += self._generate_technical_details(vulnerabilities, style)
            
            return report
            
        except Exception as e:
            self.logger.error(f"Error generating report: {str(e)}")
            return f"Error generating report: {str(e)}"
    
    def _generate_executive_summary(self, vulnerabilities: List[Dict]) -> str:
        """Generate executive-focused summary"""
        critical_count = len([v for v in vulnerabilities if v.get('severity') == 'critical'])
        high_count = len([v for v in vulnerabilities if v.get('severity') == 'high'])
        
        summary = "## Executive Summary\n\n"
        summary += f"Our security assessment identified {len(vulnerabilities)} security issues:\n"
        summary += f"- **Critical Issues**: {critical_count}\n"
        summary += f"- **High Priority Issues**: {high_count}\n\n"
        
        if critical_count > 0:
            summary += "**Immediate Action Required**: Critical vulnerabilities pose significant risk to business operations.\n\n"
        
        summary += "## Business Impact\n"
        summary += "These vulnerabilities could potentially impact:\n"
        summary += "- Data confidentiality and integrity\n"
        summary += "- System availability and performance\n"
        summary += "- Regulatory compliance\n"
        summary += "- Brand reputation\n\n"
        
        return summary
    
    def _generate_technical_details(self, vulnerabilities: List[Dict], style: Dict) -> str:
        """Generate technical details section"""
        details = "## Technical Findings\n\n"
        
        for i, vuln in enumerate(vulnerabilities, 1):
            details += f"### {i}. {vuln.get('title', 'Unknown Vulnerability')}\n"
            details += f"- **Severity**: {vuln.get('severity', 'Unknown').upper()}\n"
            details += f"- **Type**: {vuln.get('type', 'Unknown')}\n"
            details += f"- **Location**: {vuln.get('url', 'Unknown')}\n"
            
            if style['detail'] == 'comprehensive':
                details += f"- **Description**: {vuln.get('description', 'No description available')}\n"
                details += f"- **Impact**: {vuln.get('impact', 'Unknown impact')}\n"
                details += f"- **Recommendation**: {vuln.get('recommendation', 'No recommendation available')}\n"
            
            details += "\n"
        
        return details
    
    async def analyze_communication_context(self, message: str) -> Dict[str, Any]:
        """Analyze communication context and intent"""
        try:
            # Basic keyword analysis
            technical_keywords = ['vulnerability', 'exploit', 'payload', 'injection', 'bypass']
            business_keywords = ['impact', 'risk', 'compliance', 'budget', 'timeline']
            urgent_keywords = ['critical', 'urgent', 'immediate', 'emergency', 'breach']
            
            message_lower = message.lower()
            
            context = {
                'technical_focus': sum(1 for kw in technical_keywords if kw in message_lower),
                'business_focus': sum(1 for kw in business_keywords if kw in message_lower),
                'urgency_level': sum(1 for kw in urgent_keywords if kw in message_lower),
                'message_length': len(message.split()),
                'formality_indicators': len(re.findall(r'\b(please|kindly|would|could)\b', message_lower))
            }
            
            # Determine recommended communication style
            if context['business_focus'] > context['technical_focus']:
                context['recommended_style'] = 'executive'
            elif context['urgency_level'] > 2:
                context['recommended_style'] = 'security'
            elif context['formality_indicators'] > 2:
                context['recommended_style'] = 'technical'
            else:
                context['recommended_style'] = 'casual'
            
            return context
            
        except Exception as e:
            self.logger.error(f"Error analyzing communication context: {str(e)}")
            return {'recommended_style': 'technical'}
    
    async def generate_adaptive_response(self, query: str, context: Dict[str, Any]) -> str:
        """Generate adaptive response based on context"""
        try:
            comm_context = await self.analyze_communication_context(query)
            style = comm_context['recommended_style']
            
            # Basic response templates
            responses = {
                'technical': "Based on the technical analysis, the vulnerability assessment indicates",
                'executive': "From a business perspective, the security assessment reveals",
                'security': "The security analysis has identified potential risks that require",
                'casual': "The scan found some issues that we should look into"
            }
            
            base_response = responses.get(style, responses['technical'])
            
            # Add context-specific information
            if context.get('vulnerabilities'):
                vuln_count = len(context['vulnerabilities'])
                if vuln_count > 0:
                    base_response += f" {vuln_count} security issues requiring attention."
                else:
                    base_response += " no significant security issues."
            
            return base_response
            
        except Exception as e:
            self.logger.error(f"Error generating adaptive response: {str(e)}")
            return "I've completed the analysis and can provide details based on your preferences."
    
    async def learn_from_feedback(self, feedback: Dict[str, Any]) -> bool:
        """Learn from user feedback (basic implementation)"""
        try:
            # Basic feedback processing
            feedback_type = feedback.get('type', 'general')
            rating = feedback.get('rating', 0)
            comments = feedback.get('comments', '')
            
            self.logger.info(f"Received {feedback_type} feedback with rating {rating}")
            
            # In a full implementation, this would update ML models
            # For now, just log the feedback for future improvements
            
            return True
            
        except Exception as e:
            self.logger.error(f"Error processing feedback: {str(e)}")
            return False
    
    def get_vulnerability_explanation(self, vuln_type: str, audience: str = 'technical') -> str:
        """Get human-readable explanation of vulnerability type"""
        try:
            base_explanation = self.vulnerability_templates.get(vuln_type.lower(), 
                                                              "Security vulnerability identified")
            
            if audience == 'executive':
                return f"Business Impact: {base_explanation} which could affect business operations."
            elif audience == 'security':
                return f"Security Assessment: {base_explanation}. Immediate review recommended."
            else:
                return f"Technical Details: {base_explanation}."
                
        except Exception as e:
            return f"Vulnerability type: {vuln_type}"
    
    async def generate_professional_summary(self, results: Dict[str, Any]) -> str:
        """Generate professional assessment summary"""
        try:
            summary = "## Professional Security Assessment Summary\n\n"
            
            target = results.get('target', 'Unknown')
            mode = results.get('mode', 'Unknown').upper()
            vulnerabilities = results.get('vulnerabilities', [])
            
            summary += f"**Target System**: {target}\n"
            summary += f"**Assessment Type**: {mode}\n"
            summary += f"**Assessment Date**: {datetime.now().strftime('%Y-%m-%d')}\n\n"
            
            # Risk categorization
            critical = [v for v in vulnerabilities if v.get('severity') == 'critical']
            high = [v for v in vulnerabilities if v.get('severity') == 'high']
            medium = [v for v in vulnerabilities if v.get('severity') == 'medium']
            
            summary += "### Risk Assessment\n"
            summary += f"- **Critical Risk**: {len(critical)} issues\n"
            summary += f"- **High Risk**: {len(high)} issues\n"
            summary += f"- **Medium Risk**: {len(medium)} issues\n\n"
            
            # Recommendations
            summary += "### Key Recommendations\n"
            if critical:
                summary += "1. **Immediate Action**: Address critical vulnerabilities within 24 hours\n"
            if high:
                summary += "2. **Priority Remediation**: Resolve high-risk issues within 1 week\n"
            if medium:
                summary += "3. **Scheduled Fixes**: Plan medium-risk remediation within 30 days\n"
            
            summary += "\n### Next Steps\n"
            summary += "- Review detailed technical findings\n"
            summary += "- Implement recommended security controls\n"
            summary += "- Schedule follow-up assessment\n"
            
            return summary
            
        except Exception as e:
            self.logger.error(f"Error generating professional summary: {str(e)}")
            return "Error generating summary"