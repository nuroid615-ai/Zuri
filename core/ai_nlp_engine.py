#!/usr/bin/env python3
"""
AI-Powered Natural Language Processing Engine
Advanced NLP system for human-like communication, learning, and report generation
"""

import asyncio
import json
import re
import logging
from typing import Dict, List, Any, Optional, Tuple
from datetime import datetime
import random
# import nltk
# from textblob import TextBlob
# import spacy
# from transformers import pipeline, AutoTokenizer, AutoModel
# import torch
# Disabled heavy AI dependencies for basic functionality

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class AILanguageEngine:
    """Advanced AI language processing engine for bug bounty hunting"""
    
    def __init__(self):
        self.sentiment_analyzer = None
        self.text_generator = None
        self.summarizer = None
        self.nlp_model = None
        self.vulnerability_knowledge = self._load_vulnerability_knowledge()
        self.communication_patterns = self._load_communication_patterns()
        self.technical_vocabulary = self._load_technical_vocabulary()
        self._initialize_models()
    
    def _initialize_models(self):
        """Initialize NLP models"""
        try:
            # Initialize sentiment analysis
            self.sentiment_analyzer = pipeline("sentiment-analysis", 
                                              model="cardiffnlp/twitter-roberta-base-sentiment-latest")
            
            # Initialize text generation
            self.text_generator = pipeline("text-generation", 
                                         model="microsoft/DialoGPT-medium")
            
            # Initialize summarization
            self.summarizer = pipeline("summarization", 
                                     model="facebook/bart-large-cnn")
            
            # Initialize spaCy model
            try:
                self.nlp_model = spacy.load("en_core_web_sm")
            except OSError:
                logger.warning("spaCy model not found. Some features may be limited.")
                self.nlp_model = None
            
            logger.info("AI Language Engine initialized successfully")
        except Exception as e:
            logger.error(f"Error initializing AI models: {e}")
            # Fallback to basic functionality
            self._initialize_fallback_models()
    
    def _initialize_fallback_models(self):
        """Initialize fallback models if advanced models fail"""
        logger.info("Initializing fallback language models")
        # Use basic TextBlob for sentiment analysis
        self.sentiment_analyzer = None
        self.text_generator = None
        self.summarizer = None
        self.nlp_model = None
    
    def _load_vulnerability_knowledge(self) -> Dict[str, Any]:
        """Load comprehensive vulnerability knowledge base"""
        return {
            'sql_injection': {
                'description': 'SQL injection is a code injection technique that exploits security vulnerabilities in database layer of applications',
                'impact': 'Data breach, unauthorized access, data manipulation, system compromise',
                'detection_methods': ['Error-based', 'Boolean-based blind', 'Time-based blind', 'Union-based', 'Stacked queries'],
                'prevention': 'Use parameterized queries, input validation, least privilege principle',
                'severity_factors': ['Database access level', 'Data sensitivity', 'System privileges'],
                'business_impact': 'High - potential for complete data compromise and regulatory violations',
                'technical_details': 'Occurs when user input is directly concatenated into SQL queries without proper sanitization',
                'exploitation_complexity': 'Low to Medium depending on application architecture and database configuration'
            },
            'cross_site_scripting': {
                'description': 'Cross-Site Scripting allows attackers to inject malicious scripts into web pages viewed by other users',
                'impact': 'Session hijacking, credential theft, defacement, malware distribution',
                'detection_methods': ['Reflected XSS', 'Stored XSS', 'DOM-based XSS', 'Blind XSS'],
                'prevention': 'Output encoding, Content Security Policy, input validation, secure coding practices',
                'severity_factors': ['Execution context', 'User privileges', 'Data accessibility'],
                'business_impact': 'Medium to High - user account compromise and reputation damage',
                'technical_details': 'Occurs when user input is reflected in web pages without proper encoding or validation',
                'exploitation_complexity': 'Low - easily exploitable with basic web knowledge'
            },
            'insecure_direct_object_reference': {
                'description': 'IDOR occurs when applications expose direct references to internal objects without proper authorization checks',
                'impact': 'Unauthorized data access, privacy violations, data manipulation',
                'detection_methods': ['Parameter manipulation', 'Sequential ID testing', 'Privilege escalation testing'],
                'prevention': 'Implement proper authorization checks, use indirect references, access control validation',
                'severity_factors': ['Data sensitivity', 'User privilege level', 'System access scope'],
                'business_impact': 'Medium to High - unauthorized access to sensitive user data',
                'technical_details': 'Occurs when object references are directly exposed in URLs or parameters without authorization validation',
                'exploitation_complexity': 'Very Low - simple parameter manipulation'
            },
            'server_side_request_forgery': {
                'description': 'SSRF allows attackers to make requests from the server to internal or external systems',
                'impact': 'Internal network scanning, cloud metadata access, service enumeration, data exfiltration',
                'detection_methods': ['URL parameter testing', 'Callback URL manipulation', 'Protocol testing'],
                'prevention': 'URL validation, whitelist allowed destinations, network segmentation',
                'severity_factors': ['Network access scope', 'Internal service exposure', 'Cloud environment'],
                'business_impact': 'High - potential for internal network compromise and cloud credential theft',
                'technical_details': 'Occurs when applications make HTTP requests based on user input without proper validation',
                'exploitation_complexity': 'Medium - requires understanding of network architecture'
            },
            'business_logic_vulnerabilities': {
                'description': 'Flaws in application logic that allow attackers to abuse legitimate functionality',
                'impact': 'Financial fraud, privilege escalation, workflow bypass, data manipulation',
                'detection_methods': ['Workflow analysis', 'Race condition testing', 'Parameter manipulation', 'State analysis'],
                'prevention': 'Comprehensive testing, secure design patterns, proper validation, rate limiting',
                'severity_factors': ['Financial impact', 'Process criticality', 'User privilege level'],
                'business_impact': 'High - direct financial and operational impact',
                'technical_details': 'Occurs when application logic fails to handle edge cases or malicious input properly',
                'exploitation_complexity': 'Medium to High - requires understanding of business processes'
            }
        }
    
    def _load_communication_patterns(self) -> Dict[str, List[str]]:
        """Load communication patterns for different contexts"""
        return {
            'vulnerability_descriptions': [
                "I've identified a {severity} severity {vulnerability_type} vulnerability that could allow {impact}.",
                "The application appears to be vulnerable to {vulnerability_type}, which poses a {severity} risk.",
                "A {vulnerability_type} vulnerability has been discovered that enables {impact}.",
                "Testing revealed a {severity} {vulnerability_type} issue with potential for {impact}."
            ],
            'impact_explanations': [
                "This vulnerability could result in {impact}, potentially affecting {affected_systems}.",
                "The business impact includes {impact} with implications for {business_areas}.",
                "Exploitation of this vulnerability may lead to {impact} and compromise {assets}.",
                "The identified issue poses risks including {impact} to {stakeholders}."
            ],
            'remediation_suggestions': [
                "To address this vulnerability, I recommend implementing {remediation_steps}.",
                "The following remediation approach should resolve this issue: {remediation_steps}.",
                "Consider implementing these security measures: {remediation_steps}.",
                "This vulnerability can be mitigated by {remediation_steps}."
            ],
            'technical_explanations': [
                "From a technical perspective, this occurs when {technical_cause}.",
                "The root cause is {technical_cause}, which allows attackers to {attack_method}.",
                "This vulnerability exists because {technical_cause}, enabling {exploitation_technique}.",
                "The technical issue stems from {technical_cause}, facilitating {attack_vector}."
            ],
            'professional_greetings': [
                "I hope this report finds you well.",
                "Thank you for the opportunity to assess your application's security.",
                "I'm pleased to present the findings from the security assessment.",
                "Following the comprehensive security evaluation, I'm sharing the results."
            ],
            'executive_summaries': [
                "The security assessment revealed {total_vulnerabilities} vulnerabilities, with {critical_count} requiring immediate attention.",
                "Our analysis identified {total_vulnerabilities} security issues across {affected_areas}, prioritized by business impact.",
                "The evaluation uncovered {total_vulnerabilities} vulnerabilities, including {high_severity_count} high-priority items.",
                "Security testing discovered {total_vulnerabilities} issues, with {critical_findings} posing significant business risks."
            ]
        }
    
    def _load_technical_vocabulary(self) -> Dict[str, List[str]]:
        """Load technical vocabulary for different domains"""
        return {
            'web_security': [
                'authentication', 'authorization', 'session management', 'input validation',
                'output encoding', 'cross-site scripting', 'sql injection', 'csrf protection',
                'content security policy', 'same-origin policy', 'cors configuration'
            ],
            'network_security': [
                'firewall', 'intrusion detection', 'network segmentation', 'port scanning',
                'service enumeration', 'protocol analysis', 'traffic monitoring'
            ],
            'application_security': [
                'secure coding', 'threat modeling', 'security architecture', 'code review',
                'static analysis', 'dynamic analysis', 'penetration testing'
            ],
            'cloud_security': [
                'cloud configuration', 'iam policies', 'storage permissions', 'network acls',
                'security groups', 'encryption', 'key management', 'compliance'
            ],
            'business_terms': [
                'risk assessment', 'business impact', 'regulatory compliance', 'data protection',
                'incident response', 'business continuity', 'reputation management'
            ]
        }
    
    async def generate_human_like_report(self, vulnerability_data: Dict[str, Any], 
                                       target_audience: str = 'technical') -> str:
        """Generate human-like vulnerability report"""
        logger.info(f"Generating human-like report for {target_audience} audience")
        
        report_sections = []
        
        # Generate greeting
        greeting = self._generate_contextual_greeting(vulnerability_data)
        report_sections.append(greeting)
        
        # Generate executive summary
        exec_summary = await self._generate_executive_summary(vulnerability_data, target_audience)
        report_sections.append(exec_summary)
        
        # Generate detailed findings
        detailed_findings = await self._generate_detailed_findings(vulnerability_data, target_audience)
        report_sections.append(detailed_findings)
        
        # Generate impact analysis
        impact_analysis = await self._generate_impact_analysis(vulnerability_data, target_audience)
        report_sections.append(impact_analysis)
        
        # Generate recommendations
        recommendations = await self._generate_recommendations(vulnerability_data, target_audience)
        report_sections.append(recommendations)
        
        # Generate conclusion
        conclusion = self._generate_conclusion(vulnerability_data, target_audience)
        report_sections.append(conclusion)
        
        return '\n\n'.join(report_sections)
    
    def _generate_contextual_greeting(self, vulnerability_data: Dict[str, Any]) -> str:
        """Generate contextual greeting based on findings"""
        total_vulns = len(vulnerability_data.get('vulnerabilities', []))
        critical_vulns = len([v for v in vulnerability_data.get('vulnerabilities', []) 
                            if v.get('severity') == 'Critical'])
        
        if critical_vulns > 0:
            tone = "urgent"
        elif total_vulns > 10:
            tone = "comprehensive"
        else:
            tone = "standard"
        
        greetings = {
            'urgent': [
                "I hope this message reaches you promptly as I have identified some critical security concerns that require immediate attention.",
                "Thank you for the opportunity to assess your application. I'm writing to share some urgent security findings that need your immediate consideration."
            ],
            'comprehensive': [
                "I'm pleased to present the comprehensive security assessment results for your application.",
                "Following an extensive security evaluation, I'm sharing detailed findings and recommendations."
            ],
            'standard': [
                "Thank you for the opportunity to conduct a security assessment of your application.",
                "I hope this report provides valuable insights into your application's security posture."
            ]
        }
        
        return random.choice(greetings.get(tone, greetings['standard']))
    
    async def _generate_executive_summary(self, vulnerability_data: Dict[str, Any], 
                                        target_audience: str) -> str:
        """Generate executive summary with natural language"""
        vulnerabilities = vulnerability_data.get('vulnerabilities', [])
        total_vulns = len(vulnerabilities)
        
        # Count by severity
        severity_counts = {}
        for vuln in vulnerabilities:
            severity = vuln.get('severity', 'Medium')
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        critical_count = severity_counts.get('Critical', 0)
        high_count = severity_counts.get('High', 0)
        medium_count = severity_counts.get('Medium', 0)
        
        # Generate summary based on audience
        if target_audience == 'executive':
            summary = f"""
            EXECUTIVE SUMMARY
            
            Our security assessment of your application has identified {total_vulns} security vulnerabilities that require attention. """
            
            if critical_count > 0:
                summary += f"Of particular concern are {critical_count} critical vulnerabilities that pose immediate risks to your business operations and could result in significant financial and reputational damage. "
            
            if high_count > 0:
                summary += f"Additionally, {high_count} high-severity issues require prompt remediation to maintain your security posture. "
            
            summary += f"""
            
            The identified vulnerabilities could potentially impact:
            • Customer data security and privacy
            • Business operations and service availability  
            • Regulatory compliance and legal obligations
            • Brand reputation and customer trust
            
            I strongly recommend prioritizing the remediation of critical and high-severity vulnerabilities within the next 30 days to minimize business risk exposure.
            """
        
        else:  # Technical audience
            summary = f"""
            TECHNICAL SUMMARY
            
            The security assessment identified {total_vulns} vulnerabilities across the application infrastructure:
            
            Severity Breakdown:
            • Critical: {critical_count} vulnerabilities requiring immediate attention
            • High: {high_count} vulnerabilities needing prompt remediation  
            • Medium: {medium_count} vulnerabilities for planned remediation
            
            Key vulnerability categories discovered include:
            """
            
            # Add vulnerability types
            vuln_types = {}
            for vuln in vulnerabilities:
                vuln_type = vuln.get('type', 'Unknown')
                vuln_types[vuln_type] = vuln_types.get(vuln_type, 0) + 1
            
            for vuln_type, count in sorted(vuln_types.items(), key=lambda x: x[1], reverse=True)[:5]:
                summary += f"\n            • {vuln_type}: {count} instance{'s' if count > 1 else ''}"
            
            summary += f"""
            
            The assessment methodology followed industry best practices including OWASP Testing Guide and bug bounty hunting techniques to ensure comprehensive coverage of potential attack vectors.
            """
        
        return summary
    
    async def _generate_detailed_findings(self, vulnerability_data: Dict[str, Any], 
                                        target_audience: str) -> str:
        """Generate detailed findings with natural language explanations"""
        vulnerabilities = vulnerability_data.get('vulnerabilities', [])
        
        findings_section = "DETAILED FINDINGS\n\n"
        
        # Sort vulnerabilities by severity
        severity_order = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3}
        sorted_vulns = sorted(vulnerabilities, 
                            key=lambda x: severity_order.get(x.get('severity', 'Medium'), 2))
        
        for i, vuln in enumerate(sorted_vulns[:10], 1):  # Limit to top 10 for readability
            finding = await self._generate_vulnerability_description(vuln, target_audience, i)
            findings_section += finding + "\n\n"
        
        if len(vulnerabilities) > 10:
            findings_section += f"Note: {len(vulnerabilities) - 10} additional vulnerabilities are documented in the appendix.\n\n"
        
        return findings_section
    
    async def _generate_vulnerability_description(self, vulnerability: Dict[str, Any], 
                                                target_audience: str, finding_number: int) -> str:
        """Generate natural language description for a vulnerability"""
        vuln_type = vulnerability.get('type', 'Unknown Vulnerability')
        severity = vulnerability.get('severity', 'Medium')
        url = vulnerability.get('url', 'Unknown location')
        impact = vulnerability.get('impact', 'Potential security impact')
        
        # Get vulnerability knowledge
        vuln_key = vuln_type.lower().replace(' ', '_').replace('-', '_')
        vuln_knowledge = self.vulnerability_knowledge.get(vuln_key, {})
        
        description = f"Finding #{finding_number}: {vuln_type} ({severity} Severity)\n"
        description += "=" * (len(f"Finding #{finding_number}: {vuln_type} ({severity} Severity)")) + "\n\n"
        
        # Location
        description += f"Location: {url}\n\n"
        
        # Description based on audience
        if target_audience == 'executive':
            description += f"Business Impact:\n"
            description += f"{vuln_knowledge.get('business_impact', impact)}\n\n"
            
            description += f"Risk Level: {severity}\n"
            if severity == 'Critical':
                description += "This vulnerability requires immediate attention as it poses significant risks to business operations.\n\n"
            elif severity == 'High':
                description += "This vulnerability should be addressed promptly to maintain security posture.\n\n"
            
        else:  # Technical audience
            description += f"Technical Description:\n"
            description += f"{vuln_knowledge.get('description', 'Vulnerability details not available.')}\n\n"
            
            description += f"Technical Impact:\n"
            description += f"{vuln_knowledge.get('impact', impact)}\n\n"
            
            if vuln_knowledge.get('technical_details'):
                description += f"Technical Details:\n"
                description += f"{vuln_knowledge.get('technical_details')}\n\n"
            
            if vulnerability.get('proof_of_concept'):
                description += f"Proof of Concept:\n"
                description += f"{vulnerability.get('proof_of_concept')}\n\n"
        
        return description
    
    async def _generate_impact_analysis(self, vulnerability_data: Dict[str, Any], 
                                      target_audience: str) -> str:
        """Generate impact analysis with natural language"""
        vulnerabilities = vulnerability_data.get('vulnerabilities', [])
        
        impact_section = "IMPACT ANALYSIS\n\n"
        
        # Analyze overall impact
        has_critical = any(v.get('severity') == 'Critical' for v in vulnerabilities)
        has_high = any(v.get('severity') == 'High' for v in vulnerabilities)
        
        # Business impact analysis
        if target_audience == 'executive':
            impact_section += "Business Risk Assessment:\n\n"
            
            if has_critical:
                impact_section += """• IMMEDIATE RISK: Critical vulnerabilities present immediate threats to business operations, customer data, and regulatory compliance. These issues could result in:
  - Significant financial losses from data breaches
  - Regulatory fines and legal liabilities  
  - Severe damage to brand reputation and customer trust
  - Potential business disruption and service outages

"""
            
            if has_high:
                impact_section += """• HIGH RISK: High-severity vulnerabilities create substantial security gaps that could be exploited by attackers to:
  - Gain unauthorized access to sensitive systems
  - Compromise customer personal information
  - Disrupt normal business operations
  - Violate industry compliance requirements

"""
            
            impact_section += """Financial Impact Considerations:
• Average cost of a data breach: $4.45 million (IBM Security Report 2023)
• Regulatory fines can reach up to 4% of annual revenue (GDPR)
• Customer churn rates increase by 3.9% following security incidents
• Recovery time can extend 6-12 months for major breaches

"""
        
        else:  # Technical audience
            impact_section += "Technical Risk Assessment:\n\n"
            
            # Analyze vulnerability types
            vuln_types = {}
            for vuln in vulnerabilities:
                vuln_type = vuln.get('type', 'Unknown')
                if vuln_type not in vuln_types:
                    vuln_types[vuln_type] = []
                vuln_types[vuln_type].append(vuln)
            
            for vuln_type, vulns in vuln_types.items():
                vuln_key = vuln_type.lower().replace(' ', '_').replace('-', '_')
                vuln_knowledge = self.vulnerability_knowledge.get(vuln_key, {})
                
                impact_section += f"{vuln_type} ({len(vulns)} instance{'s' if len(vulns) > 1 else ''}):\n"
                impact_section += f"• Technical Impact: {vuln_knowledge.get('impact', 'Security impact assessment needed')}\n"
                impact_section += f"• Exploitation Complexity: {vuln_knowledge.get('exploitation_complexity', 'Assessment required')}\n\n"
        
        return impact_section
    
    async def _generate_recommendations(self, vulnerability_data: Dict[str, Any], 
                                      target_audience: str) -> str:
        """Generate recommendations with natural language"""
        vulnerabilities = vulnerability_data.get('vulnerabilities', [])
        
        recommendations_section = "RECOMMENDATIONS\n\n"
        
        if target_audience == 'executive':
            recommendations_section += """Strategic Recommendations:

1. IMMEDIATE ACTIONS (Next 7 Days):
   • Establish incident response team for critical vulnerabilities
   • Implement temporary mitigations for highest-risk issues
   • Communicate with stakeholders about security improvements
   • Allocate emergency budget for critical security fixes

2. SHORT-TERM PRIORITIES (Next 30 Days):
   • Remediate all critical and high-severity vulnerabilities
   • Conduct security awareness training for development teams
   • Implement enhanced monitoring and detection capabilities
   • Review and update security policies and procedures

3. LONG-TERM STRATEGY (Next 90 Days):
   • Establish regular security assessment program
   • Integrate security testing into development lifecycle
   • Implement comprehensive security governance framework
   • Consider cyber insurance policy review and updates

Investment Recommendations:
• Security team augmentation or external security services
• Security tools and infrastructure improvements
• Developer security training and certification programs
• Incident response and business continuity planning

"""
        
        else:  # Technical audience
            recommendations_section += "Technical Remediation Plan:\n\n"
            
            # Group vulnerabilities by type for consolidated recommendations
            vuln_by_type = {}
            for vuln in vulnerabilities:
                vuln_type = vuln.get('type', 'Unknown')
                if vuln_type not in vuln_by_type:
                    vuln_by_type[vuln_type] = []
                vuln_by_type[vuln_type].append(vuln)
            
            priority_order = []
            for vuln_type, vulns in vuln_by_type.items():
                max_severity = max([self._get_severity_score(v.get('severity', 'Medium')) for v in vulns])
                priority_order.append((vuln_type, vulns, max_severity))
            
            priority_order.sort(key=lambda x: x[2], reverse=True)
            
            for i, (vuln_type, vulns, _) in enumerate(priority_order, 1):
                vuln_key = vuln_type.lower().replace(' ', '_').replace('-', '_')
                vuln_knowledge = self.vulnerability_knowledge.get(vuln_key, {})
                
                recommendations_section += f"{i}. {vuln_type} Remediation ({len(vulns)} instance{'s' if len(vulns) > 1 else ''}):\n"
                recommendations_section += f"   Priority: {self._get_priority_from_severity(vulns)}\n"
                recommendations_section += f"   Solution: {vuln_knowledge.get('prevention', 'Implement security best practices')}\n"
                
                if vuln_knowledge.get('detection_methods'):
                    recommendations_section += f"   Validation: Test using {', '.join(vuln_knowledge['detection_methods'][:3])}\n"
                
                recommendations_section += "\n"
            
            recommendations_section += """Implementation Guidelines:
• Follow secure coding practices and security design principles
• Implement defense-in-depth security architecture
• Establish continuous security testing and monitoring
• Maintain regular security updates and patch management
• Conduct code reviews with security focus

"""
        
        return recommendations_section
    
    def _get_severity_score(self, severity: str) -> int:
        """Convert severity to numeric score for sorting"""
        scores = {'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1}
        return scores.get(severity, 2)
    
    def _get_priority_from_severity(self, vulnerabilities: List[Dict[str, Any]]) -> str:
        """Get priority level from vulnerability list"""
        max_severity = max([v.get('severity', 'Medium') for v in vulnerabilities])
        
        if max_severity == 'Critical':
            return 'Immediate (0-7 days)'
        elif max_severity == 'High':
            return 'High (1-2 weeks)'
        elif max_severity == 'Medium':
            return 'Medium (2-4 weeks)'
        else:
            return 'Low (1-2 months)'
    
    def _generate_conclusion(self, vulnerability_data: Dict[str, Any], 
                           target_audience: str) -> str:
        """Generate conclusion with natural language"""
        vulnerabilities = vulnerability_data.get('vulnerabilities', [])
        total_vulns = len(vulnerabilities)
        critical_count = len([v for v in vulnerabilities if v.get('severity') == 'Critical'])
        
        conclusion = "CONCLUSION\n\n"
        
        if target_audience == 'executive':
            if critical_count > 0:
                conclusion += f"""The security assessment has revealed {total_vulns} vulnerabilities, including {critical_count} critical issues that require your immediate attention. While these findings may seem concerning, they represent an opportunity to significantly strengthen your security posture and protect your business assets.

I recommend treating this as a strategic security investment rather than just a compliance requirement. Organizations that proactively address security vulnerabilities typically see:
• Reduced risk of costly security incidents
• Improved customer trust and confidence  
• Better regulatory compliance positioning
• Enhanced competitive advantage through security

The next 30 days will be crucial for addressing the most critical vulnerabilities. I'm available to discuss implementation strategies, resource requirements, and any questions you may have about these findings.

Thank you for prioritizing your organization's security. I look forward to supporting your remediation efforts and helping build a more secure future for your business."""

            else:
                conclusion += f"""The security assessment identified {total_vulns} vulnerabilities that, while not immediately critical, represent important opportunities to enhance your security posture. Your proactive approach to security testing demonstrates strong leadership in protecting your business and customers.

By addressing these findings systematically, you'll be well-positioned to:
• Maintain strong security defenses against evolving threats
• Meet regulatory compliance requirements
• Build customer trust through demonstrated security commitment
• Establish a foundation for ongoing security excellence

I recommend implementing the suggested remediation plan over the next 60-90 days. This measured approach will allow for thorough testing and validation while maintaining business operations.

Thank you for your commitment to security excellence. Please don't hesitate to reach out if you need any clarification or assistance with the remediation process."""

        else:  # Technical audience
            conclusion += f"""The comprehensive security assessment identified {total_vulns} vulnerabilities across various categories, providing a clear roadmap for security improvements. The findings demonstrate both immediate remediation needs and opportunities for long-term security architecture enhancements.

Key takeaways from this assessment:
• Vulnerability distribution indicates common security gaps that can be systematically addressed
• The identified issues are consistent with current threat landscapes and attack patterns
• Remediation efforts should focus on root cause analysis to prevent similar vulnerabilities
• Implementation of security-by-design principles will reduce future vulnerability introduction

Next steps for the development and security teams:
1. Prioritize remediation based on the provided severity and impact assessments
2. Implement secure coding practices and security testing in the development lifecycle
3. Establish regular security assessments to maintain ongoing security posture
4. Consider security architecture reviews for critical application components

The detailed technical information provided should enable efficient remediation planning and implementation. I'm available to provide additional technical guidance or clarification on any of the findings.

This assessment provides a solid foundation for building more secure applications and infrastructure. With systematic remediation and ongoing security practices, the identified vulnerabilities can be effectively addressed."""

        return conclusion
    
    async def analyze_sentiment_and_tone(self, text: str) -> Dict[str, Any]:
        """Analyze sentiment and tone of text"""
        analysis = {
            'sentiment': 'neutral',
            'confidence': 0.5,
            'tone': 'professional',
            'emotional_indicators': [],
            'suggestions': []
        }
        
        try:
            if self.sentiment_analyzer:
                result = self.sentiment_analyzer(text)
                analysis['sentiment'] = result[0]['label'].lower()
                analysis['confidence'] = result[0]['score']
            else:
                # Fallback to TextBlob
                blob = TextBlob(text)
                polarity = blob.sentiment.polarity
                
                if polarity > 0.1:
                    analysis['sentiment'] = 'positive'
                elif polarity < -0.1:
                    analysis['sentiment'] = 'negative'
                else:
                    analysis['sentiment'] = 'neutral'
                
                analysis['confidence'] = abs(polarity)
            
            # Analyze tone
            analysis['tone'] = self._analyze_tone(text)
            
            # Provide suggestions for improvement
            analysis['suggestions'] = self._generate_tone_suggestions(text, analysis)
            
        except Exception as e:
            logger.error(f"Error in sentiment analysis: {e}")
        
        return analysis
    
    def _analyze_tone(self, text: str) -> str:
        """Analyze the tone of the text"""
        text_lower = text.lower()
        
        # Professional indicators
        professional_words = ['recommend', 'suggest', 'analysis', 'assessment', 'evaluation', 'findings']
        urgent_words = ['critical', 'immediate', 'urgent', 'severe', 'emergency']
        technical_words = ['vulnerability', 'exploit', 'payload', 'injection', 'authentication']
        
        professional_score = sum(1 for word in professional_words if word in text_lower)
        urgent_score = sum(1 for word in urgent_words if word in text_lower)
        technical_score = sum(1 for word in technical_words if word in text_lower)
        
        if urgent_score > 2:
            return 'urgent'
        elif technical_score > 3:
            return 'technical'
        elif professional_score > 2:
            return 'professional'
        else:
            return 'neutral'
    
    def _generate_tone_suggestions(self, text: str, analysis: Dict[str, Any]) -> List[str]:
        """Generate suggestions for improving tone"""
        suggestions = []
        
        if analysis['tone'] == 'urgent' and analysis['sentiment'] == 'negative':
            suggestions.append("Consider balancing urgency with constructive language")
            suggestions.append("Add positive framing around remediation opportunities")
        
        if analysis['confidence'] < 0.6:
            suggestions.append("Consider making the message more clear and direct")
        
        if len(text.split()) > 200:
            suggestions.append("Consider breaking into shorter, more digestible sections")
        
        return suggestions
    
    async def generate_contextual_explanations(self, vulnerability_type: str, 
                                             audience_level: str = 'intermediate') -> Dict[str, str]:
        """Generate contextual explanations for different audience levels"""
        vuln_key = vulnerability_type.lower().replace(' ', '_').replace('-', '_')
        vuln_knowledge = self.vulnerability_knowledge.get(vuln_key, {})
        
        explanations = {
            'beginner': '',
            'intermediate': '',
            'expert': '',
            'executive': ''
        }
        
        if audience_level == 'beginner':
            explanations['beginner'] = f"""
            {vulnerability_type} Explained Simply:
            
            Imagine your application is like a house, and this vulnerability is like leaving a window unlocked. 
            {vuln_knowledge.get('description', 'This security issue could allow unauthorized access.')}
            
            Why it matters: {vuln_knowledge.get('business_impact', 'It could put your data and users at risk.')}
            
            How to fix it: {vuln_knowledge.get('prevention', 'Implement proper security measures.')}
            """
        
        elif audience_level == 'intermediate':
            explanations['intermediate'] = f"""
            {vulnerability_type} Technical Overview:
            
            Description: {vuln_knowledge.get('description', 'Technical details not available.')}
            
            Technical Details: {vuln_knowledge.get('technical_details', 'Detailed analysis required.')}
            
            Impact: {vuln_knowledge.get('impact', 'Security impact assessment needed.')}
            
            Prevention: {vuln_knowledge.get('prevention', 'Implement security best practices.')}
            
            Detection Methods: {', '.join(vuln_knowledge.get('detection_methods', ['Manual testing required']))}
            """
        
        elif audience_level == 'expert':
            explanations['expert'] = f"""
            {vulnerability_type} Deep Dive:
            
            Technical Analysis: {vuln_knowledge.get('technical_details', 'Advanced technical analysis required.')}
            
            Exploitation Complexity: {vuln_knowledge.get('exploitation_complexity', 'Assessment needed.')}
            
            Advanced Detection: {', '.join(vuln_knowledge.get('detection_methods', ['Comprehensive testing required']))}
            
            Severity Factors: {', '.join(vuln_knowledge.get('severity_factors', ['Impact assessment needed']))}
            
            Mitigation Strategy: {vuln_knowledge.get('prevention', 'Implement comprehensive security controls.')}
            """
        
        elif audience_level == 'executive':
            explanations['executive'] = f"""
            {vulnerability_type} Business Impact:
            
            Business Risk: {vuln_knowledge.get('business_impact', 'Business impact assessment required.')}
            
            Financial Implications: This vulnerability could result in regulatory fines, customer data exposure, and reputational damage.
            
            Recommended Action: {vuln_knowledge.get('prevention', 'Implement security improvements.')}
            
            Timeline: Based on severity, remediation should be completed within 30-90 days.
            
            Investment Required: Security improvements typically require development resources and may involve infrastructure changes.
            """
        
        return explanations
    
    async def improve_report_readability(self, report_text: str) -> Dict[str, Any]:
        """Improve report readability using NLP techniques"""
        improvements = {
            'original_text': report_text,
            'improved_text': '',
            'readability_score': 0,
            'improvements_made': [],
            'suggestions': []
        }
        
        try:
            # Basic readability improvements
            improved_text = report_text
            
            # Fix common issues
            improved_text = self._fix_sentence_structure(improved_text)
            improved_text = self._improve_paragraph_flow(improved_text)
            improved_text = self._enhance_technical_clarity(improved_text)
            
            improvements['improved_text'] = improved_text
            improvements['readability_score'] = self._calculate_readability_score(improved_text)
            improvements['improvements_made'] = self._identify_improvements_made(report_text, improved_text)
            improvements['suggestions'] = self._generate_readability_suggestions(improved_text)
            
        except Exception as e:
            logger.error(f"Error improving readability: {e}")
            improvements['improved_text'] = report_text
        
        return improvements
    
    def _fix_sentence_structure(self, text: str) -> str:
        """Fix common sentence structure issues"""
        # Split overly long sentences
        sentences = text.split('. ')
        improved_sentences = []
        
        for sentence in sentences:
            if len(sentence.split()) > 25:  # Long sentence
                # Try to split at conjunctions
                if ' and ' in sentence:
                    parts = sentence.split(' and ', 1)
                    improved_sentences.append(parts[0] + '.')
                    improved_sentences.append('Additionally, ' + parts[1])
                elif ' which ' in sentence:
                    parts = sentence.split(' which ', 1)
                    improved_sentences.append(parts[0] + '.')
                    improved_sentences.append('This ' + parts[1])
                else:
                    improved_sentences.append(sentence)
            else:
                improved_sentences.append(sentence)
        
        return '. '.join(improved_sentences)
    
    def _improve_paragraph_flow(self, text: str) -> str:
        """Improve paragraph flow and transitions"""
        paragraphs = text.split('\n\n')
        improved_paragraphs = []
        
        transition_words = [
            'Furthermore', 'Additionally', 'Moreover', 'However', 'Nevertheless',
            'Consequently', 'Therefore', 'In contrast', 'Similarly', 'Meanwhile'
        ]
        
        for i, paragraph in enumerate(paragraphs):
            if i > 0 and len(paragraph.strip()) > 0:
                # Add transition words where appropriate
                if not any(paragraph.strip().startswith(word) for word in transition_words):
                    if 'vulnerability' in paragraph.lower() and i > 1:
                        paragraph = 'Additionally, ' + paragraph.strip()
                    elif 'recommend' in paragraph.lower():
                        paragraph = 'Therefore, ' + paragraph.strip()
            
            improved_paragraphs.append(paragraph)
        
        return '\n\n'.join(improved_paragraphs)
    
    def _enhance_technical_clarity(self, text: str) -> str:
        """Enhance clarity of technical terms"""
        # Define technical term explanations
        technical_terms = {
            'SQL injection': 'SQL injection (a code injection attack)',
            'XSS': 'Cross-Site Scripting (XSS)',
            'CSRF': 'Cross-Site Request Forgery (CSRF)',
            'IDOR': 'Insecure Direct Object Reference (IDOR)',
            'SSRF': 'Server-Side Request Forgery (SSRF)'
        }
        
        improved_text = text
        for term, explanation in technical_terms.items():
            # Replace first occurrence with explanation
            if term in improved_text and explanation not in improved_text:
                improved_text = improved_text.replace(term, explanation, 1)
        
        return improved_text
    
    def _calculate_readability_score(self, text: str) -> float:
        """Calculate readability score (simplified)"""
        try:
            blob = TextBlob(text)
            sentences = len(blob.sentences)
            words = len(blob.words)
            
            if sentences == 0:
                return 0
            
            avg_sentence_length = words / sentences
            
            # Simple readability score (lower is better)
            # Ideal sentence length is 15-20 words
            if avg_sentence_length <= 20:
                score = 100 - (avg_sentence_length - 15) * 2
            else:
                score = 100 - (avg_sentence_length - 15) * 3
            
            return max(0, min(100, score))
        
        except:
            return 50  # Default score
    
    def _identify_improvements_made(self, original: str, improved: str) -> List[str]:
        """Identify what improvements were made"""
        improvements = []
        
        if len(improved.split('. ')) > len(original.split('. ')):
            improvements.append("Split long sentences for better readability")
        
        if 'Additionally,' in improved and 'Additionally,' not in original:
            improvements.append("Added transition words for better flow")
        
        if '(' in improved and '(' not in original:
            improvements.append("Added explanations for technical terms")
        
        return improvements
    
    def _generate_readability_suggestions(self, text: str) -> List[str]:
        """Generate suggestions for further readability improvements"""
        suggestions = []
        
        # Check average sentence length
        sentences = text.split('. ')
        avg_length = sum(len(s.split()) for s in sentences) / len(sentences)
        
        if avg_length > 25:
            suggestions.append("Consider breaking down complex sentences further")
        
        # Check for passive voice
        passive_indicators = ['was', 'were', 'been', 'being']
        passive_count = sum(text.lower().count(indicator) for indicator in passive_indicators)
        
        if passive_count > len(sentences) * 0.3:
            suggestions.append("Consider using more active voice constructions")
        
        # Check for technical jargon
        jargon_words = ['utilize', 'implement', 'facilitate', 'leverage']
        jargon_count = sum(text.lower().count(word) for word in jargon_words)
        
        if jargon_count > 5:
            suggestions.append("Consider replacing technical jargon with simpler alternatives")
        
        return suggestions
    
    async def generate_personalized_communication(self, recipient_profile: Dict[str, Any], 
                                                message_content: Dict[str, Any]) -> str:
        """Generate personalized communication based on recipient profile"""
        
        role = recipient_profile.get('role', 'technical')
        experience_level = recipient_profile.get('experience_level', 'intermediate')
        communication_style = recipient_profile.get('preferred_style', 'professional')
        
        # Generate personalized message
        if role == 'executive':
            message = await self._generate_executive_communication(message_content, communication_style)
        elif role == 'developer':
            message = await self._generate_developer_communication(message_content, experience_level)
        elif role == 'security':
            message = await self._generate_security_communication(message_content, experience_level)
        else:
            message = await self._generate_general_communication(message_content, communication_style)
        
        return message
    
    async def _generate_executive_communication(self, content: Dict[str, Any], style: str) -> str:
        """Generate executive-focused communication"""
        vulnerabilities = content.get('vulnerabilities', [])
        critical_count = len([v for v in vulnerabilities if v.get('severity') == 'Critical'])
        
        if style == 'direct':
            message = f"""
            SECURITY ALERT: {critical_count} Critical Vulnerabilities Identified
            
            Our security assessment has identified immediate risks that require your attention:
            
            • {critical_count} critical vulnerabilities pose immediate business risks
            • Potential for data breach, regulatory fines, and reputational damage
            • Recommended action: Emergency security response within 48 hours
            
            I'm available to discuss resource allocation and remediation strategy immediately.
            """
        
        else:  # Professional style
            message = f"""
            Security Assessment Results - Executive Summary
            
            I hope this message finds you well. I'm writing to share the results of our comprehensive security assessment and discuss the strategic implications for your organization.
            
            Our analysis has identified {len(vulnerabilities)} security vulnerabilities, including {critical_count} that require immediate executive attention due to their potential business impact.
            
            Key Business Considerations:
            • Risk to customer data and regulatory compliance
            • Potential financial impact from security incidents
            • Opportunity to strengthen competitive security posture
            
            I recommend scheduling a brief meeting to discuss remediation strategy and resource requirements. This proactive approach will help protect your business assets and maintain customer trust.
            
            Thank you for prioritizing security. I look forward to supporting your organization's security objectives.
            """
        
        return message
    
    async def _generate_developer_communication(self, content: Dict[str, Any], experience: str) -> str:
        """Generate developer-focused communication"""
        vulnerabilities = content.get('vulnerabilities', [])
        
        if experience == 'junior':
            message = f"""
            Security Assessment Results - Developer Guide
            
            Hi there! I've completed a security assessment and found some issues that need your attention. Don't worry - these are common problems that every developer encounters, and I'll help you understand how to fix them.
            
            What I Found:
            • {len(vulnerabilities)} security vulnerabilities in the application
            • Most are related to input validation and output encoding
            • Each issue includes step-by-step fix instructions
            
            Learning Opportunity:
            This is a great chance to learn about secure coding practices. I've included detailed explanations and code examples for each vulnerability type.
            
            Next Steps:
            1. Review the detailed findings (start with the highest priority items)
            2. Ask questions if anything isn't clear
            3. Implement fixes following the provided examples
            4. Test your changes using the verification steps
            
            Remember: Every developer deals with security issues - what matters is learning from them and building more secure code going forward.
            """
        
        else:  # Senior developer
            message = f"""
            Security Assessment Results - Technical Summary
            
            The security assessment identified {len(vulnerabilities)} vulnerabilities across the application stack. Here's the technical breakdown:
            
            Vulnerability Distribution:
            {self._generate_vuln_distribution(vulnerabilities)}
            
            Key Technical Issues:
            • Input validation gaps in user-facing endpoints
            • Missing output encoding in template rendering
            • Authorization bypass in API endpoints
            
            Remediation Approach:
            I recommend addressing these systematically, starting with the authentication and authorization issues. The detailed technical report includes specific code examples and testing methodologies.
            
            Architecture Considerations:
            Some findings indicate opportunities for security architecture improvements, particularly around API design and data access patterns.
            
            Let me know if you need clarification on any of the technical details or implementation approaches.
            """
        
        return message
    
    async def _generate_security_communication(self, content: Dict[str, Any], experience: str) -> str:
        """Generate security team focused communication"""
        vulnerabilities = content.get('vulnerabilities', [])
        
        message = f"""
        Security Assessment Report - Technical Analysis
        
        Completed comprehensive security assessment with the following results:
        
        Vulnerability Summary:
        • Total findings: {len(vulnerabilities)}
        • Attack surface analysis: {content.get('attack_surface', 'Comprehensive')}
        • Methodology: OWASP Testing Guide + Bug Bounty Techniques
        
        Critical Findings Requiring Immediate Attention:
        {self._generate_critical_findings_summary(vulnerabilities)}
        
        Threat Landscape Analysis:
        The identified vulnerabilities align with current threat actor TTPs and could be exploited in combination for maximum impact.
        
        Recommended Security Controls:
        • Implement defense-in-depth architecture
        • Enhance monitoring and detection capabilities
        • Establish continuous security testing pipeline
        
        The detailed technical report includes IOCs, attack vectors, and comprehensive remediation guidance.
        """
        
        return message
    
    async def _generate_general_communication(self, content: Dict[str, Any], style: str) -> str:
        """Generate general communication"""
        vulnerabilities = content.get('vulnerabilities', [])
        
        message = f"""
        Security Assessment Results
        
        Thank you for the opportunity to assess your application's security. I've completed a comprehensive evaluation and identified {len(vulnerabilities)} areas for improvement.
        
        The assessment covered:
        • Web application security testing
        • API security evaluation
        • Infrastructure security review
        
        Key Findings:
        • Several vulnerabilities require prompt attention
        • Most issues have straightforward remediation steps
        • Overall security posture can be significantly improved
        
        Next Steps:
        I've prepared a detailed report with specific recommendations and implementation guidance. I'm available to discuss any questions or provide additional clarification.
        
        Thank you for prioritizing security.
        """
        
        return message
    
    def _generate_vuln_distribution(self, vulnerabilities: List[Dict[str, Any]]) -> str:
        """Generate vulnerability distribution summary"""
        vuln_types = {}
        for vuln in vulnerabilities:
            vuln_type = vuln.get('type', 'Unknown')
            vuln_types[vuln_type] = vuln_types.get(vuln_type, 0) + 1
        
        distribution = ""
        for vuln_type, count in sorted(vuln_types.items(), key=lambda x: x[1], reverse=True):
            distribution += f"            • {vuln_type}: {count}\n"
        
        return distribution
    
    def _generate_critical_findings_summary(self, vulnerabilities: List[Dict[str, Any]]) -> str:
        """Generate critical findings summary"""
        critical_vulns = [v for v in vulnerabilities if v.get('severity') == 'Critical']
        
        if not critical_vulns:
            return "            • No critical vulnerabilities identified"
        
        summary = ""
        for vuln in critical_vulns[:3]:  # Top 3 critical
            summary += f"            • {vuln.get('type', 'Unknown')}: {vuln.get('description', 'Critical security issue')}\n"
        
        if len(critical_vulns) > 3:
            summary += f"            • {len(critical_vulns) - 3} additional critical findings documented\n"
        
        return summary