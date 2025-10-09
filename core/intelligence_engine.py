#!/usr/bin/env python3
"""
Intelligence Engine - Advanced AI decision making and mode-specific intelligence
Provides deep understanding of pentest vs hunt vs hack modes with specialized knowledge
"""

import json
import asyncio
from typing import Dict, List, Any, Optional
from datetime import datetime
import re

class IntelligenceEngine:
    """Advanced intelligence engine for autonomous penetration testing"""
    
    def __init__(self):
        self.mode_knowledge = self._load_mode_knowledge()
        self.vulnerability_intelligence = self._load_vulnerability_intelligence()
        self.tool_intelligence = self._load_tool_intelligence()
        self.methodology_intelligence = self._load_methodology_intelligence()
        self.reporting_intelligence = self._load_reporting_intelligence()
    
    def _load_mode_knowledge(self) -> Dict[str, Any]:
        """Load comprehensive knowledge for each assessment mode"""
        return {
            'pentest': {
                'primary_objective': 'Comprehensive security assessment to identify and validate security weaknesses',
                'scope': 'Full infrastructure and application security evaluation',
                'methodology': ['OWASP Testing Guide', 'PTES', 'NIST SP 800-115', 'OSSTMM'],
                'focus_areas': [
                    'Network security assessment',
                    'Web application security testing',
                    'Infrastructure vulnerability assessment',
                    'Privilege escalation testing',
                    'Post-exploitation analysis',
                    'Business impact assessment'
                ],
                'testing_depth': 'Deep and comprehensive',
                'time_allocation': {
                    'reconnaissance': 25,
                    'vulnerability_assessment': 35,
                    'exploitation': 25,
                    'reporting': 15
                },
                'deliverables': [
                    'Executive summary with business risk assessment',
                    'Technical findings with detailed remediation',
                    'Risk matrix and prioritization',
                    'Compliance gap analysis',
                    'Security roadmap recommendations'
                ],
                'success_metrics': [
                    'Comprehensive vulnerability coverage',
                    'Successful exploitation demonstrations',
                    'Clear business impact articulation',
                    'Actionable remediation guidance'
                ]
            },
            'hunt': {
                'primary_objective': 'Discover and validate specific vulnerabilities for bounty programs',
                'scope': 'Targeted vulnerability discovery with focus on high-impact findings',
                'methodology': ['Bug Bounty Methodologies', 'OWASP Top 10', 'Custom Research'],
                'focus_areas': [
                    'High-impact vulnerability discovery',
                    'Business logic flaws',
                    'Authentication and authorization bypasses',
                    'Data exposure and privacy issues',
                    'API security vulnerabilities',
                    'Zero-day research'
                ],
                'testing_depth': 'Focused and creative',
                'time_allocation': {
                    'reconnaissance': 30,
                    'vulnerability_assessment': 40,
                    'exploitation': 20,
                    'reporting': 10
                },
                'deliverables': [
                    'Vulnerability summary with impact assessment',
                    'Step-by-step reproduction guide',
                    'Proof-of-concept demonstration',
                    'Business impact explanation',
                    'Remediation recommendations'
                ],
                'success_metrics': [
                    'Unique vulnerability discovery',
                    'High severity findings',
                    'Clear exploitation proof',
                    'Responsible disclosure compliance'
                ]
            },
            'hack': {
                'primary_objective': 'Simulate real-world attack scenarios and assess overall security posture',
                'scope': 'Full attack simulation with focus on business impact',
                'methodology': ['MITRE ATT&CK', 'Cyber Kill Chain', 'Red Team Methodologies'],
                'focus_areas': [
                    'Attack path simulation',
                    'Lateral movement testing',
                    'Data exfiltration scenarios',
                    'Persistence mechanisms',
                    'Detection evasion',
                    'Business disruption assessment'
                ],
                'testing_depth': 'Realistic attack simulation',
                'time_allocation': {
                    'reconnaissance': 20,
                    'vulnerability_assessment': 30,
                    'exploitation': 35,
                    'reporting': 15
                },
                'deliverables': [
                    'Attack scenario documentation',
                    'Compromise evidence and timeline',
                    'Business impact assessment',
                    'Detection gap analysis',
                    'Incident response recommendations'
                ],
                'success_metrics': [
                    'Successful attack chain execution',
                    'Business impact demonstration',
                    'Detection evasion success',
                    'Comprehensive security posture assessment'
                ]
            }
        }
    
    def _load_vulnerability_intelligence(self) -> Dict[str, Any]:
        """Load comprehensive vulnerability intelligence"""
        return {
            'critical_vulnerabilities': {
                'remote_code_execution': {
                    'priority': 'critical',
                    'business_impact': 'complete_system_compromise',
                    'exploitation_complexity': 'medium',
                    'detection_methods': ['code_injection_testing', 'deserialization_testing', 'template_injection'],
                    'common_locations': ['file_upload', 'api_endpoints', 'admin_panels'],
                    'payloads': ['command_injection', 'code_injection', 'deserialization_gadgets']
                },
                'sql_injection': {
                    'priority': 'critical',
                    'business_impact': 'data_breach',
                    'exploitation_complexity': 'low',
                    'detection_methods': ['error_based', 'blind_boolean', 'time_based', 'union_based'],
                    'common_locations': ['search_forms', 'login_pages', 'api_parameters'],
                    'payloads': ['union_select', 'error_based', 'time_delay', 'boolean_blind']
                },
                'authentication_bypass': {
                    'priority': 'critical',
                    'business_impact': 'unauthorized_access',
                    'exploitation_complexity': 'medium',
                    'detection_methods': ['credential_testing', 'session_analysis', 'jwt_testing'],
                    'common_locations': ['login_endpoints', 'api_authentication', 'sso_implementations'],
                    'payloads': ['default_credentials', 'jwt_manipulation', 'session_fixation']
                }
            },
            'high_vulnerabilities': {
                'cross_site_scripting': {
                    'priority': 'high',
                    'business_impact': 'session_hijacking',
                    'exploitation_complexity': 'low',
                    'detection_methods': ['reflected_testing', 'stored_testing', 'dom_testing'],
                    'common_locations': ['input_fields', 'url_parameters', 'file_uploads'],
                    'payloads': ['script_tags', 'event_handlers', 'javascript_urls']
                },
                'directory_traversal': {
                    'priority': 'high',
                    'business_impact': 'information_disclosure',
                    'exploitation_complexity': 'low',
                    'detection_methods': ['path_manipulation', 'file_inclusion_testing'],
                    'common_locations': ['file_parameters', 'include_functions', 'download_endpoints'],
                    'payloads': ['dot_dot_slash', 'encoded_traversal', 'null_byte_injection']
                },
                'server_side_request_forgery': {
                    'priority': 'high',
                    'business_impact': 'internal_network_access',
                    'exploitation_complexity': 'medium',
                    'detection_methods': ['url_parameter_testing', 'callback_testing'],
                    'common_locations': ['url_fetching', 'webhook_endpoints', 'proxy_functions'],
                    'payloads': ['localhost_requests', 'internal_ip_ranges', 'cloud_metadata']
                }
            },
            'medium_vulnerabilities': {
                'cross_site_request_forgery': {
                    'priority': 'medium',
                    'business_impact': 'unauthorized_actions',
                    'exploitation_complexity': 'medium',
                    'detection_methods': ['token_analysis', 'referrer_testing'],
                    'common_locations': ['state_changing_forms', 'api_endpoints'],
                    'payloads': ['csrf_forms', 'ajax_requests']
                },
                'information_disclosure': {
                    'priority': 'medium',
                    'business_impact': 'data_exposure',
                    'exploitation_complexity': 'low',
                    'detection_methods': ['error_message_analysis', 'debug_information'],
                    'common_locations': ['error_pages', 'debug_endpoints', 'configuration_files'],
                    'payloads': ['error_triggering', 'path_enumeration']
                }
            }
        }
    
    def _load_tool_intelligence(self) -> Dict[str, Any]:
        """Load comprehensive tool intelligence and usage strategies"""
        return {
            'reconnaissance_tools': {
                'subfinder': {
                    'purpose': 'Subdomain enumeration',
                    'usage_strategy': 'Primary subdomain discovery with multiple sources',
                    'optimal_flags': ['-all', '-recursive', '-silent'],
                    'output_processing': 'Combine with httpx for live host detection',
                    'mode_specific': {
                        'pentest': 'Comprehensive enumeration with all sources',
                        'hunt': 'Focus on active subdomains with interesting services',
                        'hack': 'Target specific subdomains for attack surface'
                    }
                },
                'nmap': {
                    'purpose': 'Network discovery and port scanning',
                    'usage_strategy': 'Layered scanning approach from stealth to aggressive',
                    'optimal_flags': ['-sS', '-sV', '-sC', '-O', '--script vuln'],
                    'output_processing': 'Parse for service versions and vulnerabilities',
                    'mode_specific': {
                        'pentest': 'Full port range with service detection',
                        'hunt': 'Focus on web services and APIs',
                        'hack': 'Stealth scanning with evasion techniques'
                    }
                },
                'nuclei': {
                    'purpose': 'Vulnerability scanning with templates',
                    'usage_strategy': 'Template-based automated vulnerability detection',
                    'optimal_flags': ['-t', '-severity', '-silent', '-json'],
                    'output_processing': 'Filter by severity and validate findings',
                    'mode_specific': {
                        'pentest': 'All templates with comprehensive coverage',
                        'hunt': 'High-severity templates and custom payloads',
                        'hack': 'Exploit-focused templates for attack chains'
                    }
                }
            },
            'exploitation_tools': {
                'sqlmap': {
                    'purpose': 'SQL injection exploitation',
                    'usage_strategy': 'Automated SQL injection testing and exploitation',
                    'optimal_flags': ['--batch', '--random-agent', '--level=5', '--risk=3'],
                    'output_processing': 'Extract database information and credentials',
                    'mode_specific': {
                        'pentest': 'Full database enumeration and data extraction',
                        'hunt': 'Focus on proving impact with minimal data extraction',
                        'hack': 'Leverage for lateral movement and persistence'
                    }
                },
                'burp_suite': {
                    'purpose': 'Web application security testing',
                    'usage_strategy': 'Interactive testing with custom extensions',
                    'optimal_flags': ['Professional extensions', 'Custom payloads'],
                    'output_processing': 'Manual validation of automated findings',
                    'mode_specific': {
                        'pentest': 'Comprehensive manual testing with automation',
                        'hunt': 'Focus on business logic and complex vulnerabilities',
                        'hack': 'Exploit development and payload crafting'
                    }
                }
            },
            'post_exploitation_tools': {
                'metasploit': {
                    'purpose': 'Exploitation framework and post-exploitation',
                    'usage_strategy': 'Structured exploitation with payload generation',
                    'optimal_flags': ['Custom payloads', 'Evasion modules'],
                    'output_processing': 'Session management and persistence',
                    'mode_specific': {
                        'pentest': 'Controlled exploitation with documentation',
                        'hunt': 'Proof-of-concept development',
                        'hack': 'Full attack chain execution'
                    }
                }
            }
        }
    
    def _load_methodology_intelligence(self) -> Dict[str, Any]:
        """Load methodology-specific intelligence"""
        return {
            'owasp_testing_guide': {
                'categories': [
                    'Information Gathering',
                    'Configuration and Deployment Management Testing',
                    'Identity Management Testing',
                    'Authentication Testing',
                    'Authorization Testing',
                    'Session Management Testing',
                    'Input Validation Testing',
                    'Error Handling',
                    'Cryptography',
                    'Business Logic Testing',
                    'Client Side Testing'
                ],
                'testing_approach': 'Systematic coverage of all categories',
                'documentation_requirements': 'Detailed findings with OWASP references'
            },
            'ptes': {
                'phases': [
                    'Pre-engagement Interactions',
                    'Intelligence Gathering',
                    'Threat Modeling',
                    'Vulnerability Analysis',
                    'Exploitation',
                    'Post Exploitation',
                    'Reporting'
                ],
                'testing_approach': 'Structured penetration testing methodology',
                'documentation_requirements': 'Phase-based reporting with technical details'
            },
            'mitre_attack': {
                'tactics': [
                    'Initial Access',
                    'Execution',
                    'Persistence',
                    'Privilege Escalation',
                    'Defense Evasion',
                    'Credential Access',
                    'Discovery',
                    'Lateral Movement',
                    'Collection',
                    'Exfiltration',
                    'Impact'
                ],
                'testing_approach': 'Adversary simulation based on real attack techniques',
                'documentation_requirements': 'ATT&CK technique mapping and detection analysis'
            }
        }
    
    def _load_reporting_intelligence(self) -> Dict[str, Any]:
        """Load reporting intelligence for different modes"""
        return {
            'pentest_reporting': {
                'executive_summary': {
                    'focus': 'Business risk and strategic recommendations',
                    'content': ['Risk overview', 'Key findings', 'Business impact', 'Recommendations'],
                    'tone': 'Professional and business-focused'
                },
                'technical_findings': {
                    'focus': 'Detailed technical analysis',
                    'content': ['Vulnerability details', 'Exploitation steps', 'Evidence', 'Remediation'],
                    'tone': 'Technical and comprehensive'
                },
                'risk_assessment': {
                    'focus': 'Risk quantification and prioritization',
                    'content': ['CVSS scoring', 'Business impact', 'Likelihood assessment'],
                    'tone': 'Analytical and data-driven'
                }
            },
            'hunt_reporting': {
                'vulnerability_summary': {
                    'focus': 'Clear vulnerability description and impact',
                    'content': ['Vulnerability type', 'Affected components', 'Impact assessment'],
                    'tone': 'Clear and concise'
                },
                'reproduction_steps': {
                    'focus': 'Step-by-step reproduction guide',
                    'content': ['Prerequisites', 'Detailed steps', 'Expected results'],
                    'tone': 'Instructional and precise'
                },
                'proof_of_concept': {
                    'focus': 'Demonstrable evidence of vulnerability',
                    'content': ['PoC code', 'Screenshots', 'Video evidence'],
                    'tone': 'Evidence-based and demonstrative'
                }
            },
            'hack_reporting': {
                'attack_narrative': {
                    'focus': 'Story of the attack chain',
                    'content': ['Initial access', 'Lateral movement', 'Objective achievement'],
                    'tone': 'Narrative and engaging'
                },
                'business_impact': {
                    'focus': 'Real-world consequences of successful attack',
                    'content': ['Data at risk', 'System compromise', 'Business disruption'],
                    'tone': 'Impact-focused and urgent'
                },
                'detection_analysis': {
                    'focus': 'Analysis of detection capabilities',
                    'content': ['Missed detections', 'Alert analysis', 'Improvement recommendations'],
                    'tone': 'Analytical and constructive'
                }
            }
        }
    
    async def analyze_mode_requirements(self, mode: str, targets: List[str]) -> Dict[str, Any]:
        """Analyze requirements based on assessment mode"""
        mode_info = self.mode_knowledge.get(mode, {})
        
        analysis = {
            'mode': mode,
            'primary_objective': mode_info.get('primary_objective', ''),
            'recommended_methodology': mode_info.get('methodology', []),
            'focus_areas': mode_info.get('focus_areas', []),
            'time_allocation': mode_info.get('time_allocation', {}),
            'success_metrics': mode_info.get('success_metrics', []),
            'target_analysis': await self._analyze_targets(targets, mode),
            'tool_selection': await self._select_tools_for_mode(mode, targets),
            'testing_strategy': await self._create_testing_strategy(mode, targets)
        }
        
        return analysis
    
    async def _analyze_targets(self, targets: List[str], mode: str) -> Dict[str, Any]:
        """Analyze targets and determine testing approach"""
        target_analysis = {
            'target_types': [],
            'attack_surface': [],
            'priority_targets': [],
            'testing_complexity': 'medium'
        }
        
        for target in targets:
            target_type = self._identify_target_type(target)
            target_analysis['target_types'].append({
                'target': target,
                'type': target_type,
                'priority': self._calculate_target_priority(target, target_type, mode)
            })
        
        return target_analysis
    
    def _identify_target_type(self, target: str) -> str:
        """Identify the type of target"""
        if target.startswith('http'):
            return 'web_application'
        elif target.endswith('.apk') or 'play.google.com' in target:
            return 'mobile_application'
        elif target.startswith('0x') or 'etherscan.io' in target:
            return 'smart_contract'
        elif re.match(r'^\d+\.\d+\.\d+\.\d+', target):
            return 'ip_address'
        elif '.' in target:
            return 'domain'
        else:
            return 'unknown'
    
    def _calculate_target_priority(self, target: str, target_type: str, mode: str) -> str:
        """Calculate target priority based on mode and type"""
        priority_matrix = {
            'pentest': {
                'web_application': 'high',
                'domain': 'high',
                'ip_address': 'medium',
                'mobile_application': 'medium',
                'smart_contract': 'low'
            },
            'hunt': {
                'web_application': 'critical',
                'domain': 'high',
                'mobile_application': 'high',
                'smart_contract': 'medium',
                'ip_address': 'low'
            },
            'hack': {
                'domain': 'critical',
                'ip_address': 'high',
                'web_application': 'high',
                'mobile_application': 'medium',
                'smart_contract': 'low'
            }
        }
        
        return priority_matrix.get(mode, {}).get(target_type, 'medium')
    
    async def _select_tools_for_mode(self, mode: str, targets: List[str]) -> Dict[str, List[str]]:
        """Select optimal tools based on mode and targets"""
        tool_selection = {
            'reconnaissance': [],
            'vulnerability_assessment': [],
            'exploitation': [],
            'post_exploitation': []
        }
        
        # Mode-specific tool selection
        if mode == 'pentest':
            tool_selection['reconnaissance'] = ['nmap', 'subfinder', 'httpx', 'nuclei', 'waybackurls']
            tool_selection['vulnerability_assessment'] = ['burp_suite', 'sqlmap', 'nikto', 'wpscan']
            tool_selection['exploitation'] = ['metasploit', 'custom_exploits', 'manual_testing']
            tool_selection['post_exploitation'] = ['privilege_escalation', 'lateral_movement', 'persistence']
        
        elif mode == 'hunt':
            tool_selection['reconnaissance'] = ['subfinder', 'httpx', 'katana', 'gau', 'waybackurls']
            tool_selection['vulnerability_assessment'] = ['nuclei', 'custom_payloads', 'burp_suite']
            tool_selection['exploitation'] = ['custom_exploits', 'poc_development']
            tool_selection['post_exploitation'] = ['impact_demonstration']
        
        elif mode == 'hack':
            tool_selection['reconnaissance'] = ['nmap', 'masscan', 'subfinder', 'amass']
            tool_selection['vulnerability_assessment'] = ['nuclei', 'nessus', 'custom_scanners']
            tool_selection['exploitation'] = ['metasploit', 'cobalt_strike', 'custom_tools']
            tool_selection['post_exploitation'] = ['persistence', 'lateral_movement', 'data_exfiltration']
        
        return tool_selection
    
    async def _create_testing_strategy(self, mode: str, targets: List[str]) -> Dict[str, Any]:
        """Create comprehensive testing strategy"""
        strategy = {
            'approach': '',
            'phases': [],
            'success_criteria': [],
            'risk_considerations': []
        }
        
        mode_strategies = {
            'pentest': {
                'approach': 'Comprehensive security assessment with systematic vulnerability identification',
                'phases': [
                    'Passive reconnaissance and OSINT gathering',
                    'Active reconnaissance and service enumeration',
                    'Vulnerability identification and validation',
                    'Exploitation and impact demonstration',
                    'Post-exploitation and privilege escalation',
                    'Documentation and reporting'
                ],
                'success_criteria': [
                    'Complete attack surface mapping',
                    'All critical vulnerabilities identified',
                    'Exploitation impact demonstrated',
                    'Clear remediation guidance provided'
                ]
            },
            'hunt': {
                'approach': 'Targeted vulnerability discovery with focus on unique and high-impact findings',
                'phases': [
                    'Target reconnaissance and technology identification',
                    'Creative vulnerability research and testing',
                    'Business logic flaw identification',
                    'Proof-of-concept development',
                    'Impact assessment and documentation'
                ],
                'success_criteria': [
                    'Unique vulnerability discoveries',
                    'High-severity findings with clear impact',
                    'Reproducible proof-of-concepts',
                    'Professional disclosure documentation'
                ]
            },
            'hack': {
                'approach': 'Realistic attack simulation with focus on business impact',
                'phases': [
                    'Target profiling and attack surface analysis',
                    'Initial access vector identification',
                    'Exploitation and system compromise',
                    'Lateral movement and privilege escalation',
                    'Objective achievement and impact demonstration',
                    'Detection evasion and persistence'
                ],
                'success_criteria': [
                    'Successful attack chain execution',
                    'Business objective achievement',
                    'Detection evasion demonstration',
                    'Comprehensive impact assessment'
                ]
            }
        }
        
        return mode_strategies.get(mode, strategy)
    
    async def generate_intelligent_payloads(self, vulnerability_type: str, target_context: Dict[str, Any]) -> List[str]:
        """Generate intelligent, context-aware payloads"""
        base_payloads = {
            'sql_injection': [
                "' OR '1'='1",
                "' UNION SELECT NULL,NULL,NULL--",
                "'; DROP TABLE users--",
                "' AND (SELECT COUNT(*) FROM information_schema.tables)>0--"
            ],
            'xss': [
                "<script>alert('XSS')</script>",
                "<img src=x onerror=alert('XSS')>",
                "<svg onload=alert('XSS')>",
                "javascript:alert('XSS')"
            ],
            'command_injection': [
                "; whoami",
                "| whoami",
                "&& whoami",
                "`whoami`",
                "$(whoami)"
            ]
        }
        
        # Get base payloads
        payloads = base_payloads.get(vulnerability_type, [])
        
        # Add context-aware variations
        if target_context.get('technology') == 'php':
            if vulnerability_type == 'command_injection':
                payloads.extend([
                    "; php -r 'system(\"whoami\");'",
                    "; php -r 'phpinfo();'"
                ])
        
        if target_context.get('database') == 'mysql':
            if vulnerability_type == 'sql_injection':
                payloads.extend([
                    "' UNION SELECT user(),database(),version()--",
                    "' AND SLEEP(5)--"
                ])
        
        return payloads
    
    async def assess_vulnerability_criticality(self, vulnerability: Dict[str, Any], mode: str) -> Dict[str, Any]:
        """Assess vulnerability criticality based on mode and context"""
        vuln_type = vulnerability.get('type', '').lower()
        
        # Base criticality from vulnerability intelligence
        vuln_intel = None
        for category in ['critical_vulnerabilities', 'high_vulnerabilities', 'medium_vulnerabilities']:
            if vuln_type in self.vulnerability_intelligence.get(category, {}):
                vuln_intel = self.vulnerability_intelligence[category][vuln_type]
                break
        
        if not vuln_intel:
            return {'criticality': 'medium', 'reasoning': 'Unknown vulnerability type'}
        
        # Mode-specific criticality adjustment
        mode_multipliers = {
            'pentest': 1.0,  # Standard assessment
            'hunt': 1.2,     # Higher value for unique findings
            'hack': 1.1      # Focus on exploitability
        }
        
        base_score = {
            'critical': 9.0,
            'high': 7.0,
            'medium': 5.0,
            'low': 3.0
        }.get(vuln_intel.get('priority', 'medium'), 5.0)
        
        adjusted_score = base_score * mode_multipliers.get(mode, 1.0)
        
        # Determine final criticality
        if adjusted_score >= 9.0:
            criticality = 'critical'
        elif adjusted_score >= 7.0:
            criticality = 'high'
        elif adjusted_score >= 5.0:
            criticality = 'medium'
        else:
            criticality = 'low'
        
        return {
            'criticality': criticality,
            'score': adjusted_score,
            'business_impact': vuln_intel.get('business_impact', 'unknown'),
            'exploitation_complexity': vuln_intel.get('exploitation_complexity', 'medium'),
            'reasoning': f'Assessed as {criticality} based on {mode} mode requirements and vulnerability characteristics'
        }
    
    async def generate_mode_specific_report_structure(self, mode: str) -> Dict[str, Any]:
        """Generate report structure specific to the assessment mode"""
        return self.reporting_intelligence.get(f'{mode}_reporting', {})
    
    async def optimize_testing_workflow(self, mode: str, targets: List[str], time_budget: int) -> Dict[str, Any]:
        """Optimize testing workflow based on mode, targets, and time constraints"""
        mode_info = self.mode_knowledge.get(mode, {})
        time_allocation = mode_info.get('time_allocation', {})
        
        # Calculate time per phase
        total_percentage = sum(time_allocation.values())
        optimized_workflow = {}
        
        for phase, percentage in time_allocation.items():
            allocated_time = int((percentage / total_percentage) * time_budget)
            optimized_workflow[phase] = {
                'allocated_time_minutes': allocated_time,
                'priority_tasks': self._get_priority_tasks_for_phase(phase, mode),
                'parallel_execution': self._can_parallelize_phase(phase),
                'success_criteria': self._get_phase_success_criteria(phase, mode)
            }
        
        return optimized_workflow
    
    def _get_priority_tasks_for_phase(self, phase: str, mode: str) -> List[str]:
        """Get priority tasks for a specific phase and mode"""
        task_matrix = {
            'reconnaissance': {
                'pentest': ['subdomain_enumeration', 'port_scanning', 'service_detection', 'osint_gathering'],
                'hunt': ['subdomain_enumeration', 'technology_detection', 'endpoint_discovery', 'parameter_discovery'],
                'hack': ['target_profiling', 'attack_surface_mapping', 'vulnerability_research', 'threat_modeling']
            },
            'vulnerability_assessment': {
                'pentest': ['automated_scanning', 'manual_testing', 'configuration_review', 'compliance_check'],
                'hunt': ['creative_testing', 'business_logic_review', 'api_testing', 'custom_payload_testing'],
                'hack': ['exploit_research', 'attack_vector_analysis', 'defense_analysis', 'evasion_planning']
            },
            'exploitation': {
                'pentest': ['vulnerability_validation', 'impact_demonstration', 'privilege_escalation', 'lateral_movement'],
                'hunt': ['poc_development', 'impact_assessment', 'reproduction_guide', 'evidence_collection'],
                'hack': ['initial_access', 'persistence_establishment', 'lateral_movement', 'objective_achievement']
            },
            'reporting': {
                'pentest': ['executive_summary', 'technical_findings', 'risk_assessment', 'remediation_guide'],
                'hunt': ['vulnerability_summary', 'reproduction_steps', 'impact_analysis', 'disclosure_preparation'],
                'hack': ['attack_narrative', 'business_impact', 'detection_analysis', 'improvement_recommendations']
            }
        }
        
        return task_matrix.get(phase, {}).get(mode, [])
    
    def _can_parallelize_phase(self, phase: str) -> bool:
        """Determine if a phase can be parallelized"""
        parallelizable_phases = ['reconnaissance', 'vulnerability_assessment']
        return phase in parallelizable_phases
    
    def _get_phase_success_criteria(self, phase: str, mode: str) -> List[str]:
        """Get success criteria for a specific phase and mode"""
        criteria_matrix = {
            'reconnaissance': {
                'pentest': ['Complete attack surface mapped', 'All services identified', 'Technology stack documented'],
                'hunt': ['Interesting endpoints discovered', 'Technology vulnerabilities identified', 'Attack vectors mapped'],
                'hack': ['Target profile complete', 'Attack paths identified', 'Defense mechanisms mapped']
            },
            'vulnerability_assessment': {
                'pentest': ['All vulnerability categories tested', 'Critical findings validated', 'Risk levels assigned'],
                'hunt': ['High-impact vulnerabilities found', 'Business logic flaws identified', 'Unique findings documented'],
                'hack': ['Exploitable vulnerabilities confirmed', 'Attack chains validated', 'Evasion techniques tested']
            },
            'exploitation': {
                'pentest': ['Impact demonstrated', 'Exploitation documented', 'Business risk quantified'],
                'hunt': ['Proof-of-concept created', 'Impact clearly shown', 'Reproduction verified'],
                'hack': ['Objectives achieved', 'Persistence established', 'Detection evaded']
            },
            'reporting': {
                'pentest': ['Executive summary complete', 'Technical details documented', 'Remediation provided'],
                'hunt': ['Clear vulnerability description', 'Step-by-step reproduction', 'Impact assessment complete'],
                'hack': ['Attack story documented', 'Business impact shown', 'Recommendations provided']
            }
        }
        
        return criteria_matrix.get(phase, {}).get(mode, [])