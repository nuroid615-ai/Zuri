#!/usr/bin/env python3
"""
Autonomous Penetration Testing System - Core Orchestrator
Coordinates AI agents for comprehensive security assessment
"""

import asyncio
import argparse
import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any, Optional

from ai_agents import (
    StrategicCommander, ReconSpecialist, VulnResearcher,
    ExploitDeveloper, ToolMaster, ReportGenerator
)
from vulnerability_engine import VulnerabilityEngine
from exploit_engine import ExploitEngine
from report_engine import ReportEngine
from intelligence_engine import IntelligenceEngine
from methodology_engine import MethodologyEngine
from bug_bounty_engine import AdvancedBugBountyEngine
from ai_nlp_engine_simple import AILanguageEngine

class AutonomousPentestOrchestrator:
    """Main orchestrator for the autonomous penetration testing system"""
    
    def __init__(self, targets: str, mode: str, phase: str):
        self.targets = [t.strip() for t in targets.split(',')]
        # Normalize mode to lowercase for case-insensitive handling
        self.mode = mode.lower().strip() if mode else 'hunt'  # pentest, hunt, hack, advanced-hunt
        self.phase = phase.lower().strip() if phase else None  # reconnaissance, vulnerability-assessment, exploitation, reporting
        self.session_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        # Initialize AI Agents
        self.strategic_commander = StrategicCommander()
        self.recon_specialist = ReconSpecialist()
        self.vuln_researcher = VulnResearcher()
        self.exploit_developer = ExploitDeveloper()
        self.tool_master = ToolMaster()
        self.report_generator = ReportGenerator()
        
        # Initialize Engines
        self.vuln_engine = VulnerabilityEngine()
        self.exploit_engine = ExploitEngine()
        self.report_engine = ReportEngine()
        
        # Initialize Advanced Bug Bounty Engines
        self.intelligence_engine = IntelligenceEngine()
        self.methodology_engine = MethodologyEngine()
        self.bug_bounty_engine = AdvancedBugBountyEngine()
        self.ai_language_engine = AILanguageEngine()
        
        # Results storage
        self.results = {
            'targets': self.targets,
            'mode': self.mode,
            'phase': self.phase,
            'session_id': self.session_id,
            'findings': [],
            'exploits': [],
            'evidence': [],
            'recommendations': []
        }
        
        # Create results directory
        self.results_dir = Path(f"results/{self.phase}")
        self.results_dir.mkdir(parents=True, exist_ok=True)

    async def execute_phase(self):
        """Execute the specified phase of penetration testing"""
        print(f"🚀 Starting {self.phase} phase for {self.mode} on targets: {', '.join(self.targets)}")
        
        if self.phase == "reconnaissance":
            await self.execute_reconnaissance()
        elif self.phase == "vulnerability-assessment":
            await self.execute_vulnerability_assessment()
        elif self.phase == "exploitation":
            await self.execute_exploitation()
        elif self.phase == "reporting":
            await self.execute_reporting()
        
        # Save phase results
        await self.save_phase_results()

    async def execute_reconnaissance(self):
        """Execute comprehensive reconnaissance phase"""
        print("🔍 Executing Reconnaissance Phase")
        
        # Strategic Commander creates reconnaissance strategy
        strategy = await self.strategic_commander.create_recon_strategy(self.targets, self.mode)
        
        # Parallel reconnaissance tasks
        recon_tasks = []
        for target in self.targets:
            recon_tasks.extend([
                self.recon_specialist.subdomain_enumeration(target),
                self.recon_specialist.port_scanning(target),
                self.recon_specialist.service_enumeration(target),
                self.recon_specialist.web_technology_detection(target),
                self.recon_specialist.osint_gathering(target),
                self.recon_specialist.certificate_transparency(target),
                self.recon_specialist.github_reconnaissance(target),
                self.recon_specialist.social_media_intelligence(target)
            ])
        
        # Execute all reconnaissance tasks in parallel
        recon_results = await asyncio.gather(*recon_tasks, return_exceptions=True)
        
        # Process and store results
        for result in recon_results:
            if not isinstance(result, Exception):
                self.results['findings'].extend(result.get('findings', []))
                self.results['evidence'].extend(result.get('evidence', []))

    async def execute_vulnerability_assessment(self):
        """Execute comprehensive vulnerability assessment"""
        print("🔬 Executing Vulnerability Assessment Phase")
        
        # Load reconnaissance results
        recon_data = await self.load_phase_results('reconnaissance')
        
        # Strategic Commander analyzes recon data and creates vuln assessment strategy
        strategy = await self.strategic_commander.create_vuln_strategy(recon_data, self.mode)
        
        # Parallel vulnerability assessment tasks
        vuln_tasks = []
        for target in self.targets:
            vuln_tasks.extend([
                self.vuln_researcher.web_vulnerability_scan(target),
                self.vuln_researcher.network_vulnerability_scan(target),
                self.vuln_researcher.ssl_tls_assessment(target),
                self.vuln_researcher.cms_vulnerability_scan(target),
                self.vuln_researcher.api_security_assessment(target),
                self.vuln_researcher.mobile_app_analysis(target),
                self.vuln_researcher.smart_contract_analysis(target),
                self.vuln_researcher.zero_day_research(target, recon_data)
            ])
        
        # Tool Master creates custom scanners based on findings
        custom_scanners = await self.tool_master.create_custom_scanners(recon_data)
        for scanner in custom_scanners:
            vuln_tasks.append(self.tool_master.execute_custom_scanner(scanner))
        
        # Execute all vulnerability assessment tasks in parallel
        vuln_results = await asyncio.gather(*vuln_tasks, return_exceptions=True)
        
        # Process and categorize vulnerabilities
        for result in vuln_results:
            if not isinstance(result, Exception):
                vulnerabilities = result.get('vulnerabilities', [])
                for vuln in vulnerabilities:
                    # Enhance vulnerability with AI analysis
                    enhanced_vuln = await self.vuln_researcher.enhance_vulnerability(vuln)
                    self.results['findings'].append(enhanced_vuln)

    async def execute_exploitation(self):
        """Execute exploitation phase with PoC generation"""
        print("💥 Executing Exploitation Phase")
        
        # Load vulnerability assessment results
        vuln_data = await self.load_phase_results('vulnerability-assessment')
        
        # Strategic Commander prioritizes vulnerabilities for exploitation
        exploitation_plan = await self.strategic_commander.create_exploitation_plan(vuln_data, self.mode)
        
        # Parallel exploitation tasks
        exploit_tasks = []
        for vulnerability in vuln_data.get('findings', []):
            if vulnerability.get('severity') in ['Critical', 'High', 'Medium']:
                exploit_tasks.extend([
                    self.exploit_developer.generate_exploit(vulnerability),
                    self.exploit_developer.create_poc(vulnerability),
                    self.exploit_developer.verify_exploit(vulnerability),
                    self.tool_master.create_custom_payload(vulnerability)
                ])
        
        # Execute exploitation tasks
        exploit_results = await asyncio.gather(*exploit_tasks, return_exceptions=True)
        
        # Process exploitation results
        for result in exploit_results:
            if not isinstance(result, Exception):
                if result.get('exploit_code'):
                    self.results['exploits'].append(result)
                if result.get('poc_evidence'):
                    self.results['evidence'].append(result.get('poc_evidence'))

    async def execute_reporting(self):
        """Execute comprehensive reporting phase"""
        print("📊 Executing Reporting Phase")
        
        # Load all previous phase results
        all_results = {}
        for phase in ['reconnaissance', 'vulnerability-assessment', 'exploitation']:
            phase_data = await self.load_phase_results(phase)
            all_results[phase] = phase_data
        
        # Strategic Commander creates reporting strategy
        report_strategy = await self.strategic_commander.create_report_strategy(all_results, self.mode)
        
        # Report Generator creates comprehensive reports
        if self.mode == 'pentest':
            report = await self.report_generator.generate_pentest_report(all_results)
        elif self.mode == 'hunt':
            report = await self.report_generator.generate_bug_bounty_report(all_results)
        elif self.mode == 'hack':
            report = await self.report_generator.generate_ethical_hacking_report(all_results)
        
        self.results['final_report'] = report

    async def load_phase_results(self, phase: str) -> Dict[str, Any]:
        """Load results from a previous phase"""
        phase_file = Path(f"results/{phase}/results.json")
        if phase_file.exists():
            with open(phase_file, 'r') as f:
                return json.load(f)
        return {}

    async def save_phase_results(self):
        """Save current phase results"""
        results_file = self.results_dir / "results.json"
        with open(results_file, 'w') as f:
            json.dump(self.results, f, indent=2, default=str)
        
        print(f"✅ Phase {self.phase} completed. Results saved to {results_file}")
    
    async def execute_advanced_bug_bounty_hunt(self, target: str) -> Dict[str, Any]:
        """Execute advanced bug bounty hunting with all enhanced capabilities"""
        print(f"🎯 Starting Advanced Bug Bounty Hunt for {target}")
        
        # Phase 1: Advanced Reconnaissance
        print("🔍 Phase 1: Advanced Reconnaissance")
        recon_data = await self.bug_bounty_engine.comprehensive_reconnaissance(target)
        
        # Phase 2: Intelligence Analysis
        print("🧠 Phase 2: AI-Powered Intelligence Analysis")
        intelligence_analysis = await self.intelligence_engine.analyze_target_intelligence(target, recon_data)
        
        # Phase 3: Methodology Selection
        print("📋 Phase 3: Methodology Selection and Planning")
        methodology = await self.methodology_engine.select_bug_bounty_methodology(target, recon_data)
        
        # Phase 4: Advanced Vulnerability Testing
        print("🔬 Phase 4: Advanced Vulnerability Testing")
        vulnerabilities = await self.bug_bounty_engine.advanced_vulnerability_testing(target, recon_data)
        
        # Phase 5: AI-Powered Analysis
        print("🤖 Phase 5: AI-Powered Vulnerability Analysis")
        ai_analysis = await self.bug_bounty_engine.ai_powered_analysis(target, recon_data, vulnerabilities)
        
        # Phase 6: Professional Report Generation
        print("📄 Phase 6: Professional Report Generation")
        professional_report = await self.bug_bounty_engine.generate_professional_report(
            target, vulnerabilities, recon_data
        )
        
        # Phase 7: Human-Like Communication
        print("💬 Phase 7: Human-Like Report Enhancement")
        human_report = await self.ai_language_engine.generate_human_like_report(
            {
                'target': target,
                'vulnerabilities': vulnerabilities,
                'recon_data': recon_data,
                'ai_analysis': ai_analysis
            },
            target_audience='technical'
        )
        
        # Compile comprehensive results
        comprehensive_results = {
            'target': target,
            'execution_time': datetime.now().isoformat(),
            'reconnaissance': recon_data,
            'intelligence_analysis': intelligence_analysis,
            'methodology': methodology,
            'vulnerabilities': vulnerabilities,
            'ai_analysis': ai_analysis,
            'professional_report': professional_report,
            'human_report': human_report,
            'summary': {
                'total_vulnerabilities': len(vulnerabilities),
                'critical_vulnerabilities': len([v for v in vulnerabilities if v.get('severity') == 'Critical']),
                'high_vulnerabilities': len([v for v in vulnerabilities if v.get('severity') == 'High']),
                'subdomains_found': len(recon_data.get('subdomains', [])),
                'endpoints_discovered': len(recon_data.get('endpoints', [])),
                'api_endpoints': len(recon_data.get('api_endpoints', [])),
                'cloud_assets': len(recon_data.get('cloud_assets', [])),
                'javascript_secrets': len(recon_data.get('javascript_analysis', {}).get('secrets', []))
            }
        }
        
        # Save comprehensive results
        results_file = Path(f"bug_bounty_results_{target}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
        with open(results_file, 'w') as f:
            json.dump(comprehensive_results, f, indent=2, default=str)
        
        print(f"✅ Advanced Bug Bounty Hunt completed for {target}")
        print(f"📊 Results: {len(vulnerabilities)} vulnerabilities found")
        print(f"💾 Comprehensive report saved to {results_file}")
        
        return comprehensive_results

def normalize_mode(mode_input):
    """Normalize mode input to handle case variations and aliases"""
    if not mode_input:
        return 'hunt'
    
    mode_lower = mode_input.lower().strip()
    
    # Handle various case variations and aliases
    mode_mapping = {
        'pentest': 'pentest',
        'penetration-test': 'pentest',
        'penetration_test': 'pentest',
        'pen-test': 'pentest',
        'pen_test': 'pentest',
        'pt': 'pentest',
        
        'hunt': 'hunt',
        'bug-bounty': 'hunt',
        'bug_bounty': 'hunt',
        'bounty': 'hunt',
        'bb': 'hunt',
        
        'hack': 'hack',
        'ethical-hack': 'hack',
        'ethical_hack': 'hack',
        'red-team': 'hack',
        'red_team': 'hack',
        'redteam': 'hack',
        'rt': 'hack',
        
        'advanced-hunt': 'advanced-hunt',
        'advanced_hunt': 'advanced-hunt',
        'advancedhunt': 'advanced-hunt',
        'advanced-bounty': 'advanced-hunt',
        'advanced_bounty': 'advanced-hunt',
        'ultimate-hunt': 'advanced-hunt',
        'ultimate_hunt': 'advanced-hunt',
        'pro-hunt': 'advanced-hunt',
        'pro_hunt': 'advanced-hunt',
        'ah': 'advanced-hunt'
    }
    
    return mode_mapping.get(mode_lower, mode_lower)

def normalize_phase(phase_input):
    """Normalize phase input to handle case variations"""
    if not phase_input:
        return None
    
    phase_lower = phase_input.lower().strip()
    
    # Handle various case variations and aliases
    phase_mapping = {
        'reconnaissance': 'reconnaissance',
        'recon': 'reconnaissance',
        'r': 'reconnaissance',
        'info-gathering': 'reconnaissance',
        'info_gathering': 'reconnaissance',
        
        'vulnerability-assessment': 'vulnerability-assessment',
        'vulnerability_assessment': 'vulnerability-assessment',
        'vuln-assessment': 'vulnerability-assessment',
        'vuln_assessment': 'vulnerability-assessment',
        'vulnassessment': 'vulnerability-assessment',
        'va': 'vulnerability-assessment',
        'scan': 'vulnerability-assessment',
        'scanning': 'vulnerability-assessment',
        
        'exploitation': 'exploitation',
        'exploit': 'exploitation',
        'e': 'exploitation',
        'attack': 'exploitation',
        'attacking': 'exploitation',
        
        'reporting': 'reporting',
        'report': 'reporting',
        'rep': 'reporting',
        'documentation': 'reporting',
        'doc': 'reporting'
    }
    
    return phase_mapping.get(phase_lower, phase_lower)

async def main():
    parser = argparse.ArgumentParser(
        description='🎯 Advanced Autonomous Bug Bounty Hunting System (NAPA)',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Advanced Bug Bounty Hunt (Recommended)
  python3 core/orchestrator.py --targets example.com --mode advanced-hunt
  python3 core/orchestrator.py --targets "site1.com,site2.com" --mode ADVANCED-HUNT
  
  # Traditional Phase-Based Approach
  python3 core/orchestrator.py --targets example.com --mode hunt --phase recon
  python3 core/orchestrator.py --targets example.com --mode PENTEST --phase VULN-ASSESSMENT
  
  # Case-insensitive modes supported:
  # pentest, PENTEST, Pentest, penetration-test, pen-test, pt
  # hunt, HUNT, Hunt, bug-bounty, bounty, bb
  # hack, HACK, Hack, ethical-hack, red-team, rt
  # advanced-hunt, ADVANCED-HUNT, pro-hunt, ultimate-hunt, ah
        """
    )
    
    parser.add_argument('--targets', required=True, 
                       help='Comma-separated list of targets (e.g., example.com or site1.com,site2.com)')
    parser.add_argument('--mode', required=True,
                       help='Testing mode: pentest|hunt|hack|advanced-hunt (case insensitive, supports aliases)')
    parser.add_argument('--phase', 
                       help='Phase to execute: reconnaissance|vulnerability-assessment|exploitation|reporting (not required for advanced-hunt mode)')
    
    args = parser.parse_args()
    
    # Normalize inputs for case-insensitive handling
    normalized_mode = normalize_mode(args.mode)
    normalized_phase = normalize_phase(args.phase)
    
    # Validate normalized mode
    valid_modes = ['pentest', 'hunt', 'hack', 'advanced-hunt']
    if normalized_mode not in valid_modes:
        print(f"❌ Error: Invalid mode '{args.mode}'. Supported modes: {', '.join(valid_modes)}")
        print("💡 Tip: Modes are case-insensitive and support aliases. Use --help for examples.")
        sys.exit(1)
    
    # Validate normalized phase for non-advanced-hunt modes
    if normalized_mode != 'advanced-hunt':
        if not normalized_phase:
            print(f"❌ Error: --phase is required for '{normalized_mode}' mode")
            print("💡 Available phases: reconnaissance, vulnerability-assessment, exploitation, reporting")
            sys.exit(1)
        
        valid_phases = ['reconnaissance', 'vulnerability-assessment', 'exploitation', 'reporting']
        if normalized_phase not in valid_phases:
            print(f"❌ Error: Invalid phase '{args.phase}'. Supported phases: {', '.join(valid_phases)}")
            sys.exit(1)
    
    print(f"🚀 Initializing NAPA Advanced Bug Bounty Hunting System")
    print(f"🎯 Mode: {normalized_mode.upper()}")
    print(f"🌐 Targets: {args.targets}")
    if normalized_phase:
        print(f"📋 Phase: {normalized_phase.upper()}")
    
    if normalized_mode == 'advanced-hunt':
        # Execute advanced bug bounty hunting for each target
        orchestrator = AutonomousPentestOrchestrator(args.targets, normalized_mode, 'all')
        
        for target in orchestrator.targets:
            print(f"\n{'='*60}")
            print(f"🎯 ADVANCED BUG BOUNTY HUNT: {target}")
            print(f"{'='*60}")
            
            try:
                results = await orchestrator.execute_advanced_bug_bounty_hunt(target)
                
                # Display summary
                summary = results['summary']
                print(f"\n📊 HUNT SUMMARY FOR {target}:")
                print(f"   🔍 Subdomains Found: {summary['subdomains_found']}")
                print(f"   🌐 Endpoints Discovered: {summary['endpoints_discovered']}")
                print(f"   🔗 API Endpoints: {summary['api_endpoints']}")
                print(f"   ☁️  Cloud Assets: {summary['cloud_assets']}")
                print(f"   🔑 JavaScript Secrets: {summary['javascript_secrets']}")
                print(f"   🚨 Total Vulnerabilities: {summary['total_vulnerabilities']}")
                print(f"   🔴 Critical: {summary['critical_vulnerabilities']}")
                print(f"   🟠 High: {summary['high_vulnerabilities']}")
                
                if summary['critical_vulnerabilities'] > 0:
                    print(f"\n⚠️  CRITICAL VULNERABILITIES FOUND! Immediate attention required.")
                elif summary['high_vulnerabilities'] > 0:
                    print(f"\n⚡ HIGH SEVERITY VULNERABILITIES FOUND! Prompt remediation recommended.")
                else:
                    print(f"\n✅ No critical or high severity vulnerabilities found.")
                    
            except Exception as e:
                print(f"❌ Error during advanced hunt for {target}: {str(e)}")
                print(f"💡 This may be due to missing dependencies. Run: ./scripts/install_dependencies.sh")
    
    else:
        # Execute traditional phase-based approach
        try:
            orchestrator = AutonomousPentestOrchestrator(args.targets, normalized_mode, normalized_phase)
            await orchestrator.execute_phase()
        except Exception as e:
            print(f"❌ Error during {normalized_mode} execution: {str(e)}")
            print(f"💡 This may be due to missing dependencies. Run: ./scripts/install_dependencies.sh")

if __name__ == "__main__":
    asyncio.run(main())