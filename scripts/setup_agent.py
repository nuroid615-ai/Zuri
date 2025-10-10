#!/usr/bin/env python3
"""
AI Agent Setup Script
Sets up individual AI agents for the autonomous penetration testing system
"""

import sys
import os
import json
from pathlib import Path

def setup_agent(agent_name):
    """Setup individual AI agent"""
    print(f"🤖 Setting up AI agent: {agent_name}")
    
    agent_dir = Path(f"agents/{agent_name}")
    agent_dir.mkdir(parents=True, exist_ok=True)
    
    # Agent configuration
    agent_config = {
        'name': agent_name,
        'model_type': get_model_type(agent_name),
        'capabilities': get_agent_capabilities(agent_name),
        'tools': get_agent_tools(agent_name),
        'specialization': get_agent_specialization(agent_name)
    }
    
    # Save agent configuration
    config_file = agent_dir / "config.json"
    with open(config_file, 'w') as f:
        json.dump(agent_config, f, indent=2)
    
    # Create agent-specific scripts
    create_agent_scripts(agent_name, agent_dir)
    
    print(f"✅ Agent {agent_name} setup completed")

def get_model_type(agent_name):
    """Get the AI model type for the agent"""
    model_mapping = {
        'strategic-commander': 'Llama-2-70B-Chat',
        'recon-specialist': 'Mistral-7B-Instruct',
        'vuln-researcher': 'DeepSeek-Coder-33B',
        'exploit-developer': 'CodeLlama-34B-Instruct',
        'tool-master': 'WizardCoder-34B',
        'report-generator': 'Vicuna-33B'
    }
    return model_mapping.get(agent_name, 'Llama-2-70B-Chat')

def get_agent_capabilities(agent_name):
    """Get capabilities for the agent"""
    capabilities_mapping = {
        'strategic-commander': [
            'strategic_planning',
            'coordination',
            'decision_making',
            'risk_assessment',
            'resource_allocation'
        ],
        'recon-specialist': [
            'osint_gathering',
            'subdomain_enumeration',
            'port_scanning',
            'service_detection',
            'information_analysis'
        ],
        'vuln-researcher': [
            'vulnerability_discovery',
            'code_analysis',
            'zero_day_research',
            'exploit_analysis',
            'security_assessment'
        ],
        'exploit-developer': [
            'exploit_creation',
            'poc_development',
            'payload_generation',
            'exploit_verification',
            'code_generation'
        ],
        'tool-master': [
            'tool_automation',
            'custom_scanner_creation',
            'workflow_optimization',
            'integration_management',
            'performance_tuning'
        ],
        'report-generator': [
            'report_creation',
            'documentation',
            'evidence_compilation',
            'executive_summaries',
            'technical_writing'
        ]
    }
    return capabilities_mapping.get(agent_name, [])

def get_agent_tools(agent_name):
    """Get tools available to the agent"""
    tools_mapping = {
        'strategic-commander': [
            'decision_engine',
            'risk_calculator',
            'resource_planner',
            'coordination_interface'
        ],
        'recon-specialist': [
            'subfinder',
            'amass',
            'nmap',
            'masscan',
            'httpx',
            'nuclei',
            'shodan_api',
            'certificate_transparency'
        ],
        'vuln-researcher': [
            'burp_suite',
            'sqlmap',
            'nuclei',
            'semgrep',
            'bandit',
            'custom_scanners',
            'fuzzing_tools'
        ],
        'exploit-developer': [
            'metasploit',
            'msfvenom',
            'pwntools',
            'custom_exploits',
            'payload_generators'
        ],
        'tool-master': [
            'automation_frameworks',
            'ci_cd_integration',
            'custom_tools',
            'workflow_engines'
        ],
        'report-generator': [
            'jinja2',
            'reportlab',
            'markdown',
            'html_generators',
            'pdf_creators'
        ]
    }
    return tools_mapping.get(agent_name, [])

def get_agent_specialization(agent_name):
    """Get specialization description for the agent"""
    specialization_mapping = {
        'strategic-commander': 'Overall strategy, coordination, and high-level decision making',
        'recon-specialist': 'Information gathering, OSINT, and reconnaissance activities',
        'vuln-researcher': 'Deep vulnerability analysis and zero-day discovery',
        'exploit-developer': 'Exploit creation, PoC development, and verification',
        'tool-master': 'Tool automation, custom scanner creation, and workflow optimization',
        'report-generator': 'Professional report creation and documentation'
    }
    return specialization_mapping.get(agent_name, 'General security testing')

def create_agent_scripts(agent_name, agent_dir):
    """Create agent-specific scripts"""
    
    # Create agent initialization script
    init_script = f"""#!/usr/bin/env python3
'''
{agent_name.replace('-', ' ').title()} Agent Initialization
'''

import asyncio
import json
from pathlib import Path

class {agent_name.replace('-', '').title()}Agent:
    def __init__(self):
        self.name = "{agent_name}"
        self.config = self.load_config()
        self.initialized = False
    
    def load_config(self):
        config_file = Path(__file__).parent / "config.json"
        with open(config_file, 'r') as f:
            return json.load(f)
    
    async def initialize(self):
        '''Initialize the agent'''
        print(f"Initializing {{self.name}} agent...")
        # Agent-specific initialization logic here
        self.initialized = True
        print(f"{{self.name}} agent initialized successfully")
    
    async def process_task(self, task):
        '''Process assigned task'''
        if not self.initialized:
            await self.initialize()
        
        print(f"{{self.name}} processing task: {{task.get('type', 'unknown')}}")
        # Task processing logic here
        return {{'status': 'completed', 'agent': self.name}}

if __name__ == "__main__":
    agent = {agent_name.replace('-', '').title()}Agent()
    asyncio.run(agent.initialize())
"""
    
    init_file = agent_dir / "agent.py"
    with open(init_file, 'w') as f:
        f.write(init_script)
    
    # Create agent requirements file
    requirements = get_agent_requirements(agent_name)
    req_file = agent_dir / "requirements.txt"
    with open(req_file, 'w') as f:
        f.write('\n'.join(requirements))
    
    # Create agent README
    readme_content = f"""# {agent_name.replace('-', ' ').title()} Agent

## Description
{get_agent_specialization(agent_name)}

## Capabilities
{chr(10).join(f"- {cap}" for cap in get_agent_capabilities(agent_name))}

## Tools
{chr(10).join(f"- {tool}" for tool in get_agent_tools(agent_name))}

## Model
- **Type**: {get_model_type(agent_name)}
- **Specialization**: {get_agent_specialization(agent_name)}

## Usage
```python
from agent import {agent_name.replace('-', '').title()}Agent

agent = {agent_name.replace('-', '').title()}Agent()
await agent.initialize()
result = await agent.process_task(task)
```
"""
    
    readme_file = agent_dir / "README.md"
    with open(readme_file, 'w') as f:
        f.write(readme_content)

def get_agent_requirements(agent_name):
    """Get Python requirements for the agent"""
    base_requirements = [
        'asyncio',
        'aiohttp',
        'requests',
        'json',
        'pathlib'
    ]
    
    specific_requirements = {
        'strategic-commander': [
            'numpy',
            'pandas',
            'scikit-learn'
        ],
        'recon-specialist': [
            'python-nmap',
            'dnspython',
            'whois',
            'beautifulsoup4',
            'lxml'
        ],
        'vuln-researcher': [
            'semgrep',
            'bandit',
            'safety',
            'requests-oauthlib'
        ],
        'exploit-developer': [
            'pwntools',
            'cryptography',
            'paramiko'
        ],
        'tool-master': [
            'celery',
            'redis',
            'docker'
        ],
        'report-generator': [
            'jinja2',
            'reportlab',
            'markdown',
            'fpdf2',
            'weasyprint'
        ]
    }
    
    agent_specific = specific_requirements.get(agent_name, [])
    return base_requirements + agent_specific

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python setup_agent.py <agent_name>")
        sys.exit(1)
    
    agent_name = sys.argv[1]
    setup_agent(agent_name)