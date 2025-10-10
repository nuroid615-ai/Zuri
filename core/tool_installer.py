#!/usr/bin/env python3
"""
Intelligent Tool Installer
Automatically installs and manages security tools
"""

import subprocess
import logging
import os
import requests
import json
from typing import Dict, List, Optional
from pathlib import Path

class ToolInstaller:
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        self.tool_catalog = self._load_tool_catalog()
        
    def _load_tool_catalog(self) -> Dict:
        """Load catalog of security tools and their installation methods"""
        return {
            'nmap': {
                'description': 'Network discovery and security auditing',
                'install_methods': {
                    'apt': 'sudo apt-get install -y nmap',
                    'yum': 'sudo yum install -y nmap',
                    'brew': 'brew install nmap',
                    'source': 'https://nmap.org/download.html'
                },
                'verify_command': 'nmap --version',
                'required_for': ['port_scanning', 'service_detection', 'os_fingerprinting']
            },
            'masscan': {
                'description': 'High-speed port scanner',
                'install_methods': {
                    'apt': 'sudo apt-get install -y masscan',
                    'yum': 'sudo yum install -y masscan',
                    'brew': 'brew install masscan',
                    'source': 'https://github.com/robertdavidgraham/masscan'
                },
                'verify_command': 'masscan --version',
                'required_for': ['fast_port_scanning', 'large_scale_scanning']
            },
            'nuclei': {
                'description': 'Vulnerability scanner based on templates',
                'install_methods': {
                    'go': 'go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest',
                    'binary': 'https://github.com/projectdiscovery/nuclei/releases'
                },
                'verify_command': 'nuclei -version',
                'required_for': ['vulnerability_scanning', 'template_based_testing']
            },
            'subfinder': {
                'description': 'Subdomain discovery tool',
                'install_methods': {
                    'go': 'go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest',
                    'binary': 'https://github.com/projectdiscovery/subfinder/releases'
                },
                'verify_command': 'subfinder -version',
                'required_for': ['subdomain_enumeration', 'reconnaissance']
            },
            'httpx': {
                'description': 'HTTP toolkit for probing',
                'install_methods': {
                    'go': 'go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest',
                    'binary': 'https://github.com/projectdiscovery/httpx/releases'
                },
                'verify_command': 'httpx -version',
                'required_for': ['http_probing', 'web_reconnaissance']
            },
            'ffuf': {
                'description': 'Fast web fuzzer',
                'install_methods': {
                    'go': 'go install github.com/ffuf/ffuf/v2@latest',
                    'binary': 'https://github.com/ffuf/ffuf/releases'
                },
                'verify_command': 'ffuf -V',
                'required_for': ['directory_fuzzing', 'parameter_fuzzing']
            },
            'sqlmap': {
                'description': 'SQL injection testing tool',
                'install_methods': {
                    'apt': 'sudo apt-get install -y sqlmap',
                    'pip': 'pip3 install sqlmap',
                    'git': 'git clone https://github.com/sqlmapproject/sqlmap.git'
                },
                'verify_command': 'sqlmap --version',
                'required_for': ['sql_injection_testing', 'database_exploitation']
            },
            'gobuster': {
                'description': 'Directory and file brute-forcer',
                'install_methods': {
                    'apt': 'sudo apt-get install -y gobuster',
                    'go': 'go install github.com/OJ/gobuster/v3@latest'
                },
                'verify_command': 'gobuster version',
                'required_for': ['directory_bruteforce', 'dns_bruteforce']
            },
            'amass': {
                'description': 'Attack surface mapping',
                'install_methods': {
                    'go': 'go install -v github.com/OWASP/Amass/v3/...@master',
                    'binary': 'https://github.com/OWASP/Amass/releases'
                },
                'verify_command': 'amass version',
                'required_for': ['asset_discovery', 'attack_surface_mapping']
            },
            'whatweb': {
                'description': 'Web application fingerprinting',
                'install_methods': {
                    'apt': 'sudo apt-get install -y whatweb',
                    'gem': 'sudo gem install whatweb'
                },
                'verify_command': 'whatweb --version',
                'required_for': ['web_fingerprinting', 'technology_detection']
            }
        }
    
    async def ensure_tool_available(self, tool_name: str) -> bool:
        """Ensure a tool is available, install if necessary"""
        try:
            # Check if tool is already available
            if self._is_tool_available(tool_name):
                self.logger.info(f"Tool {tool_name} is already available")
                return True
            
            # Try to install the tool
            self.logger.info(f"Installing tool: {tool_name}")
            success = await self._install_tool(tool_name)
            
            if success:
                self.logger.info(f"Successfully installed {tool_name}")
                return True
            else:
                self.logger.error(f"Failed to install {tool_name}")
                return False
                
        except Exception as e:
            self.logger.error(f"Error ensuring tool {tool_name}: {e}")
            return False
    
    def _is_tool_available(self, tool_name: str) -> bool:
        """Check if a tool is available"""
        try:
            result = subprocess.run(['which', tool_name], capture_output=True, text=True)
            return result.returncode == 0
        except:
            return False
    
    async def _install_tool(self, tool_name: str) -> bool:
        """Install a specific tool"""
        if tool_name not in self.tool_catalog:
            self.logger.error(f"Unknown tool: {tool_name}")
            return False
        
        tool_info = self.tool_catalog[tool_name]
        install_methods = tool_info['install_methods']
        
        # Try installation methods in order of preference
        for method, command in install_methods.items():
            try:
                if method == 'apt' and self._has_package_manager('apt'):
                    success = await self._run_install_command(command)
                elif method == 'yum' and self._has_package_manager('yum'):
                    success = await self._run_install_command(command)
                elif method == 'brew' and self._has_package_manager('brew'):
                    success = await self._run_install_command(command)
                elif method == 'go' and self._has_go():
                    success = await self._run_install_command(command)
                elif method == 'pip' and self._has_pip():
                    success = await self._run_install_command(command)
                elif method == 'gem' and self._has_gem():
                    success = await self._run_install_command(command)
                elif method == 'git':
                    success = await self._install_from_git(command)
                elif method == 'binary':
                    success = await self._install_binary(tool_name, command)
                else:
                    continue
                
                if success and self._verify_installation(tool_name):
                    return True
                    
            except Exception as e:
                self.logger.debug(f"Installation method {method} failed for {tool_name}: {e}")
                continue
        
        return False
    
    async def _run_install_command(self, command: str) -> bool:
        """Run installation command"""
        try:
            process = await asyncio.create_subprocess_shell(
                command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await process.communicate()
            
            if process.returncode == 0:
                return True
            else:
                self.logger.debug(f"Install command failed: {stderr.decode()}")
                return False
                
        except Exception as e:
            self.logger.debug(f"Error running install command: {e}")
            return False
    
    def _has_package_manager(self, manager: str) -> bool:
        """Check if package manager is available"""
        try:
            result = subprocess.run(['which', manager], capture_output=True)
            return result.returncode == 0
        except:
            return False
    
    def _has_go(self) -> bool:
        """Check if Go is available"""
        return self._has_package_manager('go')
    
    def _has_pip(self) -> bool:
        """Check if pip is available"""
        return self._has_package_manager('pip3') or self._has_package_manager('pip')
    
    def _has_gem(self) -> bool:
        """Check if gem is available"""
        return self._has_package_manager('gem')
    
    def _verify_installation(self, tool_name: str) -> bool:
        """Verify tool installation"""
        if tool_name not in self.tool_catalog:
            return False
        
        verify_command = self.tool_catalog[tool_name].get('verify_command')
        if not verify_command:
            return self._is_tool_available(tool_name)
        
        try:
            result = subprocess.run(verify_command.split(), capture_output=True, text=True)
            return result.returncode == 0
        except:
            return False
    
    async def _install_from_git(self, repo_url: str) -> bool:
        """Install tool from git repository"""
        try:
            # Clone to temporary directory
            temp_dir = f"/tmp/tool_install_{int(time.time())}"
            clone_command = f"git clone {repo_url} {temp_dir}"
            
            process = await asyncio.create_subprocess_shell(
                clone_command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            await process.communicate()
            
            if process.returncode == 0:
                # Try to build/install
                build_commands = [
                    f"cd {temp_dir} && make install",
                    f"cd {temp_dir} && python3 setup.py install",
                    f"cd {temp_dir} && ./install.sh"
                ]
                
                for build_cmd in build_commands:
                    try:
                        build_process = await asyncio.create_subprocess_shell(
                            build_cmd,
                            stdout=asyncio.subprocess.PIPE,
                            stderr=asyncio.subprocess.PIPE
                        )
                        await build_process.communicate()
                        
                        if build_process.returncode == 0:
                            return True
                    except:
                        continue
            
            return False
            
        except Exception as e:
            self.logger.debug(f"Error installing from git: {e}")
            return False
    
    async def _install_binary(self, tool_name: str, release_url: str) -> bool:
        """Install tool from binary release"""
        try:
            # This is a simplified implementation
            # In practice, you'd need to handle different architectures, 
            # download the appropriate binary, and install it
            self.logger.info(f"Binary installation for {tool_name} requires manual intervention")
            self.logger.info(f"Please download from: {release_url}")
            return False
            
        except Exception as e:
            self.logger.debug(f"Error installing binary: {e}")
            return False
    
    def get_tools_for_task(self, task_type: str) -> List[str]:
        """Get list of tools required for a specific task"""
        required_tools = []
        
        for tool_name, tool_info in self.tool_catalog.items():
            if task_type in tool_info.get('required_for', []):
                required_tools.append(tool_name)
        
        return required_tools
    
    async def install_tools_for_task(self, task_type: str) -> Dict[str, bool]:
        """Install all tools required for a specific task"""
        required_tools = self.get_tools_for_task(task_type)
        results = {}
        
        for tool in required_tools:
            results[tool] = await self.ensure_tool_available(tool)
        
        return results