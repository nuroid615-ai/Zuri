#!/usr/bin/env python3
"""
Professional Evidence Capture Engine
Automated screenshot capture, video PoCs, interactive reports, and professional documentation
"""

import asyncio
import aiohttp
import json
import os
import time
import base64
import hashlib
from datetime import datetime
from urllib.parse import urljoin, urlparse
from typing import Dict, List, Set, Tuple, Optional, Any
import logging
from pathlib import Path
import subprocess
import tempfile
import uuid

# Import for screenshot and video capture
try:
    from selenium import webdriver
    from selenium.webdriver.chrome.options import Options
    from selenium.webdriver.common.by import By
    from selenium.webdriver.support.ui import WebDriverWait
    from selenium.webdriver.support import expected_conditions as EC
    from selenium.common.exceptions import TimeoutException, WebDriverException
    SELENIUM_AVAILABLE = True
except ImportError:
    SELENIUM_AVAILABLE = False

try:
    from playwright.async_api import async_playwright
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False

# Import for report generation
try:
    from jinja2 import Template, Environment, FileSystemLoader
    JINJA2_AVAILABLE = True
except ImportError:
    JINJA2_AVAILABLE = False

try:
    from reportlab.lib.pagesizes import letter, A4
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Image, Table, TableStyle
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.lib import colors
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False

class EvidenceCaptureEngine:
    def __init__(self, target: str, output_dir: str = None, config: Dict = None):
        self.target = target
        self.config = config or {}
        self.output_dir = Path(output_dir) if output_dir else Path(f"evidence_{target}_{int(time.time())}")
        self.output_dir.mkdir(exist_ok=True)
        
        # Create subdirectories
        (self.output_dir / "screenshots").mkdir(exist_ok=True)
        (self.output_dir / "videos").mkdir(exist_ok=True)
        (self.output_dir / "reports").mkdir(exist_ok=True)
        (self.output_dir / "exploits").mkdir(exist_ok=True)
        (self.output_dir / "raw_data").mkdir(exist_ok=True)
        
        self.logger = logging.getLogger(__name__)
        self.session = None
        self.browser = None
        self.playwright_browser = None
        
        # Evidence storage
        self.evidence = {
            'screenshots': [],
            'videos': [],
            'exploits': [],
            'vulnerabilities': [],
            'network_captures': [],
            'logs': [],
            'metadata': {
                'target': target,
                'scan_date': datetime.now().isoformat(),
                'scan_id': str(uuid.uuid4()),
                'tools_used': [],
                'methodology': 'OWASP Testing Guide v4.2, PTES, NIST SP 800-115'
            }
        }
        
    async def __aenter__(self):
        self.session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=30),
            headers={
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            }
        )
        return self
        
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self.session:
            await self.session.close()
        if self.browser:
            try:
                self.browser.quit()
            except:
                pass
        if self.playwright_browser:
            try:
                await self.playwright_browser.close()
            except:
                pass

    async def comprehensive_evidence_capture(self, vulnerabilities: List[Dict]) -> Dict:
        """Capture comprehensive evidence for all vulnerabilities"""
        self.logger.info(f"Starting comprehensive evidence capture for {len(vulnerabilities)} vulnerabilities")
        
        # Initialize capture tools
        await self.initialize_capture_tools()
        
        # Process each vulnerability
        for vuln in vulnerabilities:
            await self.capture_vulnerability_evidence(vuln)
        
        # Generate reports
        await self.generate_comprehensive_reports()
        
        # Create final evidence package
        evidence_package = await self.create_evidence_package()
        
        return evidence_package

    async def initialize_capture_tools(self):
        """Initialize screenshot and video capture tools"""
        self.logger.info("Initializing evidence capture tools")
        
        # Initialize Selenium WebDriver
        if SELENIUM_AVAILABLE:
            try:
                chrome_options = Options()
                chrome_options.add_argument('--headless')
                chrome_options.add_argument('--no-sandbox')
                chrome_options.add_argument('--disable-dev-shm-usage')
                chrome_options.add_argument('--disable-gpu')
                chrome_options.add_argument('--window-size=1920,1080')
                chrome_options.add_argument('--disable-extensions')
                chrome_options.add_argument('--disable-plugins')
                chrome_options.add_argument('--disable-images')  # Faster loading
                
                self.browser = webdriver.Chrome(options=chrome_options)
                self.evidence['metadata']['tools_used'].append('Selenium WebDriver')
                self.logger.info("Selenium WebDriver initialized successfully")
            except Exception as e:
                self.logger.warning(f"Failed to initialize Selenium: {e}")
                self.browser = None
        
        # Initialize Playwright (alternative to Selenium)
        if PLAYWRIGHT_AVAILABLE and not self.browser:
            try:
                playwright = await async_playwright().start()
                self.playwright_browser = await playwright.chromium.launch(
                    headless=True,
                    args=['--no-sandbox', '--disable-dev-shm-usage']
                )
                self.evidence['metadata']['tools_used'].append('Playwright')
                self.logger.info("Playwright initialized successfully")
            except Exception as e:
                self.logger.warning(f"Failed to initialize Playwright: {e}")
                self.playwright_browser = None

    async def capture_vulnerability_evidence(self, vulnerability: Dict):
        """Capture comprehensive evidence for a specific vulnerability"""
        vuln_id = str(uuid.uuid4())[:8]
        vuln_type = vulnerability.get('type', 'unknown')
        
        self.logger.info(f"Capturing evidence for {vuln_type} vulnerability")
        
        evidence_item = {
            'id': vuln_id,
            'type': vuln_type,
            'severity': vulnerability.get('severity', 'Unknown'),
            'description': vulnerability.get('description', ''),
            'impact': vulnerability.get('impact', ''),
            'proof_of_concept': vulnerability.get('proof_of_concept', ''),
            'timestamp': datetime.now().isoformat(),
            'evidence_files': [],
            'cvss_score': self.calculate_cvss_score(vulnerability),
            'remediation': self.generate_remediation_advice(vulnerability),
            'references': self.get_vulnerability_references(vulnerability)
        }
        
        # Capture screenshots
        if vulnerability.get('url') or vulnerability.get('endpoint'):
            target_url = vulnerability.get('url') or vulnerability.get('endpoint')
            screenshot_path = await self.capture_screenshot(target_url, vuln_id, vuln_type)
            if screenshot_path:
                evidence_item['evidence_files'].append({
                    'type': 'screenshot',
                    'path': str(screenshot_path),
                    'description': f'Screenshot of {vuln_type} vulnerability'
                })
        
        # Capture video PoC for critical vulnerabilities
        if vulnerability.get('severity') in ['Critical', 'High']:
            video_path = await self.capture_video_poc(vulnerability, vuln_id)
            if video_path:
                evidence_item['evidence_files'].append({
                    'type': 'video',
                    'path': str(video_path),
                    'description': f'Video proof-of-concept for {vuln_type}'
                })
        
        # Generate exploit code
        exploit_path = await self.generate_exploit_code(vulnerability, vuln_id)
        if exploit_path:
            evidence_item['evidence_files'].append({
                'type': 'exploit',
                'path': str(exploit_path),
                'description': f'Exploit code for {vuln_type}'
            })
        
        # Capture network traffic
        if vulnerability.get('proof_of_concept'):
            network_capture = await self.capture_network_traffic(vulnerability, vuln_id)
            if network_capture:
                evidence_item['evidence_files'].append({
                    'type': 'network_capture',
                    'path': str(network_capture),
                    'description': f'Network traffic capture for {vuln_type}'
                })
        
        # Generate detailed technical report
        tech_report_path = await self.generate_technical_report(vulnerability, evidence_item, vuln_id)
        if tech_report_path:
            evidence_item['evidence_files'].append({
                'type': 'technical_report',
                'path': str(tech_report_path),
                'description': f'Detailed technical analysis of {vuln_type}'
            })
        
        self.evidence['vulnerabilities'].append(evidence_item)

    async def capture_screenshot(self, url: str, vuln_id: str, vuln_type: str) -> Optional[Path]:
        """Capture screenshot of vulnerability"""
        try:
            screenshot_filename = f"{vuln_id}_{vuln_type}_screenshot.png"
            screenshot_path = self.output_dir / "screenshots" / screenshot_filename
            
            if self.browser:
                # Use Selenium
                self.browser.get(url)
                time.sleep(3)  # Wait for page load
                
                # Scroll to capture full page
                self.browser.execute_script("window.scrollTo(0, document.body.scrollHeight);")
                time.sleep(1)
                self.browser.execute_script("window.scrollTo(0, 0);")
                time.sleep(1)
                
                # Capture screenshot
                self.browser.save_screenshot(str(screenshot_path))
                
                self.logger.info(f"Screenshot captured: {screenshot_path}")
                return screenshot_path
                
            elif self.playwright_browser:
                # Use Playwright
                page = await self.playwright_browser.new_page()
                await page.goto(url)
                await page.wait_for_load_state('networkidle')
                
                # Capture full page screenshot
                await page.screenshot(path=str(screenshot_path), full_page=True)
                await page.close()
                
                self.logger.info(f"Screenshot captured with Playwright: {screenshot_path}")
                return screenshot_path
            
            else:
                # Fallback: Use system screenshot tools
                return await self.capture_screenshot_fallback(url, screenshot_path)
                
        except Exception as e:
            self.logger.error(f"Failed to capture screenshot: {e}")
            return None

    async def capture_screenshot_fallback(self, url: str, screenshot_path: Path) -> Optional[Path]:
        """Fallback screenshot capture using system tools"""
        try:
            # Try using wkhtmltoimage if available
            cmd = [
                'wkhtmltoimage',
                '--width', '1920',
                '--height', '1080',
                '--javascript-delay', '3000',
                url,
                str(screenshot_path)
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0 and screenshot_path.exists():
                self.logger.info(f"Screenshot captured with wkhtmltoimage: {screenshot_path}")
                return screenshot_path
                
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass
        
        try:
            # Try using cutycapt if available
            cmd = [
                'cutycapt',
                f'--url={url}',
                f'--out={screenshot_path}',
                '--min-width=1920',
                '--min-height=1080',
                '--delay=3000'
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0 and screenshot_path.exists():
                self.logger.info(f"Screenshot captured with cutycapt: {screenshot_path}")
                return screenshot_path
                
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass
        
        self.logger.warning(f"Could not capture screenshot for {url}")
        return None

    async def capture_video_poc(self, vulnerability: Dict, vuln_id: str) -> Optional[Path]:
        """Capture video proof-of-concept"""
        try:
            video_filename = f"{vuln_id}_{vulnerability.get('type', 'vuln')}_poc.mp4"
            video_path = self.output_dir / "videos" / video_filename
            
            # Create video script based on vulnerability type
            script = self.generate_video_script(vulnerability)
            
            if self.browser:
                # Use Selenium with screen recording
                return await self.record_selenium_video(script, video_path)
            elif self.playwright_browser:
                # Use Playwright with video recording
                return await self.record_playwright_video(script, video_path)
            else:
                # Generate static video from screenshots
                return await self.generate_static_video(vulnerability, video_path)
                
        except Exception as e:
            self.logger.error(f"Failed to capture video PoC: {e}")
            return None

    def generate_video_script(self, vulnerability: Dict) -> List[Dict]:
        """Generate video recording script based on vulnerability type"""
        vuln_type = vulnerability.get('type', '')
        url = vulnerability.get('url') or vulnerability.get('endpoint', '')
        
        script = [
            {'action': 'navigate', 'url': url, 'wait': 3},
            {'action': 'screenshot', 'description': 'Initial page state'},
        ]
        
        if 'xss' in vuln_type.lower():
            payload = vulnerability.get('payload', '<script>alert("XSS")</script>')
            script.extend([
                {'action': 'find_input', 'selector': 'input[type="text"], textarea'},
                {'action': 'type', 'text': payload},
                {'action': 'submit_form'},
                {'action': 'wait', 'seconds': 2},
                {'action': 'screenshot', 'description': 'XSS payload execution'}
            ])
        
        elif 'sql' in vuln_type.lower():
            payload = vulnerability.get('payload', "' OR 1=1--")
            script.extend([
                {'action': 'find_input', 'selector': 'input[name*="user"], input[name*="login"]'},
                {'action': 'type', 'text': payload},
                {'action': 'submit_form'},
                {'action': 'wait', 'seconds': 2},
                {'action': 'screenshot', 'description': 'SQL injection result'}
            ])
        
        elif 'idor' in vuln_type.lower():
            script.extend([
                {'action': 'navigate', 'url': vulnerability.get('vulnerable_endpoint', url)},
                {'action': 'wait', 'seconds': 2},
                {'action': 'screenshot', 'description': 'IDOR vulnerability demonstration'}
            ])
        
        else:
            # Generic vulnerability demonstration
            script.extend([
                {'action': 'interact', 'description': f'Demonstrate {vuln_type} vulnerability'},
                {'action': 'wait', 'seconds': 2},
                {'action': 'screenshot', 'description': 'Vulnerability evidence'}
            ])
        
        return script

    async def record_selenium_video(self, script: List[Dict], video_path: Path) -> Optional[Path]:
        """Record video using Selenium with external screen recording"""
        try:
            # Start screen recording (requires ffmpeg)
            temp_video = tempfile.mktemp(suffix='.mp4')
            
            # Start ffmpeg recording
            ffmpeg_cmd = [
                'ffmpeg',
                '-f', 'x11grab',
                '-s', '1920x1080',
                '-r', '30',
                '-i', ':99',  # Display number
                '-c:v', 'libx264',
                '-preset', 'fast',
                '-y',
                temp_video
            ]
            
            # This is a simplified approach - in practice, you'd need a virtual display
            self.logger.info("Video recording would require virtual display setup")
            return None
            
        except Exception as e:
            self.logger.error(f"Failed to record Selenium video: {e}")
            return None

    async def record_playwright_video(self, script: List[Dict], video_path: Path) -> Optional[Path]:
        """Record video using Playwright's built-in video recording"""
        try:
            context = await self.playwright_browser.new_context(
                record_video_dir=str(self.output_dir / "videos"),
                record_video_size={'width': 1920, 'height': 1080}
            )
            
            page = await context.new_page()
            
            # Execute script
            for step in script:
                action = step.get('action')
                
                if action == 'navigate':
                    await page.goto(step['url'])
                    await page.wait_for_load_state('networkidle')
                    if step.get('wait'):
                        await asyncio.sleep(step['wait'])
                
                elif action == 'find_input':
                    try:
                        await page.wait_for_selector(step['selector'], timeout=5000)
                    except:
                        pass
                
                elif action == 'type':
                    try:
                        input_element = await page.query_selector('input[type="text"], textarea')
                        if input_element:
                            await input_element.fill(step['text'])
                    except:
                        pass
                
                elif action == 'submit_form':
                    try:
                        await page.keyboard.press('Enter')
                    except:
                        pass
                
                elif action == 'wait':
                    await asyncio.sleep(step.get('seconds', 1))
                
                elif action == 'screenshot':
                    screenshot_name = f"video_frame_{int(time.time())}.png"
                    await page.screenshot(path=str(self.output_dir / "screenshots" / screenshot_name))
            
            await context.close()
            
            # Move the recorded video to the correct location
            video_files = list((self.output_dir / "videos").glob("*.webm"))
            if video_files:
                latest_video = max(video_files, key=os.path.getctime)
                latest_video.rename(video_path.with_suffix('.webm'))
                
                # Convert to MP4 if ffmpeg is available
                mp4_path = await self.convert_to_mp4(video_path.with_suffix('.webm'))
                return mp4_path or video_path.with_suffix('.webm')
            
            return None
            
        except Exception as e:
            self.logger.error(f"Failed to record Playwright video: {e}")
            return None

    async def convert_to_mp4(self, webm_path: Path) -> Optional[Path]:
        """Convert WebM video to MP4"""
        try:
            mp4_path = webm_path.with_suffix('.mp4')
            
            cmd = [
                'ffmpeg',
                '-i', str(webm_path),
                '-c:v', 'libx264',
                '-c:a', 'aac',
                '-y',
                str(mp4_path)
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            
            if result.returncode == 0 and mp4_path.exists():
                webm_path.unlink()  # Remove original WebM file
                return mp4_path
                
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass
        
        return None

    async def generate_static_video(self, vulnerability: Dict, video_path: Path) -> Optional[Path]:
        """Generate static video from screenshots and text"""
        try:
            # Create a simple video with text overlay explaining the vulnerability
            temp_dir = tempfile.mkdtemp()
            
            # Create text file with vulnerability details
            vuln_type = vulnerability.get('type', 'Unknown')
            vuln_severity = vulnerability.get('severity', 'Unknown')
            vuln_desc = vulnerability.get('description', 'No description')
            vuln_impact = vulnerability.get('impact', 'No impact specified')
            vuln_poc = vulnerability.get('proof_of_concept', 'No PoC available')
            
            text_content = f"Vulnerability: {vuln_type}\n"
            text_content += f"Severity: {vuln_severity}\n"
            text_content += f"Description: {vuln_desc}\n"
            text_content += f"Impact: {vuln_impact}\n"
            text_content += f"Proof of Concept: {vuln_poc}\n"
            
            text_file = Path(temp_dir) / "vuln_details.txt"
            text_file.write_text(text_content)
            
            # Use ffmpeg to create video with text
            cmd = [
                'ffmpeg',
                '-f', 'lavfi',
                '-i', f'color=c=black:s=1920x1080:d=10',
                '-vf', f'drawtext=fontfile=/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf:textfile={text_file}:fontcolor=white:fontsize=24:x=50:y=50',
                '-y',
                str(video_path)
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0 and video_path.exists():
                return video_path
                
        except Exception as e:
            self.logger.error(f"Failed to generate static video: {e}")
        
        return None

    async def generate_exploit_code(self, vulnerability: Dict, vuln_id: str) -> Optional[Path]:
        """Generate exploit code for the vulnerability"""
        try:
            vuln_type = vulnerability.get('type', '').lower()
            exploit_filename = f"{vuln_id}_{vuln_type}_exploit.py"
            exploit_path = self.output_dir / "exploits" / exploit_filename
            
            exploit_code = self.create_exploit_template(vulnerability)
            
            exploit_path.write_text(exploit_code)
            
            # Make executable
            os.chmod(exploit_path, 0o755)
            
            self.logger.info(f"Exploit code generated: {exploit_path}")
            return exploit_path
            
        except Exception as e:
            self.logger.error(f"Failed to generate exploit code: {e}")
            return None

    def create_exploit_template(self, vulnerability: Dict) -> str:
        """Create exploit code template based on vulnerability type"""
        vuln_type = vulnerability.get('type', '').lower()
        target_url = vulnerability.get('url') or vulnerability.get('endpoint', '')
        payload = vulnerability.get('payload', '')
        
        header = f'''#!/usr/bin/env python3
"""
Exploit for {vulnerability.get('type', 'Unknown')} Vulnerability
Generated by Autonomous Penetration Testing System

Target: {target_url}
Vulnerability: {vulnerability.get('description', 'No description')}
Severity: {vulnerability.get('severity', 'Unknown')}
Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

DISCLAIMER: This exploit is for authorized testing only.
Do not use against systems you do not own or have permission to test.
"""

import requests
import sys
import urllib.parse
from urllib3.packages.urllib3.exceptions import InsecureRequestWarning
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

class {vuln_type.title().replace('_', '')}Exploit:
    def __init__(self, target_url):
        self.target_url = target_url
        self.session = requests.Session()
        self.session.headers.update({{
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        }})
        self.session.verify = False
    
    def exploit(self):
        """Execute the exploit"""
        print(f"[*] Exploiting {{self.target_url}}")
        print(f"[*] Vulnerability: {vulnerability.get('type', 'Unknown')}")
        print(f"[*] Payload: {payload}")
        
'''
        
        if 'xss' in vuln_type:
            exploit_body = '''
        try:
            # XSS Exploit
            payload = """ + f'"{payload}"' + '''
            
            # Test reflected XSS
            params = {'q': payload, 'search': payload, 'input': payload}
            response = self.session.get(self.target_url, params=params)
            
            if payload in response.text:
                print("[+] Reflected XSS vulnerability confirmed!")
                print(f"[+] Payload reflected in response")
                return True
            
            # Test stored XSS via POST
            data = {'comment': payload, 'message': payload, 'content': payload}
            response = self.session.post(self.target_url, data=data)
            
            if response.status_code == 200:
                print("[+] Payload submitted successfully")
                # Check if stored
                check_response = self.session.get(self.target_url)
                if payload in check_response.text:
                    print("[+] Stored XSS vulnerability confirmed!")
                    return True
            
            print("[-] XSS vulnerability not confirmed")
            return False
            
        except Exception as e:
            print(f"[-] Exploit failed: {e}")
            return False
'''
        
        elif 'sql' in vuln_type:
            exploit_body = '''
        try:
            # SQL Injection Exploit
            payloads = [
                """ + f'"{payload}"' + '''",
                "' OR 1=1--",
                "' UNION SELECT 1,2,3--",
                "' AND (SELECT COUNT(*) FROM information_schema.tables)>0--"
            ]
            
            for payload in payloads:
                print(f"[*] Testing payload: {payload}")
                
                # Test in URL parameters
                params = {'id': payload, 'user': payload, 'search': payload}
                response = self.session.get(self.target_url, params=params)
                
                # Check for SQL error indicators
                sql_errors = [
                    'mysql_fetch_array', 'mysql_num_rows', 'mysql_error',
                    'postgresql', 'pg_query', 'ora-', 'sqlite_',
                    'syntax error', 'sql syntax'
                ]
                
                if any(error in response.text.lower() for error in sql_errors):
                    print(f"[+] SQL injection vulnerability confirmed with payload: {payload}")
                    return True
                
                # Test in POST data
                data = {'username': payload, 'password': 'test'}
                response = self.session.post(self.target_url, data=data)
                
                if any(error in response.text.lower() for error in sql_errors):
                    print(f"[+] SQL injection vulnerability confirmed in POST with payload: {payload}")
                    return True
            
            print("[-] SQL injection vulnerability not confirmed")
            return False
            
        except Exception as e:
            print(f"[-] Exploit failed: {e}")
            return False
'''
        
        elif 'idor' in vuln_type:
            exploit_body = '''
        try:
            # IDOR Exploit
            original_url = self.target_url
            
            # Extract ID from URL
            import re
            id_match = re.search(r'/(\d+)', original_url)
            if not id_match:
                print("[-] No numeric ID found in URL")
                return False
            
            original_id = id_match.group(1)
            print(f"[*] Original ID: {original_id}")
            
            # Test different IDs
            test_ids = [str(int(original_id) + 1), str(int(original_id) - 1), '1', '999']
            
            for test_id in test_ids:
                test_url = original_url.replace(f'/{original_id}', f'/{test_id}')
                print(f"[*] Testing URL: {test_url}")
                
                response = self.session.get(test_url)
                
                if response.status_code == 200:
                    # Check for sensitive data indicators
                    sensitive_indicators = ['email', 'phone', 'address', 'personal', 'private']
                    
                    if any(indicator in response.text.lower() for indicator in sensitive_indicators):
                        print(f"[+] IDOR vulnerability confirmed! Accessed ID: {test_id}")
                        print(f"[+] Sensitive data accessible at: {test_url}")
                        return True
            
            print("[-] IDOR vulnerability not confirmed")
            return False
            
        except Exception as e:
            print(f"[-] Exploit failed: {e}")
            return False
'''
        
        else:
            # Generic exploit template
            exploit_body = '''
        try:
            # Generic vulnerability exploit
            print("[*] Attempting to exploit vulnerability...")
            
            response = self.session.get(self.target_url)
            
            if response.status_code == 200:
                print("[+] Target is accessible")
                print(f"[*] Response length: {len(response.text)}")
                
                # Add specific exploit logic here based on vulnerability type
                print("[!] Manual exploitation required for this vulnerability type")
                return True
            else:
                print(f"[-] Target returned status code: {response.status_code}")
                return False
                
        except Exception as e:
            print(f"[-] Exploit failed: {e}")
            return False
'''
        
        footer = '''

def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <target_url>")
        print(f"Example: {sys.argv[0]} ''' + target_url + '''")
        sys.exit(1)
    
    target = sys.argv[1]
    exploit = ''' + vuln_type.title().replace('_', '') + '''Exploit(target)
    
    print("=" * 60)
    print("AUTONOMOUS PENETRATION TESTING SYSTEM")
    print("Vulnerability Exploit")
    print("=" * 60)
    
    success = exploit.exploit()
    
    if success:
        print("\\n[+] Exploit completed successfully!")
    else:
        print("\\n[-] Exploit failed or vulnerability not confirmed")
    
    print("=" * 60)

if __name__ == "__main__":
    main()
'''
        
        return header + exploit_body + footer

    async def capture_network_traffic(self, vulnerability: Dict, vuln_id: str) -> Optional[Path]:
        """Capture network traffic for the vulnerability"""
        try:
            # Create a simple HTTP request/response capture
            capture_filename = f"{vuln_id}_network_capture.txt"
            capture_path = self.output_dir / "raw_data" / capture_filename
            
            url = vulnerability.get('url') or vulnerability.get('endpoint', '')
            if not url:
                return None
            
            # Capture HTTP request/response
            async with self.session.get(url) as response:
                request_info = f"""HTTP Request:
GET {url} HTTP/1.1
Host: {urlparse(url).netloc}
User-Agent: {self.session.headers.get('User-Agent', 'Unknown')}

HTTP Response:
HTTP/1.1 {response.status} {response.reason}
"""
                
                for header, value in response.headers.items():
                    request_info += f"{header}: {value}\n"
                
                request_info += "\nResponse Body:\n"
                content = await response.text()
                request_info += content[:1000] + "..." if len(content) > 1000 else content
            
            capture_path.write_text(request_info)
            
            self.logger.info(f"Network capture saved: {capture_path}")
            return capture_path
            
        except Exception as e:
            self.logger.error(f"Failed to capture network traffic: {e}")
            return None

    async def generate_technical_report(self, vulnerability: Dict, evidence_item: Dict, vuln_id: str) -> Optional[Path]:
        """Generate detailed technical report for the vulnerability"""
        try:
            report_filename = f"{vuln_id}_technical_report.md"
            report_path = self.output_dir / "reports" / report_filename
            
            # Build report content using string concatenation to avoid f-string issues
            vuln_type = vulnerability.get('type', 'Unknown')
            vuln_severity = vulnerability.get('severity', 'Unknown')
            vuln_cvss = evidence_item.get('cvss_score', 'Not calculated')
            vuln_discovery = evidence_item.get('timestamp', 'Unknown')
            vuln_desc = vulnerability.get('description', 'No description available')
            vuln_impact = vulnerability.get('impact', 'No impact assessment available')
            vuln_poc = vulnerability.get('proof_of_concept', 'No proof of concept available')
            vuln_url = vulnerability.get('url') or vulnerability.get('endpoint', 'Not specified')
            vuln_param = vulnerability.get('parameter', 'Not specified')
            vuln_payload = vulnerability.get('payload', 'Not specified')
            vuln_method = vulnerability.get('method', 'Not specified')
            
            report_content = "# Technical Vulnerability Report\n\n"
            report_content += "## Vulnerability Information\n"
            report_content += f"- **ID**: {vuln_id}\n"
            report_content += f"- **Type**: {vuln_type}\n"
            report_content += f"- **Severity**: {vuln_severity}\n"
            report_content += f"- **CVSS Score**: {vuln_cvss}\n"
            report_content += f"- **Discovery Date**: {vuln_discovery}\n\n"
            report_content += "## Description\n"
            report_content += f"{vuln_desc}\n\n"
            report_content += "## Impact\n"
            report_content += f"{vuln_impact}\n\n"
            report_content += "## Proof of Concept\n"
            report_content += "```\n"
            report_content += f"{vuln_poc}\n"
            report_content += "```\n\n"
            report_content += "## Technical Details\n"
            report_content += f"- **Target URL**: {vuln_url}\n"
            report_content += f"- **Parameter**: {vuln_param}\n"
            report_content += f"- **Payload**: {vuln_payload}\n"
            report_content += f"- **Method**: {vuln_method}\n\n"
            report_content += "## Evidence Files\n"
            
            for evidence_file in evidence_item.get('evidence_files', []):
                report_content += f"- **{evidence_file['type'].title()}**: {evidence_file['path']} - {evidence_file['description']}\n"
            
            report_content += "\n\n## Remediation\n"
            report_content += f"{evidence_item.get('remediation', 'No remediation advice available')}\n\n"
            report_content += "## References\n"
            
            for ref in evidence_item.get('references', []):
                report_content += f"- {ref}\n"
            
            report_content += "\n\n## Risk Assessment\n"
            report_content += f"- **Exploitability**: {self.assess_exploitability(vulnerability)}\n"
            report_content += f"- **Business Impact**: {self.assess_business_impact(vulnerability)}\n"
            report_content += f"- **Likelihood**: {self.assess_likelihood(vulnerability)}\n\n"
            report_content += "## Timeline\n"
            report_content += f"- **Discovery**: {evidence_item.get('timestamp', 'Unknown')}\n"
            report_content += f"- **Verification**: {evidence_item.get('timestamp', 'Unknown')}\n"
            report_content += f"- **Documentation**: {datetime.now().isoformat()}\n\n"
            report_content += "---\n"
            report_content += "*Report generated by Autonomous Penetration Testing System*\n"
            
            report_path.write_text(report_content)
            
            self.logger.info(f"Technical report generated: {report_path}")
            return report_path
            
        except Exception as e:
            self.logger.error(f"Failed to generate technical report: {e}")
            return None

    def calculate_cvss_score(self, vulnerability: Dict) -> str:
        """Calculate CVSS score based on vulnerability characteristics"""
        try:
            # Simplified CVSS calculation
            severity = vulnerability.get('severity', '').lower()
            vuln_type = vulnerability.get('type', '').lower()
            
            base_scores = {
                'critical': 9.0,
                'high': 7.5,
                'medium': 5.0,
                'low': 2.5
            }
            
            base_score = base_scores.get(severity, 5.0)
            
            # Adjust based on vulnerability type
            if 'rce' in vuln_type or 'command_injection' in vuln_type:
                base_score = min(10.0, base_score + 1.0)
            elif 'sql_injection' in vuln_type:
                base_score = min(10.0, base_score + 0.5)
            elif 'xss' in vuln_type:
                if 'stored' in vuln_type:
                    base_score = min(10.0, base_score + 0.5)
            
            return f"{base_score:.1f}"
            
        except Exception:
            return "Not calculated"

    def generate_remediation_advice(self, vulnerability: Dict) -> str:
        """Generate remediation advice based on vulnerability type"""
        vuln_type = vulnerability.get('type', '').lower()
        
        remediation_templates = {
            'xss': """
**Immediate Actions:**
1. Implement proper input validation and output encoding
2. Use Content Security Policy (CSP) headers
3. Sanitize all user inputs before processing
4. Use parameterized queries for database interactions

**Long-term Solutions:**
1. Implement a Web Application Firewall (WAF)
2. Regular security code reviews
3. Use secure coding practices
4. Implement automated security testing in CI/CD pipeline
""",
            'sql_injection': """
**Immediate Actions:**
1. Use parameterized queries/prepared statements
2. Implement proper input validation
3. Apply principle of least privilege to database accounts
4. Remove or restrict dangerous SQL functions

**Long-term Solutions:**
1. Implement database activity monitoring
2. Regular security assessments
3. Use ORM frameworks with built-in protections
4. Implement database firewalls
""",
            'idor': """
**Immediate Actions:**
1. Implement proper access controls
2. Use indirect object references (mapping tables)
3. Validate user permissions for each request
4. Implement session-based authorization

**Long-term Solutions:**
1. Design secure API architecture
2. Implement comprehensive logging and monitoring
3. Regular access control reviews
4. Use attribute-based access control (ABAC)
""",
            'ssrf': """
**Immediate Actions:**
1. Implement URL validation and whitelisting
2. Disable unnecessary URL schemes (file://, gopher://, etc.)
3. Use network segmentation
4. Implement request timeouts

**Long-term Solutions:**
1. Use dedicated services for external requests
2. Implement comprehensive logging
3. Regular network security assessments
4. Use cloud security groups and firewalls
"""
        }
        
        for vuln_key, remediation in remediation_templates.items():
            if vuln_key in vuln_type:
                return remediation.strip()
        
        return """
**General Remediation Steps:**
1. Implement proper input validation
2. Use secure coding practices
3. Regular security assessments
4. Keep systems and dependencies updated
5. Implement comprehensive logging and monitoring
"""

    def get_vulnerability_references(self, vulnerability: Dict) -> List[str]:
        """Get relevant references for the vulnerability"""
        vuln_type = vulnerability.get('type', '').lower()
        
        reference_map = {
            'xss': [
                'OWASP XSS Prevention Cheat Sheet: https://owasp.org/www-community/xss-filter-evasion-cheatsheet',
                'CWE-79: Cross-site Scripting: https://cwe.mitre.org/data/definitions/79.html',
                'NIST SP 800-53: Security Controls for Federal Information Systems'
            ],
            'sql_injection': [
                'OWASP SQL Injection Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html',
                'CWE-89: SQL Injection: https://cwe.mitre.org/data/definitions/89.html',
                'SANS Top 25 Most Dangerous Software Errors'
            ],
            'idor': [
                'OWASP Access Control Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Access_Control_Cheat_Sheet.html',
                'CWE-639: Authorization Bypass Through User-Controlled Key: https://cwe.mitre.org/data/definitions/639.html',
                'OWASP Top 10 2021 - A01 Broken Access Control'
            ],
            'ssrf': [
                'OWASP Server Side Request Forgery Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html',
                'CWE-918: Server-Side Request Forgery (SSRF): https://cwe.mitre.org/data/definitions/918.html',
                'PortSwigger SSRF Guide: https://portswigger.net/web-security/ssrf'
            ]
        }
        
        for vuln_key, references in reference_map.items():
            if vuln_key in vuln_type:
                return references
        
        return [
            'OWASP Testing Guide: https://owasp.org/www-project-web-security-testing-guide/',
            'NIST Cybersecurity Framework: https://www.nist.gov/cyberframework',
            'CWE/SANS Top 25 Most Dangerous Software Errors: https://cwe.mitre.org/top25/'
        ]

    def assess_exploitability(self, vulnerability: Dict) -> str:
        """Assess exploitability of the vulnerability"""
        vuln_type = vulnerability.get('type', '').lower()
        severity = vulnerability.get('severity', '').lower()
        
        if 'rce' in vuln_type or 'command_injection' in vuln_type:
            return "High - Remote code execution possible"
        elif 'sql_injection' in vuln_type:
            return "High - Database compromise possible"
        elif severity == 'critical':
            return "High - Critical vulnerability with significant impact"
        elif severity == 'high':
            return "Medium-High - Significant security risk"
        elif severity == 'medium':
            return "Medium - Moderate security risk"
        else:
            return "Low - Limited security impact"

    def assess_business_impact(self, vulnerability: Dict) -> str:
        """Assess business impact of the vulnerability"""
        vuln_type = vulnerability.get('type', '').lower()
        
        if 'rce' in vuln_type or 'command_injection' in vuln_type:
            return "Critical - Complete system compromise possible"
        elif 'sql_injection' in vuln_type:
            return "High - Data breach and system compromise"
        elif 'idor' in vuln_type:
            return "High - Unauthorized access to sensitive data"
        elif 'xss' in vuln_type:
            if 'stored' in vuln_type:
                return "Medium-High - User account compromise and data theft"
            else:
                return "Medium - User session hijacking possible"
        else:
            return "Medium - Potential security and privacy risks"

    def assess_likelihood(self, vulnerability: Dict) -> str:
        """Assess likelihood of exploitation"""
        severity = vulnerability.get('severity', '').lower()
        
        if severity == 'critical':
            return "High - Easily exploitable by attackers"
        elif severity == 'high':
            return "Medium-High - Likely to be exploited"
        elif severity == 'medium':
            return "Medium - Moderate chance of exploitation"
        else:
            return "Low - Requires specific conditions to exploit"

    async def generate_comprehensive_reports(self):
        """Generate comprehensive reports in multiple formats"""
        self.logger.info("Generating comprehensive reports")
        
        # Generate HTML report
        await self.generate_html_report()
        
        # Generate PDF report
        await self.generate_pdf_report()
        
        # Generate HackerOne/Bugcrowd compatible reports
        await self.generate_bug_bounty_reports()
        
        # Generate executive summary
        await self.generate_executive_summary()
        
        # Generate JSON data export
        await self.generate_json_export()

    async def generate_html_report(self):
        """Generate interactive HTML report"""
        try:
            if not JINJA2_AVAILABLE:
                self.logger.warning("Jinja2 not available, skipping HTML report generation")
                return
            
            html_template = '''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Penetration Testing Report - {{ target }}</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 0; padding: 20px; background-color: #f5f5f5; }
        .container { max-width: 1200px; margin: 0 auto; background: white; padding: 30px; border-radius: 10px; box-shadow: 0 0 20px rgba(0,0,0,0.1); }
        .header { text-align: center; border-bottom: 3px solid #007acc; padding-bottom: 20px; margin-bottom: 30px; }
        .header h1 { color: #007acc; margin: 0; font-size: 2.5em; }
        .header p { color: #666; font-size: 1.2em; margin: 10px 0; }
        .summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin-bottom: 30px; }
        .summary-card { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 20px; border-radius: 10px; text-align: center; }
        .summary-card h3 { margin: 0 0 10px 0; font-size: 2em; }
        .summary-card p { margin: 0; opacity: 0.9; }
        .severity-critical { background: linear-gradient(135deg, #ff6b6b 0%, #ee5a24 100%); }
        .severity-high { background: linear-gradient(135deg, #ffa726 0%, #ff7043 100%); }
        .severity-medium { background: linear-gradient(135deg, #ffca28 0%, #ffa000 100%); }
        .severity-low { background: linear-gradient(135deg, #66bb6a 0%, #43a047 100%); }
        .vulnerability { background: white; border: 1px solid #ddd; border-radius: 10px; margin-bottom: 20px; overflow: hidden; }
        .vulnerability-header { padding: 20px; background: #f8f9fa; border-bottom: 1px solid #ddd; }
        .vulnerability-header h3 { margin: 0 0 10px 0; color: #333; }
        .vulnerability-content { padding: 20px; }
        .severity-badge { display: inline-block; padding: 5px 15px; border-radius: 20px; color: white; font-weight: bold; text-transform: uppercase; font-size: 0.8em; }
        .evidence-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 20px; margin-top: 20px; }
        .evidence-item { border: 1px solid #ddd; border-radius: 5px; overflow: hidden; }
        .evidence-item img { width: 100%; height: 200px; object-fit: cover; }
        .evidence-item-content { padding: 15px; }
        .code-block { background: #f8f9fa; border: 1px solid #e9ecef; border-radius: 5px; padding: 15px; margin: 10px 0; overflow-x: auto; }
        .code-block pre { margin: 0; font-family: 'Courier New', monospace; }
        .tabs { display: flex; border-bottom: 1px solid #ddd; margin-bottom: 20px; }
        .tab { padding: 10px 20px; cursor: pointer; border-bottom: 2px solid transparent; }
        .tab.active { border-bottom-color: #007acc; color: #007acc; }
        .tab-content { display: none; }
        .tab-content.active { display: block; }
        .footer { text-align: center; margin-top: 40px; padding-top: 20px; border-top: 1px solid #ddd; color: #666; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>Penetration Testing Report</h1>
            <p><strong>Target:</strong> {{ target }}</p>
            <p><strong>Scan Date:</strong> {{ scan_date }}</p>
            <p><strong>Report ID:</strong> {{ scan_id }}</p>
        </div>
        
        <div class="summary">
            <div class="summary-card severity-critical">
                <h3>{{ critical_count }}</h3>
                <p>Critical Vulnerabilities</p>
            </div>
            <div class="summary-card severity-high">
                <h3>{{ high_count }}</h3>
                <p>High Vulnerabilities</p>
            </div>
            <div class="summary-card severity-medium">
                <h3>{{ medium_count }}</h3>
                <p>Medium Vulnerabilities</p>
            </div>
            <div class="summary-card severity-low">
                <h3>{{ low_count }}</h3>
                <p>Low Vulnerabilities</p>
            </div>
        </div>
        
        <div class="tabs">
            <div class="tab active" onclick="showTab('vulnerabilities')">Vulnerabilities</div>
            <div class="tab" onclick="showTab('methodology')">Methodology</div>
            <div class="tab" onclick="showTab('recommendations')">Recommendations</div>
        </div>
        
        <div id="vulnerabilities" class="tab-content active">
            {% for vuln in vulnerabilities %}
            <div class="vulnerability">
                <div class="vulnerability-header">
                    <h3>{{ vuln.type|title }} Vulnerability</h3>
                    <span class="severity-badge severity-{{ vuln.severity|lower }}">{{ vuln.severity }}</span>
                    <p><strong>CVSS Score:</strong> {{ vuln.cvss_score }}</p>
                </div>
                <div class="vulnerability-content">
                    <p><strong>Description:</strong> {{ vuln.description }}</p>
                    <p><strong>Impact:</strong> {{ vuln.impact }}</p>
                    
                    {% if vuln.proof_of_concept %}
                    <div class="code-block">
                        <strong>Proof of Concept:</strong>
                        <pre>{{ vuln.proof_of_concept }}</pre>
                    </div>
                    {% endif %}
                    
                    {% if vuln.evidence_files %}
                    <div class="evidence-grid">
                        {% for evidence in vuln.evidence_files %}
                        <div class="evidence-item">
                            {% if evidence.type == 'screenshot' %}
                            <img src="{{ evidence.path }}" alt="Screenshot Evidence">
                            {% endif %}
                            <div class="evidence-item-content">
                                <strong>{{ evidence.type|title }}:</strong> {{ evidence.description }}
                            </div>
                        </div>
                        {% endfor %}
                    </div>
                    {% endif %}
                    
                    <div class="code-block">
                        <strong>Remediation:</strong>
                        <pre>{{ vuln.remediation }}</pre>
                    </div>
                </div>
            </div>
            {% endfor %}
        </div>
        
        <div id="methodology" class="tab-content">
            <h2>Testing Methodology</h2>
            <p>This penetration test was conducted following industry-standard methodologies:</p>
            <ul>
                <li><strong>OWASP Testing Guide v4.2</strong> - Comprehensive web application security testing</li>
                <li><strong>PTES (Penetration Testing Execution Standard)</strong> - Structured approach to penetration testing</li>
                <li><strong>NIST SP 800-115</strong> - Technical guide to information security testing and assessment</li>
            </ul>
            
            <h3>Tools Used</h3>
            <ul>
                {% for tool in tools_used %}
                <li>{{ tool }}</li>
                {% endfor %}
            </ul>
        </div>
        
        <div id="recommendations" class="tab-content">
            <h2>Executive Recommendations</h2>
            <ol>
                <li><strong>Immediate Actions:</strong> Address all Critical and High severity vulnerabilities within 30 days</li>
                <li><strong>Security Training:</strong> Implement secure coding practices training for development teams</li>
                <li><strong>Regular Testing:</strong> Establish quarterly penetration testing schedule</li>
                <li><strong>Monitoring:</strong> Implement comprehensive security monitoring and logging</li>
                <li><strong>Incident Response:</strong> Develop and test incident response procedures</li>
            </ol>
        </div>
        
        <div class="footer">
            <p>Report generated by Autonomous Penetration Testing System</p>
            <p>{{ scan_date }}</p>
        </div>
    </div>
    
    <script>
        function showTab(tabName) {
            // Hide all tab contents
            var contents = document.getElementsByClassName('tab-content');
            for (var i = 0; i < contents.length; i++) {
                contents[i].classList.remove('active');
            }
            
            // Remove active class from all tabs
            var tabs = document.getElementsByClassName('tab');
            for (var i = 0; i < tabs.length; i++) {
                tabs[i].classList.remove('active');
            }
            
            // Show selected tab content
            document.getElementById(tabName).classList.add('active');
            
            // Add active class to clicked tab
            event.target.classList.add('active');
        }
    </script>
</body>
</html>
'''
            
            # Count vulnerabilities by severity
            severity_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}
            for vuln in self.evidence['vulnerabilities']:
                severity = vuln.get('severity', 'unknown').lower()
                if severity in severity_counts:
                    severity_counts[severity] += 1
            
            template = Template(html_template)
            html_content = template.render(
                target=self.target,
                scan_date=self.evidence['metadata']['scan_date'],
                scan_id=self.evidence['metadata']['scan_id'],
                critical_count=severity_counts['critical'],
                high_count=severity_counts['high'],
                medium_count=severity_counts['medium'],
                low_count=severity_counts['low'],
                vulnerabilities=self.evidence['vulnerabilities'],
                tools_used=self.evidence['metadata']['tools_used']
            )
            
            html_path = self.output_dir / "reports" / "penetration_test_report.html"
            html_path.write_text(html_content)
            
            self.logger.info(f"HTML report generated: {html_path}")
            
        except Exception as e:
            self.logger.error(f"Failed to generate HTML report: {e}")

    async def generate_pdf_report(self):
        """Generate professional PDF report"""
        try:
            if not REPORTLAB_AVAILABLE:
                self.logger.warning("ReportLab not available, skipping PDF report generation")
                return
            
            pdf_path = self.output_dir / "reports" / "penetration_test_report.pdf"
            
            doc = SimpleDocTemplate(str(pdf_path), pagesize=A4)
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
            story.append(Paragraph("Penetration Testing Report", title_style))
            story.append(Spacer(1, 20))
            
            # Executive Summary
            story.append(Paragraph("Executive Summary", styles['Heading2']))
            
            summary_text = f"""
This report presents the findings of a comprehensive penetration test conducted on {self.target} 
on {datetime.now().strftime('%B %d, %Y')}. The assessment identified {len(self.evidence['vulnerabilities'])} 
security vulnerabilities across various severity levels.
"""
            story.append(Paragraph(summary_text, styles['Normal']))
            story.append(Spacer(1, 20))
            
            # Vulnerability Summary Table
            story.append(Paragraph("Vulnerability Summary", styles['Heading2']))
            
            severity_counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0}
            for vuln in self.evidence['vulnerabilities']:
                severity = vuln.get('severity', 'Unknown')
                if severity in severity_counts:
                    severity_counts[severity] += 1
            
            table_data = [['Severity', 'Count', 'Risk Level']]
            table_data.append(['Critical', str(severity_counts['Critical']), 'Immediate Action Required'])
            table_data.append(['High', str(severity_counts['High']), 'Urgent Attention Needed'])
            table_data.append(['Medium', str(severity_counts['Medium']), 'Should Be Addressed'])
            table_data.append(['Low', str(severity_counts['Low']), 'Consider Addressing'])
            
            table = Table(table_data)
            table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 14),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                ('GRID', (0, 0), (-1, -1), 1, colors.black)
            ]))
            story.append(table)
            story.append(Spacer(1, 30))
            
            # Detailed Findings
            story.append(Paragraph("Detailed Findings", styles['Heading2']))
            
            for i, vuln in enumerate(self.evidence['vulnerabilities'], 1):
                story.append(Paragraph(f"{i}. {vuln.get('type', 'Unknown').title()} Vulnerability", styles['Heading3']))
                
                details = f"""
<b>Severity:</b> {vuln.get('severity', 'Unknown')}<br/>
<b>CVSS Score:</b> {vuln.get('cvss_score', 'Not calculated')}<br/>
<b>Description:</b> {vuln.get('description', 'No description available')}<br/>
<b>Impact:</b> {vuln.get('impact', 'No impact assessment available')}<br/>
"""
                story.append(Paragraph(details, styles['Normal']))
                
                if vuln.get('proof_of_concept'):
                    story.append(Paragraph("<b>Proof of Concept:</b>", styles['Normal']))
                    poc_style = ParagraphStyle(
                        'Code',
                        parent=styles['Normal'],
                        fontName='Courier',
                        fontSize=8,
                        leftIndent=20,
                        backgroundColor=colors.lightgrey
                    )
                    story.append(Paragraph(vuln['proof_of_concept'], poc_style))
                
                story.append(Paragraph("<b>Remediation:</b>", styles['Normal']))
                story.append(Paragraph(vuln.get('remediation', 'No remediation advice available'), styles['Normal']))
                
                story.append(Spacer(1, 20))
            
            # Recommendations
            story.append(Paragraph("Recommendations", styles['Heading2']))
            recommendations = """
1. <b>Immediate Actions:</b> Address all Critical and High severity vulnerabilities within 30 days
2. <b>Security Training:</b> Implement secure coding practices training for development teams
3. <b>Regular Testing:</b> Establish quarterly penetration testing schedule
4. <b>Monitoring:</b> Implement comprehensive security monitoring and logging
5. <b>Incident Response:</b> Develop and test incident response procedures
"""
            story.append(Paragraph(recommendations, styles['Normal']))
            
            # Build PDF
            doc.build(story)
            
            self.logger.info(f"PDF report generated: {pdf_path}")
            
        except Exception as e:
            self.logger.error(f"Failed to generate PDF report: {e}")

    async def generate_bug_bounty_reports(self):
        """Generate HackerOne/Bugcrowd compatible reports"""
        try:
            for vuln in self.evidence['vulnerabilities']:
                await self.generate_single_bug_bounty_report(vuln)
                
        except Exception as e:
            self.logger.error(f"Failed to generate bug bounty reports: {e}")

    async def generate_single_bug_bounty_report(self, vulnerability: Dict):
        """Generate single bug bounty report"""
        try:
            vuln_id = vulnerability.get('id', 'unknown')
            report_filename = f"{vuln_id}_bug_bounty_report.md"
            report_path = self.output_dir / "reports" / report_filename
            
            # HackerOne/Bugcrowd style report - using string concatenation to avoid f-string issues
            vuln_type = vulnerability.get('type', 'Unknown').title()
            vuln_desc = vulnerability.get('description', 'No description available')
            vuln_severity = vulnerability.get('severity', 'Unknown')
            vuln_cvss = vulnerability.get('cvss_score', 'Not calculated')
            vuln_impact = vulnerability.get('impact', 'No impact assessment available')
            vuln_url = vulnerability.get('url') or vulnerability.get('endpoint', 'Not specified')
            vuln_poc = vulnerability.get('proof_of_concept', 'Detailed steps not available')
            vuln_poc_code = vulnerability.get('proof_of_concept', 'No proof of concept available')
            
            report_content = f"# {vuln_type} Vulnerability Report\n\n"
            report_content += "## Summary\n"
            report_content += f"{vuln_desc}\n\n"
            report_content += "## Severity\n"
            report_content += f"**{vuln_severity}** (CVSS: {vuln_cvss})\n\n"
            report_content += "## Vulnerability Details\n\n"
            report_content += "### Description\n"
            report_content += f"{vuln_desc}\n\n"
            report_content += "### Impact\n"
            report_content += f"{vuln_impact}\n\n"
            report_content += "### Steps to Reproduce\n"
            report_content += f"1. Navigate to the target URL: `{vuln_url}`\n"
            report_content += f"2. {vuln_poc}\n\n"
            report_content += "### Proof of Concept\n"
            report_content += "```\n"
            report_content += f"{vuln_poc_code}\n"
            report_content += "```\n\n"
            report_content += "### Supporting Evidence\n"
            
            for evidence_file in vulnerability.get('evidence_files', []):
                if evidence_file['type'] == 'screenshot':
                    report_content += f"- Screenshot: {evidence_file['path']}\n"
                elif evidence_file['type'] == 'video':
                    report_content += f"- Video PoC: {evidence_file['path']}\n"
                elif evidence_file['type'] == 'exploit':
                    report_content += f"- Exploit Code: {evidence_file['path']}\n"
            
            report_content += "\n\n## Remediation\n"
            report_content += f"{vulnerability.get('remediation', 'No remediation advice available')}\n\n"
            report_content += "## References\n"
            
            for ref in vulnerability.get('references', []):
                report_content += f"- {ref}\n"
            
            report_content += "\n\n## Timeline\n"
            report_content += f"- **Discovery Date:** {vulnerability.get('timestamp', 'Unknown')}\n"
            report_content += f"- **Report Date:** {datetime.now().isoformat()}\n\n"
            report_content += "---\n"
            report_content += "**Researcher:** Autonomous Penetration Testing System\n"
            report_content += "**Contact:** security@example.com\n"
            report_content += f"**Report ID:** {vuln_id}\n"
            
            report_path.write_text(report_content)
            
            self.logger.info(f"Bug bounty report generated: {report_path}")
            
        except Exception as e:
            self.logger.error(f"Failed to generate bug bounty report: {e}")

    async def generate_executive_summary(self):
        """Generate executive summary report"""
        try:
            summary_path = self.output_dir / "reports" / "executive_summary.md"
            
            # Count vulnerabilities by severity
            severity_counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0}
            for vuln in self.evidence['vulnerabilities']:
                severity = vuln.get('severity', 'Unknown')
                if severity in severity_counts:
                    severity_counts[severity] += 1
            
            total_vulns = sum(severity_counts.values())
            
            # Build summary content using string concatenation to avoid f-string issues
            summary_content = "# Executive Summary - Penetration Testing Report\n\n"
            summary_content += "## Overview\n"
            summary_content += f"This executive summary provides a high-level overview of the security assessment conducted on **{self.target}** on {datetime.now().strftime('%B %d, %Y')}.\n\n"
            summary_content += "## Key Findings\n"
            summary_content += f"- **Total Vulnerabilities Identified:** {total_vulns}\n"
            summary_content += f"- **Critical Risk Issues:** {severity_counts.get('Critical', 0)}\n"
            summary_content += f"- **High Risk Issues:** {severity_counts.get('High', 0)}\n"
            summary_content += f"- **Medium Risk Issues:** {severity_counts.get('Medium', 0)}\n"
            summary_content += f"- **Low Risk Issues:** {severity_counts.get('Low', 0)}\n\n"
            summary_content += "## Risk Assessment\n"
            
            if severity_counts.get('Critical', 0) > 0:
                summary_content += "\n### Critical Risk (Immediate Action Required)\n"
                summary_content += f"{severity_counts.get('Critical', 0)} critical vulnerabilities were identified that pose an immediate threat to the organization. "
                summary_content += "These vulnerabilities could lead to complete system compromise, data breaches, or significant business disruption.\n\n"
            
            if severity_counts.get('High', 0) > 0:
                summary_content += "### High Risk (Urgent Attention Needed)\n"
                summary_content += f"{severity_counts.get('High', 0)} high-risk vulnerabilities were identified that could significantly impact the organization security posture "
                summary_content += "and should be addressed within 30 days.\n\n"
            
            summary_content += "\n## Business Impact\n"
            summary_content += "The identified vulnerabilities present the following business risks:\n"
            summary_content += "- **Data Breach Risk:** Potential unauthorized access to sensitive information\n"
            summary_content += "- **System Compromise:** Possible complete system takeover by malicious actors\n"
            summary_content += "- **Compliance Issues:** Potential violations of regulatory requirements\n"
            summary_content += "- **Reputation Damage:** Risk to organizational reputation and customer trust\n"
            summary_content += "- **Financial Impact:** Potential costs from security incidents and remediation\n\n"
            
            summary_content += "## Recommendations\n"
            summary_content += "1. **Immediate Actions (0-30 days):**\n"
            summary_content += "   - Address all Critical and High severity vulnerabilities\n"
            summary_content += "   - Implement emergency security controls\n"
            summary_content += "   - Enhance monitoring and detection capabilities\n\n"
            
            summary_content += "2. **Short-term Actions (1-3 months):**\n"
            summary_content += "   - Address Medium severity vulnerabilities\n"
            summary_content += "   - Implement comprehensive security training\n"
            summary_content += "   - Establish regular security testing schedule\n\n"
            
            summary_content += "3. **Long-term Actions (3-12 months):**\n"
            summary_content += "   - Develop mature security program\n"
            summary_content += "   - Implement advanced security controls\n"
            summary_content += "   - Establish security metrics and KPIs\n\n"
            
            summary_content += "## Conclusion\n"
            summary_content += f"The security assessment revealed {total_vulns} vulnerabilities across various severity levels. "
            summary_content += f"Immediate attention is required for {severity_counts.get('Critical', 0) + severity_counts.get('High', 0)} high-impact vulnerabilities "
            summary_content += "to reduce the organization risk exposure.\n\n"
            summary_content += "Regular security assessments and continuous monitoring are recommended to maintain a strong security posture.\n\n"
            
            summary_content += "---\n"
            summary_content += f"**Report Generated:** {datetime.now().strftime('%B %d, %Y')}\n"
            summary_content += f"**Assessment Period:** {self.evidence.get('metadata', {}).get('scan_date', 'N/A')}\n"
            summary_content += f"**Report ID:** {self.evidence.get('metadata', {}).get('scan_id', 'N/A')}\n"
            
            summary_path.write_text(summary_content)
            
            self.logger.info(f"Executive summary generated: {summary_path}")
            
        except Exception as e:
            self.logger.error(f"Failed to generate executive summary: {e}")

    async def generate_json_export(self):
        """Generate JSON export of all evidence"""
        try:
            json_path = self.output_dir / "reports" / "evidence_export.json"
            
            # Create a clean copy of evidence for JSON export
            json_evidence = {
                'metadata': self.evidence['metadata'],
                'summary': {
                    'total_vulnerabilities': len(self.evidence['vulnerabilities']),
                    'severity_breakdown': {}
                },
                'vulnerabilities': []
            }
            
            # Count vulnerabilities by severity
            severity_counts = {}
            for vuln in self.evidence['vulnerabilities']:
                severity = vuln.get('severity', 'Unknown')
                severity_counts[severity] = severity_counts.get(severity, 0) + 1
            
            json_evidence['summary']['severity_breakdown'] = severity_counts
            
            # Add vulnerabilities with relative paths
            for vuln in self.evidence['vulnerabilities']:
                vuln_copy = vuln.copy()
                # Convert absolute paths to relative paths
                if 'evidence_files' in vuln_copy:
                    for evidence_file in vuln_copy['evidence_files']:
                        if 'path' in evidence_file:
                            evidence_file['path'] = os.path.relpath(evidence_file['path'], self.output_dir)
                
                json_evidence['vulnerabilities'].append(vuln_copy)
            
            with open(json_path, 'w') as f:
                json.dump(json_evidence, f, indent=2, default=str)
            
            self.logger.info(f"JSON export generated: {json_path}")
            
        except Exception as e:
            self.logger.error(f"Failed to generate JSON export: {e}")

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
                'screenshots_count': len([f for f in self.evidence.get('screenshots', [])]),
                'videos_count': len([f for f in self.evidence.get('videos', [])]),
                'reports_generated': [
                    'penetration_test_report.html',
                    'penetration_test_report.pdf',
                    'executive_summary.md',
                    'evidence_export.json'
                ],
                'creation_date': datetime.now().isoformat(),
                'target': self.target,
                'scan_id': self.evidence['metadata']['scan_id']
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

# Example usage
async def main():
    vulnerabilities = [
        {
            'type': 'xss_reflected',
            'severity': 'High',
            'url': 'https://example.com/search?q=<script>alert(1)</script>',
            'description': 'Reflected XSS vulnerability in search parameter',
            'impact': 'Attackers can execute arbitrary JavaScript in victim browsers',
            'proof_of_concept': 'https://example.com/search?q=<script>alert(1)</script>',
            'payload': '<script>alert(1)</script>'
        },
        {
            'type': 'sql_injection',
            'severity': 'Critical',
            'url': 'https://example.com/login',
            'description': 'SQL injection in login form',
            'impact': 'Complete database compromise possible',
            'proof_of_concept': "username: admin' OR 1=1--",
            'payload': "admin' OR 1=1--"
        }
    ]
    
    async with EvidenceCaptureEngine("example.com") as engine:
        evidence_package = await engine.comprehensive_evidence_capture(vulnerabilities)
        
        print("Evidence capture completed!")
        print(f"Package: {evidence_package.get('package_path', 'Not created')}")
        print(f"Total files: {evidence_package.get('total_files', 0)}")
        print(f"Package size: {evidence_package.get('total_size_mb', 0)} MB")

if __name__ == "__main__":
    asyncio.run(main())