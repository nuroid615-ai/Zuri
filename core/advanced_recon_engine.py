#!/usr/bin/env python3
"""
Advanced Reconnaissance Engine
Comprehensive OSINT and reconnaissance capabilities for autonomous penetration testing
"""

import asyncio
import aiohttp
import json
import re
import subprocess
import time
import requests
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
import dns.resolver
import ssl
import socket
from datetime import datetime, timedelta
import base64
import hashlib
import os
from typing import Dict, List, Set, Tuple, Optional
import logging

class AdvancedReconEngine:
    def __init__(self, target: str, config: Dict = None):
        self.target = target
        self.config = config or {}
        self.results = {
            'subdomains': set(),
            'endpoints': set(),
            'js_files': set(),
            'api_endpoints': set(),
            'cloud_assets': set(),
            'github_secrets': [],
            'certificates': [],
            'wayback_urls': set(),
            'social_media': {},
            'technologies': set(),
            'dns_records': {},
            'ssl_info': {},
            'whois_info': {},
            'leaked_credentials': [],
            'exposed_files': set(),
            'parameter_pollution': [],
            'subdomain_takeovers': []
        }
        self.session = None
        self.logger = logging.getLogger(__name__)
        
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

    async def comprehensive_reconnaissance(self) -> Dict:
        """Execute comprehensive reconnaissance with all advanced techniques"""
        self.logger.info(f"Starting comprehensive reconnaissance for {self.target}")
        
        # Execute all reconnaissance phases in parallel
        tasks = [
            self.subdomain_enumeration(),
            self.javascript_analysis(),
            self.api_discovery(),
            self.cloud_asset_enumeration(),
            self.github_gitlab_reconnaissance(),
            self.certificate_transparency_analysis(),
            self.wayback_machine_analysis(),
            self.social_media_osint(),
            self.technology_fingerprinting(),
            self.dns_enumeration(),
            self.ssl_certificate_analysis(),
            self.whois_analysis(),
            self.parameter_pollution_testing(),
            self.subdomain_takeover_detection()
        ]
        
        await asyncio.gather(*tasks, return_exceptions=True)
        
        # Convert sets to lists for JSON serialization
        serializable_results = {}
        for key, value in self.results.items():
            if isinstance(value, set):
                serializable_results[key] = list(value)
            else:
                serializable_results[key] = value
                
        return serializable_results

    async def subdomain_enumeration(self):
        """Advanced subdomain enumeration using multiple techniques"""
        self.logger.info("Starting advanced subdomain enumeration")
        
        # Passive subdomain enumeration
        await self._passive_subdomain_enum()
        
        # Active subdomain enumeration
        await self._active_subdomain_enum()
        
        # DNS brute force
        await self._dns_bruteforce()
        
        # Certificate transparency logs
        await self._cert_transparency_subdomains()

    async def _passive_subdomain_enum(self):
        """Passive subdomain enumeration from various sources"""
        sources = [
            f"https://crt.sh/?q=%.{self.target}&output=json",
            f"https://api.hackertarget.com/hostsearch/?q={self.target}",
            f"https://otx.alienvault.com/api/v1/indicators/domain/{self.target}/passive_dns",
            f"https://www.virustotal.com/vtapi/v2/domain/report?apikey=YOUR_API_KEY&domain={self.target}",
            f"https://api.threatminer.org/v2/domain.php?q={self.target}&rt=5"
        ]
        
        for source in sources:
            try:
                async with self.session.get(source) as response:
                    if response.status == 200:
                        data = await response.text()
                        subdomains = self._extract_subdomains(data)
                        self.results['subdomains'].update(subdomains)
            except Exception as e:
                self.logger.warning(f"Error fetching from {source}: {e}")

    async def _active_subdomain_enum(self):
        """Active subdomain enumeration using tools"""
        tools = [
            f"subfinder -d {self.target} -all -recursive -silent",
            f"amass enum -passive -d {self.target}",
            f"assetfinder --subs-only {self.target}",
            f"findomain -t {self.target}"
        ]
        
        for tool in tools:
            try:
                result = subprocess.run(tool.split(), capture_output=True, text=True, timeout=300)
                if result.returncode == 0:
                    subdomains = result.stdout.strip().split('\n')
                    self.results['subdomains'].update([s for s in subdomains if s])
            except Exception as e:
                self.logger.warning(f"Error running {tool}: {e}")

    async def _dns_bruteforce(self):
        """DNS brute force with custom wordlists"""
        wordlists = [
            "/usr/share/wordlists/SecLists/Discovery/DNS/subdomains-top1million-5000.txt",
            "/usr/share/wordlists/SecLists/Discovery/DNS/fierce-hostlist.txt",
            "~/wordlists/subdomains.txt"
        ]
        
        for wordlist in wordlists:
            if os.path.exists(wordlist):
                try:
                    with open(wordlist, 'r') as f:
                        subdomains = [line.strip() for line in f.readlines()[:1000]]  # Limit for performance
                    
                    tasks = [self._check_subdomain(f"{sub}.{self.target}") for sub in subdomains]
                    results = await asyncio.gather(*tasks, return_exceptions=True)
                    
                    valid_subdomains = [r for r in results if isinstance(r, str)]
                    self.results['subdomains'].update(valid_subdomains)
                    
                except Exception as e:
                    self.logger.warning(f"Error with wordlist {wordlist}: {e}")

    async def _check_subdomain(self, subdomain: str) -> Optional[str]:
        """Check if subdomain exists"""
        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = 2
            resolver.lifetime = 2
            answers = resolver.resolve(subdomain, 'A')
            return subdomain
        except:
            return None

    async def javascript_analysis(self):
        """Analyze JavaScript files for endpoints and secrets"""
        self.logger.info("Starting JavaScript analysis")
        
        # Find JavaScript files
        js_files = await self._find_javascript_files()
        
        # Analyze each JavaScript file
        for js_file in js_files:
            await self._analyze_javascript_file(js_file)

    async def _find_javascript_files(self) -> Set[str]:
        """Find JavaScript files from various sources"""
        js_files = set()
        
        # From main page
        try:
            async with self.session.get(f"https://{self.target}") as response:
                if response.status == 200:
                    content = await response.text()
                    soup = BeautifulSoup(content, 'html.parser')
                    
                    # Find script tags
                    for script in soup.find_all('script', src=True):
                        js_url = urljoin(f"https://{self.target}", script['src'])
                        js_files.add(js_url)
                        
        except Exception as e:
            self.logger.warning(f"Error finding JS files: {e}")
            
        # From wayback machine
        wayback_js = await self._wayback_javascript_files()
        js_files.update(wayback_js)
        
        # From common paths
        common_js_paths = [
            '/js/', '/javascript/', '/assets/js/', '/static/js/',
            '/app.js', '/main.js', '/bundle.js', '/vendor.js'
        ]
        
        for path in common_js_paths:
            js_url = f"https://{self.target}{path}"
            try:
                async with self.session.head(js_url) as response:
                    if response.status == 200:
                        js_files.add(js_url)
            except:
                pass
                
        self.results['js_files'] = js_files
        return js_files

    async def _analyze_javascript_file(self, js_url: str):
        """Analyze JavaScript file for endpoints and secrets"""
        try:
            async with self.session.get(js_url) as response:
                if response.status == 200:
                    content = await response.text()
                    
                    # Extract API endpoints
                    api_patterns = [
                        r'["\']/(api|v\d+)/[^"\']*["\']',
                        r'["\']https?://[^"\']*api[^"\']*["\']',
                        r'["\'][^"\']*\.json["\']',
                        r'["\'][^"\']*\.(php|asp|aspx|jsp)[^"\']*["\']'
                    ]
                    
                    for pattern in api_patterns:
                        matches = re.findall(pattern, content, re.IGNORECASE)
                        for match in matches:
                            endpoint = match.strip('"\'')
                            if not endpoint.startswith('http'):
                                endpoint = urljoin(f"https://{self.target}", endpoint)
                            self.results['api_endpoints'].add(endpoint)
                    
                    # Extract secrets
                    secret_patterns = {
                        'api_key': r'["\']?api[_-]?key["\']?\s*[:=]\s*["\']([^"\']+)["\']',
                        'access_token': r'["\']?access[_-]?token["\']?\s*[:=]\s*["\']([^"\']+)["\']',
                        'secret_key': r'["\']?secret[_-]?key["\']?\s*[:=]\s*["\']([^"\']+)["\']',
                        'password': r'["\']?password["\']?\s*[:=]\s*["\']([^"\']+)["\']',
                        'aws_key': r'AKIA[0-9A-Z]{16}',
                        'github_token': r'ghp_[0-9a-zA-Z]{36}',
                        'jwt_token': r'eyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*'
                    }
                    
                    for secret_type, pattern in secret_patterns.items():
                        matches = re.findall(pattern, content, re.IGNORECASE)
                        for match in matches:
                            if isinstance(match, tuple):
                                match = match[0]
                            if len(match) > 5:  # Filter out short/false positives
                                self.results['github_secrets'].append({
                                    'type': secret_type,
                                    'value': match,
                                    'source': js_url
                                })
                    
        except Exception as e:
            self.logger.warning(f"Error analyzing JS file {js_url}: {e}")

    async def api_discovery(self):
        """Comprehensive API endpoint discovery"""
        self.logger.info("Starting API discovery")
        
        # Common API paths
        api_paths = [
            '/api', '/api/v1', '/api/v2', '/api/v3',
            '/rest', '/graphql', '/swagger', '/openapi',
            '/docs', '/documentation', '/api-docs'
        ]
        
        for path in api_paths:
            await self._probe_api_endpoint(f"https://{self.target}{path}")
        
        # API discovery through robots.txt
        await self._robots_txt_api_discovery()
        
        # API discovery through sitemap.xml
        await self._sitemap_api_discovery()
        
        # Directory brute force for APIs
        await self._api_directory_bruteforce()

    async def _probe_api_endpoint(self, url: str):
        """Probe API endpoint and gather information"""
        try:
            async with self.session.get(url) as response:
                if response.status in [200, 401, 403]:
                    self.results['api_endpoints'].add(url)
                    
                    # Check for API documentation
                    content = await response.text()
                    if any(keyword in content.lower() for keyword in ['swagger', 'openapi', 'api documentation']):
                        self.results['api_endpoints'].add(f"{url}/swagger.json")
                        self.results['api_endpoints'].add(f"{url}/openapi.json")
                        
        except Exception as e:
            self.logger.debug(f"Error probing {url}: {e}")

    async def cloud_asset_enumeration(self):
        """Enumerate cloud assets (AWS S3, Azure, GCP)"""
        self.logger.info("Starting cloud asset enumeration")
        
        # AWS S3 bucket enumeration
        await self._enumerate_s3_buckets()
        
        # Azure blob enumeration
        await self._enumerate_azure_blobs()
        
        # GCP bucket enumeration
        await self._enumerate_gcp_buckets()

    async def _enumerate_s3_buckets(self):
        """Enumerate AWS S3 buckets"""
        bucket_names = [
            self.target.replace('.', '-'),
            self.target.replace('.', ''),
            f"{self.target}-backup",
            f"{self.target}-dev",
            f"{self.target}-prod",
            f"{self.target}-staging",
            f"{self.target}-assets",
            f"{self.target}-files",
            f"{self.target}-uploads"
        ]
        
        for bucket_name in bucket_names:
            bucket_urls = [
                f"https://{bucket_name}.s3.amazonaws.com",
                f"https://s3.amazonaws.com/{bucket_name}",
                f"https://{bucket_name}.s3-us-west-2.amazonaws.com",
                f"https://{bucket_name}.s3-eu-west-1.amazonaws.com"
            ]
            
            for url in bucket_urls:
                try:
                    async with self.session.get(url) as response:
                        if response.status == 200:
                            content = await response.text()
                            if 'ListBucketResult' in content:
                                self.results['cloud_assets'].add(f"S3 Bucket: {url}")
                                # Extract file names from bucket listing
                                files = re.findall(r'<Key>([^<]+)</Key>', content)
                                for file in files[:10]:  # Limit to first 10 files
                                    self.results['exposed_files'].add(f"{url}/{file}")
                except Exception as e:
                    self.logger.debug(f"Error checking S3 bucket {url}: {e}")

    async def _enumerate_azure_blobs(self):
        """Enumerate Azure blob storage"""
        blob_names = [
            self.target.replace('.', ''),
            f"{self.target.replace('.', '')}-files",
            f"{self.target.replace('.', '')}-backup"
        ]
        
        for blob_name in blob_names:
            url = f"https://{blob_name}.blob.core.windows.net"
            try:
                async with self.session.get(url) as response:
                    if response.status == 200:
                        self.results['cloud_assets'].add(f"Azure Blob: {url}")
            except Exception as e:
                self.logger.debug(f"Error checking Azure blob {url}: {e}")

    async def _enumerate_gcp_buckets(self):
        """Enumerate Google Cloud Platform buckets"""
        bucket_names = [
            self.target.replace('.', '-'),
            f"{self.target.replace('.', '-')}-backup",
            f"{self.target.replace('.', '-')}-assets"
        ]
        
        for bucket_name in bucket_names:
            url = f"https://storage.googleapis.com/{bucket_name}"
            try:
                async with self.session.get(url) as response:
                    if response.status == 200:
                        self.results['cloud_assets'].add(f"GCP Bucket: {url}")
            except Exception as e:
                self.logger.debug(f"Error checking GCP bucket {url}: {e}")

    async def github_gitlab_reconnaissance(self):
        """Search GitHub and GitLab for secrets and information"""
        self.logger.info("Starting GitHub/GitLab reconnaissance")
        
        # GitHub search
        await self._github_search()
        
        # GitLab search
        await self._gitlab_search()

    async def _github_search(self):
        """Search GitHub for target-related repositories and secrets"""
        search_queries = [
            f'"{self.target}"',
            f'"{self.target}" password',
            f'"{self.target}" api_key',
            f'"{self.target}" secret',
            f'"{self.target}" token',
            f'"{self.target}" config'
        ]
        
        for query in search_queries:
            try:
                # Use GitHub API if token is available
                github_token = os.getenv('GITHUB_TOKEN')
                if github_token:
                    headers = {'Authorization': f'token {github_token}'}
                    url = f"https://api.github.com/search/code?q={query}"
                    
                    async with self.session.get(url, headers=headers) as response:
                        if response.status == 200:
                            data = await response.json()
                            for item in data.get('items', []):
                                self.results['github_secrets'].append({
                                    'type': 'github_file',
                                    'repository': item['repository']['full_name'],
                                    'file': item['name'],
                                    'url': item['html_url'],
                                    'query': query
                                })
                                
            except Exception as e:
                self.logger.warning(f"Error searching GitHub: {e}")

    async def _gitlab_search(self):
        """Search GitLab for target-related information"""
        try:
            gitlab_token = os.getenv('GITLAB_TOKEN')
            if gitlab_token:
                headers = {'PRIVATE-TOKEN': gitlab_token}
                url = f"https://gitlab.com/api/v4/search?scope=blobs&search={self.target}"
                
                async with self.session.get(url, headers=headers) as response:
                    if response.status == 200:
                        data = await response.json()
                        for item in data:
                            self.results['github_secrets'].append({
                                'type': 'gitlab_file',
                                'project': item.get('project_id'),
                                'file': item.get('filename'),
                                'url': item.get('web_url'),
                                'content_snippet': item.get('data', '')[:200]
                            })
                            
        except Exception as e:
            self.logger.warning(f"Error searching GitLab: {e}")

    async def certificate_transparency_analysis(self):
        """Analyze certificate transparency logs"""
        self.logger.info("Starting certificate transparency analysis")
        
        ct_sources = [
            f"https://crt.sh/?q=%.{self.target}&output=json",
            f"https://api.certspotter.com/v1/issuances?domain={self.target}&include_subdomains=true&expand=dns_names"
        ]
        
        for source in ct_sources:
            try:
                async with self.session.get(source) as response:
                    if response.status == 200:
                        data = await response.json()
                        
                        if 'crt.sh' in source:
                            for cert in data:
                                self.results['certificates'].append({
                                    'common_name': cert.get('common_name'),
                                    'name_value': cert.get('name_value'),
                                    'issuer_name': cert.get('issuer_name'),
                                    'not_before': cert.get('not_before'),
                                    'not_after': cert.get('not_after')
                                })
                                
                                # Extract subdomains from certificate
                                if cert.get('name_value'):
                                    domains = cert['name_value'].split('\n')
                                    for domain in domains:
                                        if domain.endswith(f".{self.target}") or domain == self.target:
                                            self.results['subdomains'].add(domain.strip())
                                            
            except Exception as e:
                self.logger.warning(f"Error fetching CT logs from {source}: {e}")

    async def wayback_machine_analysis(self):
        """Analyze Wayback Machine for historical URLs and endpoints"""
        self.logger.info("Starting Wayback Machine analysis")
        
        try:
            # Get URLs from Wayback Machine
            url = f"http://web.archive.org/cdx/search/cdx?url=*.{self.target}/*&output=json&collapse=urlkey"
            
            async with self.session.get(url) as response:
                if response.status == 200:
                    data = await response.json()
                    
                    for entry in data[1:]:  # Skip header
                        if len(entry) > 2:
                            wayback_url = entry[2]
                            self.results['wayback_urls'].add(wayback_url)
                            
                            # Extract potential API endpoints
                            if any(api_indicator in wayback_url.lower() for api_indicator in ['/api/', '/rest/', '.json', '.xml']):
                                self.results['api_endpoints'].add(wayback_url)
                                
                            # Extract JavaScript files
                            if wayback_url.endswith('.js'):
                                self.results['js_files'].add(wayback_url)
                                
        except Exception as e:
            self.logger.warning(f"Error analyzing Wayback Machine: {e}")

    async def _wayback_javascript_files(self) -> Set[str]:
        """Get JavaScript files from Wayback Machine"""
        js_files = set()
        try:
            url = f"http://web.archive.org/cdx/search/cdx?url=*.{self.target}/*.js&output=json"
            async with self.session.get(url) as response:
                if response.status == 200:
                    data = await response.json()
                    for entry in data[1:]:  # Skip header
                        if len(entry) > 2:
                            js_files.add(entry[2])
        except Exception as e:
            self.logger.debug(f"Error getting Wayback JS files: {e}")
        return js_files

    async def social_media_osint(self):
        """Gather information from social media platforms"""
        self.logger.info("Starting social media OSINT")
        
        # Search for company/domain mentions on various platforms
        platforms = {
            'twitter': f"https://twitter.com/search?q={self.target}",
            'linkedin': f"https://www.linkedin.com/search/results/companies/?keywords={self.target}",
            'facebook': f"https://www.facebook.com/search/top/?q={self.target}",
            'instagram': f"https://www.instagram.com/explore/tags/{self.target.replace('.', '')}/",
            'reddit': f"https://www.reddit.com/search/?q={self.target}"
        }
        
        for platform, search_url in platforms.items():
            try:
                # Note: This is a basic implementation. Real OSINT would require
                # more sophisticated scraping and API access
                self.results['social_media'][platform] = {
                    'search_url': search_url,
                    'status': 'requires_manual_review'
                }
            except Exception as e:
                self.logger.debug(f"Error with {platform} OSINT: {e}")

    async def technology_fingerprinting(self):
        """Identify technologies used by the target"""
        self.logger.info("Starting technology fingerprinting")
        
        try:
            async with self.session.get(f"https://{self.target}") as response:
                if response.status == 200:
                    content = await response.text()
                    headers = dict(response.headers)
                    
                    # Analyze headers
                    tech_headers = {
                        'server': headers.get('server', ''),
                        'x-powered-by': headers.get('x-powered-by', ''),
                        'x-aspnet-version': headers.get('x-aspnet-version', ''),
                        'x-generator': headers.get('x-generator', '')
                    }
                    
                    for header, value in tech_headers.items():
                        if value:
                            self.results['technologies'].add(f"{header}: {value}")
                    
                    # Analyze content
                    soup = BeautifulSoup(content, 'html.parser')
                    
                    # Check for common frameworks/CMS
                    if soup.find('meta', {'name': 'generator'}):
                        generator = soup.find('meta', {'name': 'generator'})['content']
                        self.results['technologies'].add(f"Generator: {generator}")
                    
                    # Check for WordPress
                    if '/wp-content/' in content or '/wp-includes/' in content:
                        self.results['technologies'].add("WordPress")
                    
                    # Check for common JavaScript frameworks
                    js_frameworks = ['react', 'angular', 'vue', 'jquery', 'bootstrap']
                    for framework in js_frameworks:
                        if framework in content.lower():
                            self.results['technologies'].add(framework.title())
                            
        except Exception as e:
            self.logger.warning(f"Error in technology fingerprinting: {e}")

    async def dns_enumeration(self):
        """Comprehensive DNS enumeration"""
        self.logger.info("Starting DNS enumeration")
        
        record_types = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA', 'PTR']
        
        for record_type in record_types:
            try:
                resolver = dns.resolver.Resolver()
                answers = resolver.resolve(self.target, record_type)
                
                records = []
                for answer in answers:
                    records.append(str(answer))
                
                self.results['dns_records'][record_type] = records
                
            except Exception as e:
                self.logger.debug(f"No {record_type} records found for {self.target}: {e}")

    async def ssl_certificate_analysis(self):
        """Analyze SSL certificate information"""
        self.logger.info("Starting SSL certificate analysis")
        
        try:
            context = ssl.create_default_context()
            with socket.create_connection((self.target, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=self.target) as ssock:
                    cert = ssock.getpeercert()
                    
                    self.results['ssl_info'] = {
                        'subject': dict(x[0] for x in cert['subject']),
                        'issuer': dict(x[0] for x in cert['issuer']),
                        'version': cert['version'],
                        'serial_number': cert['serialNumber'],
                        'not_before': cert['notBefore'],
                        'not_after': cert['notAfter'],
                        'subject_alt_names': [x[1] for x in cert.get('subjectAltName', [])]
                    }
                    
                    # Extract additional subdomains from SAN
                    for san in cert.get('subjectAltName', []):
                        if san[0] == 'DNS':
                            domain = san[1]
                            if domain.endswith(f".{self.target}") or domain == self.target:
                                self.results['subdomains'].add(domain)
                                
        except Exception as e:
            self.logger.warning(f"Error analyzing SSL certificate: {e}")

    async def whois_analysis(self):
        """Perform WHOIS analysis"""
        self.logger.info("Starting WHOIS analysis")
        
        try:
            import whois
            w = whois.whois(self.target)
            
            self.results['whois_info'] = {
                'domain_name': w.domain_name,
                'registrar': w.registrar,
                'creation_date': str(w.creation_date) if w.creation_date else None,
                'expiration_date': str(w.expiration_date) if w.expiration_date else None,
                'name_servers': w.name_servers,
                'emails': w.emails,
                'org': w.org,
                'country': w.country
            }
            
        except Exception as e:
            self.logger.warning(f"Error in WHOIS analysis: {e}")

    async def parameter_pollution_testing(self):
        """Test for parameter pollution vulnerabilities"""
        self.logger.info("Starting parameter pollution testing")
        
        # This would be implemented with specific test cases
        # For now, we'll add it to the results structure
        self.results['parameter_pollution'] = []

    async def subdomain_takeover_detection(self):
        """Detect potential subdomain takeover vulnerabilities"""
        self.logger.info("Starting subdomain takeover detection")
        
        takeover_signatures = {
            'github': ['There isn\'t a GitHub Pages site here.', 'For root URLs (like http://example.com/) you must provide an index.html file'],
            'heroku': ['No such app', 'herokucdn.com/error-pages/no-such-app.html'],
            'shopify': ['Sorry, this shop is currently unavailable.', 'myshopify.com'],
            'tumblr': ['Whatever you were looking for doesn\'t currently exist at this address.'],
            'wordpress': ['Do you want to register'],
            'ghost': ['The thing you were looking for is no longer here, or never was'],
            'bitbucket': ['Repository not found'],
            'amazon_s3': ['The specified bucket does not exist']
        }
        
        for subdomain in list(self.results['subdomains'])[:50]:  # Limit for performance
            try:
                async with self.session.get(f"https://{subdomain}", timeout=aiohttp.ClientTimeout(total=10)) as response:
                    if response.status in [404, 403]:
                        content = await response.text()
                        
                        for service, signatures in takeover_signatures.items():
                            if any(sig in content for sig in signatures):
                                self.results['subdomain_takeovers'].append({
                                    'subdomain': subdomain,
                                    'service': service,
                                    'status_code': response.status,
                                    'evidence': signatures[0]
                                })
                                break
                                
            except Exception as e:
                self.logger.debug(f"Error checking subdomain takeover for {subdomain}: {e}")

    async def _robots_txt_api_discovery(self):
        """Discover APIs through robots.txt"""
        try:
            async with self.session.get(f"https://{self.target}/robots.txt") as response:
                if response.status == 200:
                    content = await response.text()
                    
                    # Extract disallowed paths that might be APIs
                    disallow_lines = [line for line in content.split('\n') if line.startswith('Disallow:')]
                    for line in disallow_lines:
                        path = line.replace('Disallow:', '').strip()
                        if any(api_indicator in path.lower() for api_indicator in ['/api', '/rest', '.json', '/v1', '/v2']):
                            full_url = urljoin(f"https://{self.target}", path)
                            self.results['api_endpoints'].add(full_url)
                            
        except Exception as e:
            self.logger.debug(f"Error checking robots.txt: {e}")

    async def _sitemap_api_discovery(self):
        """Discover APIs through sitemap.xml"""
        sitemaps = ['/sitemap.xml', '/sitemap_index.xml', '/sitemaps.xml']
        
        for sitemap in sitemaps:
            try:
                async with self.session.get(f"https://{self.target}{sitemap}") as response:
                    if response.status == 200:
                        content = await response.text()
                        
                        # Extract URLs from sitemap
                        urls = re.findall(r'<loc>(.*?)</loc>', content)
                        for url in urls:
                            if any(api_indicator in url.lower() for api_indicator in ['/api', '/rest', '.json']):
                                self.results['api_endpoints'].add(url)
                                
            except Exception as e:
                self.logger.debug(f"Error checking sitemap {sitemap}: {e}")

    async def _api_directory_bruteforce(self):
        """Brute force API directories"""
        api_wordlist = [
            'api', 'v1', 'v2', 'v3', 'rest', 'graphql', 'swagger',
            'docs', 'documentation', 'admin', 'test', 'dev',
            'users', 'auth', 'login', 'register', 'upload',
            'files', 'data', 'config', 'settings'
        ]
        
        for word in api_wordlist:
            paths = [f"/{word}", f"/api/{word}", f"/v1/{word}", f"/rest/{word}"]
            
            for path in paths:
                try:
                    async with self.session.head(f"https://{self.target}{path}") as response:
                        if response.status in [200, 401, 403]:
                            self.results['api_endpoints'].add(f"https://{self.target}{path}")
                except Exception as e:
                    self.logger.debug(f"Error checking API path {path}: {e}")

    def _extract_subdomains(self, text: str) -> Set[str]:
        """Extract subdomains from text using regex"""
        subdomain_pattern = r'([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)*' + re.escape(self.target)
        matches = re.findall(subdomain_pattern, text, re.IGNORECASE)
        
        subdomains = set()
        for match in matches:
            if isinstance(match, tuple):
                subdomain = ''.join(match) + self.target
            else:
                subdomain = match
            
            # Clean up the subdomain
            subdomain = subdomain.strip('.')
            if subdomain and subdomain != self.target:
                subdomains.add(subdomain)
                
        return subdomains

# Example usage
async def main():
    target = "example.com"
    
    async with AdvancedReconEngine(target) as recon:
        results = await recon.comprehensive_reconnaissance()
        
        print(json.dumps(results, indent=2, default=str))

if __name__ == "__main__":
    asyncio.run(main())