#!/usr/bin/env python3
"""
AI Intelligence and Machine Learning Engine
Vulnerability chaining, pattern recognition, smart prioritization, natural language processing
"""

import asyncio
import json
import numpy as np
import pandas as pd
from typing import Dict, List, Set, Tuple, Optional, Any
import logging
from datetime import datetime, timedelta
import re
import pickle
import os
from pathlib import Path
import hashlib
import random
from collections import defaultdict, Counter
import math

# Machine Learning imports
try:
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.cluster import KMeans, DBSCAN
    from sklearn.ensemble import RandomForestClassifier, IsolationForest
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import accuracy_score, precision_score, recall_score
    from sklearn.preprocessing import StandardScaler, LabelEncoder
    from sklearn.decomposition import PCA
    from sklearn.neural_network import MLPClassifier
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False

# Deep Learning imports
try:
    import torch
    import torch.nn as nn
    import torch.optim as optim
    from torch.utils.data import Dataset, DataLoader
    TORCH_AVAILABLE = True
except ImportError:
    TORCH_AVAILABLE = False

# NLP imports
try:
    from transformers import AutoTokenizer, AutoModel, pipeline
    import nltk
    from nltk.corpus import stopwords
    from nltk.tokenize import word_tokenize
    from nltk.stem import PorterStemmer
    NLP_AVAILABLE = True
except ImportError:
    NLP_AVAILABLE = False

class VulnerabilityDataset(Dataset):
    """Custom dataset for vulnerability data"""
    
    def __init__(self, features, labels):
        self.features = torch.FloatTensor(features)
        self.labels = torch.LongTensor(labels)
    
    def __len__(self):
        return len(self.features)
    
    def __getitem__(self, idx):
        return self.features[idx], self.labels[idx]

class VulnerabilityClassifier(nn.Module):
    """Neural network for vulnerability classification"""
    
    def __init__(self, input_size, hidden_size=128, num_classes=5):
        super(VulnerabilityClassifier, self).__init__()
        self.fc1 = nn.Linear(input_size, hidden_size)
        self.fc2 = nn.Linear(hidden_size, hidden_size // 2)
        self.fc3 = nn.Linear(hidden_size // 2, num_classes)
        self.dropout = nn.Dropout(0.3)
        self.relu = nn.ReLU()
        
    def forward(self, x):
        x = self.relu(self.fc1(x))
        x = self.dropout(x)
        x = self.relu(self.fc2(x))
        x = self.dropout(x)
        x = self.fc3(x)
        return x

class AIIntelligenceEngine:
    def __init__(self, config: Dict = None):
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        
        # Initialize models and data structures
        self.vulnerability_patterns = {}
        self.attack_chains = []
        self.false_positive_patterns = []
        self.priority_weights = {}
        
        # ML Models
        self.vulnerability_classifier = None
        self.anomaly_detector = None
        self.clustering_model = None
        self.priority_model = None
        self.chain_predictor = None
        
        # NLP Components
        self.tokenizer = None
        self.nlp_model = None
        self.text_classifier = None
        
        # Training data
        self.training_data = {
            'vulnerabilities': [],
            'exploits': [],
            'false_positives': [],
            'attack_chains': [],
            'priorities': []
        }
        
        # Knowledge base
        self.knowledge_base = {
            'vulnerability_types': {},
            'exploit_techniques': {},
            'evasion_methods': {},
            'target_profiles': {},
            'success_patterns': {}
        }
        
        # Model paths
        self.model_dir = Path("models")
        self.model_dir.mkdir(exist_ok=True)
        
        # Initialize components
        self._initialize_components()

    def _initialize_components(self):
        """Initialize AI components"""
        try:
            # Initialize NLP components
            if NLP_AVAILABLE:
                self._initialize_nlp()
            
            # Initialize ML models
            if SKLEARN_AVAILABLE:
                self._initialize_ml_models()
            
            # Initialize deep learning models
            if TORCH_AVAILABLE:
                self._initialize_deep_learning()
            
            # Load existing knowledge base
            self._load_knowledge_base()
            
        except Exception as e:
            self.logger.error(f"Error initializing AI components: {e}")

    def _initialize_nlp(self):
        """Initialize NLP components"""
        try:
            # Download NLTK data if needed
            try:
                nltk.data.find('tokenizers/punkt')
                nltk.data.find('corpora/stopwords')
            except LookupError:
                nltk.download('punkt', quiet=True)
                nltk.download('stopwords', quiet=True)
            
            # Initialize text processing pipeline
            self.text_classifier = pipeline(
                "text-classification",
                model="distilbert-base-uncased-finetuned-sst-2-english",
                return_all_scores=True
            )
            
            self.logger.info("NLP components initialized successfully")
            
        except Exception as e:
            self.logger.warning(f"Failed to initialize NLP components: {e}")

    def _initialize_ml_models(self):
        """Initialize machine learning models"""
        try:
            # Vulnerability classifier
            self.vulnerability_classifier = RandomForestClassifier(
                n_estimators=100,
                random_state=42,
                max_depth=10
            )
            
            # Anomaly detector for false positive detection
            self.anomaly_detector = IsolationForest(
                contamination=0.1,
                random_state=42
            )
            
            # Clustering for vulnerability grouping
            self.clustering_model = KMeans(
                n_clusters=8,
                random_state=42
            )
            
            # Priority prediction model
            self.priority_model = RandomForestClassifier(
                n_estimators=50,
                random_state=42
            )
            
            self.logger.info("ML models initialized successfully")
            
        except Exception as e:
            self.logger.warning(f"Failed to initialize ML models: {e}")

    def _initialize_deep_learning(self):
        """Initialize deep learning models"""
        try:
            # Neural network for vulnerability classification
            self.chain_predictor = VulnerabilityClassifier(
                input_size=50,  # Will be adjusted based on feature size
                hidden_size=128,
                num_classes=5
            )
            
            self.logger.info("Deep learning models initialized successfully")
            
        except Exception as e:
            self.logger.warning(f"Failed to initialize deep learning models: {e}")

    def _load_knowledge_base(self):
        """Load existing knowledge base"""
        try:
            kb_path = self.model_dir / "knowledge_base.json"
            if kb_path.exists():
                with open(kb_path, 'r') as f:
                    self.knowledge_base = json.load(f)
                self.logger.info("Knowledge base loaded successfully")
            else:
                self._initialize_default_knowledge_base()
                
        except Exception as e:
            self.logger.warning(f"Failed to load knowledge base: {e}")
            self._initialize_default_knowledge_base()

    def _initialize_default_knowledge_base(self):
        """Initialize default knowledge base"""
        self.knowledge_base = {
            'vulnerability_types': {
                'xss': {
                    'severity_weight': 0.7,
                    'exploitability': 0.8,
                    'common_patterns': ['<script>', 'javascript:', 'onerror=', 'onload='],
                    'chain_potential': 0.6
                },
                'sql_injection': {
                    'severity_weight': 0.9,
                    'exploitability': 0.9,
                    'common_patterns': ["' OR ", 'UNION SELECT', '-- ', '/**/'],
                    'chain_potential': 0.8
                },
                'rce': {
                    'severity_weight': 1.0,
                    'exploitability': 0.95,
                    'common_patterns': ['system(', 'exec(', 'eval(', '`'],
                    'chain_potential': 0.9
                },
                'idor': {
                    'severity_weight': 0.8,
                    'exploitability': 0.7,
                    'common_patterns': ['/user/', '/admin/', '/api/'],
                    'chain_potential': 0.7
                },
                'ssrf': {
                    'severity_weight': 0.8,
                    'exploitability': 0.6,
                    'common_patterns': ['http://', 'file://', 'gopher://'],
                    'chain_potential': 0.8
                }
            },
            'exploit_techniques': {
                'payload_encoding': ['url', 'html', 'unicode', 'base64'],
                'evasion_methods': ['case_variation', 'comment_injection', 'fragmentation'],
                'chaining_methods': ['privilege_escalation', 'lateral_movement', 'data_exfiltration']
            },
            'target_profiles': {
                'web_application': {
                    'common_vulns': ['xss', 'sql_injection', 'csrf', 'idor'],
                    'attack_vectors': ['input_fields', 'url_parameters', 'headers', 'cookies']
                },
                'api_endpoint': {
                    'common_vulns': ['idor', 'injection', 'auth_bypass', 'rate_limiting'],
                    'attack_vectors': ['parameters', 'headers', 'body', 'methods']
                }
            }
        }

    async def comprehensive_ai_analysis(self, scan_results: Dict) -> Dict:
        """Perform comprehensive AI analysis on scan results"""
        self.logger.info("Starting comprehensive AI analysis")
        
        analysis_results = {
            'vulnerability_classification': {},
            'attack_chain_analysis': {},
            'priority_scoring': {},
            'false_positive_detection': {},
            'pattern_recognition': {},
            'intelligent_recommendations': {},
            'risk_assessment': {},
            'exploit_prediction': {}
        }
        
        # Extract and prepare data
        vulnerabilities = scan_results.get('vulnerabilities', [])
        
        if not vulnerabilities:
            self.logger.warning("No vulnerabilities found for AI analysis")
            return analysis_results
        
        # Perform various AI analyses
        analysis_tasks = [
            self.classify_vulnerabilities(vulnerabilities),
            self.detect_attack_chains(vulnerabilities),
            self.calculate_intelligent_priorities(vulnerabilities),
            self.detect_false_positives(vulnerabilities),
            self.recognize_patterns(vulnerabilities),
            self.generate_intelligent_recommendations(vulnerabilities),
            self.assess_risk_levels(vulnerabilities),
            self.predict_exploitability(vulnerabilities)
        ]
        
        results = await asyncio.gather(*analysis_tasks, return_exceptions=True)
        
        # Combine results
        analysis_results['vulnerability_classification'] = results[0] if not isinstance(results[0], Exception) else {}
        analysis_results['attack_chain_analysis'] = results[1] if not isinstance(results[1], Exception) else {}
        analysis_results['priority_scoring'] = results[2] if not isinstance(results[2], Exception) else {}
        analysis_results['false_positive_detection'] = results[3] if not isinstance(results[3], Exception) else {}
        analysis_results['pattern_recognition'] = results[4] if not isinstance(results[4], Exception) else {}
        analysis_results['intelligent_recommendations'] = results[5] if not isinstance(results[5], Exception) else {}
        analysis_results['risk_assessment'] = results[6] if not isinstance(results[6], Exception) else {}
        analysis_results['exploit_prediction'] = results[7] if not isinstance(results[7], Exception) else {}
        
        # Update knowledge base with new findings
        await self.update_knowledge_base(vulnerabilities, analysis_results)
        
        return analysis_results

    async def classify_vulnerabilities(self, vulnerabilities: List[Dict]) -> Dict:
        """Classify vulnerabilities using ML"""
        self.logger.info("Classifying vulnerabilities using ML")
        
        classification_results = {
            'classifications': [],
            'confidence_scores': [],
            'feature_importance': {},
            'clustering_results': {}
        }
        
        try:
            # Extract features from vulnerabilities
            features = self._extract_vulnerability_features(vulnerabilities)
            
            if not features:
                return classification_results
            
            # Perform classification if model is trained
            if SKLEARN_AVAILABLE and hasattr(self.vulnerability_classifier, 'classes_'):
                predictions = self.vulnerability_classifier.predict(features)
                probabilities = self.vulnerability_classifier.predict_proba(features)
                
                for i, vuln in enumerate(vulnerabilities):
                    classification_results['classifications'].append({
                        'vulnerability_id': vuln.get('id', i),
                        'predicted_type': predictions[i],
                        'confidence': max(probabilities[i]),
                        'all_probabilities': dict(zip(self.vulnerability_classifier.classes_, probabilities[i]))
                    })
            
            # Perform clustering
            if SKLEARN_AVAILABLE:
                cluster_labels = self.clustering_model.fit_predict(features)
                
                # Group vulnerabilities by cluster
                clusters = defaultdict(list)
                for i, label in enumerate(cluster_labels):
                    clusters[label].append({
                        'vulnerability_id': vulnerabilities[i].get('id', i),
                        'type': vulnerabilities[i].get('type', 'unknown'),
                        'severity': vulnerabilities[i].get('severity', 'unknown')
                    })
                
                classification_results['clustering_results'] = dict(clusters)
            
            # Rule-based classification fallback
            for i, vuln in enumerate(vulnerabilities):
                rule_based_type = self._rule_based_classification(vuln)
                
                if i < len(classification_results['classifications']):
                    classification_results['classifications'][i]['rule_based_type'] = rule_based_type
                else:
                    classification_results['classifications'].append({
                        'vulnerability_id': vuln.get('id', i),
                        'rule_based_type': rule_based_type,
                        'confidence': 0.8
                    })
            
        except Exception as e:
            self.logger.error(f"Error in vulnerability classification: {e}")
        
        return classification_results

    def _extract_vulnerability_features(self, vulnerabilities: List[Dict]) -> np.ndarray:
        """Extract numerical features from vulnerabilities"""
        features = []
        
        for vuln in vulnerabilities:
            feature_vector = []
            
            # Basic features
            vuln_type = vuln.get('type', '').lower()
            severity = vuln.get('severity', '').lower()
            
            # Type encoding (one-hot)
            type_features = [0] * 10  # Support for 10 vulnerability types
            type_mapping = {
                'xss': 0, 'sql_injection': 1, 'rce': 2, 'idor': 3, 'ssrf': 4,
                'csrf': 5, 'lfi': 6, 'rfi': 7, 'xxe': 8, 'deserialization': 9
            }
            
            for vtype, idx in type_mapping.items():
                if vtype in vuln_type:
                    type_features[idx] = 1
            
            feature_vector.extend(type_features)
            
            # Severity encoding
            severity_mapping = {'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
            severity_score = severity_mapping.get(severity, 0)
            feature_vector.append(severity_score)
            
            # URL/endpoint features
            url = vuln.get('url', '') or vuln.get('endpoint', '')
            feature_vector.extend([
                len(url),
                url.count('/'),
                url.count('?'),
                url.count('='),
                1 if 'admin' in url.lower() else 0,
                1 if 'api' in url.lower() else 0,
                1 if 'login' in url.lower() else 0
            ])
            
            # Payload features
            payload = vuln.get('payload', '') or vuln.get('proof_of_concept', '')
            feature_vector.extend([
                len(payload),
                payload.count('<'),
                payload.count('>'),
                payload.count("'"),
                payload.count('"'),
                payload.count('('),
                payload.count(')'),
                1 if 'script' in payload.lower() else 0,
                1 if 'union' in payload.lower() else 0,
                1 if 'select' in payload.lower() else 0
            ])
            
            # Response features
            response_size = vuln.get('response_size', 0)
            status_code = vuln.get('status_code', 0)
            feature_vector.extend([
                response_size,
                status_code,
                1 if status_code == 200 else 0,
                1 if status_code >= 400 else 0
            ])
            
            # Time-based features
            response_time = vuln.get('response_time', 0)
            feature_vector.append(response_time)
            
            # Pad or truncate to fixed size
            target_size = 50
            if len(feature_vector) < target_size:
                feature_vector.extend([0] * (target_size - len(feature_vector)))
            else:
                feature_vector = feature_vector[:target_size]
            
            features.append(feature_vector)
        
        return np.array(features) if features else np.array([])

    def _rule_based_classification(self, vulnerability: Dict) -> str:
        """Rule-based vulnerability classification"""
        vuln_type = vulnerability.get('type', '').lower()
        payload = (vulnerability.get('payload', '') or vulnerability.get('proof_of_concept', '')).lower()
        url = (vulnerability.get('url', '') or vulnerability.get('endpoint', '')).lower()
        
        # XSS patterns
        xss_patterns = ['<script', 'javascript:', 'onerror=', 'onload=', 'alert(', 'prompt(', 'confirm(']
        if any(pattern in payload for pattern in xss_patterns):
            return 'xss'
        
        # SQL injection patterns
        sql_patterns = ["' or ", 'union select', '-- ', '/**/', 'information_schema', 'concat(']
        if any(pattern in payload for pattern in sql_patterns):
            return 'sql_injection'
        
        # Command injection patterns
        cmd_patterns = ['system(', 'exec(', 'eval(', '`', '$(', '&&', '||', ';']
        if any(pattern in payload for pattern in cmd_patterns):
            return 'command_injection'
        
        # IDOR patterns
        if any(pattern in url for pattern in ['/user/', '/admin/', '/api/', '/profile/']):
            return 'idor'
        
        # SSRF patterns
        ssrf_patterns = ['http://', 'https://', 'file://', 'ftp://', 'gopher://']
        if any(pattern in payload for pattern in ssrf_patterns):
            return 'ssrf'
        
        # Path traversal patterns
        path_patterns = ['../', '..\\', '%2e%2e', '%252e%252e']
        if any(pattern in payload for pattern in path_patterns):
            return 'path_traversal'
        
        # Default classification based on existing type
        return vuln_type if vuln_type else 'unknown'

    async def detect_attack_chains(self, vulnerabilities: List[Dict]) -> Dict:
        """Detect potential attack chains"""
        self.logger.info("Detecting attack chains")
        
        chain_results = {
            'potential_chains': [],
            'chain_scores': {},
            'critical_paths': [],
            'recommendations': []
        }
        
        try:
            # Group vulnerabilities by target/endpoint
            target_groups = defaultdict(list)
            for vuln in vulnerabilities:
                target = self._extract_target_identifier(vuln)
                target_groups[target].append(vuln)
            
            # Analyze each target group for potential chains
            for target, target_vulns in target_groups.items():
                chains = self._analyze_vulnerability_chains(target_vulns)
                
                for chain in chains:
                    chain_score = self._calculate_chain_score(chain)
                    
                    chain_results['potential_chains'].append({
                        'target': target,
                        'chain': chain,
                        'score': chain_score,
                        'risk_level': self._get_risk_level(chain_score),
                        'description': self._generate_chain_description(chain)
                    })
            
            # Sort chains by score
            chain_results['potential_chains'].sort(key=lambda x: x['score'], reverse=True)
            
            # Identify critical paths
            critical_threshold = 0.8
            chain_results['critical_paths'] = [
                chain for chain in chain_results['potential_chains']
                if chain['score'] >= critical_threshold
            ]
            
            # Generate recommendations
            chain_results['recommendations'] = self._generate_chain_recommendations(
                chain_results['potential_chains']
            )
            
        except Exception as e:
            self.logger.error(f"Error detecting attack chains: {e}")
        
        return chain_results

    def _extract_target_identifier(self, vulnerability: Dict) -> str:
        """Extract target identifier from vulnerability"""
        url = vulnerability.get('url', '') or vulnerability.get('endpoint', '')
        if url:
            # Extract domain and path
            from urllib.parse import urlparse
            parsed = urlparse(url)
            return f"{parsed.netloc}{parsed.path}"
        
        return vulnerability.get('target', 'unknown')

    def _analyze_vulnerability_chains(self, vulnerabilities: List[Dict]) -> List[List[Dict]]:
        """Analyze vulnerabilities for potential chains"""
        chains = []
        
        # Sort vulnerabilities by potential chain order
        sorted_vulns = sorted(vulnerabilities, key=self._get_chain_priority)
        
        # Look for common chaining patterns
        chain_patterns = [
            ['information_disclosure', 'authentication_bypass', 'privilege_escalation'],
            ['xss', 'csrf', 'account_takeover'],
            ['sql_injection', 'file_upload', 'rce'],
            ['idor', 'information_disclosure', 'privilege_escalation'],
            ['ssrf', 'internal_network_access', 'lateral_movement']
        ]
        
        for pattern in chain_patterns:
            chain = self._find_pattern_chain(sorted_vulns, pattern)
            if chain:
                chains.append(chain)
        
        # Look for proximity-based chains
        proximity_chains = self._find_proximity_chains(sorted_vulns)
        chains.extend(proximity_chains)
        
        return chains

    def _get_chain_priority(self, vulnerability: Dict) -> int:
        """Get chaining priority for vulnerability"""
        vuln_type = vulnerability.get('type', '').lower()
        
        priority_map = {
            'information_disclosure': 1,
            'authentication_bypass': 2,
            'idor': 3,
            'xss': 4,
            'csrf': 5,
            'sql_injection': 6,
            'file_upload': 7,
            'rce': 8,
            'privilege_escalation': 9
        }
        
        return priority_map.get(vuln_type, 5)

    def _find_pattern_chain(self, vulnerabilities: List[Dict], pattern: List[str]) -> Optional[List[Dict]]:
        """Find vulnerabilities matching a specific chain pattern"""
        chain = []
        
        for pattern_type in pattern:
            for vuln in vulnerabilities:
                vuln_type = vuln.get('type', '').lower()
                if pattern_type in vuln_type and vuln not in chain:
                    chain.append(vuln)
                    break
        
        return chain if len(chain) >= 2 else None

    def _find_proximity_chains(self, vulnerabilities: List[Dict]) -> List[List[Dict]]:
        """Find chains based on vulnerability proximity"""
        chains = []
        
        # Group by URL similarity
        url_groups = defaultdict(list)
        for vuln in vulnerabilities:
            url = vuln.get('url', '') or vuln.get('endpoint', '')
            base_url = self._get_base_url(url)
            url_groups[base_url].append(vuln)
        
        # Create chains from groups with multiple vulnerabilities
        for base_url, group_vulns in url_groups.items():
            if len(group_vulns) >= 2:
                # Sort by severity and potential impact
                sorted_group = sorted(group_vulns, key=lambda x: self._get_severity_score(x), reverse=True)
                chains.append(sorted_group[:4])  # Limit chain length
        
        return chains

    def _get_base_url(self, url: str) -> str:
        """Extract base URL"""
        try:
            from urllib.parse import urlparse
            parsed = urlparse(url)
            return f"{parsed.scheme}://{parsed.netloc}"
        except:
            return url

    def _get_severity_score(self, vulnerability: Dict) -> int:
        """Get numerical severity score"""
        severity = vulnerability.get('severity', '').lower()
        severity_map = {'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
        return severity_map.get(severity, 0)

    def _calculate_chain_score(self, chain: List[Dict]) -> float:
        """Calculate attack chain score"""
        if not chain:
            return 0.0
        
        # Base score from individual vulnerabilities
        base_score = sum(self._get_severity_score(vuln) for vuln in chain) / len(chain)
        
        # Chain multiplier based on length and types
        chain_multiplier = min(1.0 + (len(chain) - 1) * 0.2, 2.0)
        
        # Type diversity bonus
        types = set(vuln.get('type', '').lower() for vuln in chain)
        diversity_bonus = min(len(types) * 0.1, 0.5)
        
        # Critical vulnerability bonus
        critical_bonus = 0.3 if any(vuln.get('severity', '').lower() == 'critical' for vuln in chain) else 0
        
        final_score = (base_score * chain_multiplier + diversity_bonus + critical_bonus) / 4.0
        return min(final_score, 1.0)

    def _get_risk_level(self, score: float) -> str:
        """Get risk level from score"""
        if score >= 0.8:
            return 'Critical'
        elif score >= 0.6:
            return 'High'
        elif score >= 0.4:
            return 'Medium'
        else:
            return 'Low'

    def _generate_chain_description(self, chain: List[Dict]) -> str:
        """Generate human-readable chain description"""
        if not chain:
            return "No chain detected"
        
        descriptions = []
        for i, vuln in enumerate(chain):
            vuln_type = vuln.get('type', 'unknown').replace('_', ' ').title()
            if i == 0:
                descriptions.append(f"Initial {vuln_type}")
            elif i == len(chain) - 1:
                descriptions.append(f"Final {vuln_type}")
            else:
                descriptions.append(f"Intermediate {vuln_type}")
        
        return " → ".join(descriptions)

    def _generate_chain_recommendations(self, chains: List[Dict]) -> List[str]:
        """Generate recommendations for attack chains"""
        recommendations = []
        
        if not chains:
            return ["No attack chains detected"]
        
        # High-priority recommendations
        critical_chains = [c for c in chains if c['risk_level'] == 'Critical']
        if critical_chains:
            recommendations.append(
                f"URGENT: {len(critical_chains)} critical attack chains detected. "
                "Immediate remediation required to prevent complete system compromise."
            )
        
        # Chain-specific recommendations
        for chain in chains[:3]:  # Top 3 chains
            recommendations.append(
                f"Chain Risk ({chain['risk_level']}): {chain['description']} - "
                f"Score: {chain['score']:.2f}. Focus on breaking the chain at the initial vulnerability."
            )
        
        # General recommendations
        recommendations.extend([
            "Implement defense in depth to prevent chain exploitation",
            "Regular security assessments to identify new chain possibilities",
            "Monitor for indicators of chain exploitation attempts"
        ])
        
        return recommendations

    async def calculate_intelligent_priorities(self, vulnerabilities: List[Dict]) -> Dict:
        """Calculate intelligent priority scores"""
        self.logger.info("Calculating intelligent priorities")
        
        priority_results = {
            'priority_scores': [],
            'ranking': [],
            'factors': {},
            'recommendations': []
        }
        
        try:
            for vuln in vulnerabilities:
                priority_score = self._calculate_priority_score(vuln)
                
                priority_results['priority_scores'].append({
                    'vulnerability_id': vuln.get('id', 'unknown'),
                    'score': priority_score['total_score'],
                    'factors': priority_score['factors'],
                    'priority_level': self._get_priority_level(priority_score['total_score'])
                })
            
            # Sort by priority score
            priority_results['priority_scores'].sort(key=lambda x: x['score'], reverse=True)
            
            # Create ranking
            priority_results['ranking'] = [
                {
                    'rank': i + 1,
                    'vulnerability_id': item['vulnerability_id'],
                    'score': item['score'],
                    'priority_level': item['priority_level']
                }
                for i, item in enumerate(priority_results['priority_scores'])
            ]
            
            # Analyze priority factors
            priority_results['factors'] = self._analyze_priority_factors(priority_results['priority_scores'])
            
            # Generate recommendations
            priority_results['recommendations'] = self._generate_priority_recommendations(
                priority_results['priority_scores']
            )
            
        except Exception as e:
            self.logger.error(f"Error calculating priorities: {e}")
        
        return priority_results

    def _calculate_priority_score(self, vulnerability: Dict) -> Dict:
        """Calculate comprehensive priority score"""
        factors = {}
        
        # Base severity score
        severity = vulnerability.get('severity', '').lower()
        severity_scores = {'low': 0.2, 'medium': 0.4, 'high': 0.7, 'critical': 1.0}
        factors['severity'] = severity_scores.get(severity, 0.3)
        
        # Exploitability score
        vuln_type = vulnerability.get('type', '').lower()
        exploitability_scores = {
            'rce': 0.95, 'sql_injection': 0.9, 'command_injection': 0.9,
            'file_upload': 0.85, 'xxe': 0.8, 'ssrf': 0.75,
            'xss': 0.7, 'idor': 0.65, 'csrf': 0.6, 'lfi': 0.6
        }
        factors['exploitability'] = exploitability_scores.get(vuln_type, 0.5)
        
        # Impact score
        url = vulnerability.get('url', '') or vulnerability.get('endpoint', '')
        impact_indicators = ['admin', 'api', 'login', 'user', 'payment', 'upload']
        impact_score = 0.3
        for indicator in impact_indicators:
            if indicator in url.lower():
                impact_score += 0.1
        factors['impact'] = min(impact_score, 1.0)
        
        # Accessibility score (how easy to reach)
        accessibility_score = 0.5
        if 'public' in url.lower() or url.count('/') <= 3:
            accessibility_score += 0.3
        if vulnerability.get('authentication_required', False):
            accessibility_score -= 0.2
        factors['accessibility'] = max(0.1, min(accessibility_score, 1.0))
        
        # Evidence quality score
        evidence_score = 0.3
        if vulnerability.get('proof_of_concept'):
            evidence_score += 0.3
        if vulnerability.get('payload'):
            evidence_score += 0.2
        if vulnerability.get('response_evidence'):
            evidence_score += 0.2
        factors['evidence_quality'] = min(evidence_score, 1.0)
        
        # Business context score
        business_score = 0.5
        business_indicators = ['payment', 'billing', 'account', 'profile', 'admin', 'api']
        for indicator in business_indicators:
            if indicator in url.lower():
                business_score += 0.1
        factors['business_context'] = min(business_score, 1.0)
        
        # Calculate weighted total score
        weights = {
            'severity': 0.25,
            'exploitability': 0.20,
            'impact': 0.20,
            'accessibility': 0.15,
            'evidence_quality': 0.10,
            'business_context': 0.10
        }
        
        total_score = sum(factors[factor] * weights[factor] for factor in factors)
        
        return {
            'total_score': total_score,
            'factors': factors
        }

    def _get_priority_level(self, score: float) -> str:
        """Get priority level from score"""
        if score >= 0.8:
            return 'Critical'
        elif score >= 0.6:
            return 'High'
        elif score >= 0.4:
            return 'Medium'
        else:
            return 'Low'

    def _analyze_priority_factors(self, priority_scores: List[Dict]) -> Dict:
        """Analyze priority factors across all vulnerabilities"""
        if not priority_scores:
            return {}
        
        factor_analysis = {}
        
        # Calculate average factor scores
        all_factors = defaultdict(list)
        for item in priority_scores:
            for factor, score in item['factors'].items():
                all_factors[factor].append(score)
        
        for factor, scores in all_factors.items():
            factor_analysis[factor] = {
                'average': sum(scores) / len(scores),
                'max': max(scores),
                'min': min(scores),
                'impact_on_priority': self._calculate_factor_impact(factor, scores, priority_scores)
            }
        
        return factor_analysis

    def _calculate_factor_impact(self, factor: str, factor_scores: List[float], priority_scores: List[Dict]) -> float:
        """Calculate how much a factor impacts overall priority"""
        # Simple correlation calculation
        total_scores = [item['score'] for item in priority_scores]
        
        if len(factor_scores) != len(total_scores):
            return 0.0
        
        # Calculate correlation coefficient
        mean_factor = sum(factor_scores) / len(factor_scores)
        mean_total = sum(total_scores) / len(total_scores)
        
        numerator = sum((f - mean_factor) * (t - mean_total) for f, t in zip(factor_scores, total_scores))
        denominator_f = sum((f - mean_factor) ** 2 for f in factor_scores)
        denominator_t = sum((t - mean_total) ** 2 for t in total_scores)
        
        if denominator_f == 0 or denominator_t == 0:
            return 0.0
        
        correlation = numerator / (math.sqrt(denominator_f) * math.sqrt(denominator_t))
        return abs(correlation)

    def _generate_priority_recommendations(self, priority_scores: List[Dict]) -> List[str]:
        """Generate priority-based recommendations"""
        recommendations = []
        
        if not priority_scores:
            return ["No vulnerabilities to prioritize"]
        
        # Critical priority recommendations
        critical_vulns = [v for v in priority_scores if v['priority_level'] == 'Critical']
        if critical_vulns:
            recommendations.append(
                f"IMMEDIATE ACTION: {len(critical_vulns)} critical priority vulnerabilities require "
                "immediate attention within 24-48 hours."
            )
        
        # High priority recommendations
        high_vulns = [v for v in priority_scores if v['priority_level'] == 'High']
        if high_vulns:
            recommendations.append(
                f"HIGH PRIORITY: {len(high_vulns)} high priority vulnerabilities should be "
                "addressed within 1-2 weeks."
            )
        
        # Top vulnerability recommendation
        if priority_scores:
            top_vuln = priority_scores[0]
            recommendations.append(
                f"TOP PRIORITY: Vulnerability {top_vuln['vulnerability_id']} "
                f"(Score: {top_vuln['score']:.2f}) should be addressed first."
            )
        
        return recommendations

    async def detect_false_positives(self, vulnerabilities: List[Dict]) -> Dict:
        """Detect false positives using ML"""
        self.logger.info("Detecting false positives")
        
        fp_results = {
            'false_positive_predictions': [],
            'confidence_scores': [],
            'patterns': [],
            'recommendations': []
        }
        
        try:
            # Extract features for false positive detection
            features = self._extract_fp_features(vulnerabilities)
            
            if not features.size:
                return fp_results
            
            # Use anomaly detection if available
            if SKLEARN_AVAILABLE and hasattr(self.anomaly_detector, 'decision_function'):
                anomaly_scores = self.anomaly_detector.decision_function(features)
                predictions = self.anomaly_detector.predict(features)
                
                for i, (vuln, score, pred) in enumerate(zip(vulnerabilities, anomaly_scores, predictions)):
                    is_fp = pred == -1  # Anomaly detection: -1 = anomaly (potential FP)
                    confidence = abs(score)
                    
                    fp_results['false_positive_predictions'].append({
                        'vulnerability_id': vuln.get('id', i),
                        'is_false_positive': is_fp,
                        'confidence': confidence,
                        'anomaly_score': score
                    })
            
            # Rule-based false positive detection
            for i, vuln in enumerate(vulnerabilities):
                rule_based_fp = self._rule_based_fp_detection(vuln)
                
                if i < len(fp_results['false_positive_predictions']):
                    fp_results['false_positive_predictions'][i]['rule_based_fp'] = rule_based_fp
                else:
                    fp_results['false_positive_predictions'].append({
                        'vulnerability_id': vuln.get('id', i),
                        'rule_based_fp': rule_based_fp,
                        'confidence': 0.7 if rule_based_fp else 0.3
                    })
            
            # Identify common false positive patterns
            fp_results['patterns'] = self._identify_fp_patterns(vulnerabilities, fp_results['false_positive_predictions'])
            
            # Generate recommendations
            fp_results['recommendations'] = self._generate_fp_recommendations(fp_results)
            
        except Exception as e:
            self.logger.error(f"Error detecting false positives: {e}")
        
        return fp_results

    def _extract_fp_features(self, vulnerabilities: List[Dict]) -> np.ndarray:
        """Extract features for false positive detection"""
        features = []
        
        for vuln in vulnerabilities:
            feature_vector = []
            
            # Response characteristics
            status_code = vuln.get('status_code', 0)
            response_size = vuln.get('response_size', 0)
            response_time = vuln.get('response_time', 0)
            
            feature_vector.extend([status_code, response_size, response_time])
            
            # Payload characteristics
            payload = vuln.get('payload', '') or vuln.get('proof_of_concept', '')
            feature_vector.extend([
                len(payload),
                payload.count(' '),
                payload.count('<'),
                payload.count('>'),
                payload.count("'"),
                payload.count('"')
            ])
            
            # URL characteristics
            url = vuln.get('url', '') or vuln.get('endpoint', '')
            feature_vector.extend([
                len(url),
                url.count('/'),
                url.count('?'),
                url.count('='),
                1 if 'test' in url.lower() else 0,
                1 if 'example' in url.lower() else 0
            ])
            
            # Evidence quality indicators
            has_poc = 1 if vuln.get('proof_of_concept') else 0
            has_payload = 1 if vuln.get('payload') else 0
            has_response = 1 if vuln.get('response_evidence') else 0
            
            feature_vector.extend([has_poc, has_payload, has_response])
            
            # Pad to fixed size
            target_size = 20
            if len(feature_vector) < target_size:
                feature_vector.extend([0] * (target_size - len(feature_vector)))
            else:
                feature_vector = feature_vector[:target_size]
            
            features.append(feature_vector)
        
        return np.array(features) if features else np.array([])

    def _rule_based_fp_detection(self, vulnerability: Dict) -> bool:
        """Rule-based false positive detection"""
        # Common false positive indicators
        fp_indicators = [
            # Generic error messages
            lambda v: 'error' in (v.get('response_content', '') or '').lower() and 
                     'generic' in (v.get('response_content', '') or '').lower(),
            
            # Test/example URLs
            lambda v: any(test_word in (v.get('url', '') or '').lower() 
                         for test_word in ['test', 'example', 'demo', 'sample']),
            
            # Very short responses
            lambda v: v.get('response_size', 0) < 100,
            
            # Suspicious timing (too fast or too slow)
            lambda v: v.get('response_time', 0) < 0.01 or v.get('response_time', 0) > 30,
            
            # Missing critical evidence
            lambda v: not v.get('proof_of_concept') and not v.get('payload'),
            
            # Common false positive status codes
            lambda v: v.get('status_code', 0) in [404, 403, 500] and 
                     v.get('severity', '').lower() in ['high', 'critical']
        ]
        
        # Count positive indicators
        positive_indicators = sum(1 for indicator in fp_indicators if indicator(vulnerability))
        
        # Consider it a false positive if multiple indicators are present
        return positive_indicators >= 2

    def _identify_fp_patterns(self, vulnerabilities: List[Dict], fp_predictions: List[Dict]) -> List[Dict]:
        """Identify common false positive patterns"""
        patterns = []
        
        # Group potential false positives
        potential_fps = [
            vuln for i, vuln in enumerate(vulnerabilities)
            if i < len(fp_predictions) and (
                fp_predictions[i].get('is_false_positive', False) or
                fp_predictions[i].get('rule_based_fp', False)
            )
        ]
        
        if not potential_fps:
            return patterns
        
        # Analyze common characteristics
        common_status_codes = Counter(vuln.get('status_code', 0) for vuln in potential_fps)
        common_types = Counter(vuln.get('type', 'unknown') for vuln in potential_fps)
        common_urls = Counter(vuln.get('url', '') or vuln.get('endpoint', '') for vuln in potential_fps)
        
        # Create pattern descriptions
        if common_status_codes.most_common(1):
            most_common_status = common_status_codes.most_common(1)[0]
            if most_common_status[1] > 1:
                patterns.append({
                    'type': 'status_code_pattern',
                    'pattern': f"Status code {most_common_status[0]}",
                    'frequency': most_common_status[1],
                    'description': f"Multiple vulnerabilities with status code {most_common_status[0]} may be false positives"
                })
        
        if common_types.most_common(1):
            most_common_type = common_types.most_common(1)[0]
            if most_common_type[1] > 1:
                patterns.append({
                    'type': 'vulnerability_type_pattern',
                    'pattern': most_common_type[0],
                    'frequency': most_common_type[1],
                    'description': f"Multiple {most_common_type[0]} vulnerabilities may be false positives"
                })
        
        return patterns

    def _generate_fp_recommendations(self, fp_results: Dict) -> List[str]:
        """Generate false positive recommendations"""
        recommendations = []
        
        fp_count = sum(1 for pred in fp_results['false_positive_predictions'] 
                      if pred.get('is_false_positive', False) or pred.get('rule_based_fp', False))
        
        if fp_count > 0:
            recommendations.append(
                f"REVIEW REQUIRED: {fp_count} potential false positives detected. "
                "Manual verification recommended before remediation efforts."
            )
        
        # Pattern-based recommendations
        for pattern in fp_results.get('patterns', []):
            recommendations.append(
                f"Pattern Alert: {pattern['description']} "
                f"(Frequency: {pattern['frequency']})"
            )
        
        if not recommendations:
            recommendations.append("No significant false positive patterns detected.")
        
        return recommendations

    async def recognize_patterns(self, vulnerabilities: List[Dict]) -> Dict:
        """Recognize patterns in vulnerabilities"""
        self.logger.info("Recognizing vulnerability patterns")
        
        pattern_results = {
            'attack_patterns': [],
            'target_patterns': [],
            'temporal_patterns': [],
            'similarity_clusters': [],
            'recommendations': []
        }
        
        try:
            # Attack pattern recognition
            pattern_results['attack_patterns'] = self._recognize_attack_patterns(vulnerabilities)
            
            # Target pattern recognition
            pattern_results['target_patterns'] = self._recognize_target_patterns(vulnerabilities)
            
            # Temporal pattern recognition
            pattern_results['temporal_patterns'] = self._recognize_temporal_patterns(vulnerabilities)
            
            # Similarity clustering
            pattern_results['similarity_clusters'] = self._perform_similarity_clustering(vulnerabilities)
            
            # Generate pattern-based recommendations
            pattern_results['recommendations'] = self._generate_pattern_recommendations(pattern_results)
            
        except Exception as e:
            self.logger.error(f"Error recognizing patterns: {e}")
        
        return pattern_results

    def _recognize_attack_patterns(self, vulnerabilities: List[Dict]) -> List[Dict]:
        """Recognize common attack patterns"""
        patterns = []
        
        # Group by attack type
        type_groups = defaultdict(list)
        for vuln in vulnerabilities:
            vuln_type = vuln.get('type', 'unknown').lower()
            type_groups[vuln_type].append(vuln)
        
        # Analyze each type group
        for vuln_type, vulns in type_groups.items():
            if len(vulns) > 1:
                # Look for payload patterns
                payloads = [v.get('payload', '') or v.get('proof_of_concept', '') for v in vulns]
                common_substrings = self._find_common_substrings(payloads)
                
                if common_substrings:
                    patterns.append({
                        'type': 'attack_pattern',
                        'vulnerability_type': vuln_type,
                        'count': len(vulns),
                        'common_elements': common_substrings,
                        'description': f"Common {vuln_type} attack pattern detected across {len(vulns)} vulnerabilities"
                    })
        
        return patterns

    def _recognize_target_patterns(self, vulnerabilities: List[Dict]) -> List[Dict]:
        """Recognize target-specific patterns"""
        patterns = []
        
        # Group by URL patterns
        url_patterns = defaultdict(list)
        for vuln in vulnerabilities:
            url = vuln.get('url', '') or vuln.get('endpoint', '')
            # Extract URL pattern (remove specific IDs and values)
            pattern = re.sub(r'/\d+', '/{id}', url)
            pattern = re.sub(r'=\w+', '={value}', pattern)
            url_patterns[pattern].append(vuln)
        
        # Identify significant patterns
        for pattern, vulns in url_patterns.items():
            if len(vulns) > 1:
                severity_distribution = Counter(v.get('severity', 'unknown') for v in vulns)
                
                patterns.append({
                    'type': 'target_pattern',
                    'url_pattern': pattern,
                    'count': len(vulns),
                    'severity_distribution': dict(severity_distribution),
                    'description': f"Multiple vulnerabilities found in URL pattern: {pattern}"
                })
        
        return patterns

    def _recognize_temporal_patterns(self, vulnerabilities: List[Dict]) -> List[Dict]:
        """Recognize temporal patterns in vulnerability discovery"""
        patterns = []
        
        # Extract timestamps
        timestamps = []
        for vuln in vulnerabilities:
            timestamp_str = vuln.get('timestamp') or vuln.get('discovered_at')
            if timestamp_str:
                try:
                    timestamp = datetime.fromisoformat(timestamp_str.replace('Z', '+00:00'))
                    timestamps.append((timestamp, vuln))
                except:
                    continue
        
        if len(timestamps) < 2:
            return patterns
        
        # Sort by timestamp
        timestamps.sort(key=lambda x: x[0])
        
        # Analyze discovery rate
        time_diffs = []
        for i in range(1, len(timestamps)):
            diff = (timestamps[i][0] - timestamps[i-1][0]).total_seconds()
            time_diffs.append(diff)
        
        if time_diffs:
            avg_interval = sum(time_diffs) / len(time_diffs)
            
            patterns.append({
                'type': 'temporal_pattern',
                'discovery_rate': len(vulnerabilities) / (max(time_diffs) / 3600) if time_diffs else 0,  # per hour
                'average_interval': avg_interval,
                'total_timespan': max(time_diffs) if time_diffs else 0,
                'description': f"Vulnerabilities discovered over {max(time_diffs)/3600:.1f} hours with average interval of {avg_interval/60:.1f} minutes"
            })
        
        return patterns

    def _perform_similarity_clustering(self, vulnerabilities: List[Dict]) -> List[Dict]:
        """Perform similarity-based clustering"""
        clusters = []
        
        if not SKLEARN_AVAILABLE or len(vulnerabilities) < 2:
            return clusters
        
        try:
            # Extract features for clustering
            features = self._extract_vulnerability_features(vulnerabilities)
            
            if features.size == 0:
                return clusters
            
            # Perform clustering
            n_clusters = min(5, len(vulnerabilities))
            kmeans = KMeans(n_clusters=n_clusters, random_state=42)
            cluster_labels = kmeans.fit_predict(features)
            
            # Group vulnerabilities by cluster
            cluster_groups = defaultdict(list)
            for i, label in enumerate(cluster_labels):
                cluster_groups[label].append(vulnerabilities[i])
            
            # Analyze each cluster
            for cluster_id, cluster_vulns in cluster_groups.items():
                if len(cluster_vulns) > 1:
                    # Analyze cluster characteristics
                    types = Counter(v.get('type', 'unknown') for v in cluster_vulns)
                    severities = Counter(v.get('severity', 'unknown') for v in cluster_vulns)
                    
                    clusters.append({
                        'cluster_id': cluster_id,
                        'size': len(cluster_vulns),
                        'vulnerability_types': dict(types),
                        'severity_distribution': dict(severities),
                        'description': f"Cluster {cluster_id}: {len(cluster_vulns)} similar vulnerabilities"
                    })
            
        except Exception as e:
            self.logger.error(f"Error in similarity clustering: {e}")
        
        return clusters

    def _find_common_substrings(self, strings: List[str], min_length: int = 3) -> List[str]:
        """Find common substrings in a list of strings"""
        if not strings or len(strings) < 2:
            return []
        
        common_substrings = []
        
        # Find substrings that appear in multiple strings
        substring_counts = defaultdict(int)
        
        for string in strings:
            string = string.lower()
            # Generate all substrings of minimum length
            for i in range(len(string) - min_length + 1):
                for j in range(i + min_length, len(string) + 1):
                    substring = string[i:j]
                    if len(substring) >= min_length:
                        substring_counts[substring] += 1
        
        # Filter substrings that appear in multiple strings
        threshold = max(2, len(strings) // 2)
        common_substrings = [
            substring for substring, count in substring_counts.items()
            if count >= threshold and len(substring.strip()) >= min_length
        ]
        
        # Sort by frequency and length
        common_substrings.sort(key=lambda x: (substring_counts[x], len(x)), reverse=True)
        
        return common_substrings[:10]  # Return top 10

    def _generate_pattern_recommendations(self, pattern_results: Dict) -> List[str]:
        """Generate pattern-based recommendations"""
        recommendations = []
        
        # Attack pattern recommendations
        attack_patterns = pattern_results.get('attack_patterns', [])
        if attack_patterns:
            recommendations.append(
                f"PATTERN ALERT: {len(attack_patterns)} attack patterns detected. "
                "Consider implementing pattern-based detection and blocking."
            )
        
        # Target pattern recommendations
        target_patterns = pattern_results.get('target_patterns', [])
        if target_patterns:
            high_risk_patterns = [p for p in target_patterns if p['count'] >= 3]
            if high_risk_patterns:
                recommendations.append(
                    f"TARGET FOCUS: {len(high_risk_patterns)} URL patterns with multiple vulnerabilities. "
                    "Prioritize security review of these endpoints."
                )
        
        # Clustering recommendations
        clusters = pattern_results.get('similarity_clusters', [])
        if clusters:
            large_clusters = [c for c in clusters if c['size'] >= 3]
            if large_clusters:
                recommendations.append(
                    f"SYSTEMATIC ISSUES: {len(large_clusters)} clusters of similar vulnerabilities detected. "
                    "May indicate systematic security weaknesses requiring architectural review."
                )
        
        if not recommendations:
            recommendations.append("No significant patterns detected requiring immediate attention.")
        
        return recommendations

    async def generate_intelligent_recommendations(self, vulnerabilities: List[Dict]) -> Dict:
        """Generate intelligent recommendations"""
        self.logger.info("Generating intelligent recommendations")
        
        recommendations = {
            'immediate_actions': [],
            'strategic_recommendations': [],
            'technical_recommendations': [],
            'process_recommendations': [],
            'tool_recommendations': []
        }
        
        try:
            # Analyze vulnerability landscape
            vuln_analysis = self._analyze_vulnerability_landscape(vulnerabilities)
            
            # Generate immediate actions
            recommendations['immediate_actions'] = self._generate_immediate_actions(vuln_analysis)
            
            # Generate strategic recommendations
            recommendations['strategic_recommendations'] = self._generate_strategic_recommendations(vuln_analysis)
            
            # Generate technical recommendations
            recommendations['technical_recommendations'] = self._generate_technical_recommendations(vuln_analysis)
            
            # Generate process recommendations
            recommendations['process_recommendations'] = self._generate_process_recommendations(vuln_analysis)
            
            # Generate tool recommendations
            recommendations['tool_recommendations'] = self._generate_tool_recommendations(vuln_analysis)
            
        except Exception as e:
            self.logger.error(f"Error generating recommendations: {e}")
        
        return recommendations

    def _analyze_vulnerability_landscape(self, vulnerabilities: List[Dict]) -> Dict:
        """Analyze the overall vulnerability landscape"""
        analysis = {
            'total_count': len(vulnerabilities),
            'severity_distribution': Counter(v.get('severity', 'unknown').lower() for v in vulnerabilities),
            'type_distribution': Counter(v.get('type', 'unknown').lower() for v in vulnerabilities),
            'target_distribution': {},
            'critical_areas': [],
            'trends': {}
        }
        
        # Analyze target distribution
        targets = defaultdict(int)
        for vuln in vulnerabilities:
            url = vuln.get('url', '') or vuln.get('endpoint', '')
            if url:
                domain = self._extract_domain(url)
                targets[domain] += 1
        analysis['target_distribution'] = dict(targets)
        
        # Identify critical areas
        critical_vulns = [v for v in vulnerabilities if v.get('severity', '').lower() == 'critical']
        high_vulns = [v for v in vulnerabilities if v.get('severity', '').lower() == 'high']
        
        if critical_vulns:
            analysis['critical_areas'].append(f"{len(critical_vulns)} critical vulnerabilities")
        if high_vulns:
            analysis['critical_areas'].append(f"{len(high_vulns)} high severity vulnerabilities")
        
        # Most common vulnerability types
        top_types = analysis['type_distribution'].most_common(3)
        for vuln_type, count in top_types:
            if count > 1:
                analysis['critical_areas'].append(f"{count} {vuln_type} vulnerabilities")
        
        return analysis

    def _extract_domain(self, url: str) -> str:
        """Extract domain from URL"""
        try:
            from urllib.parse import urlparse
            return urlparse(url).netloc
        except:
            return 'unknown'

    def _generate_immediate_actions(self, analysis: Dict) -> List[str]:
        """Generate immediate action recommendations"""
        actions = []
        
        # Critical vulnerability actions
        critical_count = analysis['severity_distribution'].get('critical', 0)
        if critical_count > 0:
            actions.append(
                f"URGENT: Address {critical_count} critical vulnerabilities within 24-48 hours. "
                "These pose immediate risk to system security."
            )
        
        # High severity actions
        high_count = analysis['severity_distribution'].get('high', 0)
        if high_count > 0:
            actions.append(
                f"HIGH PRIORITY: Plan remediation for {high_count} high severity vulnerabilities "
                "within 1-2 weeks."
            )
        
        # Type-specific actions
        type_dist = analysis['type_distribution']
        
        if type_dist.get('rce', 0) > 0:
            actions.append(
                "CRITICAL: Remote Code Execution vulnerabilities detected. "
                "Implement immediate access controls and monitoring."
            )
        
        if type_dist.get('sql_injection', 0) > 0:
            actions.append(
                "DATABASE SECURITY: SQL injection vulnerabilities found. "
                "Review database permissions and implement parameterized queries."
            )
        
        if type_dist.get('xss', 0) > 2:
            actions.append(
                f"INPUT VALIDATION: {type_dist['xss']} XSS vulnerabilities indicate "
                "systematic input validation issues. Implement comprehensive output encoding."
            )
        
        return actions

    def _generate_strategic_recommendations(self, analysis: Dict) -> List[str]:
        """Generate strategic recommendations"""
        recommendations = []
        
        total_vulns = analysis['total_count']
        
        if total_vulns > 20:
            recommendations.append(
                "SECURITY PROGRAM: High vulnerability count indicates need for "
                "comprehensive security program including secure development lifecycle."
            )
        
        if total_vulns > 10:
            recommendations.append(
                "REGULAR TESTING: Implement regular penetration testing and "
                "vulnerability assessments (quarterly recommended)."
            )
        
        # Type diversity analysis
        unique_types = len(analysis['type_distribution'])
        if unique_types > 5:
            recommendations.append(
                "DEFENSE IN DEPTH: Multiple vulnerability types detected. "
                "Implement layered security controls and comprehensive monitoring."
            )
        
        # Target analysis
        if len(analysis['target_distribution']) > 1:
            recommendations.append(
                "ASSET INVENTORY: Multiple targets affected. "
                "Maintain comprehensive asset inventory and security baseline."
            )
        
        return recommendations

    def _generate_technical_recommendations(self, analysis: Dict) -> List[str]:
        """Generate technical recommendations"""
        recommendations = []
        
        type_dist = analysis['type_distribution']
        
        # Web application security
        web_vulns = ['xss', 'sql_injection', 'csrf', 'idor']
        web_count = sum(type_dist.get(vuln_type, 0) for vuln_type in web_vulns)
        
        if web_count > 0:
            recommendations.extend([
                "WEB APPLICATION FIREWALL: Deploy WAF to filter malicious requests",
                "CONTENT SECURITY POLICY: Implement CSP headers to prevent XSS",
                "INPUT VALIDATION: Implement comprehensive server-side input validation",
                "OUTPUT ENCODING: Use context-appropriate output encoding"
            ])
        
        # Infrastructure security
        infra_vulns = ['rce', 'command_injection', 'file_upload']
        infra_count = sum(type_dist.get(vuln_type, 0) for vuln_type in infra_vulns)
        
        if infra_count > 0:
            recommendations.extend([
                "SYSTEM HARDENING: Implement OS and application hardening",
                "NETWORK SEGMENTATION: Isolate critical systems",
                "MONITORING: Deploy comprehensive security monitoring and logging"
            ])
        
        # API security
        if type_dist.get('idor', 0) > 0 or 'api' in str(analysis.get('target_distribution', {})):
            recommendations.extend([
                "API SECURITY: Implement proper authentication and authorization",
                "RATE LIMITING: Deploy API rate limiting and throttling",
                "API GATEWAY: Consider API gateway for centralized security controls"
            ])
        
        return recommendations

    def _generate_process_recommendations(self, analysis: Dict) -> List[str]:
        """Generate process recommendations"""
        recommendations = []
        
        total_vulns = analysis['total_count']
        
        if total_vulns > 15:
            recommendations.extend([
                "SECURE SDLC: Implement secure software development lifecycle",
                "CODE REVIEW: Mandatory security-focused code reviews",
                "SECURITY TRAINING: Regular security training for development teams"
            ])
        
        if total_vulns > 5:
            recommendations.extend([
                "VULNERABILITY MANAGEMENT: Establish formal vulnerability management process",
                "INCIDENT RESPONSE: Develop and test incident response procedures",
                "SECURITY METRICS: Implement security metrics and KPIs"
            ])
        
        # Always recommend
        recommendations.extend([
            "CONTINUOUS MONITORING: Implement continuous security monitoring",
            "REGULAR ASSESSMENTS: Schedule regular security assessments",
            "PATCH MANAGEMENT: Establish systematic patch management process"
        ])
        
        return recommendations

    def _generate_tool_recommendations(self, analysis: Dict) -> List[str]:
        """Generate tool recommendations"""
        recommendations = []
        
        type_dist = analysis['type_distribution']
        
        # Static analysis tools
        if type_dist.get('xss', 0) > 0 or type_dist.get('sql_injection', 0) > 0:
            recommendations.append(
                "STATIC ANALYSIS: Integrate SAST tools into development pipeline"
            )
        
        # Dynamic analysis tools
        if analysis['total_count'] > 10:
            recommendations.append(
                "DYNAMIC ANALYSIS: Implement DAST tools for runtime testing"
            )
        
        # Dependency scanning
        recommendations.append(
            "DEPENDENCY SCANNING: Use SCA tools to identify vulnerable dependencies"
        )
        
        # Infrastructure scanning
        recommendations.append(
            "INFRASTRUCTURE SCANNING: Regular vulnerability scanning of infrastructure"
        )
        
        # Monitoring tools
        if type_dist.get('rce', 0) > 0 or type_dist.get('command_injection', 0) > 0:
            recommendations.extend([
                "SIEM/SOAR: Deploy Security Information and Event Management",
                "EDR: Implement Endpoint Detection and Response solutions"
            ])
        
        return recommendations

    async def assess_risk_levels(self, vulnerabilities: List[Dict]) -> Dict:
        """Assess comprehensive risk levels"""
        self.logger.info("Assessing risk levels")
        
        risk_assessment = {
            'overall_risk': 'Low',
            'risk_score': 0.0,
            'risk_factors': {},
            'risk_breakdown': {},
            'mitigation_urgency': {},
            'business_impact': {}
        }
        
        try:
            # Calculate individual risk scores
            individual_risks = []
            for vuln in vulnerabilities:
                risk_score = self._calculate_individual_risk(vuln)
                individual_risks.append(risk_score)
            
            if not individual_risks:
                return risk_assessment
            
            # Calculate overall risk
            risk_assessment['risk_score'] = self._calculate_overall_risk(individual_risks)
            risk_assessment['overall_risk'] = self._get_risk_level(risk_assessment['risk_score'])
            
            # Analyze risk factors
            risk_assessment['risk_factors'] = self._analyze_risk_factors(vulnerabilities)
            
            # Risk breakdown by category
            risk_assessment['risk_breakdown'] = self._calculate_risk_breakdown(vulnerabilities)
            
            # Mitigation urgency
            risk_assessment['mitigation_urgency'] = self._assess_mitigation_urgency(vulnerabilities)
            
            # Business impact assessment
            risk_assessment['business_impact'] = self._assess_business_impact(vulnerabilities)
            
        except Exception as e:
            self.logger.error(f"Error assessing risk levels: {e}")
        
        return risk_assessment

    def _calculate_individual_risk(self, vulnerability: Dict) -> float:
        """Calculate risk score for individual vulnerability"""
        # Base severity score
        severity = vulnerability.get('severity', '').lower()
        severity_scores = {'low': 0.2, 'medium': 0.4, 'high': 0.7, 'critical': 1.0}
        base_score = severity_scores.get(severity, 0.3)
        
        # Exploitability factor
        vuln_type = vulnerability.get('type', '').lower()
        exploitability = self.knowledge_base['vulnerability_types'].get(vuln_type, {}).get('exploitability', 0.5)
        
        # Impact factor
        url = vulnerability.get('url', '') or vulnerability.get('endpoint', '')
        impact_multiplier = 1.0
        
        # High-impact indicators
        high_impact_indicators = ['admin', 'api', 'payment', 'user', 'login', 'upload']
        for indicator in high_impact_indicators:
            if indicator in url.lower():
                impact_multiplier += 0.2
        
        # Accessibility factor
        accessibility = 1.0
        if vulnerability.get('authentication_required', False):
            accessibility *= 0.7
        
        # Calculate final risk score
        risk_score = base_score * exploitability * min(impact_multiplier, 2.0) * accessibility
        
        return min(risk_score, 1.0)

    def _calculate_overall_risk(self, individual_risks: List[float]) -> float:
        """Calculate overall risk score"""
        if not individual_risks:
            return 0.0
        
        # Use weighted average with emphasis on highest risks
        sorted_risks = sorted(individual_risks, reverse=True)
        
        # Weight the top risks more heavily
        weights = []
        for i in range(len(sorted_risks)):
            weight = 1.0 / (i + 1)  # Decreasing weight
            weights.append(weight)
        
        # Normalize weights
        total_weight = sum(weights)
        normalized_weights = [w / total_weight for w in weights]
        
        # Calculate weighted average
        overall_risk = sum(risk * weight for risk, weight in zip(sorted_risks, normalized_weights))
        
        return min(overall_risk, 1.0)

    def _analyze_risk_factors(self, vulnerabilities: List[Dict]) -> Dict:
        """Analyze contributing risk factors"""
        factors = {
            'vulnerability_count': len(vulnerabilities),
            'critical_count': sum(1 for v in vulnerabilities if v.get('severity', '').lower() == 'critical'),
            'high_count': sum(1 for v in vulnerabilities if v.get('severity', '').lower() == 'high'),
            'exploitable_count': 0,
            'public_facing_count': 0,
            'authenticated_count': 0
        }
        
        # Count exploitable vulnerabilities
        high_exploitability_types = ['rce', 'sql_injection', 'command_injection']
        factors['exploitable_count'] = sum(
            1 for v in vulnerabilities
            if any(vuln_type in v.get('type', '').lower() for vuln_type in high_exploitability_types)
        )
        
        # Count public-facing vulnerabilities
        factors['public_facing_count'] = sum(
            1 for v in vulnerabilities
            if not v.get('authentication_required', False)
        )
        
        # Count authenticated vulnerabilities
        factors['authenticated_count'] = sum(
            1 for v in vulnerabilities
            if v.get('authentication_required', False)
        )
        
        return factors

    def _calculate_risk_breakdown(self, vulnerabilities: List[Dict]) -> Dict:
        """Calculate risk breakdown by category"""
        breakdown = {
            'by_severity': defaultdict(int),
            'by_type': defaultdict(int),
            'by_target': defaultdict(int)
        }
        
        for vuln in vulnerabilities:
            # By severity
            severity = vuln.get('severity', 'unknown').lower()
            breakdown['by_severity'][severity] += 1
            
            # By type
            vuln_type = vuln.get('type', 'unknown').lower()
            breakdown['by_type'][vuln_type] += 1
            
            # By target
            url = vuln.get('url', '') or vuln.get('endpoint', '')
            domain = self._extract_domain(url)
            breakdown['by_target'][domain] += 1
        
        # Convert to regular dicts
        return {
            'by_severity': dict(breakdown['by_severity']),
            'by_type': dict(breakdown['by_type']),
            'by_target': dict(breakdown['by_target'])
        }

    def _assess_mitigation_urgency(self, vulnerabilities: List[Dict]) -> Dict:
        """Assess mitigation urgency"""
        urgency = {
            'immediate': [],  # Within 24 hours
            'urgent': [],     # Within 1 week
            'high': [],       # Within 1 month
            'medium': [],     # Within 3 months
            'low': []         # As resources allow
        }
        
        for vuln in vulnerabilities:
            severity = vuln.get('severity', '').lower()
            vuln_type = vuln.get('type', '').lower()
            
            # Immediate (Critical RCE, SQL injection)
            if severity == 'critical' and vuln_type in ['rce', 'sql_injection', 'command_injection']:
                urgency['immediate'].append(vuln.get('id', 'unknown'))
            
            # Urgent (Critical or High RCE/SQLi)
            elif severity in ['critical', 'high'] and vuln_type in ['rce', 'sql_injection', 'command_injection']:
                urgency['urgent'].append(vuln.get('id', 'unknown'))
            
            # High (Critical any type, High exploitable)
            elif severity == 'critical' or (severity == 'high' and vuln_type in ['xss', 'idor', 'ssrf']):
                urgency['high'].append(vuln.get('id', 'unknown'))
            
            # Medium (High any type, Medium critical types)
            elif severity == 'high' or (severity == 'medium' and vuln_type in ['rce', 'sql_injection']):
                urgency['medium'].append(vuln.get('id', 'unknown'))
            
            # Low (everything else)
            else:
                urgency['low'].append(vuln.get('id', 'unknown'))
        
        return urgency

    def _assess_business_impact(self, vulnerabilities: List[Dict]) -> Dict:
        """Assess business impact"""
        impact = {
            'financial_risk': 'Medium',
            'reputation_risk': 'Medium',
            'operational_risk': 'Medium',
            'compliance_risk': 'Medium',
            'data_breach_risk': 'Medium'
        }
        
        # Analyze vulnerability types for business impact
        vuln_types = [v.get('type', '').lower() for v in vulnerabilities]
        severities = [v.get('severity', '').lower() for v in vulnerabilities]
        
        # High-impact vulnerability types
        high_impact_types = ['rce', 'sql_injection', 'command_injection']
        data_risk_types = ['sql_injection', 'idor', 'file_upload']
        
        # Financial risk
        if any(vtype in high_impact_types for vtype in vuln_types) and 'critical' in severities:
            impact['financial_risk'] = 'High'
        elif any(vtype in high_impact_types for vtype in vuln_types):
            impact['financial_risk'] = 'Medium'
        
        # Reputation risk
        if 'critical' in severities and len(vulnerabilities) > 10:
            impact['reputation_risk'] = 'High'
        elif 'critical' in severities or len(vulnerabilities) > 20:
            impact['reputation_risk'] = 'Medium'
        
        # Data breach risk
        if any(vtype in data_risk_types for vtype in vuln_types):
            impact['data_breach_risk'] = 'High' if 'critical' in severities else 'Medium'
        
        # Operational risk
        if any(vtype == 'rce' for vtype in vuln_types):
            impact['operational_risk'] = 'High'
        elif len(vulnerabilities) > 15:
            impact['operational_risk'] = 'Medium'
        
        # Compliance risk
        if any(vtype in data_risk_types for vtype in vuln_types) and len(vulnerabilities) > 5:
            impact['compliance_risk'] = 'High'
        
        return impact

    async def predict_exploitability(self, vulnerabilities: List[Dict]) -> Dict:
        """Predict exploitability of vulnerabilities"""
        self.logger.info("Predicting exploitability")
        
        predictions = {
            'exploitability_scores': [],
            'exploit_predictions': [],
            'weaponization_timeline': {},
            'attack_likelihood': {},
            'recommendations': []
        }
        
        try:
            for vuln in vulnerabilities:
                exploit_score = self._calculate_exploitability_score(vuln)
                predictions['exploitability_scores'].append({
                    'vulnerability_id': vuln.get('id', 'unknown'),
                    'exploitability_score': exploit_score,
                    'likelihood': self._get_exploit_likelihood(exploit_score),
                    'factors': self._get_exploitability_factors(vuln)
                })
            
            # Sort by exploitability score
            predictions['exploitability_scores'].sort(key=lambda x: x['exploitability_score'], reverse=True)
            
            # Generate exploit predictions
            predictions['exploit_predictions'] = self._generate_exploit_predictions(vulnerabilities)
            
            # Predict weaponization timeline
            predictions['weaponization_timeline'] = self._predict_weaponization_timeline(vulnerabilities)
            
            # Assess attack likelihood
            predictions['attack_likelihood'] = self._assess_attack_likelihood(vulnerabilities)
            
            # Generate recommendations
            predictions['recommendations'] = self._generate_exploitability_recommendations(predictions)
            
        except Exception as e:
            self.logger.error(f"Error predicting exploitability: {e}")
        
        return predictions

    def _calculate_exploitability_score(self, vulnerability: Dict) -> float:
        """Calculate exploitability score"""
        score = 0.0
        
        # Base exploitability from knowledge base
        vuln_type = vulnerability.get('type', '').lower()
        base_exploitability = self.knowledge_base['vulnerability_types'].get(vuln_type, {}).get('exploitability', 0.5)
        score += base_exploitability * 0.4
        
        # Complexity factors
        payload = vulnerability.get('payload', '') or vulnerability.get('proof_of_concept', '')
        
        # Simple payloads are more exploitable
        if len(payload) < 50:
            score += 0.2
        elif len(payload) < 100:
            score += 0.1
        
        # Common exploit patterns
        exploit_patterns = ['<script>', 'alert(', "' OR ", 'UNION SELECT', 'system(', 'exec(']
        pattern_matches = sum(1 for pattern in exploit_patterns if pattern in payload)
        score += min(pattern_matches * 0.1, 0.3)
        
        # Authentication requirements
        if not vulnerability.get('authentication_required', False):
            score += 0.2
        
        # Public accessibility
        url = vulnerability.get('url', '') or vulnerability.get('endpoint', '')
        if any(indicator in url.lower() for indicator in ['public', 'api', 'www']):
            score += 0.1
        
        # Response indicators
        if vulnerability.get('status_code') == 200:
            score += 0.1
        
        return min(score, 1.0)

    def _get_exploit_likelihood(self, score: float) -> str:
        """Get exploit likelihood from score"""
        if score >= 0.8:
            return 'Very High'
        elif score >= 0.6:
            return 'High'
        elif score >= 0.4:
            return 'Medium'
        elif score >= 0.2:
            return 'Low'
        else:
            return 'Very Low'

    def _get_exploitability_factors(self, vulnerability: Dict) -> Dict:
        """Get factors affecting exploitability"""
        factors = {
            'complexity': 'Medium',
            'authentication_required': vulnerability.get('authentication_required', False),
            'public_accessibility': True,
            'exploit_availability': 'Unknown',
            'skill_level_required': 'Medium'
        }
        
        vuln_type = vulnerability.get('type', '').lower()
        
        # Complexity assessment
        if vuln_type in ['rce', 'command_injection']:
            factors['complexity'] = 'Low'
            factors['skill_level_required'] = 'Low'
        elif vuln_type in ['sql_injection', 'xss']:
            factors['complexity'] = 'Low'
            factors['skill_level_required'] = 'Medium'
        elif vuln_type in ['xxe', 'deserialization']:
            factors['complexity'] = 'High'
            factors['skill_level_required'] = 'High'
        
        # Public accessibility
        url = vulnerability.get('url', '') or vulnerability.get('endpoint', '')
        if 'admin' in url.lower() or 'internal' in url.lower():
            factors['public_accessibility'] = False
        
        return factors

    def _generate_exploit_predictions(self, vulnerabilities: List[Dict]) -> List[Dict]:
        """Generate exploit predictions"""
        predictions = []
        
        for vuln in vulnerabilities:
            vuln_type = vuln.get('type', '').lower()
            severity = vuln.get('severity', '').lower()
            
            prediction = {
                'vulnerability_id': vuln.get('id', 'unknown'),
                'exploit_type': self._predict_exploit_type(vuln_type),
                'attack_vector': self._predict_attack_vector(vuln),
                'potential_impact': self._predict_impact(vuln),
                'mitigation_effectiveness': self._predict_mitigation_effectiveness(vuln_type)
            }
            
            predictions.append(prediction)
        
        return predictions

    def _predict_exploit_type(self, vuln_type: str) -> str:
        """Predict likely exploit type"""
        exploit_mapping = {
            'rce': 'Remote Code Execution',
            'command_injection': 'Command Injection',
            'sql_injection': 'Database Compromise',
            'xss': 'Client-side Attack',
            'idor': 'Data Access',
            'ssrf': 'Internal Network Access',
            'file_upload': 'Malicious File Upload',
            'xxe': 'XML External Entity Attack'
        }
        
        return exploit_mapping.get(vuln_type, 'Generic Exploit')

    def _predict_attack_vector(self, vulnerability: Dict) -> str:
        """Predict attack vector"""
        url = vulnerability.get('url', '') or vulnerability.get('endpoint', '')
        
        if 'api' in url.lower():
            return 'API Endpoint'
        elif any(param in url.lower() for param in ['?', '=', '&']):
            return 'URL Parameters'
        elif vulnerability.get('method', '').upper() == 'POST':
            return 'Form Submission'
        else:
            return 'Direct Access'

    def _predict_impact(self, vulnerability: Dict) -> str:
        """Predict potential impact"""
        severity = vulnerability.get('severity', '').lower()
        vuln_type = vulnerability.get('type', '').lower()
        
        if severity == 'critical' and vuln_type in ['rce', 'sql_injection']:
            return 'Complete System Compromise'
        elif severity in ['critical', 'high'] and vuln_type in ['rce', 'command_injection']:
            return 'Server Compromise'
        elif vuln_type == 'sql_injection':
            return 'Database Compromise'
        elif vuln_type in ['xss', 'csrf']:
            return 'User Account Compromise'
        elif vuln_type == 'idor':
            return 'Data Breach'
        else:
            return 'Limited Impact'

    def _predict_mitigation_effectiveness(self, vuln_type: str) -> str:
        """Predict mitigation effectiveness"""
        effectiveness_map = {
            'xss': 'High - Input validation and output encoding',
            'sql_injection': 'High - Parameterized queries',
            'rce': 'Medium - Input validation and sandboxing',
            'idor': 'High - Access controls',
            'csrf': 'High - CSRF tokens',
            'ssrf': 'Medium - URL validation and network controls'
        }
        
        return effectiveness_map.get(vuln_type, 'Medium - Standard security controls')

    def _predict_weaponization_timeline(self, vulnerabilities: List[Dict]) -> Dict:
        """Predict weaponization timeline"""
        timeline = {
            'immediate_threat': [],  # 0-24 hours
            'short_term': [],        # 1-7 days
            'medium_term': [],       # 1-4 weeks
            'long_term': []          # 1+ months
        }
        
        for vuln in vulnerabilities:
            vuln_type = vuln.get('type', '').lower()
            severity = vuln.get('severity', '').lower()
            
            # Immediate threat (well-known, easy to exploit)
            if vuln_type in ['rce', 'sql_injection'] and severity == 'critical':
                timeline['immediate_threat'].append(vuln.get('id', 'unknown'))
            
            # Short term (common vulnerabilities)
            elif vuln_type in ['xss', 'idor', 'command_injection'] and severity in ['critical', 'high']:
                timeline['short_term'].append(vuln.get('id', 'unknown'))
            
            # Medium term (requires more skill)
            elif vuln_type in ['xxe', 'ssrf', 'deserialization'] or severity == 'high':
                timeline['medium_term'].append(vuln.get('id', 'unknown'))
            
            # Long term (complex or low impact)
            else:
                timeline['long_term'].append(vuln.get('id', 'unknown'))
        
        return timeline

    def _assess_attack_likelihood(self, vulnerabilities: List[Dict]) -> Dict:
        """Assess overall attack likelihood"""
        likelihood = {
            'overall_likelihood': 'Medium',
            'factors': {},
            'risk_indicators': []
        }
        
        # Count high-risk vulnerabilities
        critical_count = sum(1 for v in vulnerabilities if v.get('severity', '').lower() == 'critical')
        high_count = sum(1 for v in vulnerabilities if v.get('severity', '').lower() == 'high')
        
        # Count easily exploitable types
        easy_exploit_types = ['rce', 'sql_injection', 'command_injection']
        easy_exploit_count = sum(
            1 for v in vulnerabilities
            if any(vtype in v.get('type', '').lower() for vtype in easy_exploit_types)
        )
        
        # Assess likelihood
        if critical_count > 0 and easy_exploit_count > 0:
            likelihood['overall_likelihood'] = 'Very High'
        elif critical_count > 0 or easy_exploit_count > 2:
            likelihood['overall_likelihood'] = 'High'
        elif high_count > 3 or easy_exploit_count > 0:
            likelihood['overall_likelihood'] = 'Medium'
        elif high_count > 0:
            likelihood['overall_likelihood'] = 'Low'
        else:
            likelihood['overall_likelihood'] = 'Very Low'
        
        # Risk factors
        likelihood['factors'] = {
            'critical_vulnerabilities': critical_count,
            'high_vulnerabilities': high_count,
            'easily_exploitable': easy_exploit_count,
            'total_vulnerabilities': len(vulnerabilities)
        }
        
        # Risk indicators
        if critical_count > 0:
            likelihood['risk_indicators'].append('Critical vulnerabilities present')
        if easy_exploit_count > 0:
            likelihood['risk_indicators'].append('Easily exploitable vulnerabilities found')
        if len(vulnerabilities) > 20:
            likelihood['risk_indicators'].append('High vulnerability count indicates systematic issues')
        
        return likelihood

    def _generate_exploitability_recommendations(self, predictions: Dict) -> List[str]:
        """Generate exploitability-based recommendations"""
        recommendations = []
        
        # High exploitability recommendations
        high_exploit = [
            p for p in predictions['exploitability_scores']
            if p['likelihood'] in ['Very High', 'High']
        ]
        
        if high_exploit:
            recommendations.append(
                f"CRITICAL: {len(high_exploit)} highly exploitable vulnerabilities detected. "
                "Implement immediate protective measures and accelerate remediation."
            )
        
        # Weaponization timeline recommendations
        timeline = predictions.get('weaponization_timeline', {})
        immediate_threats = len(timeline.get('immediate_threat', []))
        
        if immediate_threats > 0:
            recommendations.append(
                f"URGENT: {immediate_threats} vulnerabilities may be weaponized within 24 hours. "
                "Deploy emergency mitigations immediately."
            )
        
        # Attack likelihood recommendations
        attack_likelihood = predictions.get('attack_likelihood', {})
        overall_likelihood = attack_likelihood.get('overall_likelihood', 'Medium')
        
        if overall_likelihood in ['Very High', 'High']:
            recommendations.append(
                f"HIGH RISK: Attack likelihood assessed as {overall_likelihood}. "
                "Enhance monitoring and incident response readiness."
            )
        
        return recommendations

    async def update_knowledge_base(self, vulnerabilities: List[Dict], analysis_results: Dict):
        """Update knowledge base with new findings"""
        try:
            # Update vulnerability patterns
            for vuln in vulnerabilities:
                vuln_type = vuln.get('type', '').lower()
                if vuln_type not in self.knowledge_base['vulnerability_types']:
                    self.knowledge_base['vulnerability_types'][vuln_type] = {
                        'severity_weight': 0.5,
                        'exploitability': 0.5,
                        'common_patterns': [],
                        'chain_potential': 0.5
                    }
                
                # Update patterns
                payload = vuln.get('payload', '') or vuln.get('proof_of_concept', '')
                if payload:
                    existing_patterns = self.knowledge_base['vulnerability_types'][vuln_type]['common_patterns']
                    # Add new patterns (simplified)
                    for word in payload.split():
                        if len(word) > 3 and word not in existing_patterns:
                            existing_patterns.append(word)
                    
                    # Keep only top patterns
                    self.knowledge_base['vulnerability_types'][vuln_type]['common_patterns'] = existing_patterns[:10]
            
            # Save updated knowledge base
            kb_path = self.model_dir / "knowledge_base.json"
            with open(kb_path, 'w') as f:
                json.dump(self.knowledge_base, f, indent=2)
            
            self.logger.info("Knowledge base updated successfully")
            
        except Exception as e:
            self.logger.error(f"Error updating knowledge base: {e}")

    async def train_models(self, training_data: Dict):
        """Train ML models with new data"""
        try:
            if not SKLEARN_AVAILABLE:
                self.logger.warning("Scikit-learn not available for model training")
                return
            
            vulnerabilities = training_data.get('vulnerabilities', [])
            if len(vulnerabilities) < 10:
                self.logger.warning("Insufficient training data for model training")
                return
            
            # Prepare training data
            features = self._extract_vulnerability_features(vulnerabilities)
            labels = [self._get_vulnerability_label(vuln) for vuln in vulnerabilities]
            
            if features.size == 0:
                return
            
            # Train vulnerability classifier
            if len(set(labels)) > 1:  # Need multiple classes
                X_train, X_test, y_train, y_test = train_test_split(
                    features, labels, test_size=0.2, random_state=42
                )
                
                self.vulnerability_classifier.fit(X_train, y_train)
                
                # Evaluate model
                y_pred = self.vulnerability_classifier.predict(X_test)
                accuracy = accuracy_score(y_test, y_pred)
                
                self.logger.info(f"Vulnerability classifier trained with accuracy: {accuracy:.2f}")
            
            # Train anomaly detector for false positive detection
            self.anomaly_detector.fit(features)
            
            # Save trained models
            self._save_models()
            
        except Exception as e:
            self.logger.error(f"Error training models: {e}")

    def _get_vulnerability_label(self, vulnerability: Dict) -> str:
        """Get label for vulnerability classification"""
        return vulnerability.get('type', 'unknown').lower()

    def _save_models(self):
        """Save trained models"""
        try:
            if SKLEARN_AVAILABLE:
                # Save vulnerability classifier
                if hasattr(self.vulnerability_classifier, 'classes_'):
                    model_path = self.model_dir / "vulnerability_classifier.pkl"
                    with open(model_path, 'wb') as f:
                        pickle.dump(self.vulnerability_classifier, f)
                
                # Save anomaly detector
                if hasattr(self.anomaly_detector, 'decision_function'):
                    model_path = self.model_dir / "anomaly_detector.pkl"
                    with open(model_path, 'wb') as f:
                        pickle.dump(self.anomaly_detector, f)
                
                self.logger.info("Models saved successfully")
                
        except Exception as e:
            self.logger.error(f"Error saving models: {e}")

    def _load_models(self):
        """Load pre-trained models"""
        try:
            if SKLEARN_AVAILABLE:
                # Load vulnerability classifier
                model_path = self.model_dir / "vulnerability_classifier.pkl"
                if model_path.exists():
                    with open(model_path, 'rb') as f:
                        self.vulnerability_classifier = pickle.load(f)
                
                # Load anomaly detector
                model_path = self.model_dir / "anomaly_detector.pkl"
                if model_path.exists():
                    with open(model_path, 'rb') as f:
                        self.anomaly_detector = pickle.load(f)
                
                self.logger.info("Pre-trained models loaded successfully")
                
        except Exception as e:
            self.logger.error(f"Error loading models: {e}")

# Example usage
async def main():
    # Sample vulnerability data
    vulnerabilities = [
        {
            'id': 'vuln_1',
            'type': 'xss_reflected',
            'severity': 'High',
            'url': 'https://example.com/search?q=<script>alert(1)</script>',
            'payload': '<script>alert(1)</script>',
            'status_code': 200,
            'response_size': 1500,
            'response_time': 0.5,
            'timestamp': '2024-01-01T12:00:00Z'
        },
        {
            'id': 'vuln_2',
            'type': 'sql_injection',
            'severity': 'Critical',
            'url': 'https://example.com/login',
            'payload': "admin' OR 1=1--",
            'status_code': 200,
            'response_size': 2000,
            'response_time': 1.2,
            'timestamp': '2024-01-01T12:05:00Z'
        }
    ]
    
    # Initialize AI engine
    ai_engine = AIIntelligenceEngine()
    
    # Perform comprehensive analysis
    scan_results = {'vulnerabilities': vulnerabilities}
    analysis = await ai_engine.comprehensive_ai_analysis(scan_results)
    
    print("AI Analysis Results:")
    print(f"Vulnerability Classifications: {len(analysis['vulnerability_classification'])}")
    print(f"Attack Chains Detected: {len(analysis['attack_chain_analysis'])}")
    print(f"Priority Scores Calculated: {len(analysis['priority_scoring'])}")
    print(f"False Positives Detected: {len(analysis['false_positive_detection'])}")

if __name__ == "__main__":
    asyncio.run(main())