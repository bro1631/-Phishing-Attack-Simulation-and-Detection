"""
Phishing Detection Engine
Analyzes emails and URLs for phishing indicators
"""

import re
import json
from datetime import datetime
from urllib.parse import urlparse
from typing import Dict, List, Tuple

class PhishingDetector:
    """Main class for detecting phishing attempts in emails and URLs"""
    
    def __init__(self):
        # Common phishing keywords and patterns
        self.urgency_keywords = [
            'urgent', 'immediate', 'action required', 'verify now', 'suspended',
            'locked', 'expires', 'limited time', 'act now', 'confirm immediately',
            'security alert', 'unusual activity', 'verify your account'
        ]
        
        self.suspicious_phrases = [
            'click here', 'verify your account', 'confirm your identity',
            'update your information', 'unusual activity', 'suspended account',
            'prize', 'winner', 'congratulations', 'claim your', 'free money',
            'nigerian prince', 'inheritance', 'tax refund'
        ]
        
        # Known legitimate domains (whitelist)
        self.legitimate_domains = [
            'google.com', 'microsoft.com', 'apple.com', 'amazon.com',
            'facebook.com', 'twitter.com', 'linkedin.com', 'github.com'
        ]
        
        # Suspicious TLDs
        self.suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top']
        
    def analyze_email(self, email_data: Dict) -> Dict:
        """
        Analyze email for phishing indicators
        
        Args:
            email_data: Dictionary containing email fields (subject, body, sender, headers)
            
        Returns:
            Analysis results with threat score and indicators
        """
        results = {
            'threat_level': 'safe',
            'score': 0,
            'max_score': 100,
            'indicators': [],
            'recommendations': []
        }
        
        subject = email_data.get('subject', '').lower()
        body = email_data.get('body', '').lower()
        sender = email_data.get('sender', '').lower()
        headers = email_data.get('headers', {})
        
        # Check sender domain
        sender_score, sender_indicators = self._check_sender(sender)
        results['score'] += sender_score
        results['indicators'].extend(sender_indicators)
        
        # Check for urgency tactics
        urgency_score, urgency_indicators = self._check_urgency(subject, body)
        results['score'] += urgency_score
        results['indicators'].extend(urgency_indicators)
        
        # Check for suspicious phrases
        phrase_score, phrase_indicators = self._check_suspicious_phrases(subject, body)
        results['score'] += phrase_score
        results['indicators'].extend(phrase_indicators)
        
        # Check URLs in email body
        url_score, url_indicators = self._check_urls_in_email(body)
        results['score'] += url_score
        results['indicators'].extend(url_indicators)
        
        # Check email headers
        header_score, header_indicators = self._check_headers(headers)
        results['score'] += header_score
        results['indicators'].extend(header_indicators)
        
        # Check for spoofing attempts
        spoof_score, spoof_indicators = self._check_spoofing(sender, body)
        results['score'] += spoof_score
        results['indicators'].extend(spoof_indicators)
        
        # Determine threat level
        if results['score'] >= 60:
            results['threat_level'] = 'high'
            results['recommendations'].append('DO NOT interact with this email')
            results['recommendations'].append('Report as phishing to your IT department')
            results['recommendations'].append('Delete immediately')
        elif results['score'] >= 30:
            results['threat_level'] = 'medium'
            results['recommendations'].append('Exercise extreme caution')
            results['recommendations'].append('Verify sender through official channels')
            results['recommendations'].append('Do not click any links')
        else:
            results['threat_level'] = 'low'
            results['recommendations'].append('Email appears legitimate')
            results['recommendations'].append('Still verify sender if unexpected')
        
        return results
    
    def _check_sender(self, sender: str) -> Tuple[int, List[str]]:
        """Check sender email for suspicious patterns"""
        score = 0
        indicators = []
        
        if not sender:
            return score, indicators
        
        # Extract domain
        if '@' in sender:
            domain = sender.split('@')[1].strip('>')
            
            # Check for misspelled legitimate domains
            for legit_domain in self.legitimate_domains:
                if legit_domain in domain and domain != legit_domain:
                    score += 25
                    indicators.append(f"Suspicious domain mimicking {legit_domain}: {domain}")
            
            # Check for suspicious TLDs
            for tld in self.suspicious_tlds:
                if domain.endswith(tld):
                    score += 15
                    indicators.append(f"Suspicious top-level domain: {tld}")
            
            # Check for IP address as domain
            if re.match(r'\d+\.\d+\.\d+\.\d+', domain):
                score += 20
                indicators.append("Sender uses IP address instead of domain")
            
            # Check for excessive subdomains
            if domain.count('.') > 3:
                score += 10
                indicators.append("Excessive subdomains in sender address")
        
        return score, indicators
    
    def _check_urgency(self, subject: str, body: str) -> Tuple[int, List[str]]:
        """Check for urgency tactics"""
        score = 0
        indicators = []
        found_keywords = []
        
        combined_text = f"{subject} {body}"
        
        for keyword in self.urgency_keywords:
            if keyword in combined_text:
                found_keywords.append(keyword)
        
        if found_keywords:
            score += min(len(found_keywords) * 5, 20)
            indicators.append(f"Urgency tactics detected: {', '.join(found_keywords[:3])}")
        
        return score, indicators
    
    def _check_suspicious_phrases(self, subject: str, body: str) -> Tuple[int, List[str]]:
        """Check for common phishing phrases"""
        score = 0
        indicators = []
        found_phrases = []
        
        combined_text = f"{subject} {body}"
        
        for phrase in self.suspicious_phrases:
            if phrase in combined_text:
                found_phrases.append(phrase)
        
        if found_phrases:
            score += min(len(found_phrases) * 5, 25)
            indicators.append(f"Suspicious phrases found: {', '.join(found_phrases[:3])}")
        
        return score, indicators
    
    def _check_urls_in_email(self, body: str) -> Tuple[int, List[str]]:
        """Extract and analyze URLs in email body"""
        score = 0
        indicators = []
        
        # Find URLs in body
        url_pattern = r'https?://[^\s<>"{}|\\^`\[\]]+'
        urls = re.findall(url_pattern, body)
        
        for url in urls[:5]:  # Check first 5 URLs
            url_analysis = self.analyze_url(url)
            if url_analysis['threat_level'] == 'high':
                score += 15
                indicators.append(f"Dangerous URL detected: {url[:50]}...")
            elif url_analysis['threat_level'] == 'medium':
                score += 8
                indicators.append(f"Suspicious URL detected: {url[:50]}...")
        
        # Check for mismatched display text and actual URL
        link_pattern = r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>([^<]+)</a>'
        links = re.findall(link_pattern, body, re.IGNORECASE)
        
        for actual_url, display_text in links:
            if 'http' in display_text.lower() and actual_url != display_text:
                score += 10
                indicators.append("Mismatched link text and destination URL")
                break
        
        return score, indicators
    
    def _check_headers(self, headers: Dict) -> Tuple[int, List[str]]:
        """Analyze email headers for authentication"""
        score = 0
        indicators = []
        
        # Check SPF
        spf = headers.get('spf', '').lower()
        if 'fail' in spf:
            score += 20
            indicators.append("SPF authentication failed")
        elif 'softfail' in spf:
            score += 10
            indicators.append("SPF soft fail")
        
        # Check DKIM
        dkim = headers.get('dkim', '').lower()
        if 'fail' in dkim:
            score += 20
            indicators.append("DKIM authentication failed")
        
        # Check DMARC
        dmarc = headers.get('dmarc', '').lower()
        if 'fail' in dmarc:
            score += 15
            indicators.append("DMARC authentication failed")
        
        return score, indicators
    
    def _check_spoofing(self, sender: str, body: str) -> Tuple[int, List[str]]:
        """Check for display name spoofing"""
        score = 0
        indicators = []
        
        # Check if display name contains legitimate company but email doesn't match
        display_name_pattern = r'([^<]+)<([^>]+)>'
        match = re.search(display_name_pattern, sender)
        
        if match:
            display_name = match.group(1).lower()
            email_address = match.group(2).lower()
            
            for legit_domain in self.legitimate_domains:
                company_name = legit_domain.split('.')[0]
                if company_name in display_name and legit_domain not in email_address:
                    score += 25
                    indicators.append(f"Display name spoofing: Claims to be {company_name} but uses different domain")
                    break
        
        return score, indicators
    
    def analyze_url(self, url: str) -> Dict:
        """
        Analyze URL for phishing indicators
        
        Args:
            url: URL string to analyze
            
        Returns:
            Analysis results with threat score and indicators
        """
        results = {
            'url': url,
            'threat_level': 'safe',
            'score': 0,
            'max_score': 100,
            'indicators': [],
            'details': {}
        }
        
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            path = parsed.path.lower()
            
            results['details'] = {
                'protocol': parsed.scheme,
                'domain': domain,
                'path': path,
                'has_ssl': parsed.scheme == 'https'
            }
            
            # Check protocol
            if parsed.scheme != 'https':
                results['score'] += 15
                results['indicators'].append("No SSL/HTTPS encryption")
            
            # Check for IP address
            if re.match(r'\d+\.\d+\.\d+\.\d+', domain):
                results['score'] += 25
                results['indicators'].append("Uses IP address instead of domain name")
            
            # Check for suspicious TLDs
            for tld in self.suspicious_tlds:
                if domain.endswith(tld):
                    results['score'] += 20
                    results['indicators'].append(f"Suspicious top-level domain: {tld}")
            
            # Check for homograph attacks (lookalike characters)
            if self._contains_homograph(domain):
                results['score'] += 30
                results['indicators'].append("Possible homograph attack (lookalike characters)")
            
            # Check for misspelled legitimate domains
            for legit_domain in self.legitimate_domains:
                similarity = self._calculate_similarity(domain, legit_domain)
                if 0.7 < similarity < 1.0:
                    results['score'] += 25
                    results['indicators'].append(f"Domain similar to {legit_domain} (possible typosquatting)")
            
            # Check for excessive subdomains
            if domain.count('.') > 3:
                results['score'] += 15
                results['indicators'].append("Excessive subdomains")
            
            # Check for suspicious keywords in domain/path
            suspicious_keywords = ['login', 'verify', 'account', 'secure', 'update', 'confirm']
            combined = f"{domain}{path}"
            for keyword in suspicious_keywords:
                if keyword in combined:
                    results['score'] += 5
                    results['indicators'].append(f"Suspicious keyword in URL: {keyword}")
                    break
            
            # Check URL length
            if len(url) > 150:
                results['score'] += 10
                results['indicators'].append("Unusually long URL")
            
            # Check for @ symbol (can hide real domain)
            if '@' in url:
                results['score'] += 30
                results['indicators'].append("@ symbol in URL (domain obfuscation)")
            
            # Determine threat level
            if results['score'] >= 50:
                results['threat_level'] = 'high'
            elif results['score'] >= 25:
                results['threat_level'] = 'medium'
            else:
                results['threat_level'] = 'low'
                
        except Exception as e:
            results['score'] = 50
            results['threat_level'] = 'medium'
            results['indicators'].append(f"Error parsing URL: {str(e)}")
        
        return results
    
    def _contains_homograph(self, domain: str) -> bool:
        """Check for homograph attack characters"""
        # Common homograph characters
        homograph_chars = ['а', 'е', 'о', 'р', 'с', 'у', 'х']  # Cyrillic lookalikes
        for char in homograph_chars:
            if char in domain:
                return True
        return False
    
    def _calculate_similarity(self, str1: str, str2: str) -> float:
        """Calculate similarity between two strings (simple Levenshtein-based)"""
        if str1 == str2:
            return 1.0
        
        # Simple character overlap calculation
        set1 = set(str1)
        set2 = set(str2)
        
        if not set1 or not set2:
            return 0.0
        
        intersection = len(set1.intersection(set2))
        union = len(set1.union(set2))
        
        return intersection / union if union > 0 else 0.0


def main():
    """Test the phishing detector"""
    detector = PhishingDetector()
    
    # Test email analysis
    print("=" * 60)
    print("PHISHING DETECTOR TEST")
    print("=" * 60)
    
    test_email = {
        'subject': 'URGENT: Your account will be suspended!',
        'body': 'Click here immediately to verify your account: http://paypa1.com/verify',
        'sender': 'security@paypa1-secure.tk',
        'headers': {
            'spf': 'fail',
            'dkim': 'pass',
            'dmarc': 'fail'
        }
    }
    
    print("\n[EMAIL] Testing Email Analysis:")
    print(f"Subject: {test_email['subject']}")
    print(f"Sender: {test_email['sender']}")
    
    email_results = detector.analyze_email(test_email)
    print(f"\n[THREAT] Threat Level: {email_results['threat_level'].upper()}")
    print(f"[SCORE] Score: {email_results['score']}/{email_results['max_score']}")
    print(f"\n[WARNING] Indicators Found:")
    for indicator in email_results['indicators']:
        print(f"  * {indicator}")
    print(f"\n[INFO] Recommendations:")
    for rec in email_results['recommendations']:
        print(f"  * {rec}")
    
    # Test URL analysis
    print("\n" + "=" * 60)
    test_urls = [
        'https://paypa1.com/login',
        'http://192.168.1.1/secure',
        'https://www.google.com',
        'https://secure-login-verify.tk/account'
    ]
    
    print("\n[URL] Testing URL Analysis:")
    for url in test_urls:
        print(f"\n  URL: {url}")
        url_results = detector.analyze_url(url)
        print(f"  Threat: {url_results['threat_level'].upper()} (Score: {url_results['score']})")
        if url_results['indicators']:
            print(f"  Issues: {', '.join(url_results['indicators'][:2])}")
    
    print("\n" + "=" * 60)


if __name__ == '__main__':
    main()
