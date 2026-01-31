#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
WordPress Unauthenticated RCE Vulnerability Scanner - MASS SCAN EDITION
Scans multiple WordPress sites for 30+ known RCE vulnerabilities

WARNING: This tool is for educational and authorized security testing only.
Only use on systems you own or have explicit written permission to test.
Unauthorized access to computer systems is illegal.
"""

import requests
import re
import json
import csv
from urllib.parse import urljoin
from packaging import version
import sys
from colorama import Fore, Style, init
from datetime import datetime
import time
import urllib3
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock

# Disable SSL warnings
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Initialize colorama
init(autoreset=True)

class WordPressRCEScanner:
    def __init__(self, target_url, verbose=True, show_requests=False):
        self.target_url = target_url.rstrip('/')
        if not self.target_url.startswith(('http://', 'https://')):
            self.target_url = 'http://' + self.target_url
        
        self.verbose = verbose
        self.show_requests = show_requests
        self.results = {
            'critical': [],
            'high': [],
            'medium': [],
            'safe': [],
            'not_found': []
        }
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        
        # MEGA CVE Database - 30+ CVEs
        self.cve_database = {
            # ===== 2025 CVEs =====
            'alone': {
                'cve': 'CVE-2025-5394',
                'name': 'Alone WordPress Theme',
                'type': 'theme',
                'vulnerable_version': '7.8.3',
                'fixed_version': '7.8.5',
                'severity': 'critical',
                'cvss': '9.8',
                'description': 'Missing capability check allows unauthenticated file upload leading to RCE',
                'readme_path': 'wp-content/themes/alone/readme.txt',
                'style_path': 'wp-content/themes/alone/style.css'
            },
            'contact-form-submissions': {
                'cve': 'CVE-2025-7384',
                'name': 'Database for Contact Form 7',
                'type': 'plugin',
                'vulnerable_version': '1.4.3',
                'fixed_version': '1.4.4',
                'severity': 'critical',
                'cvss': '9.8',
                'description': 'PHP Object Injection vulnerability allows file deletion and RCE',
                'readme_path': 'wp-content/plugins/contact-form-submissions/readme.txt'
            },
            'motors': {
                'cve': 'CVE-2025-4322',
                'name': 'Motors WordPress Theme',
                'type': 'theme',
                'vulnerable_version': '5.6.67',
                'fixed_version': '5.6.68',
                'severity': 'critical',
                'cvss': '9.8',
                'description': 'User validation weakness allowing admin account hijacking',
                'style_path': 'wp-content/themes/motors/style.css'
            },
            'simple-file-list': {
                'cve': 'CVE-2025-34085',
                'name': 'Simple File List Plugin',
                'type': 'plugin',
                'vulnerable_version': '6.0.9',
                'fixed_version': '6.1.0',
                'severity': 'critical',
                'cvss': '10.0',
                'description': 'Arbitrary file upload and rename leading to RCE',
                'readme_path': 'wp-content/plugins/simple-file-list/readme.txt'
            },
            'fresh-framework': {
                'cve': 'CVE-2025-26936',
                'name': 'Fresh Framework Plugin',
                'type': 'plugin',
                'vulnerable_version': '1.70.0',
                'fixed_version': '1.71.0',
                'severity': 'critical',
                'cvss': '10.0',
                'description': 'Unauthenticated Remote Code Execution',
                'readme_path': 'wp-content/plugins/fresh-framework/readme.txt'
            },
            
            # ===== 2024 CVEs =====
            'bricks': {
                'cve': 'CVE-2024-25600',
                'name': 'Bricks Builder Theme',
                'type': 'theme',
                'vulnerable_version': '1.9.6',
                'fixed_version': '1.9.6.1',
                'severity': 'critical',
                'cvss': '9.8',
                'description': 'eval() function misuse allows arbitrary PHP code execution',
                'style_path': 'wp-content/themes/bricks/style.css'
            },
            
            # ===== 2023 CVEs =====
            'media-library-assistant': {
                'cve': 'CVE-2023-4634',
                'name': 'Media Library Assistant',
                'type': 'plugin',
                'vulnerable_version': '3.09',
                'fixed_version': '3.10',
                'severity': 'critical',
                'cvss': '9.8',
                'description': 'ImageMagick SVG parsing vulnerability leading to RCE',
                'readme_path': 'wp-content/plugins/media-library-assistant/readme.txt'
            },
            'backup-backup': {
                'cve': 'CVE-2023-6553',
                'name': 'Backup Migration Plugin',
                'type': 'plugin',
                'vulnerable_version': '1.3.7',
                'fixed_version': '1.3.8',
                'severity': 'critical',
                'cvss': '9.8',
                'description': 'PHP code injection vulnerability leading to full site compromise',
                'readme_path': 'wp-content/plugins/backup-backup/readme.txt'
            },
            'canto': {
                'cve': 'CVE-2023-3452',
                'name': 'Canto Plugin',
                'type': 'plugin',
                'vulnerable_version': '3.0.4',
                'fixed_version': '3.0.5',
                'severity': 'critical',
                'cvss': '9.8',
                'description': 'Remote File Inclusion via wp_abspath parameter',
                'readme_path': 'wp-content/plugins/canto/readme.txt'
            },
            'royal-elementor-addons': {
                'cve': 'CVE-2023-5360',
                'name': 'Royal Elementor Addons',
                'type': 'plugin',
                'vulnerable_version': '1.3.78',
                'fixed_version': '1.3.79',
                'severity': 'critical',
                'cvss': '9.8',
                'description': 'Improper file validation allows arbitrary file upload',
                'readme_path': 'wp-content/plugins/royal-elementor-addons/readme.txt'
            },
            'blog-designer-pack': {
                'cve': 'CVE-2023-5815',
                'name': 'News & Blog Designer Pack',
                'type': 'plugin',
                'vulnerable_version': '3.4.1',
                'fixed_version': '3.4.2',
                'severity': 'critical',
                'cvss': '9.8',
                'description': 'Unsafe extract() method allows PHP file creation and RCE',
                'readme_path': 'wp-content/plugins/blog-designer-pack/readme.txt'
            },
            'extensive-vc-addon': {
                'cve': 'CVE-2023-0159',
                'name': 'Extensive VC Addons',
                'type': 'plugin',
                'vulnerable_version': '1.9.0',
                'fixed_version': '1.9.1',
                'severity': 'high',
                'cvss': '8.8',
                'description': 'Unvalidated extract() parameter allowing template override',
                'readme_path': 'wp-content/plugins/extensive-vc-addon/readme.txt'
            },
            
            # ===== 2022 CVEs =====
            'php-everywhere': {
                'cve': 'CVE-2022-24663',
                'name': 'PHP Everywhere Plugin',
                'type': 'plugin',
                'vulnerable_version': '2.0.3',
                'fixed_version': 'REMOVED',
                'severity': 'critical',
                'cvss': '9.9',
                'description': 'Allows subscribers to inject malicious PHP code',
                'readme_path': 'wp-content/plugins/php-everywhere/readme.txt'
            },
            'memberhero': {
                'cve': 'CVE-2022-0885',
                'name': 'Member Hero Plugin',
                'type': 'plugin',
                'vulnerable_version': '1.0.9',
                'fixed_version': 'NO_FIX',
                'severity': 'critical',
                'cvss': '9.0',
                'description': 'Missing auth checks allow arbitrary PHP function execution',
                'readme_path': 'wp-content/plugins/memberhero/readme.txt'
            },
            'school-management-pro': {
                'cve': 'CVE-2022-1609',
                'name': 'School Management Pro',
                'type': 'plugin',
                'vulnerable_version': '9.9.6',
                'fixed_version': '9.9.7',
                'severity': 'critical',
                'cvss': '10.0',
                'description': 'Obfuscated backdoor in license checking code',
                'readme_path': 'wp-content/plugins/school-management-pro/readme.txt'
            },
            'user-post-gallery': {
                'cve': 'CVE-2022-4060',
                'name': 'User Post Gallery',
                'type': 'plugin',
                'vulnerable_version': '2.19',
                'fixed_version': '2.20',
                'severity': 'critical',
                'cvss': '10.0',
                'description': 'Unauthenticated Remote Code Execution',
                'readme_path': 'wp-content/plugins/user-post-gallery/readme.txt'
            },
            'narnoo-distributor': {
                'cve': 'CVE-2022-0679',
                'name': 'Narnoo Distributor',
                'type': 'plugin',
                'vulnerable_version': '2.5.1',
                'fixed_version': '2.5.2',
                'severity': 'critical',
                'cvss': '9.8',
                'description': 'Local File Inclusion leading to arbitrary file read and RCE',
                'readme_path': 'wp-content/plugins/narnoo-distributor/readme.txt'
            },
            
            # ===== 2021 CVEs =====
            'tatsu': {
                'cve': 'CVE-2021-25094',
                'name': 'Tatsu Builder Plugin',
                'type': 'plugin',
                'vulnerable_version': '3.3.11',
                'fixed_version': '3.3.12',
                'severity': 'high',
                'cvss': '8.1',
                'description': 'Unauthenticated file upload via race condition in zip extraction',
                'readme_path': 'wp-content/plugins/tatsu/readme.txt'
            },
            'fancy-product-designer': {
                'cve': 'CVE-2021-24370',
                'name': 'Fancy Product Designer',
                'type': 'plugin',
                'vulnerable_version': '4.6.8',
                'fixed_version': '4.6.9',
                'severity': 'critical',
                'cvss': '9.8',
                'description': 'Arbitrary file upload leading to RCE',
                'readme_path': 'wp-content/plugins/fancy-product-designer/readme.txt'
            },
            'wpcargo': {
                'cve': 'CVE-2021-25003',
                'name': 'WPCargo Track & Trace',
                'type': 'plugin',
                'vulnerable_version': '6.8.9',
                'fixed_version': '6.9.0',
                'severity': 'critical',
                'cvss': '9.8',
                'description': 'Unauthenticated Remote Code Execution',
                'readme_path': 'wp-content/plugins/wpcargo/readme.txt'
            },
            'profilepress': {
                'cve': 'CVE-2021-34623',
                'name': 'ProfilePress (WP User Avatar)',
                'type': 'plugin',
                'vulnerable_version': '3.1.3',
                'fixed_version': '3.1.4',
                'severity': 'critical',
                'cvss': '9.8',
                'description': 'Arbitrary file upload in image uploader bypassing exif_imagetype check',
                'readme_path': 'wp-content/plugins/profilepress/readme.txt'
            },
            
            # ===== 2020 CVEs =====
            'wpdiscuz': {
                'cve': 'CVE-2020-24186',
                'name': 'wpDiscuz Comments Plugin',
                'type': 'plugin',
                'vulnerable_version': '7.0.4',
                'fixed_version': '7.0.5',
                'severity': 'critical',
                'cvss': '9.8',
                'description': 'Arbitrary file upload via wmuUploadFiles AJAX action',
                'readme_path': 'wp-content/plugins/wpdiscuz/readme.txt'
            },
            'wp-file-manager': {
                'cve': 'CVE-2020-25213',
                'name': 'File Manager Plugin',
                'type': 'plugin',
                'vulnerable_version': '6.8',
                'fixed_version': '6.9',
                'severity': 'critical',
                'cvss': '10.0',
                'description': 'Unauthenticated arbitrary file upload via elFinder connector',
                'readme_path': 'wp-content/plugins/wp-file-manager/readme.txt'
            },
            'iwp-client': {
                'cve': 'CVE-2020-8772',
                'name': 'InfiniteWP Client',
                'type': 'plugin',
                'vulnerable_version': '1.9.4.4',
                'fixed_version': '1.9.4.5',
                'severity': 'critical',
                'cvss': '9.8',
                'description': 'Authentication bypass allowing admin access without credentials',
                'readme_path': 'wp-content/plugins/iwp-client/readme.txt'
            },
            'infinitewp-admin': {
                'cve': 'CVE-2020-28642',
                'name': 'InfiniteWP Admin Panel',
                'type': 'plugin',
                'vulnerable_version': '2.15.6',
                'fixed_version': '2.15.7',
                'severity': 'critical',
                'cvss': '9.8',
                'description': 'Account takeover via password reset + RCE via command injection',
                'readme_path': 'wp-content/plugins/infinitewp-admin/readme.txt'
            },
            
            # ===== 2019 CVEs =====
            'wp-cost-estimation': {
                'cve': 'CVE-2019-25296',
                'name': 'WP Cost Estimation & Payment Forms',
                'type': 'plugin',
                'vulnerable_version': '9.642',
                'fixed_version': '9.643',
                'severity': 'critical',
                'cvss': '9.8',
                'description': 'Unrestricted file upload and deletion via AJAX actions',
                'readme_path': 'wp-content/plugins/wp-cost-estimation/readme.txt'
            },
        }
    
    def check_wordpress(self):
        """Verify target is WordPress"""
        try:
            if self.show_requests:
                print(f"    → Checking: {self.target_url}")
            response = self.session.get(self.target_url, timeout=5, allow_redirects=True, verify=False)
            response.encoding = 'utf-8'
            if 'wp-content' in response.text or 'wp-includes' in response.text:
                if self.show_requests:
                    print(f"    ✓ WordPress detected!")
                return True
            if self.show_requests:
                print(f"    ✗ Not WordPress")
            return False
        except Exception as e:
            if self.show_requests:
                print(f"    ✗ Error: {str(e)[:50]}")
            return False
    
    def get_version_from_readme(self, path):
        """Extract version from readme.txt"""
        try:
            url = urljoin(self.target_url, path)
            response = self.session.get(url, timeout=3, verify=False)
            response.encoding = 'utf-8'
            if response.status_code == 200:
                match = re.search(r'Stable tag:\s*([0-9.]+)', response.text, re.IGNORECASE)
                if not match:
                    match = re.search(r'Version:\s*([0-9.]+)', response.text, re.IGNORECASE)
                if match:
                    return match.group(1)
        except:
            pass
        return None
    
    def get_version_from_style(self, path):
        """Extract version from style.css (themes)"""
        try:
            url = urljoin(self.target_url, path)
            response = self.session.get(url, timeout=3, verify=False)
            response.encoding = 'utf-8'
            if response.status_code == 200:
                match = re.search(r'Version:\s*([0-9.]+)', response.text, re.IGNORECASE)
                if match:
                    return match.group(1)
        except:
            pass
        return None
    
    def check_plugin_exists(self, slug):
        """Check if plugin exists via common paths"""
        paths = [
            f'wp-content/plugins/{slug}/readme.txt',
            f'wp-content/plugins/{slug}/README.txt',
            f'wp-content/plugins/{slug}/',
        ]
        
        for path in paths:
            try:
                url = urljoin(self.target_url, path)
                if self.show_requests:
                    print(f"    → Checking: {url}")
                response = self.session.get(url, timeout=3, verify=False)
                if response.status_code == 200:
                    if self.show_requests:
                        print(f"    ✓ Found: {path}")
                    return True
            except:
                continue
        return False
    
    def check_theme_exists(self, slug):
        """Check if theme exists"""
        paths = [
            f'wp-content/themes/{slug}/style.css',
            f'wp-content/themes/{slug}/readme.txt',
        ]
        
        for path in paths:
            try:
                url = urljoin(self.target_url, path)
                if self.show_requests:
                    print(f"    → Checking: {url}")
                response = self.session.get(url, timeout=3, verify=False)
                if response.status_code == 200:
                    if self.show_requests:
                        print(f"    ✓ Found: {path}")
                    return True
            except:
                continue
        return False
    
    def scan_cve(self, slug, data):
        """Scan for specific CVE"""
        if self.verbose:
            print(f"{Fore.YELLOW}[*] Checking {data['cve']} - {data['name']}...{Style.RESET_ALL}", end=' ')
        
        if data['type'] == 'plugin':
            exists = self.check_plugin_exists(slug)
        else:
            exists = self.check_theme_exists(slug)
        
        if not exists:
            if self.verbose:
                print(f"{Fore.BLUE}[NOT FOUND]{Style.RESET_ALL}")
            self.results['not_found'].append(data)
            return
        
        detected_version = None
        if 'readme_path' in data:
            detected_version = self.get_version_from_readme(data['readme_path'])
        if not detected_version and 'style_path' in data:
            detected_version = self.get_version_from_style(data['style_path'])
        
        if not detected_version:
            if self.verbose:
                print(f"{Fore.MAGENTA}[FOUND - VERSION UNKNOWN]{Style.RESET_ALL}")
            result = data.copy()
            result['detected_version'] = 'Unknown'
            result['status'] = 'warning'
            self.results['medium'].append(result)
            return
        
        try:
            if data['fixed_version'] in ['REMOVED', 'NO_FIX']:
                if self.verbose:
                    print(f"{Fore.RED}[VULNERABLE - {detected_version}] - NO FIX!{Style.RESET_ALL}")
                result = data.copy()
                result['detected_version'] = detected_version
                result['status'] = 'vulnerable'
                self.results['critical'].append(result)
            elif version.parse(detected_version) < version.parse(data['fixed_version']):
                if self.verbose:
                    print(f"{Fore.RED}[VULNERABLE - v{detected_version}]{Style.RESET_ALL}")
                result = data.copy()
                result['detected_version'] = detected_version
                result['status'] = 'vulnerable'
                self.results[data['severity']].append(result)
            else:
                if self.verbose:
                    print(f"{Fore.GREEN}[SAFE - v{detected_version}]{Style.RESET_ALL}")
                result = data.copy()
                result['detected_version'] = detected_version
                result['status'] = 'safe'
                self.results['safe'].append(result)
        except Exception as e:
            if self.verbose:
                print(f"{Fore.MAGENTA}[ERROR]{Style.RESET_ALL}")
            result = data.copy()
            result['detected_version'] = detected_version
            result['status'] = 'error'
            result['error'] = str(e)
            self.results['medium'].append(result)
    
    def run_scan(self):
        """Execute full scan"""
        if self.verbose:
            print(f"{Fore.CYAN}[*] Target: {self.target_url}{Style.RESET_ALL}")
            print(f"{Fore.CYAN}[*] Checking if target is WordPress...{Style.RESET_ALL}")
        
        if not self.check_wordpress():
            if self.verbose:
                print(f"{Fore.RED}[✗] Target is not WordPress{Style.RESET_ALL}")
            return False
        
        if self.verbose:
            print(f"{Fore.GREEN}[✓] Target is running WordPress{Style.RESET_ALL}")
            print(f"{Fore.CYAN}[*] Starting CVE scan ({len(self.cve_database)} vulnerabilities)...{Style.RESET_ALL}\n")
        
        for slug, data in self.cve_database.items():
            self.scan_cve(slug, data)
        
        return True
    
    def get_summary(self):
        """Get scan summary"""
        return {
            'target': self.target_url,
            'critical': len(self.results['critical']),
            'high': len(self.results['high']),
            'medium': len(self.results['medium']),
            'safe': len(self.results['safe']),
            'not_found': len(self.results['not_found']),
            'vulnerabilities': self.results['critical'] + self.results['high']
        }

class MassScanner:
    def __init__(self, targets_file, threads=20, auto_save=True):
        self.targets_file = targets_file
        self.threads = threads
        self.all_results = []
        self.start_time = None
        self.end_time = None
        self.lock = Lock()
        self.progress_counter = 0
        self.wp_found = 0
        self.vulnerable_found = 0
        self.auto_save = auto_save
        self.save_counter = 0
        
    def load_targets(self):
        """Load targets from file"""
        targets = []
        try:
            with open(self.targets_file, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        targets.append(line)
            return targets
        except FileNotFoundError:
            print(f"{Fore.RED}[✗] File not found: {self.targets_file}{Style.RESET_ALL}")
            return []
        except UnicodeDecodeError:
            print(f"{Fore.YELLOW}[!] UTF-8 decode error, trying with different encoding...{Style.RESET_ALL}")
            try:
                with open(self.targets_file, 'r', encoding='latin-1') as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith('#'):
                            targets.append(line)
                return targets
            except:
                print(f"{Fore.RED}[✗] Could not read file: {self.targets_file}{Style.RESET_ALL}")
                return []
    
    def scan_target(self, target, total_targets):
        """Scan single target"""
        scanner = WordPressRCEScanner(target, verbose=False, show_requests=False)
        success = scanner.run_scan()
        
        with self.lock:
            self.progress_counter += 1
            progress = f"[{self.progress_counter}/{total_targets}]"
        
        if success:
            summary = scanner.get_summary()
            
            with self.lock:
                self.all_results.append({
                    'target': target,
                    'scanner': scanner,
                    'summary': summary
                })
                self.wp_found += 1
                if summary['critical'] > 0 or summary['high'] > 0:
                    self.vulnerable_found += 1
            
            # Print result
            status_color = Fore.RED if summary['critical'] > 0 or summary['high'] > 0 else Fore.GREEN
            status = "VULNERABLE" if summary['critical'] > 0 or summary['high'] > 0 else "CLEAN"
            
            # Only print if vulnerable OR verbose mode
            # Print everything
            print(f"{progress} {status_color}[{status}]{Style.RESET_ALL} {target} - "
                  f"{Fore.RED}C:{summary['critical']}{Style.RESET_ALL} "
                  f"{Fore.YELLOW}H:{summary['high']}{Style.RESET_ALL} "
                  f"{Fore.MAGENTA}M:{summary['medium']}{Style.RESET_ALL}")
            
            if summary['vulnerabilities']:
                for vuln in summary['vulnerabilities'][:2]:
                    print(f"    └─ {Fore.RED}{vuln['cve']}: {vuln['name']}{Style.RESET_ALL}")
            
            
        else:
            with self.lock:
                self.all_results.append({
                    'target': target,
                    'scanner': None,
                    'summary': {'error': 'Not WordPress or unreachable'}
                })
            # Print all non-WordPress sites
            print(f"{progress} {Fore.BLUE}[SKIP]{Style.RESET_ALL} {target} - Not WordPress or unreachable")
        
        return target
    
    def run_mass_scan(self):
        """Execute mass scan with threading"""
        banner = f"""
{Fore.CYAN}╔══════════════════════════════════════════════════════════════════╗

         WordPress RCE MASS SCANNER - By Shada007 - Shada Kurdistani
                 CVE Coverage: 2019-2025 | 30+ Vulnerabilities
                              WwW.Hackers.Krd

╚══════════════════════════════════════════════════════════════════╝{Style.RESET_ALL}
"""
        print(banner)
        
        targets = self.load_targets()
        if not targets:
            print(f"{Fore.RED}[✗] No targets loaded{Style.RESET_ALL}")
            return
        
        print(f"{Fore.GREEN}[✓] Loaded {len(targets)} targets{Style.RESET_ALL}")
        print(f"{Fore.CYAN}[*] Using {self.threads} concurrent threads{Style.RESET_ALL}")
        print(f"{Fore.CYAN}[*] Starting TURBO mass scan...{Style.RESET_ALL}\n")
        
        self.start_time = datetime.now()
        
        # Parallel scanning with thread pool
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self.scan_target, target, len(targets)): target 
                      for target in targets}
            
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception as e:
                    target = futures[future]
                    print(f"{Fore.RED}[ERROR] {target}: {str(e)}{Style.RESET_ALL}")
        
        self.end_time = datetime.now()
        self.print_final_summary()
    
    def print_final_summary(self):
        """Print final summary of all scans"""
        print(f"\n\n{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}MASS SCAN COMPLETED - FINAL SUMMARY{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}\n")
        
        duration = (self.end_time - self.start_time).total_seconds()
        print(f"{Fore.CYAN}Scan Duration: {duration:.2f} seconds{Style.RESET_ALL}")
        print(f"{Fore.CYAN}Total Targets: {len(self.all_results)}{Style.RESET_ALL}\n")
        
        # Vulnerable sites
        vulnerable_sites = [r for r in self.all_results 
                          if r['scanner'] and (r['summary']['critical'] > 0 or r['summary']['high'] > 0)]
        
        if vulnerable_sites:
            print(f"{Fore.RED}╔═══ VULNERABLE SITES ({len(vulnerable_sites)}) ═══╗{Style.RESET_ALL}")
            for result in vulnerable_sites:
                summary = result['summary']
                print(f"{Fore.RED}├─ {result['target']}{Style.RESET_ALL}")
                print(f"{Fore.RED}│  Critical: {summary['critical']} | High: {summary['high']} | Medium: {summary['medium']}{Style.RESET_ALL}")
                
                # Show specific vulnerabilities
                if result['scanner']:
                    for vuln in summary['vulnerabilities'][:3]:  # Show top 3
                        print(f"{Fore.RED}│  └─ {vuln['cve']}: {vuln['name']} (v{vuln.get('detected_version', 'Unknown')}){Style.RESET_ALL}")
            print(f"{Fore.RED}╰────────────────────────────────────────────────────────────────────────{Style.RESET_ALL}\n")
        
        # Clean sites
        clean_sites = [r for r in self.all_results 
                      if r['scanner'] and r['summary']['critical'] == 0 and r['summary']['high'] == 0]
        
        if clean_sites:
            print(f"{Fore.GREEN}╔═══ CLEAN SITES ({len(clean_sites)}) ═══╗{Style.RESET_ALL}")
            for result in clean_sites:
                print(f"{Fore.GREEN}├─ {result['target']}{Style.RESET_ALL}")
            print(f"{Fore.GREEN}╰────────────────────────────────────────────────────────────────────────{Style.RESET_ALL}\n")
        
        # Failed scans
        failed_sites = [r for r in self.all_results if not r['scanner']]
        if failed_sites:
            print(f"{Fore.MAGENTA}╔═══ FAILED/NOT WORDPRESS ({len(failed_sites)}) ═══╗{Style.RESET_ALL}")
            for result in failed_sites:
                print(f"{Fore.MAGENTA}├─ {result['target']}{Style.RESET_ALL}")
            print(f"{Fore.MAGENTA}╰────────────────────────────────────────────────────────────────────────{Style.RESET_ALL}\n")
        
        # Statistics
        total_critical = sum(r['summary'].get('critical', 0) for r in self.all_results if r['scanner'])
        total_high = sum(r['summary'].get('high', 0) for r in self.all_results if r['scanner'])
        
        print(f"\n{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}OVERALL STATISTICS{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
        print(f"{Fore.RED}Total Critical Vulnerabilities: {total_critical}{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}Total High Severity: {total_high}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}Sites Scanned: {len([r for r in self.all_results if r['scanner']])}{Style.RESET_ALL}")
        print(f"{Fore.RED}Vulnerable Sites: {len(vulnerable_sites)}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}Clean Sites: {len(clean_sites)}{Style.RESET_ALL}")
        
        if vulnerable_sites:
            print(f"\n{Fore.RED}{'!'*80}")
            print(f"  CRITICAL: {len(vulnerable_sites)} site(s) have exploitable vulnerabilities!")
            print(f"  These allow UNAUTHENTICATED remote code execution!")
            print(f"{'!'*80}{Style.RESET_ALL}")
    
    def save_incremental_results(self):
        """Save results incrementally during scan"""
        try:
            # Save to temporary JSON file
            temp_json = 'scan_progress.json'
            export_data = []
            for result in self.all_results:
                if result['scanner']:
                    export_data.append({
                        'target': result['target'],
                        'summary': result['summary'],
                        'vulnerabilities': {
                            'critical': result['scanner'].results['critical'],
                            'high': result['scanner'].results['high'],
                            'medium': result['scanner'].results['medium']
                        }
                    })
                else:
                    export_data.append({
                        'target': result['target'],
                        'error': result['summary'].get('error', 'Unknown error')
                    })
            
            with open(temp_json, 'w', encoding='utf-8') as f:
                json.dump(export_data, f, indent=4, ensure_ascii=False)
            
            # Save vulnerable sites list immediately
            vulnerable_sites = [r for r in self.all_results 
                              if r['scanner'] and (r['summary']['critical'] > 0 or r['summary']['high'] > 0)]
            
            if vulnerable_sites:
                with open('vulnerable_sites_progress.txt', 'w', encoding='utf-8') as f:
                    f.write(f"VULNERABLE SITES - LIVE PROGRESS (Scanned: {self.progress_counter})\n")
                    f.write("="*80 + "\n\n")
                    for result in vulnerable_sites:
                        summary = result['summary']
                        f.write(f"{result['target']} - Critical: {summary['critical']}, High: {summary['high']}\n")
                        if result['scanner']:
                            for vuln in summary['vulnerabilities'][:3]:
                                f.write(f"  └─ {vuln['cve']}: {vuln['name']}\n")
                        f.write("\n")
        except Exception as e:
            # Silently fail to not interrupt scanning
            pass
    
    def export_results(self, json_file='mass_scan_results.json', csv_file='mass_scan_results.csv', vuln_file='vulnerable_sites.txt'):
        """Export all results to JSON, CSV, and detailed TXT"""
        # Export JSON
        export_data = []
        for result in self.all_results:
            if result['scanner']:
                export_data.append({
                    'target': result['target'],
                    'summary': result['summary'],
                    'vulnerabilities': {
                        'critical': result['scanner'].results['critical'],
                        'high': result['scanner'].results['high'],
                        'medium': result['scanner'].results['medium']
                    }
                })
            else:
                export_data.append({
                    'target': result['target'],
                    'error': result['summary'].get('error', 'Unknown error')
                })
        
        with open(json_file, 'w', encoding='utf-8') as f:
            json.dump(export_data, f, indent=4, ensure_ascii=False)
        print(f"\n{Fore.GREEN}[✓] Results exported to {json_file}{Style.RESET_ALL}")
        
        # Export CSV
        with open(csv_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(['Target', 'Status', 'Critical', 'High', 'Medium', 'Safe', 'Vulnerabilities'])
            
            for result in self.all_results:
                if result['scanner']:
                    summary = result['summary']
                    vulns = ', '.join([f"{v['cve']}: {v['name']}" for v in summary['vulnerabilities'][:5]])
                    writer.writerow([
                        result['target'],
                        'Vulnerable' if (summary['critical'] > 0 or summary['high'] > 0) else 'Clean',
                        summary['critical'],
                        summary['high'],
                        summary['medium'],
                        summary['safe'],
                        vulns
                    ])
                else:
                    writer.writerow([
                        result['target'],
                        'Failed',
                        'N/A', 'N/A', 'N/A', 'N/A',
                        result['summary'].get('error', 'Unknown')
                    ])
        
        print(f"{Fore.GREEN}[✓] Results exported to {csv_file}{Style.RESET_ALL}")
        
        # Export detailed vulnerable sites to TXT
        vulnerable_sites = [r for r in self.all_results 
                          if r['scanner'] and (r['summary']['critical'] > 0 or r['summary']['high'] > 0)]
        
        if vulnerable_sites:
            with open(vuln_file, 'w', encoding='utf-8') as f:
                f.write("="*80 + "\n")
                f.write("VULNERABLE WORDPRESS SITES - DETAILED REPORT\n")
                f.write("="*80 + "\n")
                f.write(f"Scan Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"Total Vulnerable Sites: {len(vulnerable_sites)}\n")
                f.write("="*80 + "\n\n")
                
                for i, result in enumerate(vulnerable_sites, 1):
                    summary = result['summary']
                    scanner = result['scanner']
                    
                    f.write(f"\n{'='*80}\n")
                    f.write(f"[{i}] TARGET: {result['target']}\n")
                    f.write(f"{'='*80}\n\n")
                    
                    f.write(f"SUMMARY:\n")
                    f.write(f"  - Critical Vulnerabilities: {summary['critical']}\n")
                    f.write(f"  - High Severity: {summary['high']}\n")
                    f.write(f"  - Medium Severity: {summary['medium']}\n")
                    f.write(f"  - Safe Plugins/Themes: {summary['safe']}\n\n")
                    
                    # Critical vulnerabilities
                    if scanner.results['critical']:
                        f.write(f"CRITICAL VULNERABILITIES ({len(scanner.results['critical'])}):\n")
                        f.write("-" * 80 + "\n")
                        for vuln in scanner.results['critical']:
                            f.write(f"\n  ► CVE: {vuln['cve']}\n")
                            f.write(f"    Name: {vuln['name']}\n")
                            f.write(f"    Type: {vuln['type'].upper()}\n")
                            f.write(f"    Detected Version: {vuln.get('detected_version', 'Unknown')}\n")
                            f.write(f"    Fixed Version: {vuln['fixed_version']}\n")
                            f.write(f"    CVSS Score: {vuln['cvss']}\n")
                            f.write(f"    Description: {vuln['description']}\n")
                            f.write(f"    Status: {'NO FIX AVAILABLE' if vuln['fixed_version'] in ['REMOVED', 'NO_FIX'] else 'PATCH AVAILABLE'}\n")
                            f.write("\n")
                    
                    # High severity vulnerabilities
                    if scanner.results['high']:
                        f.write(f"\nHIGH SEVERITY VULNERABILITIES ({len(scanner.results['high'])}):\n")
                        f.write("-" * 80 + "\n")
                        for vuln in scanner.results['high']:
                            f.write(f"\n  ► CVE: {vuln['cve']}\n")
                            f.write(f"    Name: {vuln['name']}\n")
                            f.write(f"    Type: {vuln['type'].upper()}\n")
                            f.write(f"    Detected Version: {vuln.get('detected_version', 'Unknown')}\n")
                            f.write(f"    Fixed Version: {vuln['fixed_version']}\n")
                            f.write(f"    CVSS Score: {vuln['cvss']}\n")
                            f.write(f"    Description: {vuln['description']}\n")
                            f.write("\n")
                    
                    # Medium/Warning
                    if scanner.results['medium']:
                        f.write(f"\nWARNINGS/MEDIUM ({len(scanner.results['medium'])}):\n")
                        f.write("-" * 80 + "\n")
                        for vuln in scanner.results['medium']:
                            f.write(f"\n  ► CVE: {vuln['cve']}\n")
                            f.write(f"    Name: {vuln['name']}\n")
                            f.write(f"    Type: {vuln['type'].upper()}\n")
                            f.write(f"    Note: Version could not be detected - manual verification needed\n")
                            f.write(f"    Description: {vuln['description']}\n")
                            f.write("\n")
                    
                    f.write("\n" + "="*80 + "\n")
                
                # Summary at the end
                f.write(f"\n\n{'='*80}\n")
                f.write("QUICK REFERENCE - VULNERABLE SITES LIST\n")
                f.write(f"{'='*80}\n\n")
                for result in vulnerable_sites:
                    f.write(f"{result['target']}\n")
                
                f.write(f"\n{'='*80}\n")
                f.write("END OF REPORT\n")
                f.write(f"{'='*80}\n")
            
            print(f"{Fore.GREEN}[✓] Vulnerable sites detailed report exported to {vuln_file}{Style.RESET_ALL}")
            print(f"{Fore.YELLOW}[!] {len(vulnerable_sites)} vulnerable site(s) documented{Style.RESET_ALL}")
        else:
            print(f"{Fore.GREEN}[✓] No vulnerable sites found - no TXT report generated{Style.RESET_ALL}")

def main():
    if len(sys.argv) < 2:
        print(f"{Fore.YELLOW}WordPress RCE Mass Scanner - By Shada Kurdistani{Style.RESET_ALL}")
        print(f"\n{Fore.YELLOW}Usage:{Style.RESET_ALL}")
        print(f"  Single Target:  python {sys.argv[0]} <url>")
        print(f"  Mass Scan:      python {sys.argv[0]} --mass <targets.txt> [--threads <number>] [--export] [--show-requests]")
        print(f"\n{Fore.YELLOW}Examples:{Style.RESET_ALL}")
        print(f"  python {sys.argv[0]} http://example.com")
        print(f"  python {sys.argv[0]} --mass targets.txt")
        print(f"  python {sys.argv[0]} --mass targets.txt --threads 50")
        print(f"  python {sys.argv[0]} --mass targets.txt --threads 30 --export")
        print(f"  python {sys.argv[0]} --mass targets.txt --show-requests  # Show all URLs checked")
        print(f"\n{Fore.YELLOW}Target file format (one per line):{Style.RESET_ALL}")
        print(f"  http://example1.com")
        print(f"  https://example2.com")
        print(f"  example3.com")
        print(f"\n{Fore.CYAN}Performance:{Style.RESET_ALL}")
        print(f"  Default threads: 20 (balanced)")
        print(f"  Fast mode: --threads 50 (aggressive)")
        print(f"  Ultra mode: --threads 100 (very aggressive)")
        sys.exit(1)
    
    # Mass scan mode
    if '--mass' in sys.argv:
        idx = sys.argv.index('--mass')
        if idx + 1 >= len(sys.argv):
            print(f"{Fore.RED}[✗] Please specify targets file{Style.RESET_ALL}")
            sys.exit(1)
        
        targets_file = sys.argv[idx + 1]
        
        # Get threads
        threads = 20
        if '--threads' in sys.argv:
            threads_idx = sys.argv.index('--threads')
            if threads_idx + 1 < len(sys.argv):
                try:
                    threads = int(sys.argv[threads_idx + 1])
                except:
                    print(f"{Fore.YELLOW}[!] Invalid threads, using default 20{Style.RESET_ALL}")
        
        # Check if show-requests flag is set
        show_requests = '--show-requests' in sys.argv
        
        mass_scanner = MassScanner(targets_file, threads=threads)
        
        # Enable request logging if flag is set
        if show_requests:
            print(f"{Fore.CYAN}[*] Request logging ENABLED - showing all URLs checked{Style.RESET_ALL}")
            # Monkey patch to enable logging
            original_scan = mass_scanner.scan_target
            def scan_with_logging(target, total_targets):
                scanner = WordPressRCEScanner(target, verbose=False, show_requests=True)
                print(f"\n{Fore.YELLOW}[Scanning: {target}]{Style.RESET_ALL}")
                success = scanner.run_scan()
                
                with mass_scanner.lock:
                    mass_scanner.progress_counter += 1
                    progress = f"[{mass_scanner.progress_counter}/{total_targets}]"
                
                if success:
                    summary = scanner.get_summary()
                    with mass_scanner.lock:
                        mass_scanner.all_results.append({'target': target, 'scanner': scanner, 'summary': summary})
                        mass_scanner.wp_found += 1
                        if summary['critical'] > 0 or summary['high'] > 0:
                            mass_scanner.vulnerable_found += 1
                    
                    status_color = Fore.RED if summary['critical'] > 0 or summary['high'] > 0 else Fore.GREEN
                    status = "VULNERABLE" if summary['critical'] > 0 or summary['high'] > 0 else "CLEAN"
                    print(f"{progress} {status_color}[{status}]{Style.RESET_ALL} {target}")
                else:
                    with mass_scanner.lock:
                        mass_scanner.all_results.append({'target': target, 'scanner': None, 'summary': {'error': 'Not WordPress or unreachable'}})
                    print(f"{progress} {Fore.BLUE}[SKIP]{Style.RESET_ALL} {target}")
                
                return target
            
            mass_scanner.scan_target = scan_with_logging
        
        mass_scanner.run_mass_scan()
        
        if '--export' in sys.argv:
            mass_scanner.export_results()
    
    # Single target mode
    else:
        target = sys.argv[1]
        
        banner = f"""
{Fore.CYAN}╔══════════════════════════════════════════════════════════════════╗
║    WordPress Unauthenticated RCE Scanner                        ║
║    Total CVEs: 30+ Critical Vulnerabilities                     ║
║    2019-2025 Coverage | Plugins & Themes                        ║
╚══════════════════════════════════════════════════════════════════╝{Style.RESET_ALL}
"""
        print(banner)
        
        scanner = WordPressRCEScanner(target, verbose=True)
        success = scanner.run_scan()
        
        if success:
            summary = scanner.get_summary()
            
            print(f"\n{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
            print(f"{Fore.CYAN}SCAN SUMMARY{Style.RESET_ALL}")
            print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
            print(f"{Fore.RED}Critical: {summary['critical']}{Style.RESET_ALL}")
            print(f"{Fore.YELLOW}High: {summary['high']}{Style.RESET_ALL}")
            print(f"{Fore.MAGENTA}Medium: {summary['medium']}{Style.RESET_ALL}")
            print(f"{Fore.GREEN}Safe: {summary['safe']}{Style.RESET_ALL}")
            
            if summary['critical'] > 0 or summary['high'] > 0:
                print(f"\n{Fore.RED}{'!'*80}")
                print(f"  CRITICAL VULNERABILITIES DETECTED!")
                print(f"  Immediate patching required!")
                print(f"{'!'*80}{Style.RESET_ALL}")

if __name__ == '__main__':
    main()