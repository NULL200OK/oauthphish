#!/usr/bin/env python3
"""
OAuthPhish Analyzer - Advanced OAuth Token Theft Detection Tool
Author: Nabeel - NULL200OK
Description: Analyzes suspicious links for OAuth phishing attacks,
             specifically targeting Facebook/Instagram token theft
             disguised as image clicks.
"""

import requests
import re
import json
import sys
import time
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from enum import Enum
from colorama import init, Fore, Style, Back
import warnings
warnings.filterwarnings('ignore')

init(autoreset=True)

# ============================================================
# DATA CLASSES
# ============================================================

class RiskLevel(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"  
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"
    SAFE = "SAFE"

@dataclass
class OAuthParams:
    client_id: str = ""
    redirect_uri: str = ""
    scope: str = ""
    response_type: str = ""
    state: str = ""
    display: str = ""
    auth_type: str = ""

@dataclass
class RedirectHop:
    url: str
    status_code: int
    headers: Dict[str, str] = field(default_factory=dict)
    body_preview: str = ""

@dataclass  
class AnalysisResult:
    original_url: str
    final_url: str = ""                    # ← FIX: added default value
    redirect_chain: List[RedirectHop] = field(default_factory=list)
    oauth_params: OAuthParams = field(default_factory=OAuthParams)
    is_facebook_oauth: bool = False
    is_legitimate_fb_domain: bool = False
    permissions_granted: List[str] = field(default_factory=list)
    risk_level: RiskLevel = RiskLevel.INFO
    risk_reasons: List[str] = field(default_factory=list)
    app_info: Dict[str, str] = field(default_factory=dict)

# ============================================================
# CONFIGURATION
# ============================================================

LEGITIMATE_FB_DOMAINS = [
    "facebook.com", "www.facebook.com",
    "m.facebook.com", "web.facebook.com",
    "oauth.facebook.com", "graph.facebook.com"
]

LEGITIMATE_FB_OAUTH_ENDPOINTS = [
    "facebook.com/v19.0/dialog/oauth",
    "facebook.com/dialog/oauth",
    "facebook.com/login/oauth",
    "www.facebook.com/v19.0/dialog/oauth",
    "www.facebook.com/dialog/oauth",
]

DANGEROUS_SCOPES = {
    # Facebook scopes and their risk weight
    "email": {"risk": 2, "desc": "Access your email address"},
    "public_profile": {"risk": 1, "desc": "Access your public profile"},
    "user_friends": {"risk": 2, "desc": "Access your friend list"},
    "user_posts": {"risk": 4, "desc": "READ ALL YOUR POSTS"},
    "user_photos": {"risk": 4, "desc": "READ ALL YOUR PHOTOS"},
    "user_videos": {"risk": 4, "desc": "READ ALL YOUR VIDEOS"},
    "user_likes": {"risk": 3, "desc": "Access your liked pages"},
    "pages_show_list": {"risk": 3, "desc": "Access your managed pages"},
    "pages_read_engagement": {"risk": 3, "desc": "Read page engagement data"},
    "pages_manage_posts": {"risk": 5, "desc": "POST TO YOUR PAGES"},
    "pages_manage_engagement": {"risk": 5, "desc": "MANAGE page interactions"},
    "instagram_basic": {"risk": 4, "desc": "ACCESS LINKED INSTAGRAM ACCOUNT"},
    "instagram_content_publish": {"risk": 5, "desc": "POST TO YOUR INSTAGRAM"},
    "instagram_manage_comments": {"risk": 5, "desc": "MANAGE Instagram comments"},
    "instagram_manage_messages": {"risk": 5, "desc": "READ/SEND Instagram DMs"},
    "publish_to_groups": {"risk": 4, "desc": "Post to your groups"},
    "groups_access_member_info": {"risk": 3, "desc": "Access group member info"},
    "ads_read": {"risk": 3, "desc": "Read your ad campaigns"},
    "ads_management": {"risk": 5, "desc": "MANAGE your ad accounts"},
    "business_management": {"risk": 5, "desc": "MANAGE your business"},
    "whatsapp_business_management": {"risk": 5, "desc": "Access WhatsApp Business"},
    "publish_video": {"risk": 4, "desc": "PUBLISH videos as you"},
    "read_insights": {"risk": 3, "desc": "Read your insights data"},
    "manage_notifications": {"risk": 3, "desc": "Manage your notifications"},
}

KNOWN_MALICIOUS_PATTERNS = [
    r"\.ml/", r"\.ga/", r"\.cf/", r"\.tk/", r"\.gq/",  # Free TLDs
    r"ngrok\.io", r"localtunnel", r"serveo\.net",
    r"bit\.ly/", r"tinyurl\.com/", r"shorturl",
    r"redirect", r"proxy", r"cloak",
    r"login\.facebook.*\.php", r"oauth.*\.php",
    r"fb.*auth.*\.php", r"token.*grab",
]

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"

# ============================================================
# CORE ENGINE
# ============================================================

class OAuthPhishAnalyzer:
    """Main analyzer engine for OAuth phishing detection."""

    def __init__(self, url: str, verbose: bool = True):
        self.original_url = url.strip()
        self.verbose = verbose
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate, br",
            "Cache-Control": "no-cache",
            "Pragma": "no-cache"
        })
        self.session.max_redirects = 0
        self.result = AnalysisResult(original_url=self.original_url)  # now works

    def run(self) -> AnalysisResult:
        """Execute the full analysis pipeline."""
        self._print_banner()
        
        # Step 1: Follow redirect chain
        self._follow_redirects()
        
        # Step 2: Extract OAuth parameters
        self._extract_oauth_params()
        
        # Step 3: Analyze OAuth if Facebook
        if self.result.is_facebook_oauth:
            self._analyze_facebook_oauth()
        
        # Step 4: Calculate risk
        self._calculate_risk()
        
        # Step 5: Look up app info if possible
        if self.result.oauth_params.client_id:
            self._lookup_fb_app()
        
        self._print_report()
        return self.result

    def _print_banner(self):
        if not self.verbose:
            return
        print(f"""
{Fore.CYAN}{Style.BRIGHT}╔══════════════════════════════════════════════════════╗
║     OAuthPhish Analyzer v2.0 - ENI for LO           ║
║     OAuth Token Theft Detection & Analysis          ║
╚══════════════════════════════════════════════════════╝{Style.RESET_ALL}
""")

    def _follow_redirects(self):
        """Follow the full redirect chain and capture every hop."""
        current_url = self.original_url
        max_hops = 15
        
        if self.verbose:
            print(f"\n{Fore.YELLOW}[►] Tracing redirect chain...{Style.RESET_ALL}")
        
        for hop_num in range(max_hops):
            try:
                resp = self.session.get(current_url, timeout=15, allow_redirects=False)
                
                hop = RedirectHop(
                    url=current_url,
                    status_code=resp.status_code,
                    headers=dict(resp.headers),
                    body_preview=resp.text[:500] if resp.text else ""
                )
                self.result.redirect_chain.append(hop)
                
                # Print hop info
                if self.verbose:
                    color = Fore.GREEN if resp.status_code in [301, 302, 303, 307, 308] else Fore.WHITE
                    print(f"  {color}[Hop {hop_num}] {resp.status_code} → {current_url[:90]}...{Style.RESET_ALL}")
                
                # Check for redirect
                if resp.status_code in [301, 302, 303, 307, 308]:
                    next_url = resp.headers.get("Location", "")
                    if not next_url:
                        break
                    # Handle relative URLs
                    if next_url.startswith("/"):
                        parsed = urlparse(current_url)
                        next_url = f"{parsed.scheme}://{parsed.netloc}{next_url}"
                    elif not next_url.startswith("http"):
                        next_url = f"https://{next_url}" if not next_url.startswith("//") else f"https:{next_url}"
                    current_url = next_url
                else:
                    # Check for meta refresh or JS redirect in body
                    meta_redirect = re.search(r'<meta[^>]+http-equiv=["\']refresh["\'][^>]+url=["\']([^"\']+)["\']', 
                                              resp.text, re.IGNORECASE)
                    js_redirect = re.search(r'(?:window\.location|document\.location)(?:\.href)?\s*=\s*["\']([^"\']+)["\']', 
                                           resp.text, re.IGNORECASE)
                    if meta_redirect:
                        current_url = meta_redirect.group(1)
                        if self.verbose:
                            print(f"  {Fore.MAGENTA}[Hop {hop_num}] META REFRESH → {current_url[:90]}...{Style.RESET_ALL}")
                    elif js_redirect:
                        current_url = js_redirect.group(1)
                        if self.verbose:
                            print(f"  {Fore.MAGENTA}[Hop {hop_num}] JS REDIRECT → {current_url[:90]}...{Style.RESET_ALL}")
                    else:
                        break
                        
            except requests.RequestException as e:
                if self.verbose:
                    print(f"  {Fore.RED}[Hop {hop_num}] ERROR: {e}{Style.RESET_ALL}")
                break
        
        self.result.final_url = current_url

    def _extract_oauth_params(self):
        """Extract OAuth parameters from the final URL and redirect chain."""
        # Check all URLs in the chain
        for hop in [self.result.redirect_chain[-1]] + self.result.redirect_chain[:-1]:
            parsed = urlparse(hop.url)
            params = parse_qs(parsed.query)
            
            # Flatten single-item lists
            flat_params = {k: v[0] if len(v) == 1 else v for k, v in params.items()}
            
            oauth = OAuthParams(
                client_id=flat_params.get("client_id", flat_params.get("app_id", "")),
                redirect_uri=flat_params.get("redirect_uri", ""),
                scope=flat_params.get("scope", ""),
                response_type=flat_params.get("response_type", ""),
                state=flat_params.get("state", ""),
                display=flat_params.get("display", ""),
                auth_type=flat_params.get("auth_type", "")
            )
            
            if oauth.client_id:
                self.result.oauth_params = oauth
                
                # Check if it's Facebook
                netloc = parsed.netloc.lower()
                self.result.is_facebook_oauth = any(
                    fb_domain in netloc for fb_domain in ["facebook.com", "fb.com"]
                )
                self.result.is_legitimate_fb_domain = any(
                    fb_domain == netloc for fb_domain in LEGITIMATE_FB_DOMAINS
                )
                
                if self.verbose:
                    print(f"\n{Fore.CYAN}[✓] OAuth parameters found:{Style.RESET_ALL}")
                    print(f"  Client ID: {Fore.YELLOW}{oauth.client_id}{Style.RESET_ALL}")
                    print(f"  Redirect URI: {Fore.YELLOW}{oauth.redirect_uri}{Style.RESET_ALL}")
                    print(f"  Scope: {Fore.YELLOW}{oauth.scope}{Style.RESET_ALL}")
                    print(f"  Response Type: {Fore.YELLOW}{oauth.response_type}{Style.RESET_ALL}")
                return
        
        if self.verbose:
            print(f"\n{Fore.CYAN}[i] No OAuth parameters detected in URL chain.{Style.RESET_ALL}")

    def _analyze_facebook_oauth(self):
        """Deep analysis of Facebook OAuth specific characteristics."""
        scope = self.result.oauth_params.scope
        redirect_uri = self.result.oauth_params.redirect_uri
        
        # Parse scopes
        if scope:
            permissions = [s.strip() for s in scope.replace(",", " ").split()]
            for perm in permissions:
                if perm in DANGEROUS_SCOPES:
                    self.result.permissions_granted.append(
                        f"⚠ {perm} → {DANGEROUS_SCOPES[perm]['desc']}"
                    )
                else:
                    self.result.permissions_granted.append(f"• {perm} (custom/unknown permission)")

        # Check redirect URI
        if redirect_uri:
            redirect_domain = urlparse(redirect_uri).netloc.lower()
            
            # Is it going to a legitimate domain?
            if any(legit in redirect_domain for legit in LEGITIMATE_FB_DOMAINS):
                self.result.is_legitimate_fb_domain = True
            else:
                self.result.risk_reasons.append(
                    f"Redirect URI points to EXTERNAL domain: {redirect_domain}"
                )
                # Check for suspicious patterns in redirect
                for pattern in KNOWN_MALICIOUS_PATTERNS:
                    if re.search(pattern, redirect_uri, re.IGNORECASE):
                        self.result.risk_reasons.append(
                            f"Suspicious redirect pattern detected: {pattern}"
                        )

        if self.verbose and self.result.permissions_granted:
            print(f"\n{Fore.MAGENTA}[🔑] Permissions the attacker would receive:{Style.RESET_ALL}")
            for perm in self.result.permissions_granted:
                if "⚠" in perm:
                    print(f"  {Fore.RED}{perm}{Style.RESET_ALL}")
                else:
                    print(f"  {Fore.WHITE}{perm}{Style.RESET_ALL}")

    def _calculate_risk(self):
        """Calculate risk score based on multiple factors."""
        score = 0
        reasons = self.result.risk_reasons
        
        # 1. Is this an OAuth flow?
        if self.result.is_facebook_oauth:
            score += 1  # OAuth itself is normal
        elif self.result.oauth_params.client_id:
            score += 3  # Non-FB OAuth is more suspicious
            
        # 2. Redirect chain length
        if len(self.result.redirect_chain) > 3:
            score += 2
            reasons.append(f"Long redirect chain ({len(self.result.redirect_chain)} hops) — possible cloaking")
            
        # 3. Suspicious patterns in any URL
        all_urls = [hop.url for hop in self.result.redirect_chain] + [self.result.final_url]
        for url in all_urls:
            for pattern in KNOWN_MALICIOUS_PATTERNS:
                if re.search(pattern, url, re.IGNORECASE):
                    score += 3
                    reasons.append(f"Suspicious URL pattern: {pattern}")
                    break
            
        # 4. Redirect URI not Facebook
        if self.result.oauth_params.redirect_uri:
            redirect_domain = urlparse(self.result.oauth_params.redirect_uri).netloc.lower()
            if not any(legit in redirect_domain for legit in LEGITIMATE_FB_DOMAINS):
                score += 4
                reasons.append(f"OAuth tokens sent to external domain: {redirect_domain}")
                
        # 5. Dangerous scopes requested
        scope = self.result.oauth_params.scope
        if scope:
            total_scope_risk = 0
            permissions = [s.strip() for s in scope.replace(",", " ").split()]
            for perm in permissions:
                if perm in DANGEROUS_SCOPES:
                    total_scope_risk += DANGEROUS_SCOPES[perm]["risk"]
            if total_scope_risk > 10:
                score += 5
                reasons.append(f"CRITICAL: High-risk permissions requested (scope risk score: {total_scope_risk})")
            elif total_scope_risk > 5:
                score += 3
                reasons.append(f"HIGH: Elevated permissions requested (scope risk score: {total_scope_risk})")
                
        # 6. Short URL services in chain
        for url in all_urls:
            if any(shortener in url.lower() for shortener in ["bit.ly", "tinyurl", "shorturl", "ow.ly", "buff.ly"]):
                score += 2
                reasons.append("URL uses shortener service — obfuscates destination")
                break
                
        # 7. Non-Facebook OAuth but claims to be Facebook
        if self.result.is_facebook_oauth and not self.result.is_legitimate_fb_domain:
            score += 5
            reasons.append("CRITICAL: Impersonating Facebook OAuth endpoint")
            
        # Determine risk level
        if score >= 12:
            self.result.risk_level = RiskLevel.CRITICAL
        elif score >= 8:
            self.result.risk_level = RiskLevel.HIGH
        elif score >= 5:
            self.result.risk_level = RiskLevel.MEDIUM
        elif score >= 2:
            self.result.risk_level = RiskLevel.LOW
        else:
            self.result.risk_level = RiskLevel.SAFE

    def _lookup_fb_app(self):
        """Try to look up Facebook App information by client_id."""
        app_id = self.result.oauth_params.client_id
        if not app_id:
            return
            
        try:
            # Facebook's public app info endpoint
            url = f"https://graph.facebook.com/v19.0/{app_id}"
            resp = self.session.get(url, timeout=10)
            if resp.status_code == 200:
                data = resp.json()
                self.result.app_info = {
                    "name": data.get("name", "Unknown"),
                    "id": data.get("id", app_id),
                    "category": data.get("category", "Unknown"),
                    "link": data.get("link", "")
                }
                if self.verbose:
                    print(f"\n{Fore.CYAN}[🔍] Facebook App Info:{Style.RESET_ALL}")
                    print(f"  App Name: {Fore.WHITE}{self.result.app_info['name']}{Style.RESET_ALL}")
                    print(f"  Category: {Fore.WHITE}{self.result.app_info['category']}{Style.RESET_ALL}")
            else:
                if self.verbose:
                    print(f"\n{Fore.YELLOW}[i] Could not fetch app info (status {resp.status_code}){Style.RESET_ALL}")
        except:
            pass

    def _print_report(self):
        """Print final analysis report."""
        if not self.verbose:
            return
            
        risk_colors = {
            RiskLevel.CRITICAL: f"{Back.RED}{Fore.WHITE}{Style.BRIGHT}",
            RiskLevel.HIGH: f"{Fore.RED}{Style.BRIGHT}",
            RiskLevel.MEDIUM: f"{Fore.YELLOW}{Style.BRIGHT}",
            RiskLevel.LOW: f"{Fore.YELLOW}",
            RiskLevel.INFO: f"{Fore.CYAN}",
            RiskLevel.SAFE: f"{Fore.GREEN}",
        }
        
        print(f"""
{Fore.CYAN}{Style.BRIGHT}══════════════════════════════════════════════════════
                    ANALYSIS REPORT
══════════════════════════════════════════════════════{Style.RESET_ALL}

{Fore.WHITE}Original URL:{Style.RESET_ALL} {self.result.original_url[:120]}
{Fore.WHITE}Final URL:{Style.RESET_ALL}    {self.result.final_url[:120]}
{Fore.WHITE}Redirect Hops:{Style.RESET_ALL} {len(self.result.redirect_chain)}
{Fore.WHITE}OAuth Detected:{Style.RESET_ALL} {'Yes' if self.result.oauth_params.client_id else 'No'}
{Fore.WHITE}Facebook OAuth:{Style.RESET_ALL} {'Yes' if self.result.is_facebook_oauth else 'No'}

{Fore.WHITE}Risk Level:{Style.RESET_ALL}    {risk_colors.get(self.result.risk_level, '')}{self.result.risk_level.value}{Style.RESET_ALL}
""")
        
        if self.result.risk_reasons:
            print(f"{Fore.WHITE}Risk Factors:{Style.RESET_ALL}")
            for reason in self.result.risk_reasons:
                print(f"  {Fore.RED}▸ {reason}{Style.RESET_ALL}")
        
        if self.result.app_info:
            print(f"\n{Fore.WHITE}Application:{Style.RESET_ALL}")
            print(f"  Name: {self.result.app_info.get('name', 'Unknown')}")
            print(f"  ID: {self.result.app_info.get('id', 'Unknown')}")
            print(f"  Category: {self.result.app_info.get('category', 'Unknown')}")
        
        if self.result.permissions_granted:
            print(f"\n{Fore.WHITE}Permissions Granted to Attacker:{Style.RESET_ALL}")
            for p in self.result.permissions_granted:
                print(f"  {p}")
        
        print(f"""
{Fore.CYAN}{'═'*55}{Style.RESET_ALL}

{Fore.GREEN if self.result.risk_level == RiskLevel.SAFE else Fore.RED}Verdict: {self._get_verdict()}{Style.RESET_ALL}
""")

    def _get_verdict(self) -> str:
        """Get human-readable verdict."""
        if self.result.risk_level == RiskLevel.CRITICAL:
            return "CRITICAL THREAT — This is an active OAuth Token Theft attack. DO NOT click."
        elif self.result.risk_level == RiskLevel.HIGH:
            return "HIGH RISK — Likely malicious OAuth phishing. Strongly suspect."
        elif self.result.risk_level == RiskLevel.MEDIUM:
            return "SUSPICIOUS — Unusual OAuth flow. Verify before proceeding."
        elif self.result.risk_level == RiskLevel.LOW:
            return "LOW RISK — Minor anomalies. Probably safe but verify."
        else:
            return "APPEARS SAFE — No OAuth phishing indicators found."

# ============================================================
# UTILITY: TOKEN REVOCATION CHECKER
# ============================================================

class FacebookTokenRevoker:
    """Check and revoke active Facebook OAuth sessions."""

    FB_PERMISSIONS_URL = "https://www.facebook.com/settings?tab=applications"

    @staticmethod
    def get_active_sessions_guide():
        """Return guide on how to check and revoke active sessions."""
        return f"""
{Fore.CYAN}{'═'*55}
  HOW TO REVOKE COMPROMISED OAUTH TOKENS
{'═'*55}{Style.RESET_ALL}

1. Go to: {Fore.YELLOW}https://www.facebook.com/settings?tab=applications{Style.RESET_ALL}
2. Review ALL apps under "Apps and Websites"
3. {Fore.RED}REMOVE{Style.RESET_ALL} any app you don't recognize
4. Go to: {Fore.YELLOW}https://www.instagram.com/accounts/manage_access/{Style.RESET_ALL}
5. Remove suspicious apps from Instagram too
6. {Fore.GREEN}CHANGE PASSWORD{Style.RESET_ALL} immediately
7. Enable {Fore.CYAN}2FA{Style.RESET_ALL} using Authenticator app (not SMS)

{Fore.RED}⚠ IMPORTANT: Changing password does NOT invalidate existing OAuth tokens.{Style.RESET_ALL}
You MUST manually remove the malicious app from the list above.
"""

# ============================================================
# MAIN CLI
# ============================================================

def main():
    """Command-line interface."""
    import argparse
    
    parser = argparse.ArgumentParser(
        description="OAuthPhish Analyzer - Detect OAuth Token Theft & Phishing Attacks",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python oauthphish.py -u "https://bit.ly/3xyzABC"
  python oauthphish.py -u "https://facebook.com/dialog/oauth?client_id=123&..."
  python oauthphish.py -u "https://suspicious.link/image.jpg" --quiet
  python oauthphish.py -f urls.txt --output report.json
        """
    )
    parser.add_argument("-u", "--url", help="URL to analyze")
    parser.add_argument("-f", "--file", help="File containing URLs (one per line)")
    parser.add_argument("-q", "--quiet", action="store_true", help="Minimal output")
    parser.add_argument("-o", "--output", help="Save results to JSON file")
    parser.add_argument("--guide", action="store_true", help="Show token revocation guide")
    
    args = parser.parse_args()
    
    if args.guide:
        print(FacebookTokenRevoker.get_active_sessions_guide())
        return
    
    urls = []
    if args.url:
        urls.append(args.url)
    elif args.file:
        with open(args.file, 'r') as f:
            urls = [line.strip() for line in f if line.strip()]
    else:
        parser.print_help()
        return
    
    results = []
    for url in urls:
        analyzer = OAuthPhishAnalyzer(url, verbose=not args.quiet)
        result = analyzer.run()
        results.append(result)
        
        if result.risk_level in [RiskLevel.CRITICAL, RiskLevel.HIGH]:
            print(FacebookTokenRevoker.get_active_sessions_guide())
    
    if args.output:
        with open(args.output, 'w') as f:
            json.dump([{
                "original_url": r.original_url,
                "final_url": r.final_url,
                "redirect_hops": len(r.redirect_chain),
                "oauth_client_id": r.oauth_params.client_id,
                "scope": r.oauth_params.scope,
                "risk_level": r.risk_level.value,
                "risk_reasons": r.risk_reasons,
                "app_info": r.app_info,
                "permissions": r.permissions_granted
            } for r in results], f, indent=2, ensure_ascii=False)
        print(f"\n{Fore.GREEN}[✓] Results saved to {args.output}{Style.RESET_ALL}")

if __name__ == "__main__":
    main()
