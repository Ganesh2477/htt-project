import base64
import ipaddress
import math
import re
from datetime import datetime
import requests
from config import Config
from models.db import get_db_connection, insert_returning_id
from utils.validators import validate_ip, validate_url

HTTP_TIMEOUT = 7

# Clearly labeled simulated demonstration telemetry (used ONLY when external APIs are unconfigured or fail)
DEMO_IP_PROFILES = {
    '8.8.8.8': {
        'country_code': 'US',
        'country': 'United States',
        'isp': 'Google LLC',
        'asn': 'AS15169',
        'classification': 'Clean / No Known Threat',
        'confidence_score': 0,
        'confidence_available': True,
        'reports_count': 0,
        'malicious_votes': 0,
        'summary': 'Public Google DNS resolver. Zero malicious indicators in demonstration baseline.',
    },
    '1.1.1.1': {
        'country_code': 'AU',
        'country': 'Australia',
        'isp': 'Cloudflare, Inc.',
        'asn': 'AS13335',
        'classification': 'Clean / No Known Threat',
        'confidence_score': 0,
        'confidence_available': True,
        'reports_count': 0,
        'malicious_votes': 0,
        'summary': 'Cloudflare public DNS resolver. Zero malicious indicators in demonstration baseline.',
    },
    '185.220.101.1': {
        'country_code': 'DE',
        'country': 'Germany',
        'isp': 'Tor Exit Relay Demo Network',
        'asn': 'AS205100',
        'classification': 'Suspicious',
        'confidence_score': 78,
        'confidence_available': True,
        'reports_count': 42,
        'malicious_votes': 4,
        'summary': 'Demonstration profile: anonymizing exit relay frequently flagged in perimeter telemetry.',
    },
    '45.155.205.91': {
        'country_code': 'RU',
        'country': 'Russia',
        'isp': 'Demo Hosting Provider',
        'asn': 'AS49870',
        'classification': 'Malicious',
        'confidence_score': 89,
        'confidence_available': True,
        'reports_count': 118,
        'malicious_votes': 9,
        'summary': 'Demonstration profile: repeated SSH credential stuffing reports.',
    },
    '91.240.118.172': {
        'country_code': 'UA',
        'country': 'Ukraine',
        'isp': 'Demo Transit ISP',
        'asn': 'AS204957',
        'classification': 'Malicious',
        'confidence_score': 91,
        'confidence_available': True,
        'reports_count': 96,
        'malicious_votes': 11,
        'summary': 'Demonstration profile: automated RDP/SMB brute-force source.',
    },
    '198.51.100.77': {
        'country_code': 'NL',
        'country': 'Netherlands',
        'isp': 'RFC 5737 TEST-NET-2',
        'asn': 'AS64496',
        'classification': 'Suspicious',
        'confidence_score': 72,
        'confidence_available': True,
        'reports_count': 19,
        'malicious_votes': 3,
        'summary': 'RFC 5737 documentation IP used for SOC demonstration scenarios.',
    },
    '203.0.113.45': {
        'country_code': 'US',
        'country': 'United States',
        'isp': 'RFC 5737 TEST-NET-3',
        'asn': 'AS64511',
        'classification': 'Unknown',
        'confidence_score': 0,
        'confidence_available': False,
        'reports_count': 0,
        'malicious_votes': 0,
        'summary': 'RFC 5737 documentation IP with no malicious reputation evidence.',
    },
}

SUSPICIOUS_TLDS = {'tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'click', 'work', 'zip', 'mov'}
PHISHING_KEYWORDS = {
    'login', 'verify', 'secure', 'account', 'update', 'signin', 'banking',
    'paypal', 'office365', 'microsoft', 'wallet', 'confirm', 'credential', 'auth',
}
EXECUTABLE_EXT_RE = re.compile(r'\.(exe|scr|bat|vbs|ps1|msi|apk|dll)(\?|$)', re.IGNORECASE)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    probs = [text.count(ch) / len(text) for ch in set(text)]
    return -sum(p * math.log2(p) for p in probs if p > 0)


def get_api_status() -> dict:
    vt = bool(Config.VIRUSTOTAL_API_KEY)
    abuse = bool(Config.ABUSEIPDB_API_KEY)
    otx = bool(Config.ALIENVAULT_OTX_API_KEY)
    has_any = vt or abuse or otx
    return {
        'mode': 'Live Threat APIs Configured' if has_any else 'Simulated Demo Mode',
        'providers': {
            'virustotal': vt,
            'abuseipdb': abuse,
            'alienvault_otx': otx,
        },
        'demo_fallback_enabled': Config.ENABLE_DEMO_FALLBACK,
    }


def _query_abuseipdb(ip_str: str) -> dict | None:
    if not Config.ABUSEIPDB_API_KEY:
        return None
    try:
        resp = requests.get(
            'https://api.abuseipdb.com/api/v2/check',
            headers={'Key': Config.ABUSEIPDB_API_KEY, 'Accept': 'application/json'},
            params={'ipAddress': ip_str, 'maxAgeInDays': 90},
            timeout=HTTP_TIMEOUT,
        )
        if resp.status_code == 200:
            return {'ok': True, 'data': resp.json().get('data', {})}
        if resp.status_code == 429:
            return {'ok': False, 'error': 'AbuseIPDB rate limit reached (HTTP 429)'}
        return {'ok': False, 'error': f'AbuseIPDB returned HTTP {resp.status_code}'}
    except requests.RequestException as exc:
        return {'ok': False, 'error': f'AbuseIPDB request error: {exc}'}


def _query_virustotal_ip(ip_str: str) -> dict | None:
    if not Config.VIRUSTOTAL_API_KEY:
        return None
    try:
        resp = requests.get(
            f'https://www.virustotal.com/api/v3/ip_addresses/{ip_str}',
            headers={'x-apikey': Config.VIRUSTOTAL_API_KEY},
            timeout=HTTP_TIMEOUT,
        )
        if resp.status_code == 200:
            attrs = resp.json().get('data', {}).get('attributes', {})
            return {'ok': True, 'data': attrs}
        if resp.status_code == 429:
            return {'ok': False, 'error': 'VirusTotal rate limit reached (HTTP 429)'}
        return {'ok': False, 'error': f'VirusTotal returned HTTP {resp.status_code}'}
    except requests.RequestException as exc:
        return {'ok': False, 'error': f'VirusTotal request error: {exc}'}


def _query_otx_ip(ip_str: str, is_v6: bool = False) -> dict | None:
    if not Config.ALIENVAULT_OTX_API_KEY:
        return None
    section = 'IPv6' if is_v6 else 'IPv4'
    try:
        resp = requests.get(
            f'https://otx.alienvault.com/api/v1/indicators/{section}/{ip_str}/general',
            headers={'X-OTX-API-KEY': Config.ALIENVAULT_OTX_API_KEY},
            timeout=HTTP_TIMEOUT,
        )
        if resp.status_code == 200:
            return {'ok': True, 'data': resp.json()}
        if resp.status_code == 429:
            return {'ok': False, 'error': 'AlienVault OTX rate limit reached (HTTP 429)'}
        return {'ok': False, 'error': f'AlienVault OTX returned HTTP {resp.status_code}'}
    except requests.RequestException as exc:
        return {'ok': False, 'error': f'AlienVault OTX request error: {exc}'}


def analyze_ip_address(raw_ip: str) -> tuple[dict | None, str | None]:
    ip_obj, err = validate_ip(raw_ip)
    if err:
        return None, err

    ip_str = str(ip_obj)
    ip_version = f'IPv{ip_obj.version}'
    is_private = bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
    )

    if is_private:
        return {
            'ip_address': ip_str,
            'ip_version': ip_version,
            'is_private': True,
            'country_code': 'LAN',
            'country': 'Private / Internal Network',
            'isp': 'RFC1918 / Reserved Range',
            'asn': 'Non-Routable',
            'classification': 'Private / Non-Routable',
            'confidence_score': 0,
            'confidence_available': False,
            'reports_count': 0,
            'malicious_votes': 0,
            'summary': (
                f'{ip_str} is a private, loopback, or reserved IP address and cannot be '
                'attributed to an external threat without internal telemetry.'
            ),
            'api_source': 'RFC Validation',
            'is_simulated': False,
            'raw_evidence': {'validation': 'private_or_reserved'},
        }, None

    # Query configured live external APIs
    abuse_res = _query_abuseipdb(ip_str)
    vt_res = _query_virustotal_ip(ip_str)
    otx_res = _query_otx_ip(ip_str, is_v6=(ip_obj.version == 6))

    live_sources = []
    api_errors = []
    raw_evidence = {}

    country_code = None
    country = None
    isp = None
    asn = None
    confidence_score = 0
    confidence_available = False
    reports_count = 0
    malicious_votes = 0
    otx_pulses = 0

    if abuse_res:
        raw_evidence['abuseipdb'] = abuse_res
        if abuse_res.get('ok'):
            d = abuse_res['data']
            live_sources.append('AbuseIPDB')
            confidence_score = int(d.get('abuseConfidenceScore', 0) or 0)
            confidence_available = True
            reports_count = int(d.get('totalReports', 0) or 0)
            country_code = d.get('countryCode') or country_code
            isp = d.get('isp') or isp
        else:
            api_errors.append(abuse_res.get('error'))

    if vt_res:
        raw_evidence['virustotal'] = vt_res
        if vt_res.get('ok'):
            d = vt_res['data']
            live_sources.append('VirusTotal')
            stats = d.get('last_analysis_stats', {})
            malicious_votes = int(stats.get('malicious', 0) or 0) + int(stats.get('suspicious', 0) or 0)
            country_code = d.get('country') or country_code
            isp = d.get('as_owner') or isp
            if d.get('asn'):
                asn = f"AS{d['asn']}"
            if not confidence_available:
                total_engines = sum(int(v or 0) for v in stats.values())
                if total_engines > 0:
                    confidence_score = min(100, round((malicious_votes / total_engines) * 100))
                    confidence_available = True
        else:
            api_errors.append(vt_res.get('error'))

    if otx_res:
        raw_evidence['alienvault_otx'] = otx_res
        if otx_res.get('ok'):
            d = otx_res['data']
            live_sources.append('AlienVault OTX')
            otx_pulses = int(d.get('pulse_info', {}).get('count', 0) or 0)
            country_code = d.get('country_code') or country_code
            country = d.get('country_name') or country
            asn = d.get('asn') or asn
        else:
            api_errors.append(otx_res.get('error'))

    if live_sources:
        # Strict evidence-based classification
        if confidence_score >= 60 or malicious_votes >= 3 or otx_pulses >= 5:
            classification = 'Malicious'
        elif confidence_score >= 20 or malicious_votes >= 1 or otx_pulses >= 2 or reports_count >= 5:
            classification = 'Suspicious'
        else:
            classification = 'Clean / No Known Threat'

        summary = (
            f"Queried {', '.join(live_sources)}. Abuse reports: {reports_count}, "
            f"malicious/suspicious AV engines: {malicious_votes}, OTX pulses: {otx_pulses}."
        )
        if api_errors:
            summary += f" Partial provider notes: {'; '.join(api_errors)}."

        return {
            'ip_address': ip_str,
            'ip_version': ip_version,
            'is_private': False,
            'country_code': country_code or 'XX',
            'country': country or country_code or 'Reported via API',
            'isp': isp or 'Not Reported',
            'asn': asn or 'Not Reported',
            'classification': classification,
            'confidence_score': confidence_score,
            'confidence_available': confidence_available,
            'reports_count': reports_count,
            'malicious_votes': malicious_votes,
            'summary': summary,
            'api_source': ' + '.join(live_sources),
            'is_simulated': False,
            'raw_evidence': raw_evidence,
        }, None

    # Fallback Demonstration Mode (clearly labeled)
    if ip_str in DEMO_IP_PROFILES:
        demo = DEMO_IP_PROFILES[ip_str]
        return {
            'ip_address': ip_str,
            'ip_version': ip_version,
            'is_private': False,
            **demo,
            'api_source': 'Simulated Demo',
            'is_simulated': True,
            'raw_evidence': {'demo_profile': True, 'api_errors': api_errors},
        }, None

    # Check if indicator exists in local threats table
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                'SELECT * FROM threats WHERE indicator = %s ORDER BY detected_at DESC LIMIT 1',
                (ip_str,),
            )
            matched = cur.fetchone()
    finally:
        conn.close()

    if matched:
        cls = 'Malicious' if matched['severity'] == 'Critical' else 'Suspicious'
        return {
            'ip_address': ip_str,
            'ip_version': ip_version,
            'is_private': False,
            'country_code': matched.get('country_code') or 'XX',
            'country': matched.get('country') or 'Unknown',
            'isp': 'Local Threat Intel Match',
            'asn': 'Not Reported',
            'classification': cls,
            'confidence_score': int(matched.get('confidence') or 0),
            'confidence_available': True,
            'reports_count': 1,
            'malicious_votes': 1 if cls == 'Suspicious' else 4,
            'summary': f"Matched local threat intelligence record ({matched['category']}): {matched['description']}",
            'api_source': matched.get('source') or 'Simulated Demo',
            'is_simulated': bool(matched.get('is_simulated', 1)),
            'raw_evidence': {'local_threat_id': matched['id'], 'api_errors': api_errors},
        }, None

    # Never label unknown IPs malicious without evidence!
    reason = (
        f"External APIs unavailable ({'; '.join(api_errors)})."
        if api_errors
        else 'No external threat intelligence API keys configured.'
    )
    return {
        'ip_address': ip_str,
        'ip_version': ip_version,
        'is_private': False,
        'country_code': 'XX',
        'country': 'Unavailable (No External API Key)',
        'isp': 'Unavailable',
        'asn': 'Not Reported',
        'classification': 'Unknown',
        'confidence_score': 0,
        'confidence_available': False,
        'reports_count': 0,
        'malicious_votes': 0,
        'summary': f'No supporting threat evidence found for {ip_str}. {reason}',
        'api_source': 'Simulated Demo',
        'is_simulated': True,
        'raw_evidence': {'api_errors': api_errors},
    }, None


def _query_virustotal_url(raw_url: str) -> dict | None:
    if not Config.VIRUSTOTAL_API_KEY:
        return None
    try:
        url_id = base64.urlsafe_b64encode(raw_url.encode('utf-8')).decode('ascii').rstrip('=')
        resp = requests.get(
            f'https://www.virustotal.com/api/v3/urls/{url_id}',
            headers={'x-apikey': Config.VIRUSTOTAL_API_KEY},
            timeout=HTTP_TIMEOUT,
        )
        if resp.status_code == 200:
            attrs = resp.json().get('data', {}).get('attributes', {})
            return {'ok': True, 'data': attrs}
        if resp.status_code == 404:
            return {'ok': False, 'error': 'URL not yet indexed in VirusTotal'}
        if resp.status_code == 429:
            return {'ok': False, 'error': 'VirusTotal rate limit reached (HTTP 429)'}
        return {'ok': False, 'error': f'VirusTotal returned HTTP {resp.status_code}'}
    except requests.RequestException as exc:
        return {'ok': False, 'error': f'VirusTotal error: {exc}'}


def _query_otx_domain(domain: str) -> dict | None:
    if not Config.ALIENVAULT_OTX_API_KEY:
        return None
    try:
        resp = requests.get(
            f'https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general',
            headers={'X-OTX-API-KEY': Config.ALIENVAULT_OTX_API_KEY},
            timeout=HTTP_TIMEOUT,
        )
        if resp.status_code == 200:
            return {'ok': True, 'data': resp.json()}
        if resp.status_code == 429:
            return {'ok': False, 'error': 'AlienVault OTX rate limit reached (HTTP 429)'}
        return {'ok': False, 'error': f'OTX returned HTTP {resp.status_code}'}
    except requests.RequestException as exc:
        return {'ok': False, 'error': f'OTX error: {exc}'}


def analyze_url_passive(raw_url: str) -> tuple[dict | None, str | None]:
    """Perform strictly passive URL validation, domain extraction, heuristics, and reputation lookup."""
    parsed, err = validate_url(raw_url)
    if err:
        return None, err

    cleaned_url = raw_url.strip()
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or '').lower()
    parts = [p for p in hostname.split('.') if p]
    tld = parts[-1] if len(parts) >= 2 else 'unknown'

    findings = []
    risk_score = 0
    phishing_detected = False

    # 1. Protocol check
    if scheme == 'http':
        risk_score += 18
        findings.append({'flag': True, 'detail': 'Insecure HTTP scheme (no TLS encryption).'})
    else:
        findings.append({'flag': False, 'detail': 'Uses HTTPS transport scheme.'})

    # 2. Direct IP literal in URL
    is_ip_host = False
    try:
        ipaddress.ip_address(hostname)
        is_ip_host = True
    except ValueError:
        is_ip_host = False

    if is_ip_host:
        risk_score += 38
        findings.append({
            'flag': True,
            'detail': f'URL uses raw IP address literal ({hostname}) instead of a registered domain.',
        })

    # 3. Punycode / Homoglyph check
    if 'xn--' in hostname:
        risk_score += 28
        phishing_detected = True
        findings.append({
            'flag': True,
            'detail': 'Internationalized Punycode (xn--) detected; inspect carefully for homoglyph spoofing.',
        })

    # 4. Suspicious TLD check
    if tld in SUSPICIOUS_TLDS:
        risk_score += 22
        findings.append({
            'flag': True,
            'detail': f'High-abuse or frequently spoofed TLD (.{tld}) observed.',
        })

    # 5. Subdomain depth
    if not is_ip_host and len(parts) >= 4:
        risk_score += 14
        findings.append({
            'flag': True,
            'detail': f'Deep subdomain nesting ({len(parts)} domain labels) can obscure the real root domain.',
        })

    # 6. Userinfo '@' obfuscation
    if '@' in parsed.netloc:
        risk_score += 30
        phishing_detected = True
        findings.append({
            'flag': True,
            'detail': 'URL netloc contains "@" credential/redirect obfuscation syntax.',
        })

    # 7. Phishing keyword tokens
    lower_full = cleaned_url.lower()
    matched_tokens = sorted({kw for kw in PHISHING_KEYWORDS if kw in lower_full})
    if len(matched_tokens) >= 2:
        risk_score += 28
        phishing_detected = True
        findings.append({
            'flag': True,
            'detail': f"Multiple credential/phishing lure tokens detected: {', '.join(matched_tokens)}.",
        })
    elif len(matched_tokens) == 1 and (scheme == 'http' or tld in SUSPICIOUS_TLDS):
        risk_score += 15
        phishing_detected = True
        findings.append({
            'flag': True,
            'detail': f"Phishing keyword '{matched_tokens[0]}' paired with elevated risk signals.",
        })

    # 8. Executable payload path
    if EXECUTABLE_EXT_RE.search(parsed.path):
        risk_score += 42
        findings.append({
            'flag': True,
            'detail': 'URL path references a potentially dangerous executable/script extension.',
        })

    # 9. Entropy / length
    host_entropy = _shannon_entropy(hostname)
    if host_entropy > 3.9 and len(hostname) > 18:
        risk_score += 12
        findings.append({
            'flag': True,
            'detail': f'Elevated hostname randomness (Shannon entropy {host_entropy:.2f}).',
        })

    # 10. Live External API checks (passive lookup only)
    vt_res = _query_virustotal_url(cleaned_url)
    otx_res = _query_otx_domain(hostname) if not is_ip_host else None
    live_sources = []

    if vt_res and vt_res.get('ok'):
        live_sources.append('VirusTotal')
        stats = vt_res['data'].get('last_analysis_stats', {})
        mal = int(stats.get('malicious', 0) or 0)
        susp = int(stats.get('suspicious', 0) or 0)
        if mal > 0:
            risk_score = max(risk_score, min(100, 65 + mal * 5))
            findings.append({
                'flag': True,
                'detail': f'VirusTotal reported {mal} malicious and {susp} suspicious engine detections.',
            })
        else:
            findings.append({
                'flag': False,
                'detail': 'VirusTotal reported 0 malicious engine detections.',
            })

    if otx_res and otx_res.get('ok'):
        live_sources.append('AlienVault OTX')
        pulses = int(otx_res['data'].get('pulse_info', {}).get('count', 0) or 0)
        if pulses > 0:
            risk_score = max(risk_score, min(100, 50 + pulses * 6))
            findings.append({
                'flag': True,
                'detail': f'AlienVault OTX linked domain to {pulses} threat intelligence pulse(s).',
            })

    # Check local threat database for demo/known indicators
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                'SELECT * FROM threats WHERE indicator = %s OR indicator = %s LIMIT 1',
                (cleaned_url, hostname),
            )
            local_match = cur.fetchone()
    finally:
        conn.close()

    if local_match:
        risk_score = max(risk_score, int(local_match.get('confidence') or 80))
        findings.append({
            'flag': True,
            'detail': f"Matched local threat database entry ({local_match['category']}): {local_match['description']}",
        })

    risk_score = max(0, min(100, risk_score))

    if risk_score >= 70:
        classification = 'Malicious'
    elif risk_score >= 30:
        classification = 'Suspicious'
    elif live_sources or len(findings) >= 1 and risk_score < 30:
        classification = 'Safe (no known threat found)'
    else:
        classification = 'Unknown'

    if not findings:
        findings.append({
            'flag': False,
            'detail': 'No structural phishing or malware indicators observed during passive inspection.',
        })

    is_simulated = len(live_sources) == 0
    api_source = (
        ' + '.join(live_sources) + ' + Passive Heuristics'
        if live_sources
        else 'Simulated Demo + Passive Heuristics'
    )

    return {
        'url': cleaned_url,
        'scheme': scheme,
        'domain': hostname,
        'tld': tld,
        'classification': classification,
        'risk_score': risk_score,
        'phishing_detected': phishing_detected or ('phishing' in (local_match or {}).get('category', '').lower()),
        'findings': findings,
        'api_source': api_source,
        'is_simulated': is_simulated,
    }, None


def sync_threat_feed_records(user_id=None) -> tuple[list[dict], str]:
    """Fetch live AbuseIPDB blacklist if configured, or add clearly labeled simulated demo feed indicators."""
    inserted = []

    if Config.ABUSEIPDB_API_KEY:
        try:
            resp = requests.get(
                'https://api.abuseipdb.com/api/v2/blacklist',
                headers={'Key': Config.ABUSEIPDB_API_KEY, 'Accept': 'application/json'},
                params={'confidenceMinimum': 90, 'limit': 5},
                timeout=HTTP_TIMEOUT,
            )
            if resp.status_code == 200:
                items = resp.json().get('data', [])
                conn = get_db_connection()
                try:
                    with conn.cursor() as cur:
                        for item in items:
                            ip = item.get('ipAddress')
                            if not ip:
                                continue
                            cur.execute('SELECT id FROM threats WHERE indicator = %s LIMIT 1', (ip,))
                            if cur.fetchone():
                                continue
                            conf = int(item.get('abuseConfidenceScore', 90))
                            cc = item.get('countryCode') or 'XX'
                            tid = insert_returning_id(
                                cur,
                                """
                                INSERT INTO threats (
                                  indicator, indicator_type, category, severity, confidence,
                                  country_code, country, description, source, is_simulated, status, created_by
                                ) VALUES (%s, 'IP', 'Suspicious IP', 'Critical', %s, %s, %s, %s, 'AbuseIPDB Live', 0, 'Active', %s)
                                """,
                                (
                                    ip,
                                    conf,
                                    cc,
                                    cc,
                                    f'Synced from AbuseIPDB live blacklist with {conf}% abuse confidence.',
                                    user_id,
                                ),
                            )
                            cur.execute(
                                """
                                INSERT INTO threat_history (threat_id, changed_by, event_type, new_severity, new_status, details)
                                VALUES (%s, %s, 'Live Feed Sync', 'Critical', 'Active', 'Ingested from AbuseIPDB blacklist API.')
                                """,
                                (tid, user_id),
                            )
                            inserted.append({'id': tid, 'indicator': ip})
                    conn.commit()
                finally:
                    conn.close()
                return inserted, f'Synced {len(inserted)} new live indicator(s) from AbuseIPDB.'
        except requests.RequestException:
            pass

    # Clearly labeled Simulated Demo Feed fallback
    demo_pool = [
        (
            '192.0.2.144',
            'IP',
            'Brute Force',
            'High',
            82,
            'US',
            'United States',
            'Simulated RFC 5737 TEST-NET-1 indicator representing SSH spray telemetry.',
        ),
        (
            'http://secure-billing-verify.top/account/login',
            'URL',
            'Phishing',
            'Critical',
            93,
            'DE',
            'Germany',
            'Simulated phishing lure indicator synchronized from demo threat feed.',
        ),
        (
            '198.51.100.212',
            'IP',
            'Malware C2',
            'High',
            85,
            'JP',
            'Japan',
            'Simulated RFC 5737 TEST-NET-2 indicator mimicking periodic C2 beacon.',
        ),
    ]

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            for item in demo_pool:
                cur.execute('SELECT id FROM threats WHERE indicator = %s LIMIT 1', (item[0],))
                if cur.fetchone():
                    continue
                tid = insert_returning_id(
                    cur,
                    """
                    INSERT INTO threats (
                      indicator, indicator_type, category, severity, confidence,
                      country_code, country, description, source, is_simulated, status, created_by
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'Simulated Demo Feed', 1, 'Active', %s)
                    """,
                    (*item, user_id),
                )
                cur.execute(
                    """
                    INSERT INTO threat_history (threat_id, changed_by, event_type, new_severity, new_status, details)
                    VALUES (%s, %s, 'Demo Feed Sync', %s, 'Active', 'Ingested from clearly labeled Simulated Demo Feed.')
                    """,
                    (tid, user_id, item[3]),
                )
                inserted.append({'id': tid, 'indicator': item[0]})
        conn.commit()
    finally:
        conn.close()

    msg = (
        f'Synced {len(inserted)} new Simulated Demo indicator(s) (external API keys not configured).'
        if inserted
        else 'Threat feed up to date (all simulated demo indicators already loaded).'
    )
    return inserted, msg
