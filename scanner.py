# scanner.py
import asyncio
import socket
import os
import random
import time
from typing import List, Tuple, Optional

from config_loader import get_exe_dir, load_raw_domains, save_config
from utils.network_tools import is_cloudflare_ip
from state_manager import state
from connectivity_test import test_config, test_xray_connectivity


def _normalize_verified_entry(entry: dict) -> dict:
    """Return a verified entry with stable metadata fields for ranking."""
    return {
        "CONNECT_IP": entry.get("CONNECT_IP", ""),
        "FAKE_SNI": entry.get("FAKE_SNI", ""),
        "VERIFY_SCORE": max(1, int(entry.get("VERIFY_SCORE", 1) or 1)),
        "LAST_VERIFIED_AT": max(0, int(entry.get("LAST_VERIFIED_AT", 0) or 0)),
    }


def rank_verified_entries(verified_items: List[dict]) -> List[dict]:
    """Sort verified routes so historically reliable entries are retried first."""
    normalized_items = [
        _normalize_verified_entry(item)
        for item in (verified_items or [])
        if item.get("FAKE_SNI") and item.get("CONNECT_IP")
    ]
    return sorted(
        normalized_items,
        key=lambda item: (
            int(item.get("VERIFY_SCORE", 1)),
            int(item.get("LAST_VERIFIED_AT", 0)),
        ),
        reverse=True,
    )


def upsert_verified_entry(config: dict, sni_str: str, ip: str):
    """Persist verified route metadata so future scans can prefer stable winners."""
    verified_list = list(config.get("VERIFIED_LIST", []) or [])
    ranked_items = rank_verified_entries(verified_list)
    existing_entry = next(
        (
            item
            for item in ranked_items
            if item.get("FAKE_SNI") == sni_str and item.get("CONNECT_IP") == ip
        ),
        None,
    )
    next_score = max(1, int((existing_entry or {}).get("VERIFY_SCORE", 0) or 0) + 1)
    updated_entry = {
        "CONNECT_IP": ip,
        "FAKE_SNI": sni_str,
        "VERIFY_SCORE": next_score,
        "LAST_VERIFIED_AT": int(time.time()),
    }

    filtered_items = [
        item
        for item in ranked_items
        if not (item.get("FAKE_SNI") == sni_str and item.get("CONNECT_IP") == ip)
    ]
    config["VERIFIED_LIST"] = [updated_entry] + filtered_items[:19]


def prioritize_domains_by_verified_history(domains: List[str], verified_items: List[dict]) -> List[str]:
    """Place historically successful SNIs first while keeping the remaining order random."""
    preferred_domains = []
    for item in rank_verified_entries(verified_items):
        preferred_domain = (item.get("FAKE_SNI") or "").strip().lower()
        if preferred_domain and preferred_domain not in preferred_domains:
            preferred_domains.append(preferred_domain)

    preferred_set = set(preferred_domains)
    remaining_domains = [domain for domain in domains if domain not in preferred_set]
    ordered_preferred_domains = [domain for domain in preferred_domains if domain in set(domains)]
    return ordered_preferred_domains + remaining_domains

async def resolve_domain(domain: str) -> Optional[str]:
    """Resolves a domain to its IP address with retry."""
    loop = asyncio.get_running_loop()
    for attempt in range(2):
        try:
            info = await loop.getaddrinfo(domain, None, family=socket.AF_INET)
            if info:
                return info[0][4][0]
        except Exception:
            await asyncio.sleep(0.5)
    return None

async def fetch_community_domains(config: dict, log_func) -> List[str]:
    """Fetches clean SNIs from popular community-maintained repositories."""
    urls = config.get("COMMUNITY_DOMAINS_URLS", [])
    if not urls:
        return []
    
    try:
        loop = asyncio.get_running_loop()
        await loop.getaddrinfo("github.com", None)
    except Exception:
        log_func("Global internet access is unavailable (GitHub could not be resolved). Skipping online domain fetch.", "WARNING")
        return []

    log_func("fetching_online", "INFO")
    new_domains = set()
    
    for url in urls:
        try:
            proc = await asyncio.create_subprocess_exec(
                'curl', '-s', '-L', '--max-time', '15', url,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL
            )
            stdout, _ = await proc.communicate()
            if stdout:
                lines = stdout.decode('utf-8', errors='ignore').splitlines()
                for line in lines:
                    domain = line.strip().encode('ascii', 'ignore').decode('ascii').lower()
                    if domain and '.' in domain and not domain.startswith('#'):
                        new_domains.add(domain)
        except Exception as e:
            log_func(f"Error while fetching domains from {url}: {e}", "DEBUG")
    
    if new_domains:
        try:
            existing = set(load_raw_domains('domains.txt'))
            combined = existing.union(new_domains)
            domains_file = os.path.join(get_exe_dir(), 'domains.txt')
            with open(domains_file, 'w', encoding='utf-8') as f:
                f.write('\n'.join(sorted(list(combined))))
        except Exception as e:
            log_func(f"Error while saving refreshed domains: {e}", "ERROR")
            
    return list(new_domains)

async def scan_and_validate_batch(batch: List[Tuple[bytes, str]], config: dict, v2ray_configs: list, 
                                 connect_port: int, log_func, play_sound_func) -> bool:
    """Tests a batch of (sni, ip) pairs and validates with Xray if successful."""
    tasks = [test_config(sni, ip, connect_port, log_func) for sni, ip in batch]
    results = await asyncio.gather(*tasks)
    
    for j, success in enumerate(results):
        if success:
            sni, ip = batch[j]
            sni_str = sni.decode() if isinstance(sni, bytes) else sni
            
            # Update working config in state
            state.update_working_config(sni, ip)

            log_func("domain_found", level="DEBUG", sni=sni_str)
            if await test_xray_connectivity(
                v2ray_configs,
                log_func,
                min_client_activity_events=max(
                    1, int(config.get("XRAY_SHORT_CIRCUIT_MIN_CLIENT_EVENTS", 2) or 2)
                ),
                min_client_route_age_seconds=max(
                    0.0,
                    float(config.get("XRAY_SHORT_CIRCUIT_MIN_ROUTE_AGE_SECONDS", 1.5) or 1.5),
                ),
            ):
                # Persist only fully validated routes, not preliminary candidates.
                config["FAKE_SNI"] = sni_str
                config["CONNECT_IP"] = ip
                log_func("domain_found", level="SUCCESS", sni=sni_str, ip=ip)
                play_sound_func(logger=log_func)
                
                # Persist verification metadata so future scans prefer proven routes.
                upsert_verified_entry(config, sni_str, ip)
                save_config(config)
                return True
            else:
                state.clear_working_config()
                log_func(f"Domain {sni_str} passed the initial probe but failed Xray validation.", "WARNING")
    return False

async def scanner_task(config: dict, v2ray_configs: list, raw_domains_list: list, 
                      connect_port: int, scanner_lock: asyncio.Lock, log_func, 
                      play_sound_func, cancel_retry_func, schedule_retry_func):
    """Background task to find and update the working SNI/IP."""
    if scanner_lock.locked():
        return False
        
    async with scanner_lock:
        state.is_scanner_running = True
        try:
            # Phase 0: Check current working config
            if state.current_working_sni:
                if await test_config(state.current_working_sni, state.current_working_ip, connect_port, log_func):
                    cancel_retry_func()
                    return True
                state.clear_working_config()

            # Phase 1: Try VERIFIED_LIST
            verified_items = config.get("VERIFIED_LIST", [])
            if verified_items:
                valid_verified = [
                    item for item in rank_verified_entries(verified_items)
                    if is_cloudflare_ip(item.get('CONNECT_IP', ''))
                ]
                if valid_verified:
                    log_func("verified_check", count=len(valid_verified))
                    test_configs = [(item.get('FAKE_SNI', '').encode(), item.get('CONNECT_IP')) for item in valid_verified]
                    
                    batch_size = 10
                    for i in range(0, len(test_configs), batch_size):
                        if await scan_and_validate_batch(test_configs[i:i+batch_size], config, v2ray_configs, connect_port, log_func, play_sound_func):
                            cancel_retry_func()
                            return True

            # Phase 2: Fallback to domains.txt
            if raw_domains_list:
                log_func("scanner_start", count=len(raw_domains_list))
                shuffled_raw = list(raw_domains_list)
                random.shuffle(shuffled_raw)
                shuffled_raw = prioritize_domains_by_verified_history(
                    shuffled_raw,
                    config.get("VERIFIED_LIST", []),
                )

                batch_size = 20
                for i in range(0, len(shuffled_raw), batch_size):
                    batch_domains = shuffled_raw[i:i+batch_size]
                    resolve_tasks = [resolve_domain(d) for d in batch_domains]
                    ips = await asyncio.gather(*resolve_tasks)
                    
                    valid_batch = []
                    for domain, ip in zip(batch_domains, ips):
                        if ip and is_cloudflare_ip(ip):
                            valid_batch.append((domain.encode(), ip))
                    
                    if valid_batch and await scan_and_validate_batch(valid_batch, config, v2ray_configs, connect_port, log_func, play_sound_func):
                        cancel_retry_func()
                        return True

            # Phase 3: Fetch from Internet
            fresh_domains = await fetch_community_domains(config, log_func)
            if fresh_domains:
                random.shuffle(fresh_domains)
                fresh_domains = prioritize_domains_by_verified_history(
                    fresh_domains,
                    config.get("VERIFIED_LIST", []),
                )
                fresh_subset = fresh_domains[:100]
                batch_size = 20
                for i in range(0, len(fresh_subset), batch_size):
                    batch_domains = fresh_subset[i:i+batch_size]
                    resolve_tasks = [resolve_domain(d) for d in batch_domains]
                    ips = await asyncio.gather(*resolve_tasks)
                    
                    valid_batch = []
                    for domain, ip in zip(batch_domains, ips):
                        if ip and is_cloudflare_ip(ip):
                            valid_batch.append((domain.encode(), ip))
                    
                    if valid_batch and await scan_and_validate_batch(valid_batch, config, v2ray_configs, connect_port, log_func, play_sound_func):
                        cancel_retry_func()
                        return True

            # Phase 4: Neighbor Search
            verified_items = config.get("VERIFIED_LIST", [])
            if verified_items:
                ranked_verified_items = rank_verified_entries(verified_items)
                working_ips = list(dict.fromkeys(item.get('CONNECT_IP') for item in ranked_verified_items if item.get('CONNECT_IP')))
                if working_ips:
                    log_func("neighbor_test", count=len(working_ips))
                    preferred_snis = [
                        item.get("FAKE_SNI")
                        for item in ranked_verified_items
                        if item.get("FAKE_SNI")
                    ]
                    fallback_snis = ["hcaptcha.com", "discord.com", "facebook.com", "vimeo.com", "spotify.com"]
                    top_snis = list(dict.fromkeys(preferred_snis + fallback_snis))
                    neighbor_batch = []
                    for ip in working_ips[:5]:
                        for sni in top_snis:
                            neighbor_batch.append((sni.encode(), ip))
                    
                    if neighbor_batch and await scan_and_validate_batch(neighbor_batch, config, v2ray_configs, connect_port, log_func, play_sound_func):
                        cancel_retry_func()
                        return True

            # Phase 5: Hardcore Cold Start
            log_func("direct_probing", "INFO")
            anycast_ips = [
                "104.16.0.1", "104.17.0.1", "104.18.0.1", "104.19.0.1", "104.20.0.1",
                "172.64.0.1", "188.114.96.1", "188.114.97.1", "188.114.98.1", "188.114.99.1"
            ]
            seed_snis = ["hcaptcha.com", "discord.com", "skype.com", "cloudflare.com"]
            
            direct_batch = []
            for ip in anycast_ips:
                for sni in seed_snis:
                    direct_batch.append((sni.encode(), ip))
            
            random.shuffle(direct_batch)
            for i in range(0, len(direct_batch), 10):
                if await scan_and_validate_batch(direct_batch[i:i+10], config, v2ray_configs, connect_port, log_func, play_sound_func):
                    cancel_retry_func()
                    return True

            state.clear_working_config()
            log_func("no_domain", "ERROR")
            schedule_retry_func()
            return False
        finally:
            state.is_scanner_running = False
