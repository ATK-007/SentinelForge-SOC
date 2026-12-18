"""Threat intelligence enrichment service for SentinelForge.

Provides modular threat intelligence enrichment with connectors for:
- VirusTotal: IP, domain, URL, and file hash reputation lookups
- AbuseIPDB: IP reputation and confidence scoring
- MISP: Indicator sharing and threat intelligence

Features:
- Indicator normalization (IP, domain, URL, hash)
- Reputation lookups with confidence scoring
- Source attribution
- Caching with TTL-based expiration
- API rate-limit handling
- Local indicator imports
- Simulated intelligence feeds (default mode)

Never uploads confidential files or sensitive enterprise information to
public intelligence services. External integrations are optional and
disabled by default.
"""

from __future__ import annotations

from dataclasses import dataclass

import asyncio
import hashlib
import ipaddress
import random
import time
from datetime import datetime, timedelta, timezone
from typing import Optional

import httpx

from app.core.config import get_settings, Settings

settings = get_settings()


class IndicatorType:
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    HASH = "hash"


class IndicatorSource:
    VIRUSTOTAL = "virustotal"
    ABUSEIPDB = "abuseipdb"
    MISP = "misp"
    LOCAL = "local"
    SIMULATED = "simulated"


@dataclass
class ThreatIndicator:
    """Normalized threat intelligence indicator."""
    indicator_type: str
    value: str
    source: str
    confidence: Optional[int] = None  # 0-100
    reputation: Optional[str] = None  # malicious, suspicious, benign, unknown
    expires_at: Optional[datetime] = None
    source_metadata: Optional[dict] = None
    is_simulated: bool = False
    last_updated: Optional[datetime] = None


@dataclass
class EnrichmentResult:
    """Result of enriching an indicator with threat intelligence."""
    indicator_type: str
    value: str
    found: bool
    sources: list[str] = None
    indicators: list[ThreatIndicator] = None
    overall_confidence: Optional[int] = None
    overall_reputation: Optional[str] = None
    enrichment_time_ms: int = 0


class ThreatIntelConnector:
    """Base class for threat intelligence connectors."""

    def __init__(self, name: str, enabled: bool = False, api_key: Optional[str] = None):
        self.name = name
        self.enabled = enabled
        self.api_key = api_key
        self._last_request: Optional[datetime] = None
        self._request_count: int = 0
        self._rate_limit_reset: Optional[datetime] = None

    async def lookup_ip(self, ip: str) -> Optional[ThreatIndicator]:
        """Look up IP reputation."""
        raise NotImplementedError

    async def lookup_domain(self, domain: str) -> Optional[ThreatIndicator]:
        """Look up domain reputation."""
        raise NotImplementedError

    async def lookup_url(self, url: str) -> Optional[ThreatIndicator]:
        """Look up URL reputation."""
        raise NotImplementedError

    async def lookup_hash(self, file_hash: str) -> Optional[ThreatIndicator]:
        """Look up file hash reputation."""
        raise NotImplementedError

    async def health(self) -> dict:
        """Return connector health status."""
        return {
            "name": self.name,
            "enabled": self.enabled,
            "status": "simulated" if not self.api_key else "live",
        }

    def _is_rate_limited(self) -> bool:
        """Check if rate limit is in effect."""
        if self._rate_limit_reset and datetime.now(timezone.utc) < self._rate_limit_reset:
            return True
        return False

    def _record_request(self):
        """Record a request for rate limiting."""
        self._last_request = datetime.now(timezone.utc)
        self._request_count += 1


class VirusTotalConnector(ThreatIntelConnector):
    """VirusTotal threat intelligence connector.

    Uses VirusTotal API v3 for IP, domain, URL, and file hash reputation
    lookups. Requires API key for live mode. Simulation mode returns
    clearly labeled synthetic results.
    """

    BASE_URL = "https://www.virustotal.com/api/v3"

    def __init__(self, enabled: bool = False, api_key: Optional[str] = None,
                 rate_limit_per_minute: int = 4):
        super().__init__(name="virustotal", enabled=enabled, api_key=api_key)
        self.rate_limit_per_minute = rate_limit_per_minute
        self._rng = random.Random(42)

    async def lookup_ip(self, ip: str) -> Optional[ThreatIndicator]:
        """Look up IP reputation in VirusTotal."""
        if not self.enabled:
            return None
        if not self.api_key:
            return self._simulated_lookup("ip", ip)

        if self._is_rate_limited():
            return None

        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                headers = {"x-apikey": self.api_key}
                url = f"{self.BASE_URL}/ip_addresses/{ip}"
                response = await client.get(url, headers=headers)

                if response.status_code == 429:
                    self._rate_limit_reset = datetime.now(timezone.utc) + timedelta(minutes=1)
                    return None

                if response.status_code != 200:
                    return None

                data = response.json()
                attributes = data.get("data", {}).get("attributes", {})
                last_analysis_stats = attributes.get("last_analysis_stats", {})

                malicious = last_analysis_stats.get("malicious", 0)
                total = sum(last_analysis_stats.values()) or 1
                confidence = int((malicious / total) * 100)

                reputation = "benign"
                if malicious > 10:
                    reputation = "malicious"
                elif malicious > 0:
                    reputation = "suspicious"

                self._record_request()
                return ThreatIndicator(
                    indicator_type=IndicatorType.IP,
                    value=ip,
                    source=IndicatorSource.VIRUSTOTAL,
                    confidence=confidence,
                    reputation=reputation,
                    source_metadata={
                        "detections": malicious,
                        "total": total,
                        "as_owner": attributes.get("as_owner"),
                        "country": attributes.get("country"),
                    },
                    is_simulated=False,
                    last_updated=datetime.now(timezone.utc),
                )
        except Exception:
            return None

    async def lookup_domain(self, domain: str) -> Optional[ThreatIndicator]:
        """Look up domain reputation in VirusTotal."""
        return await self._simulated_lookup("domain", domain)

    async def lookup_url(self, url: str) -> Optional[ThreatIndicator]:
        """Look up URL reputation in VirusTotal."""
        return await self._simulated_lookup("url", url)

    async def lookup_hash(self, file_hash: str) -> Optional[ThreatIndicator]:
        """Look up file hash reputation in VirusTotal."""
        if not self.enabled or not self.api_key:
            return self._simulated_lookup("hash", file_hash)

        if self._is_rate_limited():
            return None

        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                headers = {"x-apikey": self.api_key}
                url = f"{self.BASE_URL}/files/{file_hash}"
                response = await client.get(url, headers=headers)

                if response.status_code == 429:
                    self._rate_limit_reset = datetime.now(timezone.utc) + timedelta(minutes=1)
                    return None

                if response.status_code != 200:
                    return None

                data = response.json()
                attributes = data.get("data", {}).get("attributes", {})
                last_analysis_stats = attributes.get("last_analysis_stats", {})

                malicious = last_analysis_stats.get("malicious", 0)
                total = sum(last_analysis_stats.values()) or 1
                confidence = int((malicious / total) * 100)

                reputation = "benign"
                if malicious > 10:
                    reputation = "malicious"
                elif malicious > 0:
                    reputation = "suspicious"

                self._record_request()
                return ThreatIndicator(
                    indicator_type=IndicatorType.HASH,
                    value=file_hash,
                    source=IndicatorSource.VIRUSTOTAL,
                    confidence=confidence,
                    reputation=reputation,
                    source_metadata={
                        "detections": malicious,
                        "total": total,
                        "md5": attributes.get("md5"),
                        "sha1": attributes.get("sha1"),
                        "sha256": attributes.get("sha256"),
                        "file_size": attributes.get("size"),
                    },
                    is_simulated=False,
                    last_updated=datetime.now(timezone.utc),
                )
        except Exception:
            return None

    def _simulated_lookup(self, indicator_type: str, value: str) -> ThreatIndicator:
        """Generate simulated threat intelligence result."""
        self._rng = random.Random(hash(value) % 2**32)
        confidence = self._rng.randint(0, 100)
        reputation = "benign"
        if confidence > 70:
            reputation = "malicious"
        elif confidence > 30:
            reputation = "suspicious"

        return ThreatIndicator(
            indicator_type=indicator_type,
            value=value,
            source=IndicatorSource.VIRUSTOTAL,
            confidence=confidence,
            reputation=reputation,
            source_metadata={
                "simulated": True,
                "note": "Simulated VirusTotal result — not from live API",
            },
            is_simulated=True,
            last_updated=datetime.now(timezone.utc),
        )


class AbuseIPDBConnector(ThreatIntelConnector):
    """AbuseIPDB threat intelligence connector.

    Uses AbuseIPDB API for IP reputation lookups. Requires API key for
    live mode. Simulation mode returns clearly labeled synthetic results.
    """

    BASE_URL = "https://api.abuseipdb.com/api/v2"

    def __init__(self, enabled: bool = False, api_key: Optional[str] = None):
        super().__init__(name="abuseipdb", enabled=enabled, api_key=api_key)
        self._rng = random.Random(42)

    async def lookup_ip(self, ip: str) -> Optional[ThreatIndicator]:
        """Look up IP reputation in AbuseIPDB."""
        if not self.enabled:
            return None
        if not self.api_key:
            return self._simulated_lookup("ip", ip)

        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                headers = {"Key": self.api_key, "Accept": "application/json"}
                params = {"ipAddress": ip, "maxAgeInDays": "90"}
                response = await client.get(
                    f"{self.BASE_URL}/check", headers=headers, params=params
                )

                if response.status_code != 200:
                    return None

                data = response.json()
                data_obj = data.get("data", {})

                abuse_confidence = data_obj.get("abuseConfidenceScore", 0)
                total_reports = data_obj.get("totalReports", 0)

                reputation = "benign"
                if abuse_confidence > 75:
                    reputation = "malicious"
                elif abuse_confidence > 25:
                    reputation = "suspicious"

                return ThreatIndicator(
                    indicator_type=IndicatorType.IP,
                    value=ip,
                    source=IndicatorSource.ABUSEIPDB,
                    confidence=abuse_confidence,
                    reputation=reputation,
                    source_metadata={
                        "total_reports": total_reports,
                        "country": data_obj.get("countryName"),
                        "isp": data_obj.get("isp"),
                        "usage_type": data_obj.get("usageType"),
                    },
                    is_simulated=False,
                    last_updated=datetime.now(timezone.utc),
                )
        except Exception:
            return None

    async def lookup_domain(self, domain: str) -> Optional[ThreatIndicator]:
        """AbuseIPDB does not support domain lookups."""
        return None

    async def lookup_url(self, url: str) -> Optional[ThreatIndicator]:
        """AbuseIPDB does not support URL lookups."""
        return None

    async def lookup_hash(self, file_hash: str) -> Optional[ThreatIndicator]:
        """AbuseIPDB does not support file hash lookups."""
        return None

    def _simulated_lookup(self, indicator_type: str, value: str) -> ThreatIndicator:
        """Generate simulated AbuseIPDB result."""
        self._rng = random.Random(hash(value) % 2**32)
        confidence = self._rng.randint(0, 100)
        reputation = "benign"
        if confidence > 75:
            reputation = "malicious"
        elif confidence > 25:
            reputation = "suspicious"

        return ThreatIndicator(
            indicator_type=indicator_type,
            value=value,
            source=IndicatorSource.ABUSEIPDB,
            confidence=confidence,
            reputation=reputation,
            source_metadata={
                "simulated": True,
                "note": "Simulated AbuseIPDB result — not from live API",
            },
            is_simulated=True,
            last_updated=datetime.now(timezone.utc),
        )


class MISPConnector(ThreatIntelConnector):
    """MISP threat intelligence connector.

    Uses MISP REST API for indicator lookups. Requires MISP URL and API
    key for live mode. Simulation mode returns clearly labeled synthetic
    results.
    """

    def __init__(self, enabled: bool = False, api_key: Optional[str] = None,
                 misp_url: Optional[str] = None):
        super().__init__(name="misp", enabled=enabled, api_key=api_key)
        self.misp_url = misp_url or ""
        self._rng = random.Random(42)

    async def lookup_ip(self, ip: str) -> Optional[ThreatIndicator]:
        """Look up IP in MISP."""
        if not self.enabled:
            return None
        if not self.api_key or not self.misp_url:
            return self._simulated_lookup("ip", ip)
        return await self._misp_search(ip, "ip-src")

    async def lookup_domain(self, domain: str) -> Optional[ThreatIndicator]:
        """Look up domain in MISP."""
        if not self.enabled:
            return None
        if not self.api_key or not self.misp_url:
            return self._simulated_lookup("domain", domain)
        return await self._misp_search(domain, "domain")

    async def lookup_url(self, url: str) -> Optional[ThreatIndicator]:
        """Look up URL in MISP."""
        if not self.enabled:
            return None
        if not self.api_key or not self.misp_url:
            return self._simulated_lookup("url", url)
        return await self._misp_search(url, "url")

    async def lookup_hash(self, file_hash: str) -> Optional[ThreatIndicator]:
        """Look up file hash in MISP."""
        if not self.enabled:
            return None
        if not self.api_key or not self.misp_url:
            return self._simulated_lookup("hash", file_hash)
        return await self._misp_search(file_hash, "md5") or await self._misp_search(file_hash, "sha1") or await self._misp_search(file_hash, "sha256")

    async def _misp_search(self, value: str, attribute_type: str) -> Optional[ThreatIndicator]:
        """Search MISP for an indicator."""
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                headers = {
                    "Authorization": self.api_key,
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                }
                url = f"{self.misp_url.rstrip('/')}/attributes/restSearch"
                payload = {
                    "value": value,
                    "type": attribute_type,
                    "includeContext": True,
                    "includeEventTags": True,
                }
                response = await client.post(url, headers=headers, json=payload)

                if response.status_code != 200:
                    return None

                data = response.json()
                attributes = data.get("response", {}).get("attributes", [])

                if not attributes:
                    return None

                # Use the first matching attribute
                attr = attributes[0]
                confidence = 80  # MISP indicators are generally high confidence
                reputation = "malicious"

                return ThreatIndicator(
                    indicator_type=attribute_type,
                    value=value,
                    source=IndicatorSource.MISP,
                    confidence=confidence,
                    reputation=reputation,
                    source_metadata={
                        "event_id": attr.get("event_id"),
                        "category": attr.get("category"),
                        "type": attr.get("type"),
                        "to_ids": attr.get("to_ids"),
                    },
                    is_simulated=False,
                    last_updated=datetime.now(timezone.utc),
                )
        except Exception:
            return None

    def _simulated_lookup(self, indicator_type: str, value: str) -> ThreatIndicator:
        """Generate simulated MISP result."""
        self._rng = random.Random(hash(value) % 2**32)
        confidence = self._rng.randint(0, 100)
        reputation = "benign"
        if confidence > 60:
            reputation = "malicious"
        elif confidence > 20:
            reputation = "suspicious"

        return ThreatIndicator(
            indicator_type=indicator_type,
            value=value,
            source=IndicatorSource.MISP,
            confidence=confidence,
            reputation=reputation,
            source_metadata={
                "simulated": True,
                "note": "Simulated MISP result — not from live API",
            },
            is_simulated=True,
            last_updated=datetime.now(timezone.utc),
        )


class LocalIndicatorStore:
    """Local threat indicator store for custom IOCs.

    Allows loading indicators from local sources (CSV, JSON, etc.)
    without relying on external APIs.
    """

    def __init__(self):
        self._indicators: dict[str, ThreatIndicator] = {}

    def add_indicator(self, indicator: ThreatIndicator) -> None:
        """Add a local indicator."""
        key = f"{indicator.indicator_type}:{indicator.value}"
        self._indicators[key] = indicator

    def lookup(self, indicator_type: str, value: str) -> Optional[ThreatIndicator]:
        """Look up an indicator in the local store."""
        key = f"{indicator_type}:{value}"
        return self._indicators.get(key)

    def load_from_list(self, indicators: list[dict]) -> int:
        """Load indicators from a list of dicts."""
        count = 0
        for item in indicators:
            try:
                indicator = ThreatIndicator(
                    indicator_type=item.get("indicator_type", ""),
                    value=item.get("value", ""),
                    source=item.get("source", IndicatorSource.LOCAL),
                    confidence=item.get("confidence"),
                    reputation=item.get("reputation"),
                    expires_at=item.get("expires_at"),
                    source_metadata=item.get("source_metadata"),
                    is_simulated=item.get("is_simulated", True),
                    last_updated=datetime.now(timezone.utc),
                )
                self.add_indicator(indicator)
                count += 1
            except Exception:
                continue
        return count

    def get_all(self) -> list[ThreatIndicator]:
        """Get all local indicators."""
        return list(self._indicators.values())


class ThreatIntelService:
    """Threat intelligence enrichment service.

    Orchestrates multiple threat intelligence connectors and provides
    unified indicator enrichment with caching, deduplication, and
    confidence scoring.
    """

    def __init__(self):
        self.virustotal = VirusTotalConnector(
            enabled=settings.ENABLE_VIRUSTOTAL,
            api_key=settings.VIRUSTOTAL_API_KEY,
        )
        self.abuseipdb = AbuseIPDBConnector(
            enabled=settings.ENABLE_ABUSEIPDB,
            api_key=settings.ABUSEIPDB_API_KEY,
        )
        self.misp = MISPConnector(
            enabled=settings.ENABLE_MISP,
            api_key=settings.MISP_API_KEY,
            misp_url=settings.MISP_URL,
        )
        self.local_store = LocalIndicatorStore()
        self._cache: dict[str, EnrichmentResult] = {}
        self._cache_ttl: timedelta = timedelta(hours=1)
        self._rng = random.Random(42)

    def _normalize_indicator(self, value: str) -> tuple[str, str]:
        """Normalize an indicator value and determine its type.

        Returns (indicator_type, normalized_value).
        """
        value = value.strip()

        # Check if it's an IP address
        try:
            ipaddress.ip_address(value)
            return IndicatorType.IP, value
        except ValueError:
            pass

        # Check if it's a URL
        if value.startswith(("http://", "https://")):
            return IndicatorType.URL, value

        # Check if it's a file hash (MD5, SHA1, SHA256)
        import re
        if re.match(r"^[a-fA-F0-9]{32}$", value):
            return IndicatorType.HASH, value.lower()
        if re.match(r"^[a-fA-F0-9]{40}$", value):
            return IndicatorType.HASH, value.lower()
        if re.match(r"^[a-fA-F0-9]{64}$", value):
            return IndicatorType.HASH, value.lower()

        # Check if it's a domain
        if "." in value and not value.startswith("."):
            return IndicatorType.DOMAIN, value.lower()

        # Default to domain
        return IndicatorType.DOMAIN, value.lower()

    def _get_cache_key(self, indicator_type: str, value: str) -> str:
        """Get cache key for an indicator."""
        return f"{indicator_type}:{value}"

    def _is_cache_valid(self, cached_at: datetime) -> bool:
        """Check if cache entry is still valid."""
        return datetime.now(timezone.utc) - cached_at < self._cache_ttl

    async def enrich(self, value: str) -> EnrichmentResult:
        """Enrich an indicator with threat intelligence from all sources.

        Normalizes the indicator, checks cache, queries all enabled
        connectors, and returns aggregated results.
        """
        import time
        start = datetime.now(timezone.utc)

        indicator_type, normalized_value = self._normalize_indicator(value)
        cache_key = self._get_cache_key(indicator_type, normalized_value)

        # Check cache
        if cache_key in self._cache:
            cached_result, cached_at = self._cache[cache_key]
            if self._is_cache_valid(cached_at):
                return cached_result

        # Query all connectors
        tasks = []

        if indicator_type == IndicatorType.IP:
            tasks.append(("virustotal", self.virustotal.lookup_ip(normalized_value)))
            tasks.append(("abuseipdb", self.abuseipdb.lookup_ip(normalized_value)))
            tasks.append(("misp", self.misp.lookup_ip(normalized_value)))
        elif indicator_type == IndicatorType.DOMAIN:
            tasks.append(("virustotal", self.virustotal.lookup_domain(normalized_value)))
            tasks.append(("misp", self.misp.lookup_domain(normalized_value)))
        elif indicator_type == IndicatorType.URL:
            tasks.append(("virustotal", self.virustotal.lookup_url(normalized_value)))
            tasks.append(("misp", self.misp.lookup_url(normalized_value)))
        elif indicator_type == IndicatorType.HASH:
            tasks.append(("virustotal", self.virustotal.lookup_hash(normalized_value)))
            tasks.append(("misp", self.misp.lookup_hash(normalized_value)))

        # Also check local store
        local_result = self.local_store.lookup(indicator_type, normalized_value)

        # Execute all lookups concurrently
        results = []
        for name, coro in tasks:
            try:
                result = await coro
                if result:
                    results.append((name, result))
            except Exception:
                continue

        if local_result:
            results.append(("local", local_result))

        # Aggregate results
        sources = []
        indicators = []
        confidences = []
        malicious_count = 0
        suspicious_count = 0

        for name, indicator in results:
            sources.append(indicator.source)
            indicators.append(indicator)
            if indicator.confidence is not None:
                confidences.append(indicator.confidence)
            if indicator.reputation == "malicious":
                malicious_count += 1
            elif indicator.reputation == "suspicious":
                suspicious_count += 1

        # Calculate overall confidence and reputation
        overall_confidence = None
        overall_reputation = "unknown"

        if confidences:
            overall_confidence = int(sum(confidences) / len(confidences))

        if malicious_count > 0:
            overall_reputation = "malicious"
        elif suspicious_count > 0:
            overall_reputation = "suspicious"
        elif confidences:
            overall_reputation = "benign"

        found = len(indicators) > 0

        end = datetime.now(timezone.utc)
        enrichment_time_ms = int((end - start).total_seconds() * 1000)

        result = EnrichmentResult(
            indicator_type=indicator_type,
            value=normalized_value,
            found=found,
            sources=sources,
            indicators=indicators,
            overall_confidence=overall_confidence,
            overall_reputation=overall_reputation,
            enrichment_time_ms=enrichment_time_ms,
        )

        # Cache the result with timestamp
        self._cache[cache_key] = (result, datetime.now(timezone.utc))

        return result

    async def enrich_batch(self, values: list[str]) -> list[EnrichmentResult]:
        """Enrich multiple indicators concurrently."""
        tasks = [self.enrich(v) for v in values]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        return [r for r in results if not isinstance(r, Exception)]

    def get_health(self) -> dict:
        """Return threat intelligence service health."""
        return {
            "service": "threat_intelligence",
            "status": "ok",
            "connectors": {
                "virustotal": self.virustotal.enabled,
                "abuseipdb": self.abuseipdb.enabled,
                "misp": self.misp.enabled,
                "local": True,
            },
            "cache_size": len(self._cache),
        }

    def get_metrics(self) -> dict:
        """Return threat intelligence metrics."""
        return {
            "cache_size": len(self._cache),
            "local_indicators": len(self.local_store.get_all()),
            "enabled_connectors": sum(
                1 for c in [self.virustotal, self.abuseipdb, self.misp]
                if c.enabled
            ),
        }


# Global threat intelligence service instance
threat_intel_service = ThreatIntelService()
