#!/usr/bin/env python3
"""
Services Alert Monitor

Log-derived activity notifications, read from Loki. Container liveness, restarts and
resource limits are covered by prometheus/container_alerts.yml instead, for every
container rather than a listed few.

Currently checks:
  - copyparty: user activity
  - caddy-cloudflared / caddy-tailscale: requests from a new IP
  - caddy-*: 4xx and 5xx responses, and connections Caddy closed without answering

There are deliberately no kiwix or transmission checks here. An earlier version of
this docstring claimed them, which made the gap invisible.
"""

import os
import re
import time
import requests
from datetime import datetime, timedelta
from typing import Dict, List, Any
from collections import defaultdict
import logging

from shared.base_alert_monitor import BaseAlertMonitor
from redis_utils import AlertMonitorRedis
from shared.access_log import CONNECTION_ABORTED_STATUS, parse_access_log

# Configure logging
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)

# Fetching these is how a well-behaved crawler asks for the rules, not access
# to any service. Crawlers rotate IPs, so without this every visit fires a
# new-IP alert no matter which status Caddy answers with.
CRAWLER_PROTOCOL_PATHS = frozenset({"/robots.txt", "/sitemap.xml"})

# Statuses Caddy logs when it refuses a request at the edge, before it reaches
# a service: 403 from the bot block, and a closed connection from the
# woodpecker vhost's catch-all. Neither is access, and both come from
# IP-rotating crawlers.
EDGE_REJECT_STATUSES = frozenset({"403", CONNECTION_ABORTED_STATUS})

# The two reverse proxies, by container name. These also prefix the known-IP
# keys in Redis, and webhook-mux routes on the shared "caddy" prefix.
CLOUDFLARE_PROXY = "caddy-cloudflared"
TAILSCALE_PROXY = "caddy-tailscale"

# Selects access log entries and leaves out Caddy's own runtime messages. The
# job label matters: without it a query also matches any other promtail job
# that ships the same container.
ACCESS_LOG_FILTER = '|= "http.log.access"'

PUBLIC_SERVICE_NAMES = {
    "copyparty.greglinscheid.com": "📁 Copyparty (Public)",
    "kiwix.greglinscheid.com": "📚 Kiwix (Public)",
    "woodpecker.greglinscheid.com": "🪶 Woodpecker webhook (Public)",
}

# Mirrors the site addresses in caddy/Caddyfile.tailscale.
TAILSCALE_SERVICE_NAMES = {
    "80": "🏯 Landing page (Tailscale)",
    "9001": "📁 Copyparty (Tailscale)",
    "9002": "📰 FreshRSS (Tailscale)",
    "9003": "📚 Kiwix (Tailscale)",
    "9004": "🧲 Transmission (Tailscale)",
    "9005": "📊 Prometheus (Tailscale)",
    "9006": "📈 Grafana (Tailscale)",
    "9007": "📊 cAdvisor (Tailscale)",
    "9008": "🚪 Exit node UI (Tailscale)",
    "9009": "🔎 Prowlarr (Tailscale)",
    "9010": "🤖 Hermes (Tailscale)",
    "9011": "🪶 Woodpecker (Tailscale)",
    "8084": "🧰 Redis Commander (Tailscale)",
}


def describe_status(status: str) -> str:
    """Status as an alert shows it. Caddy's bare 0 would not tell a reader much."""
    if status == CONNECTION_ABORTED_STATUS:
        return "connection closed, no response"
    return status


def is_failed_request(status: str) -> bool:
    """True for a 4xx or 5xx response, or a connection Caddy closed unanswered."""
    return status.startswith(("4", "5")) or status == CONNECTION_ABORTED_STATUS


def is_crawler_protocol_request(match_data: Dict[str, Any]) -> bool:
    """True if the request is for robots.txt or sitemap.xml."""
    request_uri = match_data.get("request_uri") or ""
    return request_uri.split("?", 1)[0] in CRAWLER_PROTOCOL_PATHS


class ServicesAlertMonitor(BaseAlertMonitor):
    """Alert monitor for services: the Caddy reverse proxies and copyparty."""

    def __init__(self):
        """Initialize the services alert monitor with service-specific configurations."""
        alert_configs = [
            # Copyparty user activity monitoring
            {
                "name": "copyparty_user_activity",
                "service": "copyparty",
                "query": '{container_name="copyparty"} |~ "GET.*@"',
                "pattern": r"GET\s+[^\s]+\s+@(?P<username>\w+)",
                "alert_type": "user_activity",
                "discord_title": "",
                "discord_message": "👤 **{username}** is using copyparty",
                "color": 0x00FF99,
                "track_state": True,
                "cooldown_seconds": 3600,  # Only alert if user hasn't been active for 1+ hours
            },
            # Public proxy: new IP detection
            {
                "name": "caddy_cloudflare_new_ip",
                "service": CLOUDFLARE_PROXY,
                "query": f'{{job="docker", container_name="{CLOUDFLARE_PROXY}"}} {ACCESS_LOG_FILTER}',
                "alert_type": "new_ip_access",
                "discord_title": "",
                "discord_message": "🌍 **New IP Access**\n\n**📍 Service:** {service_name}\n**🔗 IP Address:** `{client_ip}`\n**📍 Location:** {location}\n**🕐 Time:** {formatted_time}\n\n**🎯 Request Details:**\n• **Method:** {method}\n• **Path:** `{request_uri}`\n• **Status:** {status}\n• **Size:** {body_bytes_sent} bytes\n• **Protocol:** {protocol}\n\n**💻 Device Info:**\n```{http_user_agent}```\n\n**🔗 Referrer:** {http_referer}\n**☁️ Cloudflare Ray ID:** {cf_ray}",
                "color": 0xFF9900,
                "track_state": True,
                "cooldown_seconds": 3600,  # 1 hour cooldown for same IP
                "ip_field": "client_ip",
            },
            # Tailnet proxy: new IP detection
            {
                "name": "caddy_tailscale_new_ip",
                "service": TAILSCALE_PROXY,
                "query": f'{{job="docker", container_name="{TAILSCALE_PROXY}"}} {ACCESS_LOG_FILTER}',
                "alert_type": "new_ip_access",
                "discord_title": "",
                "discord_message": "🔒 **New IP Access via Tailscale**\n\n**📍 Service:** {service_name}\n**🔗 IP Address:** `{remote_addr}`\n**🕐 Time:** {formatted_time}\n\n**🎯 Request Details:**\n• **Method:** {method}\n• **Path:** `{request_uri}`\n• **Status:** {status}\n• **Size:** {body_bytes_sent} bytes\n• **Protocol:** {protocol}\n\n**💻 Device Info:**\n```{http_user_agent}```\n\n**🔗 Referrer:** {http_referer}",
                "color": 0x0099FF,
                "track_state": True,
                "cooldown_seconds": 86400,  # 24 hour cooldown for same IP
                "ip_field": "remote_addr",
            },
            # Suspicious activity detection (multiple failed requests)
            {
                "name": "caddy_suspicious_activity",
                "service": "caddy-suspicious",
                # Status 0 is a connection Caddy closed without answering.
                "query": f'{{job="docker", container_name=~"caddy-.*"}} {ACCESS_LOG_FILTER} | json status | status == 0 or status >= 400',
                "alert_type": "suspicious_activity",
                "discord_title": "",
                "discord_message": "⚠️ **Suspicious Activity Detected**\n\n**🚨 IP Address:** `{remote_addr}`\n**🌍 Location:** {location}\n**🕐 Time:** {formatted_time}\n**🌐 Source:** {container_name}\n\n**🎯 Failed Request:**\n• **Method:** {method}\n• **Path:** `{request_uri}`\n• **Status:** {status} ❌\n• **Size:** {body_bytes_sent} bytes\n• **Protocol:** {protocol}\n\n**💻 Device Info:**\n```{http_user_agent}```\n\n**🔗 Referrer:** {http_referer}\n\n**🔐 Health Check Status:** {health_check_status}\n\n**⚠️ Multiple failed requests detected from this IP!**",
                "color": 0xFF0000,
                "track_state": False,
                "cooldown_seconds": 1800,  # 30 minutes cooldown
                "ip_field": "client_ip",
                "threshold": 5,  # Alert if 5+ failed requests in time window
            },
        ]

        super().__init__(alert_configs, "services")

        # Initialize Redis client for IP location cache
        self.redis_client = AlertMonitorRedis("services")

        # Set alert monitor secret for health check token validation
        self.alert_monitor_secret = os.getenv(
            "ALERT_MONITOR_SECRET", "default-secret-change-me"
        )

    def is_legitimate_health_check_request(
        self, log_message: str, parsed_data: Dict = None
    ) -> bool:
        """Check if a log entry represents a legitimate health check request."""
        # If we have parsed data, use the health_check field directly
        if parsed_data and "health_check" in parsed_data:
            health_check_value = parsed_data["health_check"]
            if health_check_value and health_check_value != "-":
                # Extract token from health_check field (format: "alert-monitor-<token>")
                if health_check_value.startswith("alert-monitor-"):
                    token = health_check_value[14:]  # Remove "alert-monitor-" prefix
                    is_valid = self.validate_health_check_token(token)
                    if not is_valid:
                        logger.warning(
                            "Health check request with invalid token - possible attack attempt"
                        )
                    return is_valid
                else:
                    logger.warning(
                        f"Health check header found but unexpected format: {health_check_value}"
                    )
                    return False
            return False

        # Fallback to old method for backward compatibility
        if "X-Health-Check: alert-monitor-" in log_message:
            # Extract the token from the log message
            import re

            match = re.search(
                r"X-Health-Check: alert-monitor-([A-Za-z0-9+/=]+)", log_message
            )
            if match:
                token = match.group(1)
                # Validate the token
                is_valid = self.validate_health_check_token(token)
                if not is_valid:
                    logger.warning(
                        "Health check request with invalid token - possible attack attempt"
                    )
                return is_valid
            else:
                logger.warning(
                    "Health check header found but token extraction failed - malformed request"
                )
                return False
        return False

    def analyze_health_check_status(self, health_check_value: str) -> str:
        """Analyze health check header value and return descriptive status."""
        if not health_check_value or health_check_value == "-":
            return "❌ **No health check header** - Regular malicious request"

        if health_check_value.startswith("alert-monitor-"):
            token = health_check_value[14:]  # Remove "alert-monitor-" prefix
            try:
                # Try to validate the token
                is_valid = self.validate_health_check_token(token)
                if is_valid:
                    return "✅ **Valid health check token** - Legitimate request (should be filtered)"
                else:
                    return f"🚨 **INVALID health check token** - Possible attack attempt with fake token: `{token[:20]}...`"
            except Exception:
                return f"🚨 **MALFORMED health check token** - Attack attempt with corrupted token: `{token[:20]}...`"
        else:
            return f"🚨 **UNEXPECTED health check format** - Possible attack attempt: `{health_check_value[:30]}...`"

    def run(self):
        """Main monitoring loop for services."""
        logger.info("Starting Services Alert Monitor")

        # Clean up old IPs on startup
        self.cleanup_old_ips()

        while True:
            try:
                current_time = datetime.now()
                logger.info(
                    f"Checking logs from {self.last_check_time} to {current_time}"
                )

                # Process each alert configuration
                for config in self.alert_configs:
                    if config.get("check_type") == "url_health_check":
                        self.process_url_health_check(config)
                    else:
                        # Query Loki for logs
                        logs = self.query_loki(config["query"])
                        if logs:
                            if config["alert_type"] == "suspicious_activity":
                                self.process_suspicious_activity_alert(config, logs)
                            elif config["alert_type"] == "new_ip_access":
                                self.process_new_ip_alert(config, logs)
                            elif config["alert_type"] == "user_activity":
                                self.process_user_activity_alert(config, logs)

                # Update last check time and save state
                self.last_check_time = current_time
                self.save_state()

                # Wait for next check
                time.sleep(self.check_interval)

            except KeyboardInterrupt:
                logger.info("Services Alert Monitor stopped by user")
                break
            except Exception as e:
                logger.error(f"Error in Services Alert Monitor: {e}")
                time.sleep(self.check_interval)

    def process_url_health_check(self, config: Dict[str, Any]):
        """Process URL health checks for services."""
        # Services monitor doesn't handle health checks - that's handled by infrastructure monitor
        # This method is not used by services monitor
        pass

    def process_suspicious_activity_alert(
        self, config: Dict[str, Any], logs: List[Dict]
    ):
        """Process suspicious activity alerts (multiple failed requests)."""
        ip_field = config.get("ip_field", "remote_addr")
        threshold = config.get("threshold", 5)
        cooldown_seconds = config.get("cooldown_seconds", 1800)
        current_time = datetime.now()

        # Count failed requests by IP and store the last failed request details
        ip_failed_requests = defaultdict(int)
        ip_last_failed_request = {}

        for log in logs:
            match_data = parse_access_log(log["message"])
            if match_data:
                ip_address = match_data.get(ip_field)
                status = match_data.get("status", "200")

                if not ip_address or ip_address == "-" or not is_failed_request(status):
                    continue

                # Skip legitimate health check requests
                if self.is_legitimate_health_check_request(log["message"], match_data):
                    continue

                # A crawler polling robots.txt/sitemap.xml isn't probing us.
                # Other refused paths still count, so scanners hammering the
                # woodpecker vhost for closed connections are still caught.
                if is_crawler_protocol_request(match_data):
                    continue

                # Log malicious requests with bad health check headers
                health_check_value = match_data.get("health_check", "-")
                if health_check_value and health_check_value != "-":
                    if health_check_value.startswith("alert-monitor-"):
                        logger.warning(
                            f"🚨 MALICIOUS REQUEST with fake health check token from {ip_address}: {health_check_value[:30]}..."
                        )
                    else:
                        logger.warning(
                            f"🚨 MALICIOUS REQUEST with unexpected health check format from {ip_address}: {health_check_value[:30]}..."
                        )
                else:
                    logger.info(
                        f"🚨 MALICIOUS REQUEST with no health check header from {ip_address}"
                    )

                # Extract container name from log labels
                container_name = log.get("labels", {}).get(
                    "container_name", "caddy-unknown"
                )
                match_data["container_name"] = container_name

                ip_failed_requests[ip_address] += 1
                ip_last_failed_request[ip_address] = match_data

        # Check for IPs exceeding threshold
        for ip_address, count in ip_failed_requests.items():
            if count >= threshold:
                ip_key = f"{config['service']}:{ip_address}"

                # Check cooldown
                should_alert = True
                if ip_key in self.ip_alert_cooldown:
                    time_since_last = current_time - self.ip_alert_cooldown[ip_key]
                    if time_since_last < timedelta(seconds=cooldown_seconds):
                        should_alert = False

                if should_alert:
                    logger.warning(
                        f"Suspicious activity detected: {ip_address} made {count} failed requests"
                    )
                    self.send_suspicious_activity_alert(
                        config, ip_address, count, ip_last_failed_request[ip_address]
                    )
                    self.ip_alert_cooldown[ip_key] = current_time

    def process_new_ip_alert(self, config: Dict[str, Any], logs: List[Dict]):
        """Process new IP access alerts."""
        ip_field = config.get("ip_field", "remote_addr")
        cooldown_seconds = config.get("cooldown_seconds", 3600)
        current_time = datetime.now()

        for log in logs:
            match_data = parse_access_log(log["message"])
            if match_data:
                ip_address = match_data.get(ip_field)

                if not ip_address or ip_address == "-":
                    continue

                # GitHub delivers webhooks from a large rotating IP pool, so
                # every delivery to the woodpecker hook endpoint would fire a
                # new-IP alert. Skip them entirely (no alert, no Redis entry);
                # non-Hookshot traffic to this host still alerts.
                host = match_data.get("host")
                user_agent = match_data.get("http_user_agent", "")
                if host == "woodpecker.greglinscheid.com" and user_agent.startswith(
                    "GitHub-Hookshot/"
                ):
                    continue

                # Edge-rejected traffic doesn't count as access: Caddy refuses
                # these before they reach a service, and crawlers rotate IPs so
                # each visit fired a new-IP alert. No Redis entry either, so a
                # later successful request from the same IP still alerts.
                # Repeated failures from one IP are covered by the
                # suspicious-activity rule.
                if (
                    config["service"] == CLOUDFLARE_PROXY
                    and match_data.get("status") in EDGE_REJECT_STATUSES
                ):
                    continue

                # robots.txt and sitemap.xml are answered at the edge for every
                # vhost, including a 200 on robots.txt, so status alone doesn't
                # cover them.
                if is_crawler_protocol_request(match_data):
                    continue

                # Check if this is a new IP
                ip_key = f"{config['service']}:{ip_address}"
                existing_ip_data = self.redis_client.get_ip_data(ip_key)

                if not existing_ip_data:
                    # New IP - check cooldown
                    should_alert = True
                    if ip_key in self.ip_alert_cooldown:
                        time_since_last = current_time - self.ip_alert_cooldown[ip_key]
                        if time_since_last < timedelta(seconds=cooldown_seconds):
                            should_alert = False

                    if should_alert:
                        logger.info(
                            f"New IP detected: {ip_address} accessing {config['service']}"
                        )
                        self.send_ip_access_alert(config, match_data, ip_address)
                        self.ip_alert_cooldown[ip_key] = current_time

                # Update last seen time and get country (skip geolocation for Tailscale)
                if config["service"] == TAILSCALE_PROXY:
                    # Skip geolocation for Tailscale IPs (private network)
                    country = "Tailscale"
                else:
                    # Use cached country if available and not a placeholder, otherwise lookup
                    cached_country = (
                        existing_ip_data.get("country") if existing_ip_data else None
                    )
                    if cached_country and cached_country not in ["Unknown", None, ""]:
                        country = cached_country
                    else:
                        country = self.get_ip_location(ip_address)
                # Store in Redis with proper service prefix
                self.redis_client.update_ip(ip_key, current_time, country)

    def process_user_activity_alert(self, config: Dict[str, Any], logs: List[Dict]):
        """Process user activity alerts."""
        pattern = re.compile(config["pattern"])
        cooldown_seconds = config.get("cooldown_seconds", 3600)
        current_time = datetime.now()

        for log in logs:
            match = pattern.search(log["message"])
            if match:
                match_data = match.groupdict()
                username = match_data.get("username")

                if not username:
                    continue

                # Check cooldown for this user
                user_key = f"{config['service']}:{username}"
                should_alert = True
                if user_key in self.ip_alert_cooldown:
                    time_since_last = current_time - self.ip_alert_cooldown[user_key]
                    if time_since_last < timedelta(seconds=cooldown_seconds):
                        should_alert = False

                if should_alert:
                    logger.info(
                        f"User activity detected: {username} using {config['service']}"
                    )
                    self.send_user_activity_alert(config, match_data)
                    self.ip_alert_cooldown[user_key] = current_time

    # send_service_health_alert method removed - services monitor doesn't handle health checks

    def send_suspicious_activity_alert(
        self,
        config: Dict[str, Any],
        ip_address: str,
        count: int,
        last_request_data: Dict,
    ):
        """Send alert for suspicious activity."""
        try:
            # Get IP location
            location = self.get_ip_location(ip_address)

            # Analyze health check status
            health_check_value = last_request_data.get("health_check", "-")
            health_check_status = self.analyze_health_check_status(health_check_value)

            # Use the detailed message template from config with actual log data
            discord_message = config["discord_message"].format(
                remote_addr=ip_address,
                location=location,
                formatted_time=last_request_data.get("formatted_time", "Recent"),
                remote_user=last_request_data.get("remote_user", "-"),
                container_name=last_request_data.get("container_name", "caddy-unknown"),
                method=last_request_data.get("method", "Multiple"),
                request_uri=last_request_data.get("request_uri", "Various paths"),
                status=describe_status(last_request_data.get("status", "4xx/5xx")),
                body_bytes_sent=last_request_data.get("body_bytes_sent", "0"),
                http_referer=last_request_data.get("http_referer", "-"),
                http_user_agent=last_request_data.get("http_user_agent", "Unknown"),
                protocol=last_request_data.get("protocol", "HTTP/1.1"),
                health_check_status=health_check_status,
            )

            payload = {
                "alerts": [
                    {
                        "status": "firing",
                        "labels": {
                            "service": config["service"],
                            "alert_type": config["alert_type"],
                            "ip_address": ip_address,
                            "failed_requests": str(count),
                        },
                        "annotations": {
                            "discord_title": config["discord_title"],
                            "discord_message": discord_message,
                        },
                    }
                ],
                "color": config["color"],
            }

            self.send_webhook(payload)
            logger.info(
                f"Sent suspicious activity alert: {ip_address} - {count} failed requests"
            )

        except Exception as e:
            logger.error(f"Error sending suspicious activity alert: {e}")

    def send_ip_access_alert(
        self, config: Dict[str, Any], match_data: Dict, ip_address: str
    ):
        """Send alert for new IP access."""
        try:
            service_name = self.get_service_name(match_data)

            # Determine client IP and location
            if config["service"] == CLOUDFLARE_PROXY:
                client_ip = ip_address
                cf_country = match_data.get("cf_country", "")
                if cf_country and cf_country != "":
                    location = cf_country
                else:
                    # Fallback to geolocation lookup when Cloudflare headers are not available
                    location = self.get_ip_location(client_ip)
            else:
                client_ip = ip_address
                location = "Tailscale Network"

            # Use the detailed message template from config with actual log data
            discord_message = config["discord_message"].format(
                service_name=service_name,
                client_ip=client_ip,
                remote_addr=ip_address,
                location=location,
                formatted_time=match_data.get("formatted_time", "Recent"),
                method=match_data.get("method", "Unknown"),
                request_uri=match_data.get("request_uri", "Unknown"),
                status=describe_status(match_data.get("status", "Unknown")),
                body_bytes_sent=match_data.get("body_bytes_sent", "0"),
                protocol=match_data.get("protocol", "HTTP/1.1"),
                http_user_agent=match_data.get("http_user_agent", "Unknown"),
                http_referer=match_data.get("http_referer", "-"),
                cf_ray=match_data.get("cf_ray", "-"),
            )

            payload = {
                "alerts": [
                    {
                        "status": "firing",
                        "labels": {
                            "service": config["service"],
                            "alert_type": config["alert_type"],
                            "ip_address": ip_address,
                        },
                        "annotations": {
                            "discord_title": config["discord_title"],
                            "discord_message": discord_message,
                        },
                    }
                ],
                "color": config["color"],
            }

            self.send_webhook(payload)
            logger.info(
                f"Sent IP access alert: {config['service']} - {ip_address} - {service_name}"
            )

        except Exception as e:
            logger.error(f"Error sending IP access alert: {e}")

    def send_user_activity_alert(self, config: Dict[str, Any], match_data: Dict):
        """Send alert for user activity."""
        try:
            # Use the detailed message template from config with actual log data
            discord_message = config["discord_message"].format(
                username=match_data.get("username", "Unknown")
            )

            payload = {
                "alerts": [
                    {
                        "status": "firing",
                        "labels": {
                            "service": config["service"],
                            "alert_type": config["alert_type"],
                            "username": match_data.get("username", "Unknown"),
                        },
                        "annotations": {
                            "discord_title": config["discord_title"],
                            "discord_message": discord_message,
                        },
                    }
                ],
                "color": config["color"],
            }

            self.send_webhook(payload)
            logger.info(
                f"Sent user activity alert: {config['service']} - {match_data.get('username', 'Unknown')}"
            )

        except Exception as e:
            logger.error(f"Error sending user activity alert: {e}")

    def get_ip_location(self, ip_address: str) -> str:
        """Get location information for an IP address using theipapi.com."""
        # Get API key from environment
        api_key = os.getenv("IP_API_ACCESS_KEY")
        if not api_key:
            logger.warning("IP_API_ACCESS_KEY not set, skipping geolocation lookup")
            return "Unknown"

        try:
            # Use theipapi.com for geolocation lookup
            response = requests.get(
                f"https://api.theipapi.com/v1/ip/{ip_address}",
                params={"api_key": api_key},
                timeout=5,
            )

            if response.status_code == 200:
                data = response.json()

                # Check for API error responses (rate limiting, etc.)
                if data.get("status") != "OK":
                    logger.warning(f"Geolocation API error for {ip_address}: {data}")
                    return "Unknown"

                # Extract country name from response
                # New API format: body.location.country (full name) or body.location.country_code (2-letter code)
                body = data.get("body", {})
                location = body.get("location", {})
                country_name = location.get("country")
                if country_name:
                    return country_name
                else:
                    logger.warning(f"No country name in response for {ip_address}")
            else:
                logger.warning(
                    f"Geolocation API returned status {response.status_code} for {ip_address}"
                )

        except Exception as e:
            logger.warning(f"Geolocation lookup failed for {ip_address}: {e}")

        return "Unknown"

    def get_service_name(self, match_data: Dict[str, str]) -> str:
        """Name the service a request reached.

        Public services differ by hostname. Tailnet services all answer on the
        same hostname and differ only by listener port.
        """
        host = match_data.get("host", "")
        if host in PUBLIC_SERVICE_NAMES:
            return PUBLIC_SERVICE_NAMES[host]

        port = match_data.get("port", "")
        if port in TAILSCALE_SERVICE_NAMES:
            return TAILSCALE_SERVICE_NAMES[port]

        return f"🌐 {host}" if host else "Unknown Service"


if __name__ == "__main__":
    monitor = ServicesAlertMonitor()
    monitor.run()
