import json
import socket
from concurrent.futures import ThreadPoolExecutor
from ipaddress import ip_address

import requests
from flask import Blueprint, jsonify, request

from activity import log_activity
from auth import requires_auth
from config import PORT_CHECK_LIST
from netutils import (
    dns_lookup,
    enqueue_osint,
    enrich_greynoise,
    enrich_ipinfo,
    enrich_ripestat,
    enrich_urlscan,
    enrich_virustotal,
    get_known_devices_map,
    ip_lookup,
    normalize_domain,
    registrable_domain,
    shodan_lookup,
    subdomain_enum,
    threat_check,
    whois_lookup,
)
from state import _osint_state

bp = Blueprint("intel", __name__)


@bp.route("/api/enrich/ip/<path:ip>")
@requires_auth
def api_enrich_ip(ip):
    try:
        addr = ip_address(ip)
    except ValueError:
        return jsonify({"error": f"'{ip}' is not a valid IP address"}), 400
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved:
        return jsonify({"ip": ip, "private": True, "message": "Private or reserved address: public sources have no data for it"})
    with ThreadPoolExecutor(max_workers=4) as ex:
        futures = {
            "greynoise": ex.submit(enrich_greynoise, ip),
            "virustotal": ex.submit(enrich_virustotal, "ip_addresses", ip),
            "ipinfo": ex.submit(enrich_ipinfo, ip),
            "ripestat": ex.submit(enrich_ripestat, ip),
        }
        sources = {k: f.result() for k, f in futures.items()}
    summary = ", ".join(f"{k}:{v['status']}" for k, v in sources.items())
    log_activity("Enrich", ip, summary, "")
    return jsonify({"ip": ip, "sources": sources})


@bp.route("/api/enrich/domain/<path:domain>")
@requires_auth
def api_enrich_domain(domain):
    d = normalize_domain(domain)
    if not d:
        return jsonify({"error": "Enter a valid domain"}), 400
    with ThreadPoolExecutor(max_workers=2) as ex:
        f1 = ex.submit(enrich_virustotal, "domains", d)
        f2 = ex.submit(enrich_urlscan, d)
        sources = {"virustotal": f1.result(), "urlscan": f2.result()}
    summary = ", ".join(f"{k}:{v['status']}" for k, v in sources.items())
    log_activity("Enrich", d, summary, "")
    return jsonify({"domain": d, "sources": sources})


@bp.route("/api/ip/lookup/<path:target>")
@requires_auth
def api_ip_lookup(target):
    try:
        ip_address(target)
        is_ip = True
    except ValueError:
        is_ip = False

    devices = get_known_devices_map()

    if is_ip:
        addr = ip_address(target)
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved:
            return jsonify(
                {
                    "ip": target,
                    "private": True,
                    "message": (
                        "Private/local address (LAN, loopback or reserved). "
                        "Public geolocation, ASN and threat data only exist for internet addresses."
                    ),
                    "known_device": devices.get(target),
                }
            )
        result = ip_lookup(target)
        result["known_device"] = devices.get(target)
        provider = " ".join(str(result.get(k, "")) for k in ("isp", "org", "as")).lower()
        shared_words = [
            "cloudflare",
            "akamai",
            "fastly",
            "wpengine",
            "wp engine",
            "amazon",
            "google cloud",
            "microsoft azure",
            "digitalocean",
            "linode",
            "vultr",
            "ovh",
            "hetzner",
        ]
        result["shared_hosting"] = any(w in provider for w in shared_words)
        return jsonify(result)
    else:
        # Domain — reduce pasted URLs to the bare hostname, then resolve to IP
        target = normalize_domain(target)
        if not target:
            return jsonify({"error": "Enter a domain or IP address"}), 400
        try:
            resolved = socket.gethostbyname(target)
            ip_result = ip_lookup(resolved)
            dns_result = dns_lookup(target)
            whois_result = whois_lookup(target)
            subs = subdomain_enum(target)
            return jsonify(
                {
                    "domain": target,
                    "resolved_ip": resolved,
                    "ip_info": ip_result,
                    "dns": dns_result,
                    "whois": whois_result,
                    "subdomains": subs,
                    "known_device": devices.get(resolved),
                }
            )
        except Exception as e:
            return jsonify({"error": str(e)}), 500


@bp.route("/api/ip/threat/<ip>")
@requires_auth
def api_ip_threat(ip):
    return jsonify(threat_check(ip))


def tcp_port_open(ip, port, timeout=2.0):
    """True if a TCP connection to ip:port completes. Connect only, no data sent."""
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except Exception:
        return False


def check_ports(ip):
    try:
        ip_address(ip)
    except ValueError:
        return {"error": f"'{ip}' is not a valid IP address"}
    results = []
    for port, label in PORT_CHECK_LIST:
        results.append({"port": port, "service": label, "open": tcp_port_open(ip, port)})
    open_count = sum(1 for r in results if r["open"])
    log_activity("Port Check", ip, f"{open_count}/{len(results)} open", "")
    return {"ip": ip, "ports": results, "open_count": open_count}


@bp.route("/api/ip/ports/<ip>")
@requires_auth
def api_ip_ports(ip):
    return jsonify(check_ports(ip))


@bp.route("/api/ip/shodan/<ip>")
@requires_auth
def api_ip_shodan(ip):
    return jsonify(shodan_lookup(ip))


_WEATHER_CODES = {
    0: "Clear sky",
    1: "Mainly clear",
    2: "Partly cloudy",
    3: "Overcast",
    45: "Fog",
    48: "Depositing rime fog",
    51: "Light drizzle",
    53: "Moderate drizzle",
    55: "Dense drizzle",
    61: "Slight rain",
    63: "Moderate rain",
    65: "Heavy rain",
    71: "Slight snow",
    73: "Moderate snow",
    75: "Heavy snow",
    80: "Rain showers",
    81: "Moderate rain showers",
    82: "Violent rain showers",
    95: "Thunderstorm",
    96: "Thunderstorm w/ hail",
    99: "Thunderstorm w/ heavy hail",
}


def _rational_to_float(x):
    try:
        return float(x)
    except Exception:
        try:
            return x[0] / x[1]
        except Exception:
            return 0.0


def _dms_to_deg(dms, ref):
    deg = _rational_to_float(dms[0]) + _rational_to_float(dms[1]) / 60.0 + _rational_to_float(dms[2]) / 3600.0
    if ref in ("S", "W"):
        deg = -deg
    return deg


def extract_image_metadata(stream):
    """Read EXIF GPS + capture time + camera from an uploaded image. Metadata only."""
    from PIL import Image
    from PIL.ExifTags import GPSTAGS

    img = Image.open(stream)
    exif = img.getexif()
    out = {"has_gps": False, "lat": None, "lon": None, "captured": None, "camera": None, "altitude": None}
    if not exif:
        return out
    make = exif.get(271)
    model = exif.get(272)
    if make or model:
        out["camera"] = " ".join(str(x).strip() for x in (make, model) if x)
    out["captured"] = exif.get(306)
    try:
        exif_ifd = exif.get_ifd(0x8769)
        if exif_ifd.get(36867):
            out["captured"] = exif_ifd.get(36867)
    except Exception:
        pass
    try:
        gps = exif.get_ifd(0x8825)
    except Exception:
        gps = None
    if gps:
        g = {GPSTAGS.get(k, k): v for k, v in gps.items()}
        if g.get("GPSLatitude") and g.get("GPSLongitude"):
            out["lat"] = round(_dms_to_deg(g["GPSLatitude"], g.get("GPSLatitudeRef", "N")), 6)
            out["lon"] = round(_dms_to_deg(g["GPSLongitude"], g.get("GPSLongitudeRef", "E")), 6)
            out["has_gps"] = True
        if g.get("GPSAltitude") is not None:
            out["altitude"] = round(_rational_to_float(g["GPSAltitude"]), 1)
    return out


def reverse_geocode(lat, lon):
    try:
        resp = requests.get(
            "https://nominatim.openstreetmap.org/reverse",
            params={"lat": lat, "lon": lon, "format": "json", "zoom": 18},
            headers={"User-Agent": "surveillance-command-center/1.0"},
            timeout=10,
        )
        data = resp.json()
        return data.get("display_name") or None
    except Exception:
        return None


def location_weather(lat, lon):
    try:
        resp = requests.get(
            "https://api.open-meteo.com/v1/forecast",
            params={"latitude": lat, "longitude": lon, "current_weather": True, "timezone": "auto"},
            timeout=10,
        )
        data = resp.json()
        cw = data.get("current_weather", {})
        return {
            "timezone": data.get("timezone"),
            "local_time": cw.get("time"),
            "temperature_c": cw.get("temperature"),
            "windspeed": cw.get("windspeed"),
            "conditions": _WEATHER_CODES.get(cw.get("weathercode"), "Unknown"),
        }
    except Exception:
        return None


def haversine_km(lat1, lon1, lat2, lon2):
    import math

    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return round(r * 2 * math.asin(math.sqrt(a)), 2)


@bp.route("/api/osint/image", methods=["POST"])
@requires_auth
def api_osint_image():
    if "image" not in request.files:
        return jsonify({"error": "No image uploaded"}), 400
    f = request.files["image"]
    if not f.filename:
        return jsonify({"error": "No image uploaded"}), 400
    try:
        meta = extract_image_metadata(f.stream)
    except ImportError:
        return jsonify({"error": "Pillow is not installed. Run: pip3 install pillow"}), 500
    except Exception as e:
        return jsonify({"error": f"Could not read image: {e}"}), 400

    result = {"camera": meta.get("camera"), "captured": meta.get("captured"), "has_gps": meta.get("has_gps")}
    if not meta.get("has_gps"):
        result["message"] = (
            "No GPS data embedded in this image. "
            "The file carries no location to identify "
            "(social-media and screenshot images usually have it stripped)."
        )
        log_activity("Image Geo", f.filename, "No GPS in image", "")
        return jsonify(result)

    lat, lon = meta["lat"], meta["lon"]
    result.update({"lat": lat, "lon": lon, "altitude_m": meta.get("altitude")})
    result["location"] = reverse_geocode(lat, lon)
    result["weather"] = location_weather(lat, lon)
    result["map_url"] = f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=17/{lat}/{lon}"

    ref_lat = request.form.get("ref_lat", type=float)
    ref_lon = request.form.get("ref_lon", type=float)
    if ref_lat is not None and ref_lon is not None:
        km = haversine_km(ref_lat, ref_lon, lat, lon)
        result["distance"] = {"from_lat": ref_lat, "from_lon": ref_lon, "km": km, "miles": round(km * 0.621371, 2)}

    log_activity("Image Geo", f.filename, f"GPS {lat},{lon}", json.dumps(result.get("location") or ""))
    return jsonify(result)


@bp.route("/api/osint/subdomains/<path:domain>")
@requires_auth
def api_osint_subdomains(domain):
    domain = registrable_domain(normalize_domain(domain))
    subs = subdomain_enum(domain)
    return jsonify({"domain": domain, "subdomains": subs, "count": len(subs)})


@bp.route("/api/osint/dns/<path:domain>")
@requires_auth
def api_osint_dns(domain):
    domain = normalize_domain(domain)
    records = dns_lookup(domain)
    return jsonify({"domain": domain, "records": records})


@bp.route("/api/osint/whois/<path:domain>")
@requires_auth
def api_osint_whois(domain):
    domain = normalize_domain(domain)
    return jsonify(whois_lookup(domain))


@bp.route("/api/osint/auto/live")
@requires_auth
def api_osint_auto_live():
    return jsonify(
        {
            "enabled": _osint_state["enabled"],
            "processing": _osint_state["processing"],
            "current_target": _osint_state["current_target"],
            "queue_size": len(_osint_state["queue"]),
            "queue": _osint_state["queue"][:20],
            "results_count": len(_osint_state["results"]),
            "stats": _osint_state["stats"],
        }
    )


@bp.route("/api/osint/auto/results")
@requires_auth
def api_osint_auto_results():
    limit = request.args.get("limit", 50, type=int)
    classification = request.args.get("classification", None)
    results = _osint_state["results"][-limit:]

    if classification and classification != "all":
        results = [r for r in results if r.get("classification") == classification]

    return jsonify({"results": results[::-1], "count": len(results)})


@bp.route("/api/osint/auto/toggle", methods=["POST"])
@requires_auth
def api_osint_auto_toggle():
    _osint_state["enabled"] = not _osint_state["enabled"]
    state = "enabled" if _osint_state["enabled"] else "disabled"
    log_activity("Config", "auto_osint", f"Toggled {state}", "")
    return jsonify({"ok": True, "enabled": _osint_state["enabled"]})


@bp.route("/api/osint/auto/queue")
@requires_auth
def api_osint_auto_queue():
    return jsonify({"queue": _osint_state["queue"], "count": len(_osint_state["queue"])})


@bp.route("/api/osint/auto/clear", methods=["POST"])
@requires_auth
def api_osint_auto_clear():
    _osint_state["results"] = []
    log_activity("Config", "auto_osint", "Results cleared", "")
    return jsonify({"ok": True})


@bp.route("/api/osint/auto/enqueue", methods=["POST"])
@requires_auth
def api_osint_auto_enqueue():
    data = request.json or {}
    target = data.get("target", "").strip()
    if not target:
        return jsonify({"error": "No target provided"}), 400
    enqueue_osint(target, source="manual", target_type=data.get("type"))
    return jsonify({"ok": True, "queue_size": len(_osint_state["queue"])})
