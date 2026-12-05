#!/usr/bin/env python3
import os
import sys
import socket
import time
import base64
import json
from urllib.parse import urlparse, unquote
from concurrent.futures import ThreadPoolExecutor, as_completed

INPUT = os.getenv("CHECK_INPUT", "mobile-whitelist-1.txt")
OUTPUT = os.getenv("CHECK_OUTPUT", "working_whitelist.txt")
REPORT = os.getenv("CHECK_REPORT", "check-report.txt")
MAX_WORKERS = int(os.getenv("CHECK_WORKERS", "30"))
TEST_TIMEOUT = float(os.getenv("CHECK_TIMEOUT", "2"))
MAX_LATENCY_MS = int(os.getenv("CHECK_MAX_LATENCY_MS", "1500"))

KNOWN = ("vless", "vmess", "trojan", "ss", "ssr", "hysteria2", "hy2", "tuic", "socks", "http")


def _b64(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s, validate=False).decode("utf-8", "ignore")


def endpoint(link):
    """host, port, protocol или None."""
    m = link.split("://", 1)
    if len(m) != 2:
        return None
    scheme = m[0].lower()
    rest = m[1].split("#", 1)[0]

    if scheme == "vmess":
        try:
            obj = json.loads(_b64(rest.split("?", 1)[0]))
            host = str(obj.get("add") or obj.get("host") or "").strip()
            port = int(obj.get("port") or 0)
            if host and port:
                return host, port, "vmess"
        except Exception:
            pass
        return None

    if scheme == "ssr":
        try:
            raw = _b64(rest.split("?", 1)[0])
            parts = raw.split(":")
            if len(parts) >= 6:
                return parts[0], int(parts[1]), "ssr"
        except Exception:
            pass
        return None

    if scheme == "ss":
        try:
            u = urlparse(link)
            if u.hostname and u.port:
                return u.hostname, u.port, "ss"
        except Exception:
            pass
        try:
            raw = _b64(rest.split("?", 1)[0])
            if "@" in raw:
                hp = raw.rsplit("@", 1)[1]
                host, port = hp.rsplit(":", 1)
                return host.strip("[]"), int(port), "ss"
        except Exception:
            pass
        return None

    try:
        u = urlparse(link)
        host = u.hostname
        port = u.port
        if host and port:
            proto = "hysteria2" if scheme == "hy2" else scheme
            return host, port, proto
    except Exception:
        pass
    return None


def tcp_check(host, port, timeout):
    try:
        t0 = time.time()
        with socket.create_connection((host, port), timeout=timeout):
            pass
        return True, round((time.time() - t0) * 1000, 1)
    except Exception:
        return False, None


def dedupe(items):
    seen = set()
    out = []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def proto_stats(links):
    stats = {}
    bad = 0
    for link in links:
        ep = endpoint(link)
        if not ep:
            bad += 1
            continue
        stats[ep[2]] = stats.get(ep[2], 0) + 1
    if bad:
        stats["не распознано"] = bad
    return stats


def fmt(stats):
    if not stats:
        return "нет"
    return ", ".join(f"{k}={v}" for k, v in sorted(stats.items(), key=lambda kv: -kv[1]))


def main():
    if not os.path.exists(INPUT):
        print(f"ОШИБКА: файл {INPUT} не найден")
        return 1

    with open(INPUT, "r", encoding="utf-8", errors="replace") as f:
        raw = [l.strip() for l in f]
    raw = [l for l in raw if l and not l.startswith("#")]

    links = dedupe(raw)
    dupes = len(raw) - len(links)

    print(f"Строк в файле: {len(raw)}")
    print(f"Уникальных конфигов: {len(links)} (удалено дублей: {dupes})")
    print(f"По протоколам: {fmt(proto_stats(links))}")

    if not links:
        print("ОШИБКА: нет ни одного конфига")
        return 1

    print(f"Проверка TCP: workers={MAX_WORKERS}, timeout={TEST_TIMEOUT}s, порог={MAX_LATENCY_MS}ms")
    working = []
    closed = 0
    slow = 0
    unparsed = 0

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        futs = {ex.submit(endpoint, link): link for link in links}
        results = {}
        for fut in as_completed(futs):
            link = futs[fut]
            try:
                ep = fut.result()
            except Exception:
                ep = None
            results[link] = ep

    def probe(link):
        ep = results.get(link)
        if not ep:
            return link, "parse", None
        ok, lat = tcp_check(ep[0], ep[1], TEST_TIMEOUT)
        if not ok:
            return link, "closed", None
        if lat > MAX_LATENCY_MS:
            return link, "slow", lat
        return link, "ok", lat

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        futs = [ex.submit(probe, link) for link in links]
        for fut in as_completed(futs):
            link, reason, lat = fut.result()
            short = link[:48] + "..." if len(link) > 48 else link
            if reason == "ok":
                working.append((lat, link))
                print(f"OK ({lat}ms): {short}")
            elif reason == "parse":
                unparsed += 1
                print(f"SKIP: {short} | не удалось разобрать")
            elif reason == "slow":
                slow += 1
                print(f"FAIL: {short} | медленно ({lat}ms)")
            else:
                closed += 1
                print(f"FAIL: {short} | порт закрыт/таймаут")

    working.sort(key=lambda x: x[0])

    print("")
    print("ИТОГО:")
    print(f"  уникальных конфигов: {len(links)}")
    print(f"  порт открыт: {len(working)} ({fmt(proto_stats([w[1] for w in working]))})")
    print(f"  порт закрыт: {closed}")
    print(f"  медленно: {slow}")
    print(f"  не распознано: {unparsed}")

    with open(REPORT, "w", encoding="utf-8") as f:
        f.write(f"строк={len(raw)} уникальных={len(links)} дублей={dupes}\n")
        f.write(f"по_протоколам: {fmt(proto_stats(links))}\n")
        f.write(f"рабочих={len(working)} закрытых={closed} медленных={slow} нераспознанных={unparsed}\n")
        f.write(f"рабочие_по_протоколам: {fmt(proto_stats([w[1] for w in working]))}\n")

    if not working:
        print("ОШИБКА: 0 рабочих конфигов, файл результата НЕ перезаписываю")
        if os.path.exists(OUTPUT):
            os.remove(OUTPUT)
        return 1

    with open(OUTPUT, "w", encoding="utf-8") as f:
        for _, link in working:
            f.write(link + "\n")
    print(f"Записано в {OUTPUT}: {len(working)}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:
        import traceback
        traceback.print_exc()
        sys.exit(1)
