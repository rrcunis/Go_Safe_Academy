#!/usr/bin/env python3
"""Go Safe Academy - coleta e triagem conservadora de Cyber News."""
import datetime as dt
import email.utils
import html
import json
import os
import re
import time
import urllib.error
import urllib.request
import urllib.parse
import xml.etree.ElementTree as ET
from difflib import SequenceMatcher
from pathlib import Path
from urllib.parse import urlparse

FEEDS = [
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("KrebsOnSecurity", "https://krebsonsecurity.com/feed/"),
    ("SecurityWeek", "https://feeds.feedburner.com/securityweek"),
    ("Dark Reading", "https://www.darkreading.com/rss.xml"),
    ("Microsoft Security", "https://www.microsoft.com/en-us/security/blog/feed/"),
    ("Cisco Talos", "https://blog.talosintelligence.com/rss/"),
    ("Google Security", "https://security.googleblog.com/feeds/posts/default"),
    ("Cloudflare Security", "https://blog.cloudflare.com/tag/security/rss/"),
]
OUT = Path("data/news.json")
UA = "GoSafeAcademy-CyberNews/2.0"
WINDOW_HOURS = int(os.getenv("NEWS_WINDOW_HOURS", "24"))
MAX_ITEMS_PER_FEED = 20
MAX_OUTPUT = 36
AGGREGATOR_HOSTS = {"news.google.com", "news.yahoo.com", "flipboard.com"}
# Domínios institucionais reconhecidos. A classificação significa fonte primária
# para o conteúdo publicado por ela, não valida automaticamente alegações de terceiros.
OFFICIAL_HOSTS = {
    "cisa.gov", "microsoft.com", "talosintelligence.com",
    "security.googleblog.com", "blog.cloudflare.com",
}
STOPWORDS = {
    "the", "and", "for", "with", "from", "that", "this", "after", "over",
    "into", "about", "says", "said", "new", "how", "what", "when", "are",
    "was", "has", "have", "its", "their", "your", "will", "can", "could",
    "security", "cybersecurity", "report", "research", "researchers",
    "announces", "update", "updates", "using", "used", "via", "more",
    "uma", "com", "para", "por", "sobre", "após", "novo", "nova", "como",
    "que", "dos", "das", "nos", "nas", "seus", "suas",
}
CYBER_TERMS = (
    "security", "cyber", "vulnerability", "cve-", "malware", "ransomware",
    "breach", "attack", "exploit", "phishing", "botnet", "threat",
    "zero-day", "privacy", "authentication", "password", "infosec",
    "patch", "backdoor", "ddos", "supply chain", "data leak",
)

def host_of(url):
    try:
        return (urlparse(url).hostname or "").lower().removeprefix("www.")
    except Exception:
        return ""

def under_domain(host, domain):
    return host == domain or host.endswith("." + domain)

def official_source(item):
    host = host_of(item["url"])
    return any(under_domain(host, domain) for domain in OFFICIAL_HOSTS)

def clean_text(value):
    value = html.unescape(re.sub(r"<[^>]+>", " ", value or ""))
    return re.sub(r"\s+", " ", value).strip()

def node_text(node, names):
    for child in node.iter():
        if child.tag.split("}")[-1].lower() in names and child.text:
            value = clean_text(child.text)
            if value:
                return value
    return ""

def node_link(node):
    for child in node.iter():
        if child.tag.split("}")[-1].lower() == "link":
            value = child.attrib.get("href") or (child.text or "")
            if value.strip().startswith(("http://", "https://")):
                return value.strip()
    return ""

def node_image(node):
    for child in node.iter():
        if child.tag.split("}")[-1].lower() in ("content", "thumbnail", "enclosure"):
            url = child.attrib.get("url", "")
            kind = child.attrib.get("type", "")
            if url.startswith("https://") and ("enclosure" not in child.tag.lower() or "image" in kind):
                return url
    return ""

def parse_date(raw):
    if not raw:
        return None
    try:
        value = email.utils.parsedate_to_datetime(raw)
    except Exception:
        try:
            value = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except Exception:
            return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=dt.timezone.utc)
    return value.astimezone(dt.timezone.utc)

def fetch_feed(source, feed_url):
    req = urllib.request.Request(feed_url, headers={
        "User-Agent": UA,
        "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml,*/*",
    })
    with urllib.request.urlopen(req, timeout=30) as response:
        root = ET.fromstring(response.read())
    rows = []
    nodes = [n for n in root.iter() if n.tag.split("}")[-1].lower() in ("item", "entry")]
    for node in nodes[:MAX_ITEMS_PER_FEED]:
        title, url = node_text(node, {"title"}), node_link(node)
        published = parse_date(node_text(node, {"pubdate", "published", "updated", "date"}))
        # Não inventa data quando o RSS não informa publicação.
        if not title or not url or not published:
            continue
        rows.append({
            "source": source, "source_host": host_of(url),
            "original_title": title[:300],
            "original_summary": node_text(node, {"description", "summary", "content"})[:1200],
            "url": url, "published_dt": published, "image": node_image(node),
        })
    return rows

def fetch_cisa_kev():
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as response:
        data = json.load(response)
    rows = []
    for entry in data.get("vulnerabilities", []):
        added = parse_date(entry.get("dateAdded", ""))
        if not added:
            continue
        cve = entry.get("cveID", "CVE não informado")
        rows.append({
            "source": "CISA KEV", "source_host": "cisa.gov",
            "original_title": f"{cve}: {entry.get('vendorProject', '')} {entry.get('product', '')}".strip(),
            "original_summary": clean_text(entry.get("shortDescription", ""))[:1200],
            "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "published_dt": added, "image": "",
        })
    return rows

def recent_item(item, now):
    age = now - item["published_dt"]
    return dt.timedelta(0) <= age <= dt.timedelta(hours=WINDOW_HOURS)

def tokens_and_cves(item):
    text = (item["original_title"] + " " + item["original_summary"]).lower()
    cves = set(re.findall(r"\bcve-\d{4}-\d{4,}\b", text))
    tokens = set(re.findall(r"[a-z0-9][a-z0-9._-]{3,}", text))
    tokens = {t for t in tokens if t not in STOPWORDS and not t.startswith("http")}
    return cves, tokens

def story_similarity(a, b):
    cve_a, tokens_a = tokens_and_cves(a)
    cve_b, tokens_b = tokens_and_cves(b)
    if cve_a and cve_b and cve_a.intersection(cve_b):
        return 1.0
    if not tokens_a or not tokens_b:
        return 0.0
    overlap = len(tokens_a & tokens_b)
    jaccard = overlap / len(tokens_a | tokens_b)
    containment = overlap / min(len(tokens_a), len(tokens_b))
    title_ratio = SequenceMatcher(None, a["original_title"].lower(), b["original_title"].lower()).ratio()
    return max(jaccard, containment * 0.75, title_ratio * 0.8)

def verify_stories(items):
    """Aceita fonte institucional primária ou duas publicações/domínios distintos."""
    groups = []
    for item in sorted(items, key=lambda x: x["published_dt"], reverse=True):
        target = next((g for g in groups if any(story_similarity(item, x) >= 0.62 for x in g)), None)
        if target is None:
            groups.append([item])
        else:
            target.append(item)

    approved = []
    for group in groups:
        official = [x for x in group if official_source(x)]
        editorial = [
            x for x in group
            if x["source_host"] and not any(under_domain(x["source_host"], h) for h in AGGREGATOR_HOSTS)
        ]
        domains = {x["source_host"] for x in editorial}
        if official:
            chosen = official[0]
            chosen["verification"] = "fonte institucional/primária"
            chosen["confirmation_sources"] = sorted({x["source"] for x in group})
            approved.append(chosen)
        elif len(domains) >= 2:
            chosen = editorial[0]
            chosen["verification"] = "corroborada por duas ou mais fontes independentes"
            chosen["confirmation_sources"] = sorted({x["source"] for x in editorial})
            approved.append(chosen)
    return approved


def classify_translate(items, token):
def classify_translate(items, token):
    """Classifica e traduz notícias usando a API NVIDIA, com retries e diagnóstico."""

    prompt = """Você é editor técnico de cibersegurança. Os itens já passaram por uma triagem automatizada de origem/corroboracão. NÃO declare nem aumente o nível de confirmação.
Responda SOMENTE JSON válido: {"items":[{"index":0,"keep":true,"title":"...","summary":"...","category":"AMEAÇAS"}]}.
Mantenha apenas conteúdo diretamente relevante a cibersegurança: ameaças, vulnerabilidades, incidentes, defesa, cloud/IA, privacidade técnica e threat intelligence. Exclua tecnologia genérica, publieditorial e opinião sem informação técnica.
Traduza o título para português brasileiro, sem sensacionalismo. Resumo de uma frase, até 240 caracteres, usando apenas fatos presentes no título/descrição. Não invente CVEs, vítimas, impactos ou datas.
Categorias permitidas: AMEAÇAS, VULNERABILIDADES, INCIDENTES, DEFESA, CLOUD & IA, PRIVACIDADE."""

    payload = {
        "model": os.getenv(
            "NEWS_MODEL",
            "nvidia/nemotron-3.5-lightning-30b-a3b"
        ),
        "temperature": 0.1,
        "stream": False,
        "messages": [
            {"role": "system", "content": prompt},
            {
                "role": "user",
                "content": json.dumps([
                    {
                        "index": i,
                        "source": x["source"],
                        "title": x["original_title"],
                        "description": x["original_summary"]
                    }
                    for i, x in enumerate(items)
                ], ensure_ascii=False)
            },
        ],
    }

    url = "https://integrate.api.nvidia.com/v1/chat/completions"
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }

    retryable_status = {408, 425, 429, 500, 502, 503, 504}
    waits = [5, 15]
    last_error = None

    for attempt in range(1, 4):
        print(f"[NVIDIA API] Tentativa {attempt}/3")

        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=120) as response:
                status = response.status
                content_type = response.headers.get(
                    "Content-Type", "não informado"
                )
                raw = response.read()

            if not raw or not raw.strip():
                raise ValueError(
                    f"Resposta vazia: HTTP {status}; "
                    f"Content-Type={content_type}"
                )

            result = json.loads(raw.decode("utf-8"))

            if not isinstance(result, dict) or "choices" not in result:
                raise ValueError(
                    f"Resposta sem campo choices: {str(result)[:400]}"
                )

            content = result["choices"][0]["message"]["content"]

            if not isinstance(content, str) or not content.strip():
                raise ValueError("Conteúdo retornado pela NVIDIA está vazio.")

            # Remove blocos de raciocínio e cercas Markdown, se existirem.
            content = re.sub(
                r"<think>.*?</think>",
                "",
                content,
                flags=re.I | re.S
            ).strip()

            content = re.sub(
                r"^```(?:json)?\s*|\s*```$",
                "",
                content,
                flags=re.I
            ).strip()

            # Extrai o objeto JSON caso o modelo acrescente texto externo.
            start = content.find("{")
            end = content.rfind("}")

            if start < 0 or end <= start:
                raise ValueError(
                    f"Não foi encontrado JSON na resposta: {content[:400]}"
                )

            decisions = json.loads(content[start:end + 1])

            if not isinstance(decisions, dict) or not isinstance(
                decisions.get("items"), list
            ):
                raise ValueError("JSON retornado não contém a lista items.")

            print(f"[NVIDIA API] Resposta válida na tentativa {attempt}.")
            return decisions["items"]

        except urllib.error.HTTPError as exc:
            details = exc.read().decode("utf-8", "replace")[:400]
            last_error = RuntimeError(f"HTTP {exc.code}: {details}")
            print(f"[ERRO] Tentativa {attempt}/3: {last_error}")

            if exc.code not in retryable_status:
                raise RuntimeError(
                    f"Erro HTTP definitivo da NVIDIA API: {last_error}"
                ) from exc

        except (
            urllib.error.URLError,
            TimeoutError,
            OSError,
            ValueError,
            KeyError,
            IndexError,
            TypeError,
        ) as exc:
            last_error = exc
            print(
                f"[ERRO] Tentativa {attempt}/3: "
                f"{type(exc).__name__}: {exc}"
            )

        if attempt < 3:
            wait = waits[attempt - 1]
            print(f"[AGUARDANDO] Nova tentativa em {wait} segundos.")
            time.sleep(wait)

    raise RuntimeError(
        f"NVIDIA API falhou após 3 tentativas. Último erro: {last_error}"
    )

def main():
    now = dt.datetime.now(dt.timezone.utc)
    token = os.environ.get("NVIDIA_API_KEY")
    if not token:
        raise SystemExit("NVIDIA_API_KEY ausente. Nenhum arquivo foi alterado.")

    collected, feeds_ok = [], 0
    for source, url in FEEDS:
        try:
            rows = fetch_feed(source, url)
            collected.extend(rows)
            feeds_ok += 1
            print(f"[OK] {source}: {len(rows)} itens")
        except Exception as exc:
            print(f"[AVISO] {source}: {exc}")

    try:
        kev = fetch_cisa_kev()
        collected.extend(kev)
        print(f"[OK] CISA KEV: {len(kev)} registros consultados")
    except Exception as exc:
        print(f"[AVISO] CISA KEV: {exc}")

    if feeds_ok == 0 and not any(x["source"] == "CISA KEV" for x in collected):
        raise SystemExit("Todas as fontes falharam. O último boletim válido foi preservado.")

    recent = [x for x in collected if recent_item(x, now)]
    unique, seen = [], set()
    for item in sorted(recent, key=lambda x: x["published_dt"], reverse=True):
        key = (item["url"].split("?")[0].rstrip("/"),
               re.sub(r"\W+", "", item["original_title"].lower()))
        if key not in seen:
            seen.add(key)
            unique.append(item)

    confirmed = verify_stories(unique)
    cyber = [
        x for x in confirmed
        if any(term in (x["original_title"] + " " + x["original_summary"]).lower() for term in CYBER_TERMS)
    ]
    print(f"Coletados: {len(collected)} | Últimas {WINDOW_HOURS}h: {len(recent)} | Confirmados: {len(cyber)}")

    translated = []
    # Nenhum fallback permissivo: se a IA falhar, o script termina sem sobrescrever news.json.
    for start in range(0, min(len(cyber), 60), 10):
        batch = cyber[start:start + 10]
        decisions = classify_translate(batch, token)
        for decision in decisions:
            idx = decision.get("index")
            if decision.get("keep") is not True or not isinstance(idx, int) or not 0 <= idx < len(batch):
                continue
            source = batch[idx]
            title = str(decision.get("title", "")).strip()
            summary = str(decision.get("summary", "")).strip()
            category = str(decision.get("category", "")).strip()
            allowed = {"AMEAÇAS", "VULNERABILIDADES", "INCIDENTES", "DEFESA", "CLOUD & IA", "PRIVACIDADE"}
            if not title or not summary or category not in allowed:
                continue
            translated.append({
                "title": title[:220], "summary": summary[:260], "category": category,
                "source": source["source"], "url": source["url"],
                "published": source["published_dt"].isoformat(), "image": source["image"],
                "verification": source["verification"],
                "confirmation_sources": source["confirmation_sources"],
            })

    translated.sort(key=lambda x: x["published"], reverse=True)
    result = {
        "updated_at": now.isoformat(),
        "window_hours": WINDOW_HOURS,
        "items": translated[:MAX_OUTPUT],
        "notice": None if translated else "Nenhuma notícia recente atendeu aos critérios de relevância e confirmação.",
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    temp = OUT.with_suffix(".json.tmp")
    temp.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temp.replace(OUT)
    print(f"Boletim atualizado com {len(result['items'])} notícias.")

if __name__ == "__main__":
    main()
