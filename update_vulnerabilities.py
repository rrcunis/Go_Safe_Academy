#!/usr/bin/env python3
"""Go Safe Academy — Cyber Vulnerabilities (consolidado).

Coleta CVEs publicadas nas últimas 24 horas usando CISA KEV, NVD Recent Feed e GitHub Security Advisories.
Traduz descrições com NVIDIA Nemotron, mantém histórico por 365 dias e gera relatório HTML.
"""
import datetime as dt
import gzip
import html
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

UTC = dt.timezone.utc
NOW = dt.datetime.now(UTC)
WINDOW_HOURS = 24
RETENTION_DAYS = 365
TIMEOUT = 60
RETRIES = 3

OUT = Path("data/vulnerabilities.json")
HISTORY = Path("data/vulnerabilities-history.json")
SNAPSHOT = Path("data/cisa-kev-snapshot.json")
REPORT = Path("reports/vulnerabilities.html")
EDITION_FILE = Path("data/vulnerability-edition.json")
BRASILIA_TZ = dt.timezone(dt.timedelta(hours=-3), name="BRT")

UA = "GoSafeAcademy-CyberVulnerabilities/2.0"
NEMOTRON_URL = "https://integrate.api.nvidia.com/v1/chat/completions"
NEMOTRON_MODEL = "nvidia/nemotron-3-nano-30b-a3b"
NVD_RECENT = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz"
CISA_KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
GHSA_API = "https://api.github.com/advisories"

STACK = {
    "Fortinet": ["fortinet", "fortigate", "fortios", "fortianalyzer"],
    "Palo Alto": ["palo alto", "pan-os", "globalprotect", "cortex xdr"],
    "Microsoft": ["microsoft", "windows server", "active directory", "exchange"],
    "Proxmox": ["proxmox", "pve", "proxmox ve"],
    "VMware": ["vmware", "esxi", "vsphere", "vcenter", "broadcom"],
    "Veeam": ["veeam"],
    "Ubiquiti": ["ubiquiti", "unifi"],
    "Debian/Ubuntu": ["debian", "ubuntu"],
    "Zabbix": ["zabbix"],
    "Grafana": ["grafana"],
    "TrueNAS": ["truenas", "ixsystems"],
    "Docker": ["docker", "containerd"],
}


def parse_date(value):
    if not value:
        return None
    try:
        value = str(value).strip()
        if len(value) == 10:
            parsed = dt.datetime.combine(dt.date.fromisoformat(value), dt.time.min, UTC)
        else:
            parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC)
    except (ValueError, TypeError, OverflowError):
        return None


def in_last_24h(value):
    parsed = parse_date(value)
    return parsed is not None and NOW - dt.timedelta(hours=WINDOW_HOURS) <= parsed <= NOW


def load_json(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def atomic_text(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(content, encoding="utf-8")
    tmp.replace(path)


def atomic_json(path, value):
    atomic_text(path, json.dumps(value, ensure_ascii=False, indent=2) + "\n")


def http_bytes(url, headers=None, accept="application/json"):
    request_headers = {"User-Agent": UA, "Accept": accept}
    request_headers.update(headers or {})
    req = urllib.request.Request(url, headers=request_headers)
    with urllib.request.urlopen(req, timeout=TIMEOUT) as response:
        return response.read()


def request_json(url, headers=None):
    return json.loads(http_bytes(url, headers).decode("utf-8"))


def request_json_retry(url, headers=None, label="HTTP"):
    for attempt in range(RETRIES):
        try:
            return request_json(url, headers)
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            print(f"[{label}] HTTP {exc.code}: {body[:500]}")
            retryable = exc.code in (408, 425, 429, 500, 502, 503, 504)
            if not retryable or attempt == RETRIES - 1:
                raise RuntimeError(f"{label} HTTP {exc.code}: {body[:500]}") from exc
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            print(f"[{label}] tentativa {attempt + 1}/{RETRIES}: {exc}")
            if attempt == RETRIES - 1:
                raise
        delay = 3 * (2 ** attempt)
        print(f"[{label}] nova tentativa em {delay}s")
        time.sleep(delay)


def stack_matches(text):
    text = str(text or "").lower()
    return sorted(k for k, terms in STACK.items() if any(t in text for t in terms))


def normalize(cve, title, description, source, url, published,
              cvss=None, severity="", products="", exploited="Não confirmado",
              remediation="Não informado na fonte"):
    try:
        cvss = float(cvss) if cvss is not None else None
    except (ValueError, TypeError):
        cvss = None
    date = parse_date(published)
    return {
        "id": cve or re.sub(r"[^a-z0-9]+", "-", f"{source}-{title}".lower())[:100],
        "cve": cve or "",
        "title": str(title or "Título não informado")[:300],
        "description": str(description or "")[:4000],
        "source": source,
        "source_url": url or "",
        "published": date.isoformat() if date else "",
        "cvss": cvss,
        "severity": str(severity or "Não informado").upper(),
        "products": str(products or "Não informado na fonte")[:2000],
        "versions": "Consultar versões afetadas na fonte original",
        "exploited": exploited,
        "remediation": str(remediation or "Não informado na fonte")[:2000],
        "verification": "Registro obtido diretamente da fonte consultada",
        "stack_match": stack_matches(f"{title} {description} {products}"),
        "priority": "P4",
        "recommended_action": "",
        "hunting": "",
    }


def collect_kev():
    data = request_json_retry(CISA_KEV, label="CISA KEV")
    items = data.get("vulnerabilities")
    if not isinstance(items, list):
        raise ValueError("Resposta CISA KEV sem lista vulnerabilities")

    old = load_json(SNAPSHOT, {"items": {}})
    previous = old.get("items", {})
    if not isinstance(previous, dict):
        previous = {}
    current_snapshot, records = {}, []

    for item in items:
        cve, added = item.get("cveID"), item.get("dateAdded")
        if not cve or not added:
            continue
        current_snapshot[cve] = {
            "date_added": added,
            "vendor": item.get("vendorProject", ""),
            "product": item.get("product", ""),
        }
        # dateAdded é a referência temporal. Snapshot só identifica a inclusão
        # desde a execução anterior; não amplia a janela de 24 horas.
        if not in_last_24h(added):
            continue
        product = f"{item.get('vendorProject', '')} {item.get('product', '')}".strip()
        record = normalize(
            cve, f"{cve}: {product}", item.get("shortDescription", ""),
            "CISA KEV",
            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            added, products=product,
            exploited="Sim — consta no catálogo CISA KEV",
            remediation=item.get("requiredAction", ""),
        )
        record.update({
            "date_added": added,
            "detection_method": "Nova inclusão desde o snapshot anterior"
                if cve not in previous else "Registro KEV adicionado nas últimas 24h",
            "due_date": item.get("dueDate", ""),
            "ransomware": item.get("knownRansomwareCampaignUse", "Unknown"),
            "detected_at": NOW.isoformat(),
        })
        records.append(record)

    # Snapshot atualizado somente após resposta íntegra e validada.
    atomic_json(SNAPSHOT, {
        "schema_version": 1,
        "source": "CISA KEV",
        "catalog_version": data.get("catalogVersion"),
        "catalog_date_released": data.get("dateReleased"),
        "last_checked_at": NOW.isoformat(),
        "last_successful_check_at": NOW.isoformat(),
        "items": current_snapshot,
    })
    print(f"[CISA KEV] Catálogo: {len(current_snapshot)} | publicados em 24h: {len(records)}")
    return records


def cpe_products(cve_data):
    found = []

    def walk(node):
        if not isinstance(node, dict):
            return
        for match in node.get("cpeMatch", []) or []:
            if match.get("criteria"):
                found.append(match["criteria"])
        for child in node.get("children", []) or []:
            walk(child)

    for config in cve_data.get("configurations", []) or []:
        walk(config)
    for affected in cve_data.get("affected", []) or []:
        if isinstance(affected, dict):
            name = ":".join(x for x in (affected.get("vendor"), affected.get("product")) if x)
            if name:
                found.append(name)
    return list(dict.fromkeys(found))


def cvss_for(cve_data):
    metrics = cve_data.get("metrics", {}) or {}
    for name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        values = metrics.get(name) or []
        if values:
            item = values[0]
            data = item.get("cvssData", {}) or {}
            return data.get("baseScore"), data.get("baseSeverity") or item.get("baseSeverity", "")
    return None, ""


def nvd_item(entry):
    cve_data = entry.get("cve", {}) or {}
    cve, published = cve_data.get("id", ""), cve_data.get("published")
    # O Recent feed inclui alterações dos últimos ~8 dias. Este filtro local
    # é que limita o relatório às CVEs publicadas nas últimas 24 horas.
    if not cve or not in_last_24h(published):
        return None
    descriptions = cve_data.get("descriptions", []) or []
    description = next((x.get("value", "") for x in descriptions if x.get("lang") == "en"),
                       descriptions[0].get("value", "") if descriptions else "")
    score, severity = cvss_for(cve_data)
    references = cve_data.get("references", []) or []
    record = normalize(
        cve, cve, description, "NVD", f"https://nvd.nist.gov/vuln/detail/{cve}",
        published, score, severity, ", ".join(cpe_products(cve_data)[:20])
    )
    record["references"] = [x["url"] for x in references[:20]
                            if isinstance(x, dict) and x.get("url")]
    record["nvd_status"] = cve_data.get("vulnStatus", "Não informado")
    record["last_modified"] = cve_data.get("lastModified", "")
    return record



def collect_nvd_feed():
    print(f"[NVD FEED] Baixando {NVD_RECENT}")
    compressed = http_bytes(NVD_RECENT, accept="application/gzip, application/octet-stream, */*")
    try:
        data = json.loads(gzip.decompress(compressed).decode("utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"Feed NVD Recent inválido: {exc}") from exc
    entries = data.get("vulnerabilities")
    if not isinstance(entries, list):
        raise ValueError("Feed NVD Recent sem vulnerabilities")
    records = [record for entry in entries if (record := nvd_item(entry))]
    print(f"[NVD FEED] Feed: {len(entries)} | publicados em 24h: {len(records)}")
    return records


def collect_nvd():
    records = collect_nvd_feed()
    print(f"[NVD] Recent Feed: {len(records)} registros")
    return records, "NVD Recent Feed"


def collect_ghsa():
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.getenv("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"

    records, page, per_page = [], 1, 100
    cutoff = NOW - dt.timedelta(hours=WINDOW_HOURS)
    while True:
        query = urllib.parse.urlencode({
            "type": "reviewed", "per_page": per_page, "page": page,
            "sort": "published", "direction": "desc",
        })
        data = request_json_retry(f"{GHSA_API}?{query}", headers, "GitHub GHSA")
        if not isinstance(data, list):
            raise ValueError("Resposta GHSA não é lista")
        if not data:
            break
        oldest = None
        for item in data:
            published = parse_date(item.get("published_at"))
            if published and (oldest is None or published < oldest):
                oldest = published
            if not published or not (cutoff <= published <= NOW):
                continue
            identifiers = item.get("identifiers", []) or []
            cve = item.get("cve_id") or next(
                (x.get("value", "") for x in identifiers if x.get("type") == "CVE"), ""
            )
            cvss = item.get("cvss") or {}
            record = normalize(
                cve, item.get("summary", ""), item.get("description", ""),
                "GitHub Security Advisories", item.get("html_url", ""),
                published.isoformat(), cvss.get("score"), item.get("severity", "")
            )
            record["ghsa"] = item.get("ghsa_id", "")
            records.append(record)
        if len(data) < per_page or (oldest and oldest < cutoff):
            break
        page += 1
        time.sleep(0.25)
    print(f"[GitHub GHSA] Publicados em 24h: {len(records)}")
    return records


def priority_for(item):
    score = item.get("cvss")
    if str(item.get("exploited", "")).startswith("Sim"):
        return "P1"
    if item.get("stack_match") and score is not None and score >= 7:
        return "P2"
    if score is not None and score >= 9:
        return "P3"
    if item.get("stack_match"):
        return "P3"
    return "P4"


def action_for(item):
    return {
        "P1": "AÇÃO IMEDIATA: validar exposição e versão; aplicar mitigação oficial e procurar indicadores de comprometimento.",
        "P2": "Priorizar validação do produto/versão e correção conforme advisory do fabricante.",
        "P3": "Validar aplicabilidade, exposição e versões; programar correção conforme orientação oficial.",
        "P4": "Manter em acompanhamento e confirmar se o produto existe no ambiente.",
    }[item["priority"]]


def hunting_for(item):
    cve = item.get("cve") or item.get("id")
    families = " ".join(item.get("stack_match", [])).lower()
    if "fortinet" in families:
        return f"Pesquisar {cve} nos logs FortiGate/FortiAnalyzer: VPN, SSL-VPN, administração e autenticação."
    if "palo alto" in families:
        return f"Pesquisar {cve} no Cortex XDR/PAN-OS: GlobalProtect, autenticação e eventos administrativos."
    if "microsoft" in families:
        return f"Pesquisar {cve} em Windows Event Logs, Defender, AD e eventos PowerShell/autenticação."
    if "vmware" in families or "proxmox" in families:
        return f"Pesquisar {cve} nos logs do hypervisor, autenticação e operações administrativas."
    return f"Pesquisar {cve} em firewall, EDR, servidores e telemetria; correlacionar IPs, processos e contas."


def merge_records(records):
    merged = {}
    for original in records:
        item = dict(original)
        key = item.get("cve") or item.get("id")
        if not key:
            continue
        if key not in merged:
            item["sources"] = [item.get("source", "")]
            merged[key] = item
            continue
        current = merged[key]
        current["sources"] = sorted(set(current.get("sources", []) + [item.get("source", "")]))
        current["stack_match"] = sorted(set(current.get("stack_match", []) + item.get("stack_match", [])))
        if item.get("cvss") is not None and (current.get("cvss") is None or item["cvss"] > current["cvss"]):
            current["cvss"], current["severity"] = item["cvss"], item.get("severity", "")
        if str(item.get("exploited", "")).startswith("Sim"):
            current["exploited"] = item["exploited"]
            current["source"], current["source_url"] = item["source"], item["source_url"]
            current["remediation"] = item.get("remediation", current.get("remediation"))
        current["references"] = list(dict.fromkeys(current.get("references", []) + item.get("references", [])))
    order = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}
    result = list(merged.values())
    for item in result:
        item["priority"] = priority_for(item)
        item["recommended_action"] = action_for(item)
        item["hunting"] = hunting_for(item)
    return sorted(result, key=lambda x: (order[x["priority"]], -(x.get("cvss") or 0), x.get("cve", "")))


def build_history(current):
    old = load_json(HISTORY, {"items": []}).get("items", [])
    if not isinstance(old, list):
        old = []
    history = {}
    cutoff = NOW - dt.timedelta(days=RETENTION_DAYS)
    for item in old:
        if not isinstance(item, dict):
            continue
        key = item.get("cve") or item.get("id")
        last_seen = parse_date(item.get("last_seen"))
        if key and last_seen and cutoff <= last_seen <= NOW:
            history[key] = item
    for item in current:
        key = item.get("cve") or item.get("id")
        previous = history.get(key)
        item["first_seen"] = previous.get("first_seen", NOW.isoformat()) if previous else NOW.isoformat()
        item["last_seen"] = NOW.isoformat()
        item["status"] = previous.get("status", "Em acompanhamento") if previous else "Novo"
        history[key] = item
    return sorted(history.values(), key=lambda x: x.get("last_seen", ""), reverse=True)



def next_edition():
    """Retorna NNN-MM-AAAA; só consome a sequência quando haverá envio."""
    local_now = NOW.astimezone(BRASILIA_TZ)
    month_key = local_now.strftime("%m-%Y")
    state = load_json(EDITION_FILE, {})
    sequence = int(state.get("sequence", 0)) if state.get("month") == month_key else 0
    send_email = os.getenv("SEND_EMAIL", "false").strip().lower() == "true"
    next_sequence = sequence + 1
    edition = f"{next_sequence:03d}-{month_key}"
    new_state = {"month": month_key, "sequence": next_sequence, "edition": edition}
    # Em execução sem e-mail, apenas mostra a próxima edição e mantém a sequência atual.
    # O arquivo é criado com sequência zero na primeira homologação para permitir o git add.
    persisted_state = new_state if send_email else (
        state if state.get("month") == month_key else {
            "month": month_key, "sequence": 0, "edition": f"000-{month_key}"
        }
    )
    return edition, persisted_state


def _extract_json_object(text):
    text = str(text or "").strip()
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.I)
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("Nemotron não retornou objeto JSON válido")
    return json.loads(text[start:end + 1])

def translate_descriptions(records):
    """Traduz somente descrições; falhas preservam o original e não bloqueiam a publicação."""
    grouped = {}

    for item in records:
        original = str(item.get("description") or "").strip()

        if not original:
            item["description"] = "Descrição não informada na fonte."
            item["description_language"] = "pt-BR"
            item["description_translation_status"] = "Não aplicável — descrição ausente"
            continue

        grouped.setdefault(original, []).append(item)

    if not grouped:
        print("[NEMOTRON] Nenhuma descrição disponível.")
        return 0

    api_key = os.getenv("NVIDIA_NEMOTRON_API")

    if not api_key:
        print("[NEMOTRON] Secret indisponível; preservando descrições originais.")
        for original, associated in grouped.items():
            for item in associated:
                item["description_translation_status"] = (
                    "Pendente — Secret indisponível"
                )
                item["description_language"] = "original"
        return 0

    translated_count = 0
    pending_count = 0

    def mark_pending(batch, reason):
        nonlocal pending_count

        for original, associated in batch:
            for item in associated:
                item["description"] = original
                item["description_language"] = "original"
                item["description_translation_status"] = (
                    f"Pendente — original preservado ({reason})"
                )
                pending_count += 1

    def translate_batch(batch, label):
        nonlocal translated_count

        prompt_data = [
            {"id": str(index), "text": original}
            for index, (original, _) in enumerate(batch)
        ]

        prompt = (
            "Traduza integralmente para português brasileiro (PT-BR) "
            "somente as descrições abaixo. Preserve nomes de produtos, "
            "versões, CVE IDs, siglas, comandos, URLs e valores técnicos. "
            "Não resuma, não omita frases e não acrescente fatos. "
            "Retorne exclusivamente JSON válido no formato "
            '{"translations":[{"id":"0","text":"tradução integral"}]}. '
            "Inclua exatamente uma tradução para cada id. Entradas: "
            + json.dumps(prompt_data, ensure_ascii=False)
        )

        body = json.dumps({
            "model": NEMOTRON_MODEL,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "Você é tradutor técnico de cibersegurança. "
                        "Traduza fielmente para PT-BR e retorne somente JSON válido."
                    )
                },
                {"role": "user", "content": prompt}
            ],
            "temperature": 0.1,
            "max_tokens": 8192,
            "stream": False
        }, ensure_ascii=False).encode("utf-8")

        last_error = "falha não especificada"
        token_limit = False

        for attempt in range(RETRIES):
            request = urllib.request.Request(
                NEMOTRON_URL,
                data=body,
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "User-Agent": UA
                },
                method="POST"
            )

            try:
                with urllib.request.urlopen(request, timeout=180) as response:
                    result = json.loads(response.read().decode("utf-8"))

                choice = result["choices"][0]

                if choice.get("finish_reason") == "length":
                    token_limit = True
                    raise ValueError("Resposta truncada pelo limite de tokens.")

                content = choice["message"].get("content", "")
                parsed = _extract_json_object(content)
                translations = parsed.get("translations")

                if not isinstance(translations, list):
                    raise ValueError("Resposta sem lista translations.")

                mapping = {
                    str(entry.get("id")): str(entry.get("text", "")).strip()
                    for entry in translations
                    if isinstance(entry, dict)
                }

                if len(mapping) != len(batch) or any(
                    not mapping.get(str(index))
                    for index in range(len(batch))
                ):
                    token_limit = True
                    raise ValueError("Resposta incompleta ou truncada.")

                for index, (original, associated) in enumerate(batch):
                    translated = mapping[str(index)]

                    for item in associated:
                        item["description_original"] = original
                        item["description"] = translated
                        item["description_language"] = "pt-BR"
                        item["description_translation_status"] = (
                            "Traduzida — PT-BR"
                        )

                translated_count += len(batch)
                print(f"[NEMOTRON] {label}: {len(batch)} descrições traduzidas.")
                return

            except urllib.error.HTTPError as exc:
                details = exc.read().decode(
                    "utf-8", errors="replace"
                )[:800]

                last_error = f"HTTP {exc.code}: {details}"

                token_limit = exc.code in (400, 413) and any(
                    term in details.lower()
                    for term in ("token", "context", "length", "too large", "maximum")
                )

                retryable = exc.code in (
                    408, 425, 429, 500, 502, 503, 504
                )

                print(f"[NEMOTRON] {label}: {last_error}")

                if not retryable:
                    break

            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_error = str(exc)
                print(f"[NEMOTRON] {label}: {last_error}")

            except (
                KeyError, IndexError, TypeError,
                ValueError, json.JSONDecodeError
            ) as exc:
                last_error = str(exc)
                print(f"[NEMOTRON] {label}: {last_error}")
                break

            if attempt < RETRIES - 1:
                time.sleep(3 * (2 ** attempt))

        # Reduz o lote pela metade em falhas de tamanho ou resposta incompleta.
        if len(batch) > 1 and (token_limit or last_error):
            midpoint = len(batch) // 2

            print(
                f"[NEMOTRON] Reduzindo {label}: "
                f"{len(batch)} para {midpoint} + {len(batch) - midpoint}."
            )

            translate_batch(batch[:midpoint], f"{label}.a")
            translate_batch(batch[midpoint:], f"{label}.b")
        else:
            mark_pending(batch, last_error)

    unique_items = list(grouped.items())

    for offset in range(0, len(unique_items), 8):
        batch_number = offset // 8 + 1
        translate_batch(
            unique_items[offset:offset + 8],
            f"lote {batch_number}"
        )

    print(
        f"[NEMOTRON] Resultado: {translated_count} traduzidas; "
        f"{pending_count} preservadas no original."
    )

    return translated_count

def format_published(value):
    parsed = parse_date(value)
    if not parsed:
        return "Não informado"
    return parsed.astimezone(BRASILIA_TZ).strftime("%d/%m/%Y %H:%M")


def render_html(records, statuses, history_count, edition):
    labels = {
        "P1": "P1 — CRÍTICA: ação imediata",
        "P2": "P2 — ALTA: prioridade elevada",
        "P3": "P3 — MÉDIA: avaliar e corrigir",
        "P4": "P4 — ACOMPANHAMENTO",
    }
    colors = {"P1": "#c62828", "P2": "#e87500", "P3": "#a87900", "P4": "#52627a"}
    counts = {p: sum(1 for x in records if x["priority"] == p) for p in labels}
    out = [
        "<!doctype html><html lang='pt-BR'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        "<title>Go Safe — Cyber Vulnerabilities</title></head>",
        "<body style='font-family:Arial,sans-serif;background:#f3f5f8;color:#202b3c;padding:20px'>",
        "<main style='max-width:1100px;margin:auto;background:white;padding:24px'>",
        f"<h1>Go Safe — Cyber Vulnerabilities</h1><h2>Edição: {html.escape(edition)}</h2>",
        f"<p>Gerado em {NOW.astimezone(BRASILIA_TZ).strftime('%d/%m/%Y %H:%M')}. Janela: 24 horas. "
        f"Histórico: {history_count} registros; retenção: 365 dias.</p><h2>Resumo</h2><ul>",
    ]
    for p, label in labels.items():
        out.append(f"<li><b>{html.escape(label)}:</b> {counts[p]}</li>")
    if not records:
        out.append("<p>Nenhuma vulnerabilidade publicada nas últimas 24 horas foi retornada pelas fontes que responderam.</p>")
    for p, label in labels.items():
        group = [x for x in records if x["priority"] == p]
        if not group:
            continue
        out.append(f"<h2 style='color:{colors[p]}'>{html.escape(label)}</h2>")
        for item in group:
            title = item.get("cve") or item.get("title", "Vulnerabilidade")
            title_text = f"{title} — {item.get('title', '')[:180]}".strip(" —")
            cve_id = str(item.get("cve") or "")
            source_url = (f"https://nvd.nist.gov/vuln/detail/{cve_id}"
                          if re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id, flags=re.I)
                          else item.get("source_url") or "")
            if source_url:
                title_html = f"<a href='{html.escape(source_url, quote=True)}' rel='noopener noreferrer'>{html.escape(title_text)}</a>"
            else:
                title_html = html.escape(title_text)
            out.append(f"<section style='border:1px solid #dce2ea;padding:16px;margin:12px 0'><h3>{title_html}</h3>")
            fields = [
                ("Publicação", format_published(item.get("published"))), ("Fonte(s)", ", ".join(item.get("sources", []))),
                ("CVSS", item.get("cvss")), ("Severidade", item.get("severity")),
                ("Produtos", item.get("products")), ("Versões", item.get("versions")),
                ("Exploração ativa", item.get("exploited")), ("Descrição", item.get("description")),
                ("Status da tradução", item.get("description_translation_status", "Não informado")),
                ("Correção/mitigação", item.get("remediation")),
                ("Ação recomendada", item.get("recommended_action")), ("Hunting", item.get("hunting")),
            ]
            for name, value in fields:
                if value is not None and value != "":
                    out.append(f"<p><b>{html.escape(name)}:</b> {html.escape(str(value))}</p>")
            for ref in item.get("references", [])[:10]:
                if isinstance(ref, str) and ref.startswith("https://"):
                    out.append(f"<p><a href='{html.escape(ref, quote=True)}' rel='noopener noreferrer'>Referência adicional</a></p>")
            out.append("</section>")
    out.append("<h2>Estado das fontes</h2><ul>")
    for name, status in statuses.items():
        out.append(f"<li><b>{html.escape(name)}:</b> {html.escape(status)}</li>")
    out.append("</ul><p style='font-size:12px;color:#687386'>Triagem automatizada. Uma CVE não comprova que o ambiente esteja vulnerável. Confirme produto, versão, configuração e exposição antes de agir.</p></main></body></html>")
    return "".join(out)


def main():
    print(f"[INFO] Início {NOW.isoformat()} | janela {WINDOW_HOURS}h")
    records, statuses = [], {}

    collectors = [
        ("CISA KEV", collect_kev),
        ("NVD", collect_nvd),
        ("GitHub Security Advisories", collect_ghsa),
    ]
    for name, collector in collectors:
        try:
            result = collector()
            if name == "NVD":
                result, method = result
                statuses[name] = f"OK — {len(result)} registros via {method}"
            else:
                statuses[name] = f"OK — {len(result)} registros na janela de 24h"
            records.extend(result)
            print(f"[OK] {name}: {len(result)} registros")
        except Exception as exc:
            statuses[name] = f"FALHA — {type(exc).__name__}: {exc}"
            print(f"[AVISO] {name}: {exc}")

    if not any(value.startswith("OK") for value in statuses.values()):
        raise SystemExit("Todas as fontes falharam. Dados publicados anteriormente preservados.")

    current = merge_records(records)
    translate_descriptions(current)
    edition, edition_state = next_edition()
    history = build_history(current)
    payload = {
        "edition": edition,
        "generated_at": NOW.isoformat(),
        "window_hours": WINDOW_HOURS,
        "history_retention_days": RETENTION_DAYS,
        "counts": {p: sum(1 for x in current if x["priority"] == p) for p in ("P1", "P2", "P3", "P4")},
        "items": current,
        "source_status": statuses,
    }
    history_payload = {"updated_at": NOW.isoformat(), "retention_days": RETENTION_DAYS, "items": history}
    report = render_html(current, statuses, len(history), edition)

    # Publicação somente após finalizar coleta, merge, histórico e HTML.
    atomic_json(OUT, payload)
    atomic_json(HISTORY, history_payload)
    if edition_state is not None:
        atomic_json(EDITION_FILE, edition_state)
    atomic_text(REPORT, report)

    print(f"[OK] Edição: {edition}")
    print(f"[OK] Alertas atuais (24h): {len(current)}")
    print(f"[OK] Histórico: {len(history)} | retenção: {RETENTION_DAYS} dias")
    print(f"[OK] Relatório HTML: {REPORT}")
    for priority, count in payload["counts"].items():
        print(f"[RESUMO] {priority}: {count}")


if __name__ == "__main__":
    main()
