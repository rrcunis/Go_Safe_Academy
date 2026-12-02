
#!/usr/bin/env python3
"""Go Safe Academy - Cyber Vulnerabilities."""

import datetime as dt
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

OUT = Path("data/vulnerabilities.json")
HISTORY = Path("data/vulnerabilities-history.json")
REPORT = Path("reports/vulnerabilities.html")

UA = "GoSafeAcademy-CyberVulnerabilities/1.0"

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
        result = dt.datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )
        if result.tzinfo is None:
            result = result.replace(tzinfo=UTC)
        return result.astimezone(UTC)
    except (ValueError, TypeError):
        return None


def request_json(url, headers=None):
    request_headers = {
        "User-Agent": UA,
        "Accept": "application/json",
    }
    request_headers.update(headers or {})

    req = urllib.request.Request(
        url,
        headers=request_headers,
    )

    with urllib.request.urlopen(req, timeout=45) as response:
        return json.loads(response.read().decode("utf-8"))


def stack_matches(text):
    text = text.lower()
    return sorted(
        family
        for family, terms in STACK.items()
        if any(term in text for term in terms)
    )


def normalize(
    cve,
    title,
    description,
    source,
    source_url,
    published,
    cvss=None,
    severity="",
    products="",
    exploited="Não confirmado",
    remediation="Não informado na fonte",
):
    text = f"{title} {description} {products}"
    matches = stack_matches(text)

    try:
        cvss = float(cvss) if cvss is not None else None
    except (ValueError, TypeError):
        cvss = None

    published_date = parse_date(published)

    return {
        "id": cve or re.sub(
            r"[^a-z0-9]+", "-", f"{source}-{title}".lower()
        )[:100],
        "cve": cve or "",
        "title": str(title or "Título não informado")[:300],
        "description": str(description or "")[:2500],
        "source": source,
        "source_url": source_url,
        "published": (
            published_date.isoformat() if published_date else ""
        ),
        "cvss": cvss,
        "severity": severity or "Não informado",
        "products": products or "Não informado na fonte",
        "versions": "Consultar versões e CPE na fonte original",
        "exploited": exploited,
        "remediation": remediation,
        "verification": "Registro publicado pela fonte consultada",
        "stack_match": matches,
        "priority": "P4",
        "recommended_action": "",
        "hunting": "",
    }


def collect_kev():
    snapshot_path = Path("data/cisa-kev-snapshot.json")

    url = (
        "https://www.cisa.gov/sites/default/files/feeds/"
        "known_exploited_vulnerabilities.json"
    )

    # Consulta completa do catálogo.
    data = request_json(url)

    vulnerabilities = data.get("vulnerabilities", [])
    if not isinstance(vulnerabilities, list):
        raise ValueError("Formato inesperado no catálogo CISA KEV.")

    # Carrega o último snapshot.
    snapshot = load_json(snapshot_path, {
        "schema_version": 1,
        "items": {}
    })

    previous_items = snapshot.get("items", {})
    current_items = {}
    records = []

    first_run = not previous_items
    checked_at = NOW.isoformat()
    cutoff_date = (NOW - dt.timedelta(hours=24)).date()

    for item in vulnerabilities:
        cve = item.get("cveID")
        date_added = item.get("dateAdded")

        if not cve or not date_added:
            continue

        current_items[cve] = {
            "date_added": date_added,
            "vendor": item.get("vendorProject", ""),
            "product": item.get("product", ""),
        }

        # Primeira execução: usa a data disponível pela CISA.
        if first_run:
            try:
                added_date = dt.date.fromisoformat(date_added)
            except ValueError:
                continue

            is_new = added_date >= cutoff_date
        else:
            # Execuções seguintes: detecta CVEs inexistentes
            # no snapshot anterior.
            is_new = cve not in previous_items

        if not is_new:
            continue

        product = (
            f'{item.get("vendorProject", "")} '
            f'{item.get("product", "")}'
        )

        record = normalize(
            cve=cve,
            title=f"{cve}: {product}",
            description=item.get("shortDescription", ""),
            source="CISA KEV",
            source_url=(
                "https://www.cisa.gov/known-exploited-"
                "vulnerabilities-catalog"
            ),
            published=date_added,
            products=product,
            exploited="Sim — consta no catálogo CISA KEV",
            remediation=item.get("requiredAction", ""),
        )

        record["date_added"] = date_added
        record["detected_at"] = checked_at
        record["detection_method"] = (
            "Carga inicial por dateAdded"
            if first_run
            else "Nova inclusão detectada por comparação de snapshots"
        )
        record["due_date"] = item.get("dueDate", "")
        record["ransomware"] = item.get(
            "knownRansomwareCampaignUse", "Unknown"
        )

        records.append(record)

    # Atualiza o snapshot após consulta e processamento válidos.
    new_snapshot = {
        "schema_version": 1,
        "source": "CISA KEV",
        "catalog_version": data.get("catalogVersion"),
        "catalog_date_released": data.get("dateReleased"),
        "last_checked_at": checked_at,
        "last_successful_check_at": checked_at,
        "items": current_items,
    }

    snapshot_path.parent.mkdir(parents=True, exist_ok=True)

    temporary_path = snapshot_path.with_suffix(".tmp")
    temporary_path.write_text(
        json.dumps(new_snapshot, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    temporary_path.replace(snapshot_path)

    print(f"[CISA KEV] Registros no catálogo: {len(current_items)}")
    print(f"[CISA KEV] Novas inclusões detectadas: {len(records)}")

    return records


def collect_nvd():
    cutoff = NOW - dt.timedelta(hours=WINDOW_HOURS)
    start = cutoff.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    end = NOW.strftime("%Y-%m-%dT%H:%M:%S.000Z")

    api_key = os.getenv("NVD_API_KEY")
    headers = {}

    if api_key:
        headers["apiKey"] = api_key

    base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    page_size = 2000
    start_index = 0
    total_results = None
    records = []

    while total_results is None or start_index < total_results:
        params = urllib.parse.urlencode({
            "lastModStartDate": start,
            "lastModEndDate": end,
            "resultsPerPage": page_size,
            "startIndex": start_index,
        })

        url = f"{base_url}?{params}"

        for attempt in range(4):
            try:
                print(f"[NVD] Consultando: {url}")
                data = request_json(url, headers)
                break

            except urllib.error.HTTPError as exc:
                response_body = exc.read().decode(
                    "utf-8", errors="replace"
                )

                print(f"[NVD] HTTP: {exc.code}")
                print(f"[NVD] Resposta: {response_body[:1500]}")

                if exc.code not in (403, 429, 500, 502, 503, 504):
                    raise RuntimeError(
                        f"NVD HTTP {exc.code}: "
                        f"{response_body[:1500]}"
                    ) from exc

                if attempt == 3:
                    raise

                wait = 5 * (2 ** attempt)
                print(f"[NVD] Nova tentativa em {wait}s.")
                time.sleep(wait)

            except (urllib.error.URLError, TimeoutError) as exc:
                if attempt == 3:
                    raise

                wait = 5 * (2 ** attempt)
                print(f"[NVD] Falha temporária: {exc}")
                print(f"[NVD] Nova tentativa em {wait}s.")
                time.sleep(wait)

        if total_results is None:
            total_results = int(data.get("totalResults", 0))
            print(f"[NVD] Total de registros: {total_results}")

        entries = data.get("vulnerabilities", [])

        if not entries:
            break

        for entry in entries:
            cve_data = entry.get("cve", {})
            cve = cve_data.get("id", "")

            descriptions = cve_data.get("descriptions", [])
            description = next(
                (
                    item.get("value", "")
                    for item in descriptions
                    if item.get("lang") == "en"
                ),
                "",
            )

            metrics = cve_data.get("metrics", {})
            cvss = None
            severity = ""

            for metric_name in (
                "cvssMetricV40",
                "cvssMetricV31",
                "cvssMetricV30",
                "cvssMetricV2",
            ):
                values = metrics.get(metric_name, [])
                if values:
                    cvss_data = values[0].get("cvssData", {})
                    cvss = cvss_data.get("baseScore")
                    severity = (
                        cvss_data.get("baseSeverity", "")
                        or values[0].get("baseSeverity", "")
                    )
                    break

            references = cve_data.get("references", [])

            cpes = []
            for config in cve_data.get("configurations", []):
                for node in config.get("nodes", []):
                    for match in node.get("cpeMatch", []):
                        criteria = match.get("criteria")
                        if criteria:
                            cpes.append(criteria)

            record = normalize(
                cve=cve,
                title=cve,
                description=description,
                source="NVD",
                source_url=f"https://nvd.nist.gov/vuln/detail/{cve}",
                published=(
                    cve_data.get("lastModified")
                    or cve_data.get("published")
                ),
                cvss=cvss,
                severity=severity,
                products=", ".join(cpes[:15]),
            )

            record["references"] = [
                ref.get("url")
                for ref in references[:10]
                if ref.get("url")
            ]

            record["nvd_status"] = cve_data.get(
                "vulnStatus", "Não informado"
            )

            records.append(record)

        start_index += len(entries)

        print(
            f"[NVD] Página processada: "
            f"{start_index}/{total_results}"
        )

        if start_index < total_results:
            time.sleep(0.7 if api_key else 6.5)

    print(f"[NVD] Registros coletados: {len(records)}")
    return records

def collect_ghsa():
    url = (
        "https://api.github.com/advisories"
        "?type=reviewed&per_page=100"
        "&sort=published&direction=desc"
    )

    token = os.getenv("GITHUB_TOKEN")

    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }

    if token:
        headers["Authorization"] = f"Bearer {token}"

    data = request_json(url, headers)

    cutoff = NOW - dt.timedelta(hours=WINDOW_HOURS)
    records = []

    for item in data if isinstance(data, list) else []:
        published = parse_date(item.get("published_at"))

        if not published or published < cutoff:
            continue

        identifiers = item.get("identifiers", [])
        cve = item.get("cve_id") or ""

        if not cve:
            cve = next(
                (
                    identifier.get("value", "")
                    for identifier in identifiers
                    if identifier.get("type") == "CVE"
                ),
                "",
            )

        cvss_data = item.get("cvss") or {}

        record = normalize(
            cve=cve,
            title=item.get("summary", ""),
            description=item.get("description", ""),
            source="GitHub Security Advisories",
            source_url=item.get("html_url", ""),
            published=published.isoformat(),
            cvss=cvss_data.get("score"),
            severity=item.get("severity", ""),
        )

        record["ghsa"] = item.get("ghsa_id", "")
        records.append(record)

    return records


def priority_for(record):
    cvss = record.get("cvss")
    exploited = record.get("exploited", "").startswith("Sim")
    stack = bool(record.get("stack_match"))

    if exploited:
        return "P1"

    if stack and cvss is not None and cvss >= 7:
        return "P2"

    if cvss is not None and cvss >= 9:
        return "P3"

    if stack:
        return "P3"

    return "P4"


def recommended_action(record):
    priority = record["priority"]

    if priority == "P1":
        return (
            "Verificar exposição imediatamente, consultar "
            "mitigações do fabricante e avaliar indicadores "
            "de comprometimento."
        )

    if priority == "P2":
        return (
            "Verificar produto e versão instalada e priorizar "
            "a aplicação da correção do fabricante."
        )

    if priority == "P3":
        return (
            "Validar aplicabilidade e planejar correção ou "
            "mitigação conforme orientação oficial."
        )

    return (
        "Manter em acompanhamento e verificar se o produto "
        "existe no ambiente."
    )


def hunting_hint(record):
    cve = record.get("cve") or record.get("id")
    families = " ".join(record.get("stack_match", [])).lower()

    if "fortinet" in families:
        return (
            f"Revisar logs de VPN, SSL-VPN, autenticação e "
            f"administração relacionados a {cve}."
        )

    if "microsoft" in families:
        return (
            f"Consultar eventos Windows, Defender e logs de "
            f"autenticação relacionados a {cve}."
        )

    return (
        f"Pesquisar {cve} nos logs de firewall, EDR, servidores "
        "e telemetria disponível."
    )


def merge_records(records):
    merged = {}

    for record in records:
        key = record.get("cve") or record["id"]

        if key not in merged:
            merged[key] = record
            merged[key]["sources"] = [record["source"]]
            continue

        current = merged[key]
        current["sources"] = sorted(
            set(current["sources"] + [record["source"]])
        )
        current["stack_match"] = sorted(
            set(
                current.get("stack_match", [])
                + record.get("stack_match", [])
            )
        )

        if record.get("cvss") is not None and (
            current.get("cvss") is None
            or record["cvss"] > current["cvss"]
        ):
            current["cvss"] = record["cvss"]
            current["severity"] = record["severity"]

        if record.get("exploited", "").startswith("Sim"):
            current["exploited"] = record["exploited"]
            current["source"] = "CISA KEV"
            current["source_url"] = record["source_url"]

    result = list(merged.values())

    for record in result:
        record["priority"] = priority_for(record)
        record["recommended_action"] = recommended_action(record)
        record["hunting"] = hunting_hint(record)

    return sorted(
        result,
        key=lambda item: (
            item["priority"],
            -(item.get("cvss") or 0),
            item.get("cve", ""),
        ),
    )


def load_json(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def render_html(records, source_status):
    labels = {
        "P1": "P1 — CRÍTICA: ação imediata",
        "P2": "P2 — ALTA: prioridade elevada",
        "P3": "P3 — MÉDIA: avaliar e corrigir",
        "P4": "P4 — INFORMATIVA: acompanhar",
    }

    colors = {
        "P1": "#c62828",
        "P2": "#e87500",
        "P3": "#a87900",
        "P4": "#52627a",
    }

    counts = {
        priority: sum(
            1 for item in records
            if item["priority"] == priority
        )
        for priority in labels
    }

    parts = [
        "<!doctype html><html lang='pt-BR'><head>",
        "<meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width'>",
        "<title>Go Safe Academy - Vulnerabilidades</title>",
        "</head><body style='font-family:Arial;background:#f3f5f8;"
        "color:#202b3c;padding:20px'>",
        "<main style='max-width:900px;margin:auto;background:white;"
        "padding:24px'>",
        "<h1>Go Safe Academy — Cyber Vulnerabilities</h1>",
        f"<p>Gerado em {NOW.strftime('%d/%m/%Y %H:%M UTC')}."
        f" Janela de coleta: {WINDOW_HOURS} horas.</p>",
        "<h2>Resumo de prioridades</h2><ul>",
    ]

    for priority, label in labels.items():
        parts.append(
            f"<li><b>{html.escape(label)}:</b> "
            f"{counts[priority]}</li>"
        )

    parts.append("</ul>")

    for priority, label in labels.items():
        group = [
            item for item in records
            if item["priority"] == priority
        ]

        if not group:
            continue

        parts.append(
            f"<h2 style='color:{colors[priority]}'>"
            f"{html.escape(label)}</h2>"
        )

        for item in group:
            fields = [
                ("Descrição", item.get("description")),
                ("Produtos", item.get("products")),
                ("Versões", item.get("versions")),
                ("CVSS", item.get("cvss")),
                ("Exploração ativa", item.get("exploited")),
                ("Correção", item.get("remediation")),
                ("Ação recomendada", item.get("recommended_action")),
                ("Hunting", item.get("hunting")),
                ("Fontes", ", ".join(item.get("sources", []))),
            ]

            parts.append(
                "<section style='border:1px solid #dce2ea;"
                "padding:16px;margin:12px 0'>"
                f"<h3>{html.escape(item.get('cve') or item['title'])}"
                f" — {html.escape(item['title'][:180])}</h3>"
            )

            for name, value in fields:
                if value is not None and value != "":
                    parts.append(
                        f"<p><b>{html.escape(name)}:</b> "
                        f"{html.escape(str(value))}</p>"
                    )

            parts.append(
                f"<p><a href='{html.escape(item['source_url'], quote=True)}'>"
                f"Consultar fonte: {html.escape(item['source'])}</a></p>"
                "</section>"
            )

    parts.append("<h2>Estado das fontes</h2><ul>")

    for name, status in source_status.items():
        parts.append(
            f"<li>{html.escape(name)}: {html.escape(status)}</li>"
        )

    parts.append(
        "</ul><p style='font-size:12px;color:#687386'>"
        "A classificação é uma triagem automatizada. "
        "Confirme versões e exposição no ambiente antes de "
        "executar mudanças.</p></main></body></html>"
    )

    return "".join(parts)

def main():
    records = []
    source_status = {}

    collectors = [
        ("CISA KEV", collect_kev),
        ("NVD", collect_nvd),
        ("GitHub Security Advisories", collect_ghsa),
    ]

    for name, collector in collectors:
        try:
            result = collector()
            records.extend(result)
            source_status[name] = f"OK — {len(result)} registros"
            print(f"[OK] {name}: {len(result)} registros")

        except Exception as exc:
            source_status[name] = (
                f"FALHA — {type(exc).__name__}: {exc}"
            )
            print(f"[AVISO] {name}: {exc}")

    if not any(
        value.startswith("OK") for value in source_status.values()
    ):
        raise SystemExit(
            "Todas as fontes falharam. Histórico anterior preservado."
        )

    current = merge_records(records)

    # Carrega o histórico existente.
    old_data = load_json(HISTORY, {"items": []})
    history = {}

    retention_limit = NOW - dt.timedelta(days=RETENTION_DAYS)

    # Remove registros cuja última identificação ultrapassou 365 dias.
    for item in old_data.get("items", []):
        key = item.get("cve") or item.get("id")
        last_seen = parse_date(item.get("last_seen"))

        if (
            key
            and last_seen
            and retention_limit <= last_seen <= NOW
        ):
            history[key] = item

    # Atualiza ou inclui as vulnerabilidades da execução atual.
    for item in current:
        key = item.get("cve") or item.get("id")
        previous = history.get(key)

        item["first_seen"] = (
            previous.get("first_seen", NOW.isoformat())
            if previous else NOW.isoformat()
        )

        item["last_seen"] = NOW.isoformat()

        item["status"] = (
            previous.get("status", "Em acompanhamento")
            if previous else "Novo"
        )

        history[key] = item

    # Prepara diretórios.
    OUT.parent.mkdir(parents=True, exist_ok=True)
    HISTORY.parent.mkdir(parents=True, exist_ok=True)
    REPORT.parent.mkdir(parents=True, exist_ok=True)

    payload = {
        "generated_at": NOW.isoformat(),
        "window_hours": WINDOW_HOURS,
        "history_retention_days": RETENTION_DAYS,
        "counts": {
            priority: sum(
                1 for item in current
                if item["priority"] == priority
            )
            for priority in ("P1", "P2", "P3", "P4")
        },
        "items": current,
        "source_status": source_status,
    }

    history_payload = {
        "updated_at": NOW.isoformat(),
        "retention_days": RETENTION_DAYS,
        "items": list(history.values()),
    }

    # Escrita atômica: evita deixar JSON parcialmente gravado.
    for path, content in (
        (
            OUT,
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        ),
        (
            HISTORY,
            json.dumps(
                history_payload,
                ensure_ascii=False,
                indent=2,
            ) + "\n",
        ),
        (
            REPORT,
            render_html(current, source_status),
        ),
    ):
        temporary = path.with_suffix(path.suffix + ".tmp")
        temporary.write_text(content, encoding="utf-8")
        temporary.replace(path)

    print(f"[OK] Alertas atuais: {len(current)}")
    print(f"[OK] Histórico: {len(history)} registros")
    print(f"[OK] Retenção: {RETENTION_DAYS} dias")
    print(f"[OK] Relatório: {REPORT}")


if __name__ == "__main__":
    main()
