#!/usr/bin/env python3
"""
CryptoHunter: Autonomous Ransomware & Cryptographic Anomaly Agent
SANS SIFT Hackathon — FIND EVIL! AI HACKATHON

Usage:
    python main.py --image /cases/memdump.raw --pcap /cases/capture.pcapng --host VICTIM-PC01

    # With Jira integration:
    JIRA_BASE_URL=https://org.atlassian.net JIRA_EMAIL=you@org.com \\
    JIRA_API_TOKEN=xxx ANTHROPIC_API_KEY=xxx \\
    python main.py --image /cases/memdump.raw --host VICTIM-PC01

    # Qdrant-less mode (in-memory IOC fallback):
    QDRANT_FALLBACK=true python main.py --image /cases/memdump.raw --host VICTIM-PC01

Exit codes:
    0  — investigation complete (findings may be empty = clean)
    1  — critical/high findings detected (use in alerting pipelines)
    2  — agent execution error
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import time
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

# Ensure project root is on PYTHONPATH when run directly
sys.path.insert(0, str(Path(__file__).parent))

from agent.loop import CryptoHunterAgent
from agent.synthesizer import NarrativeSynthesizer
from audit.logger import AuditLogger, replay_session
from config.settings import Settings
from integrations.jira import JiraConfig, JiraIntegration
from models.schemas import Severity
from rag.client import RAGClient, SEED_IOCS
from tools.registry import ToolRegistry

import anthropic

console = Console()


# ── Argument parsing ──────────────────────────────────────────────────────────

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="CryptoHunter: Autonomous DFIR agent for ransomware & cryptographic anomaly detection",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--image",    "-i", help="Absolute path to memory image (.raw, .vmem, .mem)")
    parser.add_argument("--pcap",     "-p", help="Absolute path to network capture (.pcap, .pcapng)")
    parser.add_argument("--host",     "-H", default=socket.gethostname(), help="Target hostname (default: current host)")
    parser.add_argument("--replay",   "-r", help="Replay an existing audit log — prints trace table and exits")
    parser.add_argument("--seed-rag", action="store_true", help="Seed Qdrant with built-in IOC catalogue then exit")
    parser.add_argument("--no-jira",  action="store_true", help="Skip Jira ticket creation even if env vars are configured")
    return parser.parse_args()


# ── Main ──────────────────────────────────────────────────────────────────────

def main() -> int:
    args = parse_args()

    # ── Replay mode ───────────────────────────────────────────────────────────
    if args.replay:
        replay_session(args.replay)
        return 0

    # ── Validate inputs ───────────────────────────────────────────────────────
    if not args.image and not args.pcap:
        console.print("[red]ERROR:[/red] Provide at least --image or --pcap (or both).")
        return 2

    for path_arg, label in [(args.image, "--image"), (args.pcap, "--pcap")]:
        if path_arg and not Path(path_arg).exists():
            console.print(f"[red]ERROR:[/red] {label} file not found: {path_arg}")
            return 2

    # ── Load configuration ────────────────────────────────────────────────────
    try:
        cfg = Settings()
    except KeyError as exc:
        console.print(f"[red]ERROR:[/red] Missing required environment variable: {exc}")
        return 2

    # ── Banner ────────────────────────────────────────────────────────────────
    console.print(Panel.fit(
        "[bold cyan]CryptoHunter[/bold cyan] — Autonomous Ransomware & Cryptographic Anomaly Agent\n"
        "[dim]SANS SIFT Hackathon | FIND EVIL! AI HACKATHON[/dim]",
        border_style="cyan",
    ))

    # ── Initialise components ─────────────────────────────────────────────────
    console.print("\n[bold]Initialising components...[/bold]")

    # Audit logger — every subsequent step is captured from this point on
    audit_logger = AuditLogger(output_dir=cfg.audit_output_dir)
    console.print(f"  [green]✓[/green] Audit logger → {audit_logger.log_path}")

    # RAG store — Qdrant with in-memory fallback
    rag_client = RAGClient(
        qdrant_url=cfg.qdrant_url,
        use_memory_fallback=cfg.qdrant_fallback,
    )
    seeded = rag_client.bulk_seed(SEED_IOCS)
    console.print(f"  [green]✓[/green] RAG store seeded with {seeded} IOCs")

    if args.seed_rag:
        console.print("[green]IOC seeding complete. Exiting.[/green]")
        return 0

    # Tool registry — wraps Volatility 3 and TShark
    tool_registry = ToolRegistry(
        vol_binary=cfg.vol_binary,
        tshark_binary=cfg.tshark_binary,
    )
    console.print(f"  [green]✓[/green] Tool registry: {[t.name for t in tool_registry.all_tools()]}")

    # LLM client
    llm_client = anthropic.Anthropic(api_key=cfg.anthropic_api_key)

    # Agent
    agent = CryptoHunterAgent(
        api_key=cfg.anthropic_api_key,
        tool_registry=tool_registry,
        rag_client=rag_client,
        audit_logger=audit_logger,
        model=cfg.llm_model,
    )
    console.print(f"  [green]✓[/green] Agent ready (model={cfg.llm_model})\n")

    # ── Run investigation ─────────────────────────────────────────────────────
    console.print(f"[bold]Starting investigation[/bold] — host: [cyan]{args.host}[/cyan]")
    if args.image:
        console.print(f"  Memory image: {args.image}")
    if args.pcap:
        console.print(f"  Network PCAP: {args.pcap}")
    console.print()

    t_start = time.monotonic()

    try:
        findings, finish_data = agent.run(
            image_path=args.image,
            pcap_path=args.pcap,
            hostname=args.host,
        )
    except Exception as exc:
        console.print(f"[red]Agent execution error:[/red] {exc}")
        audit_logger.log_error(str(exc), {"phase": "investigation"})
        audit_logger.close()
        return 2

    elapsed = time.monotonic() - t_start

    # ── Synthesize narrative ──────────────────────────────────────────────────
    console.print("[bold]Synthesizing investigative narrative...[/bold]")
    synthesizer = NarrativeSynthesizer(llm_client=llm_client, model=cfg.llm_model)
    audit_log_path = audit_logger.close()

    report = synthesizer.synthesize(
        findings=findings,
        finish_data=finish_data,
        session_id=audit_logger.session_id,
        hostname=args.host,
        total_iterations=agent.iteration_count,
        total_corrections=agent.total_corrections,
        total_tokens=agent.total_tokens,
        audit_log_path=audit_log_path,
    )

    # Append the final report entry to the audit log
    with open(audit_log_path, "a", encoding="utf-8") as fh:
        import json as _json
        fh.write(_json.dumps({"event_type": "report_generated", "report_id": report.report_id,
                               "overall_severity": report.overall_severity.value,
                               "finding_count": len(report.findings)}, default=str) + "\n")

    # ── Print summary ─────────────────────────────────────────────────────────
    _print_summary(report, elapsed)

    # ── Persist JSON report ───────────────────────────────────────────────────
    out_dir = Path(cfg.audit_output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    report_path = out_dir / f"report_{report.report_id[:8]}.json"
    report_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    console.print(f"\n[dim]JSON report : {report_path}[/dim]")
    console.print(f"[dim]Audit log   : {audit_log_path}[/dim]")

    # ── Jira integration ──────────────────────────────────────────────────────
    if cfg.jira_configured and not args.no_jira:
        console.print("\n[bold]Creating Jira ticket...[/bold]")
        try:
            jira_cfg = JiraConfig(
                base_url=cfg.jira_base_url,
                email=cfg.jira_email,
                api_token=cfg.jira_api_token,
                project_key=cfg.jira_project_key,
                issue_type=cfg.jira_issue_type,
                assignee_account_id=cfg.jira_assignee_id,
            )
            jira = JiraIntegration(jira_cfg)
            ticket = jira.create_ticket(report)
            console.print(
                f"  [green]✓[/green] Ticket: [bold cyan]{ticket['issue_key']}[/bold cyan] → {ticket['url']}"
            )
        except Exception as exc:
            console.print(f"  [yellow]⚠[/yellow] Jira failed (non-fatal): {exc}")
    else:
        console.print("\n[dim]Jira not configured — set JIRA_BASE_URL, JIRA_EMAIL, JIRA_API_TOKEN to enable.[/dim]")

    # Exit 1 = actionable threat detected; 0 = clean/info only
    return 1 if report.overall_severity in (Severity.CRITICAL, Severity.HIGH) else 0


def _print_summary(report, elapsed: float) -> None:
    severity_colors = {
        "CRITICAL": "red", "HIGH": "orange3", "MEDIUM": "yellow",
        "LOW": "green", "INFO": "blue",
    }
    sev = report.overall_severity.value
    color = severity_colors.get(sev, "white")

    console.print(Panel(
        f"[{color}]{sev}[/{color}] — {len(report.findings)} confirmed finding(s)\n\n"
        f"[bold]Executive Summary[/bold]\n{report.executive_summary[:600]}",
        title="[bold cyan]Investigation Complete[/bold cyan]",
        border_style=color,
    ))

    if report.findings:
        tbl = Table(title="Confirmed Findings", show_lines=True)
        tbl.add_column("ID",       style="dim",   width=8)
        tbl.add_column("Severity", style="bold",  width=10)
        tbl.add_column("Title",                   width=50)
        tbl.add_column("MITRE",    style="dim",   width=20)
        tbl.add_column("Conf.",    style="cyan",  width=6)
        for f in report.findings[:20]:
            c = severity_colors.get(f.severity.value, "white")
            tbl.add_row(
                f.finding_id,
                f"[{c}]{f.severity.value}[/{c}]",
                f.title[:48],
                ", ".join(f.mitre_ttps[:3]),
                f"{f.confidence:.0%}",
            )
        console.print(tbl)

    if report.attack_timeline:
        console.print("\n[bold]Attack Timeline:[/bold]")
        for evt in report.attack_timeline:
            console.print(
                f"  [{evt.get('phase','?')}] {evt.get('event','?')} "
                f"[dim](ref: {evt.get('evidence_ref','?')})[/dim]"
            )

    console.print(
        f"\n[dim]Elapsed: {elapsed:.1f}s | Iterations: {report.total_iterations} | "
        f"Self-corrections: {report.total_corrections} | Tokens: {report.total_tokens:,}[/dim]"
    )


if __name__ == "__main__":
    sys.exit(main())
