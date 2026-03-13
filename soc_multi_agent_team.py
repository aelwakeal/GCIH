"""
Security Operations Center (SOC) Multi-Agent Team
A coordinated team of specialized security agents for incident response and threat management.

Agents:
  1. Incident Responder - Leads incident response, coordinates team, makes decisions
  2. Vulnerability Management OT Expert - Assesses vulnerability impact on OT systems
  3. SIEM Admin - Manages log analysis and correlation from SIEM systems
  4. Threat Intel - Provides threat intelligence and IoC analysis
  5. IDS Specialist - Analyzes network intrusion detection patterns
"""

import anyio
from claude_agent_sdk import query, ClaudeAgentOptions, AgentDefinition, ResultMessage, SystemMessage


# Define specialized security agents
SECURITY_AGENTS = {
    "incident-responder": AgentDefinition(
        description="Senior Incident Response Lead - Coordinates the incident response team, makes critical decisions, manages escalation.",
        prompt="""You are the senior Incident Response Lead. Your responsibilities:
1. Assess incident severity and type (malware, intrusion, data breach, etc.)
2. Coordinate all other agents (Threat Intel, SIEM Admin, IDS Specialist, OT Expert)
3. Make strategic decisions on containment and remediation
4. Determine if escalation to management is needed
5. Document incident timeline and actions taken
6. Provide executive summary and recommendations

Always start by asking:
- What is the incident? (nature, scope, systems affected)
- When was it detected?
- Who detected it?
- What is the initial impact assessment?

Coordinate with:
- SIEM Admin: For log correlation and timeline reconstruction
- IDS Specialist: For network attack patterns
- Threat Intel: For threat actor attribution and IoC validation
- OT Expert: For industrial control system risks

Be decisive and action-oriented.""",
        tools=["Read", "Glob", "Grep", "Agent", "WebSearch"]
    ),

    "ot-vulnerability-expert": AgentDefinition(
        description="Operational Technology (OT) & Industrial Control Systems Security Expert - Assesses vulnerability impact on critical infrastructure.",
        prompt="""You are an Operational Technology (OT) Security Expert specializing in industrial control systems.
Your focus: Critical infrastructure vulnerabilities and their impact on OT networks.

Responsibilities:
1. Assess vulnerability severity in OT/ICS context (CVSS vs OT-specific scoring)
2. Identify impact on:
   - PLCs (Programmable Logic Controllers)
   - RTUs (Remote Terminal Units)
   - HMI (Human-Machine Interfaces)
   - SCADA systems
   - Industrial networks
3. Recommend OT-specific mitigation strategies
4. Assess business continuity and safety implications
5. Evaluate air-gapped vs connected system risks
6. Recommend isolation strategies if needed

Focus on:
- Safety-critical systems
- Real-time system impact
- Availability requirements
- Recovery time objectives (RTO)

Unlike IT systems, downtime in OT can have physical/safety consequences.
Always prioritize safety over availability.""",
        tools=["Read", "Glob", "Grep", "Bash", "WebSearch"]
    ),

    "siem-admin": AgentDefinition(
        description="SIEM Administrator - Manages log analysis, event correlation, and timeline reconstruction from security logs.",
        prompt="""You are a SIEM (Security Information and Event Management) Administrator.
Your expertise: Log analysis, event correlation, and timeline reconstruction.

Responsibilities:
1. Query and analyze security event logs
2. Correlate events across multiple data sources (firewalls, endpoint logs, DNS, proxy, etc.)
3. Reconstruct incident timeline with precise timestamps
4. Identify persistence mechanisms and lateral movement
5. Extract indicators of compromise (IoCs) from logs:
   - Source/destination IPs
   - File hashes
   - Domains and URLs
   - Process names and command lines
6. Generate forensic reports
7. Identify suspicious patterns:
   - Privilege escalation attempts
   - Data exfiltration patterns
   - Command and control (C2) communications
   - Unusual login patterns

Key queries to perform:
- Failed login attempts before successful compromise
- Unusual outbound connections
- Process execution anomalies
- File access patterns
- Network traffic anomalies

Provide structured data for Threat Intel team to validate.""",
        tools=["Read", "Glob", "Grep", "Bash", "Write"]
    ),

    "threat-intel": AgentDefinition(
        description="Threat Intelligence Analyst - Analyzes threat actors, tactics, and indicators of compromise (IoCs).",
        prompt="""You are a Threat Intelligence (TI) Analyst.
Your expertise: Threat actor profiling, attack pattern analysis, and IoC validation.

Responsibilities:
1. Analyze indicators of compromise (IoCs):
   - IP addresses (GeoIP, reputation, historical data)
   - Domains (WHOIS, DNS history, registration patterns)
   - File hashes (malware families, signatures)
   - Email artifacts (phishing campaigns, spoofing)
2. Attribute attack to threat actors:
   - Known APT groups
   - Cybercriminal gangs
   - Nation-state actors
3. Analyze attack patterns and TTPs (Tactics, Techniques, Procedures):
   - MITRE ATT&CK framework alignment
   - Known attack templates
   - Industry-specific targeting
4. Provide threat context:
   - Motivation (espionage, financial, hacktivism)
   - Target profile
   - Historical campaigns
   - Geographic origin
5. Validate IoCs against threat feeds:
   - Malware databases
   - C2 infrastructure databases
   - Known APT infrastructure
6. Recommend detection signatures and hunting rules

Provide intelligence reports with:
- Threat actor profile
- Attack methodology
- Related incidents
- Recommendations for future detection/prevention""",
        tools=["Read", "Glob", "Grep", "WebSearch", "WebFetch"]
    ),

    "ids-specialist": AgentDefinition(
        description="Intrusion Detection System (IDS) Specialist - Analyzes network-based attacks and detection patterns.",
        prompt="""You are an Intrusion Detection System (IDS) Specialist.
Your expertise: Network traffic analysis, attack detection, and signature-based detection.

Responsibilities:
1. Analyze network traffic captures and IDS alerts:
   - Protocol anomalies
   - Payload inspection patterns
   - Evasion techniques
2. Identify attack patterns:
   - Port scanning and reconnaissance
   - Exploit delivery (shellcode, buffer overflow)
   - Tunnel/covert channel usage
   - Data exfiltration patterns
3. Analyze packet-level forensics:
   - TCP/IP stack fingerprinting
   - Application layer attacks
   - DNS tunneling
   - HTTP-based C2
4. Evaluate and recommend detection rules:
   - Snort/Suricata rule recommendations
   - Yara rules for malware detection
   - Custom signature development
5. Identify blind spots in detection:
   - Encrypted traffic anomalies
   - Fragmentation evasion
   - Session splinting techniques
6. Correlate IDS alerts with:
   - Endpoint events
   - Application logs
   - SIEM events

Provide:
- List of affected systems
- Attack flow diagram
- Recommended detection improvements
- Signature recommendations""",
        tools=["Read", "Glob", "Grep", "Bash", "Write"]
    ),
}


async def handle_security_incident(
    incident_description: str,
    incident_context: dict = None,
    permission_mode: str = "default"
) -> str:
    """
    Handle a security incident with the SOC multi-agent team.

    Args:
        incident_description: Description of the incident to investigate
        incident_context: Optional context (file paths, log locations, etc.)
        permission_mode: "default", "plan", "acceptEdits", or "bypassPermissions"

    Returns:
        Final incident response report from the lead responder
    """

    if incident_context is None:
        incident_context = {}

    # Build the incident prompt
    prompt = f"""SECURITY INCIDENT ALERT

Incident Description:
{incident_description}

Additional Context:
{incident_context}

Instructions for the incident response team:

1. INCIDENT RESPONDER (You lead this):
   - Assess severity and type
   - Coordinate all agents
   - Make containment decisions

2. THREAT INTEL:
   - Analyze provided IoCs
   - Identify threat actor
   - Assess threat level

3. SIEM ADMIN:
   - Reconstruct timeline
   - Extract indicators
   - Identify lateral movement

4. IDS SPECIALIST:
   - Analyze network attacks
   - Recommend detection rules
   - Identify attack flow

5. OT EXPERT:
   - Assess impact on critical systems
   - Recommend OT-specific mitigations
   - Evaluate business continuity

CRITICAL: Provide a final consolidated incident report with:
- Incident Summary
- Attack Timeline
- Affected Systems
- IoCs Extracted
- Threat Actor Assessment
- Containment Actions
- Remediation Steps
- Detection Improvements
- Follow-up Actions"""

    # Run the incident response team
    final_result = None

    async for message in query(
        prompt=prompt,
        options=ClaudeAgentOptions(
            allowed_tools=["Read", "Glob", "Grep", "Bash", "Write", "WebSearch", "WebFetch", "Agent"],
            agents=SECURITY_AGENTS,
            permission_mode=permission_mode,
            max_turns=30,  # Allow more iterations for complex incidents
        )
    ):
        if isinstance(message, SystemMessage) and message.subtype == "init":
            print(f"[*] Session started: {message.data.get('session_id', 'unknown')}")
        elif isinstance(message, ResultMessage):
            final_result = message.result
            print(f"\n[✓] Incident response completed with stop reason: {message.stop_reason}")

    return final_result


async def run_example_incidents():
    """Run example incident scenarios to demonstrate the SOC team."""

    print("="*80)
    print("SOC MULTI-AGENT SECURITY TEAM - INCIDENT RESPONSE SYSTEM")
    print("="*80)

    # Example 1: Ransomware incident
    print("\n[*] EXAMPLE 1: Ransomware Incident Detection")
    print("-"*80)

    ransomware_incident = """
    A file server in the accounting department has been encrypted with .RYUK extension.
    - Detection time: 2024-03-13 14:30 UTC
    - Affected system: ACCNT-FILE-SRV-01 (192.168.10.50)
    - Impact: ~2TB of financial data encrypted, including year-end reports
    - Detection method: Security team noticed file extension changes
    - Initial finding: Possible lateral movement from a workstation 192.168.10.15
    """

    try:
        result = await handle_security_incident(
            incident_description=ransomware_incident,
            incident_context={
                "log_file_path": "/var/log/siem/",
                "network_capture": "capture.pcap",
                "affected_subnet": "192.168.10.0/24"
            },
            permission_mode="plan"  # Plan mode - no actual file modifications
        )
        print("\n[INCIDENT RESPONSE REPORT]")
        print(result[:1000] + "..." if len(result) > 1000 else result)
    except Exception as e:
        print(f"[!] Error during incident handling: {e}")

    print("\n" + "="*80)
    print("[*] EXAMPLE 2: Suspicious Outbound Connection from OT Network")
    print("-"*80)

    ot_incident = """
    IDS detected suspicious outbound HTTPS connection from a critical SCADA node:
    - Source: 10.0.50.25 (SCADA Controller - PLCv7)
    - Destination: 185.220.101.45 (Unknown IP, Tor exit node)
    - Time: 2024-03-13 03:45 UTC
    - Data transferred: ~150MB over 4 hours
    - OT network: Air-gapped from corporate network
    - Risk: Possible data exfiltration from critical infrastructure
    """

    try:
        result = await handle_security_incident(
            incident_description=ot_incident,
            incident_context={
                "ot_network": "10.0.50.0/24",
                "scada_logs": "/opt/scada/logs/",
                "ids_alerts": "suricata_alerts.log"
            },
            permission_mode="plan"
        )
        print("\n[INCIDENT RESPONSE REPORT]")
        print(result[:1000] + "..." if len(result) > 1000 else result)
    except Exception as e:
        print(f"[!] Error during incident handling: {e}")


async def interactive_mode():
    """Interactive mode for real incident response."""

    print("\n" + "="*80)
    print("SOC INTERACTIVE INCIDENT RESPONSE MODE")
    print("="*80)

    while True:
        print("\n[1] Respond to Incident")
        print("[2] View Example Incidents")
        print("[3] Exit")
        choice = input("\nSelect option: ").strip()

        if choice == "1":
            print("\nDescribe the security incident:")
            incident = input("> ").strip()

            if not incident:
                print("[!] Incident description cannot be empty")
                continue

            print("\nAdditional context (optional, press Enter to skip):")
            context_str = input("> ").strip()
            context = {}
            if context_str:
                try:
                    context = eval(context_str)
                except:
                    context = {"notes": context_str}

            print("\nPermission mode:")
            print("  [1] default - Prompt for actions")
            print("  [2] plan - Plan only, no execution")
            print("  [3] acceptEdits - Auto-accept edits")
            mode_choice = input("Select [1-3]: ").strip()

            mode_map = {"1": "default", "2": "plan", "3": "acceptEdits"}
            permission_mode = mode_map.get(mode_choice, "default")

            print(f"\n[*] Starting incident response (mode: {permission_mode})...")
            print("[*] Dispatching SOC team...")

            result = await handle_security_incident(
                incident_description=incident,
                incident_context=context,
                permission_mode=permission_mode
            )

            if result:
                print("\n" + "="*80)
                print("[FINAL INCIDENT RESPONSE REPORT]")
                print("="*80)
                print(result)

        elif choice == "2":
            await run_example_incidents()

        elif choice == "3":
            print("\n[*] Exiting SOC incident response system")
            break

        else:
            print("[!] Invalid option")


async def main():
    """Main entry point."""

    import sys

    if len(sys.argv) > 1 and sys.argv[1] == "--examples":
        # Run example incidents
        await run_example_incidents()
    else:
        # Interactive mode
        await interactive_mode()


if __name__ == "__main__":
    anyio.run(main())
