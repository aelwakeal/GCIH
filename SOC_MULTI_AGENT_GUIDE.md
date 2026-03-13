# SOC Multi-Agent Security Team - Comprehensive Guide

## Overview

This system implements a **Security Operations Center (SOC) multi-agent team** using Claude's Agent SDK. Five specialized security agents coordinate to respond to security incidents, analyze threats, and recommend remediation actions.

## The Security Team

### 1. **Incident Responder** (Lead Agent)
- **Role**: Strategic incident response leader and coordinator
- **Responsibilities**:
  - Assess incident severity and classification
  - Coordinate all other agents
  - Make critical containment decisions
  - Manage incident escalation
  - Document incident timeline
  - Provide executive summary
- **Tools**: Read, Glob, Grep, Agent (to coordinate), WebSearch

### 2. **Threat Intelligence Analyst**
- **Role**: Threat actor identification and IoC analysis
- **Responsibilities**:
  - Analyze indicators of compromise (IPs, domains, hashes, emails)
  - Identify threat actor attribution (APT groups, cybercriminals)
  - Map attacks to MITRE ATT&CK framework
  - Correlate with known campaigns
  - Provide threat context and motivation
  - Recommend detection signatures
- **Tools**: Read, Glob, Grep, WebSearch, WebFetch

### 3. **SIEM Administrator**
- **Role**: Log analysis and event correlation
- **Responsibilities**:
  - Query security event logs
  - Correlate events across data sources
  - Reconstruct incident timelines
  - Extract IoCs from logs (IPs, file hashes, domains, commands)
  - Identify lateral movement and persistence
  - Generate forensic reports
  - Spot suspicious patterns (privilege escalation, exfiltration, C2)
- **Tools**: Read, Glob, Grep, Bash, Write

### 4. **IDS Specialist**
- **Role**: Network-based attack detection and analysis
- **Responsibilities**:
  - Analyze network traffic and IDS alerts
  - Identify attack patterns and protocol anomalies
  - Detect evasion techniques
  - Analyze packet-level forensics
  - Recommend detection rules (Snort/Suricata)
  - Identify detection blind spots
  - Map attack flow across network
- **Tools**: Read, Glob, Grep, Bash, Write

### 5. **OT Security Expert** (Operational Technology)
- **Role**: Critical infrastructure and industrial systems security
- **Responsibilities**:
  - Assess vulnerability impact on SCADA/PLC/RTU systems
  - Evaluate safety and business continuity implications
  - Recommend OT-specific mitigations
  - Assess air-gapped vs. connected system risks
  - Design isolation strategies
  - Prioritize safety over availability
- **Tools**: Read, Glob, Grep, Bash, WebSearch

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│         INCIDENT REPORTED TO SOC TEAM                   │
└──────────────────────┬──────────────────────────────────┘
                       │
                       ▼
        ┌──────────────────────────────┐
        │   Incident Responder (Lead)  │
        │   - Assess severity          │
        │   - Coordinate team          │
        │   - Make decisions           │
        └──────────┬───────────────────┘
                   │
        ┌──────────┼──────────┬────────────┐
        │          │          │            │
        ▼          ▼          ▼            ▼
    ┌────────┐ ┌──────┐ ┌────────┐ ┌──────────┐
    │Threat  │ │SIEM  │ │  IDS   │ │    OT    │
    │Intel   │ │Admin │ │Special │ │ Expert   │
    │        │ │      │ │  ist   │ │          │
    └────────┘ └──────┘ └────────┘ └──────────┘
        │          │          │            │
        └──────────┼──────────┼────────────┘
                   │          │
                   ▼          ▼
        ┌────────────────────────────┐
        │  Consolidated Report:      │
        │  - Timeline                │
        │  - IoCs                    │
        │  - Threat Actor            │
        │  - Containment Actions     │
        │  - Remediation Steps       │
        │  - Detection Improvements  │
        └────────────────────────────┘
```

## Usage

### Installation

```bash
# Clone the repository (or navigate to GCIH directory)
cd /home/user/GCIH

# Install dependencies
pip install -r requirements.txt

# Set API key
export ANTHROPIC_API_KEY="your-api-key"
```

### Running Examples

```bash
# Run example incident scenarios
python soc_multi_agent_team.py --examples
```

### Interactive Mode

```bash
# Start interactive incident response
python soc_multi_agent_team.py
```

Then follow the prompts to:
1. Describe the incident
2. Provide context (log files, affected systems)
3. Choose permission mode

## Example Incidents

### Scenario 1: Ransomware Attack

```python
ransomware_incident = """
A file server in the accounting department has been encrypted with .RYUK extension.
- Detection time: 2024-03-13 14:30 UTC
- Affected system: ACCNT-FILE-SRV-01 (192.168.10.50)
- Impact: ~2TB of financial data encrypted
- Initial finding: Possible lateral movement from 192.168.10.15
"""

await handle_security_incident(ransomware_incident)
```

**Expected Team Response:**
- **Incident Responder**: Assess as critical, coordinate immediate containment
- **SIEM Admin**: Reconstruct timeline, find patient zero (192.168.10.15)
- **Threat Intel**: Identify RYUK gang, assess TTPs, find related IoCs
- **IDS Specialist**: Analyze network propagation patterns
- **OT Expert**: Not applicable (IT incident)

### Scenario 2: OT Network Compromise

```python
ot_incident = """
IDS detected suspicious outbound HTTPS from SCADA node:
- Source: 10.0.50.25 (PLC controller)
- Destination: 185.220.101.45 (Tor exit node)
- Data transferred: ~150MB over 4 hours
- Network: Air-gapped from corporate
"""

await handle_security_incident(ot_incident)
```

**Expected Team Response:**
- **Incident Responder**: Assess as critical, consider immediate isolation
- **OT Expert**: Evaluate safety implications, recommend air-gap verification
- **SIEM Admin**: Check for data exfiltration, identify what data was accessed
- **Threat Intel**: Analyze Tor exit node, identify potential data buyers
- **IDS Specialist**: Analyze traffic patterns, recommend detection rules

## Key Features

### 1. **Coordinated Response**
Agents work together, not in silos. The Incident Responder coordinates and synthesizes findings.

### 2. **Role-Based Tools**
Each agent has access to specific tools suited to their expertise:
- SIEM Admin: Bash for log queries
- IDS Specialist: Bash for packet analysis
- Threat Intel: WebSearch and WebFetch for intelligence
- OT Expert: Technical research tools

### 3. **Multiple Permission Modes**
- `default`: Prompts before potentially dangerous actions
- `plan`: Creates a plan without execution
- `acceptEdits`: Auto-accepts file modifications for documentation

### 4. **Incident Context**
Provide:
- Log file paths
- Network captures
- Affected systems
- Compromised credentials
- Initial access vectors

### 5. **Comprehensive Reports**
Final consolidated report includes:
- Incident summary and severity
- Attack timeline with precise timestamps
- List of affected systems and users
- Indicators of Compromise (IoCs)
- Threat actor assessment and attribution
- Containment actions taken
- Step-by-step remediation plan
- Detection improvements and signature recommendations
- Follow-up security actions

## Security Best Practices

### For Using This System:

1. **Incident Documentation**
   - Keep detailed logs of all incidents
   - Document decisions and rationale
   - Archive incident reports for trend analysis

2. **Threat Intelligence**
   - Validate all IoCs independently
   - Check against multiple threat feeds
   - Share findings with industry peers

3. **OT System Protection**
   - Always prioritize safety over availability
   - Implement air-gap verification
   - Document recovery procedures before incidents

4. **Containment Strategy**
   - Balance speed with completeness
   - Preserve evidence for forensics
   - Consider business continuity implications

5. **Detection Improvements**
   - Implement recommended signatures immediately
   - Update IDS/IPS rules
   - Enhance SIEM correlation rules
   - Conduct root cause analysis

## Advanced Usage

### Session Resumption

```python
from claude_agent_sdk import list_sessions, get_session_messages

# Get past incident sessions
sessions = list_sessions()
for session in sessions:
    print(f"Session {session.session_id}: {session.cwd}")

# Resume investigation
await handle_security_incident(
    "Continue investigation into XYZ incident",
    permission_mode="default"
)
```

### Programmatic Integration

```python
async def automated_incident_handler():
    """Automatically handle incidents from SIEM."""

    incidents = fetch_from_siem()  # Your SIEM integration

    for incident in incidents:
        report = await handle_security_incident(
            incident_description=incident['description'],
            incident_context=incident['context'],
            permission_mode="plan"  # Review mode
        )

        send_to_incident_tracker(report)
        notify_soc_team(report)
```

## Customization

### Adding Custom Agents

```python
SECURITY_AGENTS["custom-agent"] = AgentDefinition(
    description="Your custom specialist",
    prompt="Your agent instructions...",
    tools=["Read", "Glob", "Grep", "WebSearch"]
)
```

### Modifying Agent Capabilities

Edit the agent definitions in `soc_multi_agent_team.py`:
- Update the `prompt` field for new instructions
- Modify the `tools` list for different capabilities
- Adjust `description` for clarity

## Incident Classification

The Incident Responder will classify incidents as:

- **Critical**: Immediate containment required (ransomware, data breach, system compromise)
- **High**: Urgent investigation (lateral movement, persistence mechanisms)
- **Medium**: Timely response (vulnerability exploitation, reconnaissance)
- **Low**: Routine monitoring (suspicious but non-critical activity)

## MITRE ATT&CK Alignment

The Threat Intel agent maps incidents to MITRE ATT&CK tactics:
- Reconnaissance
- Resource Development
- Initial Access
- Execution
- Persistence
- Privilege Escalation
- Defense Evasion
- Credential Access
- Discovery
- Lateral Movement
- Collection
- Command and Control
- Exfiltration
- Impact

## Troubleshooting

### Issue: Agent not providing specific analysis
**Solution**: Update the agent's prompt with more specific instructions or examples

### Issue: Missing context in responses
**Solution**: Provide more detailed incident context (file paths, log sources, affected systems)

### Issue: Permission mode blocking actions
**Solution**: Switch to `acceptEdits` mode if you trust the agent recommendations, or use `plan` mode to review first

## Future Enhancements

- Integration with actual SIEM systems (Splunk, ELK)
- Automated threat feed integration
- Malware sandbox integration (VirusTotal, Any.run)
- Real-time IDS alert ingestion
- Automated containment action execution
- Machine learning for anomaly detection
- Integration with incident tracking systems

## Security Considerations

⚠️ **Important**: This system:
- Should be run in a secure, isolated environment
- Requires proper access controls and authentication
- Should log all actions for audit trails
- Must validate threat intelligence independently
- Should follow your incident response procedures
- Requires human review before destructive actions

---

**Version**: 1.0
**Last Updated**: March 2025
**Framework**: Claude Agent SDK
**Model**: Claude Opus 4.6 (adaptive thinking enabled)
