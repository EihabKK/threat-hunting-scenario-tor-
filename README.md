<div align="center">

# 🧅 Threat Hunting Project: Unauthorized TOR Usage


A simulated insider-threat scenario, paired with the threat hunt that followed: detecting unauthorized installation and use of Tor Browser on a Windows endpoint with Microsoft Defender for Endpoint.

[![Platform](https://img.shields.io/badge/Platform-Microsoft%20Azure-0078D4?style=flat-square&logo=microsoftazure&logoColor=white)](#platforms-and-languages-leveraged)
[![EDR](https://img.shields.io/badge/EDR-Microsoft%20Defender%20for%20Endpoint-00A4EF?style=flat-square&logo=windowsdefender&logoColor=white)](#platforms-and-languages-leveraged)
[![Query Language](https://img.shields.io/badge/Query%20Language-KQL-4479A1?style=flat-square)](#platforms-and-languages-leveraged)
[![Status](https://img.shields.io/badge/Status-Resolved-success?style=flat-square)](#response-taken)

</div>

---

## What this project is

This repo covers both sides of a single threat scenario:

- **I built it.** A step-by-step simulation of an employee installing and using Tor Browser to bypass network controls, designed specifically to generate realistic logs and IOCs in Defender.
- **Then I hunted it.** Using only the logs that scenario produced, I ran a threat hunt from scratch, file events → process events → network events, to confirm Tor usage, trace the full timeline, and recommend a response.

## Platforms and Languages Leveraged

| Component | Detail |
|---|---|
| 🖥️ Environment | Windows 11 Virtual Machines (Microsoft Azure) |
| 🛡️ EDR Platform | Microsoft Defender for Endpoint |
| 🔎 Query Language | Kusto Query Language (KQL) |
| 🧅 Application in Scope | Tor Browser |

## The Scenario, in Brief

Management suspected employees were using Tor to bypass network security controls, based on unusual encrypted traffic patterns and an anonymous tip. The goal: confirm or rule out Tor usage, reconstruct what happened, and recommend next steps.

**Outcome:** Tor usage was confirmed on one endpoint. The host was isolated and the user's manager was notified.

## Read the Full Write-Ups

| Document | What's in it |
|---|---|
| [🕵️ Scenario Build](threat-hunting-scenario-tor-event-creation.md) | The exact steps I ran to generate the Tor installation, usage, and cleanup activity this hunt is based on |
| [🔍 Threat Hunt Report](tor-threat-hunt-report.md) | The full investigation: queries, findings, timeline, and the response taken |

## Skills Demonstrated

- Threat hunting with KQL across file, process, and network event tables
- Recognizing Tor-specific indicators (silent install flags, known relay ports, SOCKS proxy behavior)
- Building a reproducible attacker scenario for detection testing
- Incident timeline reconstruction and reporting

---

<div align="center">

**Author:** Eihab Khan · [LinkedIn](https://www.linkedin.com/in/eihabkk/)

</div>
