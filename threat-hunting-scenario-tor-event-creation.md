<div align="center">

# 🧅 Scenario Build: Unauthorized TOR Usage

<img width="1774" height="887" alt="image" src="https://github.com/user-attachments/assets/aa37907c-bb04-46dd-91d2-b443043a10bb" />


*The attacker-side playbook behind the [Threat Hunt Report](https://github.com/EihabKK/threat-hunting-scenario-tor-/blob/main/README.md)*

[![Type](https://img.shields.io/badge/Type-Scenario%20Creation-orange?style=flat-square)](#how-i-built-the-scenario)
[![Query Language](https://img.shields.io/badge/Query%20Language-KQL-4479A1?style=flat-square)](#pulling-it-back-out)
[![Table](https://img.shields.io/badge/EDR-Microsoft%20Defender%20XDR-00A4EF?style=flat-square&logo=windowsdefender&logoColor=white)](#where-the-evidence-lands)

</div>

---

Every threat hunt needs a crime scene before you can investigate one. This document is that crime scene: the exact sequence I ran on a test VM to generate realistic Tor usage artifacts, so the detection side of this project (the hunt report) had real logs to query instead of theoretical ones. If you're trying to reproduce the hunt yourself, these are the steps that will put the same IoCs on your own box.

## 🕵️ How I Built the Scenario

**1. Grab the installer.**
Downloaded the portable Tor Browser directly from the official source: `https://www.torproject.org/download/`

**2. Install it quietly.**
Rather than double-clicking through the installer UI, I ran it with the silent flag so it drops onto disk with no visible prompts, the same way a user trying to avoid notice would do it:
```
tor-browser-windows-x86_64-portable-14.0.1.exe /S
```

**3. Launch it.**
Opened the Tor Browser from the folder it extracted to on the desktop.

**4. Actually use it.**
A browser that installs but never connects won't generate much worth hunting for, so I connected to the Tor network and browsed around for a bit. A couple of onion addresses I used at the time of writing:

> ⚠️ **Heads up:** onion addresses rotate constantly, so these specific links may be dead by the time you read this. That's fine, what matters for log generation is connecting to Tor and browsing *something*, not these exact sites.

- Dread Forum: `dreadytofatroptsdj6io7l3xptbet6onoyno2yv7jicoxknyazubrad.onion`
- Dark Markets board: `dreadytofatroptsdj6io7l3xptbet6onoyno2yv7jicoxknyazubrad.onion/d/DarkNetMarkets`
- Elysium Market: `elysiumutkwscnmdohj23gkcyp3ebrf4iio3sngc5tvcgyfp4nqqmwad.top/login`

**5. Leave a paper trail.**
Created a file on the desktop called `tor-shopping-list.txt` with a few fake illicit items inside, standing in for the kind of incriminating artifact a real investigation might stumble onto.

**6. Try to clean up.**
Deleted the file. Deletion still shows up in `DeviceFileEvents`, which is exactly the point, it tests whether the hunt can catch a user who tried to cover their tracks after the fact.

---

## 🗂️ Where the Evidence Lands

Three Defender tables cover the full lifecycle of this activity, from download to deletion:

| Table | What it catches here |
|---|---|
| [`DeviceFileEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table) | The installer landing on disk, the shopping list being created, and later deleted |
| [`DeviceProcessEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) | The silent install command, plus the Tor Browser and its background service actually starting |
| [`DeviceNetworkEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table) | `tor.exe` and `firefox.exe` making outbound connections on Tor's known ports: `9001, 9030, 9040, 9050, 9051, 9150` |

---

## 🔎 Pulling It Back Out

These are the queries I used to go back and confirm each step actually left a trace. Each one targets a different moment in the sequence above.

<details>
<summary><strong>▶ Did the installer get downloaded?</strong></summary>

Looks for any file event where the filename starts with "tor", catching the installer the moment it hits disk.

```kql
DeviceFileEvents
| where FileName startswith "tor"
```

</details>

<details>
<summary><strong>▶ Was it installed silently?</strong></summary>

Checks process command lines for the exact silent-install invocation. (Note the double space before `/S` in the raw log, that's not a typo, it's just how the command line was captured.)

```kql
DeviceProcessEvents
| where ProcessCommandLine contains "tor-browser-windows-x86_64-portable-14.0.1.exe  /S"
| project Timestamp, DeviceName, ActionType, FileName, ProcessCommandLine
```

</details>

<details>
<summary><strong>▶ Is Tor actually sitting on disk?</strong></summary>

Confirms the Tor Browser's executables exist on the filesystem, not just that an installer ran.

```kql
DeviceFileEvents
| where FileName has_any ("tor.exe", "firefox.exe")
| project  Timestamp, DeviceName, RequestAccountName, ActionType, InitiatingProcessCommandLine
```

</details>

<details>
<summary><strong>▶ Did someone open it?</strong></summary>

Catches the moment Tor Browser or its background service actually launches as a process.

```kql
DeviceProcessEvents
| where ProcessCommandLine has_any("tor.exe","firefox.exe")
| project  Timestamp, DeviceName, AccountName, ActionType, ProcessCommandLine
```

</details>

<details>
<summary><strong>▶ Did it connect to the Tor network?</strong></summary>

The real proof of use: `tor.exe` or `firefox.exe` talking out over one of Tor's standard ports.

```kql
DeviceNetworkEvents
| where InitiatingProcessFileName in~ ("tor.exe", "firefox.exe")
| where RemotePort in (9001, 9030, 9040, 9050, 9051, 9150)
| project Timestamp, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, RemoteIP, RemotePort, RemoteUrl
| order by Timestamp desc
```

</details>

<details>
<summary><strong>▶ What happened to the shopping list?</strong></summary>

Tracks the file through its whole life, created, modified, or deleted.

```kql
DeviceFileEvents
| where FileName contains "shopping-list.txt"
```

</details>

---

<div align="center">

**Author:** Eihab Khan · [LinkedIn](https://www.linkedin.com/in/eihabkk/)
**Written:** December 13, 2026 · **v1.0**, initial draft

*End of document*

</div>
