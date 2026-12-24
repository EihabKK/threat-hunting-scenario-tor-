<div align="center">

# 🧅 Threat Hunt Report: Unauthorized TOR Usage

### Official Internship [Cyber Range](http://joshmadakor.tech/cyber-range) Project

<img width="380" src="https://github.com/user-attachments/assets/44bac428-01bb-4fe9-9d85-96cba7698bee" alt="Tor Logo with the onion and a crosshair on it"/>

[![Platform](https://img.shields.io/badge/Platform-Microsoft%20Azure-0078D4?style=flat-square&logo=microsoftazure&logoColor=white)](#platforms-and-languages-leveraged)
[![EDR](https://img.shields.io/badge/EDR-Microsoft%20Defender%20for%20Endpoint-00A4EF?style=flat-square&logo=windowsdefender&logoColor=white)](#platforms-and-languages-leveraged)
[![Query Language](https://img.shields.io/badge/Query%20Language-KQL-4479A1?style=flat-square)](#platforms-and-languages-leveraged)
[![Status](https://img.shields.io/badge/Status-Resolved-success?style=flat-square)](#response-taken)

**📄 Related:** [Scenario Creation](https://github.com/EihabKK/threat-hunting-scenario-tor-/blob/main/threat-hunting-scenario-tor-event-creation.md)

</div>

<br>

## 📑 Table of Contents

- [Platforms and Languages Leveraged](#platforms-and-languages-leveraged)
- [Scenario](#-scenario)
- [Steps Taken](#-steps-taken)
- [Timeline of Events](#-timeline-of-events)
- [Summary](#-summary)
- [Response Taken](#-response-taken)

---

## Platforms and Languages Leveraged

| Component | Detail |
|---|---|
| 🖥️ Environment | Windows 11 Virtual Machines (Microsoft Azure) |
| 🛡️ EDR Platform | Microsoft Defender for Endpoint |
| 🔎 Query Language | Kusto Query Language (KQL) |
| 🧅 Application in Scope | Tor Browser |

---

## 🎯 Scenario

I was asked to look into a report that some employees might be using Tor to get around our network security controls. The trigger was a mix of unusual encrypted traffic patterns in the network logs, connections to known Tor entry nodes, and an anonymous tip that employees had been discussing ways to reach restricted sites during work hours. My job was to confirm whether Tor was actually in use, trace what happened if it was, and flag it to management.

### 🗺️ High-Level TOR-Related IoC Discovery Plan

Before digging in, I laid out a simple plan for where Tor activity would most likely leave a trace:

| Step | Table | Objective |
|---|---|---|
| 1 | `DeviceFileEvents` | Check for any `tor(.exe)` or `firefox(.exe)` file events |
| 2 | `DeviceProcessEvents` | Check for any signs of installation or usage |
| 3 | `DeviceNetworkEvents` | Check for any signs of outgoing connections over known TOR ports |

---

## 🔍 Steps Taken

### 1️⃣ Searched the `DeviceFileEvents` Table

I started broad: a search for any file event containing the string "tor". That turned up a device named "ekvm" where a user had downloaded a Tor installer, which then spawned a batch of Tor-related files on the desktop. One file stood out immediately, a text file called `tor-shopping-list.txt`, created at `2026-07-11T08:18:54.9073293Z`. That filename alone was enough to tell me this wasn't an accidental download.

<details>
<summary><strong>▶ Query used to locate events</strong></summary>

```kql
DeviceFileEvents
|where DeviceName == "ekvm"
| where FileName has_any ("tor")
| order by Timestamp desc    
| project Timestamp, DeviceName, ActionType, FileName, SHA256, InitiatingProcessAccountName
```

</details>

<img width="1752" height="805" alt="image" src="https://github.com/user-attachments/assets/a023ac3a-97cc-4fb9-8e13-3868ae958c40" />

---

### 2️⃣ Searched the `DeviceProcessEvents` Table

With a file hit confirmed, the next question was whether that installer was ever actually run. I searched process events for the installer's filename and found my answer: at `2026-07-11T08:12:07.8552813Z`, the "ekvm" device executed `tor-browser-windows-x86_64-portable-15.0.17.exe /S` straight from the Downloads folder. The `/S` flag is a silent install switch, meaning the user deliberately avoided the usual installer prompts, not something that happens by accident.

<details>
<summary><strong>▶ Query used to locate event</strong></summary>

```kql
DeviceProcessEvents
| where DeviceName == "ekvm"
|where ProcessCommandLine contains "tor-browser-windows-x86_64-portable-15.0.17.exe"
| project Timestamp, DeviceName, ActionType, AccountName, SHA256, ProcessCommandLine
```

</details>

<img width="1763" height="618" alt="image" src="https://github.com/user-attachments/assets/8567e676-be06-41d7-a589-e55cc6ecac3f" />

---

### 3️⃣ Searched the `DeviceProcessEvents` Table for TOR Browser Execution

Installing Tor and actually opening it are two different things, so I checked for that next. The logs confirmed the browser was launched at `2026-07-11T08:12:43.7777455Z`, with `firefox.exe` (the process Tor Browser runs under) and `tor.exe` both spawning shortly after. That's the clearest signal yet: not just downloaded, but opened and running.

<details>
<summary><strong>▶ Query used to locate events</strong></summary>

```kql
DeviceProcessEvents
| where DeviceName == "ekvm"
| where FileName has_any ("tor.exe","firefox.exe","tor-browser.exe","start-tor-browser.exe","torbrowser.exe","tor-browser-windows-x86_64-*.exe","tor-browser-windows-i686-*.exe","tor-browser-windows-x86_64-portable-*.exe","firefox.real.exe","plugin-container.exe")
| project Timestamp, DeviceName, ActionType, AccountName, SHA256,FolderPath, ProcessCommandLine
| order by Timestamp desc
```

</details>

<img width="1737" height="796" alt="image" src="https://github.com/user-attachments/assets/763e26bf-61b1-41f7-b01b-a17cacddaf99" />

---

### 4️⃣ Searched the `DeviceNetworkEvents` Table for TOR Network Connections

The last piece was proving the browser actually connected to the Tor network, not just opened and sat idle. I filtered network events down to the ports Tor is known to use. At `2026-07-11T08:12:54.0719267Z`, "ekvm" successfully connected to `141.105.130.172` over port `9001`, initiated by `tor.exe` running from `C:\Users\ekvm\Desktop\Tor Browser\Browser\TorBrowser\Tor\tor.exe`. That confirms the installation wasn't just present on disk, it was actively talking to a real Tor relay.

<details>
<summary><strong>▶ Query used to locate events</strong></summary>

```kql
DeviceNetworkEvents
|where DeviceName == "ekvm" 
|where InitiatingProcessAccountName != "system"
| where RemotePort in (80,443,9001,9030,9040,9050,9051,9150)
| where InitiatingProcessFileName has_any ("tor.exe", "firefox.exe")
| project Timestamp, DeviceName, ActionType, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName, InitiatingProcessAccountName, InitiatingProcessFolderPath
|order by Timestamp desc 
```

</details>

<img width="1783" height="792" alt="image" src="https://github.com/user-attachments/assets/c41a37c1-2bc4-4920-b625-8f9e05e0c5e3" />

---

## 🕒 Timeline of Events

Putting the four queries together, here's how the activity played out from download to Tor browsing:

### 1. TOR Installer Download
**Timestamp:** `2026-07-11T04:10:25Z – 2026-07-11T04:10:30Z`
The user **ekvm** saved a file named **tor-browser-windows-x86_64-portable-15.0.17.exe** to their system.
**Action:** File creation / rename detected.
**File Path:** `C:\Users\ekvm\Downloads\tor-browser-windows-x86_64-portable-15.0.17.exe`

---

### 2. Silent TOR Installation
**Timestamp:** `2026-07-11T04:12:07Z`
**ekvm** ran the installer with the silent-install flag, so the Tor Browser installed in the background with no visible setup window.
**Action:** Process creation detected.
**Command:** `tor-browser-windows-x86_64-portable-15.0.17.exe /S`
**File Path:** `C:\Users\ekvm\Downloads\tor-browser-windows-x86_64-portable-15.0.17.exe`

---

### 3. TOR Browser Execution
**Timestamp:** `2026-07-11T04:12:43Z`
**ekvm** opened the Tor Browser. `firefox.exe` and `tor.exe` both spawned right after, confirming the launch actually succeeded rather than failing silently.
**Action:** Process creation of Tor Browser-related executables detected.
**File Path:** `C:\Users\EKVM\Desktop\Tor Browser\Browser\tor.exe`

---

### 4. Initial TOR Network Connection
**Timestamp:** `2026-07-11T04:12:50Z`
`tor.exe` reached out and connected to **178.239.17.187:9001**, the first confirmed contact with the Tor network.
**Action:** Connection success.
**Process:** `tor.exe`
**File Path:** `C:\Users\EKVM\Desktop\Tor Browser\Browser\tor.exe`

---

### 5. Additional TOR Relay Connections
**Timestamps:**
- **2026-07-11T04:12:51Z** – Connected to a remote relay over **port 9001**
- **2026-07-11T04:12:54Z** – Connected to **136.243.92.194:9001**
- **2026-07-11T04:12:54Z** – Connected to **141.105.130.172:9001**
- **2026-07-11T04:13:03Z** – Local connection to **127.0.0.1:9150**

A handful of relay connections followed in quick succession, along with a local connection on port 9150, which is the SOCKS proxy Tor Browser routes traffic through internally. This is normal behavior once Tor is actively running and browsing.
**Action:** Multiple successful connections detected.

---

### 6. TOR Shopping List Creation
**Timestamp:** `2026-07-11T04:18:54Z`
**ekvm** created a file named **tor shopping list.txt** on the desktop, after the browsing session was already underway.
**Action:** File creation detected.
**File Path:** `C:\Users\EKVM\Desktop\tor shopping list.txt`

---

## 📋 Summary

On July 11, 2026, the user account **ekvm** downloaded a portable Tor Browser installer and ran it with a silent-install flag, a deliberate choice that avoids the normal install prompts and makes the activity less visible. Once installed, the browser opened a local SOCKS proxy on `127.0.0.1:9150` and connected out to three separate Tor relay nodes (`178.239.17.187`, `136.243.92.194`, `141.105.130.172`) over port 9001, successfully routing traffic through the Tor network. The user then browsed for a while before creating a file named `tor shopping list.txt` directly on the desktop. Taken together, the installer method, the silent flag, and the file left behind point to intentional use rather than an accidental download.

**My recommendation:** isolate the host, pull the `tor shopping list.txt` file for content review, and put an application control policy in place that blocks execution from user-writable folders like Desktop and Downloads, since that's exactly where this installer ran from.

---

## ✅ Response Taken

**TOR usage was confirmed on endpoint EKVM.** The device was isolated, and the user's direct manager was notified.

---

<div align="center">

*End of Report*

</div>
