# 🛡️ Online Gambling Malware YARA Ruleset

This repository contains a **high-confidence YARA ruleset** designed to detect **online gambling (slot / gacor) malware**, **SEO spam**, **PHP webshells**, and **loader backdoors** commonly found in compromised **WordPress**, **OJS**, and shared-hosting environments.

The rules are based on **real-world incident response cases** and are intended strictly for **defensive security use**.

---

## 🎯 What This Detects

### ✅ Gambling / Slot Malware
- Indonesian gambling keywords (`slot gacor`, `rtp`, `maxwin`, `judi online`)
- SEO spam injections and cloaked pages
- Redirect and affiliate abuse pages

### ✅ PHP Webshells & Backdoors
- Obfuscated PHP payloads
- `eval`, `base64_decode`, `gzinflate`, `assert`, `shell_exec`
- Webshell families targeting WordPress & others

### ✅ Malware Loaders
- Secondary payload loaders / droppers
- Hidden execution logic
- Persistence helpers

### ✅ Socket-Based Backdoors
- GSocket and raw socket usage
- C2 tunneling via PHP
- Firewall / WAF egress bypass techniques

---

## 📁 Repository Structure

```text
gacor_yara_rules/
├── gacor_keyword.yara          # Gambling & SEO spam detection
├── gacor_webshell.yara         # Obfuscated PHP webshells
├── gacor_loader.yara           # Malware loaders / droppers
├── gacor_gsocket.yara          # GSocket / raw socket backdoors
└── README.md

## Requirements

- YARA ≥ 4.x
- Linux / macOS / WSL recommended

Install YARA on Kali Linux:

```bash
sudo apt update
sudo apt install yara

## Usage
```bash
yara -r *.yar <samples>
yara -r -s <rule>.yar <samples> #with which rule hits


