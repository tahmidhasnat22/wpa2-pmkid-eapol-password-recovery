# Offline WPA2 Password Recovery via PMKID and EAPOL 4-Way Handshake Capture Using Hashcat on Kali Linux

An individual ethical hacking assignment: using the PMKID/EAPOL capture technique against a real WPA2-PSK home router, then recovering the password offline with Hashcat and a custom, context-built wordlist. Domain: Wireless Network Security Testing, Password Attack and Authentication Testing.

> **Project type:** Individual assignment, module **CT080-3-2 Ethical Hacking and Incident Response**, Asia Pacific University of Technology & Innovation (APU), Malaysia, BSc (Hons) Computer Science (Cyber Security). Assigned Week 3, completed Sunday 1 November 2026.
>
> **Authorisation and scope:** All testing in this report was carried out against **my own home Wi-Fi router**, from a Kali Linux VM I control. No other person's network, device or data was touched at any point.
>
> **Redaction notice:** This write-up documents a real, working attack against a live home network. Before publishing, I removed the real network name (SSID), the router's real MAC address (BSSID), the recovered password, and the personal details (a name and a place name) that were used to build the wordlist, from both the screenshots and the text below. Every screenshot that originally showed one of these has been blacked out at that spot; nothing else in the images was changed. The real Wi-Fi password was changed after this report was written.

---

## 1. Why this topic

Most Wi-Fi in Malaysia, from homes to cafes and hotels, still runs WPA2-Personal, and the PMKID technique is one of the first things a wireless penetration tester tries against it. It needs no deauthentication of a connected client: an attacker can request the data directly from the access point. The weakness was first published by Jens Steube (lead developer of Hashcat) in August 2018, while investigating WPA3; he found that the same RSN IE field used for fast roaming could also be abused on ordinary WPA2 networks.

I chose it because it is more modern than the classic "deauth and capture a handshake" approach, needs no deauthentication packets, and could be fully tested end-to-end on hardware and a network I own.

**Honest result up front:** the capture did not contain a PMKID value. It contained three full EAPOL 4-way handshake pairs instead, and the password was recovered from those. Hashcat's mode 22000 cracks both formats the same way, so the attack chain still worked — but the title and conclusion describe the real outcome (PMKID **and** EAPOL handshake capture), not a pure PMKID attack that did not happen.

## 2. Realistic attack scenario

To give the attack real-world context, I framed it around a small boutique cafe-hotel in a tourist area, offering free guest Wi-Fi that the owner set up years ago and never touched again: a short, guessable password, under the common assumption that an attacker would need to repeatedly kick guests off the network to capture anything useful.

PMKID breaks exactly that assumption. An attacker does not need to disconnect anyone — they can sit nearby with a small USB adapter, quietly capture what the access point hands out as part of its normal operation, and leave. The real cracking happens later, offline. If the password is weak, as modelled here, the attacker ends up on the same network as every guest device, staff laptop and potentially any point-of-sale terminal. This is also why the report targets a real consumer router rather than a lab-built virtual access point.

## 3. How the technique works

WPA2 key creation happens in two stages, and separating them matters for the attack:

| Stage | What happens |
|---|---|
| 1. Pairwise Master Key (PMK) | `PMK = PBKDF2(password, SSID, 4096 rounds, HMAC-SHA1)` — only the password and network name, no handshake needed yet |
| 2. Pairwise Transient Key (PTK) | On connection, the AP sends a random ANONCE, the client replies with its own SNONCE, and both feed the PMK, ANONCE, SNONCE and both MAC addresses into a PRF (built on HMAC-SHA1) |

The ANONCE, SNONCE and MAC addresses are sent in plain view as part of the handshake, and the SSID is already public — so the only unknown in the whole chain is the password, used only in stage one. That is what makes offline cracking possible. The **PMKID** is a small extra hash many routers include in the very first message of this exchange, originally a shortcut for fast roaming between access points; the AP sends it as soon as a device starts to associate, so no client needs to be present or reconnecting.

**Tools used:**

| Tool | Role |
|---|---|
| `airmon-ng` / `airodump-ng` (aircrack-ng suite) | Monitor mode, passive reconnaissance: lists nearby APs, signal, channel, encryption |
| `hcxdumptool` | Actively requests and captures PMKID / EAPOL frames from one target AP (restricted with a compiled BPF filter) |
| `hcxpcapngtool` | Converts the raw `.pcapng` capture into Hashcat's `.22000` format |
| `hashcat` (mode 22000) | Cracks both PMKID and handshake hashes the same way — a guess-and-compare process against a wordlist, not a decryption |

In short: this is a guessing attack, not a break in WPA2's cryptography. A weak, predictable password is the real vulnerability.

## 4. Step-by-step attack demonstration

All work below was carried out on my own Kali Linux VM (VMware Workstation), targeting my own home router. Every terminal screenshot shows my own Kali username in the prompt, as the assignment required.

### 4.1 Lab and hardware setup

Monitor mode and packet injection are not supported by most laptop Wi-Fi cards or a VM's default adapter, so I used a USB adapter built on the Ralink RT5572 chipset (Kali's `rt2800usb` driver), passed through from the host into the VMware VM.

![lsusb before USB passthrough — adapter not yet visible](lsusb-before-passthrough.jpg)
![VMware New USB Device Detected — Ralink RT5572](vmware-usb-device-detected.jpg)
![VMware Removable Devices — adapter now available to the VM](vmware-removable-devices.jpg)

### 4.2 Footprinting and reconnaissance

`airmon-ng check kill` stopped interfering background processes, and `airmon-ng start wlan0` enabled monitor mode. A broad `airodump-ng` scan listed every nearby access point with BSSID, signal strength, channel and encryption — purely passive listening, no active interaction with any network.

![Broad airodump-ng scan — nearby networks, target row redacted](broad-scan-ch13.jpg)
![Extended scan — target identified: WPA2-PSK, strong signal](extended-scan-target-found.jpg)

### 4.3 Targeted scanning

`airodump-ng` was then locked onto the target BSSID and channel only. The targeted scan is the main evidence for this stage: a strong signal, over a thousand beacon frames, hundreds of data packets, and ten connected client devices.

![Targeted scan locked onto the target network only](targeted-scan-locked.jpg)

### 4.4 Vulnerability identification — PMKID capture setup

`hcxtools` was installed, providing `hcxdumptool` (capture) and `hcxpcapngtool` (conversion). I checked `hcxdumptool -h` first since newer releases had renamed some flags from what older tutorials show.

![Installing hcxtools](installing-hcxtools.jpg)
![hcxdumptool help output, confirming the correct flags](hcxdumptool-help.jpg)

### 4.5 Exploitation — capturing the handshake data

A BPF filter restricted every capture to the target BSSID only, so no other nearby network was touched.

![Compiling a BPF filter restricted to the target BSSID, then running hcxdumptool](compiling-bpf-filter.jpg)
![hcxdumptool running with real-time EA123P status columns](hcxdumptool-realtime-capture.jpg)
![Capture file written successfully (107,284 bytes)](capture-file-written.jpg)

### 4.6 Exploitation — converting and cracking

The raw `.pcapng` capture is not directly usable by Hashcat, so it was converted to the `.22000` format:

![hcxpcapngtool conversion summary](hcxpcapngtool-conversion-summary.jpg)

No PMKID value came out of the conversion — but **3 full EAPOL handshake pairs** did, and those are crackable with the same Hashcat mode. The first cracking attempt failed immediately: the VM has no GPU, so there was no OpenCL/CUDA device at all.

![First hashcat attempt failing — no GPU in the VM](hashcat-first-attempt-no-gpu.jpg)

Installing a CPU-based OpenCL runtime fixed this, though the first real test ran at only a few hundred H/s against a tiny test wordlist (too small to use the device's full parallel capacity).

![Second attempt after installing the CPU OpenCL runtime](hashcat-cpu-opencl-runtime.jpg)
![Quick test exhausted — wordlist too small for full parallelism](hashcat-quicktest-exhausted.jpg)
![Checking the VM's allocated CPU cores and RAM](vm-cpu-cores.jpg)

Once a properly large wordlist was used, the rate settled consistently at roughly **14,000 H/s** — the number that should actually be trusted as this hardware's real cracking speed. At that rate, the full `rockyou.txt` list (14.3 million candidates) would take about 17 minutes, not the many hours I first assumed.

![Extracting the rockyou.txt wordlist](rockyou-wordlist-extract.jpg)

### 4.6.1 Why a custom wordlist, not rockyou.txt

The real reason to move away from `rockyou.txt` was **relevance, not speed**: it is a list of real leaked passwords, unlikely to contain a personal, made-up combination specific to my own address. So I reasoned about the password the way an attacker doing light OSINT on a target would — thinking about who set it and what they would realistically pick:

- A common, friendly **greeting word** people use for a Wi-Fi password shared with guests or family.
- **[REDACTED — the property owner's first name]**, since people very often build passwords around a name they already know well.
- A **3-digit access-code habit** I had actually noticed the owner use elsewhere (door and gate codes).
- **[REDACTED — the name of the residence]**, since people also commonly build passwords from the name of where they live.

None of this was a lucky guess — it came from paying attention to small, human habits around the password (a name, a greeting word, a place name, and a digit-length habit already seen elsewhere), then building a targeted wordlist around those guesses instead of trying everything blindly.

![Python script generating every 1–4 word combination with capitalisation, separators and digit patterns — 4,301,579 candidates](python-wordlist-script.jpg)
![Starting the hashcat attack against the 4.3-million-candidate wordlist](hashcat-dictionary-cache-building.jpg)

Two earlier, smaller targeted wordlists (21,600 and 25,200 candidates, built from a narrower guess list) were exhausted first with no match, before the full combinatorial wordlist above was built and run.

Hashcat's own estimate showed the full run would finish in under five minutes.

![Hashcat progress — 11% in](hashcat-progress-11pct.jpg)
![Hashcat progress — 34% in](hashcat-progress-34pct.jpg)
![Hashcat progress — 72% in, two status snapshots](hashcat-progress-72pct.jpg)

Hashcat reported **Status: Cracked**, recovering all 3 captured EAPOL digests with the same password — confirming the result was consistent, not a fluke. Total run time: **3 minutes 53 seconds**. The recovered password matched the weak pattern from the Section 2 scenario: a common English word followed by a short, guessable digit sequence.

![Hashcat Status: Cracked — 3/3 digests recovered, password and target BSSID/SSID redacted](hashcat-cracked-full.jpg)

### 4.7 Impact verification — confirming real network access

Recovering a password offline only proves the hash was correctly guessed; it does not prove the password grants real network access. To check this, the recovered password was used to connect a device to the target network directly, confirming a successful association and a DHCP-issued IP address. A single harmless, outbound-only action was then carried out — pinging a public DNS server (8.8.8.8) — to confirm genuine, usable access, with nothing else touched on the network.

![Connecting with the recovered password (network name and password redacted)](windows-wifi-connect.jpg)
![Connection details — WPA2-Personal, DHCP IP address (SSID and device MAC redacted)](windows-wifi-connection-details.jpg)
![Harmless outbound test: ping 8.8.8.8 — 4/4 received, 0% loss](ping-test-8888.jpg)

## 5. Critical analysis

The attack proved genuinely practical, not just a theoretical weakness. The whole process, from monitor mode to the final password, took well under an hour, and never required a client device to be forcibly disconnected — no deauthentication frames were sent. That said, no network performance measurements were taken during the capture, so this only confirms the absence of forced disconnections, not a fully verified zero-disruption outcome.

It was not a one-command exercise: this router did not hand over a PMKID value, only EAPOL handshake pairs (PMKID support clearly varies between routers), and running inside a VM with no GPU meant installing a CPU-only OpenCL runtime, with speed staying around 14,000 H/s — far below a dedicated GPU.

The main lesson: the technique is fast and quiet, but its success depends almost entirely on how guessable the password is. A custom wordlist of 4.3 million targeted guesses cracked a weak password in under four minutes; against a long, random password, the same tools would be useless. **Extraction is the easy part — security comes down to password strength.**

## 6. Countermeasures and mitigation

Each recommendation ties directly back to the specific weakness exploited above, rather than generic wireless advice.

| Countermeasure | Why it matters here |
|---|---|
| **Use a long, random passphrase** | The single most effective fix, directly proven by this report — the attack only succeeded because the real password was short and followed a common word-plus-digits pattern |
| **Migrate to WPA3 where possible** | WPA3-Personal replaces the WPA2 handshake/PMKID mechanism with SAE, designed to resist offline dictionary attacks; one neighbouring network found during reconnaissance was already running WPA3-SAE |
| **Disable PMKID / fast roaming when not needed** | Some router firmware allows this to be turned off for a single-router setup, removing one of the two paths an attacker can use |
| **Keep router firmware updated** | Firmware updates occasionally patch how PMKID and handshake data are exposed |
| **Separate guest and internal networks** | In the retail/hospitality scenario, guest Wi-Fi should sit on its own VLAN or guest SSID with client isolation, away from staff systems and payment infrastructure |
| **Monitor for unusual wireless activity** | Basic wireless intrusion detection, or simply checking router logs for unusual association attempts |

Applied together: a strong passphrase and WPA3 stop the attack outright at the cracking stage; disabling unused roaming and keeping firmware current reduces what is exposed; segmentation and monitoring limit damage even if a password is compromised.

## 7. Conclusion

This report set out to test the PMKID attack against my own home router. The capture did not contain a PMKID value, but it did contain three valid EAPOL handshake pairs, just as crackable using Hashcat mode 22000. Using a small, targeted wordlist built from specific, reasoned-about personal guesses — rather than a generic leaked-password list — the password was recovered offline in under four minutes, confirming that security here depended almost entirely on how guessable the password was, not any flaw in WPA2's cryptography. Because the final result came from a captured handshake rather than a PMKID value, the title and conclusion describe the outcome honestly, as a recovery via PMKID **and** EAPOL handshake capture, not a pure PMKID attack.

## 8. Skills practised

`Wireless network security testing` · `802.11 monitor mode and packet capture (aircrack-ng, hcxtools)` · `WPA2 4-way handshake and PMKID internals` · `Offline password cracking with Hashcat (mode 22000)` · `Targeted wordlist construction / lightweight OSINT reasoning` · `Python scripting (itertools) for candidate generation` · `VMware USB passthrough and Linux driver troubleshooting` · `Technical report writing and responsible disclosure of methodology`

## 9. References

Aircrack-ng (n.d.) *airodump-ng* and *Aircrack-ng suite* documentation. Hashcat (n.d.) *Hashcat advanced password recovery*. ZerBea (n.d.) *hcxtools* and *hcxdumptool*, GitHub. Steube, J. (2018) *New attack on WPA/WPA2 using PMKID*, Hashcat Forum. IEEE (2020) *IEEE Standard for Information Technology — Telecommunications and Information Exchange Between Systems — Local and Metropolitan Area Networks — Specific Requirements, Part 11: Wireless LAN MAC and PHY Specifications* (IEEE Std 802.11-2020).

---

*Individual academic assignment. All testing was carried out against a network and hardware I own; no other person's device, account or data was accessed. Screenshots have been redacted to remove the real network name, router MAC address, recovered password and personal details used in the wordlist.*
