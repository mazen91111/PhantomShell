# 👻 PhantomShell — Process Injection Research Framework

```
  ╔═══════════════════════════════════════════════════════════╗
  ║         PhantomShell — Process Injection Framework         ║
  ║      [ hollow | apc | thread | dll ]  + EDR Analysis       ║
  ║   Author: mazen91111 (parasite911)  ·  Red Team Research   ║
  ╚═══════════════════════════════════════════════════════════╝
```

> **Advanced Windows process injection research framework.**  
> Implements 4 injection techniques with built-in EDR evasion analysis.  
> Maps every technique to **MITRE ATT&CK** and explains exactly which **kernel hooks** are triggered.

---

## ⚙️ Injection Techniques

| Method | MITRE ID | Stealth Score | Description |
|---|---|---|---|
| `hollow` | T1055.012 | 60/100 | Process Hollowing — unmaps legit image, writes payload |
| `apc` | T1055.004 | 70/100 | APC Queue Injection — runs in alertable thread context |
| `thread` | T1055.003 | 75/100 | Thread Hijacking — redirects RIP/EIP of existing thread |
| `dll` | T1055.001 | 30/100 | Classic DLL Injection via CreateRemoteThread |

---

## 🧠 EDR Evasion Analysis Engine

For each technique, PhantomShell reports:
- **Suspicious API calls** that trigger EDR user-mode hooks
- **Kernel callbacks** hit (PsSetCreateProcessNotifyRoutine, etc.)
- **Detection indicators** (VAD anomalies, PEB mismatches)
- **Evasion recommendations** (indirect syscalls, PEB patching, etc.)

---

## 🚀 Installation

```bash
git clone https://github.com/mazen91111/PhantomShell.git
cd PhantomShell
pip install -r requirements.txt
```

> ⚠️ Requires **Windows** and **administrator privileges** for live injection.

---

## 🧪 Usage

```bash
# Show all techniques with MITRE IDs and stealth scores
python phantomshell.py -m hollow --list-methods

# EDR analysis report for APC injection
python phantomshell.py -m apc --edr-report

# Simulate thread hijacking against notepad.exe
python phantomshell.py -m thread --target notepad.exe

# Full simulation with payload + EDR report
python phantomshell.py -m hollow --target explorer.exe --payload payload.bin --edr-report

# Live injection (requires admin)
python phantomshell.py -m dll --target notepad.exe --payload shell.bin --live
```

---

## 📸 EDR Analysis Output

```
══════════════════════════════════════════════════════════════════════
  EDR EVASION ANALYSIS  ─  APC Queue Injection (T1055.004)
══════════════════════════════════════════════════════════════════════
  MITRE ATT&CK ID  : T1055.004
  Stealth Score    : [██████████████░░░░░░] 70/100

  ─── Suspicious API Calls ───
    • VirtualAllocEx
    • WriteProcessMemory
    • QueueUserAPC
    • NtQueueApcThread

  ─── EDR Kernel Hooks Triggered ───
    ⚡ NtQueueApcThread
    ⚡ NtAlertResumeThread
    ⚡ PsSetCreateThreadNotifyRoutine

  ─── Research Notes & Evasion Tips ───
    → Payload executes in context of target thread (more legitimate)
    → Requires alertable thread (WaitForSingleObjectEx / SleepEx)
    → Less scrutinized by some EDRs vs CreateRemoteThread
    → Mitigation: Use NtQueueApcThread directly via syscall stub
══════════════════════════════════════════════════════════════════════
```

---

## 🎯 Research Areas Covered

- **Windows Internals**: PEB, TEB, VAD, EPROCESS structures  
- **Kernel Callbacks**: Process/Thread/Image notify routines  
- **EDR Hooking**: NTDLL user-mode hook architecture  
- **MITRE ATT&CK**: Full technique mapping with detection guidance  
- **Evasion Concepts**: Indirect syscalls, PEB patching, thread context manipulation  

---

## 👤 Author

**Mazen Obed** — [@mazen91111](https://github.com/mazen91111)  
*Malware Development | Red Team | Windows Internals*

---

## ⚠️ Disclaimer

> **For authorized security research and education ONLY.**  
> Use only on systems you own or have explicit written permission to test.  
> The author bears no responsibility for misuse.

---

## 📄 License

MIT License

