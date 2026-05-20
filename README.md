# Android Root Detection Bypass  
## Dynamic Techniques with Frida, Objection & Medusa

> Mobile Application Security Laboratory  
> Analyst: Omar Haouani  
> Target APK: `com.pwnsec.firestorm`  
> Tools: Frida 17.9.5, Objection 1.12.4, Medusa

---

# Overview

This laboratory focuses on bypassing Android root detection mechanisms using three complementary dynamic analysis approaches:

- **Frida** → Manual hooking & instrumentation
- **Objection** → Automated instrumentation
- **Medusa** → Modular automation framework

The goal is to understand how modern Android protections can be dynamically bypassed and how each framework approaches instrumentation differently.

---

# Objectives

- Prepare the Android testing environment
- Configure Frida and `frida-server`
- Understand Frida basics
- Perform root detection bypass using Frida
- Automate bypasses using Objection
- Explore Medusa as an advanced alternative

---

# Technical Environment

| Component | Specification |
|---|---|
| Frida Client | 17.9.5 |
| Frida Server | 17.9.5 |
| Objection | v1.12.4 |
| Medusa | Modular Framework |
| Device | Android Emulator (`emulator-5554`) |
| Architecture | `x86_64` |
| Target APK | `com.pwnsec.firestorm` |

---

# Phase 1 — Environment Verification

## Verifying Frida Versions

### Commands

```bash id="ejk0hy"
frida --version
```

```bash id="u6tujn"
python -c "import frida; print(frida.__version__)"
```

## Results

- Frida CLI → `17.9.5`
- Frida Python → `17.9.5`

---

## Verifying Device Architecture

### Command

```bash id="z5m90k"
adb shell getprop ro.product.cpu.abi
```

## Result

```text id="oqemgb"
x86_64
```

---

## Verifying Frida Processes

### Command

```bash id="h4mnvv"
frida-ps -U
```

## Observation

The Android emulator is correctly connected and Frida can successfully interact with Android processes.

<img width="390" height="68" alt="1 (3)" src="https://github.com/user-attachments/assets/2b4ca146-06db-4a14-8c31-ebe98a37c737" />


---

# Phase 2 — Frida Script: Hooking `Runtime.exec`

The following Frida script intercepts calls to `Runtime.exec()` in order to block suspicious shell commands commonly used for root detection.

<img width="312" height="47" alt="2 (3)" src="https://github.com/user-attachments/assets/4f99ecad-0124-4616-881c-0b95b64c56b2" />


## Frida Hook Script

```javascript id="8k4nwu"
Java.perform(function () {

    // Hook Runtime.exec with String array
    Runtime.exec.overload('[Ljava.lang.String;').implementation =
        function (arr) {

            if (suspicious(arr)) {

                console.log('[+] Blocked Runtime.exec:', arr);

                return this.exec(new Array());

            }

            return this.exec(arr);

        };

    // Hook Runtime.exec with cmd + envp
    Runtime.exec.overload(
        'java.lang.String',
        '[Ljava.lang.String;'
    ).implementation = function (cmd, env) {

        if (suspicious(cmd)) {

            console.log('[+] Blocked Runtime.exec:', cmd);

            return this.exec('echo', env);

        }

        return this.exec(cmd, env);

    };

    // Hook Runtime.exec with arr + envp
    Runtime.exec.overload(
        '[Ljava.lang.String;',
        '[Ljava.lang.String;'
    ).implementation = function (arr, env) {

        var js = arr ? Array.from(arr) : [];

        if (suspicious(js)) {

            console.log('[+] Blocked Runtime.exec:', js.join(' '));

            var repl = StringArray.$new(1);

            repl[0] = JString.$new('echo');

            return this.exec(repl, env);

        }

        return this.exec(arr, env);

    };

    console.log('[+] Runtime.exec hooks installed');

    console.log('[+] Java bypass installed');

});
```

---

# Phase 3 — Executing the Frida Script

## Command

```bash id="av14oj"
frida -U -f com.pwnsec.firestorm -l script.js
```

## Observed Results

- `Build.TAGS` forced to `release-keys`
- RootBeer detection bypassed
- `Runtime.exec` hooks installed
- Java bypass successfully installed

<img width="350" height="477" alt="3 (1)" src="https://github.com/user-attachments/assets/2d42e89a-b4b0-40c7-8a16-4e03f11a748d" />


---

# Phase 4 — Using Objection

## Command

```bash id="7bj4g9"
objection -n com.pwnsec.firestorm start
```

<img width="1178" height="722" alt="4 (1)" src="https://github.com/user-attachments/assets/e16ac9c8-21b2-42d9-8b6a-deb021be687b" />


## Useful Objection Commands

| Command | Function |
|---|---|
| `android root disable` | Bypass root detection |
| `android sslpinning disable` | Disable SSL pinning |
| `android hooking list classes` | List classes |
| `android hooking watch class METHOD` | Monitor method execution |

---

# Phase 5 — Discovering Medusa

Medusa is an extensible modular framework used to automate Android dynamic analysis.

<img width="925" height="567" alt="5" src="https://github.com/user-attachments/assets/1236a79a-8400-48d6-905b-563fc7e532fd" />


## Help Command

```bash id="hj4v1e"
python medusa.py --help
```

---

## Available Options

| Option | Function |
|---|---|
| `-h, --help` | Display help |
| `-r, --recipe` | Load a recipe/session |
| `--not-interactive` | Run without interaction |
| `-t, --time` | Execution duration |
| `-p, --package-name` | Target package |
| `-d, --device` | Target device |
| `-s, --save` | Save logs |

---

## Medusa Features

- Extensible modular framework
- 124 available modules
- Dynamic analysis automation
- Automated workflows

---

# Phase 6 — Tool Comparison

| Feature | Frida | Objection | Medusa |
|---|---|---|---|
| Abstraction Level | Low | Medium | High |
| Learning Curve | High | Low | Medium |
| Custom Scripting | Yes | Limited | Yes |
| Prebuilt Modules | No | Yes | Yes |
| Automation | Manual | Semi-Automatic | Automatic |

<img width="335" height="148" alt="6" src="https://github.com/user-attachments/assets/dd84ecbc-817e-4ff4-912d-66da66d2bd35" />


---

# Phase 7 — Root Bypass Techniques Summary

| Detection Method | Technique | Recommended Tool |
|---|---|---|
| `File.exists("/system/bin/su")` | Hook `File.exists → false` | Frida / Objection |
| `Build.TAGS = test-keys` | Override → `release-keys` | Frida / Objection |
| `Runtime.exec("su")` | Hook `Runtime.exec` | Frida / Medusa |
| PATH Variable Checks | Hook `System.getenv` | Frida |
| Native Checks (C/C++) | Frida Stalker / Interceptor | Frida |

---

# Exploitation Workflow

```text id="5j8cn0"
Rooted Android Device
        ↓
frida-server Running
        ↓
Choose Tool
        ↓
Frida      → Custom Script
Objection  → Ready-to-use Commands
Medusa     → Modular Framework
        ↓
Hooks Activated
        ↓
Application Successfully Bypassed
```

<img width="462" height="278" alt="7" src="https://github.com/user-attachments/assets/987f87a4-e42a-4222-9b6c-44e218211911" />


---

# Developer Recommendations

To protect Android applications against dynamic instrumentation:

1. Detect Frida processes and ports (`27042`, `27043`)
2. Implement anti-hooking integrity checks
3. Use native protections in C/C++
4. Spread security checks over time
5. Validate sensitive logic server-side
6. Obfuscate critical strings and methods

---

# Checklist

- [x] Python & Frida installed
- [x] `frida-server` installed on emulator
- [x] Frida version verification completed
- [x] Connectivity tested with `frida-ps -U`
- [x] Frida script developed and tested
- [x] Root bypass successful on `com.pwnsec.firestorm`
- [x] Objection installed and tested
- [x] Medusa explored successfully

---

# Conclusion

This lab demonstrated:

1. Frida fundamentals for Java hooking
2. Android root detection mechanisms:
   - `File.exists`
   - `Build.TAGS`
   - `Runtime.exec`
3. Automated bypass using Objection
4. Medusa as a modular automation framework

Each framework provides different advantages:

- **Frida** → Maximum flexibility
- **Objection** → Simplicity & fast instrumentation
- **Medusa** → Modular automation

Together, these tools form a powerful ecosystem for Android dynamic analysis and security research.

---

# Resources

- Frida Documentation
- Objection GitHub Repository
- Medusa Framework
- OWASP MASVS

---

# Author

**Omar Haouani**  
Mobile Application Security Laboratory  
20 May 2026
