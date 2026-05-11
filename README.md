# Fool the Lockout

**Platform:** CyLab Security Academy (formerly picoCTF)  
**Category:** Web Exploitation  
**Difficulty:** Medium  
**Solves:** 1,845  
**Author:** David Gaviria  
**Writeup by:** [6876h9](https://github.com/6876h9)  
**Flag:** `picoCTF{f00l_7h4t_l1m1t3r_011089cc}`

---

## Challenge Description

> Your friend is building a simple website with a login page. To stop brute forcing and credential stuffing, they've added an IP-based rate limit: exceed the attempt threshold and your IP is blocked for a while. They're convinced this makes guessing credentials impossible.
>
> To test their defense, they've:
> - Created a dummy account with a random username–password pair from public credential lists.
> - Given you those username and password lists.
> - Shared the full source code.
>
> Can you bypass the rate limit, log in, and capture the flag?

---

## Files Provided

| File | Description |
|------|-------------|
| `app.py` | Full Flask source code of the target application |
| `creds-dump.txt` | 100 `username;password` credential pairs |

---

## Source Code Analysis

The rate limiter in `app.py` is defined by three constants:

```python
MAX_REQUESTS    = 10   # max failed attempts before lockout
EPOCH_DURATION  = 30   # time window in seconds
LOCKOUT_DURATION = 120  # lockout duration in seconds
```

The `exceeded_rate_limit()` function tracks failed attempts per IP using `request.remote_addr`. Every POST to `/login` increments a counter for the client's IP. Once that counter exceeds `MAX_REQUESTS` within a single epoch, the IP is locked out for `LOCKOUT_DURATION` seconds.

The **critical flaw** is in `refresh_request_rates_db()`:

```python
if curr_time - epoch_start_time > EPOCH_DURATION:
    request_rates[client_ip]["num_requests"] = 0
    request_rates[client_ip]["epoch_start"] = -1
```

After 30 seconds, the counter is reset to zero completely. There is no persistent tracking across epochs. This means an attacker can send up to 9 attempts per 30-second window indefinitely — the lockout threshold of 10 is never reached.

There is no `X-Forwarded-For` trust in the code, so IP header spoofing is not the attack vector here. The vulnerability is purely the epoch-reset logic.

---

## Exploit

The strategy:

1. Load all 100 credential pairs from `creds-dump.txt`.
2. Send **9 login attempts** (one under the threshold of 10).
3. Sleep **31 seconds** (one second past the 30s epoch boundary).
4. Repeat until a `302 Found` redirect is received, which signals a successful login.
5. Capture the session cookie and fetch the homepage to extract the flag.

### Running the Solver

```bash
# Install dependency
pip install requests

# Run (update TARGET in solve.py to match your instance URL)
python3 solve.py
```

### Expected Output

```
[*] Loaded 100 credential pairs.
[*] Batch size: 9 | Sleep between batches: 31s

[  1/100] rora:winner1  ->  HTTP 200
[  2/100] birendra:rumble  ->  HTTP 200
[  3/100] khalid:sting  ->  HTTP 302

[+] Valid credentials found: khalid:sting
[+] Flag: picoCTF{f00l_7h4t_l1m1t3r_011089cc}
```

---

## Screenshots

### Login Page
![Login Page](screenshots/01_login_page.png)

### Login with Valid Credentials
![Login with khalid](screenshots/04_login_khalid.png)

### Script Output in CyLab Terminal
![CyLab Terminal](screenshots/03_cylab_terminal.png)

### Flag Captured
![Flag](screenshots/02_flag_captured.png)

---

## Vulnerability Class

This falls under **CWE-799: Improper Control of Interaction Frequency** and more specifically **CWE-307: Improper Restriction of Excessive Authentication Attempts**.

The root cause is that the rate limiter resets its counter on a fixed epoch boundary rather than using a sliding window. A sliding window (where each attempt's timestamp is tracked individually) would prevent this entirely, since old attempts only age out one at a time rather than all at once.

A correct implementation would also consider:
- Persistent storage across server restarts (the current dict is in-memory only)
- Account-level lockout in addition to IP-level lockout to handle distributed attacks
- Never trusting client-supplied headers (`X-Forwarded-For`, `X-Real-IP`) for security decisions without validation at the load balancer level

---

## Flag

```
picoCTF{f00l_7h4t_l1m1t3r_011089cc}
```
