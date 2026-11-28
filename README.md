# Hardening an Oracle Cloud instance with fail2ban

A practical guide to installing, configuring and verifying [fail2ban](https://github.com/fail2ban/fail2ban) on an Oracle Cloud Infrastructure (OCI) instance running Ubuntu 24.04, including the OCI-specific traps around `iptables`, cloud security lists and reboots.

> **Target environment:** Ubuntu 24.04 LTS (Noble) on OCI (`aarch64`), `fail2ban` 1.0.2 from the Ubuntu archive.
>
> **Example environment used throughout:** SSH on port `22`, admin access over a WireGuard tunnel on `10.0.0.0/24`, nginx serving a public site. Replace the IPs and ports with your own.

![Fail2ban Banner](Fail2ban-banner.png)
---

## Contents

1. [What fail2ban does — and what it does not](#1-what-fail2ban-does--and-what-it-does-not)
2. [How it works on OCI](#2-how-it-works-on-oci)
3. [Before you start](#3-before-you-start)
4. [Install](#4-install)
5. [Know which firewall you already have](#5-know-which-firewall-you-already-have)
6. [Configure the SSH jail](#6-configure-the-ssh-jail)
7. [Verify it actually bans](#7-verify-it-actually-bans)
8. [Tune: escalating bans and recidive](#8-tune-escalating-bans-and-recidive)
9. [Protect web services](#9-protect-web-services)
10. [Write your own filter and jail](#10-write-your-own-filter-and-jail)
11. [Notifications](#11-notifications)
12. [Survive reboots](#12-survive-reboots)
13. [Day-to-day operations](#13-day-to-day-operations)
14. [Troubleshooting](#14-troubleshooting)
15. [Limits, and what to add on top](#15-limits-and-what-to-add-on-top)
16. [Quick reference](#16-quick-reference)
17. [Uninstall](#17-uninstall)

---

## 1. What fail2ban does — and what it does not

fail2ban watches log files (or the systemd journal), matches failed-login patterns, and after N failures within a time window it inserts a firewall rule that drops that source IP for a while. It is a **log-driven, host-level** tool.

It is good at:

- Stopping password-guessing against SSH, which every public instance receives within minutes of boot.
- Cutting log noise and CPU spent on junk authentication attempts.
- Giving you a fast, reversible way to block an abusive IP.
- Protecting web login forms (nginx basic auth, WordPress, custom apps).

It is **not**:

- A replacement for key-only SSH. Disable password auth; fail2ban is the second layer, not the first.
- A defence against distributed brute force. If 5,000 IPs each try twice, no per-IP ban helps.
- Edge filtering. Packets still reach your instance; fail2ban drops them locally. OCI's security lists and NSGs are where you stop traffic before it costs you anything.
- Aware of container traffic. See [section 15](#15-limits-and-what-to-add-on-top).


---

## 2. How it works on OCI

```
 attacker ──TCP/22──► OCI Security List / NSG ──► instance INPUT chain ──► sshd
                          (allow 22)                    │
                                                       └── fail2ban reads auth log
                                                           and adds f2b-sshd DROP
```

Two independent filters exist, and only the second one is fail2ban's job:

| Layer | Where | Who manages it |
|---|---|---|
| Cloud edge | OCI Security List, NSG, Network Firewall | You, in the OCI console / API |
| Host firewall | `iptables` on the OCI Ubuntu image | fail2ban + `netfilter-persistent` |

Because OCI security lists still allow port 22, a banned IP's packets arrive at the instance and are dropped by the host firewall. That is expected and fine — the connection is refused before `sshd` ever sees it, so no log line, no CPU, no password attempt.

---

## 3. Before you start

**Keep a second way in.** Open the OCI Console → your instance → **Console connection** (serial/VNC) before you touch firewall rules. If you lock yourself out of SSH, that is how you get back in.

**Add your own IP to the ignore list first.** A 1-week ban triggered by your own typo is a bad afternoon. Find your public IP:

```bash
curl -s https://ifconfig.me
```

Then, if you administer the box over a VPN, ignore that whole subnet instead — in this guide `10.0.0.0/24`.

**Confirm the architecture.** Ampere is arm64; everything below is arch-independent, but this is a quick sanity check:

```bash
uname -m          # aarch64
lsb_release -ds   # Ubuntu 24.04.x LTS
```

**Check the clock.** fail2ban parses timestamps from logs; a skewed clock means nothing matches. OCI images use `systemd-timesyncd`, which is fine by default:

```bash
timedatectl
```

**Check the version:**

```bash
fail2ban-client --version
```

Ubuntu 24.04 ships `1.0.2`, which supports everything in this guide, including `bantime.increment`.

---

## 4. Install

Everything is in the standard `arm64` archive — no PPAs, no extra repos:

```bash
sudo apt update
sudo apt install -y fail2ban
```

The `python3-systemd` package is a *Recommends* and is needed for the journal backend used below. `apt` installs it by default; confirm:

```bash
dpkg -l python3-systemd | tail -n1
```

If it is missing (for example after an `--no-install-recommends` install):

```bash
sudo apt install -y python3-systemd
```

Start it and make sure it comes back on boot:

```bash
sudo systemctl enable --now fail2ban
sudo systemctl status fail2ban --no-pager
```

Out of the box the `sshd` jail is already enabled (Ubuntu ships `/etc/fail2ban/jail.d/defaults-debian.conf`) with conservative defaults: 5 retries, 10-minute ban. We will replace those next.

---

## 5. Know which firewall you already have

This is the part most guides skip, and it is where OCI installs go wrong.

### Your instance already runs `iptables`

OCI's Ubuntu images ship a preconfigured `iptables` ruleset persisted in `/etc/iptables/rules.v4` and restored at boot by `netfilter-persistent`. Look at it:

```bash
sudo iptables -S
sudo sed -n '1,40p' /etc/iptables/rules.v4
```

You will see an `InstanceServices` chain (metadata/link-local access) and a final `REJECT` for everything not explicitly allowed. Those rules are part of how the instance reaches the OCI metadata service — leave them alone.

### Do not enable `ufw`

`ufw` is installed but inactive on these images. **Do not enable it.** It rewrites the ruleset, can break the `InstanceServices` rules, and is a classic way to lock yourself out of an OCI instance. fail2ban works directly with the existing `iptables` setup.

### The right ban action

fail2ban's default action on Ubuntu is `iptables-multiport`, which is exactly right here. Pin it in `jail.local` so the behaviour is explicit and survives package updates:

```ini
banaction = iptables-multiport
banaction_allports = iptables-allports
```

On Ubuntu 24.04 `iptables` is the nftables-backed wrapper, so these rules land in the `nft` ruleset while the commands you type stay `iptables`. That is expected; `iptables -S` is still the correct way to inspect them.

---

## 6. Configure the SSH jail

Never edit `jail.conf` — package upgrades overwrite it. Put your changes in `jail.local`, which fail2ban reads afterwards and which merges over the defaults.

```bash
sudo tee /etc/fail2ban/jail.local >/dev/null <<'EOF'
[DEFAULT]
# Never ban yourself. Add your admin IP and/or VPN subnet.
ignoreip = 127.0.0.1/8 ::1 10.0.0.0/24

# Five failures inside ten minutes earns a one-hour ban.
findtime = 10m
bantime  = 1h
maxretry = 5

# Keep ban history long enough for incremental bans to work.
dbpurgeage = 30d

# Use the OCI image's iptables ruleset.
banaction = iptables-multiport
banaction_allports = iptables-allports

[sshd]
enabled  = true
port     = ssh
backend  = systemd
mode     = normal
EOF
```

What each line buys you:

| Setting | Why |
|---|---|
| `ignoreip` | Your IP/subnet can never be banned, no matter how many typos |
| `findtime = 10m` | Failures must be clustered; slow, spaced-out guesses do not count |
| `bantime = 1h` | Long enough to be annoying, short enough to recover from a mistake |
| `maxretry = 5` | Tolerant of fat fingers; lower to `3` once you trust your setup |
| `backend = systemd` | Reads `journald` instead of `/var/log/auth.log`, which minimal Ubuntu 24.04 images may not create |
| `mode = normal` | Matches failed passwords and invalid users; `aggressive` also catches pre-auth disconnects |

> **Non-standard SSH port?** Set `port = 2222` (or whatever you use) in `[sshd]`. The `iptables-multiport` action opens the ban on that exact port, so the number must match.

Validate the config before restarting:

```bash
sudo fail2ban-client -t
```

A clean run prints `OK: configuration test is successful`. Then:

```bash
sudo systemctl restart fail2ban
sudo fail2ban-client status
sudo fail2ban-client status sshd
```

The last command is the one that matters — it prints the jail's counters and current ban list:

```
Status for the jail: sshd
|- Filter
|  |- Currently failed: 0
|  |- Total failed:     0
|  `- Journal matches:  _SYSTEMD_UNIT=ssh.service + _COMM=sshd
`- Actions
   |- Currently banned: 0
   |- Total banned:     0
   `- Banned IP list:
```

If `Journal matches` is empty or fail2ban complains it cannot find a log file, jump to [section 14](#14-troubleshooting).

---

## 7. Verify it actually bans

Do not trust "it started, so it works." Prove three things: it parses logs, it writes firewall rules, and the rule blocks traffic.

### 7.1 Check the filter against real logs

```bash
sudo fail2ban-regex /var/log/auth.log /etc/fail2ban/filter.d/sshd.conf
```

With the journal backend, test the journal instead:

```bash
sudo fail2ban-regex "systemd-journal[journalmatch='_SYSTEMD_UNIT=ssh.service']" \
  /etc/fail2ban/filter.d/sshd.conf
```

Look for a non-zero `Failregex` match count at the bottom. Zero matches on a box that has been up for days means the filter or the log source is wrong.

### 7.2 Ban an IP by hand

Use a documentation-range address so you cannot hurt anything:

```bash
sudo fail2ban-client set sshd banip 203.0.113.9
sudo fail2ban-client status sshd
```

Now confirm the kernel rule exists:

```bash
sudo iptables -S f2b-sshd
```

Expected:

```
-N f2b-sshd
-A f2b-sshd -s 203.0.113.9/32 -j REJECT --reject-with icmp-port-unreachable
-A f2b-sshd -j RETURN
```

### 7.3 Generate a real failure

From **another machine**, try to log in as a user that does not exist. sshd logs `Invalid user baduser from <your-ip>`, which the `sshd` filter matches even in `normal` mode:

```bash
for i in 1 2 3 4 5; do ssh -o BatchMode=yes baduser@your-server.example.com true; done
```

Then on the server:

```bash
sudo fail2ban-client status sshd
sudo journalctl -u fail2ban -n 20 --no-pager
```

You should see your IP move from "Total failed" to "Banned IP list", and a `Ban <ip>` line in the journal.

> **If nothing is counted:** with password auth disabled, a client that offers no key usually produces only `Connection closed by ... [preauth]`, which `mode = normal` deliberately ignores. Set `mode = aggressive` in `[sshd]` if you want those pre-auth disconnects to count too — it catches more scanners, at the cost of occasionally banning a misconfigured client.

### 7.4 Unban

```bash
sudo fail2ban-client set sshd unbanip 203.0.113.9
```

That is also the command you will need the first time a colleague gets banned.

---

## 8. Tune: escalating bans and recidive

One-hour bans are polite. Repeat offenders should get progressively longer bans without you writing any cron jobs.

Add to the `[DEFAULT]` section of `jail.local`:

```ini
# Each repeat offence doubles the ban: 1h, 2h, 4h, 8h ... capped at one week.
bantime.increment = true
bantime.factor    = 2
bantime.maxtime   = 1w
```

Then add a jail that watches fail2ban's own log and bans anyone who has been banned repeatedly:

```ini
[recidive]
enabled  = true
bantime  = 1w
findtime = 1d
maxretry = 3
```

`recidive` uses `banaction_allports`, which is why we pinned that setting in [section 5](#5-know-which-firewall-you-already-have).

Requirements for `recidive` to work:

- fail2ban must log to a file. Ubuntu's default is `/var/log/fail2ban.log`, so this works out of the box.
- `dbpurgeage` must be at least as long as `bantime.maxtime`, otherwise the history it needs is deleted. `30d` covers `1w` comfortably.

Apply and check:

```bash
sudo fail2ban-client -t && sudo systemctl restart fail2ban
sudo fail2ban-client status
```

You should now see `sshd` and `recidive` in the jail list.

> **Bans survive restarts.** fail2ban stores them in `/var/lib/fail2ban/fail2ban.sqlite3`, so a reboot does not give an attacker a clean slate. That is also why `dbpurgeage` matters.

---

## 9. Protect web services

If nginx is on the host (not in a container), enable the shipped jails for basic auth and request floods:

```ini
[nginx-http-auth]
enabled  = true
maxretry = 5

[nginx-botsearch]
enabled  = true
maxretry = 2

[nginx-limit-req]
enabled  = true
maxretry = 5
```

| Jail | Triggers on | Notes |
|---|---|---|
| `nginx-http-auth` | 401s from HTTP basic auth | Reads `/var/log/nginx/error.log` |
| `nginx-botsearch` | Requests for `/.env`, `wp-admin`, `phpmyadmin`, etc. | High signal, very few false positives |
| `nginx-limit-req` | `limiting requests` in the error log | Only fires if you configured `limit_req` in nginx |

For `nginx-limit-req` you need a rate limit in your nginx config, for example:

```nginx
limit_req_zone $binary_remote_addr zone=perip:10m rate=10r/s;
limit_req_log_level notice;

server {
    location / {
        limit_req zone=perip burst=20 nodelay;
        # ...
    }
}
```

Apache equivalents (`apache-auth`, `apache-badbots`, `apache-noscript`) follow the same pattern — set `enabled = true` and adjust `maxretry`.

---

## 10. Write your own filter and jail

Shipped filters cover common software. For anything custom, you need two files: a **filter** (what to match) and a **jail** (where to read it, and what to do).

### Example: ban failed WordPress logins

nginx's combined access log records the real client IP first, so this is a clean match.

`/etc/fail2ban/filter.d/wordpress-login.conf`:

```ini
[Definition]
# nginx writes [28/Nov/2026:10:00:00 +0000]; the default pattern expects ISO dates.
datepattern = %%d/%%b/%%Y:%%H:%%M:%%S %%z
failregex = ^<HOST> \S+ \S+ \[[^\]]+\] "POST /wp-login\.php[^"]*" (200|302|403) 
ignoreregex =
```

`<HOST>` is fail2ban's IP placeholder — it does the parsing for you. A trailing space in `failregex` matters: it anchors the match at the end of the request line. And because nginx's timestamp is not ISO-8601, the explicit `datepattern` is required; without it fail2ban finds the lines but cannot date them, so nothing is ever counted as "within `findtime`".

Then in `jail.local`:

```ini
[wordpress-login]
enabled  = true
port     = http,https
filter   = wordpress-login
logpath  = /var/log/nginx/access.log
maxretry = 5
findtime = 15m
bantime  = 1d
```

### Example: a plain application log

Given lines like:

```
2026-11-28T10:00:00Z auth failure from 203.0.113.9
```

`/etc/fail2ban/filter.d/myapp.conf`:

```ini
[Definition]
failregex = ^\S+ auth failure from <HOST>\s*$
```

The default `datepattern` understands ISO-8601, so no extra timestamp config is needed. For exotic formats, add a `datepattern` line to the `[Definition]` section.

Test any new filter against real data before enabling it:

```bash
sudo fail2ban-regex /var/log/nginx/access.log /etc/fail2ban/filter.d/wordpress-login.conf
```

Iterate on the regex until the match count looks right and the "missed" lines are the ones you expect.

---

## 11. Notifications

By default bans are silent apart from the log. Two useful options.

### Email

Install a mail transport and `whois` (`action_mwl` uses whois for the report):

```bash
sudo apt install -y sendmail-bin mailutils whois
```

Then in `[DEFAULT]`:

```ini
destemail = you@example.com
sender    = fail2ban@example.com
mta       = sendmail
action    = %(action_mwl)s
```

`action_mwl` = ban, plus **w**hois and **l**og lines in the email. It is chatty but genuinely useful when tuning.

### Webhook or push

If email is unreliable from your instance (common on cloud hosts without a proper mail reputation), call a script instead. Define a custom action:

`/etc/fail2ban/action.d/webhook.conf`:

```ini
[Definition]
actionstart =
actionstop  =
actioncheck =
actionban   = curl -fsS -m 10 -X POST -H 'Content-Type: application/json' -d '{"text":"fail2ban: banned <ip> in <name>"}' https://example.com/hooks/fail2ban
actionunban =
```

Then reference it in a jail:

```ini
[sshd]
action = iptables-multiport[name=sshd, port="ssh", protocol=tcp]
         webhook
```

Replace the `curl` line with whatever your endpoint expects — a Slack/Discord webhook, an Uptime Kuma push URL, or a local notification script. Keep `-m 10` so a dead endpoint cannot stall fail2ban.

---

## 12. Survive reboots

fail2ban's rules are runtime state, and on OCI there is one ordering problem worth knowing about.

At boot, `netfilter-persistent` restores `/etc/iptables/rules.v4`. If it runs *after* fail2ban, it wipes the `f2b-*` chains. In practice the shipped unit ordering is usually correct, but if bans vanish after a reboot, add an ordering drop-in:

```bash
sudo mkdir -p /etc/systemd/system/fail2ban.service.d
sudo tee /etc/systemd/system/fail2ban.service.d/after-netfilter.conf >/dev/null <<'EOF'
[Unit]
After=netfilter-persistent.service
EOF
sudo systemctl daemon-reload
sudo systemctl restart fail2ban
```

Confirm the ordering took effect:

```bash
systemctl show fail2ban -p After | tr ' ' '\n' | grep netfilter
```

> **Do not run `netfilter-persistent save` while fail2ban is running.** It dumps the live `f2b-*` chains into `rules.v4`, and on the next boot the restore creates them before fail2ban does, producing `iptables: Chain already exists` errors. If you must save rules, stop fail2ban first:
>
> ```bash
> sudo systemctl stop fail2ban
> sudo netfilter-persistent save
> sudo systemctl start fail2ban
> ```

### Test the whole path

```bash
sudo fail2ban-client set sshd banip 203.0.113.9
sudo reboot
# after it comes back:
sudo fail2ban-client status sshd
sudo iptables -S f2b-sshd
```

The ban should still be listed — persisted in the sqlite database and re-applied at start.

---

## 13. Day-to-day operations

| Task | Command |
|---|---|
| Overall status | `sudo fail2ban-client status` |
| One jail | `sudo fail2ban-client status sshd` |
| Ban an IP now | `sudo fail2ban-client set sshd banip 203.0.113.9` |
| Unban an IP | `sudo fail2ban-client set sshd unbanip 203.0.113.9` |
| Unban everywhere | `sudo fail2ban-client unban 203.0.113.9` |
| Test config | `sudo fail2ban-client -t` |
| Dump resolved config | `sudo fail2ban-client -d` |
| Live log | `sudo journalctl -u fail2ban -f` |
| Ban history | `sudo grep -E 'Ban|Unban' /var/log/fail2ban.log` |
| Reload after edits | `sudo systemctl reload fail2ban` |

`reload` re-reads `jail.local` and restarts the jails without dropping the daemon; `restart` is the bigger hammer if a reload misbehaves.

---

## 14. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `Have not found any log file for sshd jail` | `backend = systemd` without `python3-systemd`, or no `auth.log` | `sudo apt install python3-systemd`, or drop `backend` and set `logpath = /var/log/auth.log` |
| `status sshd` shows `Total failed: 0` forever | Journal unit name mismatch (e.g. `ssh.socket` instead of `ssh.service`) | Check `systemctl status ssh`; set `journalmatch = _SYSTEMD_UNIT=ssh.socket + _COMM=sshd` in `[sshd]` |
| Bans appear in status but traffic still gets through | Another firewall manager (usually `ufw`) took over the ruleset | Disable `ufw`, confirm `banaction = iptables-multiport` |
| `iptables -S f2b-sshd` shows nothing | fail2ban never banned anything, or the chain was flushed by `netfilter-persistent` | See [section 12](#12-survive-reboots) |
| Bans vanish after a reboot | `netfilter-persistent` restored `rules.v4` after fail2ban started | Add the drop-in in [section 12](#12-survive-reboots) |
| `iptables: Chain already exists` on boot | `rules.v4` contains stale `f2b-*` chains from a `netfilter-persistent save` | Stop fail2ban, `netfilter-persistent save`, start fail2ban |
| `ERROR ... Failed to access socket path` | fail2ban not running, or you are not root | `sudo systemctl restart fail2ban`; always use `sudo` |
| You banned yourself | `ignoreip` missing your address | Console/VNC in, then `sudo fail2ban-client unban <ip>` |
| `-t` passes but jails are missing | Jail name typo, or the filter file name does not match `filter =` | `sudo fail2ban-client -d \| grep -A5 'Jail'` |
| Everything bans nothing after an upgrade | `jail.conf` changes overwrote local edits | Keep all changes in `jail.local`, never in `jail.conf` |

Useful first response to almost any problem:

```bash
sudo fail2ban-client -t
sudo journalctl -u fail2ban -n 50 --no-pager
sudo fail2ban-client -d | less
```

---

## 15. Limits, and what to add on top

**Distributed attacks.** fail2ban bans per IP. A botnet rotating through thousands of addresses will keep getting through. On OCI, the real fix is at the edge: tighten the Security List / NSG to the source ranges you actually need, or put OCI Network Firewall or a WAF in front of public HTTP.

**Docker.** If nginx runs in a container and publishes port 443, the host sees traffic DNAT'd to the container. A rule in the host `INPUT` chain does not affect it — you need the ban in `DOCKER-USER`. fail2ban 1.0 has no shipped Docker action, so either:

- terminate TLS on the host and proxy to the container (bans then work normally), or
- add a custom action that inserts into `DOCKER-USER`.

Also note that container logs show the Docker bridge gateway as the client unless you preserve the source IP. Keep that in mind before writing filters for containerised services.

**IPv6.** OCI VCNs are IPv4-only unless you enabled IPv6. If you did, `iptables-multiport` only covers IPv4. Verify whether you actually have a v6 address before worrying:

```bash
ip -6 addr show scope global
```

If you do, add the `ip6tables` equivalent or use an action that handles both families, and test a v6 ban explicitly.

**Long bans and lockouts.** The failure mode is always the same: a correct admin gets banned because `ignoreip` was incomplete. Keep the OCI console connection available, start with `bantime = 1h`, and only move to days/weeks after a week of clean operation.

**Key-only SSH is still the main control.** In `/etc/ssh/sshd_config.d/`:

```ini
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
```

fail2ban reduces noise; key-only auth removes the attack surface. Do both.

---

## 16. Quick reference

Minimal working `jail.local` for Ubuntu 24.04 on OCI:

```ini
[DEFAULT]
ignoreip = 127.0.0.1/8 ::1 10.0.0.0/24
findtime = 10m
bantime  = 1h
maxretry = 5
dbpurgeage = 30d
bantime.increment = true
bantime.factor    = 2
bantime.maxtime   = 1w
banaction = iptables-multiport
banaction_allports = iptables-allports

[sshd]
enabled = true
port    = ssh
backend = systemd
mode    = normal

[recidive]
enabled  = true
bantime  = 1w
findtime = 1d
maxretry = 3
```

Deploy:

```bash
sudo fail2ban-client -t
sudo systemctl restart fail2ban
sudo fail2ban-client status
sudo fail2ban-client status sshd
```

Prove it:

```bash
sudo fail2ban-client set sshd banip 203.0.113.9
sudo iptables -S f2b-sshd
sudo fail2ban-client set sshd unbanip 203.0.113.9
```

Recover from a self-ban:

```bash
# via OCI console connection, then:
sudo fail2ban-client unban --all
sudo nano /etc/fail2ban/jail.local   # fix ignoreip
```

---

## 17. Uninstall

Stop it and remove the package:

```bash
sudo systemctl disable --now fail2ban
sudo apt purge -y fail2ban
```

A clean stop removes its chains. If a stale chain lingers:

```bash
sudo iptables -F f2b-sshd 2>/dev/null
sudo iptables -X f2b-sshd 2>/dev/null
```

Config and ban history live in `/etc/fail2ban` and `/var/lib/fail2ban`; remove those too if you are not coming back:

```bash
sudo rm -rf /etc/fail2ban /var/lib/fail2ban
```
